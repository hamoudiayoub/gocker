# Gocker — Roadmap

Gocker is built in seven phases. Each phase ends with a demo that proves it works
and a Git tag (`v0.1` … `v0.7`). Phases map onto the nine steps of
[design.md §5](design.md#5-plan-dimplémentation); steps that share the same kernel
mechanisms are grouped so several agents can work on one phase in parallel.

| Phase | Theme | Design steps | Parallel tracks | Tag |
|---|---|---|---|---|
| 1 | Isolated process with its own root | 1, 2 | runtime + init · rootfs + test harness · container store + CLI | v0.1 |
| 2 | Resources and lifecycle | 3, 4 | cgroups v2 · shim, `-d`, `ps`, `logs`, `stop`, `rm` | v0.2 |
| 3 | Images and OverlayFS | 5 | registry client · layer store, whiteouts, overlay | v0.3 |
| 4 | Networking | 6 | bridge, veth, IPAM · NAT, `-p`, DNS | v0.4 |
| 5 | Interaction and security | 7, 8 | `exec` (cgo nsenter), `-it` pty · volumes, `-e` · capabilities, no_new_privs, masked paths | v0.5 |
| 6 | Robustness and presentation | 9 | CI integration tests · leak and chaos tests · benchmarks, README | v1.0 |
| 7 | Bonus | — | daemon + REST API · `gocker build` · rootless | v1.x |

**Status:** Phase 1 done (v0.1), Phase 2 done (v0.2). Next: Phase 3.

## Phase 1 — Isolated process with its own root (v0.1)

Goal: `gocker run --rootfs <dir> <cmd>` runs a command in the foreground in new
UTS, PID, mount, IPC, cgroup and network namespaces, inside its own root
filesystem, with no Docker, runc or containerd.

- Shared contracts: `internal/types`, `internal/paths`, `internal/lock`.
- `internal/runtime`: re-exec of `/proc/self/exe init <id>` with `Cloneflags`,
  sync pipe (fd 3, parent → child) and error pipe (fd 4, child → parent, close-on-exec).
- `internal/initproc`: waits for the go signal, reads `config.json`, sets the hostname,
  calls `rootfs.Setup`, resolves the program in the container `PATH`, `execve`.
- `internal/rootfs`: `MS_REC|MS_PRIVATE`, bind mount, `pivot_root`, `/proc`, `/dev`
  (tmpfs + device nodes, `/dev/pts`, `/dev/shm`), `/sys` read-only, old root detached.
- `internal/container`: IDs, names, `config.json` / `state.json` with flock and atomic rename.
- `internal/cli`: cobra root, `run` (foreground), `ps -a`, `rm`.
- `--network none|host` (default `none`: a new netns with only `lo`). Bridge mode comes in phase 4.
- Minimal CI on GitHub Actions: build, vet, unit tests, integration tests with sudo (extended in phase 6).

Demo (as root on Linux):

```sh
gocker run --rootfs /tmp/alpine --hostname box /bin/sh -c 'echo $$; hostname; ls /'
# → 1, box, the Alpine root
gocker run --rootfs /tmp/alpine ps      # only the container's processes
hostname                                 # host hostname unchanged
gocker ps -a && gocker rm <id>
```

Tests: unit tests for the container store (IDs, names, prefix resolution,
concurrent state updates); integration tests (build tag `integration`) that build a
static Go probe binary, put it alone in a temp rootfs and check PID 1, hostname
isolation, the root listing and that no mount leaks onto the host.

## Phase 2 — Resources and lifecycle (v0.2)

- `internal/cgroups`: `/sys/fs/cgroup/gocker/<id>`, `memory.max` + `memory.swap.max`,
  `cpu.max`, `pids.max`, child born in its cgroup (`UseCgroupFD`), stats, `oom_kill`,
  `cgroup.kill`, cleanup.
- `internal/shim`: one detached process per container (setsid), JSON logs, `wait()`,
  exit code, OOMKilled, cleanup. Handshake with the CLI.
- CLI: `run -d`, `-m`, `--cpus`, `--pids-limit`, `ps`, `logs [-f]`, `stop [-t]`,
  `rm [-f]`, `stats`, reconciliation of dead shims, `--init` (tini-like PID 1).
- Demo: OOM-killed container shows `OOMKilled`; fork bomb stopped by `pids.max`;
  20 detached containers, one shim `kill -9`ed, `ps` stays consistent, `rm -f` cleans up.

## Phase 3 — Images and OverlayFS (v0.3)

- `internal/image`: reference normalisation, token flow (401 → Bearer), index →
  platform manifest, config, parallel layer download (errgroup, 3 at a time), sha256
  verified while streaming, `pull`, `images`.
- `internal/storage`: content-addressed blobs and layers, whiteout conversion
  (`.wh.` → 0/0 char device, `.wh..wh..opq` → `trusted.overlay.opaque`), path
  traversal protection (`filepath-securejoin`), overlay mount per container.
- `run <image>` applies Entrypoint, Cmd, Env, WorkingDir, User from the image config.
- Demo: `run nginx`, `run redis`, `run python:3.12-slim python -c 'print(1)'`.

## Phase 4 — Networking (v0.4)

- `internal/network`: bridge `gocker0` 10.88.0.1/16, ip_forward, MASQUERADE,
  IPAM in `ipam.json` under flock, veth pair, `eth0` in the container netns, default route,
  `-p` DNAT (+ localhost access), `/etc/resolv.conf`, `/etc/hosts`, `/etc/hostname`.
- Default network mode becomes `bridge`.
- Demo: `apk add curl` works; `curl localhost:8080` reaches nginx; two containers ping each other.

## Phase 5 — Interaction and security (v0.5)

- `internal/nsenter`: cgo constructor that `setns`es before the Go runtime starts; `exec`.
- `-it` with a pty (`creack/pty`, raw mode via `x/term`), `-v` bind mounts, `-e`.
- `internal/security`: 14 default capabilities, all five sets, `PR_SET_NO_NEW_PRIVS`,
  masked and read-only `/proc` paths, user switching; seccomp as a bonus.
- Demo: `exec -it web sh`; a volume survives `rm`; `mount`, `reboot`, `cat /proc/kcore` fail.

## Phase 6 — Robustness and presentation (v1.0)

- GitHub Actions running integration tests as root; leak detection after each test
  (mounts, cgroups, veth, iptables rules, IPs); chaos tests (`kill -9` of shim/CLI).
- Compatibility matrix: alpine, busybox, debian, nginx, redis, postgres, python.
- Benchmarks with scripts in the repo (cold start p50/p99 with hyperfine, shim RSS,
  pull throughput, density). README with diagram, demo GIF, measured numbers.

## Phase 7 — Bonus

- Daemon + REST API on a Unix socket (`POST /v1/containers`, `GET /v1/containers/{id}`).
- `gocker build` from a Dockerfile subset (FROM, RUN, COPY, ENV, CMD).
- Rootless mode (user namespaces, delegated cgroups, slirp4netns/pasta).
