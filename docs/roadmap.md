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

**Status:** done. Phases 1–6: v0.1, v0.2, v0.5 (phases 3, 4 and 5 were verified and
landed together), v1.0. Phase 7: daemon and `gocker build` in v1.1; rootless mode is
not implemented (see the README's limitations).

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
- `gocker pull`, `gocker images`; `run <image>` auto-pulls and applies Entrypoint, Cmd, Env,
  WorkingDir, User and StopSignal from the image config; `--entrypoint`, `-u/--user`.
- `internal/user`: user and group resolution against the container's /etc/passwd and
  /etc/group; init switches identity right before execve and sets HOME.
- Integration tests pull from a local test registry (`test/integration/registry_test.go`)
  built in memory, so they need no Docker Hub access; real images only with `GOCKER_IT_HUB=1`.
- Demo: `run nginx`, `run redis`, `run python:3.12-slim python -c 'print(1)'`.

## Phase 4 — Networking (v0.4)

- `internal/network` (netlink, no `ip` binary): bridge `gocker0` 10.88.0.1/16, ip_forward,
  IPAM in `ipam.json` under flock, veth pair, `eth0` in the container netns, default route,
  `/etc/resolv.conf`, `/etc/hosts`, `/etc/hostname` bind-mounted by rootfs.
- `internal/firewall` (nftables over netlink, no `iptables` binary — design §3.6 assumed
  iptables; WSL and recent distributions ship nftables only): table `gocker` with
  masquerade of the subnet and `-p` DNAT from outside and from the host (127.0.0.1 via
  route_localnet). Rules are tagged with the container ID for crash-safe cleanup.
- Default network mode becomes `bridge`; `ps` gains a PORTS column.
- Demo: `apk add curl` works; `curl localhost:8080` reaches nginx; two containers ping each other.

## Phase 5 — Interaction and security (v0.5)

- `internal/nsenter`: `exec` in pure Go, without the cgo constructor of design §3.1: a
  goroutine locked to its OS thread unshares CLONE_FS, setns()es into the container's
  namespaces and forks a gocker helper there (born in the container's cgroup), which
  applies user and security and execve()s the command. Keeps the build cgo-free, so it
  still cross-compiles from Windows.
- `-it` with a pty (`internal/tty`: `creack/pty`, raw mode via `x/term`, SIGWINCH resize).
- `-v` host paths and named volumes (`internal/volume`, `gocker volume create|ls|inspect|rm`).
- `internal/security`: 14 default capabilities (bounding, effective, permitted, inheritable,
  ambient), `--cap-add/--cap-drop`, `PR_SET_NO_NEW_PRIVS`, a pure-Go seccomp BPF filter
  (`--security-opt seccomp=unconfined` to disable); masked and read-only `/proc` paths.
- Demo: `exec -it web sh`; a volume survives `rm`; `mount`, `reboot`, `cat /proc/kcore` fail.

## Phase 6 — Robustness and presentation (v1.0)

- GitHub Actions running integration tests as root; leak detection after each test
  (mounts, cgroups, veth, iptables rules, IPs); chaos tests (`kill -9` of shim/CLI).
- Compatibility matrix: alpine, busybox, debian, nginx, redis, postgres, python.
- Benchmarks with scripts in the repo (cold start p50/p99 with hyperfine, shim RSS,
  pull throughput, density). README with diagram, demo GIF, measured numbers.

## Phase 7 — Bonus

- Done — `gocker daemon`: REST API on a Unix socket (containers: list, create, inspect,
  logs, stats, stop, delete; images: list, pull). Every action runs the same code as
  the matching CLI command in-process.
- Done — `gocker build` from a Dockerfile subset (FROM, RUN, COPY, ADD, ENV, ARG,
  WORKDIR, USER, CMD, ENTRYPOINT, STOPSIGNAL): each RUN runs in a container whose
  OverlayFS upper directory becomes a layer (`storage.DiffTar` converts whiteouts back
  to the OCI format); the image is stored with `image.Store.Commit`.
- Not done — rootless mode (user namespaces, delegated cgroups, slirp4netns/pasta):
  every layer (cgroups, networking, mounts, the security profile) assumes real root,
  and making each work unprivileged is a project of its own.
