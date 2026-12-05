# Gocker

[![CI](https://github.com/hamoudiayoub/gocker/actions/workflows/ci.yml/badge.svg)](https://github.com/hamoudiayoub/gocker/actions/workflows/ci.yml)

A container runtime written in Go from scratch — no Docker, runc or containerd.
Gocker pulls images from Docker Hub and runs them isolated, with CPU and memory
limits, its own network, volumes, a terminal, `exec`, and a security profile close
to Docker's. It is about 18,500 lines of Go (plus 26,000 lines of tests), cgo-free, and every feature is covered
by integration tests that run real containers.

```console
$ sudo gocker run -d -p 8080:80 --name web -m 128m nginx:alpine
Unable to find image 'nginx:alpine' locally
alpine: Pulling from library/nginx
...
Status: Downloaded newer image for nginx:alpine
3f9a1c2b7e10...
$ curl -s localhost:8080 | grep title
<title>Welcome to nginx!</title>
$ sudo gocker exec -it web sh
/ # ps
PID   USER     TIME  COMMAND
    1 root      0:00 nginx: master process nginx -g daemon off;
   ...
$ sudo gocker stop web && sudo gocker rm web
```

## What it does

| Area | Features |
|---|---|
| Isolation | PID, mount, UTS, IPC, network and cgroup namespaces; `pivot_root`; `/proc`, `/dev`, read-only `/sys` and cgroupfs |
| Images | OCI/Docker registry client (anonymous tokens, multi-platform indexes, digests verified while streaming, retries), content-addressed layer store, OverlayFS root per container, whiteouts, `pull`, `images` |
| Resources | cgroups v2: `-m`, `--cpus`, `--pids-limit`, `stats`, OOM-kill detection |
| Lifecycle | foreground or detached (`-d`) under a per-container shim, `ps`, `logs [-f]`, `stop` (image StopSignal, then SIGKILL), `rm [-f]`, `inspect`, `--rm`, `--init` (tini-like PID 1), recovery of containers whose shim died |
| Networking | `gocker0` bridge with IPAM and veth pairs (netlink), NAT and `-p` port publishing with nftables (no `iptables` binary), `/etc/hosts`, `/etc/resolv.conf`, `--network bridge\|none\|host` |
| Interaction | `exec [-it]`, `-it` pseudo-terminals with resize, `-e`, `-w`, `-u`, `--entrypoint` |
| Storage | `-v /host:/ctr[:ro]` bind mounts and named volumes (`gocker volume create\|ls\|inspect\|rm`) |
| Security | Docker's 14 default capabilities, `--cap-add/--cap-drop`, `no_new_privs`, a seccomp BPF filter written in Go, masked `/proc` paths, users from the image's `/etc/passwd`, init and exec helper run from a sealed memfd (CVE-2019-5736), no inherited descriptors (CVE-2024-21626) |
| Build | `gocker build` from a Dockerfile subset (FROM, RUN, COPY/ADD, ENV, ARG, WORKDIR, USER, CMD, ENTRYPOINT, STOPSIGNAL): each RUN runs in a real container whose OverlayFS changes become a layer |
| API | `gocker daemon`: REST API on a Unix socket (containers, logs, stats, images), running the same code as the CLI |

## How it works

A container is not a virtual machine: it is an ordinary Linux process to which the
kernel shows a restricted view of the system. Gocker chains the right system calls
in the right order.

```mermaid
flowchart LR
    CLI["gocker run -d"] -->|"spawns, waits for its report"| SHIM["gocker shim &lt;id&gt;<br/>(one per container)"]
    SHIM -->|"cgroup, OverlayFS"| HOST[(host)]
    SHIM -->|"clone3: new namespaces,<br/>born in its cgroup"| INIT["gocker init &lt;id&gt;<br/>(sealed memfd copy)"]
    SHIM -->|"veth, IP, nftables,<br/>/etc files"| INIT
    SHIM -->|"go signal (fd 3)"| INIT
    INIT -->|"pivot_root, mounts, user,<br/>capabilities, seccomp, execve"| APP["container program<br/>PID 1"]
    SHIM -->|"container.log, wait(),<br/>exit code, cleanup"| APP
```

1. The CLI resolves the image (pulling it if needed), writes `config.json` and
   `state.json`, and starts a detached shim.
2. The shim creates the cgroup and the OverlayFS root, then starts `gocker init` in
   new namespaces directly inside the cgroup. Init blocks on a pipe.
3. While init waits, the shim connects the network (veth into the container's
   network namespace, IP, routes, port rules) and writes the `/etc` files.
4. The shim sends the go signal: init pivots into the root, mounts `/proc`, `/dev`,
   `/sys`, volumes and masks, switches user, drops capabilities, loads seccomp and
   `execve`s the program, which becomes PID 1. A close-on-exec error pipe tells the
   shim whether the `execve` succeeded.
5. The shim copies the output to `container.log`, waits for the exit, records the
   exit code and OOM kill, and releases every host resource.

The details, in French: [docs/design.md](docs/design.md). The build-up in seven
phases: [docs/roadmap.md](docs/roadmap.md).

Design choices worth noting:

- **No daemon**, like Podman: every command is a short process; a small shim per
  container supervises it.
- **Re-exec instead of fork**: the child re-executes gocker (`init`) so that its
  setup code runs in a fresh, already-isolated process.
- **`exec` without cgo**: runc enters namespaces from a C constructor because
  `setns(CLONE_NEWNS)` fails in multi-threaded processes. Gocker uses a goroutine
  locked to its OS thread that unshares `CLONE_FS` first, then forks a helper from
  that thread, so the whole project stays cgo-free and cross-compiles anywhere.
- **No external binaries**: links and addresses through netlink, NAT through
  nftables over netlink — nothing shells out to `ip` or `iptables`.

## Requirements

- Linux with cgroup v2 (default on Ubuntu 22.04+, Fedora, Debian 12), OverlayFS and
  nftables (`nf_tables`); kernel 5.7+ (`CLONE_INTO_CGROUP`), newer kernels add
  `cgroup.kill` (5.14), `close_range` (5.11) and `MFD_EXEC` (6.3), with fallbacks.
- Root (`sudo`). Rootless mode is not implemented.
- amd64 or arm64 (the seccomp filter has syscall tables for both).
- Go (see `go.mod`) to build.

Run it in a disposable VM or WSL2, not on a machine you care about: it creates
bridges, nftables rules and mounts.

## Install

```sh
go install github.com/hamoudiayoub/gocker/cmd/gocker@latest
sudo install -m 0755 "$(go env GOPATH)/bin/gocker" /usr/local/bin/gocker
```

or from a clone: `go build -o gocker ./cmd/gocker` (cross-compile from another OS
with `GOOS=linux GOARCH=amd64`). State lives in `/var/lib/gocker` (`GOCKER_ROOT`
moves it), cgroups in `/sys/fs/cgroup/gocker`.

## Usage

```sh
sudo gocker pull alpine:3.20
sudo gocker images
sudo gocker run --rm alpine:3.20 cat /etc/os-release
sudo gocker run -it --rm alpine:3.20 sh                    # interactive shell
sudo gocker run -d --name db -m 256m --cpus 0.5 redis:7-alpine
sudo gocker run -d -p 8080:80 -v /srv/www:/usr/share/nginx/html:ro nginx:alpine
sudo gocker run --rm -v data:/data alpine:3.20 sh -c 'echo hi > /data/x'
sudo gocker ps -a
sudo gocker logs -f db
sudo gocker exec -it db redis-cli ping
sudo gocker stats --no-stream
sudo gocker stop db && sudo gocker rm db
sudo gocker volume ls

# Build an image (Dockerfile subset) and run it
printf 'FROM alpine:3.20\nRUN apk add --no-cache curl\nCMD ["curl", "--version"]\n' > Dockerfile
sudo gocker build -t with-curl:1 .
sudo gocker run --rm with-curl:1

# REST API on a Unix socket
sudo gocker daemon &
sudo curl --unix-socket /run/gocker.sock http://gocker/v1/containers?all=1
sudo curl --unix-socket /run/gocker.sock -X POST http://gocker/v1/containers \
     -d '{"Image": "nginx:alpine", "Ports": ["8080:80"]}'
```

| Command | What it does |
|---|---|
| `run [flags] IMAGE [CMD...]` | create and start a container (`--rootfs DIR` runs a host directory instead of an image) |
| `exec [-i] [-t] [-e] [-w] [-u] CTR CMD...` | run a process in a running container |
| `ps [-a] [-q]`, `inspect CTR...` | list containers, show their config and state |
| `logs [-f] [-n N] [-t] CTR` | print the container's output |
| `stop [-t SEC] CTR...`, `rm [-f] CTR...` | stop gracefully then kill; remove |
| `stats [--no-stream] [CTR...]` | CPU, memory and PIDs from cgroups |
| `pull IMAGE`, `images [-q]` | download an image; list stored images |
| `volume create\|ls\|inspect\|rm` | manage named volumes |
| `build -t NAME:TAG [-f FILE] [--build-arg K=V] CONTEXT` | build an image from a Dockerfile |
| `daemon [--socket PATH]` | serve the REST API (see below) |
| `version` | print the version |

REST API (`gocker daemon`, socket `/run/gocker.sock`, mode 0660 root): `GET
/v1/version`, `GET /v1/containers[?all=1]`, `POST /v1/containers` (JSON body:
`Image` or `Rootfs`, `Cmd`, `Name`, `Env`, `Ports`, `Volumes`, `Memory`, `Cpus`,
`PidsLimit`, `Network`, `User`, `WorkingDir`, `Entrypoint`, `Init`, `AutoRemove`,
`CapAdd`, `CapDrop`, `SecurityOpt`), `GET /v1/containers/{id}`,
`GET /v1/containers/{id}/logs[?tail=N&follow=1&timestamps=1]`,
`GET /v1/containers/{id}/stats`, `POST /v1/containers/{id}/stop[?t=N]`,
`DELETE /v1/containers/{id}[?force=1]`, `GET /v1/images`, `POST /v1/images/pull`
(`{"Image": "..."}`). Errors are `{"message": "..."}` with 400, 404, 409, 422 or 500.

Main `run` flags: `-d`, `-i`, `-t`, `--rm`, `--name`, `--hostname`, `-e K=V`,
`-w DIR`, `-u USER[:GROUP]`, `--entrypoint`, `-m 256m`, `--cpus 0.5`,
`--pids-limit N`, `--init`, `--network bridge|none|host`, `-p HOST:CTR[/udp]`,
`-v SRC:DST[:ro]`, `--cap-add`, `--cap-drop`,
`--security-opt seccomp=unconfined|no-new-privileges=false`.

Exit codes follow Docker: the container's own code, 125 for errors of gocker
itself, 126 when the command cannot be executed, 127 when it is not found.

## Benchmarks

Measured by [`cmd/gocker-bench`](cmd/gocker-bench/main.go) (`scripts/bench.sh`) on
WSL2 (kernel 6.6, i5-13420H, 3.7 GiB); full report in
[docs/benchmarks.md](docs/benchmarks.md):

| Measurement | p50 | p99 |
|---|---:|---:|
| Cold start, `run --rm --network none alpine true` | 175 ms | 329 ms |
| Cold start, `run --rm alpine true` (bridge network) | 381 ms | 453 ms |
| Detached start, `run -d` | 121 ms | 184 ms |
| `exec <container> true` | 104 ms | 208 ms |

A shim uses about 8 MiB (VmRSS); 50 detached containers started in 6.4 s and used
150 MiB of memory in all (3 MiB each).

## Testing

```sh
go test ./...                                   # unit tests (some need root)
scripts/test-linux.sh                           # same, from Windows through WSL
sudo go test -tags integration ./test/integration/...       # real containers, as root
sudo GOCKER_IT_HUB=1 go test -tags integration ./test/integration/...   # + Docker Hub
```

- **471 unit tests** across 22 packages: parsers, state machines, the seccomp filter
  run on a BPF interpreter, protocols through fakes, and real namespaces or ptys
  where it is safe.
- **143 integration tests** run real containers as root and check isolation,
  limits (OOM kill, fork bomb, CPU quota), lifecycle, images (from an in-process
  test registry), whiteouts, networking and ports, exec, terminals, volumes and the
  security profile — and that nothing leaks: no mount, cgroup, veth, IP, nftables
  rule, process or zombie is left behind.
- **Chaos tests** kill the shim or the CLI with SIGKILL at random moments of a
  container's setup or life, then check that `rm -f` releases everything.
- **Docker Hub matrix** (`GOCKER_IT_HUB=1`): alpine, busybox, debian, python, redis,
  postgres and nginx, plus nginx serving a published port and internet access
  through NAT.
- **CI**: GitHub Actions builds for linux/amd64, linux/arm64 and windows, vets, and
  runs the unit and integration tests as root on every push.

## Limitations

- Root only (no rootless mode), Linux only, IPv4 only, one host (no orchestration).
- A host firewall with a DROP forward policy (e.g. Docker's iptables rules) blocks
  container traffic: an accept in another nftables table cannot override it.
- The seccomp filter refuses foreign-architecture system calls, so 32-bit binaries
  do not run; it is not relaxed when `CAP_SYS_ADMIN` is added (use
  `--security-opt seccomp=unconfined` too).
- Docker Hub limits anonymous pulls; there is no `login` and no `push`.
- `gocker build`: one stage, no build cache, no `ADD` from a URL or archive
  extraction, no `COPY --chown`/`--from`, no `HEALTHCHECK`/`SHELL`/`ONBUILD`.
- Rootless mode (user namespaces, delegated cgroups, slirp4netns/pasta) is not
  implemented.

## Project layout

```
cmd/gocker/           entry point: `init`, `shim`, `exec-init` or the CLI
cmd/gocker-bench/     benchmarks
internal/
  cli/                cobra commands, no system logic
  container/          config.json / state.json store (flock, atomic writes)
  shim/               per-container supervisor: start, logs, wait, stop, cleanup
  runtime/            clone3 + re-exec of init, sync and error pipes
  initproc/           code running inside the container before execve, --init
  rootfs/             pivot_root, /proc, /dev, /sys, volumes, masks, /etc files
  nsenter/            exec: joining a running container in pure Go
  cgroups/            cgroup v2 limits, stats, kill
  image/              registry client and image store
  storage/            layer store and OverlayFS
  network/            bridge, veth, IPAM, /etc files (netlink)
  firewall/           NAT and published ports (nftables)
  security/           capabilities, no_new_privs, seccomp
  user/               /etc/passwd and /etc/group resolution
  build/              Dockerfile parser and builder
  tty/, logs/, volume/, lock/, paths/, types/, testutil/
test/integration/     integration, chaos and leak tests; in-process registry; probe
docs/                 design (French), roadmap, benchmarks
```
