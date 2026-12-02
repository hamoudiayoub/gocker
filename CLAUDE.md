# Gocker

A container runtime in Go from scratch (namespaces, cgroups v2, OverlayFS, bridge
networking, OCI registry client) — no Docker, runc or containerd.

- Architecture and kernel details: [docs/design.md](docs/design.md) (French).
- Phases, scope and demo of each phase: [docs/roadmap.md](docs/roadmap.md).

## Build and test

Development happens on Windows; Gocker only runs on Linux.

- Compile check: `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./... && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...`
- Unit tests: `scripts/test-linux.sh [pkg...] [-- -test.v]` cross-compiles test binaries and runs them in WSL (Ubuntu, runs as root).
- Integration tests live in `test/integration` behind the `integration` build tag. They need root and
  touch mounts, cgroups and namespaces: run them only in a disposable VM or CI, never on a dev machine
  without the user's go-ahead. Without Go on the test machine, cross-compile `gocker`, the probe
  (`./test/integration/probe`) and the test binary (`go test -c -tags integration`) and point
  `GOCKER_IT_BIN` / `GOCKER_IT_PROBE` at the first two.
- `gofmt` every file. Go version: see `go.mod`.

## Conventions

- `internal/types` and `internal/paths` depend only on the standard library; everything else may import them.
- Packages expose small APIs documented in their package comment; `cli` holds no system logic.
- Linux-only code goes in `*_linux.go` (or `//go:build linux`). Keep the module compiling for `GOOS=linux`.
- Wrap errors with context: `fmt.Errorf("pivot_root %s: %w", dir, err)`.
- Tests that write state set `GOCKER_ROOT` to `t.TempDir()`; never touch `/var/lib/gocker` from unit tests.
- Comments and identifiers in English.
