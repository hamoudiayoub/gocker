#!/usr/bin/env bash
# Build gocker and cmd/gocker-bench for linux/amd64 and run the benchmarks,
# writing docs/benchmarks.md. On Linux it runs them directly (as root, via
# sudo if needed); from Windows (Git Bash) it runs them inside WSL.
#
# Usage: scripts/bench.sh [gocker-bench flags...]
#   scripts/bench.sh -n 50 -density 50 -pull python:3.12-slim
#
# GOCKER_WSL_DISTRO selects the WSL distribution (default: Ubuntu).
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
cd "$(dirname "$0")/.."

version="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
mkdir -p .bin/bench
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
	-ldflags "-X github.com/hamoudiayoub/gocker/internal/cli.Version=$version" \
	-o .bin/bench/gocker ./cmd/gocker
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o .bin/bench/gocker-bench ./cmd/gocker-bench

if [ "$(uname -s)" = "Linux" ]; then
	sudo=""
	[ "$(id -u)" -eq 0 ] || sudo="sudo"
	$sudo .bin/bench/gocker-bench -gocker "$PWD/.bin/bench/gocker" -out docs/benchmarks.md "$@"
else
	win_root="$(pwd -W 2>/dev/null || pwd)"
	drive="$(printf '%s' "${win_root:0:1}" | tr 'A-Z' 'a-z')"
	wsl_root="/mnt/${drive}${win_root:2}"
	wsl -d "${GOCKER_WSL_DISTRO:-Ubuntu}" --cd "$wsl_root" --exec \
		"$wsl_root/.bin/bench/gocker-bench" -gocker "$wsl_root/.bin/bench/gocker" -out docs/benchmarks.md "$@"
fi
