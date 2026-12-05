#!/usr/bin/env bash
# Run Gocker's unit tests on Linux from a Windows dev machine (Git Bash).
#
# Cross-compiles one test binary per package (linux/amd64, CGO_ENABLED=0) and
# runs it inside WSL, in the package directory. Integration tests (build tag
# "integration") are NOT run here: they need root in a disposable VM or CI.
#
# Usage:
#   scripts/test-linux.sh                                   # every package with tests
#   scripts/test-linux.sh ./internal/container              # one package
#   scripts/test-linux.sh ./internal/container -- -test.v -test.run TestResolve
#
# GOCKER_WSL_DISTRO selects the WSL distribution (default: Ubuntu).
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
cd "$(dirname "$0")/.."
distro="${GOCKER_WSL_DISTRO:-Ubuntu}"

pkgs=()
extra=()
while [ $# -gt 0 ]; do
	if [ "$1" = "--" ]; then
		shift
		extra=("$@")
		break
	fi
	pkgs+=("$1")
	shift
done
[ ${#pkgs[@]} -eq 0 ] && pkgs=("./...")

win_root="$(pwd -W 2>/dev/null || pwd)" # e.g. D:/Downloads/Gocker
drive="$(printf '%s' "${win_root:0:1}" | tr 'A-Z' 'a-z')"
wsl_root="/mnt/${drive}${win_root:2}"

export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
mod="$(go list -m)"
mapfile -t imps < <(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' "${pkgs[@]}" | sed '/^$/d')
if [ ${#imps[@]} -eq 0 ]; then
	echo "no packages with tests"
	exit 0
fi

mkdir -p .bin/test
fail=0
for imp in "${imps[@]}"; do
	rel="${imp#"$mod"/}"
	bin=".bin/test/$(printf '%s' "$rel" | tr '/' '_').test"
	echo "=== $imp"
	if ! go test -c -o "$bin" "./$rel"; then
		fail=1
		continue
	fi
	if ! wsl -d "$distro" --cd "$wsl_root/$rel" --exec "$wsl_root/$bin" -test.count=1 "${extra[@]}"; then
		fail=1
	fi
done
exit $fail
