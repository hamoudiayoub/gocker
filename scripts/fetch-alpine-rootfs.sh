#!/usr/bin/env bash
# Download the official Alpine mini root filesystem, verify its SHA-256 and
# extract it into a directory usable with `gocker run --rootfs`.
#
# Usage:
#   scripts/fetch-alpine-rootfs.sh [target-dir]        # default: /tmp/alpine
#
# Environment:
#   ALPINE_VERSION  exact release (e.g. 3.21.3) instead of the latest stable
#   ALPINE_MIRROR   mirror base URL (default: https://dl-cdn.alpinelinux.org/alpine)
#
# Run it as root to keep the archive's ownership (tar --numeric-owner). The
# target directory must be missing or empty.
set -euo pipefail

dest="${1:-/tmp/alpine}"
mirror="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"

die() {
	echo "fetch-alpine-rootfs: $*" >&2
	exit 1
}

case "$(uname -m)" in
x86_64 | amd64) arch=x86_64 ;;
aarch64 | arm64) arch=aarch64 ;;
*) die "unsupported architecture $(uname -m) (want x86_64 or aarch64)" ;;
esac

if command -v curl >/dev/null 2>&1; then
	fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
	fetch() { wget -q --https-only -O "$2" "$1"; }
else
	die "need curl or wget"
fi
command -v sha256sum >/dev/null 2>&1 || die "need sha256sum"
command -v tar >/dev/null 2>&1 || die "need tar"

if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
	die "$dest exists and is not empty"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if [ -n "${ALPINE_VERSION:-}" ]; then
	branch="v${ALPINE_VERSION%.*}"
	file="alpine-minirootfs-${ALPINE_VERSION}-${arch}.tar.gz"
else
	branch="latest-stable"
	# latest-releases.yaml lists one entry per flavor; keep the minirootfs one.
	fetch "$mirror/$branch/releases/$arch/latest-releases.yaml" "$tmp/latest-releases.yaml"
	file="$(awk '
		/^-/ { if (flavor == "alpine-minirootfs" && f != "") { print f; found = 1; exit } flavor = ""; f = "" }
		$1 == "flavor:" { flavor = $2; gsub(/["\047]/, "", flavor) }
		$1 == "file:" { f = $2; gsub(/["\047]/, "", f) }
		END { if (!found && flavor == "alpine-minirootfs" && f != "") print f }
	' "$tmp/latest-releases.yaml")"
	[ -n "$file" ] || die "no alpine-minirootfs entry in latest-releases.yaml"
fi
[[ "$file" =~ ^alpine-minirootfs-[0-9A-Za-z._]+-${arch}\.tar\.gz$ ]] || die "unexpected file name: $file"

url="$mirror/$branch/releases/$arch/$file"
echo "Downloading $url"
fetch "$url" "$tmp/$file"
fetch "$url.sha256" "$tmp/$file.sha256"

# The published .sha256 file is "<hash>  <file name>".
want="$(awk '{ print $1; exit }' "$tmp/$file.sha256")"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "malformed checksum file $file.sha256"
got="$(sha256sum "$tmp/$file" | awk '{ print $1 }')"
[ "$got" = "$want" ] || die "SHA-256 mismatch for $file: got $got, want $want"
echo "SHA-256 OK ($want)"

mkdir -p "$dest"
tar -xzf "$tmp/$file" -C "$dest" --numeric-owner
echo "Alpine root filesystem extracted to $dest"
echo "Try: sudo gocker run --rootfs $dest /bin/sh -c 'echo \$\$; hostname; ls /'"
