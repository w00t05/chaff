#!/bin/sh
# CHAFF installer — fetch the latest release binary, verify its checksum, and
# drop it on PATH. No build toolchain needed.
#
#   curl -fsSL https://raw.githubusercontent.com/w00t05/chaff/main/install.sh | sh
#
# Honours:
#   CHAFF_VERSION=vX.Y.Z   install a specific release (default: latest)
#   CHAFF_BINDIR=/path      install dir (default: /usr/local/bin)
#
# This only places the `chaff` binary. It installs nothing on your host and
# starts nothing — run `chaff install <webroot>` next (see the README).
set -eu

REPO="w00t05/chaff"
BINDIR="${CHAFF_BINDIR:-/usr/local/bin}"
API="https://api.github.com/repos/${REPO}"

say() { printf '%s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "need '$1' on PATH"; }

need uname
if command -v curl >/dev/null 2>&1; then
  get() { curl -fsSL "$1"; }
  getfile() { curl -fsSL -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  get() { wget -qO- "$1"; }
  getfile() { wget -qO "$2" "$1"; }
else
  die "need 'curl' or 'wget'"
fi

os=$(uname -s | tr '[:upper:]' '[:lower:]')
[ "$os" = linux ] || die "this installer supports Linux; on Windows use the release .exe + the PowerShell service script (see README)"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

ver="${CHAFF_VERSION:-}"
if [ -z "$ver" ]; then
  say "resolving latest release..."
  ver=$(get "${API}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)
  [ -n "$ver" ] || die "could not resolve the latest release tag"
fi
say "installing CHAFF ${ver} (linux/${arch})"

asset="chaff_${ver}_linux_${arch}"
base="https://github.com/${REPO}/releases/download/${ver}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

getfile "${base}/${asset}" "${tmp}/${asset}" || die "download failed: ${base}/${asset}"

# Verify the checksum against the release's SHA256SUMS when we can.
if getfile "${base}/SHA256SUMS" "${tmp}/SHA256SUMS" 2>/dev/null && command -v sha256sum >/dev/null 2>&1; then
  want=$(grep " ${asset}\$" "${tmp}/SHA256SUMS" | awk '{print $1}')
  got=$(sha256sum "${tmp}/${asset}" | awk '{print $1}')
  [ -n "$want" ] || die "no checksum for ${asset} in SHA256SUMS"
  [ "$want" = "$got" ] || die "checksum mismatch for ${asset} (expected ${want}, got ${got})"
  say "checksum ok"
else
  say "warning: could not verify checksum (sha256sum or SHA256SUMS unavailable)"
fi

chmod +x "${tmp}/${asset}"
dest="${BINDIR}/chaff"
if [ -w "$BINDIR" ] 2>/dev/null; then
  mv "${tmp}/${asset}" "$dest"
else
  say "installing to ${dest} (needs sudo)"
  sudo install -m 0755 "${tmp}/${asset}" "$dest"
fi

say ""
say "installed ${ver} to ${dest}"
say "next:  chaff install /path/to/webroot --target http://127.0.0.1:3000"
say "       chaff status <policy>     # is it working?"
say "       chaff help                # all commands"
