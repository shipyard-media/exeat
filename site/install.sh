#!/bin/sh
# Install the exeat binary. Verifies the release checksum before copying it.
# EXEAT_REPO is owner/name on GitHub. EXEAT_VERSION defaults to the V1 tag.
set -eu

VERSION="${EXEAT_VERSION:-0.1.0}"
REPO="${EXEAT_REPO:-shipyard-media/exeat}"
BASE="https://github.com/${REPO}/releases/download/v${VERSION}"

os=$(uname -s)
arch=$(uname -m)
case "$os:$arch" in
  Darwin:arm64) target=aarch64-apple-darwin ;;
  Darwin:x86_64) target=x86_64-apple-darwin ;;
  Linux:x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux:aarch64|Linux:arm64) target=aarch64-unknown-linux-gnu ;;
  *)
    echo "exeat: no binary for ${os} ${arch}" >&2
    exit 1
    ;;
esac

name="exeat-v${VERSION}-${target}"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT INT TERM

echo "exeat: downloading ${name}"
curl -fsSL "$BASE/${name}.tar.gz" -o "$tmpdir/${name}.tar.gz"
curl -fsSL "$BASE/SHA256SUMS" -o "$tmpdir/SHA256SUMS"

expected=$(awk -v file="${name}.tar.gz" '$2 == file { print $1; exit }' "$tmpdir/SHA256SUMS")
if [ -z "$expected" ]; then
  echo "exeat: SHA256SUMS has no line for ${name}.tar.gz" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmpdir/${name}.tar.gz" | awk '{ print $1 }')
else
  actual=$(shasum -a 256 "$tmpdir/${name}.tar.gz" | awk '{ print $1 }')
fi
if [ "$actual" != "$expected" ]; then
  echo "exeat: checksum mismatch for ${name}.tar.gz" >&2
  echo "exeat: expected ${expected}" >&2
  echo "exeat: got      ${actual}" >&2
  exit 1
fi

tar -xzf "$tmpdir/${name}.tar.gz" -C "$tmpdir"
binary="$tmpdir/${name}/exeat"
if [ ! -f "$binary" ]; then
  echo "exeat: archive did not contain ${name}/exeat" >&2
  exit 1
fi
chmod 755 "$binary"

if [ -n "${EXEAT_INSTALL_DIR:-}" ]; then
  dest="$EXEAT_INSTALL_DIR"
elif [ -w /usr/local/bin ]; then
  dest=/usr/local/bin
else
  dest="${HOME}/.local/bin"
  mkdir -p "$dest"
fi
install_path="${dest}/exeat"
cp "$binary" "$install_path"
chmod 755 "$install_path"
echo "exeat: installed ${install_path}"
echo "exeat: next, run \`exeat init\` and \`exeat doctor\`"
