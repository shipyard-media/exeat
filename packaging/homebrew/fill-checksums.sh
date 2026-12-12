#!/bin/sh
# Replace placeholder sha256 values in the exeat Homebrew formula and cask.
#
# The placeholders are 64 zeros. They are not the v0.1.0 digests. Run this
# only after the GitHub release exists and SHA256SUMS matches the attached
# files:
#
#   sh packaging/homebrew/fill-checksums.sh
#   sh packaging/homebrew/fill-checksums.sh /path/to/SHA256SUMS
#
# With no argument the script downloads
# https://github.com/shipyard-media/exeat/releases/download/v<version>/SHA256SUMS
# The version is the formula's `version "..."` line. When ../../Cargo.toml
# exists (the exeat repo), it must carry the same version.
#
# Each ruby file marks a digest with a comment on its own line:
#   # asset: <filename>
# The next sha256 "..." line is rewritten from the matching SHA256SUMS row.
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
FORMULA="$HERE/Formula/exeat.rb"
CASK="$HERE/Casks/exeat.rb"

if [ ! -f "$FORMULA" ] || [ ! -f "$CASK" ]; then
  echo "exeat: missing $FORMULA or $CASK" >&2
  exit 1
fi

version=$(sed -n 's/^  version "\([^"]*\)"/\1/p' "$FORMULA" | head -n 1)
cask_version=$(sed -n 's/^  version "\([^"]*\)"/\1/p' "$CASK" | head -n 1)
if [ -z "$version" ] || [ "$version" != "$cask_version" ]; then
  echo "exeat: formula version '$version' and cask version '$cask_version' disagree" >&2
  exit 1
fi
if [ -f "$ROOT/Cargo.toml" ]; then
  cargo_version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)
  if [ "$cargo_version" != "$version" ]; then
    echo "exeat: Cargo.toml version '$cargo_version' and formula version '$version' disagree" >&2
    exit 1
  fi
fi

cleanup() {
  if [ -n "${tmp_sums:-}" ]; then
    rm -f "$tmp_sums"
  fi
}
tmp_sums=""
if [ -n "${1:-}" ]; then
  sums=$1
  if [ ! -f "$sums" ]; then
    echo "exeat: no such file: $sums" >&2
    exit 1
  fi
else
  tmp_sums=$(mktemp)
  trap cleanup EXIT INT TERM
  sums=$tmp_sums
  url="https://github.com/shipyard-media/exeat/releases/download/v${version}/SHA256SUMS"
  echo "exeat: downloading $url"
  curl -fsSL "$url" -o "$sums"
fi

assets="
exeat-v${version}-aarch64-apple-darwin.tar.gz
exeat-v${version}-x86_64-apple-darwin.tar.gz
exeat-v${version}-x86_64-unknown-linux-gnu.tar.gz
exeat-v${version}-aarch64-unknown-linux-gnu.tar.gz
Exeat-${version}.dmg
"

digest_for() {
  file=$1
  hash=$(awk -v file="$file" '$2 == file { print $1; exit }' "$sums")
  if ! printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "exeat: SHA256SUMS has no 64-hex digest for $file" >&2
    exit 1
  fi
  # A row of zeros is the placeholder, not a release digest.
  if printf '%s\n' "$hash" | grep -Eq '^0{64}$'; then
    echo "exeat: digest for $file is still 64 zeros" >&2
    exit 1
  fi
  printf '%s\n' "$hash"
}

rewrite() {
  rubyfile=$1
  file=$2
  hash=$3
  tmp=$(mktemp)
  if ! awk -v file="$file" -v hash="$hash" '
    BEGIN { pending = 0; replaced = 0 }
    {
      if (pending && $0 ~ /^[[:space:]]*sha256[[:space:]]+"/) {
        sub(/"[0-9a-fA-F]{64}"/, "\"" hash "\"")
        pending = 0
        replaced = 1
      }
      print
      name = $0
      sub(/^[[:space:]]*# asset: /, "", name)
      if (name != $0 && name == file) pending = 1
    }
    END { exit replaced ? 0 : 2 }
  ' "$rubyfile" > "$tmp"; then
    rm -f "$tmp"
    echo "exeat: $rubyfile has no '# asset: $file' line followed by sha256" >&2
    exit 1
  fi
  mv "$tmp" "$rubyfile"
}

for file in $assets; do
  hash=$(digest_for "$file")
  case "$file" in
    *.dmg) rewrite "$CASK" "$file" "$hash" ;;
    *) rewrite "$FORMULA" "$file" "$hash" ;;
  esac
  echo "exeat: $file"
done

if grep -Eq '"0{64}"' "$FORMULA" "$CASK"; then
  echo "exeat: a 64-zero placeholder is still in the formula or cask" >&2
  exit 1
fi

echo "exeat: wrote digests for v${version}"
