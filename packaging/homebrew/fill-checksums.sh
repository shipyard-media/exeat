#!/bin/sh
# Replace placeholder sha256 values in the exeat Homebrew formula and cask.
#
# The placeholders are 64 zeros. They are not the v0.1.0 digests. Run this
# only after the GitHub release exists and SHA256SUMS matches the attached
# files:
#
# The formula and cask live only in github.com/shipyard-media/homebrew-tap
# (Formula/exeat.rb and Casks/exeat.rb). This script does not keep a second copy.
#
#   sh packaging/homebrew/fill-checksums.sh /path/to/homebrew-tap
#   sh packaging/homebrew/fill-checksums.sh /path/to/homebrew-tap /path/to/SHA256SUMS
#
# With no checksum file the script downloads
# https://github.com/shipyard-media/exeat/releases/download/v<version>/SHA256SUMS
# The version is the cask's `version "..."` line. The formula has no version
# line; Homebrew reads it from the URL. If the formula still has one, it must
# match the cask. When ../../Cargo.toml exists (this exeat repo), it must
# carry the same version.
#
# Each ruby file marks a digest with a comment on its own line:
#   # asset: <filename>
# The next sha256 "..." line is rewritten from the matching SHA256SUMS row.
# All five digests are checked before either file is changed. The new files
# are written to a temp directory and moved into place only after every
# replacement matches. A missing digest leaves the formula and the cask as
# they were.
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)

if [ -z "${1:-}" ] || [ ! -d "$1" ]; then
  echo "exeat: usage: sh packaging/homebrew/fill-checksums.sh <homebrew-tap-checkout> [SHA256SUMS]" >&2
  exit 1
fi
TAP=$(CDPATH= cd -- "$1" && pwd)
FORMULA="$TAP/Formula/exeat.rb"
CASK="$TAP/Casks/exeat.rb"
SUMS_FILE=${2:-}

if [ ! -f "$FORMULA" ] || [ ! -f "$CASK" ]; then
  echo "exeat: missing $FORMULA or $CASK" >&2
  exit 1
fi

cask_version=$(sed -n 's/^  version "\([^"]*\)"/\1/p' "$CASK" | head -n 1)
formula_version=$(sed -n 's/^  version "\([^"]*\)"/\1/p' "$FORMULA" | head -n 1)
if [ -z "$cask_version" ]; then
  echo "exeat: $CASK has no version line" >&2
  exit 1
fi
if [ -n "$formula_version" ] && [ "$formula_version" != "$cask_version" ]; then
  echo "exeat: formula version '$formula_version' and cask version '$cask_version' disagree" >&2
  exit 1
fi
version=$cask_version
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
  if [ -n "${pairs:-}" ]; then
    rm -f "$pairs"
  fi
  if [ -n "${work:-}" ]; then
    rm -rf "$work"
  fi
}
tmp_sums=""
pairs=""
work=""
trap cleanup EXIT INT TERM
if [ -n "$SUMS_FILE" ]; then
  sums=$SUMS_FILE
  if [ ! -f "$sums" ]; then
    echo "exeat: no such file: $sums" >&2
    exit 1
  fi
else
  tmp_sums=$(mktemp)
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
        # sub() returns how many times it replaced. A sha256 line that is
        # not a 64-hex digest must not count as done.
        if (sub(/"[0-9a-fA-F]{64}"/, "\"" hash "\"")) replaced = 1
        pending = 0
      }
      print
      name = $0
      sub(/^[[:space:]]*# asset: /, "", name)
      if (name != $0 && name == file) pending = 1
    }
    END { exit replaced ? 0 : 2 }
  ' "$rubyfile" > "$tmp"; then
    rm -f "$tmp"
    echo "exeat: $rubyfile has no '# asset: $file' line followed by a 64-hex sha256" >&2
    exit 1
  fi
  mv "$tmp" "$rubyfile"
}

# Resolve every digest before either Ruby file is copied for rewrite.
pairs=$(mktemp)
for file in $assets; do
  hash=$(digest_for "$file")
  printf '%s %s\n' "$hash" "$file" >> "$pairs"
  echo "exeat: found $file"
done

work=$(mktemp -d)
formula_tmp="$work/exeat.rb"
cask_tmp="$work/exeat-cask.rb"
cp "$FORMULA" "$formula_tmp"
cp "$CASK" "$cask_tmp"

while read -r hash file; do
  case "$file" in
    *.dmg) rewrite "$cask_tmp" "$file" "$hash" ;;
    *) rewrite "$formula_tmp" "$file" "$hash" ;;
  esac
done < "$pairs"
rm -f "$pairs"

if grep -Eq '"0{64}"' "$formula_tmp" "$cask_tmp"; then
  echo "exeat: a 64-zero placeholder is still in the rewritten formula or cask" >&2
  exit 1
fi

# Both temps are complete. Move them only now, so a missing digest above
# never rewrites one file and leaves the other.
mv "$formula_tmp" "$FORMULA"
mv "$cask_tmp" "$CASK"
# mktemp is mode 0600. The formula and cask are ordinary source files.
chmod 644 "$FORMULA" "$CASK"

echo "exeat: wrote digests for v${version}"
