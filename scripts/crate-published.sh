#!/bin/sh
# Ask whether name/version is already on a crates.io-compatible index.
# Exit 0 when the index returns 200.
# Exit 2 when it returns 404.
# Exit 1 for any other status, including 403 and 5xx.
#
# crates.io answers curl's default User-Agent with 403, so every request
# sends a descriptive one.
#
#   sh scripts/crate-published.sh <name> <version> [base_url]
set -eu

name=${1:?crate name}
version=${2:?version}
base=${3:-https://crates.io}
base=${base%/}
ua='exeat-release (github.com/shipyard-media/exeat)'

code=$(curl -sS -A "$ua" -o /dev/null -w '%{http_code}' \
  "${base}/api/v1/crates/${name}/${version}") || exit 1

case "$code" in
  200) exit 0 ;;
  404) exit 2 ;;
  *)
    echo "exeat: crates.io lookup for ${name} ${version} returned HTTP ${code}" >&2
    exit 1
    ;;
esac
