#!/bin/sh
# Exercise scripts/crate-published.sh against a local index stub, then once
# against crates.io. The stub returns 403 unless the User-Agent is the one
# the script sends.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
lookup=$ROOT/scripts/crate-published.sh
port=${EXEAT_STUB_PORT:-8765}
stub=$ROOT/scripts/crate-published-stub.py

python3 "$stub" "$port" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT INT TERM
i=0
while [ "$i" -lt 50 ]; do
  if curl -sS -o /dev/null -A 'exeat-release (github.com/shipyard-media/exeat)' \
    "http://127.0.0.1:${port}/api/v1/crates/exeat-core/0.1.0" 2>/dev/null; then
    break
  fi
  i=$((i + 1))
  sleep 0.05
done

base="http://127.0.0.1:${port}"

sh "$lookup" exeat-core 0.1.0 "$base"
echo "e2e: 200 exits 0"

set +e
sh "$lookup" missing 9.9.9 "$base"
rc=$?
set -e
if [ "$rc" -ne 2 ]; then
  echo "e2e: 404 should exit 2, got ${rc}" >&2
  exit 1
fi
echo "e2e: 404 exits 2"

set +e
sh "$lookup" boom 1.0.0 "$base"
rc=$?
set -e
if [ "$rc" -ne 1 ]; then
  echo "e2e: 5xx should exit 1, got ${rc}" >&2
  exit 1
fi
echo "e2e: 5xx exits 1"

# A request that does not send the descriptive User-Agent is refused.
code=$(curl -sS -o /dev/null -w '%{http_code}' \
  "${base}/api/v1/crates/exeat-core/0.1.0")
if [ "$code" != "403" ]; then
  echo "e2e: missing User-Agent should be HTTP 403, got ${code}" >&2
  exit 1
fi
echo "e2e: no User-Agent is 403"

# The real index accepts this User-Agent: 200 if the version exists, 404 if not.
set +e
sh "$lookup" exeat-core 0.1.0
rc=$?
set -e
if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
  echo "e2e: crates.io should return 200 or 404, lookup exited ${rc}" >&2
  exit 1
fi
if [ "$rc" -eq 0 ]; then
  echo "e2e: crates.io returned 200 for exeat-core 0.1.0"
else
  echo "e2e: crates.io returned 404 for exeat-core 0.1.0"
fi
echo "e2e: ok"
