#!/bin/sh
# Scripted demo. After the image is cached, the sandbox part is about a minute.
#
# Linux dockerd uses host-bridge mode and needs passwordless sudo for iptables.
# macOS and Docker Desktop use proxy-container mode (docs/DOCKER_DESKTOP.md)
# and run the daemon as the user when `docker info` works without sudo.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
STATE=${TMPDIR:-/tmp}/exeat-demo-$$
REAL_KEY=demo-real-key-not-in-sandbox
BIN="$ROOT/target/debug/exeat"
mkdir -p "$STATE"

if docker info >/dev/null 2>&1; then
  docker_cmd() { docker "$@"; }
  as_root() { "$@"; }
else
  docker_cmd() { sudo -n docker "$@"; }
  as_root() { sudo -n "$@"; }
fi
cleanup() {
  # Always finish. A failing command here must not skip the docker rm.
  set +e
  if [ -f "$STATE/daemon.pid" ]; then
    pid=$(cat "$STATE/daemon.pid")
    # sudo keeps a parent; kill its children before the parent.
    pkill -INT -P "$pid" 2>/dev/null
    kill -INT "$pid" 2>/dev/null
    i=0
    while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 25 ]; do
      sleep 0.2
      i=$((i + 1))
    done
    kill -TERM "$pid" 2>/dev/null
    pkill -TERM -P "$pid" 2>/dev/null
    sleep 0.2
    pkill -KILL -P "$pid" 2>/dev/null
    kill -KILL "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  fi
  ids=$(docker_cmd ps -aq --filter name=exeat-fwd- 2>/dev/null)
  ids="$ids $(docker_cmd ps -aq --filter name=exeat-sbx 2>/dev/null)"
  for id in $ids; do
    [ -n "$id" ] && docker_cmd rm -f "$id" >/dev/null 2>&1
  done
  docker_cmd network ls --format '{{.Name}}' 2>/dev/null | while read -r net; do
    case "$net" in
      exeat-int-*|exeat-egr-*) docker_cmd network rm "$net" >/dev/null 2>&1 ;;
    esac
  done
}
trap cleanup EXIT INT TERM

echo "Building exeat and the demo image"
cargo build -p exeat-cli --manifest-path "$ROOT/Cargo.toml"
docker_cmd build -t exeat-demo:local -f "$ROOT/demo/Dockerfile" "$ROOT/demo"

printf 'DEMO_API_KEY=%s\n' "$REAL_KEY" > "$STATE/secrets.env"
chmod 600 "$STATE/secrets.env"

echo "Starting the daemon (proxy, audit log, approval API, mock API, local git)"
# Background the binary itself so $! is the daemon, not a shell function.
if docker info >/dev/null 2>&1; then
  "$BIN" --state "$STATE" daemon \
    --policy "$ROOT/policies/demo.yaml" \
    --secrets "$STATE/secrets.env" \
    --api 127.0.0.1:17331 \
    --backend docker \
    > "$STATE/daemon.log" 2>&1 &
else
  sudo -n "$BIN" --state "$STATE" daemon \
    --policy "$ROOT/policies/demo.yaml" \
    --secrets "$STATE/secrets.env" \
    --api 127.0.0.1:17331 \
    --backend docker \
    > "$STATE/daemon.log" 2>&1 &
fi
echo $! > "$STATE/daemon.pid"

ready=0
i=0
while [ "$i" -lt 50 ]; do
  if [ -f "$STATE/endpoint.json" ] && [ ! -r "$STATE/endpoint.json" ]; then
    sudo -n chmod a+rX "$STATE" 2>/dev/null || true
    sudo -n chmod a+r "$STATE/endpoint.json" "$STATE/audit.jsonl" "$STATE/ca.crt" 2>/dev/null || true
  fi
  if "$BIN" --state "$STATE" health >/dev/null 2>&1; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 0.2
done
if [ "$ready" -ne 1 ]; then
  echo "daemon did not become ready"
  cat "$STATE/daemon.log" || true
  exit 1
fi
python3 - "$STATE/endpoint.json" <<'PY'
import json, sys
print("network mode:", json.load(open(sys.argv[1])).get("net_mode"))
PY

START=$(date +%s)
echo "Running the sandbox"
"$BIN" --state "$STATE" run \
  --image exeat-demo:local \
  --mount "$ROOT/demo/inside.sh:/demo/inside.sh:ro" \
  -- sh /demo/inside.sh > "$STATE/sandbox.log" 2>&1 &
RUN_PID=$!

inspected=0
i=0
while [ "$i" -lt 50 ]; do
  CID=$(docker_cmd ps -q --filter name=exeat-sbx | head -n 1 || true)
  if [ -n "$CID" ]; then
    docker_cmd inspect "$CID" > "$STATE/inspect.json"
    inspected=1
    break
  fi
  i=$((i + 1))
  sleep 0.2
done

approve_one() {
  decision=$1
  i=0
  while [ "$i" -lt 80 ]; do
    line=$("$BIN" --state "$STATE" approvals | awk -F '\t' '/git push/ { print $1; exit }')
    if [ -n "$line" ]; then
      "$BIN" --state "$STATE" "$decision" "$line"
      return 0
    fi
    i=$((i + 1))
    sleep 0.25
  done
  echo "timed out waiting to $decision a git push"
  cat "$STATE/sandbox.log" || true
  echo "---- daemon ----"
  cat "$STATE/daemon.log" || true
  return 1
}

approve_one approve
approve_one deny
set +e
wait "$RUN_PID"
run_code=$?
set -e
if [ "$run_code" -ne 0 ]; then
  echo "sandbox command failed ($run_code)"
  cat "$STATE/sandbox.log" || true
  echo "---- daemon ----"
  cat "$STATE/daemon.log" || true
  exit "$run_code"
fi

echo "Checking the sandbox output and the audit log"
grep -q "EXEAT_DEMO_DIRECT_BLOCKED" "$STATE/sandbox.log"
grep -q "EXEAT_DEMO_EXAMPLE_BLOCKED" "$STATE/sandbox.log"
grep -q '"auth":"accepted"' "$STATE/sandbox.log"
grep -q "EXEAT_DEMO_PUSH1_OK" "$STATE/sandbox.log"
grep -q "EXEAT_DEMO_PUSH2_DENIED" "$STATE/sandbox.log"
grep -q "exeat-placeholder-demo" "$STATE/sandbox.log"
if grep -q "$REAL_KEY" "$STATE/sandbox.log"; then
  echo "real key leaked into the sandbox log"
  exit 1
fi
if [ "$inspected" -eq 1 ] && grep -q "$REAL_KEY" "$STATE/inspect.json"; then
  echo "real key leaked into docker inspect"
  exit 1
fi

AUDIT=$(python3 - "$STATE/endpoint.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["audit"])
PY
)
python3 - "$AUDIT" "$REAL_KEY" <<'PY'
import json, sys
path, real = sys.argv[1], sys.argv[2]
text = open(path).read()
events = [json.loads(line) for line in text.splitlines() if line.strip()]
assert real not in text, "real key leaked into the audit log"
assert any(e.get("decision") == "deny" and e.get("host") == "example.com" for e in events)
assert any(e.get("decision") == "allow" and e.get("secret_injected") is True for e in events)
assert any(e.get("decision") == "ask" and e.get("command") == "git push" for e in events)
assert any(e.get("decision") == "approve" for e in events)
assert any(e.get("decision") == "deny" and e.get("command") == "git push" for e in events)
print(f"audit ok ({len(events)} events)")
PY

END=$(date +%s)
echo "Demo passed in $((END - START)) seconds. Log: $STATE/sandbox.log"
