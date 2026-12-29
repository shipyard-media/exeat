#!/bin/sh
# The crates.io packages cannot see files outside their crate directories.
# Copies under crates/*/assets must stay byte-identical to the originals
# that the Docker build, docs, and the rest of the tree still use.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

check() {
  original=$1
  copy=$2
  if ! cmp -s "$original" "$copy"; then
    echo "exeat: packaged copy drifted: $copy" >&2
    echo "exeat: original: $original" >&2
    exit 1
  fi
}

check forwarder/Dockerfile crates/exeat-daemon/assets/forwarder/Dockerfile
check forwarder/exeat-forward.c crates/exeat-daemon/assets/forwarder/exeat-forward.c
check policies/demo.yaml crates/exeat-daemon/assets/policies/demo.yaml
check policies/claude.yaml crates/exeat-cli/assets/policies/claude.yaml
check policies/codex.yaml crates/exeat-cli/assets/policies/codex.yaml
check policies/default.yaml crates/exeat-cli/assets/policies/default.yaml
check policies/ollama.yaml crates/exeat-cli/assets/policies/ollama.yaml
check policies/grok.yaml crates/exeat-cli/assets/policies/grok.yaml
check policies/agy.yaml crates/exeat-cli/assets/policies/agy.yaml

check images/Dockerfile.claude crates/exeat-daemon/assets/agent-images/images/Dockerfile.claude
check images/rust.sh crates/exeat-daemon/assets/agent-images/images/rust.sh
check images/Dockerfile.codex crates/exeat-daemon/assets/agent-images/images/Dockerfile.codex
check images/Dockerfile.grok crates/exeat-daemon/assets/agent-images/images/Dockerfile.grok
check images/Dockerfile.agy crates/exeat-daemon/assets/agent-images/images/Dockerfile.agy
check images/grok/entrypoint.sh crates/exeat-daemon/assets/agent-images/images/grok/entrypoint.sh
check images/grok/exeat-grok-token crates/exeat-daemon/assets/agent-images/images/grok/exeat-grok-token
check images/agy/entrypoint.sh crates/exeat-daemon/assets/agent-images/images/agy/entrypoint.sh
check images/agy/settings.json crates/exeat-daemon/assets/agent-images/images/agy/settings.json
check images/agy/settings-subscription.json crates/exeat-daemon/assets/agent-images/images/agy/settings-subscription.json
check images/exeat-mcp-relay.c crates/exeat-daemon/assets/agent-images/images/exeat-mcp-relay.c
check demo/entrypoint.sh crates/exeat-daemon/assets/agent-images/demo/entrypoint.sh
check recipes/opencode.yaml crates/exeat-core/assets/recipes/opencode.yaml

echo "exeat: packaged assets match the originals"
