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

echo "exeat: packaged assets match the originals"
