#!/bin/sh
# The Antigravity CLI in an exeat sandbox. The image's root is read-only,
# so agy's home is on /tmp (or a persistent subscription mount at HOME).
# API-key runs set "modelProvider": "gemini" so agy uses GEMINI_API_KEY.
# Subscription runs omit modelProvider so `agy login` can use a Google account.
# MCP bridge registration lives in mcp_config.json, not settings.json.
set -e
mkdir -p "$HOME/.gemini/antigravity-cli"
if [ "${EXEAT_AGY_AUTH:-}" = "subscription" ]; then
  cp /etc/exeat/agy-settings-subscription.json "$HOME/.gemini/antigravity-cli/settings.json"
else
  if [ ! -f "$HOME/.gemini/antigravity-cli/settings.json" ] || [ "${EXEAT_AGY_AUTH:-}" = "api-key" ]; then
    cp /etc/exeat/agy-settings.json "$HOME/.gemini/antigravity-cli/settings.json"
  fi
fi
# mcp_config.json is written by the daemon for a persistent home. For an
# ephemeral HOME the daemon still sets EXEAT_MCP_BRIDGE_NAME when a socket
# is mounted; write the same file here so API-key runs can use the bridge.
cfg="$HOME/.gemini/antigravity-cli/mcp_config.json"
if [ -n "${EXEAT_MCP_BRIDGE_SOCK:-}" ]; then
  name="${EXEAT_MCP_BRIDGE_NAME:-mcp_bridge}"
  printf '%s\n' "{\"mcpServers\":{\"$name\":{\"command\":\"/usr/local/bin/exeat-mcp-relay\",\"args\":[]}}}" > "$cfg"
elif [ -f "$cfg" ]; then
  # Leave other servers; drop only the default bridge name if present.
  :
fi
exec /entrypoint.sh "$@"
