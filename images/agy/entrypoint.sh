#!/bin/sh
# The Antigravity CLI in an exeat sandbox. The image's root is read-only,
# so agy's home is on /tmp (or a persistent subscription mount at HOME).
# API-key runs set "modelProvider": "gemini" so agy uses GEMINI_API_KEY.
# Subscription runs omit modelProvider so `agy login` can use a Google account.
# MCP bridge registration lives in mcp_config.json, not settings.json.
set -e
mkdir -p "$HOME/.gemini/antigravity-cli"
settings="$HOME/.gemini/antigravity-cli/settings.json"
if [ "${EXEAT_AGY_AUTH:-}" = "subscription" ]; then
  if [ ! -f "$settings" ]; then
    cp /etc/exeat/agy-settings-subscription.json "$settings"
  elif grep -q '"modelProvider"' "$settings"; then
    # An image from before subscription runs left the API-key settings in this
    # home, and with them agy wants a key and refuses the Google account.
    # Written in place: the rest of the person's settings stays.
    if kept=$(jq 'del(.modelProvider)' "$settings" 2>/dev/null); then
      printf '%s\n' "$kept" > "$settings"
    else
      cat /etc/exeat/agy-settings-subscription.json > "$settings"
    fi
  fi
else
  if [ ! -f "$settings" ] || [ "${EXEAT_AGY_AUTH:-}" = "api-key" ]; then
    cp /etc/exeat/agy-settings.json "$settings"
  fi
fi
# A subscription run mounts a per-run mcp_config.json read-only. Do not
# overwrite that mount. For an ephemeral API-key HOME, write the file here
# when a socket is present. The name is letters, digits, '_' or '-'.
cfg="$HOME/.gemini/antigravity-cli/mcp_config.json"
if [ -n "${EXEAT_MCP_BRIDGE_SOCK:-}" ] && [ ! -f "$cfg" ]; then
  name="${EXEAT_MCP_BRIDGE_NAME:-mcp_bridge}"
  case "$name" in
    *[!A-Za-z0-9_-]* | "")
      echo "exeat: invalid EXEAT_MCP_BRIDGE_NAME" >&2
      exit 1
      ;;
  esac
  printf '%s\n' "{\"mcpServers\":{\"$name\":{\"command\":\"/usr/local/bin/exeat-mcp-relay\",\"args\":[]}}}" > "$cfg"
fi
exec /entrypoint.sh "$@"
