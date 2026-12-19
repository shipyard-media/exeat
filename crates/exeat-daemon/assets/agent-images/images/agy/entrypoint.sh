#!/bin/sh
# The Antigravity CLI in an exeat sandbox. The image's root is read-only,
# so agy's home is on /tmp. agy reads its settings from
# ~/.gemini/antigravity-cli/settings.json; "modelProvider": "gemini" makes it
# use GEMINI_API_KEY (an exeat placeholder) instead of a Google account.
set -e
mkdir -p "$HOME/.gemini/antigravity-cli"
if [ ! -f "$HOME/.gemini/antigravity-cli/settings.json" ]; then
  cp /etc/exeat/agy-settings.json "$HOME/.gemini/antigravity-cli/settings.json"
fi
exec /entrypoint.sh "$@"
