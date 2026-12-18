#!/bin/sh
# Grok Build in an exeat sandbox. When this run got the subscription
# sign-in, Grok Build takes its token from exeat-grok-token; otherwise it
# uses XAI_API_KEY (or a local model) as before.
if [ -n "$EXEAT_GROK_SESSION_TOKEN" ]; then
  GROK_AUTH_PROVIDER_COMMAND=/usr/local/bin/exeat-grok-token
  GROK_AUTH_PROVIDER_LABEL="exeat"
  export GROK_AUTH_PROVIDER_COMMAND GROK_AUTH_PROVIDER_LABEL
fi
exec /entrypoint.sh "$@"
