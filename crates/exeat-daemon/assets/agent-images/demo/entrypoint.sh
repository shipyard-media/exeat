#!/bin/sh
# Runs inside the sandbox. Builds a CA bundle the process will trust, then
# executes the requested command. Real API keys are not available here.
set -e
out="${SSL_CERT_FILE:-/tmp/exeat-ca.crt}"
if [ -f /run/exeat/ca.crt ]; then
  if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    cat /etc/ssl/certs/ca-certificates.crt /run/exeat/ca.crt > "$out"
  else
    cp /run/exeat/ca.crt "$out"
  fi
fi
exec "$@"
