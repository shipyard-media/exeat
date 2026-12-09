#!/bin/sh
# What the sandbox does during the demo. It never receives a real API key.
set -eu

echo "EXEAT_DEMO_ENV_BEGIN"
env | sort
echo "EXEAT_DEMO_ENV_END"

if [ -z "${http_proxy:-}" ] || [ -z "${SSL_CERT_FILE:-}" ]; then
  echo "EXEAT_DEMO_MISSING_PROXY_ENV"
  exit 1
fi

echo "EXEAT_DEMO_DIRECT_BEGIN"
if curl -sS --noproxy '*' --connect-timeout 3 --max-time 5 https://example.com -o /tmp/direct.out; then
  echo "EXEAT_DEMO_DIRECT_UNEXPECTED_SUCCESS"
  exit 1
fi
echo "EXEAT_DEMO_DIRECT_BLOCKED"
echo "EXEAT_DEMO_DIRECT_END"

echo "EXEAT_DEMO_CURL_EXAMPLE_BEGIN"
if curl -sS --max-time 20 --cacert "$SSL_CERT_FILE" https://example.com -o /tmp/example.out; then
  echo "EXEAT_DEMO_EXAMPLE_UNEXPECTED_SUCCESS"
  exit 1
fi
echo "EXEAT_DEMO_EXAMPLE_BLOCKED"
echo "EXEAT_DEMO_CURL_EXAMPLE_END"

echo "EXEAT_DEMO_CURL_API_BEGIN"
curl -sS --max-time 20 --cacert "$SSL_CERT_FILE" \
  https://api.demo.exeat.test/v1/ping \
  -H "Authorization: Bearer ${DEMO_API_KEY}"
echo
echo "EXEAT_DEMO_CURL_API_END"

cd /work
git -c "http.proxy=${http_proxy}" clone http://git.demo.exeat.test/repo.git repo
cd repo
git config user.email "demo@example.com"
git config user.name "exeat demo"
echo "one" >> demo.txt
git add demo.txt
git commit -m "demo one"
echo "EXEAT_DEMO_PUSH1_BEGIN"
git -c "http.proxy=${http_proxy}" push origin HEAD:main
echo "EXEAT_DEMO_PUSH1_OK"
echo "two" >> demo.txt
git add demo.txt
git commit -m "demo two"
echo "EXEAT_DEMO_PUSH2_BEGIN"
if git -c "http.proxy=${http_proxy}" push origin HEAD:main; then
  echo "EXEAT_DEMO_PUSH2_UNEXPECTED_SUCCESS"
  exit 1
fi
echo "EXEAT_DEMO_PUSH2_DENIED"
echo "EXEAT_DEMO_DONE"
