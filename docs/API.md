# Daemon API

The human API is HTTP/1.1 on `127.0.0.1` and on the Unix socket `~/.exeat/exeat.sock` (mode `0600`). Both listeners use the same routes. The Mac app uses the socket. The sandbox has a different listener that can only create an approval and wait for it.

Responses are JSON unless noted. A non-2xx body is `{"error":"..."}`.

## `GET /v1/health`

```json
{
  "ok": true,
  "name": "exeat",
  "session": "ses_123",
  "proxy": "http://172.19.0.1:35805",
  "audit": "/Users/me/.exeat/audit.jsonl",
  "policy": "/Users/me/.exeat/claude.yaml",
  "socket": "/Users/me/.exeat/exeat.sock"
}
```

`proxy` is omitted until a container network exists.

## `GET /v1/sessions`

Running and recently exited sandboxes started by this daemon.

```json
{
  "sessions": [
    {
      "id": "sbx_ab12",
      "container_id": "8e66ba06d70c",
      "status": "running",
      "log_path": "/Users/me/.exeat/sbx_ab12.log",
      "agent": "claude"
    }
  ]
}
```

`agent` is present when the session was started with `exeat run claude`. `exit_code` appears after the container exits.

## `GET /v1/approvals`

Pending approval requests only. When the wait elapses, the approval becomes `expired`, leaves this list, and is published on `GET /v1/events` with `"state":"expired"`. The wait is `approval_timeout_secs` in the policy (default 600) or `--approval-timeout`.

```json
{
  "approvals": [
    {
      "id": "ap_b55ede4be63b",
      "session_id": "ses_123",
      "label": "git push",
      "detail": "POST /repo.git/git-receive-pack host=github.com",
      "created": "2026-12-09T23:23:49Z",
      "state": "pending",
      "host": "github.com"
    }
  ]
}
```

## `POST /v1/approvals/{id}/approve`

## `POST /v1/approvals/{id}/deny`

Body is optional. `{}` or an empty body records the decision. `"always": true` on approve also lets that host through for the rest of this daemon process without another prompt. It does not edit the policy file.

```json
{ "always": true }
```

```json
{
  "id": "ap_b55ede4be63b",
  "session_id": "ses_123",
  "label": "git push",
  "detail": "POST /repo.git/git-receive-pack host=github.com",
  "created": "2026-12-09T23:23:49Z",
  "state": "approved",
  "host": "github.com"
}
```

A second decision for the same id is `409`.

## `GET /v1/decisions?limit=50`

The most recent audit records, oldest first inside the returned window. `limit` defaults to 50 and is capped at 200. `secret_injected` is present only when a real key was swapped in. The secret value is never included.

```json
{
  "decisions": [
    {
      "ts": "2026-12-09T23:23:40.100Z",
      "session": "ses_123",
      "decision": "deny",
      "host": "example.com",
      "method": "CONNECT",
      "reason": "example.com is not on the allow list",
      "channel": "proxy"
    },
    {
      "ts": "2026-12-09T23:23:41.200Z",
      "session": "ses_123",
      "decision": "allow",
      "host": "api.anthropic.com",
      "method": "POST",
      "path": "/v1/messages",
      "reason": "credential injected",
      "secret_injected": true,
      "channel": "proxy"
    }
  ]
}
```

`decision` is `allow`, `deny`, `ask`, or `approve`.

## `GET /v1/events`

`Content-Type: text/event-stream`. Each event is one JSON object on a `data:` line. Keepalives are comment lines (`: keepalive`).

```
data: {"type":"audit","event":{"ts":"2026-12-09T23:23:40.100Z","session":"ses_123","decision":"deny","host":"example.com","reason":"example.com is not on the allow list","channel":"proxy"}}

data: {"type":"approval","approval":{"id":"ap_1","session_id":"ses_123","label":"git push","detail":"POST /repo.git/git-receive-pack host=github.com","created":"2026-12-09T23:23:49Z","state":"pending","host":"github.com"}}
```

## `GET /v1/audit`

The raw JSONL file as `application/x-ndjson`.

## Talking to the socket

```sh
curl --unix-socket ~/.exeat/exeat.sock http://exeat/v1/approvals
curl --unix-socket ~/.exeat/exeat.sock \
  -X POST -H 'content-type: application/json' \
  -d '{"always":true}' \
  http://exeat/v1/approvals/ap_1/approve
```

The sandbox control port accepts `POST /v1/sandbox/approvals` and `GET /v1/sandbox/approvals/{id}/wait`. It does not serve approve, deny, sessions, or decisions. On Linux that port is bound on the container bridge. In proxy-container mode the forwarder carries it to the daemon on a separate socket from the proxy, and a request from the sandbox to approve still gets 404.
