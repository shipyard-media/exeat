# exeat

exeat (pronounced EK-see-at) is a free sandbox for coding agents such as Claude Code and Codex CLI. The name is the Latin permission slip that lets a student leave the school grounds. The agent runs in a container. The network is deny-by-default. Real API keys stay on the host, and the agent only ever sees a placeholder.

The product name is the single constant `NAME` in `crates/exeat-core/src/brand.rs`. Paths, the placeholder prefix, and environment variable names are derived from it.

## What it does

1. **Allow-list egress.** The sandbox has no useful route except to an HTTP(S) proxy. The proxy allows hosts named in a YAML policy and denies everything else. Each decision is appended to a JSONL audit log.
2. **Keys stay on the host.** The sandbox environment contains placeholders such as `ANTHROPIC_API_KEY=exeat-placeholder-...`. When a request to the matching host presents that exact placeholder, the proxy swaps in the real key. A placeholder sent to any other host is rejected, and the real key is never written to the log or into the container.
3. **Risky actions wait.** `git push` (the smart-HTTP `git-receive-pack` request) and any host marked `ask` are held until a person approves or denies them. The agent then sees success or a 403.

## Layout

| Piece | Role |
| --- | --- |
| `exeat-core` | Policy, decisions, audit and approval types. No sockets and no secrets. This is what a future Mac app can link. |
| `exeat-daemon` | Proxy, audit log, approval wait, Docker/Podman lifecycle, and the untested Apple `container` backend. |
| `exeat` | CLI: `daemon`, `run`, `inbox`, `approve`, `deny`. |

The daemon listens on `127.0.0.1` and on a Unix socket (`~/.exeat/exeat.sock` by default) for the approval inbox and a Server-Sent Events stream at `GET /v1/events`. The sandbox can reach a separate control port that can *request* an approval. It cannot approve its own request.

## One-minute demo

The demo needs Docker and passwordless `sudo` (the daemon installs host firewall rules). It uses a mock API and a local git repository, so it needs no real credentials.

```sh
./demo/demo.sh
```

The first run compiles exeat and builds a small Alpine image. After that, the scripted part is about a minute. Inside the sandbox it shows:

- `curl https://example.com` is blocked and the audit log records `deny`
- a direct connection that ignores the proxy environment is also blocked by the host firewall
- `curl` to the allowed mock API succeeds, while `env` shows only `exeat-placeholder-demo`
- `git push` waits in the approval inbox; approving lands the commit, denying the next push does not
- the JSONL log contains all three decisions and does not contain the real key

`demo/demo.sh` is the whole story in order: start the daemon, run the sandbox, approve one push, deny the next, then check the log.

## Run Claude Code or Codex for real

Build an image that contains the agent CLI and the demo entrypoint (so the proxy CA is trusted), then point the daemon at that agent's policy. The secrets file is `KEY=value` lines, mode `0600`, and it is never mounted into the sandbox.

```sh
# policies/claude.yaml expects the image name exeat-claude:local
docker build -f images/Dockerfile.claude -t exeat-claude:local .

mkdir -p ~/.exeat
chmod 700 ~/.exeat
umask 077
printf 'ANTHROPIC_API_KEY=%s\n' "$ANTHROPIC_API_KEY" > ~/.exeat/secrets.env

exeat daemon --policy policies/claude.yaml --secrets ~/.exeat/secrets.env
```

In another terminal, from the project you want the agent to edit:

```sh
exeat run claude
```

Codex is the same shape with `policies/codex.yaml`, `OPENAI_API_KEY`, and `exeat run codex`.

On macOS with Docker Desktop the daemon uses proxy-container mode instead of binding the proxy to the bridge address. `docs/DOCKER_DESKTOP.md` is the design and the commands to check an approval. Linux dockerd is unchanged.

`exeat inbox` is the terminal approval UI: it lists pending requests and asks you to approve or deny the first one. `exeat approve <id>` and `exeat deny <id>` do the same without a prompt. `GET /v1/events` on the local API is the live stream a Mac app would subscribe to.

The default policies allow the model API, package registries, and read-only GitHub content. `git push` to `github.com` over HTTPS is `ask`. Telemetry hosts are not listed, so they are denied. Extend the YAML when a real session needs another host. Unknown keys in the file are rejected.

## Mac app

`apps/mac` is a SwiftUI menu-bar client (MIT license, separate from the Apache-2.0 core). It talks to the daemon over `~/.exeat/exeat.sock` and links `exeat-ffi` only to validate a policy file. The popover shows sessions, the decision feed, and approval cards (Approve, Deny, Always allow for this session). `docs/MAC_APP.md` is the build and the checklist to run on a Mac. `docs/API.md` is the socket API. On Linux, `cd apps/mac && swift test` covers the JSON models. The SwiftUI target itself has not been compiled here.

## Apple container backend

`exeat daemon --backend apple` is implemented against the documented `container` CLI for macOS 26 on Apple silicon. It has not been executed here. The commands it would run are covered by a unit test, and `docs/APPLE_CONTAINER.md` says how to try them on a Mac.

## Development

```sh
cargo test --workspace
```

The proxy tests do not need Docker. They check allow, deny, and ask; that a key is injected only for the matching host; that a hostile upstream echo is redacted; and that a denied `git push` does not update the remote.

## License

Apache-2.0. Copyright 2026 a software engineer.
