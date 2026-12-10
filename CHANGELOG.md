# Changelog

## 0.1.0 — unreleased

Date TBD. This version is not tagged.

First release a developer can install and trust for a single machine.

- Deny-by-default HTTP(S) proxy, host-scoped API key injection, approvals for `git push`, JSONL audit log.
- Docker and Podman lifecycle. Linux keeps the host-bridge firewall. Docker Desktop uses an internal network and a forwarder so the Mac does not need iptables.
- Apple container 1.7.1 is the Mac default only when `container system status` succeeds and `sudo exeat setup-firewall` has loaded pf anchor `exeat`, including an `inet6 all` block on the sandbox bridge. Link-local `fe80::` on that bridge is blocked. Without the anchor, or with an older anchor that lacks the inet6 rule, the default stays Docker.
- `exeat run` stops following `container logs -f` when the container stops, and reads the exit code from a file the sandbox writes. An unknown status is a failure.
- Firewall drops that reach the kernel log are written to the audit. The menu bar uses a template symbol. `exeat doctor` names `container build` when Apple container is selected.
- A human approve or deny is one audit line. A denied or expired `git push` is a git report-status response, so git prints the reason instead of "the remote end hung up unexpectedly".
- Audit events keep the daemon session id and add the sandbox id. `exeat --version` works. `exeat doctor` warns, and does not fail, when the daemon is not running. `exeat inbox` prints a line and refreshes from the event stream.
- `policies/ollama.yaml` allows exactly `127.0.0.1:11434` through the proxy. The call is audited. No other host port is dialed. It works on Docker and on Apple container.
- Policies for Claude Code and Codex CLI. `exeat init` installs them. `exeat doctor` checks the engine, the daemon, socket permissions, and the agent images.
- Menu-bar app (MIT) that follows the Unix socket. The disk image is signed with Developer ID and notarized when that identity and the `exeat-notary` keychain profile are on the Mac. There is no installer package.
- `install.sh` checks `SHA256SUMS` before it copies the binary. Release workflow builds macOS arm64 and x86_64, and Linux x86_64 and arm64.
