# Changelog

## 0.1.0

First release a developer can install and trust for a single machine.

- Deny-by-default HTTP(S) proxy, host-scoped API key injection, approvals for `git push`, JSONL audit log.
- Docker and Podman lifecycle. Linux keeps the host-bridge firewall. Docker Desktop uses an internal network and a forwarder so the Mac does not need iptables.
- Policies for Claude Code and Codex CLI. `exeat init` installs them. `exeat doctor` checks the engine, the daemon, socket permissions, and the agent images.
- Menu-bar app (MIT) that follows the Unix socket. Unsigned disk-image script, with hooks for Developer ID signing and notarization.
- `install.sh` checks `SHA256SUMS` before it copies the binary. Release workflow builds macOS arm64 and x86_64, and Linux x86_64 and arm64.
