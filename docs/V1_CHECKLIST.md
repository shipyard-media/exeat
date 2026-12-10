# V1 ship checklist

exeat V1 is the smallest thing a developer can install in under two minutes and trust: one binary, Docker, a default policy for Claude Code (Codex as the backup), real API keys that never enter the sandbox, an approval for `git push`, and a JSONL audit log. The menu-bar app, signed releases, and a public package registry are not required to call that useful. They are called out below when they are.

Status values: **done**, **do now** (this tree can finish it without a product decision), **needs owner** (only the maintainer can decide or can access the account).

Audited at `d502e3a` before the packaging pass. Items this pass completes are marked **do now** here and flipped to **done** in the same change once the work lands. Anything still open stays open.

## Security

| Item | Status | Notes |
| --- | --- | --- |
| Deny-by-default egress, host-scoped key injection, sandbox cannot approve itself | done | `SECURITY.md`, proxy tests, containment test |
| Audit log redacts literal secrets and omits them from the guest env | done | Literal match only. Documented gap |
| Container hardening (cap drop, no engine socket, read-only, no secrets mounts) | done | Docker backend |
| Linux host-bridge firewall and Docker Desktop proxy-container mode | done | A separate run is checking proxy-container on a real Mac. This pass does not edit that code |
| `exeat doctor` reports loose socket and secrets modes | do now | Mode `0600` / `0700` is the access control on the local API |
| Signed, notarized binaries and a reproducible-build claim | needs owner | Apple Developer ID, notarization credentials, and whether release binaries are signed at all |
| Third-party security review or a vulnerability reporting mailbox | needs owner | `SECURITY.md` asks for a bypass description. There is no security contact address |
| Apple `container` backend and Podman firewall treated as supported | needs owner | Both are implemented and unproven. V1 should keep calling them experimental |

## Trust the install

| Item | Status | Notes |
| --- | --- | --- |
| Apache-2.0 core, MIT Mac app, copyright "a software engineer" | done | No employer in the license headers |
| `install.sh` verifies a published checksum before it copies the binary | do now | The GitHub owner/repo in the default URL is a placeholder until the repo is public |
| Tag-triggered release workflow, four targets, `SHA256SUMS` | do now | macOS arm64 and x86_64, Linux x86_64 and arm64. It runs when the repo is on GitHub Actions |
| Homebrew formula template | do now | Checksums are `REPLACE_ON_RELEASE` until the first tag |
| Which registries to publish to (crates.io, a Homebrew tap, GitHub Releases only) | needs owner | Workspace `publish = false`. V1 can be GitHub Releases plus the install script |
| Publishing the git repo off Origin, and the domain `exeat.dev` | needs owner | Workflows and the site assume `github.com/exeat/exeat` and `exeat.dev` |

## Install and first run

| Item | Status | Notes |
| --- | --- | --- |
| `exeat init` writes default Claude and Codex policies and a `0600` secrets file | do now | Policies already exist in `policies/`. They are not installed with a bare binary today |
| `exeat doctor` checks the engine, the daemon, net mode, socket mode, images | do now | Prints a fix command per failure |
| `exeat daemon` without `--policy` uses `~/.exeat/policies/claude.yaml` when `init` wrote it | do now | Explicit `--policy` still wins |
| Claude and Codex images actually contain the CLI | do now | The Dockerfiles copy the CA entrypoint but the `npm install` lines are commented out, so `exeat run claude` cannot start the agent |
| Clear errors when the daemon is down, the agent name is unknown, or the image is missing | do now | The daemon-down message exists. The image and agent cases are raw JSON |
| Live `exeat run claude` against Anthropic, and `exeat run codex` against OpenAI | needs owner | Needs the owner's keys and a built image. The demo path (mock API, local git, approve and deny) is what CI and this environment can prove |
| Two-minute path | do now | Install the binary, `exeat init`, edit one secrets line, `exeat doctor`, start the daemon. Building the agent image is a separate Docker pull and is not part of the two minutes |

## Docs, UX, site

| Item | Status | Notes |
| --- | --- | --- |
| `SECURITY.md`, API, architecture, Mac app, Docker Desktop, Apple container notes | done | Honest about untested backends |
| README: one-line pitch, 60-second quickstart, diagram, threat-model link | do now | Current README is accurate and too long for a first visit |
| `CHANGELOG.md`, `CONTRIBUTING.md`, GitHub issue templates | do now | |
| Static `site/` for exeat.dev, Workers static assets, no framework | do now | GitHub link is a placeholder. Author is "a software engineer" |
| Menu-bar app polish beyond what `docs/MAC_APP.md` already verified on a Mac | needs owner | This environment cannot run SwiftUI |

## Tests and CI

| Item | Status | Notes |
| --- | --- | --- |
| `cargo test --workspace` and `apps/mac` `swift test` | done | 27 Rust tests, 4 Swift tests at `d502e3a`. Proxy tests do not need Docker. Containment tests skip when Docker is absent |
| Tests for doctor, init, and the new run-error hints | do now | |
| GitHub Actions: fmt, clippy, tests on Linux and macOS, Swift test | do now | Workflows are inert until the repo is on GitHub |
| Mac app DMG script, unsigned by default, signing and `notarytool` when env vars are set | do now | Cannot be executed here |
| A release that has actually been cut and installed on a clean Mac | needs owner | Tag `v0.1.0` after the owner decides the GitHub repo |

## V1 is not

- App Store distribution.
- A claim that the Apple `container` backend or Podman is production-ready.
- Transparent redirection of non-proxy traffic into the audit log.
- Perfect redaction of transformed secrets.
- Hosting the daemon for someone else. The trust boundary is the person who starts it.
