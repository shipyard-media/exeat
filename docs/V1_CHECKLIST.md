# V1 ship checklist

exeat V1 is the smallest thing a developer can install in under two minutes and trust: one binary, Docker, a default policy for Claude Code (Codex as the backup), real API keys that never enter the sandbox, an approval for `git push`, and a JSONL audit log. The menu-bar app, signed releases, and a public package registry are not required to call that useful. They are called out below when they are.

Status values: **done**, **do now** (this tree can finish it without a product decision), **needs owner** (only the maintainer can decide or can access the account).

Audited at `d502e3a`, then updated after a Mac run of proxy-container mode on Docker Desktop 4.25.0 (linuxkit 6.4.16, server 24.0.6). That run is the V1 blocker: Unix sockets do not cross the file share, and the VM has no iptables binary.

| Mac failure | Status | Fix |
| --- | --- | --- |
| Forwarder bind-mount shows `type fakeowner`; socket files never appear; curl 56, no audit | done | Desktop uses a token-authenticated TCP dial to `host.docker.internal` (loopback on the Mac). Linux keeps Unix sockets. `EXEAT_CHANNEL=tcp` forces the TCP path on Linux so CI can prove it without sockets |
| `nsenter` could not find iptables in the VM | done | The helper image ships iptables and enters only the VM network namespace. If that still fails, the daemon continues: the channel is not on the internal gateway, and that network has no default route |
| `demo.sh` left the daemon, forwarder, and networks behind after a failed approval | done | EXIT trap always kills the daemon, then removes `exeat-fwd-*`, `exeat-sbx*`, `exeat-int-*`, and `exeat-egr-*` |
| VM iptables test passed when `alpine:3.20` was not pulled | done | Missing image is a failed build of `exeat-iptables:1`, not a skip. No docker is still an explicit SKIP line |

The Mac re-test of `demo.sh` at `c20435d` passed (tcp-loopback, VM firewall helper, approval, audit). Follow-up polish: tests pick the host link, leaked networks are swept, timed-out approvals become `expired`, the approval wait defaults to 10 minutes, the demo kills its daemon, and `exeat run` / `exeat daemon` initialize `~/.exeat` at mode 0700.

The owner's live `exeat run claude` against Anthropic is still **needs owner**.

Packaging items below are **done** in this tree. They stay inert until the owner publishes the repo and cuts a tag.

## Security

| Item | Status | Notes |
| --- | --- | --- |
| Deny-by-default egress, host-scoped key injection, sandbox cannot approve itself | done | `SECURITY.md`, proxy tests, containment test |
| Audit log redacts literal secrets and omits them from the guest env | done | Literal match only. Documented gap |
| Container hardening (cap drop, no engine socket, read-only, no secrets mounts) | done | Docker backend |
| Linux host-bridge firewall and Docker Desktop proxy-container mode | done | Desktop 4.25 failed the Unix-socket design. The TCP channel above replaces it. Linux host-bridge is unchanged |
| `exeat doctor` reports loose socket and secrets modes | done | Mode `0600` / `0700` is the access control on the local API. Docker Desktop 4.25+ is named in the docker line |
| Signed, notarized binaries and a reproducible-build claim | needs owner | Apple Developer ID, notarization credentials, and whether release binaries are signed at all |
| Third-party security review or a vulnerability reporting mailbox | needs owner | `SECURITY.md` asks for a bypass description. There is no security contact address |
| Apple `container` backend and Podman firewall treated as supported | needs owner | Both are implemented and unproven. V1 should keep calling them experimental |

## Trust the install

| Item | Status | Notes |
| --- | --- | --- |
| Apache-2.0 core, MIT Mac app, copyright "a software engineer" | done | No employer in the license headers |
| `install.sh` verifies a published checksum before it copies the binary | done | Default repo is `exeat/exeat`. Change `EXEAT_REPO` when the real GitHub path exists |
| Tag-triggered release workflow, four targets, `SHA256SUMS` | done | macOS arm64 and x86_64, Linux x86_64 and arm64. Runs when the repo is on GitHub Actions |
| Homebrew formula template | done | Checksums are `REPLACE_ON_RELEASE` until the first tag |
| Which registries to publish to (crates.io, a Homebrew tap, GitHub Releases only) | needs owner | Workspace `publish = false`. V1 can be GitHub Releases plus the install script |
| Publishing the git repo off Origin, and the domain `exeat.dev` | needs owner | Workflows and the site assume `github.com/exeat/exeat` and `exeat.dev` |

## Install and first run

| Item | Status | Notes |
| --- | --- | --- |
| `exeat init` writes default Claude and Codex policies and a `0600` secrets file | done | Does not overwrite an existing secrets file |
| `exeat doctor` checks the engine, the daemon, net mode, socket mode, images | done | Prints a fix command per failure |
| `exeat daemon` without `--policy` uses `~/.exeat/policies/claude.yaml` when `init` wrote it | done | Explicit `--policy` still wins |
| Claude and Codex images actually contain the CLI | done | `images/Dockerfile.claude` and `images/Dockerfile.codex` install the npm CLIs. The image build itself was not run here |
| Clear errors when the daemon is down, the agent name is unknown, or the image is missing | done | Hints point at `exeat doctor`, `exeat init`, or the `docker build` line |
| Live `exeat run claude` against Anthropic, and `exeat run codex` against OpenAI | needs owner | Needs the owner's keys and a built image. The demo path (mock API, local git, approve and deny) is what CI and this environment can prove |
| Two-minute path | done | Install the binary, `exeat init`, edit one secrets line, `exeat doctor`, start the daemon. Building the agent image is a separate Docker pull and is not part of the two minutes |

## Docs, UX, site

| Item | Status | Notes |
| --- | --- | --- |
| `SECURITY.md`, API, architecture, Mac app, Docker Desktop, Apple container notes | done | Honest about untested backends |
| README: one-line pitch, 60-second quickstart, diagram, threat-model link | done | |
| `CHANGELOG.md`, `CONTRIBUTING.md`, GitHub issue templates | done | |
| Static `site/` for exeat.dev, Workers static assets, no framework | done | GitHub link is a placeholder. Author is "a software engineer". `site/wrangler.jsonc` is assets-only |
| Menu-bar app polish beyond what `docs/MAC_APP.md` already verified on a Mac | needs owner | This environment cannot run SwiftUI |

## Tests and CI

| Item | Status | Notes |
| --- | --- | --- |
| `cargo test --workspace` and `apps/mac` `swift test` | done | 36 Rust tests after the TCP channel and doctor tests. 4 Swift tests. Containment tests skip when Docker is absent |
| Tests for doctor, init, the run-error hints, and the TCP channel with firewalls off | done | `EXEAT_CHANNEL=tcp` is the Linux stand-in for "sockets do not pass through" |
| GitHub Actions: fmt, clippy, tests on Linux and macOS, Swift test | done | Workflows are inert until the repo is on GitHub |
| Mac app DMG script, unsigned by default, signing and `notarytool` when env vars are set | done | `scripts/build-dmg.sh`. Cannot be executed here. `EXEAT_SIGN_IDENTITY` and `EXEAT_NOTARY_PROFILE` |
| A release that has actually been cut and installed on a clean Mac | needs owner | Tag `v0.1.0` after the owner decides the GitHub repo |

## V1 is not

- App Store distribution.
- A claim that the Apple `container` backend or Podman is production-ready.
- Transparent redirection of non-proxy traffic into the audit log.
- Perfect redaction of transformed secrets.
- Hosting the daemon for someone else. The trust boundary is the person who starts it.
