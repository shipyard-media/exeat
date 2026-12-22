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
| Signed, notarized DMG | done | Identity is `Developer ID Application: Todd Williams (5JJZ666ZG4)`. `scripts/build-dmg.sh` signs when that identity is in the keychain and notarizes with the `exeat-notary` profile. No installer package. The tag is not cut |
| Vulnerability reports | done | GitHub private vulnerability reporting on shipyard-media/exeat. No email address. `SECURITY.md` is the threat model |
| Apple `container` backend | done in tree; corrected anchor verified on a Mac (fe80, ULA, and port 5000 blocked on bridge100) | Every apple start requires pf enabled and the loaded anchor's inet6 rules to name the live bridge. Otherwise auto falls back to Docker and forced apple fails. `setup-firewall` brings the bridge up itself, as `SUDO_USER` |
| pf rule syntax | done | `setup-firewall` runs `pfctl -nf` before changing anything; a unit test checks pf.conf(5) token order; `CONTRIBUTING.md` has the command that parses `--print` with `sudo pfctl -nvf` on a Mac |
| Exit codes and logs on Apple container | done in tree | Status file from the run wrapper, 128+n for signals, `exeat run` exits with it. The log follower is reaped and its missed tail recovered |
| Firewall and DNS audit lines | done in tree | One event per key per 30 s with the sandbox id. pflog needs a passwordless `sudo -n -l` for tcpdump |
| Podman firewall | needs owner | Best-effort. The rules assume Docker's `DOCKER-USER` chain |

## Trust the install

| Item | Status | Notes |
| --- | --- | --- |
| Apache-2.0 core, MIT Mac app, copyright "a software engineer" | done | No employer in the license headers |
| `install.sh` verifies a published checksum before it copies the binary | done | Default repo is `shipyard-media/exeat`. `EXEAT_REPO` still overrides it |
| Tag-triggered release workflow, four targets, `SHA256SUMS`, optional Apple signing | done | macOS arm64 and x86_64, Linux x86_64 and arm64, plus a DMG. Signing secrets are skipped when unset. `docs/RELEASING.md` |
| Homebrew formula and cask | in the shared tap PR | `shipyard-media/homebrew-tap`, install `brew install shipyard-media/tap/exeat` and `brew install --cask shipyard-media/tap/exeat`. sha256 values are 64 zeros until `sh packaging/homebrew/fill-checksums.sh <tap-checkout>` |
| Registries | done | GitHub Releases and the Homebrew tap. crates.io stays `publish = false` |
| Publishing the v0.1.0 tag, the GitHub release, the Homebrew tap, exeat.dev, and crates.io | needs owner | The repository and workflows are already on GitHub. `docs/RELEASING.md` lists the steps only the owner can do. The tag is not created |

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
| `SECURITY.md`, API, architecture, Mac app, Docker Desktop, Apple container notes | done | Apple container gaps are named, not folded into the Docker claim |
| README: one-line pitch, 60-second quickstart, diagram, threat-model link | done | |
| `CHANGELOG.md`, `CONTRIBUTING.md`, GitHub issue templates | done | |
| Static `site/` for exeat.dev, Workers static assets, no framework | done | GitHub link is github.com/shipyard-media/exeat. Author is "a software engineer". `site/wrangler.jsonc` is assets-only |
| Menu-bar app polish beyond what `docs/MAC_APP.md` already verified on a Mac | needs owner | This environment cannot run SwiftUI. Notifications and the menu bar image were rewritten after the Mac audit and are uncompiled |

## Tests and CI

| Item | Status | Notes |
| --- | --- | --- |
| `cargo test --workspace` and `apps/mac` `swift test` | done | Rust tests include the Apple container shim and the Ollama proxy check. The real Apple container test is ignored. Containment tests skip when Docker is absent |
| Tests for doctor, init, the run-error hints, and the TCP channel with firewalls off | done | `EXEAT_CHANNEL=tcp` is the Linux stand-in for "sockets do not pass through" |
| GitHub Actions: fmt, clippy, tests and Swift test on Linux | done | The macOS checks, with the pf parse, are run on a Mac by hand (`CONTRIBUTING.md`) |
| Mac app DMG script signs with the Developer ID above and notarizes with `exeat-notary` | done | Also signs the `exeat` binary inside the bundle. Cannot be executed on Linux. `docs/RELEASING.md` |
| A release that has actually been cut and installed on a clean Mac | needs owner | Changelog date is TBD. Do not tag until the notarized DMG exists |

## V1 is not

- App Store distribution.
- A claim that Apple container matches the Docker iptables model. The differences are in `docs/APPLE_CONTAINER.md`. Podman is still best-effort.
- Transparent redirection of non-proxy traffic into the audit log.
- Perfect redaction of transformed secrets.
- Hosting the daemon for someone else. The trust boundary is the person who starts it.
