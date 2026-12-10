# exeat

Free, open-source sandbox for AI coding agents. An allow-list proxy is the only way out of the container, the agent never sees your real API keys, risky actions such as `git push` wait for your approval, and every decision is written to an audit log.

Pronounced EK-see-at. Latin for the permission slip that lets a student leave the school grounds. Built by a software engineer.

## 60 seconds

You need Docker. The binary install does not need a compiler.

```sh
curl -fsSL https://exeat.dev/install.sh | sh
exeat init
# one line in ~/.exeat/secrets.env, for example ANTHROPIC_API_KEY=sk-...
exeat doctor
exeat daemon
```

In another terminal, from the project the agent may edit:

```sh
docker build -f images/Dockerfile.claude -t exeat-claude:local .
exeat run claude
```

Codex is the backup coder. Put `OPENAI_API_KEY` in the same secrets file, build `images/Dockerfile.codex` as `exeat-codex:local`, and run `exeat run codex`. `exeat inbox` approves or denies the pending `git push`.

Building the agent image downloads the CLI and is separate from the two-minute binary install. From a git checkout, `./demo/demo.sh` runs the same story against a mock API and a local git repo, with no real key.

## How it works

```mermaid
flowchart LR
  agent[Agent container]
  fwd[Forwarder]
  daemon[exeat daemon on the host]
  net[Allow-listed hosts]
  you[You]

  agent -->|"HTTP proxy and DNS only"| fwd
  fwd -->|Unix socket| daemon
  daemon -->|allow| net
  daemon -->|ask| you
  daemon -->|JSONL| audit[Audit log]
```

The sandbox has no useful route except the proxy. On Linux the proxy listens on the Docker bridge and iptables drops everything else. On Docker Desktop the agent sits on an internal network and a forwarder copies bytes to the daemon. The daemon holds the policy, the real keys, and the log. A placeholder such as `exeat-placeholder-…` is swapped for the real key only when the request host is the one bound to that secret.

`SECURITY.md` is the threat model: what is enforced, and the gaps that are still real (literal redaction, clients that pin a public CA, the untested Apple `container` backend).

## Mac app

`apps/mac` is a SwiftUI menu-bar client under the MIT license. It watches `~/.exeat/exeat.sock` and shows sessions, the decision feed, and approval cards. The core stays Apache-2.0. `docs/MAC_APP.md` is how to build it. `scripts/build-dmg.sh` builds the disk image. On a Mac whose keychain has `Developer ID Application: Todd Williams (5JJZ666ZG4)`, it signs the app and the `exeat` binary inside it, then notarizes with the `exeat-notary` keychain profile. `docs/RELEASING.md` is the release procedure. Source: [github.com/toddw/exeat](https://github.com/toddw/exeat).

## Develop

```sh
cargo test --workspace
cd apps/mac && swift test
```

`docs/V1_CHECKLIST.md` is what is done, what is left, and what only the maintainer can decide. `CONTRIBUTING.md` is how to send a change.
