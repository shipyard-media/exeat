# exeat

Free, open-source sandbox for AI coding agents. An allow-list proxy is the only way out of the container, the agent never sees your real API keys, risky actions such as `git push` wait for your approval, and every decision is written to an audit log.

Pronounced EK-see-at. Latin for the permission slip that lets a student leave the school grounds. Built by a software engineer.

## 60 seconds

On a Mac, Apple container is the default when `container system status` succeeds (Apple silicon, macOS 26 or later). Linux, and a Mac that cannot run it, use Docker. The binary install does not need a compiler. Install hints are in `docs/APPLE_CONTAINER.md`.

```sh
curl -fsSL https://exeat.dev/install.sh | sh
exeat init
exeat login claude   # sign in with your Claude Pro/Max subscription (opens your browser)
exeat doctor
exeat daemon
```

`exeat login claude` runs `claude setup-token` (install Claude Code on the Mac first: `npm install -g @anthropic-ai/claude-code`), which signs you in to Claude in the browser and prints a one-year token. Paste it when asked; it is not shown while you type. exeat keeps it in `~/.exeat/secrets.env` (mode 0600) as `CLAUDE_CODE_OAUTH_TOKEN`, and the agent in the sandbox only ever sees a placeholder: the proxy adds the real token on requests to `api.anthropic.com` and nowhere else. `exeat logout claude` removes it. Restart a running daemon after either.

Using an API key instead: put `ANTHROPIC_API_KEY=sk-ant-...` in `~/.exeat/secrets.env`. With both, Claude uses your sign-in; `exeat run --auth anthropic claude` uses the key for one run. Claude Code's `--bare` mode does not read the sign-in, so do not pass `--bare` to an agent that should use it.

In another terminal, from the project the agent may edit:

```sh
docker build -f images/Dockerfile.claude -t exeat-claude:local .
exeat run --project . claude
```

`--project` mounts that folder writable at `/work`, the agent's working directory. Without it the agent works in an empty scratch folder. The Mac app's Start button does the same.

Codex is the backup coder, and signs in with an API key only for now (`exeat login codex` says why; `SECURITY.md` has the detail). Put `OPENAI_API_KEY` in the same secrets file, build `images/Dockerfile.codex` as `exeat-codex:local`, start the daemon with `exeat daemon --policy ~/.exeat/policies/codex.yaml`, and run `exeat run --project . codex exec 'your task'`. `exeat inbox` approves or denies the pending `git push`.

Inside the sandbox a key is only ever a placeholder. A policy secret names the host variable that holds the real key (`env: OPENAI_API_KEY`) and can hand the same placeholder to the agent under more names with `also_env`; `codex.yaml` uses `also_env: [CODEX_API_KEY]` because `codex exec` reads `CODEX_API_KEY`. The proxy swaps the placeholder for the real key only on requests to the hosts the secret lists. An `exeat init` from before this keeps your old `~/.exeat/policies/codex.yaml`; copy `policies/codex.yaml` over it, or add the `also_env` line, so Codex finds its key.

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
  fwd -->|token channel or Unix socket| daemon
  daemon -->|allow| net
  daemon -->|ask| you
  daemon -->|JSONL| audit[Audit log]
```

The sandbox has no useful route except the proxy. On Linux the proxy listens on the Docker bridge and iptables drops everything else. On Docker Desktop the agent sits on an internal network and a forwarder copies bytes to the daemon. On Apple container the agent and the forwarder share one host-only network, and the forwarder dials the bridge with a session token. That path is the default only after `sudo exeat setup-firewall` loads a pf anchor that blocks every other host port, forwarding off the subnet, and the IPv6 prefix. Without the anchor, the Mac stays on Docker. `docs/APPLE_CONTAINER.md` is the detail. The daemon holds the policy, the real keys, and the log. A placeholder such as `exeat-placeholder-…` is swapped for the real key only when the request host is the one bound to that secret.

`policies/ollama.yaml` is the offline path. It allows exactly `127.0.0.1:11434` through the proxy, writes that call to the audit log, and denies every other port on the host. It works with Docker and with Apple container. No model traffic leaves the machine. Responses stream through as Ollama generates them, and a slow model load can take up to ten minutes of silence before the proxy gives up.

The agent can commit in the project folder but cannot plant git hooks or config that would run on your Mac: `.git/hooks` and `.git/config` are mounted read-only, and a host-side guard puts back anything changed under `.git` (Apple container lets the sandbox rename `.git`, so the guard also finds and restores the real one). What it removes goes to `~/.exeat/quarantine/`. Other files the agent writes, such as package scripts, a `Makefile`, or `.envrc`, can still run when you use them; review before you run.

`SECURITY.md` is the threat model: what is enforced, and the gaps that are still real (literal redaction, clients that pin a public CA, the Apple container bridge and NAT gaps, and what the git guard does not cover).

## Mac app

`apps/mac` is a SwiftUI menu-bar client under the MIT license. It talks to the daemon on `~/.exeat/exeat.sock`. Start an agent on a project folder without Terminal, watch what it reaches and what exeat blocks in plain English, see how many times your keys were added without entering the sandbox, and approve or deny a `git push` with its commits and files in front of you. `scripts/app-screenshots.sh` renders every screen on a Mac. The core stays Apache-2.0. `docs/MAC_APP.md` is how to build it. `scripts/build-dmg.sh` builds the disk image. On a Mac whose keychain has `Developer ID Application: Todd Williams (5JJZ666ZG4)`, it signs the app and the `exeat` binary inside it, then notarizes with the `exeat-notary` keychain profile. `docs/RELEASING.md` is the release procedure. Source: [github.com/toddw/exeat](https://github.com/toddw/exeat).

## Develop

```sh
cargo test --workspace
cd apps/mac && swift test
```

`docs/V1_CHECKLIST.md` is what is done, what is left, and what only the maintainer can decide. `CONTRIBUTING.md` is how to send a change.
