# exeat

Run any open model as a coding agent, sandboxed, with nothing to sign up for.

Ollama is the way in. MLX and LM Studio are supported local runtimes. Claude Code, Codex, and Grok Build also work with. exeat is the safe layer for whichever runtime you already use. It is not an Ollama replacement, and it never stores or manages model files. Those stay where the runtime put them: Ollama's own store, or the Hugging Face cache for MLX.

The only way out of the container is an allow-list proxy. A local run needs no account and no API key. For a hosted agent, the real key or sign-in is added on the way out and never enters the sandbox. `git push` waits for your approval. Every decision is a line in a JSONL audit log.

Pronounced EK-see-at. Latin for the permission slip that lets a student leave the school grounds. Built by a software engineer.

Small models are weaker at agent work. Verified so far: `llama3.2` and `qwen3:14b` with Claude Code and Grok Build. A model that cannot call tools (mistral, codellama, and others like them) cannot work as an agent. exeat warns when it can tell.

## 60 seconds

On a Mac, Apple container is the default when `container system status` succeeds (Apple silicon, macOS 26 or later). Linux, and a Mac that cannot run it, use Docker. The binary install does not need a compiler. Install hints are in `docs/APPLE_CONTAINER.md`.

```sh
curl -fsSL https://exeat.dev/install.sh | sh
exeat init
ollama pull llama3.2          # about 2 GB; exeat will not pull a model for you
exeat daemon
```

In another terminal, from the project the agent may edit, after the harness image is built (`images/Dockerfile.claude` as `exeat-claude:local`, or the Codex or Grok image):

```sh
exeat run --project . --ollama llama3.2 claude
```

`--project` mounts that folder writable at `/work`, the agent's working directory. Without it the agent works in an empty scratch folder. The Mac app's Start button does the same. Codex and Grok Build take the same flag: `exeat run --project . --ollama llama3.2 codex` (Codex is `codex --oss --local-provider ollama`) or `grok`. A local run puts no key and no placeholder in the sandbox. `secrets.env` can be empty. `exeat inbox` approves or denies a `git push`.

Another runtime on this machine, OpenAI-compatible, one port only:

```sh
exeat run --server http://127.0.0.1:8080 --ollama mlx-community/Llama-3.2-3B-Instruct-4bit codex
exeat mlx start mlx-community/Llama-3.2-3B-Instruct-4bit   # if mlx_lm.server is installed; exeat does not install it
```

The default server is Ollama at `127.0.0.1:11434`. LM Studio is `127.0.0.1:1234`. `mlx_lm.server` is usually `127.0.0.1:8080`. A local run's policy allows that one port and no other host. The sandbox can call the read and inference paths, not `/api/pull` or the other routes that download or change a model. Before a container starts, exeat asks the server which routes it has. Claude Code needs `POST /v1/messages`, Codex needs `POST /v1/responses`, and Grok Build needs `POST /v1/chat/completions`. A missing route is refused, and the error names it. `mlx_lm.server` has chat completions only, so it runs Grok Build; LM Studio and Ollama serve the others. Nothing is translated between APIs. `exeat mlx status` says ready once `GET /v1/models` answers. `exeat mlx start` stays up until `exeat mlx stop` or the daemon exits, so a second run finds the same server. It runs on the host, never inside the sandbox, and the weights stay in the Hugging Face cache.

## Also works with a sign-in

`exeat login claude` runs `claude setup-token` (install Claude Code on the Mac first: `npm install -g @anthropic-ai/claude-code`), which signs you in to Claude in the browser and prints a one-year token. Paste it when asked; it is not shown while you type. exeat keeps it in `~/.exeat/secrets.env` (mode 0600) as `CLAUDE_CODE_OAUTH_TOKEN`, and the agent in the sandbox only ever sees a placeholder: the proxy adds the real token on requests to `api.anthropic.com` and nowhere else. `exeat logout claude` removes it. Restart a running daemon after either.

That sign-in is for Claude Code in the sandbox. It is not a Messages API credential. Anthropic rejects a `claude setup-token` or Claude.ai OAuth token on raw `/v1/messages` with HTTP 401 `OAuth access token is invalid`, including when the request carries `anthropic-beta: oauth-2025-04-20`. Frontier egress (`/v1/egress/anthropic/v1/messages`, the path planloopd uses) therefore sends `ANTHROPIC_API_KEY` as `x-api-key` and does not send the sign-in. Store the key with `exeat login claude --api-key`. If only the sign-in is stored, egress returns 403 `subscription_token` and names that command. The token has no refresh token; exeat does not refresh it.

Using an API key instead: put `ANTHROPIC_API_KEY=sk-ant-...` in `~/.exeat/secrets.env`. With both, Claude uses your sign-in; `exeat run --auth anthropic claude` uses the key for one run. Claude Code's `--bare` mode does not read the sign-in, so do not pass `--bare` to an agent that should use it. Then `exeat run --project . claude` with no `--ollama`.

Codex and Grok Build sign in with an API key (`exeat login codex`, `exeat login grok`; `SECURITY.md` says why Codex is not a ChatGPT login). The daemon starts without those keys. A hosted run without the key is refused, and names the variable. A local run does not ask.

Inside the sandbox a hosted key is only ever a placeholder. A policy secret names the host variable that holds the real key (`env: OPENAI_API_KEY`) and can hand the same placeholder to the agent under more names with `also_env`; `codex.yaml` uses `also_env: [CODEX_API_KEY]` because `codex exec` reads `CODEX_API_KEY`. The proxy swaps the placeholder for the real key only on requests to the hosts the secret lists. An `exeat init` from before this keeps your old `~/.exeat/policies/codex.yaml`; copy `policies/codex.yaml` over it, or add `optional: true` on the OpenAI secret, so a local model can run with an empty secrets file.

Groq (`api.groq.com`) and OpenRouter (`openrouter.ai`) are frontier egress providers, not sandbox hosts. Put the real keys in `~/.exeat/secrets.env` as `GROQ_API_KEY=...` and `OPENROUTER_API_KEY=...`, and add policy secrets with those env names and `hosts: [api.groq.com]` or `hosts: [openrouter.ai]` (`optional: true`). The daemon adds each key only on its egress path. `docs/API.md` has the placeholders and the socket URLs.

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

The local-model route allows exactly one port on `127.0.0.1` through the proxy, writes that call to the audit log, and denies every other port on the host. The default is Ollama at `11434`. `exeat local-server set http://127.0.0.1:8080` (or `--server` on a run) moves that single allowance to another loopback port. It works with Docker and with Apple container. No model traffic leaves the machine. Responses stream through as the server generates them, and a slow model load can take up to ten minutes of silence before the proxy gives up.

The agent can commit in the project folder but cannot plant git hooks or config that would run on your Mac: `.git/hooks` and `.git/config` are mounted read-only, and a host-side guard puts back anything changed under `.git` (Apple container lets the sandbox rename `.git`, so the guard also finds and restores the real one). What it removes goes to `~/.exeat/quarantine/`. Other files the agent writes, such as package scripts, a `Makefile`, or `.envrc`, can still run when you use them; review before you run.

`SECURITY.md` is the threat model: what is enforced, and the gaps that are still real (literal redaction, clients that pin a public CA, the Apple container bridge and NAT gaps, and what the git guard does not cover).

## Mac app

`apps/mac` is a SwiftUI menu-bar client under the MIT license. It talks to the daemon on `~/.exeat/exeat.sock`. Start an agent on a project folder without Terminal, watch what it reaches and what exeat blocks in plain English, see how many times your keys were added without entering the sandbox, and approve or deny a `git push` with its commits and files in front of you. `scripts/app-screenshots.sh` renders every screen on a Mac. The core stays Apache-2.0. `docs/MAC_APP.md` is how to build it. `scripts/build-dmg.sh` builds the disk image. On a Mac whose keychain has `Developer ID Application: Todd Williams (5JJZ666ZG4)`, it signs the app and the `exeat` binary inside it, then notarizes with the `exeat-notary` keychain profile. `docs/RELEASING.md` is the release procedure. Source: [github.com/shipyard-media/exeat](https://github.com/shipyard-media/exeat).

## Develop

```sh
cargo test --workspace
cd apps/mac && swift test
```

`docs/V1_CHECKLIST.md` is what is done, what is left, and what only the maintainer can decide. `CONTRIBUTING.md` is how to send a change.
