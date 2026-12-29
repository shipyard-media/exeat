# exeat

[![CI](https://img.shields.io/github/actions/workflow/status/shipyard-media/exeat/ci.yml?branch=main)](https://github.com/shipyard-media/exeat/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![macOS](https://img.shields.io/badge/platform-macOS-lightgrey)](https://github.com/shipyard-media/exeat)

Run any open model as a coding agent, sandboxed, with nothing to sign up for.

Pronounced EK-see-at. Latin for the permission slip that lets a student leave the school grounds. The Rust core is Apache-2.0. The Mac app under `apps/mac` is MIT. Built by a software engineer. [Contributing](CONTRIBUTING.md).

## Safety

Default deny. A destination that is not in the policy is refused at the proxy and written to `~/.exeat/audit.jsonl`. The sandbox has no useful route except that proxy.

Real keys stay in `~/.exeat/secrets.env` (mode 0600, inside a 0700 directory). Inside the sandbox a hosted credential is a placeholder. The proxy inserts the real value only when the request host is one bound to that secret and the header is exactly the placeholder. The same placeholder on any other host or header is a deny. Response redaction is a literal string match. `SECURITY.md` is the threat model, including the gaps that are still real: literal redaction, clients that pin their own CA, and the Apple container bridge until the pf anchor is loaded.

On Linux, iptables drops forwarded traffic from the sandbox subnet except the proxy, the control port, and DNS. On Docker Desktop the agent joins only an internal network, and a forwarder copies bytes to the daemon on the host. On Apple container the agent and the forwarder share one host-only network. That path is the default only after `sudo exeat setup-firewall` loads a pf anchor that blocks every other host port, forwarding off the subnet, and the IPv6 prefix. Without the anchor, the daemon says so and stops. A Mac uses Docker only when you choose it with `--backend docker`. `docs/APPLE_CONTAINER.md` and `docs/DOCKER_DESKTOP.md` are the two designs.

A local-model run gets no placeholder and no key. The proxy dials exactly one port on `127.0.0.1` and denies every other port on the host. The default is Ollama at 11434. `exeat local-server set` or `exeat run --server` moves that single allowance. The allow and the deny are audited. Model traffic stays on this machine.

`git push` over HTTPS waits for you (`exeat inbox`, or the Mac app). The Claude, Codex, Grok, and Antigravity policies deny `git push --force`. The default and Ollama policies ask on `git push` and have no separate force rule. The project folder is mounted writable at `/work`. `.git/hooks` is an empty read-only mount and `.git/config` is read-only, so a commit still works. A host-side guard puts back a hook or config key that still changes. What it removes goes to `~/.exeat/quarantine/`.

### Policy files

Policies are YAML with `default: deny`. `exeat init` writes these under `~/.exeat/policies/`:

| File | What a sandbox may reach |
| --- | --- |
| `default.yaml` | No hosts. `git push` asks. |
| `ollama.yaml` | `127.0.0.1` through the proxy, one port, for a local model. |
| `claude.yaml` | That local port, `api.anthropic.com`, package registries, and GitHub. A push to GitHub asks. Hosted Claude uses `ANTHROPIC_API_KEY`. |
| `codex.yaml` | The same shape, with `api.openai.com`. |
| `grok.yaml` | The same shape, with `api.x.ai`, and `cli-chat-proxy.grok.com` for a Grok subscription. |
| `agy.yaml` | Google's Antigravity CLI (`agy`), with `generativelanguage.googleapis.com`, package registries, and GitHub. No local model. |

`policies/demo.yaml` is for `./demo/demo.sh`. Init does not copy it. `exeat daemon` loads the copy under `~/.exeat/policies/`. `--policy` may be repeated, and `--policy-dir ~/.exeat/policies` merges every policy file in that directory so `claude`, `agy`, and `codex` can run from one daemon. A later `exeat init` leaves a file that is already there, with one exception: a shipped policy that was never edited and is an older version is replaced by the current one (the old copy is kept as `<name>.previous`), so an old copy and a newer one never disagree after an update. `exeat init` and `exeat daemon` both do this. `--policy` may be repeated in `exeat policy check` too, which checks the files merged, as the daemon loads them. Given several `--policy` files, the daemon needs only the first to load: a further one that conflicts is left out, `/v1/health` warns about it, and `/v1/setup` gives its agent a `reason`.

### Egress

Frontier egress is a second door, only on the Unix socket `~/.exeat/exeat.sock`. The sandbox control port and every TCP listener, including `127.0.0.1`, answer 404 for `/v1/egress`. A local client sends a fixed placeholder. The daemon strips it and adds the real key from `secrets.env`, for the upstream host in this table only. The client's `Host` header is ignored.

| Provider | Placeholder the client sends | Upstream |
| --- | --- | --- |
| Anthropic | `x-api-key: exeat-egress-anthropic-placeholder` | `https://api.anthropic.com` |
| Brave Search | `X-Subscription-Token: exeat-egress-brave-placeholder` | `https://api.search.brave.com` |
| Exa | `x-api-key: exeat-egress-exa-placeholder` | `https://api.exa.ai` |
| Google Gemini | `Authorization: Bearer exeat-egress-gemini-placeholder` | `https://generativelanguage.googleapis.com/v1beta/openai` |
| Groq | `Authorization: Bearer exeat-egress-groq-placeholder` | `https://api.groq.com/openai/v1` |
| OpenAI | `Authorization: Bearer exeat-egress-openai-placeholder` | `https://api.openai.com` |
| OpenRouter | `Authorization: Bearer exeat-egress-openrouter-placeholder` | `https://openrouter.ai/api/v1` |
| Tavily | `Authorization: Bearer exeat-egress-tavily-placeholder` | `https://api.tavily.com` |
| xAI | `Authorization: Bearer exeat-egress-xai-placeholder` | `https://api.x.ai` |
| GitHub (read-only) | `Authorization: Bearer exeat-egress-github-placeholder` | `https://api.github.com` |
| Gmail and Google Calendar | `Authorization: Bearer exeat-egress-google-placeholder` | `https://gmail.googleapis.com`, `https://www.googleapis.com/calendar/v3` |

Groq and OpenRouter use the OpenAI chat-completions paths. The client calls `/v1/egress/groq/v1/chat/completions` or `/v1/egress/openrouter/v1/chat/completions`. The daemon sends `/openai/v1/...` to `api.groq.com`, or `/api/v1/...` to `openrouter.ai`. Gemini uses its OpenAI-compatible API: the client calls `/v1/egress/gemini/v1/chat/completions`, and the daemon sends `/v1beta/openai/chat/completions` to `generativelanguage.googleapis.com`. Tavily and Exa search are `POST /v1/egress/tavily/search` and `POST /v1/egress/exa/search`. Brave Search is `GET /v1/egress/brave/res/v1/web/search` with the query string forwarded. Groq, OpenRouter, Tavily, Exa, and Brave are egress-only hosts. The shipped sandbox policies allow Anthropic, OpenAI, and xAI as hosted APIs, for Claude Code, Codex, and Grok Build.

Egress stays denied until the policy you pass to `exeat daemon` has a `clients` entry. Caps, allowed paths, and the audit line are in `docs/API.md`. `exeat egress status` prints today's totals. With none recorded it prints the date and `no egress usage recorded`. A day runs from midnight to midnight on the computer's own clock.

`exeat init` writes commented `GROQ_API_KEY=`, `OPENROUTER_API_KEY=`, `TAVILY_API_KEY=`, `EXA_API_KEY=`, and `BRAVE_SEARCH_API_KEY=` lines in `secrets.env` and leaves the values empty. `exeat login grok` stores the xAI key.

GitHub reads use `GET /v1/egress/github/<rest-path>` and `POST /v1/egress/github/graphql` on the same socket. The policy `clients` entry for that caller must include `github`. The daemon injects the GitHub App user token when GitHub is connected, or `GITHUB_TOKEN` from `secrets.env` otherwise. Writes, GraphQL mutations, and any method other than `GET` (or `POST` to `/graphql`) are refused. `GET /v1/health` lists `github_egress` and `search_egress` in `capabilities`, and `GET /v1/setup` reports `"github_egress": true` and `"search_egress": true`.

Gmail and Google Calendar use `/v1/egress/google/gmail/<rest>` and `/v1/egress/google/calendar/<rest>` on the same socket, with the token of the Google connection (`docs/GOOGLE_OAUTH.md`). The policy `clients` entry must include `google`. Only reading, drafts, sending, labels, trash and event changes pass; permanent delete, filters, forwarding, delegates and calendar sharing are refused. `GET /v1/health` lists `google_egress`.

## Open models

Ollama is the way in. exeat does not install it, pull a model, or store weights. Those stay in Ollama's own store. The default server is `127.0.0.1:11434`.

```sh
exeat run --project . --ollama llama3.2 claude
```

`--project` mounts that folder writable at `/work`. Without it the agent works in an empty scratch folder. On that one port the sandbox can call the read and inference routes. `/api/pull` and the other routes that download or change a model are denied.

Before the container starts, exeat probes the server from the host. Claude Code needs `POST /v1/messages`, Codex needs `POST /v1/responses`, and Grok Build needs `POST /v1/chat/completions`. A missing route is refused, and the error names it. Nothing is translated between APIs. Ollama can serve the routes those three need.

Small models are weaker at agent work. Verified so far: `llama3.2` and `qwen3:14b` with Claude Code and Grok Build. If Ollama's `/api/show` lists capabilities without `tools`, or the name is a known model without tool calling (mistral, codellama, and a short list of others), the session warns. The run still starts.

MLX runs on the host, never inside the sandbox. exeat does not install `mlx-lm`. When `mlx_lm.server` (or `python3 -m mlx_lm`) is already installed:

```sh
exeat mlx start mlx-community/Llama-3.2-3B-Instruct-4bit
```

That starts the server on `127.0.0.1` and points the one allowed port at it. Weights stay in the Hugging Face cache. `mlx_lm.server` has chat completions only, so the harness that matches is Grok Build. `exeat mlx status` is ready once `GET /v1/models` answers. An explicit start stays up until `exeat mlx stop` or the daemon exits. When the tool is missing, the hint names `pip install mlx-lm` and `uv tool install mlx-lm`.

LM Studio is the other local server that same knob accepts, usually `127.0.0.1:1234`:

```sh
exeat local-server set http://127.0.0.1:1234 --kind lmstudio
```

The URL has to be `http://127.0.0.1:<port>` or `http://localhost:<port>`. LM Studio can serve the same routes Ollama can. Any other loopback port stays denied.

## Also works with

Claude Code, Codex, and Grok Build run in the same sandbox, against Ollama or against a hosted API. Google's Antigravity CLI (`agy`, Gemini models) runs there against Google's Gemini API.

```sh
exeat run --project . --ollama llama3.2 codex
exeat run --project . --ollama llama3.2 grok
exeat run --project . claude
exeat run --project . agy -p 'fix the failing test'
```

Codex on Ollama is `codex --oss --local-provider ollama`. A hosted Claude run uses an Anthropic API key. `exeat login claude` stores `ANTHROPIC_API_KEY`. The proxy adds that key only on `api.anthropic.com`. A leftover Claude consumer OAuth token in `secrets.env` is ignored and never injected. Frontier egress to Anthropic uses the same API key. A Claude Pro or Max subscription uses the official `claude` CLI inside the sandbox: `exeat login claude --subscription`, then `exeat run --auth subscription claude`. The CLI keeps its own auth files; exeat never reads them.

Codex takes an API key (`exeat login codex`) or a Codex access token from a ChatGPT Business or Enterprise workspace (`exeat login codex --access-token`). Codex reads `CODEX_API_KEY`; `policies/codex.yaml` puts the same placeholder in `OPENAI_API_KEY` and `CODEX_API_KEY` (`also_env`), and the proxy swaps it only on `api.openai.com`. The access token is injected only on the Codex paths of `chatgpt.com` and the one lookup Codex makes on `auth.openai.com`. When both are stored, the access token wins; `exeat run --auth openai codex` uses the key. `exeat logout codex` removes the token. A ChatGPT subscription uses the official `codex` CLI inside the sandbox: `exeat login codex --subscription`, then `exeat run --auth subscription codex`. The CLI keeps its own auth files; exeat never reads them.

Grok Build takes a Grok subscription or an xAI API key. `exeat login grok --subscription` runs `grok login` in exeat's own Grok home, `~/.exeat/grok` (add `--device-auth` on a machine with no browser). It is a separate sign-in from the Grok on your Mac, so neither signs the other out. The daemon keeps that session fresh on the host. The sandbox gets a placeholder through Grok's auth-provider hook, and the proxy adds the real token only on `cli-chat-proxy.grok.com`. `exeat logout grok` removes it. `exeat login grok` stores an API key, injected only on `api.x.ai`. When both are there, the subscription wins; `exeat run --auth xai grok` uses the key for one run.

Antigravity takes a Gemini API key (`exeat login agy`), stored as `GEMINI_API_KEY` and injected only on `generativelanguage.googleapis.com` as `x-goog-api-key`. The image sets `"modelProvider": "gemini"` so `agy` uses the key. A Google account subscription uses the unmodified CLI inside the sandbox: `exeat login agy --subscription`, then `exeat run --auth subscription agy`. That mode omits `modelProvider` and keeps the CLI's own auth files in a persistent volume. exeat never reads those files.

A hosted run without its key or sign-in is refused, and the error names it. A local run needs no key. An app can start the same subscription login through `POST /v1/sign-in/{agent}` with `{"method":"<agent>-subscription"}`.

The harness images are separate from the `exeat` binary. Build `images/Dockerfile.claude` as `exeat-claude:local`, and the Codex, Grok, and Antigravity Dockerfiles the same way (`exeat-codex:local`, `exeat-grok:local`, `exeat-agy:local`). `images/Dockerfile.agy` downloads `agy` from Google's installer while the image builds. `./demo/demo.sh` runs the story against a mock API and a local git repo, with no real key.

`exeat addon add grok` (or `claude`, `codex`, `agy`) builds just that image, from Dockerfiles packaged with exeat, and `exeat addon list` shows which are on this Mac and signed in. An app does the same through `/v1/addons`.

### Other agents: add-on recipes

An agent exeat does not ship can be added from a recipe: a short YAML file that says how to install it and how to point it at a model. exeat ships one for OpenCode:

```sh
exeat addon add opencode
exeat daemon --policy ~/.exeat/policies/opencode.yaml
exeat run --project . --model openrouter/MODEL opencode
exeat run --project . --ollama qwen3-coder opencode
```

A recipe has no say over the sandbox. It cannot name hosts, mounts, secrets or commands; exeat writes the add-on's policy itself, opening only the model providers the recipe lists, and the proxy swaps their keys in as for any agent. A recipe exeat did not ship is refused unless you add it with `--unchecked`, because its image build runs outside the sandbox, as `docker build` does.

## Install

Version 0.1.0. Install with Homebrew or the signed and notarized disk image. Building from source is below.

You need Rust 1.85 or newer. Cargo 1.83 stops because current dependencies use edition 2024. To start a sandbox on a Mac you also need Apple silicon, macOS 26 or later, Apple's `container` CLI, and an active pf anchor (`exeat engine` prints what is missing). Linux uses Docker. A Mac can use Docker too, if you choose it with `--backend docker` or `EXEAT_BACKEND=docker`. The menu-bar app needs macOS 14 or later. Ollama, MLX, and LM Studio are installed on their own. exeat will not pull a model for you.

### Homebrew

The CLI is the formula and the menu-bar app is the cask, from [shipyard-media/homebrew-tap](https://github.com/shipyard-media/homebrew-tap). The files to put on that tap are `packaging/homebrew/Formula/exeat.rb` and `packaging/homebrew/Casks/exeat.rb`.

```sh
brew install shipyard-media/tap/exeat
brew install --cask shipyard-media/tap/exeat
```

The same CLI binaries are what `install.sh` installs. It checks `SHA256SUMS` before it copies the file. `curl -fsSL https://exeat.dev/install.sh | sh` is that script.

### Mac app

Download [Exeat-0.1.0.dmg](https://github.com/shipyard-media/exeat/releases/download/v0.1.0/Exeat-0.1.0.dmg), check it against [SHA256SUMS](https://github.com/shipyard-media/exeat/releases/download/v0.1.0/SHA256SUMS) on that release, open the image, and drag Exeat to Applications. macOS 14 or later. The image is signed with Developer ID and notarized. There is no installer package. `docs/RELEASING.md` is that build.

### Build from source

```sh
git clone https://github.com/shipyard-media/exeat.git
cd exeat
cargo build --release
mkdir -p "${HOME}/.local/bin"
install -m 755 target/release/exeat "${HOME}/.local/bin/exeat"
export PATH="${HOME}/.local/bin:${PATH}"
exeat --version
```

`exeat --version` prints:

```text
exeat 0.1.0
```

```sh
exeat init
exeat doctor
```

`exeat init` creates `~/.exeat` (mode 0700) and writes `policies/claude.yaml`, `policies/codex.yaml`, `policies/default.yaml`, `policies/ollama.yaml`, `policies/grok.yaml`, `policies/agy.yaml`, and `secrets.env` (mode 0600). A local Ollama run can leave that file with no keys set. `exeat doctor` checks the engine, the state directory, and the daemon. On Linux with no Docker it exits 1. The engine line says no container engine is usable. That is the check, not a broken binary.

```sh
exeat daemon
```

From the project the agent may edit, with Ollama running and the harness image built:

```sh
ollama pull llama3.2
exeat run --project . --ollama llama3.2 claude
```

`exeat inbox` approves or denies a `git push`.

On a Mac, the menu-bar app links a static library, then the Swift package:

```sh
./scripts/build-xcframework.sh
cd apps/mac && swift build
swift run ExeatApp
```

`scripts/build-xcframework.sh` writes `dist/libexeat_ffi.a`. It exits 2 on Linux. `Package.swift` targets macOS 14. The app talks to the daemon on `~/.exeat/exeat.sock`. `docs/MAC_APP.md` is the window and the build. `scripts/app-screenshots.sh` renders the window on a Mac. Those PNGs are not checked into this repository.

## Tools for another agent loop

`exeat mcp` is an MCP server on stdin and stdout. It gives any MCP client (planloop, Claude Code, your own loop) the tools coding agents usually have, and runs every call in one exeat sandbox:

| Tool | What it does |
| --- | --- |
| `read` | Read a text file, in pieces when it is long |
| `write` | Create or replace a file |
| `edit` | Replace exact text in a file |
| `glob` | Find files by name pattern |
| `grep` | Search file contents |
| `exec` | Run a shell command |
| `web_fetch` | Fetch a URL as text |
| `web_screenshot` | Save a PNG of a web page in the project folder (headless Chromium in the tools image; `.screenshots/` by default, kept out of git) |
| `browser_open`, `browser_read`, `browser_click`, `browser_type`, `browser_select`, `browser_scroll`, `browser_key`, `browser_back`, `browser_screenshot` | Use a site the way a person does, in one browser that stays open between calls (a search, a size, a cart). Each answer is the page as text with a ref like `[e12]` for each link, button and box |
| `browser_see`, `browser_click_at` | A picture of what the browser shows, for when the words of a page aren't enough, and a click on one spot of it. Password, code and card boxes are gray in the picture, and a click by spot refuses what a click by ref refuses |
| `shop_search`, `shop_cart` | Search a store's own catalog and fill a cart through its own cart service, for stores that offer one (most that run on Shopify; the Universal Commerce Protocol over MCP). Never checks out. A store without one says to use the browser instead |

```sh
container build -f images/Dockerfile.tools -t exeat-tools:local .   # `docker build` on Linux
exeat mcp --project ~/code/app
```

The sandbox starts on the first call and stops when the client disconnects. If the client is killed before it can stop it, the daemon stops a tools sandbox that has run no command for 30 minutes (`idle_stop_secs` in the profile; `0` turns this off). It uses the `tools` profile from the daemon's policy (`--profile` picks another one with `exec: true`). The project folder is `/work`, and paths outside it are refused. The policy, the proxy, approvals such as `git push`, and the audit log apply to these calls as they do to a sandboxed agent: `exec`, `web_fetch` and `web_screenshot` reach only the hosts the policy allows (a page's pictures and scripts from other hosts are left out), and each command is an `exec` line in `audit.jsonl`. The tools sandbox gets no credential placeholder except the GitHub connection's, once GitHub is connected, for fetching private repositories. `read`, `glob`, `grep` and `web_fetch` say they only read (`readOnlyHint`). `write`, `edit` and `web_screenshot` say they change things. `exec` says neither, because a command can do either.

The `browser_*` tools share one headless Chromium that a small Node.js server (`crates/exeat-cli/assets/browser/server.mjs`) keeps open until its sandbox stops. That is a sandbox of its own, started beside the first on the first `browser_*` call, with the same network rules and without the project folder. The agent's commands can't reach the browser, its pages or its sign-ins. The page loads as usual, so a new site is asked about as for any request. Files the page loads from other sites go through only when the site is the page's own, one the person chose "Always Allow" for, or one the agent names in `also_load` and the person allows, on one card for all of them; the rest are left out quietly, and so is anything Chromium calls by itself, so only the page being opened raises a question. The browser types no password and no card details, and won't press a button that places an order, pays or signs in. These are guards on what the agent asks for, not a wall around what a website can do with a press it allowed. At a sign-in or a check for a person, an app can hand the page to the person (docs/API.md, `browser/live`). `browser_handoff` is not listed in `tools/list`: an agent loop calls it to get the page the browser is on and the cookies of that page's site (only that site), so a person can open the same cart in their own browser.

The shipped policies have the `tools` profile. A policy that `exeat init` copied earlier does not, so add it from `policies/default.yaml`.

## Part of a stack

- [Musterbook](https://github.com/shipyard-media/musterbook)
- [Hashmark](https://github.com/shipyard-media/hashmark)
- [planloop](https://github.com/shipyard-media/planloop) is a thin agent loop. Its local daemon, planloopd, is the egress client exeat knows by name. planloopd calls Anthropic, Brave Search, Exa, Groq, OpenAI, OpenRouter, Tavily, and xAI through the daemon Unix socket and sends a placeholder (`exeat-egress-groq-placeholder`, and the same form for the other providers). The daemon adds the real key on the upstream request, so planloopd never holds it. Shipped policies have no `clients` entry, so that call is denied until you add one. The `planloopd` example in `docs/API.md` lists providers, model globs, and optional daily token and cost caps.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md). Report a bypass through GitHub private vulnerability reporting, not a public issue. `SECURITY.md` is the threat model.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd apps/mac && swift test
```
