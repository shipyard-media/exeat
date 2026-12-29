# Changelog

## Unreleased

### Room to build

- A sandbox for `exeat mcp` had the container engine's usual 1 GB of memory, and a build crawled or died in it. It now has 1 or 2 GB, and with `exeat mcp --job` (`"job": true` on `POST /v1/sessions`) a quarter of the computer's memory, between 2 and 8 GB, and less while macOS says memory is short. When a command is stopped for lack of memory, the exec reply has `out_of_memory`, and `exeat mcp` starts a new sandbox with twice as much, up to half of the computer's and never over 16 GB, and tells the agent to run it again. All of it goes back when the sandbox stops. (#101)
- On Apple's container engine each project has a disk of its own at `/build` for what builds and downloads leave behind: Cargo's target folder and registry, the npm, pip and Go caches, and temporary files. It is kept from run to run, in one sandbox at a time; the three newest are kept, and one whose project is gone goes. Where it can't be made, everything goes where it went before. (#101)
- The tools image has the newest stable Rust with cargo, clippy and rustfmt, and the C compiler and linker it needs. It grows by about 850 MB. Installing `rust` in it says it is there; another version still goes into the toolbox. (#102)

### The coding agent builds too

- A coding job's own agent had the container engine's 1 GB, no Rust and no linker, so it ran out of memory again and again while it tried what it wrote. With `"job": true` it gets the memory and the build disk that the commands' sandbox has, which makes way for it and comes back with the next command. Its record says `ran_out` when something in it was stopped for lack of memory, so that whoever started it can start a larger one with `more_than`. (#103)
- The images of the coding agents have the newest stable Rust, the C compiler and a linker, and grow by about 850 MB each. An image from an older recipe is built again by itself, a minute after exeat starts; runs use the old one until then. (#103)
- The output of a command that failed, when it is too long for one answer of `exeat mcp`, keeps its end and the lines that name a failure, not only its start. (#103)

### GitHub in the workspace

- With GitHub connected, a sandbox of an `exec: true` profile gets the connection's placeholder, so `git` and `gh` in it can fetch private repositories. It still gets no other credential, and a push still asks. `gh` is in the tools image; an image from before has to be built again. (#98)
- A rules file from before the GitHub connection gets GitHub's rules when it is loaded: the sign-in for `github.com`, `api.github.com`, and the rules for `git push`. Only a file that opens `github.com` and doesn't know the connection; a rule that denies or asks stays as written, and so does the file. The daemon's log and `exeat policy check` say what was added. (#99)
- A run on a subscription reads private repositories too. It got the placeholder in `GH_TOKEN`, but its rules lost the GitHub sign-in with every provider's key, so `github.com` was a plain tunnel or refused. Now GitHub's rules stay as the policy has them, for `github.com` and `api.github.com` only: a push asks, merging and deleting are refused, and no API key reaches the run. A rules file whose `github.com` rule already has `inspect: github-git` but no credential gets the sign-in as well, and the daemon's log and `exeat policy check` say so when a file opens `github.com` without it. (#100)

### An agent that is up before its message

- `"waits": true` on `POST /v1/sessions` starts Claude Code before there is a message for it. It connects its tools and asks no model anything. `POST /v1/sessions/{id}/message` gives it its one message, and it works on it and exits as usual. Without one it ends after 10 minutes. `/v1/health` says `waiting_sessions` when this exeat can. (shipyard-media/kip#310)

### Agents start without waiting for input

- Only a sign-in has a standard input in its sandbox. Every other command gets an empty one, so Claude Code doesn't wait 3 seconds for it where the runtime leaves it open (shipyard-media/kip#310).

### Ordering food

- `/v1/egress/mcp/kip_food` reaches Square's ordering server, for menus and pickup baskets. The address is exeat's own: it needs no token, isn't listed, and nobody can point the name somewhere else. (shipyard-media/kip#270)

### Coding tools update themselves

- Once a day exeat looks up the newest release of each coding tool on this Mac and rebuilds its image in the background when there is one. A run that is going keeps the version it started with, and a release that can't start is not used. `GET /v1/addons` has `version`, `updated_at` and `automatic_updates`, and `PUT /v1/addons/automatic-updates` turns it off. (shipyard-media/kip#304)
- An Antigravity image from an older recipe is updated when somebody starts its Google sign-in, which says so. An image from before subscription runs left `modelProvider: gemini` in the sign-in's home, and with that agy refuses a Google account; it is now taken out there too. With the setting gone, agy 1.6.1 showed its page on a Mac; nobody has signed in with it yet. (#66)
- A subscription sign-in that ends before it shows a page says why in `account.error`: a reason in plain words when it is known, or the tool's own last sentence. A line that could hold a link, a code, a key or an account is never shown. (#66)
- Removing a tool and adding it again installs its newest release, not the one left in the build cache.

### Seeing a page, and handing it to the person

- `browser_see` gives the model a picture of the window its browser shows, with private boxes gray. `browser_click_at` clicks a spot on it, and `browser_key` presses one key. A spot goes through the same checks as a ref: nothing that orders, pays or signs in, no check for a person, no password box. `browser_read` takes `part` for the rest of a long page and `whole` for its text alone. (#95)
- The browser runs in a sandbox of its own, apart from the one the agent's commands run in, and is driven over a pipe, with no control port. Commands can't see its pages, its sign-ins or what somebody types into it. (#95)
- A person can take the page for a sign-in or a check: `hold` and `release` on `POST /v1/sessions/{id}/browser`, `GET …/browser/live` for pictures as the page changes, `POST …/browser/input` and `POST …/browser/type` for what they do. Typed text is sealed on their device. The agent sees and does nothing meanwhile, and never reads what was typed. (shipyard-media/kip#293)
- A page that is stuck no longer leaves the person with nothing. The connection speaks every second whatever the page does, `page` says when the site hasn't answered (`loading`) or the tab crashed (`crashed`), a crashed tab is opened again once, a picture is taken where none comes by itself, and a link that opens another tab shows that one. Giving the page back always goes through. (shipyard-media/kip#307)
- On a site the person signed in to, a press that sends, books, changes or deletes something waits for their yes to that one press. The browser and its sign-ins end with the job.

### Installs

- Software kept for every sandbox is downloaded once. The shared copy is made first, and the sandbox that asked is filled from it, where it used to download everything twice. A sandbox that already ran something gets it that way too. An install approval says how much is downloaded for large software (`install.download_mb`), from exeat's own list. (shipyard-media/kip#295)

### GitHub and Google sign-in come with the build

- `EXEAT_GITHUB_CLIENT_ID`, `EXEAT_GITHUB_APP_SLUG` and `EXEAT_GOOGLE_CLIENT_ID` are read while exeat compiles too, so a build can come with the apps that its maker registered. The files in the state directory and the daemon's own environment still win. No ID is in the source, and a build without them reports `not_set_up` as before. (#97, shipyard-media/kip#70)

### Watching the browser

- `POST /v1/sessions/{id}/browser` gives an app one picture of the page the agent's browser is on, when somebody looks and only then, and stops the browser at once. Password, code and card boxes are painted over in the sandbox. Each `browser_*` result says beside its text what the step touched and where, and when a page wants a sign-in, checks for a person or turns the browser away. (shipyard-media/kip#262)

### The vault: passwords and keys for one place each

- A person can hand the agent a password or key that no policy knows about, without the agent, the app's agent loop or a log seeing it. The agent asks by name (`secret` and `secret_list` in `exeat mcp`, `secrets` on `exec`), the person types it on a card, and it works only at the site, in the header, or for the one command on that card. (shipyard-media/kip#252)
- `POST /v1/sessions/{id}/secret` gives a stand-in that the proxy swaps on one host and one header. `exec` takes `secrets`, one variable each, and asks every time. An approval for either has `secret`, and is answered at `POST /v1/approvals/{id}/secret` with a value sealed to a one-time key from `POST /v1/vault/key`.
- Saved ones are in the Mac's Keychain, with where they may go in the same item. `GET /v1/vault` lists a person's own by name, `PUT` and `DELETE /v1/vault/{id}` replace and delete. Off a Mac nothing is saved, and one use still works.
- How it holds and what it doesn't stop: [docs/VAULT.md](docs/VAULT.md). `GET /v1/health` lists `vault` under `capabilities`.

### Software kept for every sandbox

- An install approval has a third answer, `"every": true`: keep these packages for every sandbox from now on. They're installed once more, by name, in a sandbox of their own that holds no project and no agent, and each toolbox starts with a copy. What a project installed is still never on another project's `PATH`. `install.times` says how many projects have asked for the same thing. `GET /v1/installs` lists what's kept and `DELETE /v1/installs/keep-…` stops keeping it. (#85)
- `wait_secs` on an install request says how long its question may wait. A sandbox that ends takes its unanswered install question with it.

### What a cache saved

- Each model's line in `GET /v1/usage` also has `cached_input_tokens`, `cache_write_tokens` and, when the provider reports it, `reported_cost_usd`. Limits count every token, as before. (#84)

### Each plan's tool says which models it offers

- `GET /v1/addons` has `models` on Claude Code, Codex, Grok Build and Antigravity: what the person's plan offers, asked of the tool itself in the background. A new model shows up with no update to exeat or to the app that shows it. (#82)
- Claude Code's image needs 2.1.354 or newer, the first that runs Claude Opus 5.6 and Sonnet 5.6. An older image counts as outdated. (#82)
### One question for the page, none for its pieces

- Only the page the agent is opening raises a question. Everything else Chromium reaches for (files from other sites, connections it opens ahead of time, its own calls to Google) carries `x-site-ask: no`, and a site that would need the person's OK is refused quietly, with `x-site-refusal: left-out` and the audit code `site_left_out`. This holds for the browser tools and for `web_screenshot`, which now names the sites it left out. (#83)
- When a page needs files from other sites, `also_load` asks about all of them on one card, and waits for the answer before the page loads (`POST /v1/sessions/{id}/sites`, and an approval with `sites` and `page`). (#83)
- A click, a key press or a redirect to a new site waits for the person's answer. It used to return after about two seconds with the question still up, and Chromium's own time limits could end one too. A refused page leaves the browser where it was. (#83)

### A policy that says nothing about new sites asks

- A policy without `unlisted_sites` now means `ask`, not `deny`. Files written before the setting existed refused every new site with nobody asked. `deny` still holds where a file says it, and also when only one of several files loaded together does. A file that doesn't say no longer conflicts with one that does. (#81)
- `GET /v1/access`, `PUT /v1/access/new-sites` and `/v1/access/clients/{client}` keep what a person chose in an app beside the policy, in `access.json`: ask about new sites or open any ordinary website, and more services and models for an egress client. The policy file is never rewritten, and a service whose host it denies can't be added. (#81)
- A site the settings block carries `x-site-refusal: blocked`, and its audit event the code `site_blocked` (`site_not_asked` when there was nobody to ask). `web_fetch` tells the model that no question is coming, and tells a site that didn't answer apart from one that was refused. (#81)
- The key of every model and search service is read once the policy has a client, also when the file doesn't bind it. Whether a client may use the service is still checked on every call. `GET /v1/health` lists what each client may use under `egress.clients`. (#81)

### Everyone's own plans

- Each person on a shared Mac signs in to their own Claude, ChatGPT, Google or xAI account (`/v1/sign-in/{agent}` with `X-Exeat-Person`). Sign-ins are kept, used and removed per person, the owner's stay where they are, and nobody's work ever runs on somebody else's account. `DELETE /v1/people/{id}` removes a person's sign-ins when they leave (shipyard-media/kip#137).
- A family member may add the tool their own plan signs in with (Claude Code, Codex or Antigravity), and nothing else. A sign-in under way says how long it has left (`expires_in`). (shipyard-media/kip#137)

### API keys by service

- `GET /v1/keys`, `PUT /v1/keys/{id}` and `DELETE /v1/keys/{id}` list, save and remove the API key of a model service (Anthropic, OpenAI, OpenRouter, xAI, Groq, Gemini) with no coding agent named or installed. They are the keys `/v1/sign-in/{agent}` saves, so one saved either way shows in both. OpenRouter and Groq could be saved only after adding OpenCode. (kip#195)

### Google AI Pro

- The Google sign-in is described for Google AI Pro as well as Ultra. Google's plans page gives both a quota for its command-line agent, and nothing here ever limited it to Ultra. (shipyard-media/kip#202)

### Search keys need no policy change

- `/v1/keys` also holds the keys of the web-search services: Tavily, Exa and Brave Search. Each row says what it is `used_for`: `model` or `search`. (shipyard-media/kip#201)
- A policy that lets a client use a search service no longer has to bind its key as well. The daemon adds the binding, so a key saved on a Mac set up before search existed is read and used. A policy with a binding of its own is left as it is.
### A finished run's log can be removed

- `DELETE /v1/sessions/{id}/log` removes what a finished sandbox printed, so a chat's output, which holds the mail, notes or messages its tools read, need not stay on the Mac once the app has the answer. A running sandbox answers `409`. (#77)

### Sign in to a remote MCP server on its own page

- `GET /v1/connections/mcp` also lists `services` a person can pick, and `POST /v1/connections/mcp/{name}/sign-in` and `…/sign-in/finish` sign in to one on the service's own page, or to a server added by address. exeat finds the service's sign-in, registers for it, keeps the PKCE verifier and the tokens, renews them, and asks the service to end the sign-in when the server is removed. The app that shows the page only passes on the address the browser came back to. A call to a server that wants a sign-in is a `403 needs_sign_in`. (kip#178)

### Apple container starts on any Mac

- The daemon carries the forwarder's two build files, where it used to read them from the source folder it was compiled in. On any other Mac that folder doesn't exist, so the daemon could not start with Apple container (#76).
- The forwarder image is built once on a Mac, and again only when its files change. It was rebuilt at every start.
- While it builds that image, which takes minutes on a slow connection and comes before the API opens, the daemon keeps its process id in `preparing` in the state directory. An app that starts exeat can wait for it instead of taking it for stuck.

### Docker on a Mac is a choice

- A Mac uses Apple container, or the daemon says what is missing and stops. It no longer falls back to Docker by itself. `--backend docker` and `EXEAT_BACKEND=docker` still choose Docker, and Linux still uses it (shipyard-media/kip#135).
- `exeat engine` prints JSON that says whether Apple container can run a sandbox on this Mac and the first thing in the way: `unsupported`, `not_installed`, `not_running`, `unprotected` or `ready`. It needs no daemon.
- With `--backend apple` the daemon runs no Docker command.
- `sudo exeat setup-firewall` also installs a small launchd job that turns the firewall on again at every start of the Mac, so it asks for a password once and not after each restart. `sudo exeat remove-firewall` removes it.

### `python` and pytest in every image

- `python` runs Python 3 in the sandbox images, and pytest is there from the start. Debian names only `python3`, so a check such as `python -m pytest` failed on finished work. An image built before this lacks both until it is rebuilt.

### System packages install on a Mac

- Installing a system package such as `gcc` works in a toolbox shared from macOS. A package whose links lead through `..` stopped the unpacking there, because GNU tar first writes such a link as a file without permissions, which macOS's shared folders refuse to open (#54, apple/container#1209).
- A C++ compiler installed this way finds the C headers (`C_INCLUDE_PATH` and a wrapper replace `CPATH`), and packages that name their command or library with `update-alternatives` get those names: `convert` for ImageMagick, `libblas.so.3` for ffmpeg. Commands in `/usr/games` and `/usr/sbin` and Perl modules are found too.

### Remote MCP servers

- A person can add remote MCP servers (the Streamable HTTP transport) on the host API: `GET /v1/connections/mcp`, `PUT /v1/connections/mcp/{name}` with `{"url": "https://…", "token": "…"}`, and `DELETE /v1/connections/mcp/{name}`. They are kept in `mcp-remotes.json` (mode 0600). The token is write-only and redacted everywhere exeat redacts secrets.
- A local client reaches a server through the host Unix socket at `/v1/egress/mcp/{name}` with `POST`, `GET` or `DELETE`, sending `Authorization: Bearer exeat-egress-mcp-placeholder`. The policy `clients` table must list the caller and permit `mcp`. The daemon dials only the stored `https://` address (public addresses only), adds the real token, passes only the MCP headers both ways, and streams JSON or Server-Sent Events back with secrets redacted. `GET /v1/health` lists `mcp_egress` in `capabilities`. (#51)
- An IPv4-mapped IPv6 address (`::ffff:10.0.0.1`) is judged by its IPv4 address, and NAT64 prefixes are never public, wherever exeat dials public addresses only. A chunked answer whose size line never ends, or isn't hex, now stops instead of being buffered.

### Claude Code is the default coding agent

- `GET /v1/addons` marks Claude Code as `default: true` (it was Grok Build), matching planloop's default when nobody picks an agent. exeat's own agents are listed Claude Code first, then Grok Build (the first fallback), Codex and Antigravity (planloop#127).

### Outdated agent images

- `GET /v1/addons` marks one of exeat's own agents `outdated: true` when its image was built from an older recipe than the one this exeat ships. Such an image still answers, but lacks what the recipe gained since: without `exeat-mcp-relay`, the MCP bridge fails inside the sandbox with `ENOENT ... posix_spawn 'stdio'` (#67). `POST /v1/addons/{name}/update` rebuilds it, and `exeat addon list` says so. Builds carry a `dev.exeat.recipe` label. An image built before this release has no label, so it is reported as outdated until it is rebuilt.
- `installed` is left out, instead of `false`, when the engine doesn't answer within 3 seconds, as while it builds an image. An app no longer sees an agent disappear during its own update. `GET /v1/addons` and `GET /v1/setup` check their images at the same time instead of one after the other (planloop#139).

### Gmail and Google Calendar

- A Google connection keeps one Google account's tokens on this Mac (`<state>/connections/google.json`, 0600). Sign-in is Google's OAuth for native apps with PKCE: `POST /v1/connections/google/sign-in` returns a link, the app opens it, and `POST /v1/connections/google/sign-in/finish` takes the address Google returned to. The daemon trades the code; the app never holds a token. Scopes: `gmail.modify` and `calendar.events`. Until the Google OAuth client is registered (`docs/GOOGLE_OAUTH.md`) it reports `not_set_up` and sends nothing.
- The host Unix socket serves `/v1/egress/google/gmail/...` and `/v1/egress/google/calendar/...` with `Authorization: Bearer exeat-egress-google-placeholder`. The client rule must permit `google`. A fixed allowlist passes reads, drafts, send, labels, trash and event changes, and refuses permanent delete, filters, forwarding, delegates, sharing and watch channels. `GET /v1/health` lists `google_egress`; `GET /v1/setup` reports `"google_egress": true`.

### Read-only GitHub egress

- The host Unix socket serves `GET /v1/egress/github/<rest-path>` and `POST /v1/egress/github/graphql`. A local client sends `Authorization: Bearer exeat-egress-github-placeholder`. The policy `clients` table must list the caller and permit `github`. The daemon injects the GitHub App user token, or `GITHUB_TOKEN` when that connection is not signed in, and dials `api.github.com` only. Writes, GraphQL mutations, duplicate GraphQL JSON keys, and malformed GraphQL are refused before the request leaves the daemon. Query strings are forwarded on REST reads, and `Link` plus rate-limit headers come back. GitHub JSON does not move token or dollar caps. `GET /v1/health` lists `github_egress` in `capabilities`. `GET /v1/setup` reports `"github_egress": true`.

### Web search through frontier egress

- Frontier egress can call Tavily, Exa, and Brave Search: `POST /v1/egress/tavily/search`, `POST /v1/egress/exa/search`, and `GET /v1/egress/brave/res/v1/web/search`. The client sends a fixed placeholder. The daemon strips it and injects `TAVILY_API_KEY`, `EXA_API_KEY`, or `BRAVE_SEARCH_API_KEY` from `secrets.env`. Search JSON does not move the token or dollar cap. `exeat init` writes commented lines for those three variables. `GET /v1/health` lists `search_egress` in `capabilities`. `GET /v1/setup` reports `"search_egress": true`.

### In-app subscription sign-in and multi-agent policies

- Subscription sign-in for `claude`, `codex` and `agy` works with Apple container, which has no `attach`: the login sandbox waits, and the unmodified CLI signs in through `container exec --interactive` (#63). Docker is unchanged.
- `needs_code` is set as soon as the CLI asks, also when its prompt has no newline, and again when it asks for the full code (#64). A sign-in that can't start or doesn't finish leaves one line in the daemon's log with the reason, and its status says it couldn't start.
- A failed `container` command is reported by its name and its own error, without the sandbox's environment.
- `POST /v1/sign-in/{agent}` starts the official `claude`, `agy`, or `codex` subscription login inside the sandbox. `GET` reports `subscription_signed_in` and, while a login is running, `account` with the vendor URL and optional user code. A pasted code is sent with `{"method":"<agent>-subscription","code":"…"}`. `DELETE` cancels the login and, unless `?cancel_only=true`, clears that agent's isolated auth directory. Token bytes are never read or returned.
- `GET /v1/addons` reports `subscription_signed_in` on `claude`, `agy`, and `codex`. `GET /v1/health` lists `subscription_login` in `capabilities`. `GET /v1/setup` reports `"subscription_login": true`.
- `codex` accepts `"auth": "subscription"` and `exeat login codex --subscription`. The unmodified CLI signs in with device-auth. Auth files stay in `~/.exeat/agent-auth/codex`. Subscription egress allows `auth.openai.com`, `chatgpt.com`, and `api.openai.com` with no key injection.
- `exeat daemon` accepts repeated `--policy` flags and `--policy-dir`. Policies are merged; identical definitions are kept once and a conflict is an error. `exeat daemon --policy-dir ~/.exeat/policies` makes `claude`, `agy`, and `codex` available together. `--policy-dir` skips dotfiles, rejects policy-file symlinks, and fails closed on directory read errors.
- Subscription login starts are serialized per agent, a login is marked signed in only after the CLI exits cleanly, and cancel or a pasted code does not hold the daemon-wide login lock across process teardown or stdin writes.

### Subscription CLIs and the MCP bridge

- Unmodified `agy` and `claude` can sign in with a consumer subscription inside the sandbox (`auth: "subscription"`, `exeat login agy --subscription`, `exeat login claude --subscription`). Each CLI keeps its own auth files in a persistent per-agent volume. exeat never reads, copies, stores, or proxies those tokens. API-key runs stay the default when `auth` is omitted, and they still do not open consumer OAuth hosts.
- Subscription `agy` omits `"modelProvider": "gemini"`. Subscription egress allows only the vendor OAuth and model hosts, with `default: deny`.
- `GET /v1/health` lists `mcp_bridge` in `capabilities`. `GET /v1/setup` reports `"mcp_bridge": true` and `subscription_signed_in` on `agy` and `claude` (file metadata only). `POST /v1/sessions` and `POST /v1/runs` accept `mcp_bridge_socket` and `mcp_bridge_name`. The `agy` and `claude` images ship `/usr/local/bin/exeat-mcp-relay`.

### Claude and Antigravity proxying uses API keys only

- `exeat` no longer extracts, stores, or proxies Claude.ai / Claude Code consumer OAuth tokens (`CLAUDE_CODE_OAUTH_TOKEN`, `claude setup-token`) or Antigravity OAuth tokens. Hosted Claude and Anthropic egress use `ANTHROPIC_API_KEY`. `agy` stays on `GEMINI_API_KEY`. `/v1/sign-in/claude` offers the API key only. A leftover consumer OAuth line in `secrets.env` is ignored: it is not injected, and `/v1/setup`, `/v1/addons`, and `/v1/sign-in/{agent}` keep their JSON shapes. A Claude consumer OAuth token written as `ANTHROPIC_API_KEY` (`sk-ant-oat…`) is not loaded, reported as signed in, or forwarded.
- `exeat login claude` stores the Anthropic API key. `--api-key` is the same path. `exeat logout claude` removes the key and any leftover consumer OAuth token.

### Headless Claude Code can edit the sandbox workspace

- `POST /v1/runs` starts Claude Code with `--permission-mode acceptEdits -p`, so a headless sandbox can write files. The sandbox still decides network egress and git push.
- Container runs get `TZ` from the request (`tz` or `TZ`) or from the host zone. Claude Code runs also get `CLAUDE_CODE_DISABLE_CRON=1`.

### Stale credentials are not reported as signed in

- `/v1/setup`, `/v1/addons`, and `/v1/sign-in/{agent}` no longer treat a stored key or sign-in as healthy just because the file exists. When the proxy or frontier egress sees HTTP 401 on a request that carried an injected credential, that credential is marked rejected. A later 2xx, or saving or removing the credential, clears the mark. Status reads stay local: they do not call the provider.
- A Grok access token that is expired but still has a refresh token stays signed in until a refresh fails. An expired token whose refresh already failed, or that cannot be refreshed, is reported as needing a new sign-in. If a subscription credential is unusable and an API key is still valid, setup and add-on status use the key.
- The health file (`credential-health.json`) stores secret ids, a plain-language reason, a timestamp, and a keyed fingerprint of the credential that was marked. It never stores a key or token. Replacing one credential clears only that credential's mark. A transient Grok refresh error does not lock the sign-in out; only a permanent xAI rejection does.
### A browser the agent can click through

- `exeat mcp` has `browser_open`, `browser_read`, `browser_click`, `browser_type`, `browser_select`, `browser_scroll`, `browser_back` and `browser_screenshot`: one headless Chromium that stays open in the tools sandbox between calls, for using a site the way a person does. Answers are the page as text with refs to click and type in.
- Files a page loads from other sites are left out unless the site is the page's own, always allowed, or named in `also_load` and allowed, so they don't raise a question each.
- The browser never types passwords or card details and won't press buttons that place an order, pay or sign in.
- `browser_handoff` (not offered to models) gives an agent loop the current page and that site's cookies, to hand a cart to the person.
- `shop_search` and `shop_cart` search a store's own catalog and fill a cart through the store's own cart service, for stores that offer one (most that run on Shopify). Only catalog and cart tools are called, never checkout, and nothing about the person is sent. Requests go through the sandbox, so the store must be allowed like any site. The model names a cart `cart-1`; the store's own cart id and link never reach it. `shop_cart_details` (not offered to models) gives an agent loop the cart as the store has it, with the checkout link only if it is on the store's own site (a `*.myshopify.com` link only when that address sends visitors to the store's site, and then moved onto it). Requests name the agent profile Shopify asks for; `EXEAT_UCP_PROFILE` points to another copy.

### Installing software with the person's OK

- The tools image (`images/Dockerfile.tools`) has Node.js 22 with npm and corepack, Python's venv and pip, and unzip.
- `exeat mcp` has an `install` tool, and the daemon `POST /v1/sessions/{id}/install`: npm, pip, cargo and Go packages (or a project's own dependencies), Debian system packages, and the Rust and Go toolchains. Each install asks the person, with what and why on the card; "Always Allow" covers that kind from then on (`allowed-installs.json`, `GET` and `DELETE /v1/installs`). The registry sites the kind needs are opened for that one command.
- Sandboxes that run commands for `exeat mcp` mount a persistent toolbox at `/toolbox`, where installs land; the root file system stays read-only and the user unprivileged.

### Daily token limit from an app

- `GET /v1/usage` reads today's egress use and the daily token limit for each client, split by model. `PUT /v1/usage/limit` changes the limit for every day (or goes back to the policy's) and `POST /v1/usage/raise` adds tokens for today only. Both take effect on the next request with no restart, are kept in `egress-limits.json`, and are on the host API only. The policy's `daily_token_cap` stays the limit until someone changes it. An app can set 10,000 to 1,000,000,000 tokens and cannot remove the limit.
- `egress-usage.json` keeps each client's tokens per model as well; older files still read.

### GitHub connection

- Connect GitHub with a code from a GitHub App (`/v1/connections`). The token stays on the host and is refreshed there; a sandbox gets a placeholder in `GH_TOKEN`, and git uses it through a credential helper. Commits are made as the person's GitHub noreply address.
- The proxy reads each GitHub request: reads pass, a push asks, a new pull request or a comment asks with its details on the card. Merge, force push, deletes, review approvals and settings are refused. Merge is a host action (`POST /v1/connections/github/pulls/…/merge`).
- Secrets can accept git's Basic auth (`basic_user`) and more than one prefix (`also_prefixes`). Host rules gain `credential_optional` and `inspect`. An ask on a credential host now carries its injection, so an approved push is sent with the token.
- Until the GitHub App is registered, the connection reports `not_set_up` and sends nothing to GitHub.

### Ask before opening an unlisted site

- `unlisted_sites: ask` in a policy turns a refused, unlisted host into an approval with `site` (`linkedin.com`) and the label `open <site>`, on ports 443 and 80. Approve opens it for that run, approve with `always` keeps it in `allowed-sites.json`, deny refuses it for the rest of the run. Requests from the same run share one ask. With no event reader connected the site is refused at once. IP literals, other ports, `deny` rules, local-model runs and hosts on a site the policy already lists a host on are unchanged. The shipped `default`, `claude`, `codex` and `grok` policies set it.
- Approving or denying an approval now sends the decided approval on `/v1/events`, as asking and expiring already did. Without it, an agent loop watching the stream saw no answer and recorded every decided approval as expired.
- `GET /v1/sites` and `DELETE /v1/sites/{site}` list and remove kept sites, on the host API only.
- A refused site's `403` body and `exeat mcp`'s `web_fetch` error are plain words an agent can pass on, and say why: after Don't Allow, "You chose not to let me open linkedin.com, so I skipped it."; when nobody answered in time or nobody could be asked, that instead. An `x-site-refusal` header (`denied`, `unanswered`, `not-asked`) carries the reason on a refused `CONNECT` too, and `web_fetch` reads it. They no longer mention the policy. `web_fetch` drops curl's 60 second `--max-time`, so a person's time to answer is not cut short; the command's own limit still applies.

### Grok subscription and Antigravity

- `exeat login grok --subscription` signs Grok Build in with a Grok subscription, in exeat's own Grok home (`~/.exeat/grok`). `--device-auth` works with no browser. `exeat logout grok` removes it. The daemon refreshes the session on the host; the sandbox gets a placeholder through Grok's auth-provider hook, and the proxy adds the real token only on `cli-chat-proxy.grok.com`. A new credential kind, `grok-subscription`. When an xAI key is also stored, the subscription wins; `--auth xai` picks the key.
- Google's Antigravity CLI (`agy`) runs in the sandbox with a Gemini API key: `policies/agy.yaml`, `images/Dockerfile.agy` (`exeat-agy:local`), and `exeat login agy`. The key is injected only on `generativelanguage.googleapis.com`. `exeat init` writes the new policy. Google account sign-in, ADC, and SSO are not offered (see `SECURITY.md`).
- Frontier egress can call Google Gemini: `/v1/egress/gemini/v1/chat/completions` and `v1/models`, sent to Gemini's OpenAI-compatible API with `GEMINI_API_KEY`. A client such as planloopd uses the placeholder `Bearer exeat-egress-gemini-placeholder` and never holds the key.
- Codex can run with a Codex access token from a ChatGPT Business or Enterprise workspace: `exeat login codex --access-token` (or `--stdin`), `exeat logout codex`. A new credential kind, `codex-access-token`. The sandbox gets a placeholder that starts with `at-`; the proxy adds the real token only on `chatgpt.com/backend-api/codex/`, `GET /backend-api/wham/usage`, and Codex's token lookup on `auth.openai.com`. When an OpenAI key is also stored, the token wins; `--auth openai` picks the key. A hosted Codex run with neither is refused and names both. A ChatGPT subscription now uses the official CLI inside the sandbox (see the section above).
- An existing `~/.exeat/policies/grok.yaml` or `codex.yaml` is not rewritten. Remove it and run `exeat init` to get the new sign-in options.

### Picking coding agents, and add-ons

- `GET /v1/addons` lists exeat's own coding agents (Grok Build first, as the default, then Claude Code, Codex, and Antigravity) and add-on recipes, with whether each is on this Mac and signed in. `POST /v1/addons {"name": ...}` builds just that agent's image, `POST /v1/addons/{name}/update` rebuilds it from fresh packages, and `DELETE /v1/addons/{name}` removes it, so an app can offer a one-click pick at first launch. The Dockerfiles ship inside the daemon, so this needs no source tree. `exeat addon list|add|update|remove` does the same from a terminal.
- Add-on recipes: a short YAML file that says how to install an agent and point it at a model. exeat ships one, OpenCode (`recipes/opencode.yaml`). A recipe cannot name hosts, mounts, secrets, commands or privileges; exeat writes the add-on's policy itself, opening only the model providers it names, with keys swapped in by the proxy. Recipes exeat does not ship are refused unless added as unchecked. With a local model, OpenCode gets an OpenAI-compatible provider pointed at exeat's local server route, with no key.
- Checking an add-on's image build inside a sandbox is not done yet.

### Signing in from the Mac app

- `GET/POST /v1/sign-in/{agent}` and `DELETE /v1/sign-in/{agent}/{method}`
  on the host API: save an API key or account token, or start the xAI
  account sign-in for Grok Build (a code to enter on xAI's site). Keys are
  loaded at once; no daemon restart.
- The daemon reads its secrets again after a sign-in, and keeps new keys out
  of the audit log.
- The same logins as `exeat login`. Subscription sign-in for `claude`, `agy`, and `codex` is on the same routes (see the section above).

### Tools for another agent loop

- `exeat mcp [--project DIR] [--profile tools]` is an MCP server on stdio with `read`, `write`, `edit`, `glob`, `grep`, `exec` and `web_fetch`. Every call is one command in one sandbox of the `tools` profile, started on the first call and stopped when the client disconnects, so the policy, proxy, approvals and audit log apply. Paths stay inside `/work`. The read tools declare `readOnlyHint: true`, `write` and `edit` declare `false`, and `exec` declares neither.
- `exeat mcp` has `web_screenshot {url, path?, width?, height?}`: headless Chromium in the tools sandbox saves a PNG of the page in the project folder (default `.screenshots/<host>-<time>.png`, with a `.gitignore` that keeps the folder out of git) and returns the path. It goes through the proxy like `web_fetch`, trusts exeat's certificate for inspected hosts, and takes the URL as an argument, never as part of the script. The tools image adds `chromium`, fonts and `libnss3-tools` (about 300 MB). Chromium's background calls to Google (component and model updates, safe browsing, field trials, translate, metrics) are switched off by launch flags and by a managed policy in the tools image, so a screenshot asks about no site but the page's own.
- `POST /v1/sessions/{id}/exec` runs one command in a running sandbox whose profile sets `exec: true`. Host surfaces only, with a timeout inside the sandbox, capped output, secret checks on the way in, redaction on the way out, and an audit line per call.
- An approval that a person approves or denies is now sent on `GET /v1/events` with its new state, as an expired one already was, so every client can take its card down.
- An `exec` command's `timeout_secs` counts only the time it is not waiting on an approval for its sandbox. While a person decides, the clock stops, for up to two approval windows (at most 30 minutes) per command. `exeat mcp` waits that much longer for the daemon too.
- The daemon stops an `exec: true` sandbox that has run no command for `idle_stop_secs` (default 1800, `0` for never), so one whose `exeat mcp` was killed does not run on.
- The shipped policies have a `tools` profile (`exeat-tools:local`, built from `images/Dockerfile.tools`). A profile with `exec: true` gets no credential placeholder and is not listed as an agent in `/v1/setup`.

## 0.1.0 — 2026-12-12

First release a developer can install and trust for a single machine. Ollama is the way in. MLX and LM Studio run on the host. Claude Code, Codex, and Grok Build also run in the same sandbox, against a local model or a hosted API.

### Open models

- `exeat run --project DIR --ollama TAG codex|claude|grok` runs that harness against a local Ollama tag. No API key, and no placeholder in the sandbox. Codex is started with `--oss --local-provider ollama` (or `lmstudio` for LM Studio on port 1234). Before the container starts, the server is probed for the route that agent uses: Claude Code needs `POST /v1/messages`, Codex needs `POST /v1/responses`, and Grok Build needs `POST /v1/chat/completions`. A missing route is refused and the error names it. Nothing is translated between APIs.
- One local server, one host port, per sandbox. The default is Ollama at `127.0.0.1:11434`. `exeat local-server set` or `exeat run --server` moves that single allowance. The URL has to be `http://127.0.0.1` or `http://localhost`. Read and inference paths are allowed. `/api/pull` and the other model-changing routes are denied, including encoded or dotted paths. Ollama cloud tags are refused. The call is audited.
- `exeat mlx start|stop|status` runs `mlx_lm.server` on the host, on a free local port, never inside the sandbox. A curated list of tool-capable `mlx-community` models is offered, and any pasted Hugging Face `owner/name` is checked. `mlx_lm.server` has chat completions only, so the harness that matches is Grok Build. An explicit start stays up until `exeat mlx stop` or the daemon exits. exeat does not install `mlx-lm`. When it is missing, the hint is `pip install mlx-lm` or `uv tool install mlx-lm`. Weights stay in the Hugging Face cache.
- A model that likely cannot call tools gets a warning, not a block. Ollama `/api/show` or `/api/tags` capabilities win when they are present. Otherwise a short list (mistral, codellama, and a few others) warns.
- `policies/ollama.yaml` allows exactly one loopback port through the proxy. `exeat init` installs it. Existing copies under `~/.exeat/policies` are not rewritten.

### Also works with Claude Code, Codex, and Grok Build

- Policies for Claude Code, Codex, and Grok Build. A hosted run without its key is refused and names the variable. A local run needs no key. The OpenAI and xAI secrets in the shipped policies are optional, so a daemon can start with an empty `secrets.env`.
- `exeat login claude` runs `claude setup-token` and stores the one-year token as `CLAUDE_CODE_OAUTH_TOKEN` in `~/.exeat/secrets.env` (mode 0600) without printing it. `exeat logout claude` removes it. `exeat login claude --api-key`, `exeat login codex`, and `exeat login grok` store API keys. The sandbox gets a placeholder. The proxy inserts the real value only for the host bound to that secret.
- A Claude run gets either the sign-in or `ANTHROPIC_API_KEY`, never both. When both are set, the sign-in wins. `exeat run --auth anthropic claude` uses the key for one run. Codex reads `CODEX_API_KEY`. `policies/codex.yaml` puts the same placeholder in `OPENAI_API_KEY` and `CODEX_API_KEY`. Grok Build's key is injected only on `api.x.ai`.
- `exeat run --project DIR` mounts the folder writable at `/work`. The home folder, `/`, and folders that hold or sit inside the state directory are refused. Runs take a task (`claude -p`, `codex exec`). A run without a task still starts.
- `.git/hooks` is an empty read-only mount and `.git/config` is read-only. A host-side guard snapshots `.git` and puts back hooks and command-running config keys. What it removes goes to `~/.exeat/quarantine/`. Nothing is deleted.

### Egress

- Frontier egress is only on the daemon Unix socket `~/.exeat/exeat.sock`. `POST /v1/egress/{provider}/{path}` and `GET /v1/egress/{provider}/v1/models` let a local client call Anthropic, Groq, OpenAI, OpenRouter, or xAI. The client sends a fixed placeholder. The daemon strips it and injects the real credential from `secrets.env`. The sandbox control port and every TCP listener, including `127.0.0.1`, return 404. `api.groq.com` and `openrouter.ai` are not sandbox hosts.
- Groq and OpenRouter speak OpenAI chat completions. OpenRouter's upstream is `https://openrouter.ai/api/v1`. Groq's is `https://api.groq.com/openai/v1`.
- A Claude subscription token is not sent on this path. Anthropic egress uses `ANTHROPIC_API_KEY` as `x-api-key`. With only the sign-in stored, the call is `403 subscription_token` and tells you to run `exeat login claude --api-key`.
- `daily_token_cap` counts real token usage. `daily_cost_cap_usd` and the audit field `cost_usd` use only a cost the upstream reports (`usage.cost`, which OpenRouter sends). There is no price table. A call with no reported cost does not move the dollar cap. Groq does not report a dollar cost. Reported costs round up to the next micro-dollar. A response with no `usage` object is audited as `usage_missing` and does not move the token cap.
- If the local client disconnects mid-stream, the daemon keeps reading the upstream until 30 seconds have passed since the client left, or until 2 MiB have been read, whichever comes first. The deadline is checked on every underlying socket read, including the reads inside one TLS record. Streamed OpenAI-compatible requests are sent with `stream_options.include_usage` set to true, including when the client sent false or null.
- `exeat policy check` prints a warning when a client has a dollar cap that cannot move: no provider reports a cost, so no dollar limit is enforced. When a token cap is also set, the warning says only that cap is enforced. `exeat egress status` prints today's tokens and reported cost. Audit lines are `kind: egress` and never contain a body, a header, or a key. Shipped policies have no `clients` entry, so egress stays denied until you add one.

### Apple container and Docker

- Apple container is the Mac default only when `container system status` succeeds and `sudo exeat setup-firewall` has loaded pf anchor `exeat` with the bridge inet6 drop rules, and pf is enabled. Otherwise the default stays Docker. Linux keeps the host-bridge firewall. Docker Desktop uses an internal network and a forwarder, so the Mac does not need iptables. Podman is best-effort.
- Every apple sandbox start checks that the interface holding the sandbox gateway is the one the loaded anchor names. On a mismatch, auto-selected apple falls back to Docker. `--backend apple` fails with the same message. `exeat doctor` reports the check.
- `exeat run` exits with the agent's code. Apple container 1.7.1 has no exit code in `container inspect`; the sandbox writes it to a status file. Firewall drops and DNS lookups are audited once per key per 30 seconds, with the sandbox id.
- The forwarder channel token reaches the container through a 0600 env file, not argv. Audit and log files are created 0600 in 0700 directories.

### Mac app and install

- Menu bar app (MIT) for macOS 14 or later. First run is a local model: Ollama, a model picker, and a harness picker (Codex, Claude Code, Grok Build). Signed-in providers sit under "Also works with". The window uses the system accent and standard macOS colors. Pending approvals come first. The status item is the open door, with a count when requests wait, and a slash when the daemon is down.
- The app icon is an outline pass (a slot and an arrow). `AppIcon.icns` keeps simplified drawings at 16 and 32 px. `scripts/build-dmg.sh` copies that file into the disk image.
- `exeat --version` prints `exeat 0.1.0`. `install.sh` checks `SHA256SUMS` before it copies the binary. The release workflow builds macOS arm64 and x86_64, and Linux x86_64 and arm64, and attaches `Exeat-0.1.0.dmg`. The disk image is signed with Developer ID and notarized when that identity and the `exeat-notary` keychain profile are on the Mac. There is no installer package.
