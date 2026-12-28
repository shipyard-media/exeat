# Security model

exeat is a sandbox for a coding agent, not a claim that the host is safe from a kernel exploit. The host user who starts the daemon is trusted. Root on that host can read the secret file and the daemon's memory. The sandbox is not.

## What is enforced

- **Default deny.** A destination that is not listed in the policy is refused at the proxy and written to the JSONL log as `deny`. With `unlisted_sites: ask` (set in the shipped agent policies, and meant by a file that doesn't say), the person is asked instead, on ports 443 and 80 only, and only when an app or agent loop is reading the event stream to show the ask; a headless run is still refused at once. "Always Allow" adds the site (`linkedin.com`, covering its subdomains) to `allowed-sites.json` in the state directory, never to the policy file; only the host API can list or remove entries, and the sandbox has no route to add one. An allowed site is tunnelled without interception and gets no credential. IP literals, other ports, explicit `deny` rules, private and loopback answers, local-model runs, and any host on a site the policy already lists a host on (so `code.grok.com` next to `cli-chat-proxy.grok.com`, or `console.anthropic.com` next to `api.anthropic.com`) are never asked about or opened as an allowed site. The site name comes from a built-in heuristic, not the full public suffix list, and it errs toward a longer name, so a wrong guess asks again rather than allowing more.
- **Any site is the person's choice, never a file's.** `PUT /v1/access/new-sites` with `open` lets hosted runs open ordinary websites on ports 443 and 80 without asking. What it gives up: a page or file that tricks the agent can send what the agent can read to a site nobody approved. Deny rules, hosts on a site the policy lists, IP literals, private and loopback answers, other ports, credentials and local-model runs are not affected. Only the host API can set it, only for the Mac's owner, and `unlisted_sites: allow` in a file is still an error.
- **No raw IP egress.** Connecting to an IP literal is denied unless that exact address is an allow rule. Resolved public addresses are dialed only after the hostname is allowed. Private, loopback, link-local, and CGNAT answers are refused, which blocks the usual cloud metadata address and DNS rebinding onto the host network. `upstream: ollama` is the one loopback exception: the proxy dials exactly one port on `127.0.0.1` and writes the call to the audit log. The policy's `ollama` means port 11434. `ollama://127.0.0.1:<port>` pins that port in the file. `exeat local-server set` or `exeat run --server` moves the allowance to one other loopback port for the life of the setting (MLX on 8080, LM Studio on 1234). Every other port on that host stays denied. The URL must be `http://127.0.0.1` or `http://localhost`. The response is streamed with the same long idle timeout as Ollama, so a model load can sit quiet.
- **Credential hosts are port 443 only.** Sending the placeholder to that host on any other port is denied, so the real key is not offered to a lookalike port.
- **Injection is exact and host-scoped.** The proxy inserts the real secret only when the request host is the one bound to that secret and the header value is exactly `prefix + placeholder`. The same placeholder on any other header or host is a deny. The real value is not an input to the guest environment builder.
- **Response redaction is literal.** If an allowed upstream copies the secret into a response header or body, the proxy replaces that exact byte string with `[redacted]` before the bytes reach the sandbox. The audit writer does the same and, if a line would still contain a secret, replaces the whole line with a suppression record.
- **A person's own passwords and keys go one place each.** One typed on a card reaches the daemon sealed, is kept in the Keychain together with the sites it may go to, and is swapped in only on that exact host, on port 443, in that one header, for that person's sandboxes. For a command it is one variable of one run, asked about every time. No route returns a value. What this doesn't stop is in [docs/VAULT.md](docs/VAULT.md#what-still-could): above all, a command that is allowed one can read it.
- **The sandbox cannot approve itself.** Approve and deny are served on `127.0.0.1` and the Unix socket. The control port reachable from the container can only create an approval and wait.
- **Container hardening on Docker.** The sandbox is not privileged, drops all capabilities, sets `no-new-privileges`, gets a pid and memory limit, and has a read-only root. The engine socket and the secret file are rejected as mounts. IPv6 inside the container is turned off when the runtime accepts that sysctl.
- **Firewall, Linux.** For each sandbox network the daemon inserts `iptables` rules (waiting at most two seconds for the xtables lock) that drop forwarded traffic from the sandbox subnet and drop traffic from that subnet to the host except the proxy, the control port, and DNS. If those rules cannot be installed, the daemon exits and does not start a sandbox.
- **Firewall, Docker Desktop.** The agent joins only an internal network. A forwarder on that network also joins a normal network so it can dial `host.docker.internal` on the Mac. Forwarding is off and the forwarder has no `NET_ADMIN`, so it cannot route. Each connection begins with a session token that is not placed in the agent. Linux dockerd still uses a Unix-socket mount instead of that dial. The daemon on the host still does allow, deny, ask, key injection, and the JSONL log. A helper image installs iptables inside the Docker VM when the kernel accepts it. The agent container is never privileged. See `docs/DOCKER_DESKTOP.md`.
- **DNS.** The sandbox is pointed at a resolver that answers every name with TEST-NET `203.0.113.10` and does not recurse. Direct use of that address is dropped. Queries are audited as `deny` on the `dns` channel. In proxy-container mode the forwarder relays the query to that resolver; it does not answer from its own policy.

## Known limitations

These are real gaps. They are not blocked by the current code.

1. **Docker's embedded DNS.** On a user-defined network the container resolver is `127.0.0.11`, and `dockerd` forwards to the `--dns` address. We set that address to our non-recursive sink. If a future Docker release ignores `--dns` and falls back to the host resolver, names could leak through `dockerd`. Check with a packet capture on a new Docker version.
2. **Dropped packets reach the JSONL log only with a passwordless follower.** Traffic that never reaches the proxy (a client that clears `https_proxy` and dials an IP) is dropped by iptables or by the macOS pf anchor. The daemon copies those drops into the audit, one `firewall` line per source, destination, and port per 30 seconds, only when it can read them without a password: `tcpdump -i pflog0` through `sudo -n` on macOS, `dmesg -W` on Linux. Without that, the drops are still enforced and the daemon says once that they are not audited. The demo checks the dropped path separately.
3. **DNS sink address.** Clients that resolve a name and then connect to `203.0.113.10` are dropped, but the name itself was visible to the sink on the host. That is logged. It is not sent to a recursive resolver.
4. **Redaction is a literal string match.** Base64, splitting, encryption, or a slightly altered copy of the key will pass through. Use credential rules only for services you trust, and keep their methods narrow. An allowed model API can also be used to exfiltrate whatever the agent can read. The allow list is the control for that.
5. **git over SSH is not mediated.** Port 22 is not allowed through the firewall, so `git push git@github.com` fails closed instead of becoming an approval. HTTPS smart HTTP is the path that can be approved.
6. **Clients that pin a public CA fail closed.** Interception works only when the process trusts the exeat CA (`SSL_CERT_FILE` and the related variables the daemon sets). A binary that ignores those variables and also ignores the proxy cannot reach the network, but it also cannot be inspected.
7. **Policy is trusted.** Whoever can write the policy or the secrets file can allow a host or point an upstream at loopback. The sandbox cannot change either file.
8. **Host root is the trust boundary.** `/proc/<daemon>/mem` or a core dump can reveal keys. The proxy process stays on the host in both network modes. The forwarder container has no secrets, no policy, and no audit file; `docker inspect` of it does not contain them. The sockets it uses are mode `0600` in a `0700` directory mounted only into that container. Do not mount the secrets file into the sandbox; the backend refuses paths that end in `secrets.env` or `ca.key`.
9. **Podman.** The same CLI is used when `docker` is absent and `podman` is present. The firewall rules assume Docker's `DOCKER-USER` chain. Podman with netavark may need different rules. Treat Podman as best-effort until it has been run through `demo/demo.sh`.
10. **Apple `container` without the pf anchor is weaker than Docker, so it is refused.** Designed against release 1.7.1. The agent and the forwarder share one `--internal` network and the forwarder dials `192.168.220.1:17332` with a session token. `--internal` still routes to the host bridge, public TCP can leave when the Mac NATs the subnet ([apple/container issue 2062](https://github.com/apple/container/issues/2062)), and an IPv6 prefix can be assigned. `sudo exeat setup-firewall` loads pf anchor `exeat`, which allows that subnet to reach only TCP 17332, blocks every other host port, blocks forwarding off the subnet, and blocks `fd00:ea71::/64`. A Mac starts sandboxes on Apple container only when that anchor is active. Otherwise the daemon refuses to start; it never switches to Docker by itself. `exeat remove-firewall` removes the anchor. `exeat doctor` warns when `net.inet.ip.forwarding` or `net.inet6.ip6.forwarding` is on, which installing container enables. See `docs/APPLE_CONTAINER.md`.
11. **Container escape.** A kernel or runtime bug can leave this network policy behind. There is no second machine boundary.
12. **Approval identity.** Approvals are accepted from any client that can connect to the host API. Binding it to localhost and a `0600` socket is the access control. Do not publish that port.
13. **Docker Desktop gateway if the VM firewall helper fails.** An internal network has no default route, so a public IP is unreachable, but the bridge gateway address is on-link. The daemon closes that path with iptables inside the VM. If that helper cannot run (privileged containers disabled, or no `iptables` binary in the VM), the daemon still starts and logs the failure, and a connection to the gateway address may succeed. It does not reach the Mac's `127.0.0.1` or the approval API. Check with the `noproxy` curls in `docs/DOCKER_DESKTOP.md`. `host.docker.internal`, `gateway.docker.internal`, and `host.containers.internal` are pinned to `203.0.113.10` so Docker Desktop's `/etc/hosts` entries cannot name the host.

## Claude: an Anthropic API key

`exeat login claude` stores an Anthropic API key as `ANTHROPIC_API_KEY` in `~/.exeat/secrets.env` (mode 0600). The sandbox gets a placeholder. The proxy inserts the real key only on `api.anthropic.com` as `x-api-key`. Frontier egress uses the same key.

exeat does not extract, store, or proxy Claude.ai / Claude Code consumer OAuth tokens, including a leftover `CLAUDE_CODE_OAUTH_TOKEN` from an older install. A Claude Pro or Max subscription is used only by running the official `claude` CLI signed in through Anthropic's own first-party flow (`claude auth login --claudeai`) inside the sandbox. The CLI's auth files live in `~/.exeat/agent-auth/claude`, mounted as the sandbox home. Status checks use file metadata only. `/v1/sign-in/claude` offers the API key only. With only a leftover OAuth token stored, Anthropic egress returns 403 `subscription_token` and does not open a connection. API-key runs still deny `claude.ai` and `platform.claude.com`.

`exeat logout claude` removes the API key and any leftover consumer OAuth token from this Mac.

## Codex: an API key, a Codex access token, or a ChatGPT subscription in the sandbox

Codex runs with an OpenAI API key (`OPENAI_API_KEY`, also handed to Codex as `CODEX_API_KEY`) or a Codex access token (`CODEX_ACCESS_TOKEN`, `exeat login codex --access-token`). When both are stored, the access token wins; `exeat run --auth openai codex` uses the key for one run.

A Codex access token is made by an admin of a ChatGPT Business or Enterprise workspace, on its Access tokens page, with an expiry. It starts with `at-` and has no refresh token. How exeat holds it:

- It lives on this Mac only, in `~/.exeat/secrets.env`, mode 0600. `exeat login` refuses anything that does not start with `at-` and never prints the token.
- The sandbox gets a per-session placeholder that also starts with `at-`, so Codex treats it as an access token. The proxy swaps `Authorization: Bearer <placeholder>` for the real token only on `chatgpt.com` under `/backend-api/codex/` (and `GET /backend-api/wham/usage`), and on `auth.openai.com` only for `GET /api/accounts/v1/user-auth-credential/whoami`, the call Codex makes to look the token up. Every other path on those hosts is denied, so the token cannot reach the rest of ChatGPT.
- `exeat logout codex` removes it from this Mac. The token stays valid until it expires unless an admin revokes it.

Agent Identity tokens, which Codex also reads from `CODEX_ACCESS_TOKEN`, are not accepted.

A ChatGPT subscription uses the unmodified `codex` CLI inside the sandbox (`codex login --device-auth`). Auth files stay in `~/.exeat/agent-auth/codex`, mounted as the sandbox home. Status checks use file metadata only. exeat never reads, copies, stores, or proxies those tokens, and it never refreshes them on the host. The sandbox login is separate from Codex on this Mac, so the two do not share a refresh token. Subscription egress allows only `auth.openai.com`, `chatgpt.com`, and `api.openai.com`, with no key injection. API-key and access-token runs keep the previous path restrictions.

## Grok Build: a subscription or an API key

Grok Build (`grok`, https://docs.grok.com/build/overview) can use a Grok subscription or an xAI API key.

`exeat login grok --subscription` runs `grok login` with `GROK_HOME` set to `~/.exeat/grok`, and with xAI keys and Grok's own auth-provider variables removed from its environment. That sign-in belongs to exeat, apart from the Grok on your Mac. xAI refresh tokens are single-use, so sharing one login would sign one of them out. exeat checks the result and makes `~/.exeat/grok` 0700 and `auth.json` 0600.

The daemon reads `auth.json` and refreshes the access token on the host, five minutes before it expires. It finds the token endpoint from `https://auth.x.ai/.well-known/openid-configuration`, accepts only an `https://*.x.ai` endpoint with no port, and writes the rotated tokens back atomically, 0600. If a refresh fails, the token still in date is used until it expires; then the run fails and says to sign in again. The refresh token never leaves the host.

The sandbox never sees the token. Its image sets `GROK_AUTH_PROVIDER_COMMAND` to a small script that prints the session placeholder as Grok's external token, issuer `https://auth.x.ai`. The proxy swaps the placeholder for the real token only in `Authorization: Bearer` on `cli-chat-proxy.grok.com`, where a signed-in Grok sends its model calls. `auth.x.ai` and `code.grok.com` stay denied, so the sandbox cannot refresh or reach the account pages. The redactor knows the current token and the last few, so none appears in output or the audit log.

`exeat login grok` stores an xAI API key as `XAI_API_KEY` in `~/.exeat/secrets.env` (0600) without printing it; the proxy adds it only on `api.x.ai`. The image runs Grok with `--no-auto-update`, so it needs no install or update hosts.

## Antigravity (agy): a Gemini API key or a Google account in the sandbox

Google's Antigravity CLI (`agy`) runs with a Gemini API key. `exeat login agy` stores it as `GEMINI_API_KEY`. The image sets `"modelProvider": "gemini"` in agy's settings, which Google's documentation says makes agy use `GEMINI_API_KEY` (https://antigravity.google/docs/install). The proxy adds the key as `x-goog-api-key` only on `generativelanguage.googleapis.com`. API-key runs leave Google sign-in hosts denied.

A Google account subscription uses the unmodified CLI inside the sandbox (`agy login --no-browser`). Auth files stay in `~/.exeat/agent-auth/agy`. exeat never reads, copies, or proxies those tokens. Subscription settings omit `modelProvider`. Application Default Credentials (`AGY_ADC_AUTH=true`) and Advanced SSO are still not offered.

agy runs with `--dangerously-skip-permissions` in the sandbox, because nobody is there to answer its prompts; the sandbox, proxy, and approvals are the limits. The image downloads `agy` from Google's installer when it is built, and agy may try to update itself; the update host is not in the policy, so that is denied.

## The browser's own sandbox

`exeat mcp` runs its browser in a second sandbox, without the project folder, so nothing the agent runs shares a file system, a process list or a loopback address with the browser. Chromium is driven over a pipe and has no debugging port. The server that drives it listens on two Unix sockets in a 0700 folder.

A person can take the page for a sign-in or a check. Until they hand it back, every command of the agent's is refused and no picture is taken for it. What they type is sealed on their device to a one-time key of the daemon's, and the seal names the page and the site, so whatever carries it can neither read it nor use it elsewhere. The daemon opens it in memory and passes it to the browser. It isn't logged, and the audit log has only that a page was taken and given back.

After a sign-in the agent works in the person's account until the job ends, when the sandbox is removed with every cookie in it. Meanwhile it isn't given that site's cookies, what was typed is hidden from everything it reads, and a press that sends, books, changes or deletes something needs the person's yes to that press. This doesn't stop a website from showing the agent something private in its own words, or from acting on a press whose label says nothing about what it does.

## Signing in from the Mac app

The app on this Mac can save keys and tokens through `/v1/sign-in/{agent}`,
which only the host API serves (the Unix socket and the loopback port, with
the browser checks every host route has). The daemon writes them to the
secrets file with mode 0600 and loads them in place; the sandbox still gets
only placeholders. No response, log line or audit event carries a key: new
values are added to the audit log's suppression list when they are loaded.

The xAI account sign-in runs `grok login --device-auth` on the host with
exeat's Grok home, as `exeat login grok --subscription` does. Of what it
prints, only an https address on x.ai, grok.com or x.com and a short
capital-letter code are passed on; the rest is dropped unread.

## Local models

A run with a local model (`exeat run --ollama <tag>`, or `--server http://127.0.0.1:<port>`) gets no credential at all: no placeholder for any key or sign-in. The OpenAI and xAI secrets in the shipped policies are optional, so the daemon starts with an empty `secrets.env`. A hosted Codex or Grok run without its key is refused before a container starts. The sandbox reaches the model server only through the proxy, at exactly one `127.0.0.1` port. While that run is active, every other host is dropped from the policy the proxy uses, including GitHub and package registries, and every other port on the host is refused. The allow and the deny are audited. The shipped policies include the local route. Prompts and code then go to that server on this Mac and nowhere else.

exeat does not pull, store, or manage model files. `ollama pull` is your choice. The sandbox is denied `/api/pull`, `/api/push`, `/api/delete`, `/api/create`, and `/api/copy` on the local server; the denial is an audit line. An MLX server exeat starts (`exeat mlx start`) runs on the host, never in the sandbox, and the weights stay in the Hugging Face cache. Its output is a file in the state directory, not a pipe the daemon can close. exeat does not install `mlx-lm`. Ollama, MLX, and LM Studio are outside exeat's control: what they download and how they are configured are up to you. While a local-model sandbox is the active run, the policy the proxy uses has only `127.0.0.1` at that one port, including `POST /v1/messages`, `POST /v1/responses`, and `POST /v1/chat/completions`. Before the container starts, exeat probes those routes from the host. Claude Code needs `/v1/messages`, Codex needs `/v1/responses`, and Grok Build needs `/v1/chat/completions`. A missing route is refused and the error names it. `mlx_lm.server` has chat completions only. LM Studio and Ollama serve the others. exeat does not translate one API into another.

## GitHub connection

- The token is a GitHub App user token from the device flow, stored on the host at `~/.exeat/connections/github.json` (0600). The sandbox only ever sees a per-session placeholder in `GH_TOKEN`, and the proxy swaps the real token in on `github.com` and `api.github.com` only.
- GitHub limits the token to the repositories the person chose when installing the app, and to the app's permissions (contents, pull requests, read-only checks and statuses, no workflows). The proxy also refuses a repository outside that list.
- From a sandbox: reads pass, a push asks, opening a pull request or commenting asks. Merging, force pushing, deleting branches or repositories, approving reviews, and changing settings are refused. Merging happens only on the host API, when the person taps Merge.
- Tokens last eight hours and are refreshed on the host. A refreshed token is added to the audit log's redaction list at once.

## Git hooks and config

The project folder is mounted writable at `/work`, and a coding agent has to be able to commit. Without more, it could also plant something that runs on your Mac the next time you use git there: a script in `.git/hooks`, or a `.git/config` key that runs a command (`core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.pager`, `core.editor`, `core.askPass`, `core.gitProxy`, `credential.helper`, `gpg.program`, `sequence.editor`, an `alias` starting with `!`, `filter.*.clean/smudge/process`, `diff.*.command/textconv`, `merge.*.driver`, `mergetool`/`difftool` commands, `remote.*.receivepack/uploadpack/vcs`, `include.path` / `includeIf.*.path`, `core.worktree`, `extensions.worktreeConfig`, `pager.*`, and a few more). exeat stops that in two layers.

**Mounts.** When `<project>/.git` is a directory, `.git` is mounted at `/work/.git` as its own mount point, an empty read-only directory covers `/work/.git/hooks`, and `.git/config` is mounted read-only. Inside the sandbox, `git commit` works; writing a hook fails ("Read-only file system") and `git config` fails ("could not write config file .git/config: Resource busy"). So does `git push -u` after the push itself, because it records the upstream branch in the config; set the upstream on the host. On Docker, `mv .git` also fails (the mount point is busy). On Apple container 1.7.1 it succeeds, so the sandbox can rename the real `.git` away and put its own in its place; the second layer handles that.

**Guard.** Before the sandbox starts, the daemon snapshots `.git`: its identity (device and inode, or the contents of a `gitdir:` pointer file), every file under `.git/hooks` and `.git/modules/**/hooks` with its SHA-256 and exec bit, and the bytes of `.git/config`, `config.worktree`, and `.git/modules/**/config`. Private copies are kept in `~/.exeat/guard/<sandbox>/` (0700). Every second while the sandbox runs, and once more after it stops and before the session reads as exited, the daemon compares. It never runs git.

- A hook that was added, changed (contents or exec bit), or removed is moved to `~/.exeat/quarantine/<sandbox>/`, exec bits stripped, and the snapshot copy is put back.
- A config file whose new contents include one of the dangerous keys is copied to quarantine and the snapshot is written back in place. A harmless change (`git remote add`, `git config user.name` on the host) is accepted and becomes the new snapshot, so your own edits are never reverted.
- A `.git` that was renamed or replaced is found by inode among the project folder's entries (for example `.git.bak`), the impostor is moved to quarantine, and the original is renamed back. If the original cannot be found, the impostor is disarmed in place (hook exec bits removed, dangerous keys removed, copies in quarantine) and a warning is raised.
- A `.git` that appears where there was none is disarmed the same way. A project whose `.git` is a pointer file (a worktree or submodule checkout) gets no mounts, since git inside the sandbox cannot reach its git dir anyway; the session carries a warning and the guard restores the pointer if it changes.

Nothing is deleted: what the guard removes goes to quarantine. Each action is an audit line on the `gitguard` channel with decision `tamper`, counted as `git_tamper` in `/v1/stats`, and shown in the Mac app's feed and on the session card.

What this does not cover:

- Other files the sandbox can write that your Mac may run later: `package.json` scripts, a `Makefile`, `.envrc`, editor and IDE task files, `.vscode/`, shell rc files kept in the project, test fixtures. Review a diff before you run what the agent changed.
- `.git/info/attributes` (and `.gitattributes`) can name a filter that your own global git config defines, such as git-lfs. The guard does not touch your global config, so that filter would run with paths the agent chose.
- On Apple container there is up to about a second between a change and the guard putting it back. A git command you run on the host in that second could see the planted hook or config. Docker does not have this window for hooks and config, because the mounts already refuse the write.

## Reporting

Report a vulnerability through GitHub private vulnerability reporting on [shipyard-media/exeat](https://github.com/shipyard-media/exeat/security): open the Security tab and choose Report a vulnerability. Do not open a public issue, and do not send the report to an email address.

Describe the request the sandbox can make and where the secret or the packet ends up. Do not include a live key. The gaps already known are the list above.
