# Daemon API

The human API is HTTP/1.1 on `127.0.0.1` and on the Unix socket `~/.exeat/exeat.sock` (mode `0600`). Both listeners use the same routes, except `/v1/egress`, which is only on the Unix socket. The Mac app uses the socket. The sandbox has a different listener that can only create an approval and wait for it.

Responses are JSON unless noted. A non-2xx body is `{"error":"..."}`, except egress, whose error object is documented below.

## Family members (`X-Exeat-Person`)

On a Mac that a family shares, each family member's agent (a planloopd space) sends
`X-Exeat-Person: p_…` with every request on the host socket, and `exeat mcp` sends the same
when `EXEAT_PERSON` is set. The Mac's owner sends none. It is a label from a trusted caller on
the 0600 socket, not a secret. With it:

- A sandbox started by the request records `person` (`GET /v1/sessions` shows it).
- `GET /v1/approvals` lists only the asker's own (an approval is its sandbox's person's; one
  from no sandbox is the owner's), each with `person` when it isn't the owner's. Approving or
  denying someone else's answers 404. A family member's `always` answers once: the allowed
  sites, Always Allow installs and hosts are the owner's to change.
- Egress use is counted toward the family's one daily limit as before, and also under
  `<client>@<person>`; `GET /v1/usage` adds `person` (who asked) and `people` (each member's
  tokens today by client).
- Deny by default: a family member reaches only the shared reads (`GET` of `/v1/health`,
  `/v1/setup`, `/v1/addons`, `/v1/sites`, `/v1/installs`, `/v1/usage`, `/v1/ollama`,
  `/v1/local-server`, `/v1/mlx`, `/v1/approvals`, `/v1/sessions`, `/v1/events`), answering
  approvals, starting sessions and runs, their own `/v1/sign-in/…`, and their own sandboxes' `/v1/sessions/{id}`,
  `…/log` (read or remove), `…/stop`, `…/exec`, `…/install`, `…/sites`, `…/secret` and `…/secrets` (anyone else's answers 404), and their own `/v1/vault`. Every other
  route, including any added later, answers 403 `owner_only`: for example the daily limit,
  removing allowed sites and installs, add-ons other than a plan's own tool (below), `/v1/keys`, all of `/v1/connections…` (GitHub, Google,
  connectors), the audit, decisions and stats, and the local model servers. `GET /v1/sessions`
  and `GET /v1/events` show a family member only their own sandboxes.
- Egress for a family member is model and search providers only, on API keys: the owner's
  GitHub, Google and connectors (`/v1/egress/github/…`, `/v1/egress/google/…`,
  `/v1/egress/mcp/…`) and any other egress route answer 403 `owner_only`. A family member's sandbox never
  gets the GitHub token: the guest gets no `GH_TOKEN`, and the proxy refuses to inject it.
- Each person signs in to their own plans at `/v1/sign-in/{agent}` (health capability
  `person_sign_in`). A family member is offered the account sign-ins alone (Claude, ChatGPT,
  Google and xAI accounts; an API key or a pasted token answers 400), and sees, finishes,
  cancels and removes only their own: two people can sign in to the same agent at once. The
  owner's stay in `agent-auth/<agent>` and `grok/`; a family member's are laid out the same way
  under `people/<id>/` in the state directory (mode 0700).
- A coding agent started for a family member who is signed in to it runs on that sign-in, also
  when the request names no `auth`, so the family's key isn't spent. `auth: subscription` (also
  for `grok`, for them) without a sign-in of their own answers 403: neither anyone else's sign-in
  nor a key is used in its place. With no sign-in and no `auth`, the family's API keys work as
  before. The proxy sends a sandbox's Grok requests with its own person's account, or refuses them.
- `GET /v1/setup` and `GET /v1/addons` answer a family member with `person` (their id) and their
  own `subscription_signed_in` for each agent, `grok` included, and leave out the owner's
  accounts. An exeat without `person` in the answer is reporting the owner's.
- A family member may add the tool a plan of theirs signs in with: `POST /v1/addons` with exactly
  `{"name": "claude"}`, `codex` or `agy`. One that is already here is left alone (200). Every
  other add-on, recipe, update and removal stays the owner's (403 `owner_only`).
- `DELETE /v1/people/{id}` (the owner) stops that person's sandboxes and sign-ins under way and
  removes their sign-ins from this Mac: `{"person": "p_…", "removed": true}`.
- A run can't mount a folder that holds sign-ins.

## `GET /v1/health`

```json
{
  "ok": true,
  "name": "exeat",
  "session": "ses_123",
  "proxy": "http://172.19.0.1:35805",
  "audit": "/Users/me/.exeat/audit.jsonl",
  "policy": "/Users/me/.exeat/claude.yaml",
  "socket": "/Users/me/.exeat/exeat.sock",
  "capabilities": ["egress.v1", "mcp_bridge", "github_egress", "search_egress", "subscription_login", "google_egress", "mcp_egress", "person_sign_in", "access"],
  "egress": { "providers": ["anthropic", "openai"], "clients": { "planloopd": ["openai"] } }
}
```

`proxy` is omitted until a container network exists. `capabilities` lists `egress.v1`, `mcp_bridge`, `github_egress`, `search_egress`, `subscription_login`, and `google_egress`. `egress.providers` lists the providers that have a credential egress can send (`anthropic`, `brave`, `exa`, `gemini`, `groq`, `openai`, `openrouter`, `tavily`, `xai`), and is empty when none do. Anthropic is listed only when `ANTHROPIC_API_KEY` is set. A Claude subscription token alone does not count. `egress.clients` lists the providers each client may use, by the policy and `/v1/access`, whether or not they have a credential. Existing fields are unchanged.

## Frontier egress (`/v1/egress`)

A trusted local client such as planloopd calls Anthropic, Brave Search, Exa, Google Gemini, Groq, OpenAI, OpenRouter, Tavily, or xAI through the daemon without holding the real keys. These routes exist only on the daemon Unix socket `~/.exeat/exeat.sock`. The sandbox control port and every TCP listener, including `127.0.0.1`, answer `404` for `/v1/egress/*`. `api.groq.com`, `openrouter.ai`, `api.tavily.com`, `api.exa.ai`, and `api.search.brave.com` are not on any sandbox host list; only this egress path dials them.

`x-exeat-client` names the caller (`planloopd`). `skipperd` is a deprecated alias for that same policy. A missing header is client `unknown`. The tag is advisory: the socket is mode `0600`, so only the same user can connect.

TODO: an optional per-client token file `~/.exeat/clients/<name>.token` would require a secret the client holds, instead of trusting the header. That file is not implemented.

### Routes

- `POST /v1/egress/{provider}/{path...}`
- `GET /v1/egress/{provider}/v1/models`
- `GET /v1/egress/brave/res/v1/web/search` (query string forwarded, for example `?q=tide&count=2`)

| provider | upstream origin | allowed paths |
| --- | --- | --- |
| `anthropic` | `https://api.anthropic.com` | `v1/messages`, `v1/messages/count_tokens`, `v1/models` |
| `brave` | `https://api.search.brave.com` | `res/v1/web/search` |
| `exa` | `https://api.exa.ai` | `search` |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta/openai` | `v1/chat/completions`, `v1/models` |
| `groq` | `https://api.groq.com/openai/v1` | `v1/chat/completions`, `v1/models` |
| `openrouter` | `https://openrouter.ai/api/v1` | `v1/chat/completions`, `v1/models` |
| `openai` | `https://api.openai.com` | `v1/chat/completions`, `v1/responses`, `v1/models` |
| `tavily` | `https://api.tavily.com` | `search` |
| `xai` | `https://api.x.ai` | `v1/chat/completions`, `v1/responses`, `v1/messages`, `v1/models` |

Groq and OpenRouter use the same chat-completions request, response, and usage fields as OpenAI. For Groq the client path is `/v1/egress/groq/v1/chat/completions`. The daemon sends that as `POST /openai/v1/chat/completions` with `Host: api.groq.com`, which is `https://api.groq.com/openai/v1/chat/completions`. A client's OpenAI-compatible base URL on this socket is `http://exeat/v1/egress/groq/v1`. For OpenRouter the client path is `/v1/egress/openrouter/v1/chat/completions`. The daemon sends that as `POST /api/v1/chat/completions` with `Host: openrouter.ai`, which is `https://openrouter.ai/api/v1/chat/completions`. A client's OpenAI-compatible base URL on this socket is `http://exeat/v1/egress/openrouter/v1`. Gemini's OpenAI-compatible API has no `v1` segment: the client path `/v1/egress/gemini/v1/chat/completions` is sent as `POST /v1beta/openai/chat/completions` with `Host: generativelanguage.googleapis.com`. A client's base URL on this socket is `http://exeat/v1/egress/gemini/v1`.

`POST` is allowed on every path in that list except Brave search. `GET` is allowed for `v1/models` and for Brave `res/v1/web/search`. Tavily and Exa search are `POST /v1/egress/tavily/search` and `POST /v1/egress/exa/search`. The upstream host comes only from this table. The client's `Host` header is ignored. An absolute URL, a `..` segment, or percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`) is `403 path_not_allowed`. Any other path is `403 path_not_allowed`. A Brave query string is forwarded unchanged when it uses the same safe character set as the other egress routes, including `,` in a value such as `result_filter=web,news`.

### Credential the client sends

The placeholder must match exactly. The daemon strips it and injects the real API credential from the same secrets file and the same header rewrite the sandbox proxy uses. For Anthropic, egress sends `ANTHROPIC_API_KEY` as `x-api-key`.

A leftover Claude consumer OAuth token is not sent. `exeat login claude` stores `ANTHROPIC_API_KEY`. Egress injects that key as `x-api-key`. With only a leftover `CLAUDE_CODE_OAUTH_TOKEN` in `secrets.env`, the call is `403 subscription_token` and the daemon does not connect.

| provider | header the client sends |
| --- | --- |
| `anthropic` | `x-api-key: exeat-egress-anthropic-placeholder` |
| `brave` | `X-Subscription-Token: exeat-egress-brave-placeholder` |
| `exa` | `x-api-key: exeat-egress-exa-placeholder` |
| `gemini` | `Authorization: Bearer exeat-egress-gemini-placeholder` |
| `groq` | `Authorization: Bearer exeat-egress-groq-placeholder` |
| `openrouter` | `Authorization: Bearer exeat-egress-openrouter-placeholder` |
| `openai` | `Authorization: Bearer exeat-egress-openai-placeholder` |
| `tavily` | `Authorization: Bearer exeat-egress-tavily-placeholder` |
| `xai` | `Authorization: Bearer exeat-egress-xai-placeholder` |

The real Groq key is `GROQ_API_KEY` in `~/.exeat/secrets.env` (mode `0600`), one `KEY=value` line, the same file as `OPENAI_API_KEY`. The real OpenRouter key is `OPENROUTER_API_KEY` in that same file, and the Gemini key is `GEMINI_API_KEY` (`exeat login agy` stores it). Search keys are `TAVILY_API_KEY`, `EXA_API_KEY`, and `BRAVE_SEARCH_API_KEY`. The daemon policy also needs a secret that binds each variable to its host (`api.groq.com`, `openrouter.ai`, `generativelanguage.googleapis.com`, `api.tavily.com`, `api.exa.ai`, `api.search.brave.com`). Egress sends the key in the header that secret names. Google documents `Authorization: Bearer` for its OpenAI-compatible API, so bind the Gemini key that way for egress; `policies/agy.yaml` binds it as `x-goog-api-key` for agy in the sandbox. Without it the call is `403 no_upstream_key`. The daemon adds the binding for a search service itself when a client may use it and the policy binds neither its host nor its variable. `exeat init` writes commented `GROQ_API_KEY=`, `OPENROUTER_API_KEY=`, `TAVILY_API_KEY=`, `EXA_API_KEY=`, and `BRAVE_SEARCH_API_KEY=` lines; it does not fill the values, and `exeat login grok` is the xAI key, not any of these.

```yaml
secrets:
  - id: groq
    env: GROQ_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [api.groq.com]
    optional: true
  - id: openrouter
    env: OPENROUTER_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [openrouter.ai]
    optional: true
  - id: gemini
    env: GEMINI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [generativelanguage.googleapis.com]
    optional: true
  - id: tavily
    env: TAVILY_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [api.tavily.com]
    optional: true
  - id: exa
    env: EXA_API_KEY
    header: x-api-key
    hosts: [api.exa.ai]
    optional: true
  - id: brave
    env: BRAVE_SEARCH_API_KEY
    header: x-subscription-token
    hosts: [api.search.brave.com]
    optional: true
```

```
GROQ_API_KEY=gsk_...
OPENROUTER_API_KEY=sk-or-...
GEMINI_API_KEY=AIza...
TAVILY_API_KEY=tvly-...
EXA_API_KEY=...
BRAVE_SEARCH_API_KEY=...
```

Anything else is `403 bad_credential`. `x-exeat-client` is stripped before the upstream request. These headers are forwarded: `anthropic-version`, `anthropic-beta`, `content-type`, `accept`, `openai-beta`.

### Policy

Default deny. Clients are not in the shipped policies; copy this into the policy you pass to `exeat daemon` when you want egress. A client with no entry is `403 client_not_allowed`. A provider not in that client's list is `403 provider_not_allowed`. The JSON body's `model` must match one of the globs (`*` any run, `?` one character) or the call is `403 model_not_allowed`. `GET .../v1/models` and the search providers (`tavily`, `exa`, `brave`) skip the model check. No real key for that provider is `403 no_upstream_key`.

```yaml
clients:
  planloopd:
    providers: [anthropic, brave, exa, github, groq, openai, openrouter, tavily, xai]
    models: ["claude-*", "gpt-*", "grok-*", "qwen/*"]
    daily_token_cap: 2000000
    daily_cost_cap_usd: 20
```

### Denials and caps

`403` body, `Content-Type: application/json`:

```json
{"error":{"type":"egress_denied","code":"bad_credential","message":"egress credential did not match"}}
```

`code` is one of `bad_credential`, `unknown_provider`, `client_not_allowed`, `provider_not_allowed`, `model_not_allowed`, `path_not_allowed`, `no_upstream_key`, `subscription_token`. `message` is human text and never contains a key. `subscription_token` means Anthropic egress has a Claude subscription token and no API key:

```json
{"error":{"type":"egress_denied","code":"subscription_token","message":"exeat does not proxy a Claude consumer OAuth token. Store an Anthropic API key: `exeat login claude`."}}
```

Caps are per client, per day on the computer's own clock (midnight to midnight, local time), and are stored under the state directory in `egress-usage.json` (mode `0600`) so they survive a daemon restart. An app can change the token limit, or raise it for today, with `PUT /v1/usage/limit` and `POST /v1/usage/raise`; that replaces `daily_token_cap` without editing the policy. The check happens before the request is forwarded. When `used >= limit`, the response is `429` with `Retry-After` set to the seconds until the next local midnight:

```json
{"error":{"type":"egress_cap_exceeded","code":"daily_tokens","limit":2000000,"used":2000000,"resets_at":"2026-12-12T00:00:00Z"}}
```

`code` is `daily_tokens` or `daily_cost`. `daily_token_cap` is the limit that always applies. Tokens are input plus output. Anthropic cache-creation and cache-read tokens are counted with input. A token cap that is already spent is reported before a cost cap.

`daily_cost_cap_usd` counts only a dollar cost the upstream reports itself. OpenRouter sends that as `usage.cost` (USD) on the JSON body and on the final SSE chunk. The usage-accounting docs say this needs no request flag, and `usage: {include: true}` is deprecated and ignored, so exeat does not rewrite the body to add it. A reported cost rounds up to the next micro-dollar, so a fraction of one still counts. A string, negative, or non-finite `cost` is ignored. Anthropic, Groq, OpenAI, and xAI do not report a dollar cost. A call with no `usage.cost` does not move the dollar cap. The policy still loads. At startup the daemon warns, and `/v1/health` lists the warning, when a dollar cap does not cover every call: if none of the client's providers report a cost and it also has no `daily_token_cap`, the warning says no dollar limit is enforced for that client; if it has a token cap, only that cap is enforced; if it mixes OpenRouter with a provider that does not report cost, those other calls do not add dollars. The same lines are printed by `exeat policy check`.

Usage is taken from a non-streaming JSON `usage` object, and from SSE as it streams: Anthropic `message_start` / `message_delta`, the final OpenAI, Groq, OpenRouter, or xAI chunk (`prompt_tokens` and `completion_tokens`, and `cost` when present), and a Responses `response.completed` event. An SSE response is written onward as the bytes arrive, flushed per chunk. The usage parse does not change those bytes. A body with no `usage` object, including an error body or a stream whose final chunk never arrives while the client is still connected, does not move the token cap. That allow is audited with `code` `usage_missing`. `GET .../v1/models` is not, because it is not a completion. A streamed OpenAI-compatible request (`openai`, `groq`, `openrouter`, `xai` on `v1/chat/completions`) is sent with `stream_options.include_usage: true`. A missing value, `false`, or `null` is replaced; other `stream_options` keys are kept. Anthropic messages are not rewritten. If the local client disconnects during the response, the daemon keeps reading the upstream until 30 seconds have passed since the client left, or until 2 MiB have been read, whichever comes first. That deadline is checked on every underlying socket read, including the reads rustls makes while assembling one TLS record, so one slow record cannot run past it. A final usage chunk that arrives inside that window still counts.

An upstream HTTP error is forwarded with its status and body unchanged. If the daemon cannot connect, the response is `502`:

```json
{"error":{"type":"egress_upstream","code":"connect_failed","message":"could not connect to api.openai.com"}}
```

### Audit

Each request appends one line to `audit.jsonl` and to `GET /v1/events`. `kind` and `channel` are `egress`. The line has `ts`, `client`, `provider`, `path`, `model`, `status`, `input_tokens`, `output_tokens`, `decision` (`allow`, `deny`, or `cap`), and `code` when the call was denied or capped. `cost_usd` is present only when the upstream reported `usage.cost` as a number. It is stored as micro-dollars, rounded up, and written as a JSON number (`0.0000077` is `0.000008`). When the provider did not report a cost, the field is omitted. An allow whose body had no `usage` object has `code` `usage_missing`. Search responses are not completions, so a Tavily, Exa, or Brave allow does not use that code and does not move the token or dollar cap. A connect failure is `decision` `deny` and `code` `connect_failed` with `status` 502. Bodies, headers, and keys are never written. `exeat egress status` prints today's token totals and the sum of reported upstream cost. A reported cost of zero prints as `$0`, which is also what a day of unreported calls looks like.

```sh
curl --unix-socket ~/.exeat/exeat.sock \
  -H "authorization: Bearer exeat-egress-openai-placeholder" \
  -H "x-exeat-client: planloopd" \
  -H "content-type: application/json" \
  -d '{"model":"gpt-4o","messages":[]}' \
  http://exeat/v1/egress/openai/v1/chat/completions
```

Groq, on the same socket, with the placeholder above and `GROQ_API_KEY` in `~/.exeat/secrets.env`:

```sh
curl --unix-socket ~/.exeat/exeat.sock \
  -H "authorization: Bearer exeat-egress-groq-placeholder" \
  -H "x-exeat-client: planloopd" \
  -H "content-type: application/json" \
  -d '{"model":"qwen/qwen-2.5-7b-instruct","messages":[]}' \
  http://exeat/v1/egress/groq/v1/chat/completions
```

OpenRouter, on the same socket, with `OPENROUTER_API_KEY` in `~/.exeat/secrets.env`:

```sh
curl --unix-socket ~/.exeat/exeat.sock \
  -H "authorization: Bearer exeat-egress-openrouter-placeholder" \
  -H "x-exeat-client: planloopd" \
  -H "content-type: application/json" \
  -d '{"model":"qwen/qwen-2.5-7b-instruct","messages":[]}' \
  http://exeat/v1/egress/openrouter/v1/chat/completions
```

Tavily, Exa, and Brave Search, on the same socket. The client never holds the real key:

```sh
curl --unix-socket ~/.exeat/exeat.sock \
  -H "authorization: Bearer exeat-egress-tavily-placeholder" \
  -H "x-exeat-client: planloopd" \
  -H "content-type: application/json" \
  -d '{"query":"tide"}' \
  http://exeat/v1/egress/tavily/search
```

```sh
curl --unix-socket ~/.exeat/exeat.sock \
  -H "x-api-key: exeat-egress-exa-placeholder" \
  -H "x-exeat-client: planloopd" \
  -H "content-type: application/json" \
  -d '{"query":"tide"}' \
  http://exeat/v1/egress/exa/search
```

```sh
curl --unix-socket ~/.exeat/exeat.sock \
  -H "X-Subscription-Token: exeat-egress-brave-placeholder" \
  -H "x-exeat-client: planloopd" \
  -H "accept: application/json" \
  "http://exeat/v1/egress/brave/res/v1/web/search?q=tide&count=2"
```

## GitHub egress (`/v1/egress/github`)

A local client reads GitHub repositories, orgs, issues, pull requests, and Projects v2 through the daemon without holding a GitHub token and without calling `https://api.github.com` itself. These routes exist only on the daemon Unix socket `~/.exeat/exeat.sock`. The sandbox control port and every TCP listener, including `127.0.0.1`, answer `404` for `/v1/egress/*`.

The client sends `Authorization: Bearer exeat-egress-github-placeholder` and `x-exeat-client`. The daemon checks that placeholder exactly, strips it, and injects a real GitHub bearer token. The placeholder on any other value is `403 bad_credential`. The policy `clients` table must list the caller and include `github` in `providers`; otherwise the call is `403 client_not_allowed` or `403 provider_not_allowed`. The upstream host is always `api.github.com`. The client's `Host` header is ignored.

### Routes

- `GET /v1/egress/github/<rest-path>` with the query string forwarded unchanged. Examples: `GET /v1/egress/github/users/acme/orgs?per_page=100`, `GET /v1/egress/github/orgs/acme/projectsV2/1/items?per_page=100&after=p2`, `GET /v1/egress/github/repos/owner/repo/issues?state=open`, `GET /v1/egress/github/user`.
- `POST /v1/egress/github/graphql` with a JSON body, for read-only GraphQL queries (Projects v2, orgs, repos, issues, pull requests). The body may contain only `query`, `variables`, and `operationName`. Duplicate keys and unknown fields are `403`. The daemon forwards a canonical re-serialization of that envelope, not the raw bytes. A query string on this route is `403`.

`PUT`, `PATCH`, `DELETE`, `HEAD`, `GET /v1/egress/github/graphql`, and `POST` to any path other than `/graphql` are `403`. An absolute URL, a `..` segment, invalid percent-encoding, or a malformed rest path is `403 path_not_allowed`. Path segments are percent-decoded before classification, so `/%72epos/...` is treated as `/repos/...`.

### Credential the daemon injects

The daemon prefers the connected GitHub App user token (`crates/exeat-daemon/src/github.rs`), refreshing it when it is about to expire. If that connection is not signed in, it falls back to `GITHUB_TOKEN` from `secrets.env`, or to a policy secret bound to `api.github.com`. If neither credential is available, the call is `403 no_upstream_key` with the same `egress_denied` body as the other egress providers. The real token is never written to a response, a header, an audit line, or an error.

### Read-only gate

Every request, REST and GraphQL, is classified with `exeat_core::github::classify` (`inspect: github-api`) before the daemon dials GitHub. Only `GithubCall::Read` is forwarded. A GraphQL document that contains any `mutation` or `subscription` operation, a non-read REST call, and a malformed or ambiguous GraphQL payload are `403` at the daemon. When the GitHub App connection has a chosen-repository list, a path under `/repos/{owner}/{repo}/…` for a repository that was not chosen is refused, `/repositories/…` is refused, and GraphQL is refused because a query cannot be proven to stay inside that list. User, org, and project reads stay allowed.

### Headers and pagination

These request headers are forwarded: `accept`, `content-type`, `x-github-api-version`, `user-agent`. If the client sent no `User-Agent`, the daemon sets `User-Agent: exeat`, because the GitHub API requires one. The daemon always sends `Accept-Encoding: identity` and does not forward a client `Accept-Encoding`. If GitHub still returns `Content-Encoding`, known encodings are decompressed before redaction; an unknown or corrupt encoding fails closed. Response headers needed for pagination and rate limits are kept, including `link`, `content-type`, `etag`, and `x-ratelimit-*`. Hop-by-hop headers are stripped. The status reason phrase is redacted with the same needles as the body. GitHub JSON is not treated as model usage: token and dollar caps do not move, and the audit line is not marked `usage_missing`. Redirects are returned as-is and are not followed.

```sh
curl --unix-socket ~/.exeat/exeat.sock \
  -H "authorization: Bearer exeat-egress-github-placeholder" \
  -H "x-exeat-client: planloopd" \
  -H "accept: application/vnd.github+json" \
  "http://exeat/v1/egress/github/repos/owner/repo/issues?state=open"
```

## Google egress (`/v1/egress/google`)

A local client reads and writes Gmail and Google Calendar for the connected Google account without holding a Google token. Like GitHub egress, these routes exist only on the daemon Unix socket.

The client sends `Authorization: Bearer exeat-egress-google-placeholder` and `x-exeat-client`. The policy `clients` entry must include `google` in `providers`. The daemon injects the Google connection's token (refreshed when it is about to expire, and once more after a `401`). Not connected, or signed out by Google, is `403 no_upstream_key`. A service the person unticked on Google's consent page is `403 not_granted`.

- `/v1/egress/google/gmail/<rest>` goes to `https://gmail.googleapis.com/gmail/v1/users/me/<rest>`.
- `/v1/egress/google/calendar/<rest>` goes to `https://www.googleapis.com/calendar/v3/<rest>`.

Allowed, everything else is `403 path_not_allowed` before the daemon dials Google:

| Service | Calls |
| --- | --- |
| Gmail | `GET` `profile`, `labels`, `messages`, `messages/{id}`, `messages/{id}/attachments/{id}`, `threads`, `threads/{id}`, `drafts`, `drafts/{id}`. `POST drafts`, `PUT`/`DELETE drafts/{id}`. `POST drafts/send`, `POST messages/send`. `POST messages/{id}` or `threads/{id}` `/trash`, `/untrash`, `/modify`. |
| Calendar | `GET calendars/{cal}/events`, `GET calendars/{cal}/events/{id}`. `POST calendars/{cal}/events`. `PUT`/`PATCH`/`DELETE calendars/{cal}/events/{id}`. |

Refused on purpose: permanent delete (`DELETE messages/…`, `batchDelete`), `import`/`insert`, filters, forwarding, delegates and other `settings`, watch channels, calendar sharing (`acl`), creating or clearing calendars, and moving events. The query string is forwarded. Only `accept`, `content-type`, and `user-agent` are passed on. Responses are redacted like GitHub egress.

exeat does not ask the person before a send or a change. planloopd does: its Google send, trash and calendar tools are built-in approvals that config can make stricter but never looser.

### The Google connection (`/v1/connections/google`)

Host API only. See `docs/GOOGLE_OAUTH.md` for registering Shipyard's Google sign-in.

- `GET /v1/connections/google`: `state` is `not_set_up`, `not_connected`, `signing_in`, `connected`, or `needs_sign_in`, with `account` (the email), `mail` and `calendar` (what Google granted). Never a token.
- `POST /v1/connections/google/sign-in`: adds `sign_in.auth_url` (open it in the system sign-in sheet) and `sign_in.callback_scheme`. The link carries a one-time `state` and a PKCE challenge; the verifier stays in the daemon. Good for 10 minutes.
- `POST /v1/connections/google/sign-in/finish` with `{"callback_url": "<the address Google sent the app back to>"}`. The daemon checks `state` and trades the code itself. A wrong `state` or a cancel on Google ends the sign-in with `error` set.
- `DELETE /v1/connections/google/sign-in`: stop waiting.
- `DELETE /v1/connections/google`: forget the tokens on this Mac and ask Google to revoke them.

`GET /v1/connections` lists both GitHub and Google.

### Local rig

`planloop_e2e` runs this daemon's API router and egress handler in-process and answers providers with a mock, so another project's CI can open the Unix socket without a container engine. The upstream override would redirect provider traffic, so the rig is not in a normal or release build. Build it with the `test-harness` feature:

```sh
cargo build -p exeat-daemon --example planloop_e2e --features test-harness
./target/debug/examples/planloop_e2e "$STATE_DIR" policy.yaml secrets.env
```

It prints `READY <socket path>`. A request to `/v1/egress` on that socket is recorded in `$STATE_DIR/upstream.jsonl` as `injected_credential_ok`, with header names only. The credential value is not written.

## Remote MCP egress (`/v1/egress/mcp`)

A trusted local client (planloopd) talks to a remote MCP server over the
Streamable HTTP transport without holding its token. The person adds the
server first (see [Remote MCP servers](#remote-mcp-servers-v1connectionsmcp)).

### Routes

`POST`, `GET` and `DELETE /v1/egress/mcp/{name}`, on the host Unix socket only.
The path is exactly that: no extra segments and no query. A TCP listener
answers 404.

### Credential

The client sends `Authorization: Bearer exeat-egress-mcp-placeholder` exactly
once. The daemon strips it and sends `Authorization: Bearer <token>` when the
server has a token, and no `Authorization` header when it does not. The policy
`clients` table must list the caller with `mcp` in `providers`.

### Headers and bodies

Only `content-type`, `accept`, `mcp-session-id`, `mcp-protocol-version` and
`last-event-id` go upstream, with the stored host as `Host`. Only
`content-type`, `mcp-session-id`, `mcp-protocol-version`, `retry-after` and
`www-authenticate` come back. Interim `1xx` answers are skipped. A JSON body is
read whole, redacted and sent with its `Content-Length`; one cut short (early
close, or a broken chunked framing) is a `502 connect_failed`, never a short
`200`. A `text/event-stream` body is sent event by event, each redacted, and is
close-delimited. A chunk-size line longer than 8 KiB ends the request. The upstream must resolve to a public
address. Calls do not move token or dollar caps.

### Denials

`403` with `bad_credential`, `client_not_allowed`, `provider_not_allowed`,
`unknown_provider` (no server by that name), `path_not_allowed` (another
method or path) or `needs_sign_in` (the server wants the person to sign in, or
to sign in again). `502 connect_failed` when the server cannot be reached.

`kip_food` is a server exeat already has the address of (Square's ordering server, for Kip's
menus and pickup baskets): it needs no token, isn't listed, and the name can't be given to
another server.

## Remote MCP servers (`/v1/connections/mcp`)

Host API only.

- `GET /v1/connections/mcp`: `{"servers": [{"name", "title", "url", "host", "has_token", "signed_in", "needs_sign_in", "added"}], "services": [{"id", "title", "about", "host"}]}`. Never a token. `services` is the built-in list a person can pick from; `title` is set for a server that came from it.
- `PUT /v1/connections/mcp/{name}`: `{"url": "https://mcp.example.com/mcp", "token": "…"}`. The name is a lowercase letter, then up to 31 lowercase letters, digits or `_`. The address must be `https://` with a host name (no IP literal, `localhost` or `.local`). Leave `token` out to keep the current one while the address stays the same; send `""` or `null` to clear it. A token is 12 to 8192 printable characters with no spaces; every token is redacted daemon-wide, and one replaced or removed stays redacted until the daemon restarts. A hand-edited `mcp-remotes.json` goes through the same checks when it is read. At most 32 servers.
- `DELETE /v1/connections/mcp/{name}`. A sign-in is also ended at the service, when it says how (RFC 7009).

### Signing in on the service's page

- `POST /v1/connections/mcp/{name}/sign-in` with `{"redirect_uri": "http://localhost:<port>/callback"}`. `{name}` is a service on the built-in list or a server already kept; no other address can be given. The answer is the list above with `sign_in.auth_url`, the page to open, or without `sign_in` when the server needs no sign-in. The app listens on that port, on the device that shows the page.
- `POST /v1/connections/mcp/{name}/sign-in/finish` with `{"callback_url": "…"}`, the whole address the browser was sent back to. exeat checks it and trades the code; a service from the list is added now. One try per sign-in, within 15 minutes.
- `DELETE /v1/connections/mcp/{name}/sign-in` forgets a sign-in the person gave up on.

A sign-in that can't go on is a `409` whose `error` is a sentence for the person. exeat follows the MCP authorization specification (2026-07-28): protected resource metadata, authorization server metadata with its `issuer` checked, dynamic client registration for each sign-in, PKCE with S256 (a server without it is refused), `state`, `iss` and the `resource` parameter. Every endpoint must be `https` on a public address, and redirects are not followed. Tokens, a client secret and the PKCE verifier stay in the daemon and are redacted like any other token. An access token is renewed a minute before it runs out and once after a 401, one renewal at a time per server. When the service refuses to renew it, `needs_sign_in` is set.

## `GET /v1/sessions`

Running and recently exited sandboxes started by this daemon.

```json
{
  "sessions": [
    {
      "id": "sbx_ab12",
      "container_id": "8e66ba06d70c",
      "status": "running",
      "log_path": "/Users/me/.exeat/sbx_ab12.log",
      "agent": "claude",
      "started": "2026-12-10T09:12:03Z",
      "project": "/Users/me/code/app",
      "backend": "apple"
    }
  ]
}
```

`started`, `project` (the host folder mounted at `/work`), `model` (an Ollama run), and `backend` are present for sandboxes started by this version. `credential` is the kind of credential the agent got (`grok-subscription`, `codex-access-token`, or `api-key`) and `auth` the policy secret id behind it; both are absent when the run got none. Never a value.

`warnings` lists things to know about this sandbox, for example "git inside this sandbox can't use this worktree; its git dir is outside the project" for a project whose `.git` is a pointer file, or that the git guard could not find a moved `.git`. It is absent when empty.

When a project with a `.git` directory is mounted, `.git` is also mounted at `/work/.git`, an empty read-only directory at `/work/.git/hooks`, and `.git/config` read-only at `/work/.git/config`, and the daemon guards `.git` on the host for the whole run (`SECURITY.md`, "Git hooks and config"). `git push -u` inside the sandbox fails after the push because it cannot write the branch config.

`last_line` is the latest line the sandbox printed, for a status line on its card. It is read from the last 4 KiB of the log each time sessions are listed, with terminal escape sequences and control characters removed, the text after the last carriage return kept (so a progress bar shows its final state), known real keys redacted, and at most 200 characters (longer lines end in `…`). It is absent until the sandbox prints something. The log is the sandbox's own output, so treat it as untrusted text. `stop_requested` is `true` once `POST /v1/sessions/{id}/stop` was called.

## `POST /v1/sessions`

What `exeat run` sends. `agent` names a profile in the loaded policy; without it, `image` and `command` are required. `mounts` is a list of `{source, target, readonly}`. `project` is a host folder mounted writable at `/work`, the sandbox's working directory, in place of the usual `/work` tmpfs. The sandbox also gets `safe.directory=/work` through `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`, and `GIT_CONFIG_VALUE_n` (appended after any existing entries), because Docker shows the mount with the host owner and git, running as uid 65534, would otherwise refuse it as "dubious ownership". Only `/work` is trusted. `model` is appended to the agent command as `--model NAME` and set as `OLLAMA_MODEL`, with `OLLAMA_HOST` and `CODEX_OSS_BASE_URL` pointing at `http://127.0.0.1:11434`. The response is the session record.

`ollama_model` runs the agent against a local model instead of a hosted one: `{"agent": "codex", "ollama_model": "llama3.2"}` (`exeat run --ollama llama3.2 codex`). The agent is `codex` (the default), `claude`, or `grok`; `ollama` is accepted as Codex. The tag must be letters, digits, and `._:/@-`. When the server answers, the tag must be one of its models (`llama3.2` matches `llama3.2:latest` on Ollama); otherwise `400` names the models there are. The server not answering is `503`. A policy without the `upstream: ollama` host rule is `400`. A local run gets no credential placeholder at all and needs no key or sign-in. The daemon starts with an empty secrets file: the OpenAI and xAI secrets are optional. A hosted Codex or Grok run without its key is `400` and names the variable. `auth` together with a local model is `400`.

`local_server` is `http://127.0.0.1:<port>` or `http://localhost:<port>` (anything else is `400`). `server_kind` is `ollama`, `lmstudio`, or `openai`; empty infers from the port (11434 Ollama, 1234 LM Studio, otherwise OpenAI). Setting it, or `POST /v1/local-server`, is the one host port the proxy will dial until you clear it. Other ports on `127.0.0.1` stay denied, and both the allow and the deny are audited. The response streams with the long idle timeout (ten minutes of silence). `--ollama` with no `local_server` stays on the policy's Ollama port.

Inside the sandbox the harness is pointed at that origin:

- Codex on Ollama: `codex --oss --local-provider ollama -m <tag>`, with `OLLAMA_HOST` and `CODEX_OSS_BASE_URL`. Without `--local-provider`, Codex exits with "No default OSS provider configured".
- Codex on LM Studio at port 1234: `codex --oss --local-provider lmstudio -m <tag>`.
- Before the container starts, the daemon probes the server from the host with `POST {}`. Claude Code needs `/v1/messages`, Codex needs `/v1/responses`, and Grok Build needs `/v1/chat/completions`. `404` means the route is missing and the run is `400`, naming the route and suggesting LM Studio (for an MLX model) or Ollama. Any other HTTP status means the route exists. The result is cached per port for 30 seconds. There is no translation between APIs.
- Codex on Ollama is `codex --oss --local-provider ollama` once `/v1/responses` exists. LM Studio on port 1234 is `--local-provider lmstudio`. Any other server that has `/v1/responses` gets a `config.toml` with `wire_api = "responses"`. `wire_api = "chat"` is not used.
- Claude Code, when `POST /v1/messages` exists: `claude --model <tag>`, with `ANTHROPIC_BASE_URL` set to the origin, `ANTHROPIC_AUTH_TOKEN` set to `ollama` for Ollama and `local` otherwise, and an empty `ANTHROPIC_API_KEY`.
- Grok Build: `grok --no-auto-update -m <id>`, with `GROK_HOME=/tmp/.grok` and a `config.toml` whose custom model uses `base_url = "http://127.0.0.1:<port>/v1"`, `api_backend = "chat_completions"`, and `context_window = 32768`.

If Ollama's `/api/show` lists capabilities without `tools`, or the name is a known model without tool calling (mistral, codellama, and a short list of others), the session `warnings` say so. The run still starts. exeat never pulls a model.

The session records `model` and `"ollama": true` (the field name is historical; it means a local model), and its start line reads `started codex with llama3.2 (local) in app`.

`auth` picks one of the agent's credentials by secret id (`"auth": "anthropic"`, or `exeat run --auth anthropic claude`). An agent profile can list alternatives in `auth`, most preferred first; Claude's is `anthropic` (an API key). A run gets the placeholder of exactly one: the one asked for, else the first the host has. Asking for one the agent does not list, or the host does not have, is `400`; `auth` without an agent is `400`.

`prompt` is the task for the agent. `task` is accepted as an alias and used only when `prompt` is empty; if both are set, `prompt` wins. `task` is not a second field the daemon stores. The sandbox has no terminal, so an interactive agent needs one: Claude Code without a task exits at once ("Input must be provided … when using --print"). The task is appended to the agent command after the profile's `prompt_args`, as a single argument, never through a shell: `claude --permission-mode acceptEdits -p "Fix the failing tests"`, `codex exec "…"`, `codex --oss exec "…" --model llama3.1`. A profile without `prompt_args` gets `["--permission-mode", "acceptEdits", "-p"]` when its program is `claude`, `["exec"]` when it is `codex`, and none otherwise. Without an agent, the task is appended to `command`. A task is at most 8 KiB, has no NUL, does not start with `-`, and may not contain one of the real keys; any of those is `400`. From a terminal, the same run is `exeat run --project DIR claude -p 'task'`; `exeat run` passes arguments after the agent through.

A project folder must be an absolute path to an existing directory. `/`, your home folder, and any folder that holds or sits inside the exeat state directory (which holds `secrets.env`) are refused with `400`. A model name is letters, digits, and `._:/@-`, up to 128 characters.

## `POST /v1/runs`

What the Mac app's Start button sends. The same launch path as `exeat run --project DIR [--model NAME] AGENT`.

```json
{ "project": "/Users/me/code/app", "agent": "claude", "prompt": "Fix the failing tests" }
```

`model` is optional, for the `ollama` agent. `tz` (alias `TZ`) is an optional IANA timezone for the sandbox; omitted, the daemon forwards the host zone when it can resolve one. A name with a control character, newline, NUL, or path traversal is `400`. Claude Code runs also get `CLAUDE_CODE_DISABLE_CRON=1`. The response is the session record plus the equivalent terminal command:

```json
{
  "id": "sbx_ab12",
  "status": "running",
  "agent": "claude",
  "project": "/Users/me/code/app",
  "started": "2026-12-10T09:12:03Z",
  "command": "exeat run --project /Users/me/code/app claude --permission-mode acceptEdits -p 'Fix the failing tests'"
}
```

Without `prompt`, the run still starts (a terminal user may pass their own arguments through `/v1/sessions`), and the response adds `"needs_task": true` when the agent has prompt arguments, because it will most likely exit at once. Real keys are redacted from `command` in every response.

Errors carry `command` too. An agent the loaded policy does not define is `404`, and the error names the policy under `~/.exeat/policies` that does, for example `exeat daemon --policy ~/.exeat/policies/codex.yaml`. No container backend or no network is `503`.

## `POST /v1/sessions/{id}/message`

Starting a sandbox and Claude Code in it takes seconds. With `"waits": true`, `POST /v1/sessions` does that before there is a message, and this gives it the message: `{"prompt": "Fix the failing test"}`.

- Only for `"agent": "claude"`, with an API key or a plan, and without `prompt`. Anything else is a 400.
- Claude Code runs with `-p --input-format stream-json`, its own way of taking a message from a program. It connects its MCP servers and asks no model anything until the message is there. It gets one message, works on it as with `prompt`, and exits.
- Until then `GET /v1/sessions` leaves it out: nobody asked it anything yet. After that it is a sandbox like any other. `POST /v1/sessions/{id}/stop` works at any time.
- What a run is checked for at its start (the project's `.git`) is recorded when the message comes, so somebody's own work in the folder meanwhile isn't taken for the agent's.
- It ends by itself after 10 minutes without a message, when its tool is removed, and when the person signs out of the plan it uses.

The answer is the sandbox, as from `POST /v1/sessions`. 400: no `prompt`. 404: no such sandbox. 409: it isn't waiting (any more), or the project's `.git` was replaced since; start a new one with the message.

`/v1/health` lists `waiting_sessions` under `capabilities` when this exeat can do it.

## `GET /v1/sessions/{id}/log`

Host surface only. The sandbox's log file as `text/plain; charset=utf-8`. This is the sandbox's own output: treat it as untrusted text. Known real keys the daemon holds are replaced with `[redacted]`. ANSI sequences are left in the body.

With no query, the whole file is returned. A file larger than 4 MiB (4194304 bytes) is `413` with a one-line note telling the caller to pass `tail_bytes`. `?tail_bytes=N` returns the last N bytes, capped at 4 MiB. When the response is not the whole file, the header `x-exeat-truncated: true` is set. A session that exists but has not written a log yet is `200` with an empty body. An unknown id is `404`.

## `DELETE /v1/sessions/{id}/log`

Host surface only. Removes the log of a finished sandbox, for an app that has read what it needs: the log of a chat holds what the chat's tools read. The session itself stays in the list. `200` also when the log is already gone, `404` for an unknown id, `409` while the sandbox runs. The audit log is not touched.

## `POST /v1/sessions/{id}/stop`

Force-removes the container. The session turns `exited` within about two seconds, once its log is complete, and the audit log gets an `exit` line that reads "claude stopped by you". `exit_code` is what the engine reports; when it reports none (Apple container 1.7.1 deletes the container without a status), it is `137`, as `docker rm -f` gives. `404` for an unknown id, `409` when it is not running or a stop is already under way ("already stopping").

## `POST /v1/sessions/{id}/exec`

Runs one command in a running sandbox whose agent profile sets `exec: true` (the `tools` profile `exeat mcp` uses). Host surfaces only: the sandbox control port answers 404.

```json
{ "argv": ["cat", "--", "/work/README.md"], "stdin": "", "timeout_secs": 60 }
```

The command runs as the sandbox user, in `/work`, under `timeout` inside the sandbox. `timeout_secs` is 1 to 600 (default 60). Time the command spends waiting on an approval for its sandbox (a host the policy marks `ask`, or a `git push`) does not count toward `timeout_secs`. It may wait up to twice the approval window in all (at most 30 minutes) on top of its own time. When its own time runs out, the daemon stops it inside the sandbox and answers `"timed_out": true`. `stdin` is at most 8 MiB. An argv or stdin that holds a real secret from `secrets.env` is refused with `400`, and the error does not repeat it. Unknown fields are `400`.

```json
{ "exit_code": 0, "stdout": "...", "stderr": "", "timed_out": false, "truncated": false, "out_of_memory": false, "memory_mb": 4096 }
```

`out_of_memory` is true when something in the sandbox was stopped for lack of memory while the command ran, and `memory_mb` is the most it can use. A running sandbox can't grow: start another with `"more_than": <memory_mb>` on `POST /v1/sessions`, which gives it twice as much, up to what the computer can spare, and stop this one. `"job": true` there says that the commands are a coding job's, so it starts with a quarter of the computer's memory (2 to 8 GB) in place of 1 or 2 GB. The project's own disk at `/build` (Apple's engine only) goes from one to the next. With an agent that isn't `exec: true`, `"job": true` gives that agent the same memory and the same disk: the sandboxes that ran commands on the project make way first, and its record in `GET /v1/sessions` has `ran_out: true` once something in it was stopped for lack of memory.

stdout and stderr are each cut at 4 MiB (`truncated`), read as UTF-8 with bad bytes replaced, and redacted of real secrets. `timed_out` is true when the time ran out; `exit_code` is then `124` or `137`, or null when the engine itself had to be stopped. Each call writes one audit line on the `exec` channel with the command (redacted, at most 200 characters) and how it ended. `403` when the session's profile lacks `exec: true`, `404` for an unknown session, `409` when it is not running.

A profile with `exec: true` gets no credential placeholder but the GitHub connection's, once GitHub is connected, so that commands can fetch private repositories; what holds for GitHub elsewhere holds there (a push asks; merging, deleting and force pushing are refused). `GET /v1/setup` does not list such a profile as an agent. The daemon stops a sandbox of such a profile once it has gone `idle_stop_secs` (default 1800, `0` for never) with no command running, and writes an `exec` audit line saying so; a command that arrives after that gets `409`. Such a session shows `idle_stopped_after` (the limit in seconds), and its exit line says exeat stopped it, not you. Each idle sandbox is removed on its own, so one the container engine stalls on does not hold the others; after 60 seconds the daemon writes a `warn` line for it and logs the outcome when the engine answers.

## `POST /v1/sessions/{id}/browser`

`{id}` is the browser's own sandbox, which `exeat mcp` starts with `{"browser_of": "<its tools sandbox>"}` on `POST /v1/sessions` and names in `_meta`. It has the project in its record, and no project folder. `exeat mcp` stops both; otherwise each stops as idle, and work in the browser keeps the other one up too. The vault never gives it anything.

For an app that lets the person watch the browser in a tools sandbox (`browser_*` in `exeat mcp`), or stop it. Host surfaces only, and only for a profile with `exec: true`. Both run beside a step that is still going, so neither waits for a slow page.

- `{"cmd": "look", "size": "card"}` gives one picture of the page as it is now: `image` (WebP, base64), `cut` (the part of the page shown, from the page's own top left: with `card` a close-up of what the last step touched, with `full` everything in view), `spot` (where that is now, measured the same way, when it's still there), `page` (a number that changes with each page), `site`, `secure` and `url`. Password, code and card boxes are painted over inside the sandbox; when they can't be found, there is no picture. `{"ok": false, "opening": true}` means the next page hasn't arrived.
- `{"cmd": "stop"}` stops the page from loading and refuses every later press. `press` says what became of the last one: `{"label": "Continue", "went": "no" | "yes" | "unsure"}`.

- `{"cmd": "awake"}` keeps the sandbox from being stopped as idle while a question about its page is up.
- `{"cmd": "hold", "kind": "sign_in" | "check", "loads": [...]}` gives the page to the person and answers `{"ok": true, "hold": "…"}`. `loads` are hosts the page needs for its check, from `browser_need`; only the hosts of well-known checks are opened, and only until the page is given back. `409` in a sandbox the agent's commands also run in.
- `{"cmd": "release", "how": "back" | "cancel"}` gives it back.

Nothing is taken unless this is called. The picture isn't kept, and there is no audit line for it. `409` when no page is open.

### While the person has the page

The agent's browser commands answer that the person has the page, and it gets no picture of it. After ten minutes with nothing from the person, `browser_wait` says `away`; the page stays theirs.

`GET /v1/sessions/{id}/browser/live?hold=…&w=393&h=700&scale=3` is one connection for one device, a line of JSON at a time. A second device takes over from the first, which gets `{"ended": "elsewhere"}`.

| Line | |
|---|---|
| `{"frame": "…", "w", "h", "at"}` | JPEG (base64) of the page, when it changes, or once a second while the browser sends none by itself. `at` is when it was taken |
| `{"page": {"site", "secure", "back", "google", "loading", "crashed", "focus", "wall"}}` | Where they are. `loading`: the site hasn't sent the page yet. `crashed`: its tab stopped working; it is opened again once by itself, and `go: reload` does it again. `focus` is the box with the cursor: `kind` (`password`, `code`, `email`, `username`, `phone`, `number`, `long`, `text`, `select`, `other`), `label`, its place, whether it's `filled`, and `options` for a `select` |
| `{"dialog": {"kind", "message"}}` | The page asks something and waits |
| `{"tick"}` | Every second, also while the page itself answers nothing |
| `{"typed"}`, `{"refused": "site" \| "box" \| "page"}` | What became of typed text |
| `{"ended": "back" \| "cancel" \| "stop" \| "elsewhere" \| "gone" \| "again"}` | The last line. After `again` the page is still theirs: connect again |

`POST /v1/sessions/{id}/browser/input` with `{"hold", "moves": [...]}`: `tap`, `down`, `move` with `held`, `up` (each with `x`, `y`), `scroll` (`x`, `y`, `dx`, `dy`), `key`, `pick` (an option), `size`, `go` (`back` or `reload`), `dialog` (true for OK).

`POST /v1/sessions/{id}/browser/type` with `{"hold", "site", "enter", "key", "sender", "sealed"}` types into the box with the cursor, in place of what is there. `sealed` is `{"value": "…"}` sealed as in [VAULT.md](VAULT.md) to a key from `POST /v1/vault/key`, with the context `["browser", hold, site]`. It is typed only if the page is still on `site`.

A `browser_*` result carries what the step did in `_meta["exeat/browser"]`: `sandbox`, and `step` with `did` (`open`, `read`, `press`, `type`, `pick`, `scroll`, `look`, `back` or `left`), `label` (the button or the box, never what was typed), `entered` when Enter was pressed after typing, `spot`, `page`, `site`, `secure`, `url`, `sells` when the page is there to buy or book something, and `wall` (`check`, `blocked` or `sign_in`) when the page stops the agent. MCP clients don't show `_meta` to the model.

When a press on a site the person signed in to needs their yes, the result is an error and `ask` beside `step` holds `id`, `label`, `site` and `secure`. The same call with `yes` set to that id goes through, once, for exactly that press. Strip `yes` from what the model writes. `browser_need`, `browser_wait` and `browser_handoff` are not in `tools/list`: they are for the agent loop, and the first two answer JSON as text.

## `POST /v1/sessions/{id}/install`

Installs software into the toolbox of a running sandbox whose profile sets `exec: true`, after the person allows it. Host surfaces only.

```json
{ "kind": "npm", "packages": ["vite", "three"], "project": "/work/site", "global": false, "why": "to build the page" }
```

`kind` is `npm`, `pip`, `cargo` or `go` (packages for those tools), `apt` (Debian system packages), `rust` (rustup's stable toolchain, or the one version in `packages`, plus gcc and libc6-dev when there is no C compiler) or `golang` (the latest Go, or the one version in `packages`, from proxy.golang.org). With no packages, `npm`, `pip`, `cargo` and `go` install the dependencies of `project` (default `/work`). `global` is npm only (`npm install -g`). Package names may carry a version and may not hold spaces, start with `-` or hold `:`; at most 30. A bad request is `400`, before anyone is asked.

The sandbox's root file system stays read-only and its user unprivileged. Every `exec: true` sandbox mounts a toolbox at `/toolbox`: its project's own (`~/.exeat/toolboxes/<id>`, where `<id>` comes from a SHA-256 of the project's canonical path, made on first use and kept from run to run), or for a sandbox without a project one of its own that goes away with the run. One project's toolbox is never mounted into another's sandbox. Its environment points npm (`NPM_CONFIG_PREFIX`), pip (a virtual environment at `/toolbox/python`), cargo and rustup, and Go there. System packages are downloaded with apt as the sandbox user and unpacked under `/toolbox/root`; `PATH`, `LD_LIBRARY_PATH`, `LIBRARY_PATH`, `C_INCLUDE_PATH`, `PERL5LIB` and `PKG_CONFIG_PATH` find them, and links a package's install script would make (`convert` for ImageMagick) are made there too. System folders come before the toolbox on `PATH`, apart from the Python environment.

Unless the person chose "Always Allow" for that kind, the daemon raises an approval with `install: {kind, what, packages, project?, why}`, a label such as `install Node packages vite, three` and the command in `detail`, and waits for it. Nobody reading `/v1/events` is `409`. Don't Allow is `403` with `"denied": true`; nobody answering in time is `408`. Approving with `"always": true` keeps the kind in `allowed-installs.json`. `install.every: true` says it can be kept for every sandbox instead: approving with `"every": true` keeps these packages by name, and later requests for just those packages don't ask (`allowed: "kept"`, `"kept": true` in the answer). They are downloaded once: the copy every new toolbox starts from is made first, and this sandbox's toolbox gets what it lacks from it. If that copy can't be made, the packages are installed here as any others. `install.times` counts the projects that asked for the same thing so far, this one included, so an app can suggest keeping it. `install.download_mb` is about how much is downloaded, for software large enough to say so (Blender); it comes from exeat's own list, never from the agent. Installs from a project's own files can't be kept. `wait_secs` (1 to 86400) says how long to wait for the person; a sandbox that ends takes its question with it. Once allowed, the install runs as `exec` does, for up to 600 seconds, with the download sites of its kind opened for that sandbox for that command only (`npmjs.org` and `yarnpkg.com`, `pypi.org` and `pythonhosted.org`, `crates.io`, `golang.org`, `debian.org`, `rust-lang.org` and `debian.org`), even under `unlisted_sites: deny`. Installs in one sandbox run one at a time, and the opened sites never change the run's Allow Once or Don't Allow answers. Any other site it reaches is asked about as an unlisted site. The answer is the `exec` one plus `allowed` (`person` or `always`) and `label`. Each install writes an audit line on the `install` channel.

## `POST /v1/sessions/{id}/secret`

A stand-in for a password or key at one site. What it protects and what it doesn't: [VAULT.md](VAULT.md).

```json
{"name": "Weather key", "site": "api.weather.example", "header": "X-Api-Key", "why": "to read the forecast"}
```

`header` is `Authorization` when absent, and `scheme` the word before the value in it (`Bearer` for `Authorization`, else none; `Basic` needs `user`). `again: true` says the site refused the saved one, so it is typed again. `wait_secs` is as for an install. Answers at once when this name is saved for this site, header and scheme; otherwise it raises an approval and waits.

```json
{"name": "Weather key", "site": "api.weather.example", "header": "x-api-key", "header_value": "exeat-placeholder-vault-…", "placeholder": "exeat-placeholder-vault-…", "saved": true}
```

`400` for a name, site or header it can't show or use, `409` for a site the settings refuse or that has a credential of its own, and when nobody is there; `403` with `"denied": true` for Don't Allow; `408` when nobody answered.

`POST …/exec` takes `secrets: [{"name": "Staging database password", "env": "DB_PASSWORD"}]` (at most four), with `why` and `wait_secs`. `argv` must then be `["sh", "-c", "<command>"]`, which the card shows whole. The person is asked about each, every time, and nothing runs unless all are allowed. The values are in that command's environment only, and taken out of what it prints.

`GET /v1/sessions/{id}/secrets` is `{"secrets": [{"name": "Weather key", "sites": ["api.weather.example"]}]}`, for the agent.

## `/v1/vault`

- `GET /v1/vault`: the asker's own saved secrets, `{"can_save": true, "secrets": [{"id", "name", "places": ["api.weather.example"], "commands": false, "created", "last_used", "last_place", "readable": true}]}`. `readable: false` means the Keychain didn't give it. Never a value.
- `POST /v1/vault/key`: `{"key": "…", "public": "<base64>"}`, an X25519 public key for one value, good for ten minutes.
- `PUT /v1/vault/{id}`: a new value, sealed. Where it may go stays as it was.
- `DELETE /v1/vault/{id}`: takes it out of the Keychain.

A sealed value is `{"key": "…", "sender": "<base64>", "sealed": "<base64>"}`. The app makes its own X25519 key pair (`sender` is the public half) and derives a 32-byte key with HKDF-SHA256: no salt, and as info the bytes `kip-vault-1`, the daemon's public key and the app's. It seals `{"value": "…", "save": true}` with ChaCha20-Poly1305, an all-zero nonce, and as additional data each of these fields as its length in bytes, a colon and the field:

- answering an ask: `ask`, the approval's id, and `name`, `kind`, `place` and `how` of its `secret`, as shown;
- replacing: `replace`, the id, the name.

`crates/exeat-daemon/tests/data/vault-seal.json` is a worked example.

## `POST /v1/sessions/{id}/sites`

One question for every site a page needs files from.

```json
{ "sites": ["shopcdn.com", "fonts.net"], "page": "shop.com" }
```

`sites` holds 1 to 12 names as a person knows them; `page` may be left out. Sites that are open or refused already aren't asked about. For the rest the daemon raises one approval with `sites`, `page` and no `site`, and waits for it. Approve and deny count for each of them as they do for a single site, `"always": true` included. The answer lists every site once: `{"open": [], "denied": [], "unanswered": [], "blocked": [], "not_asked": []}` (`not_asked`: nobody is reading `/v1/events`).

## `GET /v1/installs`

## `DELETE /v1/installs/{kind}`

Host surfaces only. `GET` answers `{"allowed": [{"kind": "npm", "what": "Node packages"}], "kinds": [...every kind...], "kept": [{"id": "keep-…", "kind", "what", "name", "packages", "state"}]}`. `kept` is what every new toolbox starts with; `state` is `ready`, `installing`, `failed` or `waiting` (for the next sandbox that runs something). It is installed apart, by name, in a sandbox that holds no project and no agent, into `~/.exeat/kept-toolbox`, and copied into each toolbox: whole into a new one, and only what's missing into one in use, by a command inside its own sandbox, so the daemon never follows a link a sandbox made. Nothing is ever copied out of a project's toolbox. `DELETE /v1/installs/keep-…` stops keeping one: toolboxes made from then on don't have it. `DELETE` takes a kind off the always-allowed list, so the next install of that kind asks again, and answers with the new list, or `404`.

## `GET /v1/stats?since=today`

Counts read from the audit log (and its rotated `.1` file) at or after `since`: `today` (local midnight, the default) or an RFC3339 time. Approval states come from the live list.

```json
{
  "since": "2026-12-10T08:00:00Z",
  "totals": {
    "allowed": 212,
    "blocked": 9,
    "keys_injected": 180,
    "pending_approvals": 1,
    "pushes_approved": 2,
    "pushes_denied": 1,
    "approvals_approved": 2,
    "approvals_denied": 1,
    "sessions": 3,
    "seconds_running": 6120,
    "active_seconds": 4500,
    "plain_sessions": 0,
    "git_tamper": 0
  },
  "by_session": {
    "sbx_ab12": { "allowed": 120, "blocked": 4, "keys_injected": 101, "pending_approvals": 1, "pushes_approved": 0, "pushes_denied": 0, "approvals_approved": 0, "approvals_denied": 0, "sessions": 1, "seconds_running": 840 }
  }
}
```

- `allowed` and `keys_injected`: `allow` lines on any channel; `keys_injected` is those with `secret_injected`.
- `blocked`: `deny` lines on the proxy, DNS, firewall, and command channels.
- `approvals_*`: `approve` and `deny` lines on the `approval` channel. An expired ask is a deny. `pushes_*` are those whose label mentions `push`.
- `sessions`: `start` lines on the `session` channel.
- `active_seconds` (`totals` only): wall-clock time at or after `since` when at least one sandbox was running. Overlapping runs count once, so two agents running side by side for an hour give 3600, where `seconds_running` gives 7200.
- `plain_sessions`: sandboxes started without an agent (`exeat run --image … -- cmd`); they are included in `sessions`.
- `git_tamper`: `tamper` lines on the `gitguard` channel, one per hook, config file, or `.git` the guard put back or disarmed.
- `seconds_running`: how long sandboxes ran at or after `since`, from the `session` start and exit lines. A sandbox still running counts up to now; one that started before `since` counts from `since`. A start with no exit whose sandbox is no longer running (the daemon stopped under it) is not counted.
- `by_session` is keyed by sandbox id. Lines without a sandbox count only in `totals`.

A bad `since` is `400`.

## `GET /v1/ollama`

Ollama on this Mac. Never fails: what could not be learned is in `error`.

```json
{
  "installed": true,
  "install_path": "/opt/homebrew/bin/ollama",
  "running": true,
  "version": "0.14.2",
  "models": [
    { "name": "llama3.2:latest", "size": 2019393189, "parameter_size": "3.2B", "family": "llama", "tools": true }
  ],
  "endpoint": "http://127.0.0.1:11434",
  "policy_allows": true
}
```

`installed` is an `ollama` binary on the daemon's PATH, in `/usr/local/bin` or `/opt/homebrew/bin`, or `/Applications/Ollama.app` (or a server answering). `running` is `GET /api/version` answering on the policy's Ollama port within 1.5 s; `models` is `GET /api/tags`. A model may include `tools` and `tool_warning`. Capabilities from the tags body win; otherwise a known list (mistral, codellama, and a few others) warns, and a model that lists `tools` does not. `policy_allows` says whether the loaded policy routes sandboxes to a local server. `/v1/setup` carries the same object as `ollama`, plus `harnesses`: for `codex`, `claude`, and `grok`, the image a local run would use and `image_present` (null when there is no engine to ask). It also carries `local_server` and `mlx`, the same shapes as the routes below.

## `GET /v1/local-server`

The one loopback server sandboxes may dial. With nothing saved, this is Ollama at the policy port (11434) and `explicit` is false. `kind` is `ollama`, `lmstudio`, or `openai`. `capabilities` is the probe (`messages`, `responses`, `chat`) when the server is up. `claude_supported` is true when that probe saw `/v1/messages`. `codex_provider` is `ollama`, `lmstudio`, or `responses`: how Codex is pointed once `/v1/responses` exists, not whether the route was found. `models` comes from `/api/tags` or `/v1/models`. A server that is down sets `running` false and `error`; the call itself is 200.

`POST /v1/local-server` with `{"url":"http://127.0.0.1:8080","kind":"openai"}` saves it (0600, under the state directory) and the proxy allows that port only. `kind` may be omitted. A URL that is not `http://127.0.0.1:<port>` or `http://localhost:<port>` is `400`. A policy with no local route is `400`: the setting cannot open a hole the policy did not allow. `POST /v1/local-server/clear` deletes the setting and the policy port applies again.

## `GET /v1/mlx`

Whether `mlx_lm.server` (or `python3 -m mlx_lm`) is installed on the host, and whether exeat has a server running. `install_hint` is present when it is not installed and names `pip install mlx-lm` and `uv tool install mlx-lm`. exeat does not install it. `curated` is a short list of tool-capable `mlx-community` repo ids. `progress` is the latest download or load line from the server's output. `log_tail` is the last lines.

`POST /v1/mlx/start` with `{"model":"mlx-community/Llama-3.2-3B-Instruct-4bit","port":8080}` starts `mlx_lm.server --model … --host 127.0.0.1 --port …` on the host, in its own process group, never inside a sandbox. `port` omitted picks a free local port. The model id must be `owner/name` (letters, digits, `.`, `_`, `-`). A bad id or a missing install is `400`. Already running is `409`. On success the local server setting moves to that port with kind `openai`, so the proxy allows it. An explicit start stays up across runs until `POST /v1/mlx/stop` or the daemon exits. `keep` in the body is accepted and ignored. There is no implicit, session-scoped launch. The weights stay in the Hugging Face cache.

## `GET /v1/setup`

Whether this Mac can start an agent now. Key values are never returned, only provider and variable names.

```json
{
  "ready": false,
  "backend": { "name": "apple", "running": true, "detail": "Apple container is running" },
  "firewall": {
    "applies": true,
    "state": "stale",
    "detail": "the sandbox bridge is now bridge101, but the firewall protects bridge100. ...",
    "fix": "sudo exeat setup-firewall"
  },
  "keys": [
    { "provider": "Anthropic", "env": "ANTHROPIC_API_KEY", "secret": "anthropic", "hosts": ["api.anthropic.com"], "configured": true, "in_policy": true },
    { "provider": "OpenAI", "env": "OPENAI_API_KEY", "hosts": [], "configured": true, "in_policy": false }
  ],
  "agents": [
    { "name": "claude", "description": "Claude Code CLI", "image": "exeat-claude:local", "available": true },
    { "name": "codex", "description": "", "image": "", "available": false, "policy": "/Users/me/.exeat/policies/codex.yaml", "fix": "exeat daemon --policy-dir /Users/me/.exeat/policies" },
    { "name": "ollama", "description": "", "image": "", "available": false, "policy": "/Users/me/.exeat/policies/ollama.yaml", "fix": "exeat daemon --policy-dir /Users/me/.exeat/policies" }
  ],
  "policy": "/Users/me/.exeat/policies/claude.yaml",
  "warnings": [],
  "mcp_bridge": true,
  "github_egress": true,
  "search_egress": true,
  "subscription_login": true,
  "google_egress": true
}
```

- `backend.running` comes from `container system status` or `docker info`, with a 3 second limit. `fix` is `container system start` or `open -a Docker`.
- `firewall.state` is `active`, `stale` (installed but not protecting the bridge in use: pf disabled, a different bridge, or a restart since setup), `missing` (no anchor), or `not_needed` when the backend is Docker. It is the same check every Apple sandbox start runs.
- `keys` lists the policy's secrets (`configured` is false for an optional one the host does not have; `kind` is `api-key`, `grok-subscription`, or `codex-access-token`), then any other `*_KEY` or `*_TOKEN` name with a value in `~/.exeat/secrets.env`, by provider and variable name, never a value. A leftover `CLAUDE_CODE_OAUTH_TOKEN` is not listed. `also_env` lists the other names the sandbox sees the same placeholder under (`CODEX_API_KEY` for Codex); a `CODEX_API_KEY` line in `secrets.env` is not listed as a second key. `usable` is false when the credential is stored but known to be expired or rejected; `detail` then says to sign in again. Status reads do not call the provider.
- Each agent the policy defines has `auth`: `subscription`, `api-key`, `none` (nothing configured, or the stored credential is expired or rejected), or `not-needed` (a local model), and `auth_detail`, the same as a sentence: "Claude: API key", "Claude: not signed in. Run `exeat login claude`, or add an API key to ~/.exeat/secrets.env."
- `agents` always includes `claude`, `codex`, and `ollama`, plus any other profile in the policy.
- `mcp_bridge` is true: the daemon can mount a host Unix socket into a sandbox. `github_egress` is true: the host Unix socket can proxy read-only GitHub API calls. `search_egress` is true: the host Unix socket can proxy Tavily, Exa, and Brave Search. `google_egress` is true: the host Unix socket can proxy Gmail and Google Calendar. `subscription_login` is true: `POST /v1/sign-in/{agent}` can start the official CLI login for `claude`, `agy`, and `codex`. Those three entries include `subscription_signed_in`, true when the CLI's own auth file in the persistent volume exists and is non-empty. That check uses file metadata only; token bytes are never read.
- `POST /v1/sessions` and `POST /v1/runs` accept `"auth": "subscription"` for `agy`, `claude`, and `codex`. That run needs no API key, gets no API-key placeholder, mounts the per-agent auth volume, and may reach only the vendor OAuth and model hosts on top of the loaded policy (`default: deny` still holds). Omitting `auth` keeps the API-key path.
- `exeat daemon --policy` may be repeated, and `--policy-dir DIR` loads every `*.yaml` / `*.yml` file in `DIR` in sorted order. The files are merged: identical agents, secrets, hosts, commands, and clients are kept once; a conflicting definition is an error. `exeat daemon --policy-dir ~/.exeat/policies` makes `claude`, `agy`, and `codex` available together.
- Those same routes accept optional `"mcp_bridge_socket"` (an existing Unix socket outside the state directory) and `"mcp_bridge_name"` (letters, digits, `_`, `-`; default `mcp_bridge`). The socket is mounted at `/run/exeat/mcp-bridge.sock` and `EXEAT_MCP_BRIDGE_SOCK` is set. Extra `mounts` still apply.

`agent` is present when the session was started with `exeat run claude`. `exit_code` appears after the container exits.

## Coding agents (`/v1/addons`)

Which coding agents this Mac has, and adding or removing them one at a time. Host surfaces only (the Unix socket or the loopback port), never the sandbox. A run starts only the agent it names, so an app can download just the ones a person picks.

### `GET /v1/addons`

```json
{
  "agents": [
    { "name": "grok", "title": "Grok Build", "description": "...", "image": "exeat-grok:local", "installed": true, "active": true, "signed_in": true, "default": true },
    { "name": "claude", "title": "Claude Code", "description": "...", "image": "exeat-claude:local", "installed": false, "active": false, "signed_in": false, "default": false, "build": { "state": "building" } }
  ],
  "addons": [
    { "name": "opencode", "title": "OpenCode", "description": "...", "homepage": "https://opencode.ai", "checked": true, "providers": ["anthropic", "openai", "openrouter", "xai", "groq", "gemini"], "local_models": true, "image": "exeat-addon-opencode:local", "installed": false, "active": false, "signed_in": ["openrouter"] }
  ]
}
```

- `agents` are exeat's own: Claude Code (the default, `default: true`), Grok Build, Codex, and Antigravity. `installed` is whether the image is on this Mac (left out with no container backend, or when the engine is too busy to say). `outdated: true` means that image was built from an older recipe than this exeat ships, so parts of it (such as the MCP relay) may be missing; `POST /v1/addons/{name}/update` rebuilds it. It is left out otherwise. `version` is what the tool in the image says its version is and `updated_at` when that image was built, both left out until exeat knows; add-ons have them too. `signed_in` is whether a usable key or sign-in is on this Mac: a stored credential the API rejected, or a Grok session whose refresh already failed, is not signed in. `detail` explains that when it applies. Only names are read.
- `models` on an agent are the ones the person's plan offers with it: `[{"id": "claude-opus-5-6", "default": true}, {"id": "gpt-6.2-sol", "name": "GPT-6.2-Sol"}]`. `default` marks what the tool runs when nobody picks one. The list comes from the tool itself, so a new model shows up once the installed tool can run it: Claude Code's `initialize` answer, `codex debug models`, `grok models`, `agy models`. exeat asks in a sandbox of its own, with the person's sign-in, in the background: again after 12 hours, and right away when the image changed. No message goes to a model, nothing is asked of the person, and the sandbox isn't in `GET /v1/sessions`. `models` is left out until the tool has answered, when it can't, and when there is no plan. A family member gets the list of their own plan. (#82)
- `addons` are recipes: the ones exeat ships (`checked: true`) and any installed one. `signed_in` lists the recipe's providers with a usable key on this Mac. `active` is true when the daemon's loaded policy is the add-on's.
- `build` appears while an image builds (`building`), after (`ready`), or when it failed (`failed`, with the last lines of the build's output in `error`).

### `POST /v1/addons`

`{"name": "grok"}` builds one of exeat's own agents. `{"name": "opencode"}` adds a shipped recipe and builds its image. `{"recipe": "<yaml>", "unchecked": true}` adds any other recipe; without `unchecked` it is refused, so an app has to show that exeat has not checked it. `"no_build": true` writes the recipe and policy and leaves the image for later. A build is `202` with `"building": true`; poll the list for its state.

A recipe says only how to install and start an agent and which model providers it talks to. It has no fields for hosts, mounts, secrets, commands, or privileges, and unknown fields are refused. exeat writes the add-on's policy itself (`~/.exeat/policies/<name>.yaml`, starting with `# Written by exeat for the`), opening only the providers the recipe names, with their keys swapped in by the proxy as for any agent, plus the npm and PyPI registries for reads and GitHub with pushes needing approval. A recipe holding one of your real keys is refused. Environment variables a recipe sets cannot be named like a key, a proxy or certificate setting, `PATH`, `HOME`, or `NODE_OPTIONS`. Install steps are one line each and cannot add Dockerfile flags or heredocs. The image builds from a context holding only its Dockerfile and entrypoint.

The image build itself runs outside the sandbox, with network access, like `docker build`: package install scripts run there. That is why recipes exeat has not checked need `unchecked`.

### `POST /v1/addons/{name}/update`

Rebuilds the image from fresh packages (`--pull --no-cache`), for a new release right now. `202`.

### `PUT /v1/addons/automatic-updates`

`{"on": false}` stops automatic updates and `{"on": true}` starts them again; `automatic_updates` in `GET /v1/addons` says which it is. They are on unless turned off, and only the Mac's owner can change it.

While they are on, exeat looks up the newest release of each tool on this Mac about once a day, at npm, or in Google's public changelog for Antigravity, and rebuilds the image in the background when there is a newer one. A run that is going keeps the version it started with; the next one starts on the new image. Each image runs its tool once while it builds, so a release that can't start fails the build (`build.state` is `failed`) and the image that works stays. The image that was replaced is removed. An add-on from a recipe exeat hasn't checked is never rebuilt by itself. (shipyard-media/kip#304)

### `DELETE /v1/addons/{name}`

Removes an add-on's recipe and the policy exeat wrote for it (never a policy exeat did not write), or one of exeat's own agents' images. Keys and sign-ins stay. `409` while it is running.

### Running an add-on

Start the daemon with its policy (`exeat daemon --policy ~/.exeat/policies/opencode.yaml`) and send `POST /v1/runs` with `"agent": "opencode"`. `model` is passed in the recipe's own form (`--model openrouter/...` for OpenCode). With `ollama_model` or `local_server`, the run goes to a model on this Mac, if the recipe has a local setting and the server answers chat completions.

## Signing agents in (`/v1/sign-in/{agent}`)

Host API only, for the app on this Mac. A sandbox has no route to it. Keys
are written to the secrets file (mode 0600) and loaded at once, with no
restart. No response contains a key or token.

### `GET /v1/sign-in/{agent}`

```json
{"agent":"grok","signed_in":true,
 "methods":[
   {"id":"grok-account","kind":"account","title":"xAI account","help":"For a SuperGrok or X Premium plan. …","signed_in":true},
   {"id":"xai","kind":"key","title":"xAI API key","help":"Create one at console.x.ai.","prefix":"xai-","signed_in":false}],
 "account":{"state":"waiting","url":"https://accounts.x.ai/…","code":"ABCD-1234"}}
```

`kind` is `key` (an API key), `token` (a token the person makes on their
account, pasted) or `account` (a sign-in the daemon starts). `signed_in` is
false when that method's credential is stored but expired or rejected;
`detail` then says to sign in again. `account` is
null until one is started; its `state` is `starting`, `waiting` (show `url`
and `code`), `signed-in`, `failed` (with `error`) or `cancelled`.

| Agent | Ways to sign in |
| --- | --- |
| `grok` | `grok-account` (account), `xai` |
| `claude` | `claude-subscription`, `anthropic` |
| `codex` | `codex-subscription`, `codex-account` (Codex access token, must start `at-`), `openai` |
| `agy` | `agy-subscription`, `gemini` |
| an add-on | one key per provider in its recipe |

A subscription method has `kind: "subscription"`. `signed_in` on that method, and top-level `subscription_signed_in`, are true when the CLI's own auth file under `~/.exeat/agent-auth/{agent}` exists and is non-empty. Status uses file metadata only. Top-level `signed_in` stays the API-key / access-token status, so a client can tell the two apart. `GET /v1/addons` also reports `subscription_signed_in` on `claude`, `agy`, and `codex`.

When a subscription login is running or just finished, top-level `account` is:

```json
{"status":"pending","url":"https://…","user_code":null,"needs_code":false,"error":null}
```

`status` is `pending`, `needs_code`, `signed_in`, `failed`, or `cancelled`. `account` is `null` when no login is active. While one is, `expires_in` is the seconds left to finish it (a login lasts 15 minutes). Only an https URL on the vendor's sign-in hosts and an optional user code are passed on. CLI token output is never returned.

### `POST /v1/sign-in/{agent}`

`{"method":"xai","value":"xai-…"}` saves a key or token: 200 with
`{"agent","saved","warning","status"}`. A value with spaces inside, one for
another agent's method, a Codex token without `at-`, or one the daemon would
refuse at startup gets 400, and nothing is saved.

`{"method":"grok-account"}` starts the xAI account sign-in: 202 with
`{"agent","account"}`. The daemon runs `grok login --device-auth` on this
Mac with its own Grok home, passes on only the xAI address and the code it
prints, and loads the sign-in when it finishes. 409 when Grok Build isn't
installed on this Mac. A second call while one is waiting returns that one.

`{"method":"claude-subscription"}` (or `agy-subscription`, `codex-subscription`) starts the official CLI login inside that agent's sandbox, with the isolated auth volume mounted. The response is the updated `GET /v1/sign-in/{agent}` JSON. `{"method":"claude-subscription","code":"…"}` writes a pasted authorization code to the login CLI's stdin when the CLI is waiting for one. The code must be non-empty and must not contain control characters other than a trailing newline. 409 when the agent is not in the loaded policy.

### `DELETE /v1/sign-in/{agent}/{method}`

Removes a saved key or token, or the account sign-in (and stops one that is
waiting). The key itself still works until it is revoked where it was made;
`note` says so.

`DELETE /v1/sign-in/{agent}/{agent}-subscription` cancels an in-flight subscription login and clears `~/.exeat/agent-auth/{agent}`. `?cancel_only=true` only cancels the login and leaves existing auth files. The response is the updated sign-in JSON.

## API keys by service (`/v1/keys`)

Host API only, and the owner's: a family member gets 403 `owner_only`. These are the same
keys the agents' sign-ins save, under the same names in the secrets file, so no agent has to
be named or installed. Chat through `/v1/egress/{provider}/…` and every agent that uses the
service read the one key. No response contains a key.

- `GET /v1/keys`: `{"keys":[{"id":"openrouter","title":"OpenRouter","help":"Create one at openrouter.ai.","prefix":"sk-or-","used_for":"model","saved":true,"usable":true}]}`, one row for each of `anthropic`, `openai`, `openrouter`, `xai`, `groq` and `gemini` (`used_for` `model`), then `tavily`, `exa` and `brave` (`used_for` `search`). `usable` is false when a saved key was rejected; `detail` then says so.
- `PUT /v1/keys/{id}` with `{"value":"…"}`: checks and saves it, loaded at once: `{"saved","warning","keys"}`. The refusals are the sign-in's (400, nothing saved). 404 for any other service. The service itself isn't asked whether the key works.
- `DELETE /v1/keys/{id}`: `{"removed","note","keys"}`. Every agent that used the key loses it.

## `GET /v1/approvals`

Pending approval requests only. When the wait elapses, the approval becomes `expired`, leaves this list, and is published on `GET /v1/events` with `"state":"expired"`. The wait is `approval_timeout_secs` in the policy (default 600) or `--approval-timeout`.

```json
{
  "approvals": [
    {
      "id": "ap_b55ede4be63b",
      "session_id": "ses_123",
      "sandbox": "sbx_7f3a",
      "label": "git push",
      "detail": "POST /repo.git/git-receive-pack host=github.com",
      "created": "2026-12-09T23:23:49Z",
      "state": "pending",
      "host": "github.com"
    }
  ]
}
```

A `git push` through the proxy also carries `push`, read from the project folder of the sandbox that is running:

```json
"push": {
  "remote": "origin",
  "remote_url": "https://github.com/me/app.git",
  "branch": "main",
  "refs": ["refs/heads/main"],
  "commit_count": 3,
  "commits": [
    { "sha": "9f3c…", "subject": "Add retry to the upload client" },
    { "sha": "41ab…", "subject": "Test the retry limit" }
  ],
  "files_changed": 4,
  "files": ["src/upload.rs", "src/retry.rs", "tests/upload.rs", "README.md"],
  "new_branch": false,
  "delete": false,
  "forced": false
}
```

`refs`, `branch`, and `remote_url` come from the request itself. `remote` is the name from the project's git config whose URL matches, or `host/path`. `commits` holds up to 20, newest first, and `files` up to 10; the counts are the full numbers. `commit_count`, `files_changed`, and `forced` are omitted when the commits are not in the project folder (for example a clone made inside the sandbox). For a new branch the commits are the ones not on the remote's tracking refs.

The project's `.git` is writable by the agent, so the daemon never runs git inside it. Git runs against a scratch bare repository in the state directory with the project's object directory as an alternate, `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ALLOW_PROTOCOL=none`, and a 4 second limit per call. The project's config, hooks, and attributes are not loaded; the remote name comes from reading the config text.

A request to open a pull request on GitHub (REST `POST /repos/{owner}/{repo}/pulls`, or the `createPullRequest` mutation that `gh pr create` sends) carries `pull_request`, read from the request body. `body` is cut at 2000 characters.

```json
"pull_request": {
  "repo": "me/app",
  "title": "Add retry to the upload client",
  "body": "Retries a failed upload three times…",
  "head": "agent/upload-retry",
  "base": "main",
  "draft": false
}
```

A GitHub push, pull request or comment always shows a card, even after `"always": true` for the host.

## `POST /v1/approvals/{id}/approve`

## `POST /v1/approvals/{id}/deny`

Body is optional. `{}` or an empty body records the decision. `"always": true` on approve also lets that host through for the rest of this daemon process without another prompt. It does not edit the policy file. On an ask about an unlisted site (one with `site`), `"always": true` keeps the site for good instead; see "Unlisted sites" below.

```json
{ "always": true }
```

```json
{
  "id": "ap_b55ede4be63b",
  "session_id": "ses_123",
  "sandbox": "sbx_7f3a",
  "label": "git push",
  "detail": "POST /repo.git/git-receive-pack host=github.com",
  "created": "2026-12-09T23:23:49Z",
  "state": "approved",
  "host": "github.com"
}
```

A second decision for the same id is `409`.

An approval with `secret` is allowed this way only when `secret.type_it` is false, and `always` and `every` mean nothing for it.

## `POST /v1/approvals/{id}/secret`

Allows an approval that has `secret`, with the value the person typed, sealed as `/v1/vault` says. `save: true` keeps it in the Keychain. `400` when it can't be opened, also when the card showed something else than the ask; `409` with the reason when the value can't be used or saved, and the approval is still up. The approval's `secret` is `{"name", "kind": "site" | "command", "place": "api.weather.example", "how": "X-Api-Key", "why", "type_it": true, "again"?, "used_at"?: ["…"], "can_save": true}`. Everything but `name` and `why` is the daemon's own.

### Unlisted sites

With `unlisted_sites: ask` in the policy (the shipped agent policies set it, and a file that doesn't say means it), a host the policy does not list is asked about instead of refused, on ports 443 and 80 only. The approval carries `site`, the name a person knows (`linkedin.com` for `www.linkedin.com`), and the label `open <site>`:

```json
{ "id": "ap_9c1d", "sandbox": "sbx_7f3a", "label": "open linkedin.com", "site": "linkedin.com", "host": "www.linkedin.com", "state": "pending" }
```

- Approve is "Allow Once": the site is open for the rest of that sandbox's run. Approve with `"always": true` is "Always Allow": the site is added to `allowed-sites.json` in the state directory (mode 0600) and every later hosted run may open it and its subdomains without asking. The policy file is not edited. Deny is "Don't Allow": the site stays refused for the rest of that run without another ask.
- Requests to the same site from the same run while the ask is up wait on that one ask.
- Nobody is asked, and the site is refused at once, when no client is reading `/v1/events` (a headless run with no app or agent loop to show the ask), or when the request cannot be tied to one sandbox.
- Still refused with no ask: IP literals, other ports, hosts with a `deny` rule, private and loopback answers, every run on a local model, and hosts on a site the policy already lists a host on (`code.grok.com` when `cli-chat-proxy.grok.com` is listed). An allowed site never opens such a host either.
- A refused site gets `403` with a plain-words body an agent can pass on as is, and an `x-site-refusal` header that says why, also on a refused `CONNECT`: `denied` (the person chose Don't Allow, now or earlier in the run: `<site> was not opened because the person chose not to allow it.`), `unanswered` (nobody answered in time), `not-asked` (nobody could be asked) or `blocked` (the policy or this Mac's settings refuse the site, and no question is coming). The last two are also the audit event's `code` on `/v1/events`: `site_not_asked` and `site_blocked`.
- A request to the proxy with `x-site-ask: no` never raises a question. Where one would be needed it gets `x-site-refusal: left-out`, and the audit event has the code `site_left_out`. It doesn't wait on a question that is up. The browser in the tools sandbox sets it on everything but the page the agent opens. The header is taken off before anything is passed on.

## `/v1/access`

Host surfaces only, and never for a family member (`403 owner_only`). What the person chose in an app, over the policy. It is kept in `access.json` in the state directory (mode 0600), applies from the next request on, and never changes the policy file.

- `GET /v1/access`:

```json
{
  "new_sites": { "now": "ask", "chosen": null, "policy": null },
  "clients": {
    "planloopd": {
      "providers": ["openai", "tavily"],
      "models": ["gpt-*"],
      "added": { "providers": ["tavily"], "models": [] },
      "blocked": ["exa"]
    }
  }
}
```

  `now` is what holds: `ask`, `open` or `block`. `chosen` is the person's choice and `policy` what the policy says; either can be null. `providers` and `models` include what was `added`. `blocked` lists services the client lacks and can't be given, because the policy has a `deny` rule for their host.
- `PUT /v1/access/new-sites` `{"choice": "ask"}`, `{"choice": "open"}` or `{"choice": null}` (go by the policy again). `open` covers ordinary websites on ports 443 and 80. Hosts with a `deny` rule, hosts on a site the policy lists, IP literals, private and loopback answers and local-model runs stay refused.
- `POST /v1/access/clients/{client}` `{"providers": ["tavily"], "models": ["claude-*"]}` allows a client the policy already has these too. The answer is `GET /v1/access` with `refused`, the services a `deny` rule keeps out.
- `DELETE /v1/access/clients/{client}` takes back everything added to it.

## `GET /v1/sites`

## `DELETE /v1/sites/{site}`

Host surfaces only. `GET` lists the sites the person chose "Always Allow" for: `{"sites": ["linkedin.com"]}`. `DELETE` removes one and answers with the new list, or `404` when it was not on the list. There is no route to add a site: a site is added only by approving an ask with `"always": true`.

`session_id` is the daemon's `ses_…` id and does not change. `sandbox` is the `sbx_…` the ask came from. It is present on `GET /v1/approvals`, on the approve and deny responses, and on the SSE `approval` event, and it is omitted when the caller cannot be tied to one sandbox. The proxy and the sandbox control port use the source address, and only when that address was recorded for exactly one running sandbox. The daemon does not fill it from "whichever sandbox started last".

## GitHub connection (`/v1/connections`)

Host surfaces only. The connection is a GitHub App user token kept on this Mac in `~/.exeat/connections/github.json` (mode 0600, folder 0700). It is never in `secrets.env` and never in a sandbox.

- `GET /v1/connections`: `{"connections": [<status>]}`. `GET /v1/connections/github` returns the one status.
- `POST /v1/connections/github/sign-in`: asks GitHub for a device code. The status then has `"state": "signing_in"` and `sign_in: {code, url, expires}`. Show the code and open the URL; the daemon waits for GitHub in the background. `409` while the app is not set up.
- `DELETE /v1/connections/github/sign-in`: stop waiting.
- `DELETE /v1/connections/github`: forget the sign-in on this Mac. The app stays installed on GitHub.
- `POST /v1/connections/github/repos/refresh`: re-read the repositories the app is installed on for this person.
- `GET /v1/connections/github/pulls/{owner}/{repo}/{number}`: `title`, `state`, `merged`, `draft`, `mergeable`, `mergeable_state`, `url`, `head`, `head_sha`, `base`, and `checks: {total, passed, failed, running}`.
- `POST /v1/connections/github/pulls/{owner}/{repo}/{number}/merge`: `{"sha": "<reviewed head_sha>", "method": "merge" | "squash" | "rebase"}`. The app calls this only when the person taps Merge. A sandbox cannot merge: the proxy refuses the merge route.
- `POST /v1/connections/github/clone`: `{"repo": "me/app", "path": "/Users/me/Code/app"}` clones into a new folder on the host. Git fetches through a temporary loopback URL. The daemon authenticates the upstream requests, and the clone keeps its GitHub origin URL.

Status:

```json
{
  "provider": "github",
  "name": "GitHub",
  "configured": true,
  "state": "connected",
  "account": "octocat",
  "account_name": "The Octocat",
  "repositories": ["octocat/hello-world"],
  "repositories_checked": "2026-12-18T04:10:00Z",
  "install_url": "https://github.com/apps/<slug>/installations/new"
}
```

`state` is `not_set_up` (this build has no GitHub App yet), `not_connected`, `signing_in`, `connected`, or `needs_sign_in` (GitHub refused the refresh token). `error` says why the last sign-in ended without a token.

Which app: `EXEAT_GITHUB_CLIENT_ID` and `EXEAT_GITHUB_APP_SLUG`, else `~/.exeat/github-app.json` (`{"client_id": "Iv23…", "slug": "…"}`), else what those two variables were when exeat was compiled, else placeholders ([GITHUB_APP.md](GITHUB_APP.md)). The device flow and the refresh need no client secret, so none ships.

What a sandbox may do once connected: fetch and read; push (asks, with the push card; a force push or a branch deletion is refused); open a pull request or comment (asks, with the pull request on the card); nothing else that changes GitHub. A repository not in `repositories` is refused when the token would be sent.

## `GET /v1/usage`

Today's egress use and the daily token limit for each client in the policy, on the host API only.

```json
{"day":"2026-12-18","resets_at":"2026-12-19T00:00:00Z","min_tokens":10000,"max_tokens":1000000000,
 "clients":{"planloopd":{"input_tokens":1100000,"output_tokens":140000,"tokens":1240000,
  "limit":2400000,"daily_limit":2000000,"policy_limit":400000,"raised_today":400000,
  "models":{"claude-haiku-5-5":{"input_tokens":1100000,"output_tokens":140000}}}}}
```

`limit` is today's limit (`null` when there is none). `daily_limit` is the limit for every day, `policy_limit` the policy's `daily_token_cap`, and `raised_today` what `POST /v1/usage/raise` added for today. `models` splits the tokens by the request's `model` (up to 64 a day); tokens from a call with no model count only in the totals. In a model's line, `cached_input_tokens` and `cache_write_tokens` are the parts of `input_tokens` the provider read from its prompt cache and stored there, and `reported_cost_usd` is there when the upstream reported a cost. The limits count every token, cached or not. `reported_cost_usd` is present when an upstream reported a cost.

## `PUT /v1/usage/limit`

`{"client":"planloopd","daily_tokens":2000000}` sets the limit for every day; `"daily_tokens": null` goes back to the policy's. `client` defaults to `planloopd`. The amount must be 10,000 to 1,000,000,000 (`400`); there is no "no limit" here, so an app can't remove a cap the policy sets. A client the policy doesn't list is `404`. The change applies to the next egress request without a restart and is kept in `egress-limits.json` (mode `0600`) under the state directory; the policy file is not rewritten. The answer is the same as `GET /v1/usage`.

## `POST /v1/usage/raise`

`{"client":"planloopd","tokens":1000000}` adds tokens to the limit for the current local day only. Two raises on one day add up. Same range, answer and errors as `PUT /v1/usage/limit`.

## `GET /v1/decisions?limit=50`

The most recent audit records, oldest first inside the returned window. `limit` defaults to 50 and is capped at 200. `secret_injected` is present only when a real key was swapped in. The secret value is never included.

```json
{
  "decisions": [
    {
      "ts": "2026-12-09T23:23:40.100Z",
      "session": "ses_123",
      "decision": "deny",
      "host": "example.com",
      "method": "CONNECT",
      "reason": "example.com is not on the allow list",
      "channel": "proxy"
    },
    {
      "ts": "2026-12-09T23:23:41.200Z",
      "session": "ses_123",
      "decision": "allow",
      "host": "api.anthropic.com",
      "method": "POST",
      "path": "/v1/messages",
      "reason": "credential injected",
      "secret_injected": true,
      "credential": "api-key",
      "secret": "anthropic",
      "channel": "proxy"
    }
  ]
}
```

A line with `secret_injected` also has `credential`, the kind of credential the proxy added (`api-key`, `grok-subscription`, or `codex-access-token`), and `secret`, the policy secret id. The value is never in the log.

`decision` is `allow`, `deny`, `ask`, or `approve`; on the `session` channel `start` or `exit`; and on the `gitguard` channel `tamper` (the guard put something back; `path` is `.git`, `.git/config`, or the hook, and `reason` says what, such as "restored .git/config after the sandbox added core.fsmonitor") or `warn`. A `session` or `gitguard` line has the sandbox in `sandbox`, because that line is about one sandbox the daemon started. A `proxy`, `dns`, `firewall`, or `approval` line has `sandbox` only when the source address matched exactly one running sandbox; otherwise the field is omitted. `session` on every line stays the daemon's `ses_…` id. A `session` line also has the agent in `command`, and a reason such as `started claude in app`, `claude exited with code 0`, or `claude stopped by you`.

## `GET /v1/events`

`Content-Type: text/event-stream`. Each event is one JSON object on a `data:` line. Keepalives are comment lines (`: keepalive`).

```
data: {"type":"audit","event":{"ts":"2026-12-09T23:23:40.100Z","session":"ses_123","decision":"deny","host":"example.com","reason":"example.com is not on the allow list","channel":"proxy"}}

data: {"type":"approval","approval":{"id":"ap_1","session_id":"ses_123","sandbox":"sbx_7f3a","label":"git push","detail":"POST /repo.git/git-receive-pack host=github.com","created":"2026-12-09T23:23:49Z","state":"pending","host":"github.com"}}
```

An approval is sent when it is asked (`pending`), when a person answers it (`approved` or `denied`), and when it runs out of time (`expired`).

## `GET /v1/audit`

The raw JSONL file as `application/x-ndjson`.

## Talking to the socket

```sh
curl --unix-socket ~/.exeat/exeat.sock http://exeat/v1/approvals
curl --unix-socket ~/.exeat/exeat.sock \
  -X POST -H 'content-type: application/json' \
  -d '{"always":true}' \
  http://exeat/v1/approvals/ap_1/approve
```

The sandbox control port accepts `POST /v1/sandbox/approvals` and `GET /v1/sandbox/approvals/{id}/wait`. It does not serve approve, deny, sessions, or decisions. On Linux that port is bound on the container bridge. In proxy-container mode the forwarder carries it to the daemon on a separate socket from the proxy, and a request from the sandbox to approve still gets 404.

## Policy: credentials

A secret in the policy is `id`, `env` (the host variable with the real value, also the sandbox variable that gets the placeholder), `header`, optional `prefix` (`"Bearer "` for a bearer token), `hosts`, and:

- `kind`: `api-key` (the default), `grok-subscription`, `codex-access-token`, or `github-app` (the GitHub connection's token, never read from `secrets.env`). An older policy may still name `claude-subscription`; that secret is dropped at load and never injected.
- `also_prefixes`: other prefixes the sandbox may send the placeholder with (`gh` sends `token `, others `Bearer `).
- `basic_user`: also accept `Authorization: Basic base64(<user>:<placeholder>)`, as git sends; the real value goes out the same way.
- `optional: true`: the daemon starts without it; a missing optional secret gets no placeholder and is never injected.
- `also_env`: more sandbox variable names for the same placeholder.

A host rule names its credential with `secret: <id>`, or several with `secrets: [<id>, …]`; the proxy injects the one whose exact placeholder the request presents in that secret's header (`Authorization: Bearer <placeholder>` for the Claude sign-in, `x-api-key: <placeholder>` for the key) and refuses a request that presents none. Other headers, such as `anthropic-beta`, pass through unchanged.

`credential_optional: true` on a host rule lets a request with no credential header through without one (public reads from GitHub before a connection exists). Any other credential is still refused. `inspect: github-git` or `inspect: github-api` runs the GitHub rules above on each decrypted request; an inspector only ever makes a decision stricter.
