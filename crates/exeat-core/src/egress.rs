//! Frontier-model egress policy: which local client may call which provider,
//! path, and model. The daemon applies this on its Unix socket only.
//!
//! The `x-exeat-client` header is advisory. The socket is mode 0600, so only
//! the same user can connect.
//!
//! TODO: optional per-client token file `~/.exeat/clients/<name>.token`.
//! A token would require a secret the client holds, instead of trusting the
//! header. Not implemented.

use crate::audit::format_usd;
use crate::policy::{ClientRule, Policy};
use chrono::{DateTime, Local, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const KNOWN_PROVIDERS: &[&str] = &[
    "anthropic",
    "brave",
    "exa",
    "gemini",
    "groq",
    "openai",
    "openrouter",
    "tavily",
    "xai",
];

/// Web-search providers. Their responses are not LLM token-usage JSON, and
/// a search call has no `model` field to match against the client rule.
pub fn is_search_provider(provider: &str) -> bool {
    matches!(provider, "brave" | "exa" | "tavily")
}

/// A web-search service, and how its key is bound to its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchService {
    pub id: &'static str,
    pub title: &'static str,
    /// Its line in the secrets file.
    pub env: &'static str,
    header: &'static str,
    prefix: &'static str,
    host: &'static str,
}

/// The search services, in the order an app offers them.
pub const SEARCH_SERVICES: &[SearchService] = &[
    SearchService {
        id: "tavily",
        title: "Tavily",
        env: "TAVILY_API_KEY",
        header: "authorization",
        prefix: "Bearer ",
        host: "api.tavily.com",
    },
    SearchService {
        id: "exa",
        title: "Exa",
        env: "EXA_API_KEY",
        header: "x-api-key",
        prefix: "",
        host: "api.exa.ai",
    },
    SearchService {
        id: "brave",
        title: "Brave Search",
        env: "BRAVE_SEARCH_API_KEY",
        header: "x-subscription-token",
        prefix: "",
        host: "api.search.brave.com",
    },
];

pub fn search_service(id: &str) -> Option<&'static SearchService> {
    SEARCH_SERVICES.iter().find(|s| s.id == id)
}

/// The model services' keys, as the shipped policies bind them: id, line in the secrets file,
/// header and prefix. The host is [`upstream_host`]'s.
const MODEL_KEYS: &[(&str, &str, &str, &str)] = &[
    ("anthropic", "ANTHROPIC_API_KEY", "x-api-key", ""),
    ("openai", "OPENAI_API_KEY", "authorization", "Bearer "),
    ("xai", "XAI_API_KEY", "authorization", "Bearer "),
    ("groq", "GROQ_API_KEY", "authorization", "Bearer "),
    (
        "openrouter",
        "OPENROUTER_API_KEY",
        "authorization",
        "Bearer ",
    ),
    ("gemini", "GEMINI_API_KEY", "x-goog-api-key", ""),
];

/// Binds the key of each model and search service to that service's host, when the policy has
/// clients but says nothing of the key. Without a binding the daemon never reads the key, and a
/// policy written before a service existed has none. Whether a client may use the service is a
/// separate check, on every call: a person can allow it later without a restart (#81). Every
/// binding is optional and opens no host to a sandbox: only egress dials these.
///
/// A policy that binds the host, the variable or the id itself is left as it is.
pub fn bind_service_keys(policy: &mut Policy) {
    if policy.clients.is_empty() {
        return;
    }
    let models = MODEL_KEYS.iter().filter_map(|(id, env, header, prefix)| {
        Some((*id, *env, *header, *prefix, upstream_host(id)?))
    });
    let search = SEARCH_SERVICES
        .iter()
        .map(|s| (s.id, s.env, s.header, s.prefix, s.host));
    for (id, env, header, prefix, host) in models.chain(search) {
        let bound = policy.secrets.iter().any(|s| {
            s.id == id
                || s.env == env
                || s.also_env.iter().any(|e| e == env)
                || s.hosts
                    .iter()
                    .any(|pattern| crate::policy::host_matches(pattern, host))
        });
        if bound {
            continue;
        }
        policy.secrets.push(crate::policy::SecretRule {
            id: id.into(),
            env: env.into(),
            also_env: Vec::new(),
            header: header.into(),
            prefix: prefix.into(),
            also_prefixes: Vec::new(),
            basic_user: String::new(),
            placeholder: String::new(),
            hosts: vec![host.into()],
            kind: String::new(),
            optional: true,
        });
    }
}

/// OpenRouter includes `usage.cost` (USD) on every chat completion, in the
/// JSON body and in the final SSE chunk. The usage-accounting docs, checked
/// 2026-12-12, say that needs no request flag: `usage: {include: true}` is
/// deprecated and ignored. Anthropic, Gemini, Groq, OpenAI, and xAI do not report a
/// dollar cost, so a dollar cap does not move for them.
pub fn provider_reports_cost(provider: &str) -> bool {
    provider == "openrouter"
}

pub const ANTHROPIC_PLACEHOLDER: &str = "exeat-egress-anthropic-placeholder";
pub const BRAVE_PLACEHOLDER: &str = "exeat-egress-brave-placeholder";
pub const EXA_PLACEHOLDER: &str = "exeat-egress-exa-placeholder";
pub const GEMINI_PLACEHOLDER: &str = "exeat-egress-gemini-placeholder";
pub const GROQ_PLACEHOLDER: &str = "exeat-egress-groq-placeholder";
pub const OPENAI_PLACEHOLDER: &str = "exeat-egress-openai-placeholder";
pub const OPENROUTER_PLACEHOLDER: &str = "exeat-egress-openrouter-placeholder";
pub const TAVILY_PLACEHOLDER: &str = "exeat-egress-tavily-placeholder";
pub const XAI_PLACEHOLDER: &str = "exeat-egress-xai-placeholder";

/// Header name and exact value the local client must send.
pub fn placeholder_header(provider: &str) -> Option<(&'static str, &'static str)> {
    match provider {
        "anthropic" => Some(("x-api-key", ANTHROPIC_PLACEHOLDER)),
        "brave" => Some(("x-subscription-token", BRAVE_PLACEHOLDER)),
        "exa" => Some(("x-api-key", EXA_PLACEHOLDER)),
        "gemini" => Some(("authorization", "Bearer exeat-egress-gemini-placeholder")),
        "groq" => Some(("authorization", "Bearer exeat-egress-groq-placeholder")),
        "openai" => Some(("authorization", "Bearer exeat-egress-openai-placeholder")),
        "openrouter" => Some((
            "authorization",
            "Bearer exeat-egress-openrouter-placeholder",
        )),
        "tavily" => Some(("authorization", "Bearer exeat-egress-tavily-placeholder")),
        "xai" => Some(("authorization", "Bearer exeat-egress-xai-placeholder")),
        _ => None,
    }
}

/// Upstream origin. The request cannot choose this.
///
/// Groq's OpenAI-compatible API is `https://api.groq.com/openai/v1`.
/// OpenRouter's is `https://openrouter.ai/api/v1`. Gemini's is
/// `https://generativelanguage.googleapis.com/v1beta/openai`. The origin here
/// is only the host; [`upstream_request_target`] adds the rest.
pub fn upstream_origin(provider: &str) -> Option<&'static str> {
    match provider {
        "anthropic" => Some("https://api.anthropic.com"),
        "brave" => Some("https://api.search.brave.com"),
        "exa" => Some("https://api.exa.ai"),
        "gemini" => Some("https://generativelanguage.googleapis.com"),
        "groq" => Some("https://api.groq.com"),
        "openai" => Some("https://api.openai.com"),
        "openrouter" => Some("https://openrouter.ai"),
        "tavily" => Some("https://api.tavily.com"),
        "xai" => Some("https://api.x.ai"),
        _ => None,
    }
}

/// Extra path on the origin. Empty except Gemini (`/v1beta/openai`), Groq
/// (`/openai`), and OpenRouter (`/api`).
pub fn upstream_path_prefix(provider: &str) -> &'static str {
    match provider {
        "gemini" => "/v1beta/openai",
        "groq" => "/openai",
        "openrouter" => "/api",
        _ => "",
    }
}

/// Request target sent upstream. The client's path is unchanged (`v1/chat/completions`).
/// Groq is prefixed so the wire path is `/openai/v1/chat/completions`.
/// OpenRouter is prefixed so the wire path is `/api/v1/chat/completions`.
/// Gemini's compatible API has no `v1` segment, so `v1/chat/completions` is
/// sent as `/v1beta/openai/chat/completions`.
pub fn upstream_request_target(provider: &str, path: &str, query: &str) -> String {
    let prefix = upstream_path_prefix(provider);
    let path = if provider == "gemini" {
        path.strip_prefix("v1/").unwrap_or(path)
    } else {
        path
    };
    if query.is_empty() {
        format!("{prefix}/{path}")
    } else {
        format!("{prefix}/{path}?{query}")
    }
}

pub fn upstream_host(provider: &str) -> Option<&'static str> {
    upstream_origin(provider).and_then(|origin| origin.strip_prefix("https://"))
}

/// OpenAI chat completions and the model list. Groq and OpenRouter use these
/// same paths; their prefixes are applied only when the request is built.
const OPENAI_CHAT_PATHS: &[&str] = &["v1/chat/completions", "v1/models"];

fn allowed_paths(provider: &str) -> &'static [&'static str] {
    match provider {
        "anthropic" => &["v1/messages", "v1/messages/count_tokens", "v1/models"],
        "brave" => &["res/v1/web/search"],
        "exa" | "tavily" => &["search"],
        "gemini" | "groq" | "openrouter" => OPENAI_CHAT_PATHS,
        "openai" => &["v1/chat/completions", "v1/responses", "v1/models"],
        "xai" => &[
            "v1/chat/completions",
            "v1/responses",
            "v1/messages",
            "v1/models",
        ],
        _ => &[],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressCode {
    BadCredential,
    UnknownProvider,
    ClientNotAllowed,
    ProviderNotAllowed,
    ModelNotAllowed,
    PathNotAllowed,
    NoUpstreamKey,
    /// A leftover Claude consumer OAuth token is in secrets.env, and no
    /// API key is. The token is not injected.
    SubscriptionToken,
}

impl EgressCode {
    pub fn as_str(self) -> &'static str {
        match self {
            EgressCode::BadCredential => "bad_credential",
            EgressCode::UnknownProvider => "unknown_provider",
            EgressCode::ClientNotAllowed => "client_not_allowed",
            EgressCode::ProviderNotAllowed => "provider_not_allowed",
            EgressCode::ModelNotAllowed => "model_not_allowed",
            EgressCode::PathNotAllowed => "path_not_allowed",
            EgressCode::NoUpstreamKey => "no_upstream_key",
            EgressCode::SubscriptionToken => "subscription_token",
        }
    }

    /// Human text. It never includes a credential, a header value, or the
    /// raw model string (a caller could put a key there).
    pub fn message(self, client: &str, provider: &str) -> String {
        match self {
            EgressCode::BadCredential => "egress credential did not match".into(),
            EgressCode::UnknownProvider => "unknown egress provider".into(),
            EgressCode::ClientNotAllowed => {
                format!("client '{client}' is not allowed to use egress")
            }
            EgressCode::ProviderNotAllowed => {
                format!("client '{client}' may not use this provider")
            }
            EgressCode::ModelNotAllowed => {
                format!("model is not allowed for client '{client}'")
            }
            EgressCode::PathNotAllowed => "path is not allowed for this provider".into(),
            EgressCode::NoUpstreamKey => {
                format!("no upstream credential is configured for {provider}")
            }
            EgressCode::SubscriptionToken => {
                let name = crate::NAME;
                format!(
                    "exeat does not proxy a Claude consumer OAuth token. Store an Anthropic API key: `{name} login claude`"
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRoute {
    pub provider: String,
    pub path: String,
    pub query: String,
}

/// Split `/v1/egress/{provider}/{path}` and reject anything that could retarget
/// the upstream host. `target` is the HTTP request target, including a query.
pub fn parse_route(target: &str) -> Result<EgressRoute, EgressCode> {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };
    if path.contains('#') || query.contains('#') {
        return Err(EgressCode::PathNotAllowed);
    }
    let rest = path
        .strip_prefix("/v1/egress/")
        .ok_or(EgressCode::UnknownProvider)?;
    if rest.is_empty() {
        return Err(EgressCode::UnknownProvider);
    }
    let (provider, upstream) = match rest.split_once('/') {
        Some((provider, upstream)) => (provider, upstream),
        None => (rest, ""),
    };
    if !KNOWN_PROVIDERS.contains(&provider) {
        return Err(EgressCode::UnknownProvider);
    }
    if !query_ok(query) || !path_ok(upstream) || !allowed_paths(provider).contains(&upstream) {
        return Err(EgressCode::PathNotAllowed);
    }
    Ok(EgressRoute {
        provider: provider.to_string(),
        path: upstream.to_string(),
        query: query.to_string(),
    })
}

fn path_ok(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains("://")
        || path.starts_with("//")
        || path.contains('%')
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn query_ok(query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    if query.contains("..")
        || query.contains('\\')
        || query.contains('\0')
        || query.contains('\n')
        || query.contains('\r')
        || query.contains("://")
    {
        return false;
    }
    let lower = query.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return false;
    }
    query.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | '=' | '&' | '%' | '~' | '+' | ',')
    })
}

/// `GET` is the model list, or Brave web search. `POST` is every other
/// allowed path. Search providers accept only the method their API uses.
pub fn method_allowed(method: &str, provider: &str, path: &str) -> bool {
    if is_search_provider(provider) {
        return match provider {
            "brave" => method.eq_ignore_ascii_case("GET") && path == "res/v1/web/search",
            "exa" | "tavily" => method.eq_ignore_ascii_case("POST") && path == "search",
            _ => false,
        };
    }
    if method.eq_ignore_ascii_case("GET") {
        path == "v1/models"
    } else {
        method.eq_ignore_ascii_case("POST")
    }
}

/// Model-list GET and every search call skip the JSON `model` check.
pub fn skips_model_check(provider: &str, method: &str, path: &str) -> bool {
    is_search_provider(provider) || (method.eq_ignore_ascii_case("GET") && path == "v1/models")
}

#[derive(Debug, Clone)]
pub struct EgressDecisionInput<'a> {
    pub provider: &'a str,
    pub path: &'a str,
    pub method: &'a str,
    pub client: &'a str,
    pub model: Option<&'a str>,
    pub credential_ok: bool,
    pub has_upstream_key: bool,
}

/// Policy checks after the route is known. Order is the order a caller hits
/// each 403: credential, client, provider, model, then the real key.
/// `GET .../v1/models` and search providers skip the model check.
pub fn decide(policy: &Policy, input: &EgressDecisionInput<'_>) -> Result<(), EgressCode> {
    if !KNOWN_PROVIDERS.contains(&input.provider) {
        return Err(EgressCode::UnknownProvider);
    }
    if !method_allowed(input.method, input.provider, input.path)
        || !allowed_paths(input.provider).contains(&input.path)
    {
        return Err(EgressCode::PathNotAllowed);
    }
    if !input.credential_ok {
        return Err(EgressCode::BadCredential);
    }
    // The header names the caller. `skipperd` is an alias of `planloopd`
    // and does not grant a rule of its own.
    let Some(rule) = crate::policy::client_rule(policy, input.client) else {
        return Err(EgressCode::ClientNotAllowed);
    };
    if !rule.providers.iter().any(|name| name == input.provider) {
        return Err(EgressCode::ProviderNotAllowed);
    }
    if !skips_model_check(input.provider, input.method, input.path)
        && !model_allowed(rule, input.model)
    {
        return Err(EgressCode::ModelNotAllowed);
    }
    if !input.has_upstream_key {
        return Err(EgressCode::NoUpstreamKey);
    }
    Ok(())
}

fn model_allowed(rule: &ClientRule, model: Option<&str>) -> bool {
    let Some(model) = model.map(str::trim).filter(|m| !m.is_empty()) else {
        return false;
    };
    rule.models.iter().any(|pattern| glob_match(pattern, model))
}

/// `*` is any run of characters, `?` is one character. No character classes.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pat = pattern.as_bytes();
    let text = text.as_bytes();
    let mut pi = 0;
    let mut ti = 0;
    let mut star_p: Option<usize> = None;
    let mut star_t = 0;
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(saved) = star_p {
            star_t += 1;
            ti = star_t;
            pi = saved + 1;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Header value is a safe client name, or `unknown` when the header is missing
/// or not a single token. The missing-header case is `unknown`, as specified.
pub fn client_name(header: Option<&str>) -> String {
    let Some(value) = header.map(str::trim).filter(|v| !v.is_empty()) else {
        return "unknown".into();
    };
    if value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        value.to_string()
    } else {
        "unknown".into()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUse {
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// The part of `input_tokens` the provider read from its prompt cache, and the part it
    /// stored there. They cost a client less and more than plain input; the caps count both in
    /// full.
    #[serde(default)]
    pub cached_input_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    /// Upstream `usage.cost` in micro-dollars, when the response included it.
    /// `None` means the field was absent: the audit omits `cost_usd` and the
    /// dollar cap does not move. `Some(0)` is a reported zero. Amounts round
    /// up, so a fraction of a micro-dollar still counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_cost_micros: Option<i64>,
    /// A `usage` object was present. Token counts of zero with this false
    /// mean the body did not report usage, so the token cap did not move.
    #[serde(default)]
    pub usage_seen: bool,
}

impl TokenUse {
    pub fn total(self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Pull token counts out of a non-streaming JSON body. Cache creation and
/// cache read tokens are added to input so they count against the cap.
pub fn usage_from_json(body: &str) -> TokenUse {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return TokenUse::default();
    };
    let mut use_ = TokenUse::default();
    apply_value(&value, &mut use_);
    use_
}

fn apply_value(value: &serde_json::Value, use_: &mut TokenUse) {
    let Some(object) = value.as_object() else {
        return;
    };
    if let Some(usage) = object.get("usage") {
        apply_usage(usage, use_);
    }
    if let Some(message) = object.get("message") {
        if let Some(usage) = message.get("usage") {
            apply_usage(usage, use_);
        }
    }
    if let Some(response) = object.get("response") {
        if let Some(usage) = response.get("usage") {
            apply_usage(usage, use_);
        }
    }
}

fn apply_usage(usage: &serde_json::Value, use_: &mut TokenUse) {
    let Some(object) = usage.as_object() else {
        return;
    };
    use_.usage_seen = true;
    if let Some(input) = json_u64(object.get("input_tokens")) {
        let written = json_u64(object.get("cache_creation_input_tokens")).unwrap_or(0);
        let read = json_u64(object.get("cache_read_input_tokens")).unwrap_or(0);
        use_.input_tokens = input.saturating_add(written).saturating_add(read);
        use_.cache_write_tokens = written;
        use_.cached_input_tokens = read;
    } else if let Some(input) = json_u64(object.get("prompt_tokens")) {
        use_.input_tokens = input;
    }
    // OpenAI's shape (chat completions, then Responses): already part of the input.
    for details in ["prompt_tokens_details", "input_tokens_details"] {
        let Some(details) = object.get(details) else {
            continue;
        };
        if let Some(read) = json_u64(details.get("cached_tokens")) {
            use_.cached_input_tokens = read;
        }
        if let Some(written) = json_u64(details.get("cache_write_tokens")) {
            use_.cache_write_tokens = written;
        }
    }
    if let Some(output) = json_u64(object.get("output_tokens")) {
        use_.output_tokens = output;
    } else if let Some(output) = json_u64(object.get("completion_tokens")) {
        use_.output_tokens = output;
    }
    // Billed USD, when the provider sent a number. A later usage object (the
    // final SSE chunk, or `response.usage`) replaces an earlier one. Absence
    // does not clear a cost already seen. A string, negative, or non-finite
    // value is ignored. A positive fraction rounds up to the next micro-dollar.
    if let Some(micros) = reported_usd_micros(object.get("cost")) {
        use_.reported_cost_micros = Some(micros);
    }
}

/// Round a reported USD cost up to micro-dollars. `None` for a missing,
/// string, negative, or non-finite value.
fn reported_usd_micros(value: Option<&serde_json::Value>) -> Option<i64> {
    let usd = value?.as_f64()?;
    if !usd.is_finite() || usd < 0.0 {
        return None;
    }
    let scaled = usd * 1_000_000.0;
    if !scaled.is_finite() || scaled >= i64::MAX as f64 {
        return Some(i64::MAX);
    }
    Some(scaled.ceil() as i64)
}

fn json_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    value.and_then(|v| v.as_u64())
}

/// Side tap over an SSE body. Bytes are not modified; the caller forwards
/// them as they arrived. Incomplete events stay in a bounded buffer.
#[derive(Debug, Default)]
pub struct SseUsageTap {
    pending: String,
    pub usage: TokenUse,
}

impl SseUsageTap {
    pub fn push(&mut self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        self.pending.push_str(&text);
        if self.pending.len() > 1024 * 1024 {
            // A single event this large is not a usage record we can trust.
            // Drop the head and keep looking.
            let keep = self.pending.len() - 64 * 1024;
            self.pending.drain(..keep);
        }
        loop {
            let split = self
                .pending
                .find("\n\n")
                .map(|idx| idx + 2)
                .or_else(|| self.pending.find("\r\n\r\n").map(|idx| idx + 4));
            let Some(end) = split else {
                break;
            };
            let event = self.pending[..end].to_string();
            self.pending.drain(..end);
            self.consume_event(&event);
        }
    }

    pub fn finish(&mut self) {
        if !self.pending.is_empty() {
            let event = std::mem::take(&mut self.pending);
            self.consume_event(&event);
        }
    }

    fn consume_event(&mut self, event: &str) {
        for line in event.split(['\n', '\r']) {
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(data) {
                apply_value(&value, &mut self.usage);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapCode {
    DailyTokens,
    DailyCost,
}

impl CapCode {
    pub fn as_str(self) -> &'static str {
        match self {
            CapCode::DailyTokens => "daily_tokens",
            CapCode::DailyCost => "daily_cost",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CapExceeded {
    pub code: CapCode,
    pub limit: f64,
    pub used: f64,
    pub resets_at: String,
    pub retry_after: u64,
}

/// When the daily counts start again: the next midnight on the Mac's own
/// clock, so "today" is the person's day, not UTC's (#72).
pub fn next_local_midnight(now: DateTime<Utc>) -> DateTime<Utc> {
    next_midnight_in(now, &Local)
}

/// The next midnight in `tz` after `now` (at midnight, the following one). On
/// a day whose midnight the clocks skip, the day starts at the first moment
/// that exists; a day the clocks change is 23 or 25 hours long.
pub fn next_midnight_in<Tz: TimeZone>(now: DateTime<Utc>, tz: &Tz) -> DateTime<Utc> {
    let day = now.with_timezone(tz).date_naive() + chrono::Duration::days(1);
    let midnight = day.and_time(NaiveTime::MIN);
    (0..=3)
        .find_map(|hours| {
            tz.from_local_datetime(&(midnight + chrono::Duration::hours(hours)))
                .earliest()
        })
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(|| Utc.from_utc_datetime(&midnight))
}

pub fn seconds_until(now: DateTime<Utc>, then: DateTime<Utc>) -> u64 {
    then.signed_duration_since(now).num_seconds().max(0) as u64
}

/// `used >= cap` denies the request before it is forwarded. Tokens are
/// checked first when both caps are already spent.
pub fn check_caps(
    rule: &ClientRule,
    used: &ClientUsage,
    now: DateTime<Utc>,
) -> Result<(), CapExceeded> {
    check_caps_in(rule, used, now, &Local)
}

/// [`check_caps`] with the day in `tz`.
pub fn check_caps_in<Tz: TimeZone>(
    rule: &ClientRule,
    used: &ClientUsage,
    now: DateTime<Utc>,
    tz: &Tz,
) -> Result<(), CapExceeded> {
    let resets = next_midnight_in(now, tz);
    let resets_at = resets.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let retry_after = seconds_until(now, resets);
    let tokens = used.input_tokens.saturating_add(used.output_tokens);
    if let Some(limit) = rule.daily_token_cap {
        if tokens >= limit {
            return Err(CapExceeded {
                code: CapCode::DailyTokens,
                limit: limit as f64,
                used: tokens as f64,
                resets_at,
                retry_after,
            });
        }
    }
    if let Some(limit) = rule.daily_cost_cap_usd {
        let limit_micros = usd_to_micros(limit);
        if used.cost_micros >= limit_micros {
            return Err(CapExceeded {
                code: CapCode::DailyCost,
                limit,
                used: micros_to_usd(used.cost_micros),
                resets_at,
                retry_after,
            });
        }
    }
    Ok(())
}

pub fn usd_to_micros(usd: f64) -> i64 {
    if !usd.is_finite() {
        return i64::MAX;
    }
    (usd * 1_000_000.0).round() as i64
}

pub fn micros_to_usd(micros: i64) -> f64 {
    format_usd(micros).parse().unwrap_or(0.0)
}

/// Micro-dollars to record and to add to the dollar cap.
/// `None` means the upstream sent no `usage.cost`. That call does not move
/// `daily_cost_cap_usd`. There is no price table and no default rate.
pub fn charged_cost_micros(usage: TokenUse) -> Option<i64> {
    usage.reported_cost_micros
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientUsage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cost_micros: i64,
    /// The same tokens split by the request's `model`, so a client that knows prices can
    /// estimate a cost. A call with no model in its body is counted only in the totals.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, ModelUsage>,
}

/// One model's share of a client's day.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelUsage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cached_input_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    /// What the provider said it charged, when it did.
    #[serde(default)]
    pub cost_micros: i64,
}

/// At most this many models are kept per client per day; later ones count only in the totals.
pub const MAX_MODELS_PER_DAY: usize = 64;

impl ClientUsage {
    pub fn add(&mut self, usage: TokenUse, cost_micros: i64) {
        self.input_tokens = self.input_tokens.saturating_add(usage.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(usage.output_tokens);
        self.cost_micros = self.cost_micros.saturating_add(cost_micros);
    }

    /// `add`, and the model's own line when `model` is given.
    pub fn add_for_model(&mut self, model: Option<&str>, usage: TokenUse, cost_micros: i64) {
        self.add(usage, cost_micros);
        let Some(model) = model else {
            return;
        };
        if !self.models.contains_key(model) && self.models.len() >= MAX_MODELS_PER_DAY {
            return;
        }
        let line = self.models.entry(model.to_string()).or_default();
        line.input_tokens = line.input_tokens.saturating_add(usage.input_tokens);
        line.output_tokens = line.output_tokens.saturating_add(usage.output_tokens);
        line.cached_input_tokens = line
            .cached_input_tokens
            .saturating_add(usage.cached_input_tokens);
        line.cache_write_tokens = line
            .cache_write_tokens
            .saturating_add(usage.cache_write_tokens);
        line.cost_micros = line.cost_micros.saturating_add(cost_micros);
    }

    pub fn tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// On-disk counters. `days` is `YYYY-MM-DD` (the Mac's own day) → client name → usage.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageFile {
    #[serde(default)]
    pub days: BTreeMap<String, BTreeMap<String, ClientUsage>>,
}

impl UsageFile {
    /// Today's key, on the Mac's own clock (#72).
    pub fn local_day(now: DateTime<Utc>) -> String {
        Self::day_in(now, &Local)
    }

    pub fn day_in<Tz: TimeZone>(now: DateTime<Utc>, tz: &Tz) -> String
    where
        Tz::Offset: std::fmt::Display,
    {
        now.with_timezone(tz).format("%Y-%m-%d").to_string()
    }

    pub fn client(&self, day: &str, client: &str) -> ClientUsage {
        self.days
            .get(day)
            .and_then(|clients| clients.get(client))
            .cloned()
            .unwrap_or_default()
    }

    pub fn add(&mut self, day: &str, client: &str, usage: TokenUse, cost_micros: i64) {
        self.add_for_model(day, client, None, usage, cost_micros);
    }

    pub fn add_for_model(
        &mut self,
        day: &str,
        client: &str,
        model: Option<&str>,
        usage: TokenUse,
        cost_micros: i64,
    ) {
        let entry = self
            .days
            .entry(day.to_string())
            .or_default()
            .entry(client.to_string())
            .or_default();
        entry.add_for_model(model, usage, cost_micros);
    }

    /// Drop days other than the latest 14 so the file stays small.
    pub fn prune(&mut self, today: &str) {
        let keys: Vec<String> = self.days.keys().cloned().collect();
        if keys.len() <= 14 {
            return;
        }
        let mut keys = keys;
        keys.sort();
        let drop_n = keys.len() - 14;
        for key in keys.into_iter().take(drop_n) {
            if key != today {
                self.days.remove(&key);
            }
        }
    }
}

/// The token limit a person set from an app, kept beside the policy in
/// `egress-limits.json`. The policy's `daily_token_cap` is the limit until a person changes
/// it; `daily_token_cap` here then replaces it for every day, and `extra` adds tokens for
/// one day only ("raise it for today").
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LimitsFile {
    #[serde(default)]
    pub clients: BTreeMap<String, ClientLimit>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientLimit {
    /// Replaces the policy's `daily_token_cap`. `None`: the policy's applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_token_cap: Option<u64>,
    /// Tokens added for one day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<DayExtra>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DayExtra {
    /// `YYYY-MM-DD`, UTC.
    pub day: String,
    pub tokens: u64,
}

/// The smallest daily token limit an app may set. Below this, one ordinary request could
/// spend the day.
pub const MIN_DAILY_TOKENS: u64 = 10_000;
/// The largest daily token limit, or raise, an app may set. There is no "no limit" from an
/// app: a person who wants none removes `daily_token_cap` from the policy.
pub const MAX_DAILY_TOKENS: u64 = 1_000_000_000;

/// The token limit in force for `client` on `day`, or `None` when there is none.
pub struct TokenLimit {
    /// The limit for today, raise included.
    pub limit: Option<u64>,
    /// The limit for every day, without today's raise.
    pub daily: Option<u64>,
    /// The policy's own limit.
    pub policy: Option<u64>,
    /// Tokens added for today only.
    pub extra_today: u64,
}

impl LimitsFile {
    pub fn token_limit(&self, rule: &ClientRule, client: &str, day: &str) -> TokenLimit {
        let set = self.clients.get(client);
        let daily = set.and_then(|c| c.daily_token_cap).or(rule.daily_token_cap);
        let extra_today = set
            .and_then(|c| c.extra.as_ref())
            .filter(|e| e.day == day)
            .map(|e| e.tokens)
            .unwrap_or(0);
        TokenLimit {
            limit: daily.map(|d| d.saturating_add(extra_today)),
            daily,
            policy: rule.daily_token_cap,
            extra_today,
        }
    }

    /// The rule with today's token limit in place of the policy's, for [`check_caps`].
    pub fn apply(&self, rule: &ClientRule, client: &str, day: &str) -> ClientRule {
        let mut rule = rule.clone();
        rule.daily_token_cap = self.token_limit(&rule, client, day).limit;
        rule
    }

    /// Sets the limit for every day. `None` goes back to the policy's.
    pub fn set_daily(&mut self, client: &str, tokens: Option<u64>) -> Result<(), String> {
        if let Some(t) = tokens {
            check_token_amount(t)?;
        }
        let entry = self.clients.entry(client.to_string()).or_default();
        entry.daily_token_cap = tokens;
        if entry == &ClientLimit::default() {
            self.clients.remove(client);
        }
        Ok(())
    }

    /// Adds `tokens` for `day` only. A raise from an earlier day is dropped first; two raises
    /// on one day add up.
    pub fn raise(&mut self, client: &str, day: &str, tokens: u64) -> Result<u64, String> {
        check_token_amount(tokens)?;
        let entry = self.clients.entry(client.to_string()).or_default();
        let before = entry
            .extra
            .as_ref()
            .filter(|e| e.day == day)
            .map(|e| e.tokens)
            .unwrap_or(0);
        let total = before.saturating_add(tokens).min(MAX_DAILY_TOKENS);
        entry.extra = Some(DayExtra {
            day: day.to_string(),
            tokens: total,
        });
        Ok(total)
    }
}

fn check_token_amount(tokens: u64) -> Result<(), String> {
    if !(MIN_DAILY_TOKENS..=MAX_DAILY_TOKENS).contains(&tokens) {
        return Err(format!(
            "a daily token limit must be between {MIN_DAILY_TOKENS} and {MAX_DAILY_TOKENS}"
        ));
    }
    Ok(())
}

/// Model field from a JSON body. Missing, empty, or not a string is `None`.
pub fn model_from_body(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let model = value.get("model")?.as_str()?.trim();
    if model.is_empty() {
        None
    } else {
        Some(model.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::load_policy_str;

    const POLICY: &str = r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [anthropic, openai, xai]
    models: ["claude-*", "gpt-*", "grok-*"]
    daily_token_cap: 2000000
    daily_cost_cap_usd: 20
  openai-only:
    providers: [openai]
    models: ["gpt-*"]
"#;

    fn policy() -> Policy {
        load_policy_str(POLICY).unwrap()
    }

    fn input<'a>(
        provider: &'a str,
        path: &'a str,
        method: &'a str,
        client: &'a str,
        model: Option<&'a str>,
    ) -> EgressDecisionInput<'a> {
        EgressDecisionInput {
            provider,
            path,
            method,
            client,
            model,
            credential_ok: true,
            has_upstream_key: true,
        }
    }

    #[test]
    fn each_deny_code_is_reachable() {
        let policy = policy();
        let ok = input(
            "openai",
            "v1/chat/completions",
            "POST",
            "skipperd",
            Some("gpt-4o"),
        );
        assert!(decide(&policy, &ok).is_ok());

        let mut bad = ok.clone();
        bad.credential_ok = false;
        assert_eq!(decide(&policy, &bad), Err(EgressCode::BadCredential));

        let mut bad = ok.clone();
        bad.provider = "azure";
        assert_eq!(decide(&policy, &bad), Err(EgressCode::UnknownProvider));

        let mut bad = ok.clone();
        bad.client = "unknown";
        assert_eq!(decide(&policy, &bad), Err(EgressCode::ClientNotAllowed));

        let mut bad = ok.clone();
        bad.client = "openai-only";
        bad.provider = "anthropic";
        bad.path = "v1/messages";
        bad.model = Some("claude-opus-4-5");
        assert_eq!(decide(&policy, &bad), Err(EgressCode::ProviderNotAllowed));

        let mut bad = ok.clone();
        bad.model = Some("llama3.2");
        assert_eq!(decide(&policy, &bad), Err(EgressCode::ModelNotAllowed));
        let mut missing = ok.clone();
        missing.model = None;
        assert_eq!(decide(&policy, &missing), Err(EgressCode::ModelNotAllowed));

        let mut bad = ok.clone();
        bad.path = "v1/files";
        assert_eq!(decide(&policy, &bad), Err(EgressCode::PathNotAllowed));
        let mut get = ok.clone();
        get.method = "GET";
        assert_eq!(decide(&policy, &get), Err(EgressCode::PathNotAllowed));

        let mut bad = ok.clone();
        bad.has_upstream_key = false;
        assert_eq!(decide(&policy, &bad), Err(EgressCode::NoUpstreamKey));
    }

    #[test]
    fn model_list_get_skips_the_model_check() {
        let policy = policy();
        let list = input("openai", "v1/models", "GET", "skipperd", None);
        assert!(decide(&policy, &list).is_ok());
        let post = input(
            "anthropic",
            "v1/messages",
            "POST",
            "skipperd",
            Some("claude-sonnet-4-5"),
        );
        assert!(decide(&policy, &post).is_ok());
        assert!(glob_match("grok-*", "grok-4"));
        assert!(!glob_match("claude-*", "gpt-4o"));
    }

    #[test]
    fn paths_reject_absolute_urls_and_traversal() {
        assert!(parse_route("/v1/egress/openai/v1/chat/completions").is_ok());
        assert!(parse_route("/v1/egress/anthropic/v1/messages/count_tokens").is_ok());
        assert!(parse_route("/v1/egress/xai/v1/messages").is_ok());
        assert_eq!(
            parse_route("/v1/egress/nope/v1/messages").unwrap_err(),
            EgressCode::UnknownProvider
        );
        for bad in [
            "/v1/egress/openai/https://evil.example/v1/chat/completions",
            "/v1/egress/openai/v1/../../etc/passwd",
            "/v1/egress/openai/v1/%2e%2e/chat/completions",
            "/v1/egress/openai/v1/%2fchat/completions",
            "/v1/egress/openai//v1/chat/completions",
            "/v1/egress/openai/v1/chat/completions/extra",
            "/v1/egress/anthropic/v1/messages?..",
        ] {
            assert_eq!(
                parse_route(bad).unwrap_err(),
                EgressCode::PathNotAllowed,
                "{bad}"
            );
        }
        let route = parse_route("/v1/egress/openai/v1/chat/completions").unwrap();
        assert_eq!(upstream_host(&route.provider), Some("api.openai.com"));
        assert_eq!(
            upstream_origin("anthropic"),
            Some("https://api.anthropic.com")
        );
        assert_eq!(upstream_origin("xai"), Some("https://api.x.ai"));
    }

    #[test]
    fn search_providers_map_hosts_placeholders_and_query_strings() {
        let tavily = parse_route("/v1/egress/tavily/search").unwrap();
        assert_eq!(tavily.provider, "tavily");
        assert_eq!(tavily.path, "search");
        assert_eq!(upstream_host("tavily"), Some("api.tavily.com"));
        assert_eq!(upstream_origin("tavily"), Some("https://api.tavily.com"));
        assert_eq!(
            upstream_request_target("tavily", &tavily.path, &tavily.query),
            "/search"
        );
        assert_eq!(
            placeholder_header("tavily"),
            Some(("authorization", "Bearer exeat-egress-tavily-placeholder"))
        );

        let exa = parse_route("/v1/egress/exa/search").unwrap();
        assert_eq!(exa.provider, "exa");
        assert_eq!(exa.path, "search");
        assert_eq!(upstream_host("exa"), Some("api.exa.ai"));
        assert_eq!(
            placeholder_header("exa"),
            Some(("x-api-key", "exeat-egress-exa-placeholder"))
        );

        let brave = parse_route("/v1/egress/brave/res/v1/web/search?q=tide&count=2").unwrap();
        assert_eq!(brave.provider, "brave");
        assert_eq!(brave.path, "res/v1/web/search");
        assert_eq!(brave.query, "q=tide&count=2");
        assert_eq!(upstream_host("brave"), Some("api.search.brave.com"));
        assert_eq!(
            upstream_request_target("brave", &brave.path, &brave.query),
            "/res/v1/web/search?q=tide&count=2"
        );
        assert_eq!(
            placeholder_header("brave"),
            Some(("x-subscription-token", "exeat-egress-brave-placeholder"))
        );
        let filtered =
            parse_route("/v1/egress/brave/res/v1/web/search?q=tide&result_filter=web,news")
                .unwrap();
        assert_eq!(filtered.query, "q=tide&result_filter=web,news");

        assert!(method_allowed("POST", "tavily", "search"));
        assert!(method_allowed("POST", "exa", "search"));
        assert!(method_allowed("GET", "brave", "res/v1/web/search"));
        assert!(!method_allowed("GET", "tavily", "search"));
        assert!(!method_allowed("POST", "brave", "res/v1/web/search"));
        assert!(!method_allowed("GET", "openai", "v1/chat/completions"));
        assert!(method_allowed("GET", "openai", "v1/models"));
        assert!(skips_model_check("tavily", "POST", "search"));
        assert!(skips_model_check("brave", "GET", "res/v1/web/search"));
        assert!(!skips_model_check("openai", "POST", "v1/chat/completions"));
        assert!(!provider_reports_cost("tavily"));
        assert!(!provider_reports_cost("exa"));
        assert!(!provider_reports_cost("brave"));

        for bad in [
            "/v1/egress/tavily/extract",
            "/v1/egress/exa/findSimilar",
            "/v1/egress/brave/res/v1/news/search",
            "/v1/egress/brave/res/v1/web/search/extra",
            "/v1/egress/tavily/https://evil.example/search",
            "/v1/egress/exa/../search",
            "/v1/egress/brave/res/v1/%2e%2e/web/search",
        ] {
            assert_eq!(
                parse_route(bad).unwrap_err(),
                EgressCode::PathNotAllowed,
                "{bad}"
            );
        }

        let policy = load_policy_str(
            r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [tavily, exa, brave]
    models: ["gpt-*"]
"#,
        )
        .unwrap();
        let tavily_ok = input("tavily", "search", "POST", "planloopd", None);
        assert!(decide(&policy, &tavily_ok).is_ok());
        let exa_ok = input("exa", "search", "POST", "planloopd", None);
        assert!(decide(&policy, &exa_ok).is_ok());
        let brave_ok = input("brave", "res/v1/web/search", "GET", "planloopd", None);
        assert!(decide(&policy, &brave_ok).is_ok());
        let mut get_tavily = tavily_ok.clone();
        get_tavily.method = "GET";
        assert_eq!(
            decide(&policy, &get_tavily),
            Err(EgressCode::PathNotAllowed)
        );
        let mut post_brave = brave_ok.clone();
        post_brave.method = "POST";
        assert_eq!(
            decide(&policy, &post_brave),
            Err(EgressCode::PathNotAllowed)
        );
        let usage = usage_from_json(
            r#"{"query":"tide","results":[{"title":"Tide table","url":"https://example.test"}]}"#,
        );
        assert!(!usage.usage_seen);
        assert_eq!(usage.input_tokens, 0);
        assert_eq!(usage.output_tokens, 0);
        assert_eq!(charged_cost_micros(usage), None);
    }

    #[test]
    fn groq_reuses_openai_chat_paths_on_api_groq_com() {
        let route = parse_route("/v1/egress/groq/v1/chat/completions?x=1").unwrap();
        assert_eq!(route.provider, "groq");
        assert_eq!(route.path, "v1/chat/completions");
        assert_eq!(upstream_host("groq"), Some("api.groq.com"));
        assert_eq!(upstream_origin("groq"), Some("https://api.groq.com"));
        assert_eq!(
            upstream_request_target("groq", &route.path, &route.query),
            "/openai/v1/chat/completions?x=1"
        );
        assert_eq!(
            upstream_request_target("openai", "v1/chat/completions", ""),
            "/v1/chat/completions"
        );
        assert_eq!(
            placeholder_header("groq"),
            Some(("authorization", "Bearer exeat-egress-groq-placeholder"))
        );
        assert_eq!(
            parse_route("/v1/egress/groq/v1/responses").unwrap_err(),
            EgressCode::PathNotAllowed
        );
        let policy = load_policy_str(
            r#"
version: 1
default: deny
clients:
  bench:
    providers: [groq]
    models: ["qwen/*"]
"#,
        )
        .unwrap();
        let ok = input(
            "groq",
            "v1/chat/completions",
            "POST",
            "bench",
            Some("qwen/qwen-2.5-7b-instruct"),
        );
        assert!(decide(&policy, &ok).is_ok());
        let list = input("groq", "v1/models", "GET", "bench", None);
        assert!(decide(&policy, &list).is_ok());
        let usage = usage_from_json(r#"{"usage":{"prompt_tokens":11,"completion_tokens":4}}"#);
        assert_eq!(usage.input_tokens, 11);
        assert_eq!(usage.output_tokens, 4);
    }

    #[test]
    fn gemini_reuses_openai_chat_paths_on_google_s_compatible_api() {
        let route = parse_route("/v1/egress/gemini/v1/chat/completions?x=1").unwrap();
        assert_eq!(route.provider, "gemini");
        assert_eq!(
            upstream_host("gemini"),
            Some("generativelanguage.googleapis.com")
        );
        assert_eq!(
            upstream_request_target("gemini", &route.path, &route.query),
            "/v1beta/openai/chat/completions?x=1"
        );
        assert_eq!(
            upstream_request_target("gemini", "v1/models", ""),
            "/v1beta/openai/models"
        );
        assert_eq!(
            placeholder_header("gemini"),
            Some(("authorization", "Bearer exeat-egress-gemini-placeholder"))
        );
        assert!(parse_route("/v1/egress/gemini/v1/responses").is_err());
        assert!(!provider_reports_cost("gemini"));
    }

    #[test]
    fn openrouter_reuses_openai_chat_paths_on_openrouter_ai() {
        let route = parse_route("/v1/egress/openrouter/v1/chat/completions?x=1").unwrap();
        assert_eq!(route.provider, "openrouter");
        assert_eq!(route.path, "v1/chat/completions");
        assert_eq!(upstream_host("openrouter"), Some("openrouter.ai"));
        assert_eq!(upstream_origin("openrouter"), Some("https://openrouter.ai"));
        assert_eq!(
            upstream_request_target("openrouter", &route.path, &route.query),
            "/api/v1/chat/completions?x=1"
        );
        assert_eq!(
            placeholder_header("openrouter"),
            Some((
                "authorization",
                "Bearer exeat-egress-openrouter-placeholder"
            ))
        );
        assert_eq!(
            parse_route("/v1/egress/openrouter/v1/responses").unwrap_err(),
            EgressCode::PathNotAllowed
        );
        let policy = load_policy_str(
            r#"
version: 1
default: deny
clients:
  bench:
    providers: [openrouter]
    models: ["qwen/*"]
"#,
        )
        .unwrap();
        let ok = input(
            "openrouter",
            "v1/chat/completions",
            "POST",
            "bench",
            Some("qwen/qwen-2.5-7b-instruct"),
        );
        assert!(decide(&policy, &ok).is_ok());
        let list = input("openrouter", "v1/models", "GET", "bench", None);
        assert!(decide(&policy, &list).is_ok());
        let usage = usage_from_json(r#"{"usage":{"prompt_tokens":11,"completion_tokens":4}}"#);
        assert_eq!(usage.input_tokens, 11);
        assert_eq!(usage.output_tokens, 4);
    }

    #[test]
    fn json_and_sse_usage_do_not_double_count() {
        let body = r#"{"usage":{"prompt_tokens":3,"completion_tokens":4}}"#;
        assert_eq!(
            usage_from_json(body),
            TokenUse {
                input_tokens: 3,
                output_tokens: 4,
                usage_seen: true,
                ..TokenUse::default()
            }
        );
        let anthropic =
            r#"{"usage":{"input_tokens":10,"output_tokens":2,"cache_read_input_tokens":5}}"#;
        assert_eq!(usage_from_json(anthropic).input_tokens, 15);

        let mut tap = SseUsageTap::default();
        let sse = "\
event: message_start\n\
data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":1}}}\n\
\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":9}}\n\
\n\
";
        let bytes = sse.as_bytes();
        let mid = bytes.len() / 2;
        tap.push(&bytes[..mid]);
        tap.push(&bytes[mid..]);
        tap.finish();
        assert_eq!(tap.usage.input_tokens, 11);
        assert_eq!(tap.usage.output_tokens, 9);

        let mut openai = SseUsageTap::default();
        openai.push(b"data: {\"choices\":[]}\n\n");
        openai.push(
            b"data: {\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":6}}\n\ndata: [DONE]\n\n",
        );
        openai.finish();
        assert_eq!(openai.usage.input_tokens, 2);
        assert_eq!(openai.usage.output_tokens, 6);

        let mut responses = SseUsageTap::default();
        responses.push(
            b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":8,\"output_tokens\":1}}}\n\n",
        );
        responses.finish();
        assert_eq!(responses.usage.input_tokens, 8);
        assert_eq!(responses.usage.output_tokens, 1);
    }

    #[test]
    fn a_models_line_says_what_came_from_a_cache_and_what_it_cost() {
        let claude = usage_from_json(
            r#"{"usage":{"input_tokens":10,"output_tokens":2,"cache_read_input_tokens":500,"cache_creation_input_tokens":40}}"#,
        );
        assert_eq!(claude.input_tokens, 550);
        let router = usage_from_json(
            r#"{"usage":{"prompt_tokens":600,"completion_tokens":2,"cost":0.001,"prompt_tokens_details":{"cached_tokens":450,"cache_write_tokens":60}}}"#,
        );
        // Already part of the input, so not added to it.
        assert_eq!(router.input_tokens, 600);
        let mut day = ClientUsage::default();
        for u in [claude, router] {
            day.add_for_model(Some("m"), u, charged_cost_micros(u).unwrap_or(0));
        }
        let m = &day.models["m"];
        assert_eq!((m.cached_input_tokens, m.cache_write_tokens), (950, 100));
        assert_eq!(m.cost_micros, 1000);
        // The caps count every token, cached or not.
        assert_eq!(day.tokens(), 550 + 600 + 4);
        // A file from before this still loads.
        let old: ModelUsage =
            serde_json::from_str(r#"{"input_tokens":1,"output_tokens":2}"#).unwrap();
        assert_eq!((old.input_tokens, old.cached_input_tokens), (1, 0));
    }

    #[test]
    fn reported_cost_is_usage_cost_and_nothing_else() {
        // $0.0000077 is 7.7 micro-dollars, which rounds to 8.
        let body = r#"{"usage":{"prompt_tokens":16,"completion_tokens":20,"cost":0.0000077}}"#;
        let usage = usage_from_json(body);
        assert_eq!(usage.input_tokens, 16);
        assert_eq!(usage.output_tokens, 20);
        assert_eq!(charged_cost_micros(usage), Some(8));
        assert!(provider_reports_cost("openrouter"));
        assert!(!provider_reports_cost("openai"));
        assert!(!provider_reports_cost("groq"));

        // Tokens alone invent no price. 16 in / 20 out used to be $0.00174.
        let missing = usage_from_json(r#"{"usage":{"prompt_tokens":16,"completion_tokens":20}}"#);
        assert_eq!(charged_cost_micros(missing), None);
        let negative =
            usage_from_json(r#"{"usage":{"prompt_tokens":16,"completion_tokens":20,"cost":-1}}"#);
        assert_eq!(charged_cost_micros(negative), None);
        let zero =
            usage_from_json(r#"{"usage":{"prompt_tokens":16,"completion_tokens":20,"cost":0}}"#);
        assert_eq!(charged_cost_micros(zero), Some(0));
        // Below half a micro-dollar used to round to zero. It now rounds up.
        let dust = usage_from_json(
            r#"{"usage":{"prompt_tokens":1,"completion_tokens":0,"cost":0.0000004}}"#,
        );
        assert_eq!(charged_cost_micros(dust), Some(1));
        assert!(dust.usage_seen);
        // A string is not a number. Tokens still count; the dollar does not.
        let text =
            usage_from_json(r#"{"usage":{"prompt_tokens":4,"completion_tokens":5,"cost":"0.01"}}"#);
        assert!(text.usage_seen);
        assert_eq!(text.input_tokens, 4);
        assert_eq!(charged_cost_micros(text), None);
        let bare = usage_from_json(r#"{"id":"ok"}"#);
        assert!(!bare.usage_seen);
        assert_eq!(bare.input_tokens, 0);
        assert_eq!(charged_cost_micros(bare), None);

        let mut tap = SseUsageTap::default();
        tap.push(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n");
        tap.push(b"data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"cost\":1}}\n\n");
        // The final chunk is the bill. An earlier cost must not be added.
        tap.push(
            b"data: {\"usage\":{\"prompt_tokens\":16,\"completion_tokens\":20,\"cost\":0.0000077}}\n\ndata: [DONE]\n\n",
        );
        tap.finish();
        assert_eq!(tap.usage.input_tokens, 16);
        assert_eq!(tap.usage.output_tokens, 20);
        assert_eq!(charged_cost_micros(tap.usage), Some(8));

        // A later usage object without `cost` keeps the cost already seen.
        let mut kept = SseUsageTap::default();
        kept.push(
            b"data: {\"usage\":{\"prompt_tokens\":16,\"completion_tokens\":20,\"cost\":0.0000077}}\n\n",
        );
        kept.push(b"data: {\"usage\":{\"prompt_tokens\":16,\"completion_tokens\":20}}\n\n");
        kept.finish();
        assert_eq!(charged_cost_micros(kept.usage), Some(8));

        let responses = usage_from_json(
            r#"{"response":{"usage":{"input_tokens":16,"output_tokens":20,"cost":0.0000077}}}"#,
        );
        assert_eq!(charged_cost_micros(responses), Some(8));
        assert_eq!(responses.input_tokens, 16);
        assert_eq!(responses.output_tokens, 20);
    }

    #[test]
    fn caps_trip_when_used_reaches_the_limit() {
        let policy = policy();
        let rule = crate::policy::client_rule(&policy, "planloopd").unwrap();
        assert!(std::ptr::eq(
            rule,
            crate::policy::client_rule(&policy, "skipperd").unwrap()
        ));
        let now = DateTime::parse_from_rfc3339("2026-12-11T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut used = ClientUsage::default();
        assert!(check_caps_in(rule, &used, now, &Utc).is_ok());
        used.input_tokens = 2_000_000;
        let err = check_caps_in(rule, &used, now, &Utc).unwrap_err();
        assert_eq!(err.code, CapCode::DailyTokens);
        assert_eq!(err.limit, 2_000_000.0);
        assert_eq!(err.used, 2_000_000.0);
        assert_eq!(err.resets_at, "2026-12-12T00:00:00Z");
        assert_eq!(err.retry_after, 12 * 3600);

        let used = ClientUsage {
            cost_micros: usd_to_micros(20.0),
            ..ClientUsage::default()
        };
        let err = check_caps_in(rule, &used, now, &Utc).unwrap_err();
        assert_eq!(err.code, CapCode::DailyCost);
        assert_eq!(err.limit, 20.0);
        assert!((err.used - 20.0).abs() < 0.000_001);
    }

    #[test]
    fn the_day_starts_at_the_person_s_midnight_not_utc_s() {
        // 5 PM in California is already the next day in UTC.
        let pacific = chrono::FixedOffset::west_opt(8 * 3600).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-23T01:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(UsageFile::day_in(now, &pacific), "2026-12-22");
        assert_eq!(UsageFile::day_in(now, &Utc), "2026-12-23");
        let resets = next_midnight_in(now, &pacific);
        assert_eq!(
            resets.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "2026-12-23T08:00:00Z"
        );
        let policy = policy();
        let rule = crate::policy::client_rule(&policy, "skipperd").unwrap();
        let used = ClientUsage {
            input_tokens: 2_000_000,
            ..ClientUsage::default()
        };
        let err = check_caps_in(rule, &used, now, &pacific).unwrap_err();
        assert_eq!(err.resets_at, "2026-12-23T08:00:00Z");
        assert_eq!(err.retry_after, 7 * 3600, "seven hours, not twenty-three");
        // At midnight itself, the day that just began runs a full day.
        let midnight = DateTime::parse_from_rfc3339("2026-12-23T08:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            next_midnight_in(midnight, &pacific),
            midnight + chrono::Duration::days(1)
        );
        // The daemon uses the Mac's own clock.
        assert_eq!(UsageFile::local_day(now), UsageFile::day_in(now, &Local));
        assert_eq!(next_local_midnight(now), next_midnight_in(now, &Local));
    }

    #[test]
    fn a_limit_set_from_an_app_replaces_the_policy_s_and_a_raise_lasts_one_day() {
        let policy = policy();
        let rule = crate::policy::client_rule(&policy, "planloopd").unwrap();
        let mut limits = LimitsFile::default();
        let l = limits.token_limit(rule, "planloopd", "2026-12-18");
        assert_eq!(
            (l.limit, l.daily, l.policy, l.extra_today),
            (Some(2_000_000), Some(2_000_000), Some(2_000_000), 0)
        );

        limits.set_daily("planloopd", Some(500_000)).unwrap();
        assert_eq!(
            limits.raise("planloopd", "2026-12-18", 100_000).unwrap(),
            100_000
        );
        assert_eq!(
            limits.raise("planloopd", "2026-12-18", 100_000).unwrap(),
            200_000
        );
        let l = limits.token_limit(rule, "planloopd", "2026-12-18");
        assert_eq!(
            (l.limit, l.daily, l.extra_today),
            (Some(700_000), Some(500_000), 200_000)
        );
        assert_eq!(
            limits
                .apply(rule, "planloopd", "2026-12-18")
                .daily_token_cap,
            Some(700_000)
        );
        // The next day the raise is gone; a raise that day starts again from zero.
        assert_eq!(
            limits.token_limit(rule, "planloopd", "2026-12-19").limit,
            Some(500_000)
        );
        assert_eq!(
            limits.raise("planloopd", "2026-12-19", 10_000).unwrap(),
            10_000
        );

        assert!(limits
            .set_daily("planloopd", Some(MIN_DAILY_TOKENS - 1))
            .is_err());
        assert!(limits
            .set_daily("planloopd", Some(MAX_DAILY_TOKENS + 1))
            .is_err());
        assert!(limits.raise("planloopd", "2026-12-19", 0).is_err());
        limits.set_daily("planloopd", None).unwrap();
        assert_eq!(
            limits.token_limit(rule, "planloopd", "2026-12-20").limit,
            Some(2_000_000)
        );
        // A client with no cap in the policy has none until someone sets one.
        let open = crate::policy::client_rule(&policy, "openai-only").unwrap();
        assert_eq!(
            limits.token_limit(open, "openai-only", "2026-12-20").limit,
            None
        );
        limits.set_daily("openai-only", Some(50_000)).unwrap();
        assert_eq!(
            limits.token_limit(open, "openai-only", "2026-12-20").limit,
            Some(50_000)
        );
    }

    #[test]
    fn usage_is_split_by_model_and_an_old_file_still_reads() {
        let mut file: UsageFile = serde_json::from_str(
            r#"{"days":{"2026-12-18":{"planloopd":{"input_tokens":3,"output_tokens":4,"cost_micros":0}}}}"#,
        )
        .unwrap();
        let use_ = TokenUse {
            input_tokens: 10,
            output_tokens: 2,
            ..TokenUse::default()
        };
        file.add_for_model("2026-12-18", "planloopd", Some("claude-haiku-5-5"), use_, 0);
        file.add_for_model("2026-12-18", "planloopd", None, use_, 0);
        let c = file.client("2026-12-18", "planloopd");
        assert_eq!(c.tokens(), 31);
        assert_eq!(c.models["claude-haiku-5-5"].input_tokens, 10);
        assert_eq!(c.models.len(), 1);
    }

    #[test]
    fn missing_client_header_is_unknown() {
        assert_eq!(client_name(None), "unknown");
        assert_eq!(client_name(Some("  ")), "unknown");
        assert_eq!(client_name(Some("skipperd")), "skipperd");
        assert_eq!(client_name(Some("planloopd")), "planloopd");
        assert_eq!(client_name(Some("has space")), "unknown");
        assert_eq!(
            placeholder_header("openai").unwrap().1,
            "Bearer exeat-egress-openai-placeholder"
        );
    }

    #[test]
    fn planloopd_and_skipperd_get_the_same_egress_decisions() {
        let policy = policy();
        let cases = [
            input(
                "openai",
                "v1/chat/completions",
                "POST",
                "planloopd",
                Some("gpt-4o"),
            ),
            input(
                "openai",
                "v1/chat/completions",
                "POST",
                "planloopd",
                Some("llama3.2"),
            ),
            input("openai", "v1/models", "GET", "planloopd", None),
            input(
                "anthropic",
                "v1/messages",
                "POST",
                "planloopd",
                Some("claude-sonnet-4-5"),
            ),
            input("openai", "v1/files", "POST", "planloopd", Some("gpt-4o")),
        ];
        for mut call in cases {
            let primary = decide(&policy, &call);
            call.client = "skipperd";
            assert_eq!(
                decide(&policy, &call),
                primary,
                "{} {} {}",
                call.method,
                call.path,
                call.model.unwrap_or("-")
            );
        }
        // The header does not invent a client. A name with no rule is denied
        // even when the socket would accept the bytes.
        let stranger = input(
            "openai",
            "v1/chat/completions",
            "POST",
            "someone-else",
            Some("gpt-4o"),
        );
        assert_eq!(
            decide(&policy, &stranger),
            Err(EgressCode::ClientNotAllowed)
        );

        // A file that still only lists the old key serves both headers.
        let legacy = load_policy_str(
            "version: 1\ndefault: deny\nclients:\n  skipperd:\n    providers: [openai]\n    models: [\"gpt-*\"]\n",
        )
        .unwrap();
        let allow = input(
            "openai",
            "v1/chat/completions",
            "POST",
            "planloopd",
            Some("gpt-4o"),
        );
        assert!(decide(&legacy, &allow).is_ok());
        let mut old = allow.clone();
        old.client = "skipperd";
        assert_eq!(decide(&legacy, &old), decide(&legacy, &allow));
        let mut other = allow.clone();
        other.provider = "anthropic";
        other.path = "v1/messages";
        other.model = Some("claude-sonnet-4-5");
        other.client = "skipperd";
        let mut other_new = other.clone();
        other_new.client = "planloopd";
        assert_eq!(decide(&legacy, &other), Err(EgressCode::ProviderNotAllowed));
        assert_eq!(decide(&legacy, &other_new), decide(&legacy, &other));
    }

    #[test]
    fn messages_do_not_echo_a_model_or_a_key() {
        let text = EgressCode::ModelNotAllowed.message("skipperd", "openai");
        assert!(!text.contains("sk-"));
        assert!(!text.contains("claude-secret-model"));
        let text = EgressCode::BadCredential.message("skipperd", "openai");
        assert!(!text.contains(OPENAI_PLACEHOLDER));
        let text = EgressCode::SubscriptionToken.message("planloopd", "anthropic");
        assert_eq!(EgressCode::SubscriptionToken.as_str(), "subscription_token");
        assert!(
            text.contains(&format!("`{} login claude`", crate::NAME)),
            "{text}"
        );
        assert!(text.contains("does not proxy"), "{text}");
        assert!(!text.contains("sk-ant"));
        assert!(!text.contains("Bearer"));
    }

    #[test]
    fn a_policy_with_clients_gets_the_service_keys_bound() {
        // An older policy names some providers, or none, and no key for them.
        let mut policy = load_policy_str(
            "version: 1\nclients:\n  planloopd:\n    providers: [openai, tavily, exa]\n    models: [\"gpt-*\"]\n",
        )
        .unwrap();
        bind_service_keys(&mut policy);
        let ids: Vec<&str> = policy.secrets.iter().map(|s| s.id.as_str()).collect();
        let every: Vec<&str> = MODEL_KEYS
            .iter()
            .map(|k| k.0)
            .chain(SEARCH_SERVICES.iter().map(|s| s.id))
            .collect();
        assert_eq!(ids, every);
        assert_eq!(every.len(), KNOWN_PROVIDERS.len());
        for secret in &policy.secrets {
            assert!(secret.optional);
            assert_eq!(
                secret.hosts,
                [upstream_host(&secret.id).unwrap()],
                "bound to the host egress dials"
            );
            // The header egress takes a search placeholder in is the one the key goes out in.
            if is_search_provider(&secret.id) {
                assert_eq!(placeholder_header(&secret.id).unwrap().0, secret.header);
            }
        }
        assert!(policy.hosts.is_empty(), "no sandbox may reach them");
        let before = policy.clone();
        bind_service_keys(&mut policy);
        assert_eq!(policy, before);
        policy.normalize_and_validate().unwrap();
    }

    #[test]
    fn a_policy_that_binds_a_search_key_itself_is_left_alone() {
        let mut policy = load_policy_str(
            "version: 1\nsecrets:\n  - id: my-search\n    env: MY_TAVILY\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.tavily.com]\n    optional: true\nclients:\n  planloopd:\n    providers: [tavily]\n",
        )
        .unwrap();
        bind_service_keys(&mut policy);
        assert!(policy.secret("tavily").is_none());
        assert_eq!(policy.secret("my-search").unwrap().env, "MY_TAVILY");

        let mut none = load_policy_str("version: 1\n").unwrap();
        bind_service_keys(&mut none);
        assert!(none.secrets.is_empty());
    }

    #[test]
    fn every_search_provider_is_a_search_service() {
        for id in KNOWN_PROVIDERS {
            assert_eq!(is_search_provider(id), search_service(id).is_some(), "{id}");
        }
    }
}
