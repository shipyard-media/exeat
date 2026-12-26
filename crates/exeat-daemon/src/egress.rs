//! Frontier-model egress on the daemon Unix socket.
//!
//! A trusted local client (`planloopd`, or `skipperd` until it repins) calls Anthropic, Brave, Exa, Gemini, Groq, OpenAI, OpenRouter, Tavily, or xAI without
//! holding the real keys. The upstream host comes from a fixed table. The
//! placeholder the client sends is checked, stripped, and replaced with the
//! real API credential through the same secret store and [`rewrite_headers`]
//! path the sandbox proxy uses. A leftover Claude consumer OAuth token is
//! never one of those credentials.
//!
//! The `x-exeat-client` header is advisory: the socket is mode 0600, so only
//! the same user can connect.
//!
//! TODO: optional per-client token file `~/.exeat/clients/<name>.token`.
//! That would require a secret the client holds. Not implemented.

use crate::httpx::{
    self, encode_request, find_header_end, write_response, HttpRequest, HttpResponse,
};
use crate::state::Shared;
use anyhow::{anyhow, Context, Result};
use exeat_core::egress::{
    self, charged_cost_micros, check_caps, client_name, model_from_body, parse_route,
    placeholder_header, upstream_host, upstream_request_target, usage_from_json, CapExceeded,
    ClientUsage, EgressCode, EgressDecisionInput, LimitsFile, SseUsageTap, TokenUse, UsageFile,
};
use exeat_core::{rewrite_headers, AuditEvent, PlannedInjection, SecretRule, NAME};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PASS_HEADERS: &[&str] = &[
    "anthropic-version",
    "anthropic-beta",
    "content-type",
    "accept",
    "openai-beta",
];

/// Counters and the test-only upstream override. Production leaves
/// `upstream_base` empty; a request cannot set it.
pub struct Runtime {
    pub upstream_base: Option<String>,
    pub usage: UsageFile,
    pub logs: Vec<String>,
    pub path: PathBuf,
    /// Limits a person set from an app (`egress-limits.json`), over the policy's.
    pub limits: LimitsFile,
    pub limits_path: PathBuf,
}

impl Runtime {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("egress-usage.json");
        let usage = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let limits_path = dir.join("egress-limits.json");
        let limits = std::fs::read_to_string(&limits_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Self {
            upstream_base: None,
            usage,
            logs: Vec::new(),
            path,
            limits,
            limits_path,
        }
    }
}

/// Providers that have a real credential in the secret store, in a stable order.
pub fn configured_providers(ctx: &Shared) -> Vec<&'static str> {
    egress::KNOWN_PROVIDERS
        .iter()
        .copied()
        .filter(|provider| upstream_secret(&ctx.policy, &ctx.secrets, provider).is_some())
        .collect()
}

/// Test-only. Egress dials this loopback HTTP base instead of the provider.
/// The request cannot set it, and the Host header sent upstream stays the
/// provider host from the fixed table.
///
/// Not compiled into a normal or release build. The `test-harness` feature
/// is the only way a crate outside this one can call it.
#[cfg(feature = "test-harness")]
pub fn set_upstream_for_tests(ctx: &Shared, base: &str) -> std::result::Result<(), String> {
    let base = base.trim().trim_end_matches('/');
    let rest = base
        .strip_prefix("http://")
        .ok_or("egress test upstream must be http://127.0.0.1:<port>")?;
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err("egress test upstream must be only a loopback host and port".into());
    }
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or("egress test upstream needs a port")?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err("egress test upstream must be loopback".into());
    }
    let port: u16 = port
        .parse()
        .map_err(|_| "egress test upstream has a bad port")?;
    if port == 0 {
        return Err("egress test upstream has a bad port".into());
    }
    ctx.egress.lock().expect("egress").upstream_base = Some(format!("http://{host}:{port}"));
    Ok(())
}

pub fn log_text(ctx: &Shared) -> String {
    ctx.egress.lock().expect("egress").logs.join("\n")
}

pub fn handle(client: &mut impl Write, request: &HttpRequest, ctx: &Shared) {
    let caller = client_name(request.header("x-exeat-client"));
    match prepare(request, ctx, &caller) {
        Ok(ready) => {
            if let Err(err) = forward(client, ctx, &ready) {
                if !err.started {
                    let _ = write_response(client, &upstream_error(&err.host, &err.message));
                }
                audit(
                    ctx,
                    AuditFields {
                        client: &ready.client,
                        provider: Some(&ready.provider),
                        path: Some(&ready.path),
                        model: ready.model.as_deref(),
                        status: 502,
                        usage: err.usage,
                        decision: "deny",
                        code: Some("connect_failed"),
                        reason: "egress upstream connect failed",
                    },
                );
            }
        }
        Err(rejection) => {
            audit(
                ctx,
                AuditFields {
                    client: &caller,
                    provider: rejection.provider.as_deref(),
                    path: rejection.path.as_deref(),
                    model: rejection.model.as_deref(),
                    status: rejection.status,
                    usage: TokenUse::default(),
                    decision: rejection.decision,
                    code: Some(&rejection.code),
                    reason: &rejection.reason,
                },
            );
            let _ = write_response(client, &rejection.response);
        }
    }
}

struct Rejection {
    response: HttpResponse,
    status: u16,
    decision: &'static str,
    code: String,
    reason: String,
    provider: Option<String>,
    path: Option<String>,
    model: Option<String>,
}

struct Ready {
    client: String,
    /// The family member whose request this is (`X-Exeat-Person`), if any.
    person: Option<String>,
    provider: String,
    path: String,
    model: Option<String>,
    host: String,
    payload: Vec<u8>,
    /// Policy secret injected on this request. Never the value.
    secret_id: String,
}

struct ForwardErr {
    started: bool,
    host: String,
    message: String,
    usage: TokenUse,
}

fn prepare(
    request: &HttpRequest,
    ctx: &Shared,
    caller: &str,
) -> std::result::Result<Ready, Box<Rejection>> {
    let route = parse_route(&request.target).map_err(|code| {
        Box::new(reject(
            code,
            caller,
            None,
            None,
            None,
            code.message(caller, ""),
        ))
    })?;
    let provider = route.provider.as_str();
    let model = if egress::skips_model_check(provider, &request.method, &route.path) {
        None
    } else {
        model_from_body(&request.body)
    };
    let credential_ok = credential_matches(provider, &request.headers);
    let secret = upstream_secret(&ctx.policy, &ctx.secrets, provider);
    let policy = ctx.access.over(&ctx.policy);
    let subscription_only = anthropic_subscription_only(ctx, provider);
    let decision = egress::decide(
        &policy,
        &EgressDecisionInput {
            provider,
            path: &route.path,
            method: &request.method,
            client: caller,
            model: model.as_deref(),
            credential_ok,
            // A subscription token is not a usable key, but it is configured.
            // `decide` should not report `no_upstream_key` for that case.
            has_upstream_key: secret.is_some() || subscription_only,
        },
    );
    if let Err(code) = decision {
        return Err(Box::new(reject(
            code,
            caller,
            Some(provider),
            Some(&route.path),
            model.as_deref(),
            code.message(caller, provider),
        )));
    }
    // Same rule and same daily cap for `planloopd` and the `skipperd` alias.
    // Remove the alias after planloop repins.
    let policy_client = exeat_core::policy::policy_client_name(caller);
    let rule = exeat_core::policy::client_rule(&policy, caller).expect("decide allowed the client");
    let now = chrono::Utc::now();
    let day = UsageFile::local_day(now);
    let (used, rule) = {
        let runtime = ctx.egress.lock().expect("egress");
        (
            runtime.usage.client(&day, policy_client),
            runtime.limits.apply(rule, policy_client, &day),
        )
    };
    if let Err(cap) = check_caps(&rule, &used, now) {
        return Err(Box::new(cap_rejection(
            caller,
            provider,
            &route.path,
            model.as_deref(),
            cap,
        )));
    }
    let Some(secret) = secret else {
        let code = if subscription_only {
            EgressCode::SubscriptionToken
        } else {
            EgressCode::NoUpstreamKey
        };
        return Err(Box::new(reject(
            code,
            caller,
            Some(provider),
            Some(&route.path),
            model.as_deref(),
            code.message(caller, provider),
        )));
    };
    // A family member runs on the family's shared API keys, never on an
    // account sign-in that belongs to one person.
    if crate::people::of_request(request).is_some()
        && !crate::people::may_use_credential(ctx, &secret.id)
    {
        return Err(Box::new(reject(
            EgressCode::NoUpstreamKey,
            caller,
            Some(provider),
            Some(&route.path),
            model.as_deref(),
            "a family member can't use an account sign-in".into(),
        )));
    }
    let headers = match injected_headers(request, secret, ctx, provider) {
        Ok(headers) => headers,
        Err(()) => {
            return Err(Box::new(reject(
                EgressCode::NoUpstreamKey,
                caller,
                Some(provider),
                Some(&route.path),
                model.as_deref(),
                EgressCode::NoUpstreamKey.message(caller, provider),
            )));
        }
    };
    let host = upstream_host(provider).expect("known provider").to_string();
    let path_and_query = upstream_request_target(provider, &route.path, &route.query);
    // OpenRouter's `usage: {"include": true}` is deprecated and ignored, so
    // that flag is not added. OpenAI-compatible chat streams omit the final
    // usage chunk unless `stream_options.include_usage` is true, so that
    // field is forced on. A client-supplied false or null would otherwise
    // leave `daily_token_cap` unmoved.
    let body = with_stream_usage(provider, &route.path, &request.body);
    let payload = encode_request(&request.method, &path_and_query, &headers, &body);
    Ok(Ready {
        person: crate::people::of_request(request),
        client: caller.to_string(),
        provider: provider.to_string(),
        path: route.path,
        model,
        host,
        payload,
        secret_id: secret.id.clone(),
    })
}

/// Force `stream_options.include_usage` on an OpenAI-compatible chat stream.
/// A missing field, `false`, or `null` is replaced with `true`. Other
/// `stream_options` keys are kept. A non-object `stream_options` value,
/// including null, is replaced with an object that has `include_usage` set.
/// A non-stream body and every other provider or path are returned unchanged.
fn with_stream_usage(provider: &str, path: &str, body: &[u8]) -> Vec<u8> {
    if path != "v1/chat/completions"
        || !matches!(
            provider,
            "openai" | "gemini" | "groq" | "openrouter" | "xai"
        )
    {
        return body.to_vec();
    }
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return body.to_vec();
    };
    let Some(object) = value.as_object_mut() else {
        return body.to_vec();
    };
    if object.get("stream").and_then(|item| item.as_bool()) != Some(true) {
        return body.to_vec();
    }
    let options = object
        .entry("stream_options")
        .or_insert_with(|| serde_json::json!({}));
    if !options.is_object() {
        *options = serde_json::json!({});
    }
    if let Some(options) = options.as_object_mut() {
        options.insert("include_usage".into(), serde_json::json!(true));
    }
    serde_json::to_vec(&value).unwrap_or_else(|_| body.to_vec())
}

fn credential_matches(provider: &str, headers: &[(String, String)]) -> bool {
    let Some((name, expected)) = placeholder_header(provider) else {
        return false;
    };
    let mut found = false;
    for (key, value) in headers {
        if !key.eq_ignore_ascii_case(name) {
            continue;
        }
        if found || value != expected {
            return false;
        }
        found = true;
    }
    found
}

fn injected_headers(
    request: &HttpRequest,
    secret: &SecretRule,
    ctx: &Shared,
    provider: &str,
) -> std::result::Result<Vec<(String, String)>, ()> {
    let host = upstream_host(provider).ok_or(())?;
    let mut headers: Vec<(String, String)> = request
        .headers
        .iter()
        .filter(|(name, _)| {
            PASS_HEADERS
                .iter()
                .any(|allowed| name.eq_ignore_ascii_case(allowed))
        })
        .cloned()
        .collect();
    headers.insert(0, ("host".into(), host.to_string()));
    let plan = PlannedInjection {
        secret_id: secret.id.clone(),
        header: secret.header.clone(),
        prefix: secret.prefix.clone(),
        basic_user: String::new(),
    };
    let lookup = |id: &str| {
        let value = ctx.secrets.get(id);
        if value.is_none() && ctx.secrets.has(id) && ctx.secrets.refresh_permanently_failed(id) {
            ctx.creds.mark_refresh_failed(ctx, id);
        }
        value
    };
    rewrite_headers(&headers, &[plan], &lookup).map_err(|_| ())
}

/// The API credential egress will attach.
///
/// For Anthropic this is an API key (`x-api-key`). A leftover Claude
/// consumer OAuth token in `secrets.env` is never attached.
pub fn upstream_secret<'a>(
    policy: &'a exeat_core::Policy,
    secrets: &crate::secrets::SecretStore,
    provider: &str,
) -> Option<&'a SecretRule> {
    let matched = secrets_for_host(policy, secrets, provider);
    if provider == "anthropic" {
        return matched.into_iter().find(|secret| {
            secret.credential_kind() != "claude-subscription"
                && !exeat_core::is_forbidden_consumer_oauth(secret)
        });
    }
    matched.into_iter().next()
}

fn secrets_for_host<'a>(
    policy: &'a exeat_core::Policy,
    secrets: &crate::secrets::SecretStore,
    provider: &str,
) -> Vec<&'a SecretRule> {
    let Some(host) = upstream_host(provider) else {
        return Vec::new();
    };
    policy
        .secrets
        .iter()
        .filter(|secret| {
            secret
                .hosts
                .iter()
                .any(|pattern| exeat_core::policy::host_matches(pattern, host))
                && secrets.has(&secret.id)
        })
        .collect()
}

/// Anthropic egress has a leftover consumer OAuth token and no API key.
/// The leftover is not loaded or injected; the 403 tells the caller to
/// store an API key.
fn anthropic_subscription_only(ctx: &Shared, provider: &str) -> bool {
    if provider != "anthropic" {
        return false;
    }
    if upstream_secret(&ctx.policy, &ctx.secrets, provider).is_some() {
        return false;
    }
    leftover_consumer_oauth(ctx)
}

fn leftover_consumer_oauth(ctx: &Shared) -> bool {
    let path = ctx
        .secrets
        .file_for_saving()
        .unwrap_or_else(|| ctx.state_dir.join("secrets.env"));
    let text = std::fs::read_to_string(path).unwrap_or_default();
    if crate::setup::configured_names(&text)
        .iter()
        .any(|name| exeat_core::is_claude_consumer_oauth_env(name))
    {
        return true;
    }
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .any(|(key, value)| {
            key.trim() == "ANTHROPIC_API_KEY" && exeat_core::is_claude_consumer_oauth_token(value)
        })
}

fn reject(
    code: EgressCode,
    client: &str,
    provider: Option<&str>,
    path: Option<&str>,
    model: Option<&str>,
    reason: String,
) -> Rejection {
    let body = serde_json::json!({
        "error": {
            "type": "egress_denied",
            "code": code.as_str(),
            "message": code.message(client, provider.unwrap_or("")),
        }
    });
    Rejection {
        response: json_body(403, "Forbidden", &body.to_string(), &[]),
        status: 403,
        decision: "deny",
        code: code.as_str().to_string(),
        reason,
        provider: provider.map(str::to_string),
        path: path.map(str::to_string),
        model: safe_model(model),
    }
}

fn json_number(value: f64) -> serde_json::Value {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < (i64::MAX as f64) {
        serde_json::json!(value as i64)
    } else {
        serde_json::json!(value)
    }
}

fn cap_rejection(
    _client: &str,
    provider: &str,
    path: &str,
    model: Option<&str>,
    cap: CapExceeded,
) -> Rejection {
    let retry = cap.retry_after.to_string();
    let body = serde_json::json!({
        "error": {
            "type": "egress_cap_exceeded",
            "code": cap.code.as_str(),
            "limit": json_number(cap.limit),
            "used": json_number(cap.used),
            "resets_at": cap.resets_at,
        }
    });
    Rejection {
        response: json_body(
            429,
            "Too Many Requests",
            &body.to_string(),
            &[("Retry-After", retry.as_str())],
        ),
        status: 429,
        decision: "cap",
        code: cap.code.as_str().to_string(),
        reason: "egress daily cap exceeded".into(),
        provider: Some(provider.to_string()),
        path: Some(path.to_string()),
        model: safe_model(model),
    }
}

fn upstream_error(host: &str, message: &str) -> HttpResponse {
    let text = if message.is_empty() {
        format!("could not connect to {host}")
    } else {
        message.to_string()
    };
    let body = serde_json::json!({
        "error": {
            "type": "egress_upstream",
            "code": "connect_failed",
            "message": text,
        }
    });
    json_body(502, "Bad Gateway", &body.to_string(), &[])
}

fn json_body(status: u16, reason: &str, body: &str, extra: &[(&str, &str)]) -> HttpResponse {
    let mut headers = vec![("content-type".into(), "application/json".into())];
    for (name, value) in extra {
        headers.push(((*name).into(), (*value).into()));
    }
    HttpResponse {
        status,
        reason: reason.into(),
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn forward(
    client: &mut impl Write,
    ctx: &Shared,
    ready: &Ready,
) -> std::result::Result<(), ForwardErr> {
    let base = ctx.egress.lock().expect("egress").upstream_base.clone();
    let mut upstream = match connect(&ready.host, base.as_deref()) {
        Ok(stream) => stream,
        Err(_) => {
            return Err(ForwardErr {
                started: false,
                host: ready.host.clone(),
                message: format!("could not connect to {}", ready.host),
                usage: TokenUse::default(),
            });
        }
    };
    if upstream.write_all(&ready.payload).is_err() || upstream.flush().is_err() {
        return Err(ForwardErr {
            started: false,
            host: ready.host.clone(),
            message: format!("could not connect to {}", ready.host),
            usage: TokenUse::default(),
        });
    }
    match relay(&mut *upstream, client) {
        Ok(outcome) => {
            crate::credhealth::observe_reply(
                ctx,
                &ready.secret_id,
                outcome.status,
                &outcome.error_body,
            );
            // Search JSON is not a completion. A coincidental `usage` object
            // must not move the token or dollar cap.
            let usage = if egress::is_search_provider(&ready.provider) {
                TokenUse::default()
            } else {
                outcome.usage
            };
            let cost = charged_cost_micros(usage);
            remember(
                ctx,
                exeat_core::policy::policy_client_name(&ready.client),
                ready.person.as_deref(),
                safe_model(ready.model.as_deref()).as_deref(),
                usage,
                cost.unwrap_or(0),
            );
            audit(
                ctx,
                AuditFields {
                    client: &ready.client,
                    provider: Some(&ready.provider),
                    path: Some(&ready.path),
                    model: ready.model.as_deref(),
                    status: outcome.status,
                    usage,
                    decision: "allow",
                    code: None,
                    reason: "egress allow",
                },
            );
            Ok(())
        }
        Err(err) => Err(ForwardErr {
            started: err.started,
            host: ready.host.clone(),
            message: format!("could not connect to {}", ready.host),
            usage: err.usage,
        }),
    }
}

struct RelayErr {
    started: bool,
    usage: TokenUse,
}

struct RelayOk {
    status: u16,
    usage: TokenUse,
    /// The start of a 400's body, to tell a refused key from a bad request.
    error_body: Vec<u8>,
}

/// After the local client leaves, keep reading at most this much of the
/// upstream body so a final SSE usage chunk can still count.
const DRAIN_LIMIT: u64 = 2 * 1024 * 1024;
/// Total time to keep reading after the client leaves. Each read is capped
/// at the time still left, so a keepalive cannot reset the clock.
const DRAIN_DEADLINE: Duration = Duration::from_secs(30);

fn relay(upstream: &mut dyn Io, client: &mut impl Write) -> std::result::Result<RelayOk, RelayErr> {
    let mut buf = [0u8; 8192];
    let mut pending = Vec::new();
    let mut started = false;
    let mut head: Option<Head> = None;
    let mut decoder: Option<BodyDecoder> = None;
    let mut tap = SseUsageTap::default();
    let mut json_body = Vec::new();
    let mut sse = false;
    let mut client_gone = false;
    let mut drained = 0u64;
    let mut left_at: Option<Instant> = None;

    loop {
        if let Some(left_at) = left_at {
            if drained >= DRAIN_LIMIT || left_at.elapsed() >= DRAIN_DEADLINE {
                break;
            }
        }
        let n = match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) if started => break,
            Err(_) => {
                return Err(RelayErr {
                    started: false,
                    usage: TokenUse::default(),
                });
            }
        };
        if !client_gone && (client.write_all(&buf[..n]).is_err() || client.flush().is_err()) {
            // The local client left. OpenAI-style streams put usage and cost
            // in the final chunk, so keep reading upstream into the tap.
            client_gone = true;
            let now = Instant::now();
            left_at = Some(now);
            // The deadline is on the socket, not only on this loop. rustls
            // may read the socket several times inside one `read`, and each
            // of those waits only for the time still left.
            upstream.arm_drain_deadline(now + DRAIN_DEADLINE);
        }
        if client_gone {
            drained = drained.saturating_add(n as u64);
        }
        started = true;
        if head.is_none() {
            pending.extend_from_slice(&buf[..n]);
            if let Some(end) = find_header_end(&pending) {
                let parsed = Head::parse(&pending[..end]);
                let prelude = pending[end..].to_vec();
                sse = parsed.sse;
                let mut body = BodyDecoder::new(parsed.framing);
                feed(&mut body, &prelude, sse, &mut tap, &mut json_body);
                decoder = Some(body);
                head = Some(parsed);
                pending.clear();
            } else if pending.len() > 64 * 1024 {
                return Err(RelayErr {
                    started: true,
                    usage: TokenUse::default(),
                });
            }
        } else if let Some(body) = decoder.as_mut() {
            feed(body, &buf[..n], sse, &mut tap, &mut json_body);
        }
    }

    if !started {
        return Err(RelayErr {
            started: false,
            usage: TokenUse::default(),
        });
    }
    let status = head.as_ref().map(|head| head.status).unwrap_or(502);
    let usage = if sse {
        tap.finish();
        tap.usage
    } else {
        usage_from_json(&String::from_utf8_lossy(&json_body))
    };
    // A 400 can mean a refused key (exeat#71); keep the start of its body.
    let error_body = if status == 400 && !sse {
        json_body[..json_body.len().min(8 * 1024)].to_vec()
    } else {
        Vec::new()
    };
    Ok(RelayOk {
        status,
        usage,
        error_body,
    })
}

fn feed(
    body: &mut BodyDecoder,
    bytes: &[u8],
    sse: bool,
    tap: &mut SseUsageTap,
    json_body: &mut Vec<u8>,
) {
    let payload = body.push(bytes);
    if sse {
        tap.push(&payload);
    } else if json_body.len() < httpx::MAX_BODY_BYTES {
        let room = httpx::MAX_BODY_BYTES - json_body.len();
        json_body.extend_from_slice(&payload[..payload.len().min(room)]);
    }
}

struct Head {
    status: u16,
    sse: bool,
    framing: Framing,
}

impl Head {
    fn parse(head: &[u8]) -> Self {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .unwrap_or(502);
        let mut content_type = String::new();
        let mut length = None;
        let mut chunked = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = value.to_ascii_lowercase();
            } else if name.eq_ignore_ascii_case("content-length") {
                length = value.parse().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
        let framing = if chunked {
            Framing::Chunked
        } else if let Some(length) = length {
            Framing::Length(length)
        } else {
            Framing::Eof
        };
        Self {
            status,
            sse: content_type.contains("text/event-stream"),
            framing,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Framing {
    Length(u64),
    Chunked,
    Eof,
}

pub(crate) struct BodyDecoder {
    framing: Framing,
    pending: Vec<u8>,
    seen: u64,
    chunk_left: u64,
    size_line: bool,
    done: bool,
    /// The chunked framing was broken: a size line too long or not hex.
    failed: bool,
}

/// The longest chunk-size line kept while waiting for its newline.
const MAX_CHUNK_SIZE_LINE: usize = 8 * 1024;

impl BodyDecoder {
    pub(crate) fn new(framing: Framing) -> Self {
        let size_line = matches!(framing, Framing::Chunked);
        Self {
            framing,
            pending: Vec::new(),
            seen: 0,
            chunk_left: 0,
            size_line,
            done: false,
            failed: false,
        }
    }

    /// The framing was broken; [`Self::finished`] is true too, but the body is not whole.
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }

    fn fail(&mut self) {
        self.failed = true;
        self.done = true;
        self.pending = Vec::new();
    }

    /// The whole body has been read (a length or the last chunk was reached).
    pub(crate) fn finished(&self) -> bool {
        self.done
    }

    /// Decoded body bytes from this chunk of the raw response body.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        match self.framing {
            Framing::Eof => bytes.to_vec(),
            Framing::Length(length) => {
                let room = length.saturating_sub(self.seen) as usize;
                let take = room.min(bytes.len());
                self.seen += take as u64;
                if self.seen >= length {
                    self.done = true;
                }
                bytes[..take].to_vec()
            }
            Framing::Chunked => {
                self.pending.extend_from_slice(bytes);
                self.decode_chunks()
            }
        }
    }

    fn decode_chunks(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            if self.done {
                break;
            }
            if self.size_line {
                let Some(pos) = self.pending.iter().position(|b| *b == b'\n') else {
                    if self.pending.len() > MAX_CHUNK_SIZE_LINE {
                        self.fail();
                    }
                    break;
                };
                if pos > MAX_CHUNK_SIZE_LINE {
                    self.fail();
                    break;
                }
                let line = self.pending.drain(..=pos).collect::<Vec<_>>();
                let line = String::from_utf8_lossy(&line);
                let hex = line.trim().split(';').next().unwrap_or("").trim();
                let Ok(size) = u64::from_str_radix(hex, 16) else {
                    self.fail();
                    break;
                };
                if size == 0 {
                    self.done = true;
                    break;
                }
                self.chunk_left = size;
                self.size_line = false;
            } else if self.chunk_left > 0 {
                let take = (self.chunk_left as usize).min(self.pending.len());
                if take == 0 {
                    break;
                }
                out.extend_from_slice(&self.pending[..take]);
                self.pending.drain(..take);
                self.chunk_left -= take as u64;
            } else {
                // The CRLF that follows a chunk.
                if self.pending.len() < 2 {
                    break;
                }
                let drop_n = if self.pending[0] == b'\r' { 2 } else { 1 };
                self.pending.drain(..drop_n);
                self.size_line = true;
            }
        }
        out
    }
}

pub(crate) trait Io: Read + Write {
    /// Stop further socket reads at `deadline`. Every underlying read,
    /// including those rustls makes while decoding one TLS record, waits
    /// only until this instant.
    fn arm_drain_deadline(&mut self, deadline: Instant);
}

/// A TCP socket whose reads honor an absolute drain deadline.
struct DeadlineSock {
    inner: TcpStream,
    deadline: Arc<Mutex<Option<Instant>>>,
}

impl DeadlineSock {
    fn pair(inner: TcpStream) -> (Self, Arc<Mutex<Option<Instant>>>) {
        let deadline = Arc::new(Mutex::new(None));
        (
            Self {
                inner,
                deadline: Arc::clone(&deadline),
            },
            deadline,
        )
    }

    /// Fail immediately once the deadline has passed, and otherwise cap this
    /// socket read at the time still left. A zero duration is rejected by
    /// `set_read_timeout`, so a sliver of time is raised to one millisecond.
    fn apply_deadline(&mut self) -> std::io::Result<()> {
        let deadline = *self.deadline.lock().unwrap_or_else(|err| err.into_inner());
        let Some(deadline) = deadline else {
            return Ok(());
        };
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "egress drain deadline",
            ));
        }
        let remaining = deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        self.inner.set_read_timeout(Some(remaining))
    }
}

impl Read for DeadlineSock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.apply_deadline()?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineSock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct PlainIo {
    sock: DeadlineSock,
    deadline: Arc<Mutex<Option<Instant>>>,
}

impl Read for PlainIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.sock.read(buf)
    }
}

impl Write for PlainIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sock.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

impl Io for PlainIo {
    fn arm_drain_deadline(&mut self, deadline: Instant) {
        *self.deadline.lock().unwrap_or_else(|err| err.into_inner()) = Some(deadline);
    }
}

struct TlsIo {
    stream: StreamOwned<ClientConnection, DeadlineSock>,
    deadline: Arc<Mutex<Option<Instant>>>,
}

impl Read for TlsIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for TlsIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl Io for TlsIo {
    fn arm_drain_deadline(&mut self, deadline: Instant) {
        *self.deadline.lock().unwrap_or_else(|err| err.into_inner()) = Some(deadline);
    }
}

/// Dial a fixed upstream host, or the loopback test override when one is set.
pub(crate) fn dial_host(ctx: &Shared, host: &str) -> Result<Box<dyn Io>> {
    let base = ctx.egress.lock().expect("egress").upstream_base.clone();
    connect(host, base.as_deref())
}

/// Dial `host:port` over TLS (public addresses only), or the loopback test
/// override when one is set. Remote MCP servers may use a port other than 443.
pub(crate) fn dial_host_port(ctx: &Shared, host: &str, port: u16) -> Result<Box<dyn Io>> {
    let base = ctx.egress.lock().expect("egress").upstream_base.clone();
    connect_port(host, port, base.as_deref())
}

fn connect(host: &str, base: Option<&str>) -> Result<Box<dyn Io>> {
    connect_port(host, 443, base)
}

fn connect_port(host: &str, port: u16, base: Option<&str>) -> Result<Box<dyn Io>> {
    if let Some(base) = base {
        let addr = loopback_base(base)?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
            .with_context(|| format!("connect {addr}"))?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(Duration::from_secs(180)))?;
        let (sock, deadline) = DeadlineSock::pair(stream);
        return Ok(Box::new(PlainIo { sock, deadline }));
    }
    let addr = crate::proxy::public_addr(host, port)?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .with_context(|| format!("connect {host}"))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(180)))?;
    crate::ca::install_crypto();
    let name = ServerName::try_from(host.to_string()).map_err(|_| anyhow!("bad server name"))?;
    let conn = ClientConnection::new(crate::proxy::tls_client_config(), name)
        .map_err(|err| anyhow!("tls: {err}"))?;
    let (sock, deadline) = DeadlineSock::pair(stream);
    Ok(Box::new(TlsIo {
        stream: StreamOwned::new(conn, sock),
        deadline,
    }))
}

fn loopback_base(base: &str) -> Result<std::net::SocketAddr> {
    let rest = base
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("egress upstream override is not http"))?;
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("egress upstream override needs a port"))?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err(anyhow!("egress upstream override is not loopback"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow!("egress upstream override has a bad port"))?;
    let ip: IpAddr = if host == "localhost" {
        IpAddr::from([127, 0, 0, 1])
    } else {
        host.parse().map_err(|_| anyhow!("bad host"))?
    };
    Ok(std::net::SocketAddr::new(ip, port))
}

fn remember(
    ctx: &Shared,
    client: &str,
    person: Option<&str>,
    model: Option<&str>,
    usage: TokenUse,
    cost_micros: i64,
) {
    let mut runtime = ctx.egress.lock().expect("egress");
    let day = UsageFile::local_day(chrono::Utc::now());
    runtime
        .usage
        .add_for_model(&day, client, model, usage, cost_micros);
    // A family member's share, kept beside the family's total (which the
    // daily limit counts).
    if let Some(person) = person {
        runtime.usage.add_for_model(
            &day,
            &crate::usage::person_key(client, person),
            model,
            usage,
            cost_micros,
        );
    }
    runtime.usage.prune(&day);
    if let Err(err) = save_usage(&runtime.path, &runtime.usage) {
        let line = format!("egress usage file could not be saved ({err})");
        runtime.logs.push(line.clone());
        eprintln!("{NAME}: {line}");
    }
}

fn save_usage(path: &Path, usage: &UsageFile) -> Result<()> {
    save_json(path, usage)
}

/// Writes `value` as JSON to `path` (mode 0600) through a temporary file and a rename.
pub(crate) fn save_json(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let text = serde_json::to_string(value)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = crate::auditlog::create_private(&tmp, true)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

struct AuditFields<'a> {
    client: &'a str,
    provider: Option<&'a str>,
    path: Option<&'a str>,
    model: Option<&'a str>,
    status: u16,
    usage: TokenUse,
    decision: &'a str,
    code: Option<&'a str>,
    reason: &'a str,
}

fn audit(ctx: &Shared, fields: AuditFields<'_>) {
    let usage_missing = fields.decision == "allow"
        && fields.path != Some("v1/models")
        && !fields.provider.is_some_and(egress::is_search_provider)
        && !fields.usage.usage_seen;
    let reason = if usage_missing {
        format!(
            "{}; usage_missing: upstream did not report usage, so the token cap did not move",
            fields.reason
        )
    } else {
        fields.reason.to_string()
    };
    let code = if usage_missing {
        Some("usage_missing".to_string())
    } else {
        fields.code.map(str::to_string)
    };
    let mut event = AuditEvent::new(&ctx.session.id, fields.decision, reason, "egress");
    event.kind = Some("egress".into());
    event.client = Some(fields.client.to_string());
    event.provider = fields.provider.map(str::to_string);
    event.path = fields.path.map(str::to_string);
    event.model = safe_model(fields.model);
    event.status = Some(fields.status);
    event.input_tokens = Some(fields.usage.input_tokens);
    event.output_tokens = Some(fields.usage.output_tokens);
    event.cost_usd_micros = charged_cost_micros(fields.usage);
    event.code = code;
    publish_safe(ctx, &event);
    let provider = fields.provider.unwrap_or("-");
    let path = fields.path.unwrap_or("-");
    let line = format!(
        "egress decision={} client={} provider={} path={} status={} in={} out={} usage_seen={}",
        fields.decision,
        fields.client,
        provider,
        path,
        fields.status,
        fields.usage.input_tokens,
        fields.usage.output_tokens,
        fields.usage.usage_seen
    );
    note(ctx, &line);
}

fn publish_safe(ctx: &Shared, event: &AuditEvent) {
    let line = serde_json::to_string(event).unwrap_or_default();
    if line_has_secret(ctx, &line) {
        let mut suppressed = AuditEvent::new(
            &ctx.session.id,
            "deny",
            "egress audit suppressed because it contained a secret",
            "egress",
        );
        suppressed.kind = Some("egress".into());
        ctx.publish_audit(&suppressed);
        return;
    }
    ctx.publish_audit(event);
}

fn note(ctx: &Shared, line: &str) {
    let line = scrub(ctx, line);
    ctx.egress.lock().expect("egress").logs.push(line.clone());
    eprintln!("{NAME}: {line}");
}

fn scrub(ctx: &Shared, line: &str) -> String {
    exeat_core::redact(line, &secret_needles(ctx))
}

fn line_has_secret(ctx: &Shared, line: &str) -> bool {
    secret_needles(ctx)
        .iter()
        .any(|needle| !needle.is_empty() && line.contains(needle))
}

fn secret_needles(ctx: &Shared) -> Vec<String> {
    let mut needles = ctx.secrets.needles();
    needles.push(egress::ANTHROPIC_PLACEHOLDER.into());
    needles.push(egress::BRAVE_PLACEHOLDER.into());
    needles.push(egress::EXA_PLACEHOLDER.into());
    needles.push(egress::GEMINI_PLACEHOLDER.into());
    needles.push(egress::GROQ_PLACEHOLDER.into());
    needles.push(egress::OPENAI_PLACEHOLDER.into());
    needles.push(egress::OPENROUTER_PLACEHOLDER.into());
    needles.push(egress::TAVILY_PLACEHOLDER.into());
    needles.push(egress::XAI_PLACEHOLDER.into());
    needles.push("Bearer exeat-egress-gemini-placeholder".into());
    needles.push("Bearer exeat-egress-groq-placeholder".into());
    needles.push("Bearer exeat-egress-openai-placeholder".into());
    needles.push("Bearer exeat-egress-openrouter-placeholder".into());
    needles.push("Bearer exeat-egress-tavily-placeholder".into());
    needles.push("Bearer exeat-egress-xai-placeholder".into());
    needles
}

fn safe_model(model: Option<&str>) -> Option<String> {
    let model = model?.trim();
    if model.is_empty()
        || model.len() > 128
        || !model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-' | '@'))
    {
        return None;
    }
    if model.contains("exeat-egress-") || model.contains("sk-") {
        return None;
    }
    Some(model.to_string())
}

/// Today's counters, for `exeat egress status`.
pub fn today_usage(dir: &Path) -> (String, Vec<(String, ClientUsage)>) {
    let day = UsageFile::local_day(chrono::Utc::now());
    let path = dir.join("egress-usage.json");
    let file = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<UsageFile>(&text).ok())
        .unwrap_or_default();
    let clients = file
        .days
        .get(&day)
        .map(|clients| {
            clients
                .iter()
                .map(|(name, usage)| (name.clone(), usage.clone()))
                .collect()
        })
        .unwrap_or_default();
    (day, clients)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    #[test]
    fn chunked_sse_payload_is_decoded_without_the_framing() {
        let raw = b"5\r\nhello\r\n0\r\n\r\n";
        let mut decoder = BodyDecoder::new(Framing::Chunked);
        let got = decoder.push(raw);
        assert_eq!(got, b"hello");
    }

    #[test]
    fn broken_chunk_size_lines_fail_instead_of_growing() {
        let mut decoder = BodyDecoder::new(Framing::Chunked);
        for _ in 0..4 {
            assert!(decoder.push(&[b'a'; 4096]).is_empty());
        }
        assert!(decoder.failed() && decoder.finished());
        assert!(decoder.pending.is_empty());
        let mut decoder = BodyDecoder::new(Framing::Chunked);
        assert!(decoder.push(b"zz\r\nhello\r\n").is_empty());
        assert!(decoder.failed());
        let mut decoder = BodyDecoder::new(Framing::Chunked);
        assert_eq!(decoder.push(b"5;ext=1\r\nhello\r\n0\r\n\r\n"), b"hello");
        assert!(decoder.finished() && !decoder.failed());
    }

    #[test]
    fn content_length_stops_at_the_body() {
        let mut decoder = BodyDecoder::new(Framing::Length(5));
        assert_eq!(decoder.push(b"helloEXTRA"), b"hello");
        assert!(decoder.push(b"more").is_empty());
    }

    #[test]
    fn a_chat_stream_asks_for_usage_when_the_client_did_not() {
        let plain = br#"{"model":"gpt-4o","stream":true}"#;
        let asked = with_stream_usage("openai", "v1/chat/completions", plain);
        let value: serde_json::Value = serde_json::from_slice(&asked).unwrap();
        assert_eq!(value["stream_options"]["include_usage"], true);
        assert_eq!(value["model"], "gpt-4o");

        for body in [
            br#"{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":false}}"#.as_slice(),
            br#"{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":null,"other":1}}"#.as_slice(),
            br#"{"model":"gpt-4o","stream":true,"stream_options":null}"#.as_slice(),
        ] {
            let forced = with_stream_usage("groq", "v1/chat/completions", body);
            let value: serde_json::Value = serde_json::from_slice(&forced).unwrap();
            assert_eq!(value["stream_options"]["include_usage"], true, "{body:?}");
        }
        let kept = with_stream_usage(
            "xai",
            "v1/chat/completions",
            br#"{"model":"grok-3","stream":true,"stream_options":{"include_usage":false,"other":1}}"#,
        );
        let kept: serde_json::Value = serde_json::from_slice(&kept).unwrap();
        assert_eq!(kept["stream_options"]["include_usage"], true);
        assert_eq!(kept["stream_options"]["other"], 1);
        let quiet = br#"{"model":"gpt-4o"}"#;
        assert_eq!(
            with_stream_usage("openrouter", "v1/chat/completions", quiet),
            quiet
        );
        let anthropic = br#"{"model":"claude-sonnet-4-5","stream":true}"#;
        assert_eq!(
            with_stream_usage("anthropic", "v1/messages", anthropic),
            anthropic
        );
    }

    #[test]
    fn each_socket_read_stops_at_the_same_drain_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut peer = listener.accept().unwrap().0;
            ready_rx.recv().unwrap();
            std::thread::sleep(Duration::from_millis(200));
            peer.write_all(&[1]).unwrap();
            // Stay open and send nothing else. A fresh 30s timeout on the
            // second read would not return within this test.
            std::thread::sleep(Duration::from_secs(5));
        });
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let (mut sock, deadline) = DeadlineSock::pair(stream);
        let start = Instant::now();
        *deadline.lock().unwrap() = Some(start + Duration::from_millis(500));
        ready_tx.send(()).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(sock.read(&mut buf).unwrap(), 1);
        let err = sock.read(&mut buf).unwrap_err();
        // Linux reports a socket receive timeout as WouldBlock (EAGAIN).
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ),
            "{err:?}"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(400),
            "second read returned before the deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(900),
            "second read ran past the deadline: {elapsed:?}"
        );
    }
}
