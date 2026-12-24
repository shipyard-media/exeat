//! Read-only GitHub API egress on the daemon Unix socket.
//!
//! A local client calls `api.github.com` without holding a GitHub token.
//! The upstream host is fixed. The placeholder is checked and stripped,
//! then the daemon injects the GitHub App user token, or `GITHUB_TOKEN`
//! when that connection is not signed in. Every request is classified
//! with [`exeat_core::github::classify`] and must be a read. The policy
//! `clients` table must list the caller and permit `github`.

use crate::httpx::{self, encode_request, hop_by_hop, write_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use exeat_core::egress::{client_name, EgressCode};
use exeat_core::{AuditEvent, NAME};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::fmt;
use std::io::Write;
use zeroize::Zeroizing;

pub const PLACEHOLDER: &str = "exeat-egress-github-placeholder";
pub const PLACEHOLDER_HEADER: &str = "Bearer exeat-egress-github-placeholder";
pub const UPSTREAM_HOST: &str = "api.github.com";
pub const GITHUB_PAT_SECRET: &str = "github-pat";

const PASS_HEADERS: &[&str] = &[
    "accept",
    "content-type",
    "x-github-api-version",
    "user-agent",
];

const DROP_RESPONSE_HEADERS: &[&str] = &["authorization", "set-cookie", "content-encoding"];

/// `/v1/egress/github` and `/v1/egress/github/...`.
pub fn is_target(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or(target);
    path == "/v1/egress/github" || path.starts_with("/v1/egress/github/")
}

pub fn handle(client: &mut impl Write, request: &HttpRequest, ctx: &Shared) {
    let caller = client_name(request.header("x-exeat-client"));
    match prepare(request, ctx, &caller) {
        Ok(ready) => {
            if let Err(err) = forward(client, ctx, &ready) {
                if !err.started {
                    let _ = write_response(client, &upstream_error(&err.message));
                }
                audit(
                    ctx,
                    &ready.client,
                    Some(&ready.path),
                    502,
                    "deny",
                    Some("connect_failed"),
                    "github egress upstream connect failed",
                );
            }
        }
        Err(rejection) => {
            audit(
                ctx,
                &caller,
                rejection.path.as_deref(),
                rejection.status,
                "deny",
                Some(&rejection.code),
                &rejection.reason,
            );
            let _ = write_response(client, &rejection.response);
        }
    }
}

struct Rejection {
    response: HttpResponse,
    status: u16,
    code: String,
    reason: String,
    path: Option<String>,
}

struct Ready {
    client: String,
    path: String,
    payload: Vec<u8>,
    token: Zeroizing<String>,
    secret_id: String,
}

struct ForwardErr {
    started: bool,
    message: String,
}

struct Credential {
    token: Zeroizing<String>,
    secret_id: String,
}

fn prepare(
    request: &HttpRequest,
    ctx: &Shared,
    caller: &str,
) -> std::result::Result<Ready, Box<Rejection>> {
    let route = parse_route(&request.target)
        .map_err(|code| Box::new(reject(code, caller, None, code.message(caller, "github"))))?;
    if !method_allowed(&request.method, &route.path, &route.query) {
        return Err(Box::new(reject(
            EgressCode::PathNotAllowed,
            caller,
            Some(&route.path),
            EgressCode::PathNotAllowed.message(caller, "github"),
        )));
    }
    if !credential_matches(&request.headers) {
        return Err(Box::new(reject(
            EgressCode::BadCredential,
            caller,
            Some(&route.path),
            EgressCode::BadCredential.message(caller, "github"),
        )));
    }
    let policy = ctx.access.over(&ctx.policy);
    let Some(rule) = exeat_core::policy::client_rule(&policy, caller) else {
        return Err(Box::new(reject(
            EgressCode::ClientNotAllowed,
            caller,
            Some(&route.path),
            EgressCode::ClientNotAllowed.message(caller, "github"),
        )));
    };
    if !rule.providers.iter().any(|name| name == "github") {
        return Err(Box::new(reject(
            EgressCode::ProviderNotAllowed,
            caller,
            Some(&route.path),
            EgressCode::ProviderNotAllowed.message(caller, "github"),
        )));
    }
    let api_path = format!("/{}", route.path);
    let classify_path = if route.query.is_empty() {
        api_path.clone()
    } else {
        format!("{api_path}?{}", route.query)
    };
    let chosen_active = ctx.github.repo_allowed("exeat/chosen-probe").is_some();
    let body = if is_graphql_path(&route.path) {
        match canonical_graphql_body(&request.body) {
            Ok(body) => body,
            Err(reason) => return Err(Box::new(deny_read(caller, &route.path, reason))),
        }
    } else if request.method.eq_ignore_ascii_case("GET") {
        Vec::new()
    } else {
        request.body.clone()
    };
    if let Err(reason) = crate::github_gate::egress_read(
        &request.method,
        &classify_path,
        &body,
        &|repo| ctx.github.repo_allowed(repo),
        chosen_active,
    ) {
        return Err(Box::new(deny_read(caller, &route.path, reason)));
    }
    let Some(credential) = upstream_token(ctx) else {
        return Err(Box::new(reject(
            EgressCode::NoUpstreamKey,
            caller,
            Some(&route.path),
            EgressCode::NoUpstreamKey.message(caller, "github"),
        )));
    };
    if !token_header_safe(&credential.token) {
        return Err(Box::new(reject(
            EgressCode::NoUpstreamKey,
            caller,
            Some(&route.path),
            EgressCode::NoUpstreamKey.message(caller, "github"),
        )));
    }
    ctx.audit.add_needle(&credential.token);
    let mut headers = injected_headers(request, &credential.token);
    if is_graphql_path(&route.path) {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
        headers.push(("content-type".into(), "application/json".into()));
    }
    let path_and_query = if route.query.is_empty() {
        api_path
    } else {
        format!("{api_path}?{}", route.query)
    };
    let payload = encode_request(&request.method, &path_and_query, &headers, &body);
    Ok(Ready {
        client: caller.to_string(),
        path: route.path,
        payload,
        token: credential.token,
        secret_id: credential.secret_id,
    })
}

struct Route {
    path: String,
    query: String,
}

fn parse_route(target: &str) -> Result<Route, EgressCode> {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };
    if path.contains('#') || query.contains('#') {
        return Err(EgressCode::PathNotAllowed);
    }
    let rest = path
        .strip_prefix("/v1/egress/github/")
        .ok_or(EgressCode::PathNotAllowed)?;
    if rest.is_empty() || !query_ok(query) {
        return Err(EgressCode::PathNotAllowed);
    }
    let path = normalize_path(rest).ok_or(EgressCode::PathNotAllowed)?;
    Ok(Route {
        path,
        query: query.to_string(),
    })
}

fn normalize_path(path: &str) -> Option<String> {
    if path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains("://")
        || path.starts_with("//")
    {
        return None;
    }
    let mut out = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            return None;
        }
        let decoded = decode_segment(seg)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.bytes().any(path_byte_forbidden)
        {
            return None;
        }
        out.push(decoded);
    }
    if out
        .first()
        .is_some_and(|part| part.eq_ignore_ascii_case("repos"))
    {
        out[0] = "repos".into();
    }
    if out
        .first()
        .is_some_and(|part| part.eq_ignore_ascii_case("repositories"))
    {
        out[0] = "repositories".into();
    }
    if out
        .first()
        .is_some_and(|part| part.eq_ignore_ascii_case("graphql"))
    {
        out[0] = "graphql".into();
    }
    Some(out.join("/"))
}

/// After decoding, a path segment may contain only bytes that keep the
/// upstream request line intact. Space, `#`, `?`, `/`, `\`, `%`, controls,
/// and non-ASCII are refused rather than forwarded.
fn path_byte_forbidden(byte: u8) -> bool {
    byte <= 0x20 || byte >= 0x7f || matches!(byte, b'?' | b'#' | b'/' | b'\\' | b'%')
}

pub(crate) fn decode_segment(seg: &str) -> Option<String> {
    let mut current = seg.to_string();
    for _ in 0..3 {
        if !current.contains('%') {
            break;
        }
        let next = percent_decode_once(&current)?;
        if next == current {
            break;
        }
        current = next;
    }
    if current.contains('%') {
        return None;
    }
    Some(current)
}

fn percent_decode_once(seg: &str) -> Option<String> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex(*bytes.get(i + 1)?)?;
            let lo = hex(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn query_ok(query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    if query.contains('\\')
        || query.contains('\0')
        || query.contains('\n')
        || query.contains('\r')
        || query.contains("://")
        || query.contains('#')
    {
        return false;
    }
    let lower = query.to_ascii_lowercase();
    if lower.contains("%2e%2e") || lower.contains("%00") || lower.contains("%5c") {
        return false;
    }
    query.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '-' | '_' | '.' | '=' | '&' | '%' | '~' | '+' | ':' | '/' | ',' | '@'
            )
    })
}

fn is_graphql_path(path: &str) -> bool {
    path.eq_ignore_ascii_case("graphql")
}

/// `GET` on any safe rest path except GraphQL. `POST` only on `graphql`
/// with no query string. Everything else is refused before classify.
pub fn method_allowed(method: &str, path: &str, query: &str) -> bool {
    if is_graphql_path(path) {
        return method.eq_ignore_ascii_case("POST") && query.is_empty();
    }
    method.eq_ignore_ascii_case("GET")
}

fn credential_matches(headers: &[(String, String)]) -> bool {
    let mut found = false;
    for (key, value) in headers {
        if !key.eq_ignore_ascii_case("authorization") {
            continue;
        }
        if found || value != PLACEHOLDER_HEADER {
            return false;
        }
        found = true;
    }
    found
}

fn injected_headers(request: &HttpRequest, token: &str) -> Vec<(String, String)> {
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
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(("user-agent".into(), "exeat".into()));
    }
    headers.insert(0, ("host".into(), UPSTREAM_HOST.to_string()));
    headers.push(("accept-encoding".into(), "identity".into()));
    headers.push(("authorization".into(), format!("Bearer {token}")));
    headers
}

fn token_header_safe(token: &str) -> bool {
    !token.is_empty() && !token.contains('\r') && !token.contains('\n') && !token.contains('\0')
}

/// GitHub App user token first (refreshed when needed), then a policy
/// secret bound to `api.github.com`, then `GITHUB_TOKEN` from the store.
fn upstream_token(ctx: &Shared) -> Option<Credential> {
    if let Some(token) = ctx.github.token() {
        if token_header_safe(&token) {
            let secret_id = ctx
                .policy
                .secrets
                .iter()
                .find(|secret| secret.kind == "github-app")
                .map(|secret| secret.id.clone())
                .unwrap_or_else(|| "github".into());
            return Some(Credential {
                token: Zeroizing::new(token),
                secret_id,
            });
        }
    }
    for secret in &ctx.policy.secrets {
        if secret.kind == "github-app" {
            continue;
        }
        if secret
            .hosts
            .iter()
            .any(|pattern| exeat_core::policy::host_matches(pattern, UPSTREAM_HOST))
        {
            if let Some(value) = ctx.secrets.get(&secret.id) {
                if token_header_safe(&value) {
                    return Some(Credential {
                        token: Zeroizing::new(value),
                        secret_id: secret.id.clone(),
                    });
                }
            }
        }
    }
    ctx.secrets.github_pat().and_then(|value| {
        token_header_safe(&value).then_some(Credential {
            token: Zeroizing::new(value),
            secret_id: GITHUB_PAT_SECRET.into(),
        })
    })
}

#[derive(Debug, Serialize)]
struct GraphqlEnvelope {
    query: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    variables: Option<Value>,
    #[serde(rename = "operationName", skip_serializing_if = "Option::is_none")]
    operation_name: Option<String>,
}

impl<'de> Deserialize<'de> for GraphqlEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(GraphqlVisitor)
    }
}

struct GraphqlVisitor;

impl<'de> Visitor<'de> for GraphqlVisitor {
    type Value = GraphqlEnvelope;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a GraphQL JSON object with query, variables, and operationName")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut query = None;
        let mut variables = None;
        let mut operation_name = None;
        let mut seen_variables = false;
        let mut seen_operation = false;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "query" => {
                    if query.is_some() {
                        return Err(de::Error::custom("duplicate field `query`"));
                    }
                    query = Some(map.next_value::<String>()?);
                }
                "variables" => {
                    if seen_variables {
                        return Err(de::Error::custom("duplicate field `variables`"));
                    }
                    seen_variables = true;
                    variables = Some(map.next_value::<Value>()?);
                }
                "operationName" => {
                    if seen_operation {
                        return Err(de::Error::custom("duplicate field `operationName`"));
                    }
                    seen_operation = true;
                    operation_name = map.next_value::<Option<String>>()?;
                }
                other => {
                    return Err(de::Error::unknown_field(
                        other,
                        &["query", "variables", "operationName"],
                    ));
                }
            }
        }
        let query = query.ok_or_else(|| de::Error::missing_field("query"))?;
        if query.trim().is_empty() {
            return Err(de::Error::custom("query is empty"));
        }
        Ok(GraphqlEnvelope {
            query,
            variables,
            operation_name,
        })
    }
}

fn canonical_graphql_body(body: &[u8]) -> Result<Vec<u8>, String> {
    let envelope: GraphqlEnvelope = serde_json::from_slice(body)
        .map_err(|_| "GitHub egress GraphQL body is not a canonical envelope.".to_string())?;
    if !exeat_core::github::graphql_only_queries(&envelope.query) {
        return Err("GitHub egress GraphQL is read-only.".into());
    }
    serde_json::to_vec(&envelope)
        .map_err(|_| "GitHub egress GraphQL body could not be canonicalized.".to_string())
}

fn reject(code: EgressCode, client: &str, path: Option<&str>, reason: String) -> Rejection {
    let body = serde_json::json!({
        "error": {
            "type": "egress_denied",
            "code": code.as_str(),
            "message": code.message(client, "github"),
        }
    });
    Rejection {
        response: json_body(403, "Forbidden", &body.to_string()),
        status: 403,
        code: code.as_str().to_string(),
        reason,
        path: path.map(str::to_string),
    }
}

fn deny_read(client: &str, path: &str, reason: String) -> Rejection {
    let body = serde_json::json!({
        "error": {
            "type": "egress_denied",
            "code": EgressCode::PathNotAllowed.as_str(),
            "message": EgressCode::PathNotAllowed.message(client, "github"),
        }
    });
    Rejection {
        response: json_body(403, "Forbidden", &body.to_string()),
        status: 403,
        code: EgressCode::PathNotAllowed.as_str().to_string(),
        reason,
        path: Some(path.to_string()),
    }
}

pub(crate) fn json_body(status: u16, reason: &str, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        reason: reason.into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    }
}

fn upstream_error(message: &str) -> HttpResponse {
    let text = if message.is_empty() {
        format!("could not connect to {UPSTREAM_HOST}")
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
    json_body(502, "Bad Gateway", &body.to_string())
}

fn forward(
    client: &mut impl Write,
    ctx: &Shared,
    ready: &Ready,
) -> std::result::Result<(), ForwardErr> {
    let mut upstream = match crate::egress::dial_host(ctx, UPSTREAM_HOST) {
        Ok(stream) => stream,
        Err(_) => {
            return Err(ForwardErr {
                started: false,
                message: format!("could not connect to {UPSTREAM_HOST}"),
            });
        }
    };
    if upstream.write_all(&ready.payload).is_err() || upstream.flush().is_err() {
        return Err(ForwardErr {
            started: false,
            message: format!("could not connect to {UPSTREAM_HOST}"),
        });
    }
    let raw = match httpx::read_http_response(&mut upstream, httpx::MAX_BODY_BYTES) {
        Ok(raw) => raw,
        Err(_) => {
            return Err(ForwardErr {
                started: false,
                message: format!("could not connect to {UPSTREAM_HOST}"),
            });
        }
    };
    let response = match rewrite_response(&raw, ctx, &ready.token) {
        Ok(response) => response,
        Err(_) => {
            return Err(ForwardErr {
                started: false,
                message: format!("could not connect to {UPSTREAM_HOST}"),
            });
        }
    };
    let status = response.status;
    if write_response(client, &response).is_err() {
        // The local client left after we had a response. Still an allow.
    }
    crate::credhealth::observe_status(ctx, &ready.secret_id, status);
    audit(
        ctx,
        &ready.client,
        Some(&ready.path),
        status,
        "allow",
        None,
        "github egress allow",
    );
    Ok(())
}

fn rewrite_response(raw: &[u8], ctx: &Shared, token: &str) -> Result<HttpResponse, ()> {
    let mut needles = ctx.secrets.needles();
    needles.extend(ctx.github.needles());
    if !token.is_empty() {
        needles.push(token.to_string());
    }
    needles.push(PLACEHOLDER.into());
    needles.push(PLACEHOLDER_HEADER.into());
    rewrite_with(raw, &needles)
}

/// The upstream response with its body decoded and every needle redacted
/// from the body, headers and reason. Hop-by-hop and credential headers are
/// dropped. Shared with Google egress.
pub(crate) fn rewrite_with(raw: &[u8], needles: &[String]) -> Result<HttpResponse, ()> {
    let (head_len, status, reason, headers) = httpx::parse_response_head(raw).ok_or(())?;
    let mut body = decode_body(&raw[head_len..], &headers).map_err(|_| ())?;
    let encodings = httpx::content_encodings(&headers);
    if !encodings.is_empty() {
        if body.is_empty() {
            if !encodings.iter().all(|coding| {
                matches!(
                    coding.as_str(),
                    "gzip" | "x-gzip" | "deflate" | "br" | "zstd"
                )
            }) {
                return Err(());
            }
        } else {
            body = httpx::decode_content_encodings(&body, &encodings).map_err(|_| ())?;
        }
    }
    let body = httpx::redact_bytes(&body, needles);
    let mut out = Vec::new();
    for (name, value) in headers {
        if hop_by_hop(&name)
            || name.eq_ignore_ascii_case("content-length")
            || DROP_RESPONSE_HEADERS
                .iter()
                .any(|drop| name.eq_ignore_ascii_case(drop))
        {
            continue;
        }
        let value = exeat_core::redact(&value, needles);
        if needles.iter().any(|n| !n.is_empty() && value.contains(n)) {
            continue;
        }
        out.push((name, value));
    }
    let reason = if reason.is_empty() {
        "OK".into()
    } else {
        exeat_core::redact(&reason, needles)
    };
    Ok(HttpResponse {
        status,
        reason,
        headers: out,
        body,
    })
}

pub(crate) fn decode_body(body: &[u8], headers: &[(String, String)]) -> Result<Vec<u8>, ()> {
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    if chunked {
        httpx::decode_chunked(body).map_err(|_| ())
    } else {
        Ok(body.to_vec())
    }
}

fn audit(
    ctx: &Shared,
    client: &str,
    path: Option<&str>,
    status: u16,
    decision: &str,
    code: Option<&str>,
    reason: &str,
) {
    let mut event = AuditEvent::new(&ctx.session.id, decision, reason, "egress");
    event.kind = Some("egress".into());
    event.client = Some(client.to_string());
    event.provider = Some("github".into());
    event.path = path.map(str::to_string);
    event.status = Some(status);
    event.code = code.map(str::to_string);
    publish_safe(ctx, &event);
    let line = format!(
        "egress decision={decision} client={client} provider=github path={} status={status}",
        path.unwrap_or("-")
    );
    let line = scrub(ctx, &line);
    ctx.egress.lock().expect("egress").logs.push(line.clone());
    eprintln!("{NAME}: {line}");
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
    needles.extend(ctx.github.needles());
    needles.push(PLACEHOLDER.into());
    needles.push(PLACEHOLDER_HEADER.into());
    needles
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_keep_the_query_and_reject_traversal() {
        let route = parse_route("/v1/egress/github/users/acme/orgs?per_page=100").unwrap();
        assert_eq!(route.path, "users/acme/orgs");
        assert_eq!(route.query, "per_page=100");
        let route =
            parse_route("/v1/egress/github/orgs/acme/projectsV2/1/items?per_page=100&after=p2")
                .unwrap();
        assert_eq!(route.path, "orgs/acme/projectsV2/1/items");
        assert_eq!(route.query, "per_page=100&after=p2");
        let route = parse_route("/v1/egress/github/repos/owner/repo/issues?state=open").unwrap();
        assert_eq!(route.path, "repos/owner/repo/issues");
        assert_eq!(route.query, "state=open");
        let encoded = parse_route("/v1/egress/github/%72epos/other/repo/issues").unwrap();
        assert_eq!(encoded.path, "repos/other/repo/issues");
        assert!(parse_route("/v1/egress/github/user").is_ok());
        assert!(parse_route("/v1/egress/github/graphql").is_ok());
        assert!(
            parse_route("/v1/egress/github/search/issues?q=created:2026-01-01..2026-12-31").is_ok()
        );
        for bad in [
            "/v1/egress/github",
            "/v1/egress/github/",
            "/v1/egress/github/https://evil.example/user",
            "/v1/egress/github/repos/../../etc/passwd",
            "/v1/egress/github/repos/%2e%2e/x",
            "/v1/egress/github/repos/%zz/x",
            "/v1/egress/github/graphql%23x",
            "/v1/egress/github/graphql%20x",
            "/v1/egress/github/repositories%23x/12345/issues",
            "/v1/egress/github/repos/acme/app/%2e%2e%3f/other",
            "/v1/egress/openai/v1/models",
        ] {
            assert!(parse_route(bad).is_err(), "{bad}");
        }
        assert!(is_target("/v1/egress/github/user?per_page=1"));
        assert!(!is_target("/v1/egress/openai/v1/models"));
    }

    #[test]
    fn only_get_and_graphql_post_are_allowed() {
        assert!(method_allowed("GET", "user", ""));
        assert!(method_allowed("GET", "repos/o/r/issues", "state=open"));
        assert!(method_allowed("POST", "graphql", ""));
        assert!(!method_allowed("GET", "graphql", ""));
        assert!(!method_allowed("POST", "graphql", "query=x"));
        assert!(!method_allowed("POST", "repos/o/r/issues", ""));
        assert!(!method_allowed("PUT", "repos/o/r/pulls/1/merge", ""));
        assert!(!method_allowed("PATCH", "repos/o/r", ""));
        assert!(!method_allowed("DELETE", "repos/o/r", ""));
        assert!(!method_allowed("HEAD", "user", ""));
    }

    #[test]
    fn placeholder_must_match_exactly_once() {
        assert!(credential_matches(&[(
            "Authorization".into(),
            PLACEHOLDER_HEADER.into()
        )]));
        assert!(!credential_matches(&[]));
        assert!(!credential_matches(&[(
            "Authorization".into(),
            "Bearer wrong".into()
        )]));
        assert!(!credential_matches(&[
            ("Authorization".into(), PLACEHOLDER_HEADER.into()),
            ("Authorization".into(), PLACEHOLDER_HEADER.into()),
        ]));
    }

    #[test]
    fn graphql_envelope_rejects_duplicates_and_unknown_fields() {
        assert!(canonical_graphql_body(br#"{"query":"{ viewer { login } }"}"#).is_ok());
        assert!(canonical_graphql_body(
            br#"{"query":"{ viewer { login } }","query":"mutation { x }"}"#
        )
        .is_err());
        assert!(canonical_graphql_body(
            br#"{"query":"{ viewer { login } }","operationName":"A","operationName":"B"}"#
        )
        .is_err());
        assert!(
            canonical_graphql_body(br#"{"query":"{ viewer { login } }","extra":true}"#).is_err()
        );
        let canonical =
            canonical_graphql_body(br#"{"operationName":null,"query":"{ viewer { login } }"}"#)
                .unwrap();
        let value: Value = serde_json::from_slice(&canonical).unwrap();
        assert_eq!(value["query"], "{ viewer { login } }");
        assert!(value.get("extra").is_none());
    }
}
