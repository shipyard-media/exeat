//! Read-only GitHub API egress on the daemon Unix socket.
//!
//! A local client calls `api.github.com` without holding a GitHub token.
//! The upstream host is fixed. The placeholder is checked and stripped,
//! then the daemon injects the GitHub App user token, or `GITHUB_TOKEN`
//! when that connection is not signed in. Every request is classified
//! with [`exeat_core::github::classify`] and must be a read.

use crate::httpx::{self, encode_request, hop_by_hop, write_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use exeat_core::egress::{client_name, EgressCode};
use exeat_core::github::repo_from_path;
use exeat_core::{AuditEvent, NAME};
use std::io::Write;
use zeroize::Zeroizing;

pub const PLACEHOLDER: &str = "exeat-egress-github-placeholder";
pub const PLACEHOLDER_HEADER: &str = "Bearer exeat-egress-github-placeholder";
pub const UPSTREAM_HOST: &str = "api.github.com";

const PASS_HEADERS: &[&str] = &[
    "accept",
    "content-type",
    "x-github-api-version",
    "user-agent",
];

const DROP_RESPONSE_HEADERS: &[&str] = &["authorization", "set-cookie"];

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
}

struct ForwardErr {
    started: bool,
    message: String,
}

fn prepare(
    request: &HttpRequest,
    ctx: &Shared,
    caller: &str,
) -> std::result::Result<Ready, Box<Rejection>> {
    let route = parse_route(&request.target)
        .map_err(|code| Box::new(reject(code, caller, None, code.message(caller, "github"))))?;
    if !method_allowed(&request.method, &route.path) {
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
    let api_path = format!("/{}", route.path);
    let classify_path = if route.query.is_empty() {
        api_path.clone()
    } else {
        format!("{api_path}?{}", route.query)
    };
    if let Err(reason) =
        crate::github_gate::egress_read(&request.method, &classify_path, &request.body, &|repo| {
            ctx.github.repo_allowed(repo)
        })
    {
        return Err(Box::new(deny_read(caller, &route.path, reason)));
    }
    if let Some(repo) = repo_from_path("github-api", &api_path) {
        if ctx.github.repo_allowed(&repo) == Some(false) {
            return Err(Box::new(deny_read(
                caller,
                &route.path,
                crate::github_gate::NOT_CHOSEN.into(),
            )));
        }
    }
    let Some(token) = upstream_token(ctx) else {
        return Err(Box::new(reject(
            EgressCode::NoUpstreamKey,
            caller,
            Some(&route.path),
            EgressCode::NoUpstreamKey.message(caller, "github"),
        )));
    };
    ctx.audit.add_needle(&token);
    let headers = injected_headers(request, &token);
    let path_and_query = if route.query.is_empty() {
        api_path
    } else {
        format!("{api_path}?{}", route.query)
    };
    let payload = encode_request(&request.method, &path_and_query, &headers, &request.body);
    Ok(Ready {
        client: caller.to_string(),
        path: route.path,
        payload,
        token,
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
    if rest.is_empty() || !path_ok(rest) || !query_ok(query) {
        return Err(EgressCode::PathNotAllowed);
    }
    Ok(Route {
        path: rest.to_string(),
        query: query.to_string(),
    })
}

fn path_ok(path: &str) -> bool {
    if path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains("://")
        || path.starts_with("//")
    {
        return false;
    }
    path.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && {
                let lower = seg.to_ascii_lowercase();
                !lower.contains("%2e")
                    && !lower.contains("%2f")
                    && !lower.contains("%5c")
                    && !lower.contains("%00")
            }
            && seg.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'%' | b'+')
            })
    })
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

/// `GET` on any safe rest path. `POST` only on `graphql`. Everything else
/// is refused before the request is classified or dialed.
pub fn method_allowed(method: &str, path: &str) -> bool {
    if method.eq_ignore_ascii_case("GET") {
        return true;
    }
    method.eq_ignore_ascii_case("POST") && path.eq_ignore_ascii_case("graphql")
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
    headers.push(("authorization".into(), format!("Bearer {token}")));
    headers
}

/// GitHub App user token first (refreshed when needed), then a policy
/// secret bound to `api.github.com`, then `GITHUB_TOKEN` from the store.
fn upstream_token(ctx: &Shared) -> Option<Zeroizing<String>> {
    if let Some(token) = ctx.github.token() {
        if !token.is_empty() {
            return Some(Zeroizing::new(token));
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
                if !value.is_empty() {
                    return Some(Zeroizing::new(value));
                }
            }
        }
    }
    ctx.secrets.github_pat().map(Zeroizing::new)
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

fn json_body(status: u16, reason: &str, body: &str) -> HttpResponse {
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
    crate::credhealth::observe_status(ctx, "github", status);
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
    let (head_len, status, reason, headers) = httpx::parse_response_head(raw).ok_or(())?;
    let body = decode_body(&raw[head_len..], &headers).map_err(|_| ())?;
    let mut needles = ctx.secrets.needles();
    needles.extend(ctx.github.needles());
    if !token.is_empty() {
        needles.push(token.to_string());
    }
    needles.push(PLACEHOLDER.into());
    needles.push(PLACEHOLDER_HEADER.into());
    let body = httpx::redact_bytes(&body, &needles);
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
        if needles.iter().any(|n| !n.is_empty() && value.contains(n)) {
            continue;
        }
        out.push((name, value));
    }
    Ok(HttpResponse {
        status,
        reason: if reason.is_empty() {
            "OK".into()
        } else {
            reason
        },
        headers: out,
        body,
    })
}

fn decode_body(body: &[u8], headers: &[(String, String)]) -> Result<Vec<u8>, ()> {
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    if chunked {
        crate::github::dechunk(body).map_err(|_| ())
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
        assert!(parse_route("/v1/egress/github/user").is_ok());
        assert!(parse_route("/v1/egress/github/graphql").is_ok());
        for bad in [
            "/v1/egress/github",
            "/v1/egress/github/",
            "/v1/egress/github/https://evil.example/user",
            "/v1/egress/github/repos/../../etc/passwd",
            "/v1/egress/github/repos/%2e%2e/x",
            "/v1/egress/github/repos/o/r/issues?..",
            "/v1/egress/openai/v1/models",
        ] {
            assert!(parse_route(bad).is_err(), "{bad}");
        }
        assert!(is_target("/v1/egress/github/user?per_page=1"));
        assert!(!is_target("/v1/egress/openai/v1/models"));
    }

    #[test]
    fn only_get_and_graphql_post_are_allowed() {
        assert!(method_allowed("GET", "user"));
        assert!(method_allowed("GET", "repos/o/r/issues"));
        assert!(method_allowed("POST", "graphql"));
        assert!(!method_allowed("POST", "repos/o/r/issues"));
        assert!(!method_allowed("PUT", "repos/o/r/pulls/1/merge"));
        assert!(!method_allowed("PATCH", "repos/o/r"));
        assert!(!method_allowed("DELETE", "repos/o/r"));
        assert!(!method_allowed("HEAD", "user"));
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
}
