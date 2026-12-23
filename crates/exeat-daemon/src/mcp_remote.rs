//! Remote MCP servers (the Streamable HTTP transport) reached through exeat.
//!
//! A person adds a remote MCP server on the host API: a short name, a fixed
//! `https://` address and, if the server needs one, a bearer token. They are
//! kept in `mcp-remotes.json` (mode 0600) in the state directory. The token is
//! write-only: no route returns it.
//!
//! A trusted local client (`planloopd`) then speaks MCP to the server through
//! the daemon Unix socket at `/v1/egress/mcp/<name>`, with `POST`, `GET` and
//! `DELETE` as the transport needs. It sends a fixed placeholder; exeat checks
//! it, strips it, adds the real token and forwards to the stored address. The
//! request cannot choose the host, the path or the query. Only the MCP headers
//! pass in either direction, JSON and Server-Sent Events responses stream back,
//! and every value exeat knows to be secret is redacted from them. The policy
//! `clients` table must list the caller with the `mcp` provider.

use crate::egress::{BodyDecoder, Framing};
use crate::httpx::{self, encode_request, write_response, HttpRequest, HttpResponse};
use crate::secrets::DynamicSecret;
use crate::state::Shared;
use exeat_core::egress::{client_name, EgressCode};
use exeat_core::{AuditEvent, NAME};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const FILE_NAME: &str = "mcp-remotes.json";
/// The provider name a client rule lists to use remote MCP servers.
pub const PROVIDER: &str = "mcp";
pub const PLACEHOLDER: &str = "exeat-egress-mcp-placeholder";
pub const PLACEHOLDER_HEADER: &str = "Bearer exeat-egress-mcp-placeholder";
/// The secret id the tokens are registered under, for redaction only.
pub const SECRET_ID: &str = "mcp-remotes";
/// The most remote servers one Mac keeps.
pub const MAX_SERVERS: usize = 32;
const MAX_URL_LEN: usize = 2048;
const MAX_TOKEN_LEN: usize = 8192;
/// The shortest token kept. Every token is a redaction needle across the daemon, so a token of
/// a few characters would scrub ordinary words from sandbox output, logs and audit lines.
const MIN_TOKEN_LEN: usize = 12;
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Request headers passed upstream. Everything else is dropped.
const PASS_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
];

/// Response headers passed back to the client. Everything else is dropped.
const PASS_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "mcp-session-id",
    "mcp-protocol-version",
    "retry-after",
    "www-authenticate",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default)]
    added: String,
}

/// Where a stored address points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

impl Target {
    /// The Host header: the host, with the port when it is not 443.
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A server name: a lowercase letter, then up to 31 lowercase letters, digits
/// or `_`. It becomes the first part of the agent's tool names (`shop.search`).
pub fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && name.len() <= 32
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// An `https://` address with a DNS host name. No user name or password, no
/// fragment, no IP literal, nothing outside printable ASCII. The daemon still
/// refuses a host that resolves to a private address when it dials.
pub fn parse_url(url: &str) -> Result<Target, String> {
    let url = url.trim();
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err("give the server's https:// address".into());
    }
    if url.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\') {
        return Err("the address has a character it cannot have".into());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| {
            url.get(..8)
                .filter(|p| p.eq_ignore_ascii_case("https://"))
                .map(|_| &url[8..])
        })
        .ok_or("the address must start with https://")?;
    if rest.contains('#') {
        return Err("the address cannot have a # part".into());
    }
    let (authority, path) = match rest.find(['/', '?']) {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    if authority.contains('@') {
        return Err("the address cannot hold a user name or password".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port: u16 = port
                .parse()
                .ok()
                .filter(|p| *p != 0)
                .ok_or("the address has a bad port")?;
            (host, port)
        }
        None => (authority, 443),
    };
    let host = host.to_ascii_lowercase();
    let labels_ok = !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !labels_ok || host.parse::<std::net::Ipv4Addr>().is_ok() || host.starts_with('[') {
        return Err("the address needs a host name, like mcp.example.com".into());
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return Err("the address must be on the internet, not this network".into());
    }
    Ok(Target { host, port, path })
}

fn token_ok(token: &str) -> bool {
    token.len() >= MIN_TOKEN_LEN
        && token.len() <= MAX_TOKEN_LEN
        && token.bytes().all(|b| (0x21..0x7f).contains(&b))
}

/// What a `PUT` does to the token.
pub enum TokenChange {
    /// No `token` field: keep the current one if the address did not change.
    Keep,
    Clear,
    Set(String),
}

/// The remote servers on this Mac.
pub struct McpRemotes {
    path: PathBuf,
    map: Arc<Mutex<BTreeMap<String, Stored>>>,
    /// Tokens replaced or removed since the daemon started. They stay redacted until a
    /// restart, like the audit log's needles, so a rotated token never shows up in output.
    retired: Arc<Mutex<Vec<String>>>,
}

impl McpRemotes {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(FILE_NAME);
        let map: BTreeMap<String, Stored> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        // A hand-edited file goes through the same checks as the host API: a bad name or
        // address drops the server, a bad token (too short, or a line break that would break
        // the Authorization header) drops the token.
        let map = map
            .into_iter()
            .filter(|(name, stored)| valid_name(name) && parse_url(&stored.url).is_ok())
            .map(|(name, mut stored)| {
                stored.token = stored.token.filter(|t| token_ok(t));
                (name, stored)
            })
            .take(MAX_SERVERS)
            .collect();
        Self {
            path,
            map: Arc::new(Mutex::new(map)),
            retired: Arc::default(),
        }
    }

    fn retire(&self, token: Option<String>) {
        if let Some(token) = token {
            let mut retired = self.retired.lock().expect("mcp retired");
            if !retired.contains(&token) {
                retired.push(token);
            }
        }
    }

    /// The servers, without their tokens.
    pub fn list(&self) -> Vec<Value> {
        self.map
            .lock()
            .expect("mcp remotes")
            .iter()
            .map(|(name, stored)| {
                json!({
                    "name": name,
                    "url": stored.url,
                    "host": parse_url(&stored.url).map(|t| t.host).unwrap_or_default(),
                    "has_token": stored.token.is_some(),
                    "added": stored.added,
                })
            })
            .collect()
    }

    fn get(&self, name: &str) -> Option<Stored> {
        self.map.lock().expect("mcp remotes").get(name).cloned()
    }

    /// Add or replace a server. Returns the token that was set, if any, so the
    /// caller can keep it out of the audit log.
    pub fn set(&self, name: &str, url: &str, token: TokenChange) -> Result<Option<String>, String> {
        if !valid_name(name) {
            return Err(
                "the name must be a lowercase letter, then up to 31 lowercase letters, digits or _"
                    .into(),
            );
        }
        parse_url(url)?;
        let url = url.trim().to_string();
        let mut map = self.map.lock().expect("mcp remotes");
        if !map.contains_key(name) && map.len() >= MAX_SERVERS {
            return Err(format!("exeat keeps at most {MAX_SERVERS} remote servers"));
        }
        let previous = map.get(name).cloned();
        let token = match token {
            TokenChange::Set(value) => {
                if !token_ok(&value) {
                    return Err(format!(
                        "the token must be at least {MIN_TOKEN_LEN} characters of printable text with no spaces"
                    ));
                }
                Some(value)
            }
            TokenChange::Clear => None,
            TokenChange::Keep => previous
                .as_ref()
                .filter(|p| p.url == url)
                .and_then(|p| p.token.clone()),
        };
        let added = previous
            .clone()
            .map(|p| p.added)
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());
        let mut next = map.clone();
        next.insert(
            name.to_string(),
            Stored {
                url,
                token: token.clone(),
                added,
            },
        );
        crate::egress::save_json(&self.path, &next).map_err(|e| format!("could not save: {e}"))?;
        *map = next;
        drop(map);
        if let Some(old) = previous
            .and_then(|p| p.token)
            .filter(|t| Some(t) != token.as_ref())
        {
            self.retire(Some(old));
        }
        Ok(token)
    }

    pub fn remove(&self, name: &str) -> Result<bool, String> {
        let mut map = self.map.lock().expect("mcp remotes");
        if !map.contains_key(name) {
            return Ok(false);
        }
        let mut next = map.clone();
        let gone = next.remove(name).and_then(|s| s.token);
        crate::egress::save_json(&self.path, &next).map_err(|e| format!("could not save: {e}"))?;
        *map = next;
        drop(map);
        self.retire(gone);
        Ok(true)
    }

    /// Every stored token, and those replaced or removed since the daemon started.
    pub fn needles(&self) -> Vec<String> {
        all_needles(&self.map, &self.retired)
    }

    /// A secret source that only redacts: the tokens are in the secret
    /// store's needles, so sandbox output and logs never show them.
    pub fn redaction_source(&self) -> Arc<dyn DynamicSecret> {
        Arc::new(Redaction(Arc::clone(&self.map), Arc::clone(&self.retired)))
    }
}

fn all_needles(map: &Mutex<BTreeMap<String, Stored>>, retired: &Mutex<Vec<String>>) -> Vec<String> {
    let mut out: Vec<String> = map
        .lock()
        .map(|m| m.values().filter_map(|s| s.token.clone()).collect())
        .unwrap_or_default();
    if let Ok(r) = retired.lock() {
        out.extend(r.iter().cloned());
    }
    out
}

struct Redaction(
    Arc<Mutex<BTreeMap<String, Stored>>>,
    Arc<Mutex<Vec<String>>>,
);

impl DynamicSecret for Redaction {
    fn available(&self) -> bool {
        false
    }
    fn current(&self) -> Option<String> {
        None
    }
    fn needles(&self) -> Vec<String> {
        all_needles(&self.0, &self.1)
    }
}

fn reply(status: u16, value: Value) -> HttpResponse {
    httpx::json_response(status, &value.to_string())
}

fn trouble(status: u16, err: impl std::fmt::Display) -> HttpResponse {
    reply(status, json!({"error": err.to_string()}))
}

/// `/v1/connections/mcp…` on the host API. A sandbox never reaches these.
///
/// - `GET /v1/connections/mcp`: the servers, without tokens.
/// - `PUT /v1/connections/mcp/{name}`: `{"url": "https://…", "token": "…"}`
///   adds or replaces one. Leave `token` out to keep the current token (only
///   while the address stays the same); send `""` or `null` to clear it.
/// - `DELETE /v1/connections/mcp/{name}`: remove one.
pub fn is_connections_path(path: &str) -> bool {
    path == "/v1/connections/mcp" || path.starts_with("/v1/connections/mcp/")
}

pub fn connections_route(ctx: &Shared, method: &str, path: &str, body: &[u8]) -> HttpResponse {
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, parts.as_slice()) {
        ("GET", ["v1", "connections", "mcp"]) => {
            reply(200, json!({"servers": ctx.mcp_remotes.list()}))
        }
        ("PUT", ["v1", "connections", "mcp", name]) => {
            let input: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return trouble(400, "the body must be JSON"),
            };
            let Some(url) = input["url"].as_str() else {
                return trouble(400, "give the server's https:// address as url");
            };
            let token = match input.get("token") {
                None => TokenChange::Keep,
                Some(Value::Null) => TokenChange::Clear,
                Some(Value::String(s)) if s.is_empty() => TokenChange::Clear,
                Some(Value::String(s)) => TokenChange::Set(s.trim().to_string()),
                Some(_) => return trouble(400, "token must be text"),
            };
            match ctx.mcp_remotes.set(name, url, token) {
                Ok(token) => {
                    if let Some(token) = token {
                        ctx.audit.add_needle(&token);
                    }
                    let host = parse_url(url).map(|t| t.host).unwrap_or_default();
                    ctx.publish_audit(&AuditEvent::new(
                        &ctx.session.id,
                        "allow",
                        format!("remote MCP server {name} saved: {host}"),
                        "mcp",
                    ));
                    reply(200, json!({"servers": ctx.mcp_remotes.list()}))
                }
                Err(err) => trouble(400, err),
            }
        }
        ("DELETE", ["v1", "connections", "mcp", name]) => match ctx.mcp_remotes.remove(name) {
            Ok(true) => {
                ctx.publish_audit(&AuditEvent::new(
                    &ctx.session.id,
                    "allow",
                    format!("remote MCP server {name} removed"),
                    "mcp",
                ));
                reply(200, json!({"servers": ctx.mcp_remotes.list()}))
            }
            Ok(false) => trouble(404, "there is no remote server by that name"),
            Err(err) => trouble(500, err),
        },
        _ => httpx::text_response(404, "Not Found", "not found\n"),
    }
}

/// `/v1/egress/mcp/...`.
pub fn is_target(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or(target);
    path == "/v1/egress/mcp" || path.starts_with("/v1/egress/mcp/")
}

/// The server name of an egress target: exactly `/v1/egress/mcp/<name>`.
pub fn route_name(target: &str) -> Option<&str> {
    let name = target.strip_prefix("/v1/egress/mcp/")?;
    valid_name(name).then_some(name)
}

struct Rejection {
    response: HttpResponse,
    status: u16,
    code: String,
    name: Option<String>,
}

struct Ready {
    client: String,
    name: String,
    target: Target,
    payload: Vec<u8>,
    token: Option<String>,
}

pub fn handle(client: &mut impl Write, request: &HttpRequest, ctx: &Shared) {
    let caller = client_name(request.header("x-exeat-client"));
    match prepare(request, ctx, &caller) {
        Ok(ready) => {
            let outcome = forward(client, ctx, &ready);
            let (status, decision, code) = match outcome {
                Ok(status) => (status, "allow", None),
                Err(started) => {
                    if !started {
                        let _ = write_response(client, &upstream_error(&ready.target.host));
                    }
                    (502, "deny", Some("connect_failed"))
                }
            };
            audit(
                ctx,
                &ready.client,
                Some(&ready.name),
                status,
                decision,
                code,
            );
        }
        Err(rejection) => {
            audit(
                ctx,
                &caller,
                rejection.name.as_deref(),
                rejection.status,
                "deny",
                Some(&rejection.code),
            );
            let _ = write_response(client, &rejection.response);
        }
    }
}

fn prepare(request: &HttpRequest, ctx: &Shared, caller: &str) -> Result<Ready, Box<Rejection>> {
    let Some(name) = route_name(&request.target) else {
        return Err(reject(EgressCode::PathNotAllowed, caller, None));
    };
    let name = name.to_string();
    let method = request.method.to_ascii_uppercase();
    if !matches!(method.as_str(), "POST" | "GET" | "DELETE") {
        return Err(reject(EgressCode::PathNotAllowed, caller, Some(&name)));
    }
    if !credential_matches(&request.headers) {
        return Err(reject(EgressCode::BadCredential, caller, Some(&name)));
    }
    let Some(rule) = exeat_core::policy::client_rule(&ctx.policy, caller) else {
        return Err(reject(EgressCode::ClientNotAllowed, caller, Some(&name)));
    };
    if !rule.providers.iter().any(|p| p == PROVIDER) {
        return Err(reject(EgressCode::ProviderNotAllowed, caller, Some(&name)));
    }
    let Some(stored) = ctx.mcp_remotes.get(&name) else {
        return Err(reject(EgressCode::UnknownProvider, caller, Some(&name)));
    };
    let Ok(target) = parse_url(&stored.url) else {
        return Err(reject(EgressCode::UnknownProvider, caller, Some(&name)));
    };
    let mut headers: Vec<(String, String)> = vec![("host".into(), target.authority())];
    headers.extend(
        request
            .headers
            .iter()
            .filter(|(n, v)| {
                PASS_HEADERS.iter().any(|p| n.eq_ignore_ascii_case(p))
                    && !v.bytes().any(|b| b < 0x20 && b != b'\t')
            })
            .cloned(),
    );
    headers.push(("user-agent".into(), NAME.into()));
    headers.push(("accept-encoding".into(), "identity".into()));
    if let Some(token) = &stored.token {
        ctx.audit.add_needle(token);
        headers.push(("authorization".into(), format!("Bearer {token}")));
    }
    let body: &[u8] = if method == "POST" { &request.body } else { &[] };
    let payload = encode_request(&method, &target.path, &headers, body);
    Ok(Ready {
        client: caller.to_string(),
        name,
        target,
        payload,
        token: stored.token,
    })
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

fn reject(code: EgressCode, client: &str, name: Option<&str>) -> Box<Rejection> {
    let body = json!({
        "error": {
            "type": "egress_denied",
            "code": code.as_str(),
            "message": match code {
                EgressCode::UnknownProvider => "there is no remote MCP server by that name".to_string(),
                EgressCode::PathNotAllowed => "use POST, GET or DELETE on /v1/egress/mcp/<name>".to_string(),
                _ => code.message(client, PROVIDER),
            },
        }
    });
    Box::new(Rejection {
        response: HttpResponse {
            status: 403,
            reason: "Forbidden".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.to_string().into_bytes(),
        },
        status: 403,
        code: code.as_str().to_string(),
        name: name.map(str::to_string),
    })
}

fn upstream_error(host: &str) -> HttpResponse {
    let body = json!({
        "error": {
            "type": "egress_upstream",
            "code": "connect_failed",
            "message": format!("could not connect to {host}"),
        }
    });
    HttpResponse {
        status: 502,
        reason: "Bad Gateway".into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

fn needles(ctx: &Shared, token: Option<&str>) -> Vec<String> {
    let mut needles = ctx.secrets.needles();
    needles.extend(ctx.github.needles());
    needles.extend(ctx.google.needles());
    needles.extend(ctx.mcp_remotes.needles());
    if let Some(token) = token {
        needles.push(token.to_string());
    }
    needles.push(PLACEHOLDER.into());
    needles.retain(|n| !n.is_empty());
    needles
}

/// Forward one request and stream the answer back. `Ok(status)` once a
/// response head was written to the client; `Err(started)` otherwise, where
/// `started` says whether the client already got some of an answer.
fn forward(client: &mut impl Write, ctx: &Shared, ready: &Ready) -> Result<u16, bool> {
    let mut upstream = crate::egress::dial_host_port(ctx, &ready.target.host, ready.target.port)
        .map_err(|_| false)?;
    upstream.write_all(&ready.payload).map_err(|_| false)?;
    upstream.flush().map_err(|_| false)?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    // Interim answers (`100 Continue`, `103 Early Hints`) come before the real one: skip them.
    let (status, reason, headers, rest) = loop {
        let Some(head_end) = httpx::find_header_end(&raw) else {
            if raw.len() > MAX_HEAD_BYTES {
                return Err(false);
            }
            let n = upstream.read(&mut buf).map_err(|_| false)?;
            if n == 0 {
                return Err(false);
            }
            raw.extend_from_slice(&buf[..n]);
            continue;
        };
        let (_, status, reason, headers) =
            httpx::parse_response_head(&raw[..head_end]).ok_or(false)?;
        if status == 101 {
            return Err(false);
        }
        if (100..200).contains(&status) {
            raw.drain(..head_end);
            continue;
        }
        break (status, reason, headers, raw[head_end..].to_vec());
    };
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
    };
    let sse = header("content-type").is_some_and(|v| v.starts_with("text/event-stream"));
    let encodings = httpx::content_encodings(&headers);
    if sse && !encodings.is_empty() {
        return Err(false);
    }
    let no_body = status == 204 || status == 304;
    let framing = if no_body {
        Framing::Length(0)
    } else if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        Framing::Chunked
    } else if let Some(len) = header("content-length").and_then(|v| v.parse::<u64>().ok()) {
        Framing::Length(len)
    } else {
        Framing::Eof
    };

    let needles = needles(ctx, ready.token.as_deref());
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\n",
        exeat_core::redact(if reason.is_empty() { "OK" } else { &reason }, &needles)
    );
    for (name, value) in &headers {
        if !PASS_RESPONSE_HEADERS
            .iter()
            .any(|p| name.eq_ignore_ascii_case(p))
            || value.bytes().any(|b| b < 0x20 && b != b'\t')
            || needles.iter().any(|n| value.contains(n.as_str()))
        {
            continue;
        }
        head.push_str(&format!(
            "{}: {}\r\n",
            name.to_ascii_lowercase(),
            value.trim()
        ));
    }

    let mut decoder = BodyDecoder::new(framing);
    let mut pending = decoder.push(&rest);
    let done = |d: &BodyDecoder| matches!(framing, Framing::Length(0)) || d.finished();

    if !sse {
        // A JSON (or error) body: read it whole, then redact and send with its length. A body
        // cut short (the server closed early, or broke its chunked framing) is a 502, never a
        // truncated 200.
        let mut eof = false;
        while !done(&decoder) {
            if pending.len() > httpx::MAX_BODY_BYTES {
                return Err(false);
            }
            match upstream.read(&mut buf) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Err(_) => return Err(false),
                Ok(n) => pending.extend(decoder.push(&buf[..n])),
            }
        }
        if decoder.failed() || (eof && !matches!(framing, Framing::Eof)) {
            return Err(false);
        }
        if !encodings.is_empty() && !pending.is_empty() {
            pending = httpx::decode_content_encodings(&pending, &encodings).map_err(|_| false)?;
        }
        let body = httpx::redact_bytes(&pending, &needles);
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        if client.write_all(head.as_bytes()).is_err() {
            return Ok(status);
        }
        let _ = client.write_all(&body);
        let _ = client.flush();
        return Ok(status);
    }

    // Server-Sent Events: send each event as it completes, redacted. The answer is
    // close-delimited, so a stream that breaks just ends.
    head.push_str("Connection: close\r\n\r\n");
    if client
        .write_all(head.as_bytes())
        .and_then(|_| client.flush())
        .is_err()
    {
        return Ok(status);
    }
    let mut scanned = 0;
    loop {
        while let Some(end) = event_end(&pending, scanned) {
            let event: Vec<u8> = pending.drain(..end).collect();
            scanned = 0;
            let event = httpx::redact_bytes(&event, &needles);
            if client
                .write_all(&event)
                .and_then(|_| client.flush())
                .is_err()
            {
                return Ok(status);
            }
        }
        scanned = pending.len();
        if pending.len() > httpx::MAX_BODY_BYTES || done(&decoder) {
            break;
        }
        match upstream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => pending.extend(decoder.push(&buf[..n])),
        }
    }
    if !decoder.failed() && !pending.is_empty() && pending.len() <= httpx::MAX_BODY_BYTES {
        let tail = httpx::redact_bytes(&pending, &needles);
        let _ = client.write_all(&tail);
        let _ = client.flush();
    }
    Ok(status)
}

/// The end of the first complete SSE event in `buf` (after its blank line). `from` is how much
/// of `buf` was already searched without finding one, so a long event is not rescanned.
fn event_end(buf: &[u8], from: usize) -> Option<usize> {
    let start = from.saturating_sub(3).min(buf.len());
    let tail = &buf[start..];
    let lf = tail
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|i| start + i + 2);
    let crlf = tail
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| start + i + 4);
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn audit(
    ctx: &Shared,
    client: &str,
    name: Option<&str>,
    status: u16,
    decision: &str,
    code: Option<&str>,
) {
    let reason = if decision == "allow" {
        "mcp egress allow"
    } else {
        "mcp egress deny"
    };
    let mut event = AuditEvent::new(&ctx.session.id, decision, reason, "egress");
    event.kind = Some("egress".into());
    event.client = Some(client.to_string());
    event.provider = Some(PROVIDER.into());
    event.path = name.map(str::to_string);
    event.status = Some(status);
    event.code = code.map(str::to_string);
    let needles = needles(ctx, None);
    let line = serde_json::to_string(&event).unwrap_or_default();
    if needles.iter().any(|n| line.contains(n.as_str())) {
        let mut suppressed = AuditEvent::new(
            &ctx.session.id,
            "deny",
            "egress audit suppressed because it contained a secret",
            "egress",
        );
        suppressed.kind = Some("egress".into());
        ctx.publish_audit(&suppressed);
    } else {
        ctx.publish_audit(&event);
    }
    let line = exeat_core::redact(
        &format!(
            "egress decision={decision} client={client} provider=mcp server={} status={status}",
            name.unwrap_or("-")
        ),
        &needles,
    );
    ctx.egress.lock().expect("egress").logs.push(line.clone());
    eprintln!("{NAME}: {line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_short_lowercase_words() {
        for good in ["shop", "linear", "notion_2", "a"] {
            assert!(valid_name(good), "{good}");
        }
        for bad in [
            "",
            "Shop",
            "2shop",
            "shop.tool",
            "shop-mcp",
            "../x",
            &"a".repeat(33),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn addresses_must_be_https_with_a_host_name() {
        let t = parse_url("https://mcp.example.com/api/mcp?x=1").unwrap();
        assert_eq!(t.host, "mcp.example.com");
        assert_eq!(t.port, 443);
        assert_eq!(t.path, "/api/mcp?x=1");
        assert_eq!(t.authority(), "mcp.example.com");
        let t = parse_url("HTTPS://Shop.Example.com:8443").unwrap();
        assert_eq!(t.host, "shop.example.com");
        assert_eq!(t.path, "/");
        assert_eq!(t.authority(), "shop.example.com:8443");
        for bad in [
            "http://mcp.example.com/mcp",
            "https://user:pw@mcp.example.com/",
            "https://127.0.0.1/mcp",
            "https://[::1]/mcp",
            "https://localhost/mcp",
            "https://printer.local/mcp",
            "https://mcp.example.com/a b",
            "https://mcp.example.com/#frag",
            "https://mcp.example.com:0/",
            "https://mcp.example.com:99999/",
            "https:///mcp",
            "https://intranet/mcp",
            "ftp://mcp.example.com/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn egress_targets_name_one_server_and_nothing_else() {
        assert_eq!(route_name("/v1/egress/mcp/shop"), Some("shop"));
        for bad in [
            "/v1/egress/mcp/",
            "/v1/egress/mcp/shop/extra",
            "/v1/egress/mcp/shop?x=1",
            "/v1/egress/mcp/../github",
            "/v1/egress/mcp/Shop",
        ] {
            assert_eq!(route_name(bad), None, "{bad}");
        }
        assert!(is_target("/v1/egress/mcp/shop?x"));
        assert!(!is_target("/v1/egress/mcpx/shop"));
    }

    #[test]
    fn the_placeholder_must_appear_exactly_once() {
        let ok = ("Authorization".to_string(), PLACEHOLDER_HEADER.to_string());
        assert!(credential_matches(std::slice::from_ref(&ok)));
        assert!(!credential_matches(&[]));
        assert!(!credential_matches(&[ok.clone(), ok]));
        assert!(!credential_matches(&[(
            "authorization".into(),
            "Bearer real-token".into()
        )]));
    }

    #[test]
    fn tokens_are_kept_only_while_the_address_stays() {
        let dir = tempdir();
        let remotes = McpRemotes::load(&dir);
        let first = "tok_first_1234567";
        let second = "tok_second_7654321";
        remotes
            .set(
                "shop",
                "https://mcp.example.com/mcp",
                TokenChange::Set(first.into()),
            )
            .unwrap();
        assert_eq!(remotes.list()[0]["has_token"], true);
        assert_eq!(remotes.list()[0]["host"], "mcp.example.com");
        assert!(!remotes.list()[0].to_string().contains(first));
        remotes
            .set("shop", "https://mcp.example.com/mcp", TokenChange::Keep)
            .unwrap();
        assert_eq!(remotes.needles(), vec![first.to_string()]);
        // A new address drops the token, but it stays redacted until a restart.
        remotes
            .set("shop", "https://other.example.com/mcp", TokenChange::Keep)
            .unwrap();
        assert_eq!(remotes.list()[0]["has_token"], false);
        assert_eq!(remotes.needles(), vec![first.to_string()]);
        for bad in ["has space in it here", "short", "line\nbreak_123456"] {
            assert!(
                remotes
                    .set(
                        "shop",
                        "https://mcp.example.com/mcp",
                        TokenChange::Set(bad.into())
                    )
                    .is_err(),
                "{bad}"
            );
        }
        // Saved with mode 0600 and read back.
        remotes
            .set(
                "shop",
                "https://mcp.example.com/mcp",
                TokenChange::Set(second.into()),
            )
            .unwrap();
        let again = McpRemotes::load(&dir);
        assert_eq!(again.needles(), vec![second.to_string()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(again.remove("shop").unwrap());
        assert!(!again.remove("shop").unwrap());
        assert_eq!(
            again.needles(),
            vec![second.to_string()],
            "removed, still redacted"
        );
        assert!(McpRemotes::load(&dir).list().is_empty());
    }

    #[test]
    fn a_hand_edited_file_cannot_bring_in_a_bad_token() {
        let dir = tempdir();
        std::fs::write(
            dir.join(FILE_NAME),
            r#"{"shop":{"url":"https://mcp.example.com/","token":"ok"},
                "docs":{"url":"https://docs.example.com/","token":"abcdefghijkl\r\nX-Evil: 1"},
                "good":{"url":"https://good.example.com/","token":"abcdefghijklmnop"},
                "bad":{"url":"http://insecure.example.com/"}}"#,
        )
        .unwrap();
        let remotes = McpRemotes::load(&dir);
        let names: Vec<String> = remotes
            .list()
            .iter()
            .map(|s| s["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, ["docs", "good", "shop"]);
        assert_eq!(remotes.needles(), vec!["abcdefghijklmnop".to_string()]);
    }

    #[test]
    fn sse_events_split_on_blank_lines() {
        assert_eq!(event_end(b"data: a\n\ndata: b", 0), Some(9));
        assert_eq!(event_end(b"data: a\r\n\r\nx", 0), Some(11));
        assert_eq!(event_end(b"data: a\n", 0), None);
        // A boundary split across two reads is still found from the last offset.
        assert_eq!(event_end(b"data: a\n\n", 8), Some(9));
        assert_eq!(event_end(b"data: a\r\n\r\n", 9), Some(11));
    }

    fn tempdir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "exeat-mcp-remote-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
