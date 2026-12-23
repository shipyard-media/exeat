//! Signing in to a remote MCP server on its own page.
//!
//! This follows the MCP authorization specification (2026-07-28): the server names its
//! authorization server (RFC 9728), whose metadata says where to sign in (RFC 8414). exeat
//! registers Kip there for this one sign-in (RFC 7591), makes `state` and a PKCE verifier, and
//! hands out only the page to open. The app on the person's device listens on its own loopback
//! address while that page is open, and passes on the address the browser was sent back to.
//! exeat checks `state` and the issuer (RFC 9207) and trades the code itself, so the app and
//! planloopd never see a token, and a code taken by someone else is useless.
//!
//! A sign-in can be started for a service on the built-in list, or for a server the Mac already
//! keeps. Nobody can point one at another address. Every host is dialed like a remote server is:
//! `https` and public addresses only.
//!
//! The access token is renewed shortly before it runs out, and once when the server answers 401,
//! one renewal at a time per server. When the service refuses to renew it, the server is marked
//! as signed out until the person signs in again.

use crate::github::{form, urlencode};
use crate::google::{base64url, challenge, percent_decode, random_text, same};
use crate::httpx::{self, encode_request};
use crate::mcp_remote::{parse_url, token_ok, Stored};
use crate::state::Shared;
use exeat_core::NAME;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// What a service's page calls the app that asks.
const CLIENT_NAME: &str = "Kip";
/// A sign-in page is good for this long.
const SIGN_IN_SECS: i64 = 15 * 60;
/// Renew this long before the token runs out.
const RENEW_MARGIN_SECS: i64 = 60;
/// All the calls one sign-in step makes share this much time. planloopd waits 30 seconds.
const STEP_TIME: Duration = Duration::from_secs(25);
const REVOKE_TIME: Duration = Duration::from_secs(4);
const MAX_ANSWER: usize = 512 * 1024;

/// A service a person can pick by name.
pub struct Service {
    /// The server's name, and the first part of its tool names.
    pub id: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    pub url: &'static str,
}

/// Services whose own documentation says that any app can sign a person in, or that apps
/// register themselves (checked December 23, 2026; the sources are in kip#178). A service that
/// has to know the app first does not belong here: the person would only reach an error page.
pub const SERVICES: &[Service] = &[
    Service {
        id: "airtable",
        title: "Airtable",
        about: "Bases, tables and records",
        url: "https://mcp.airtable.com/mcp",
    },
    Service {
        id: "clickup",
        title: "ClickUp",
        about: "Tasks, lists and docs",
        url: "https://mcp.clickup.com/mcp",
    },
    Service {
        id: "cloudflare",
        title: "Cloudflare",
        about: "Websites, domains and Workers",
        url: "https://mcp.cloudflare.com/mcp",
    },
    Service {
        id: "fireflies",
        title: "Fireflies",
        about: "Meeting transcripts and summaries",
        url: "https://api.fireflies.ai/mcp",
    },
    Service {
        id: "granola",
        title: "Granola",
        about: "Meeting notes",
        url: "https://mcp.granola.ai/mcp",
    },
    Service {
        id: "hugging_face",
        title: "Hugging Face",
        about: "Models, datasets and Spaces",
        url: "https://huggingface.co/mcp?login",
    },
    Service {
        id: "intercom",
        title: "Intercom",
        about: "Customer conversations",
        url: "https://mcp.intercom.com/mcp",
    },
    Service {
        id: "klaviyo",
        title: "Klaviyo",
        about: "Email and text campaigns",
        url: "https://mcp.klaviyo.com/mcp",
    },
    Service {
        id: "linear",
        title: "Linear",
        about: "Issues and projects",
        url: "https://mcp.linear.app/mcp",
    },
    Service {
        id: "notion",
        title: "Notion",
        about: "Pages and databases",
        url: "https://mcp.notion.com/mcp",
    },
    Service {
        id: "sentry",
        title: "Sentry",
        about: "Errors and app performance",
        url: "https://mcp.sentry.dev/mcp",
    },
    Service {
        id: "stripe",
        title: "Stripe",
        about: "Payments, customers and invoices",
        url: "https://mcp.stripe.com",
    },
    Service {
        id: "supabase",
        title: "Supabase",
        about: "Projects and databases",
        url: "https://mcp.supabase.com/mcp",
    },
    Service {
        id: "todoist",
        title: "Todoist",
        about: "Tasks and projects",
        url: "https://ai.todoist.net/mcp",
    },
    Service {
        id: "webflow",
        title: "Webflow",
        about: "Websites and their content",
        url: "https://mcp.webflow.com/mcp",
    },
    Service {
        id: "wix",
        title: "Wix",
        about: "Websites and stores",
        url: "https://mcp.wix.com/mcp",
    },
];

pub fn service(id: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|s| s.id == id)
}

/// The list as the app shows it.
pub fn services() -> Vec<Value> {
    SERVICES
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "title": s.title,
                "about": s.about,
                "host": parse_url(s.url).map(|t| t.host).unwrap_or_default(),
            })
        })
        .collect()
}

/// How exeat proves to the authorization server that it is the app that registered.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ClientAuth {
    None,
    ClientSecretPost,
    ClientSecretBasic,
}

impl ClientAuth {
    fn as_str(self) -> &'static str {
        match self {
            ClientAuth::None => "none",
            ClientAuth::ClientSecretPost => "client_secret_post",
            ClientAuth::ClientSecretBasic => "client_secret_basic",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            ClientAuth::None,
            ClientAuth::ClientSecretPost,
            ClientAuth::ClientSecretBasic,
        ]
        .into_iter()
        .find(|a| a.as_str() == text)
    }
}

/// The app as one authorization server knows it. Only ever used with that server.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Client {
    issuer: String,
    token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revocation_endpoint: Option<String>,
    client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    auth: ClientAuth,
    /// The server the tokens are for (RFC 8707).
    resource: String,
}

/// A finished sign-in.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Grant {
    pub(crate) access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_expires: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) refresh_token: Option<String>,
    client: Client,
}

impl Grant {
    /// Whether a grant read from disk can be used: tokens that fit in a header, and addresses
    /// the daemon would dial.
    pub(crate) fn usable(&self) -> bool {
        token_ok(&self.access_token)
            && self.refresh_token.as_deref().is_none_or(token_ok)
            && parse_url(&self.client.token_endpoint).is_ok()
    }

    /// Everything in it that must never be shown.
    pub(crate) fn secrets(&self) -> Vec<String> {
        let mut out = vec![self.access_token.clone()];
        out.extend(self.refresh_token.clone());
        out.extend(self.client.client_secret.clone());
        // A short value would scrub ordinary words from every log.
        out.retain(|s| token_ok(s));
        out
    }

    fn expires(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.access_expires
            .as_deref()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&chrono::Utc))
    }

    fn lasts(&self, secs: i64) -> bool {
        self.expires()
            .is_none_or(|at| at - chrono::Utc::now() > chrono::Duration::seconds(secs))
    }
}

/// A sign-in waiting for the person.
pub(crate) struct Pending {
    url: String,
    redirect_uri: String,
    state: String,
    verifier: Zeroizing<String>,
    /// The server says it always names itself in the answer.
    iss_expected: bool,
    client: Client,
    expires: chrono::DateTime<chrono::Utc>,
}

impl Pending {
    pub(crate) fn secrets(&self) -> Vec<String> {
        let mut out = vec![self.verifier.to_string()];
        out.extend(self.client.client_secret.clone().filter(|s| token_ok(s)));
        out
    }
}

/// What starting a sign-in came to.
pub enum Started {
    /// The page to open.
    Page(String),
    /// The server works without signing in.
    NotNeeded,
}

/// Why a stored sign-in gives no token.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NoToken {
    SignIn,
    Unreachable,
}

/// One HTTP exchange's answer.
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Option<Value> {
        serde_json::from_slice::<Value>(&self.body)
            .ok()
            .filter(Value::is_object)
    }

    /// The OAuth `error` code, when it is one: letters, digits and `_` only, so nothing else a
    /// server writes gets into a log.
    fn error_code(&self) -> Option<String> {
        self.json()?["error"]
            .as_str()
            .filter(|e| {
                !e.is_empty()
                    && e.len() <= 40
                    && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
            .map(str::to_string)
    }
}

/// One request to `url`. With `head_only`, the body is left unread: a server may answer with a
/// stream that never ends. Redirects are not followed.
fn exchange(
    ctx: &Shared,
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: &[u8],
    deadline: Instant,
    head_only: bool,
) -> Result<Answer, String> {
    let target = parse_url(url)?;
    if Instant::now() >= deadline {
        return Err("out of time".into());
    }
    let mut io = crate::egress::dial_host_port(ctx, &target.host, target.port)
        .map_err(|_| "could not connect".to_string())?;
    io.arm_drain_deadline(deadline);
    let mut all: Vec<(String, String)> = vec![
        ("host".into(), target.authority()),
        ("user-agent".into(), NAME.into()),
        ("accept-encoding".into(), "identity".into()),
    ];
    all.extend(headers.iter().map(|(n, v)| (n.to_string(), v.clone())));
    let payload = Zeroizing::new(encode_request(method, &target.path, &all, body));
    io.write_all(&payload)
        .and_then(|_| io.flush())
        .map_err(|_| "could not send".to_string())?;
    let raw = if head_only {
        read_head(&mut io)?
    } else {
        httpx::read_http_message(&mut io, MAX_ANSWER, method).map_err(|_| "no whole answer")?
    };
    let (head_len, status, _, headers) =
        httpx::parse_response_head(&raw).ok_or("not an HTTP answer")?;
    let mut body = Vec::new();
    if !head_only {
        body = raw[head_len..].to_vec();
        let chunked = headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        if chunked {
            body = crate::github::dechunk(&body).map_err(|_| "broken answer")?;
        }
        let encodings = httpx::content_encodings(&headers);
        if !encodings.is_empty() && !body.is_empty() {
            body =
                httpx::decode_content_encodings(&body, &encodings).map_err(|_| "broken answer")?;
        }
    }
    Ok(Answer {
        status,
        headers,
        body,
    })
}

/// The first final answer's status line and headers.
fn read_head(io: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = httpx::find_header_end(&raw) {
            let (_, status, _, _) =
                httpx::parse_response_head(&raw[..end]).ok_or("not an HTTP answer")?;
            if (100..200).contains(&status) && status != 101 {
                raw.drain(..end);
                continue;
            }
            raw.truncate(end);
            return Ok(raw);
        }
        if raw.len() > 64 * 1024 {
            return Err("the answer's headers are too long".into());
        }
        match io.read(&mut buf) {
            Ok(0) | Err(_) => return Err("no answer".into()),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
}

/// The `Bearer` challenge's parameters in a `WWW-Authenticate` header, names in lower case.
fn bearer_params(header: &str) -> Vec<(String, String)> {
    let lower = header.to_ascii_lowercase();
    let Some(at) = lower.match_indices("bearer").map(|(i, _)| i).find(|i| {
        let before = header[..*i].trim_end();
        (before.is_empty() || before.ends_with(','))
            && header[*i + 6..]
                .chars()
                .next()
                .is_none_or(char::is_whitespace)
    }) else {
        return vec![];
    };
    let mut rest = &header[at + 6..];
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        let Some(eq) = rest.find('=') else { break };
        let name = rest[..eq].trim_end();
        // A space in the name is the start of another scheme's challenge.
        if name.is_empty() || name.contains([' ', ',', '"']) {
            break;
        }
        let after = rest[eq + 1..].trim_start();
        let (value, tail) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = quoted.char_indices();
            let mut end = quoted.len();
            while let Some((i, c)) = chars.next() {
                match c {
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    '\\' => value.extend(chars.next().map(|(_, c)| c)),
                    c => value.push(c),
                }
            }
            (value, &quoted[end..])
        } else {
            let end = after.find([',', ' ']).unwrap_or(after.len());
            (after[..end].to_string(), &after[end..])
        };
        out.push((name.to_ascii_lowercase(), value));
        rest = tail;
    }
    out
}

/// `scheme://host[:port]` of an address that `parse_url` takes.
fn origin(url: &str) -> Result<String, String> {
    Ok(format!("https://{}", parse_url(url)?.authority()))
}

fn path_only(path: &str) -> &str {
    path.split('?').next().unwrap_or("").trim_end_matches('/')
}

/// Where a server's protected resource metadata can be, in the order the specification gives.
fn resource_metadata_urls(server: &str) -> Result<Vec<String>, String> {
    let origin = origin(server)?;
    let target = parse_url(server)?;
    let path = path_only(&target.path);
    let root = format!("{origin}/.well-known/oauth-protected-resource");
    Ok(if path.is_empty() {
        vec![root]
    } else {
        vec![format!("{root}{path}"), root]
    })
}

/// Where an authorization server's metadata can be, in the order the specification gives.
fn issuer_metadata_urls(issuer: &str) -> Result<Vec<String>, String> {
    let origin = origin(issuer)?;
    let target = parse_url(issuer)?;
    if target.path.contains('?') {
        return Err("an issuer has no query".into());
    }
    let path = path_only(&target.path);
    let mut out = vec![
        format!("{origin}/.well-known/oauth-authorization-server{path}"),
        format!("{origin}/.well-known/openid-configuration{path}"),
    ];
    if !path.is_empty() {
        out.push(format!("{origin}{path}/.well-known/openid-configuration"));
    }
    Ok(out)
}

/// Whether metadata for `resource` speaks for `server`: the same origin, and the same path or
/// one above it. Otherwise one server could ask for a token meant for another.
fn covers(resource: &str, server: &str) -> bool {
    let (Ok(r), Ok(s)) = (parse_url(resource), parse_url(server)) else {
        return false;
    };
    let (rp, sp) = (path_only(&r.path), path_only(&s.path));
    r.host == s.host
        && r.port == s.port
        && (sp == rp
            || sp
                .strip_prefix(rp)
                .is_some_and(|rest| rest.starts_with('/')))
}

fn get_json(ctx: &Shared, url: &str, deadline: Instant) -> Option<Value> {
    let answer = exchange(
        ctx,
        "GET",
        url,
        &[
            ("accept", "application/json".into()),
            ("mcp-protocol-version", "2025-06-18".into()),
        ],
        &[],
        deadline,
        false,
    )
    .ok()?;
    (answer.status == 200).then(|| answer.json()).flatten()
}

fn has(list: &Value, item: &str) -> bool {
    list.as_array()
        .is_some_and(|l| l.iter().any(|v| v.as_str() == Some(item)))
}

fn words(list: &Value) -> Option<String> {
    let words: Vec<&str> = list.as_array()?.iter().filter_map(Value::as_str).collect();
    (!words.is_empty()).then(|| words.join(" "))
}

/// A return address exeat takes: the loopback address of the device that shows the page. Only
/// the port is the app's to choose.
fn redirect_ok(uri: &str) -> bool {
    uri.strip_prefix("http://localhost:")
        .and_then(|rest| rest.strip_suffix("/callback"))
        .filter(|port| port.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|port| port.parse::<u16>().ok())
        .is_some_and(|port| port >= 1024)
}

/// The authorization server a server names, checked.
struct Found {
    metadata: Value,
    issuer: String,
    resource: String,
    scope: Option<String>,
}

enum Look {
    Found(Box<Found>),
    NotNeeded,
}

const UNREACHABLE: &str = "Kip couldn't reach this service. Try again in a moment.";
const NO_PAGE: &str =
    "This service doesn't offer a sign-in page that Kip can use. It may give you an access token instead.";

/// Ask the server whether it wants a sign-in, and where.
fn look(ctx: &Shared, server: &str, deadline: Instant) -> Result<Look, String> {
    let hello = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": NAME, "version": env!("CARGO_PKG_VERSION")},
        },
    });
    let probe = exchange(
        ctx,
        "POST",
        server,
        &[
            ("content-type", "application/json".into()),
            ("accept", "application/json, text/event-stream".into()),
        ],
        hello.to_string().as_bytes(),
        deadline,
        true,
    )
    .map_err(|_| UNREACHABLE.to_string())?;
    let params: Vec<(String, String)> = probe
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("www-authenticate"))
        .flat_map(|(_, v)| bearer_params(v))
        .collect();
    let param = |name: &str| {
        params
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    };

    let candidates = match param("resource_metadata") {
        Some(url) => vec![url],
        None => resource_metadata_urls(server)?,
    };
    let metadata = candidates.iter().find_map(|url| {
        get_json(ctx, url, deadline).filter(|m| !m["authorization_servers"].is_null())
    });
    let (issuers, resource, scope) = match &metadata {
        Some(m) => {
            let resource = match m["resource"].as_str() {
                Some(r) if covers(r, server) => r.to_string(),
                Some(_) => {
                    return Err("This service's sign-in is set up for another address.".into())
                }
                None => server.to_string(),
            };
            let issuers: Vec<String> = m["authorization_servers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|i| parse_url(i).is_ok())
                .take(3)
                .map(str::to_string)
                .collect();
            (issuers, resource, words(&m["scopes_supported"]))
        }
        None if (200..300).contains(&probe.status) => return Ok(Look::NotNeeded),
        // Servers from before 2025-06-18 are their own authorization server.
        None => (vec![origin(server)?], server.to_string(), None),
    };
    for issuer in &issuers {
        for url in issuer_metadata_urls(issuer)? {
            let Some(found) = get_json(ctx, &url, deadline) else {
                continue;
            };
            // Metadata that names another issuer must not be used. A slash at the very end is
            // the one difference let through: services write it both ways.
            let Some(said) = found["issuer"]
                .as_str()
                .filter(|i| i.trim_end_matches('/') == issuer.trim_end_matches('/'))
            else {
                continue;
            };
            return Ok(Look::Found(Box::new(Found {
                issuer: said.to_string(),
                resource,
                scope: param("scope").or(scope),
                metadata: found,
            })));
        }
    }
    Err(NO_PAGE.into())
}

fn endpoint(metadata: &Value, name: &str) -> Option<String> {
    metadata[name]
        .as_str()
        .filter(|u| parse_url(u).is_ok())
        .map(str::to_string)
}

/// Register Kip with the authorization server, for this return address.
fn register(
    ctx: &Shared,
    found: &Found,
    redirect_uri: &str,
    deadline: Instant,
) -> Result<Client, String> {
    let m = &found.metadata;
    let Some(register_at) = endpoint(m, "registration_endpoint") else {
        return Err(
            "This service only lets apps it already knows sign in, and Kip isn't one of them yet."
                .into(),
        );
    };
    let token_endpoint = endpoint(m, "token_endpoint").ok_or(NO_PAGE)?;
    let offered = &m["token_endpoint_auth_methods_supported"];
    let auth = [
        ClientAuth::None,
        ClientAuth::ClientSecretPost,
        ClientAuth::ClientSecretBasic,
    ]
    .into_iter()
    .find(|a| offered.is_null() || has(offered, a.as_str()))
    .ok_or(NO_PAGE)?;
    let body = json!({
        "client_name": CLIENT_NAME,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth.as_str(),
        "application_type": "native",
    });
    let answer = exchange(
        ctx,
        "POST",
        &register_at,
        &[
            ("content-type", "application/json".into()),
            ("accept", "application/json".into()),
        ],
        body.to_string().as_bytes(),
        deadline,
        false,
    )
    .map_err(|_| UNREACHABLE.to_string())?;
    let refused = || {
        eprintln!(
            "{NAME}: connector registration answered {} {}",
            answer.status,
            answer.error_code().unwrap_or_default()
        );
        "This service didn't accept Kip. Try again later.".to_string()
    };
    if !(200..300).contains(&answer.status) {
        return Err(refused());
    }
    let reply = answer.json().ok_or_else(refused)?;
    let client_id = reply["client_id"]
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 2048 && !id.chars().any(char::is_control))
        .ok_or_else(refused)?
        .to_string();
    let client_secret = reply["client_secret"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control))
        .map(str::to_string);
    // The server may settle on another way than the one asked for.
    let auth = match reply["token_endpoint_auth_method"].as_str() {
        Some(text) => ClientAuth::parse(text).ok_or_else(refused)?,
        None => auth,
    };
    if auth != ClientAuth::None && client_secret.is_none() {
        return Err(refused());
    }
    Ok(Client {
        issuer: found.issuer.clone(),
        token_endpoint,
        revocation_endpoint: endpoint(m, "revocation_endpoint"),
        client_id,
        client_secret: client_secret.filter(|_| auth != ClientAuth::None),
        auth,
        resource: found.resource.clone(),
    })
}

/// Start signing in to `name`: a server the Mac keeps, or a service on the list. The person
/// opens the page; nothing is kept as signed in until [`finish`].
pub fn start(ctx: &Shared, name: &str, redirect_uri: &str) -> Result<Started, String> {
    if !redirect_ok(redirect_uri) {
        return Err("the return address must be http://localhost:<port>/callback".into());
    }
    let stored = ctx.mcp_remotes.get(name);
    let url = match (&stored, service(name)) {
        (Some(stored), _) => stored.url.clone(),
        (None, Some(service)) => service.url.to_string(),
        (None, None) => return Err("there is no service by that name".into()),
    };
    if stored.is_none() {
        ctx.mcp_remotes.room_for_one_more()?;
    }
    let deadline = Instant::now() + STEP_TIME;
    let found = match look(ctx, &url, deadline)? {
        Look::Found(found) => found,
        Look::NotNeeded => {
            ctx.mcp_remotes.signed_in(name, &url, None)?;
            return Ok(Started::NotNeeded);
        }
    };
    let m = &found.metadata;
    if !has(&m["code_challenge_methods_supported"], "S256") {
        return Err(
            "This service's sign-in doesn't have the protection Kip needs, so Kip won't use it."
                .into(),
        );
    }
    let authorize = endpoint(m, "authorization_endpoint").ok_or(NO_PAGE)?;
    let client = register(ctx, &found, redirect_uri, deadline)?;
    let state = random_text(24).map_err(|e| e.to_string())?;
    let verifier = Zeroizing::new(random_text(48).map_err(|e| e.to_string())?);
    let mut scope = found.scope.clone();
    // Ask for a sign-in that lasts, where the server has a word for it.
    if has(&m["scopes_supported"], "offline_access") {
        scope = Some(match scope {
            Some(s) if s.split(' ').any(|w| w == "offline_access") => s,
            Some(s) => format!("{s} offline_access"),
            None => "offline_access".into(),
        });
    }
    let code_challenge = challenge(&verifier);
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", client.client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("state", state.as_str()),
        ("code_challenge", code_challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("resource", client.resource.as_str()),
    ];
    if let Some(scope) = &scope {
        pairs.push(("scope", scope));
    }
    let query = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let page = format!(
        "{authorize}{}{query}",
        if authorize.contains('?') { "&" } else { "?" }
    );
    for secret in client.client_secret.iter().filter(|s| token_ok(s)) {
        ctx.audit.add_needle(secret);
    }
    ctx.mcp_remotes.wait_for(
        name,
        Pending {
            url,
            redirect_uri: redirect_uri.to_string(),
            state,
            verifier,
            iss_expected: m["authorization_response_iss_parameter_supported"] == true,
            client,
            expires: chrono::Utc::now() + chrono::Duration::seconds(SIGN_IN_SECS),
        },
    );
    Ok(Started::Page(page))
}

/// The answer in the address a browser was sent back to.
#[derive(Default, Debug, PartialEq, Eq)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

fn parse_callback(redirect_uri: &str, url: &str) -> Result<Callback, String> {
    const BAD: &str = "that isn't the address this sign-in returns to";
    if url.len() > 16 * 1024 || url.chars().any(char::is_control) {
        return Err(BAD.into());
    }
    let query = url
        .strip_prefix(redirect_uri)
        .and_then(|rest| rest.strip_prefix('?'))
        .ok_or(BAD)?;
    let mut out = Callback::default();
    for pair in query.split('#').next().unwrap_or("").split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let slot = match key {
            "code" => &mut out.code,
            "state" => &mut out.state,
            "error" => &mut out.error,
            "iss" => &mut out.iss,
            _ => continue,
        };
        if slot.is_some() {
            return Err(BAD.into());
        }
        *slot = Some(percent_decode(value).ok_or(BAD)?);
    }
    Ok(out)
}

/// The browser came back to `callback_url`: check it and trade the code for tokens. The waiting
/// sign-in is used up either way.
pub fn finish(ctx: &Shared, name: &str, callback_url: &str) -> Result<(), String> {
    let pending = ctx
        .mcp_remotes
        .take_pending(name)
        .ok_or("No sign-in is waiting. Start again.")?;
    let callback = parse_callback(&pending.redirect_uri, callback_url.trim())?;
    if !callback
        .state
        .as_deref()
        .is_some_and(|s| same(s, &pending.state))
    {
        return Err("That sign-in didn't match the one that was started. Try again.".into());
    }
    // Before anything in the answer is used, an error included.
    let issuer_ok = match callback.iss.as_deref() {
        Some(iss) => iss == pending.client.issuer,
        None => !pending.iss_expected,
    };
    if !issuer_ok {
        return Err("The answer didn't come from the service you signed in to. Try again.".into());
    }
    if chrono::Utc::now() > pending.expires {
        return Err("The sign-in took too long. Try again.".into());
    }
    match callback.error.as_deref() {
        Some("access_denied") => {
            return Err("The sign-in was cancelled on the service's page.".into())
        }
        Some(_) => return Err("The service didn't accept the sign-in. Try again.".into()),
        None => {}
    }
    let code = Zeroizing::new(
        callback
            .code
            .filter(|c| !c.is_empty())
            .ok_or("The service sent no answer Kip can use. Try again.")?,
    );
    let answer = token_call(
        ctx,
        &pending.client,
        &pending.client.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &pending.redirect_uri),
            ("code_verifier", &pending.verifier),
            ("resource", &pending.client.resource),
        ],
        Instant::now() + STEP_TIME,
    )
    .map_err(|_| UNREACHABLE.to_string())?;
    let grant = granted(&answer, &pending.client, None).ok_or_else(|| {
        eprintln!(
            "{NAME}: connector sign-in answered {} {}",
            answer.status,
            answer.error_code().unwrap_or_default()
        );
        "The service didn't accept the sign-in. Try again.".to_string()
    })?;
    for secret in grant.secrets() {
        ctx.audit.add_needle(&secret);
    }
    let saved = ctx
        .mcp_remotes
        .signed_in(name, &pending.url, Some(grant.clone()));
    match saved {
        Ok(Some(old)) => revoke(ctx, &old),
        Ok(None) => {}
        Err(err) => {
            // Not kept, so not left open at the service either.
            revoke(ctx, &grant);
            return Err(err);
        }
    }
    Ok(())
}

/// A call to the token or revocation endpoint, with the client's proof added.
fn token_call(
    ctx: &Shared,
    client: &Client,
    url: &str,
    pairs: &[(&str, &str)],
    deadline: Instant,
) -> Result<Answer, String> {
    let mut pairs = pairs.to_vec();
    let mut headers = vec![
        ("content-type", "application/x-www-form-urlencoded".into()),
        ("accept", "application/json".into()),
    ];
    let secret = client.client_secret.as_deref().unwrap_or("");
    match client.auth {
        ClientAuth::None => pairs.push(("client_id", &client.client_id)),
        ClientAuth::ClientSecretPost => {
            pairs.push(("client_id", &client.client_id));
            pairs.push(("client_secret", secret));
        }
        ClientAuth::ClientSecretBasic => headers.push((
            "authorization",
            format!(
                "Basic {}",
                base64(
                    format!("{}:{}", urlencode(&client.client_id), urlencode(secret)).as_bytes()
                )
            ),
        )),
    }
    let body = Zeroizing::new(form(&pairs));
    exchange(ctx, "POST", url, &headers, &body, deadline, false)
}

/// Standard base64 with padding, for the `Basic` header.
fn base64(bytes: &[u8]) -> String {
    let mut out = base64url(bytes).replace('-', "+").replace('_', "/");
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// The tokens in a token endpoint's answer. A renewal that brings no new refresh token keeps
/// the old one.
fn granted(answer: &Answer, client: &Client, refresh: Option<&str>) -> Option<Grant> {
    if !(200..300).contains(&answer.status) {
        return None;
    }
    let v = answer.json()?;
    if v["token_type"]
        .as_str()
        .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
    {
        return None;
    }
    let access_token = v["access_token"].as_str().filter(|t| token_ok(t))?;
    let refresh_token = match v["refresh_token"].as_str().filter(|t| !t.is_empty()) {
        Some(t) => Some(t).filter(|t| token_ok(t)).map(str::to_string),
        None => refresh.map(str::to_string),
    };
    let lasts = v["expires_in"]
        .as_i64()
        .or_else(|| v["expires_in"].as_str().and_then(|s| s.parse().ok()))
        .filter(|s| (1..=10 * 365 * 86_400).contains(s));
    Some(Grant {
        access_token: access_token.to_string(),
        access_expires: lasts
            .map(|s| (chrono::Utc::now() + chrono::Duration::seconds(s)).to_rfc3339()),
        refresh_token,
        client: client.clone(),
    })
}

/// The token to send with a call to `name`, renewed first when it is about to run out. `None`
/// for a server that needs none.
pub(crate) fn token(ctx: &Shared, name: &str, stored: &Stored) -> Result<Option<String>, NoToken> {
    if let Some(token) = &stored.token {
        return Ok(Some(token.clone()));
    }
    let Some(grant) = &stored.grant else {
        return Ok(None);
    };
    if stored.needs_sign_in {
        return Err(NoToken::SignIn);
    }
    if grant.lasts(RENEW_MARGIN_SECS) {
        return Ok(Some(grant.access_token.clone()));
    }
    renew(ctx, name, &grant.access_token, false).map(Some)
}

/// Trade the refresh token for a new access token. `rejected` when the server just refused
/// `used`. Whoever waits for another call's renewal gets the token it brought.
pub(crate) fn renew(
    ctx: &Shared,
    name: &str,
    used: &str,
    rejected: bool,
) -> Result<String, NoToken> {
    let turn = ctx.mcp_remotes.renewal(name);
    let _turn = turn.lock().unwrap_or_else(|err| err.into_inner());
    let stored = ctx.mcp_remotes.get(name).ok_or(NoToken::SignIn)?;
    let grant = stored.grant.ok_or(NoToken::SignIn)?;
    if stored.needs_sign_in {
        return Err(NoToken::SignIn);
    }
    if grant.access_token != used {
        return Ok(grant.access_token);
    }
    // Until it really runs out, a token the server hasn't refused still works.
    let still_good = !rejected && grant.lasts(0);
    let Some(refresh) = grant.refresh_token.clone() else {
        if still_good {
            return Ok(grant.access_token);
        }
        ctx.mcp_remotes.signed_out(name, used);
        return Err(NoToken::SignIn);
    };
    let answer = token_call(
        ctx,
        &grant.client,
        &grant.client.token_endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("resource", &grant.client.resource),
        ],
        Instant::now() + Duration::from_secs(20),
    );
    let fresh = answer
        .as_ref()
        .ok()
        .and_then(|a| granted(a, &grant.client, Some(&refresh)));
    if let Some(fresh) = fresh {
        for secret in fresh.secrets() {
            ctx.audit.add_needle(&secret);
        }
        let token = fresh.access_token.clone();
        return if ctx.mcp_remotes.renewed(name, used, fresh) {
            Ok(token)
        } else {
            // Removed, or signed in again, while the service answered.
            Err(NoToken::Unreachable)
        };
    }
    let code = answer.as_ref().ok().and_then(Answer::error_code);
    eprintln!(
        "{NAME}: connector {name} was not renewed: {} {}",
        answer.as_ref().map(|a| a.status).unwrap_or(0),
        code.as_deref().unwrap_or("")
    );
    if matches!(
        code.as_deref(),
        Some("invalid_grant" | "invalid_client" | "unauthorized_client")
    ) {
        ctx.mcp_remotes.signed_out(name, used);
        return Err(NoToken::SignIn);
    }
    if still_good {
        Ok(grant.access_token)
    } else {
        Err(NoToken::Unreachable)
    }
}

/// Ask the service to end a sign-in (RFC 7009), when it says how. Best effort: the tokens are
/// forgotten here whatever it answers.
pub(crate) fn revoke(ctx: &Shared, grant: &Grant) {
    let Some(url) = &grant.client.revocation_endpoint else {
        return;
    };
    let (token, hint) = match &grant.refresh_token {
        Some(refresh) => (refresh, "refresh_token"),
        None => (&grant.access_token, "access_token"),
    };
    let _ = token_call(
        ctx,
        &grant.client,
        url,
        &[("token", token), ("token_type_hint", hint)],
        Instant::now() + REVOKE_TIME,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_has_plain_names_and_addresses_exeat_dials() {
        let mut seen = std::collections::HashSet::new();
        for s in SERVICES {
            assert!(crate::mcp_remote::valid_name(s.id), "{}", s.id);
            assert!(parse_url(s.url).is_ok(), "{}", s.url);
            assert!(seen.insert(s.id), "{} twice", s.id);
            assert!(!s.title.is_empty() && !s.about.is_empty());
        }
        let titles: Vec<String> = SERVICES.iter().map(|s| s.title.to_lowercase()).collect();
        let mut sorted = titles.clone();
        sorted.sort();
        assert_eq!(titles, sorted, "people read it top to bottom");
        assert!(services()[0]["host"].as_str().unwrap().contains('.'));
    }

    #[test]
    fn only_the_devices_own_loopback_address_is_a_return_address() {
        assert!(redirect_ok("http://localhost:49152/callback"));
        for bad in [
            "https://localhost:49152/callback",
            "http://localhost/callback",
            "http://localhost:80/callback",
            "http://localhost:+8080/callback",
            "http://localhost:99999/callback",
            "http://localhost:49152/callback?x=1",
            "http://localhost:49152/other",
            "http://localhost:1@evil.example/callback",
            "http://evil.example:49152/callback",
            "kip://callback",
        ] {
            assert!(!redirect_ok(bad), "{bad}");
        }
    }

    #[test]
    fn challenges_are_read_as_servers_write_them() {
        let get = |h: &str, n: &str| {
            bearer_params(h)
                .into_iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v)
        };
        let h = r#"Bearer realm="OAuth", resource_metadata="https://a.example/.well-known/x", scope="read write""#;
        assert_eq!(
            get(h, "resource_metadata").as_deref(),
            Some("https://a.example/.well-known/x")
        );
        assert_eq!(get(h, "scope").as_deref(), Some("read write"));
        assert_eq!(
            get("bearer error=invalid_token,scope=read", "scope").as_deref(),
            Some("read")
        );
        assert_eq!(
            get(
                r#"Basic realm="a", Bearer scope="x\"y", Digest nonce="n""#,
                "scope"
            )
            .as_deref(),
            Some("x\"y")
        );
        assert_eq!(get(r#"Basic realm="bearer scope=no""#, "scope"), None);
        assert!(bearer_params("Bearer").is_empty());
        assert!(bearer_params("Bearer scope=\"never ends").len() == 1);
    }

    #[test]
    fn metadata_is_looked_for_in_the_order_the_specification_gives() {
        assert_eq!(
            resource_metadata_urls("https://a.example/v1/mcp?login").unwrap(),
            [
                "https://a.example/.well-known/oauth-protected-resource/v1/mcp",
                "https://a.example/.well-known/oauth-protected-resource"
            ]
        );
        assert_eq!(
            resource_metadata_urls("https://a.example").unwrap(),
            ["https://a.example/.well-known/oauth-protected-resource"]
        );
        assert_eq!(
            issuer_metadata_urls("https://auth.example/tenant1").unwrap(),
            [
                "https://auth.example/.well-known/oauth-authorization-server/tenant1",
                "https://auth.example/.well-known/openid-configuration/tenant1",
                "https://auth.example/tenant1/.well-known/openid-configuration"
            ]
        );
        assert_eq!(
            issuer_metadata_urls("https://auth.example/").unwrap().len(),
            2
        );
        assert!(issuer_metadata_urls("http://auth.example").is_err());
    }

    #[test]
    fn a_server_can_only_ask_for_tokens_meant_for_itself() {
        let server = "https://mcp.example.com/v1/mcp";
        for ok in [
            server,
            "https://mcp.example.com",
            "https://mcp.example.com/",
            "https://MCP.example.com/v1",
        ] {
            assert!(covers(ok, server), "{ok}");
        }
        for bad in [
            "https://other.example.com/v1/mcp",
            "https://mcp.example.com:8443/v1/mcp",
            "https://mcp.example.com/v1/mcp/more",
            "https://mcp.example.com/v",
            "http://mcp.example.com/v1/mcp",
            "",
        ] {
            assert!(!covers(bad, server), "{bad}");
        }
    }

    #[test]
    fn a_return_address_is_read_once_and_whole() {
        let back = "http://localhost:50000/callback";
        let got = parse_callback(
            back,
            &format!("{back}?code=a%2Bb&state=s&iss=https%3A%2F%2Fa.example&x=1#frag"),
        )
        .unwrap();
        assert_eq!(got.code.as_deref(), Some("a+b"));
        assert_eq!(got.state.as_deref(), Some("s"));
        assert_eq!(got.iss.as_deref(), Some("https://a.example"));
        for bad in [
            format!("{back}?code=a&code=b&state=s"),
            format!("{back}?state=%zz"),
            "http://localhost:50001/callback?code=a&state=s".into(),
            back.into(),
        ] {
            assert!(parse_callback(back, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_basic_header_is_standard_base64() {
        assert_eq!(base64(b"id:secret"), "aWQ6c2VjcmV0");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }
}
