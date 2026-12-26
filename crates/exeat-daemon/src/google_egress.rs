//! Gmail and Google Calendar egress on the daemon Unix socket.
//!
//! A local client (planloopd) calls Gmail and Calendar without holding a
//! Google token:
//!
//! - `/v1/egress/google/gmail/<rest>` goes to
//!   `https://gmail.googleapis.com/gmail/v1/users/me/<rest>`.
//! - `/v1/egress/google/calendar/<rest>` goes to
//!   `https://www.googleapis.com/calendar/v3/<rest>`.
//!
//! The upstream hosts are fixed. The placeholder
//! `Authorization: Bearer exeat-egress-google-placeholder` is checked and
//! swapped for the token of the Google connection. The policy `clients`
//! table must list the caller and permit `google`, and the person must have
//! granted that service on Google's consent page.
//!
//! Only the calls in [`classify`] pass: reading mail and events, drafts,
//! sending, labels, trash, and creating, changing or deleting events.
//! Permanent delete, filters, forwarding, delegates, other settings,
//! calendar sharing and watch channels are refused. The socket is the
//! host's; a sandbox never reaches it. planloopd asks the person before
//! every send, trash and calendar change (its built-in approvals, which
//! config can only tighten).

use crate::github_egress::{decode_segment, json_body, query_ok, rewrite_with};
use crate::google::Service;
use crate::httpx::{self, encode_request, write_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use exeat_core::egress::{client_name, EgressCode};
use exeat_core::{AuditEvent, NAME};
use std::io::Write;
use zeroize::Zeroizing;

pub const PLACEHOLDER: &str = "exeat-egress-google-placeholder";
pub const PLACEHOLDER_HEADER: &str = "Bearer exeat-egress-google-placeholder";
pub const GMAIL_HOST: &str = "gmail.googleapis.com";
pub const CALENDAR_HOST: &str = "www.googleapis.com";

const PASS_HEADERS: &[&str] = &["accept", "content-type", "user-agent"];
/// Bodies are JSON: a draft or message is base64url text inside it.
const MAX_REQUEST_BODY: usize = 10 * 1024 * 1024;

/// What a call does, for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    /// A draft in the person's own mailbox: nothing leaves it.
    Draft,
    /// Sends mail, or changes mail or events others may see.
    Change,
}

impl Access {
    fn as_str(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Draft => "draft",
            Access::Change => "change",
        }
    }
}

/// `/v1/egress/google` and `/v1/egress/google/...`.
pub fn is_target(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or(target);
    path == "/v1/egress/google" || path.starts_with("/v1/egress/google/")
}

fn id_ok(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 256
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// A calendar id: as [`id_ok`], plus `#` for subscribed calendars
/// (`en.usa#holiday@group.v.calendar.google.com`). It is sent upstream as `%23`.
fn calendar_id_ok(seg: &str) -> bool {
    !seg.starts_with('#') && id_ok(&seg.replace('#', "_"))
}

/// The one place that decides what passes. `segs` are the decoded path
/// segments after the service name.
pub fn classify(service: Service, method: &str, segs: &[&str]) -> Option<Access> {
    let m = method.to_ascii_uppercase();
    match service {
        Service::Mail => match (m.as_str(), segs) {
            ("GET", ["profile" | "labels" | "messages" | "threads" | "drafts"]) => {
                Some(Access::Read)
            }
            ("GET", ["messages" | "threads" | "drafts", id]) if id_ok(id) => Some(Access::Read),
            ("GET", ["messages", id, "attachments", att]) if id_ok(id) && id_ok(att) => {
                Some(Access::Read)
            }
            ("POST", ["drafts"]) => Some(Access::Draft),
            ("PUT" | "DELETE", ["drafts", id]) if id_ok(id) && *id != "send" => Some(Access::Draft),
            ("POST", ["drafts", "send"]) | ("POST", ["messages", "send"]) => Some(Access::Change),
            ("POST", ["messages" | "threads", id, "trash" | "untrash" | "modify"])
                if id_ok(id) && *id != "send" && *id != "batchDelete" =>
            {
                Some(Access::Change)
            }
            _ => None,
        },
        Service::Calendar => match (m.as_str(), segs) {
            ("GET", ["calendars", cal, "events"]) if calendar_id_ok(cal) => Some(Access::Read),
            ("GET", ["calendars", cal, "events", id])
                if calendar_id_ok(cal) && id_ok(id) && !matches!(*id, "watch" | "import") =>
            {
                Some(Access::Read)
            }
            ("POST", ["calendars", cal, "events"]) if calendar_id_ok(cal) => Some(Access::Change),
            ("PUT" | "PATCH" | "DELETE", ["calendars", cal, "events", id])
                if calendar_id_ok(cal)
                    && id_ok(id)
                    && !matches!(*id, "watch" | "import" | "quickAdd") =>
            {
                Some(Access::Change)
            }
            _ => None,
        },
    }
}

struct Route {
    service: Service,
    segs: Vec<String>,
    query: String,
}

fn parse_route(target: &str) -> Result<Route, EgressCode> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path.contains('#') || query.contains('#') || !query_ok(query) {
        return Err(EgressCode::PathNotAllowed);
    }
    let rest = path
        .strip_prefix("/v1/egress/google/")
        .ok_or(EgressCode::PathNotAllowed)?;
    let mut parts = rest.split('/');
    let service = match parts.next() {
        Some("gmail") => Service::Mail,
        Some("calendar") => Service::Calendar,
        _ => return Err(EgressCode::PathNotAllowed),
    };
    let mut segs = Vec::new();
    for seg in parts {
        let decoded = decode_segment(seg).ok_or(EgressCode::PathNotAllowed)?;
        let ok = if service == Service::Calendar && segs.len() == 1 && segs[0] == "calendars" {
            calendar_id_ok(&decoded)
        } else {
            id_ok(&decoded)
        };
        if decoded.is_empty() || !ok {
            return Err(EgressCode::PathNotAllowed);
        }
        segs.push(decoded);
    }
    if segs.is_empty() || segs.len() > 6 {
        return Err(EgressCode::PathNotAllowed);
    }
    Ok(Route {
        service,
        segs,
        query: query.to_string(),
    })
}

fn upstream(service: Service, segs: &[String], query: &str) -> (&'static str, String) {
    let (host, base) = match service {
        Service::Mail => (GMAIL_HOST, "/gmail/v1/users/me/"),
        Service::Calendar => (CALENDAR_HOST, "/calendar/v3/"),
    };
    let encoded: Vec<String> = segs.iter().map(|s| s.replace('#', "%23")).collect();
    let mut path = format!("{base}{}", encoded.join("/"));
    if !query.is_empty() {
        path.push('?');
        path.push_str(query);
    }
    (host, path)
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

fn token_header_safe(token: &str) -> bool {
    !token.is_empty() && !token.contains('\r') && !token.contains('\n') && !token.contains('\0')
}

fn service_name(service: Service) -> &'static str {
    match service {
        Service::Mail => "gmail",
        Service::Calendar => "calendar",
    }
}

struct Rejection {
    status: u16,
    code: &'static str,
    message: String,
}

impl Rejection {
    fn egress(code: EgressCode, caller: &str) -> Self {
        Self {
            status: 403,
            code: code.as_str(),
            message: code.message(caller, "google"),
        }
    }

    fn response(&self) -> HttpResponse {
        let body = serde_json::json!({
            "error": {"type": "egress_denied", "code": self.code, "message": self.message}
        });
        json_body(self.status, "Forbidden", &body.to_string())
    }
}

pub fn handle(client: &mut impl Write, request: &HttpRequest, ctx: &Shared) {
    let caller = client_name(request.header("x-exeat-client"));
    let route = match check(request, ctx, &caller) {
        Ok(route) => route,
        Err((rejection, path)) => {
            audit(
                ctx,
                &caller,
                path.as_deref(),
                rejection.status,
                "deny",
                Some(rejection.code),
                &rejection.message,
            );
            let _ = write_response(client, &rejection.response());
            return;
        }
    };
    let (route, access) = route;
    let shown = format!("{}/{}", service_name(route.service), route.segs.join("/"));
    let Some(token) = ctx.google.token().filter(|t| token_header_safe(t)) else {
        let rejection = Rejection {
            status: 403,
            code: EgressCode::NoUpstreamKey.as_str(),
            message: "Google isn't connected on this Mac, or needs signing in again".into(),
        };
        audit(
            ctx,
            &caller,
            Some(&shown),
            403,
            "deny",
            Some(rejection.code),
            &rejection.message,
        );
        let _ = write_response(client, &rejection.response());
        return;
    };
    let mut token = Zeroizing::new(token);
    let (host, path) = upstream(route.service, &route.segs, &route.query);
    let body = if request.method.eq_ignore_ascii_case("GET") {
        Vec::new()
    } else {
        request.body.clone()
    };
    let mut tried_refresh = false;
    loop {
        ctx.audit.add_needle(&token);
        let headers = injected_headers(request, host, &token);
        let payload = encode_request(&request.method.to_ascii_uppercase(), &path, &headers, &body);
        let response = match exchange(ctx, host, &payload, &token) {
            Ok(response) => response,
            Err(()) => {
                let text = format!("could not connect to {host}");
                let body = serde_json::json!({
                    "error": {"type": "egress_upstream", "code": "connect_failed", "message": text}
                });
                let _ = write_response(client, &json_body(502, "Bad Gateway", &body.to_string()));
                audit(
                    ctx,
                    &caller,
                    Some(&shown),
                    502,
                    "deny",
                    Some("connect_failed"),
                    "google egress upstream connect failed",
                );
                return;
            }
        };
        if response.status == 401 && !tried_refresh {
            tried_refresh = true;
            if let Some(next) = ctx.google.token_after_unauthorized(&token) {
                token = Zeroizing::new(next);
                continue;
            }
        }
        let status = response.status;
        let _ = write_response(client, &response);
        audit(
            ctx,
            &caller,
            Some(&shown),
            status,
            "allow",
            None,
            &format!("google egress allow ({})", access.as_str()),
        );
        return;
    }
}

type Checked = (Route, Access);

fn check(
    request: &HttpRequest,
    ctx: &Shared,
    caller: &str,
) -> Result<Checked, (Rejection, Option<String>)> {
    let route =
        parse_route(&request.target).map_err(|code| (Rejection::egress(code, caller), None))?;
    let shown = format!("{}/{}", service_name(route.service), route.segs.join("/"));
    let segs: Vec<&str> = route.segs.iter().map(String::as_str).collect();
    let Some(access) = classify(route.service, &request.method, &segs) else {
        return Err((
            Rejection::egress(EgressCode::PathNotAllowed, caller),
            Some(shown),
        ));
    };
    if request.body.len() > MAX_REQUEST_BODY {
        return Err((
            Rejection::egress(EgressCode::PathNotAllowed, caller),
            Some(shown),
        ));
    }
    if !credential_matches(&request.headers) {
        return Err((
            Rejection::egress(EgressCode::BadCredential, caller),
            Some(shown),
        ));
    }
    let policy = ctx.access.over(&ctx.policy);
    let Some(rule) = exeat_core::policy::client_rule(&policy, caller) else {
        return Err((
            Rejection::egress(EgressCode::ClientNotAllowed, caller),
            Some(shown),
        ));
    };
    if !rule.providers.iter().any(|name| name == "google") {
        return Err((
            Rejection::egress(EgressCode::ProviderNotAllowed, caller),
            Some(shown),
        ));
    }
    if ctx.google.available() && !ctx.google.granted(route.service) {
        let what = match route.service {
            Service::Mail => "Gmail",
            Service::Calendar => "Google Calendar",
        };
        return Err((
            Rejection {
                status: 403,
                code: "not_granted",
                message: format!(
                    "{what} wasn't shared when Google was connected. Connect Google again and tick it."
                ),
            },
            Some(shown),
        ));
    }
    Ok((route, access))
}

fn injected_headers(request: &HttpRequest, host: &str, token: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = request
        .headers
        .iter()
        .filter(|(name, _)| PASS_HEADERS.iter().any(|ok| name.eq_ignore_ascii_case(ok)))
        .cloned()
        .collect();
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(("user-agent".into(), "exeat".into()));
    }
    headers.insert(0, ("host".into(), host.to_string()));
    headers.push(("accept-encoding".into(), "identity".into()));
    headers.push(("authorization".into(), format!("Bearer {token}")));
    headers
}

fn exchange(ctx: &Shared, host: &str, payload: &[u8], token: &str) -> Result<HttpResponse, ()> {
    let mut upstream = crate::egress::dial_host(ctx, host).map_err(|_| ())?;
    upstream.write_all(payload).map_err(|_| ())?;
    upstream.flush().map_err(|_| ())?;
    let raw = httpx::read_http_response(&mut upstream, httpx::MAX_BODY_BYTES).map_err(|_| ())?;
    rewrite_with(&raw, &needles(ctx, token))
}

fn needles(ctx: &Shared, token: &str) -> Vec<String> {
    let mut needles = ctx.secrets.needles();
    needles.extend(ctx.github.needles());
    needles.extend(ctx.google.needles());
    if !token.is_empty() {
        needles.push(token.to_string());
    }
    needles.push(PLACEHOLDER.into());
    needles.push(PLACEHOLDER_HEADER.into());
    needles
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
    event.provider = Some("google".into());
    event.path = path.map(str::to_string);
    event.status = Some(status);
    event.code = code.map(str::to_string);
    let secrets = needles(ctx, "");
    let line = serde_json::to_string(&event).unwrap_or_default();
    if secrets.iter().any(|n| !n.is_empty() && line.contains(n)) {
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
    let line = format!(
        "egress decision={decision} client={client} provider=google path={} status={status}",
        path.unwrap_or("-")
    );
    let line = exeat_core::redact(&line, &secrets);
    ctx.egress.lock().expect("egress").logs.push(line.clone());
    eprintln!("{NAME}: {line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_reads_drafts_and_changes() {
        use Access::*;
        let mail = |m: &str, p: &[&str]| classify(Service::Mail, m, p);
        assert_eq!(mail("GET", &["messages"]), Some(Read));
        assert_eq!(mail("get", &["messages", "18c0ffee"]), Some(Read));
        assert_eq!(mail("GET", &["threads", "18c0ffee"]), Some(Read));
        assert_eq!(
            mail("GET", &["messages", "a1", "attachments", "b2"]),
            Some(Read)
        );
        assert_eq!(mail("POST", &["drafts"]), Some(Draft));
        assert_eq!(mail("PUT", &["drafts", "r123"]), Some(Draft));
        assert_eq!(mail("POST", &["drafts", "send"]), Some(Change));
        assert_eq!(mail("POST", &["messages", "send"]), Some(Change));
        assert_eq!(mail("POST", &["messages", "a1", "trash"]), Some(Change));
        assert_eq!(mail("POST", &["threads", "a1", "modify"]), Some(Change));
    }

    #[test]
    fn mail_refuses_permanent_delete_and_settings() {
        let mail = |m: &str, p: &[&str]| classify(Service::Mail, m, p);
        for (m, p) in [
            ("DELETE", &["messages", "a1"][..]),
            ("DELETE", &["threads", "a1"][..]),
            ("POST", &["messages", "batchDelete"][..]),
            ("POST", &["messages", "batchModify"][..]),
            ("POST", &["messages", "import"][..]),
            ("POST", &["messages"][..]),
            ("GET", &["settings", "filters"][..]),
            ("POST", &["settings", "filters"][..]),
            ("PUT", &["settings", "autoForwarding"][..]),
            ("POST", &["settings", "forwardingAddresses"][..]),
            ("POST", &["settings", "delegates"][..]),
            ("POST", &["watch"][..]),
            ("POST", &["stop"][..]),
            ("DELETE", &["labels", "x"][..]),
            ("PUT", &["drafts", "send"][..]),
            ("GET", &["messages", "a/b"][..]),
            ("GET", &["messages", ".."][..]),
        ] {
            assert_eq!(mail(m, p), None, "{m} {p:?}");
        }
    }

    #[test]
    fn calendar_reads_and_changes_events_only() {
        use Access::*;
        let cal = |m: &str, p: &[&str]| classify(Service::Calendar, m, p);
        assert_eq!(cal("GET", &["calendars", "primary", "events"]), Some(Read));
        assert_eq!(
            cal(
                "GET",
                &["calendars", "abc@group.calendar.google.com", "events", "e1"]
            ),
            Some(Read)
        );
        assert_eq!(
            cal("POST", &["calendars", "primary", "events"]),
            Some(Change)
        );
        assert_eq!(
            cal("PATCH", &["calendars", "primary", "events", "e1"]),
            Some(Change)
        );
        assert_eq!(
            cal("DELETE", &["calendars", "primary", "events", "e1"]),
            Some(Change)
        );
        for (m, p) in [
            ("GET", &["calendars", "primary", "acl"][..]),
            ("POST", &["calendars", "primary", "acl"][..]),
            ("DELETE", &["calendars", "primary"][..]),
            ("POST", &["calendars"][..]),
            ("POST", &["calendars", "primary", "events", "watch"][..]),
            ("POST", &["calendars", "primary", "events", "import"][..]),
            ("POST", &["calendars", "primary", "events", "quickAdd"][..]),
            (
                "POST",
                &["calendars", "primary", "events", "e1", "move"][..],
            ),
            ("POST", &["calendars", "primary", "clear"][..]),
            ("GET", &["users", "me", "settings"][..]),
            ("POST", &["channels", "stop"][..]),
        ] {
            assert_eq!(cal(m, p), None, "{m} {p:?}");
        }
    }

    #[test]
    fn routes_map_to_fixed_hosts() {
        let r = parse_route("/v1/egress/google/gmail/messages?q=from%3Aann&maxResults=5").unwrap();
        let (host, path) = upstream(r.service, &r.segs, &r.query);
        assert_eq!(host, GMAIL_HOST);
        assert_eq!(
            path,
            "/gmail/v1/users/me/messages?q=from%3Aann&maxResults=5"
        );
        let r = parse_route("/v1/egress/google/calendar/calendars/a%40b.com/events").unwrap();
        let (host, path) = upstream(r.service, &r.segs, &r.query);
        assert_eq!(host, CALENDAR_HOST);
        assert_eq!(path, "/calendar/v3/calendars/a@b.com/events");
        let r = parse_route(
            "/v1/egress/google/calendar/calendars/en.usa%23holiday%40group.v.calendar.google.com/events",
        )
        .unwrap();
        let segs: Vec<&str> = r.segs.iter().map(String::as_str).collect();
        assert_eq!(classify(r.service, "GET", &segs), Some(Access::Read));
        let (_, path) = upstream(r.service, &r.segs, &r.query);
        assert_eq!(
            path,
            "/calendar/v3/calendars/en.usa%23holiday@group.v.calendar.google.com/events"
        );
        assert!(parse_route("/v1/egress/google/gmail/messages/a%23b").is_err());
        for bad in [
            "/v1/egress/google",
            "/v1/egress/google/drive/files",
            "/v1/egress/google/gmail",
            "/v1/egress/google/gmail/",
            "/v1/egress/google/gmail//messages",
            "/v1/egress/google/gmail/messages/%2e%2e/x",
            "/v1/egress/google/gmail/messages/a%2Fb",
            "/v1/egress/google/gmail/messages?q=a#b",
            "/v1/egress/google/gmail/messages?x=http://evil",
            "/v1/egress/google/gmail/messages/a%0d%0aHost:x",
        ] {
            assert!(parse_route(bad).is_err(), "{bad}");
        }
    }
}
