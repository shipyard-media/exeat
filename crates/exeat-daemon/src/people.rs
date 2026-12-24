//! Whose work a request is, on a Mac that a family shares.
//!
//! A family member's planloopd space sends `X-Exeat-Person: p_…` with every
//! request it makes (and `exeat mcp` started for it sends the same, from
//! `EXEAT_PERSON`). The Mac's owner sends none. The host socket is the same
//! 0600 socket as ever, so this is a label from a trusted caller, not a
//! secret: it keeps each person's sandboxes, approvals and usage apart, and
//! keeps what only the owner may change (the GitHub connection, the family's
//! daily limit, the allowed sites and installs) with the owner.

use crate::httpx::{json_response, HttpRequest, HttpResponse};
use serde_json::json;

pub const HEADER: &str = "x-exeat-person";

/// A family member's id: `p_` and 4 to 32 letters or digits.
pub fn valid(id: &str) -> bool {
    id.strip_prefix("p_").is_some_and(|rest| {
        (4..=32).contains(&rest.len()) && rest.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

/// The family member a request is for, or None for the Mac's owner. A
/// header that isn't a member id counts as the owner's, as before people.
pub fn of_request(request: &HttpRequest) -> Option<String> {
    request
        .header(HEADER)
        .map(str::trim)
        .filter(|id| valid(id))
        .map(str::to_string)
}

/// The answer to a family member asking for what only the owner may change.
pub fn owner_only(what: &str) -> HttpResponse {
    json_response(
        403,
        &json!({
            "error": format!("only the Mac's owner can {what}"),
            "code": "owner_only",
        })
        .to_string(),
    )
}

/// What a family member hears when a coding agent would run on the Mac
/// owner's own account sign-in. Providers' consumer terms don't let one
/// person's account be used by someone else.
pub const OWN_SIGN_IN_NEEDED: &str = "This coding agent is signed in with the Mac owner's own account, which can't be shared with anyone else. You'll need your own sign-in for it, which Kip can't set up for you yet.";

pub fn own_sign_in_needed() -> HttpResponse {
    json_response(
        403,
        &json!({"error": OWN_SIGN_IN_NEEDED, "code": "own_sign_in_needed"}).to_string(),
    )
}

/// A family member's egress is model and search traffic only, on the
/// family's shared keys. Everything else egress acts on is the owner's own
/// account (GitHub, Gmail, Calendar, connectors), and so is anything added
/// later: a member's request for it is refused before it reaches the account.
pub fn refuse_owner_egress(request: &HttpRequest) -> Option<HttpResponse> {
    of_request(request)?;
    if shared_egress(&request.target) {
        return None;
    }
    let what = if crate::github_egress::is_target(&request.target) {
        "use the GitHub account connected to this Mac"
    } else if crate::google_egress::is_target(&request.target) {
        "use the Google account connected to this Mac"
    } else if crate::mcp_remote::is_target(&request.target) {
        "use the connectors added on this Mac"
    } else {
        "use that connection"
    };
    Some(owner_only(what))
}

/// Model and search providers, reached with the family's shared keys.
fn shared_egress(target: &str) -> bool {
    if crate::github_egress::is_target(target)
        || crate::google_egress::is_target(target)
        || crate::mcp_remote::is_target(target)
    {
        return false;
    }
    exeat_core::egress::parse_route(target)
        .is_ok_and(|route| exeat_core::egress::upstream_host(&route.provider).is_some())
}

/// What a family member's space may ask of the host API. Deny by default:
/// a route that isn't listed here, including one added later, is the
/// owner's.
#[derive(Debug, PartialEq, Eq)]
pub enum MemberRoute {
    /// Shared reads, and work that is already kept per person.
    Allowed,
    /// One of their own sandboxes (`/v1/sessions/{id}…`): allowed only when
    /// the sandbox is theirs.
    Session(String),
    /// A coding agent's account sign-in.
    SignIn,
    OwnerOnly,
}

pub fn member_route(method: &str, path: &str) -> MemberRoute {
    const READS: &[&str] = &[
        "/v1/health",
        "/v1/setup",
        "/v1/addons",
        "/v1/sites",
        "/v1/installs",
        "/v1/usage",
        "/v1/ollama",
        "/v1/local-server",
        "/v1/mlx",
        "/v1/approvals",
        "/v1/sessions",
        "/v1/events",
    ];
    // Keys are the owner's (`/v1/keys` falls through to OwnerOnly).
    if crate::signin::parse_path(path).is_some() {
        return MemberRoute::SignIn;
    }
    match method {
        "GET" if READS.contains(&path) => return MemberRoute::Allowed,
        "POST" if path == "/v1/sessions" || path == "/v1/runs" => return MemberRoute::Allowed,
        "POST"
            if path.starts_with("/v1/approvals/")
                && (path.ends_with("/approve") || path.ends_with("/deny")) =>
        {
            return MemberRoute::Allowed
        }
        _ => {}
    }
    if let Some(rest) = path.strip_prefix("/v1/sessions/") {
        let (id, tail) = rest.split_once('/').unwrap_or((rest, ""));
        let ok = matches!(
            (method, tail),
            ("GET", "" | "log") | ("DELETE", "log") | ("POST", "stop" | "exec" | "install")
        );
        if ok && !id.is_empty() {
            return MemberRoute::Session(id.to_string());
        }
    }
    MemberRoute::OwnerOnly
}

/// The answer for a family member's request on the host API, or None to
/// serve it.
pub fn refuse_member(ctx: &crate::state::Shared, request: &HttpRequest) -> Option<HttpResponse> {
    let me = of_request(request)?;
    let path = request.target.split('?').next().unwrap_or("/");
    match member_route(&request.method, path) {
        MemberRoute::Allowed => None,
        MemberRoute::Session(id) if ctx.sandbox_person(&id).as_deref() == Some(me.as_str()) => None,
        MemberRoute::Session(_) => Some(json_response(
            404,
            &json!({"error": "no such session"}).to_string(),
        )),
        MemberRoute::SignIn => Some(own_sign_in_needed()),
        MemberRoute::OwnerOnly => Some(owner_only("do that")),
    }
}

/// Whether an event belongs to this family member: only their own
/// sandboxes' events reach their space.
pub fn event_is_theirs(ctx: &crate::state::Shared, person: &str, line: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    let sandbox = value
        .pointer("/approval/sandbox_id")
        .or_else(|| value.pointer("/event/sandbox"))
        .and_then(|v| v.as_str());
    sandbox.is_some_and(|id| ctx.sandbox_person(id).as_deref() == Some(person))
}

/// Whether a family member may run with this credential: API keys yes, an
/// account sign-in (a subscription) no.
pub fn may_use_credential(ctx: &crate::state::Shared, id: &str) -> bool {
    id != crate::subscription::AUTH_SUBSCRIPTION
        && ctx
            .policy
            .secret(id)
            .is_some_and(|secret| secret.credential_kind() == "api-key")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(header: Option<&str>) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            target: "/v1/approvals".into(),
            headers: header
                .map(|h| vec![("X-Exeat-Person".to_string(), h.to_string())])
                .unwrap_or_default(),
            body: vec![],
        }
    }

    fn to(target: &str, person: Option<&str>) -> HttpRequest {
        let mut r = with(person);
        r.target = target.into();
        r
    }

    #[test]
    fn a_member_never_reaches_the_owners_github_or_google() {
        for target in [
            "/v1/egress/github/user/repos",
            "/v1/egress/github/graphql",
            "/v1/egress/google/gmail/messages",
            "/v1/egress/google/calendar/calendars/primary/events",
        ] {
            let r = refuse_owner_egress(&to(target, Some("p_sam1"))).expect(target);
            assert_eq!(r.status, 403, "{target}");
            let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(body["code"], "owner_only");
            assert!(
                refuse_owner_egress(&to(target, None)).is_none(),
                "{target} for the owner"
            );
        }
        // Model egress stays shared.
        assert!(
            refuse_owner_egress(&to("/v1/egress/anthropic/v1/messages", Some("p_sam1"))).is_none()
        );
        // Connectors, and anything egress learns later, stay the owner's.
        for target in ["/v1/egress/mcp/shop", "/v1/egress/notion/v1/pages"] {
            assert_eq!(
                refuse_owner_egress(&to(target, Some("p_sam1"))).map(|r| r.status),
                Some(403),
                "{target}"
            );
            assert!(refuse_owner_egress(&to(target, None)).is_none());
        }
    }

    #[test]
    fn a_member_reaches_only_listed_routes_and_their_own_sandboxes() {
        use MemberRoute::*;
        assert_eq!(member_route("GET", "/v1/approvals"), Allowed);
        assert_eq!(member_route("POST", "/v1/approvals/ap_1/approve"), Allowed);
        assert_eq!(member_route("POST", "/v1/runs"), Allowed);
        assert_eq!(member_route("GET", "/v1/usage"), Allowed);
        assert_eq!(
            member_route("POST", "/v1/sessions/sbx_1/stop"),
            Session("sbx_1".into())
        );
        assert_eq!(
            member_route("GET", "/v1/sessions/sbx_1/log"),
            Session("sbx_1".into())
        );
        assert_eq!(
            member_route("GET", "/v1/sessions/sbx_1"),
            Session("sbx_1".into())
        );
        assert_eq!(
            member_route("DELETE", "/v1/sessions/sbx_1/log"),
            Session("sbx_1".into())
        );
        assert_eq!(member_route("DELETE", "/v1/sessions/sbx_1"), OwnerOnly);
        for (method, path) in [
            ("PUT", "/v1/usage/limit"),
            ("POST", "/v1/usage/raise"),
            ("DELETE", "/v1/sites/example.com"),
            ("DELETE", "/v1/installs/brew"),
            ("POST", "/v1/addons"),
            ("DELETE", "/v1/addons/gh"),
            ("GET", "/v1/connections/github"),
            ("POST", "/v1/connections/mcp"),
            ("POST", "/v1/connections/mcp/notion/sign-in"),
            ("POST", "/v1/connections/mcp/notion/sign-in/finish"),
            ("GET", "/v1/audit"),
            ("GET", "/v1/decisions"),
            ("GET", "/v1/stats"),
            ("POST", "/v1/local-server"),
            ("POST", "/v1/mlx/start"),
            ("POST", "/v1/skills"),
            ("GET", "/v1/something-new"),
        ] {
            assert_eq!(member_route(method, path), OwnerOnly, "{method} {path}");
        }
    }

    #[test]
    fn a_member_runs_on_api_keys_never_on_an_account_sign_in() {
        let policy = exeat_core::load_policy_str("version: 1\ndefault: deny\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [api.anthropic.com]\n    optional: true\n  - id: grok-subscription\n    kind: grok-subscription\n    env: EXEAT_GROK_SESSION\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [cli-chat-proxy.grok.com]\n    optional: true\n").unwrap();
        let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
        let dir = std::env::temp_dir().join(format!("exeat-people-cred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = crate::harness::assemble(
            policy,
            secrets,
            dir.clone(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert!(may_use_credential(&ctx, "anthropic"));
        assert!(!may_use_credential(&ctx, "grok-subscription"));
        assert!(!may_use_credential(
            &ctx,
            crate::subscription::AUTH_SUBSCRIPTION
        ));
        assert!(!may_use_credential(&ctx, "nothing-by-that-name"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_a_member_id_names_a_member() {
        assert_eq!(
            of_request(&with(Some("p_01ABCD"))).as_deref(),
            Some("p_01ABCD")
        );
        assert_eq!(of_request(&with(None)), None);
        assert_eq!(of_request(&with(Some("owner"))), None);
        assert_eq!(of_request(&with(Some("p_../x"))), None);
        assert_eq!(of_request(&with(Some(""))), None);
    }
}
