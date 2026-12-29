//! Whose work a request is, on a Mac that a family shares.
//!
//! A family member's planloopd space sends `X-Exeat-Person: p_…` with every
//! request it makes (and `exeat mcp` started for it sends the same, from
//! `EXEAT_PERSON`). The Mac's owner sends none. The host socket is the same
//! 0600 socket as ever, so this is a label from a trusted caller, not a
//! secret: it keeps each person's sandboxes, approvals and usage apart, and
//! keeps what only the owner may change (the GitHub connection, the family's
//! daily limit, the allowed sites and installs) with the owner.
//!
//! Each person signs in to their own plans (kip#137). The owner's sign-ins stay
//! where they always were, `<state>/agent-auth` and `<state>/grok`. A family
//! member's are laid out the same way under a folder of their own,
//! `<state>/people/<id>`, so every function that takes a state directory
//! works on one person's sign-ins and can't reach another's.

use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use anyhow::{anyhow, Result};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

/// What a family member hears when a coding agent would need an account and
/// they haven't signed in with one of their own. Nobody else's is used in its
/// place: each provider's terms make an account one person's.
pub const OWN_SIGN_IN_NEEDED: &str = "You aren't signed in to this with an account of your own. Sign in with yours first. Nobody else's account on this Mac can be used instead.";

/// Folder under the state dir that holds each family member's own sign-ins.
pub const PEOPLE_DIR: &str = "people";

/// Where `person`'s own sign-ins are kept: the state directory itself for the
/// owner, `<state>/people/<id>` for a family member.
pub fn state_dir(state_dir: &Path, person: Option<&str>) -> PathBuf {
    match person {
        None => state_dir.to_path_buf(),
        Some(id) if valid(id) => state_dir.join(PEOPLE_DIR).join(id),
        // Never the owner's, and never outside the folder.
        Some(_) => state_dir.join(PEOPLE_DIR).join("unknown"),
    }
}

/// [`state_dir`], with a family member's folder made, private to this user.
pub fn prepare_state_dir(state: &Path, person: Option<&str>) -> Result<PathBuf> {
    if let Some(id) = person {
        if !valid(id) {
            return Err(anyhow!("not a person on this Mac"));
        }
        let people = state.join(PEOPLE_DIR);
        crate::subscription::ensure_dir(&people, 0o700)?;
        crate::subscription::ensure_dir(&people.join(id), 0o700)?;
    }
    Ok(state_dir(state, person))
}

/// Coding agents a person can sign in to with a plan of their own.
pub fn has_plan(agent: &str) -> bool {
    agent == "grok" || crate::subscription::supports_subscription(agent)
}

/// Whether a family member is signed in to `agent` with a plan of their own.
pub fn plan_signed_in(ctx: &Shared, person: &str, agent: &str) -> bool {
    if agent == "grok" {
        return ctx.secrets.person_grok(person).is_some();
    }
    let own = state_dir(&ctx.state_dir, Some(person));
    crate::subscription::subscription_signed_in(&own, agent)
}

/// The policy's secret for a Grok account.
pub fn grok_secret(ctx: &Shared) -> Option<&str> {
    ctx.policy
        .secrets
        .iter()
        .find(|secret| secret.credential_kind() == "grok-subscription")
        .map(|secret| secret.id.as_str())
}

/// Whether `id` is an account rather than a key the family shares.
pub fn is_account(ctx: &Shared, id: &str) -> bool {
    ctx.policy
        .secret(id)
        .is_some_and(|secret| secret.credential_kind() != "api-key")
}

fn is_grok_account(ctx: &Shared, id: &str) -> bool {
    ctx.policy
        .secret(id)
        .is_some_and(|secret| secret.credential_kind() == "grok-subscription")
}

/// Whether `person`'s run may use credential `id` and it works: the family's
/// API keys, and for an account sign-in only their own.
pub fn usable(ctx: &Shared, person: Option<&str>, id: &str) -> bool {
    match person {
        None => crate::credhealth::usable(ctx, id),
        Some(me) if is_grok_account(ctx, id) => plan_signed_in(ctx, me, "grok"),
        Some(_) => may_use_credential(ctx, id) && crate::credhealth::usable(ctx, id),
    }
}

/// The real value to send for `id` from a sandbox that works for `person`. An
/// account sign-in is only ever their own; without one there is no value, and
/// the request is refused.
pub fn secret_value(ctx: &Shared, person: Option<&str>, id: &str) -> Option<String> {
    let Some(me) = person else {
        return ctx.secrets.get(id);
    };
    if is_grok_account(ctx, id) {
        return match ctx.secrets.person_grok(me)?.token() {
            Ok(token) => Some(token),
            Err(err) => {
                eprintln!("{}: {err:#}", exeat_core::NAME);
                None
            }
        };
    }
    may_use_credential(ctx, id).then(|| ctx.secrets.get(id))?
}

/// Whether a folder a caller asks to mount holds sign-ins. Those are mounted
/// by exeat itself, for the person they belong to.
pub fn holds_sign_ins(state: &Path, source: &Path) -> bool {
    let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let state = real(state);
    let source = real(source);
    [crate::subscription::AUTH_DIR, PEOPLE_DIR, "grok"]
        .iter()
        .map(|dir| state.join(dir))
        .any(|dir| source.starts_with(&dir) || dir.starts_with(&source))
}

/// The person in `/v1/people/{id}`.
pub fn parse_path(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/people/").filter(|id| valid(id))
}

/// `DELETE /v1/people/{id}`, for the owner: someone left the family, so their
/// sign-ins are removed from this Mac. Their sandboxes are stopped first: one
/// that still ran could write its sign-in back.
pub fn forget_response(
    ctx: &Arc<Shared>,
    id: &str,
    backend: Option<&Arc<dyn crate::backend::Backend>>,
) -> HttpResponse {
    crate::signin::cancel_all(ctx, id);
    if let Err(err) = crate::api::stop_sandboxes_of(ctx, id, backend) {
        return json_response(500, &json!({"error": err}).to_string());
    }
    ctx.secrets.forget_person(id);
    if let Err(err) = ctx.vault.forget_person(id) {
        eprintln!("{}: remove a person's secrets: {err}", exeat_core::NAME);
        return json_response(
            500,
            &json!({"error": "their passwords and keys couldn't be removed from this Mac"})
                .to_string(),
        );
    }
    let dir = state_dir(&ctx.state_dir, Some(id));
    let removed = match std::fs::symlink_metadata(&dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
        Ok(_) => crate::subscription::remove_tree_nofollow(&dir).map(|()| true),
    };
    match removed {
        Ok(removed) => json_response(200, &json!({"person": id, "removed": removed}).to_string()),
        Err(err) => {
            eprintln!("{}: remove a person's sign-ins: {err:#}", exeat_core::NAME);
            json_response(
                500,
                &json!({"error": "their sign-ins couldn't be removed from this Mac"}).to_string(),
            )
        }
    }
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
    /// `POST /v1/addons`: allowed only for the tool a plan signs in with
    /// ([`plan_tool`]).
    PlanTool,
    OwnerOnly,
}

/// The tool a family member's request adds, when it is one of exeat's own
/// that a plan of theirs signs in with: `{"name": "claude"}` and nothing else.
/// The list is fixed, so a member can add no other software and no recipe.
/// Grok Build isn't on it: it signs in with a copy on the Mac itself.
fn plan_tool(body: &[u8]) -> Option<String> {
    let body: serde_json::Value = serde_json::from_slice(body).ok()?;
    let fields = body.as_object()?;
    let name = fields.get("name")?.as_str()?;
    (fields.len() == 1 && crate::subscription::supports_subscription(name))
        .then(|| name.to_string())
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
        "/v1/vault",
    ];
    // Their own account sign-ins. `signin` offers a member no other kind, and
    // keys are the owner's (`/v1/keys` falls through to OwnerOnly).
    if crate::signin::parse_path(path).is_some() {
        return MemberRoute::Allowed;
    }
    match method {
        "GET" if READS.contains(&path) => return MemberRoute::Allowed,
        "POST" if path == "/v1/sessions" || path == "/v1/runs" => return MemberRoute::Allowed,
        "POST" if path == "/v1/addons" => return MemberRoute::PlanTool,
        "POST"
            if path.starts_with("/v1/approvals/")
                && (path.ends_with("/approve")
                    || path.ends_with("/deny")
                    || path.ends_with("/secret")) =>
        {
            return MemberRoute::Allowed
        }
        // Their own passwords and keys, kept per person.
        "POST" if path == "/v1/vault/key" => return MemberRoute::Allowed,
        "PUT" | "DELETE" if crate::vault::api::id_in(path).is_some() => {
            return MemberRoute::Allowed
        }
        _ => {}
    }
    if let Some(rest) = path.strip_prefix("/v1/sessions/") {
        let (id, tail) = rest.split_once('/').unwrap_or((rest, ""));
        let ok = matches!(
            (method, tail),
            ("GET", "" | "log" | "secrets" | "browser/live")
                | ("DELETE", "log")
                | (
                    "POST",
                    "stop"
                        | "message"
                        | "exec"
                        | "browser"
                        | "browser/input"
                        | "browser/type"
                        | "install"
                        | "sites"
                        | "secret"
                )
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
        MemberRoute::PlanTool if plan_tool(&request.body).is_some() => None,
        MemberRoute::PlanTool => Some(owner_only("add that")),
        MemberRoute::Session(id) if ctx.sandbox_person(&id).as_deref() == Some(me.as_str()) => None,
        MemberRoute::Session(_) => Some(json_response(
            404,
            &json!({"error": "no such session"}).to_string(),
        )),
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
        assert_eq!(member_route("POST", "/v1/sign-in/claude"), Allowed);
        assert_eq!(
            member_route("POST", "/v1/sessions/sbx_1/browser"),
            Session("sbx_1".into())
        );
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
            ("DELETE", "/v1/addons/gh"),
            ("POST", "/v1/addons/claude/update"),
            ("PUT", "/v1/addons/automatic-updates"),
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
            ("DELETE", "/v1/people/p_alex1"),
            ("GET", "/v1/something-new"),
        ] {
            assert_eq!(member_route(method, path), OwnerOnly, "{method} {path}");
        }
    }

    #[test]
    fn a_member_adds_only_the_tool_their_plan_signs_in_with() {
        assert_eq!(member_route("POST", "/v1/addons"), MemberRoute::PlanTool);
        for name in ["claude", "codex", "agy"] {
            let body = json!({"name": name}).to_string();
            assert_eq!(plan_tool(body.as_bytes()).as_deref(), Some(name));
        }
        for body in [
            json!({"name": "grok"}),
            json!({"name": "opencode"}),
            json!({"name": "claude", "unchecked": true}),
            json!({"recipe": "name: claude"}),
            json!({"name": "claude", "recipe": "name: x"}),
            json!([]),
        ] {
            assert_eq!(plan_tool(body.to_string().as_bytes()), None, "{body}");
        }
        assert_eq!(plan_tool(b"not json"), None);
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
