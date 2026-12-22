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

/// The owner's accounts that egress acts on (GitHub, Gmail, Calendar): a
/// family member's request for one is refused before it reaches the account.
pub fn refuse_owner_egress(request: &HttpRequest) -> Option<HttpResponse> {
    of_request(request)?;
    let what = if crate::github_egress::is_target(&request.target) {
        "use the GitHub account connected to this Mac"
    } else if crate::google_egress::is_target(&request.target) {
        "use the Google account connected to this Mac"
    } else {
        return None;
    };
    Some(owner_only(what))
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
