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
