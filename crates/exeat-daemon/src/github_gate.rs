//! Applies `exeat_core::github::classify` to a decrypted request on a host
//! whose rule names an inspector, after the policy has decided.
//!
//! It only ever tightens: a read keeps the policy's decision, a push and a
//! new pull request or comment become an ask that always shows a card, and
//! everything else that would change GitHub is refused. When the GitHub
//! token would be injected, a repository the person didn't choose for the
//! app is refused here with words the app can show.

use crate::state::Shared;
use exeat_core::github::{classify, repo_from_path, GithubCall};
use exeat_core::{Decision, PullRequestDetails};

/// What the gate adds to the approval card and the push check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gate {
    /// The card shows this pull request.
    pub pull_request: Option<PullRequestDetails>,
    /// A push that force-updates or deletes a branch is refused.
    pub refuse_rewrites: bool,
    /// Ask even if the human chose "always allow" for this host.
    pub always_ask: bool,
    connection_generation: Option<u64>,
}

pub const NOT_CHOSEN: &str = "exeat can't reach that repository on GitHub. Choose it for exeat on GitHub, then refresh the list in Settings.";

pub fn apply(
    ctx: &Shared,
    policy: &exeat_core::Policy,
    host: &str,
    method: &str,
    path: &str,
    body: &[u8],
    decision: Decision,
) -> (Decision, Gate) {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let Some(rule) = exeat_core::decide::best_host_rule(policy, &host) else {
        return (decision, Gate::default());
    };
    if rule.inspect.is_empty() {
        return (decision, Gate::default());
    }
    let generation = ctx.github.generation();
    let (decision, mut extra) = gate(
        &rule.inspect,
        method,
        path,
        body,
        decision,
        &|repo| ctx.github.repo_allowed(repo),
        &|id| ctx.github.chosen_repo_by_node(id),
    );
    if matches!(&decision, Decision::Ask {injections, ..} if injections.iter().any(|i| policy.secret(&i.secret_id).is_some_and(|s| s.kind == "github-app")))
    {
        extra.connection_generation = Some(generation);
    }
    (decision, extra)
}

/// The gate without the daemon, for tests.
pub fn gate(
    inspect: &str,
    method: &str,
    path: &str,
    body: &[u8],
    decision: Decision,
    repo_allowed: &dyn Fn(&str) -> Option<bool>,
    repo_by_node: &dyn Fn(&str) -> Option<String>,
) -> (Decision, Gate) {
    let mut extra = Gate::default();
    let (injections, upstream, mitm) = match &decision {
        Decision::Deny { .. } => return (decision, extra),
        Decision::Allow {
            injections,
            upstream,
            mitm,
            ..
        }
        | Decision::Ask {
            injections,
            upstream,
            mitm,
            ..
        } => (injections.clone(), upstream.clone(), *mitm),
    };
    if !injections.is_empty() {
        if let Some(repo) = repo_from_path(inspect, path) {
            if repo_allowed(&repo) == Some(false) {
                return (
                    Decision::Deny {
                        reason: NOT_CHOSEN.into(),
                    },
                    extra,
                );
            }
        }
    }
    let ask = |label: String, reason: &str| Decision::Ask {
        label,
        reason: reason.to_string(),
        mitm,
        upstream: upstream.clone(),
        injections: injections.clone(),
        site: None,
    };
    match classify(inspect, method, path, body) {
        GithubCall::Read => (decision, extra),
        GithubCall::Push => {
            extra.refuse_rewrites = true;
            extra.always_ask = true;
            let decision = match decision {
                Decision::Allow { .. } => ask("git push".into(), "a push to GitHub asks first"),
                other => other,
            };
            (decision, extra)
        }
        GithubCall::OpenPullRequest(mut details) => {
            if let Some(id) = &details.repository_id {
                let Some(repo) = repo_by_node(id).filter(|repo| repo_allowed(repo) == Some(true))
                else {
                    return (
                        Decision::Deny {
                            reason: NOT_CHOSEN.into(),
                        },
                        extra,
                    );
                };
                details.repo = repo;
            }
            let label = format!("open a pull request in {}", details.repo);
            extra.pull_request = Some(details);
            extra.always_ask = true;
            (ask(label, "opening a pull request asks first"), extra)
        }
        GithubCall::Comment { label } => {
            extra.always_ask = true;
            (ask(label, "posting on GitHub asks first"), extra)
        }
        GithubCall::Refused(reason) => (Decision::Deny { reason }, extra),
    }
}

/// Read-only check for host-socket GitHub egress. Mutations, comments,
/// pull-request writes, malformed GraphQL, and any other non-read call
/// are refused. When the GitHub App has a chosen-repository list, a
/// repo-scoped path outside that list is refused too. User, org, and
/// project paths are not repo-scoped.
pub fn egress_read(
    method: &str,
    path: &str,
    body: &[u8],
    repo_allowed: &dyn Fn(&str) -> Option<bool>,
    chosen_repos_active: bool,
) -> Result<(), String> {
    let path_only = path.split('?').next().unwrap_or(path);
    let parts: Vec<&str> = path_only
        .trim_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if parts
        .first()
        .is_some_and(|part| part.eq_ignore_ascii_case("graphql"))
    {
        if !method.eq_ignore_ascii_case("POST") {
            return Err("GitHub egress GraphQL accepts POST only.".into());
        }
        if path.contains('?') {
            return Err("GitHub egress GraphQL does not take a query string.".into());
        }
        if chosen_repos_active {
            return Err(
                "GitHub egress refuses GraphQL while a chosen-repository list is active.".into(),
            );
        }
        if !graphql_envelope_is_read_only(body) {
            return Err("GitHub egress GraphQL is read-only.".into());
        }
    }
    if chosen_repos_active
        && parts
            .first()
            .is_some_and(|part| part.eq_ignore_ascii_case("repositories"))
    {
        return Err(NOT_CHOSEN.into());
    }
    if let Some(repo) = repo_from_path("github-api", path) {
        if repo_allowed(&repo) == Some(false) {
            return Err(NOT_CHOSEN.into());
        }
    }
    match classify("github-api", method, path, body) {
        GithubCall::Read => Ok(()),
        GithubCall::Refused(reason) => Err(reason),
        GithubCall::Push | GithubCall::OpenPullRequest(_) | GithubCall::Comment { .. } => {
            Err("GitHub egress is read-only.".into())
        }
    }
}

fn graphql_envelope_is_read_only(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let Some(query) = value.get("query").and_then(|item| item.as_str()) else {
        return false;
    };
    if !exeat_core::github::graphql_only_queries(query) {
        return false;
    }
    matches!(
        classify("github-api", "POST", "/graphql", body),
        GithubCall::Read
    )
}

/// A push the card would refuse outright: a forced update or a deletion.
pub fn rewrite_reason(push: Option<&exeat_core::PushDetails>) -> Option<&'static str> {
    let Some(push) = push else {
        return Some("The push ref updates could not be verified.");
    };
    if push.delete {
        Some("Deleting a branch on GitHub is yours to do.")
    } else if push.forced == Some(true) {
        Some("A force push would rewrite history on GitHub, so it isn't allowed from here.")
    } else if push.forced != Some(false) || push.refs.is_empty() {
        Some("The push could not be verified as a fast-forward or a new ref.")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exeat_core::PlannedInjection;

    fn injected() -> Vec<PlannedInjection> {
        vec![PlannedInjection {
            secret_id: "github".into(),
            header: "authorization".into(),
            prefix: "token ".into(),
            basic_user: "x-access-token".into(),
        }]
    }

    fn allow() -> Decision {
        Decision::Allow {
            mitm: true,
            injections: injected(),
            upstream: None,
            reason: "policy".into(),
            label: None,
        }
    }

    fn chosen(repo: &str) -> Option<bool> {
        Some(repo == "shipyard-media/app")
    }

    #[test]
    fn reads_keep_the_policy_decision() {
        let (decision, gate) = gate(
            "github-api",
            "GET",
            "/repos/shipyard-media/app/pulls",
            b"",
            allow(),
            &chosen,
            &|_| None,
        );
        assert!(matches!(decision, Decision::Allow { .. }));
        assert!(gate.pull_request.is_none());
    }

    #[test]
    fn a_new_pull_request_asks_with_its_details_and_keeps_the_token() {
        let body =
            br#"{"title":"Fix the send button","head":"exeat/fix","base":"main","body":"Bigger"}"#;
        let (decision, gate) = gate(
            "github-api",
            "POST",
            "/repos/shipyard-media/app/pulls",
            body,
            allow(),
            &chosen,
            &|_| None,
        );
        match decision {
            Decision::Ask {
                label, injections, ..
            } => {
                assert_eq!(label, "open a pull request in shipyard-media/app");
                assert_eq!(injections.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        let pr = gate.pull_request.unwrap();
        assert_eq!(pr.title, "Fix the send button");
        assert_eq!(pr.head, "exeat/fix");
        assert!(gate.always_ask);
    }

    #[test]
    fn graphql_uses_the_chosen_repository_for_the_bound_input() {
        let inspect = |id: &str| {
            let request = serde_json::json!({
                "query":"mutation Open($pr:CreatePullRequestInput!) { ...Create } fragment Create on Mutation {alias:createPullRequest(input:$pr) {pullRequest {url}}}",
                "variables":{"a":{"title":"decoy","repositoryId":"R_ok"}, "pr":{"title":"actual","repositoryId":id,"headRefName":"topic","baseRefName":"main"}}
            });
            gate(
                "github-api",
                "POST",
                "/graphql",
                &serde_json::to_vec(&request).unwrap(),
                allow(),
                &chosen,
                &|key| (key == "R_ok").then(|| "shipyard-media/app".to_string()),
            )
        };
        let (ok, card) = inspect("R_ok");
        assert!(matches!(ok, Decision::Ask { .. }));
        let pr = card.pull_request.unwrap();
        assert_eq!(
            (pr.repo.as_str(), pr.title.as_str()),
            ("shipyard-media/app", "actual")
        );
        let (denied, card) = inspect("R_other");
        assert!(matches!(denied, Decision::Deny {reason} if reason == NOT_CHOSEN));
        assert!(card.pull_request.is_none());
    }

    #[test]
    fn merging_is_refused() {
        let (decision, _) = gate(
            "github-api",
            "PUT",
            "/repos/shipyard-media/app/pulls/3/merge",
            b"{}",
            allow(),
            &chosen,
            &|_| None,
        );
        assert!(matches!(decision, Decision::Deny { .. }));
    }

    #[test]
    fn a_repository_not_chosen_is_refused_when_the_token_would_go() {
        let (decision, _) = gate(
            "github-git",
            "GET",
            "/someone/else.git/info/refs",
            b"",
            allow(),
            &chosen,
            &|_| None,
        );
        match decision {
            Decision::Deny { reason } => assert_eq!(reason, NOT_CHOSEN),
            other => panic!("{other:?}"),
        }
        // Without the token, GitHub's own public rules apply.
        let anonymous = Decision::Allow {
            mitm: true,
            injections: Vec::new(),
            upstream: None,
            reason: "policy".into(),
            label: None,
        };
        let (decision, _) = gate(
            "github-git",
            "GET",
            "/someone/else.git/info/refs",
            b"",
            anonymous,
            &chosen,
            &|_| None,
        );
        assert!(matches!(decision, Decision::Allow { .. }));
    }

    #[test]
    fn egress_allows_reads_and_refuses_writes_and_unchosen_repos() {
        assert!(egress_read(
            "GET",
            "/repos/acme/app/issues?state=open",
            b"",
            &|repo| Some(repo == "acme/app"),
            true,
        )
        .is_ok());
        assert!(egress_read("GET", "/user", b"", &chosen, true).is_ok());
        assert!(egress_read("GET", "/orgs/acme/projectsV2/1/items", b"", &chosen, true).is_ok());
        let query = br#"{"query":"{ viewer { login } }"}"#;
        assert!(egress_read("POST", "/graphql", query, &|_| None, false).is_ok());
        assert!(egress_read("POST", "/graphql", query, &chosen, true).is_err());
        assert!(egress_read("GET", "/graphql", b"", &|_| None, false).is_err());
        assert!(egress_read(
            "POST",
            "/graphql",
            br#"{"query":"mutation { deleteRef(input: {refId: \"x\"}) { clientMutationId } }"}"#,
            &|_| None,
            false,
        )
        .is_err());
        assert!(egress_read(
            "POST",
            "/graphql",
            br#"{"query":"query A { viewer { login } } mutation B { deleteRef(input: {refId: \"x\"}) { clientMutationId } }"}"#,
            &|_| None,
            false,
        )
        .is_err());
        assert!(egress_read("POST", "/graphql", b"not-json", &|_| None, false).is_err());
        assert!(egress_read("POST", "/repos/acme/app/issues", b"{}", &chosen, true).is_err());
        assert!(egress_read("DELETE", "/repos/acme/app", b"", &chosen, true).is_err());
        let denied =
            egress_read("GET", "/repos/other/repo/issues", b"", &chosen, true).unwrap_err();
        assert_eq!(denied, NOT_CHOSEN);
        assert!(egress_read("GET", "/repositories/12345/issues", b"", &chosen, true).is_err());
        // User and org reads stay open when a repository was not chosen.
        assert!(egress_read("GET", "/users/acme/orgs", b"", &chosen, true).is_ok());
    }

    #[test]
    fn a_push_always_asks_and_refuses_rewrites() {
        let (decision, gate) = gate(
            "github-git",
            "POST",
            "/shipyard-media/app.git/git-receive-pack",
            b"",
            allow(),
            &chosen,
            &|_| None,
        );
        assert!(matches!(decision, Decision::Ask { .. }));
        assert!(gate.refuse_rewrites);
        let mut push = exeat_core::PushDetails::default();
        assert!(rewrite_reason(None).is_some());
        assert!(rewrite_reason(Some(&push)).is_some());
        push.refs.push("refs/heads/main".into());
        push.forced = Some(false);
        assert_eq!(rewrite_reason(Some(&push)), None);
        push.forced = Some(true);
        assert!(rewrite_reason(Some(&push)).is_some());
        push.forced = None;
        push.delete = true;
        assert!(rewrite_reason(Some(&push)).is_some());
    }
}
