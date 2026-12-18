//! Applies `exeat_core::github::classify` to a decrypted request on a host
//! whose rule names an inspector, after the policy has decided.
//!
//! It only ever tightens: a read keeps the policy's decision, a push and a
//! new pull request or comment become an ask that always shows a card, and
//! everything else that would change GitHub is refused. When the GitHub
//! token would be injected, a repository the person didn't choose for the
//! app is refused here with words Kip can show.

use crate::state::Shared;
use exeat_core::github::{classify, repo_from_path, GithubCall};
use exeat_core::{Decision, PullRequestDetails};

/// What the gate adds to the approval card and the push check.
#[derive(Debug, Clone, Default)]
pub struct Gate {
    /// The card shows this pull request.
    pub pull_request: Option<PullRequestDetails>,
    /// A push that force-updates or deletes a branch is refused.
    pub refuse_rewrites: bool,
    /// Ask even if the human chose "always allow" for this host.
    pub always_ask: bool,
}

pub const NOT_CHOSEN: &str = "Kip can't reach that repository on GitHub. Choose it for Kip on GitHub, then refresh the list in Settings.";

/// The inspector named by the exact host rule for `host`, if any.
pub fn inspector<'a>(policy: &'a exeat_core::Policy, host: &str) -> Option<&'a str> {
    policy
        .hosts
        .iter()
        .find(|rule| rule.host.eq_ignore_ascii_case(host) && !rule.inspect.is_empty())
        .map(|rule| rule.inspect.as_str())
}

pub fn apply(
    ctx: &Shared,
    host: &str,
    method: &str,
    path: &str,
    body: &[u8],
    decision: Decision,
) -> (Decision, Gate) {
    let Some(inspect) = inspector(&ctx.policy, host) else {
        return (decision, Gate::default());
    };
    let allowed = |repo: &str| ctx.github.repo_allowed(repo);
    gate(inspect, method, path, body, decision, &allowed)
}

/// The gate without the daemon, for tests.
pub fn gate(
    inspect: &str,
    method: &str,
    path: &str,
    body: &[u8],
    decision: Decision,
    repo_allowed: &dyn Fn(&str) -> Option<bool>,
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
            if details.repo.is_empty() {
                details.repo = repo_from_path(inspect, path).unwrap_or_default();
            }
            let label = if details.repo.is_empty() {
                "open a pull request".to_string()
            } else {
                format!("open a pull request in {}", details.repo)
            };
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

/// A push the card would refuse outright: a forced update or a deletion.
pub fn rewrite_reason(push: &exeat_core::PushDetails) -> Option<&'static str> {
    if push.delete {
        Some("Deleting a branch on GitHub is yours to do.")
    } else if push.forced == Some(true) {
        Some("A force push would rewrite history on GitHub, so it isn't allowed from here.")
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
        Some(repo == "shipyard-media/kip")
    }

    #[test]
    fn reads_keep_the_policy_decision() {
        let (decision, gate) = gate(
            "github-api",
            "GET",
            "/repos/shipyard-media/kip/pulls",
            b"",
            allow(),
            &chosen,
        );
        assert!(matches!(decision, Decision::Allow { .. }));
        assert!(gate.pull_request.is_none());
    }

    #[test]
    fn a_new_pull_request_asks_with_its_details_and_keeps_the_token() {
        let body =
            br#"{"title":"Fix the send button","head":"kip/fix","base":"main","body":"Bigger"}"#;
        let (decision, gate) = gate(
            "github-api",
            "POST",
            "/repos/shipyard-media/kip/pulls",
            body,
            allow(),
            &chosen,
        );
        match decision {
            Decision::Ask {
                label, injections, ..
            } => {
                assert_eq!(label, "open a pull request in shipyard-media/kip");
                assert_eq!(injections.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        let pr = gate.pull_request.unwrap();
        assert_eq!(pr.title, "Fix the send button");
        assert_eq!(pr.head, "kip/fix");
        assert!(gate.always_ask);
    }

    #[test]
    fn merging_is_refused() {
        let (decision, _) = gate(
            "github-api",
            "PUT",
            "/repos/shipyard-media/kip/pulls/3/merge",
            b"{}",
            allow(),
            &chosen,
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
        );
        assert!(matches!(decision, Decision::Allow { .. }));
    }

    #[test]
    fn a_push_always_asks_and_refuses_rewrites() {
        let (decision, gate) = gate(
            "github-git",
            "POST",
            "/shipyard-media/kip.git/git-receive-pack",
            b"",
            allow(),
            &chosen,
        );
        assert!(matches!(decision, Decision::Ask { .. }));
        assert!(gate.refuse_rewrites);
        let mut push = exeat_core::PushDetails::default();
        assert_eq!(rewrite_reason(&push), None);
        push.forced = Some(true);
        assert!(rewrite_reason(&push).is_some());
        push.forced = None;
        push.delete = true;
        assert!(rewrite_reason(&push).is_some());
    }
}
