//! GitHub's rules in a file written before the GitHub connection existed.
//!
//! Such a file lists `github.com` with no credential and doesn't list `api.github.com`, so with
//! GitHub connected a private repository still answers 404 and the API is refused, because the
//! file lists another host on the same site. [`fill_in_github`] adds what the shipped policies
//! have, when a file is loaded. The file on disk stays as it is.
//!
//! It only fills in what isn't there. A file that names the connection itself, one that doesn't
//! open `github.com`, and any rule that denies or asks stay as written. Everything added is what
//! the inspectors look at too: a push asks, and merging, deleting and force pushing are refused.

use crate::error::Result;
use crate::policy::{host_matches, load_policy_str, Action, HostRule, Policy};

/// GitHub's part of the shipped policies. A test compares it with `policies/claude.yaml`.
const SHIPPED: &str = r#"
version: 1
default: deny
secrets:
  - id: github
    kind: github-app
    env: GH_TOKEN
    also_env: ["GITHUB_TOKEN"]
    header: authorization
    prefix: "token "
    also_prefixes: ["Bearer "]
    basic_user: x-access-token
    hosts: ["github.com", "api.github.com"]
    optional: true
hosts:
  - host: github.com
    action: allow
    mitm: true
    secret: github
    credential_optional: true
    inspect: github-git
    routes:
      - suffix: /git-receive-pack
        action: ask
        label: git push
  - host: api.github.com
    action: allow
    secret: github
    credential_optional: true
    inspect: github-api
commands:
  - argv0: git
    args_prefix: ["push"]
    action: ask
    label: git push
  - argv0: git
    args_prefix: ["push", "--force"]
    action: deny
    label: git push --force
"#;

/// Whether the connection's sign-in can be added to this rule without opening anything: it lets
/// GitHub through already, with nobody's credential.
fn is_open(rule: &HostRule) -> bool {
    rule.action == Action::Allow
        && rule.secrets.is_empty()
        && rule.secret.is_none()
        && rule.inspect.is_empty()
        && rule.upstream.is_none()
        && !rule.allow_private
}

fn sign_in(rule: &mut HostRule, shipped: &HostRule) {
    rule.mitm = true;
    rule.secret.clone_from(&shipped.secret);
    rule.secrets.clone_from(&shipped.secrets);
    rule.credential_optional = true;
    rule.inspect.clone_from(&shipped.inspect);
    for route in &shipped.routes {
        if !rule.routes.iter().any(|r| r.suffix == route.suffix) {
            rule.routes.push(route.clone());
        }
    }
}

/// Adds GitHub's rules to a policy that opens `github.com` and knows nothing of the connection.
/// What was added, in words for a log. Empty when there was nothing to do.
pub fn fill_in_github(policy: &mut Policy) -> Result<Vec<String>> {
    let shipped = load_policy_str(SHIPPED)?;
    let secret = &shipped.secrets[0];
    let taken = policy.secrets.iter().any(|s| {
        s.id == secret.id
            || s.kind == secret.kind
            || std::iter::once(&s.env)
                .chain(&s.also_env)
                .any(|n| *n == secret.env || secret.also_env.contains(n))
    });
    let git = shipped.hosts.iter().find(|h| h.host == "github.com");
    let api = shipped.hosts.iter().find(|h| h.host == "api.github.com");
    let (Some(git), Some(api)) = (git, api) else {
        return Ok(Vec::new());
    };
    let Some(own) = policy.hosts.iter_mut().find(|h| h.host == git.host) else {
        return Ok(Vec::new());
    };
    if taken || !is_open(own) {
        return Ok(Vec::new());
    }
    let mut added = vec!["the GitHub sign-in for github.com".to_string()];
    sign_in(own, git);
    let mut hosts = vec![git.host.clone()];
    if let Some(own) = policy.hosts.iter_mut().find(|h| h.host == api.host) {
        if is_open(own) {
            sign_in(own, api);
            hosts.push(api.host.clone());
            added.push("the GitHub sign-in for api.github.com".into());
        }
    } else if policy
        .hosts
        .iter()
        .filter(|h| host_matches(&h.host, &api.host))
        .all(is_open)
    {
        policy.hosts.push(api.clone());
        hosts.push(api.host.clone());
        added.push("api.github.com".into());
    }
    let mut secret = secret.clone();
    secret.hosts = hosts;
    policy.secrets.push(secret);
    for rule in &shipped.commands {
        let known = policy
            .commands
            .iter()
            .any(|c| c.argv0 == rule.argv0 && c.args_prefix == rule.args_prefix);
        if !known {
            policy.commands.push(rule.clone());
            added.push(format!("the rule for \"{}\"", rule.label));
        }
    }
    policy.normalize_and_validate()?;
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::CommandRule;

    /// What the shipped policies said about GitHub before the connection.
    const BEFORE: &str = r#"
version: 1
default: deny
hosts:
  - host: pypi.org
    action: allow
  - host: github.com
    action: allow
    mitm: true
    routes:
      - suffix: /git-receive-pack
        action: ask
        label: git push
  - host: "*.githubusercontent.com"
    action: allow
    methods: ["GET", "HEAD"]
commands:
  - argv0: git
    args_prefix: ["push"]
    action: ask
    label: git push
"#;

    fn filled(text: &str) -> (Policy, Vec<String>) {
        let mut policy = load_policy_str(text).unwrap();
        let added = fill_in_github(&mut policy).unwrap();
        (policy, added)
    }

    #[test]
    fn what_it_adds_is_what_the_shipped_policy_says() {
        let now = load_policy_str(include_str!("../../../policies/claude.yaml")).unwrap();
        let (policy, added) = filled(BEFORE);
        assert_eq!(added.len(), 3, "{added:?}");
        assert_eq!(policy.secret("github"), now.secret("github"));
        for host in ["github.com", "api.github.com"] {
            let of = |p: &Policy| p.hosts.iter().find(|h| h.host == host).cloned();
            assert_eq!(of(&policy), of(&now), "{host}");
        }
        let git = |p: &Policy| -> Vec<CommandRule> {
            let mut all: Vec<_> = p
                .commands
                .iter()
                .filter(|c| c.argv0 == "git")
                .cloned()
                .collect();
            all.sort_by_key(|c| c.args_prefix.len());
            all
        };
        assert_eq!(git(&policy), git(&now));
    }

    #[test]
    fn a_current_file_and_one_that_says_no_stay_as_written() {
        for text in [
            include_str!("../../../policies/claude.yaml").to_string(),
            "version: 1\ndefault: deny\n".into(),
            BEFORE.replacen("host: github.com\n    action: allow", "host: github.com\n    action: deny", 1),
            BEFORE.replacen("host: github.com\n    action: allow", "host: github.com\n    action: ask", 1),
            format!("{BEFORE}secrets:\n  - id: mine\n    env: GITHUB_TOKEN\n    header: authorization\n    hosts: [\"x.test\"]\n"),
        ] {
            let before = load_policy_str(&text).unwrap();
            let (after, added) = filled(&text);
            assert!(added.is_empty(), "{added:?}\n{text}");
            assert_eq!(after, before);
        }
    }

    #[test]
    fn a_rule_against_the_api_holds() {
        for rule in [
            "  - host: api.github.com\n    action: deny\n",
            "  - host: \"*.github.com\"\n    action: deny\n",
        ] {
            let (policy, added) =
                filled(&BEFORE.replacen("hosts:\n", &format!("hosts:\n{rule}"), 1));
            assert_eq!(added.len(), 2, "{added:?}");
            assert_eq!(policy.secret("github").unwrap().hosts, ["github.com"]);
            let api = policy
                .hosts
                .iter()
                .filter(|h| host_matches(&h.host, "api.github.com"));
            assert!(api.clone().count() == 1 && api.clone().all(|h| h.action == Action::Deny));
        }
    }

    #[test]
    fn what_the_file_says_beside_it_stays() {
        let text = BEFORE.replacen(
            "action: ask\n        label: git push\n  - host",
            "action: deny\n        label: never\n  - host",
            1,
        );
        let (policy, _) = filled(&text);
        let git = policy
            .hosts
            .iter()
            .find(|h| h.host == "github.com")
            .unwrap();
        assert_eq!(git.routes.len(), 1);
        assert_eq!(git.routes[0].action, Action::Deny);
        assert_eq!(git.inspect, "github-git");
    }
}
