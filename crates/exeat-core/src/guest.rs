use crate::brand::{control_env_key, session_env_key};
use crate::policy::{Policy, Session};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct GuestEndpoints<'a> {
    pub http_proxy: &'a str,
    /// Path of the CA bundle as the guest will see it.
    pub ca_file: &'a str,
    pub control_url: &'a str,
}

/// Environment for the sandbox. Values are placeholders and proxy settings.
/// Real secrets are not an input, so they cannot leak from here.
pub fn guest_environment(
    policy: &Policy,
    session: &Session,
    endpoints: &GuestEndpoints<'_>,
) -> BTreeMap<String, String> {
    guest_environment_excluding(policy, session, endpoints, &BTreeSet::new())
}

/// [`guest_environment`] without the placeholders of the secrets in
/// `exclude`: credentials this run must not see (another agent credential
/// that the client would prefer, or one the host does not have).
pub fn guest_environment_excluding(
    policy: &Policy,
    session: &Session,
    endpoints: &GuestEndpoints<'_>,
    exclude: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let proxy = endpoints.http_proxy.to_string();
    env.insert("http_proxy".into(), proxy.clone());
    env.insert("https_proxy".into(), proxy.clone());
    env.insert("HTTP_PROXY".into(), proxy.clone());
    env.insert("HTTPS_PROXY".into(), proxy);
    env.insert("SSL_CERT_FILE".into(), endpoints.ca_file.into());
    env.insert("CURL_CA_BUNDLE".into(), endpoints.ca_file.into());
    env.insert("REQUESTS_CA_BUNDLE".into(), endpoints.ca_file.into());
    env.insert("GIT_SSL_CAINFO".into(), endpoints.ca_file.into());
    env.insert("NODE_EXTRA_CA_CERTS".into(), endpoints.ca_file.into());
    env.insert(session_env_key(), session.id.clone());
    env.insert(control_env_key(), endpoints.control_url.into());
    for secret in &policy.secrets {
        if exclude.contains(&secret.id) {
            continue;
        }
        if let Some(placeholder) = session.placeholder(&secret.id) {
            env.insert(secret.env.clone(), placeholder.to_string());
            for name in &secret.also_env {
                env.insert(name.clone(), placeholder.to_string());
            }
        }
    }
    env
}

/// Trust one mounted directory for git through the environment, so git in
/// the sandbox (uid 65534) works in a project folder owned by another uid.
/// Docker shows a bind mount with the host owner, and git then refuses it
/// with "detected dubious ownership". Only `dir` is trusted, not `*`: the
/// rest of the guest keeps git's ownership check.
///
/// The entry is appended after any `GIT_CONFIG_COUNT` entries already in
/// `env`. A count that is not a number is replaced, along with nothing
/// else, since git would reject the whole set anyway.
pub fn add_git_safe_directory(env: &mut BTreeMap<String, String>, dir: &str) {
    add_git_config(env, "safe.directory", dir);
}

/// One more `git config` entry through `GIT_CONFIG_COUNT`, after any there.
pub fn add_git_config(env: &mut BTreeMap<String, String>, key: &str, value: &str) {
    let index = env
        .get("GIT_CONFIG_COUNT")
        .and_then(|count| count.trim().parse::<usize>().ok())
        .unwrap_or(0);
    env.insert(format!("GIT_CONFIG_KEY_{index}"), key.into());
    env.insert(format!("GIT_CONFIG_VALUE_{index}"), value.into());
    env.insert("GIT_CONFIG_COUNT".into(), (index + 1).to_string());
}

pub fn environment_contains_secret(
    env: &BTreeMap<String, String>,
    secrets: &[impl AsRef<str>],
) -> bool {
    let flat = env
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("\n");
    secrets
        .iter()
        .any(|secret| !secret.as_ref().is_empty() && flat.contains(secret.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::load_policy_str;

    #[test]
    fn also_env_names_get_the_same_placeholder() {
        let policy = load_policy_str(
            "version: 1\nsecrets:\n  - id: openai\n    env: OPENAI_API_KEY\n    also_env: [CODEX_API_KEY]\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.openai.com]\n",
        )
        .unwrap();
        let session = Session::materialize(&policy, "ses_t").unwrap();
        let env = guest_environment(
            &policy,
            &session,
            &GuestEndpoints {
                http_proxy: "http://proxy:1",
                ca_file: "/tmp/ca",
                control_url: "http://ctl:2",
            },
        );
        let placeholder = session.placeholder("openai").unwrap();
        assert_eq!(env["OPENAI_API_KEY"], placeholder);
        assert_eq!(env["CODEX_API_KEY"], placeholder);
    }

    #[test]
    fn safe_directory_is_appended_to_existing_git_config() {
        let mut env = BTreeMap::new();
        add_git_safe_directory(&mut env, "/work");
        assert_eq!(env["GIT_CONFIG_COUNT"], "1");
        assert_eq!(env["GIT_CONFIG_KEY_0"], "safe.directory");
        assert_eq!(env["GIT_CONFIG_VALUE_0"], "/work");

        let mut env = BTreeMap::new();
        env.insert("GIT_CONFIG_COUNT".to_string(), "2".to_string());
        env.insert("GIT_CONFIG_KEY_0".to_string(), "core.pager".to_string());
        env.insert("GIT_CONFIG_VALUE_0".to_string(), "cat".to_string());
        env.insert("GIT_CONFIG_KEY_1".to_string(), "user.name".to_string());
        env.insert("GIT_CONFIG_VALUE_1".to_string(), "agent".to_string());
        add_git_safe_directory(&mut env, "/work");
        assert_eq!(env["GIT_CONFIG_COUNT"], "3");
        assert_eq!(env["GIT_CONFIG_KEY_2"], "safe.directory");
        assert_eq!(env["GIT_CONFIG_VALUE_2"], "/work");
        assert_eq!(env["GIT_CONFIG_KEY_0"], "core.pager");
    }

    #[test]
    fn guest_env_has_placeholder_only() {
        let policy = load_policy_str(
            r#"
version: 1
default: deny
secrets:
  - id: demo
    env: DEMO_API_KEY
    header: authorization
    prefix: "Bearer "
    placeholder: exeat-placeholder-demo
    hosts: ["api.demo.exeat.test"]
hosts:
  - host: api.demo.exeat.test
    action: allow
    secret: demo
"#,
        )
        .unwrap();
        let session = Session::materialize(&policy, "ses_demo").unwrap();
        let env = guest_environment(
            &policy,
            &session,
            &GuestEndpoints {
                http_proxy: "http://172.30.0.1:3128",
                ca_file: "/tmp/exeat-ca.crt",
                control_url: "http://172.30.0.1:8080",
            },
        );
        assert_eq!(
            env.get("DEMO_API_KEY").map(String::as_str),
            Some("exeat-placeholder-demo")
        );
        assert_eq!(
            env.get("EXEAT_CONTROL").map(String::as_str),
            Some("http://172.30.0.1:8080")
        );
        assert!(!environment_contains_secret(
            &env,
            &["demo-real-key-not-in-sandbox"]
        ));
    }
}
