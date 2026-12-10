use crate::brand::{control_env_key, session_env_key};
use crate::policy::{Policy, Session};
use std::collections::BTreeMap;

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
        if let Some(placeholder) = session.placeholder(&secret.id) {
            env.insert(secret.env.clone(), placeholder.to_string());
        }
    }
    env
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
