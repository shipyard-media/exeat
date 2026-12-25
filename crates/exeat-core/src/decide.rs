use crate::error::{Error, Result};
use crate::policy::{basename, host_matches, is_ip_host, Action, Policy, Session};
use serde::Serialize;

/// What the proxy should do with one network request.
///
/// Serialized JSON from this enum is the future C ABI payload. It never
/// carries a real secret. [`PlannedInjection`] names the secret id; the daemon
/// looks up the value and passes it to [`rewrite_headers`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum Decision {
    Allow {
        mitm: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        injections: Vec<PlannedInjection>,
        #[serde(skip_serializing_if = "Option::is_none")]
        upstream: Option<String>,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    Deny {
        reason: String,
    },
    Ask {
        label: String,
        reason: String,
        mitm: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        upstream: Option<String>,
        /// Credentials to add once the human approves, on a credential host.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        injections: Vec<PlannedInjection>,
        /// Set when the policy does not list the host and asks the person
        /// whether the sandbox may open this site (`unlisted_sites: ask`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        site: Option<String>,
    },
}

impl Decision {
    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow { reason, .. } => reason,
            Decision::Deny { reason } => reason,
            Decision::Ask { reason, .. } => reason,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedInjection {
    pub secret_id: String,
    pub header: String,
    pub prefix: String,
    /// Set for HTTP Basic auth: the outgoing header is
    /// `Basic base64(basic_user:secret)` and `prefix` is unused.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub basic_user: String,
}

impl PlannedInjection {
    /// The outgoing header value for this injection.
    pub fn outgoing(&self, secret: &str) -> String {
        if self.basic_user.is_empty() {
            outgoing_credential(&self.prefix, secret)
        } else {
            basic_credential(&self.basic_user, secret)
        }
    }
}

/// `Basic base64(user:password)`.
pub fn basic_credential(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        crate::b64::encode(format!("{user}:{password}").as_bytes())
    )
}

/// Every header value a request may present for `secret` with this
/// session's placeholder, with the prefix and Basic user each one maps to.
pub fn presented_forms(
    secret: &crate::policy::SecretRule,
    placeholder: &str,
) -> Vec<(String, String, String)> {
    let mut forms = vec![(
        expected_presented(&secret.prefix, placeholder),
        secret.prefix.clone(),
        String::new(),
    )];
    for prefix in &secret.also_prefixes {
        forms.push((
            expected_presented(prefix, placeholder),
            prefix.clone(),
            String::new(),
        ));
    }
    if !secret.basic_user.is_empty() {
        forms.push((
            basic_credential(&secret.basic_user, placeholder),
            String::new(),
            secret.basic_user.clone(),
        ));
    }
    forms
}

#[derive(Debug, Clone)]
pub struct NetworkRequest<'a> {
    pub destination_host: &'a str,
    pub destination_port: u16,
    pub method: &'a str,
    pub path: &'a str,
    pub host_header: Option<&'a str>,
    /// Header names must already be lowercased.
    pub headers: &'a [(String, String)],
}

#[derive(Debug, Clone)]
pub struct CommandRequest<'a> {
    pub argv0: &'a str,
    pub args: &'a [String],
}

pub fn expected_presented(prefix: &str, placeholder: &str) -> String {
    format!("{prefix}{placeholder}")
}

pub fn outgoing_credential(prefix: &str, secret: &str) -> String {
    format!("{prefix}{secret}")
}

/// Replace planned headers with real credentials.
///
/// `lookup` returns the real secret for an id. A missing secret fails closed.
pub fn rewrite_headers(
    headers: &[(String, String)],
    injections: &[PlannedInjection],
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut applied = vec![false; injections.len()];
    for (name, value) in headers {
        if let Some((idx, plan)) = injections
            .iter()
            .enumerate()
            .find(|(_, plan)| plan.header.eq_ignore_ascii_case(name))
        {
            let real = lookup(&plan.secret_id).ok_or_else(|| {
                Error::new(format!(
                    "secret '{}' is not available on the host",
                    plan.secret_id
                ))
            })?;
            out.push((plan.header.clone(), plan.outgoing(&real)));
            applied[idx] = true;
            let _ = value;
        } else {
            out.push((name.clone(), value.clone()));
        }
    }
    for (idx, plan) in injections.iter().enumerate() {
        if applied[idx] {
            continue;
        }
        let real = lookup(&plan.secret_id).ok_or_else(|| {
            Error::new(format!(
                "secret '{}' is not available on the host",
                plan.secret_id
            ))
        })?;
        out.push((plan.header.clone(), plan.outgoing(&real)));
    }
    Ok(out)
}

/// Paths the sandbox may use on the local model server. Everything else,
/// including `/api/pull`, is a model download or a change and stays on the host.
pub fn local_inference_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    if path.is_empty()
        || path.contains('%')
        || path.contains("..")
        || path.contains("//")
        || path.contains('\\')
        || path.split('/').any(|segment| segment == ".")
    {
        return false;
    }
    const NAMED: &[&str] = &[
        "/api/version",
        "/api/tags",
        "/api/show",
        "/api/chat",
        "/api/generate",
    ];
    if NAMED
        .iter()
        .any(|allowed| path == *allowed || path.starts_with(&format!("{allowed}/")))
    {
        return true;
    }
    path.starts_with("/api/embed") || path == "/v1" || path.starts_with("/v1/")
}

/// `ollama` is exactly 127.0.0.1:11434. `ollama://127.0.0.1:port` is that one port.
fn ollama_endpoint(upstream: &str) -> Option<u16> {
    if upstream == "ollama" {
        return Some(11434);
    }
    let rest = upstream.strip_prefix("ollama://")?;
    let (host, port) = rest.rsplit_once(':')?;
    if host != "127.0.0.1" && host != "localhost" {
        return None;
    }
    port.parse().ok()
}

fn ollama_rejection(upstream: Option<&str>, port: u16) -> Option<String> {
    let upstream = upstream?;
    if upstream != "ollama" && !upstream.starts_with("ollama://") {
        return None;
    }
    match ollama_endpoint(upstream) {
        Some(allowed) if port == allowed => None,
        Some(allowed) => Some(format!(
            "ollama policy allows only 127.0.0.1:{allowed} (got port {port})"
        )),
        None => Some("ollama upstream must be 127.0.0.1".into()),
    }
}

fn ollama_loopback(upstream: Option<&str>) -> Option<String> {
    let port = ollama_endpoint(upstream?)?;
    Some(format!("http://127.0.0.1:{port}"))
}

pub fn decide_network(policy: &Policy, session: &Session, req: &NetworkRequest<'_>) -> Decision {
    let host = req
        .destination_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let method = req.method.to_ascii_uppercase();

    if let Some(header_host) = req.host_header {
        let header_host = header_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !header_host.is_empty() && header_host != host {
            return Decision::Deny {
                reason: format!("host header '{header_host}' does not match destination '{host}'"),
            };
        }
    }

    if is_ip_host(&host) {
        return match policy.hosts.iter().find(|rule| rule.host == host) {
            Some(rule) if rule.action == Action::Allow => {
                if let Some(reason) =
                    ollama_rejection(rule.upstream.as_deref(), req.destination_port)
                {
                    return Decision::Deny { reason };
                }
                if ollama_endpoint(rule.upstream.as_deref().unwrap_or("")).is_some()
                    && method == "CONNECT"
                {
                    return Decision::Deny {
                        reason:
                            "the local model server is not a tunnel; the proxy has to see the path"
                                .into(),
                    };
                }
                if ollama_endpoint(rule.upstream.as_deref().unwrap_or("")).is_some()
                    && !local_inference_path(req.path)
                {
                    return Decision::Deny {
                        reason: format!(
                            "the sandbox may not use {} on the local model server; downloading or changing models stays on the host",
                            req.path
                        ),
                    };
                }
                Decision::Allow {
                    mitm: rule.mitm,
                    injections: Vec::new(),
                    upstream: ollama_loopback(rule.upstream.as_deref()).or(rule.upstream.clone()),
                    reason: format!("allow listed ip {host}"),
                    label: None,
                }
            }
            Some(rule) if rule.action == Action::Ask => Decision::Ask {
                label: format!("connect {host}"),
                reason: "ip literal requires approval".into(),
                mitm: rule.mitm,
                upstream: rule.upstream.clone(),
                injections: Vec::new(),
                site: None,
            },
            _ => Decision::Deny {
                reason: format!("ip literal '{host}' is not allow-listed"),
            },
        };
    }

    let Some(rule) = best_host_rule(policy, &host) else {
        return fallback_decision(policy, &host, req.destination_port);
    };

    if !rule.secrets.is_empty() && req.destination_port != 443 {
        return Decision::Deny {
            reason: format!(
                "credential host '{host}' is only reachable on port 443 (got {})",
                req.destination_port
            ),
        };
    }

    if !rule.methods.is_empty()
        && !method.is_empty()
        && method != "CONNECT"
        && !rule.methods.iter().any(|item| item == &method)
    {
        return Decision::Deny {
            reason: format!("method {method} is not allowed for {host}"),
        };
    }

    let (action, label) = match best_route(rule, req.path, &method) {
        Some(route) => (route.action, route.label.clone()),
        None => (rule.action, String::new()),
    };

    if let Some(reason) = placeholder_misuse(policy, session, &rule.secrets, &host, req.headers) {
        return Decision::Deny { reason };
    }

    // CONNECT has no application headers yet. Decide the host, then check
    // credentials on the decrypted request.
    if method == "CONNECT" {
        return match action {
            Action::Deny => Decision::Deny {
                reason: format!("{host} is denied by policy"),
            },
            Action::Ask => Decision::Ask {
                label: if label.is_empty() {
                    format!("connect {host}")
                } else {
                    label
                },
                reason: format!("policy asks before contacting {host}"),
                mitm: rule.mitm || !rule.secrets.is_empty(),
                upstream: rule.upstream.clone(),
                injections: Vec::new(),
                site: None,
            },
            Action::Allow => Decision::Allow {
                mitm: rule.mitm || !rule.secrets.is_empty(),
                injections: Vec::new(),
                upstream: rule.upstream.clone(),
                reason: format!("intercept {host}"),
                label: None,
            },
        };
    }

    match action {
        Action::Deny => Decision::Deny {
            reason: format!("{host} is denied by policy"),
        },
        Action::Ask => {
            // On a credential host the approved request still needs its
            // credential, checked now so a wrong one is refused before
            // anyone is asked.
            let injections = if rule.secrets.is_empty() {
                Vec::new()
            } else {
                match credential_decision(policy, session, rule, &host, req.headers) {
                    Decision::Allow { injections, .. } => injections,
                    deny => return deny,
                }
            };
            Decision::Ask {
                label: if label.is_empty() {
                    format!("connect {host}")
                } else {
                    label
                },
                reason: format!("policy asks before contacting {host}"),
                mitm: rule.mitm || !rule.secrets.is_empty(),
                upstream: rule.upstream.clone(),
                injections,
                site: None,
            }
        }
        Action::Allow => {
            if !rule.secrets.is_empty() {
                credential_decision(policy, session, rule, &host, req.headers)
            } else {
                Decision::Allow {
                    mitm: rule.mitm,
                    injections: Vec::new(),
                    upstream: rule.upstream.clone(),
                    reason: format!("allow {host}"),
                    label: if label.is_empty() { None } else { Some(label) },
                }
            }
        }
    }
}

/// A credential host: inject the secret whose exact placeholder the request
/// presents in that secret's header. A placeholder in the wrong form, or
/// none, is denied and nothing is injected.
fn credential_decision(
    policy: &Policy,
    session: &Session,
    rule: &crate::policy::HostRule,
    host: &str,
    headers: &[(String, String)],
) -> Decision {
    let mut mismatch: Option<String> = None;
    let mut any_credential_header = false;
    for secret_id in &rule.secrets {
        let Some(secret) = policy.secret(secret_id) else {
            return Decision::Deny {
                reason: format!("unknown secret '{secret_id}'"),
            };
        };
        let presented = header_value(headers, &secret.header);
        any_credential_header |= presented.is_some();
        let Some(placeholder) = session.placeholder(secret_id) else {
            continue;
        };
        let Some(value) = presented else {
            continue;
        };
        if let Some((_, prefix, basic_user)) = presented_forms(secret, placeholder)
            .into_iter()
            .find(|(form, _, _)| form == value)
        {
            return Decision::Allow {
                mitm: true,
                injections: vec![PlannedInjection {
                    secret_id: secret_id.clone(),
                    header: secret.header.clone(),
                    prefix,
                    basic_user,
                }],
                upstream: rule.upstream.clone(),
                reason: format!("allow {host} with credential injection"),
                label: None,
            };
        }
        if mismatch.is_none() {
            mismatch = Some(secret_id.clone());
        }
    }
    if rule.credential_optional && !any_credential_header {
        return Decision::Allow {
            mitm: true,
            injections: Vec::new(),
            upstream: rule.upstream.clone(),
            reason: format!("allow {host} without a credential"),
            label: None,
        };
    }
    let ids = rule.secrets.join("' or '");
    match mismatch {
        Some(id) => Decision::Deny {
            reason: format!("credential placeholder mismatch for secret '{id}'"),
        },
        None => Decision::Deny {
            reason: format!("credential placeholder missing for secret '{ids}'"),
        },
    }
}

pub fn decide_command(policy: &Policy, req: &CommandRequest<'_>) -> Decision {
    let argv0 = basename(req.argv0).to_ascii_lowercase();
    let mut best: Option<&crate::policy::CommandRule> = None;
    for rule in &policy.commands {
        if rule.argv0 != argv0 || rule.args_prefix.len() > req.args.len() {
            continue;
        }
        if rule
            .args_prefix
            .iter()
            .zip(req.args.iter())
            .all(|(want, got)| want == got)
        {
            let replace = match best {
                None => true,
                Some(current) => rule.args_prefix.len() >= current.args_prefix.len(),
            };
            if replace {
                best = Some(rule);
            }
        }
    }
    match best {
        None => Decision::Allow {
            mitm: false,
            injections: Vec::new(),
            upstream: None,
            reason: format!("no command rule for {argv0}"),
            label: None,
        },
        Some(rule) => match rule.action {
            Action::Allow => Decision::Allow {
                mitm: false,
                injections: Vec::new(),
                upstream: None,
                reason: format!("command {} allowed", rule.label),
                label: Some(rule.label.clone()),
            },
            Action::Deny => Decision::Deny {
                reason: format!("command {} is denied", rule.label),
            },
            Action::Ask => Decision::Ask {
                label: rule.label.clone(),
                reason: format!("policy asks before {}", rule.label),
                mitm: false,
                upstream: None,
                injections: Vec::new(),
                site: None,
            },
        },
    }
}

/// Whether the policy already lists a host on the same site as `host`
/// (`auth.x.ai` and `foo.x.ai` are both on `x.ai`). Such a site is the
/// policy's to decide: an unlisted host on it is refused, never asked about
/// or opened as an allowed site, so a sign-in or account host next to a
/// credential host can't be opened by a click.
fn site_is_listed(policy: &Policy, site: &str) -> bool {
    policy.hosts.iter().any(|rule| {
        let listed = rule.host.strip_prefix("*.").unwrap_or(&rule.host);
        crate::site::site_of(listed).is_some_and(|other| other == site)
    })
}

fn fallback_decision(policy: &Policy, host: &str, port: u16) -> Decision {
    if policy.fallback == Action::Deny
        && !crate::site::site_of(host).is_some_and(|site| site_is_listed(policy, &site))
    {
        if let Some(site) = policy
            .allowed_sites
            .iter()
            .find(|site| crate::site::site_matches(site, host))
        {
            if port == 80 || port == 443 {
                return Decision::Allow {
                    mitm: false,
                    injections: Vec::new(),
                    upstream: None,
                    reason: format!("{site} is a site the person allowed"),
                    label: None,
                };
            }
        }
        if port == 80 || port == 443 {
            match (policy.new_sites(), crate::site::site_of(host)) {
                (Action::Ask, Some(site)) => {
                    return Decision::Ask {
                        label: format!("open {site}"),
                        reason: format!("{host} is not listed; asking before opening {site}"),
                        mitm: false,
                        upstream: None,
                        site: Some(site),
                        injections: Vec::new(),
                    };
                }
                (Action::Allow, Some(site)) => {
                    return Decision::Allow {
                        mitm: false,
                        injections: Vec::new(),
                        upstream: None,
                        reason: format!("{site} is open: the person allows any site"),
                        label: None,
                    };
                }
                _ => {}
            }
        }
    }
    match policy.fallback {
        Action::Allow => Decision::Allow {
            mitm: false,
            injections: Vec::new(),
            upstream: None,
            reason: format!("default allow for {host}"),
            label: None,
        },
        Action::Ask => Decision::Ask {
            label: format!("connect {host}"),
            reason: format!("default ask for {host}"),
            mitm: false,
            upstream: None,
            injections: Vec::new(),
            site: None,
        },
        Action::Deny => Decision::Deny {
            reason: format!("{host} is not on the allow list"),
        },
    }
}

pub fn best_host_rule<'a>(policy: &'a Policy, host: &str) -> Option<&'a crate::policy::HostRule> {
    policy
        .hosts
        .iter()
        .find(|rule| rule.host == host)
        .or_else(|| {
            policy
                .hosts
                .iter()
                .filter(|rule| rule.host.starts_with("*.") && host_matches(&rule.host, host))
                .min_by_key(|rule| std::cmp::Reverse(rule.host.len()))
        })
}

fn best_route<'a>(
    rule: &'a crate::policy::HostRule,
    path: &str,
    method: &str,
) -> Option<&'a crate::policy::RouteRule> {
    let mut best = None;
    let mut best_score = -1isize;
    for route in &rule.routes {
        if !route.methods.is_empty()
            && !method.is_empty()
            && method != "CONNECT"
            && !route.methods.iter().any(|item| item == method)
        {
            continue;
        }
        let score = if !route.suffix.is_empty() && path.ends_with(&route.suffix) {
            route.suffix.len() as isize
        } else if !route.prefix_path.is_empty() && path.starts_with(&route.prefix_path) {
            route.prefix_path.len() as isize
        } else {
            -1
        };
        if score > best_score {
            best = Some(route);
            best_score = score;
        }
    }
    best
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn placeholder_misuse(
    policy: &Policy,
    session: &Session,
    bound_secrets: &[String],
    host: &str,
    headers: &[(String, String)],
) -> Option<String> {
    for secret in &policy.secrets {
        let Some(placeholder) = session.placeholder(&secret.id) else {
            continue;
        };
        if placeholder.is_empty() {
            continue;
        }
        let forms = presented_forms(secret, placeholder);
        let bound = bound_secrets.iter().any(|id| id == &secret.id)
            && secret
                .hosts
                .iter()
                .any(|pattern| host_matches(pattern, host));
        for (name, value) in headers {
            if !value_carries_placeholder(value, placeholder, &forms) {
                continue;
            }
            if bound
                && name.eq_ignore_ascii_case(&secret.header)
                && forms.iter().any(|(form, _, _)| form == value)
            {
                continue;
            }
            return Some(format!(
                "credential placeholder for '{}' was presented to {host} in a header that is not the bound credential",
                secret.id
            ));
        }
    }
    None
}

fn value_carries_placeholder(
    value: &str,
    placeholder: &str,
    forms: &[(String, String, String)],
) -> bool {
    if forms.iter().any(|(form, _, _)| form == value) || value.contains(placeholder) {
        return true;
    }
    // A placeholder hidden in Basic auth is still a placeholder.
    let trimmed = value.trim();
    trimmed
        .as_bytes()
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"basic "))
        && crate::b64::decode(trimmed[6..].trim())
            .map(|raw| String::from_utf8_lossy(&raw).contains(placeholder))
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::load_policy_str;

    #[test]
    fn unicode_header_crossing_basic_prefix_boundary_is_safe() {
        assert!(!value_carries_placeholder("abcdeéxyz", "placeholder", &[]));
    }

    fn policy() -> (Policy, Session) {
        let yaml = r#"
version: 1
default: deny
secrets:
  - id: demo
    env: DEMO_API_KEY
    header: authorization
    prefix: "Bearer "
    placeholder: exeat-placeholder-demo
    hosts: ["api.demo.exeat.test"]
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    placeholder: exeat-placeholder-anthropic
    hosts: ["api.anthropic.com"]
hosts:
  - host: api.demo.exeat.test
    action: allow
    secret: demo
    upstream: mock
  - host: api.anthropic.com
    action: allow
    secret: anthropic
  - host: registry.npmjs.org
    action: allow
    methods: ["GET", "HEAD"]
  - host: github.com
    action: allow
    mitm: true
    routes:
      - suffix: /git-receive-pack
        action: ask
        label: git push
  - host: "*.githubusercontent.com"
    action: allow
  - host: git.demo.exeat.test
    action: allow
    upstream: git
    routes:
      - suffix: /git-receive-pack
        action: ask
        label: git push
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
        let policy = load_policy_str(yaml).unwrap();
        let session = Session::materialize(&policy, "ses_test").unwrap();
        (policy, session)
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_ascii_lowercase(), (*v).to_string()))
            .collect()
    }

    const CLAUDE: &str = r#"
version: 1
default: deny
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
    auth: ["anthropic-alt", "anthropic"]
secrets:
  - id: anthropic-alt
    kind: api-key
    env: ANTHROPIC_ALT_KEY
    header: authorization
    prefix: "Bearer "
    hosts: ["api.anthropic.com"]
    optional: true
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: ["api.anthropic.com"]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secrets: ["anthropic-alt", "anthropic"]
  - host: platform.claude.com
    action: allow
  - host: claude.ai
    action: allow
"#;

    fn ask(policy: &Policy, session: &Session, host: &str, headers: &[(&str, String)]) -> Decision {
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        decide_network(
            policy,
            session,
            &NetworkRequest {
                destination_host: host,
                destination_port: 443,
                method: "POST",
                path: "/v1/messages",
                host_header: Some(host),
                headers: &headers,
            },
        )
    }

    #[test]
    fn grok_gets_its_key_on_api_x_ai_and_nowhere_else() {
        let policy = load_policy_str(include_str!("../../../policies/grok.yaml")).unwrap();
        let session = Session::materialize(&policy, "ses_t").unwrap();
        let key = session.placeholder("xai").unwrap().to_string();
        assert_eq!(
            policy.agent("grok").unwrap().effective_prompt_args("grok"),
            vec!["-p"]
        );
        match ask(
            &policy,
            &session,
            "api.x.ai",
            &[("authorization", format!("Bearer {key}"))],
        ) {
            Decision::Allow { injections, .. } => {
                assert_eq!(injections[0].secret_id, "xai");
                assert_eq!(injections[0].prefix, "Bearer ");
            }
            other => panic!("{other:?}"),
        }
        // The sign-in host is denied outright, so it is never offered as a
        // site to open. The daemon refreshes the subscription itself,
        // outside the sandbox. Other grok hosts that aren't listed are never
        // allowed, only asked about as unlisted sites.
        assert!(matches!(
            ask(&policy, &session, "auth.x.ai", &[]),
            Decision::Deny { .. }
        ));
        for host in ["code.grok.com", "x.ai"] {
            assert!(
                !matches!(ask(&policy, &session, host, &[]), Decision::Allow { .. }),
                "{host}"
            );
        }
        // The key never goes to the subscription host.
        assert!(matches!(
            ask(
                &policy,
                &session,
                "cli-chat-proxy.grok.com",
                &[("authorization", format!("Bearer {key}"))]
            ),
            Decision::Deny { .. }
        ));
        // The key placeholder in the wrong header, or without Bearer: refused.
        assert!(matches!(
            ask(&policy, &session, "api.x.ai", &[("x-api-key", key.clone())]),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            ask(&policy, &session, "api.x.ai", &[("authorization", key)]),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn a_grok_subscription_goes_to_grok_s_session_host_and_nowhere_else() {
        let policy = load_policy_str(include_str!("../../../policies/grok.yaml")).unwrap();
        let session = Session::materialize(&policy, "ses_t").unwrap();
        let token = session
            .placeholder("grok-subscription")
            .unwrap()
            .to_string();
        assert_eq!(
            policy
                .secret("grok-subscription")
                .unwrap()
                .credential_kind(),
            "grok-subscription"
        );
        assert_eq!(
            policy.agent("grok").unwrap().auth,
            vec!["grok-subscription".to_string(), "xai".to_string()]
        );
        match ask(
            &policy,
            &session,
            "cli-chat-proxy.grok.com",
            &[("authorization", format!("Bearer {token}"))],
        ) {
            Decision::Allow { injections, .. } => {
                assert_eq!(injections.len(), 1);
                assert_eq!(injections[0].secret_id, "grok-subscription");
                assert_eq!(injections[0].header, "authorization");
                assert_eq!(injections[0].prefix, "Bearer ");
            }
            other => panic!("{other:?}"),
        }
        // Not to the API host, not to the sign-in host, not in another header.
        for host in ["api.x.ai", "auth.x.ai", "code.grok.com"] {
            assert!(
                matches!(
                    ask(
                        &policy,
                        &session,
                        host,
                        &[("authorization", format!("Bearer {token}"))]
                    ),
                    Decision::Deny { .. }
                ),
                "{host}"
            );
        }
        assert!(matches!(
            ask(
                &policy,
                &session,
                "cli-chat-proxy.grok.com",
                &[("x-api-key", token)]
            ),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn agy_gets_its_gemini_key_on_google_s_api_and_nowhere_else() {
        let policy = load_policy_str(include_str!("../../../policies/agy.yaml")).unwrap();
        let session = Session::materialize(&policy, "ses_t").unwrap();
        let key = session.placeholder("gemini").unwrap().to_string();
        assert_eq!(
            policy.agent("agy").unwrap().effective_prompt_args("agy"),
            vec!["-p"]
        );
        assert_eq!(
            policy.agent("agy").unwrap().command,
            vec!["agy", "--dangerously-skip-permissions"]
        );
        match ask(
            &policy,
            &session,
            "generativelanguage.googleapis.com",
            &[("x-goog-api-key", key.clone())],
        ) {
            Decision::Allow { injections, .. } => {
                assert_eq!(injections[0].secret_id, "gemini");
                assert_eq!(injections[0].header, "x-goog-api-key");
            }
            other => panic!("{other:?}"),
        }
        for host in ["oauth2.googleapis.com", "accounts.google.com"] {
            assert!(
                matches!(
                    ask(&policy, &session, host, &[("x-goog-api-key", key.clone())]),
                    Decision::Deny { .. }
                ),
                "{host}"
            );
        }
        assert!(
            !matches!(
                ask(&policy, &session, "api.x.ai", &[("x-goog-api-key", key)]),
                Decision::Allow { .. }
            ),
            "api.x.ai"
        );
    }

    #[test]
    fn a_codex_access_token_reaches_only_codex_routes() {
        let policy = load_policy_str(include_str!("../../../policies/codex.yaml")).unwrap();
        let session = Session::materialize(&policy, "ses_t").unwrap();
        let token = session
            .placeholder("codex-access-token")
            .unwrap()
            .to_string();
        // Codex reads CODEX_ACCESS_TOKEN as a workspace token only with `at-`.
        assert!(token.starts_with("at-"), "{token}");
        assert!(!session.placeholder("openai").unwrap().starts_with("at-"));
        assert_eq!(
            policy.agent("codex").unwrap().auth,
            vec!["codex-access-token".to_string(), "openai".to_string()]
        );
        let bearer = format!("Bearer {token}");
        let at = |host: &str, method: &str, path: &str, auth: &str| {
            let headers = vec![("authorization".to_string(), auth.to_string())];
            decide_network(
                &policy,
                &session,
                &NetworkRequest {
                    destination_host: host,
                    destination_port: 443,
                    method,
                    path,
                    host_header: Some(host),
                    headers: &headers,
                },
            )
        };
        for (host, method, path) in [
            ("chatgpt.com", "POST", "/backend-api/codex/responses"),
            (
                "chatgpt.com",
                "GET",
                "/backend-api/codex/models?client_version=1",
            ),
            ("chatgpt.com", "GET", "/backend-api/wham/usage"),
            (
                "auth.openai.com",
                "GET",
                "/api/accounts/v1/user-auth-credential/whoami",
            ),
        ] {
            match at(host, method, path, &bearer) {
                Decision::Allow { injections, .. } => {
                    assert_eq!(injections.len(), 1, "{host}{path}");
                    assert_eq!(injections[0].secret_id, "codex-access-token");
                    assert_eq!(injections[0].prefix, "Bearer ");
                }
                other => panic!("{host}{path}: {other:?}"),
            }
        }
        for (host, method, path) in [
            ("chatgpt.com", "POST", "/backend-api/conversation"),
            ("chatgpt.com", "GET", "/backend-api/me"),
            (
                "chatgpt.com",
                "POST",
                "/backend-api/wham/remote/control/server",
            ),
            ("chatgpt.com", "DELETE", "/backend-api/codex/responses"),
            ("auth.openai.com", "POST", "/oauth/token"),
            ("auth.openai.com", "GET", "/api/accounts/me"),
            ("api.openai.com", "POST", "/v1/responses"),
        ] {
            assert!(
                matches!(at(host, method, path, &bearer), Decision::Deny { .. }),
                "{method} {host}{path}"
            );
        }
        // A site the codex policy doesn't list at all may be asked about, but
        // is never allowed with the token: nothing is injected there.
        assert!(!matches!(
            at("api.x.ai", "POST", "/v1/responses", &bearer),
            Decision::Allow { .. }
        ));
        // The API key never goes to chatgpt.com.
        let key = format!("Bearer {}", session.placeholder("openai").unwrap());
        assert!(matches!(
            at("chatgpt.com", "POST", "/backend-api/codex/responses", &key),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn a_host_can_take_either_of_two_credentials() {
        let policy = load_policy_str(CLAUDE).unwrap();
        let session = Session::materialize(&policy, "ses_t").unwrap();
        let oauth = session.placeholder("anthropic-alt").unwrap().to_string();
        let key = session.placeholder("anthropic").unwrap().to_string();
        assert_eq!(
            policy.secret("anthropic-alt").unwrap().credential_kind(),
            "api-key"
        );
        assert_eq!(
            policy.secret("anthropic").unwrap().credential_kind(),
            "api-key"
        );

        // The alternate key as a bearer.
        match ask(
            &policy,
            &session,
            "api.anthropic.com",
            &[
                ("authorization", format!("Bearer {oauth}")),
                ("anthropic-beta", "oauth-2025-04-20".into()),
            ],
        ) {
            Decision::Allow { injections, .. } => {
                assert_eq!(injections.len(), 1);
                assert_eq!(injections[0].secret_id, "anthropic-alt");
                assert_eq!(injections[0].header, "authorization");
                assert_eq!(injections[0].prefix, "Bearer ");
            }
            other => panic!("{other:?}"),
        }
        // The API key in x-api-key.
        match ask(
            &policy,
            &session,
            "api.anthropic.com",
            &[("x-api-key", key.clone())],
        ) {
            Decision::Allow { injections, .. } => assert_eq!(injections[0].secret_id, "anthropic"),
            other => panic!("{other:?}"),
        }
        // No placeholder: nothing is injected (the request is refused).
        assert!(matches!(
            ask(
                &policy,
                &session,
                "api.anthropic.com",
                &[("anthropic-beta", "x".into())]
            ),
            Decision::Deny { .. }
        ));
        // The token placeholder without "Bearer ", or in the key header: refused.
        assert!(matches!(
            ask(
                &policy,
                &session,
                "api.anthropic.com",
                &[("authorization", oauth.clone())]
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            ask(
                &policy,
                &session,
                "api.anthropic.com",
                &[("x-api-key", oauth.clone())]
            ),
            Decision::Deny { .. }
        ));
        // The refresh and web hosts never get a credential, and a placeholder
        // sent there is refused outright.
        for host in ["platform.claude.com", "claude.ai"] {
            match ask(&policy, &session, host, &[]) {
                Decision::Allow { injections, .. } => assert!(injections.is_empty()),
                other => panic!("{host}: {other:?}"),
            }
            assert!(matches!(
                ask(
                    &policy,
                    &session,
                    host,
                    &[("authorization", format!("Bearer {oauth}"))]
                ),
                Decision::Deny { .. }
            ));
        }
    }

    #[test]
    fn auth_selection_prefers_the_first_configured() {
        let policy = load_policy_str(CLAUDE).unwrap();
        let agent = policy.agent("claude").unwrap();
        let both = |_: &str| true;
        let key_only = |id: &str| id == "anthropic";
        let none = |_: &str| false;
        assert_eq!(
            crate::policy::select_auth(agent, both, None)
                .unwrap()
                .as_deref(),
            Some("anthropic-alt")
        );
        assert_eq!(
            crate::policy::select_auth(agent, key_only, None)
                .unwrap()
                .as_deref(),
            Some("anthropic")
        );
        assert_eq!(crate::policy::select_auth(agent, none, None).unwrap(), None);
        assert_eq!(
            crate::policy::select_auth(agent, both, Some("anthropic"))
                .unwrap()
                .as_deref(),
            Some("anthropic")
        );
        assert!(crate::policy::select_auth(agent, key_only, Some("anthropic-alt")).is_err());
        assert!(crate::policy::select_auth(agent, both, Some("openai")).is_err());
        assert!(load_policy_str(&CLAUDE.replace("kind: api-key", "kind: magic")).is_err());
        assert!(load_policy_str(&CLAUDE.replace(
            "auth: [\"anthropic-alt\", \"anthropic\"]",
            "auth: [\"nope\"]"
        ))
        .is_err());
        // `secret:` alone still loads, and becomes the first of `secrets`.
        let single = load_policy_str(
            "version: 1\nsecrets:\n  - id: a\n    env: A_KEY\n    header: x-api-key\n    hosts: [a.example.com]\nhosts:\n  - host: a.example.com\n    action: allow\n    secret: a\n",
        )
        .unwrap();
        assert_eq!(single.hosts[0].secrets, vec!["a"]);
        assert_eq!(single.hosts[0].secret.as_deref(), Some("a"));
    }

    #[test]
    fn a_claude_oauth_only_host_denies_raw_tokens_on_any_port() {
        let policy = load_policy_str(
            r#"
version: 1
default: deny
secrets:
  - id: claude-subscription
    kind: claude-subscription
    env: CLAUDE_CODE_OAUTH_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: [api.anthropic.com]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secret: claude-subscription
"#,
        )
        .unwrap();
        let session = Session::materialize(&policy, "ses_oauth").unwrap();
        let headers = [(
            "authorization".into(),
            "Bearer sk-ant-oat01-sandbox-supplied".into(),
        )];
        for port in [443, 8443] {
            let decision = decide_network(
                &policy,
                &session,
                &NetworkRequest {
                    destination_host: "api.anthropic.com",
                    destination_port: port,
                    method: "POST",
                    path: "/v1/messages",
                    host_header: Some("api.anthropic.com"),
                    headers: &headers,
                },
            );
            assert!(
                matches!(decision, Decision::Deny { .. }),
                "port {port}: {decision:?}"
            );
        }
    }

    #[test]
    fn ollama_is_only_one_loopback_port() {
        let policy = load_policy_str(
            r#"
version: 1
default: deny
hosts:
  - host: 127.0.0.1
    action: allow
    upstream: ollama
"#,
        )
        .unwrap();
        let session = Session::materialize(&policy, "ses").unwrap();
        let empty = Vec::new();
        let allow = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "127.0.0.1",
                destination_port: 11434,
                method: "POST",
                path: "/api/chat",
                host_header: None,
                headers: &empty,
            },
        );
        match allow {
            Decision::Allow { upstream, .. } => {
                assert_eq!(upstream.as_deref(), Some("http://127.0.0.1:11434"));
            }
            other => panic!("expected allow, got {other:?}"),
        }
        let other_port = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "127.0.0.1",
                destination_port: 22,
                method: "CONNECT",
                path: "",
                host_header: None,
                headers: &empty,
            },
        );
        assert!(other_port.reason().contains("11434"));
        let other_host = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "10.0.0.1",
                destination_port: 11434,
                method: "CONNECT",
                path: "",
                host_header: None,
                headers: &empty,
            },
        );
        assert!(matches!(other_host, Decision::Deny { .. }));
    }

    #[test]
    fn the_sandbox_cannot_pull_or_change_a_local_model() {
        let policy = load_policy_str(
            r#"
version: 1
default: deny
hosts:
  - host: 127.0.0.1
    action: allow
    upstream: ollama
"#,
        )
        .unwrap();
        let session = Session::materialize(&policy, "ses").unwrap();
        let empty = Vec::new();
        let decide = |method: &str, path: &str| {
            decide_network(
                &policy,
                &session,
                &NetworkRequest {
                    destination_host: "127.0.0.1",
                    destination_port: 11434,
                    method,
                    path,
                    host_header: None,
                    headers: &empty,
                },
            )
        };
        for path in [
            "/api/version",
            "/api/tags",
            "/api/show",
            "/api/chat",
            "/api/generate",
            "/api/embed",
            "/api/embeddings",
            "/v1/models",
            "/v1/chat/completions",
            "/v1/messages",
            "/v1/responses",
        ] {
            assert!(
                matches!(decide("POST", path), Decision::Allow { .. }),
                "{path} should be allowed"
            );
        }
        for path in [
            "",
            "/api/tags/../pull",
            "/api/./tags",
            "/api//tags",
            "/api/tags%2fchat",
            "/api\\tags",
            "/API/pull",
            "/Api/tags",
        ] {
            assert!(
                matches!(decide("POST", path), Decision::Deny { .. }),
                "{path} should be denied"
            );
        }
        for path in [
            "/api/pull",
            "/api/push",
            "/api/delete",
            "/api/create",
            "/api/copy",
            "/api/blobs/sha256:abc",
        ] {
            let decision = decide("POST", path);
            assert!(
                matches!(decision, Decision::Deny { .. }),
                "{path} should be denied: {decision:?}"
            );
            assert!(
                decision.reason().contains("downloading or changing models"),
                "{}",
                decision.reason()
            );
        }
    }

    #[test]
    fn denies_unknown_host_and_ip_literals() {
        let (mut policy, session) = policy();
        policy.unlisted_sites = Some(Action::Deny);
        let empty = Vec::new();
        let denied = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "example.com",
                destination_port: 443,
                method: "CONNECT",
                path: "",
                host_header: None,
                headers: &empty,
            },
        );
        assert!(matches!(denied, Decision::Deny { .. }));
        assert!(denied.reason().contains("not on the allow list"));
        let ip = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "1.2.3.4",
                destination_port: 443,
                method: "CONNECT",
                path: "",
                host_header: None,
                headers: &empty,
            },
        );
        assert!(matches!(ip, Decision::Deny { .. }));
    }

    #[test]
    fn injects_only_when_placeholder_matches_bound_host() {
        let (policy, session) = policy();
        let good = headers(&[("authorization", "Bearer exeat-placeholder-demo")]);
        let allow = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "api.demo.exeat.test",
                destination_port: 443,
                method: "GET",
                path: "/v1/ping",
                host_header: Some("api.demo.exeat.test"),
                headers: &good,
            },
        );
        match allow {
            Decision::Allow { injections, .. } => {
                assert_eq!(injections.len(), 1);
                assert_eq!(injections[0].secret_id, "demo");
            }
            other => panic!("expected allow, got {other:?}"),
        }
        let npm = headers(&[("authorization", "Bearer exeat-placeholder-demo")]);
        let leaked = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "registry.npmjs.org",
                destination_port: 443,
                method: "GET",
                path: "/left-pad",
                host_header: None,
                headers: &npm,
            },
        );
        assert!(matches!(leaked, Decision::Deny { .. }), "{leaked:?}");
    }

    #[test]
    fn rewrite_swaps_only_the_planned_header() {
        let headers = headers(&[
            ("authorization", "Bearer exeat-placeholder-demo"),
            ("accept", "application/json"),
        ]);
        let plan = vec![PlannedInjection {
            secret_id: "demo".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            basic_user: String::new(),
        }];
        let lookup = |id: &str| (id == "demo").then(|| "demo-real-key".to_string());
        let out = rewrite_headers(&headers, &plan, &lookup).unwrap();
        assert_eq!(out[0].1, "Bearer demo-real-key");
        assert_eq!(out[1].1, "application/json");
        let wrong = rewrite_headers(&headers, &[], &lookup).unwrap();
        assert!(wrong
            .iter()
            .all(|(_, value)| value != "Bearer demo-real-key"));
    }

    #[test]
    fn git_push_path_asks_and_fetch_is_allowed() {
        let (policy, session) = policy();
        let empty = Vec::new();
        let push = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "git.demo.exeat.test",
                destination_port: 80,
                method: "POST",
                path: "/repo.git/git-receive-pack",
                host_header: Some("git.demo.exeat.test"),
                headers: &empty,
            },
        );
        match push {
            Decision::Ask { label, .. } => assert_eq!(label, "git push"),
            other => panic!("expected ask, got {other:?}"),
        }
        let fetch = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "git.demo.exeat.test",
                destination_port: 80,
                method: "POST",
                path: "/repo.git/git-upload-pack",
                host_header: None,
                headers: &empty,
            },
        );
        assert!(matches!(fetch, Decision::Allow { .. }), "{fetch:?}");
    }

    #[test]
    fn command_rules_distinguish_force_push() {
        let (policy, _) = policy();
        let push_args = vec!["push".into(), "origin".into(), "main".into()];
        let push = decide_command(
            &policy,
            &CommandRequest {
                argv0: "/usr/bin/git",
                args: &push_args,
            },
        );
        assert!(matches!(push, Decision::Ask { .. }));
        let force_args = vec!["push".into(), "--force".into()];
        let force = decide_command(
            &policy,
            &CommandRequest {
                argv0: "git",
                args: &force_args,
            },
        );
        assert!(matches!(force, Decision::Deny { .. }), "{force:?}");
    }

    #[test]
    fn host_header_mismatch_and_wrong_port_fail_closed() {
        let (policy, session) = policy();
        let good = headers(&[("authorization", "Bearer exeat-placeholder-demo")]);
        let mismatch = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "api.demo.exeat.test",
                destination_port: 443,
                method: "GET",
                path: "/",
                host_header: Some("evil.test"),
                headers: &good,
            },
        );
        assert!(matches!(mismatch, Decision::Deny { .. }));
        let port = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "api.demo.exeat.test",
                destination_port: 80,
                method: "GET",
                path: "/",
                host_header: None,
                headers: &good,
            },
        );
        assert!(matches!(port, Decision::Deny { .. }));
    }

    #[test]
    fn decision_json_has_no_secret_value() {
        let (policy, session) = policy();
        let good = headers(&[("x-api-key", "exeat-placeholder-anthropic")]);
        let decision = decide_network(
            &policy,
            &session,
            &NetworkRequest {
                destination_host: "api.anthropic.com",
                destination_port: 443,
                method: "POST",
                path: "/v1/messages",
                host_header: None,
                headers: &good,
            },
        );
        let json = serde_json::to_string(&decision).unwrap();
        assert!(json.contains("anthropic"));
        assert!(!json.contains("demo-real"));
    }

    fn connect(policy: &Policy, host: &str, port: u16) -> Decision {
        let session = Session::materialize(policy, "ses_sites").unwrap();
        decide_network(
            policy,
            &session,
            &NetworkRequest {
                destination_host: host,
                destination_port: port,
                method: "CONNECT",
                path: "",
                host_header: None,
                headers: &[],
            },
        )
    }

    #[test]
    fn unlisted_sites_ask_only_where_the_policy_says_and_only_for_web_ports() {
        let deny = load_policy_str("version: 1\ndefault: deny\nunlisted_sites: deny\n").unwrap();
        assert!(matches!(
            connect(&deny, "www.linkedin.com", 443),
            Decision::Deny { .. }
        ));
        // A file from before the setting existed asks too.
        let silent = load_policy_str("version: 1\ndefault: deny\n").unwrap();
        assert!(matches!(
            connect(&silent, "www.linkedin.com", 443),
            Decision::Ask { .. }
        ));

        let yaml = "version: 1\ndefault: deny\nunlisted_sites: ask\nhosts:\n  - host: evil.example.com\n    action: deny\n  - host: github.com\n    action: allow\n";
        let mut ask = load_policy_str(yaml).unwrap();
        match connect(&ask, "www.linkedin.com", 443) {
            Decision::Ask {
                site, label, mitm, ..
            } => {
                assert_eq!(site.as_deref(), Some("linkedin.com"));
                assert_eq!(label, "open linkedin.com");
                assert!(!mitm);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            connect(&ask, "linkedin.com", 80),
            Decision::Ask { .. }
        ));
        assert!(matches!(
            connect(&ask, "linkedin.com", 22),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            connect(&ask, "1.2.3.4", 443),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            connect(&ask, "localhost", 443),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            connect(&ask, "evil.example.com", 443),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            connect(&ask, "github.com", 443),
            Decision::Allow { .. }
        ));
        // A site the policy already lists a host on is the policy's to decide.
        for host in ["other.example.com", "api.github.com", "gist.github.com"] {
            assert!(
                matches!(connect(&ask, host, 443), Decision::Deny { .. }),
                "{host}"
            );
        }

        ask.allowed_sites.insert("linkedin.com".into());
        ask.allowed_sites.insert("github.com".into());
        assert!(matches!(
            connect(&ask, "api.github.com", 443),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            connect(&ask, "static.linkedin.com", 443),
            Decision::Allow { mitm: false, .. }
        ));
        assert!(matches!(
            connect(&ask, "linkedin.com", 8080),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            connect(&ask, "evil.example.com", 443),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            connect(&ask, "notlinkedin.com", 443),
            Decision::Ask { .. }
        ));
    }

    /// The person's choice to open any site covers ordinary websites only.
    #[test]
    fn any_site_opens_ordinary_websites_and_nothing_else() {
        let mut open = load_policy_str(
            "version: 1\ndefault: deny\nhosts:\n  - host: evil.example.com\n    action: deny\n  - host: github.com\n    action: allow\n",
        )
        .unwrap();
        open.unlisted_sites = Some(Action::Allow);
        for port in [443, 80] {
            assert!(matches!(
                connect(&open, "www.linkedin.com", port),
                Decision::Allow { mitm: false, .. }
            ));
        }
        for (host, port) in [
            ("evil.example.com", 443),
            ("other.example.com", 443),
            ("api.github.com", 443),
            ("www.linkedin.com", 22),
            ("www.linkedin.com", 8080),
            ("10.0.0.1", 443),
            ("1.2.3.4", 443),
            ("::1", 443),
            ("localhost", 80),
            ("printer", 80),
        ] {
            assert!(
                matches!(connect(&open, host, port), Decision::Deny { .. }),
                "{host}:{port}"
            );
        }
    }

    #[test]
    fn unlisted_sites_cannot_be_allow() {
        let err =
            load_policy_str("version: 1\ndefault: deny\nunlisted_sites: allow\n").unwrap_err();
        assert!(err.to_string().contains("unlisted_sites"), "{err}");
    }
}
