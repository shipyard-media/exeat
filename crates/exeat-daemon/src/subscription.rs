//! Consumer-subscription runs for unmodified `agy` and `claude`.
//!
//! The official CLI signs in with its own headless OAuth flow inside the
//! sandbox. exeat never reads, copies, stores, or proxies those tokens.
//! Auth files stay in a persistent per-agent directory mounted as the
//! CLI's home. Status uses `fs::metadata` only: existence and a non-zero
//! length, never the file bytes.

use crate::backend::Mount;
use anyhow::{anyhow, Context, Result};
use exeat_core::policy::{Action, HostRule, Policy};
use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Forced `auth` value that selects a consumer-subscription run.
pub const AUTH_SUBSCRIPTION: &str = "subscription";

/// Guest path of a mounted MCP bridge socket.
pub const MCP_BRIDGE_SOCK: &str = "/run/exeat/mcp-bridge.sock";
/// Environment variable naming [`MCP_BRIDGE_SOCK`] inside the sandbox.
pub const MCP_BRIDGE_ENV: &str = "EXEAT_MCP_BRIDGE_SOCK";
/// Default MCP server name registered for `agy`.
pub const DEFAULT_MCP_BRIDGE_NAME: &str = "mcp_bridge";
/// Relay binary baked into the `agy` and `claude` images.
pub const MCP_RELAY: &str = "/usr/local/bin/exeat-mcp-relay";

/// Directory under the state dir that holds per-agent subscription homes.
pub const AUTH_DIR: &str = "agent-auth";

/// Agents that can run with `"auth": "subscription"`.
pub fn supports_subscription(agent: &str) -> bool {
    matches!(agent, "agy" | "claude")
}

/// True when the request asked for a consumer-subscription run.
pub fn wants_subscription(auth: &str) -> bool {
    auth == AUTH_SUBSCRIPTION
}

/// Host directory for `agent`'s subscription home (`<state>/agent-auth/<agent>`).
pub fn auth_home(state_dir: &Path, agent: &str) -> PathBuf {
    state_dir.join(AUTH_DIR).join(agent)
}

/// Guest HOME for a subscription run.
pub fn guest_home(agent: &str) -> &'static str {
    match agent {
        "agy" => "/tmp/agy-home",
        "claude" => "/tmp/claude-home",
        _ => "/tmp",
    }
}

/// Create the per-agent auth directory. Parent dirs are 0700. The mounted
/// home is 0777 so uid 65534 can write through the bind mount; other host
/// users cannot traverse the 0700 parents.
pub fn prepare_auth_home(state_dir: &Path, agent: &str) -> Result<PathBuf> {
    if !supports_subscription(agent) {
        return Err(anyhow!(
            "subscription auth is only for agy and claude, not '{agent}'"
        ));
    }
    let root = state_dir.join(AUTH_DIR);
    fs::create_dir_all(&root).with_context(|| format!("create {}", root.display()))?;
    let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
    let home = root.join(agent);
    fs::create_dir_all(&home).with_context(|| format!("create {}", home.display()))?;
    // The sandbox user writes the CLI's own auth files here. Isolation is
    // the 0700 parents, matching the run `out` directory.
    let _ = fs::set_permissions(&home, fs::Permissions::from_mode(0o777));
    if agent == "agy" {
        let settings_dir = home.join(".gemini").join("antigravity-cli");
        fs::create_dir_all(&settings_dir)
            .with_context(|| format!("create {}", settings_dir.display()))?;
        let _ = fs::set_permissions(&settings_dir, fs::Permissions::from_mode(0o777));
    }
    if agent == "claude" {
        let claude_dir = home.join(".claude");
        fs::create_dir_all(&claude_dir)
            .with_context(|| format!("create {}", claude_dir.display()))?;
        let _ = fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o777));
    }
    Ok(home)
}

/// Bind-mount spec for the persistent subscription home.
pub fn auth_mount(state_dir: &Path, agent: &str) -> Result<Mount> {
    let source = prepare_auth_home(state_dir, agent)?;
    Ok(Mount {
        source,
        target: guest_home(agent).into(),
        readonly: false,
    })
}

/// Auth files the CLI writes. Existence is checked with metadata only.
fn auth_markers(agent: &str) -> &'static [&'static str] {
    match agent {
        "agy" => &[
            ".gemini/antigravity-cli/antigravity-oauth-token",
            ".gemini/antigravity-cli/antigravity-oauth-token-unified-session",
        ],
        "claude" => &[".claude/.credentials.json", ".claude.json"],
        _ => &[],
    }
}

/// True when the CLI's own auth file exists and is non-empty. Never opens
/// the file or reads token bytes.
pub fn subscription_signed_in(state_dir: &Path, agent: &str) -> bool {
    if !supports_subscription(agent) {
        return false;
    }
    let home = auth_home(state_dir, agent);
    auth_markers(agent).iter().any(|rel| {
        fs::metadata(home.join(rel))
            .map(|meta| meta.is_file() && meta.len() > 0)
            .unwrap_or(false)
    })
}

/// Headless login argv for the unmodified CLI.
pub fn login_command(agent: &str) -> Result<Vec<String>> {
    match agent {
        "agy" => Ok(vec!["agy".into(), "login".into(), "--no-browser".into()]),
        "claude" => Ok(vec![
            "claude".into(),
            "auth".into(),
            "login".into(),
            "--claudeai".into(),
        ]),
        _ => Err(anyhow!(
            "subscription login is only for agy and claude, not '{agent}'"
        )),
    }
}

/// Validate `mcp_bridge_name`: letters, digits, `_`, `-`. Empty means default.
pub fn validate_mcp_bridge_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Ok(DEFAULT_MCP_BRIDGE_NAME.to_string());
    }
    if name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("mcp_bridge_name must be 1-64 letters, digits, '_' or '-'".into());
    }
    Ok(name.to_string())
}

/// Validate a host Unix socket path for the MCP bridge.
pub fn validate_mcp_bridge_socket(path: &str, state_dir: &Path) -> Result<PathBuf, String> {
    let raw = path.trim();
    if raw.is_empty() {
        return Err("mcp_bridge_socket is empty".into());
    }
    if raw.contains('\0') {
        return Err("mcp_bridge_socket contains a NUL".into());
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(format!("mcp_bridge_socket {raw} is not an absolute path"));
    }
    if raw.split('/').any(|part| part == "..") {
        return Err("mcp_bridge_socket must not contain '..'".into());
    }
    let meta = fs::symlink_metadata(&path)
        .map_err(|_| format!("mcp_bridge_socket {raw} does not exist"))?;
    if meta.file_type().is_symlink() {
        return Err("mcp_bridge_socket must not be a symlink".into());
    }
    if !meta.file_type().is_socket() {
        return Err(format!("mcp_bridge_socket {raw} is not a Unix socket"));
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| format!("mcp_bridge_socket {raw} cannot be resolved"))?;
    let state = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.to_path_buf());
    if canonical.starts_with(&state) || state.starts_with(&canonical) {
        return Err("mcp_bridge_socket must sit outside the exeat state directory".into());
    }
    let display = canonical.display().to_string();
    if display.ends_with("secrets.env")
        || display.ends_with("ca.key")
        || display.contains("docker.sock")
        || display.contains("podman.sock")
    {
        return Err("mcp_bridge_socket names a sensitive path".into());
    }
    Ok(canonical)
}

/// Register or remove the MCP relay in agy's `mcp_config.json`. Does not
/// touch auth files.
pub fn write_agy_mcp_config(home: &Path, name: Option<&str>) -> Result<()> {
    let dir = home.join(".gemini").join("antigravity-cli");
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o777));
    let path = dir.join("mcp_config.json");
    let mut root = if path.exists() {
        let text = fs::read_to_string(&path).unwrap_or_else(|_| "{}".into());
        serde_json::from_str::<serde_json::Value>(&text).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };
    if !root.is_object() {
        root = serde_json::json!({});
    }
    let servers = root
        .as_object_mut()
        .unwrap()
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}));
    if !servers.is_object() {
        *servers = serde_json::json!({});
    }
    let map = servers.as_object_mut().unwrap();
    // Drop a previous bridge entry (any name that points at the relay),
    // then add the current one. Other MCP servers stay.
    map.retain(|_, value| value.get("command").and_then(|c| c.as_str()) != Some(MCP_RELAY));
    if let Some(name) = name {
        map.insert(
            name.to_string(),
            serde_json::json!({
                "command": MCP_RELAY,
                "args": []
            }),
        );
    }
    if map.is_empty() {
        root.as_object_mut().unwrap().remove("mcpServers");
    }
    let body = serde_json::to_vec_pretty(&root)?;
    fs::write(&path, body)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o666));
    Ok(())
}

/// Claude Code `--mcp-config` JSON for the relay.
pub fn claude_mcp_config(name: &str) -> String {
    serde_json::json!({
        "mcpServers": {
            name: {
                "command": MCP_RELAY,
                "args": ["--socket", MCP_BRIDGE_SOCK]
            }
        }
    })
    .to_string()
}

fn allow_host(host: &str) -> HostRule {
    HostRule {
        host: host.into(),
        action: Action::Allow,
        mitm: false,
        secret: None,
        secrets: Vec::new(),
        methods: Vec::new(),
        routes: Vec::new(),
        credential_optional: false,
        inspect: String::new(),
        upstream: None,
        allow_private: false,
        description: String::new(),
    }
}

fn upsert_allow(policy: &mut Policy, host: &str) {
    if let Some(rule) = policy.hosts.iter_mut().find(|rule| rule.host == host) {
        rule.action = Action::Allow;
        rule.secret = None;
        rule.secrets.clear();
        rule.mitm = false;
        rule.credential_optional = false;
        rule.inspect.clear();
    } else {
        policy.hosts.push(allow_host(host));
    }
}

/// Hosts a subscription `agy` run may reach for Google sign-in, refresh,
/// and the subscription model API. API-key policies leave these denied.
pub const AGY_SUBSCRIPTION_HOSTS: &[&str] = &[
    "accounts.google.com",
    "oauth2.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
];

/// Hosts a subscription `claude` run may reach for Claude.ai OAuth, refresh,
/// and model calls. The CLI presents its own credential; the proxy does not
/// inject an API key.
pub const CLAUDE_SUBSCRIPTION_HOSTS: &[&str] =
    &["claude.ai", "platform.claude.com", "api.anthropic.com"];

/// Overlay subscription egress onto a hosted policy. `default: deny` stays.
/// API-key secret bindings on the model host are removed so the unmodified
/// CLI can present its own credential. exeat does not inject or read it.
pub fn subscription_policy(base: &Policy, agent: &str) -> Policy {
    let mut policy = base.clone();
    match agent {
        "agy" => {
            for host in AGY_SUBSCRIPTION_HOSTS {
                upsert_allow(&mut policy, host);
            }
            // Subscription model traffic does not use the Gemini API key.
            if let Some(rule) = policy
                .hosts
                .iter_mut()
                .find(|rule| rule.host == "generativelanguage.googleapis.com")
            {
                rule.action = Action::Deny;
                rule.secret = None;
                rule.secrets.clear();
            }
        }
        "claude" => {
            for host in CLAUDE_SUBSCRIPTION_HOSTS {
                upsert_allow(&mut policy, host);
            }
        }
        _ => {}
    }
    policy
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn short_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/ex{}{}", std::process::id() % 10000, tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn auth_homes_are_isolated_and_writable_bits() {
        let state = short_dir("ah");
        let agy = prepare_auth_home(&state, "agy").unwrap();
        let claude = prepare_auth_home(&state, "claude").unwrap();
        assert_ne!(agy, claude);
        assert!(agy.ends_with("agent-auth/agy"));
        assert!(claude.ends_with("agent-auth/claude"));
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&state.join(AUTH_DIR)), 0o700);
        assert_eq!(mode(&agy), 0o777);
        assert_eq!(mode(&claude), 0o777);
        assert!(prepare_auth_home(&state, "codex").is_err());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn signed_in_uses_metadata_only() {
        let state = short_dir("si");
        assert!(!subscription_signed_in(&state, "agy"));
        let home = prepare_auth_home(&state, "agy").unwrap();
        let token = home.join(".gemini/antigravity-cli/antigravity-oauth-token");
        fs::write(&token, b"x").unwrap();
        assert!(subscription_signed_in(&state, "agy"));
        fs::write(&token, b"").unwrap();
        assert!(!subscription_signed_in(&state, "agy"));
        let home = prepare_auth_home(&state, "claude").unwrap();
        fs::write(home.join(".claude/.credentials.json"), b"{}").unwrap();
        assert!(subscription_signed_in(&state, "claude"));
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn mcp_name_and_socket_validation() {
        assert_eq!(validate_mcp_bridge_name("").unwrap(), "mcp_bridge");
        assert_eq!(validate_mcp_bridge_name("planloop").unwrap(), "planloop");
        assert!(validate_mcp_bridge_name("bad name").is_err());
        assert!(validate_mcp_bridge_name("../x").is_err());

        let state = short_dir("st");
        let sock_dir = short_dir("sk");
        let sock = sock_dir.join("b.sock");
        let _ = fs::remove_file(&sock);
        let _listener = UnixListener::bind(&sock).unwrap();
        assert!(validate_mcp_bridge_socket(sock.to_str().unwrap(), &state).is_ok());

        let file = sock_dir.join("not.sock");
        fs::write(&file, b"nope").unwrap();
        assert!(validate_mcp_bridge_socket(file.to_str().unwrap(), &state)
            .unwrap_err()
            .contains("not a Unix socket"));

        let inside = state.join("in.sock");
        let _listener2 = UnixListener::bind(&inside).unwrap();
        assert!(validate_mcp_bridge_socket(inside.to_str().unwrap(), &state)
            .unwrap_err()
            .contains("state directory"));

        assert!(validate_mcp_bridge_socket("relative.sock", &state).is_err());
        assert!(validate_mcp_bridge_socket("/tmp/ex-missing.sock", &state).is_err());
        let traversal = format!(
            "{}/../{}/b.sock",
            sock_dir.display(),
            sock_dir.file_name().unwrap().to_str().unwrap()
        );
        assert!(validate_mcp_bridge_socket(&traversal, &state)
            .unwrap_err()
            .contains(".."));

        let _ = fs::remove_dir_all(&state);
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn agy_mcp_config_adds_and_removes_the_bridge() {
        let state = short_dir("mc");
        let home = prepare_auth_home(&state, "agy").unwrap();
        write_agy_mcp_config(&home, Some("planloop")).unwrap();
        let path = home.join(".gemini/antigravity-cli/mcp_config.json");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("planloop"));
        assert!(text.contains(MCP_RELAY));
        write_agy_mcp_config(&home, None).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("planloop"));
        assert!(!text.contains(MCP_RELAY));
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn subscription_policy_opens_only_vendor_hosts() {
        let base =
            exeat_core::load_policy_str(include_str!("../../../policies/claude.yaml")).unwrap();
        let sub = subscription_policy(&base, "claude");
        assert_eq!(sub.fallback, Action::Deny);
        for host in CLAUDE_SUBSCRIPTION_HOSTS {
            let rule = sub.hosts.iter().find(|rule| rule.host == *host).unwrap();
            assert_eq!(rule.action, Action::Allow, "{host}");
            assert!(rule.secrets.is_empty(), "{host} must not inject a key");
        }
        let api = base
            .hosts
            .iter()
            .find(|rule| rule.host == "api.anthropic.com")
            .unwrap();
        assert!(
            !api.secrets.is_empty(),
            "API-key policy still binds the key"
        );
        let deny_ai = base
            .hosts
            .iter()
            .find(|rule| rule.host == "claude.ai")
            .unwrap();
        assert_eq!(deny_ai.action, Action::Deny);

        let base = exeat_core::load_policy_str(include_str!("../../../policies/agy.yaml")).unwrap();
        let sub = subscription_policy(&base, "agy");
        assert_eq!(sub.fallback, Action::Deny);
        for host in AGY_SUBSCRIPTION_HOSTS {
            let rule = sub.hosts.iter().find(|rule| rule.host == *host).unwrap();
            assert_eq!(rule.action, Action::Allow, "{host}");
        }
        for host in ["accounts.google.com", "oauth2.googleapis.com"] {
            assert!(
                base.hosts.iter().all(|rule| rule.host != host),
                "API-key agy policy must not list {host}"
            );
        }
        let gemini = sub
            .hosts
            .iter()
            .find(|rule| rule.host == "generativelanguage.googleapis.com")
            .unwrap();
        assert_eq!(gemini.action, Action::Deny);
    }
}
