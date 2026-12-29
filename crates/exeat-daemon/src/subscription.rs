//! Consumer-subscription runs for unmodified `agy`, `claude`, and `codex`.
//!
//! The official CLI signs in with its own headless OAuth flow inside the
//! sandbox. exeat never reads, copies, stores, or proxies those tokens.
//! Auth files stay in a persistent per-agent directory mounted as the
//! CLI's home. Status uses `symlink_metadata` only: existence and a
//! non-zero length, never the file bytes, and never following a symlink.

use crate::backend::Mount;
use anyhow::{anyhow, Context, Result};
use exeat_core::policy::{Action, HostRule, Policy};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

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
    matches!(agent, "agy" | "claude" | "codex")
}

/// True when the request asked for a consumer-subscription run.
pub fn wants_subscription(auth: &str) -> bool {
    auth == AUTH_SUBSCRIPTION
}

/// Host directory for `agent`'s subscription home (`<state>/agent-auth/<agent>`).
/// `state_dir` here and below is one person's (`crate::people::state_dir`).
pub fn auth_home(state_dir: &Path, agent: &str) -> PathBuf {
    state_dir.join(AUTH_DIR).join(agent)
}

/// Guest HOME for a subscription run.
pub fn guest_home(agent: &str) -> &'static str {
    match agent {
        "agy" => "/tmp/agy-home",
        "claude" => "/tmp/claude-home",
        "codex" => "/tmp/codex-home",
        _ => "/tmp",
    }
}

/// `symlink_metadata` that refuses a symlink at `path`.
fn nofollow_meta(path: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(anyhow!(
            "{} is a symlink; refusing to follow it",
            path.display()
        ));
    }
    Ok(meta)
}

/// `O_NOFOLLOW | O_DIRECTORY` so chmod cannot race onto a replaced symlink.
fn nofollow_dir_flags() -> i32 {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        0x0100 | 0x0010_0000
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        0o400000 | 0o200000
    }
}

/// Create `path` as a real directory (not a symlink) and set `mode` on the
/// opened directory fd, so a concurrent swap to a symlink cannot redirect
/// the chmod onto a host path.
pub(crate) fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "{} is a symlink; refusing to use it as an auth directory",
                    path.display()
                ));
            }
            if !meta.is_dir() {
                return Err(anyhow!("{} is not a directory", path.display()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(path).with_context(|| format!("create {}", path.display()))?;
        }
        Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(nofollow_dir_flags())
        .open(path)
        .with_context(|| format!("open {} without following symlinks", path.display()))?;
    let meta = dir
        .metadata()
        .with_context(|| format!("stat opened {}", path.display()))?;
    if !meta.is_dir() {
        return Err(anyhow!("{} is not a directory", path.display()));
    }
    dir.set_permissions(fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {:o} {}", mode, path.display()))?;
    Ok(())
}

/// Create the per-agent auth directory. Parent dirs are 0700. The mounted
/// home is 0777 so uid 65534 can write through the bind mount; other host
/// users cannot traverse the 0700 parents. Every component is checked with
/// `symlink_metadata` so a container cannot redirect chmod onto the host.
pub fn prepare_auth_home(state_dir: &Path, agent: &str) -> Result<PathBuf> {
    if !supports_subscription(agent) {
        return Err(anyhow!(
            "subscription auth is only for agy, claude, and codex, not '{agent}'"
        ));
    }
    let root = state_dir.join(AUTH_DIR);
    ensure_dir(&root, 0o700)?;
    let home = root.join(agent);
    ensure_dir(&home, 0o777)?;
    if agent == "agy" {
        let gemini = home.join(".gemini");
        ensure_dir(&gemini, 0o777)?;
        ensure_dir(&gemini.join("antigravity-cli"), 0o777)?;
    }
    if agent == "claude" {
        ensure_dir(&home.join(".claude"), 0o777)?;
    }
    if agent == "codex" {
        ensure_dir(&home.join(".codex"), 0o777)?;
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
        "claude" => &[".claude/.credentials.json"],
        "codex" => &[".codex/auth.json"],
        _ => &[],
    }
}

/// Walk `home`/`rel` without following any symlink. True only when the
/// final component is a non-empty regular file.
fn marker_present(home: &Path, rel: &str) -> bool {
    let mut current = home.to_path_buf();
    if nofollow_meta(&current).ok().is_none_or(|m| !m.is_dir()) {
        return false;
    }
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        if *part == "." || *part == ".." {
            return false;
        }
        current.push(part);
        let Ok(meta) = fs::symlink_metadata(&current) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        let last = i + 1 == parts.len();
        if last {
            return meta.is_file() && meta.len() > 0;
        }
        if !meta.is_dir() {
            return false;
        }
    }
    false
}

/// Remove every file under `agent`'s isolated auth directory. The path is
/// confined to `<state>/agent-auth/<agent>`. Symlinks are not followed.
pub fn clear_auth_home(state_dir: &Path, agent: &str) -> Result<()> {
    if !supports_subscription(agent) {
        return Err(anyhow!(
            "subscription auth is only for agy, claude, and codex, not '{agent}'"
        ));
    }
    if agent.contains('/') || agent.contains('\\') || agent.contains("..") {
        return Err(anyhow!("invalid agent name"));
    }
    let home = auth_home(state_dir, agent);
    match fs::symlink_metadata(&home) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(anyhow!(
                "{} is a symlink; refusing to clear it",
                home.display()
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(anyhow!("{} is not a directory", home.display()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("stat {}", home.display())),
    }
    crate::plan_models::forget(state_dir, agent);
    remove_tree_nofollow(&home)?;
    prepare_auth_home(state_dir, agent)?;
    Ok(())
}

pub(crate) fn remove_tree_nofollow(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() || meta.is_file() {
        fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
        return Ok(());
    }
    if !meta.is_dir() {
        return Err(anyhow!("{} is not a file or directory", path.display()));
    }
    for entry in fs::read_dir(path).with_context(|| format!("read {}", path.display()))? {
        let entry = entry?;
        remove_tree_nofollow(&entry.path())?;
    }
    fs::remove_dir(path).with_context(|| format!("remove {}", path.display()))?;
    Ok(())
}

/// True when the CLI's own auth file exists and is non-empty. Never opens
/// the file or reads token bytes, and never follows a symlink.
pub fn subscription_signed_in(state_dir: &Path, agent: &str) -> bool {
    if !supports_subscription(agent) {
        return false;
    }
    let home = auth_home(state_dir, agent);
    auth_markers(agent)
        .iter()
        .any(|rel| marker_present(&home, rel))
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
        "codex" => Ok(vec!["codex".into(), "login".into(), "--device-auth".into()]),
        _ => Err(anyhow!(
            "subscription login is only for agy, claude, and codex, not '{agent}'"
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

fn sensitive_socket(path: &Path) -> bool {
    let display = path.display().to_string();
    let lower = display.to_ascii_lowercase();
    if display.starts_with("/var/run/")
        || display.starts_with("/run/")
        || display.starts_with("/private/var/run/")
        || display.starts_with("/var/run")
        || display == "/run"
        || display.starts_with("/private/var/run")
    {
        return true;
    }
    const NEEDLES: &[&str] = &[
        "secrets.env",
        "ca.key",
        "docker.sock",
        "podman.sock",
        "containerd.sock",
        "ssh-agent",
        "ssh_auth_sock",
        "s.gpg-agent",
        "gnupg",
        "tmux-",
        "/tmux/",
        "orbstack",
        "lima",
        "com.apple.launchd",
        "launchd",
        "docker.desktop",
        "docker-desktop",
    ];
    if NEEDLES.iter().any(|n| lower.contains(n)) {
        return true;
    }
    if let Ok(ssh) = std::env::var("SSH_AUTH_SOCK") {
        if !ssh.is_empty() {
            if display == ssh || path == Path::new(&ssh) {
                return true;
            }
            if let Ok(canon) = Path::new(&ssh).canonicalize() {
                if path == canon || display == canon.display().to_string() {
                    return true;
                }
            }
        }
    }
    false
}

fn daemon_uid(state_dir: &Path) -> Result<u32, String> {
    fs::metadata(state_dir)
        .map(|meta| meta.uid())
        .map_err(|_| "cannot read the state directory owner".into())
}

fn check_socket_meta(path: &Path, raw: &str, uid: u32) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| format!("mcp_bridge_socket {raw} does not exist"))?;
    if meta.file_type().is_symlink() {
        return Err("mcp_bridge_socket must not be a symlink".into());
    }
    if !meta.file_type().is_socket() {
        return Err(format!("mcp_bridge_socket {raw} is not a Unix socket"));
    }
    if meta.uid() != uid {
        return Err("mcp_bridge_socket must be owned by the current user".into());
    }
    Ok(meta)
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
    if raw.contains(':') || raw.contains(',') || raw.contains('\r') || raw.contains('\n') {
        return Err("mcp_bridge_socket must not contain ':', ',', CR, or LF".into());
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(format!("mcp_bridge_socket {raw} is not an absolute path"));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || raw.split('/').any(|part| part == "..")
    {
        return Err("mcp_bridge_socket must not contain '..'".into());
    }
    let uid = daemon_uid(state_dir)?;
    check_socket_meta(&path, raw, uid)?;
    let canonical = path
        .canonicalize()
        .map_err(|_| format!("mcp_bridge_socket {raw} cannot be resolved"))?;
    let canon_display = canonical.display().to_string();
    if canon_display.contains(':')
        || canon_display.contains(',')
        || canon_display.contains('\r')
        || canon_display.contains('\n')
    {
        return Err("mcp_bridge_socket must not contain ':', ',', CR, or LF".into());
    }
    // Re-check the canonical path so a swap between the two stats fails closed.
    check_socket_meta(&canonical, raw, uid)?;
    let state = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.to_path_buf());
    if canonical.starts_with(&state) || state.starts_with(&canonical) {
        return Err("mcp_bridge_socket must sit outside the exeat state directory".into());
    }
    if sensitive_socket(&canonical) || sensitive_socket(&path) {
        return Err("mcp_bridge_socket names a sensitive path".into());
    }
    Ok(canonical)
}

/// MCP config JSON for the relay. `agy` uses empty args (env fallback);
/// Claude is given `--socket`.
pub fn mcp_config_json(name: &str, with_socket_arg: bool) -> String {
    let args = if with_socket_arg {
        serde_json::json!(["--socket", MCP_BRIDGE_SOCK])
    } else {
        serde_json::json!([])
    };
    serde_json::json!({
        "mcpServers": {
            name: {
                "command": MCP_RELAY,
                "args": args
            }
        }
    })
    .to_string()
}

/// Claude Code `--mcp-config` JSON for the relay.
pub fn claude_mcp_config(name: &str) -> String {
    mcp_config_json(name, true)
}

/// agy `mcp_config.json` contents for the relay.
pub fn agy_mcp_config(name: &str) -> String {
    mcp_config_json(name, false)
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

fn deny_host(host: &str) -> HostRule {
    HostRule {
        action: Action::Deny,
        ..allow_host(host)
    }
}

fn replace_rule(policy: &mut Policy, rule: HostRule) {
    if let Some(existing) = policy.hosts.iter_mut().find(|item| item.host == rule.host) {
        *existing = rule;
    } else {
        policy.hosts.push(rule);
    }
}

fn strip_credentials(rule: &mut HostRule) {
    rule.secret = None;
    rule.secrets.clear();
    rule.mitm = false;
    rule.credential_optional = false;
    rule.inspect.clear();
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

/// Hosts a subscription `codex` run may reach for ChatGPT device-auth,
/// token refresh, and Codex model calls. The CLI presents its own
/// credential; the proxy does not inject an API key or access token.
/// Device-auth talks to `auth.openai.com` (`/api/accounts/deviceauth/…`,
/// `/oauth/token`, `/codex/device`). Signed-in Codex then calls
/// `chatgpt.com` (`/backend-api/codex/…`). `api.openai.com` stays listed
/// because some Codex builds still reach the OpenAI API after login.
pub const CODEX_SUBSCRIPTION_HOSTS: &[&str] = &["auth.openai.com", "chatgpt.com", "api.openai.com"];

fn other_provider_hosts(agent: &str) -> &'static [&'static str] {
    match agent {
        "agy" => &[
            "api.anthropic.com",
            "claude.ai",
            "platform.claude.com",
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "api.x.ai",
            "cli-chat-proxy.grok.com",
        ],
        "claude" => &[
            "generativelanguage.googleapis.com",
            "accounts.google.com",
            "oauth2.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "api.x.ai",
            "cli-chat-proxy.grok.com",
        ],
        "codex" => &[
            "api.anthropic.com",
            "claude.ai",
            "platform.claude.com",
            "generativelanguage.googleapis.com",
            "accounts.google.com",
            "oauth2.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "api.x.ai",
            "cli-chat-proxy.grok.com",
        ],
        _ => &[],
    }
}

/// Where the GitHub connection's sign-in goes, in a subscription run too.
const GITHUB_HOSTS: &[&str] = &["github.com", "api.github.com"];

/// Overlay subscription egress onto a hosted policy. `default: deny` stays.
/// Every API-key secret binding is stripped. Only the GitHub connection keeps
/// its own, on GitHub's hosts. Other providers' model hosts
/// are denied. Unknown agents fail closed.
pub fn subscription_policy(base: &Policy, agent: &str) -> Result<Policy, String> {
    if !supports_subscription(agent) {
        return Err(format!(
            "subscription egress is only for agy, claude, and codex, not '{agent}'"
        ));
    }
    let mut policy = base.clone();
    // The connected GitHub is no provider's key: a job on a plan reads the repository it works
    // on like any other run, and its rules (a push asks, merging is refused) stay with it (#100).
    let github: Vec<String> = base
        .secrets
        .iter()
        .filter(|secret| secret.credential_kind() == "github-app")
        .map(|secret| secret.id.clone())
        .collect();
    for rule in &mut policy.hosts {
        let mut ids = rule.secrets.iter().chain(&rule.secret).peekable();
        if GITHUB_HOSTS.contains(&rule.host.as_str())
            && ids.peek().is_some()
            && ids.all(|id| github.contains(id))
        {
            continue;
        }
        let had_secret = rule.secret.is_some() || !rule.secrets.is_empty();
        strip_credentials(rule);
        if had_secret {
            // A host that only existed to inject a key is not a subscription
            // model endpoint. Vendor hosts are re-allowed below.
            rule.action = Action::Deny;
            rule.routes.clear();
            rule.methods.clear();
            rule.upstream = None;
            rule.allow_private = false;
        }
    }
    for host in other_provider_hosts(agent) {
        replace_rule(&mut policy, deny_host(host));
    }
    let vendor = match agent {
        "agy" => AGY_SUBSCRIPTION_HOSTS,
        "claude" => CLAUDE_SUBSCRIPTION_HOSTS,
        "codex" => CODEX_SUBSCRIPTION_HOSTS,
        _ => &[],
    };
    for host in vendor {
        replace_rule(&mut policy, allow_host(host));
    }
    if agent == "agy" {
        replace_rule(&mut policy, deny_host("generativelanguage.googleapis.com"));
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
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
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&state.join(AUTH_DIR)), 0o700);
        assert_eq!(mode(&agy), 0o777);
        assert_eq!(mode(&claude), 0o777);
        assert_eq!(mode(&agy.join(".gemini")), 0o777);
        let codex = prepare_auth_home(&state, "codex").unwrap();
        assert!(codex.ends_with("agent-auth/codex"));
        assert_eq!(mode(&codex.join(".codex")), 0o777);
        assert!(prepare_auth_home(&state, "grok").is_err());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn prepare_auth_home_rejects_symlinks() {
        let state = short_dir("sl");
        fs::create_dir_all(state.join(AUTH_DIR)).unwrap();
        let target = state.join("outside");
        fs::create_dir_all(&target).unwrap();
        symlink(&target, state.join(AUTH_DIR).join("agy")).unwrap();
        let err = prepare_auth_home(&state, "agy").unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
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
        fs::write(home.join(".claude.json"), b"{}").unwrap();
        assert!(
            !subscription_signed_in(&state, "claude"),
            ".claude.json is not an auth marker"
        );
        fs::write(home.join(".claude/.credentials.json"), b"{}").unwrap();
        assert!(subscription_signed_in(&state, "claude"));
        let home = prepare_auth_home(&state, "codex").unwrap();
        assert!(!subscription_signed_in(&state, "codex"));
        fs::write(home.join(".codex/auth.json"), b"{}").unwrap();
        assert!(subscription_signed_in(&state, "codex"));
        fs::write(home.join(".codex/auth.json"), b"").unwrap();
        assert!(!subscription_signed_in(&state, "codex"));
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn signed_in_does_not_follow_symlinks() {
        let state = short_dir("ss");
        let home = prepare_auth_home(&state, "claude").unwrap();
        let real = state.join("secret");
        fs::write(&real, b"not-a-token").unwrap();
        symlink(&real, home.join(".claude/.credentials.json")).unwrap();
        assert!(!subscription_signed_in(&state, "claude"));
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
        assert!(
            validate_mcp_bridge_socket(&format!("{}:rw", sock.display()), &state)
                .unwrap_err()
                .contains(':')
        );
        assert!(validate_mcp_bridge_socket("/var/run/docker.sock", &state).is_err());
        assert!(validate_mcp_bridge_socket("/tmp/tmux-1000/default", &state).is_err());

        let _ = fs::remove_dir_all(&state);
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn subscription_policy_opens_only_vendor_hosts() {
        let base =
            exeat_core::load_policy_str(include_str!("../../../policies/claude.yaml")).unwrap();
        let sub = subscription_policy(&base, "claude").unwrap();
        assert_eq!(sub.fallback, Action::Deny);
        for host in CLAUDE_SUBSCRIPTION_HOSTS {
            let rule = sub.hosts.iter().find(|rule| rule.host == *host).unwrap();
            assert_eq!(rule.action, Action::Allow, "{host}");
            assert!(rule.secrets.is_empty(), "{host} must not inject a key");
            assert!(rule.secret.is_none());
            assert!(!rule.mitm);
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
        let sub = subscription_policy(&base, "agy").unwrap();
        assert_eq!(sub.fallback, Action::Deny);
        for host in AGY_SUBSCRIPTION_HOSTS {
            let rule = sub.hosts.iter().find(|rule| rule.host == *host).unwrap();
            assert_eq!(rule.action, Action::Allow, "{host}");
        }
        for host in ["accounts.google.com", "oauth2.googleapis.com"] {
            let rule = base.hosts.iter().find(|rule| rule.host == host).unwrap();
            assert_eq!(
                rule.action,
                Action::Deny,
                "API-key agy policy must deny {host}"
            );
        }
        let gemini = sub
            .hosts
            .iter()
            .find(|rule| rule.host == "generativelanguage.googleapis.com")
            .unwrap();
        assert_eq!(gemini.action, Action::Deny);
        let base =
            exeat_core::load_policy_str(include_str!("../../../policies/codex.yaml")).unwrap();
        let sub = subscription_policy(&base, "codex").unwrap();
        assert_eq!(sub.fallback, Action::Deny);
        for host in CODEX_SUBSCRIPTION_HOSTS {
            let rule = sub.hosts.iter().find(|rule| rule.host == *host).unwrap();
            assert_eq!(rule.action, Action::Allow, "{host}");
            assert!(rule.secrets.is_empty(), "{host} must not inject a key");
            assert!(rule.secret.is_none());
            assert!(!rule.mitm);
            assert!(
                rule.routes.is_empty(),
                "{host} subscription is not path-scoped"
            );
        }
        assert!(subscription_policy(&base, "grok").is_err());
    }

    #[test]
    fn multi_agent_subscription_policy_strips_other_provider_secrets() {
        let yaml = r#"
version: 1
default: deny
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: ["api.anthropic.com"]
    optional: true
  - id: gemini
    env: GEMINI_API_KEY
    header: x-goog-api-key
    hosts: ["generativelanguage.googleapis.com"]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secret: anthropic
  - host: generativelanguage.googleapis.com
    action: allow
    secret: gemini
  - host: github.com
    action: allow
"#;
        let base = exeat_core::load_policy_str(yaml).unwrap();
        let claude = subscription_policy(&base, "claude").unwrap();
        let gemini = claude
            .hosts
            .iter()
            .find(|h| h.host == "generativelanguage.googleapis.com")
            .unwrap();
        assert_eq!(gemini.action, Action::Deny);
        assert!(gemini.secrets.is_empty());
        let anthropic = claude
            .hosts
            .iter()
            .find(|h| h.host == "api.anthropic.com")
            .unwrap();
        assert_eq!(anthropic.action, Action::Allow);
        assert!(anthropic.secrets.is_empty());
        assert!(claude
            .hosts
            .iter()
            .all(|h| h.secrets.is_empty() && h.secret.is_none()));

        let agy = subscription_policy(&base, "agy").unwrap();
        let anthropic = agy
            .hosts
            .iter()
            .find(|h| h.host == "api.anthropic.com")
            .unwrap();
        assert_eq!(anthropic.action, Action::Deny);
        assert!(agy
            .hosts
            .iter()
            .all(|h| h.secrets.is_empty() && h.secret.is_none()));
        let github = agy.hosts.iter().find(|h| h.host == "github.com").unwrap();
        assert_eq!(github.action, Action::Allow);
    }
}
