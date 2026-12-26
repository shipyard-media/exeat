//! Signing agents in from the Mac app: `/v1/sign-in/{agent}` on the host
//! API only.
//!
//! The app on this Mac sends an API key or token, or asks the daemon to
//! start an account sign-in. Keys are written to the private secrets file
//! (mode 0600) and loaded without a restart. Responses never contain a key:
//! a status says only whether one is saved.
//!
//! The logins offered are the ones `exeat login` offers, for the same
//! reasons:
//! - Grok Build: an xAI API key, or the xAI account (SuperGrok or X
//!   Premium). The account sign-in runs `grok login --device-auth` on this
//!   Mac with exeat's own Grok home; the daemon refreshes it here and the
//!   sandbox only gets a placeholder.
//! - Claude Code: an Anthropic API key, or a Claude Pro/Max subscription
//!   via the official `claude` CLI inside the sandbox.
//! - Codex: an OpenAI API key, a Codex access token, or a ChatGPT
//!   subscription via the official `codex` CLI inside the sandbox.
//! - agy: a Gemini API key, or a Google account subscription via the
//!   official `agy` CLI inside the sandbox.
//!
//! Consumer OAuth tokens stay in the CLI's own files. exeat never extracts,
//! stores, or proxies them.
//! - Add-ons: an API key for each provider their recipe lists.
//!
//! `/v1/keys` saves the same API keys by service, with no agent named or
//! installed, for chat.
//!
//! A family member (`X-Exeat-Person`) is offered the account sign-ins alone,
//! and each is theirs: kept in their own folder (`crate::people`), seen,
//! cancelled and removed by nobody else, and never the owner's. Keys stay the
//! owner's.

use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Leftover host variable from older installs. Never loaded or injected.
pub const CLAUDE_TOKEN_ENV: &str = "CLAUDE_CODE_OAUTH_TOKEN";
/// Host variable for a Codex access token.
pub const CODEX_TOKEN_ENV: &str = "CODEX_ACCESS_TOKEN";
/// What Codex access tokens start with. Anything else is refused.
pub const CODEX_TOKEN_PREFIX: &str = "at-";
/// Longest key or token accepted.
const MAX_SECRET_LEN: usize = 4096;
/// How long an account sign-in may wait for the person.
const ACCOUNT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Output read from `grok login`, at most.
const MAX_LOGIN_OUTPUT: usize = 64 * 1024;

/// A pasted secret, trimmed and on one line. A warning when it does not
/// start with `prefix`. The error never contains the input.
pub fn check_secret(
    raw: &str,
    prefix: &str,
    like: &str,
) -> std::result::Result<(String, Option<String>), String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("nothing was entered".into());
    }
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("it has spaces or line breaks inside it; paste it as one line".into());
    }
    let warning = (!prefix.is_empty() && !token.starts_with(prefix))
        .then(|| format!("this does not start with {prefix}, like {like}. Saved anyway."));
    Ok((token.to_string(), warning))
}

/// `text` with `key` set to `value`: earlier lines for `key` are removed and
/// the new one is appended. Other lines, comments included, are kept.
pub fn upsert(text: &str, key: &str, value: &str) -> String {
    let (mut kept, _) = remove(text, key);
    if !kept.is_empty() && !kept.ends_with('\n') {
        kept.push('\n');
    }
    kept.push_str(&format!("{key}={value}\n"));
    kept
}

/// `text` without assignments to `key`, and whether there was one.
pub fn remove(text: &str, key: &str) -> (String, bool) {
    let mut out = String::new();
    let mut found = false;
    for line in text.lines() {
        let assigns = line
            .trim_start()
            .split_once('=')
            .map(|(name, _)| name.trim() == key)
            .unwrap_or(false);
        if assigns {
            found = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, found)
}

/// Replace the secrets file with `text`, mode 0600 from the first byte:
/// a new file in the same directory, then a rename over the old one.
pub fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let temp = dir.join(format!(
        ".secrets.env.{}.{}",
        std::process::id(),
        exeat_core::policy::random_token(4).unwrap_or_else(|_| "tmp".into())
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .with_context(|| format!("create {}", temp.display()))?;
    let written = file
        .write_all(text.as_bytes())
        .and_then(|_| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&temp);
        return Err(err).with_context(|| format!("write {}", temp.display()));
    }
    fs::rename(&temp, path).with_context(|| format!("replace {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// An exclusive advisory lock (`flock`) on the directory that holds a
/// secrets file. Every read-modify-write of the file, by the daemon or by
/// an `exeat login`/`logout` command, takes it, so one cannot clobber what
/// another just saved. Locking the directory, rather than a lock file
/// beside the secrets, leaves nothing behind in the state directory. The
/// lock is released when this is dropped.
pub struct SecretsLock {
    _dir: fs::File,
}

/// Wait for the lock on the directory holding `secrets`, creating the
/// directory (mode 0700) when it doesn't exist yet.
pub fn lock_secrets(secrets: &Path) -> Result<SecretsLock> {
    use std::os::unix::fs::PermissionsExt;
    let dir = secrets
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", secrets.display()))?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let handle = fs::File::open(dir).with_context(|| format!("open {}", dir.display()))?;
    handle
        .lock()
        .with_context(|| format!("lock {}", dir.display()))?;
    Ok(SecretsLock { _dir: handle })
}

/// The secrets file's text; None when there is no file. Any other read
/// error is returned rather than taken for an empty file.
fn read_secrets(secrets: &Path) -> Result<Option<Zeroizing<String>>> {
    match fs::read_to_string(secrets) {
        Ok(text) => Ok(Some(Zeroizing::new(text))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("read {}", secrets.display())),
    }
}

/// [`save_secret`] for a caller that already holds the lock.
fn save_secret_locked(_lock: &SecretsLock, secrets: &Path, key: &str, value: &str) -> Result<()> {
    let text = read_secrets(secrets)?.unwrap_or_default();
    write_private(secrets, &Zeroizing::new(upsert(&text, key, value)))
}

/// [`remove_secret`] for a caller that already holds the lock.
fn remove_secret_locked(_lock: &SecretsLock, secrets: &Path, key: &str) -> Result<bool> {
    let Some(text) = read_secrets(secrets)? else {
        return Ok(false);
    };
    let (kept, found) = remove(&text, key);
    let kept = Zeroizing::new(kept);
    if found {
        write_private(secrets, &kept)?;
    }
    Ok(found)
}

/// Set `key` in the secrets file, keeping everything else.
pub fn save_secret(secrets: &Path, key: &str, value: &str) -> Result<()> {
    let lock = lock_secrets(secrets)?;
    save_secret_locked(&lock, secrets, key, value)
}

/// Remove `key` from the secrets file. True when there was one; false when
/// there was no such line or no file. Other read errors are returned.
pub fn remove_secret(secrets: &Path, key: &str) -> Result<bool> {
    let lock = lock_secrets(secrets)?;
    remove_secret_locked(&lock, secrets, key)
}

/// Variables that would point `grok login` at something other than an
/// xAI account sign-in, or let it pick up a key instead.
pub const GROK_LOGIN_ENV_REMOVED: &[&str] = &[
    "XAI_API_KEY",
    "GROK_AUTH_PROVIDER_COMMAND",
    "GROK_AUTH_PROVIDER_LABEL",
    "GROK_AUTH_TOKEN_TTL",
    "GROK_OIDC_ISSUER",
    "GROK_OIDC_CLIENT_ID",
    "GROK_OAUTH2_ISSUER",
    "GROK_OAUTH2_CLIENT_ID",
    "GROK_LOCAL_AUTH",
    "GROK_CLI_CHAT_PROXY_BASE_URL",
];

/// `grok login` with exeat's own Grok home.
pub fn grok_login_command(program: &Path, grok_home: &Path, device_auth: bool) -> Command {
    let mut command = Command::new(program);
    command.arg("login");
    if device_auth {
        command.arg("--device-auth");
    }
    command.env("GROK_HOME", grok_home);
    for name in GROK_LOGIN_ENV_REMOVED {
        command.env_remove(name);
    }
    command
}

/// Checks a finished `grok login` and tightens the file modes. The error
/// never contains a token.
pub fn check_grok_sign_in(state_dir: &Path) -> std::result::Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let home = crate::grok_session::grok_home(state_dir);
    let path = crate::grok_session::auth_path(state_dir);
    match crate::grok_session::GrokSession::load(&path) {
        Ok(Some(_)) => {}
        Ok(None) => return Err("the sign-in didn't finish".into()),
        Err(_) => {
            return Err(
                "that isn't an xAI account with SuperGrok or X Premium. Sign in with that account, or use an xAI API key instead"
                    .into(),
            )
        }
    }
    let _ = fs::set_permissions(&home, fs::Permissions::from_mode(0o700));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|_| "the sign-in couldn't be made private on this Mac".to_string())?;
    Ok(())
}

/// One way to sign an agent in.
#[derive(Debug, Clone, Serialize)]
pub struct Method {
    pub id: String,
    /// `key` (an API key), `token` (a pasted account token) or `account`
    /// (a sign-in the daemon starts).
    pub kind: &'static str,
    pub title: String,
    pub help: String,
    /// What the value starts with, for a placeholder in the field.
    #[serde(skip_serializing_if = "str::is_empty")]
    pub prefix: &'static str,
    #[serde(skip)]
    pub env: &'static str,
    /// A value without `prefix` is refused, not only warned about.
    #[serde(skip)]
    pub strict: bool,
    pub signed_in: bool,
    /// Why a saved credential is not signed in: rejected, expired, or
    /// needing a new sign-in. Left out when the method is healthy or unused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn subscription_method(agent: &str) -> Method {
    let (title, help) = match agent {
        "claude" => (
            "Claude subscription",
            "Sign in with your Claude plan. Anthropic's own sign-in page opens in your browser.",
        ),
        "agy" => (
            "Google account subscription",
            "Sign in with a Google AI Pro or Ultra account. Google's own sign-in page opens in your browser.",
        ),
        "codex" => (
            "ChatGPT subscription",
            "Sign in with your ChatGPT plan. OpenAI's own sign-in page opens in your browser and asks for a short code.",
        ),
        _ => (
            "Subscription",
            "Sign in with your account in your browser.",
        ),
    };
    Method {
        id: format!("{agent}-subscription"),
        kind: "subscription",
        title: title.into(),
        help: help.into(),
        prefix: "",
        env: "",
        strict: false,
        signed_in: false,
        detail: None,
    }
}

fn key_method(provider_id: &str) -> Option<Method> {
    let p = exeat_core::recipe::provider(provider_id)?;
    let (help, prefix) = match p.id {
        "anthropic" => ("Create one at console.anthropic.com.", "sk-ant-api"),
        "openai" => ("Create one at platform.openai.com.", "sk-"),
        "xai" => ("Create one at console.x.ai.", "xai-"),
        "gemini" => ("Create one at aistudio.google.com.", "AIza"),
        "openrouter" => ("Create one at openrouter.ai.", "sk-or-"),
        "groq" => ("Create one at console.groq.com.", "gsk_"),
        _ => ("", ""),
    };
    Some(Method {
        id: p.id.to_string(),
        kind: "key",
        title: format!("{} API key", p.title),
        help: help.to_string(),
        prefix,
        env: p.env,
        strict: false,
        signed_in: false,
        detail: None,
    })
}

/// The ways `agent` can sign in. None for an agent exeat doesn't know.
pub fn methods(state_dir: &Path, agent: &str) -> Option<(String, Vec<Method>)> {
    let builtin = crate::toolimages::agent(agent).map(|a| a.name);
    let mut out = Vec::new();
    let name = match builtin {
        Some("grok") => {
            out.push(Method {
                id: "grok-account".into(),
                kind: "account",
                title: "xAI account".into(),
                help: "For a SuperGrok or X Premium plan. You'll get a code to enter on xAI's website.".into(),
                prefix: "",
                env: "",
                strict: false,
                signed_in: false,
                detail: None,
            });
            out.extend(key_method("xai"));
            "grok".to_string()
        }
        Some("claude") => {
            out.push(subscription_method("claude"));
            out.extend(key_method("anthropic"));
            "claude".to_string()
        }
        Some("codex") => {
            out.push(subscription_method("codex"));
            out.push(Method {
                id: "codex-account".into(),
                kind: "token",
                title: "ChatGPT workspace token".into(),
                help: "For a ChatGPT Business or Enterprise workspace. Create a Codex access token on the workspace's Access tokens page.".into(),
                prefix: CODEX_TOKEN_PREFIX,
                env: CODEX_TOKEN_ENV,
                strict: true,
                signed_in: false,
                detail: None,
            });
            out.extend(key_method("openai"));
            "codex".to_string()
        }
        Some("agy") => {
            out.push(subscription_method("agy"));
            out.extend(key_method("gemini"));
            "agy".to_string()
        }
        Some(_) => return None,
        None => {
            let installed = crate::addons::installed(state_dir, agent)?;
            for provider in &installed.recipe.models.providers {
                out.extend(key_method(provider));
            }
            installed.recipe.name.clone()
        }
    };
    Some((name, out))
}

fn file_has_usable_secret(ctx: &Shared, env: &str) -> bool {
    let Some(path) = ctx.secrets.file_for_saving() else {
        return false;
    };
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let text = Zeroizing::new(text);
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .any(|(key, value)| key.trim() == env && crate::secrets::usable_host_secret(value))
}

/// A usable value for `env` is in the secrets file this daemon reads, in
/// its environment, or loaded under a policy secret that uses `env`. A
/// Claude consumer OAuth token (`sk-ant-oat…`) is not a saved API key.
pub fn env_saved(ctx: &Shared, env: &str) -> bool {
    env_saved_in(ctx, env)
}

fn env_saved_in(ctx: &Shared, env: &str) -> bool {
    file_has_usable_secret(ctx, env)
        || crate::secrets::process_env(env).is_some_and(|v| crate::secrets::usable_host_secret(&v))
        || ctx.policy.secrets.iter().any(|s| {
            (s.env == env || s.also_env.iter().any(|a| a == env)) && ctx.secrets.has(&s.id)
        })
}

fn grok_account_saved(state_dir: &Path) -> bool {
    matches!(
        crate::grok_session::GrokSession::load(&crate::grok_session::auth_path(state_dir)),
        Ok(Some(_))
    )
}

fn grok_secret_id(ctx: &Shared) -> Option<&str> {
    crate::people::grok_secret(ctx)
}

/// The ways `person` can sign `agent` in: their own accounts only for a family
/// member, since keys are the owner's.
fn methods_for(ctx: &Shared, person: Option<&str>, agent: &str) -> Option<(String, Vec<Method>)> {
    let (name, mut list) = methods(&ctx.state_dir, agent)?;
    if person.is_some() {
        list.retain(|m| matches!(m.kind, "account" | "subscription"));
        if list.is_empty() {
            return None;
        }
    }
    Some((name, list))
}

/// [`methods_for`] with each method's state.
fn methods_of(ctx: &Shared, person: Option<&str>, agent: &str) -> Option<(String, Vec<Method>)> {
    let Some(me) = person else {
        return methods_with_status(ctx, agent);
    };
    let (name, mut list) = methods_for(ctx, person, agent)?;
    for method in &mut list {
        method.signed_in = crate::people::plan_signed_in(ctx, me, &name);
    }
    Some((name, list))
}

/// Whether `agent` can be signed in to with an account on this Mac at all.
/// Grok Build's sign-in runs on the Mac itself, so it has to be installed.
pub fn can_sign_in(ctx: &Shared, agent: &str) -> bool {
    ctx.policy.agent(agent).is_some()
        && match agent {
            "grok" => crate::people::grok_secret(ctx).is_some() && find_grok().is_some(),
            _ => crate::subscription::supports_subscription(agent),
        }
}

/// `methods` with `signed_in` filled in. A stored credential that the API
/// rejected, or that expired with no way to refresh it, is not signed in.
fn methods_with_status(ctx: &Shared, agent: &str) -> Option<(String, Vec<Method>)> {
    let (name, mut list) = methods(&ctx.state_dir, agent)?;
    for method in &mut list {
        let present = match method.kind {
            "account" => grok_account_saved(&ctx.state_dir),
            "subscription" => crate::subscription::subscription_signed_in(&ctx.state_dir, agent),
            _ => env_saved_in(ctx, method.env),
        };
        if !present {
            method.signed_in = false;
            method.detail = None;
            continue;
        }
        let usable = match method.kind {
            "account" => grok_secret_id(ctx)
                .map(|id| crate::credhealth::usable(ctx, id))
                .unwrap_or_else(|| grok_account_locally_usable(&ctx.state_dir)),
            "subscription" => present,
            _ => crate::credhealth::env_usable(ctx, method.env),
        };
        method.signed_in = usable;
        method.detail = if usable {
            None
        } else {
            Some(method_detail(ctx, method))
        };
    }
    Some((name, list))
}

fn grok_account_locally_usable(state_dir: &Path) -> bool {
    match crate::grok_session::GrokSession::load(&crate::grok_session::auth_path(state_dir)) {
        Ok(Some(session)) => !(session.access_expired() && !session.can_refresh()),
        _ => false,
    }
}

fn method_detail(ctx: &Shared, method: &Method) -> String {
    if method.kind == "account" {
        if let Some(id) = grok_secret_id(ctx) {
            if let Some(reason) = crate::credhealth::unusable_reason(ctx, id) {
                return reason;
            }
        }
        return "The Grok subscription sign-in has expired. Sign in again.".into();
    }
    for secret in &ctx.policy.secrets {
        if secret.env == method.env || secret.also_env.iter().any(|name| name == method.env) {
            if let Some(reason) = crate::credhealth::unusable_reason(ctx, &secret.id) {
                return reason;
            }
        }
    }
    format!(
        "The saved {} is no longer accepted. Sign in again.",
        method.title
    )
}

/// Whether any way of signing `agent` in is saved.
pub fn signed_in(ctx: &Shared, agent: &str) -> bool {
    methods_with_status(ctx, agent)
        .is_some_and(|(_, list)| list.iter().any(|m| m.kind != "subscription" && m.signed_in))
}

/// Whether one of the family's shared keys signs `agent` in: all a family
/// member learns of the owner's sign-ins.
pub fn key_signed_in(ctx: &Shared, agent: &str) -> bool {
    methods_with_status(ctx, agent)
        .is_some_and(|(_, list)| list.iter().any(|m| m.kind == "key" && m.signed_in))
}

/// Metadata-only subscription status. `None` when the agent has no
/// consumer-subscription path.
pub fn subscription_signed_in(ctx: &Shared, agent: &str) -> Option<bool> {
    crate::subscription::supports_subscription(agent)
        .then(|| crate::subscription::subscription_signed_in(&ctx.state_dir, agent))
}

/// Where an account sign-in stands.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct AccountState {
    /// `starting`, `waiting` (show `url` and `code`), `signed-in`,
    /// `failed` or `cancelled`.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct Job {
    status: AccountState,
    child: Option<Arc<Mutex<Child>>>,
}

fn jobs() -> &'static Mutex<BTreeMap<String, Job>> {
    static JOBS: OnceLock<Mutex<BTreeMap<String, Job>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The job of `person`'s account sign-in, apart from everyone else's.
fn job_key(person: Option<&str>, agent: &str) -> String {
    match person {
        Some(id) => format!("{id}/{agent}"),
        None => agent.to_string(),
    }
}

fn account_status(agent: &str) -> Option<AccountState> {
    jobs()
        .lock()
        .expect("sign-in jobs")
        .get(agent)
        .map(|job| job.status.clone())
}

fn set_status(agent: &str, change: impl FnOnce(&mut AccountState)) {
    if let Some(job) = jobs().lock().expect("sign-in jobs").get_mut(agent) {
        change(&mut job.status);
    }
}

/// Serializes changes to the secrets file.
fn file_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Load the secrets again and keep new values out of the audit log.
fn reload(ctx: &Shared) -> Result<()> {
    let added = ctx.secrets.reload(&ctx.policy, &ctx.session)?;
    ctx.audit.add_needles(added);
    Ok(())
}

/// Text with terminal colour and cursor codes taken out.
fn strip_escapes(line: &str) -> String {
    let mut out = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.peek() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if c.is_ascii_alphabetic() || c == '~' {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    let mut prev = '\0';
                    for c in chars.by_ref() {
                        if c == '\u{7}' || (prev == '\u{1b}' && c == '\\') {
                            break;
                        }
                        prev = c;
                    }
                }
                _ => {}
            }
            continue;
        }
        if !c.is_control() || c == '\t' {
            out.push(c);
        }
    }
    out
}

/// An https address on one of xAI's sites in `line`, if there is one.
/// Nothing else `grok login` prints is passed on.
pub fn sign_in_url(line: &str) -> Option<String> {
    let line = strip_escapes(line);
    let start = line.find("https://")?;
    let url: String = line[start..]
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
        .collect();
    let url = url.trim_end_matches(['.', ',', ';']).to_string();
    if url.len() > 512 || url.contains('\\') {
        return None;
    }
    let after_scheme = &url["https://".len()..];
    let boundary = after_scheme
        .find(['/', '\\', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..boundary];
    let rest = &after_scheme[boundary..];
    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return None;
    }
    // What follows the host is passed on as it is, so it must already be
    // plain printable ASCII: nothing a browser would rewrite.
    if !rest.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let host = authority.to_ascii_lowercase();
    let valid_host = !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !valid_host {
        return None;
    }
    let allowed = ["x.ai", "grok.com", "x.com"]
        .iter()
        .any(|site| host == *site || host.ends_with(&format!(".{site}")));
    if !allowed {
        return None;
    }
    let canonical = if rest.is_empty() {
        format!("https://{host}/")
    } else if rest.starts_with('/') {
        format!("https://{host}{rest}")
    } else {
        format!("https://{host}/{rest}")
    };
    Some(canonical)
}

/// A device code in `line`: capitals and digits, with a hyphen or on a
/// line that says "code". Nothing else is passed on.
pub fn sign_in_code(line: &str) -> Option<String> {
    let line = strip_escapes(line);
    let mentions_code = line.to_ascii_lowercase().contains("code");
    line.split(|c: char| c.is_whitespace() || matches!(c, ':' | '"' | '\'' | '(' | ')' | ','))
        .filter(|word| !word.contains("://") && !word.contains('.'))
        .find(|word| {
            let alnum = word.chars().filter(char::is_ascii_alphanumeric).count();
            (6..=16).contains(&word.len())
                && alnum >= 6
                && word
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
                && word.chars().any(|c| c.is_ascii_uppercase())
                && !word.starts_with('-')
                && !word.ends_with('-')
                && (word.contains('-') || mentions_code)
        })
        .map(str::to_string)
}

/// The `grok` program on this Mac. A launch agent's PATH is short, so the
/// usual install places are looked in too.
pub fn find_grok() -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    for dir in ["/opt/homebrew/bin", "/usr/local/bin"] {
        dirs.push(PathBuf::from(dir));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        for sub in [".npm-global/bin", ".local/bin", ".bun/bin", ".grok/bin"] {
            dirs.push(home.join(sub));
        }
    }
    dirs.into_iter()
        .map(|dir| dir.join("grok"))
        .find(|path| path.is_file())
}

/// Start an account sign-in for Grok Build with `program`, in `person`'s own
/// Grok home.
fn start_grok_account(ctx: &Arc<Shared>, person: Option<&str>, program: &Path) -> AccountState {
    use std::os::unix::fs::PermissionsExt;
    let job = job_key(person, "grok");
    {
        let jobs = jobs().lock().expect("sign-in jobs");
        if let Some(job) = jobs.get(&job) {
            if matches!(job.status.state.as_str(), "starting" | "waiting") {
                return job.status.clone();
            }
        }
    }
    let home = crate::grok_session::grok_home(&crate::people::state_dir(&ctx.state_dir, person));
    if crate::people::prepare_state_dir(&ctx.state_dir, person).is_err()
        || fs::create_dir_all(&home).is_err()
        || fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).is_err()
    {
        return AccountState {
            state: "failed".into(),
            error: Some("the sign-in couldn't be set up on this Mac".into()),
            ..Default::default()
        };
    }
    let mut command = grok_login_command(program, &home, true);
    let mut path = Vec::new();
    if let Some(dir) = program.parent() {
        path.push(dir.to_path_buf());
    }
    for dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
        path.push(PathBuf::from(dir));
    }
    if let Ok(joined) = std::env::join_paths(path) {
        command.env("PATH", joined);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => {
            return AccountState {
                state: "failed".into(),
                error: Some("Grok Build couldn't start its sign-in on this Mac".into()),
                ..Default::default()
            }
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child = Arc::new(Mutex::new(child));
    let status = AccountState {
        state: "starting".into(),
        ..Default::default()
    };
    jobs().lock().expect("sign-in jobs").insert(
        job.clone(),
        Job {
            status: status.clone(),
            child: Some(child.clone()),
        },
    );
    let budget = Arc::new(Mutex::new(MAX_LOGIN_OUTPUT));
    for pipe in [
        stdout.map(|p| Box::new(p) as Box<dyn Read + Send>),
        stderr.map(|p| Box::new(p) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let budget = budget.clone();
        let job = job.clone();
        std::thread::spawn(move || watch_output(&job, pipe, budget));
    }
    let ctx = ctx.clone();
    let person = person.map(str::to_string);
    std::thread::spawn(move || finish_grok_account(ctx, person.as_deref(), child));
    status
}

fn watch_output(job: &str, pipe: Box<dyn Read + Send>, budget: Arc<Mutex<usize>>) {
    let mut reader = BufReader::new(pipe);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                let mut left = budget.lock().expect("budget");
                if *left == 0 {
                    continue;
                }
                *left = left.saturating_sub(n);
            }
        }
        let line = String::from_utf8_lossy(&buf).into_owned();
        let url = sign_in_url(&line);
        let code = sign_in_code(&line);
        if url.is_none() && code.is_none() {
            continue;
        }
        set_status(job, |status| {
            if status.url.is_none() {
                status.url = url;
            }
            if status.code.is_none() {
                status.code = code;
            }
            if status.state == "starting" && status.url.is_some() {
                status.state = "waiting".into();
            }
        });
    }
}

fn finish_grok_account(ctx: Arc<Shared>, person: Option<&str>, child: Arc<Mutex<Child>>) {
    let job = job_key(person, "grok");
    let started = Instant::now();
    let exit = loop {
        let polled = child.lock().expect("child").try_wait();
        match polled {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() > ACCOUNT_TIMEOUT => {
                let _ = child.lock().expect("child").kill();
                let _ = child.lock().expect("child").wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(300)),
            Err(_) => break None,
        }
    };
    if account_status(&job).is_some_and(|s| s.state == "cancelled") {
        return;
    }
    let result = match exit {
        Some(status) if status.success() && person.is_some() => {
            let own = crate::people::state_dir(&ctx.state_dir, person);
            check_grok_sign_in(&own).map(|()| {
                let me = person.unwrap_or_default();
                ctx.secrets.forget_person(me);
                if let Some(session) = ctx.secrets.person_grok(me) {
                    ctx.audit.add_needles(session.needles());
                }
            })
        }
        Some(status) if status.success() => check_grok_sign_in(&ctx.state_dir).and_then(|()| {
            reload(&ctx).map_err(|_| "the sign-in was saved but couldn't be loaded".to_string())?;
            if let Some(id) = grok_secret_id(&ctx) {
                ctx.creds.clear(id);
            }
            Ok(())
        }),
        Some(_) => Err("xAI didn't finish the sign-in. Try again.".into()),
        None => Err("the sign-in took too long. Try again.".into()),
    };
    set_status(&job, |status| {
        match result {
            Ok(()) => {
                status.state = "signed-in".into();
                status.error = None;
            }
            Err(err) => {
                status.state = "failed".into();
                status.error = Some(err);
            }
        }
        status.url = None;
        status.code = None;
    });
    if let Some(job) = jobs().lock().expect("sign-in jobs").get_mut(&job) {
        job.child = None;
    }
}

fn cancel_account(agent: &str) {
    let child = {
        let mut jobs = jobs().lock().expect("sign-in jobs");
        let Some(job) = jobs.get_mut(agent) else {
            return;
        };
        if matches!(job.status.state.as_str(), "starting" | "waiting") {
            job.status = AccountState {
                state: "cancelled".into(),
                ..Default::default()
            };
        }
        job.child.take()
    };
    if let Some(child) = child {
        let mut child = child.lock().expect("child");
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Stop every sign-in a family member has under way.
pub(crate) fn cancel_all(ctx: &Shared, person: &str) {
    for agent in ["claude", "codex", "agy"] {
        let _ = crate::subscription_login::cancel(ctx, Some(person), agent, false);
    }
    cancel_account(&job_key(Some(person), "grok"));
}

fn error(status: u16, message: &str) -> HttpResponse {
    json_response(status, &json!({"error": message}).to_string())
}

fn status_body(ctx: &Shared, person: Option<&str>, agent: &str) -> Option<serde_json::Value> {
    crate::subscription_login::refresh(ctx, person, agent);
    let (name, list) = methods_of(ctx, person, agent)?;
    let grok_account = list
        .iter()
        .any(|m| m.kind == "account")
        .then(|| account_status(&job_key(person, &name)))
        .flatten();
    let subscription_account = crate::subscription_login::account_view(ctx, person, &name);
    let account = if grok_account.is_some() {
        serde_json::to_value(grok_account).unwrap_or(serde_json::Value::Null)
    } else {
        serde_json::to_value(subscription_account).unwrap_or(serde_json::Value::Null)
    };
    let mut body = json!({
        "agent": name,
        "signed_in": list.iter().any(|m| m.kind != "subscription" && m.signed_in),
        "methods": list,
        "account": account,
    });
    if let Some(me) = person {
        body["person"] = json!(me);
        body["signed_in"] = json!(false);
        body["subscription_signed_in"] = json!(crate::people::plan_signed_in(ctx, me, &name));
    } else if let Some(signed) = subscription_signed_in(ctx, &name) {
        body["subscription_signed_in"] = json!(signed);
    }
    Some(body)
}

/// The agent name in `/v1/sign-in/{agent}` and `/v1/sign-in/{agent}/{method}`.
pub fn parse_path(path: &str) -> Option<(&str, Option<&str>)> {
    let rest = path.strip_prefix("/v1/sign-in/")?;
    let (agent, method) = match rest.split_once('/') {
        Some((agent, method)) => (agent, Some(method)),
        None => (rest, None),
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    (ok(agent) && method.is_none_or(ok)).then_some((agent, method))
}

/// `GET /v1/sign-in/{agent}`.
pub fn status_response(ctx: &Shared, person: Option<&str>, agent: &str) -> HttpResponse {
    match status_body(ctx, person, agent) {
        Some(body) => json_response(200, &body.to_string()),
        None => error(404, "there's no coding agent with that name"),
    }
}

#[derive(Deserialize)]
struct SignInBody {
    method: String,
    #[serde(default)]
    value: Option<String>,
    /// Pasted authorization code for a subscription login that asked for one.
    #[serde(default)]
    code: Option<String>,
}

/// `POST /v1/sign-in/{agent}`: `{method, value}` saves a key or token;
/// `{method}` alone starts an account sign-in.
pub fn sign_in_response(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    agent: &str,
    backend: Option<&Arc<dyn crate::backend::Backend>>,
) -> HttpResponse {
    sign_in_with(ctx, request, agent, backend, find_grok)
}

fn sign_in_with(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    agent: &str,
    backend: Option<&Arc<dyn crate::backend::Backend>>,
    grok: impl Fn() -> Option<PathBuf>,
) -> HttpResponse {
    let person = crate::people::of_request(request);
    let person = person.as_deref();
    let Some((name, list)) = methods_for(ctx, person, agent) else {
        return error(404, "there's no coding agent with that name");
    };
    let body: SignInBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return error(400, "send method, and value for a key or token"),
    };
    let Some(method) = list.into_iter().find(|m| m.id == body.method) else {
        return error(400, "that isn't a way to sign in this agent");
    };
    if method.kind == "subscription" {
        if body.value.is_some() {
            return error(400, "a subscription sign-in takes no value");
        }
        if !crate::subscription::supports_subscription(&name) {
            return error(400, "that agent has no subscription sign-in");
        }
        let result = if let Some(code) = body.code.as_deref() {
            crate::subscription_login::submit_code(ctx, person, &name, code)
        } else {
            crate::subscription_login::start(ctx, backend, person, &name)
        };
        return match result {
            Ok(_) => match status_body(ctx, person, &name) {
                Some(body) => json_response(200, &body.to_string()),
                None => error(404, "there's no coding agent with that name"),
            },
            Err((status, message)) => error(status, &message),
        };
    }
    if method.kind == "account" {
        if body.value.is_some() {
            return error(400, "an account sign-in takes no value");
        }
        let Some(program) = grok() else {
            return error(
                409,
                if person.is_some() {
                    "Grok Build isn't installed on this Mac, so it can't sign in with your xAI account here."
                } else {
                    "Grok Build isn't installed on this Mac, so it can't sign in with your xAI account here. Use an xAI API key instead."
                },
            );
        };
        let status = start_grok_account(ctx, person, &program);
        let code = if status.state == "failed" { 500 } else { 202 };
        return json_response(code, &json!({"agent": name, "account": status}).to_string());
    }
    let warning = match save_value(ctx, &method, body.value) {
        Ok(warning) => warning,
        Err(response) => return *response,
    };
    json_response(
        200,
        &json!({
            "agent": name,
            "saved": method.id,
            "warning": warning,
            "status": status_body(ctx, person, &name),
        })
        .to_string(),
    )
}

/// Checks a pasted key or token, saves it to the private secrets file and
/// loads it. The answer is a warning about its look, if any; the error is the
/// refusal to send. Neither repeats the value.
fn save_value(
    ctx: &Shared,
    method: &Method,
    value: Option<String>,
) -> std::result::Result<Option<String>, Box<HttpResponse>> {
    let refuse = |status: u16, message: &str| Err(Box::new(error(status, message)));
    let Some(raw) = value.map(Zeroizing::new) else {
        return refuse(400, "paste the key or token");
    };
    if raw.len() > MAX_SECRET_LEN {
        return refuse(400, "that's too long to be a key");
    }
    let (value, warning) = match check_secret(&raw, method.prefix, "the ones its site creates") {
        Ok((value, warning)) => (Zeroizing::new(value), warning),
        Err(err) => return refuse(400, &format!("That didn't work: {err}.")),
    };
    if method.strict && !value.starts_with(method.prefix) {
        return refuse(
            400,
            &format!(
                "That isn't a {}: they start with {}.",
                method.title, method.prefix
            ),
        );
    }
    if method.env == "ANTHROPIC_API_KEY" && exeat_core::is_claude_consumer_oauth_token(&value) {
        return refuse(
            400,
            "That is a Claude subscription OAuth token (sk-ant-oat…). Paste an Anthropic API key (sk-ant-api…) instead.",
        );
    }
    let Some(file) = ctx.secrets.file_for_saving() else {
        return refuse(500, "this daemon has no secrets file to save to");
    };
    let _guard = file_lock().lock().expect("secrets file");
    // Held across save, reload and any restore, so an `exeat login` or
    // `logout` running meanwhile can't slip a change in between.
    let Ok(lock) = lock_secrets(&file) else {
        return refuse(500, "the key couldn't be saved on this Mac");
    };
    let Ok(before) = read_secrets(&file) else {
        return refuse(500, "the secrets file on this Mac couldn't be read");
    };
    if save_secret_locked(&lock, &file, method.env, &value).is_err() {
        return refuse(500, "the key couldn't be saved on this Mac");
    }
    if reload(ctx).is_err() {
        let restored: Result<()> = match &before {
            Some(text) => write_private(&file, text),
            None => fs::remove_file(&file).map_err(Into::into),
        };
        if restored.is_err() || reload(ctx).is_err() {
            return refuse(
                500,
                "the key was refused, and the secrets file couldn't be put back; check it and restart the daemon",
            );
        }
        return refuse(
            400,
            "That doesn't look like a real key, so it wasn't saved.",
        );
    }
    crate::credhealth::clear_env(ctx, method.env);
    Ok(warning)
}

/// Forgets a saved key or token and loads the secrets again. True when there
/// was one.
fn forget_value(ctx: &Shared, method: &Method) -> std::result::Result<bool, Box<HttpResponse>> {
    let refuse = |message: &str| Err(Box::new(error(500, message)));
    let _guard = file_lock().lock().expect("secrets file");
    let Some(file) = ctx.secrets.file_for_saving() else {
        return refuse("this daemon has no secrets file");
    };
    let removed =
        lock_secrets(&file).and_then(|lock| remove_secret_locked(&lock, &file, method.env));
    let Ok(removed) = removed else {
        return refuse("the key couldn't be removed");
    };
    if reload(ctx).is_err() {
        return refuse(
            "the key was removed from disk, but the daemon could not reload its secrets; restart the daemon",
        );
    }
    crate::credhealth::clear_env(ctx, method.env);
    Ok(removed)
}

/// The API key method of a web-search service. No agent signs in with one, so they are apart
/// from [`key_method`]'s.
fn search_key_method(id: &str) -> Option<Method> {
    let service = exeat_core::egress::search_service(id)?;
    let (help, prefix) = match service.id {
        "tavily" => ("Create one at app.tavily.com.", "tvly-"),
        "exa" => ("Create one at dashboard.exa.ai.", ""),
        "brave" => ("Create one at api-dashboard.search.brave.com.", ""),
        _ => ("", ""),
    };
    Some(Method {
        id: service.id.to_string(),
        kind: "key",
        title: format!("{} API key", service.title),
        help: help.to_string(),
        prefix,
        env: service.env,
        strict: false,
        signed_in: false,
        detail: None,
    })
}

/// The key method of a service in `/v1/keys`: one for models or one for web search.
fn service_key_method(id: &str) -> Option<Method> {
    key_method(id).or_else(|| search_key_method(id))
}

/// The service in `/v1/keys/{provider}`.
pub fn parse_key_path(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/v1/keys/")?;
    service_key_method(id).map(|_| id)
}

/// Every service that takes an API key, for models and then for web search, with whether one is
/// saved. No coding agent has to be installed: chat uses these keys too.
fn keys_with_status(ctx: &Shared) -> Vec<serde_json::Value> {
    let models = exeat_core::recipe::PROVIDERS
        .iter()
        .filter_map(|p| Some(("model", p.id, p.title, key_method(p.id)?)));
    let search = exeat_core::egress::SEARCH_SERVICES
        .iter()
        .filter_map(|s| Some(("search", s.id, s.title, search_key_method(s.id)?)));
    models
        .chain(search)
        .map(|(used_for, id, title, mut method)| {
            let saved = env_saved_in(ctx, method.env);
            method.signed_in = saved && crate::credhealth::env_usable(ctx, method.env);
            let mut row = json!({
                "id": id,
                "title": title,
                "used_for": used_for,
                "help": method.help,
                "prefix": method.prefix,
                "saved": saved,
                "usable": method.signed_in,
            });
            if saved && !method.signed_in {
                row["detail"] = json!(method_detail(ctx, &method));
            }
            row
        })
        .collect()
}

/// `GET /v1/keys`.
pub fn keys_response(ctx: &Shared) -> HttpResponse {
    json_response(200, &json!({"keys": keys_with_status(ctx)}).to_string())
}

#[derive(Deserialize)]
struct KeyBody {
    #[serde(default)]
    value: Option<String>,
}

/// `PUT /v1/keys/{provider}` with `{"value": "…"}`: saves a service's key
/// under the name every agent and chat already reads it by.
pub fn save_key_response(ctx: &Shared, request: &HttpRequest, provider: &str) -> HttpResponse {
    let Some(method) = service_key_method(provider) else {
        return error(404, "there's no service with that name");
    };
    let body: KeyBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return error(400, "send the key as value"),
    };
    match save_value(ctx, &method, body.value) {
        Ok(warning) => json_response(
            200,
            &json!({"saved": method.id, "warning": warning, "keys": keys_with_status(ctx)})
                .to_string(),
        ),
        Err(response) => *response,
    }
}

/// `DELETE /v1/keys/{provider}`.
pub fn remove_key_response(ctx: &Shared, provider: &str) -> HttpResponse {
    let Some(method) = service_key_method(provider) else {
        return error(404, "there's no service with that name");
    };
    match forget_value(ctx, &method) {
        Ok(removed) => json_response(
            200,
            &json!({"removed": removed, "note": KEY_REMOVED, "keys": keys_with_status(ctx)})
                .to_string(),
        ),
        Err(response) => *response,
    }
}

const KEY_REMOVED: &str = "Removed. The key keeps working until you delete it where you made it.";

/// `DELETE /v1/sign-in/{agent}/{method}`: removes a saved key or token, or
/// the account sign-in, and stops one that is waiting.
pub fn sign_out_response(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    agent: &str,
    method_id: &str,
) -> HttpResponse {
    let person = crate::people::of_request(request);
    let person = person.as_deref();
    let Some((name, list)) = methods_for(ctx, person, agent) else {
        return error(404, "there's no coding agent with that name");
    };
    let Some(method) = list.into_iter().find(|m| m.id == method_id) else {
        return error(404, "that isn't a way to sign in this agent");
    };
    if method.kind == "subscription" {
        let cancel_only = crate::api::query_value(&request.target, "cancel_only")
            .is_some_and(|value| value == "true" || value == "1")
            || request.target.contains("cancel_only=true");
        return match crate::subscription_login::cancel(ctx, person, &name, !cancel_only) {
            Ok(_) => match status_body(ctx, person, &name) {
                Some(body) => json_response(200, &body.to_string()),
                None => error(404, "there's no coding agent with that name"),
            },
            Err((status, message)) => error(status, &message),
        };
    }
    let removed = if method.kind == "account" {
        let _guard = file_lock().lock().expect("secrets file");
        cancel_account(&job_key(person, &name));
        let own = crate::people::state_dir(&ctx.state_dir, person);
        crate::plan_models::forget(&own, &name);
        let removed = match fs::remove_file(crate::grok_session::auth_path(&own)) {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return error(500, "the sign-in couldn't be removed"),
        };
        if let Some(me) = person {
            ctx.secrets.forget_person(me);
        } else if reload(ctx).is_err() {
            return error(
                500,
                "the sign-in was removed from disk, but the daemon could not reload its secrets; restart the daemon",
            );
        }
        if let Some(id) = grok_secret_id(ctx).filter(|_| person.is_none()) {
            ctx.creds.clear(id);
        }
        removed
    } else {
        match forget_value(ctx, &method) {
            Ok(removed) => removed,
            Err(response) => return *response,
        }
    };
    let note = match method.kind {
        "account" => "Signed out. Grok on this Mac outside exeat keeps its own sign-in.",
        "token" => {
            "Removed. The token keeps working until it expires or you revoke it where you made it."
        }
        _ => KEY_REMOVED,
    };
    json_response(
        200,
        &json!({
            "agent": name,
            "removed": removed,
            "note": note,
            "status": status_body(ctx, person, &name),
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-signin-{tag}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const POLICY: &str = "version: 1\ndefault: deny\nsecrets:\n  - id: xai\n    env: XAI_API_KEY\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.x.ai]\n    optional: true\n";

    fn ctx(tag: &str) -> (Arc<Shared>, PathBuf) {
        ctx_with(tag, POLICY)
    }

    fn ctx_with(tag: &str, policy: &str) -> (Arc<Shared>, PathBuf) {
        let dir = temp_dir(tag);
        let mut policy = exeat_core::load_policy_str(policy).unwrap();
        exeat_core::egress::bind_service_keys(&mut policy);
        let file = dir.join("secrets.env");
        let secrets =
            crate::secrets::SecretStore::load_with_state(&policy, None, Some(&dir)).unwrap();
        assert_eq!(secrets.file_for_saving(), Some(file));
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        (ctx, dir)
    }

    fn post(body: serde_json::Value) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            target: "/v1/sign-in/grok".into(),
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        }
    }

    #[test]
    fn a_saved_key_is_used_at_once_and_never_echoed() {
        let (ctx, dir) = ctx("key");
        let key = "xai-test-key-AbC123456789";
        assert!(!ctx.secrets.has("xai"));
        let response = sign_in_with(
            &ctx,
            &post(json!({"method": "xai", "value": format!("  {key}\n")})),
            "grok",
            None,
            || None,
        );
        let body = String::from_utf8(response.body.clone()).unwrap();
        assert_eq!(response.status, 200, "{body}");
        assert!(!body.contains(key), "the key is not repeated: {body}");
        assert!(ctx.secrets.has("xai"));
        assert_eq!(ctx.secrets.get("xai").as_deref(), Some(key));
        let file = dir.join("secrets.env");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let status: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(status["status"]["signed_in"], true);

        let response = sign_out_response(&ctx, &post(json!({})), "grok", "xai");
        assert_eq!(response.status, 200);
        assert!(!ctx.secrets.has("xai"));
        assert!(!fs::read_to_string(&file).unwrap().contains(key));
    }

    #[test]
    fn a_key_is_saved_by_service_with_no_agent_installed() {
        let (ctx, dir) = ctx("keys");
        let row = |body: &[u8], id: &str| -> serde_json::Value {
            let body: serde_json::Value = serde_json::from_slice(body).unwrap();
            let rows = body["keys"].as_array().unwrap().clone();
            rows.into_iter().find(|r| r["id"] == id).unwrap()
        };
        assert!(methods(&dir, "opencode").is_none(), "nothing is added");
        let before = keys_response(&ctx);
        for id in ["openrouter", "anthropic", "openai", "xai", "groq", "gemini"] {
            assert_eq!(row(&before.body, id)["saved"], false, "{id}");
        }

        let key = "xai-test-key-AbC123456789";
        let response = save_key_response(&ctx, &post(json!({"value": format!(" {key}\n")})), "xai");
        let text = String::from_utf8(response.body.clone()).unwrap();
        assert_eq!(response.status, 200, "{text}");
        assert!(!text.contains(key), "{text}");
        assert_eq!(row(&response.body, "xai")["saved"], true);
        assert_eq!(ctx.secrets.get("xai").as_deref(), Some(key));
        // The same key, seen from the agent that uses the service.
        assert!(signed_in(&ctx, "grok"));

        let other = "sk-or-v1-test-AbC123456789";
        let response = save_key_response(&ctx, &post(json!({"value": other})), "openrouter");
        assert_eq!(response.status, 200);
        assert!(fs::read_to_string(dir.join("secrets.env"))
            .unwrap()
            .contains(&format!("OPENROUTER_API_KEY={other}")));

        let response = remove_key_response(&ctx, "xai");
        assert_eq!(response.status, 200);
        assert_eq!(row(&response.body, "xai")["saved"], false);
        assert_eq!(row(&response.body, "openrouter")["saved"], true);
        assert!(!ctx.secrets.has("xai"));
    }

    #[test]
    fn a_search_key_is_saved_and_ready_to_send_with_no_binding_in_the_policy() {
        let (ctx, _dir) = ctx_with(
            "keys-search",
            &format!("{POLICY}clients:\n  planloopd:\n    providers: [tavily, exa, brave]\n"),
        );
        let row = |id: &str| {
            keys_with_status(&ctx)
                .into_iter()
                .find(|r| r["id"] == id)
                .unwrap()
        };
        for id in ["tavily", "exa", "brave"] {
            assert_eq!(row(id)["used_for"], "search", "{id}");
            assert_eq!(row(id)["saved"], false, "{id}");
        }
        assert_eq!(row("openrouter")["used_for"], "model");

        let key = "tvly-test-key-AbC123456789";
        let response = save_key_response(&ctx, &post(json!({"value": key})), "tavily");
        let text = String::from_utf8(response.body.clone()).unwrap();
        assert_eq!(response.status, 200, "{text}");
        assert!(!text.contains(key), "{text}");
        assert_eq!(row("tavily")["saved"], true);
        assert_eq!(row("tavily")["usable"], true);
        // Loaded at once, and the one egress sends to the service.
        assert_eq!(ctx.secrets.get("tavily").as_deref(), Some(key));
        assert_eq!(crate::egress::configured_providers(&ctx), ["tavily"]);

        crate::credhealth::observe_status(&ctx, "tavily", 401);
        assert_eq!(row("tavily")["usable"], false);
        assert_eq!(remove_key_response(&ctx, "tavily").status, 200);
        assert_eq!(row("tavily")["saved"], false);
        assert_eq!(parse_key_path("/v1/keys/brave"), Some("brave"));
    }

    #[test]
    fn a_key_saved_through_an_agent_shows_by_service_and_bad_ones_are_refused() {
        let (ctx, _dir) = ctx("keys-bad");
        let saved = sign_in_with(
            &ctx,
            &post(json!({"method": "xai", "value": "xai-test-key-AbC123456789"})),
            "grok",
            None,
            || None,
        );
        assert_eq!(saved.status, 200);
        assert!(keys_with_status(&ctx)
            .iter()
            .any(|r| r["id"] == "xai" && r["saved"] == true));
        for (provider, value, status) in [
            ("openrouter", json!("two words"), 400),
            ("openrouter", json!(""), 400),
            ("openrouter", serde_json::Value::Null, 400),
            ("anthropic", json!("sk-ant-oat01-not-an-api-key"), 400),
            ("nobody", json!("abc"), 404),
        ] {
            let response = save_key_response(&ctx, &post(json!({"value": value})), provider);
            assert_eq!(response.status, status, "{provider}");
        }
        assert_eq!(remove_key_response(&ctx, "nobody").status, 404);
        assert_eq!(parse_key_path("/v1/keys/openrouter"), Some("openrouter"));
        assert_eq!(parse_key_path("/v1/keys/github"), None);
        assert_eq!(parse_key_path("/v1/keys"), None);
    }

    #[test]
    fn bad_values_are_refused_without_repeating_them() {
        let (ctx, _dir) = ctx("bad");
        for (agent, method, value) in [
            ("grok", "xai", "two words"),
            ("grok", "xai", ""),
            ("codex", "codex-account", "sk-not-an-access-token"),
        ] {
            let response = sign_in_with(
                &ctx,
                &post(json!({"method": method, "value": value})),
                agent,
                None,
                || None,
            );
            let body = String::from_utf8(response.body).unwrap();
            assert_eq!(response.status, 400, "{agent} {method}: {body}");
            if !value.is_empty() {
                assert!(!body.contains(value), "{body}");
            }
        }
        let oat = "sk-ant-oat01-not-an-api-key";
        let response = sign_in_with(
            &ctx,
            &post(json!({"method": "anthropic", "value": oat})),
            "claude",
            None,
            || None,
        );
        let body = String::from_utf8(response.body).unwrap();
        assert_eq!(response.status, 400, "{body}");
        assert!(body.contains("sk-ant-api"), "{body}");
        assert!(!body.contains(oat), "{body}");
        let response = sign_in_with(
            &ctx,
            &post(json!({"method": "gemini", "value": "AIza123456"})),
            "grok",
            None,
            || None,
        );
        assert_eq!(response.status, 400, "a key for another agent");
        let response = sign_in_with(
            &ctx,
            &post(json!({"method": "x", "value": "y"})),
            "nobody",
            None,
            || None,
        );
        assert_eq!(response.status, 404);
    }

    #[test]
    fn a_key_in_a_secrets_file_elsewhere_counts_as_signed_in() {
        let dir = temp_dir("elsewhere");
        let other = dir.join("test-secrets.env");
        fs::write(&other, "ANTHROPIC_API_KEY=sk-ant-api03-test\n").unwrap();
        let policy = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let secrets =
            crate::secrets::SecretStore::load_with_state(&policy, Some(&other), Some(&dir))
                .unwrap();
        let ctx = crate::harness::assemble(policy, secrets, dir, Duration::from_secs(5)).unwrap();
        assert!(signed_in(&ctx, "claude"));
        assert!(!signed_in(&ctx, "agy"));
    }

    #[test]
    fn subscription_methods_are_listed_beside_api_keys() {
        let dir = temp_dir("methods");
        let ids = |agent: &str| -> Vec<String> {
            methods(&dir, agent)
                .unwrap()
                .1
                .into_iter()
                .map(|m| m.id)
                .collect()
        };
        assert_eq!(ids("grok"), ["grok-account", "xai"]);
        assert_eq!(ids("claude"), ["claude-subscription", "anthropic"]);
        assert_eq!(
            ids("codex"),
            ["codex-subscription", "codex-account", "openai"]
        );
        assert_eq!(ids("agy"), ["agy-subscription", "gemini"]);
        assert!(methods(&dir, "nobody").is_none());
    }

    #[test]
    fn only_xai_addresses_and_codes_are_passed_on() {
        assert_eq!(
            sign_in_url("Open \u{1b}[1mhttps://accounts.x.ai/device?user_code=ABCD-1234\u{1b}[0m to continue.")
                .as_deref(),
            Some("https://accounts.x.ai/device?user_code=ABCD-1234")
        );
        assert_eq!(sign_in_url("visit https://evil.example/x.ai"), None);
        assert_eq!(sign_in_url("visit https://x.ai.evil.example/"), None);
        assert_eq!(sign_in_url("visit https://user@accounts.x.ai/"), None);
        assert_eq!(
            sign_in_url("Open https://ACCOUNTS.X.AI to continue").as_deref(),
            Some("https://accounts.x.ai/"),
            "the host is lowercased and the path made explicit"
        );
        assert_eq!(
            sign_in_url("https://x.ai?code=1").as_deref(),
            Some("https://x.ai/?code=1")
        );
    }

    #[test]
    fn sign_in_addresses_that_a_browser_reads_differently_are_refused() {
        for line in [
            // A browser takes `\` for `/`: the host would be evil.com.
            "https://evil.com\\.x.ai",
            "https://evil.com\\.x.ai/device",
            "https://accounts.x.ai\\@evil.com/",
            "https://accounts.x.ai/\\evil.com",
            // User info, in every spelling.
            "https://accounts.x.ai@evil.com/",
            "https://evil.com@accounts.x.ai/",
            "https://:pw@accounts.x.ai/",
            "https://evil.com%40accounts.x.ai/",
            // Ports.
            "https://accounts.x.ai:443/",
            "https://accounts.x.ai:8443/device",
            "https://accounts.x.ai:/",
            // Hosts that aren't plain DNS names.
            "https://evil.com%2F.x.ai/",
            "https://evil.com%2e.x.ai/",
            "https://.x.ai/",
            "https://x.ai./",
            "https://accounts..x.ai/",
            "https://-a.x.ai/",
            "https://xn--x-.x.ai/",
            "https://[::1].x.ai/",
            "https://ac\u{0441}ounts.x.ai/",
            "https://evilx.ai/",
            "https://x.ai.evil.com/",
            "https:///x.ai/",
            "https://",
            // Nothing past the host that a browser would rewrite.
            "https://accounts.x.ai/\u{00e9}",
        ] {
            assert_eq!(sign_in_url(line), None, "{line}");
        }
        let long = format!("https://accounts.x.ai/{}", "a".repeat(600));
        assert_eq!(sign_in_url(&long), None, "too long");
        for (line, want) in [
            (
                "https://accounts.x.ai/device",
                "https://accounts.x.ai/device",
            ),
            ("https://grok.com/sign-in#x", "https://grok.com/sign-in#x"),
            ("(https://x.com/i/flow).", "https://x.com/i/flow"),
            ("https://auth.x.ai/a?b=c&d=e", "https://auth.x.ai/a?b=c&d=e"),
        ] {
            assert_eq!(sign_in_url(line).as_deref(), Some(want), "{line}");
        }
    }

    #[test]
    fn a_sign_out_that_cannot_reload_is_an_error() {
        let (ctx, dir) = ctx("reload");
        let key = "xai-test-key-Reload123456";
        let response = sign_in_with(
            &ctx,
            &post(json!({"method": "xai", "value": key})),
            "grok",
            None,
            || None,
        );
        assert_eq!(response.status, 200);
        assert!(ctx.secrets.has("xai"));
        // Something else spoils the file: the next reload fails.
        let file = dir.join("secrets.env");
        let mut text = fs::read_to_string(&file).unwrap();
        text.push_str("this line has no equals sign\n");
        fs::write(&file, text).unwrap();
        let response = sign_out_response(&ctx, &post(json!({})), "grok", "xai");
        let body = String::from_utf8(response.body).unwrap();
        assert_eq!(response.status, 500, "{body}");
        assert!(body.contains("restart the daemon"), "{body}");
        assert!(!body.contains(key), "{body}");
        assert!(!fs::read_to_string(&file).unwrap().contains(key));
    }

    #[test]
    fn the_secrets_lock_leaves_nothing_behind_and_excludes_other_writers() {
        let dir = temp_dir("lock");
        let file = dir.join("secrets.env");
        save_secret(&file, "A", "1").unwrap();
        save_secret(&file, "B", "2").unwrap();
        assert!(remove_secret(&file, "A").unwrap());
        assert!(!remove_secret(&file, "A").unwrap());
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["secrets.env"], "no lock or temp files");
        // Another process's lock: a second open of the directory, as the
        // CLI would make, waits until it is let go.
        let held = lock_secrets(&file).unwrap();
        let other = fs::File::open(&dir).unwrap();
        assert!(matches!(
            other.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        let writer = {
            let file = file.clone();
            std::thread::spawn(move || save_secret(&file, "C", "3"))
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(!fs::read_to_string(&file).unwrap().contains("C=3"));
        drop(held);
        writer.join().unwrap().unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "B=2\nC=3\n");
        // Concurrent writers each keep their own line.
        let writers: Vec<_> = (0..8)
            .map(|n| {
                let file = file.clone();
                std::thread::spawn(move || save_secret(&file, &format!("K{n}"), "v"))
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().unwrap();
        }
        let text = fs::read_to_string(&file).unwrap();
        for n in 0..8 {
            assert!(text.contains(&format!("K{n}=v\n")), "{text}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_secrets_file_is_an_error_not_an_empty_one() {
        let dir = temp_dir("unreadable");
        // A directory where the file should be: reading it fails, but not
        // with NotFound.
        let file = dir.join("secrets.env");
        fs::create_dir_all(&file).unwrap();
        assert!(remove_secret(&file, "A").is_err());
        assert!(save_secret(&file, "A", "1").is_err());
        assert!(!remove_secret(&dir.join("missing.env"), "A").unwrap());
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            sign_in_code("Enter the code: WXYZ-5678").as_deref(),
            Some("WXYZ-5678")
        );
        assert_eq!(
            sign_in_code("Your code is QWERTY12").as_deref(),
            Some("QWERTY12")
        );
        assert_eq!(sign_in_code("token eyJhbGciOiJIUzI1NiJ9.payload.sig"), None);
        assert_eq!(sign_in_code("Waiting for you to finish"), None);
    }

    #[test]
    fn an_account_sign_in_shows_the_address_and_code_and_finishes() {
        let (ctx, dir) = ctx("account");
        let bin = temp_dir("bin").join("grok");
        let auth = crate::grok_session::auth_path(&dir);
        fs::write(
            &bin,
            r#"#!/bin/sh
[ "$1 $2" = "login --device-auth" ] || exit 3
echo 'Open https://accounts.x.ai/device and enter code ABCD-1234'
echo 'secret-looking line sk-should-not-pass'
sleep 1
cat > "$GROK_HOME/auth.json" <<'END'
{"https://auth.x.ai::client": {"key": "access", "refresh_token": "refresh", "oidc_client_id": "client", "oidc_issuer": "https://auth.x.ai"}}
END
"#,
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        let program = bin.clone();
        let response = sign_in_with(
            &ctx,
            &post(json!({"method": "grok-account"})),
            "grok",
            None,
            move || Some(program.clone()),
        );
        assert_eq!(response.status, 202);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_code = false;
        loop {
            let status = account_status("grok").unwrap();
            if status.code.as_deref() == Some("ABCD-1234") {
                assert_eq!(status.url.as_deref(), Some("https://accounts.x.ai/device"));
                saw_code = true;
            }
            if status.state == "signed-in" || status.state == "failed" {
                assert_eq!(status.state, "signed-in", "{status:?}");
                break;
            }
            assert!(Instant::now() < deadline, "{status:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_code);
        assert_eq!(
            fs::metadata(&auth).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let body = String::from_utf8(status_response(&ctx, None, "grok").body).unwrap();
        assert!(!body.contains("sk-should-not-pass"));
        assert!(body.contains("\"signed_in\":true"), "{body}");
        let response = sign_out_response(&ctx, &post(json!({})), "grok", "grok-account");
        assert_eq!(response.status, 200);
        assert!(!auth.exists());
    }
}
