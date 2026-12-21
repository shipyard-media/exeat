//! `exeat login claude`, `exeat logout claude`, `exeat login codex`,
//! `exeat login grok [--subscription]`, `exeat logout grok`,
//! `exeat login agy`.
//!
//! Claude Code signs in with an Anthropic API key, stored as
//! `ANTHROPIC_API_KEY=…` in the private secrets file (0600) and never
//! printed. A leftover `CLAUDE_CODE_OAUTH_TOKEN` from an older install is
//! ignored by the daemon and can be removed with `exeat logout claude`.

use anyhow::{anyhow, Context, Result};
use exeat_core::NAME;
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};

/// Leftover host variable from older installs. Never loaded or injected.
pub const CLAUDE_TOKEN_ENV: &str = exeat_daemon::signin::CLAUDE_TOKEN_ENV;

/// Why exeat does not offer a ChatGPT login for Codex in V1.
pub const CODEX_DECISION: &str = "\
Codex signs in to exeat with an OpenAI API key, or with a Codex access token
from a ChatGPT Business or Enterprise workspace (`exeat login codex
--access-token`).

The ChatGPT browser login (`codex login`) is not offered: it is a set of
short-lived tokens that Codex refreshes itself, with single-use refresh
tokens, so the sandbox would need a refreshable login or exeat would need
to rewrite Codex's own auth file. See SECURITY.md.

Use an OpenAI API key (OPENAI_API_KEY, from platform.openai.com). Paste it
below to keep it in ~/.exeat/secrets.env (mode 0600), then start the daemon
with the Codex policy.";

pub const CODEX_ACCESS_DECISION: &str = "\
A Codex access token comes from your ChatGPT workspace's Access tokens page
(Business and Enterprise workspaces, if the owner allows it). Pick the Codex
scope and an expiry. It starts with `at-`, does not refresh, and runs Codex
as you, so revoke it there when you stop using it.

exeat keeps it as CODEX_ACCESS_TOKEN in ~/.exeat/secrets.env (mode 0600).
The sandbox gets a placeholder; the proxy adds the real token only on
chatgpt.com's Codex routes and on auth.openai.com's token check.";

pub const CODEX_ACCESS_TOKEN: KeyKind = KeyKind {
    env: "CODEX_ACCESS_TOKEN",
    what: "Codex access token",
    prefix: "at-",
};

/// How Grok Build signs in to exeat, shown before `exeat login grok`.
pub const GROK_DECISION: &str = "\
Grok Build signs in to exeat with an xAI API key, or with your SuperGrok or
X Premium subscription.

This stores an API key from console.x.ai. exeat keeps it in
~/.exeat/secrets.env (mode 0600); the sandbox sees a placeholder and the proxy
adds the real key only on requests to api.x.ai.

To use your subscription instead, run `exeat login grok --subscription`.";

/// What `exeat login grok --subscription` does, shown before it starts.
pub const GROK_SUBSCRIPTION_NOTE: &str = "\
Sign in Grok Build with your SuperGrok or X Premium subscription.

1. exeat runs `grok login` with its own Grok home, ~/.exeat/grok. Your browser
   opens to sign in to xAI (add --device-auth to sign in with a code instead).
2. That sign-in belongs to exeat. Your own Grok on this Mac keeps its own
   sign-in: Grok's refresh tokens work once, so the two must not share one.
3. The daemon keeps the sign-in on this Mac and refreshes it there. Agents in
   the sandbox only ever see a placeholder; the proxy adds the current access
   token on the way to cli-chat-proxy.grok.com. The refresh token never
   enters the sandbox.";

/// How agy signs in to exeat, shown before `exeat login agy`.
pub const AGY_DECISION: &str = "\
The Antigravity CLI (agy) signs in to exeat with a Gemini API key.

Create one at aistudio.google.com (Get API key). exeat keeps it in
~/.exeat/secrets.env (mode 0600) as GEMINI_API_KEY; the sandbox sees a
placeholder and the proxy adds the real key only on requests to
generativelanguage.googleapis.com.

agy's Google account sign-in and Application Default Credentials are not
offered: agy refreshes those itself, so the sandbox would need a long-lived
Google credential. Pay-as-you-go use on a Google Cloud project is not
offered either, for the same reason.";

/// An API key `exeat login` can store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyKind {
    /// The variable in secrets.env.
    pub env: &'static str,
    /// "OpenAI API key".
    pub what: &'static str,
    /// What real keys start with; anything else is saved with a warning.
    pub prefix: &'static str,
}

pub const OPENAI_KEY: KeyKind = KeyKind {
    env: "OPENAI_API_KEY",
    what: "OpenAI API key",
    prefix: "sk-",
};
pub const XAI_KEY: KeyKind = KeyKind {
    env: "XAI_API_KEY",
    what: "xAI API key",
    prefix: "xai-",
};
pub const GEMINI_KEY: KeyKind = KeyKind {
    env: "GEMINI_API_KEY",
    what: "Gemini API key",
    prefix: "AIza",
};
pub const ANTHROPIC_KEY: KeyKind = KeyKind {
    env: "ANTHROPIC_API_KEY",
    what: "Anthropic API key",
    prefix: "sk-ant-api",
};

pub use exeat_daemon::signin::{check_secret, remove_secret, save_secret};
#[cfg(test)]
use exeat_daemon::signin::{remove, upsert};

/// Remove a leftover Claude consumer OAuth token from `secrets`. True when
/// there was one. Like every change to the file it holds the secrets lock,
/// so it can't undo a sign-in the daemon saves meanwhile, and a file that
/// can't be read is an error, not "no token".
pub fn remove_claude_token(secrets: &Path) -> Result<bool> {
    remove_secret(secrets, CLAUDE_TOKEN_ENV)
}

/// Turns terminal echo back on when dropped.
struct EchoOff {
    active: bool,
}

impl EchoOff {
    fn new() -> Self {
        let active = Command::new("stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        Self { active }
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("stty")
                .arg("echo")
                .stdin(Stdio::inherit())
                .status();
        }
    }
}

/// Read one line from stdin. On a terminal, echo is off while typing.
fn read_secret_line(prompt: &str) -> Result<String> {
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    if terminal {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
    }
    let guard = terminal.then(EchoOff::new);
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .context("read the token")?;
    drop(guard);
    if terminal {
        eprintln!();
    }
    Ok(line)
}

pub struct LoginOptions {
    /// Read the key from stdin.
    pub stdin: bool,
}

/// How Claude Code signs in to exeat, shown before `exeat login claude`.
pub const CLAUDE_DECISION: &str = "\
Claude Code signs in to exeat with an Anthropic API key.

Create one at console.anthropic.com. exeat keeps it in
~/.exeat/secrets.env (mode 0600) as ANTHROPIC_API_KEY; the sandbox sees a
placeholder and the proxy adds the real key only on requests to
api.anthropic.com.

A Claude Pro or Max subscription is used only by running the official
`claude` CLI signed in through Anthropic's own first-party flow. exeat
does not extract, store, or proxy Claude.ai OAuth tokens.";

/// `exeat login claude`. `--api-key` is accepted as the same path.
pub fn login_claude(state: &Path, options: &LoginOptions, daemon_running: bool) -> Result<()> {
    if !options.stdin {
        eprintln!("{CLAUDE_DECISION}\n");
    }
    login_key(state, &ANTHROPIC_KEY, false, daemon_running).map(|_| ())
}

fn restart_note(daemon_running: bool) {
    if daemon_running {
        println!(
            "A daemon is running. Restart it so it picks this up: stop it and run `{NAME} daemon` again, or `launchctl kickstart -k gui/$(id -u)/com.exeat.daemon` if it runs as a launch agent."
        );
    }
}

/// An Anthropic API key, or why a pasted Claude consumer OAuth token was
/// refused. The error never contains the input.
pub fn check_anthropic_api_key(raw: &str) -> std::result::Result<(String, Option<String>), String> {
    let (key, warning) = check_secret(raw, ANTHROPIC_KEY.prefix, "Anthropic API keys")?;
    if exeat_core::is_claude_consumer_oauth_token(&key) {
        return Err(
            "that is a Claude subscription OAuth token (sk-ant-oat…). Paste an Anthropic API key (sk-ant-api…) instead."
                .into(),
        );
    }
    Ok((key, warning))
}

/// Read and store an API key. With `optional`, an empty answer skips
/// without an error (`exeat login codex` explains first, then offers).
pub fn login_key(
    state: &Path,
    kind: &KeyKind,
    optional: bool,
    daemon_running: bool,
) -> Result<bool> {
    let secrets = state.join("secrets.env");
    let prompt = if optional {
        format!("Paste your {} (or press Return to skip): ", kind.what)
    } else {
        format!("Paste your {}: ", kind.what)
    };
    let line = read_secret_line(&prompt)?;
    if optional && line.trim().is_empty() {
        println!("Nothing saved.");
        return Ok(false);
    }
    let like = format!("{} keys", kind.what.trim_end_matches(" API key"));
    let (key, warning) = if kind.env == ANTHROPIC_KEY.env {
        check_anthropic_api_key(&line).map_err(|err| anyhow!(err))?
    } else {
        check_secret(&line, kind.prefix, &like).map_err(|err| anyhow!(err))?
    };
    if let Some(warning) = warning {
        eprintln!("{NAME}: warning: {warning}");
    }
    save_secret(&secrets, kind.env, &key)?;
    drop(key);
    println!(
        "Saved your {} as {} in {}.",
        kind.what,
        kind.env,
        secrets.display()
    );
    restart_note(daemon_running);
    Ok(true)
}

/// `exeat login codex --access-token`. Unlike an API key, a token that
/// does not start with `at-` is refused: Codex would read it as a different
/// kind of credential.
pub fn login_codex_access_token(state: &Path, stdin: bool, daemon_running: bool) -> Result<()> {
    let secrets = state.join("secrets.env");
    let line = if stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
        text
    } else {
        read_secret_line("Paste your Codex access token: ")?
    };
    let token = codex_access_token(&line).map_err(|err| anyhow!(err))?;
    save_secret(&secrets, CODEX_ACCESS_TOKEN.env, &token)?;
    drop(token);
    println!(
        "Saved your Codex access token as {} in {}.",
        CODEX_ACCESS_TOKEN.env,
        secrets.display()
    );
    restart_note(daemon_running);
    Ok(())
}

/// A pasted Codex access token, trimmed, or why it was refused. The error
/// never contains the token.
pub fn codex_access_token(line: &str) -> std::result::Result<String, String> {
    let (token, _) = check_secret(line, CODEX_ACCESS_TOKEN.prefix, "Codex access tokens")?;
    if !token.starts_with(CODEX_ACCESS_TOKEN.prefix) {
        return Err(
            "that is not a Codex access token (they start with `at-`). Create one on your ChatGPT workspace's Access tokens page."
                .into(),
        );
    }
    Ok(token)
}

/// `exeat logout codex`: removes the Codex access token, not the API key.
pub fn logout_codex(state: &Path, daemon_running: bool) -> Result<()> {
    let secrets = state.join("secrets.env");
    let found = remove_secret(&secrets, CODEX_ACCESS_TOKEN.env)?;
    if found {
        println!(
            "Removed your Codex access token from {}. It stays valid until it expires or you revoke it on your ChatGPT workspace's Access tokens page.",
            secrets.display()
        );
        if daemon_running {
            println!("Restart the daemon so it stops using it.");
        }
    } else {
        println!("No Codex access token was saved.");
    }
    Ok(())
}

/// `exeat logout claude`: removes the API key and any leftover consumer
/// OAuth token from older installs.
pub fn logout_claude(state: &Path, daemon_running: bool) -> Result<()> {
    let secrets = state.join("secrets.env");
    let removed_key = remove_secret(&secrets, ANTHROPIC_KEY.env)?;
    let mut removed_oauth = remove_claude_token(&secrets)?;
    for name in ["CLAUDE_OAUTH_TOKEN", "CLAUDE_SUBSCRIPTION"] {
        removed_oauth |= remove_secret(&secrets, name)?;
    }
    if removed_key || removed_oauth {
        if removed_key {
            println!("Removed your Anthropic API key from {}.", secrets.display());
        }
        if removed_oauth {
            println!(
                "Removed a leftover Claude consumer OAuth token from {}. exeat does not use that token.",
                secrets.display()
            );
        }
        if daemon_running {
            println!("Restart the daemon so it stops using it.");
        }
    } else {
        println!("No Claude credential was stored in {}.", secrets.display());
    }
    Ok(())
}

/// The `grok login` command exeat runs: GROK_HOME is exeat's own.
pub fn grok_login_command(grok_home: &Path, device_auth: bool) -> Command {
    exeat_daemon::signin::grok_login_command(Path::new("grok"), grok_home, device_auth)
}

/// Checks a finished `grok login` and tightens the file modes. The error
/// never contains a token.
pub fn check_grok_sign_in(state: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let home = exeat_daemon::grok_session::grok_home(state);
    let path = exeat_daemon::grok_session::auth_path(state);
    match exeat_daemon::grok_session::GrokSession::load(&path) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Err(anyhow!(
                "`grok login` did not leave a sign-in in {}. Run `{NAME} login grok --subscription` again.",
                path.display()
            ))
        }
        Err(err) => {
            return Err(anyhow!(
                "{err:#}. Sign in with your xAI account (SuperGrok or X Premium), not an API key or a company sign-in."
            ))
        }
    }
    let _ = fs::set_permissions(&home, fs::Permissions::from_mode(0o700));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 600 {}", path.display()))?;
    Ok(())
}

/// `exeat login grok --subscription`.
pub fn login_grok_subscription(
    state: &Path,
    device_auth: bool,
    daemon_running: bool,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    eprintln!("{GROK_SUBSCRIPTION_NOTE}\n");
    let home = exeat_daemon::grok_session::grok_home(state);
    fs::create_dir_all(&home).with_context(|| format!("create {}", home.display()))?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    match grok_login_command(&home, device_auth).status() {
        Ok(status) if status.success() => {}
        Ok(status) => {
            return Err(anyhow!(
                "`grok login` exited with {status}; nothing was saved"
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow!(
                "`grok` is not on PATH. Install Grok Build on this Mac:\n    npm install -g @xai-official/grok\nthen run `{NAME} login grok --subscription` again."
            ));
        }
        Err(err) => return Err(err).context("run `grok login`"),
    }
    check_grok_sign_in(state)?;
    println!("Saved your Grok sign-in for exeat.");
    restart_note(daemon_running);
    Ok(())
}

/// `exeat logout grok`: removes exeat's Grok sign-in. The API key stays.
pub fn logout_grok(state: &Path, daemon_running: bool) -> Result<()> {
    let path = exeat_daemon::grok_session::auth_path(state);
    match fs::remove_file(&path) {
        Ok(()) => {
            println!(
                "Removed exeat's Grok sign-in ({}). Your own Grok on this Mac is not affected. An XAI_API_KEY in secrets.env stays; remove that line to stop using it.",
                path.display()
            );
            if daemon_running {
                println!("Restart the daemon so it stops using it.");
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("No Grok sign-in was stored in {}.", path.display());
        }
        Err(err) => return Err(err).with_context(|| format!("remove {}", path.display())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FAKE: &str = "sk-ant-oat01-fake-token-for-tests_AbC-123";

    #[test]
    fn a_claude_oauth_token_is_refused_as_an_api_key() {
        let err = check_anthropic_api_key(FAKE).unwrap_err();
        assert!(err.contains("sk-ant-api"), "{err}");
        assert!(!err.contains(FAKE), "{err}");
        let (key, warning) = check_anthropic_api_key("sk-ant-api03-placeholder").unwrap();
        assert_eq!(key, "sk-ant-api03-placeholder");
        assert!(warning.is_none());
    }

    #[test]
    fn upsert_and_remove_keep_other_lines() {
        let text =
            "# keys\nANTHROPIC_API_KEY=sk-ant-api03-placeholder\nCLAUDE_CODE_OAUTH_TOKEN=old\n";
        let updated = upsert(text, CLAUDE_TOKEN_ENV, "new");
        assert_eq!(
            updated,
            "# keys\nANTHROPIC_API_KEY=sk-ant-api03-placeholder\nCLAUDE_CODE_OAUTH_TOKEN=new\n"
        );
        assert_eq!(
            upsert("A_KEY=x", CLAUDE_TOKEN_ENV, "t"),
            "A_KEY=x\nCLAUDE_CODE_OAUTH_TOKEN=t\n"
        );
        assert_eq!(
            upsert("", CLAUDE_TOKEN_ENV, "t"),
            "CLAUDE_CODE_OAUTH_TOKEN=t\n"
        );
        let (kept, found) = remove(&updated, CLAUDE_TOKEN_ENV);
        assert!(found);
        assert_eq!(kept, "# keys\nANTHROPIC_API_KEY=sk-ant-api03-placeholder\n");
        let (same, found) = remove(&kept, CLAUDE_TOKEN_ENV);
        assert!(!found);
        assert_eq!(same, kept);
        // A comment that mentions the name is not an assignment.
        let (kept, found) = remove(
            "# CLAUDE_CODE_OAUTH_TOKEN is set by exeat login\n",
            CLAUDE_TOKEN_ENV,
        );
        assert!(!found);
        assert!(kept.contains("exeat login"));
    }

    #[test]
    fn a_leftover_oauth_token_is_removed_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-login-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let secrets = dir.join("secrets.env");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &secrets,
            format!("OPENAI_API_KEY=sk-placeholder\nCLAUDE_CODE_OAUTH_TOKEN={FAKE}\n"),
        )
        .unwrap();
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(remove_claude_token(&secrets).unwrap());
        assert_eq!(
            fs::read_to_string(&secrets).unwrap(),
            "OPENAI_API_KEY=sk-placeholder\n"
        );
        assert_eq!(
            fs::metadata(&secrets).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!remove_claude_token(&secrets).unwrap());
        assert!(!remove_claude_token(&dir.join("missing.env")).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn logout_reports_a_file_it_cannot_read_and_keeps_other_lines() {
        let state = std::env::temp_dir().join(format!(
            "exeat-logout-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let secrets = state.join("secrets.env");
        // No file at all: nothing to remove, not an error.
        logout_codex(&state, false).unwrap();
        logout_claude(&state, false).unwrap();
        // A file that can't be read is an error, not "no token saved".
        fs::create_dir_all(&secrets).unwrap();
        let err = logout_codex(&state, false).unwrap_err();
        assert!(format!("{err:#}").contains("secrets.env"), "{err:#}");
        assert!(logout_claude(&state, false).is_err());
        fs::remove_dir(&secrets).unwrap();
        // Only the Codex token goes; a key the daemon saved stays.
        save_secret(&secrets, CODEX_ACCESS_TOKEN.env, "at-placeholder").unwrap();
        save_secret(&secrets, OPENAI_KEY.env, "sk-placeholder").unwrap();
        logout_codex(&state, false).unwrap();
        assert_eq!(
            fs::read_to_string(&secrets).unwrap(),
            format!("{}=sk-placeholder\n", OPENAI_KEY.env)
        );
        assert_eq!(fs::read_dir(&state).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn api_keys_are_checked_and_stored_like_the_sign_in() {
        assert_eq!(
            check_secret(" xai-placeholder-key\n", XAI_KEY.prefix, "xAI keys").unwrap(),
            ("xai-placeholder-key".to_string(), None)
        );
        let (_, warning) = check_secret("sk-placeholder", XAI_KEY.prefix, "xAI keys").unwrap();
        assert!(warning.unwrap().contains("xai-"));
        let err = check_secret("xai two parts", XAI_KEY.prefix, "xAI keys").unwrap_err();
        assert!(!err.contains("xai two"));
        let dir = std::env::temp_dir().join(format!(
            "exeat-keys-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let secrets = dir.join("secrets.env");
        save_secret(&secrets, XAI_KEY.env, "xai-placeholder-key").unwrap();
        save_secret(&secrets, OPENAI_KEY.env, "sk-placeholder-openai").unwrap();
        save_secret(&secrets, ANTHROPIC_KEY.env, "sk-ant-api03-placeholder").unwrap();
        save_secret(&secrets, XAI_KEY.env, "xai-placeholder-key-2").unwrap();
        let text = fs::read_to_string(&secrets).unwrap();
        assert_eq!(
            text,
            "OPENAI_API_KEY=sk-placeholder-openai\nANTHROPIC_API_KEY=sk-ant-api03-placeholder\nXAI_API_KEY=xai-placeholder-key-2\n"
        );
        assert_eq!(
            fs::metadata(&secrets).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            [
                OPENAI_KEY.env,
                XAI_KEY.env,
                ANTHROPIC_KEY.env,
                GEMINI_KEY.env
            ],
            [
                "OPENAI_API_KEY",
                "XAI_API_KEY",
                "ANTHROPIC_API_KEY",
                "GEMINI_API_KEY"
            ]
        );
        let (_, warning) =
            check_secret("AIzaSyPlaceholder", GEMINI_KEY.prefix, "Gemini keys").unwrap();
        assert!(warning.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_grok_notes_name_both_ways_in() {
        for needle in ["API key", "console.x.ai", "api.x.ai", "--subscription"] {
            assert!(GROK_DECISION.contains(needle), "{needle}");
        }
        for needle in [
            "~/.exeat/grok",
            "--device-auth",
            "refresh tokens work once",
            "cli-chat-proxy.grok.com",
            "never",
        ] {
            assert!(GROK_SUBSCRIPTION_NOTE.contains(needle), "{needle}");
        }
        for needle in [
            "Gemini API key",
            "aistudio.google.com",
            "GEMINI_API_KEY",
            "generativelanguage.googleapis.com",
            "Application Default Credentials",
        ] {
            assert!(AGY_DECISION.contains(needle), "{needle}");
        }
        for needle in [
            "Anthropic API key",
            "ANTHROPIC_API_KEY",
            "does not extract, store, or proxy",
        ] {
            assert!(CLAUDE_DECISION.contains(needle), "{needle}");
        }
        assert!(!CLAUDE_DECISION.contains("setup-token"));
    }

    #[test]
    fn grok_login_uses_exeats_own_home_and_no_other_credential() {
        let command = grok_login_command(Path::new("/s/grok"), true);
        let args: Vec<_> = command
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(command.get_program(), "grok");
        assert_eq!(args, ["login", "--device-auth"]);
        let envs: Vec<_> = command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().to_string(),
                    v.map(|v| v.to_string_lossy().to_string()),
                )
            })
            .collect();
        assert!(envs.contains(&("GROK_HOME".into(), Some("/s/grok".into()))));
        for name in [
            "XAI_API_KEY",
            "GROK_AUTH_PROVIDER_COMMAND",
            "GROK_OIDC_ISSUER",
        ] {
            assert!(envs.contains(&(name.into(), None)), "{name} is removed");
        }
        let plain: Vec<_> = grok_login_command(Path::new("/s/grok"), false)
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(plain, ["login"]);
    }

    #[test]
    fn a_grok_sign_in_is_checked_and_made_private() {
        use std::os::unix::fs::PermissionsExt;
        let state = std::env::temp_dir().join(format!(
            "exeat-grok-login-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let home = state.join("grok");
        fs::create_dir_all(&home).unwrap();
        let path = home.join("auth.json");
        assert!(check_grok_sign_in(&state).is_err(), "no file yet");
        fs::write(&path, r#"{"xai::api_key":{"key":"xai-secret-1"}}"#).unwrap();
        let err = check_grok_sign_in(&state).unwrap_err().to_string();
        assert!(err.contains("not an API key"), "{err}");
        assert!(!err.contains("xai-secret-1"), "{err}");
        fs::write(
            &path,
            r#"{"https://auth.x.ai::c1":{"key":"a1","refresh_token":"r1","oidc_issuer":"https://auth.x.ai","oidc_client_id":"c1"}}"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        check_grok_sign_in(&state).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&home).unwrap().permissions().mode() & 0o777,
            0o700
        );
        logout_grok(&state, false).unwrap();
        assert!(!path.exists());
        logout_grok(&state, false).unwrap();
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn the_codex_decision_names_the_reasons() {
        for needle in [
            "API key",
            "refresh",
            "--access-token",
            "SECURITY.md",
            "OPENAI_API_KEY",
        ] {
            assert!(CODEX_DECISION.contains(needle), "{needle}");
        }
        for needle in ["at-", "revoke", "CODEX_ACCESS_TOKEN", "placeholder"] {
            assert!(CODEX_ACCESS_DECISION.contains(needle), "{needle}");
        }
    }

    #[test]
    fn a_codex_access_token_must_start_with_at() {
        assert_eq!(
            codex_access_token("  at-fake-token-for-tests\n").unwrap(),
            "at-fake-token-for-tests"
        );
        let refused = codex_access_token("eyJhbGciOiJSUzI1NiJ9.fake.jwt").unwrap_err();
        assert!(refused.contains("at-"), "{refused}");
        assert!(!refused.contains("eyJ"), "{refused}");
        assert!(codex_access_token("").is_err());
    }
}
