//! `exeat login claude`, `exeat logout claude`, `exeat login codex`.
//!
//! The Claude sign-in is the one-year OAuth token `claude setup-token`
//! prints. It is stored like an API key, as `CLAUDE_CODE_OAUTH_TOKEN=…` in
//! the private secrets file (0600), and never printed. The daemon reads it
//! on start; the sandbox only ever sees a placeholder.

use anyhow::{anyhow, Context, Result};
use exeat_core::NAME;
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};

/// Host variable for the Claude subscription token, as Claude Code reads it.
pub const CLAUDE_TOKEN_ENV: &str = "CLAUDE_CODE_OAUTH_TOKEN";
/// What `claude setup-token` tokens start with.
pub const CLAUDE_TOKEN_PREFIX: &str = "sk-ant-oat";

/// Why exeat does not offer a ChatGPT login for Codex in V1.
pub const CODEX_DECISION: &str = "\
Codex signs in to exeat with an API key only, for now.

A ChatGPT login for Codex is a set of short-lived tokens that Codex refreshes
itself, with single-use refresh tokens: if exeat refreshed a copy, your own
Codex on this Mac would be signed out. The token also reaches all of
chatgpt.com's backend, not just model calls. Doing this safely needs a
separate exeat-owned login, host-side refresh, and path-scoped injection;
that is planned after V1.

Use an API key: put OPENAI_API_KEY=... in ~/.exeat/secrets.env (mode 0600)
and start the daemon with the Codex policy.";

/// A pasted token, cleaned, with a warning when it does not look like one
/// from `claude setup-token`. The error never contains the input.
pub fn check_token(raw: &str) -> std::result::Result<(String, Option<String>), String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("no token was entered".into());
    }
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the token has spaces or line breaks inside it; paste it as one line".into());
    }
    let warning = (!token.starts_with(CLAUDE_TOKEN_PREFIX)).then(|| {
        format!(
            "this does not start with {CLAUDE_TOKEN_PREFIX}, like the tokens `claude setup-token` prints. Saved anyway."
        )
    });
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

/// Store the Claude token in `secrets`.
pub fn save_claude_token(secrets: &Path, token: &str) -> Result<()> {
    let text = fs::read_to_string(secrets).unwrap_or_default();
    write_private(secrets, &upsert(&text, CLAUDE_TOKEN_ENV, token))
}

/// Remove the Claude token from `secrets`. True when there was one.
pub fn remove_claude_token(secrets: &Path) -> Result<bool> {
    let Ok(text) = fs::read_to_string(secrets) else {
        return Ok(false);
    };
    let (kept, found) = remove(&text, CLAUDE_TOKEN_ENV);
    if found {
        write_private(secrets, &kept)?;
    }
    Ok(found)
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

/// Run `claude setup-token` with this terminal. False when `claude` is not
/// on PATH.
fn run_setup_token() -> Result<bool> {
    match Command::new("claude").arg("setup-token").status() {
        Ok(status) => {
            if !status.success() {
                eprintln!(
                    "{NAME}: `claude setup-token` exited with {status}. If it printed a token, paste it below anyway."
                );
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).context("run `claude setup-token`"),
    }
}

pub struct LoginOptions {
    /// Read the token from stdin without running `claude setup-token`.
    pub stdin: bool,
}

/// `exeat login claude`.
pub fn login_claude(state: &Path, options: &LoginOptions, daemon_running: bool) -> Result<()> {
    let secrets = state.join("secrets.env");
    if !options.stdin {
        eprintln!(
            "\
Sign in Claude Code with your Claude subscription.

1. `claude setup-token` opens your browser to sign in to Claude, then prints a
   token that lasts a year.
2. Paste that token here. It is not shown while you type.
3. {NAME} keeps it in {} (mode 0600) on this Mac. Agents in the sandbox only
   ever see a placeholder; the proxy adds the real token on the way to
   api.anthropic.com.
",
            secrets.display()
        );
        if !run_setup_token()? {
            eprintln!(
                "\
`claude` is not on PATH. Install Claude Code on this Mac:
    npm install -g @anthropic-ai/claude-code
then run `claude setup-token` in another terminal and paste the token here.
"
            );
        }
    }
    let line = read_secret_line("Paste the token from `claude setup-token`: ")?;
    let (token, warning) = check_token(&line).map_err(|err| anyhow!(err))?;
    if let Some(warning) = warning {
        eprintln!("{NAME}: warning: {warning}");
    }
    save_claude_token(&secrets, &token)?;
    drop(token);
    println!("Saved your Claude sign-in.");
    if daemon_running {
        println!(
            "A daemon is running. Restart it so it picks up your sign-in: stop it and run `{NAME} daemon` again, or `launchctl kickstart -k gui/$(id -u)/com.exeat.daemon` if it runs as a launch agent."
        );
    }
    Ok(())
}

/// `exeat logout claude`.
pub fn logout_claude(state: &Path, daemon_running: bool) -> Result<()> {
    let secrets = state.join("secrets.env");
    if remove_claude_token(&secrets)? {
        println!(
            "Removed your Claude sign-in from {}. The token itself stays valid until it expires or you revoke it in your Claude account settings (claude.ai → Settings).",
            secrets.display()
        );
        if daemon_running {
            println!("Restart the daemon so it stops using it.");
        }
    } else {
        println!("No Claude sign-in was stored in {}.", secrets.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FAKE: &str = "sk-ant-oat01-fake-token-for-tests_AbC-123";

    #[test]
    fn tokens_are_checked_without_echoing_them() {
        assert_eq!(
            check_token(&format!("  {FAKE}\n")).unwrap(),
            (FAKE.to_string(), None)
        );
        let (token, warning) = check_token("sk-ant-api03-not-a-subscription").unwrap();
        assert_eq!(token, "sk-ant-api03-not-a-subscription");
        assert!(warning.unwrap().contains("sk-ant-oat"));
        for bad in [
            "",
            "   \n",
            "sk-ant-oat01 two parts",
            "sk-ant-oat01\u{7}bell",
        ] {
            let err = check_token(bad).unwrap_err();
            assert!(
                !err.contains("sk-ant-oat01"),
                "the input is not repeated: {err}"
            );
        }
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
    fn the_token_is_stored_private_and_removed_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-login-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let secrets = dir.join("secrets.env");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&secrets, "OPENAI_API_KEY=sk-placeholder\n").unwrap();
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o644)).unwrap();

        save_claude_token(&secrets, FAKE).unwrap();
        let text = fs::read_to_string(&secrets).unwrap();
        assert_eq!(
            text,
            format!("OPENAI_API_KEY=sk-placeholder\nCLAUDE_CODE_OAUTH_TOKEN={FAKE}\n")
        );
        assert_eq!(
            fs::metadata(&secrets).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Saved twice: still one line.
        save_claude_token(&secrets, FAKE).unwrap();
        assert_eq!(
            fs::read_to_string(&secrets)
                .unwrap()
                .matches(CLAUDE_TOKEN_ENV)
                .count(),
            1
        );
        // No temp files left behind.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        assert!(remove_claude_token(&secrets).unwrap());
        assert_eq!(
            fs::read_to_string(&secrets).unwrap(),
            "OPENAI_API_KEY=sk-placeholder\n"
        );
        assert!(!remove_claude_token(&secrets).unwrap());
        assert!(!remove_claude_token(&dir.join("missing.env")).unwrap());

        // A fresh state directory: the file is created 0600.
        let fresh = dir.join("fresh/secrets.env");
        save_claude_token(&fresh, FAKE).unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_codex_decision_names_the_reasons() {
        for needle in [
            "API key",
            "refresh",
            "chatgpt.com",
            "after V1",
            "OPENAI_API_KEY",
        ] {
            assert!(CODEX_DECISION.contains(needle), "{needle}");
        }
    }
}
