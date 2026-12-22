//! In-app consumer-subscription login for `claude`, `agy`, and `codex`.
//!
//! The unmodified vendor CLI runs inside the agent's sandbox. This module
//! parses only an https URL and an optional user code from the CLI output.
//! Token bytes are never read, stored, or returned.

use crate::backend::Backend;
use crate::state::Shared;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_OUTPUT: usize = 64 * 1024;
const LOGIN_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Account sign-in state returned on `GET /v1/sign-in/{agent}`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AccountView {
    pub status: String,
    pub url: Option<String>,
    pub user_code: Option<String>,
    pub needs_code: bool,
    pub error: Option<String>,
}

/// How long `POST` waits for a URL or completion before returning.
pub fn start_wait() -> Duration {
    if let Ok(ms) = std::env::var("EXEAT_LOGIN_WAIT_MS") {
        if let Ok(ms) = ms.parse::<u64>() {
            return Duration::from_millis(ms.max(1));
        }
    }
    if cfg!(feature = "test-harness") {
        Duration::from_millis(400)
    } else {
        Duration::from_secs(2)
    }
}

/// A running login the daemon can write a pasted code to and cancel.
pub trait LoginSession: Send {
    fn poll_output(&mut self) -> String;
    fn write_code(&mut self, code: &str) -> Result<(), String>;
    fn try_done(&mut self) -> Option<Result<(), String>>;
    fn cancel(&mut self);
}

/// Starts a login session. Tests inject a scripted driver.
pub trait LoginDriver: Send + Sync {
    fn start(
        &self,
        ctx: &Arc<Shared>,
        backend: Option<&Arc<dyn Backend>>,
        agent: &str,
    ) -> Result<Box<dyn LoginSession>, String>;
}

struct Job {
    view: AccountView,
    session: Option<Box<dyn LoginSession>>,
}

/// Per-daemon login jobs, one per agent.
pub struct LoginHub {
    jobs: BTreeMap<String, Job>,
    driver: Option<Arc<dyn LoginDriver>>,
}

impl LoginHub {
    pub fn new() -> Self {
        Self {
            jobs: BTreeMap::new(),
            driver: None,
        }
    }

    /// Replace the production container driver. Tests use this.
    pub fn set_driver(&mut self, driver: Arc<dyn LoginDriver>) {
        self.driver = Some(driver);
    }
}

impl Default for LoginHub {
    fn default() -> Self {
        Self::new()
    }
}

/// Current account view, or `None` when idle.
pub fn account_view(ctx: &Shared, agent: &str) -> Option<AccountView> {
    ctx.subscription_login
        .lock()
        .expect("subscription login")
        .jobs
        .get(agent)
        .map(|job| job.view.clone())
}

/// Refresh a running job from CLI output and auth-file metadata.
pub fn refresh(ctx: &Shared, agent: &str) {
    let mut hub = ctx.subscription_login.lock().expect("subscription login");
    let Some(job) = hub.jobs.get_mut(agent) else {
        return;
    };
    if !matches!(job.view.status.as_str(), "pending" | "needs_code") {
        return;
    }
    if let Some(session) = job.session.as_mut() {
        let chunk = session.poll_output();
        apply_output(agent, &mut job.view, &chunk);
        if crate::subscription::subscription_signed_in(&ctx.state_dir, agent) {
            job.view.status = "signed_in".into();
            job.view.needs_code = false;
            job.view.error = None;
            if let Some(mut session) = job.session.take() {
                session.cancel();
            }
            return;
        }
        if let Some(done) = session.try_done() {
            match done {
                Ok(()) if crate::subscription::subscription_signed_in(&ctx.state_dir, agent) => {
                    job.view.status = "signed_in".into();
                    job.view.needs_code = false;
                    job.view.error = None;
                }
                Ok(()) => {
                    job.view.status = "failed".into();
                    job.view.error = Some("the sign-in didn't finish".into());
                }
                Err(_) => {
                    job.view.status = "failed".into();
                    job.view.error = Some("the sign-in didn't finish".into());
                }
            }
            job.session = None;
        }
    }
}

/// Start a login, or return the one already running.
pub fn start(
    ctx: &Arc<Shared>,
    backend: Option<&Arc<dyn Backend>>,
    agent: &str,
) -> Result<AccountView, (u16, String)> {
    refresh(ctx, agent);
    {
        let hub = ctx.subscription_login.lock().expect("subscription login");
        if let Some(job) = hub.jobs.get(agent) {
            if matches!(job.view.status.as_str(), "pending" | "needs_code") {
                return Ok(job.view.clone());
            }
        }
    }
    if ctx.policy.agent(agent).is_none() {
        return Err((409, format!("this daemon's policy has no '{agent}' agent")));
    }
    crate::subscription::prepare_auth_home(&ctx.state_dir, agent)
        .map_err(|_| (500, "the sign-in couldn't be set up on this Mac".into()))?;
    let driver = {
        let hub = ctx.subscription_login.lock().expect("subscription login");
        hub.driver.clone()
    };
    let session = if let Some(driver) = driver {
        driver
            .start(ctx, backend, agent)
            .map_err(|err| (500, err))?
    } else {
        Box::new(ContainerSession::start(ctx, backend, agent)?) as Box<dyn LoginSession>
    };
    {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        hub.jobs.insert(
            agent.to_string(),
            Job {
                view: AccountView {
                    status: "pending".into(),
                    url: None,
                    user_code: None,
                    needs_code: false,
                    error: None,
                },
                session: Some(session),
            },
        );
    }
    let deadline = Instant::now() + start_wait();
    loop {
        refresh(ctx, agent);
        let view = account_view(ctx, agent).unwrap_or(AccountView {
            status: "failed".into(),
            url: None,
            user_code: None,
            needs_code: false,
            error: Some("the sign-in didn't finish".into()),
        });
        if view.url.is_some()
            || view.user_code.is_some()
            || matches!(view.status.as_str(), "signed_in" | "failed" | "needs_code")
            || Instant::now() >= deadline
        {
            return Ok(view);
        }
        thread::sleep(Duration::from_millis(40));
    }
}

/// Write a pasted authorization code to the running login.
pub fn submit_code(ctx: &Shared, agent: &str, raw: &str) -> Result<AccountView, (u16, String)> {
    let code = check_code(raw).map_err(|err| (400, err))?;
    refresh(ctx, agent);
    {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        let Some(job) = hub.jobs.get_mut(agent) else {
            return Err((409, "no subscription login is waiting for a code".into()));
        };
        if !matches!(job.view.status.as_str(), "pending" | "needs_code") {
            return Err((409, "no subscription login is waiting for a code".into()));
        }
        let Some(session) = job.session.as_mut() else {
            return Err((409, "no subscription login is waiting for a code".into()));
        };
        session
            .write_code(&code)
            .map_err(|_| (500, "the code couldn't be sent to the sign-in".into()))?;
        job.view.needs_code = false;
        if job.view.status == "needs_code" {
            job.view.status = "pending".into();
        }
    }
    let deadline = Instant::now() + start_wait();
    loop {
        refresh(ctx, agent);
        let view = account_view(ctx, agent).unwrap();
        if matches!(view.status.as_str(), "signed_in" | "failed") || Instant::now() >= deadline {
            return Ok(view);
        }
        thread::sleep(Duration::from_millis(40));
    }
}

/// Cancel an in-flight login. When `sign_out` is true, also clear auth files.
pub fn cancel(ctx: &Shared, agent: &str, sign_out: bool) -> Result<AccountView, (u16, String)> {
    {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        if let Some(job) = hub.jobs.get_mut(agent) {
            if let Some(mut session) = job.session.take() {
                session.cancel();
            }
            job.view = AccountView {
                status: "cancelled".into(),
                url: None,
                user_code: None,
                needs_code: false,
                error: None,
            };
        }
    }
    if sign_out {
        crate::subscription::clear_auth_home(&ctx.state_dir, agent)
            .map_err(|_| (500, "the sign-in couldn't be removed".into()))?;
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        hub.jobs.insert(
            agent.to_string(),
            Job {
                view: AccountView {
                    status: "cancelled".into(),
                    url: None,
                    user_code: None,
                    needs_code: false,
                    error: None,
                },
                session: None,
            },
        );
    }
    Ok(account_view(ctx, agent).unwrap_or(AccountView {
        status: "cancelled".into(),
        url: None,
        user_code: None,
        needs_code: false,
        error: None,
    }))
}

/// A pasted code: one line, no control characters.
pub fn check_code(raw: &str) -> Result<String, String> {
    let code = raw.trim_end_matches(['\r', '\n']);
    if code.trim().is_empty() {
        return Err("paste the authorization code".into());
    }
    if code.chars().any(|c| c.is_control()) {
        return Err("the code has a line break or control character".into());
    }
    if code.len() > 4096 {
        return Err("that's too long to be an authorization code".into());
    }
    Ok(code.to_string())
}

fn apply_output(agent: &str, view: &mut AccountView, chunk: &str) {
    if chunk.is_empty() {
        return;
    }
    for line in chunk.lines() {
        if view.url.is_none() {
            view.url = login_url(agent, line);
        }
        if view.user_code.is_none() {
            view.user_code = login_user_code(line);
        }
        if waiting_for_code(line) {
            view.needs_code = true;
        }
    }
    if view.needs_code && view.status == "pending" {
        view.status = "needs_code".into();
    }
}

fn waiting_for_code(line: &str) -> bool {
    let lower = strip_escapes(line).to_ascii_lowercase();
    lower.contains("paste")
        || lower.contains("authorization code")
        || lower.contains("enter the code")
        || lower.contains("enter code")
}

/// An https URL on a vendor sign-in host. Nothing else is passed on.
pub fn login_url(agent: &str, line: &str) -> Option<String> {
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
    let after_scheme = url.get("https://".len()..)?;
    let boundary = after_scheme
        .find(['/', '\\', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..boundary];
    let rest = &after_scheme[boundary..];
    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let host = authority.to_ascii_lowercase();
    if !host_allowed(agent, &host) {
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

fn host_allowed(agent: &str, host: &str) -> bool {
    let sites: &[&str] = match agent {
        "claude" => &["claude.ai", "claude.com", "anthropic.com"],
        "agy" => &["google.com", "googleapis.com"],
        "codex" => &["openai.com", "chatgpt.com"],
        _ => &[],
    };
    sites
        .iter()
        .any(|site| host == *site || host.ends_with(&format!(".{site}")))
}

/// A device or one-time code. Token-looking strings are not passed on.
pub fn login_user_code(line: &str) -> Option<String> {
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

struct ContainerSession {
    child: Arc<Mutex<Child>>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    output: Arc<Mutex<String>>,
    read: Mutex<usize>,
    backend: Arc<dyn Backend>,
    ctx: Arc<Shared>,
    session_id: String,
    started: Instant,
}

impl ContainerSession {
    fn start(
        ctx: &Arc<Shared>,
        backend: Option<&Arc<dyn Backend>>,
        agent: &str,
    ) -> Result<Self, (u16, String)> {
        let Some(backend) = backend else {
            return Err((503, "no container backend".into()));
        };
        let record = crate::api::start_login_sandbox(ctx, backend, agent)?;
        let mut command = attach_command(backend.name(), &record.container_id);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|_| {
            let _ = crate::api::stop_login_sandbox(ctx, backend, &record.id);
            (500, "the sign-in CLI couldn't start".into())
        })?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdin = child.stdin.take();
        let output = Arc::new(Mutex::new(String::new()));
        for pipe in [
            stdout.map(|p| Box::new(p) as Box<dyn Read + Send>),
            stderr.map(|p| Box::new(p) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let output = output.clone();
            thread::spawn(move || read_pipe(pipe, output));
        }
        Ok(Self {
            child: Arc::new(Mutex::new(child)),
            stdin: Arc::new(Mutex::new(stdin)),
            output,
            read: Mutex::new(0),
            backend: Arc::clone(backend),
            ctx: Arc::clone(ctx),
            session_id: record.id,
            started: Instant::now(),
        })
    }
}

impl LoginSession for ContainerSession {
    fn poll_output(&mut self) -> String {
        let output = self.output.lock().expect("login output");
        let mut read = self.read.lock().expect("login read");
        if *read >= output.len() {
            return String::new();
        }
        let chunk = output[*read..].to_string();
        *read = output.len();
        chunk
    }

    fn write_code(&mut self, code: &str) -> Result<(), String> {
        let mut stdin = self.stdin.lock().expect("login stdin");
        let Some(pipe) = stdin.as_mut() else {
            return Err("stdin closed".into());
        };
        writeln!(pipe, "{code}").map_err(|_| "write failed".to_string())?;
        pipe.flush().map_err(|_| "write failed".to_string())?;
        Ok(())
    }

    fn try_done(&mut self) -> Option<Result<(), String>> {
        if self.started.elapsed() > LOGIN_TIMEOUT {
            self.cancel();
            return Some(Err("timeout".into()));
        }
        let mut child = self.child.lock().expect("login child");
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = crate::api::stop_login_sandbox(&self.ctx, &self.backend, &self.session_id);
                if status.success() {
                    Some(Ok(()))
                } else {
                    Some(Err("exited".into()))
                }
            }
            Ok(None) => None,
            Err(_) => Some(Err("wait failed".into())),
        }
    }

    fn cancel(&mut self) {
        let _ = self.child.lock().expect("login child").kill();
        let _ = self.child.lock().expect("login child").wait();
        let _ = crate::api::stop_login_sandbox(&self.ctx, &self.backend, &self.session_id);
    }
}

fn attach_command(backend: &str, container_id: &str) -> Command {
    if backend == "container" {
        let mut command = Command::new(crate::backend::apple::container_bin());
        command.args(["attach", container_id]);
        command
    } else {
        let mut command = Command::new(backend);
        command.args(["attach", "--sig-proxy=false", container_id]);
        command
    }
}

fn read_pipe(mut pipe: Box<dyn Read + Send>, output: Arc<Mutex<String>>) {
    let mut buf = [0u8; 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                let mut out = output.lock().expect("login output");
                if out.len() >= MAX_OUTPUT {
                    continue;
                }
                let room = MAX_OUTPUT - out.len();
                out.push_str(&String::from_utf8_lossy(&buf[..n.min(room)]));
            }
        }
    }
}

/// Scripted login used by daemon tests. Never talks to Docker or the network.
#[cfg(any(test, feature = "test-harness"))]
pub struct ScriptedLogin {
    pub lines: Vec<String>,
    pub expect_code: Option<String>,
    pub marker: Option<String>,
    pub fail: bool,
    pub hang: bool,
}

#[cfg(any(test, feature = "test-harness"))]
struct ScriptedSession {
    lines: Vec<String>,
    emitted: bool,
    expect_code: Option<String>,
    got_code: bool,
    marker_home: std::path::PathBuf,
    marker: Option<String>,
    fail: bool,
    hang: bool,
    cancelled: bool,
    started: Instant,
}

#[cfg(any(test, feature = "test-harness"))]
impl LoginDriver for ScriptedLogin {
    fn start(
        &self,
        ctx: &Arc<Shared>,
        _backend: Option<&Arc<dyn Backend>>,
        agent: &str,
    ) -> Result<Box<dyn LoginSession>, String> {
        let home = crate::subscription::prepare_auth_home(&ctx.state_dir, agent)
            .map_err(|_| "auth home".to_string())?;
        Ok(Box::new(ScriptedSession {
            lines: self.lines.clone(),
            emitted: false,
            expect_code: self.expect_code.clone(),
            got_code: false,
            marker_home: home,
            marker: self.marker.clone(),
            fail: self.fail,
            hang: self.hang,
            cancelled: false,
            started: Instant::now(),
        }))
    }
}

#[cfg(any(test, feature = "test-harness"))]
impl LoginSession for ScriptedSession {
    fn poll_output(&mut self) -> String {
        if self.emitted {
            return String::new();
        }
        self.emitted = true;
        self.lines.join("\n")
    }

    fn write_code(&mut self, code: &str) -> Result<(), String> {
        if self.expect_code.as_deref() == Some(code) {
            self.got_code = true;
            self.write_marker();
            Ok(())
        } else if self.expect_code.is_some() {
            self.fail = true;
            Ok(())
        } else {
            Ok(())
        }
    }

    fn try_done(&mut self) -> Option<Result<(), String>> {
        if self.cancelled {
            return Some(Err("cancelled".into()));
        }
        if self.fail {
            return Some(Err("failed".into()));
        }
        if self.hang {
            return None;
        }
        if self.expect_code.is_some() && !self.got_code {
            return None;
        }
        if self.started.elapsed() < Duration::from_millis(20) {
            return None;
        }
        self.write_marker();
        Some(Ok(()))
    }

    fn cancel(&mut self) {
        self.cancelled = true;
    }
}

#[cfg(any(test, feature = "test-harness"))]
impl ScriptedSession {
    fn write_marker(&self) {
        let Some(rel) = &self.marker else {
            return;
        };
        let path = self.marker_home.join(rel);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, b"present");
    }
}

/// Install a scripted driver on this daemon. Tests only.
#[cfg(feature = "test-harness")]
pub fn set_scripted_login(ctx: &Shared, script: ScriptedLogin) {
    ctx.subscription_login
        .lock()
        .expect("subscription login")
        .set_driver(Arc::new(script));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vendor_urls_and_codes() {
        assert_eq!(
            login_url(
                "claude",
                "Open \u{1b}[1mhttps://claude.ai/oauth/authorize?x=1\u{1b}[0m"
            )
            .as_deref(),
            Some("https://claude.ai/oauth/authorize?x=1")
        );
        assert_eq!(
            login_url(
                "codex",
                "1. Open this link\n https://auth.openai.com/codex/device"
            )
            .as_deref(),
            Some("https://auth.openai.com/codex/device")
        );
        assert_eq!(login_url("claude", "https://evil.example/claude.ai"), None);
        assert_eq!(
            login_user_code("Enter this one-time code ABCD-EFGH").as_deref(),
            Some("ABCD-EFGH")
        );
        assert_eq!(
            login_user_code("token eyJhbGciOiJIUzI1NiJ9.payload.sig"),
            None
        );
        assert!(check_code("").is_err());
        assert!(check_code("ab\ncd").is_err());
        assert_eq!(check_code("abc123\n").unwrap(), "abc123");
    }
}
