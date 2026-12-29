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
use std::process::{Child, ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_OUTPUT: usize = 64 * 1024;
const LOGIN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_URL_LEN: usize = 2048;

/// Account sign-in state returned on `GET /v1/sign-in/{agent}`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AccountView {
    pub status: String,
    pub url: Option<String>,
    pub user_code: Option<String>,
    pub needs_code: bool,
    pub error: Option<String>,
    /// Seconds left to finish a sign-in under way, so an app can say until when.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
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
    fn flush_output(&mut self) -> String;
    /// The unfinished line, such as a prompt that waits on its own line.
    fn open_line(&mut self) -> String;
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
        person: Option<&str>,
        agent: &str,
    ) -> Result<Box<dyn LoginSession>, String>;
}

type SessionHandle = Arc<Mutex<Box<dyn LoginSession>>>;

struct Job {
    generation: u64,
    view: AccountView,
    session: Option<SessionHandle>,
    started: Instant,
    /// The last thing the CLI said that is fit to show (`reason`).
    said: Option<String>,
}

/// Whose sign-in (None: the owner's) and to which agent.
type Key = (Option<String>, String);

fn key(person: Option<&str>, agent: &str) -> Key {
    (person.map(str::to_string), agent.to_string())
}

/// Per-daemon login jobs, one per person and agent, so two people can sign in
/// to the same agent at once and neither sees the other's page or code.
pub struct LoginHub {
    jobs: BTreeMap<Key, Job>,
    driver: Option<Arc<dyn LoginDriver>>,
    next_generation: u64,
    reaper_started: bool,
}

impl LoginHub {
    pub fn new() -> Self {
        Self {
            jobs: BTreeMap::new(),
            driver: None,
            next_generation: 1,
            reaper_started: false,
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

fn terminal(status: &str) -> bool {
    matches!(status, "signed_in" | "failed" | "cancelled")
}

fn active(status: &str) -> bool {
    matches!(status, "pending" | "needs_code")
}

fn clear_secrets_from_view(view: &mut AccountView) {
    if terminal(&view.status) {
        view.url = None;
        view.user_code = None;
        view.needs_code = false;
    }
}

/// Current account view, or `None` when idle.
pub fn account_view(ctx: &Shared, person: Option<&str>, agent: &str) -> Option<AccountView> {
    ctx.subscription_login
        .lock()
        .expect("subscription login")
        .jobs
        .get(&key(person, agent))
        .map(|job| {
            let mut view = job.view.clone();
            if active(&view.status) {
                let left = LOGIN_TIMEOUT.saturating_sub(job.started.elapsed());
                view.expires_in = Some(left.as_secs());
            }
            view
        })
}

fn ensure_reaper(ctx: &Arc<Shared>) {
    {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        if hub.reaper_started {
            return;
        }
        hub.reaper_started = true;
    }
    let weak = Arc::downgrade(ctx);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(5));
        let Some(ctx) = weak.upgrade() else {
            return;
        };
        reap_expired(&ctx, LOGIN_TIMEOUT);
    });
}

/// Cancel in-flight logins older than `ttl`. Used by the background reaper.
pub fn reap_expired(ctx: &Shared, ttl: Duration) {
    let stale: Vec<Key> = {
        let hub = ctx.subscription_login.lock().expect("subscription login");
        hub.jobs
            .iter()
            .filter(|(_, job)| active(&job.view.status) && job.started.elapsed() >= ttl)
            .map(|(key, _)| key.clone())
            .collect()
    };
    for key in stale {
        let _ = cancel(ctx, key.0.as_deref(), &key.1, false);
        if let Some(job) = ctx
            .subscription_login
            .lock()
            .expect("subscription login")
            .jobs
            .get_mut(&key)
        {
            if job.view.status == "cancelled" {
                job.view.status = "failed".into();
                job.view.error = Some("the sign-in took too long. Try again.".into());
                clear_secrets_from_view(&mut job.view);
            }
        }
    }
}

/// Refresh a running job from CLI output. Signed-in is set only after a
/// clean CLI exit and a metadata-only auth-file check.
pub fn refresh(ctx: &Shared, person: Option<&str>, agent: &str) {
    let key = key(person, agent);
    let own_state = crate::people::state_dir(&ctx.state_dir, person);
    let snapshot = {
        let hub = ctx.subscription_login.lock().expect("subscription login");
        hub.jobs.get(&key).and_then(|job| {
            if !active(&job.view.status) {
                return None;
            }
            job.session.clone().map(|session| (job.generation, session))
        })
    };
    let Some((generation, session)) = snapshot else {
        return;
    };
    let (chunk, open_line, done) = {
        let mut session = session.lock().expect("login session");
        let mut chunk = session.poll_output();
        let done = session.try_done();
        if done.is_some() {
            chunk.push_str(&session.flush_output());
        }
        (chunk, session.open_line(), done)
    };
    let mut finished = None;
    {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        let Some(job) = hub.jobs.get_mut(&key) else {
            return;
        };
        if job.generation != generation || !active(&job.view.status) {
            return;
        }
        apply_output(agent, &mut job.view, &chunk);
        if let Some(said) = chunk.lines().rev().find_map(reason) {
            job.said = Some(said);
        }
        // Claude Code asks with `Paste code here if prompted > ` and no
        // newline. A page is read from finished lines only.
        if waiting_for_code(&open_line) {
            ask_for_code(&mut job.view);
        }
        if let Some(done) = done {
            match done {
                Ok(()) if crate::subscription::subscription_signed_in(&own_state, agent) => {
                    job.view.status = "signed_in".into();
                    job.view.error = None;
                }
                done => {
                    let why = match done {
                        Ok(()) => "the CLI ended without saving a sign-in".to_string(),
                        Err(why) => why,
                    };
                    // Before there was a page or a question, nothing the CLI said can come
                    // from the person's sign-in, so its reason is shown (#66). After that
                    // it may repeat what they pasted.
                    let needles = ctx.secrets.needles();
                    let said = job
                        .said
                        .take()
                        .filter(|_| job.view.url.is_none() && !job.view.needs_code)
                        .filter(|said| !needles.iter().any(|n| !n.is_empty() && said.contains(n)));
                    let log = match &said {
                        Some(said) => format!("{why}: {said}"),
                        None => why,
                    };
                    log_failure(ctx, agent, "didn't finish", &log);
                    job.view.status = "failed".into();
                    job.view.error = Some(match said {
                        Some(said) => plain_reason(agent, &said),
                        None => "the sign-in didn't finish".into(),
                    });
                }
            }
            clear_secrets_from_view(&mut job.view);
            finished = job.session.take();
        }
    }
    drop(finished);
}

/// Start a login, or return the one already running.
pub fn start(
    ctx: &Arc<Shared>,
    backend: Option<&Arc<dyn Backend>>,
    person: Option<&str>,
    agent: &str,
) -> Result<AccountView, (u16, String)> {
    ensure_reaper(ctx);
    let key = key(person, agent);
    refresh(ctx, person, agent);
    let generation = {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        if let Some(job) = hub.jobs.get(&key) {
            if active(&job.view.status) {
                return Ok(job.view.clone());
            }
        }
        if ctx.policy.agent(agent).is_none() {
            return Err((409, format!("this daemon's policy has no '{agent}' agent")));
        }
        let generation = hub.next_generation;
        hub.next_generation = hub.next_generation.saturating_add(1);
        hub.jobs.insert(
            key.clone(),
            Job {
                generation,
                view: AccountView {
                    status: "pending".into(),
                    url: None,
                    user_code: None,
                    needs_code: false,
                    error: None,
                    expires_in: None,
                },
                session: None,
                started: Instant::now(),
                said: None,
            },
        );
        generation
    };
    if let Err(err) = crate::people::prepare_state_dir(&ctx.state_dir, person)
        .and_then(|own| crate::subscription::prepare_auth_home(&own, agent))
    {
        log_failure(ctx, agent, "couldn't start", &format!("{err:#}"));
        let _ = cancel(ctx, person, agent, false);
        return Err((500, "the sign-in couldn't be set up on this Mac".into()));
    }
    let driver = {
        let hub = ctx.subscription_login.lock().expect("subscription login");
        hub.driver.clone()
    };
    let spawned = if let Some(driver) = driver {
        driver
            .start(ctx, backend, person, agent)
            .map_err(|err| (500, err))
    } else if let Some(why) = crate::toolupdates::update_before_sign_in(ctx, backend, agent) {
        Err((409, why))
    } else {
        ContainerSession::start(ctx, backend, person, agent)
            .map(|session| Box::new(session) as Box<dyn LoginSession>)
    };
    let session = match spawned {
        Ok(session) => session,
        Err(err) => {
            log_failure(ctx, agent, "couldn't start", &err.1);
            let mut hub = ctx.subscription_login.lock().expect("subscription login");
            if hub
                .jobs
                .get(&key)
                .is_some_and(|job| job.generation == generation)
            {
                if let Some(job) = hub.jobs.get_mut(&key) {
                    job.view.status = "failed".into();
                    job.view.error = Some("the sign-in couldn't start".into());
                    clear_secrets_from_view(&mut job.view);
                }
            }
            return Err(err);
        }
    };
    let handle = Arc::new(Mutex::new(session));
    let keep = {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        match hub.jobs.get_mut(&key) {
            Some(job) if job.generation == generation && active(&job.view.status) => {
                job.session = Some(handle.clone());
                true
            }
            _ => false,
        }
    };
    if !keep {
        handle.lock().expect("login session").cancel();
        return Ok(account_view(ctx, person, agent).unwrap_or(AccountView {
            status: "cancelled".into(),
            url: None,
            user_code: None,
            needs_code: false,
            error: None,
            expires_in: None,
        }));
    }
    let deadline = Instant::now() + start_wait();
    loop {
        refresh(ctx, person, agent);
        let view = account_view(ctx, person, agent).unwrap_or(AccountView {
            status: "failed".into(),
            url: None,
            user_code: None,
            needs_code: false,
            error: Some("the sign-in didn't finish".into()),
            expires_in: None,
        });
        if view.url.is_some()
            || view.user_code.is_some()
            || matches!(
                view.status.as_str(),
                "signed_in" | "failed" | "needs_code" | "cancelled"
            )
            || Instant::now() >= deadline
        {
            return Ok(view);
        }
        thread::sleep(Duration::from_millis(40));
    }
}

/// Write a pasted authorization code to the running login.
pub fn submit_code(
    ctx: &Shared,
    person: Option<&str>,
    agent: &str,
    raw: &str,
) -> Result<AccountView, (u16, String)> {
    let code = check_code(raw).map_err(|err| (400, err))?;
    refresh(ctx, person, agent);
    let session = {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        let Some(job) = hub.jobs.get_mut(&key(person, agent)) else {
            return Err((409, "no subscription login is waiting for a code".into()));
        };
        if !active(&job.view.status) {
            return Err((409, "no subscription login is waiting for a code".into()));
        }
        let Some(session) = job.session.clone() else {
            return Err((409, "no subscription login is waiting for a code".into()));
        };
        job.view.needs_code = false;
        if job.view.status == "needs_code" {
            job.view.status = "pending".into();
        }
        session
    };
    session
        .lock()
        .expect("login session")
        .write_code(&code)
        .map_err(|_| (500, "the code couldn't be sent to the sign-in".into()))?;
    let deadline = Instant::now() + start_wait();
    loop {
        refresh(ctx, person, agent);
        let view = account_view(ctx, person, agent).unwrap();
        if terminal(&view.status) || Instant::now() >= deadline {
            return Ok(view);
        }
        thread::sleep(Duration::from_millis(40));
    }
}

/// Cancel an in-flight login. When `sign_out` is true, also clear auth files.
/// Only ever `person`'s own.
pub fn cancel(
    ctx: &Shared,
    person: Option<&str>,
    agent: &str,
    sign_out: bool,
) -> Result<AccountView, (u16, String)> {
    let key = key(person, agent);
    let cancelled = AccountView {
        status: "cancelled".into(),
        url: None,
        user_code: None,
        needs_code: false,
        error: None,
        expires_in: None,
    };
    let session = {
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        hub.next_generation = hub.next_generation.saturating_add(1);
        let generation = hub.next_generation;
        if let Some(job) = hub.jobs.get_mut(&key) {
            job.generation = generation;
            job.view = cancelled.clone();
            job.session.take()
        } else {
            None
        }
    };
    if let Some(session) = session {
        session.lock().expect("login session").cancel();
    }
    if sign_out {
        crate::waiting::stop_all(ctx, agent, person);
        crate::people::prepare_state_dir(&ctx.state_dir, person)
            .and_then(|own| crate::subscription::clear_auth_home(&own, agent))
            .map_err(|_| (500, "the sign-in couldn't be removed".into()))?;
        let mut hub = ctx.subscription_login.lock().expect("subscription login");
        let generation = hub.next_generation;
        hub.jobs.insert(
            key,
            Job {
                generation,
                view: cancelled.clone(),
                session: None,
                started: Instant::now(),
                said: None,
            },
        );
    }
    Ok(cancelled)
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
            ask_for_code(view);
        }
    }
}

fn ask_for_code(view: &mut AccountView) {
    view.needs_code = true;
    if view.status == "pending" {
        view.status = "needs_code".into();
    }
}

/// One line in the daemon's log for a sign-in that failed. The CLI's output
/// is never logged: it can hold the page's address or a code.
fn log_failure(ctx: &Shared, agent: &str, what: &str, why: &str) {
    eprintln!("{}", failure_line(agent, what, why, &ctx.secrets.needles()));
}

fn failure_line(agent: &str, what: &str, why: &str, secrets: &[String]) -> String {
    let mut why = why.split_whitespace().collect::<Vec<_>>().join(" ");
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        why = why.replace(secret.as_str(), "[redacted]");
    }
    if why.chars().count() > 600 {
        why = format!("{}…", why.chars().take(600).collect::<String>());
    }
    format!(
        "{}: the {agent} subscription sign-in {what}: {why}",
        exeat_core::NAME
    )
}

/// A line that says why the CLI gave up and holds nothing that could be a
/// link, a code, a key or an account. Anything doubtful is left out.
fn reason(line: &str) -> Option<String> {
    let line = strip_escapes(line);
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = line.to_ascii_lowercase();
    let gives_up = [
        "error",
        "fail",
        "cannot",
        "can't",
        "could not",
        "couldn't",
        "unable",
        "denied",
        "refused",
        "invalid",
        "expired",
        "timed out",
        "timeout",
        "not set",
        "not found",
        "not supported",
        "not available",
        "unknown",
        "requires",
        "must ",
    ]
    .iter()
    .any(|word| lower.contains(word));
    let plain = line.split(' ').all(|word| {
        let digits = word.chars().filter(char::is_ascii_digit).count();
        let letters = word.chars().filter(char::is_ascii_alphabetic).count();
        word.len() <= 32 && !word.contains(['=', '@', '/', '\\']) && !(digits > 0 && letters > 2)
    });
    (gives_up && plain && line.len() <= 240 && login_user_code(&line).is_none()).then_some(line)
}

/// What an app shows for it: one known reason in plain words, or the CLI's
/// own sentence with the name of the tool that said it.
fn plain_reason(agent: &str, said: &str) -> String {
    let title = crate::toolimages::agent(agent).map_or(agent, |a| a.title);
    if said.contains("modelProvider") || said.contains("GEMINI_API_KEY") {
        return format!(
            "{title} on this Mac is set to use an API key, so it turned the account sign-in away. Update {title} in Settings, then sign in again."
        );
    }
    format!("{title} ended the sign-in. It said: {said}")
}

fn waiting_for_code(line: &str) -> bool {
    let lower = strip_escapes(line).to_ascii_lowercase();
    lower.contains("paste")
        || lower.contains("authorization code")
        || lower.contains("enter the code")
        || lower.contains("enter code")
        // Claude Code, after a code that was cut short: it waits for another.
        || lower.contains("the full code")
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
    if url.len() > MAX_URL_LEN || url.contains('\\') {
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
    if canonical.len() > MAX_URL_LEN {
        return None;
    }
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

/// Holds complete lines until a newline arrives.
#[derive(Default)]
struct LineBuffer {
    pending: String,
}

impl LineBuffer {
    fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        if self.pending.len() > MAX_OUTPUT {
            let keep = self
                .pending
                .ceil_char_boundary(self.pending.len() - MAX_OUTPUT);
            self.pending = self.pending[keep..].to_string();
        }
        match self.pending.rfind('\n') {
            Some(idx) => {
                let complete = self.pending[..=idx].to_string();
                self.pending = self.pending[idx + 1..].to_string();
                complete
            }
            None => String::new(),
        }
    }

    fn flush(&mut self) -> String {
        std::mem::take(&mut self.pending)
    }

    /// The person answered the open line, so it no longer asks for anything.
    fn answered(&mut self) {
        self.pending.clear();
    }
}

struct ContainerSession {
    child: Arc<Mutex<Child>>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    output: Arc<Mutex<String>>,
    read: Mutex<usize>,
    lines: Mutex<LineBuffer>,
    backend: Arc<dyn Backend>,
    ctx: Arc<Shared>,
    session_id: String,
    started: Instant,
    torn_down: AtomicBool,
}

impl ContainerSession {
    fn start(
        ctx: &Arc<Shared>,
        backend: Option<&Arc<dyn Backend>>,
        person: Option<&str>,
        agent: &str,
    ) -> Result<Self, (u16, String)> {
        let Some(backend) = backend else {
            return Err((503, "no container backend".into()));
        };
        let record = crate::api::start_login_sandbox(ctx, backend, person, agent)?;
        let client = crate::subscription::login_command(agent)
            .and_then(|login| backend.login_client(&record.container_id, &login));
        let mut command = match client {
            Ok(command) => command,
            Err(err) => {
                let _ = crate::api::stop_login_sandbox(ctx, backend, &record.id);
                return Err((500, format!("{err:#}")));
            }
        };
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|err| {
            let _ = crate::api::stop_login_sandbox(ctx, backend, &record.id);
            (500, format!("the sign-in CLI couldn't start: {err}"))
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
            lines: Mutex::new(LineBuffer::default()),
            backend: Arc::clone(backend),
            ctx: Arc::clone(ctx),
            session_id: record.id,
            started: Instant::now(),
            torn_down: AtomicBool::new(false),
        })
    }

    fn drain_raw(&self) -> String {
        let mut output = self.output.lock().expect("login output");
        let mut read = self.read.lock().expect("login read");
        if *read >= output.len() {
            return String::new();
        }
        let chunk = output[*read..].to_string();
        *read = output.len();
        output.clear();
        *read = 0;
        chunk
    }
}

impl LoginSession for ContainerSession {
    fn poll_output(&mut self) -> String {
        let raw = self.drain_raw();
        self.lines.lock().expect("login lines").push(&raw)
    }

    fn flush_output(&mut self) -> String {
        let raw = self.drain_raw();
        let mut lines = self.lines.lock().expect("login lines");
        let mut out = lines.push(&raw);
        out.push_str(&lines.flush());
        out
    }

    fn open_line(&mut self) -> String {
        self.lines.lock().expect("login lines").pending.clone()
    }

    fn write_code(&mut self, code: &str) -> Result<(), String> {
        self.lines.lock().expect("login lines").answered();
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
                drop(child);
                self.torn_down.store(true, Ordering::Relaxed);
                let _ = crate::api::stop_login_sandbox(&self.ctx, &self.backend, &self.session_id);
                if status.success() {
                    Some(Ok(()))
                } else {
                    Some(Err(format!("the CLI ended with {status}")))
                }
            }
            Ok(None) => None,
            Err(_) => Some(Err("wait failed".into())),
        }
    }

    fn cancel(&mut self) {
        if self.torn_down.swap(true, Ordering::Relaxed) {
            return;
        }
        let _ = self.child.lock().expect("login child").kill();
        let _ = self.child.lock().expect("login child").wait();
        let _ = crate::api::stop_login_sandbox(&self.ctx, &self.backend, &self.session_id);
    }
}

impl Drop for ContainerSession {
    fn drop(&mut self) {
        self.cancel();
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
                    let drop = out.len() + n - MAX_OUTPUT;
                    if drop < out.len() {
                        let drop = out.ceil_char_boundary(drop);
                        out.drain(..drop);
                    } else {
                        out.clear();
                    }
                }
                let room = MAX_OUTPUT.saturating_sub(out.len());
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
    pub start_delay_ms: u64,
    pub chunks: Option<Vec<String>>,
    pub live: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

#[cfg(any(test, feature = "test-harness"))]
impl ScriptedLogin {
    pub fn basic(
        lines: Vec<String>,
        expect_code: Option<String>,
        marker: Option<String>,
        fail: bool,
        hang: bool,
    ) -> Self {
        Self {
            lines,
            expect_code,
            marker,
            fail,
            hang,
            start_delay_ms: 0,
            chunks: None,
            live: None,
        }
    }
}

#[cfg(any(test, feature = "test-harness"))]
struct ScriptedSession {
    lines: Vec<String>,
    chunks: Option<Vec<String>>,
    emitted: usize,
    line_buf: LineBuffer,
    expect_code: Option<String>,
    got_code: bool,
    marker_home: std::path::PathBuf,
    marker: Option<String>,
    fail: bool,
    hang: bool,
    cancelled: bool,
    started: Instant,
    live: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

#[cfg(any(test, feature = "test-harness"))]
impl LoginDriver for ScriptedLogin {
    fn start(
        &self,
        ctx: &Arc<Shared>,
        _backend: Option<&Arc<dyn Backend>>,
        person: Option<&str>,
        agent: &str,
    ) -> Result<Box<dyn LoginSession>, String> {
        if self.start_delay_ms > 0 {
            thread::sleep(Duration::from_millis(self.start_delay_ms));
        }
        let home = crate::people::prepare_state_dir(&ctx.state_dir, person)
            .and_then(|own| crate::subscription::prepare_auth_home(&own, agent))
            .map_err(|_| "auth home".to_string())?;
        if let Some(live) = &self.live {
            live.fetch_add(1, Ordering::SeqCst);
        }
        Ok(Box::new(ScriptedSession {
            lines: self.lines.clone(),
            chunks: self.chunks.clone(),
            emitted: 0,
            line_buf: LineBuffer::default(),
            expect_code: self.expect_code.clone(),
            got_code: false,
            marker_home: home,
            marker: self.marker.clone(),
            fail: self.fail,
            hang: self.hang,
            cancelled: false,
            started: Instant::now(),
            live: self.live.clone(),
        }))
    }
}

#[cfg(any(test, feature = "test-harness"))]
impl LoginSession for ScriptedSession {
    fn poll_output(&mut self) -> String {
        if let Some(chunks) = &self.chunks {
            if self.emitted < chunks.len() {
                let chunk = chunks[self.emitted].clone();
                self.emitted += 1;
                return self.line_buf.push(&chunk);
            }
            return String::new();
        }
        if self.emitted > 0 {
            return String::new();
        }
        self.emitted = 1;
        let text = format!("{}\n", self.lines.join("\n"));
        self.line_buf.push(&text)
    }

    fn flush_output(&mut self) -> String {
        self.line_buf.flush()
    }

    fn open_line(&mut self) -> String {
        self.line_buf.pending.clone()
    }

    fn write_code(&mut self, code: &str) -> Result<(), String> {
        self.line_buf.answered();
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
        if self.expect_code.is_some() && !self.got_code {
            return None;
        }
        if self.hang && !self.got_code {
            return None;
        }
        if self.started.elapsed() < Duration::from_millis(20) {
            return None;
        }
        self.write_marker();
        Some(Ok(()))
    }

    fn cancel(&mut self) {
        if !self.cancelled {
            self.cancelled = true;
            if let Some(live) = &self.live {
                live.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

#[cfg(any(test, feature = "test-harness"))]
impl Drop for ScriptedSession {
    fn drop(&mut self) {
        self.cancel();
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
        let long = format!("https://claude.ai/{}", "a".repeat(2100));
        assert_eq!(login_url("claude", &long), None);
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

    #[test]
    fn line_buffer_holds_a_split_url() {
        let mut buf = LineBuffer::default();
        assert_eq!(buf.push("Open https://claude.ai/oau"), "");
        let line = buf.push("th/authorize?x=1\n");
        assert_eq!(
            login_url("claude", &line).as_deref(),
            Some("https://claude.ai/oauth/authorize?x=1")
        );
    }

    #[test]
    fn line_buffer_trims_multibyte_output_on_a_char_boundary() {
        let mut buf = LineBuffer::default();
        // '€' is three bytes, so a 64 KiB cut lands inside a character.
        let chunk = format!("x{}", "€".repeat(MAX_OUTPUT));
        assert!(chunk.len() > MAX_OUTPUT);
        assert!(!chunk.is_char_boundary(chunk.len() - MAX_OUTPUT));
        assert_eq!(buf.push(&chunk), "");
        assert!(buf.pending.len() <= MAX_OUTPUT);
        assert!(buf.pending.is_char_boundary(0));
        assert!(buf.pending.ends_with('€'));
        let line = buf.push("\nOpen https://claude.ai/oauth/authorize?x=1\n");
        assert_eq!(
            login_url("claude", &line).as_deref(),
            Some("https://claude.ai/oauth/authorize?x=1")
        );
    }

    #[test]
    fn a_failure_line_holds_the_reason_and_no_secret() {
        let line = failure_line(
            "claude",
            "couldn't start",
            "container run failed:\n key-123 refused",
            &["key-123".into(), String::new()],
        );
        assert_eq!(
            line,
            "exeat: the claude subscription sign-in couldn't start: container run failed: [redacted] refused"
        );
    }
}
