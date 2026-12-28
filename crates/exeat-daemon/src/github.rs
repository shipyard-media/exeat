//! The GitHub connection: a GitHub App user token kept on this Mac.
//!
//! The person signs in with GitHub's device code: the daemon asks GitHub for
//! a short code, the app shows it, and the person types it on GitHub. A user
//! token from a GitHub App reaches only the repositories the person chose
//! when they installed the app, and only what the app's permissions allow.
//! It lasts eight hours; the daemon refreshes it here with the six-month
//! refresh token. GitHub needs no client secret for either step when the
//! token came from the device flow, so nothing secret ships in the app.
//!
//! The token never enters a sandbox. A sandbox gets a per-session
//! placeholder for the `github-app` secret, and the proxy swaps in the real
//! token only on github.com and api.github.com (see `github_gate.rs`).
//!
//! Stored at `<state>/connections/github.json`, mode 0600 in a 0700 folder.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

/// Stand for "no app registered". With these, GitHub reports as not set up
/// and nothing is sent to GitHub.
pub const CLIENT_ID_PLACEHOLDER: &str = "Iv23-exeat-placeholder";
pub const SLUG_PLACEHOLDER: &str = "exeat-placeholder";

/// What the app was registered as. `EXEAT_GITHUB_CLIENT_ID` and
/// `EXEAT_GITHUB_APP_SLUG` win, then `<state>/github-app.json`
/// (`{"client_id": "...", "slug": "..."}`), then what those two variables were
/// when exeat was compiled. Neither is a secret, but whoever ships exeat uses
/// their own app, so none is in the source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AppConfig {
    pub client_id: String,
    pub slug: String,
}

impl AppConfig {
    pub fn built_in() -> Self {
        Self::from_build(
            option_env!("EXEAT_GITHUB_CLIENT_ID"),
            option_env!("EXEAT_GITHUB_APP_SLUG"),
        )
    }

    /// A build without the values, or with empty ones, isn't set up.
    fn from_build(client_id: Option<&str>, slug: Option<&str>) -> Self {
        let given = |value: Option<&str>, placeholder: &str| {
            let value = value.map(str::trim).filter(|v| !v.is_empty());
            value.unwrap_or(placeholder).to_string()
        };
        Self {
            client_id: given(client_id, CLIENT_ID_PLACEHOLDER),
            slug: given(slug, SLUG_PLACEHOLDER),
        }
    }

    pub fn load(state_dir: &Path) -> Self {
        let mut config = fs::read(state_dir.join("github-app.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice::<AppConfig>(&raw).ok())
            .unwrap_or_else(Self::built_in);
        if let Ok(id) = std::env::var("EXEAT_GITHUB_CLIENT_ID") {
            if !id.trim().is_empty() {
                config.client_id = id.trim().to_string();
            }
        }
        if let Ok(slug) = std::env::var("EXEAT_GITHUB_APP_SLUG") {
            if !slug.trim().is_empty() {
                config.slug = slug.trim().to_string();
            }
        }
        config
    }

    pub fn configured(&self) -> bool {
        valid_client_id(&self.client_id)
            && self.client_id != CLIENT_ID_PLACEHOLDER
            && valid_slug(&self.slug)
            && self.slug != SLUG_PLACEHOLDER
    }

    pub fn install_url(&self) -> String {
        format!("https://github.com/apps/{}/installations/new", self.slug)
    }
}

fn valid_client_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `owner/repo` as GitHub allows it.
pub fn valid_repo(full: &str) -> bool {
    let Some((owner, repo)) = full.split_once('/') else {
        return false;
    };
    let ok = |part: &str| {
        !part.is_empty()
            && part.len() <= 100
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    ok(owner) && ok(repo)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Stored {
    access_token: String,
    #[serde(default)]
    access_expires: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    refresh_expires: Option<String>,
    login: String,
    #[serde(default)]
    user_id: u64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    repos: Vec<String>,
    #[serde(default)]
    repo_nodes: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    repos_checked: Option<String>,
}

impl Drop for Stored {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.access_token.zeroize();
        if let Some(token) = self.refresh_token.as_mut() {
            token.zeroize();
        }
    }
}

/// One HTTPS exchange with GitHub. The real one dials with rustls; tests
/// pass a fake.
pub trait Transport: Send + Sync {
    fn call(
        &self,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        let mut stream = self.open(method, host, path, headers, body)?;
        let raw = crate::httpx::read_http_message(&mut stream, 16 * 1024 * 1024, method)?;
        split_response(&raw)
    }

    /// Raw HTTP response for streaming a Git pack of arbitrary size.
    fn open(
        &self,
        _method: &str,
        _host: &str,
        _path: &str,
        _headers: &[(String, String)],
        _body: &[u8],
    ) -> Result<Box<dyn Read>> {
        Err(anyhow!("streaming Git requests unavailable"))
    }
}

/// The real transport: TLS to github.com or api.github.com only.
pub struct Tls;

impl Transport for Tls {
    fn open(
        &self,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Box<dyn Read>> {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConnection, StreamOwned};
        use std::io::Write;
        if host != "github.com" && host != "api.github.com" {
            return Err(anyhow!("the GitHub connection only talks to GitHub"));
        }
        let mut all = vec![("Host".to_string(), host.to_string())];
        all.extend(headers.iter().cloned());
        let payload = crate::httpx::encode_request(method, path, &all, body);
        let addr = crate::proxy::public_addr(host, 443)?;
        let stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        let name = ServerName::try_from(host.to_string()).map_err(|_| anyhow!("bad name"))?;
        let conn = ClientConnection::new(crate::proxy::tls_client_config(), name)
            .map_err(|err| anyhow!("tls: {err}"))?;
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(&payload)?;
        tls.flush()?;
        Ok(Box::new(tls))
    }
}

/// Status and body of a whole HTTP/1.1 response, chunked or not.
pub fn split_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let (head_len, status, _reason, headers) = crate::httpx::parse_response_head(raw)
        .ok_or_else(|| anyhow!("bad response from GitHub"))?;
    let body = &raw[head_len..];
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    Ok((
        status,
        if chunked {
            dechunk(body)?
        } else {
            body.to_vec()
        },
    ))
}

pub fn dechunk(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("truncated chunk"))?;
        let size_text = std::str::from_utf8(&body[..line_end])?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| anyhow!("bad chunk size"))?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            return Err(anyhow!("truncated chunk"));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[derive(Debug, Clone)]
enum Phase {
    Idle,
    SigningIn {
        code: String,
        url: String,
        expires: String,
        cancel: Arc<AtomicBool>,
    },
    Failed(String),
}

struct Inner {
    generation: u64,
    stored: Option<Stored>,
    phase: Phase,
    /// The refresh token was refused: the person has to sign in again.
    needs_sign_in: bool,
    /// Tokens replaced in this process, still redacted.
    old_tokens: Vec<Zeroizing<String>>,
}

type TokenListener = Box<dyn Fn(&str) + Send + Sync>;

pub struct GithubConnection {
    dir: PathBuf,
    app: AppConfig,
    transport: Arc<dyn Transport>,
    inner: Mutex<Inner>,
    /// Told about each new token, so the audit log redacts it.
    listener: Mutex<Option<TokenListener>>,
    /// Poll interval floor, shortened in tests.
    min_interval: Duration,
}

/// Refresh this long before the token expires.
const REFRESH_MARGIN_SECS: i64 = 5 * 60;

fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

fn parse_time(text: &Option<String>) -> Option<chrono::DateTime<chrono::Utc>> {
    text.as_deref()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&chrono::Utc))
}

fn after_secs(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_i64)
        .map(|secs| (now() + chrono::Duration::seconds(secs)).to_rfc3339())
}

pub(crate) fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

pub(crate) fn urlencode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

impl GithubConnection {
    pub fn new(state_dir: &Path, transport: Arc<dyn Transport>) -> Self {
        Self::with_app(state_dir, AppConfig::load(state_dir), transport)
    }

    pub fn with_app(state_dir: &Path, app: AppConfig, transport: Arc<dyn Transport>) -> Self {
        let dir = state_dir.join("connections");
        let stored = fs::read(dir.join("github.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice::<Stored>(&raw).ok())
            .filter(|stored| !stored.access_token.is_empty());
        Self {
            dir,
            app,
            transport,
            inner: Mutex::new(Inner {
                generation: 0,
                stored,
                phase: Phase::Idle,
                needs_sign_in: false,
                old_tokens: Vec::new(),
            }),
            listener: Mutex::new(None),
            min_interval: Duration::from_secs(5),
        }
    }

    #[cfg(test)]
    fn fast(mut self) -> Self {
        self.min_interval = Duration::from_millis(5);
        self
    }

    pub fn set_token_listener(&self, listener: TokenListener) {
        *self.listener.lock().expect("github listener") = Some(listener);
    }

    fn tell(&self, token: &str) {
        if let Some(listener) = self.listener.lock().expect("github listener").as_ref() {
            listener(token);
        }
    }

    pub fn app(&self) -> &AppConfig {
        &self.app
    }

    fn path(&self) -> PathBuf {
        self.dir.join("github.json")
    }

    fn save(&self, stored: &Stored) -> Result<()> {
        create_private_dir(&self.dir)?;
        let text = Zeroizing::new(serde_json::to_string_pretty(stored)?);
        write_private(&self.path(), text.as_bytes())
    }

    /// Signed in and the refresh token is still accepted.
    pub fn available(&self) -> bool {
        let inner = self.inner.lock().expect("github");
        inner.stored.is_some() && !inner.needs_sign_in
    }

    /// The current token, refreshed first when it is about to expire.
    /// None when not connected or the refresh was refused.
    pub fn token(&self) -> Option<String> {
        let (token, refresh, due) = {
            let inner = self.inner.lock().expect("github");
            let stored = inner.stored.as_ref()?;
            if inner.needs_sign_in {
                return None;
            }
            let due = parse_time(&stored.access_expires)
                .map(|at| at - now() < chrono::Duration::seconds(REFRESH_MARGIN_SECS))
                .unwrap_or(false);
            (
                stored.access_token.clone(),
                stored.refresh_token.clone(),
                due,
            )
        };
        if !due {
            return Some(token);
        }
        let Some(refresh) = refresh else {
            // A token with an expiry and no refresh token: sign in again.
            self.inner.lock().expect("github").needs_sign_in = true;
            return None;
        };
        match self.refresh(&refresh) {
            Ok(token) => Some(token),
            Err(err) => {
                eprintln!("{}: GitHub token refresh failed: {err}", exeat_core::NAME);
                let inner = self.inner.lock().expect("github");
                // A network error keeps the old token until it expires.
                let still_good = inner
                    .stored
                    .as_ref()
                    .and_then(|s| parse_time(&s.access_expires))
                    .map(|at| at > now())
                    .unwrap_or(false);
                (!inner.needs_sign_in && still_good).then_some(token)
            }
        }
    }

    fn refresh(&self, refresh_token: &str) -> Result<String> {
        let body = form(&[
            ("client_id", &self.app.client_id),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ]);
        let value = self.oauth("/login/oauth/access_token", &body)?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            if error == "bad_refresh_token" || error == "unauthorized_client" {
                self.inner.lock().expect("github").needs_sign_in = true;
            }
            return Err(anyhow!("GitHub said {error}"));
        }
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("no token in GitHub's answer"))?
            .to_string();
        let mut inner = self.inner.lock().expect("github");
        let Some(stored) = inner.stored.as_mut() else {
            return Err(anyhow!("disconnected during refresh"));
        };
        let old = std::mem::replace(&mut stored.access_token, token.clone());
        stored.access_expires = after_secs(&value, "expires_in");
        if let Some(next) = value.get("refresh_token").and_then(Value::as_str) {
            stored.refresh_token = Some(next.to_string());
            stored.refresh_expires = after_secs(&value, "refresh_token_expires_in");
        }
        let copy = stored.clone();
        inner.old_tokens.push(Zeroizing::new(old));
        if inner.old_tokens.len() > 8 {
            inner.old_tokens.remove(0);
        }
        drop(inner);
        self.save(&copy)?;
        self.tell(&token);
        Ok(token)
    }

    /// Every token value to redact: the current one and recent old ones.
    pub fn needles(&self) -> Vec<String> {
        let inner = self.inner.lock().expect("github");
        let mut out: Vec<String> = inner.old_tokens.iter().map(|t| t.to_string()).collect();
        if let Some(stored) = &inner.stored {
            out.push(stored.access_token.clone());
            if let Some(refresh) = &stored.refresh_token {
                out.push(refresh.clone());
            }
        }
        out
    }

    fn oauth(&self, path: &str, body: &[u8]) -> Result<Value> {
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("User-Agent".to_string(), "exeat".to_string()),
        ];
        let (status, raw) = self
            .transport
            .call("POST", "github.com", path, &headers, body)?;
        let value: Value = serde_json::from_slice(&raw)
            .with_context(|| format!("GitHub answered {status} with something unreadable"))?;
        Ok(value)
    }

    /// One REST call to api.github.com with the user token.
    pub fn api(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        let token = self
            .token()
            .ok_or_else(|| anyhow!("GitHub isn't connected"))?;
        let mut headers = vec![
            ("Authorization".to_string(), format!("Bearer {token}")),
            (
                "Accept".to_string(),
                "application/vnd.github+json".to_string(),
            ),
            ("X-GitHub-Api-Version".to_string(), "2022-11-28".to_string()),
            ("User-Agent".to_string(), "exeat".to_string()),
        ];
        let bytes = match body {
            Some(value) => {
                headers.push(("Content-Type".to_string(), "application/json".to_string()));
                serde_json::to_vec(value)?
            }
            None => Vec::new(),
        };
        let (status, raw) =
            self.transport
                .call(method, "api.github.com", path, &headers, &bytes)?;
        let value = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&raw).unwrap_or(Value::Null)
        };
        Ok((status, value))
    }

    /// What the app shows. Never holds a token.
    pub fn status(&self) -> Value {
        let inner = self.inner.lock().expect("github");
        let state = if !self.app.configured() {
            "not_set_up"
        } else if let Phase::SigningIn { .. } = inner.phase {
            "signing_in"
        } else if inner.stored.is_some() && inner.needs_sign_in {
            "needs_sign_in"
        } else if inner.stored.is_some() {
            "connected"
        } else {
            "not_connected"
        };
        let mut out = json!({
            "provider": "github",
            "name": "GitHub",
            "configured": self.app.configured(),
            "state": state,
            "install_url": if self.app.configured() { Value::String(self.app.install_url()) } else { Value::Null },
        });
        if let Some(stored) = &inner.stored {
            out["account"] = json!(stored.login);
            if let Some(name) = &stored.name {
                out["account_name"] = json!(name);
            }
            out["repositories"] = json!(stored.repos);
            if let Some(checked) = &stored.repos_checked {
                out["repositories_checked"] = json!(checked);
            }
        }
        match &inner.phase {
            Phase::SigningIn {
                code, url, expires, ..
            } => {
                out["sign_in"] = json!({"code": code, "url": url, "expires": expires});
            }
            Phase::Failed(reason) => out["error"] = json!(reason),
            Phase::Idle => {}
        }
        out
    }

    /// Ask GitHub for a device code and start waiting for the person.
    pub fn start_sign_in(self: &Arc<Self>) -> Result<Value> {
        if !self.app.configured() {
            return Err(anyhow!(
                "GitHub isn't set up in this build yet: the GitHub App has to be registered first"
            ));
        }
        self.cancel_sign_in();
        let value = self.oauth(
            "/login/device/code",
            &form(&[("client_id", &self.app.client_id)]),
        )?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Err(anyhow!("GitHub refused the sign-in ({error})"));
        }
        let field = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| anyhow!("GitHub's answer had no {key}"))
        };
        let device_code = Zeroizing::new(field("device_code")?);
        let code = field("user_code")?;
        let url = field("verification_uri")?;
        if !url.starts_with("https://github.com/") {
            return Err(anyhow!("GitHub sent an unexpected sign-in page"));
        }
        let expires_in = value
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(900);
        let interval = value.get("interval").and_then(Value::as_u64).unwrap_or(5);
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut inner = self.inner.lock().expect("github");
            inner.phase = Phase::SigningIn {
                code,
                url,
                expires: (now() + chrono::Duration::seconds(expires_in as i64)).to_rfc3339(),
                cancel: cancel.clone(),
            };
        }
        let me = self.clone();
        std::thread::spawn(move || {
            me.poll(&device_code, interval, expires_in, &cancel);
        });
        Ok(self.status())
    }

    pub fn cancel_sign_in(&self) {
        let mut inner = self.inner.lock().expect("github");
        if let Phase::SigningIn { cancel, .. } = &inner.phase {
            cancel.store(true, Ordering::SeqCst);
        }
        inner.phase = Phase::Idle;
    }

    fn fail(&self, cancel: &AtomicBool, reason: &str) {
        let mut inner = self.inner.lock().expect("github");
        if !cancel.load(Ordering::SeqCst) {
            inner.phase = Phase::Failed(reason.to_string());
        }
    }

    fn poll(&self, device_code: &str, interval: u64, expires_in: u64, cancel: &AtomicBool) {
        let mut wait = Duration::from_secs(interval).max(self.min_interval);
        let deadline = std::time::Instant::now() + Duration::from_secs(expires_in);
        let body = form(&[
            ("client_id", &self.app.client_id),
            ("device_code", device_code),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ]);
        loop {
            std::thread::sleep(wait);
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            if std::time::Instant::now() > deadline {
                self.fail(cancel, "The code ran out before it was entered on GitHub.");
                return;
            }
            let value = match self.oauth("/login/oauth/access_token", &body) {
                Ok(value) => value,
                Err(_) => continue,
            };
            match value.get("error").and_then(Value::as_str) {
                Some("authorization_pending") => continue,
                Some("slow_down") => {
                    wait += Duration::from_secs(5).max(self.min_interval);
                    continue;
                }
                Some("expired_token") => {
                    self.fail(cancel, "The code ran out before it was entered on GitHub.");
                    return;
                }
                Some("access_denied") => {
                    self.fail(cancel, "The sign-in was cancelled on GitHub.");
                    return;
                }
                Some(other) => {
                    self.fail(
                        cancel,
                        &format!("GitHub didn't accept the sign-in ({other})."),
                    );
                    return;
                }
                None => {}
            }
            let Some(token) = value.get("access_token").and_then(Value::as_str) else {
                self.fail(cancel, "GitHub's answer had no token.");
                return;
            };
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            let mut stored = Stored::default();
            stored.access_token = token.to_string();
            stored.access_expires = after_secs(&value, "expires_in");
            stored.refresh_token = value
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::to_string);
            stored.refresh_expires = after_secs(&value, "refresh_token_expires_in");
            {
                let mut inner = self.inner.lock().expect("github");
                if let Some(old) = inner.stored.take() {
                    inner
                        .old_tokens
                        .push(Zeroizing::new(old.access_token.clone()));
                }
                inner.generation += 1;
                inner.stored = Some(stored);
                inner.needs_sign_in = false;
            }
            self.tell(token);
            if let Err(err) = self.finish_sign_in() {
                eprintln!("{}: GitHub sign-in: {err}", exeat_core::NAME);
            }
            let mut inner = self.inner.lock().expect("github");
            inner.phase = Phase::Idle;
            return;
        }
    }

    /// After a new token: who the person is and which repositories the app
    /// can reach. Saved even if the repository list fails.
    fn finish_sign_in(&self) -> Result<()> {
        let (status, user) = self.api("GET", "/user", None)?;
        if status == 200 {
            let mut inner = self.inner.lock().expect("github");
            if let Some(stored) = inner.stored.as_mut() {
                stored.login = user
                    .get("login")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                stored.user_id = user.get("id").and_then(Value::as_u64).unwrap_or(0);
                stored.name = user
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|n| !n.trim().is_empty())
                    .map(str::to_string);
            }
        }
        let saved = self.refresh_repos();
        if saved.is_err() {
            let copy = self.inner.lock().expect("github").stored.clone();
            if let Some(copy) = copy {
                self.save(&copy)?;
            }
        }
        saved.map(|_| ())
    }

    /// Re-read which repositories the app is installed on for this person.
    pub fn refresh_repos(&self) -> Result<Vec<String>> {
        let mut repos = Vec::new();
        let mut nodes = std::collections::BTreeMap::new();
        let generation = self.generation();
        let (status, installs) = self.api("GET", "/user/installations?per_page=100", None)?;
        if status != 200 {
            return Err(anyhow!("GitHub answered {status} for installations"));
        }
        let ids: Vec<u64> = installs
            .get("installations")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("id").and_then(Value::as_u64))
                    .collect()
            })
            .unwrap_or_default();
        for id in ids {
            for page in 1..=20 {
                let (status, list) = self.api(
                    "GET",
                    &format!("/user/installations/{id}/repositories?per_page=100&page={page}"),
                    None,
                )?;
                if status != 200 {
                    break;
                }
                let items = list
                    .get("repositories")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for item in &items {
                    if let Some(name) = item.get("full_name").and_then(Value::as_str) {
                        if valid_repo(name) {
                            if let Some(id) = item.get("node_id").and_then(Value::as_str) {
                                nodes.insert(id.to_string(), name.to_string());
                            }
                            repos.push(name.to_string());
                        }
                    }
                }
                if items.len() < 100 {
                    break;
                }
            }
        }
        repos.sort_by_key(|r| r.to_ascii_lowercase());
        repos.dedup();
        let copy = {
            let mut inner = self.inner.lock().expect("github");
            if inner.generation != generation {
                return Err(anyhow!(
                    "GitHub connection changed during repository refresh"
                ));
            }
            let stored = inner
                .stored
                .as_mut()
                .ok_or_else(|| anyhow!("GitHub isn't connected"))?;
            stored.repos = repos.clone();
            stored.repo_nodes = nodes;
            stored.repos_checked = Some(now().to_rfc3339());
            stored.clone()
        };
        self.save(&copy)?;
        Ok(repos)
    }

    /// Whether the connection can reach `owner/repo`. None when the list
    /// was never read, so only GitHub's own check applies.
    pub fn repo_allowed(&self, repo: &str) -> Option<bool> {
        let inner = self.inner.lock().expect("github");
        let stored = inner.stored.as_ref()?;
        stored.repos_checked.as_ref()?;
        Some(stored.repos.iter().any(|r| r.eq_ignore_ascii_case(repo)))
    }

    pub(crate) fn generation(&self) -> u64 {
        self.inner.lock().expect("github").generation
    }

    pub fn chosen_repo_by_node(&self, id: &str) -> Option<String> {
        let inner = self.inner.lock().expect("github");
        let stored = inner.stored.as_ref()?;
        stored.repos_checked.as_ref()?;
        stored.repo_nodes.get(id).cloned()
    }

    /// Name and noreply address for commits made in a sandbox.
    pub fn identity(&self) -> Option<(String, String)> {
        let inner = self.inner.lock().expect("github");
        let stored = inner.stored.as_ref()?;
        if stored.login.is_empty() || inner.needs_sign_in {
            return None;
        }
        let name = stored.name.clone().unwrap_or_else(|| stored.login.clone());
        let email = if stored.user_id > 0 {
            format!(
                "{}+{}@users.noreply.github.com",
                stored.user_id, stored.login
            )
        } else {
            format!("{}@users.noreply.github.com", stored.login)
        };
        Some((name, email))
    }

    /// Forget the sign-in on this Mac.
    pub fn disconnect(&self) -> Result<()> {
        self.cancel_sign_in();
        let mut inner = self.inner.lock().expect("github");
        inner.generation += 1;
        if let Some(old) = inner.stored.take() {
            inner
                .old_tokens
                .push(Zeroizing::new(old.access_token.clone()));
        }
        inner.needs_sign_in = false;
        drop(inner);
        match fs::remove_file(self.path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// A pull request's state and checks, for the approval card.
    pub fn pull_status(&self, repo: &str, number: u64) -> Result<Value> {
        let (status, pr) = self.api("GET", &format!("/repos/{repo}/pulls/{number}"), None)?;
        if status != 200 {
            return Err(anyhow!("GitHub answered {status} for that pull request"));
        }
        let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let sha = pr
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut checks = json!({"total": 0, "passed": 0, "failed": 0, "running": 0});
        if valid_sha(&sha) {
            if let Ok((200, runs)) = self.api(
                "GET",
                &format!("/repos/{repo}/commits/{sha}/check-runs?per_page=100"),
                None,
            ) {
                let (mut total, mut passed, mut failed, mut running) = (0, 0, 0, 0);
                for run in runs
                    .get("check_runs")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    total += 1;
                    match (
                        run.get("status").and_then(Value::as_str),
                        run.get("conclusion").and_then(Value::as_str),
                    ) {
                        (Some("completed"), Some("success" | "neutral" | "skipped")) => passed += 1,
                        (Some("completed"), _) => failed += 1,
                        _ => running += 1,
                    }
                }
                checks =
                    json!({"total": total, "passed": passed, "failed": failed, "running": running});
            }
        }
        Ok(json!({
            "repo": repo,
            "number": number,
            "title": text(&pr, "title"),
            "state": text(&pr, "state"),
            "merged": pr.get("merged").and_then(Value::as_bool).unwrap_or(false),
            "draft": pr.get("draft").and_then(Value::as_bool).unwrap_or(false),
            "mergeable": pr.get("mergeable").cloned().unwrap_or(Value::Null),
            "mergeable_state": text(&pr, "mergeable_state"),
            "url": text(&pr, "html_url"),
            "head_sha": sha,
            "head": pr.get("head").map(|h| text(h, "ref")).unwrap_or_default(),
            "base": pr.get("base").map(|b| text(b, "ref")).unwrap_or_default(),
            "checks": checks,
        }))
    }

    /// Merge a pull request. Only the host API calls this, after the
    /// person tapped Merge in the app; a sandbox can never reach it.
    pub fn merge(&self, repo: &str, number: u64, method: &str, sha: &str) -> Result<Value> {
        if !valid_sha(sha) {
            return Err(anyhow!("a reviewed 40-character head SHA is required"));
        }
        if !matches!(method, "merge" | "squash" | "rebase") {
            return Err(anyhow!("merge method must be merge, squash or rebase"));
        }
        let (status, value) = self.api(
            "PUT",
            &format!("/repos/{repo}/pulls/{number}/merge"),
            Some(&json!({"merge_method": method, "sha": sha})),
        )?;
        match status {
            200 => {
                Ok(json!({"merged": true, "sha": value.get("sha").cloned().unwrap_or(Value::Null)}))
            }
            405 | 409 => Err(anyhow!(
                "GitHub can't merge it yet: {}",
                value
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("not mergeable")
            )),
            403 | 404 => Err(anyhow!("exeat isn't allowed to merge in {repo}")),
            other => Err(anyhow!("GitHub answered {other}")),
        }
    }

    /// Keep the credential in this process. Git sees only a temporary,
    /// read-only loopback remote for this one repository.
    pub fn clone_repo(&self, repo: &str, dest: &Path) -> Result<()> {
        if !valid_repo(repo) {
            return Err(anyhow!("not a repository name"));
        }
        if !dest.is_absolute() || dest.exists() {
            return Err(anyhow!("choose a new folder by its full path"));
        }
        if !dest.parent().is_some_and(Path::is_dir) {
            return Err(anyhow!("the folder to clone into has to exist"));
        }
        if !self.available() || self.repo_allowed(repo) == Some(false) {
            return Err(anyhow!(
                "the GitHub connection cannot access this repository"
            ));
        }
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let prefix = format!("/{}", exeat_core::policy::random_token(32)?);
        let done = AtomicBool::new(false);
        let status = std::thread::scope(|scope| {
            scope.spawn(|| {
                for client in listener.incoming() {
                    if done.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut client) = client else { break };
                    if client
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .is_ok()
                        && client
                            .set_write_timeout(Some(Duration::from_secs(30)))
                            .is_ok()
                    {
                        let _ = self.serve_clone(&mut client, repo, &prefix);
                    }
                }
            });
            let local = format!("http://{address}{prefix}");
            let result = clone_command(repo, dest, &local).status();
            done.store(true, Ordering::Release);
            let _ = TcpStream::connect(address); // wake accept on success and spawn failure
            result
        })
        .context("run git")?;
        if !status.success() {
            return Err(anyhow!("git couldn't clone {repo}"));
        }
        Ok(())
    }

    fn serve_clone(
        &self,
        client: &mut (impl Read + Write),
        repo: &str,
        prefix: &str,
    ) -> Result<()> {
        let req = crate::httpx::IoBuf::new(&mut *client).read_request()?;
        let route = req.target.strip_prefix(prefix).unwrap_or("");
        let kind = match (req.method.as_str(), route) {
            ("GET", "/info/refs?service=git-upload-pack") => "advertisement",
            ("POST", "/git-upload-pack") => "result",
            _ => {
                return crate::httpx::write_response(
                    client,
                    &crate::httpx::text_response(403, "Forbidden", "unknown clone request"),
                )
            }
        };
        if self.repo_allowed(repo) == Some(false) {
            return Err(anyhow!("repository access revoked"));
        }
        let token = Zeroizing::new(
            self.token()
                .ok_or_else(|| anyhow!("GitHub isn't connected"))?,
        );
        let mut headers = vec![
            (
                "Authorization".into(),
                exeat_core::basic_credential("x-access-token", &token),
            ),
            ("User-Agent".into(), "git/exeat".into()),
        ];
        if req.method == "POST" {
            headers.push((
                "Content-Type".into(),
                "application/x-git-upload-pack-request".into(),
            ));
        }
        if req.header("git-protocol") == Some("version=2") {
            headers.push(("Git-Protocol".into(), "version=2".into()));
        }
        let path = format!("/{repo}.git{route}");
        let mut upstream =
            self.transport
                .open(&req.method, "github.com", &path, &headers, &req.body)?;
        let (head, rest) = crate::relay::read_head(&mut upstream, crate::httpx::MAX_HEADER_BYTES)?;
        let (_, status, _, headers) = crate::httpx::parse_response_head(&head)
            .ok_or_else(|| anyhow!("invalid Git response"))?;
        let media = format!("application/x-git-upload-pack-{kind}");
        if status != 200
            || !headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == &media)
        {
            return crate::httpx::write_response(
                client,
                &crate::httpx::text_response(502, "Bad Gateway", "GitHub refused the clone"),
            );
        }
        write!(
            client,
            "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nConnection: close\r\n"
        )?;
        for (key, value) in headers {
            if key.eq_ignore_ascii_case("content-length")
                || key.eq_ignore_ascii_case("transfer-encoding")
            {
                write!(client, "{key}: {value}\r\n")?;
            }
        }
        client.write_all(b"\r\n")?;
        client.write_all(&rest)?;
        std::io::copy(&mut upstream, client)?;
        Ok(())
    }
}

fn clone_command(repo: &str, dest: &Path, local: &str) -> Command {
    let origin = format!("https://github.com/{repo}.git");
    let mut git = Command::new("git");
    git.current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "http")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "http.followRedirects=false",
            "-c",
            &format!("url.{local}.insteadOf={origin}"),
            "clone",
            "--quiet",
            "--",
            &origin,
        ])
        .arg(dest);
    git
}

fn reply(status: u16, value: Value) -> crate::httpx::HttpResponse {
    crate::httpx::json_response(status, &value.to_string())
}

fn trouble(status: u16, err: impl std::fmt::Display) -> crate::httpx::HttpResponse {
    reply(status, json!({"error": err.to_string()}))
}

/// `/v1/connections…` on the host API. A sandbox never reaches these.
///
/// - `GET /v1/connections`: every connection's status.
/// - `POST /v1/connections/github/sign-in`: get a code to type on GitHub.
/// - `DELETE /v1/connections/github/sign-in`: stop waiting for it.
/// - `DELETE /v1/connections/github`: forget the sign-in.
/// - `POST /v1/connections/github/repos/refresh`: re-read the repositories.
/// - `GET /v1/connections/github/pulls/{owner}/{repo}/{n}`: state and checks.
/// - `POST /v1/connections/github/pulls/{owner}/{repo}/{n}/merge`: merge,
///   with `{"sha": "<reviewed head SHA>", "method": "merge" | "squash" | "rebase"}`. The app calls this only
///   when the person taps Merge.
/// - `POST /v1/connections/github/clone`: `{"repo": "o/r", "path": "/new"}`.
pub fn connections_route(
    ctx: &crate::state::Shared,
    method: &str,
    path: &str,
    body: &[u8],
) -> crate::httpx::HttpResponse {
    let github = &ctx.github;
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let audit = |what: &str, detail: &str| {
        ctx.publish_audit(&exeat_core::AuditEvent::new(
            &ctx.session.id,
            "allow",
            format!("{what}: {detail}"),
            "github",
        ));
    };
    let input: Value = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => return trouble(400, "the body must be JSON"),
        }
    };
    match (method, parts.as_slice()) {
        ("GET", ["v1", "connections"]) => reply(
            200,
            json!({"connections": [github.status(), ctx.google.status()]}),
        ),
        ("GET", ["v1", "connections", "github"]) => reply(200, github.status()),
        ("POST", ["v1", "connections", "github", "sign-in"]) => {
            match Arc::clone(github).start_sign_in() {
                Ok(status) => reply(200, status),
                Err(err) => trouble(409, err),
            }
        }
        ("DELETE", ["v1", "connections", "github", "sign-in"]) => {
            github.cancel_sign_in();
            reply(200, github.status())
        }
        ("DELETE", ["v1", "connections", "github"]) => match github.disconnect() {
            Ok(()) => {
                audit("GitHub disconnected", "on this Mac");
                reply(200, github.status())
            }
            Err(err) => trouble(500, err),
        },
        ("POST", ["v1", "connections", "github", "repos", "refresh"]) => {
            match github.refresh_repos() {
                Ok(_) => reply(200, github.status()),
                Err(err) => trouble(502, err),
            }
        }
        ("GET", ["v1", "connections", "github", "pulls", owner, repo, number]) => {
            let full = format!("{owner}/{repo}");
            let Ok(number) = number.parse::<u64>() else {
                return trouble(400, "not a pull request number");
            };
            if !valid_repo(&full) {
                return trouble(400, "not a repository name");
            }
            match github.pull_status(&full, number) {
                Ok(value) => reply(200, value),
                Err(err) => trouble(502, err),
            }
        }
        ("POST", ["v1", "connections", "github", "pulls", owner, repo, number, "merge"]) => {
            let full = format!("{owner}/{repo}");
            let Ok(number) = number.parse::<u64>() else {
                return trouble(400, "not a pull request number");
            };
            if !valid_repo(&full) {
                return trouble(400, "not a repository name");
            }
            let how = input
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("merge");
            let sha = input.get("sha").and_then(Value::as_str).unwrap_or("");
            if !valid_sha(sha) {
                return trouble(400, "a reviewed 40-character head SHA is required");
            }
            match github.merge(&full, number, how, sha) {
                Ok(value) => {
                    audit(
                        "pull request merged from exeat",
                        &format!("{full}#{number} ({how})"),
                    );
                    reply(200, value)
                }
                Err(err) => trouble(409, err),
            }
        }
        ("POST", ["v1", "connections", "github", "clone"]) => {
            let repo = input.get("repo").and_then(Value::as_str).unwrap_or("");
            let dest = input.get("path").and_then(Value::as_str).unwrap_or("");
            if github.repo_allowed(repo) == Some(false) {
                return trouble(403, crate::github_gate::NOT_CHOSEN);
            }
            match github.clone_repo(repo, Path::new(dest)) {
                Ok(()) => {
                    audit("repository cloned", repo);
                    reply(200, json!({"repo": repo, "path": dest}))
                }
                Err(err) => trouble(400, err),
            }
        }
        _ => crate::httpx::text_response(404, "Not Found", "not found\n"),
    }
}

/// Git settings for a sandbox when GitHub is connected: who commits, and a
/// credential helper that hands git the placeholder in `GH_TOKEN`, which the
/// proxy swaps for the real token on github.com.
pub fn sandbox_git_env(ctx: &crate::state::Shared) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if !ctx.secrets.has("github") {
        return out;
    }
    if let Some((name, email)) = ctx.github.identity() {
        for key in ["GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"] {
            out.push((key.to_string(), name.clone()));
        }
        for key in ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"] {
            out.push((key.to_string(), email.clone()));
        }
    }
    out
}

/// The credential helper line for `credential.https://github.com.helper`.
pub const GIT_CREDENTIAL_HELPER: &str = "!f() { test \"$1\" = get || exit 0; echo username=x-access-token; echo \"password=$GH_TOKEN\"; }; f";

/// The GitHub user token as a policy secret.
impl crate::secrets::DynamicSecret for GithubConnection {
    fn available(&self) -> bool {
        GithubConnection::available(self)
    }
    fn current(&self) -> Option<String> {
        self.token()
    }
    fn needles(&self) -> Vec<String> {
        GithubConnection::needles(self)
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Writes through a temp file of its own in the same folder, then renames it over `path`.
/// Each write gets a new name opened with `create_new` (and `O_NOFOLLOW`), so two writers
/// never truncate each other's temp file.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("connection");
    let tmp = path.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&tmp);
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc_nofollow());
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("write {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replace {}", path.display()));
    }
    Ok(())
}

#[cfg(unix)]
fn libc_nofollow() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(not(target_os = "macos"))]
    {
        0o400000
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Answers queued per (host, path prefix); records what was asked.
    #[derive(Default)]
    struct Fake {
        answers: Mutex<VecDeque<(String, u16, Value)>>,
        seen: Mutex<Vec<(String, String, String, Vec<(String, String)>, String)>>,
    }

    impl Fake {
        fn push(&self, path_prefix: &str, status: u16, body: Value) {
            self.answers
                .lock()
                .unwrap()
                .push_back((path_prefix.into(), status, body));
        }
    }

    impl Transport for Fake {
        fn call(
            &self,
            method: &str,
            host: &str,
            path: &str,
            headers: &[(String, String)],
            body: &[u8],
        ) -> Result<(u16, Vec<u8>)> {
            self.seen.lock().unwrap().push((
                method.into(),
                host.into(),
                path.into(),
                headers.to_vec(),
                String::from_utf8_lossy(body).into(),
            ));
            let mut answers = self.answers.lock().unwrap();
            let idx = answers
                .iter()
                .position(|(prefix, _, _)| path.starts_with(prefix.as_str()))
                .ok_or_else(|| anyhow!("no fake answer for {path}"))?;
            let (_, status, body) = answers.remove(idx).unwrap();
            Ok((status, serde_json::to_vec(&body)?))
        }
    }

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("exeat-gh-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn stored(token: &str, expires: Option<i64>, refresh: Option<&str>) -> Stored {
        let mut stored = Stored::default();
        stored.access_token = token.into();
        stored.access_expires =
            expires.map(|secs| (now() + chrono::Duration::seconds(secs)).to_rfc3339());
        stored.refresh_token = refresh.map(str::to_string);
        stored.login = "toddw".into();
        stored
    }

    fn app() -> AppConfig {
        AppConfig {
            client_id: "Iv23liTestClient".into(),
            slug: "exeat-test".into(),
        }
    }

    #[test]
    fn the_app_comes_from_the_build() {
        let config = AppConfig::from_build(Some(" Iv23liBuild\n"), Some("an-app"));
        assert!(config.configured());
        assert_eq!(config.client_id, "Iv23liBuild");
        assert_eq!(
            config.install_url(),
            "https://github.com/apps/an-app/installations/new"
        );
        // One without the other can't sign anybody in.
        for (id, slug) in [
            (None, None),
            (Some(""), Some("")),
            (Some("Iv23liBuild"), None),
            (None, Some("an-app")),
        ] {
            assert!(!AppConfig::from_build(id, slug).configured());
        }
    }

    #[test]
    fn placeholder_app_is_not_set_up_and_sends_nothing() {
        let fake = Arc::new(Fake::default());
        let conn = Arc::new(GithubConnection::with_app(
            &dir("placeholder"),
            AppConfig::from_build(None, None),
            fake.clone(),
        ));
        assert_eq!(conn.status()["state"], "not_set_up");
        assert!(conn.start_sign_in().is_err());
        assert!(fake.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn device_code_sign_in_saves_a_private_file_and_reads_repos() {
        let state = dir("signin");
        let fake = Arc::new(Fake::default());
        fake.push(
            "/login/device/code",
            200,
            json!({"device_code": "dc_secret", "user_code": "WDJB-MJHT", "verification_uri": "https://github.com/login/device", "expires_in": 900, "interval": 0}),
        );
        fake.push(
            "/login/oauth/access_token",
            200,
            json!({"error": "authorization_pending"}),
        );
        fake.push(
            "/login/oauth/access_token",
            200,
            json!({"access_token": "ghu_real", "expires_in": 28800, "refresh_token": "ghr_real", "refresh_token_expires_in": 15897600, "token_type": "bearer"}),
        );
        fake.push(
            "/user/installations?",
            200,
            json!({"installations": [{"id": 7}]}),
        );
        fake.push(
            "/user/installations/7/repositories",
            200,
            json!({"repositories": [{"full_name": "toddw/app", "node_id": "R_chosen"}, {"full_name": "shipyard-media/exeat"}]}),
        );
        fake.push(
            "/user",
            200,
            json!({"login": "toddw", "id": 42, "name": "Todd"}),
        );
        let conn = Arc::new(GithubConnection::with_app(&state, app(), fake.clone()).fast());
        let started = conn.start_sign_in().unwrap();
        assert_eq!(started["state"], "signing_in");
        assert_eq!(started["sign_in"]["code"], "WDJB-MJHT");
        assert!(!started.to_string().contains("dc_secret"));
        for _ in 0..200 {
            if conn.status()["state"] == "connected" && conn.status()["repositories"].is_array() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let status = conn.status();
        assert_eq!(status["state"], "connected", "{status}");
        assert_eq!(status["account"], "toddw");
        assert_eq!(
            status["repositories"],
            json!(["shipyard-media/exeat", "toddw/app"])
        );
        assert!(!status.to_string().contains("ghu_real"));
        assert_eq!(conn.token().as_deref(), Some("ghu_real"));
        assert_eq!(
            conn.chosen_repo_by_node("R_chosen").as_deref(),
            Some("toddw/app")
        );
        assert_eq!(conn.chosen_repo_by_node("R_other"), None);
        assert_eq!(conn.repo_allowed("ToddW/App"), Some(true));
        assert_eq!(conn.repo_allowed("toddw/other"), Some(false));
        assert_eq!(
            conn.identity(),
            Some(("Todd".into(), "42+toddw@users.noreply.github.com".into()))
        );
        let path = state.join("connections/github.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // No client secret is ever sent.
        for (_, _, _, _, body) in fake.seen.lock().unwrap().iter() {
            assert!(!body.contains("client_secret"));
        }
        // A new process reads the same connection.
        let again = GithubConnection::with_app(&state, app(), fake.clone());
        assert!(again.available());
        assert_eq!(
            again.chosen_repo_by_node("R_chosen").as_deref(),
            Some("toddw/app")
        );
        conn.disconnect().unwrap();
        assert!(!path.exists());
        assert_eq!(conn.status()["state"], "not_connected");
        assert!(conn.needles().contains(&"ghu_real".to_string()));
    }

    #[test]
    fn an_expiring_token_is_refreshed_and_rotated() {
        let state = dir("refresh");
        let fake = Arc::new(Fake::default());
        fake.push(
            "/login/oauth/access_token",
            200,
            json!({"access_token": "ghu_new", "expires_in": 28800, "refresh_token": "ghr_new", "refresh_token_expires_in": 15897600}),
        );
        let conn = GithubConnection::with_app(&state, app(), fake.clone());
        conn.inner.lock().unwrap().stored = Some(stored("ghu_old", Some(30), Some("ghr_old")));
        let told = Arc::new(Mutex::new(Vec::new()));
        let sink = told.clone();
        conn.set_token_listener(Box::new(move |t| sink.lock().unwrap().push(t.to_string())));
        assert_eq!(conn.token().as_deref(), Some("ghu_new"));
        assert_eq!(told.lock().unwrap().as_slice(), ["ghu_new".to_string()]);
        let seen = fake.seen.lock().unwrap();
        assert!(seen[0].4.contains("grant_type=refresh_token"));
        assert!(seen[0].4.contains("refresh_token=ghr_old"));
        assert!(!seen[0].4.contains("client_secret"));
        drop(seen);
        let needles = conn.needles();
        assert!(needles.contains(&"ghu_old".to_string()));
        assert!(needles.contains(&"ghu_new".to_string()));
    }

    #[test]
    fn a_refused_refresh_asks_for_a_new_sign_in() {
        let fake = Arc::new(Fake::default());
        fake.push(
            "/login/oauth/access_token",
            200,
            json!({"error": "bad_refresh_token"}),
        );
        let conn = GithubConnection::with_app(&dir("refused"), app(), fake);
        conn.inner.lock().unwrap().stored = Some(stored("ghu_old", Some(-30), Some("ghr_old")));
        assert_eq!(conn.token(), None);
        assert!(!conn.available());
        assert_eq!(conn.status()["state"], "needs_sign_in");
    }

    // Real Git protocol responses from a local bare repository, with the
    // same transport boundary as the production TLS connection.
    struct GitServer {
        repo: PathBuf,
        requests: Mutex<Vec<String>>,
    }

    impl Transport for GitServer {
        fn open(
            &self,
            method: &str,
            host: &str,
            path: &str,
            headers: &[(String, String)],
            body: &[u8],
        ) -> Result<Box<dyn Read>> {
            assert_eq!(host, "github.com");
            assert!(headers.contains(&(
                "Authorization".into(),
                exeat_core::basic_credential("x-access-token", "fixture-token")
            )));
            self.requests.lock().unwrap().push(path.into());
            let (kind, advertise) = match (method, path) {
                ("GET", "/o/r.git/info/refs?service=git-upload-pack") => ("advertisement", true),
                ("POST", "/o/r.git/git-upload-pack") => ("result", false),
                _ => panic!("unexpected upstream request {method} {path}"),
            };
            let mut command = Command::new("git");
            command.args(["upload-pack", "--stateless-rpc"]);
            let mut bytes = Vec::new();
            if advertise {
                command.arg("--advertise-refs");
                bytes.extend(b"001e# service=git-upload-pack\n0000");
            }
            let mut git = command
                .arg(&self.repo)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()?;
            git.stdin.take().unwrap().write_all(body)?;
            let output = git.wait_with_output()?;
            anyhow::ensure!(output.status.success(), "local Git failed");
            bytes.extend(output.stdout);
            let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-{kind}\r\nContent-Length: {}\r\n\r\n",bytes.len()).into_bytes();
            response.extend(bytes);
            Ok(Box::new(std::io::Cursor::new(response)))
        }
    }

    fn clone_fixture(name: &str) -> (GithubConnection, Arc<GitServer>, PathBuf) {
        let dir = dir(name);
        crate::git::ensure_seed_repo(&dir).unwrap();
        let server = Arc::new(GitServer {
            repo: dir.join("repo.git"),
            requests: Mutex::new(Vec::new()),
        });
        let conn = GithubConnection::with_app(&dir, app(), server.clone());
        conn.inner.lock().unwrap().stored = Some(stored("fixture-token", None, None));
        (conn, server, dir)
    }

    #[test]
    fn clone_credentials_are_confined_to_the_authenticated_transport() {
        let (conn, server, dir) = clone_fixture("clone-handler");
        let cmd = clone_command("o/r", &dir.join("clone"), "http://127.0.0.1:1/nonce");
        let args: Vec<_> = cmd.get_args().map(|s| s.to_string_lossy()).collect();
        assert!(args.iter().any(|s| s == "core.hooksPath=/dev/null"));
        let env: Vec<_> = cmd.get_envs().collect();
        assert!(env.contains(&(
            std::ffi::OsStr::new("GIT_CONFIG_GLOBAL"),
            Some(std::ffi::OsStr::new("/dev/null"))
        )));
        for secret in [
            "fixture-token",
            &exeat_core::basic_credential("x-access-token", "fixture-token"),
        ] {
            assert!(!format!("{args:?} {env:?}").contains(secret));
        }
        for (target, status) in [
            ("/nonce/info/refs?service=git-upload-pack", 200),
            ("/wrong/info/refs?service=git-upload-pack", 403),
            ("/nonce/git-receive-pack", 403),
        ] {
            let request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let len = request.len();
            let mut io = std::io::Cursor::new(request.into_bytes());
            conn.serve_clone(&mut io, "o/r", "/nonce").unwrap();
            let response = &io.into_inner()[len..];
            assert!(response.starts_with(format!("HTTP/1.1 {status}").as_bytes()));
            assert!(!String::from_utf8_lossy(response).contains("fixture-token"));
        }
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn host_git_clones_via_the_daemon_and_keeps_a_clean_origin() {
        let (conn, server, dir) = clone_fixture("clone");
        let dest = dir.join("clone");
        conn.clone_repo("o/r", &dest).unwrap();
        assert_eq!(fs::read_to_string(dest.join("README")).unwrap(), "seed\n");
        let config = fs::read_to_string(dest.join(".git/config")).unwrap();
        assert!(config.contains("url = https://github.com/o/r.git"));
        assert!(!config.contains("127.0.0.1") && !config.contains("fixture-token"));
        assert!(server
            .requests
            .lock()
            .unwrap()
            .contains(&"/o/r.git/git-upload-pack".to_string()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn merge_takes_only_known_methods() {
        let fake = Arc::new(Fake::default());
        let conn = GithubConnection::with_app(&dir("merge"), app(), fake.clone());
        conn.inner.lock().unwrap().stored = Some(stored("ghu_x", None, None));
        let sha = "a".repeat(40);
        assert!(conn.merge("o/r", 1, "force", &sha).is_err());
        for invalid in ["", "abc", &"g".repeat(40)] {
            assert!(conn.merge("o/r", 1, "merge", invalid).is_err());
        }
        assert!(fake.seen.lock().unwrap().is_empty());
        fake.push(
            "/repos/o/r/pulls/1/merge",
            200,
            json!({"sha": "abc", "merged": true}),
        );
        assert_eq!(
            conn.merge("o/r", 1, "squash", &sha).unwrap()["merged"],
            true
        );
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen[0].0, "PUT");
        assert_eq!(
            serde_json::from_str::<Value>(&seen[0].4).unwrap(),
            json!({"merge_method":"squash","sha":sha})
        );
    }

    #[test]
    fn chunked_bodies_are_joined() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        let (status, body) = split_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{\"a\":1}");
    }

    #[test]
    fn repo_names_are_checked() {
        assert!(valid_repo("shipyard-media/app"));
        assert!(valid_repo("o/r.js"));
        assert!(!valid_repo("o/../r"));
        assert!(!valid_repo("o"));
        assert!(!valid_repo("o/r/x"));
        assert!(!valid_repo("o/.."));
    }
}
