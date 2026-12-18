//! The GitHub connection: a GitHub App user token kept on this Mac.
//!
//! The person signs in with GitHub's device code: the daemon asks GitHub for
//! a short code, Kip shows it, and the person types it on GitHub. A user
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
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

/// Used until Shipyard's GitHub App is registered. With these, GitHub
/// reports as not set up and nothing is sent to GitHub.
pub const CLIENT_ID_PLACEHOLDER: &str = "Iv23-kip-placeholder";
pub const SLUG_PLACEHOLDER: &str = "kip-placeholder";

/// What the app was registered as. `EXEAT_GITHUB_CLIENT_ID` and
/// `EXEAT_GITHUB_APP_SLUG` win, then `<state>/github-app.json`
/// (`{"client_id": "...", "slug": "..."}`), then the built-in values.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AppConfig {
    pub client_id: String,
    pub slug: String,
}

impl AppConfig {
    pub fn built_in() -> Self {
        Self {
            client_id: CLIENT_ID_PLACEHOLDER.into(),
            slug: SLUG_PLACEHOLDER.into(),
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
    ) -> Result<(u16, Vec<u8>)>;
}

/// The real transport: TLS to github.com or api.github.com only.
pub struct Tls;

impl Transport for Tls {
    fn call(
        &self,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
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
        let raw = crate::httpx::read_http_response(&mut tls, 16 * 1024 * 1024)?;
        split_response(&raw)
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

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

fn urlencode(text: &str) -> String {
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
            ("User-Agent".to_string(), "Kip".to_string()),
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
            ("User-Agent".to_string(), "Kip".to_string()),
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

    /// What Kip shows. Never holds a token.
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
            let stored = inner
                .stored
                .as_mut()
                .ok_or_else(|| anyhow!("GitHub isn't connected"))?;
            stored.repos = repos.clone();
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

    /// A pull request's state and checks, for Kip's card.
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
        if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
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
            "head": pr.get("head").map(|h| text(h, "ref")).unwrap_or_default(),
            "base": pr.get("base").map(|b| text(b, "ref")).unwrap_or_default(),
            "checks": checks,
        }))
    }

    /// Merge a pull request. Only the host API calls this, after the
    /// person tapped Merge in Kip; a sandbox can never reach it.
    pub fn merge(&self, repo: &str, number: u64, method: &str) -> Result<Value> {
        if !matches!(method, "merge" | "squash" | "rebase") {
            return Err(anyhow!("merge method must be merge, squash or rebase"));
        }
        let (status, value) = self.api(
            "PUT",
            &format!("/repos/{repo}/pulls/{number}/merge"),
            Some(&json!({"merge_method": method})),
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
            403 | 404 => Err(anyhow!("Kip isn't allowed to merge in {repo}")),
            other => Err(anyhow!("GitHub answered {other}")),
        }
    }

    /// Clone a repository into a new folder on this Mac, outside any
    /// sandbox. The token goes to git through its environment, never
    /// through the command line or the repository's config.
    pub fn clone_repo(&self, repo: &str, dest: &Path) -> Result<()> {
        if !valid_repo(repo) {
            return Err(anyhow!("not a repository name"));
        }
        if !dest.is_absolute() || dest.exists() {
            return Err(anyhow!("choose a new folder by its full path"));
        }
        let parent = dest
            .parent()
            .filter(|p| p.is_dir())
            .ok_or_else(|| anyhow!("the folder to clone into has to exist"))?;
        let token = Zeroizing::new(
            self.token()
                .ok_or_else(|| anyhow!("GitHub isn't connected"))?,
        );
        let header = Zeroizing::new(format!(
            "Authorization: {}",
            exeat_core::basic_credential("x-access-token", &token)
        ));
        let status = std::process::Command::new("git")
            .current_dir(parent)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader")
            .env("GIT_CONFIG_VALUE_0", header.as_str())
            .arg("clone")
            .arg("--quiet")
            .arg("--")
            .arg(format!("https://github.com/{repo}.git"))
            .arg(dest)
            .status()
            .context("run git")?;
        if !status.success() {
            return Err(anyhow!("git couldn't clone {repo}"));
        }
        Ok(())
    }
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
///   with `{"method": "merge" | "squash" | "rebase"}`. Kip calls this only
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
        ("GET", ["v1", "connections"]) => reply(200, json!({"connections": [github.status()]})),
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
            match github.merge(&full, number, how) {
                Ok(value) => {
                    audit(
                        "pull request merged from Kip",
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

fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("write {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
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
            slug: "kip-test".into(),
        }
    }

    #[test]
    fn placeholder_app_is_not_set_up_and_sends_nothing() {
        let fake = Arc::new(Fake::default());
        let conn = Arc::new(GithubConnection::with_app(
            &dir("placeholder"),
            AppConfig::built_in(),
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
            json!({"repositories": [{"full_name": "toddw/kip"}, {"full_name": "shipyard-media/exeat"}]}),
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
            json!(["shipyard-media/exeat", "toddw/kip"])
        );
        assert!(!status.to_string().contains("ghu_real"));
        assert_eq!(conn.token().as_deref(), Some("ghu_real"));
        assert_eq!(conn.repo_allowed("ToddW/Kip"), Some(true));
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

    #[test]
    fn merge_takes_only_known_methods() {
        let fake = Arc::new(Fake::default());
        let conn = GithubConnection::with_app(&dir("merge"), app(), fake.clone());
        conn.inner.lock().unwrap().stored = Some(stored("ghu_x", None, None));
        assert!(conn.merge("o/r", 1, "force").is_err());
        fake.push(
            "/repos/o/r/pulls/1/merge",
            200,
            json!({"sha": "abc", "merged": true}),
        );
        assert_eq!(conn.merge("o/r", 1, "squash").unwrap()["merged"], true);
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen[0].0, "PUT");
        assert!(seen[0].4.contains("\"merge_method\":\"squash\""));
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
        assert!(valid_repo("shipyard-media/kip"));
        assert!(valid_repo("o/r.js"));
        assert!(!valid_repo("o/../r"));
        assert!(!valid_repo("o"));
        assert!(!valid_repo("o/r/x"));
        assert!(!valid_repo("o/.."));
    }
}
