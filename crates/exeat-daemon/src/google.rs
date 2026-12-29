//! The Google connection: Gmail and Google Calendar for one Google account,
//! kept on this Mac.
//!
//! Sign-in uses Google's OAuth for native apps with PKCE. The daemon makes
//! the sign-in link (with a one-time `state` and a code challenge) and keeps
//! the code verifier. The app opens the link in the system sign-in sheet;
//! Google sends the browser back to the app's custom scheme, and the app
//! hands that whole return address to the daemon, which checks `state` and
//! trades the code for tokens itself. The app never sees a token, and a
//! return address taken by someone else is useless without the verifier.
//!
//! The OAuth client is Google's "iOS" client type, which has no client
//! secret, so nothing secret ships in Kip. Its return scheme is the client
//! ID reversed: `com.googleusercontent.apps.<id>:/oauth2redirect`.
//!
//! The tokens never enter a sandbox. Local clients on the host socket reach
//! Gmail and Calendar through `/v1/egress/google/...` (see
//! `google_egress.rs`), which checks a placeholder and injects the token.
//!
//! Stored at `<state>/connections/google.json`, mode 0600 in a 0700 folder.

use crate::github::{form, split_response, urlencode, Transport};
use anyhow::{anyhow, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

/// Stands for "no client registered". With it, Google reports as not set up
/// and nothing is sent to Google.
pub const CLIENT_ID_PLACEHOLDER: &str = "exeat-placeholder.apps.googleusercontent.com";
const CLIENT_ID_SUFFIX: &str = ".apps.googleusercontent.com";

/// Read, draft, send, label and trash mail. Not permanent delete, filters,
/// forwarding or other settings: the egress allowlist refuses those.
pub const SCOPE_MAIL: &str = "https://www.googleapis.com/auth/gmail.modify";
/// Read and change events on the calendars the person can see.
pub const SCOPE_CALENDAR: &str = "https://www.googleapis.com/auth/calendar.events";
const SCOPES: &[&str] = &["openid", "email", SCOPE_MAIL, SCOPE_CALENDAR];

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_HOST: &str = "oauth2.googleapis.com";
const USERINFO_HOST: &str = "openidconnect.googleapis.com";

/// A sign-in link is good for this long.
const SIGN_IN_SECS: i64 = 10 * 60;
/// Refresh this long before the token expires.
const REFRESH_MARGIN_SECS: i64 = 5 * 60;

/// The OAuth client registered with Google. `EXEAT_GOOGLE_CLIENT_ID` wins, then
/// `<state>/google-oauth.json` (`{"client_id": "....apps.googleusercontent.com"}`),
/// then what `EXEAT_GOOGLE_CLIENT_ID` was when exeat was compiled. An "iOS"
/// client: not a secret, but whoever ships exeat uses their own, so none is in
/// the source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthConfig {
    pub client_id: String,
}

impl OAuthConfig {
    pub fn built_in() -> Self {
        Self::from_build(option_env!("EXEAT_GOOGLE_CLIENT_ID"))
    }

    /// A build without the value, or with an empty one, isn't set up.
    fn from_build(client_id: Option<&str>) -> Self {
        let client_id = client_id.map(str::trim).filter(|id| !id.is_empty());
        Self {
            client_id: client_id.unwrap_or(CLIENT_ID_PLACEHOLDER).into(),
        }
    }

    pub fn load(state_dir: &Path) -> Self {
        let mut config = fs::read(state_dir.join("google-oauth.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice::<OAuthConfig>(&raw).ok())
            .unwrap_or_else(Self::built_in);
        if let Ok(id) = std::env::var("EXEAT_GOOGLE_CLIENT_ID") {
            if !id.trim().is_empty() {
                config.client_id = id.trim().to_string();
            }
        }
        config
    }

    pub fn configured(&self) -> bool {
        valid_client_id(&self.client_id) && self.client_id != CLIENT_ID_PLACEHOLDER
    }

    /// `com.googleusercontent.apps.<id>`, the scheme Google returns to.
    pub fn callback_scheme(&self) -> String {
        let id = self
            .client_id
            .strip_suffix(CLIENT_ID_SUFFIX)
            .unwrap_or(&self.client_id);
        format!("com.googleusercontent.apps.{id}")
    }

    pub fn redirect_uri(&self) -> String {
        format!("{}:/oauth2redirect", self.callback_scheme())
    }
}

fn valid_client_id(id: &str) -> bool {
    let Some(prefix) = id.strip_suffix(CLIENT_ID_SUFFIX) else {
        return false;
    };
    !prefix.is_empty()
        && prefix.len() <= 100
        && prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Which Google service a call is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Mail,
    Calendar,
}

impl Service {
    fn scope(self) -> &'static str {
        match self {
            Service::Mail => SCOPE_MAIL,
            Service::Calendar => SCOPE_CALENDAR,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Stored {
    access_token: String,
    #[serde(default)]
    access_expires: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    email: String,
    /// The scopes Google granted. A person can untick Gmail or Calendar on
    /// Google's consent page.
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    connected_at: Option<String>,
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

#[derive(Debug, Clone)]
enum Phase {
    Idle,
    SigningIn {
        state: String,
        verifier: Zeroizing<String>,
        expires: chrono::DateTime<chrono::Utc>,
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

pub struct GoogleConnection {
    dir: PathBuf,
    config: OAuthConfig,
    transport: Arc<dyn Transport>,
    inner: Mutex<Inner>,
    /// Told about each new token, so the audit log redacts it.
    listener: Mutex<Option<TokenListener>>,
    /// One refresh at a time. Held across the call to Google, never while `inner` is.
    refreshing: Mutex<()>,
}

/// The real transport: TLS to Google's OAuth, user info, Gmail and Calendar
/// hosts only.
pub struct GoogleTls;

pub const HOSTS: &[&str] = &[
    TOKEN_HOST,
    USERINFO_HOST,
    "gmail.googleapis.com",
    "www.googleapis.com",
];

impl Transport for GoogleTls {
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
        if !HOSTS.contains(&host) {
            return Err(anyhow!("the Google connection only talks to Google"));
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

    fn call(
        &self,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        let mut stream = self.open(method, host, path, headers, body)?;
        let raw = crate::httpx::read_http_message(&mut stream, 4 * 1024 * 1024, method)?;
        split_response(&raw)
    }
}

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

/// Unpadded base64url, as PKCE uses.
pub fn base64url(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ABC[(n >> 18) as usize & 63] as char);
        out.push(ABC[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ABC[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ABC[n as usize & 63] as char);
        }
    }
    out
}

pub(crate) fn random_text(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow!("no randomness"))?;
    Ok(base64url(&buf))
}

/// The S256 code challenge for a verifier.
pub fn challenge(verifier: &str) -> String {
    base64url(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref())
}

pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Constant-time comparison for the `state` value.
pub(crate) fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// What came back from Google, read from the return address.
#[derive(Debug, PartialEq, Eq)]
pub enum Callback {
    Code { code: String, state: String },
    Error { error: String, state: String },
}

/// Reads the return address the app was sent to. It must start with the
/// registered return address and carry `state` and either `code` or
/// `error`.
pub fn parse_callback(config: &OAuthConfig, url: &str) -> Result<Callback> {
    let url = url.trim();
    if url.len() > 4096 || url.chars().any(|c| c.is_control()) {
        return Err(anyhow!("that isn't a Google sign-in return address"));
    }
    let redirect = config.redirect_uri();
    let rest = url
        .get(..redirect.len())
        .filter(|head| head.eq_ignore_ascii_case(&redirect))
        .map(|_| &url[redirect.len()..])
        .ok_or_else(|| anyhow!("that isn't a Google sign-in return address"))?;
    let query = rest
        .strip_prefix('?')
        .ok_or_else(|| anyhow!("the return address has no answer from Google"))?;
    let query = query.split('#').next().unwrap_or("");
    let mut code = None;
    let mut state = None;
    let mut error = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value).ok_or_else(|| anyhow!("unreadable return address"))?;
        let slot = match key {
            "code" => &mut code,
            "state" => &mut state,
            "error" => &mut error,
            _ => continue,
        };
        if slot.is_some() {
            return Err(anyhow!("the return address repeats {key}"));
        }
        *slot = Some(value);
    }
    let state = state.ok_or_else(|| anyhow!("the return address has no state"))?;
    match (code, error) {
        (_, Some(error)) => Ok(Callback::Error { error, state }),
        (Some(code), None) if !code.is_empty() => Ok(Callback::Code { code, state }),
        _ => Err(anyhow!("the return address has no code")),
    }
}

impl GoogleConnection {
    pub fn new(state_dir: &Path, transport: Arc<dyn Transport>) -> Self {
        Self::with_config(state_dir, OAuthConfig::load(state_dir), transport)
    }

    pub fn with_config(
        state_dir: &Path,
        config: OAuthConfig,
        transport: Arc<dyn Transport>,
    ) -> Self {
        let dir = state_dir.join("connections");
        let stored = fs::read(dir.join("google.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice::<Stored>(&raw).ok())
            .filter(|stored| !stored.access_token.is_empty());
        Self {
            dir,
            config,
            transport,
            inner: Mutex::new(Inner {
                stored,
                phase: Phase::Idle,
                needs_sign_in: false,
                old_tokens: Vec::new(),
            }),
            listener: Mutex::new(None),
            refreshing: Mutex::new(()),
        }
    }

    pub fn set_token_listener(&self, listener: TokenListener) {
        *self.listener.lock().expect("google listener") = Some(listener);
    }

    fn tell(&self, token: &str) {
        if let Some(listener) = self.listener.lock().expect("google listener").as_ref() {
            listener(token);
        }
    }

    pub fn config(&self) -> &OAuthConfig {
        &self.config
    }

    fn path(&self) -> PathBuf {
        self.dir.join("google.json")
    }

    fn save(&self, stored: &Stored) -> Result<()> {
        crate::github::create_private_dir(&self.dir)?;
        let text = Zeroizing::new(serde_json::to_string_pretty(stored)?);
        crate::github::write_private(&self.path(), text.as_bytes())
    }

    /// Signed in and the refresh token is still accepted.
    pub fn available(&self) -> bool {
        let inner = self.inner.lock().expect("google");
        inner.stored.is_some() && !inner.needs_sign_in
    }

    /// The person let Kip use this service on Google's consent page.
    pub fn granted(&self, service: Service) -> bool {
        let inner = self.inner.lock().expect("google");
        inner
            .stored
            .as_ref()
            .is_some_and(|s| s.scopes.iter().any(|g| g == service.scope()))
    }

    /// The current token, refreshed first when it is about to expire.
    /// None when not connected or the refresh was refused.
    pub fn token(&self) -> Option<String> {
        if let Some(token) = self.fresh_token() {
            return Some(token);
        }
        // Single flight: whoever waited here finds the token another thread just refreshed.
        let _one = self.refreshing.lock().expect("google refresh");
        let (token, refresh, due) = {
            let inner = self.inner.lock().expect("google");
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
            self.inner.lock().expect("google").needs_sign_in = true;
            return None;
        };
        match self.refresh(&refresh) {
            Ok(token) => Some(token),
            Err(err) => {
                eprintln!("{}: Google token refresh failed: {err}", exeat_core::NAME);
                // A network error keeps whatever token is stored now until it expires. It may
                // be a newer sign-in's, never the one this refresh started from.
                let inner = self.inner.lock().expect("google");
                let stored = inner.stored.as_ref()?;
                let still_good = parse_time(&stored.access_expires)
                    .map(|at| at > now())
                    .unwrap_or(false);
                (!inner.needs_sign_in && still_good).then(|| stored.access_token.clone())
            }
        }
    }

    /// The stored token when it isn't close to expiring.
    fn fresh_token(&self) -> Option<String> {
        let inner = self.inner.lock().expect("google");
        let stored = inner.stored.as_ref()?;
        if inner.needs_sign_in {
            return None;
        }
        let fresh = parse_time(&stored.access_expires)
            .map(|at| at - now() >= chrono::Duration::seconds(REFRESH_MARGIN_SECS))
            .unwrap_or(true);
        fresh.then(|| stored.access_token.clone())
    }

    /// Google answered 401 with `used`: refresh once now, unless another request already
    /// did, in which case its new token is the answer.
    pub fn token_after_unauthorized(&self, used: &str) -> Option<String> {
        let _one = self.refreshing.lock().expect("google refresh");
        let refresh = {
            let inner = self.inner.lock().expect("google");
            let stored = inner.stored.as_ref()?;
            if inner.needs_sign_in {
                return None;
            }
            if stored.access_token != used {
                return Some(stored.access_token.clone());
            }
            stored.refresh_token.clone()?
        };
        self.refresh(&refresh).ok()
    }

    fn refresh(&self, refresh_token: &str) -> Result<String> {
        let body = form(&[
            ("client_id", &self.config.client_id),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ]);
        let value = self.oauth("/token", &body)?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            if error == "invalid_grant"
                || error == "unauthorized_client"
                || error == "invalid_client"
            {
                self.inner.lock().expect("google").needs_sign_in = true;
            }
            return Err(anyhow!("Google said {error}"));
        }
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("no token in Google's answer"))?
            .to_string();
        self.tell(&token);
        let rotated = value
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(next) = &rotated {
            self.tell(next);
        }
        let mut inner = self.inner.lock().expect("google");
        // Commit only onto the sign-in this refresh token belongs to: a sign-in or
        // disconnect that happened during the call to Google wins.
        let Some(stored) = inner
            .stored
            .as_mut()
            .filter(|s| s.refresh_token.as_deref() == Some(refresh_token))
        else {
            inner.old_tokens.push(Zeroizing::new(token));
            return Err(anyhow!("the sign-in changed during the refresh"));
        };
        let old = std::mem::replace(&mut stored.access_token, token.clone());
        stored.access_expires = after_secs(&value, "expires_in");
        let old_refresh = rotated.and_then(|next| stored.refresh_token.replace(next));
        if let Some(scope) = value.get("scope").and_then(Value::as_str) {
            stored.scopes = scope.split_whitespace().map(str::to_string).collect();
        }
        let copy = stored.clone();
        inner.old_tokens.push(Zeroizing::new(old));
        if let Some(old_refresh) = old_refresh {
            inner.old_tokens.push(Zeroizing::new(old_refresh));
        }
        while inner.old_tokens.len() > 8 {
            inner.old_tokens.remove(0);
        }
        drop(inner);
        self.save(&copy)?;
        Ok(token)
    }

    /// Every token value to redact: the current ones and recent old ones.
    pub fn needles(&self) -> Vec<String> {
        let inner = self.inner.lock().expect("google");
        let mut out: Vec<String> = inner.old_tokens.iter().map(|t| t.to_string()).collect();
        if let Some(stored) = &inner.stored {
            out.push(stored.access_token.clone());
            if let Some(refresh) = &stored.refresh_token {
                out.push(refresh.clone());
            }
        }
        if let Phase::SigningIn { verifier, .. } = &inner.phase {
            out.push(verifier.to_string());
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
            .call("POST", TOKEN_HOST, path, &headers, body)?;
        serde_json::from_slice(&raw)
            .with_context(|| format!("Google answered {status} with something unreadable"))
    }

    /// What the app shows. Never holds a token or the verifier.
    pub fn status(&self) -> Value {
        let inner = self.inner.lock().expect("google");
        let configured = self.config.configured();
        let state = if !configured {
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
            "provider": "google",
            "name": "Google",
            "configured": configured,
            "state": state,
        });
        if let Some(stored) = &inner.stored {
            out["account"] = json!(stored.email);
            out["mail"] = json!(stored.scopes.iter().any(|s| s == SCOPE_MAIL));
            out["calendar"] = json!(stored.scopes.iter().any(|s| s == SCOPE_CALENDAR));
            if let Some(at) = &stored.connected_at {
                out["connected_at"] = json!(at);
            }
        }
        if let Phase::Failed(reason) = &inner.phase {
            out["error"] = json!(reason);
        }
        out
    }

    /// Make a sign-in link. The app opens `auth_url` in the system sign-in
    /// sheet and listens for `callback_scheme`.
    pub fn start_sign_in(&self) -> Result<Value> {
        if !self.config.configured() {
            return Err(anyhow!(
                "Google isn't set up in this build yet: the Google OAuth client has to be registered first"
            ));
        }
        let state = random_text(24)?;
        let verifier = Zeroizing::new(random_text(48)?);
        let scope = SCOPES.join(" ");
        let pairs: [(&str, &str); 9] = [
            ("client_id", &self.config.client_id),
            ("redirect_uri", &self.config.redirect_uri()),
            ("response_type", "code"),
            ("scope", &scope),
            ("state", &state),
            ("code_challenge", &challenge(&verifier)),
            ("code_challenge_method", "S256"),
            ("access_type", "offline"),
            ("prompt", "consent"),
        ];
        let query = pairs
            .iter()
            .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let auth_url = format!("{AUTH_URL}?{query}");
        self.inner.lock().expect("google").phase = Phase::SigningIn {
            state,
            verifier,
            expires: now() + chrono::Duration::seconds(SIGN_IN_SECS),
        };
        let mut out = self.status();
        out["sign_in"] = json!({
            "auth_url": auth_url,
            "callback_scheme": self.config.callback_scheme(),
        });
        Ok(out)
    }

    pub fn cancel_sign_in(&self) {
        let mut inner = self.inner.lock().expect("google");
        if matches!(inner.phase, Phase::SigningIn { .. } | Phase::Failed(_)) {
            inner.phase = Phase::Idle;
        }
    }

    fn fail(&self, reason: &str) -> Result<Value> {
        self.inner.lock().expect("google").phase = Phase::Failed(reason.to_string());
        Ok(self.status())
    }

    /// The app was sent back to `callback_url`: check it and trade the code
    /// for tokens. The waiting sign-in is used up either way.
    pub fn finish_sign_in(&self, callback_url: &str) -> Result<Value> {
        let callback = parse_callback(&self.config, callback_url)?;
        let (expected, verifier, expires) = {
            let mut inner = self.inner.lock().expect("google");
            let Phase::SigningIn {
                state,
                verifier,
                expires,
            } = std::mem::replace(&mut inner.phase, Phase::Idle)
            else {
                return Err(anyhow!("no Google sign-in is waiting; start again"));
            };
            (state, verifier, expires)
        };
        let returned = match &callback {
            Callback::Code { state, .. } | Callback::Error { state, .. } => state,
        };
        if !same(returned, &expected) {
            return self.fail("That sign-in didn't match the one that was started. Try again.");
        }
        if now() > expires {
            return self.fail("The sign-in took too long. Try again.");
        }
        let code = match callback {
            Callback::Error { error, .. } if error == "access_denied" => {
                return self.fail("The sign-in was cancelled on Google.");
            }
            Callback::Error { .. } => {
                return self.fail("Google didn't accept the sign-in. Try again.");
            }
            Callback::Code { code, .. } => Zeroizing::new(code),
        };
        let body = form(&[
            ("client_id", &self.config.client_id),
            ("code", &code),
            ("code_verifier", &verifier),
            ("grant_type", "authorization_code"),
            ("redirect_uri", &self.config.redirect_uri()),
        ]);
        let value = match self.oauth("/token", &body) {
            Ok(value) => value,
            Err(_) => return self.fail("Couldn't reach Google to finish the sign-in."),
        };
        if value.get("error").is_some() {
            return self.fail("Google didn't accept the sign-in. Try again.");
        }
        let Some(token) = value.get("access_token").and_then(Value::as_str) else {
            return self.fail("Google's answer had no token.");
        };
        let scopes: Vec<String> = value
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let mut stored = Stored {
            access_token: token.to_string(),
            access_expires: after_secs(&value, "expires_in"),
            refresh_token: value
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::to_string),
            email: String::new(),
            scopes,
            connected_at: Some(now().to_rfc3339()),
        };
        self.tell(&stored.access_token);
        if let Some(refresh) = &stored.refresh_token {
            self.tell(refresh);
        }
        match self.email(&stored.access_token) {
            Ok(email) => stored.email = email,
            Err(_) => {
                self.revoke(&stored);
                return self.fail("Couldn't read which Google account signed in.");
            }
        }
        if !stored
            .scopes
            .iter()
            .any(|s| s == SCOPE_MAIL || s == SCOPE_CALENDAR)
        {
            self.revoke(&stored);
            return self
                .fail("Google didn't share Gmail or Calendar. Sign in again and tick both boxes.");
        }
        self.save(&stored)?;
        let mut inner = self.inner.lock().expect("google");
        let replaced = inner.stored.take();
        if let Some(old) = &replaced {
            inner
                .old_tokens
                .push(Zeroizing::new(old.access_token.clone()));
            if let Some(refresh) = &old.refresh_token {
                inner.old_tokens.push(Zeroizing::new(refresh.clone()));
            }
        }
        inner.stored = Some(stored);
        inner.needs_sign_in = false;
        drop(inner);
        if let Some(old) = replaced {
            self.revoke(&old);
        }
        let mut out = self.status();
        out["signed_in"] = json!(true);
        Ok(out)
    }

    fn email(&self, token: &str) -> Result<String> {
        let headers = vec![
            ("Authorization".to_string(), format!("Bearer {token}")),
            ("Accept".to_string(), "application/json".to_string()),
            ("User-Agent".to_string(), "exeat".to_string()),
        ];
        let (status, raw) =
            self.transport
                .call("GET", USERINFO_HOST, "/v1/userinfo", &headers, &[])?;
        if status != 200 {
            return Err(anyhow!("Google answered {status} for the account"));
        }
        let value: Value = serde_json::from_slice(&raw)?;
        let email = value
            .get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|e| e.contains('@') && e.len() <= 254 && !e.chars().any(char::is_control))
            .ok_or_else(|| anyhow!("no email in Google's answer"))?;
        Ok(email.to_string())
    }

    /// Ask Google to end a sign-in, best effort. Revoking the refresh token ends its access
    /// tokens too.
    fn revoke(&self, stored: &Stored) {
        let token = Zeroizing::new(
            stored
                .refresh_token
                .clone()
                .unwrap_or_else(|| stored.access_token.clone()),
        );
        let _ = self.oauth("/revoke", &form(&[("token", &token)]));
    }

    /// Forget the sign-in here and ask Google to revoke it. The revoke is
    /// best effort: the tokens are gone from this Mac either way.
    pub fn disconnect(&self) -> Result<()> {
        let old = {
            let mut inner = self.inner.lock().expect("google");
            inner.phase = Phase::Idle;
            inner.needs_sign_in = false;
            let old = inner.stored.take();
            if let Some(old) = &old {
                inner
                    .old_tokens
                    .push(Zeroizing::new(old.access_token.clone()));
                if let Some(refresh) = &old.refresh_token {
                    inner.old_tokens.push(Zeroizing::new(refresh.clone()));
                }
            }
            old
        };
        if let Some(old) = old {
            self.revoke(&old);
        }
        match fs::remove_file(self.path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

fn reply(status: u16, value: Value) -> crate::httpx::HttpResponse {
    crate::httpx::json_response(status, &value.to_string())
}

fn trouble(status: u16, err: impl std::fmt::Display) -> crate::httpx::HttpResponse {
    reply(status, json!({"error": err.to_string()}))
}

/// `/v1/connections/google…` on the host API. A sandbox never reaches these.
///
/// - `GET /v1/connections/google`: status.
/// - `POST /v1/connections/google/sign-in`: a sign-in link to open.
/// - `POST /v1/connections/google/sign-in/finish`: `{"callback_url": "..."}`,
///   the address Google sent the app back to.
/// - `DELETE /v1/connections/google/sign-in`: stop waiting.
/// - `DELETE /v1/connections/google`: forget the sign-in and revoke it.
///
/// None for a path that isn't Google's.
pub fn connections_route(
    ctx: &crate::state::Shared,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<crate::httpx::HttpResponse> {
    let google = &ctx.google;
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    if parts.get(2) != Some(&"google") {
        return None;
    }
    let audit = |what: &str| {
        ctx.publish_audit(&exeat_core::AuditEvent::new(
            &ctx.session.id,
            "allow",
            what.to_string(),
            "google",
        ));
    };
    let input: Value = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => return Some(trouble(400, "the body must be JSON")),
        }
    };
    Some(match (method, parts.as_slice()) {
        ("GET", ["v1", "connections", "google"]) => reply(200, google.status()),
        ("POST", ["v1", "connections", "google", "sign-in"]) => match google.start_sign_in() {
            Ok(status) => reply(200, status),
            Err(err) => trouble(409, err),
        },
        ("POST", ["v1", "connections", "google", "sign-in", "finish"]) => {
            let url = input
                .get("callback_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            match google.finish_sign_in(url) {
                Ok(status) => {
                    if status.get("signed_in").and_then(Value::as_bool) == Some(true) {
                        audit("Google connected on this Mac");
                    }
                    reply(200, status)
                }
                Err(err) => trouble(400, err),
            }
        }
        ("DELETE", ["v1", "connections", "google", "sign-in"]) => {
            google.cancel_sign_in();
            reply(200, google.status())
        }
        ("DELETE", ["v1", "connections", "google"]) => match google.disconnect() {
            Ok(()) => {
                audit("Google disconnected on this Mac");
                reply(200, google.status())
            }
            Err(err) => trouble(500, err),
        },
        _ => crate::httpx::text_response(404, "Not Found", "not found\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const ID: &str = "123-abc.apps.googleusercontent.com";

    #[derive(Default)]
    struct Fake {
        answers: Mutex<VecDeque<(String, u16, Value)>>,
        asked: Mutex<Vec<(String, String, String)>>,
    }

    impl Fake {
        fn answer(&self, path: &str, status: u16, value: Value) {
            self.answers
                .lock()
                .unwrap()
                .push_back((path.into(), status, value));
        }
    }

    impl Transport for Fake {
        fn call(
            &self,
            _method: &str,
            host: &str,
            path: &str,
            _headers: &[(String, String)],
            body: &[u8],
        ) -> Result<(u16, Vec<u8>)> {
            self.asked.lock().unwrap().push((
                host.into(),
                path.into(),
                String::from_utf8_lossy(body).into(),
            ));
            let mut answers = self.answers.lock().unwrap();
            let at = answers
                .iter()
                .position(|(p, _, _)| path.starts_with(p.as_str()))
                .ok_or_else(|| anyhow!("no answer for {path}"))?;
            let (_, status, value) = answers.remove(at).unwrap();
            Ok((status, serde_json::to_vec(&value)?))
        }
    }

    fn temp() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "exeat-google-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn connection(dir: &Path, fake: Arc<Fake>) -> GoogleConnection {
        GoogleConnection::with_config(
            dir,
            OAuthConfig {
                client_id: ID.into(),
            },
            fake,
        )
    }

    fn query_value(url: &str, key: &str) -> String {
        let query = url.split_once('?').unwrap().1;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap();
            if k == key {
                return percent_decode(v).unwrap();
            }
        }
        panic!("no {key} in {url}");
    }

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foob"), "Zm9vYg");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn challenge_matches_rfc7636_example() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn the_client_comes_from_the_build() {
        let config = OAuthConfig::from_build(Some(" 1234-abc.apps.googleusercontent.com\n"));
        assert!(config.configured());
        assert_eq!(
            config.redirect_uri(),
            "com.googleusercontent.apps.1234-abc:/oauth2redirect"
        );
        for none in [None, Some(""), Some("  ")] {
            assert!(!OAuthConfig::from_build(none).configured());
        }
    }

    #[test]
    fn placeholder_is_not_set_up() {
        let dir = temp();
        let placeholder = OAuthConfig::from_build(None);
        let google = GoogleConnection::with_config(&dir, placeholder, Arc::new(Fake::default()));
        assert_eq!(google.status()["state"], "not_set_up");
        assert!(google.start_sign_in().is_err());
        for bad in [
            "",
            "abc",
            "x.apps.googleusercontent.com.evil",
            "A B.apps.googleusercontent.com",
        ] {
            assert!(!valid_client_id(bad), "{bad}");
        }
        assert!(valid_client_id(ID));
    }

    #[test]
    fn callback_scheme_is_the_reversed_client_id() {
        let config = OAuthConfig {
            client_id: ID.into(),
        };
        assert_eq!(
            config.callback_scheme(),
            "com.googleusercontent.apps.123-abc"
        );
        assert_eq!(
            config.redirect_uri(),
            "com.googleusercontent.apps.123-abc:/oauth2redirect"
        );
    }

    #[test]
    fn parse_callback_checks_the_address() {
        let config = OAuthConfig {
            client_id: ID.into(),
        };
        let base = config.redirect_uri();
        assert_eq!(
            parse_callback(&config, &format!("{base}?state=s1&code=4%2Fab&scope=x")).unwrap(),
            Callback::Code {
                code: "4/ab".into(),
                state: "s1".into()
            }
        );
        assert_eq!(
            parse_callback(&config, &format!("{base}?error=access_denied&state=s1")).unwrap(),
            Callback::Error {
                error: "access_denied".into(),
                state: "s1".into()
            }
        );
        for bad in [
            "https://evil.example/?state=s1&code=c".to_string(),
            base.to_string(),
            format!("{base}?code=c"),
            format!("{base}?state=s1"),
            format!("{base}?state=s1&state=s2&code=c"),
            format!("{base}x?state=s1&code=c"),
            format!("{base}?state=s1&code=c\nx"),
        ] {
            assert!(parse_callback(&config, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sign_in_trades_the_code_with_the_verifier() {
        let dir = temp();
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        let started = google.start_sign_in().unwrap();
        assert_eq!(started["state"], "signing_in");
        let url = started["sign_in"]["auth_url"].as_str().unwrap().to_string();
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        assert_eq!(query_value(&url, "code_challenge_method"), "S256");
        assert_eq!(query_value(&url, "client_id"), ID);
        assert!(query_value(&url, "scope").contains(SCOPE_MAIL));
        assert!(query_value(&url, "scope").contains(SCOPE_CALENDAR));
        let state = query_value(&url, "state");
        let challenge_sent = query_value(&url, "code_challenge");
        assert!(!started.to_string().contains("verifier"));

        fake.answer(
            "/token",
            200,
            json!({"access_token": "ya29.first", "expires_in": 3599, "refresh_token": "1//refresh",
                   "scope": format!("openid {SCOPE_MAIL} {SCOPE_CALENDAR} https://www.googleapis.com/auth/userinfo.email")}),
        );
        fake.answer("/v1/userinfo", 200, json!({"email": "todd@example.com"}));
        let callback = format!(
            "{}?state={state}&code=4%2Fcode&scope=x",
            google.config().redirect_uri()
        );
        let done = google.finish_sign_in(&callback).unwrap();
        assert_eq!(done["state"], "connected");
        assert_eq!(done["account"], "todd@example.com");
        assert_eq!(done["mail"], true);
        assert_eq!(done["calendar"], true);
        assert!(!done.to_string().contains("ya29"));

        let asked = fake.asked.lock().unwrap().clone();
        let (host, path, body) = &asked[0];
        assert_eq!((host.as_str(), path.as_str()), (TOKEN_HOST, "/token"));
        assert!(body.contains("code=4%2Fcode"));
        let verifier = body
            .split('&')
            .find_map(|p| p.strip_prefix("code_verifier="))
            .unwrap();
        assert_eq!(
            challenge(&percent_decode(verifier).unwrap()),
            challenge_sent
        );
        assert!(body.contains("grant_type=authorization_code"));
        assert!(!body.contains("client_secret"));

        assert_eq!(google.token().as_deref(), Some("ya29.first"));
        assert!(google.granted(Service::Mail));
        let saved = fs::read_to_string(dir.join("connections/google.json")).unwrap();
        assert!(saved.contains("1//refresh"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("connections/google.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Read back from disk.
        let again = connection(&dir, Arc::new(Fake::default()));
        assert_eq!(again.status()["state"], "connected");
    }

    #[test]
    fn a_wrong_state_is_refused_and_uses_up_the_sign_in() {
        let dir = temp();
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        google.start_sign_in().unwrap();
        let callback = format!("{}?state=nope&code=c", google.config().redirect_uri());
        let status = google.finish_sign_in(&callback).unwrap();
        assert_eq!(status["state"], "not_connected");
        assert!(status["error"].as_str().unwrap().contains("didn't match"));
        assert!(fake.asked.lock().unwrap().is_empty());
        // Nothing is waiting any more.
        assert!(google.finish_sign_in(&callback).is_err());
    }

    #[test]
    fn cancelled_on_google_says_so() {
        let dir = temp();
        let google = connection(&dir, Arc::new(Fake::default()));
        let started = google.start_sign_in().unwrap();
        let url = started["sign_in"]["auth_url"].as_str().unwrap();
        let state = query_value(url, "state");
        let callback = format!(
            "{}?error=access_denied&state={state}",
            google.config().redirect_uri()
        );
        let status = google.finish_sign_in(&callback).unwrap();
        assert_eq!(status["error"], "The sign-in was cancelled on Google.");
    }

    #[test]
    fn mail_unticked_on_google_shows_calendar_only() {
        let dir = temp();
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        let started = google.start_sign_in().unwrap();
        let state = query_value(started["sign_in"]["auth_url"].as_str().unwrap(), "state");
        fake.answer(
            "/token",
            200,
            json!({"access_token": "ya29.cal", "expires_in": 3599, "refresh_token": "1//r", "scope": SCOPE_CALENDAR}),
        );
        fake.answer("/v1/userinfo", 200, json!({"email": "a@example.com"}));
        let callback = format!("{}?state={state}&code=c", google.config().redirect_uri());
        let status = google.finish_sign_in(&callback).unwrap();
        assert_eq!(status["mail"], false);
        assert_eq!(status["calendar"], true);
        assert!(!google.granted(Service::Mail));
        assert!(google.granted(Service::Calendar));
    }

    fn write_stored(dir: &Path, expires: &str) {
        let stored = json!({
            "access_token": "ya29.old", "access_expires": expires, "refresh_token": "1//r",
            "email": "a@example.com", "scopes": [SCOPE_MAIL, SCOPE_CALENDAR]
        });
        crate::github::create_private_dir(&dir.join("connections")).unwrap();
        fs::write(dir.join("connections/google.json"), stored.to_string()).unwrap();
    }

    #[test]
    fn refresh_near_expiry_and_needs_sign_in_when_refused() {
        let dir = temp();
        write_stored(&dir, &(now() + chrono::Duration::seconds(30)).to_rfc3339());
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        fake.answer(
            "/token",
            200,
            json!({"access_token": "ya29.new", "expires_in": 3599}),
        );
        assert_eq!(google.token().as_deref(), Some("ya29.new"));
        assert!(google.needles().contains(&"ya29.old".to_string()));
        let body = &fake.asked.lock().unwrap()[0].2;
        assert!(body.contains("grant_type=refresh_token"));

        let dir = temp();
        write_stored(&dir, &(now() - chrono::Duration::seconds(30)).to_rfc3339());
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        fake.answer("/token", 400, json!({"error": "invalid_grant"}));
        assert_eq!(google.token(), None);
        assert_eq!(google.status()["state"], "needs_sign_in");
    }

    #[test]
    fn a_refresh_never_lands_on_a_newer_sign_in() {
        let dir = temp();
        write_stored(&dir, &(now() - chrono::Duration::seconds(30)).to_rfc3339());
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        // Another account signs in while the refresh for the old one is with Google.
        {
            let mut inner = google.inner.lock().unwrap();
            let stored = inner.stored.as_mut().unwrap();
            stored.email = "b@example.com".into();
            stored.access_token = "ya29.account-b".into();
            stored.refresh_token = Some("1//account-b".into());
            stored.access_expires = Some((now() + chrono::Duration::hours(1)).to_rfc3339());
        }
        fake.answer(
            "/token",
            200,
            json!({"access_token": "ya29.account-a", "expires_in": 3599}),
        );
        assert!(google.refresh("1//r").is_err());
        assert_eq!(google.token().as_deref(), Some("ya29.account-b"));
        assert!(google.needles().contains(&"ya29.account-a".to_string()));
    }

    #[test]
    fn concurrent_callers_share_one_refresh() {
        let dir = temp();
        write_stored(&dir, &(now() + chrono::Duration::seconds(30)).to_rfc3339());
        let fake = Arc::new(Fake::default());
        let google = Arc::new(connection(&dir, fake.clone()));
        fake.answer(
            "/token",
            200,
            json!({"access_token": "ya29.once", "expires_in": 3599}),
        );
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let google = google.clone();
                std::thread::spawn(move || google.token())
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap().as_deref(), Some("ya29.once"));
        }
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
        let saved: Value =
            serde_json::from_slice(&fs::read(dir.join("connections/google.json")).unwrap())
                .unwrap();
        assert_eq!(saved["access_token"], "ya29.once");
    }

    #[test]
    fn a_second_401_uses_the_token_another_request_refreshed() {
        let dir = temp();
        write_stored(&dir, &(now() + chrono::Duration::hours(1)).to_rfc3339());
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        fake.answer(
            "/token",
            200,
            json!({"access_token": "ya29.after401", "expires_in": 3599}),
        );
        assert_eq!(
            google.token_after_unauthorized("ya29.old").as_deref(),
            Some("ya29.after401")
        );
        assert_eq!(
            google.token_after_unauthorized("ya29.old").as_deref(),
            Some("ya29.after401")
        );
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn disconnect_revokes_and_forgets() {
        let dir = temp();
        write_stored(&dir, &(now() + chrono::Duration::hours(1)).to_rfc3339());
        let fake = Arc::new(Fake::default());
        let google = connection(&dir, fake.clone());
        fake.answer("/revoke", 200, json!({}));
        google.disconnect().unwrap();
        assert_eq!(google.status()["state"], "not_connected");
        assert!(!dir.join("connections/google.json").exists());
        let asked = fake.asked.lock().unwrap();
        assert_eq!(asked[0].1, "/revoke");
        assert!(asked[0].2.contains("token=1%2F%2Fr"));
        assert_eq!(google.token(), None);
    }
}
