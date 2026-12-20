//! Grok Build's subscription sign-in, kept on the host.
//!
//! `exeat login grok --subscription` runs `grok login` with `GROK_HOME`
//! set to `<state>/grok`, so exeat gets a sign-in of its own (`auth.json`),
//! separate from the Grok on this Mac. Grok's refresh tokens are single use;
//! a shared session would sign one of the two copies out on every refresh.
//!
//! The daemon reads that file, hands the sandbox a placeholder, and swaps
//! the placeholder for the current access token only on requests to
//! `cli-chat-proxy.grok.com`. When the access token is near its expiry the
//! daemon refreshes it here, with the same OAuth request Grok Build makes
//! (`grant_type=refresh_token` to the token endpoint that
//! `https://auth.x.ai/.well-known/openid-configuration` names), and writes
//! the rotated refresh token back to `auth.json` (mode 0600). The refresh
//! token never enters a sandbox, and `auth.x.ai` stays denied there.
//!
//! In the sandbox, Grok Build gets its token from `exeat-grok-token`, an
//! `auth_provider_command` that prints the placeholder (images/Dockerfile.grok).

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// The xAI accounts issuer Grok Build signs in against.
pub const XAI_ISSUER: &str = "https://auth.x.ai";
/// Refresh this long before the access token expires (Grok Build's default).
const EARLY_REFRESH_SECS: i64 = 300;
const ISSUER_HOST: &str = "auth.x.ai";
const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
const MAX_RESPONSE: usize = 256 * 1024;

/// `<state>/grok`, the `GROK_HOME` that `exeat login grok --subscription`
/// signs in with.
pub fn grok_home(state_dir: &Path) -> PathBuf {
    state_dir.join("grok")
}

/// `<state>/grok/auth.json`.
pub fn auth_path(state_dir: &Path) -> PathBuf {
    grok_home(state_dir).join("auth.json")
}

/// Sends one HTTPS request (`payload` is the whole HTTP/1.1 request) to
/// `host:443` and returns the raw response. Tests replace it.
pub type Exchange = dyn Fn(&str, &[u8]) -> Result<Vec<u8>> + Send + Sync;

/// The signed-in xAI entry of a Grok `auth.json`, without the secrets'
/// values in its `Debug` output.
struct Entry {
    scope: String,
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    client_id: String,
    principal_type: Option<String>,
    principal_id: Option<String>,
    expires_at: Option<DateTime<Utc>>,
}

struct Inner {
    entry: Entry,
    token_endpoint: Option<String>,
    /// Earlier access and refresh tokens, kept so logs and responses that
    /// still carry one are redacted.
    retired: Vec<Zeroizing<String>>,
    /// Last refresh outcome after the access token expired. Transient
    /// errors stay retryable; only a permanent rejection is recorded.
    refresh_failure: Option<RefreshFailure>,
}

/// Whether a failed Grok refresh is worth retrying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshFailure {
    /// xAI rejected the refresh token (`400`/`401`, `invalid_grant`, …).
    Permanent,
    /// Network, discovery, `5xx`, or `429`. The next request may retry.
    Transient,
}

pub struct GrokSession {
    path: PathBuf,
    exchange: Box<Exchange>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for GrokSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrokSession")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Picks the xAI sign-in from a Grok `auth.json` (a map of scope to
/// credential). Only an OAuth sign-in against `auth.x.ai` with a refresh
/// token qualifies: an API key entry or an enterprise IdP's is not this.
fn pick_entry(store: &Value) -> Result<Entry> {
    let map = store
        .as_object()
        .ok_or_else(|| anyhow!("auth.json is not a JSON object"))?;
    let mut found = None;
    for (scope, value) in map {
        let text = |name: &str| {
            value
                .get(name)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        if text("oidc_issuer")
            .as_deref()
            .map(|s| s.trim_end_matches('/'))
            != Some(XAI_ISSUER)
        {
            continue;
        }
        let (Some(access), Some(refresh), Some(client_id)) =
            (text("key"), text("refresh_token"), text("oidc_client_id"))
        else {
            continue;
        };
        let expires_at = text("expires_at")
            .and_then(|raw| DateTime::parse_from_rfc3339(&raw).ok())
            .map(|at| at.with_timezone(&Utc));
        let entry = Entry {
            scope: scope.clone(),
            access: Zeroizing::new(access),
            refresh: Zeroizing::new(refresh),
            client_id,
            principal_type: text("principal_type"),
            principal_id: text("principal_id"),
            expires_at,
        };
        // Prefer the scope Grok Build itself writes for this issuer.
        let preferred = scope == &format!("{XAI_ISSUER}::{}", entry.client_id);
        if preferred {
            return Ok(entry);
        }
        found.get_or_insert(entry);
    }
    found.ok_or_else(|| {
        anyhow!("no Grok subscription sign-in (auth.x.ai, with a refresh token) in auth.json")
    })
}

impl GrokSession {
    /// The session in `path`, or None when there is no such file.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        Self::load_with(path, Box::new(https_exchange))
    }

    pub fn load_with(path: &Path, exchange: Box<Exchange>) -> Result<Option<Self>> {
        let text = match fs::read_to_string(path) {
            Ok(text) => Zeroizing::new(text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
        };
        warn_if_loose(path);
        let store: Value = serde_json::from_str(&text)
            .map_err(|_| anyhow!("{} is not valid JSON", path.display()))?;
        let entry = pick_entry(&store).with_context(|| path.display().to_string())?;
        Ok(Some(Self {
            path: path.to_path_buf(),
            exchange,
            inner: Mutex::new(Inner {
                entry,
                token_endpoint: None,
                retired: Vec::new(),
                refresh_failure: None,
            }),
        }))
    }

    /// The current access token, refreshed first when it is within five
    /// minutes of its expiry. A failed refresh keeps a token that has not
    /// expired yet.
    pub fn token(&self) -> Result<String> {
        self.token_at(Utc::now())
    }

    fn token_at(&self, now: DateTime<Utc>) -> Result<String> {
        let mut inner = self.inner.lock().expect("grok session");
        let fresh = |entry: &Entry, margin: i64| match entry.expires_at {
            Some(at) => at - ChronoDuration::seconds(margin) > now,
            // Grok Build treats a token without an expiry as good for 30
            // days; the server's 401 is the real check.
            None => true,
        };
        if fresh(&inner.entry, EARLY_REFRESH_SECS) {
            return Ok(inner.entry.access.to_string());
        }
        match self.refresh_locked(&mut inner, now) {
            Ok(()) => {
                inner.refresh_failure = None;
                Ok(inner.entry.access.to_string())
            }
            Err(err) if fresh(&inner.entry, 0) => {
                eprintln!(
                    "{}: the Grok sign-in could not be refreshed yet ({err:#}); using the current token until it expires",
                    exeat_core::NAME
                );
                Ok(inner.entry.access.to_string())
            }
            Err(err) => {
                if inner.refresh_failure.is_none() {
                    inner.refresh_failure = Some(RefreshFailure::Transient);
                }
                Err(err.context(format!(
                    "the Grok sign-in has expired and could not be refreshed. Run `{} login grok --subscription` again",
                    exeat_core::NAME
                )))
            }
        }
    }

    /// The last expired-token refresh failure, if the latest attempt failed.
    pub fn last_refresh_failure(&self) -> Option<RefreshFailure> {
        self.inner.lock().expect("grok session").refresh_failure
    }

    /// Access and refresh material for a health fingerprint. Does not refresh
    /// and is never logged.
    pub fn credential_material(&self) -> Zeroizing<Vec<u8>> {
        let inner = self.inner.lock().expect("grok session");
        let mut out = Vec::with_capacity(inner.entry.access.len() + inner.entry.refresh.len() + 1);
        out.extend_from_slice(inner.entry.access.as_bytes());
        out.push(0);
        out.extend_from_slice(inner.entry.refresh.as_bytes());
        Zeroizing::new(out)
    }

    /// True when `expires_at` is in the past. A token with no expiry is
    /// treated as live: Grok Build does the same, and a 401 is the real check.
    pub fn access_expired(&self) -> bool {
        self.access_expired_at(Utc::now())
    }

    fn access_expired_at(&self, now: DateTime<Utc>) -> bool {
        let inner = self.inner.lock().expect("grok session");
        match inner.entry.expires_at {
            Some(at) => at <= now,
            None => false,
        }
    }

    /// True when a refresh token is stored. Load already requires one; this
    /// is the local check status uses so a refreshable session is not
    /// reported as signed out just because the access token is stale.
    pub fn can_refresh(&self) -> bool {
        let inner = self.inner.lock().expect("grok session");
        !inner.entry.refresh.is_empty()
    }

    /// Every token value this session has held, for redaction.
    pub fn needles(&self) -> Vec<String> {
        let inner = self.inner.lock().expect("grok session");
        let mut out = vec![
            inner.entry.access.to_string(),
            inner.entry.refresh.to_string(),
        ];
        out.extend(inner.retired.iter().map(|value| value.to_string()));
        out
    }

    fn token_endpoint(&self, inner: &mut Inner) -> Result<String> {
        if let Some(endpoint) = &inner.token_endpoint {
            return Ok(endpoint.clone());
        }
        let request = crate::httpx::encode_request(
            "GET",
            DISCOVERY_PATH,
            &[
                ("Host".into(), ISSUER_HOST.into()),
                ("Accept".into(), "application/json".into()),
                ("User-Agent".into(), exeat_core::NAME.into()),
            ],
            b"",
        );
        let raw =
            (self.exchange)(ISSUER_HOST, &request).context("fetch xAI's OpenID configuration")?;
        let (status, body) = split_response(&raw)?;
        if status != 200 {
            return Err(anyhow!("xAI's OpenID configuration returned HTTP {status}"));
        }
        let doc: Value = serde_json::from_slice(&body)
            .map_err(|_| anyhow!("xAI's OpenID configuration is not JSON"))?;
        let endpoint = doc
            .get("token_endpoint")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("xAI's OpenID configuration has no token_endpoint"))?;
        let (host, path) = xai_https_url(endpoint)
            .ok_or_else(|| anyhow!("xAI's token endpoint is not an https URL on x.ai"))?;
        let endpoint = format!("https://{host}{path}");
        inner.token_endpoint = Some(endpoint.clone());
        Ok(endpoint)
    }

    fn refresh_locked(&self, inner: &mut Inner, now: DateTime<Utc>) -> Result<()> {
        let endpoint = self.token_endpoint(inner)?;
        let (host, path) = xai_https_url(&endpoint).expect("checked when discovered");
        let mut form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", inner.entry.refresh.to_string()),
            ("client_id", inner.entry.client_id.clone()),
        ];
        if let Some(value) = &inner.entry.principal_type {
            form.push(("principal_type", value.clone()));
        }
        if let Some(value) = &inner.entry.principal_id {
            form.push(("principal_id", value.clone()));
        }
        let body = Zeroizing::new(form_encode(&form));
        drop(form);
        let request = Zeroizing::new(crate::httpx::encode_request(
            "POST",
            &path,
            &[
                ("Host".into(), host.clone()),
                ("Accept".into(), "application/json".into()),
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
                ("User-Agent".into(), exeat_core::NAME.into()),
            ],
            body.as_bytes(),
        ));
        let raw =
            Zeroizing::new((self.exchange)(&host, &request).context("refresh the Grok sign-in")?);
        let (status, body) = split_response(&raw)?;
        let body = Zeroizing::new(body);
        let reply: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if status != 200 {
            // Only the OAuth error code: the body may echo the request.
            let code = reply
                .get("error")
                .and_then(Value::as_str)
                .filter(|code| code.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or("unknown");
            inner.refresh_failure = Some(classify_refresh_status(status, code));
            return Err(anyhow!("xAI refused the refresh (HTTP {status}, {code})"));
        }
        let access = reply
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty() && !token.contains(char::is_whitespace))
            .ok_or_else(|| anyhow!("xAI's refresh reply has no access_token"))?
            .to_string();
        let rotated = reply
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .map(str::to_string);
        let expires_at = reply
            .get("expires_in")
            .and_then(Value::as_u64)
            .map(|secs| now + ChronoDuration::seconds(secs.min(i64::MAX as u64 / 2) as i64));

        let old_access = std::mem::replace(&mut inner.entry.access, Zeroizing::new(access));
        inner.retired.push(old_access);
        if let Some(rotated) = rotated {
            let old = std::mem::replace(&mut inner.entry.refresh, Zeroizing::new(rotated));
            inner.retired.push(old);
        }
        inner.entry.expires_at = expires_at;
        // Keep the list short; the newest retired values matter most.
        let excess = inner.retired.len().saturating_sub(16);
        inner.retired.drain(..excess);
        if let Err(err) = self.save(&inner.entry) {
            eprintln!(
                "{}: refreshed the Grok sign-in but could not save it to {} ({err:#}). It works until this daemon stops; then run `{} login grok --subscription` again.",
                exeat_core::NAME,
                self.path.display(),
                exeat_core::NAME
            );
        }
        Ok(())
    }

    /// Writes the refreshed entry back, keeping every other field and entry.
    fn save(&self, entry: &Entry) -> Result<()> {
        let text = Zeroizing::new(fs::read_to_string(&self.path)?);
        let mut store: Value = serde_json::from_str(&text)?;
        let slot = store
            .get_mut(&entry.scope)
            .and_then(Value::as_object_mut)
            .ok_or_else(|| anyhow!("the sign-in entry is no longer in auth.json"))?;
        slot.insert("key".into(), Value::String(entry.access.to_string()));
        slot.insert(
            "refresh_token".into(),
            Value::String(entry.refresh.to_string()),
        );
        match entry.expires_at {
            Some(at) => {
                slot.insert(
                    "expires_at".into(),
                    Value::String(at.to_rfc3339_opts(SecondsFormat::Secs, true)),
                );
            }
            None => {
                slot.remove("expires_at");
            }
        }
        let out = Zeroizing::new(serde_json::to_string_pretty(&store)?);
        write_private(&self.path, out.as_bytes())
    }
}

/// Permanent when xAI rejected the grant; otherwise the next request may retry.
pub fn classify_refresh_status(status: u16, code: &str) -> RefreshFailure {
    if status == 400
        || status == 401
        || matches!(
            code,
            "invalid_grant" | "invalid_token" | "unauthorized_client"
        )
    {
        RefreshFailure::Permanent
    } else {
        RefreshFailure::Transient
    }
}

/// `https://<host>.x.ai/<path>` split into host and path, or None.
fn xai_https_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host = authority.to_ascii_lowercase();
    let host_ok = (host == "x.ai" || host.ends_with(".x.ai"))
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    let path_ok = !path.contains(char::is_whitespace) && !path.contains('#');
    (host_ok && path_ok).then(|| (host, path.to_string()))
}

fn form_encode(pairs: &[(&str, String)]) -> String {
    fn enc(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(byte as char)
                }
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
        out
    }
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", enc(key), enc(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Status and body of a raw HTTP/1.1 response, with chunked bodies joined.
fn split_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let (len, status, _, headers) =
        crate::httpx::parse_response_head(raw).ok_or_else(|| anyhow!("bad HTTP response"))?;
    let body = &raw[len..];
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    if !chunked {
        return Ok((status, body.to_vec()));
    }
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("bad chunked body"))?;
        let size_text = std::str::from_utf8(&rest[..line_end])?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| anyhow!("bad chunk size"))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size {
            return Err(anyhow!("truncated chunked body"));
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or(&[]);
    }
    Ok((status, out))
}

fn https_exchange(host: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let raw = crate::proxy::exchange_tls(host, 443, payload)?;
    if raw.len() > MAX_RESPONSE {
        return Err(anyhow!("response from {host} is too large"));
    }
    Ok(raw)
}

/// Replace `path` with `bytes`, mode 0600 from the first byte.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", path.display()))?;
    let temp = dir.join(format!(
        ".auth.json.{}.{}",
        std::process::id(),
        exeat_core::policy::random_token(4).unwrap_or_else(|_| "tmp".into())
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let written = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&temp);
        return Err(err.into());
    }
    fs::rename(&temp, path)?;
    Ok(())
}

fn warn_if_loose(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "{}: {} is readable by group or other (mode {:o}). Run chmod 600 on it.",
                exeat_core::NAME,
                path.display(),
                meta.permissions().mode() & 0o777
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex as StdMutex};

    const CLIENT: &str = "b1a00492-073a-47ea-816f-4c329264a828-test";

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-grok-session-{tag}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn auth_json(expires_at: &str) -> String {
        format!(
            r#"{{
  "xai::api_key": {{"key": "xai-not-this-one", "auth_mode": "api_key"}},
  "https://auth.x.ai::{CLIENT}": {{
    "key": "access-old",
    "auth_mode": "oidc",
    "create_time": "2026-12-01T00:00:00Z",
    "user_id": "u1",
    "email": "someone@example.com",
    "refresh_token": "refresh-old",
    "expires_at": "{expires_at}",
    "oidc_issuer": "https://auth.x.ai",
    "oidc_client_id": "{CLIENT}"
  }}
}}"#
        )
    }

    fn http(status: u16, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    type Seen = Arc<StdMutex<Vec<(String, String)>>>;

    /// An xAI stand-in: discovery, then the token endpoint.
    fn fake_xai(token_reply: (u16, String)) -> (Box<Exchange>, Seen) {
        let seen: Seen = Arc::new(StdMutex::new(Vec::new()));
        let log = seen.clone();
        let exchange = move |host: &str, payload: &[u8]| -> Result<Vec<u8>> {
            let text = String::from_utf8_lossy(payload).to_string();
            log.lock().unwrap().push((host.to_string(), text.clone()));
            if text.starts_with("GET /.well-known/openid-configuration ") {
                assert_eq!(host, "auth.x.ai");
                return Ok(http(
                    200,
                    r#"{"issuer":"https://auth.x.ai","token_endpoint":"https://auth.x.ai/oauth2/token"}"#,
                ));
            }
            assert!(text.starts_with("POST /oauth2/token HTTP/1.1"), "{text}");
            Ok(http(token_reply.0, &token_reply.1))
        };
        (Box::new(exchange), seen)
    }

    #[test]
    fn a_fresh_token_is_used_without_a_refresh() {
        let dir = temp_dir("fresh");
        let path = dir.join("auth.json");
        fs::write(&path, auth_json("2030-01-01T00:00:00Z")).unwrap();
        let (exchange, seen) = fake_xai((500, "{}".into()));
        let session = GrokSession::load_with(&path, exchange).unwrap().unwrap();
        assert_eq!(session.token().unwrap(), "access-old");
        assert!(seen.lock().unwrap().is_empty());
        assert!(format!("{session:?}").find("access-old").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_file_is_no_session_and_an_api_key_file_is_an_error() {
        let dir = temp_dir("missing");
        assert!(GrokSession::load(&dir.join("auth.json")).unwrap().is_none());
        let path = dir.join("auth.json");
        fs::write(
            &path,
            r#"{"xai::api_key":{"key":"xai-1","auth_mode":"api_key"}}"#,
        )
        .unwrap();
        let err = GrokSession::load(&path).unwrap_err();
        assert!(format!("{err:#}").contains("no Grok subscription sign-in"));
        assert!(!format!("{err:#}").contains("xai-1"));
        fs::write(&path, "not json xai-1").unwrap();
        let err = GrokSession::load(&path).unwrap_err();
        assert!(!format!("{err:#}").contains("xai-1"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_expiring_token_is_refreshed_and_the_rotation_is_saved() {
        let dir = temp_dir("refresh");
        let path = dir.join("auth.json");
        fs::write(&path, auth_json("2026-12-17T12:02:00Z")).unwrap();
        let (exchange, seen) = fake_xai((
            200,
            r#"{"access_token":"access-new","refresh_token":"refresh-new","expires_in":3600,"token_type":"Bearer"}"#.into(),
        ));
        let session = GrokSession::load_with(&path, exchange).unwrap().unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-17T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(session.token_at(now).unwrap(), "access-new");

        let calls = seen.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        let (host, post) = &calls[1];
        assert_eq!(host, "auth.x.ai");
        assert!(post.contains("Host: auth.x.ai\r\n"));
        assert!(post.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert!(post.ends_with(&format!(
            "grant_type=refresh_token&refresh_token=refresh-old&client_id={CLIENT}"
        )));

        // The rotated pair is on disk, everything else is kept, mode 0600.
        let saved: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let entry = &saved[format!("https://auth.x.ai::{CLIENT}")];
        assert_eq!(entry["key"], "access-new");
        assert_eq!(entry["refresh_token"], "refresh-new");
        assert_eq!(entry["expires_at"], "2026-12-17T13:00:00Z");
        assert_eq!(entry["email"], "someone@example.com");
        assert_eq!(saved["xai::api_key"]["key"], "xai-not-this-one");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no temp files left");

        // Still fresh: no second refresh. Old values stay redacted.
        assert_eq!(session.token_at(now).unwrap(), "access-new");
        assert_eq!(seen.lock().unwrap().len(), 2);
        let needles = session.needles();
        for value in ["access-new", "refresh-new", "access-old", "refresh-old"] {
            assert!(needles.iter().any(|n| n == value), "{value}");
        }

        // A daemon that starts later picks up the rotated sign-in.
        let (exchange, _) = fake_xai((500, "{}".into()));
        let reloaded = GrokSession::load_with(&path, exchange).unwrap().unwrap();
        assert_eq!(reloaded.token_at(now).unwrap(), "access-new");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refused_refresh_keeps_a_live_token_and_fails_an_expired_one() {
        let dir = temp_dir("refused");
        let path = dir.join("auth.json");
        fs::write(&path, auth_json("2026-12-17T12:02:00Z")).unwrap();
        let (exchange, _) = fake_xai((
            400,
            r#"{"error":"invalid_grant","error_description":"refresh-old is spent"}"#.into(),
        ));
        let session = GrokSession::load_with(&path, exchange).unwrap().unwrap();
        let before = DateTime::parse_from_rfc3339("2026-12-17T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(session.token_at(before).unwrap(), "access-old");
        let after = before + ChronoDuration::minutes(10);
        let err = format!("{:#}", session.token_at(after).unwrap_err());
        assert!(err.contains("invalid_grant"), "{err}");
        assert!(err.contains("login grok --subscription"), "{err}");
        assert!(!err.contains("refresh-old"), "{err}");
        assert_eq!(
            session.last_refresh_failure(),
            Some(RefreshFailure::Permanent)
        );
        // Nothing was rewritten.
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            auth_json("2026-12-17T12:02:00Z")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_token_endpoint_must_be_https_on_x_ai() {
        assert_eq!(
            xai_https_url("https://auth.x.ai/oauth2/token"),
            Some(("auth.x.ai".into(), "/oauth2/token".into()))
        );
        for bad in [
            "http://auth.x.ai/oauth2/token",
            "https://auth.x.ai.evil.example/token",
            "https://evilx.ai/token",
            "https://auth.x.ai:8443/token",
            "https://user@auth.x.ai/token",
            "https://auth.x.ai/to ken",
        ] {
            assert_eq!(xai_https_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_transient_refresh_error_is_not_a_permanent_rejection() {
        assert_eq!(
            classify_refresh_status(500, "unknown"),
            RefreshFailure::Transient
        );
        assert_eq!(
            classify_refresh_status(429, "unknown"),
            RefreshFailure::Transient
        );
        assert_eq!(
            classify_refresh_status(400, "invalid_grant"),
            RefreshFailure::Permanent
        );
        assert_eq!(
            classify_refresh_status(401, "invalid_token"),
            RefreshFailure::Permanent
        );
        let dir = temp_dir("transient");
        let path = dir.join("auth.json");
        fs::write(&path, auth_json("2020-01-01T00:00:00Z")).unwrap();
        let (exchange, _) = fake_xai((503, r#"{"error":"unavailable"}"#.into()));
        let session = GrokSession::load_with(&path, exchange).unwrap().unwrap();
        assert!(session.token().is_err());
        assert_eq!(
            session.last_refresh_failure(),
            Some(RefreshFailure::Transient)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_expired_access_token_with_a_refresh_token_is_still_refreshable() {
        let dir = temp_dir("expiry");
        let path = dir.join("auth.json");
        fs::write(&path, auth_json("2020-01-01T00:00:00Z")).unwrap();
        let (exchange, seen) = fake_xai((500, "{}".into()));
        let session = GrokSession::load_with(&path, exchange).unwrap().unwrap();
        assert!(session.access_expired());
        assert!(session.can_refresh());
        assert!(seen.lock().unwrap().is_empty(), "status must not refresh");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_replies_and_form_encoding() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n3;x=1\r\n12}\r\n0\r\n\r\n";
        let (status, body) = split_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{\"a\":12}");
        assert_eq!(
            form_encode(&[("refresh_token", "a+b/c=d e".into())]),
            "refresh_token=a%2Bb%2Fc%3Dd%20e"
        );
    }
}
