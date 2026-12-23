//! Whether a stored credential is still usable.
//!
//! A key or sign-in on disk is not the same as one the upstream API still
//! accepts. The proxy and frontier egress watch responses for a credential
//! they injected: HTTP 401 marks it rejected, and a later 2xx clears that.
//! Grok's host-side refresh records a failure only when xAI permanently
//! rejects the refresh. Status reads (`/v1/setup`, `/v1/addons`,
//! `/v1/sign-in/{agent}`) only look at this record and at local expiry
//! metadata; they never call the upstream API.
//!
//! Marks are tied to a keyed fingerprint of the current credential, not to
//! a secrets-file mtime. Replacing one key leaves every other mark in
//! place. The health file never holds a raw secret, a token prefix, or an
//! unsalted hash.

use crate::state::Shared;
use chrono::{SecondsFormat, Utc};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// File name under the state directory.
pub const FILE_NAME: &str = "credential-health.json";
/// HMAC key for credential fingerprints. Mode 0600.
pub const KEY_FILE_NAME: &str = "credential-health.key";

/// Why a stored credential is not treated as signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// The upstream API returned 401 for a request that carried it.
    Rejected,
    /// An OAuth refresh failed after the access token had expired.
    RefreshFailed,
    /// Local expiry metadata says it is done, and nothing can renew it.
    LocalExpiry,
}

/// One credential known to be unusable. No secret value is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub cause: Cause,
    /// Plain-language sentence for Kip and the Mac app.
    pub reason: String,
    /// RFC3339 time this was recorded.
    pub at: String,
    /// HMAC-SHA256 of the credential that was marked, hex encoded.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FileBody {
    #[serde(default)]
    credentials: BTreeMap<String, Record>,
}

/// In-memory view of [`FILE_NAME`], shared by status reads and the proxy.
pub struct CredentialHealth {
    path: PathBuf,
    key_path: PathBuf,
    key: Mutex<Option<Vec<u8>>>,
    inner: Mutex<BTreeMap<String, Record>>,
}

impl CredentialHealth {
    /// Reads `credential-health.json` when it exists. A missing or
    /// unreadable file is an empty record: status then falls back to
    /// whether a credential is stored.
    pub fn load(state_dir: &Path) -> Self {
        let path = state_dir.join(FILE_NAME);
        let credentials = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<FileBody>(&bytes).ok())
            .map(|file| file.credentials)
            .unwrap_or_default();
        Self {
            path,
            key_path: state_dir.join(KEY_FILE_NAME),
            key: Mutex::new(None),
            inner: Mutex::new(credentials),
        }
    }

    /// The stored record for `id`, if the credential is still marked bad
    /// and the current credential still matches the fingerprint.
    pub fn record(&self, ctx: &Shared, id: &str) -> Option<Record> {
        self.drop_if_credential_replaced(ctx, id);
        self.inner
            .lock()
            .expect("credential health")
            .get(id)
            .cloned()
    }

    /// True when `id` is stored and not known to be expired or rejected.
    pub fn is_marked(&self, ctx: &Shared, id: &str) -> bool {
        self.record(ctx, id).is_some()
    }

    /// Record that the upstream API rejected this credential.
    pub fn mark_rejected(&self, ctx: &Shared, id: &str) {
        if !tracked(ctx, id) {
            return;
        }
        let reason = rejected_reason(ctx, id);
        self.mark(ctx, id, Cause::Rejected, reason);
    }

    /// Record that a refresh failed and the access token is expired.
    pub fn mark_refresh_failed(&self, ctx: &Shared, id: &str) {
        if !tracked(ctx, id) {
            return;
        }
        let reason = refresh_reason(ctx, id);
        self.mark(ctx, id, Cause::RefreshFailed, reason);
    }

    /// Record that local metadata says the credential is expired.
    pub fn mark_local_expiry(&self, ctx: &Shared, id: &str) {
        if !tracked(ctx, id) {
            return;
        }
        let reason = local_reason(ctx, id);
        self.mark(ctx, id, Cause::LocalExpiry, reason);
    }

    /// Forget a bad mark: a later 2xx, a new sign-in, or a removed secret.
    pub fn clear(&self, id: &str) {
        let mut inner = self.inner.lock().expect("credential health");
        if inner.remove(id).is_some() {
            let _ = save_json(&self.path, &inner);
        }
    }

    /// Forget every mark. Used when the secrets file is rewritten as a whole.
    pub fn clear_all(&self) {
        let mut inner = self.inner.lock().expect("credential health");
        if inner.is_empty() {
            return;
        }
        inner.clear();
        let _ = save_json(&self.path, &inner);
    }

    fn mark(&self, ctx: &Shared, id: &str, cause: Cause, reason: String) {
        let Some(fingerprint) = self.fingerprint(ctx, id) else {
            return;
        };
        let record = Record {
            cause,
            reason,
            at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            fingerprint,
        };
        let mut inner = self.inner.lock().expect("credential health");
        inner.insert(id.to_string(), record);
        let _ = save_json(&self.path, &inner);
    }

    fn drop_if_credential_replaced(&self, ctx: &Shared, id: &str) {
        let recorded = {
            let inner = self.inner.lock().expect("credential health");
            inner.get(id).map(|record| record.fingerprint.clone())
        };
        let Some(recorded) = recorded else {
            return;
        };
        if recorded.is_empty() {
            self.clear(id);
            return;
        }
        match self.fingerprint(ctx, id) {
            Some(current) if current == recorded => {}
            _ => self.clear(id),
        }
    }

    fn fingerprint(&self, ctx: &Shared, id: &str) -> Option<String> {
        let material = ctx.secrets.credential_material(id)?;
        let key = self.hmac_key().ok()?;
        Some(hmac_hex(&key, id, &material))
    }

    fn hmac_key(&self) -> std::io::Result<Vec<u8>> {
        let mut slot = self.key.lock().expect("credential health key");
        if let Some(key) = slot.as_ref() {
            return Ok(key.clone());
        }
        let key = load_or_create_key(&self.key_path)?;
        *slot = Some(key.clone());
        Ok(key)
    }
}

/// Watch an upstream status for a credential the daemon injected.
/// 401 marks it rejected; 2xx clears a previous mark. Other statuses
/// leave the record alone: a 403 can be a permission error on a live key.
pub fn observe_status(ctx: &Shared, secret_id: &str, status: u16) {
    if !tracked(ctx, secret_id) {
        return;
    }
    if status == 401 {
        ctx.creds.mark_rejected(ctx, secret_id);
    } else if (200..300).contains(&status) {
        ctx.creds.clear(secret_id);
    }
}

/// [`observe_status`] with the reply's body too. Some services answer a bad
/// key with 400, not 401: xAI says "Incorrect API key provided", Gemini
/// "API key not valid". Such a 400 marks the key rejected; any other 400,
/// such as a malformed request, leaves the record alone.
pub fn observe_reply(ctx: &Shared, secret_id: &str, status: u16, body: &[u8]) {
    if status == 400 && says_key_refused(body) {
        if tracked(ctx, secret_id) {
            ctx.creds.mark_rejected(ctx, secret_id);
        }
        return;
    }
    observe_status(ctx, secret_id, status);
}

/// Whether an error body says the key itself was refused. Only the first
/// few KiB are read; the phrases are the services' own.
pub(crate) fn says_key_refused(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&body[..body.len().min(8 * 1024)]).to_ascii_lowercase();
    [
        "incorrect api key",
        "invalid api key",
        "invalid_api_key",
        "invalid x-api-key",
        "api key not valid",
        "api_key_invalid",
    ]
    .iter()
    .any(|phrase| text.contains(phrase))
}

/// The host has `id` and it is not known to be expired or rejected.
pub fn usable(ctx: &Shared, id: &str) -> bool {
    if !ctx.secrets.has(id) {
        ctx.creds.clear(id);
        return false;
    }
    if grok_locally_expired(ctx, id) {
        if ctx.creds.record(ctx, id).is_none() {
            ctx.creds.mark_local_expiry(ctx, id);
        }
        return false;
    }
    if let Some(record) = ctx.creds.record(ctx, id) {
        // A Grok refresh that later succeeded writes a live access token.
        // A 401 mark stays until a 2xx or a new sign-in: the token can
        // still be unexpired and yet rejected.
        if record.cause == Cause::RefreshFailed && grok_access_live(ctx, id) {
            ctx.creds.clear(id);
            return true;
        }
        return false;
    }
    true
}

/// [`usable`] for a secrets-file variable, when the loaded policy has a
/// matching secret. A name the policy does not inject is usable when saved.
pub fn env_usable(ctx: &Shared, env: &str) -> bool {
    let ids: Vec<&str> = ctx
        .policy
        .secrets
        .iter()
        .filter(|secret| secret.env == env || secret.also_env.iter().any(|name| name == env))
        .map(|secret| secret.id.as_str())
        .collect();
    if ids.is_empty() {
        return crate::signin::env_saved(ctx, env);
    }
    ids.iter()
        .any(|id| crate::signin::env_saved(ctx, env) && usable(ctx, id))
}

/// Plain-language reason `id` is not usable, if it is stored but bad.
pub fn unusable_reason(ctx: &Shared, id: &str) -> Option<String> {
    if !ctx.secrets.has(id) {
        return None;
    }
    if usable(ctx, id) {
        return None;
    }
    ctx.creds
        .record(ctx, id)
        .map(|record| record.reason)
        .or_else(|| grok_locally_expired(ctx, id).then(|| local_reason(ctx, id)))
}

/// Forget marks for credentials that were just saved or removed.
pub fn clear_env(ctx: &Shared, env: &str) {
    for secret in &ctx.policy.secrets {
        if secret.env == env || secret.also_env.iter().any(|name| name == env) {
            ctx.creds.clear(&secret.id);
        }
    }
}

/// HTTP status of a proxy reply, including a streamed loopback head.
pub(crate) fn reply_status(reply: &crate::proxy::Reply) -> Option<u16> {
    let head = match reply {
        crate::proxy::Reply::Bytes(bytes) => bytes.as_slice(),
        crate::proxy::Reply::Stream(streaming) => streaming.head.as_slice(),
    };
    crate::httpx::parse_response_head(head).map(|(_, status, _, _)| status)
}

fn tracked(ctx: &Shared, id: &str) -> bool {
    ctx.policy
        .secret(id)
        .is_some_and(|secret| secret.kind != "github-app")
}

fn is_grok_oauth(ctx: &Shared, id: &str) -> bool {
    ctx.policy
        .secret(id)
        .is_some_and(|secret| secret.credential_kind() == "grok-subscription")
}

fn grok_locally_expired(ctx: &Shared, id: &str) -> bool {
    if !is_grok_oauth(ctx, id) {
        return false;
    }
    match crate::grok_session::GrokSession::load(&crate::grok_session::auth_path(&ctx.state_dir)) {
        Ok(Some(session)) => session.access_expired() && !session.can_refresh(),
        _ => false,
    }
}

fn grok_access_live(ctx: &Shared, id: &str) -> bool {
    if !is_grok_oauth(ctx, id) {
        return false;
    }
    match crate::grok_session::GrokSession::load(&crate::grok_session::auth_path(&ctx.state_dir)) {
        Ok(Some(session)) => !session.access_expired(),
        _ => false,
    }
}

fn rejected_reason(ctx: &Shared, id: &str) -> String {
    format!("{} was rejected by the API. Sign in again.", label(ctx, id))
}

fn refresh_reason(ctx: &Shared, id: &str) -> String {
    format!(
        "{} expired and could not be refreshed. Sign in again.",
        label(ctx, id)
    )
}

fn local_reason(ctx: &Shared, id: &str) -> String {
    format!("{} has expired. Sign in again.", label(ctx, id))
}

fn label(ctx: &Shared, id: &str) -> String {
    match ctx.policy.secret(id).map(|secret| secret.credential_kind()) {
        Some("grok-subscription") => "The Grok subscription sign-in".into(),
        Some("codex-access-token") => "The Codex access token".into(),
        Some(_) => match ctx.policy.secret(id) {
            Some(secret) => format!("The {} credential", secret.env),
            None => "The saved credential".into(),
        },
        None => "The saved credential".into(),
    }
}

fn hmac_hex(key: &[u8], secret_id: &str, material: &[u8]) -> String {
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut message = Vec::with_capacity(secret_id.len() + 1 + material.len());
    message.extend_from_slice(secret_id.as_bytes());
    message.push(0);
    message.extend_from_slice(material);
    let tag = hmac::sign(&hmac_key, &message);
    hex(tag.as_ref())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn load_or_create_key(path: &Path) -> std::io::Result<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) if bytes.len() == 32 => Ok(bytes),
        Ok(_) | Err(_) => {
            let mut key = vec![0u8; 32];
            SystemRandom::new()
                .fill(&mut key)
                .map_err(|_| std::io::Error::other("generate credential-health key"))?;
            write_private(path, &key)?;
            Ok(key)
        }
    }
}

fn save_json(path: &Path, credentials: &BTreeMap<String, Record>) -> std::io::Result<()> {
    let mut body = serde_json::to_vec_pretty(&FileBody {
        credentials: credentials.clone(),
    })
    .unwrap_or_else(|_| b"{\"credentials\":{}}".to_vec());
    body.push(b'\n');
    write_private(path, &body)
}

/// Replace `path` with `bytes`, mode 0600 from the first byte.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("credential health path has no parent"))?;
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!(
        ".credential-health.{}.{}",
        std::process::id(),
        exeat_core::policy::random_token(4).unwrap_or_else(|_| "tmp".into())
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let written = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    fs::rename(&temp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-credhealth-{tag}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const POLICY: &str = "version: 1\ndefault: deny\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [api.anthropic.com]\n    optional: true\n  - id: openai\n    env: OPENAI_API_KEY\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.openai.com]\n    optional: true\n  - id: my_grok_custom_key\n    env: MY_GROK_CUSTOM_KEY\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.x.ai]\n    optional: true\n  - id: grok-subscription\n    kind: grok-subscription\n    env: EXEAT_GROK_SESSION\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [cli-chat-proxy.grok.com]\n    optional: true\n";

    fn ctx_with_secrets(tag: &str, secrets_text: &str) -> (std::sync::Arc<Shared>, PathBuf) {
        let dir = temp_dir(tag);
        let file = dir.join("secrets.env");
        fs::write(&file, secrets_text).unwrap();
        let policy = exeat_core::load_policy_str(POLICY).unwrap();
        let secrets =
            crate::secrets::SecretStore::load_with_state(&policy, Some(&file), Some(&dir)).unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        (ctx, dir)
    }

    #[test]
    fn a_401_marks_the_credential_and_a_200_clears_it() {
        let key = "sk-ant-api03-health-test-secret";
        let (ctx, dir) = ctx_with_secrets("observe", &format!("ANTHROPIC_API_KEY={key}\n"));
        assert!(usable(&ctx, "anthropic"));
        observe_status(&ctx, "anthropic", 401);
        assert!(!usable(&ctx, "anthropic"));
        let reason = unusable_reason(&ctx, "anthropic").unwrap();
        assert!(reason.contains("rejected"), "{reason}");
        assert!(!reason.contains(key), "{reason}");
        let saved = fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert!(!saved.contains(key), "{saved}");
        assert!(saved.contains("anthropic"), "{saved}");
        assert!(saved.contains("fingerprint"), "{saved}");
        let key_bytes = fs::read(dir.join(KEY_FILE_NAME)).unwrap();
        assert_eq!(key_bytes.len(), 32);
        observe_status(&ctx, "anthropic", 500);
        assert!(!usable(&ctx, "anthropic"), "a 500 does not clear a 401");
        observe_status(&ctx, "anthropic", 200);
        assert!(usable(&ctx, "anthropic"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_400_that_says_the_key_is_wrong_marks_it_and_another_400_does_not() {
        let (ctx, dir) = ctx_with_secrets("xai400", "MY_GROK_CUSTOM_KEY=xai-health-test-secret\n");
        assert!(usable(&ctx, "my_grok_custom_key"));
        observe_reply(
            &ctx,
            "my_grok_custom_key",
            400,
            br#"{"code":"invalid-argument","error":"Model not found: grok-9"}"#,
        );
        assert!(
            usable(&ctx, "my_grok_custom_key"),
            "a malformed request is no bad key"
        );
        observe_reply(
            &ctx,
            "my_grok_custom_key",
            400,
            br#"{"code":"invalid-argument","error":"Incorrect API key provided: xa***. You can obtain an API key from https://console.x.ai."}"#,
        );
        assert!(!usable(&ctx, "my_grok_custom_key"));
        assert!(unusable_reason(&ctx, "my_grok_custom_key")
            .unwrap()
            .contains("rejected"));
        observe_reply(&ctx, "my_grok_custom_key", 500, b"");
        assert!(!usable(&ctx, "my_grok_custom_key"));
        observe_reply(&ctx, "my_grok_custom_key", 200, b"{}");
        assert!(
            usable(&ctx, "my_grok_custom_key"),
            "a later success clears it"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_services_own_words_for_a_refused_key_are_known() {
        for body in [
            r#"{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT","details":[{"reason":"API_KEY_INVALID"}]}}"#,
            r#"{"error":{"message":"Incorrect API key provided: sk-...","code":"invalid_api_key"}}"#,
            r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#,
        ] {
            assert!(says_key_refused(body.as_bytes()), "{body}");
        }
        for body in [
            r#"{"error":{"message":"max_tokens is too large"}}"#,
            r#"{"error":"Bad request: messages must not be empty"}"#,
            "",
        ] {
            assert!(!says_key_refused(body.as_bytes()), "{body}");
        }
    }

    #[test]
    fn replacing_an_env_inherited_key_clears_the_mark_across_reload() {
        let old = "sk-openai-old-env-secret";
        let new = "sk-openai-new-env-secret";
        let (ctx, dir) = ctx_with_secrets("env", &format!("OPENAI_API_KEY={old}\n"));
        observe_status(&ctx, "openai", 401);
        assert!(!usable(&ctx, "openai"));
        // The key lived outside secrets.env, as an inherited environment
        // value would: replacing it and reloading the store is enough.
        let _ = fs::remove_file(dir.join("secrets.env"));
        ctx.secrets.set_value_for_tests("openai", new);
        assert!(usable(&ctx, "openai"));
        let saved = fs::read_to_string(dir.join(FILE_NAME)).unwrap_or_default();
        assert!(!saved.contains(old), "{saved}");
        assert!(!saved.contains(new), "{saved}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saving_an_unrelated_key_keeps_another_keys_401_mark() {
        let anthropic = "sk-ant-api03-keep-mark";
        let openai = "sk-openai-unrelated";
        let (ctx, dir) = ctx_with_secrets(
            "unrelated",
            &format!("ANTHROPIC_API_KEY={anthropic}\nOPENAI_API_KEY={openai}\n"),
        );
        observe_status(&ctx, "anthropic", 401);
        assert!(!usable(&ctx, "anthropic"));
        crate::signin::save_secret(
            &dir.join("secrets.env"),
            "OPENAI_API_KEY",
            "sk-openai-replaced",
        )
        .unwrap();
        ctx.secrets.reload(&ctx.policy, &ctx.session).unwrap();
        assert!(
            !usable(&ctx, "anthropic"),
            "an unrelated save must not clear the mark"
        );
        crate::signin::save_secret(
            &dir.join("secrets.env"),
            "ANTHROPIC_API_KEY",
            "sk-ant-api03-new-mark",
        )
        .unwrap();
        ctx.secrets.reload(&ctx.policy, &ctx.session).unwrap();
        assert!(usable(&ctx, "anthropic"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_custom_secret_id_containing_grok_is_not_grok_oauth() {
        let key = "xai-custom-not-oauth";
        let (ctx, dir) = ctx_with_secrets("custom-grok", &format!("MY_GROK_CUSTOM_KEY={key}\n"));
        assert!(usable(&ctx, "my_grok_custom_key"));
        observe_status(&ctx, "my_grok_custom_key", 401);
        assert!(!usable(&ctx, "my_grok_custom_key"));
        assert!(!is_grok_oauth(&ctx, "my_grok_custom_key"));
        crate::signin::save_secret(
            &dir.join("secrets.env"),
            "MY_GROK_CUSTOM_KEY",
            "xai-custom-new",
        )
        .unwrap();
        ctx.secrets.reload(&ctx.policy, &ctx.session).unwrap();
        assert!(usable(&ctx, "my_grok_custom_key"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn github_app_credentials_are_not_tracked_here() {
        let dir = temp_dir("github");
        let policy = exeat_core::load_policy_str(
            "version: 1\ndefault: deny\nsecrets:\n  - id: github\n    kind: github-app\n    env: GH_TOKEN\n    header: authorization\n    prefix: \"token \"\n    hosts: [api.github.com]\n    optional: true\n",
        )
        .unwrap();
        let secrets =
            crate::secrets::SecretStore::load_with_state(&policy, None, Some(&dir)).unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        observe_status(&ctx, "github", 401);
        assert!(ctx.creds.record(&ctx, "github").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
