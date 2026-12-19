//! Whether a stored credential is still usable.
//!
//! A key or sign-in on disk is not the same as one the upstream API still
//! accepts. The proxy and frontier egress watch responses for a credential
//! they injected: HTTP 401 marks it rejected, and a later 2xx clears that.
//! Grok's host-side refresh records a failure when the access token is
//! already expired. Status reads (`/v1/setup`, `/v1/addons`,
//! `/v1/sign-in/{agent}`) only look at this record and at local expiry
//! metadata; they never call the upstream API.
//!
//! The file under the state directory holds secret ids, a short reason,
//! and a timestamp. It never holds a key, token, or hash of one.

use crate::state::Shared;
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

/// File name under the state directory.
pub const FILE_NAME: &str = "credential-health.json";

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
    /// Source-file mtime when this was recorded, seconds since the epoch.
    /// A newer file means the person saved a credential again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mtime: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FileBody {
    #[serde(default)]
    credentials: BTreeMap<String, Record>,
}

/// In-memory view of [`FILE_NAME`], shared by status reads and the proxy.
pub struct CredentialHealth {
    path: PathBuf,
    state_dir: PathBuf,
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
            state_dir: state_dir.to_path_buf(),
            inner: Mutex::new(credentials),
        }
    }

    /// The stored record for `id`, if the credential is still marked bad
    /// and the source file has not been rewritten since.
    pub fn record(&self, id: &str) -> Option<Record> {
        self.drop_if_source_replaced(id);
        self.inner
            .lock()
            .expect("credential health")
            .get(id)
            .cloned()
    }

    /// True when `id` is stored and not known to be expired or rejected.
    pub fn is_marked(&self, id: &str) -> bool {
        self.record(id).is_some()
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
            let _ = save(&self.path, &inner);
        }
    }

    /// Forget every mark. Used when the secrets file is rewritten as a whole.
    pub fn clear_all(&self) {
        let mut inner = self.inner.lock().expect("credential health");
        if inner.is_empty() {
            return;
        }
        inner.clear();
        let _ = save(&self.path, &inner);
    }

    fn mark(&self, ctx: &Shared, id: &str, cause: Cause, reason: String) {
        let record = Record {
            cause,
            reason,
            at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            source_mtime: source_mtime(ctx, id),
        };
        let mut inner = self.inner.lock().expect("credential health");
        inner.insert(id.to_string(), record);
        let _ = save(&self.path, &inner);
    }

    fn drop_if_source_replaced(&self, id: &str) {
        let recorded = {
            let inner = self.inner.lock().expect("credential health");
            inner.get(id).and_then(|record| record.source_mtime)
        };
        let Some(recorded) = recorded else {
            return;
        };
        let Some(current) = source_mtime_for_state(&self.state_dir, id) else {
            return;
        };
        if current > recorded {
            self.clear(id);
        }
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

/// The host has `id` and it is not known to be expired or rejected.
pub fn usable(ctx: &Shared, id: &str) -> bool {
    if !ctx.secrets.has(id) {
        ctx.creds.clear(id);
        return false;
    }
    if grok_locally_expired(ctx, id) {
        if ctx.creds.record(id).is_none() {
            ctx.creds.mark_local_expiry(ctx, id);
        }
        return false;
    }
    if let Some(record) = ctx.creds.record(id) {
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
        .record(id)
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

fn grok_locally_expired(ctx: &Shared, id: &str) -> bool {
    let Some(secret) = ctx.policy.secret(id) else {
        return false;
    };
    if secret.credential_kind() != "grok-subscription" {
        return false;
    }
    match crate::grok_session::GrokSession::load(&crate::grok_session::auth_path(&ctx.state_dir)) {
        Ok(Some(session)) => session.access_expired() && !session.can_refresh(),
        _ => false,
    }
}

fn grok_access_live(ctx: &Shared, id: &str) -> bool {
    let Some(secret) = ctx.policy.secret(id) else {
        return false;
    };
    if secret.credential_kind() != "grok-subscription" {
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
        Some("claude-subscription") => "The Claude subscription token".into(),
        Some("grok-subscription") => "The Grok subscription sign-in".into(),
        Some("codex-access-token") => "The Codex access token".into(),
        Some(_) => match ctx.policy.secret(id) {
            Some(secret) => format!("The {} credential", secret.env),
            None => "The saved credential".into(),
        },
        None => "The saved credential".into(),
    }
}

fn source_mtime(ctx: &Shared, id: &str) -> Option<u64> {
    source_mtime_for_state(&ctx.state_dir, id).or_else(|| {
        ctx.policy.secret(id).and_then(|secret| {
            if secret.credential_kind() == "grok-subscription" {
                mtime_secs(&crate::grok_session::auth_path(&ctx.state_dir))
            } else {
                ctx.secrets
                    .file_for_saving()
                    .as_deref()
                    .and_then(mtime_secs)
            }
        })
    })
}

fn source_mtime_for_state(state_dir: &Path, id: &str) -> Option<u64> {
    if id.contains("grok") {
        if let Some(mtime) = mtime_secs(&crate::grok_session::auth_path(state_dir)) {
            return Some(mtime);
        }
    }
    mtime_secs(&state_dir.join("secrets.env"))
}

fn mtime_secs(path: &Path) -> Option<u64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

fn save(path: &Path, credentials: &BTreeMap<String, Record>) -> std::io::Result<()> {
    let body = serde_json::to_vec_pretty(&FileBody {
        credentials: credentials.clone(),
    })
    .unwrap_or_else(|_| b"{\"credentials\":{}}".to_vec());
    let tmp = path.with_extension("json.tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&body)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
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

    const POLICY: &str = "version: 1\ndefault: deny\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [api.anthropic.com]\n    optional: true\n  - id: grok-subscription\n    kind: grok-subscription\n    env: EXEAT_GROK_SESSION\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [cli-chat-proxy.grok.com]\n    optional: true\n";

    fn ctx_with_key(tag: &str, key: &str) -> (std::sync::Arc<Shared>, PathBuf) {
        let dir = temp_dir(tag);
        fs::write(
            dir.join("secrets.env"),
            format!("ANTHROPIC_API_KEY={key}\n"),
        )
        .unwrap();
        let policy = exeat_core::load_policy_str(POLICY).unwrap();
        let secrets = crate::secrets::SecretStore::load_with_state(
            &policy,
            Some(&dir.join("secrets.env")),
            Some(&dir),
        )
        .unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        (ctx, dir)
    }

    #[test]
    fn a_401_marks_the_credential_and_a_200_clears_it() {
        let key = "sk-ant-api03-health-test-secret";
        let (ctx, dir) = ctx_with_key("observe", key);
        assert!(usable(&ctx, "anthropic"));
        observe_status(&ctx, "anthropic", 401);
        assert!(!usable(&ctx, "anthropic"));
        let reason = unusable_reason(&ctx, "anthropic").unwrap();
        assert!(reason.contains("rejected"), "{reason}");
        assert!(!reason.contains(key), "{reason}");
        let saved = fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert!(!saved.contains(key), "{saved}");
        assert!(saved.contains("anthropic"), "{saved}");
        observe_status(&ctx, "anthropic", 500);
        assert!(!usable(&ctx, "anthropic"), "a 500 does not clear a 401");
        observe_status(&ctx, "anthropic", 200);
        assert!(usable(&ctx, "anthropic"));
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
        assert!(ctx.creds.record("github").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
