use anyhow::{anyhow, Context, Result};
use exeat_core::Policy;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use zeroize::Zeroizing;

use crate::grok_session::GrokSession;

/// A credential the daemon gets some other way than the secrets file, such
/// as the GitHub connection's user token, which is refreshed while the
/// daemon runs. It stays in this process like any other secret.
pub trait DynamicSecret: Send + Sync {
    /// There is a credential to inject now.
    fn available(&self) -> bool;
    /// The value to inject, refreshed if needed.
    fn current(&self) -> Option<String>;
    /// Every value to redact, including ones it replaced.
    fn needles(&self) -> Vec<String>;
}

type Dynamic = Arc<RwLock<BTreeMap<String, Arc<dyn DynamicSecret>>>>;

/// Real credentials. They stay in this process. Debug output lists ids only.
///
/// Most are fixed values from the secrets file. A `grok-subscription`
/// secret is a sign-in whose access token the daemon refreshes on the
/// host ([`GrokSession`]); its value is read at each use.
///
/// The values can be read again while the daemon runs ([`Self::reload`]),
/// after a sign-in saved from the Mac app. Clones share them.
#[derive(Clone)]
pub struct SecretStore {
    inner: Arc<RwLock<Loaded>>,
    /// The secrets file this store reads, when there is one.
    file: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    /// Attached sources such as the GitHub connection. Kept across reloads.
    dynamic: Dynamic,
    /// Family members' own Grok sign-ins, by person. One copy each: a refresh
    /// token works once.
    people: Arc<RwLock<BTreeMap<String, Arc<GrokSession>>>>,
}

#[derive(Default)]
struct Loaded {
    by_id: BTreeMap<String, Zeroizing<String>>,
    sessions: BTreeMap<String, Arc<GrokSession>>,
    /// `GITHUB_TOKEN` from the secrets file, used only when the GitHub App
    /// connection is not signed in. The `github-app` policy secret never
    /// reads this file.
    github_pat: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let loaded = self.inner.read().expect("secrets");
        f.debug_struct("SecretStore")
            .field("ids", &loaded.by_id.keys().collect::<Vec<_>>())
            .field("sessions", &loaded.sessions.keys().collect::<Vec<_>>())
            .field(
                "dynamic",
                &self
                    .dynamic
                    .read()
                    .expect("dynamic secrets")
                    .keys()
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl SecretStore {
    /// Secrets from `file` and the environment. Subscription sign-ins that
    /// live in a state directory are not loaded; see [`Self::load_with_state`].
    pub fn load(policy: &Policy, file: Option<&Path>) -> Result<Self> {
        Self::load_with_state(policy, file, None)
    }

    /// [`Self::load`], plus the sign-ins kept under `state_dir`: a
    /// `grok-subscription` secret reads `<state>/grok/auth.json`, written by
    /// `exeat login grok --subscription`.
    pub fn load_with_state(
        policy: &Policy,
        file: Option<&Path>,
        state_dir: Option<&Path>,
    ) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(read_all(policy, file, state_dir)?)),
            file: file.map(Path::to_path_buf),
            state_dir: state_dir.map(Path::to_path_buf),
            dynamic: Dynamic::default(),
            people: Arc::default(),
        })
    }

    /// A family member's own Grok sign-in, or None when they have none. Never
    /// the owner's.
    pub fn person_grok(&self, person: &str) -> Option<Arc<GrokSession>> {
        let state = self.state_dir.as_ref()?;
        let mut people = self.people.write().expect("people");
        if let Some(session) = people.get(person) {
            return Some(session.clone());
        }
        let own = crate::people::state_dir(state, Some(person));
        match GrokSession::load(&crate::grok_session::auth_path(&own)) {
            Ok(session) => {
                let session = Arc::new(session?);
                people.insert(person.to_string(), session.clone());
                Some(session)
            }
            Err(err) => {
                eprintln!(
                    "{}: ignoring a family member's Grok sign-in: {err:#}",
                    exeat_core::NAME
                );
                None
            }
        }
    }

    /// Read this person's sign-in from disk again next time.
    pub fn forget_person(&self, person: &str) {
        self.people.write().expect("people").remove(person);
    }

    /// Replace a family member's Grok session. Tests use this to inject a fake xAI.
    #[cfg(any(test, feature = "test-harness"))]
    pub fn set_person_grok_for_tests(&self, person: &str, session: Arc<GrokSession>) {
        self.people
            .write()
            .expect("people")
            .insert(person.to_string(), session);
    }

    /// Serve secret `id` from `source` from now on.
    pub fn attach(&self, id: &str, source: Arc<dyn DynamicSecret>) {
        self.inner.write().expect("secrets").by_id.remove(id);
        self.dynamic
            .write()
            .expect("dynamic secrets")
            .insert(id.to_string(), source);
    }

    fn source(&self, id: &str) -> Option<Arc<dyn DynamicSecret>> {
        self.dynamic
            .read()
            .expect("dynamic secrets")
            .get(id)
            .cloned()
    }

    /// The secrets file a sign-in is saved to: the one this store read, or
    /// `secrets.env` in the state directory. None for a store with neither.
    pub fn file_for_saving(&self) -> Option<PathBuf> {
        self.file
            .clone()
            .or_else(|| self.state_dir.as_ref().map(|dir| dir.join("secrets.env")))
    }

    /// Read the secrets file and the sign-ins again, after a sign-in was
    /// saved or removed. Nothing changes when the new values would be
    /// refused at startup (a missing required key, a value that matches a
    /// sandbox placeholder). Returns the values that are new, so the audit
    /// log can keep them out too.
    pub fn reload(&self, policy: &Policy, session: &exeat_core::Session) -> Result<Vec<String>> {
        let file = self.file_for_saving().filter(|path| path.exists());
        let fresh = Self {
            inner: Arc::new(RwLock::new(read_all(
                policy,
                file.as_deref(),
                self.state_dir.as_deref(),
            )?)),
            file: self.file.clone(),
            state_dir: self.state_dir.clone(),
            dynamic: self.dynamic.clone(),
            people: self.people.clone(),
        };
        fresh.ensure_session_placeholders(policy, session)?;
        let before = self.needles();
        let added: Vec<String> = fresh
            .needles()
            .into_iter()
            .filter(|value| !before.contains(value))
            .collect();
        let loaded = std::mem::take(&mut *fresh.inner.write().expect("secrets"));
        *self.inner.write().expect("secrets") = loaded;
        Ok(added)
    }

    /// The host has this secret.
    pub fn has(&self, id: &str) -> bool {
        if let Some(source) = self.source(id) {
            return source.available();
        }
        let loaded = self.inner.read().expect("secrets");
        loaded.by_id.contains_key(id) || loaded.sessions.contains_key(id)
    }

    /// The real value for `id`. For a sign-in, the current access token,
    /// refreshed first when it is about to expire; None when that fails, so
    /// the request is refused rather than sent with a stale token.
    pub fn get(&self, id: &str) -> Option<String> {
        if let Some(source) = self.source(id) {
            return source.current();
        }
        let (session, value) = {
            let loaded = self.inner.read().expect("secrets");
            (
                loaded.sessions.get(id).cloned(),
                loaded.by_id.get(id).map(|value| value.as_str().to_string()),
            )
        };
        if let Some(session) = session {
            return match session.token() {
                Ok(token) => Some(token),
                Err(err) => {
                    eprintln!("{}: {err:#}", exeat_core::NAME);
                    None
                }
            };
        }
        value
    }

    /// Bytes that identify the current credential for `id`, without
    /// refreshing a Grok session. Used only to HMAC a health fingerprint.
    pub fn credential_material(&self, id: &str) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(source) = self.source(id) {
            return source
                .current()
                .map(|value| Zeroizing::new(value.into_bytes()));
        }
        let loaded = self.inner.read().expect("secrets");
        if let Some(session) = loaded.sessions.get(id) {
            return Some(session.credential_material());
        }
        loaded
            .by_id
            .get(id)
            .map(|value| Zeroizing::new(value.as_bytes().to_vec()))
    }

    /// True when the last Grok refresh failed with a permanent auth rejection.
    pub fn refresh_permanently_failed(&self, id: &str) -> bool {
        let loaded = self.inner.read().expect("secrets");
        loaded.sessions.get(id).is_some_and(|session| {
            session.last_refresh_failure() == Some(crate::grok_session::RefreshFailure::Permanent)
        })
    }

    /// Replace a loaded Grok session. Tests use this to inject a fake xAI.
    #[cfg(any(test, feature = "test-harness"))]
    pub fn set_session_for_tests(&self, id: &str, session: std::sync::Arc<GrokSession>) {
        let mut loaded = self.inner.write().expect("secrets");
        loaded.by_id.remove(id);
        loaded.sessions.insert(id.to_string(), session);
    }

    /// Replace a loaded key. Tests use this to simulate an environment change.
    #[cfg(any(test, feature = "test-harness"))]
    pub fn set_value_for_tests(&self, id: &str, value: &str) {
        let mut loaded = self.inner.write().expect("secrets");
        loaded.sessions.remove(id);
        loaded
            .by_id
            .insert(id.to_string(), Zeroizing::new(value.to_string()));
    }

    pub fn needles(&self) -> Vec<String> {
        let loaded = self.inner.read().expect("secrets");
        let mut out: Vec<String> = loaded
            .by_id
            .values()
            .map(|value| value.as_str().to_string())
            .collect();
        for session in loaded.sessions.values() {
            out.extend(session.needles());
        }
        for session in self.people.read().expect("people").values() {
            out.extend(session.needles());
        }
        for source in self.dynamic.read().expect("dynamic secrets").values() {
            out.extend(source.needles().into_iter().filter(|n| !n.is_empty()));
        }
        if let Some(token) = loaded.github_pat.as_ref() {
            if !token.is_empty() {
                out.push(token.as_str().to_string());
            }
        }
        out
    }

    /// Personal access token from `GITHUB_TOKEN` in the secrets file, when
    /// the GitHub App connection is not the credential in use.
    pub fn github_pat(&self) -> Option<String> {
        self.inner
            .read()
            .expect("secrets")
            .github_pat
            .as_ref()
            .map(|value| value.as_str().to_string())
            .filter(|value| !value.is_empty())
    }

    pub fn ensure_session_placeholders(
        &self,
        policy: &Policy,
        session: &exeat_core::Session,
    ) -> Result<()> {
        let loaded = self.inner.read().expect("secrets");
        for secret in &policy.secrets {
            let placeholder = session
                .placeholder(&secret.id)
                .ok_or_else(|| anyhow!("missing placeholder for '{}'", secret.id))?;
            if let Some(source) = self.source(&secret.id) {
                if source
                    .needles()
                    .iter()
                    .any(|real| real.contains(placeholder))
                {
                    return Err(anyhow!(
                        "host secret '{}' collides with the sandbox placeholder",
                        secret.id
                    ));
                }
                continue;
            }
            if let Some(session) = loaded.sessions.get(&secret.id) {
                if session
                    .needles()
                    .iter()
                    .any(|real| real.as_str() == placeholder || real.contains(placeholder))
                {
                    return Err(anyhow!(
                        "host secret '{}' collides with the sandbox placeholder",
                        secret.id
                    ));
                }
                continue;
            }
            let Some(real) = loaded.by_id.get(&secret.id) else {
                if secret.optional || secret.kind == "github-app" {
                    continue;
                }
                return Err(anyhow!("missing host secret '{}'", secret.id));
            };
            if real.as_str() == placeholder || real.contains(placeholder) {
                return Err(anyhow!(
                    "host secret '{}' collides with the sandbox placeholder",
                    secret.id
                ));
            }
        }
        Ok(())
    }
}

fn read_all(policy: &Policy, file: Option<&Path>, state_dir: Option<&Path>) -> Result<Loaded> {
    let mut env_values = BTreeMap::new();
    if let Some(path) = file {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read secrets file {}", path.display()))?;
        warn_if_secrets_are_loose(path);
        for (idx, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(anyhow!("secrets file line {} is not KEY=value", idx + 1));
            };
            env_values.insert(key.trim().to_string(), value.to_string());
        }
    }
    let mut by_id = BTreeMap::new();
    let mut sessions = BTreeMap::new();
    for secret in &policy.secrets {
        if secret.kind == "github-app" {
            // Comes from the GitHub connection, never from a file or the
            // environment. See `SecretStore::attach`.
            continue;
        }
        if exeat_core::is_forbidden_consumer_oauth(secret)
            || exeat_core::is_forbidden_consumer_oauth_env(&secret.env)
        {
            // Consumer Claude / Antigravity OAuth tokens are never loaded,
            // even if an older policy or secrets.env still names them.
            continue;
        }
        if secret.credential_kind() == "grok-subscription" {
            let loaded = match state_dir {
                Some(dir) => GrokSession::load(&crate::grok_session::auth_path(dir)),
                None => Ok(None),
            };
            match loaded {
                Ok(Some(session)) => {
                    sessions.insert(secret.id.clone(), Arc::new(session));
                }
                Ok(None) if secret.optional => {}
                Ok(None) => {
                    return Err(anyhow!(
                        "missing Grok sign-in for '{}'. Run `{} login grok --subscription`.",
                        secret.id,
                        exeat_core::NAME
                    ))
                }
                Err(err) if secret.optional => eprintln!(
                    "{}: ignoring the Grok sign-in for '{}': {err:#}",
                    exeat_core::NAME,
                    secret.id
                ),
                Err(err) => return Err(err),
            }
            continue;
        }
        let found = resolve_host_secret(
            env_values.get(&secret.env).cloned(),
            process_env(&secret.env),
        )
        .filter(|value| !(secret.optional && value.trim().is_empty()));
        if found.is_none() && secret.optional {
            // Optional: the daemon runs without it; no sandbox gets its
            // placeholder and it is never injected.
            continue;
        }
        let value = found
            .ok_or_else(|| {
                let name = exeat_core::NAME;
                anyhow!(
                    "missing host secret for '{}' (environment variable {}). Add it to the secrets file as {}=..., mode 0600. `{name} init` creates that file.",
                    secret.id, secret.env, secret.env
                )
            })?;
        if value.is_empty() {
            return Err(anyhow!("host secret '{}' is empty", secret.id));
        }
        if !secret.placeholder.is_empty()
            && (value == secret.placeholder || value.contains(&secret.placeholder))
        {
            return Err(anyhow!(
                "host secret '{}' matches its placeholder; refusing to start",
                secret.id
            ));
        }
        by_id.insert(secret.id.clone(), Zeroizing::new(value));
    }
    let github_pat = resolve_host_secret(
        env_values.get("GITHUB_TOKEN").cloned(),
        process_env("GITHUB_TOKEN"),
    )
    .filter(|value| {
        usable_host_secret(value)
            && !value.trim().is_empty()
            && !value.contains('\r')
            && !value.contains('\n')
            && !value.contains('\0')
    })
    .map(|value| Zeroizing::new(value.trim().to_string()));
    Ok(Loaded {
        by_id,
        sessions,
        github_pat,
    })
}

fn warn_if_secrets_are_loose(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "{}: secrets file {} is readable by group or other (mode {:o}). Run chmod 600 on it.",
                exeat_core::NAME,
                path.display(),
                meta.permissions().mode() & 0o777
            );
        }
    }
}

/// A key in the daemon's own environment, the fallback after the secrets file. Tests and the
/// test harness never read it: an API key exported in the shell that runs them would otherwise
/// change what they see, and could reach a test's mock upstream.
pub(crate) fn process_env(name: &str) -> Option<String> {
    if cfg!(any(test, feature = "test-harness")) {
        return None;
    }
    std::env::var(name).ok()
}

/// True when `value` can be loaded as a host secret. Empty values and
/// Claude consumer OAuth tokens (`sk-ant-oat…`) are not usable, even when
/// they are stored under `ANTHROPIC_API_KEY`.
pub(crate) fn usable_host_secret(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && !exeat_core::is_claude_consumer_oauth_token(trimmed)
}

/// The secrets file wins over the process environment. A Claude consumer
/// OAuth token from either source is dropped and never loaded.
fn resolve_host_secret(file_value: Option<String>, env_value: Option<String>) -> Option<String> {
    let value = file_value.or(env_value)?;
    if exeat_core::is_claude_consumer_oauth_token(&value) {
        eprintln!(
            "{}: ignoring a Claude consumer OAuth token stored as a host secret. Use an Anthropic API key (sk-ant-api…) instead.",
            exeat_core::NAME
        );
        return None;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const POLICY: &str = "version: 1\ndefault: deny\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [api.anthropic.com]\n    optional: true\n  - id: openai\n    env: OPENAI_API_KEY\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.openai.com]\n    optional: true\n";
    const REQUIRED: &str = "version: 1\ndefault: deny\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [api.anthropic.com]\n";
    const OAT: &str = "sk-ant-oat01-not-an-api-key";
    const API_KEY: &str = "sk-ant-api03-real-looking-key";

    fn write_secrets(contents: &str) -> (PathBuf, PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("exeat-secrets-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secrets.env");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        (dir, path)
    }

    #[test]
    fn an_oauth_token_saved_as_the_anthropic_api_key_is_not_loaded() {
        let policy = exeat_core::load_policy_str(POLICY).unwrap();
        let (dir, path) = write_secrets(&format!("ANTHROPIC_API_KEY={OAT}\n"));
        let store = SecretStore::load(&policy, Some(&path)).unwrap();
        assert!(!store.has("anthropic"));
        assert_eq!(store.get("anthropic"), None);
        assert!(!store.needles().iter().any(|value| value.contains(OAT)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_normal_anthropic_api_key_still_loads() {
        let policy = exeat_core::load_policy_str(POLICY).unwrap();
        let (dir, path) = write_secrets(&format!("ANTHROPIC_API_KEY={API_KEY}\n"));
        let store = SecretStore::load(&policy, Some(&path)).unwrap();
        assert!(store.has("anthropic"));
        assert_eq!(store.get("anthropic").as_deref(), Some(API_KEY));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_required_oauth_token_saved_as_the_api_key_is_refused() {
        let policy = exeat_core::load_policy_str(REQUIRED).unwrap();
        let (dir, path) = write_secrets(&format!("ANTHROPIC_API_KEY={OAT}\n"));
        let err = SecretStore::load(&policy, Some(&path)).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("missing host secret"), "{message}");
        assert!(!message.contains(OAT), "{message}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_env_oauth_tokens_are_not_resolved_as_host_secrets() {
        assert_eq!(
            resolve_host_secret(None, Some(OAT.to_string())),
            None,
            "an inherited sk-ant-oat token is not a host secret"
        );
        assert_eq!(
            resolve_host_secret(None, Some(format!("  {OAT}  "))),
            None,
            "trimmed sk-ant-oat values are rejected"
        );
        assert_eq!(
            resolve_host_secret(Some(OAT.to_string()), Some(API_KEY.to_string())),
            None,
            "the secrets file wins, and an OAuth token there is not replaced from the environment"
        );
        assert_eq!(
            resolve_host_secret(None, Some(API_KEY.to_string())).as_deref(),
            Some(API_KEY)
        );
        assert!(!usable_host_secret(OAT));
        assert!(usable_host_secret(API_KEY));
        assert!(!usable_host_secret(""));
    }
}
