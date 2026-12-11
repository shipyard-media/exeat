use anyhow::{anyhow, Context, Result};
use exeat_core::Policy;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

/// Real credentials. They stay in this process. Debug output lists ids only.
#[derive(Clone)]
pub struct SecretStore {
    by_id: BTreeMap<String, Zeroizing<String>>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStore")
            .field("ids", &self.by_id.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SecretStore {
    pub fn load(policy: &Policy, file: Option<&Path>) -> Result<Self> {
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
        for secret in &policy.secrets {
            let found = env_values
                .get(&secret.env)
                .cloned()
                .or_else(|| std::env::var(&secret.env).ok())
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
        Ok(Self { by_id })
    }

    /// The host has this secret.
    pub fn has(&self, id: &str) -> bool {
        self.by_id.contains_key(id)
    }

    pub fn get(&self, id: &str) -> Option<String> {
        self.by_id.get(id).map(|value| value.as_str().to_string())
    }

    pub fn needles(&self) -> Vec<String> {
        self.by_id
            .values()
            .map(|value| value.as_str().to_string())
            .collect()
    }

    pub fn ensure_session_placeholders(
        &self,
        policy: &Policy,
        session: &exeat_core::Session,
    ) -> Result<()> {
        for secret in &policy.secrets {
            let placeholder = session
                .placeholder(&secret.id)
                .ok_or_else(|| anyhow!("missing placeholder for '{}'", secret.id))?;
            let Some(real) = self.by_id.get(&secret.id) else {
                if secret.optional {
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
