use anyhow::{Context, Result};
use exeat_core::AuditEvent;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
    needles: Vec<String>,
}

impl AuditLog {
    pub fn open(path: PathBuf, needles: Vec<String>) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        let log = Self {
            path,
            lock: Mutex::new(()),
            needles,
        };
        restrict(&log.path);
        Ok(log)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, event: &AuditEvent) {
        let _guard = self.lock.lock().expect("audit lock");
        let Ok(line) = serde_json::to_string(event) else {
            return;
        };
        let line = if self
            .needles
            .iter()
            .any(|needle| !needle.is_empty() && line.contains(needle))
        {
            let suppressed = AuditEvent::new(
                &event.session,
                "deny",
                "audit event suppressed because it contained a secret",
                "audit",
            );
            serde_json::to_string(&suppressed).unwrap_or_else(|_| "{}".into())
        } else {
            line
        };
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
            restrict(&self.path);
        }
    }
}

fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}
