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
        Ok(Self {
            path,
            lock: Mutex::new(()),
            needles,
        })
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
        }
    }
}
