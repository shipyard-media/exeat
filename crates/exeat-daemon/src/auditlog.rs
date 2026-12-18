use anyhow::{Context, Result};
use exeat_core::AuditEvent;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Rotate `audit.jsonl` to `audit.jsonl.1` past this size. One old file is kept.
pub const ROTATE_BYTES: u64 = 16 * 1024 * 1024;

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
    needles: Mutex<Vec<String>>,
    rotate_bytes: u64,
}

impl AuditLog {
    pub fn open(path: PathBuf, needles: Vec<String>) -> Result<Self> {
        Self::open_with_rotation(path, needles, ROTATE_BYTES)
    }

    pub fn open_with_rotation(
        path: PathBuf,
        needles: Vec<String>,
        rotate_bytes: u64,
    ) -> Result<Self> {
        if let Some(parent) = path.parent() {
            create_private_dir(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        let log = Self {
            path,
            lock: Mutex::new(()),
            needles: Mutex::new(needles),
            rotate_bytes,
        };
        restrict(&log.path);
        Ok(log)
    }

    fn rotated_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(".1");
        PathBuf::from(name)
    }

    fn rotate_if_large(&self) {
        let big = fs::metadata(&self.path)
            .map(|meta| meta.len() >= self.rotate_bytes)
            .unwrap_or(false);
        if big {
            let rotated = self.rotated_path();
            if fs::rename(&self.path, &rotated).is_ok() {
                restrict(&rotated);
            }
        }
    }

    /// Also suppress lines that contain these, for keys saved while the
    /// daemon runs.
    pub fn add_needles(&self, more: Vec<String>) {
        let mut needles = self.needles.lock().expect("audit needles");
        for needle in more {
            if !needle.is_empty() && !needles.contains(&needle) {
                needles.push(needle);
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Suppress lines holding `needle` from now on, for a credential the
    /// daemon got after it started, such as a refreshed GitHub token.
    pub fn add_needle(&self, needle: &str) {
        if needle.is_empty() {
            return;
        }
        let mut needles = self.needles.lock().expect("audit needles");
        if !needles.iter().any(|n| n == needle) {
            needles.push(needle.to_string());
        }
    }

    pub fn record(&self, event: &AuditEvent) {
        let _guard = self.lock.lock().expect("audit lock");
        let Ok(line) = serde_json::to_string(event) else {
            return;
        };
        let line = if self
            .needles
            .lock()
            .expect("audit needles")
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
        self.rotate_if_large();
        if let Ok(mut file) = create_private(&self.path, false) {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Keys seen within a window. Resolvers ask for A and AAAA and retry, and pf
/// logs every retransmitted SYN; one audit line per key per window is enough.
pub struct Dedup {
    window: std::time::Duration,
    seen: Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

impl Dedup {
    pub fn new(window: std::time::Duration) -> Self {
        Self {
            window,
            seen: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// True the first time `key` is seen in the window.
    pub fn first(&self, key: &str) -> bool {
        self.first_at(key, std::time::Instant::now())
    }

    pub fn first_at(&self, key: &str, now: std::time::Instant) -> bool {
        let mut seen = self.seen.lock().expect("dedup");
        if seen.len() > 4096 {
            let window = self.window;
            seen.retain(|_, at| now.saturating_duration_since(*at) < window);
        }
        match seen.get(key) {
            Some(at) if now.saturating_duration_since(*at) < self.window => false,
            _ => {
                seen.insert(key.to_string(), now);
                true
            }
        }
    }
}

/// Open `path` for writing as mode 0600 from the first byte. A file that
/// already exists is narrowed to 0600 too. `truncate` picks truncate or append.
pub fn create_private(path: &Path, truncate: bool) -> std::io::Result<fs::File> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let mut options = OpenOptions::new();
    options.create(true);
    if truncate {
        options.write(true).truncate(true);
    } else {
        options.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    restrict(path);
    Ok(file)
}

/// Create `dir` (and parents) and make the leaf 0700.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn audit_files_and_rotations_are_private() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-audit-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let path = dir.join("nested").join("audit.jsonl");
        let log =
            AuditLog::open_with_rotation(path.clone(), vec!["s3cr3t-placeholder".into()], 200)
                .unwrap();
        for index in 0..6 {
            log.record(&AuditEvent::new(
                "ses",
                "deny",
                format!("line {index}"),
                "proxy",
            ));
        }
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        let rotated = log.rotated_path();
        assert!(rotated.exists());
        assert_eq!(mode(&rotated), 0o600);
        log.record(&AuditEvent::new(
            "ses",
            "deny",
            "has s3cr3t-placeholder",
            "proxy",
        ));
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("s3cr3t-placeholder"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_is_reported_once_per_window() {
        let dedup = Dedup::new(Duration::from_secs(30));
        let start = Instant::now();
        assert!(dedup.first_at("dns|example.com", start));
        assert!(!dedup.first_at("dns|example.com", start + Duration::from_secs(1)));
        assert!(dedup.first_at("dns|other.com", start + Duration::from_secs(1)));
        assert!(dedup.first_at("dns|example.com", start + Duration::from_secs(31)));
    }
}
