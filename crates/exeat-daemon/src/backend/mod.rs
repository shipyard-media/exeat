pub mod apple;
pub mod docker;
pub mod select;

use anyhow::Result;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct NetworkInfo {
    pub name: String,
    pub subnet: String,
    pub gateway: String,
}

#[derive(Debug, Clone)]
pub struct Mount {
    pub source: PathBuf,
    pub target: String,
    pub readonly: bool,
}

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub name: String,
    pub image: String,
    pub network: String,
    pub dns: Option<String>,
    pub env: Vec<(String, String)>,
    pub mounts: Vec<Mount>,
    pub command: Vec<String>,
    pub forbidden_substrings: Vec<String>,
}

impl SandboxSpec {
    /// True when a mount (the project folder) provides `/work`, so the
    /// backend must not put its tmpfs there.
    pub fn work_is_mounted(&self) -> bool {
        self.mounts.iter().any(|mount| mount.target == "/work")
    }
}

pub trait Backend: Send + Sync {
    fn name(&self) -> &str;
    fn tested(&self) -> bool;
    fn ensure_network(&self, name: &str) -> Result<NetworkInfo>;
    fn remove_network(&self, name: &str) -> Result<()>;
    fn run(&self, spec: &SandboxSpec) -> Result<String>;
    fn logs_to_file(
        &self,
        container_id: &str,
        log_path: &std::path::Path,
    ) -> Result<std::process::Child>;
    /// Block until the container stops. `Ok(None)` means it stopped but the
    /// runtime has no exit code for it (Apple container 1.7.1 never does).
    fn wait(&self, container_id: &str) -> Result<Option<i32>>;
    fn remove(&self, container_id: &str) -> Result<()>;
    /// The whole log so far, without following. Used to recover lines a
    /// killed follower had not written yet.
    fn logs_snapshot(&self, _container_id: &str) -> Result<Vec<u8>> {
        Err(anyhow::anyhow!("no log snapshot for this backend"))
    }
    /// The container's address on `network`, when the runtime reports one.
    fn container_ipv4(&self, _container_id: &str, _network: &str) -> Result<String> {
        Err(anyhow::anyhow!(
            "this backend does not report a container address"
        ))
    }
    /// Degraded protections noticed while starting containers.
    fn take_warnings(&self) -> Vec<String> {
        Vec::new()
    }
}

/// `--env-file` contents for values that must not appear in `ps` output,
/// such as the forwarder's channel token. The file is 0600, created with
/// O_EXCL under a private directory, and removed on drop; the container CLI
/// reads it before `run` returns.
pub struct EnvFile(PathBuf);

impl EnvFile {
    pub fn write(dir: &std::path::Path, stem: &str, pairs: &[(&str, &str)]) -> Result<Self> {
        use std::io::Write;
        let mut text = String::new();
        for (key, value) in pairs {
            if key.contains(['=', '\n', '\r']) || value.contains(['\n', '\r']) {
                return Err(anyhow::anyhow!("refusing a multi-line env value for {key}"));
            }
            text.push_str(&format!("{key}={value}\n"));
        }
        std::fs::create_dir_all(dir)?;
        let suffix = exeat_core::policy::random_token(8)?;
        let path = dir.join(format!("{stem}-{suffix}.env"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        file.write_all(text.as_bytes())?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for EnvFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::EnvFile;

    #[test]
    fn env_files_are_private_and_removed() {
        let dir = std::env::temp_dir().join(format!("exeat-envfile-{}", std::process::id()));
        let file = EnvFile::write(&dir, "fwd", &[("EXEAT_TOKEN", "placeholder-token")]).unwrap();
        let path = file.path().to_path_buf();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "EXEAT_TOKEN=placeholder-token\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        drop(file);
        assert!(!path.exists());
        assert!(EnvFile::write(&dir, "fwd", &[("A", "x\nB=y")]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
