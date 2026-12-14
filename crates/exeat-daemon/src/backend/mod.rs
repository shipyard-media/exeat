pub mod apple;
pub mod docker;
pub mod select;

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// One command to run in a sandbox that is already up.
#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    pub stdin: Vec<u8>,
    pub timeout: Duration,
    /// The most bytes kept from stdout, and again from stderr.
    pub max_output: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    /// None when the command was killed or the runtime gave no code.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    /// True when stdout or stderr was cut at `max_output`.
    pub truncated: bool,
}

/// Exit status `timeout` uses when the time ran out (124), or when it had
/// to kill the command (137, from `-k`).
const TIMEOUT_CODES: [i32; 2] = [124, 137];

/// Runs `request` through `cmd`, a container engine's `exec -i <id>`
/// prefix. Inside the sandbox the command starts in `/work` under
/// `timeout`, so a command that runs too long is stopped in the sandbox
/// too, not only its client on the host.
pub fn run_exec(mut cmd: Command, request: &ExecRequest) -> Result<ExecOutput> {
    let secs = request.timeout.as_secs().max(1);
    cmd.args([
        "sh",
        "-c",
        "cd /work 2>/dev/null; exec timeout -k 2 \"$0\" \"$@\"",
        &secs.to_string(),
    ])
    .args(&request.argv)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("start exec")?;
    let mut stdin = child.stdin.take().context("exec stdin")?;
    let input = request.stdin.clone();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let cap = request.max_output;
    let out = capped_reader(child.stdout.take().context("exec stdout")?, cap);
    let err = capped_reader(child.stderr.take().context("exec stderr")?, cap);
    // The in-sandbox timeout should end it first; this is the backstop
    // for an engine that hangs.
    let deadline = Instant::now() + request.timeout + Duration::from_secs(10);
    let mut killed = false;
    let status = loop {
        if let Some(status) = child.try_wait().context("wait for exec")? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            killed = true;
            break child.wait().ok();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = writer.join();
    let (stdout, cut_out) = out.join().unwrap_or_default();
    let (stderr, cut_err) = err.join().unwrap_or_default();
    let code = if killed {
        None
    } else {
        status.and_then(|s| s.code())
    };
    Ok(ExecOutput {
        timed_out: killed || code.is_some_and(|c| TIMEOUT_CODES.contains(&c)),
        code,
        stdout,
        stderr,
        truncated: cut_out || cut_err,
    })
}

/// Reads all of `pipe` so the writer never blocks, keeping the first `cap`
/// bytes.
fn capped_reader<R: Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut cut = false;
        let mut buf = [0u8; 8192];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let room = cap.saturating_sub(kept.len());
            kept.extend_from_slice(&buf[..n.min(room)]);
            cut |= n > room;
        }
        (kept, cut)
    })
}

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
    /// Run one command in a running container (`POST /v1/sessions/{id}/exec`).
    fn exec(&self, _container_id: &str, _request: &ExecRequest) -> Result<ExecOutput> {
        Err(anyhow::anyhow!(
            "this backend cannot run a command in a sandbox"
        ))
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
    use super::{capped_reader, EnvFile};

    #[test]
    fn a_reader_keeps_the_first_bytes_and_says_it_cut() {
        let (kept, cut) = capped_reader(std::io::Cursor::new(vec![b'a'; 20_000]), 100)
            .join()
            .unwrap();
        assert_eq!(kept.len(), 100);
        assert!(cut);
        let (kept, cut) = capped_reader(std::io::Cursor::new(b"hi".to_vec()), 100)
            .join()
            .unwrap();
        assert_eq!(kept, b"hi");
        assert!(!cut);
    }

    /// `env` stands in for `docker exec -i <id>`: it runs the rest as given.
    /// Linux only, where `timeout` is always there.
    #[cfg(target_os = "linux")]
    #[test]
    fn exec_passes_stdin_and_stops_a_command_that_runs_too_long() {
        use super::{run_exec, ExecRequest};
        use std::process::Command;
        use std::time::{Duration, Instant};
        let request = ExecRequest {
            argv: vec!["cat".into()],
            stdin: b"hello".to_vec(),
            timeout: Duration::from_secs(5),
            max_output: 1024,
        };
        let out = run_exec(Command::new("env"), &request).unwrap();
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.code, Some(0));
        assert!(!out.timed_out);
        let slow = ExecRequest {
            argv: vec!["sleep".into(), "30".into()],
            stdin: Vec::new(),
            timeout: Duration::from_secs(1),
            max_output: 1024,
        };
        let started = Instant::now();
        let out = run_exec(Command::new("env"), &slow).unwrap();
        assert!(out.timed_out, "{out:?}");
        assert!(started.elapsed() < Duration::from_secs(8));
    }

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
