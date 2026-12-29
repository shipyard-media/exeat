pub mod apple;
pub mod docker;
pub mod select;

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Answers whether the command is waiting on a person's approval right now.
pub type WaitingCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// One command to run in a sandbox that is already up.
#[derive(Clone)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    pub stdin: Vec<u8>,
    /// Variables for this command alone, whose values must be on no command
    /// line: they go in ahead of `stdin` (see [`ENV_SCRIPT`]).
    pub env: Vec<(String, zeroize::Zeroizing<String>)>,
    /// How long the command may run. Time it spends waiting on an approval
    /// (see `waiting`) does not count.
    pub timeout: Duration,
    /// The most bytes kept from stdout, and again from stderr.
    pub max_output: usize,
    /// The most time, on top of `timeout`, that the command may spend
    /// waiting on approvals.
    pub wait_allowance: Duration,
    /// True while the sandbox has an approval waiting on a person. None
    /// means the command never waits, so every second counts.
    pub waiting: Option<WaitingCheck>,
}

impl std::fmt::Debug for ExecRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecRequest")
            .field("argv", &self.argv)
            .field("stdin", &self.stdin.len())
            .field(
                "env",
                &self.env.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            )
            .field("timeout", &self.timeout)
            .field("max_output", &self.max_output)
            .field("wait_allowance", &self.wait_allowance)
            .field("waiting", &self.waiting.is_some())
            .finish()
    }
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

/// How often the clock checks whether the command waits on an approval.
const WAITING_CHECK_EVERY: Duration = Duration::from_millis(250);

/// Reads one base64 line from standard input for each name before `--`, puts
/// it in the environment, and runs the rest with what is left of the input.
/// `read` takes a pipe one byte at a time, so it leaves the rest alone, and
/// `printf` and `export` are the shell's own, so no value is an argument of
/// any process.
const ENV_SCRIPT: &str = r#"while [ "$1" != -- ]; do
IFS= read -r v || exit 70
v=$(printf %s "$v" | base64 -d && printf x) || exit 70
export "$1=${v%x}"
shift
done
unset v
shift
exec "$@""#;

/// Runs `request` through `prefix()`, a container engine's `exec -i <id>`
/// prefix. Inside the sandbox the command starts in `/work` under
/// `timeout`, set to the command's own time plus its wait allowance, so a
/// command that runs too long is stopped in the sandbox too, not only its
/// client on the host. The host counts only the time the command does not
/// spend waiting on an approval; when that reaches `request.timeout`, it
/// stops the command in the sandbox with a second `prefix()` call.
pub fn run_exec(prefix: impl Fn() -> Command, request: &ExecRequest) -> Result<ExecOutput> {
    let secs = request.timeout.as_secs().max(1);
    let ceiling = secs + request.wait_allowance.as_secs();
    let pid_file = format!("/tmp/.exeat-exec-{}", exeat_core::policy::random_token(8)?);
    let mut cmd = prefix();
    cmd.args([
        "sh",
        "-c",
        "cd /work 2>/dev/null; echo $$ >\"$1\" 2>/dev/null; shift; exec timeout -k 2 \"$0\" \"$@\"",
        &ceiling.to_string(),
        &pid_file,
    ]);
    let mut input = zeroize::Zeroizing::new(Vec::new());
    if !request.env.is_empty() {
        cmd.args(["sh", "-c", ENV_SCRIPT, "sh"]);
        for (name, value) in &request.env {
            cmd.arg(name);
            let line = zeroize::Zeroizing::new(exeat_core::b64::encode(value.as_bytes()));
            input.extend_from_slice(line.as_bytes());
            input.push(b'\n');
        }
        cmd.arg("--");
    }
    input.extend_from_slice(&request.stdin);
    cmd.args(&request.argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("start exec")?;
    let mut stdin = child.stdin.take().context("exec stdin")?;
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let cap = request.max_output;
    let out = capped_reader(child.stdout.take().context("exec stdout")?, cap);
    let err = capped_reader(child.stderr.take().context("exec stderr")?, cap);
    let started = Instant::now();
    // The in-sandbox timeout should end it first; this is the backstop
    // for an engine that hangs.
    let mut deadline = started + Duration::from_secs(ceiling) + Duration::from_secs(10);
    let mut used = Duration::ZERO;
    let mut last = started;
    let mut waiting = false;
    let mut checked: Option<Instant> = None;
    let mut out_of_time = false;
    let mut killed = false;
    let status = loop {
        if let Some(status) = child.try_wait().context("wait for exec")? {
            break Some(status);
        }
        let now = Instant::now();
        if let Some(check) = &request.waiting {
            if checked.is_none_or(|at| now.duration_since(at) >= WAITING_CHECK_EVERY) {
                waiting = check();
                checked = Some(now);
            }
        }
        if !waiting {
            used += now.duration_since(last);
        }
        last = now;
        if !out_of_time && used >= request.timeout {
            out_of_time = true;
            stop_in_sandbox(prefix(), &pid_file);
            deadline = deadline.min(Instant::now() + Duration::from_secs(10));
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
    let code = if killed || out_of_time {
        None
    } else {
        status.and_then(|s| s.code())
    };
    let ran_out = status
        .and_then(|s| s.code())
        .is_some_and(|c| TIMEOUT_CODES.contains(&c));
    Ok(ExecOutput {
        timed_out: killed || out_of_time || ran_out,
        code,
        stdout,
        stderr,
        truncated: cut_out || cut_err,
    })
}

/// Sends TERM to the in-sandbox `timeout`, which passes it on to the
/// command's process group and kills it 2 seconds later if it is still up.
fn stop_in_sandbox(mut cmd: Command, pid_file: &str) {
    let _ = cmd
        .args([
            "sh",
            "-c",
            "kill -TERM \"$(cat \"$0\")\" 2>/dev/null; rm -f \"$0\"",
            pid_file,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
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
    /// Keep stdin open (`docker run -i`). Set only for a subscription login
    /// so a later attach can paste the OAuth code. Headless runs leave this
    /// false so tools that read stdin see EOF, and so does a login on a
    /// backend with [`Backend::login_by_exec`].
    pub interactive: bool,
    /// How much of the computer it gets. None leaves it to the engine.
    pub room: Option<crate::room::Room>,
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
    /// True when a login sandbox only waits, and the vendor CLI's sign-in
    /// runs in it through [`Backend::login_client`]. False when the sign-in
    /// is the sandbox's own command.
    fn login_by_exec(&self) -> bool {
        false
    }
    /// The host command whose input and output are the vendor CLI's sign-in
    /// in a login sandbox. `login` is the CLI's own command line.
    fn login_client(&self, container_id: &str, _login: &[String]) -> Result<Command> {
        let mut cmd = Command::new(self.name());
        cmd.args(["attach", "--sig-proxy=false", container_id]);
        Ok(cmd)
    }
    /// Whether it can give a project a disk of its own ([`crate::room`]).
    fn has_disks(&self) -> bool {
        false
    }
    fn disk_exists(&self, _name: &str) -> bool {
        false
    }
    /// Makes the disk, and lets the sandbox's own user write to it: a new
    /// one belongs to root. That takes a moment in a container of `image`
    /// on `network`, which has nothing but the disk.
    fn make_disk(&self, _name: &str, _size: &str, _image: &str, _network: &str) -> Result<()> {
        Err(anyhow::anyhow!("this backend has no disks"))
    }
    fn remove_disk(&self, _name: &str) -> Result<()> {
        Err(anyhow::anyhow!("this backend has no disks"))
    }
    /// Prints how often something in the sandbox was stopped for lack of
    /// memory. Only its own group knows, where the machine is shared.
    fn oom_count(&self) -> &'static str {
        crate::room::OOM_COUNT_OF_GROUP
    }
    /// Degraded protections noticed while starting containers.
    fn take_warnings(&self) -> Vec<String> {
        Vec::new()
    }
    /// The host command whose input and output are those of `argv`, running in
    /// the container with `env` added, for something that stays open.
    fn exec_client(
        &self,
        _container_id: &str,
        _argv: &[String],
        _env: &[(&str, &str)],
    ) -> Result<Command> {
        Err(anyhow::anyhow!(
            "this backend cannot run a command in a sandbox"
        ))
    }
    /// Run one command in a running container (`POST /v1/sessions/{id}/exec`).
    fn exec(&self, _container_id: &str, _request: &ExecRequest) -> Result<ExecOutput> {
        Err(anyhow::anyhow!(
            "this backend cannot run a command in a sandbox"
        ))
    }
}

/// The arguments of `exec` for [`Backend::exec_client`], the same for both
/// container engines.
pub fn exec_client_args(id: &str, argv: &[String], env: &[(&str, &str)]) -> Vec<String> {
    let mut args = vec!["exec".to_string(), "-i".into()];
    for (key, value) in env {
        args.extend(["--env".to_string(), format!("{key}={value}")]);
    }
    args.push(id.into());
    args.extend(argv.iter().cloned());
    args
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
            env: Vec::new(),
            timeout: Duration::from_secs(5),
            max_output: 1024,
            wait_allowance: Duration::ZERO,
            waiting: None,
        };
        let out = run_exec(|| Command::new("env"), &request).unwrap();
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.code, Some(0));
        assert!(!out.timed_out);
        let slow = ExecRequest {
            argv: vec!["sleep".into(), "30".into()],
            stdin: Vec::new(),
            env: Vec::new(),
            timeout: Duration::from_secs(1),
            max_output: 1024,
            wait_allowance: Duration::from_secs(30),
            waiting: None,
        };
        let started = Instant::now();
        let out = run_exec(|| Command::new("env"), &slow).unwrap();
        assert!(out.timed_out, "{out:?}");
        assert!(started.elapsed() < Duration::from_secs(8));
    }

    /// The value reaches the command and its input is left whole, while no
    /// argument of any process holds it.
    #[cfg(target_os = "linux")]
    #[test]
    fn exec_hands_a_value_over_without_putting_it_on_a_command_line() {
        use super::{run_exec, ExecRequest};
        use std::process::Command;
        use std::time::Duration;
        let value = "not-a-real one\n'\"$(x) \u{e9}\n";
        let request = ExecRequest {
            argv: vec![
                "sh".into(),
                "-c".into(),
                // Every command line on this machine, then the value and stdin.
                "cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' ' | grep -c 'not-a-[r]eal'; printf %s \"$A_KEY\"; printf '|%s|' \"$OTHER\"; cat".into(),
            ],
            stdin: b"rest\nof it".to_vec(),
            env: vec![
                ("A_KEY".into(), value.to_string().into()),
                ("OTHER".into(), "second".to_string().into()),
            ],
            timeout: Duration::from_secs(20),
            max_output: 4096,
            wait_allowance: Duration::ZERO,
            waiting: None,
        };
        assert!(!format!("{request:?}").contains("not-a-real"));
        let out = run_exec(|| Command::new("env"), &request).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("0\n{value}|second|rest\nof it"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Time spent waiting on an approval does not count: a 2 second command
    /// with a 1 second limit finishes when the first 2 seconds are a wait.
    #[cfg(target_os = "linux")]
    #[test]
    fn exec_does_not_count_time_spent_waiting_on_an_approval() {
        use super::{run_exec, ExecRequest};
        use std::process::Command;
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let request = ExecRequest {
            argv: vec!["sh".into(), "-c".into(), "sleep 2; echo done".into()],
            stdin: Vec::new(),
            env: Vec::new(),
            timeout: Duration::from_secs(1),
            max_output: 1024,
            wait_allowance: Duration::from_secs(30),
            waiting: Some(Arc::new(move || {
                started.elapsed() < Duration::from_millis(1800)
            })),
        };
        let out = run_exec(|| Command::new("env"), &request).unwrap();
        assert!(!out.timed_out, "{out:?}");
        assert_eq!(out.code, Some(0));
        assert_eq!(out.stdout, b"done\n");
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
