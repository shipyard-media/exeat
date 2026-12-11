//! Start `mlx_lm.server` on the host, never inside the sandbox.
//!
//! The model stays in the Hugging Face cache. exeat does not download it
//! itself and does not install mlx-lm. A missing install is an error that
//! names `pip install mlx-lm` and `uv tool install mlx-lm`.

use crate::httpx::{json_response, HttpRequest};
use crate::localserver::{self, LocalEndpoint, ServerKind};
use crate::state::Shared;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const EXTRA_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"];

pub const INSTALL_HINT: &str = "\
mlx-lm is not installed. Install it with one of:
  pip install mlx-lm
  uv tool install mlx-lm
exeat will not install it for you. Models stay in the Hugging Face cache.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CuratedModel {
    pub id: &'static str,
    pub note: &'static str,
}

/// Small tool-capable models. Any other Hugging Face repo id can be pasted.
pub const CURATED: &[CuratedModel] = &[
    CuratedModel {
        id: "mlx-community/Llama-3.2-3B-Instruct-4bit",
        note: "Llama 3.2 3B Instruct, tool-capable, about 2 GB",
    },
    CuratedModel {
        id: "mlx-community/Qwen2.5-Coder-3B-Instruct-4bit",
        note: "Qwen2.5 Coder 3B, tool-capable",
    },
    CuratedModel {
        id: "mlx-community/Qwen2.5-7B-Instruct-4bit",
        note: "Qwen2.5 7B Instruct, tool-capable",
    },
];

/// How to launch the server. Built on the host and never passed to a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlxInvoke {
    /// `mlx_lm.server` on PATH.
    Binary(PathBuf),
    /// `python3 -m mlx_lm.server`.
    Python,
}

impl MlxInvoke {
    pub fn display(&self) -> String {
        match self {
            Self::Binary(path) => path.display().to_string(),
            Self::Python => "python3 -m mlx_lm.server".into(),
        }
    }
}

/// `owner/name`. Each part starts with a letter or digit. No flags, no
/// `..`, no extra slash, no shell characters.
pub fn validate_hf_repo(id: &str) -> Result<(), String> {
    let id = id.trim();
    if id.is_empty() {
        return Err(
            "a Hugging Face repo id looks like mlx-community/Llama-3.2-3B-Instruct-4bit".into(),
        );
    }
    if id.len() > 128 {
        return Err("that Hugging Face repo id is too long".into());
    }
    if id.starts_with('-') || id.contains("..") || id.contains('\\') || id.contains('@') {
        return Err(format!("'{id}' is not a Hugging Face repo id"));
    }
    let Some((owner, name)) = id.split_once('/') else {
        return Err(
            "a Hugging Face repo id has one slash, like mlx-community/Llama-3.2-3B-Instruct-4bit"
                .into(),
        );
    };
    if owner.contains('/') || name.contains('/') || name.is_empty() {
        return Err("a Hugging Face repo id is owner/name, with a single slash".into());
    }
    for part in [owner, name] {
        let mut chars = part.chars();
        let Some(first) = chars.next() else {
            return Err("a Hugging Face repo id is owner/name".into());
        };
        if !first.is_ascii_alphanumeric() {
            return Err(format!("'{id}' is not a Hugging Face repo id"));
        }
        if !part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            return Err(format!(
                "'{id}' is not a Hugging Face repo id. Use letters, digits, and . _ -"
            ));
        }
    }
    Ok(())
}

pub fn find_invoke(
    path_var: &str,
    home: &str,
    exists: &dyn Fn(&Path) -> bool,
    python_ok: bool,
) -> Option<MlxInvoke> {
    let mut dirs: Vec<PathBuf> = path_var
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .collect();
    dirs.extend(EXTRA_DIRS.iter().map(PathBuf::from));
    if !home.is_empty() {
        dirs.push(PathBuf::from(home).join(".local/bin"));
    }
    for dir in dirs {
        let candidate = dir.join("mlx_lm.server");
        if exists(&candidate) {
            return Some(MlxInvoke::Binary(candidate));
        }
    }
    python_ok.then_some(MlxInvoke::Python)
}

/// Argv for the host process. `--host 127.0.0.1` so it is not reachable
/// from another machine. This is not a container command.
pub fn build_argv(invoke: &MlxInvoke, model: &str, port: u16) -> Vec<String> {
    let mut argv = match invoke {
        MlxInvoke::Binary(path) => vec![path.display().to_string()],
        MlxInvoke::Python => vec!["python3".into(), "-m".into(), "mlx_lm.server".into()],
    };
    argv.extend([
        "--model".into(),
        model.to_string(),
        "--host".into(),
        "127.0.0.1".into(),
        "--port".into(),
        port.to_string(),
    ]);
    argv
}

pub fn free_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|err| format!("could not find a free local port ({err})"))?;
    listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|err| err.to_string())
}

#[derive(Debug)]
struct MlxInner {
    child: Option<Child>,
    invoke: Option<MlxInvoke>,
    /// Cached so status does not run Python on every poll.
    install_checked: bool,
    port: Option<u16>,
    model: Option<String>,
    progress: Option<String>,
    log: Vec<String>,
    /// Sandbox that owns an implicit launch. An explicit `mlx start` leaves
    /// this unset and sets `keep`, so the server outlives every sandbox.
    owner: Option<String>,
    /// True for an explicit start: stop only on `mlx stop` or daemon shutdown.
    keep: bool,
    state_dir: Option<PathBuf>,
}

impl MlxInner {
    fn new() -> Self {
        Self {
            child: None,
            invoke: None,
            install_checked: false,
            port: None,
            model: None,
            progress: None,
            log: Vec::new(),
            owner: None,
            keep: false,
            state_dir: None,
        }
    }

    fn set_state_dir(&mut self, dir: &Path) {
        self.state_dir = Some(dir.to_path_buf());
    }

    fn running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
                // Including 141 (SIGPIPE). The log file is what keeps the
                // server from dying that way. If it still exits, it is stopped.
                self.child = None;
                self.owner = None;
                false
            }
            Ok(None) => true,
            Err(_) => true,
        }
    }
}

#[derive(Clone)]
pub struct MlxHandle {
    inner: Arc<Mutex<MlxInner>>,
}

impl MlxHandle {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MlxInner::new())),
        }
    }

    pub fn set_state_dir(&self, dir: &Path) {
        self.inner.lock().expect("mlx").set_state_dir(dir);
    }
}

impl Default for MlxHandle {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MlxStatus {
    pub installed: bool,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invoke: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
    pub log_tail: Vec<String>,
    /// `/v1/models` answered, so the server is past the download.
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
    pub curated: &'static [CuratedModel],
    /// True when this server outlives the sandbox that uses it. Explicit
    /// starts are always kept.
    pub keep: bool,
}

fn discover(inner: &mut MlxInner) -> Option<MlxInvoke> {
    if inner.install_checked {
        return inner.invoke.clone();
    }
    inner.install_checked = true;
    let path = std::env::var("PATH").unwrap_or_default();
    let home = std::env::var("HOME").unwrap_or_default();
    let python_ok = if find_invoke(&path, &home, &|p| p.exists(), false).is_some() {
        false
    } else if let Some(dir) = inner.state_dir.clone() {
        python_imports_mlx(&dir)
    } else {
        false
    };
    inner.invoke = find_invoke(&path, &home, &|p| p.exists(), python_ok);
    inner.invoke.clone()
}

fn python_imports_mlx(state_dir: &Path) -> bool {
    let mut command = Command::new("python3");
    command
        .args(["-c", "import mlx_lm"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    harden_python(&mut command, state_dir);
    command
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Keep a Python child from importing the cwd and from seeing host secrets.
fn harden_python(command: &mut Command, state_dir: &Path) {
    let _ = std::fs::create_dir_all(state_dir);
    command.current_dir(state_dir);
    command.env("PYTHONSAFEPATH", "1");
    let secret: Vec<String> = std::env::vars()
        .map(|(key, _)| key)
        .filter(|key| {
            let key = key.to_ascii_uppercase();
            key.ends_with("_API_KEY")
                || key.ends_with("_TOKEN")
                || key.ends_with("_SECRET")
                || key.ends_with("_PASSWORD")
                || key.contains("OAUTH")
        })
        .collect();
    for key in secret {
        command.env_remove(key);
    }
}

pub fn status_of(handle: &MlxHandle) -> MlxStatus {
    let (invoke, running, port, model, progress, log, keep) = {
        let mut inner = handle.inner.lock().expect("mlx");
        let invoke = discover(&mut inner);
        let running = inner.running();
        (
            invoke,
            running,
            inner.port,
            inner.model.clone(),
            inner.progress.clone(),
            inner.log.clone(),
            inner.keep,
        )
    };
    // Do not hold the lock across the probe. A download line is not readiness.
    let ready = running
        && port
            .is_some_and(|port| crate::localserver::http(port, "GET", "/v1/models", None).is_ok());
    MlxStatus {
        installed: invoke.is_some(),
        running,
        invoke: invoke.as_ref().map(MlxInvoke::display),
        port: port.filter(|_| running),
        model: model.filter(|_| running || progress.is_some()),
        progress,
        log_tail: log,
        ready,
        install_hint: invoke.is_none().then(|| INSTALL_HINT.to_string()),
        curated: CURATED,
        keep,
    }
}

fn note_line(inner: &mut MlxInner, raw: &str) {
    let line = raw.rsplit('\r').next().unwrap_or(raw).trim();
    if line.is_empty() {
        return;
    }
    inner.log.push(line.to_string());
    if inner.log.len() > 40 {
        inner.log.remove(0);
    }
    let lower = line.to_ascii_lowercase();
    if line.contains('%')
        || lower.contains("download")
        || lower.contains("fetch")
        || lower.contains("loading")
    {
        inner.progress = Some(line.to_string());
    }
}

/// stdout and stderr go to a file, not a pipe. A pipe reader that stops
/// (invalid UTF-8, a dropped tail, a full buffer) closes the write end and
/// mlx-lm's keepalive thread dies with BrokenPipeError. A file never does.
pub(crate) fn spawn_logged(mut command: Command, log_path: &Path) -> Result<Child, String> {
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    File::create(log_path).map_err(|err| format!("create {}: {err}", log_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(log_path, std::fs::Permissions::from_mode(0o600));
    }
    let out = OpenOptions::new()
        .append(true)
        .open(log_path)
        .map_err(|err| err.to_string())?;
    let err = out.try_clone().map_err(|err| err.to_string())?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    command.spawn().map_err(|err| err.to_string())
}

/// Keep reading the log for as long as the child is ours. A read error does
/// not stop the loop, and stopping the loop does not close the child's output.
fn follow_log(path: PathBuf, handle: Arc<Mutex<MlxInner>>) {
    std::thread::spawn(move || {
        let mut offset = 0u64;
        loop {
            if let Ok(mut file) = File::open(&path) {
                if file.seek(SeekFrom::Start(offset)).is_ok() {
                    let mut buf = Vec::new();
                    // Lossy: a progress bar is not a reason to drop the reader.
                    if file.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                        offset += buf.len() as u64;
                        let text = String::from_utf8_lossy(&buf);
                        for line in text.split(['\n', '\r']) {
                            if !line.is_empty() {
                                note_line(&mut handle.lock().expect("mlx"), line);
                            }
                        }
                    }
                }
            }
            let alive = handle.lock().expect("mlx").child.is_some();
            if !alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
}

pub fn start(ctx: &Shared, model: &str, port: Option<u16>) -> Result<MlxStatus, (u16, String)> {
    validate_hf_repo(model).map_err(|err| (400, err))?;
    reap_stale(ctx);
    let handle = ctx.mlx.clone();
    handle.set_state_dir(&ctx.state_dir);
    let port = match port {
        Some(0) => return Err((400, "port 0 is not a local server".into())),
        Some(port) if ctx.port_is_reserved(port) => {
            return Err((
                400,
                format!("port {port} belongs to exeat itself; pick another"),
            ));
        }
        Some(port) => port,
        None => free_port().map_err(|err| (500, err))?,
    };
    let log_path = ctx.state_dir.join("mlx-server.log");
    let invoke = {
        let mut inner = handle.inner.lock().expect("mlx");
        if inner.running() {
            return Err((
                409,
                "an MLX server is already running. Stop it with `exeat mlx stop` first.".into(),
            ));
        }
        let Some(invoke) = discover(&mut inner) else {
            return Err((400, INSTALL_HINT.to_string()));
        };
        let argv = build_argv(&invoke, model, port);
        let mut command = Command::new(&argv[0]);
        command.args(&argv[1..]);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        harden_python(&mut command, &ctx.state_dir);
        // The lock is held across spawn so a second start cannot orphan a child.
        let child = spawn_logged(command, &log_path)
            .map_err(|err| (500, format!("could not start {}: {err}", invoke.display())))?;
        write_pidfile(ctx, child.id());
        inner.child = Some(child);
        inner.port = Some(port);
        inner.model = Some(model.to_string());
        inner.progress = Some("starting".into());
        inner.log.clear();
        inner.owner = None;
        inner.keep = true;
        invoke
    };
    let _ = invoke;
    follow_log(log_path, Arc::clone(&handle.inner));
    // Give the process a moment to fail on a bad argv before we report success.
    std::thread::sleep(Duration::from_millis(200));
    let report = status_of(&handle);
    if !report.running {
        let tail = report
            .log_tail
            .last()
            .cloned()
            .unwrap_or_else(|| "it exited at once".into());
        let _ = stop(ctx);
        return Err((500, format!("MLX server exited: {tail}")));
    }
    // In memory only. A failed start never reaches here, so the previous
    // server setting is unchanged. A random port is not written to disk.
    if crate::ollama::policy_port(&ctx.policy).is_some() {
        localserver::hold_in_memory(ctx, &LocalEndpoint::new(port, ServerKind::Openai));
    }
    Ok(status_of(&handle))
}

pub fn stop(ctx: &Shared) -> MlxStatus {
    let handle = ctx.mlx.clone();
    let (child, port) = {
        let mut inner = handle.inner.lock().expect("mlx");
        inner.owner = None;
        (inner.child.take(), inner.port)
    };
    if let Some(mut child) = child {
        stop_child(&mut child);
    }
    if let Some(port) = port {
        localserver::release_memory(ctx, port);
    }
    let _ = std::fs::remove_file(pid_path(ctx));
    let mut inner = handle.inner.lock().expect("mlx");
    inner.port = None;
    inner.progress = None;
    drop(inner);
    status_of(&handle)
}

fn pid_path(ctx: &Shared) -> PathBuf {
    ctx.state_dir.join("mlx.pid")
}

fn write_pidfile(ctx: &Shared, pid: u32) {
    let _ = std::fs::write(pid_path(ctx), format!("{pid}\n"));
}

/// Kill a server this daemon launched earlier and then died without stopping.
/// A pid is signalled only when its command line is mlx_lm.
pub fn reap_stale(ctx: &Shared) {
    let Ok(text) = std::fs::read_to_string(pid_path(ctx)) else {
        return;
    };
    let Ok(pid) = text.trim().parse::<u32>() else {
        let _ = std::fs::remove_file(pid_path(ctx));
        return;
    };
    if cmdline_is_mlx(pid) {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = std::fs::remove_file(pid_path(ctx));
}

fn cmdline_is_mlx(pid: u32) -> bool {
    let Ok(output) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    text.contains("mlx_lm")
}

fn stop_child(child: &mut Child) {
    let pid = child.id();
    // The process group id is the child's pid (`process_group(0)`).
    let _ = Command::new("kill")
        .args(["-TERM", &format!("-{pid}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// An implicit launch (none today) may be tied to one sandbox. An explicit
/// start has `keep` set, so this does not claim it.
pub fn note_session(ctx: &Shared, session: &str, port: u16) {
    ctx.mlx.claim_session(session, port);
}

pub fn session_ended(ctx: &Shared, session: &str) {
    if ctx.mlx.released_by(session) {
        let _ = stop(ctx);
    }
}

impl MlxHandle {
    fn claim_session(&self, session: &str, port: u16) {
        let mut inner = self.inner.lock().expect("mlx");
        if !inner.running() || inner.keep {
            return;
        }
        if inner.port != Some(port) || inner.owner.is_some() {
            return;
        }
        inner.owner = Some(session.to_string());
    }

    /// True only for a session-scoped server this sandbox owns.
    fn released_by(&self, session: &str) -> bool {
        let inner = self.inner.lock().expect("mlx");
        !inner.keep && inner.owner.as_deref() == Some(session)
    }
}

pub fn status_response(ctx: &Shared) -> crate::httpx::HttpResponse {
    json_response(
        200,
        &serde_json::to_string(&status_of(&ctx.mlx)).unwrap_or_else(|_| "{}".into()),
    )
}

#[derive(Deserialize)]
struct StartBody {
    #[serde(default)]
    model: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    keep: bool,
}

pub fn start_response(ctx: &Shared, request: &HttpRequest) -> crate::httpx::HttpResponse {
    let body: StartBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => {
            return json_response(
                400,
                &serde_json::json!({"error": err.to_string()}).to_string(),
            )
        }
    };
    let _ = body.keep;
    match start(ctx, body.model.trim(), body.port) {
        Ok(report) => json_response(
            200,
            &serde_json::to_string(&report).unwrap_or_else(|_| "{}".into()),
        ),
        Err((status, error)) => {
            json_response(status, &serde_json::json!({"error": error}).to_string())
        }
    }
}

pub fn stop_response(ctx: &Shared) -> crate::httpx::HttpResponse {
    json_response(
        200,
        &serde_json::to_string(&stop(ctx)).unwrap_or_else(|_| "{}".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hugging_face_ids_are_owner_slash_name() {
        assert!(validate_hf_repo("mlx-community/Llama-3.2-3B-Instruct-4bit").is_ok());
        assert!(validate_hf_repo("Qwen/Qwen2.5-7B-Instruct").is_ok());
        for bad in [
            "",
            "llama3.2",
            "--model",
            "../etc/passwd",
            "owner/name/extra",
            "owner/",
            "/name",
            "-owner/name",
            "owner/name;rm",
            "owner/name with space",
            "http://huggingface.co/owner/name",
        ] {
            assert!(validate_hf_repo(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn argv_is_a_host_process_on_loopback() {
        let binary = MlxInvoke::Binary(PathBuf::from("/opt/homebrew/bin/mlx_lm.server"));
        let argv = build_argv(&binary, "mlx-community/Llama-3.2-3B-Instruct-4bit", 8080);
        assert_eq!(
            argv,
            [
                "/opt/homebrew/bin/mlx_lm.server",
                "--model",
                "mlx-community/Llama-3.2-3B-Instruct-4bit",
                "--host",
                "127.0.0.1",
                "--port",
                "8080",
            ]
        );
        let python = build_argv(&MlxInvoke::Python, "owner/name", 9);
        assert_eq!(
            python,
            [
                "python3",
                "-m",
                "mlx_lm.server",
                "--model",
                "owner/name",
                "--host",
                "127.0.0.1",
                "--port",
                "9",
            ]
        );
        let joined = argv.join(" ");
        assert!(!joined.contains("docker"));
        assert!(!joined.contains("container run"));
    }

    #[test]
    fn the_binary_is_found_before_python() {
        let only = |hit: &'static str| move |p: &Path| p == Path::new(hit);
        assert_eq!(
            find_invoke(
                "/usr/bin:/home/me/bin",
                "",
                &only("/home/me/bin/mlx_lm.server"),
                false
            ),
            Some(MlxInvoke::Binary(PathBuf::from(
                "/home/me/bin/mlx_lm.server"
            )))
        );
        assert_eq!(
            find_invoke(
                "/usr/bin",
                "/Users/me",
                &only("/Users/me/.local/bin/mlx_lm.server"),
                false
            ),
            Some(MlxInvoke::Binary(PathBuf::from(
                "/Users/me/.local/bin/mlx_lm.server"
            )))
        );
        assert_eq!(
            find_invoke("", "", &|_: &Path| false, true),
            Some(MlxInvoke::Python)
        );
        assert_eq!(find_invoke("/usr/bin", "", &|_: &Path| false, false), None);
        assert!(INSTALL_HINT.contains("pip install mlx-lm"));
        assert!(INSTALL_HINT.contains("uv tool install mlx-lm"));
        assert!(INSTALL_HINT.contains("will not install"));
    }

    #[test]
    fn progress_lines_are_kept_and_ordinary_lines_are_not_the_progress() {
        let handle = MlxHandle::new();
        note_line(
            &mut handle.inner.lock().unwrap(),
            "Listening on 127.0.0.1:8080",
        );
        note_line(
            &mut handle.inner.lock().unwrap(),
            "Fetching 7 files:  14%|█▍        | 1/7",
        );
        note_line(
            &mut handle.inner.lock().unwrap(),
            "\rDownloading model.safetensors:  40%",
        );
        let inner = handle.inner.lock().unwrap();
        assert_eq!(
            inner.progress.as_deref(),
            Some("Downloading model.safetensors:  40%")
        );
        assert_eq!(inner.log.len(), 3);
        assert!(inner.log[0].contains("Listening"));
    }

    #[test]
    fn the_server_keeps_running_after_it_writes_output() {
        let dir = std::env::temp_dir().join(format!("exeat-mlx-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("server.log");
        let mut command = Command::new("sh");
        // A second write after the first would SIGPIPE if stdout were a pipe
        // whose reader had stopped. The process then sleeps, still alive.
        command.args([
            "-c",
            "echo line-one; echo line-two; sleep 3; echo line-three",
        ]);
        let mut child = spawn_logged(command, &log).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw = String::new();
        while std::time::Instant::now() < deadline {
            saw = std::fs::read_to_string(&log).unwrap_or_default();
            if saw.contains("line-two") {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(saw.contains("line-two"), "log was {saw:?}");
        assert!(
            child.try_wait().unwrap().is_none(),
            "the server exited after writing"
        );
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A live child on `port`, marked the way `start` marks an explicit launch
    /// (`keep`) or the way an implicit launch would (`keep` false).
    fn parked(keep: bool) -> (MlxHandle, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("exeat-mlx-keep-{}-{}", keep, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut command = Command::new("sleep");
        command.arg("30");
        let child = spawn_logged(command, &dir.join("server.log")).unwrap();
        let handle = MlxHandle::new();
        {
            let mut inner = handle.inner.lock().unwrap();
            inner.child = Some(child);
            inner.port = Some(8080);
            inner.keep = keep;
        }
        (handle, dir)
    }

    fn still_running(handle: &MlxHandle) -> bool {
        handle.inner.lock().unwrap().running()
    }

    #[test]
    fn an_explicit_start_keeps_running_after_the_sandbox_exits() {
        let (handle, dir) = parked(true);
        handle.claim_session("sbx_1", 8080);
        assert!(
            handle.inner.lock().unwrap().owner.is_none(),
            "an explicit start is not tied to the sandbox"
        );
        assert!(!handle.released_by("sbx_1"));
        assert!(still_running(&handle), "the server is still up");
        // A second run can use the same server.
        handle.claim_session("sbx_2", 8080);
        assert!(!handle.released_by("sbx_2"));
        assert!(still_running(&handle));
        let mut child = handle.inner.lock().unwrap().child.take().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_an_implicit_launch_would_stop_with_its_sandbox() {
        let (handle, dir) = parked(false);
        handle.claim_session("sbx_1", 8080);
        assert_eq!(handle.inner.lock().unwrap().owner.as_deref(), Some("sbx_1"));
        assert!(handle.released_by("sbx_1"));
        // A different port is not this server, so it is not claimed twice.
        handle.claim_session("sbx_2", 9);
        assert_eq!(handle.inner.lock().unwrap().owner.as_deref(), Some("sbx_1"));
        assert!(still_running(&handle));
        let mut child = handle.inner.lock().unwrap().child.take().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
