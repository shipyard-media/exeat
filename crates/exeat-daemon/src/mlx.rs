//! Start `mlx_lm.server` on the host, never inside the sandbox.
//!
//! The model stays in the Hugging Face cache. exeat does not download it
//! itself and does not install mlx-lm. A missing install is an error that
//! names `pip install mlx-lm` and `uv tool install mlx-lm`.

use crate::httpx::{json_response, HttpRequest};
use crate::localserver::{self, LocalEndpoint, ServerKind};
use crate::state::Shared;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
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
    /// Sandbox that should stop the server when it exits. Unset when
    /// `--keep` was used.
    owner: Option<String>,
    keep: bool,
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
        }
    }

    fn running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
    pub curated: &'static [CuratedModel],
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
    } else {
        python_imports_mlx()
    };
    inner.invoke = find_invoke(&path, &home, &|p| p.exists(), python_ok);
    inner.invoke.clone()
}

fn python_imports_mlx() -> bool {
    Command::new("python3")
        .args(["-c", "import mlx_lm"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

pub fn status_of(handle: &MlxHandle) -> MlxStatus {
    let mut inner = handle.inner.lock().expect("mlx");
    let invoke = discover(&mut inner);
    let running = inner.running();
    MlxStatus {
        installed: invoke.is_some(),
        running,
        invoke: invoke.as_ref().map(MlxInvoke::display),
        port: inner.port.filter(|_| running),
        model: inner
            .model
            .clone()
            .filter(|_| running || inner.progress.is_some()),
        progress: inner.progress.clone(),
        log_tail: inner.log.clone(),
        install_hint: invoke.is_none().then(|| INSTALL_HINT.to_string()),
        curated: CURATED,
        keep: inner.keep,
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

fn read_output(handle: Arc<Mutex<MlxInner>>, stream: impl std::io::Read + Send + 'static) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            note_line(&mut handle.lock().expect("mlx"), &line);
        }
    });
}

pub fn start(
    ctx: &Shared,
    model: &str,
    port: Option<u16>,
    keep: bool,
) -> Result<MlxStatus, (u16, String)> {
    validate_hf_repo(model).map_err(|err| (400, err))?;
    let handle = ctx.mlx.clone();
    {
        let mut inner = handle.inner.lock().expect("mlx");
        if inner.running() {
            return Err((
                409,
                "an MLX server is already running. Stop it with `exeat mlx stop` first.".into(),
            ));
        }
        if discover(&mut inner).is_none() {
            return Err((400, INSTALL_HINT.to_string()));
        }
    }
    let port = match port {
        Some(0) => return Err((400, "port 0 is not a local server".into())),
        Some(port) => port,
        None => free_port().map_err(|err| (500, err))?,
    };
    let invoke = handle
        .inner
        .lock()
        .expect("mlx")
        .invoke
        .clone()
        .ok_or_else(|| (400, INSTALL_HINT.to_string()))?;
    let argv = build_argv(&invoke, model, port);
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Its own process group, so stop can signal the server and anything it
    // spawned, and so it is never a child of a sandbox.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|err| (500, format!("could not start {}: {err}", invoke.display())))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    {
        let mut inner = handle.inner.lock().expect("mlx");
        inner.child = Some(child);
        inner.port = Some(port);
        inner.model = Some(model.to_string());
        inner.progress = Some("starting".into());
        inner.log.clear();
        inner.owner = None;
        inner.keep = keep;
    }
    if let Some(stdout) = stdout {
        read_output(Arc::clone(&handle.inner), stdout);
    }
    if let Some(stderr) = stderr {
        read_output(Arc::clone(&handle.inner), stderr);
    }
    // The proxy may dial this one port and no other host port.
    let endpoint = LocalEndpoint::new(port, ServerKind::Openai);
    if crate::ollama::policy_port(&ctx.policy).is_some() {
        if let Err(err) = localserver::save(ctx, &endpoint) {
            let _ = stop(ctx);
            return Err((500, err));
        }
    }
    // Give the process a moment to fail on a bad argv before we report success.
    std::thread::sleep(Duration::from_millis(200));
    let report = status_of(&handle);
    if !report.running {
        let tail = report
            .log_tail
            .last()
            .cloned()
            .unwrap_or_else(|| "it exited at once".into());
        return Err((500, format!("MLX server exited: {tail}")));
    }
    Ok(report)
}

pub fn stop(ctx: &Shared) -> MlxStatus {
    let handle = ctx.mlx.clone();
    let child = {
        let mut inner = handle.inner.lock().expect("mlx");
        inner.owner = None;
        inner.child.take()
    };
    if let Some(mut child) = child {
        stop_child(&mut child);
    }
    let mut inner = handle.inner.lock().expect("mlx");
    inner.port = None;
    inner.progress = None;
    drop(inner);
    status_of(&handle)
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

/// A sandbox that uses the running MLX server owns it, unless it was
/// started with `--keep`. When that sandbox exits, the server stops.
pub fn note_session(ctx: &Shared, session: &str, port: u16) {
    let mut inner = ctx.mlx.inner.lock().expect("mlx");
    if !inner.running() || inner.keep {
        return;
    }
    if inner.port != Some(port) || inner.owner.is_some() {
        return;
    }
    inner.owner = Some(session.to_string());
}

pub fn session_ended(ctx: &Shared, session: &str) {
    let owns = {
        let inner = ctx.mlx.inner.lock().expect("mlx");
        inner.owner.as_deref() == Some(session)
    };
    if owns {
        let _ = stop(ctx);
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
    match start(ctx, body.model.trim(), body.port, body.keep) {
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
}
