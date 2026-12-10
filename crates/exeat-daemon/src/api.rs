use crate::backend::{Backend, Mount, SandboxSpec};
use crate::httpx::{json_response, text_response, write_response, HttpRequest, IoBuf};
use crate::state::{SandboxRecord, Shared};
use exeat_core::{guest_environment, GuestEndpoints, NAME};
use serde::Deserialize;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// Human API on localhost and the Unix socket. Approve and deny live here.
    Host,
    /// Sandbox control API. It can request an approval. It cannot grant one.
    Sandbox,
}

pub fn api_tcp_loop(
    listener: TcpListener,
    ctx: Arc<Shared>,
    surface: Surface,
    backend: Option<Arc<dyn Backend>>,
    shutdown: Arc<AtomicBool>,
) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                // BSD accept() inherits O_NONBLOCK from the listener. Linux does not.
                stream.set_nonblocking(false).ok();
                spawn(stream, Arc::clone(&ctx), surface, backend.clone())
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

pub fn api_unix_loop(
    listener: UnixListener,
    ctx: Arc<Shared>,
    surface: Surface,
    backend: Option<Arc<dyn Backend>>,
    shutdown: Arc<AtomicBool>,
) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).ok();
                spawn(stream, Arc::clone(&ctx), surface, backend.clone())
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

fn spawn<S>(stream: S, ctx: Arc<Shared>, surface: Surface, backend: Option<Arc<dyn Backend>>)
where
    S: Read + Write + Send + 'static,
{
    thread::spawn(move || {
        let _ = handle_stream(stream, ctx, surface, backend);
    });
}

pub(crate) fn drive_sandbox(stream: TcpStream, ctx: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = handle_stream(stream, ctx, Surface::Sandbox, None);
}

fn handle_stream<S: Read + Write>(
    mut stream: S,
    ctx: Arc<Shared>,
    surface: Surface,
    backend: Option<Arc<dyn Backend>>,
) -> std::io::Result<()> {
    let mut io = IoBuf::new(&mut stream);
    let request = match io.read_request() {
        Ok(request) => request,
        Err(_) => return Ok(()),
    };
    if request.method == "GET"
        && request.target.split('?').next() == Some("/v1/events")
        && surface == Surface::Host
    {
        return write_events(&mut stream, &ctx);
    }
    let response = route(&request, &ctx, surface, backend.as_ref());
    write_response(&mut stream, &response).ok();
    Ok(())
}

fn route(
    request: &HttpRequest,
    ctx: &Arc<Shared>,
    surface: Surface,
    backend: Option<&Arc<dyn Backend>>,
) -> crate::httpx::HttpResponse {
    let path = request.target.split('?').next().unwrap_or("/");
    match (request.method.as_str(), path, surface) {
        ("GET", "/v1/health", _) => health(ctx),
        ("GET", "/v1/approvals", Surface::Host) => {
            json_response(200, &json!({"approvals": ctx.broker.pending()}).to_string())
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/approvals/") && path.ends_with("/approve") =>
        {
            decide(ctx, request, path, true)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/approvals/") && path.ends_with("/deny") =>
        {
            decide(ctx, request, path, false)
        }
        ("GET", "/v1/audit", Surface::Host) => audit_body(ctx),
        ("GET", "/v1/decisions", Surface::Host) => recent_decisions(ctx, request),
        ("GET", "/v1/sessions", Surface::Host) => list_sessions(ctx),
        ("POST", "/v1/sessions", Surface::Host) => start_session(ctx, request, backend),
        ("GET", path, Surface::Host) if path.starts_with("/v1/sessions/") => {
            session_status(ctx, path)
        }
        ("POST", "/v1/sandbox/approvals", Surface::Sandbox) => sandbox_submit(ctx, request),
        ("GET", path, Surface::Sandbox)
            if path.starts_with("/v1/sandbox/approvals/") && path.ends_with("/wait") =>
        {
            sandbox_wait(ctx, path)
        }
        _ => text_response(404, "Not Found", "not found\n"),
    }
}

fn health(ctx: &Shared) -> crate::httpx::HttpResponse {
    let network = ctx.network.lock().expect("network").clone();
    let proxy = network
        .as_ref()
        .map(|net| format!("http://{}:{}", net.gateway, net.proxy_port));
    json_response(
        200,
        &json!({
            "ok": true,
            "name": NAME,
            "session": ctx.session.id,
            "proxy": proxy,
            "audit": ctx.audit.path(),
            "policy": ctx.policy.source,
            "socket": ctx.state_dir.join(exeat_core::brand::socket_file_name()),
            "net_mode": ctx.net_mode.lock().expect("mode").clone(),
            "backend": ctx.backend_name.lock().expect("backend").clone(),
            "warnings": ctx.warnings.lock().expect("warnings").clone(),
        })
        .to_string(),
    )
}

#[derive(Deserialize, Default)]
struct DecisionBody {
    #[serde(default)]
    always: bool,
}

fn decide(
    ctx: &Shared,
    request: &HttpRequest,
    path: &str,
    approve: bool,
) -> crate::httpx::HttpResponse {
    let id = path
        .trim_start_matches("/v1/approvals/")
        .trim_end_matches("/approve")
        .trim_end_matches("/deny")
        .trim_matches('/');
    let always = if request.body.is_empty() {
        false
    } else {
        serde_json::from_slice::<DecisionBody>(&request.body)
            .map(|body| body.always)
            .unwrap_or(false)
    };
    match ctx.broker.resolve(id, approve) {
        Ok(approval) => {
            if approve && always {
                if let Some(host) = &approval.host {
                    ctx.allow_host(host);
                }
            }
            let reason = if approve && always {
                "human approved; host allowed for this session"
            } else if approve {
                "human approved"
            } else {
                "human denied"
            };
            ctx.audit_approval(&approval, if approve { "approve" } else { "deny" }, reason);
            json_response(
                200,
                &serde_json::to_string(&approval).unwrap_or_else(|_| "{}".into()),
            )
        }
        Err(err) => json_response(409, &json!({"error": err}).to_string()),
    }
}

fn list_sessions(ctx: &Shared) -> crate::httpx::HttpResponse {
    let sessions: Vec<_> = ctx
        .sandboxes
        .lock()
        .expect("sandboxes")
        .values()
        .cloned()
        .collect();
    json_response(200, &json!({"sessions": sessions}).to_string())
}

fn recent_decisions(ctx: &Shared, request: &HttpRequest) -> crate::httpx::HttpResponse {
    let limit = query_value(&request.target, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let text = std::fs::read_to_string(ctx.audit.path()).unwrap_or_default();
    let mut events = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(event) = serde_json::from_str::<exeat_core::AuditEvent>(line) {
            if event.session == ctx.session.id {
                events.push(event);
            }
        }
    }
    let start = events.len().saturating_sub(limit);
    json_response(200, &json!({"decisions": &events[start..]}).to_string())
}

fn query_value<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let query = target.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn audit_body(ctx: &Shared) -> crate::httpx::HttpResponse {
    match std::fs::read_to_string(ctx.audit.path()) {
        Ok(text) => crate::httpx::HttpResponse {
            status: 200,
            reason: "OK".into(),
            headers: vec![("content-type".into(), "application/x-ndjson".into())],
            body: text.into_bytes(),
        },
        Err(_) => text_response(200, "OK", ""),
    }
}

#[derive(Deserialize)]
struct SandboxAsk {
    #[serde(default)]
    label: String,
    #[serde(default)]
    detail: String,
}

fn sandbox_submit(ctx: &Shared, request: &HttpRequest) -> crate::httpx::HttpResponse {
    let Ok(ask) = serde_json::from_slice::<SandboxAsk>(&request.body) else {
        return json_response(400, &json!({"error":"expected json"}).to_string());
    };
    let id = format!(
        "ap_{}",
        exeat_core::policy::random_token(6).unwrap_or_else(|_| "x".repeat(12))
    );
    let approval = exeat_core::Approval {
        id: id.clone(),
        session_id: ctx.session.id.clone(),
        sandbox_id: ctx.sandbox_id(),
        label: if ask.label.is_empty() {
            "command".into()
        } else {
            ask.label
        },
        detail: ask.detail,
        created: chrono::Utc::now().to_rfc3339(),
        state: exeat_core::ApprovalState::Pending,
        host: None,
        expires: Some((chrono::Utc::now() + ctx.approval_timeout).to_rfc3339()),
    };
    ctx.broker.submit(approval.clone());
    ctx.publish_approval(&approval);
    json_response(200, &json!({"id": id, "state": "pending"}).to_string())
}

fn sandbox_wait(ctx: &Shared, path: &str) -> crate::httpx::HttpResponse {
    let id = path
        .trim_start_matches("/v1/sandbox/approvals/")
        .trim_end_matches("/wait")
        .trim_matches('/');
    match ctx.broker.wait(id, ctx.approval_timeout) {
        Ok(state) => json_response(
            200,
            &json!({"id": id, "state": format!("{state:?}").to_ascii_lowercase()}).to_string(),
        ),
        Err(err) => {
            if let Some(expired) = ctx.broker.get(id) {
                ctx.publish_approval(&expired);
            }
            json_response(408, &json!({"error": err}).to_string())
        }
    }
}

#[derive(Deserialize)]
struct SessionBody {
    #[serde(default)]
    agent: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    mounts: Vec<MountBody>,
}

#[derive(Deserialize)]
struct MountBody {
    source: String,
    target: String,
    #[serde(default)]
    readonly: bool,
}

fn start_session(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    backend: Option<&Arc<dyn Backend>>,
) -> crate::httpx::HttpResponse {
    let Some(backend) = backend else {
        return json_response(503, &json!({"error":"no container backend"}).to_string());
    };
    let body: SessionBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return json_response(400, &json!({"error": err.to_string()}).to_string()),
    };
    let (image, command) = if !body.agent.is_empty() {
        let Some(agent) = ctx.policy.agent(&body.agent) else {
            return json_response(
                404,
                &json!({"error": format!("unknown agent '{}'", body.agent)}).to_string(),
            );
        };
        if agent.image.is_empty() || agent.command.is_empty() {
            return json_response(
                400,
                &json!({"error": "agent profile needs image and command"}).to_string(),
            );
        }
        let mut command = agent.command.clone();
        command.extend(body.command);
        (agent.image.clone(), command)
    } else {
        (body.image, body.command)
    };
    if image.is_empty() || command.is_empty() {
        return json_response(
            400,
            &json!({"error":"image and command are required"}).to_string(),
        );
    }
    let network = ctx.network.lock().expect("network").clone();
    let Some(network) = network else {
        return json_response(503, &json!({"error":"network is not prepared"}).to_string());
    };
    let proxy = format!("http://{}:{}", network.gateway, network.proxy_port);
    let control = format!("http://{}:{}", network.gateway, network.control_port);
    let ca_file = format!("/tmp/{NAME}-ca.crt");
    let mut env: Vec<(String, String)> = guest_environment(
        &ctx.policy,
        &ctx.session,
        &GuestEndpoints {
            http_proxy: &proxy,
            ca_file: &ca_file,
            control_url: &control,
        },
    )
    .into_iter()
    .collect();
    env.push(("HOME".into(), "/tmp".into()));
    env.push(("GIT_TERMINAL_PROMPT".into(), "0".into()));
    let mut mounts = vec![Mount {
        source: ctx.state_dir.join("ca.crt"),
        target: format!("/run/{NAME}/ca.crt"),
        readonly: true,
    }];
    let command = wrap_command(&command);
    for mount in body.mounts {
        mounts.push(Mount {
            source: PathBuf::from(mount.source),
            target: mount.target,
            readonly: mount.readonly,
        });
    }
    let id = format!(
        "sbx_{}",
        exeat_core::policy::random_token(4).unwrap_or_else(|_| "demo".into())
    );
    let exit_file = ctx.state_dir.join(format!("{id}.exit"));
    let _ = std::fs::write(&exit_file, b"");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&exit_file, std::fs::Permissions::from_mode(0o600));
    }
    mounts.push(Mount {
        source: exit_file.clone(),
        target: "/run/exeat/exit".into(),
        readonly: false,
    });
    let sandbox_name = format!("{NAME}-{id}");
    if backend.name() == "container" {
        let hosts = ctx.state_dir.join("hosts");
        let _ = std::fs::write(
            &hosts,
            format!(
                "127.0.0.1 localhost {sandbox_name}\n203.0.113.10 host.docker.internal gateway.docker.internal host.containers.internal host.container.internal\n"
            ),
        );
        mounts.push(Mount {
            source: hosts,
            target: "/etc/hosts".into(),
            readonly: true,
        });
    }
    let spec = SandboxSpec {
        name: sandbox_name,
        image,
        network: network.name.clone(),
        dns: Some(network.gateway.clone()),
        env,
        mounts,
        command,
        forbidden_substrings: ctx.secrets.needles(),
    };
    let container_id = match backend.run(&spec) {
        Ok(id) => id,
        Err(err) => return json_response(500, &json!({"error": err.to_string()}).to_string()),
    };
    let log_path = ctx.state_dir.join(format!("{id}.log"));
    let mut logs = match backend.logs_to_file(&container_id, &log_path) {
        Ok(child) => child,
        Err(err) => return json_response(500, &json!({"error": err.to_string()}).to_string()),
    };
    let record = SandboxRecord {
        id: id.clone(),
        container_id: container_id.clone(),
        status: "running".into(),
        exit_code: None,
        log_path: log_path.display().to_string(),
        agent: if body.agent.is_empty() {
            None
        } else {
            Some(body.agent.clone())
        },
    };
    ctx.sandboxes
        .lock()
        .expect("sandboxes")
        .insert(id.clone(), record.clone());
    *ctx.active_sandbox.lock().expect("sandbox") = Some(id.clone());
    let wait_ctx = Arc::clone(ctx);
    let wait_backend = Arc::clone(backend);
    let wait_id = id.clone();
    let wait_container = container_id.clone();
    let exit_path = exit_file;
    thread::spawn(move || {
        let waited = wait_backend.wait(&wait_container);
        let _ = logs.kill();
        let _ = logs.wait();
        let code = resolve_exit(read_exit_file(&exit_path), waited.ok());
        mark_exited(&wait_ctx, &wait_id, Some(code));
        let _ = wait_backend.remove(&wait_container);
    });
    json_response(
        200,
        &serde_json::to_string(&record).unwrap_or_else(|_| "{}".into()),
    )
}

fn session_status(ctx: &Shared, path: &str) -> crate::httpx::HttpResponse {
    let id = path.trim_start_matches("/v1/sessions/").trim_matches('/');
    match ctx.sandboxes.lock().expect("sandboxes").get(id) {
        Some(record) => json_response(
            200,
            &serde_json::to_string(record).unwrap_or_else(|_| "{}".into()),
        ),
        None => json_response(404, &json!({"error":"no such session"}).to_string()),
    }
}

fn write_events<S: Write>(stream: &mut S, ctx: &Shared) -> std::io::Result<()> {
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
    )?;
    stream.flush()?;
    let rx = ctx.events.subscribe();
    loop {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(line) => {
                stream.write_all(b"data: ")?;
                stream.write_all(line.as_bytes())?;
                stream.write_all(b"\n\n")?;
                stream.flush()?;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                stream.write_all(b": keepalive\n\n")?;
                stream.flush()?;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

pub fn wrap_command(command: &[String]) -> Vec<String> {
    let script =
        "code=0; \"$@\" || code=$?; printf '%s\\n' \"$code\" > /run/exeat/exit; exit \"$code\"";
    let mut wrapped = vec!["sh".into(), "-c".into(), script.into(), "exeat-run".into()];
    wrapped.extend(command.iter().cloned());
    wrapped
}

pub fn resolve_exit(file_code: Option<i32>, runtime: Option<i32>) -> i32 {
    file_code.or(runtime).unwrap_or(1)
}

fn read_exit_file(path: &std::path::Path) -> Option<i32> {
    let text = std::fs::read_to_string(path).ok()?;
    text.trim().parse().ok()
}

pub fn mark_exited(ctx: &Shared, id: &str, code: Option<i32>) {
    if let Some(record) = ctx.sandboxes.lock().expect("sandboxes").get_mut(id) {
        record.status = "exited".into();
        record.exit_code = code;
    }
    let mut active = ctx.active_sandbox.lock().expect("sandbox");
    if active.as_deref() == Some(id) {
        *active = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_exit_status_is_a_failure() {
        assert_eq!(resolve_exit(Some(3), None), 3);
        assert_eq!(resolve_exit(Some(0), Some(9)), 0);
        assert_eq!(resolve_exit(None, Some(0)), 0);
        assert_eq!(resolve_exit(None, None), 1);
        let wrapped = wrap_command(&["sh".into(), "-c".into(), "exit 3".into()]);
        assert_eq!(wrapped[0], "sh");
        assert!(wrapped[2].contains("/run/exeat/exit"));
        assert_eq!(wrapped[4], "sh");
        assert_eq!(wrapped[6], "exit 3");
    }
}
