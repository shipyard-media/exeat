use crate::backend::{Backend, Mount, SandboxSpec};
use crate::httpx::{json_response, text_response, write_response, HttpRequest, IoBuf};
use crate::state::{SandboxRecord, Shared, WaitEvent};
use exeat_core::{GuestEndpoints, NAME};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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
            Ok((stream, peer)) => {
                // BSD accept() inherits O_NONBLOCK from the listener. Linux does not.
                stream.set_nonblocking(false).ok();
                let sandbox = ctx.sandbox_for_ip(&peer.ip().to_string());
                spawn(
                    stream,
                    Arc::clone(&ctx),
                    surface,
                    backend.clone(),
                    sandbox,
                    false,
                    surface == Surface::Host,
                )
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

/// `host_socket` is the daemon socket (`~/.exeat/exeat.sock`). Egress is
/// served only there, not on the sandbox control socket.
pub fn api_unix_loop(
    listener: UnixListener,
    ctx: Arc<Shared>,
    surface: Surface,
    backend: Option<Arc<dyn Backend>>,
    shutdown: Arc<AtomicBool>,
    host_socket: bool,
) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).ok();
                spawn(
                    stream,
                    Arc::clone(&ctx),
                    surface,
                    backend.clone(),
                    None,
                    host_socket && surface == Surface::Host,
                    false,
                )
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

fn spawn<S>(
    stream: S,
    ctx: Arc<Shared>,
    surface: Surface,
    backend: Option<Arc<dyn Backend>>,
    sandbox: Option<String>,
    egress: bool,
    check_host: bool,
) where
    S: Read + Write + Send + 'static,
{
    thread::spawn(move || {
        crate::source::set(sandbox);
        let _ = handle_stream(stream, ctx, surface, backend, egress, check_host);
        crate::source::set(None);
    });
}

pub(crate) fn drive_sandbox(stream: TcpStream, ctx: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = handle_stream(stream, ctx, Surface::Sandbox, None, false, false);
}

fn handle_stream<S: Read + Write>(
    mut stream: S,
    ctx: Arc<Shared>,
    surface: Surface,
    backend: Option<Arc<dyn Backend>>,
    egress: bool,
    check_host: bool,
) -> std::io::Result<()> {
    let request = {
        let mut io = IoBuf::new(&mut stream);
        match io.read_request() {
            Ok(request) => request,
            Err(_) => return Ok(()),
        }
    };
    // Egress is decided before the host-API Origin check. A TCP listener,
    // including one whose peer address is a registered sandbox, answers 404.
    // It does not answer 403, which would admit the route exists.
    if is_egress_target(&request.target) {
        if egress {
            if let Some(refusal) = crate::people::refuse_owner_egress(&request) {
                write_response(&mut stream, &refusal).ok();
            } else if crate::github_egress::is_target(&request.target) {
                crate::github_egress::handle(&mut stream, &request, &ctx);
            } else if crate::google_egress::is_target(&request.target) {
                crate::google_egress::handle(&mut stream, &request, &ctx);
            } else if crate::mcp_remote::is_target(&request.target) {
                crate::mcp_remote::handle(&mut stream, &request, &ctx);
            } else {
                crate::egress::handle(&mut stream, &request, &ctx);
            }
        } else {
            write_response(&mut stream, &text_response(404, "Not Found", "not found\n")).ok();
        }
        return Ok(());
    }
    if check_host {
        if let Some(rejection) = reject_browser_request(&ctx, &request) {
            write_response(&mut stream, &rejection).ok();
            return Ok(());
        }
    }
    if surface == Surface::Host {
        if let Some(refusal) = crate::people::refuse_member(&ctx, &request) {
            write_response(&mut stream, &refusal).ok();
            return Ok(());
        }
    }
    if request.method == "GET"
        && request.target.split('?').next() == Some("/v1/events")
        && surface == Surface::Host
    {
        let person = crate::people::of_request(&request);
        return write_events(&mut stream, &ctx, person.as_deref());
    }
    if surface == Surface::Host {
        if let Some(id) = crate::browser::live_id(&request) {
            return crate::browser::live(&mut stream, &ctx, &request, id, backend.as_ref());
        }
    }
    let response = route(&request, &ctx, surface, backend.as_ref());
    write_response(&mut stream, &response).ok();
    Ok(())
}

fn is_egress_target(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or(target);
    path == "/v1/egress" || path.starts_with("/v1/egress/")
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
        ("GET", "/v1/approvals", Surface::Host) => list_approvals(ctx, request),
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
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/approvals/") && path.ends_with("/secret") =>
        {
            let id = path
                .trim_start_matches("/v1/approvals/")
                .trim_end_matches("/secret");
            crate::vault::api::answer_response(ctx, request, id)
        }
        ("GET", "/v1/vault", Surface::Host) => {
            crate::vault::api::list_response(ctx, crate::people::of_request(request).as_deref())
        }
        ("POST", "/v1/vault/key", Surface::Host) => crate::vault::api::key_response(ctx),
        ("PUT", path, Surface::Host) if crate::vault::api::id_in(path).is_some() => {
            let id = crate::vault::api::id_in(path).unwrap_or_default();
            crate::vault::api::replace_response(ctx, request, id)
        }
        ("DELETE", path, Surface::Host) if crate::vault::api::id_in(path).is_some() => {
            let id = crate::vault::api::id_in(path).unwrap_or_default();
            crate::vault::api::delete_response(ctx, request, id)
        }
        ("GET", "/v1/audit", Surface::Host) => audit_body(ctx),
        ("GET", "/v1/sites", Surface::Host) => crate::sites::list_response(ctx),
        (_, path, Surface::Host)
            if path.starts_with("/v1/access") && crate::people::of_request(request).is_some() =>
        {
            crate::people::owner_only("change what the policy leaves to the person")
        }
        ("GET", "/v1/access", Surface::Host) => crate::access::get_response(ctx),
        ("PUT", "/v1/access/new-sites", Surface::Host) => {
            crate::access::set_new_sites_response(ctx, request)
        }
        ("POST", path, Surface::Host) if path.starts_with("/v1/access/clients/") => {
            crate::access::add_response(ctx, request, path)
        }
        ("DELETE", path, Surface::Host) if path.starts_with("/v1/access/clients/") => {
            crate::access::clear_response(ctx, path)
        }
        ("DELETE", path, Surface::Host)
            if (path.starts_with("/v1/sites/") || path.starts_with("/v1/installs/"))
                && crate::people::of_request(request).is_some() =>
        {
            crate::people::owner_only("change the allowed sites and installs")
        }
        ("PUT", "/v1/usage/limit", Surface::Host) | ("POST", "/v1/usage/raise", Surface::Host)
            if crate::people::of_request(request).is_some() =>
        {
            crate::people::owner_only("change the family's daily limit")
        }
        (_, path, Surface::Host)
            if path.starts_with("/v1/connections")
                && crate::people::of_request(request).is_some() =>
        {
            crate::people::owner_only("use or change the GitHub connection")
        }
        ("DELETE", path, Surface::Host) if path.starts_with("/v1/sites/") => {
            crate::sites::remove_response(ctx, path)
        }
        ("GET", "/v1/installs", Surface::Host) => crate::installs::list_response(ctx),
        ("DELETE", path, Surface::Host) if path.starts_with("/v1/installs/") => {
            crate::installs::remove_response(ctx, path, backend)
        }
        ("GET", "/v1/decisions", Surface::Host) => recent_decisions(ctx, request),
        ("GET", "/v1/sessions", Surface::Host) => {
            list_sessions(ctx, crate::people::of_request(request))
        }
        ("POST", "/v1/sessions", Surface::Host) => start_session(ctx, request, backend),
        ("POST", "/v1/runs", Surface::Host) => start_run(ctx, request, backend),
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/stop") =>
        {
            stop_session(ctx, path, backend)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/message") =>
        {
            crate::waiting::message_response(ctx, request, path)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/exec") =>
        {
            exec_session(ctx, request, path, backend)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/browser") =>
        {
            let id = path
                .trim_start_matches("/v1/sessions/")
                .trim_end_matches("/browser");
            crate::browser::ask(ctx, request, id, backend)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/browser/input") =>
        {
            let id = path
                .trim_start_matches("/v1/sessions/")
                .trim_end_matches("/browser/input");
            crate::browser::input(ctx, request, id)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/browser/type") =>
        {
            let id = path
                .trim_start_matches("/v1/sessions/")
                .trim_end_matches("/browser/type");
            crate::browser::type_text(ctx, request, id)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/install") =>
        {
            install_session(ctx, request, path, backend)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/sites") =>
        {
            ask_sites(ctx, request, path)
        }
        ("POST", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/secret") =>
        {
            let id = path
                .trim_start_matches("/v1/sessions/")
                .trim_end_matches("/secret");
            let _running = ExecGuard::new(ctx, id);
            crate::vault::api::site_response(ctx, request, id)
        }
        ("GET", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/secrets") =>
        {
            let id = path
                .trim_start_matches("/v1/sessions/")
                .trim_end_matches("/secrets");
            crate::vault::api::names_response(ctx, id)
        }
        ("GET", "/v1/stats", Surface::Host) => crate::stats::stats_response(ctx, request),
        ("GET", "/v1/usage", Surface::Host) => {
            crate::usage::usage_response(ctx, crate::people::of_request(request))
        }
        ("PUT", "/v1/usage/limit", Surface::Host) => crate::usage::set_limit_response(ctx, request),
        ("POST", "/v1/usage/raise", Surface::Host) => crate::usage::raise_response(ctx, request),
        ("GET", "/v1/setup", Surface::Host) => {
            crate::setup::setup_response(ctx, backend, crate::people::of_request(request))
        }
        ("GET", "/v1/addons", Surface::Host) => {
            crate::addons::list_response(ctx, backend, crate::people::of_request(request))
        }
        ("POST", "/v1/addons", Surface::Host) => crate::addons::add_response(ctx, request, backend),
        ("PUT", "/v1/addons/automatic-updates", Surface::Host) => {
            crate::toolupdates::set_response(ctx, request)
        }
        ("POST", path, Surface::Host) if crate::addons::name_in_path(path, "/update").is_some() => {
            crate::addons::update_response(
                ctx,
                crate::addons::name_in_path(path, "/update").unwrap_or_default(),
                backend,
            )
        }
        ("DELETE", path, Surface::Host) if crate::addons::name_in_path(path, "").is_some() => {
            crate::addons::remove_response(
                ctx,
                crate::addons::name_in_path(path, "").unwrap_or_default(),
                backend,
            )
        }
        ("GET", path, Surface::Host)
            if matches!(crate::signin::parse_path(path), Some((_, None))) =>
        {
            let (agent, _) = crate::signin::parse_path(path).unwrap_or_default();
            let person = crate::people::of_request(request);
            crate::signin::status_response(ctx, person.as_deref(), agent)
        }
        ("POST", path, Surface::Host)
            if matches!(crate::signin::parse_path(path), Some((_, None))) =>
        {
            let (agent, _) = crate::signin::parse_path(path).unwrap_or_default();
            crate::signin::sign_in_response(ctx, request, agent, backend)
        }
        ("DELETE", path, Surface::Host)
            if matches!(crate::signin::parse_path(path), Some((_, Some(_)))) =>
        {
            let (agent, method) = crate::signin::parse_path(path).unwrap_or_default();
            crate::signin::sign_out_response(ctx, request, agent, method.unwrap_or_default())
        }
        (_, path, Surface::Host)
            if (path == "/v1/keys" || path.starts_with("/v1/keys/"))
                && crate::people::of_request(request).is_some() =>
        {
            crate::people::owner_only("see or change the saved keys")
        }
        // Owner only: `people::refuse_member` answers anyone else.
        ("DELETE", path, Surface::Host) if crate::people::parse_path(path).is_some() => {
            crate::people::forget_response(
                ctx,
                crate::people::parse_path(path).unwrap_or_default(),
                backend,
            )
        }
        ("GET", "/v1/keys", Surface::Host) => crate::signin::keys_response(ctx),
        ("PUT", path, Surface::Host) if crate::signin::parse_key_path(path).is_some() => {
            crate::signin::save_key_response(
                ctx,
                request,
                crate::signin::parse_key_path(path).unwrap_or_default(),
            )
        }
        ("DELETE", path, Surface::Host) if crate::signin::parse_key_path(path).is_some() => {
            crate::signin::remove_key_response(
                ctx,
                crate::signin::parse_key_path(path).unwrap_or_default(),
            )
        }
        ("GET", "/v1/ollama", Surface::Host) => json_response(
            200,
            &serde_json::to_string(&crate::ollama::status(&ctx.policy))
                .unwrap_or_else(|_| "{}".into()),
        ),
        ("GET", "/v1/local-server", Surface::Host) => crate::localserver::status_response(ctx),
        ("POST", "/v1/local-server", Surface::Host) => {
            crate::localserver::set_response(ctx, request)
        }
        ("POST", "/v1/local-server/clear", Surface::Host) => {
            crate::localserver::clear_response(ctx)
        }
        ("GET", "/v1/mlx", Surface::Host) => crate::mlx::status_response(ctx),
        ("POST", "/v1/mlx/start", Surface::Host) => crate::mlx::start_response(ctx, request),
        ("POST", "/v1/mlx/stop", Surface::Host) => crate::mlx::stop_response(ctx),
        ("GET", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/log") =>
        {
            session_log(ctx, request)
        }
        ("DELETE", path, Surface::Host)
            if path.starts_with("/v1/sessions/") && path.ends_with("/log") =>
        {
            remove_session_log(ctx, path)
        }
        ("GET", path, Surface::Host) if path.starts_with("/v1/sessions/") => {
            session_status(ctx, path)
        }
        (method, path, Surface::Host) if crate::mcp_remote::is_connections_path(path) => {
            crate::mcp_remote::connections_route(ctx, method, path, &request.body)
        }
        (method, path, Surface::Host) if path.starts_with("/v1/connections") => {
            crate::google::connections_route(ctx, method, path, &request.body).unwrap_or_else(
                || crate::github::connections_route(ctx, method, path, &request.body),
            )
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

/// The host TCP API is not for a browser. A present Origin that is not the
/// string `null` is rejected, and Host must be loopback (with this API's port
/// when a port is written).
fn reject_browser_request(
    ctx: &Shared,
    request: &HttpRequest,
) -> Option<crate::httpx::HttpResponse> {
    if let Some(origin) = request.header("origin") {
        if !origin.is_empty() && !origin.eq_ignore_ascii_case("null") {
            return Some(text_response(
                403,
                "Forbidden",
                "a browser origin is not allowed on the host API\n",
            ));
        }
    }
    let Some(host) = request.header("host") else {
        return Some(text_response(
            400,
            "Bad Request",
            "host must be 127.0.0.1 or localhost\n",
        ));
    };
    let api_port = *ctx.host_api_port.lock().expect("api port");
    if host_is_this_api(host, api_port) {
        None
    } else {
        Some(text_response(
            403,
            "Forbidden",
            "host must be 127.0.0.1:<port> or localhost:<port>\n",
        ))
    }
}

fn host_is_this_api(host: &str, api_port: Option<u16>) -> bool {
    let host = host.trim();
    if host.starts_with('[') {
        return false;
    }
    let (name, given) = match host.rsplit_once(':') {
        Some((name, port)) if !name.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (name, Some(port))
        }
        _ => (host, None),
    };
    if name != "127.0.0.1" && !name.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match (given, api_port) {
        (None, _) => true,
        (Some(text), Some(port)) => text.parse::<u16>().ok() == Some(port),
        (Some(_), None) => false,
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
            "capabilities": ["egress.v1", "mcp_bridge", "github_egress", "search_egress", "subscription_login", "google_egress", "mcp_egress", "person_sign_in", "access", "vault", "waiting_sessions"],
            "egress": {
                "providers": crate::egress::configured_providers(ctx),
                "clients": crate::access::client_providers(ctx),
            },
        })
        .to_string(),
    )
}

#[derive(Deserialize, Default)]
struct DecisionBody {
    #[serde(default)]
    always: bool,
    /// For an install: every new sandbox starts with this software.
    #[serde(default)]
    every: bool,
}

/// Whose an approval is: its sandbox's person, or the owner's (None) when it
/// came from no sandbox or one started before people.
pub(crate) fn approval_person(ctx: &Shared, approval: &exeat_core::Approval) -> Option<String> {
    approval
        .sandbox_id
        .as_deref()
        .and_then(|sandbox| ctx.sandbox_person(sandbox))
}

/// `GET /v1/approvals`: only the asking person's own, each naming its person
/// (`person`, absent for the owner's), so one family member never sees what
/// another's agent asked.
fn list_approvals(ctx: &Shared, request: &HttpRequest) -> crate::httpx::HttpResponse {
    let me = crate::people::of_request(request);
    let list: Vec<serde_json::Value> = ctx
        .broker
        .pending()
        .into_iter()
        .filter_map(|approval| {
            let person = approval_person(ctx, &approval);
            if person != me {
                return None;
            }
            let mut value = serde_json::to_value(&approval).ok()?;
            if let Some(p) = person {
                value["person"] = json!(p);
            }
            Some(value)
        })
        .collect();
    json_response(200, &json!({ "approvals": list }).to_string())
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
    let me = crate::people::of_request(request);
    // Someone else's approval is answered only by them; to anyone else it
    // isn't there.
    if ctx
        .broker
        .get(id)
        .is_some_and(|approval| approval_person(ctx, &approval) != me)
    {
        return json_response(404, &json!({"error": "approval not found"}).to_string());
    }
    // "Always Allow" changes the household's lists, which stay the owner's:
    // a family member's "always" answers this once.
    let DecisionBody { always, every } = if me.is_some() || request.body.is_empty() {
        DecisionBody::default()
    } else {
        serde_json::from_slice(&request.body).unwrap_or_default()
    };
    // A yes to a secret is only ever this one yes: what it allows is on its
    // card, and one that has to be typed can't be given without typing it.
    if let Some(asked) = ctx.broker.get(id).filter(|a| approve && a.secret.is_some()) {
        return match crate::vault::api::settle(ctx, &asked, None) {
            Ok(approval) => json_response(
                200,
                &serde_json::to_string(&approval).unwrap_or_else(|_| "{}".into()),
            ),
            Err(response) => response,
        };
    }
    // The install looks for "every" as soon as it wakes, so the answer is
    // marked in progress before `resolve` and finished after the promise.
    ctx.kept.begin_answer(id);
    match ctx.broker.resolve(id, approve) {
        Ok(approval) => {
            // Only an install the card said could be kept, and only after
            // the answer went through.
            if approve
                && every
                && approval
                    .install
                    .as_ref()
                    .is_some_and(|install| install.every)
            {
                ctx.kept.promise(id);
            }
            ctx.kept.finish_answer(id);
            let mut site_saved = None;
            if approval.asked_sites().next().is_some() {
                // An ask about unlisted sites: the answer covers the rest
                // of that run, and "always" adds them to the list.
                for site in approval.asked_sites() {
                    if let Some(sandbox) = &approval.sandbox_id {
                        ctx.sites.remember(sandbox, site, approve);
                    }
                    if approve && always {
                        let saved = ctx.sites.allow(site);
                        if !matches!(site_saved, Some(Err(_))) {
                            site_saved = Some(saved);
                        }
                    }
                }
            } else if let Some(install) = &approval.install {
                // "Always Allow" on an install: that kind goes ahead
                // without asking from then on.
                if approve && always {
                    if let Err(err) = ctx.installs.allow(&install.kind) {
                        ctx.warn(format!("could not save the allowed install: {err}"));
                    }
                }
            } else if approve && always {
                if let Some(host) = &approval.host {
                    ctx.allow_host(host);
                }
            }
            if let Some(Err(err)) = &site_saved {
                ctx.warn(format!("could not save the allowed site: {err}"));
            }
            let reason = if matches!(site_saved, Some(Ok(()))) {
                "human approved; site added to the allowed sites"
            } else if approve && always && approval.install.is_some() {
                "human approved; this kind of install is always allowed"
            } else if approve && always && approval.asked_sites().next().is_none() {
                "human approved; host allowed for this session"
            } else if approve {
                "human approved"
            } else {
                "human denied"
            };
            ctx.audit_approval(&approval, if approve { "approve" } else { "deny" }, reason);
            // Every client sees the answer once: another device takes its card down, the
            // agent loop records it as approved or denied rather than as unanswered, and a
            // client waiting on the approval can count the command's time again.
            ctx.publish_approval(&approval);
            json_response(
                200,
                &serde_json::to_string(&approval).unwrap_or_else(|_| "{}".into()),
            )
        }
        Err(err) => {
            ctx.kept.finish_answer(id);
            json_response(409, &json!({"error": err}).to_string())
        }
    }
}

/// A session record as the API shows it, with `last_line`: the latest
/// line the sandbox printed, read from the end of its log and cleaned.
fn session_json(record: &SandboxRecord, secrets: &[String]) -> serde_json::Value {
    let mut value = serde_json::to_value(record).unwrap_or_else(|_| json!({}));
    if let Some(line) = crate::logtail::last_line(std::path::Path::new(&record.log_path), secrets) {
        value["last_line"] = json!(line);
    }
    value
}

/// `person`: a family member sees only their own sandboxes.
fn list_sessions(ctx: &Shared, person: Option<String>) -> crate::httpx::HttpResponse {
    let questions = ctx.questions.lock().expect("questions").clone();
    let waiting: BTreeSet<String> = ctx
        .waiting
        .lock()
        .expect("waiting")
        .keys()
        .cloned()
        .collect();
    let records: Vec<SandboxRecord> = ctx
        .sandboxes
        .lock()
        .expect("sandboxes")
        .values()
        .filter(|record| person.is_none() || record.person == person)
        .filter(|record| !questions.contains(&record.id) && !waiting.contains(&record.id))
        .cloned()
        .collect();
    let secrets = ctx.secrets.needles();
    let sessions: Vec<_> = records
        .iter()
        .map(|record| session_json(record, &secrets))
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

pub(crate) fn query_value<'a>(target: &'a str, key: &str) -> Option<&'a str> {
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
        sandbox_id: crate::source::current(),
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
        push: None,
        pull_request: None,
        site: None,
        sites: Vec::new(),
        page: None,
        install: None,
        secret: None,
    };
    ctx.broker.submit(approval.clone());
    ctx.audit_approval(&approval, "ask", "sandbox asked for approval");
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
                if expired.state == exeat_core::ApprovalState::Expired {
                    ctx.audit_approval(&expired, "deny", "approval expired");
                }
                ctx.publish_approval(&expired);
            }
            json_response(408, &json!({"error": err}).to_string())
        }
    }
}

#[derive(Deserialize, Default)]
struct SessionBody {
    /// The family member the sandbox works for, from `X-Exeat-Person`, never
    /// from the body.
    #[serde(skip)]
    person: Option<String>,
    /// A toolbox folder in place of the project's own (`install_apart`).
    #[serde(skip)]
    toolbox: Option<PathBuf>,
    /// A sandbox that is up: start one beside it for its browser, and leave
    /// everything else out. It gets the same image and the same answers about
    /// sites, and no project folder, toolbox or key.
    #[serde(default)]
    browser_of: String,
    /// The commands are a coding job's, which builds and tests.
    #[serde(default)]
    job: bool,
    /// One with this many megabytes of memory was too small.
    #[serde(default)]
    more_than: Option<u64>,
    #[serde(default)]
    agent: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    mounts: Vec<MountBody>,
    /// Host folder mounted writable at the sandbox's working directory.
    #[serde(default)]
    project: String,
    /// Local model name for an Ollama agent.
    #[serde(default)]
    model: String,
    /// A task for the agent to run without a terminal. It follows the
    /// profile's `prompt_args` as one argument.
    #[serde(default)]
    prompt: String,
    /// Alias of `prompt`, used only when `prompt` is empty.
    #[serde(default)]
    task: String,
    /// One of the agent's `auth` secrets by id, to use it rather than the
    /// first one the host has (`exeat run --auth anthropic claude`).
    #[serde(default)]
    auth: String,
    /// A local model tag: run the agent (`codex`, `claude`, `grok`;
    /// Codex when none) against the local model, with no credential.
    /// The name is historical; the model can come from Ollama or from
    /// `local_server`.
    #[serde(default)]
    ollama_model: String,
    /// `http://127.0.0.1:<port>` for this run. Empty uses the saved server,
    /// or Ollama at the policy port.
    #[serde(default)]
    local_server: String,
    /// `ollama`, `lmstudio`, or `openai`. Empty infers from the port.
    #[serde(default)]
    server_kind: String,
    /// IANA timezone for the sandbox (`America/Los_Angeles`). Empty uses
    /// the host zone. `TZ` is accepted as an alias.
    #[serde(default, alias = "TZ")]
    tz: String,
    /// Host Unix socket mounted at `/run/exeat/mcp-bridge.sock`.
    #[serde(default)]
    mcp_bridge_socket: String,
    /// MCP server name registered for `agy`. Empty means `mcp_bridge`.
    #[serde(default)]
    mcp_bridge_name: String,
    /// Start the unmodified CLI's headless subscription login instead of a
    /// coding turn (`agy login --no-browser`, `claude auth login --claudeai`).
    #[serde(default)]
    login: bool,
    /// Ask the tool which models it has (`plan_models`) instead of starting
    /// a coding turn. Only exeat itself does.
    #[serde(skip)]
    question: bool,
    /// Start the agent now and give it its task later, once, with
    /// `POST /v1/sessions/{id}/message` (`crate::waiting`).
    #[serde(default)]
    waits: bool,
}

/// Where the project folder appears inside the sandbox. It is also the
/// working directory, so the backends leave out their `/work` tmpfs.
pub const PROJECT_TARGET: &str = "/work";

/// A project folder the sandbox may edit: an existing directory that is not
/// `/`, not the home folder, and neither holds nor sits inside the exeat
/// state directory (which holds the real keys).
pub fn validate_project(project: &str, state_dir: &std::path::Path) -> Result<PathBuf, String> {
    if project.trim().is_empty() {
        return Err("choose a project folder".into());
    }
    let path = PathBuf::from(project);
    if !path.is_absolute() {
        return Err(format!("project folder {project} is not an absolute path"));
    }
    let Ok(canonical) = path.canonicalize() else {
        return Err(format!("project folder {project} does not exist"));
    };
    if !canonical.is_dir() {
        return Err(format!("{project} is not a folder"));
    }
    if canonical.parent().is_none() {
        return Err("the root folder cannot be a project".into());
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        if home.canonicalize().ok().as_deref() == Some(canonical.as_path()) {
            return Err(
                "your home folder cannot be a project; choose the repository folder".into(),
            );
        }
    }
    let state = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.to_path_buf());
    if state.starts_with(&canonical) || canonical.starts_with(&state) {
        return Err(format!(
            "{} holds the exeat state directory and its keys; choose the repository folder",
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Model names go on the agent's command line, so only plain names pass.
pub fn validate_model(model: &str) -> Result<(), String> {
    let ok = !model.is_empty()
        && model.len() <= 128
        && model
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/@-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(format!("'{model}' is not a model name such as llama3.1:8b"))
    }
}

/// Longest task accepted, in bytes.
pub const MAX_PROMPT_BYTES: usize = 8 * 1024;

/// A task is one argv element: not empty, at most 8 KiB, no NUL, and not
/// starting with `-` (the agent would read it as an option). It may not
/// contain a real key: argv is visible to `ps` in the sandbox.
pub fn validate_prompt(prompt: &str, secrets: &[String]) -> Result<(), String> {
    if prompt.trim().is_empty() {
        return Err("describe the task for the agent".into());
    }
    if prompt.len() > MAX_PROMPT_BYTES {
        return Err(format!(
            "the task is {} bytes; the limit is {MAX_PROMPT_BYTES}",
            prompt.len()
        ));
    }
    if prompt.contains('\0') {
        return Err("the task contains a NUL character".into());
    }
    if prompt.trim_start().starts_with('-') {
        return Err("a task cannot start with '-'; the agent would read it as an option".into());
    }
    if secrets
        .iter()
        .any(|secret| !secret.is_empty() && prompt.contains(secret.as_str()))
    {
        return Err("the task contains one of your real keys; leave keys out of it".into());
    }
    Ok(())
}

/// Single-quote a shell word unless it is plain.
pub fn shell_quote(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@=+,%".contains(c))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// The `exeat run` line that starts the same sandbox from a terminal. A
/// task goes after the agent with its prompt arguments, which `exeat run`
/// passes through: `exeat run --project DIR claude -p 'task'`.
pub fn equivalent_command(
    project: &str,
    agent: &str,
    model: Option<&str>,
    prompt_args: &[String],
    prompt: Option<&str>,
    auth: Option<&str>,
    ollama: Option<&str>,
    server: Option<&str>,
) -> String {
    let mut parts = vec![NAME.to_string(), "run".into()];
    if let Some(server) = server.filter(|s| !s.is_empty()) {
        parts.push("--server".into());
        parts.push(shell_quote(server));
    }
    if let Some(tag) = ollama.filter(|t| !t.is_empty()) {
        parts.push("--ollama".into());
        parts.push(shell_quote(tag));
    }
    if !project.is_empty() {
        parts.push("--project".into());
        parts.push(shell_quote(project));
    }
    if let Some(auth) = auth.filter(|a| !a.is_empty()) {
        parts.push("--auth".into());
        parts.push(shell_quote(auth));
    }
    if let Some(model) = model.filter(|m| !m.is_empty()) {
        parts.push("--model".into());
        parts.push(shell_quote(model));
    }
    parts.push(shell_quote(agent));
    if let Some(prompt) = prompt.filter(|p| !p.trim().is_empty()) {
        parts.extend(prompt_args.iter().map(|arg| shell_quote(arg)));
        parts.push(shell_quote(prompt.trim()));
    }
    parts.join(" ")
}

/// `prompt_args` for an agent name: the loaded policy's profile, or the
/// built-in default when this daemon's policy has no such profile.
fn prompt_args_for(ctx: &Shared, agent: &str) -> Vec<String> {
    match ctx.policy.agent(agent) {
        Some(profile) => profile.effective_prompt_args(agent),
        None => exeat_core::default_prompt_args(agent),
    }
}

#[derive(Deserialize)]
struct RunBody {
    #[serde(default)]
    project: String,
    #[serde(default)]
    agent: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    prompt: String,
    /// Alias of `prompt`, used only when `prompt` is empty.
    #[serde(default)]
    task: String,
    #[serde(default)]
    auth: String,
    #[serde(default)]
    ollama_model: String,
    #[serde(default)]
    local_server: String,
    #[serde(default)]
    server_kind: String,
    /// IANA timezone for the sandbox. Empty uses the host zone. `TZ` is
    /// accepted as an alias.
    #[serde(default, alias = "TZ")]
    tz: String,
    /// Host Unix socket mounted at `/run/exeat/mcp-bridge.sock`.
    #[serde(default)]
    mcp_bridge_socket: String,
    /// MCP server name registered for `agy`. Empty means `mcp_bridge`.
    #[serde(default)]
    mcp_bridge_name: String,
}

/// `POST /v1/runs`: what the Mac app's Start button sends. Same launch path
/// as `exeat run --project DIR AGENT`.
fn start_run(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    backend: Option<&Arc<dyn Backend>>,
) -> crate::httpx::HttpResponse {
    let mut body: RunBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return json_response(400, &json!({"error": err.to_string()}).to_string()),
    };
    body.prompt = coalesce_prompt(body.prompt, body.task.clone());
    if body.agent.is_empty() && body.ollama_model.is_empty() && body.local_server.is_empty() {
        return json_response(400, &json!({"error":"choose an agent"}).to_string());
    }
    let agent_name = if body.agent.is_empty() {
        "codex".to_string()
    } else {
        body.agent.clone()
    };
    if body.project.is_empty() {
        return json_response(400, &json!({"error":"choose a project folder"}).to_string());
    }
    let local_run = !body.ollama_model.is_empty() || !body.local_server.is_empty();
    let prompt_args = if !local_run {
        prompt_args_for(ctx, &agent_name)
    } else {
        crate::ollama::harness(&agent_name)
            .map(|h| prompt_args_for(ctx, h.name))
            .unwrap_or_else(|| {
                if local_addon(ctx, &agent_name).is_some() {
                    prompt_args_for(ctx, &agent_name)
                } else {
                    Vec::new()
                }
            })
    };
    // The command echoes the task, and a task refused for holding a real
    // key must not hand the key back in the error.
    let command = exeat_core::redact(
        &equivalent_command(
            &body.project,
            &agent_name,
            (!body.model.is_empty()).then_some(body.model.as_str()),
            &prompt_args,
            Some(body.prompt.as_str()),
            (!body.auth.is_empty()).then_some(body.auth.as_str()),
            (!body.ollama_model.is_empty()).then_some(body.ollama_model.as_str()),
            (!body.local_server.is_empty()).then_some(body.local_server.as_str()),
        ),
        &ctx.secrets.needles(),
    );
    // Without a task, an agent with prompt arguments starts with no
    // terminal and nothing to do; Claude Code exits at once.
    let needs_task = body.prompt.trim().is_empty() && !prompt_args.is_empty();
    let session = SessionBody {
        agent: agent_name,
        ollama_model: body.ollama_model,
        local_server: body.local_server,
        server_kind: body.server_kind,
        project: body.project,
        model: body.model,
        prompt: body.prompt,
        auth: body.auth,
        tz: body.tz,
        mcp_bridge_socket: body.mcp_bridge_socket,
        mcp_bridge_name: body.mcp_bridge_name,
        person: crate::people::of_request(request),
        ..SessionBody::default()
    };
    match launch(ctx, session, backend) {
        Ok(record) => {
            let mut value = serde_json::to_value(&record).unwrap_or_else(|_| json!({}));
            value["command"] = json!(command);
            if needs_task {
                value["needs_task"] = json!(true);
            }
            json_response(200, &value.to_string())
        }
        Err((status, error)) => json_response(
            status,
            &json!({"error": error, "command": command}).to_string(),
        ),
    }
}

fn stop_session(
    ctx: &Shared,
    path: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> crate::httpx::HttpResponse {
    let id = path
        .trim_start_matches("/v1/sessions/")
        .trim_end_matches("/stop")
        .trim_matches('/');
    let Some(backend) = backend else {
        return json_response(503, &json!({"error":"no container backend"}).to_string());
    };
    let container = {
        let mut sandboxes = ctx.sandboxes.lock().expect("sandboxes");
        match claim_stop(&mut sandboxes, id, None) {
            Ok(container) => container,
            Err((status, error)) => {
                return json_response(status, &json!({ "error": error }).to_string())
            }
        }
    };
    match finish_stop(ctx, id, &container, backend) {
        Ok(record) => json_response(
            200,
            &serde_json::to_string(&record).unwrap_or_else(|_| "{}".into()),
        ),
        Err(error) => json_response(500, &json!({ "error": error }).to_string()),
    }
}

/// Marks a running sandbox as stopping and returns its container id.
/// `idle` is the idle limit in seconds when the idle reaper, not a person,
/// stops it.
fn claim_stop(
    sandboxes: &mut std::collections::BTreeMap<String, SandboxRecord>,
    id: &str,
    idle: Option<u64>,
) -> Result<String, (u16, String)> {
    let Some(record) = sandboxes.get_mut(id) else {
        return Err((404, "no such session".into()));
    };
    if record.status != "running" {
        return Err((409, format!("session {id} is {}", record.status)));
    }
    if record.stop_requested {
        return Err((409, format!("session {id} is already stopping")));
    }
    record.stop_requested = true;
    record.idle_stopped_after = idle;
    Ok(record.container_id.clone())
}

/// Removes the container of a sandbox that [`claim_stop`] marked.
fn finish_stop(
    ctx: &Shared,
    id: &str,
    container: &str,
    backend: &Arc<dyn Backend>,
) -> Result<Option<SandboxRecord>, String> {
    if let Err(err) = backend.remove(container) {
        if let Some(record) = ctx.sandboxes.lock().expect("sandboxes").get_mut(id) {
            record.stop_requested = false;
            record.idle_stopped_after = None;
        }
        return Err(format!("{err:#}"));
    }
    // The container is gone. Tell `finish_session` now: Apple container's
    // inspect cannot tell a deleted container from a slow one, and its wait
    // would otherwise poll for a minute.
    if let Some(signal) = ctx.stop_signals.lock().expect("stop signals").get(id) {
        let _ = signal.send(WaitEvent::Stopped);
    }
    Ok(ctx.sandboxes.lock().expect("sandboxes").get(id).cloned())
}

/// Before a coding job's agent starts: stops the sandboxes that ran commands
/// on the same project and have nothing to do now. The agent takes over the
/// project's disk with what is built on it, and the Mac doesn't give memory
/// to two that take turns. `exeat mcp` starts a new one at its next command.
fn hand_over(
    ctx: &Shared,
    backend: &Arc<dyn Backend>,
    project: &std::path::Path,
    person: Option<&str>,
) {
    let with_a_browser: BTreeSet<String> = ctx.browser.pairs().into_iter().map(|p| p.1).collect();
    let resting: Vec<(String, String)> = {
        // The same order of locks as `claim_idle`, for the same reason.
        let activity = ctx.exec_activity.lock().expect("exec activity");
        let mut sandboxes = ctx.sandboxes.lock().expect("sandboxes");
        let ids: Vec<String> = sandboxes
            .values()
            .filter(|record| {
                record.status == "running"
                    && !record.stop_requested
                    && !record.browser
                    && record.person.as_deref() == person
                    && record.project.as_deref().map(std::path::Path::new) == Some(project)
                    && record
                        .agent
                        .as_deref()
                        .and_then(|agent| ctx.policy.agent(agent))
                        .is_some_and(|profile| profile.exec)
                    && activity.get(&record.id).is_none_or(|a| a.running == 0)
                    && !with_a_browser.contains(&record.id)
            })
            .map(|record| record.id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| Some((id.clone(), claim_stop(&mut sandboxes, &id, None).ok()?)))
            .collect()
    };
    for (id, container) in resting {
        let done = finish_stop(ctx, &id, &container, backend);
        let mut event = exeat_core::AuditEvent::new(
            &ctx.session.id,
            if done.is_ok() { "allow" } else { "error" },
            match &done {
                Ok(_) => "stopped: the coding agent works in the project now".to_string(),
                Err(err) => format!("couldn't stop for the coding agent: {err}"),
            },
            "exec",
        );
        event.sandbox = Some(id);
        ctx.publish_audit(&event);
    }
}

/// How often the idle reaper looks, at most.
const REAP_EVERY: Duration = Duration::from_secs(15);

/// How long one reaper pass waits for the container engine to remove the
/// sandboxes it stops before it moves on and says which are still going.
pub const IDLE_STOP_WAIT: Duration = Duration::from_secs(60);

/// How often the reaper looks under `policy`: every 15 seconds, or a
/// quarter of the shortest idle limit when that is sooner (at least every
/// 250 ms), so a short limit is not overshot by much.
pub fn reap_interval(policy: &exeat_core::Policy) -> Duration {
    policy
        .agents
        .values()
        .filter_map(|profile| profile.idle_stop())
        .min()
        .map_or(REAP_EVERY, |shortest| {
            (shortest / 4).clamp(Duration::from_millis(250), REAP_EVERY)
        })
}

/// Stops `exec: true` sandboxes that have gone their profile's
/// `idle_stop_secs` with no command, until `shutdown`. `exeat mcp` stops
/// its sandbox when its client hangs up; this catches a client that was
/// killed before it could.
pub fn idle_reaper_loop(ctx: Arc<Shared>, backend: Arc<dyn Backend>, shutdown: Arc<AtomicBool>) {
    let every = reap_interval(&ctx.policy);
    let mut next = Instant::now() + every;
    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(250).min(every));
        if Instant::now() >= next {
            reap_idle(&ctx, &backend, Instant::now());
            next = Instant::now() + every;
        }
    }
}

/// One pass of the idle reaper at `now`, waiting up to [`IDLE_STOP_WAIT`]
/// for the removals. Returns the ids it stopped.
pub fn reap_idle(ctx: &Arc<Shared>, backend: &Arc<dyn Backend>, now: Instant) -> Vec<String> {
    reap_idle_within(ctx, backend, now, IDLE_STOP_WAIT)
}

/// One pass of the idle reaper at `now`. Each idle sandbox is removed on
/// its own thread, so one removal the engine stalls on does not hold the
/// others in `stopping`. The pass waits up to `wait` in all, then writes
/// a `warn` audit line for each sandbox still being removed and returns;
/// that removal's own thread writes the outcome when the engine answers.
/// Returns the ids it stopped within `wait`.
pub fn reap_idle_within(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    now: Instant,
    wait: Duration,
) -> Vec<String> {
    let claimed = claim_idle(ctx, now);
    let (tx, rx) = std::sync::mpsc::channel();
    for (id, container, limit) in claimed.iter().cloned() {
        let ctx = Arc::clone(ctx);
        let backend = Arc::clone(backend);
        let tx = tx.clone();
        thread::spawn(move || {
            let result = finish_stop(&ctx, &id, &container, &backend);
            let mut event = exeat_core::AuditEvent::new(
                &ctx.session.id,
                if result.is_ok() { "allow" } else { "error" },
                match &result {
                    Ok(_) => format!("stopped after {}s with no command", limit.as_secs()),
                    Err(err) => format!("idle stop failed: {err}"),
                },
                "exec",
            );
            event.sandbox = Some(id.clone());
            ctx.publish_audit(&event);
            let _ = tx.send((id, result.is_ok()));
        });
    }
    drop(tx);
    let deadline = Instant::now() + wait;
    let mut answered = BTreeSet::new();
    let mut stopped = Vec::new();
    while answered.len() < claimed.len() {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((id, ok)) => {
                if ok {
                    stopped.push(id.clone());
                }
                answered.insert(id);
            }
            Err(_) => break,
        }
    }
    for (id, _, _) in claimed.iter().filter(|(id, _, _)| !answered.contains(id)) {
        let mut event = exeat_core::AuditEvent::new(
            &ctx.session.id,
            "warn",
            format!(
                "idle stop still waiting on the container engine after {}s",
                wait.as_secs()
            ),
            "exec",
        );
        event.sandbox = Some(id.clone());
        ctx.publish_audit(&event);
    }
    stopped
}

/// Marks each sandbox that has gone its idle limit as stopping, and
/// returns its id, container and limit.
fn claim_idle(ctx: &Shared, now: Instant) -> Vec<(String, String, Duration)> {
    let mut claimed = Vec::new();
    // Lock order: activity, then sandboxes. `exec_session` takes them one
    // at a time and counts its command as running before it checks the
    // record, so a command is either seen here or refused there.
    let mut activity = ctx.exec_activity.lock().expect("exec activity");
    let mut sandboxes = ctx.sandboxes.lock().expect("sandboxes");
    activity.retain(|id, entry| {
        entry.running > 0
            || sandboxes
                .get(id)
                .is_some_and(|record| record.status == "running")
    });
    // A person can have the browser's page for an hour. The job that waits for them still has
    // its commands' sandbox after that.
    for (browser, parent) in ctx.browser.pairs() {
        let (last, running) = match activity.get(&browser) {
            Some(b) => (b.last, b.running),
            None => continue,
        };
        if let Some(entry) = activity.get_mut(&parent) {
            entry.last = if running > 0 {
                now
            } else {
                entry.last.max(last)
            };
        }
    }
    let candidates: Vec<(String, Duration)> = sandboxes
        .values()
        .filter(|record| record.status == "running" && !record.stop_requested)
        .filter_map(|record| {
            let profile = ctx.policy.agent(record.agent.as_deref()?)?;
            Some((record.id.clone(), profile.idle_stop()?))
        })
        .collect();
    for (id, limit) in candidates {
        let entry = activity
            .entry(id.clone())
            .or_insert(crate::state::ExecActivity {
                last: now,
                running: 0,
            });
        if entry.running > 0 || now.saturating_duration_since(entry.last) < limit {
            continue;
        }
        if let Ok(container) = claim_stop(&mut sandboxes, &id, Some(limit.as_secs())) {
            claimed.push((id, container, limit));
        }
    }
    claimed
}

/// Counts one command as running in a sandbox until dropped.
pub(crate) struct ExecGuard<'a> {
    ctx: &'a Shared,
    id: String,
}

impl<'a> ExecGuard<'a> {
    pub(crate) fn new(ctx: &'a Shared, id: &str) -> Self {
        let now = Instant::now();
        ctx.exec_activity
            .lock()
            .expect("exec activity")
            .entry(id.to_string())
            .or_insert(crate::state::ExecActivity {
                last: now,
                running: 0,
            })
            .running += 1;
        ExecGuard {
            ctx,
            id: id.to_string(),
        }
    }
}

impl Drop for ExecGuard<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self
            .ctx
            .exec_activity
            .lock()
            .expect("exec activity")
            .get_mut(&self.id)
        {
            entry.running = entry.running.saturating_sub(1);
            entry.last = Instant::now();
        }
    }
}

/// A browser's own sandbox runs the browser.
pub(crate) const NO_KEYS_FOR_A_BROWSER: &str =
    "a browser's sandbox takes no software, passwords or keys";

/// The longest a single exec may run.
pub const MAX_EXEC_SECS: u64 = 600;

/// How long one command may wait on approvals, on top of its own time:
/// two approval windows, at most `exeat_core::approval::EXEC_WAIT_CAP`.
pub fn exec_wait_allowance(approval_window: Duration) -> Duration {
    approval_window
        .saturating_mul(2)
        .min(exeat_core::approval::EXEC_WAIT_CAP)
}
/// The most stdin an exec takes, and the most it returns from each of
/// stdout and stderr.
pub const MAX_EXEC_STDIN: usize = 8 * 1024 * 1024;
pub const MAX_EXEC_OUTPUT: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecBody {
    argv: Vec<String>,
    #[serde(default)]
    stdin: String,
    #[serde(default)]
    timeout_secs: Option<u64>,
    /// Passwords and keys for this one command: the person is asked about
    /// each, every time. Then `argv` must be `sh -c <command>`.
    #[serde(default)]
    secrets: Vec<crate::vault::api::CommandSecret>,
    /// With `secrets`: what it is for, in the agent's words.
    #[serde(default)]
    why: String,
    /// With `secrets`: how long to wait for the person, when that is longer
    /// than the policy's `approval_timeout_secs`. At most a day.
    #[serde(default)]
    wait_secs: Option<u64>,
}

/// `POST /v1/sessions/{id}/exec`: run one command in a running sandbox
/// whose agent profile has `exec: true`. The command runs as the sandbox
/// user, in `/work`, behind the same proxy and policy as the agents.
fn exec_session(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    path: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> crate::httpx::HttpResponse {
    let error = |status: u16, message: String| {
        json_response(status, &json!({ "error": message }).to_string())
    };
    let id = path
        .trim_start_matches("/v1/sessions/")
        .trim_end_matches("/exec")
        .trim_matches('/');
    let Some(backend) = backend else {
        return error(503, "no container backend".into());
    };
    let body: ExecBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, err.to_string()),
    };
    if body.argv.is_empty() || body.argv[0].is_empty() {
        return error(400, "argv needs a command".into());
    }
    if body.argv.iter().any(|arg| arg.contains('\0')) {
        return error(400, "argv may not contain NUL".into());
    }
    if body.stdin.len() > MAX_EXEC_STDIN {
        return error(400, format!("stdin is over {MAX_EXEC_STDIN} bytes"));
    }
    let needles = ctx.secrets.needles();
    if needles.iter().any(|secret| {
        !secret.is_empty()
            && (body.stdin.contains(secret.as_str())
                || body.argv.iter().any(|arg| arg.contains(secret.as_str())))
    }) {
        return error(
            400,
            "the command or its input holds a real secret from secrets.env; the sandbox only ever gets placeholders".into(),
        );
    }
    let secs = body.timeout_secs.unwrap_or(60);
    if secs == 0 || secs > MAX_EXEC_SECS {
        return error(400, format!("timeout_secs must be 1 to {MAX_EXEC_SECS}"));
    }
    // Counted before the record check, so the idle reaper cannot stop the
    // sandbox between the check and the command.
    let _running = ExecGuard::new(ctx, id);
    let record = {
        let sandboxes = ctx.sandboxes.lock().expect("sandboxes");
        let Some(record) = sandboxes.get(id) else {
            return error(404, "no such session".into());
        };
        if record.status != "running" || record.stop_requested {
            return error(409, format!("session {id} is not running"));
        }
        record.clone()
    };
    let allowed = record
        .agent
        .as_deref()
        .and_then(|agent| ctx.policy.agent(agent))
        .is_some_and(|profile| profile.exec);
    if !allowed {
        return error(
            403,
            format!(
                "session {id} runs agent '{}', whose profile does not set `exec: true`",
                record.agent.as_deref().unwrap_or("")
            ),
        );
    }
    if record.browser && !body.secrets.is_empty() {
        return error(403, NO_KEYS_FOR_A_BROWSER.into());
    }
    let env = if body.secrets.is_empty() {
        Vec::new()
    } else {
        let asked = crate::vault::api::for_command(
            ctx,
            &record,
            &body.argv,
            &body.secrets,
            &body.why,
            body.wait_secs,
        );
        match asked {
            Ok(env) => env,
            Err(response) => return response,
        }
    };
    let mut needles = needles;
    needles.extend(
        ctx.vault
            .sandbox_needles(record.person.as_deref(), &record.id),
    );
    let with_secrets = body
        .secrets
        .iter()
        .map(|secret| format!("\"{}\"", secret.name.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    // Time the command spends waiting on a person's approval does not
    // count toward `timeout_secs`; it gets up to two approval windows of it.
    let sandbox = record.id.clone();
    let waiting_ctx = ctx.clone();
    let exec = crate::backend::ExecRequest {
        argv: body.argv.clone(),
        stdin: body.stdin.into_bytes(),
        env,
        timeout: Duration::from_secs(secs),
        max_output: MAX_EXEC_OUTPUT,
        wait_allowance: exec_wait_allowance(ctx.approval_timeout),
        waiting: Some(std::sync::Arc::new(move || {
            waiting_ctx
                .broker
                .pending()
                .iter()
                .any(|a| a.sandbox_id.as_deref() == Some(sandbox.as_str()))
        })),
    };
    let started = Instant::now();
    let result = backend.exec(&record.container_id, &exec);
    let ran_out = match &result {
        Ok(out) => crate::room::ran_out(ctx, backend, &record, out, started.elapsed()),
        Err(_) => false,
    };
    let mut event = exeat_core::AuditEvent::new(
        &ctx.session.id,
        if result.is_ok() { "allow" } else { "error" },
        match &result {
            Ok(out) => format!(
                "exec {}{} ({})",
                exec_summary(&body.argv, &needles),
                if with_secrets.is_empty() {
                    String::new()
                } else {
                    format!(" with {}", exeat_core::redact(&with_secrets, &needles))
                },
                match (out.timed_out, out.code) {
                    (true, _) => "timed out".to_string(),
                    (false, Some(code)) => format!("exit {code}"),
                    (false, None) => "no exit code".to_string(),
                }
            ),
            Err(err) => format!("exec failed: {err:#}"),
        },
        "exec",
    );
    event.sandbox = Some(record.id.clone());
    event.command = record.agent.clone();
    ctx.publish_audit(&event);
    match result {
        Ok(out) => {
            let text = |bytes: &[u8]| {
                exeat_core::redact::redact(&String::from_utf8_lossy(bytes), &needles)
            };
            json_response(
                200,
                &json!({
                    "exit_code": out.code,
                    "stdout": text(&out.stdout),
                    "stderr": text(&out.stderr),
                    "timed_out": out.timed_out,
                    "truncated": out.truncated,
                    "out_of_memory": ran_out,
                    "memory_mb": record.memory_mb,
                })
                .to_string(),
            )
        }
        Err(err) => error(500, format!("{err:#}")),
    }
}

/// `POST /v1/sessions/{id}/install`: install software into the toolbox of a
/// running sandbox whose profile has `exec: true`, once the person allows
/// it (or always allows that kind). The download sites the kind needs are
/// open for this one command; anything else it reaches is asked about as
/// usual. Answers like `exec`, with `allowed`: `"person"` or `"always"`. A
/// refusal is 403 with `denied: true`; nobody answering is 408.
fn install_session(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    path: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> crate::httpx::HttpResponse {
    let error = |status: u16, message: String| {
        json_response(status, &json!({ "error": message }).to_string())
    };
    let id = path
        .trim_start_matches("/v1/sessions/")
        .trim_end_matches("/install")
        .trim_matches('/');
    let Some(backend) = backend else {
        return error(503, "no container backend".into());
    };
    let body: crate::installs::InstallRequest = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, err.to_string()),
    };
    let plan = match crate::installs::plan(&body) {
        Ok(plan) => plan,
        Err(err) => return error(400, err),
    };
    let _running = ExecGuard::new(ctx, id);
    let record = {
        let sandboxes = ctx.sandboxes.lock().expect("sandboxes");
        let Some(record) = sandboxes.get(id) else {
            return error(404, "no such session".into());
        };
        if record.status != "running" || record.stop_requested {
            return error(409, format!("session {id} is not running"));
        }
        record.clone()
    };
    if record.browser {
        return error(403, NO_KEYS_FOR_A_BROWSER.into());
    }
    let allowed = record
        .agent
        .as_deref()
        .and_then(|agent| ctx.policy.agent(agent))
        .is_some_and(|profile| profile.exec);
    if !allowed {
        return error(
            403,
            format!(
                "session {id} runs agent '{}', whose profile does not set `exec: true`",
                record.agent.as_deref().unwrap_or("")
            ),
        );
    }
    let keepable = crate::kept::Item::of(&plan, &body);
    let kept = keepable.as_ref().is_some_and(|item| ctx.kept.has(item));
    // Where it is needed: this project, or this run when it has none.
    let place = record
        .project
        .as_deref()
        .map(|p| crate::installs::project_toolbox_dir(&ctx.state_dir, std::path::Path::new(p)))
        .and_then(|dir| Some(dir.file_name()?.to_str()?.to_string()))
        .unwrap_or_else(|| record.id.clone());
    let times = keepable
        .as_ref()
        .map_or(1, |item| ctx.kept.times(item, &place));
    let mut keep = false;
    let allowed_by = if kept || ctx.installs.is_allowed(plan.kind.name) {
        let mut event = exeat_core::AuditEvent::new(
            &ctx.session.id,
            "allow",
            format!(
                "{} ({})",
                plan.label,
                if kept {
                    "kept for every sandbox"
                } else {
                    "always allowed"
                }
            ),
            "install",
        );
        event.sandbox = Some(record.id.clone());
        event.command = Some(plan.detail.clone());
        ctx.publish_audit(&event);
        if kept {
            "kept"
        } else {
            "always"
        }
    } else {
        if !ctx.events.watching() {
            return error(
                409,
                format!(
                    "nobody is there to allow it: {} needs the person's OK",
                    plan.label
                ),
            );
        }
        let approval_id = format!(
            "ap_{}",
            exeat_core::policy::random_token(6).unwrap_or_else(|_| "x".repeat(12))
        );
        let window = Duration::from_secs(body.wait_secs.unwrap_or(0).min(24 * 3600))
            .max(ctx.approval_timeout);
        let mut details = plan.details.clone();
        details.every = keepable.is_some() && record.person.is_none();
        details.times = (times > 1).then_some(times);
        let approval = exeat_core::Approval {
            id: approval_id.clone(),
            session_id: ctx.session.id.clone(),
            sandbox_id: Some(record.id.clone()),
            label: plan.label.clone(),
            detail: plan.detail.clone(),
            created: chrono::Utc::now().to_rfc3339(),
            state: exeat_core::ApprovalState::Pending,
            host: None,
            expires: Some((chrono::Utc::now() + window).to_rfc3339()),
            push: None,
            pull_request: None,
            site: None,
            sites: Vec::new(),
            page: None,
            install: Some(details),
            secret: None,
        };
        ctx.broker.submit(approval.clone());
        ctx.audit_approval(&approval, "ask", "the agent asked to install software");
        ctx.publish_approval(&approval);
        // The person may take hours; a sandbox that was stopped has nothing to install into.
        let running = || {
            ctx.sandboxes
                .lock()
                .expect("sandboxes")
                .get(&record.id)
                .is_some_and(|r| r.status == "running" && !r.stop_requested)
        };
        let answer = ctx.broker.wait_while(&approval_id, window, running);
        keep = ctx.kept.take_promise(&approval_id);
        if let (Some(item), true) = (&keepable, answer != Ok(exeat_core::ApprovalState::Denied)) {
            ctx.kept.count(item, &place);
        }
        match answer {
            Ok(exeat_core::ApprovalState::Approved) => "person",
            Ok(exeat_core::ApprovalState::Denied) => {
                return json_response(
                    403,
                    &json!({
                        "error": format!("the person chose not to allow this: {}", plan.label),
                        "denied": true,
                    })
                    .to_string(),
                );
            }
            _ => {
                if let Some(expired) = ctx.broker.get(&approval_id) {
                    if expired.state == exeat_core::ApprovalState::Expired {
                        ctx.audit_approval(&expired, "deny", "approval expired");
                    }
                    ctx.publish_approval(&expired);
                }
                return error(
                    408,
                    format!(
                        "nobody answered in time, so nothing was installed: {}",
                        plan.label
                    ),
                );
            }
        }
    };
    // For every sandbox: made ready apart first, and this one filled from
    // that copy, so it is downloaded once. If that can't be done, it is
    // installed here as any other.
    let started = Instant::now();
    let mut added = false;
    let mut filled = None;
    if let Some(item) = keepable.as_ref().filter(|_| keep || kept) {
        if keep {
            match ctx.kept.add(item.clone()) {
                Ok(()) => added = true,
                Err(err) => ctx.warn(format!("could not keep the software: {err}")),
            }
        }
        if ctx.kept.first_fill(item, &place) {
            filled = fill_from_kept(ctx, backend, &record, item, keep);
        }
    }
    // Takes this sandbox's install turn and opens the kind's registry sites
    // for this sandbox alone; both end when `opened` is dropped, right
    // after the command.
    let opened = filled
        .is_none()
        .then(|| ctx.sites.open_for_install(&record.id, plan.kind.sites));
    let sandbox = record.id.clone();
    let waiting_ctx = ctx.clone();
    let exec = crate::backend::ExecRequest {
        argv: plan.argv.clone(),
        stdin: Vec::new(),
        env: Vec::new(),
        // What the shared copy took counts, but a second try gets a minute.
        timeout: Duration::from_secs(MAX_EXEC_SECS)
            .saturating_sub(started.elapsed())
            .max(Duration::from_secs(60)),
        max_output: MAX_EXEC_OUTPUT,
        wait_allowance: exec_wait_allowance(ctx.approval_timeout),
        waiting: Some(std::sync::Arc::new(move || {
            waiting_ctx
                .broker
                .pending()
                .iter()
                .any(|a| a.sandbox_id.as_deref() == Some(sandbox.as_str()))
        })),
    };
    let result = match filled {
        Some(out) => Ok(out),
        None => backend.exec(&record.container_id, &exec),
    };
    drop(opened);
    let mut needles = ctx.secrets.needles();
    needles.extend(
        ctx.vault
            .sandbox_needles(record.person.as_deref(), &record.id),
    );
    let mut event = exeat_core::AuditEvent::new(
        &ctx.session.id,
        if result.is_ok() { "allow" } else { "error" },
        match &result {
            Ok(out) => format!(
                "{} ({})",
                plan.label,
                match (out.timed_out, out.code) {
                    (true, _) => "timed out".to_string(),
                    (false, Some(code)) => format!("exit {code}"),
                    (false, None) => "no exit code".to_string(),
                }
            ),
            Err(err) => format!("install failed: {err:#}"),
        },
        "install",
    );
    event.sandbox = Some(record.id.clone());
    event.command = Some(plan.detail.clone());
    ctx.publish_audit(&event);
    // Only what could be installed is worth keeping for every sandbox.
    let worked = matches!(&result, Ok(out) if out.code == Some(0) && !out.timed_out);
    if let (Some(item), true, false) = (keepable, added, worked) {
        if let Err(err) = ctx.kept.remove(&item.id()) {
            ctx.warn(format!("could not stop keeping the software: {err}"));
        }
    }
    match result {
        Ok(out) => {
            let text = |bytes: &[u8]| {
                exeat_core::redact::redact(&String::from_utf8_lossy(bytes), &needles)
            };
            json_response(
                200,
                &json!({
                    "exit_code": out.code,
                    "stdout": text(&out.stdout),
                    "stderr": text(&out.stderr),
                    "timed_out": out.timed_out,
                    "truncated": out.truncated,
                    "kept": added && worked,
                    "allowed": allowed_by,
                    "label": plan.label,
                })
                .to_string(),
            )
        }
        Err(err) => error(500, format!("{err:#}")),
    }
}

#[derive(Deserialize)]
struct SitesBody {
    sites: Vec<String>,
    #[serde(default)]
    page: Option<String>,
}

/// The most sites one ask may name: more than a person can weigh is no ask.
const MAX_ASKED_SITES: usize = 12;

/// `POST /v1/sessions/{id}/sites` `{"sites": ["shopcdn.com"], "page":
/// "shop.com"}`: one ask for every site a page needs files from, instead of
/// one each. Waits for the person, then says which are open to this sandbox
/// and which aren't: `{"open", "denied", "unanswered", "blocked",
/// "not_asked"}`, each a list. Only sites that really need an OK are asked
/// about, and the answer lasts as long as one to an ordinary site ask.
fn ask_sites(ctx: &Arc<Shared>, request: &HttpRequest, path: &str) -> crate::httpx::HttpResponse {
    let error = |status: u16, message: String| {
        json_response(status, &json!({ "error": message }).to_string())
    };
    let id = path
        .trim_start_matches("/v1/sessions/")
        .trim_end_matches("/sites")
        .trim_matches('/');
    let body: SitesBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, err.to_string()),
    };
    let mut sites: Vec<String> = Vec::new();
    for raw in &body.sites {
        let Some(site) = exeat_core::site::normalize_site(raw) else {
            return error(400, format!("'{raw}' is not a site"));
        };
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    if sites.is_empty() || sites.len() > MAX_ASKED_SITES {
        return error(400, format!("sites must name 1 to {MAX_ASKED_SITES} sites"));
    }
    let page = match body.page.as_deref() {
        None => None,
        Some(raw) => match exeat_core::site::normalize_site(raw) {
            Some(site) => Some(site),
            None => return error(400, format!("'{raw}' is not a site")),
        },
    };
    let _running = ExecGuard::new(ctx, id);
    match ctx.sandboxes.lock().expect("sandboxes").get(id) {
        None => return error(404, "no such session".into()),
        Some(record) if record.status != "running" || record.stop_requested => {
            return error(409, format!("session {id} is not running"))
        }
        Some(_) => {}
    }
    let policy = crate::localserver::policy_of_sandbox(ctx, id);
    let (mut open, mut denied, mut blocked, mut ask) = (vec![], vec![], vec![], vec![]);
    let headers = Vec::new();
    for site in sites {
        let decision = exeat_core::decide_network(
            &policy,
            &ctx.session,
            &exeat_core::NetworkRequest {
                destination_host: &site,
                destination_port: 443,
                method: "CONNECT",
                path: "",
                host_header: None,
                headers: &headers,
            },
        );
        match (decision, ctx.sites.answer(id, &site)) {
            (exeat_core::Decision::Allow { .. }, _) => open.push(site),
            (exeat_core::Decision::Ask { site: Some(_), .. }, Some(true)) => open.push(site),
            (exeat_core::Decision::Ask { site: Some(_), .. }, Some(false)) => denied.push(site),
            (exeat_core::Decision::Ask { site: Some(_), .. }, None) => ask.push(site),
            _ => blocked.push(site),
        }
    }
    let (mut unanswered, mut not_asked) = (vec![], vec![]);
    if !ask.is_empty() && !ctx.events.watching() {
        not_asked = ask;
    } else if !ask.is_empty() {
        let names = ask.join(", ");
        let label = match &page {
            Some(page) => format!("load files from {names} for {page}"),
            None => format!("load files from {names}"),
        };
        let approval = exeat_core::Approval {
            id: format!(
                "ap_{}",
                exeat_core::policy::random_token(6).unwrap_or_else(|_| "x".repeat(12))
            ),
            session_id: ctx.session.id.clone(),
            sandbox_id: Some(id.to_string()),
            label,
            detail: names,
            created: chrono::Utc::now().to_rfc3339(),
            state: exeat_core::ApprovalState::Pending,
            host: None,
            expires: Some((chrono::Utc::now() + ctx.approval_timeout).to_rfc3339()),
            push: None,
            pull_request: None,
            site: None,
            sites: ask.clone(),
            page,
            install: None,
            secret: None,
        };
        ctx.broker.submit(approval.clone());
        ctx.audit_approval(&approval, "ask", "a page needs files from other sites");
        ctx.publish_approval(&approval);
        match ctx.broker.wait(&approval.id, ctx.approval_timeout) {
            Ok(exeat_core::ApprovalState::Approved) => open.extend(ask),
            Ok(exeat_core::ApprovalState::Denied) => denied.extend(ask),
            _ => {
                if let Some(expired) = ctx.broker.get(&approval.id) {
                    ctx.audit_approval(&expired, "deny", "approval expired");
                    ctx.publish_approval(&expired);
                }
                unanswered = ask;
            }
        }
    }
    json_response(
        200,
        &json!({
            "open": open,
            "denied": denied,
            "unanswered": unanswered,
            "blocked": blocked,
            "not_asked": not_asked,
        })
        .to_string(),
    )
}

/// Gives a sandbox in use what is kept for every one, without another
/// download. None when that didn't work, so it is installed there instead.
fn fill_from_kept(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    record: &SandboxRecord,
    item: &crate::kept::Item,
    again: bool,
) -> Option<crate::backend::ExecOutput> {
    let agent = record.agent.as_deref().unwrap_or("");
    if !crate::kept::ready(ctx, backend, agent, item, again) {
        return None;
    }
    let toolbox = match &record.project {
        Some(project) => {
            crate::installs::project_toolbox_dir(&ctx.state_dir, std::path::Path::new(project))
        }
        None => run_dir_of(&ctx.state_dir, &record.id).join(crate::installs::RUN_TOOLBOX_DIR),
    };
    let done = ctx.kept.stage(&toolbox).and_then(|(staged, argv)| {
        let exec = crate::backend::ExecRequest {
            argv,
            stdin: Vec::new(),
            env: Vec::new(),
            timeout: Duration::from_secs(MAX_EXEC_SECS / 2),
            max_output: MAX_EXEC_OUTPUT,
            wait_allowance: Duration::ZERO,
            waiting: None,
        };
        let result = match backend.exec(&record.container_id, &exec) {
            Ok(out) if out.code == Some(0) && !out.timed_out => return Ok(()),
            Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
            Err(err) => format!("{err:#}"),
        };
        let _ = std::fs::remove_dir_all(&staged);
        Err(result)
    });
    match done {
        Ok(()) => Some(crate::backend::ExecOutput {
            code: Some(0),
            stdout: b"It's installed here, and every new chat has it.\n".to_vec(),
            ..Default::default()
        }),
        Err(err) => {
            ctx.warn(format!(
                "could not use the software kept for every chat: {err}"
            ));
            None
        }
    }
}

/// Runs installs in a sandbox of their own, with `toolbox` as its `/toolbox`:
/// no project, no person's folder, no agent, and nobody asked about a site.
/// Whether each worked, in order. See [`crate::kept`].
pub(crate) fn install_apart(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    agent: &str,
    toolbox: &std::path::Path,
    plans: &[Result<crate::installs::Plan, String>],
) -> Result<Vec<bool>, String> {
    let runs_commands = ctx.policy.agent(agent).is_some_and(|profile| profile.exec);
    if !runs_commands {
        return Err(format!("agent '{agent}' does not run commands"));
    }
    let record = launch(
        ctx,
        SessionBody {
            agent: agent.to_string(),
            toolbox: Some(toolbox.to_path_buf()),
            ..SessionBody::default()
        },
        Some(backend),
    )
    .map_err(|(_, error)| error)?;
    let running = ExecGuard::new(ctx, &record.id);
    let mut done = Vec::new();
    for plan in plans {
        let Ok(plan) = plan else {
            done.push(false);
            continue;
        };
        let opened = ctx.sites.open_for_install(&record.id, plan.kind.sites);
        let result = backend.exec(
            &record.container_id,
            &crate::backend::ExecRequest {
                argv: plan.argv.clone(),
                stdin: Vec::new(),
                env: Vec::new(),
                timeout: Duration::from_secs(MAX_EXEC_SECS),
                max_output: MAX_EXEC_OUTPUT,
                wait_allowance: Duration::ZERO,
                waiting: None,
            },
        );
        drop(opened);
        let worked = matches!(&result, Ok(out) if out.code == Some(0) && !out.timed_out);
        let mut event = exeat_core::AuditEvent::new(
            &ctx.session.id,
            if worked { "allow" } else { "error" },
            format!(
                "{} for every sandbox ({})",
                plan.label,
                if worked { "ready" } else { "failed" }
            ),
            "install",
        );
        event.sandbox = Some(record.id.clone());
        event.command = Some(plan.detail.clone());
        ctx.publish_audit(&event);
        done.push(worked);
    }
    drop(running);
    let stopped = stop_login_sandbox(ctx, backend, &record.id);
    forget_question(ctx, &record.id);
    stopped.map(|()| done)
}

/// The command for the audit line: redacted, one line, at most 200
/// characters.
fn exec_summary(argv: &[String], needles: &[String]) -> String {
    let line = exeat_core::redact::redact(&argv.join(" "), needles).replace(['\n', '\r'], " ");
    if line.chars().count() > 200 {
        format!("{}…", line.chars().take(200).collect::<String>())
    } else {
        line
    }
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
    let mut body: SessionBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return json_response(400, &json!({"error": err.to_string()}).to_string()),
    };
    body.prompt = coalesce_prompt(
        std::mem::take(&mut body.prompt),
        std::mem::take(&mut body.task),
    );
    body.person = crate::people::of_request(request);
    if body.person.is_some() && body.login {
        // Theirs start at `/v1/sign-in/{agent}`, which keeps them apart.
        return crate::people::owner_only("start a sign-in this way");
    }
    match launch(ctx, body, backend) {
        Ok(record) => json_response(
            200,
            &serde_json::to_string(&record).unwrap_or_else(|_| "{}".into()),
        ),
        Err((status, error)) => json_response(status, &json!({"error": error}).to_string()),
    }
}

/// Who runs a local-model task: one of exeat's own coding agents, or an
/// installed add-on whose recipe says how to point it at a local server.
enum LocalRunner {
    Builtin(&'static crate::ollama::LocalHarness),
    Addon(Box<exeat_core::Recipe>),
}

impl LocalRunner {
    fn name(&self) -> &str {
        match self {
            LocalRunner::Builtin(harness) => harness.name,
            LocalRunner::Addon(recipe) => &recipe.name,
        }
    }
}

/// The installed add-on `name` when this daemon's policy is the one exeat
/// wrote for it and its recipe has a local-model setting.
fn local_addon(ctx: &Shared, name: &str) -> Option<exeat_core::Recipe> {
    let item = crate::addons::installed(&ctx.state_dir, name)?;
    let agent = ctx.policy.agent(name)?;
    (agent.image == item.recipe.image() && item.recipe.models.local.is_some())
        .then_some(item.recipe)
}

/// The error for an agent this daemon's policy does not define, naming the
/// policy under the state directory that does, when there is one.
fn unknown_agent(ctx: &Shared, agent: &str) -> String {
    let hint = crate::setup::policy_for_agent(&ctx.state_dir, agent)
        .map(|_| {
            format!(
                " Start the daemon with `{NAME} daemon --policy-dir {}`.",
                ctx.state_dir.join("policies").display()
            )
        })
        .unwrap_or_default();
    format!("this daemon's policy has no '{agent}' agent.{hint}")
}

/// A hosted run whose agent lists secrets or `auth` alternatives, and the
/// host has none of them. Local runs never call this.
fn hosted_credential_error(ctx: &Shared, person: Option<&str>, agent_name: &str) -> Option<String> {
    let agent = ctx.policy.agent(agent_name)?;
    let ids = if agent.auth.is_empty() {
        &agent.secrets
    } else {
        &agent.auth
    };
    if ids.is_empty() {
        return None;
    }
    if ids.iter().any(|id| crate::people::usable(ctx, person, id)) {
        return None;
    }
    let names: Vec<&str> = ids
        .iter()
        .map(|id| {
            match ctx.policy.secret(id) {
                // Kept in exeat's Grok home, not in the secrets file.
                Some(rule) if rule.credential_kind() == "grok-subscription" => {
                    "a Grok sign-in (`--subscription`)"
                }
                Some(rule) => rule.env.as_str(),
                None => id.as_str(),
            }
        })
        .collect();
    Some(format!(
        "{agent_name} needs {} in the secrets file for the hosted API (`{NAME} login {agent_name}`). A local model needs no key: `{NAME} run --ollama llama3.2 {agent_name}`.",
        names.join(if agent.auth.is_empty() { ", " } else { " or " })
    ))
}

/// A family member's run of a coding agent goes on their own plan when they are
/// signed in to one, so it never spends the family's key without being told
/// to. Asked for a plan they aren't signed in to, it is refused: nobody else's
/// sign-in, nor a key, is used in its place.
fn choose_own_plan(ctx: &Shared, body: &mut SessionBody) -> Result<(), (u16, String)> {
    let Some(me) = body.person.as_deref() else {
        return Ok(());
    };
    let wants = crate::subscription::wants_subscription(&body.auth);
    let hosted = body.ollama_model.trim().is_empty() && body.local_server.trim().is_empty();
    if body.login || !crate::people::has_plan(&body.agent) || !(wants || body.auth.is_empty()) {
        return Ok(());
    }
    if !crate::people::plan_signed_in(ctx, me, &body.agent) {
        return if wants {
            Err((403, crate::people::OWN_SIGN_IN_NEEDED.into()))
        } else {
            Ok(())
        };
    }
    if wants || hosted {
        body.auth = match body.agent.as_str() {
            "grok" => crate::people::grok_secret(ctx)
                .ok_or((403, crate::people::OWN_SIGN_IN_NEEDED.to_string()))?
                .to_string(),
            _ => crate::subscription::AUTH_SUBSCRIPTION.into(),
        };
    }
    Ok(())
}

/// Start one sandbox. Shared by `POST /v1/sessions` (`exeat run`) and
/// `POST /v1/runs` (the Mac app).
/// The running sandbox a browser is started beside: one for commands, and of
/// the same person.
fn browser_beside(ctx: &Shared, body: &SessionBody) -> Result<SandboxRecord, (u16, String)> {
    let parent = match ctx
        .sandboxes
        .lock()
        .expect("sandboxes")
        .get(&body.browser_of)
    {
        Some(record) if record.person == body.person => record.clone(),
        _ => return Err((404, "no such session".into())),
    };
    if parent.status != "running" || parent.stop_requested {
        return Err((409, format!("session {} is not running", parent.id)));
    }
    let runs_commands = parent
        .agent
        .as_deref()
        .and_then(|agent| ctx.policy.agent(agent))
        .is_some_and(|profile| profile.exec);
    if !runs_commands || parent.browser {
        return Err((
            400,
            format!("session {} has no use for a browser", parent.id),
        ));
    }
    Ok(parent)
}

fn launch(
    ctx: &Arc<Shared>,
    mut body: SessionBody,
    backend: Option<&Arc<dyn Backend>>,
) -> Result<SandboxRecord, (u16, String)> {
    let beside = if body.browser_of.is_empty() {
        None
    } else {
        let parent = browser_beside(ctx, &body)?;
        body = SessionBody {
            person: body.person.take(),
            agent: parent.agent.clone().unwrap_or_default(),
            tz: std::mem::take(&mut body.tz),
            ..SessionBody::default()
        };
        Some(parent)
    };
    choose_own_plan(ctx, &mut body)?;
    if body.login && body.agent.trim().is_empty() {
        return Err((400, "login needs an agent (agy, claude, or codex)".into()));
    }
    if body.login && !body.mcp_bridge_socket.trim().is_empty() {
        return Err((400, "login does not take mcp_bridge_socket".into()));
    }
    if body.waits
        && (body.agent != "claude"
            || body.login
            || !body.prompt.is_empty()
            || !body.ollama_model.trim().is_empty()
            || !body.local_server.trim().is_empty())
    {
        return Err((
            400,
            "only claude can wait for its message, without a prompt, a sign-in or a local model"
                .into(),
        ));
    }
    let project = if body.project.is_empty() {
        None
    } else {
        Some(validate_project(&body.project, &ctx.state_dir).map_err(|err| (400, err))?)
    };
    if !body.model.is_empty() {
        validate_model(&body.model).map_err(|err| (400, err))?;
    }
    let run_tz = crate::timezone::resolve_run_timezone(&body.tz).map_err(|err| (400, err))?;
    let prompt = body.prompt.trim().to_string();
    if !body.prompt.is_empty() {
        validate_prompt(&prompt, &ctx.secrets.needles()).map_err(|err| (400, err))?;
    }
    // A run against a local model: no credential at all.
    let mut local_env: Vec<(String, String)> = Vec::new();
    let mut tool_warnings: Vec<String> = Vec::new();
    let model_is_the_local_tag = body.ollama_model.trim().is_empty()
        && !body.local_server.trim().is_empty()
        && !body.model.trim().is_empty();
    let local_tag = if !body.ollama_model.trim().is_empty() {
        body.ollama_model.trim().to_string()
    } else if model_is_the_local_tag {
        body.model.trim().to_string()
    } else {
        String::new()
    };
    let local = if local_tag.is_empty() && body.local_server.trim().is_empty() {
        None
    } else {
        if local_tag.is_empty() {
            return Err((
                400,
                "name the local model with ollama_model (or model, when local_server is set)"
                    .into(),
            ));
        }
        let tag = local_tag;
        validate_model(&tag).map_err(|err| (400, err))?;
        if !body.auth.is_empty() || (!body.model.is_empty() && !model_is_the_local_tag) {
            return Err((
                400,
                "a local model needs no credential; leave out auth and model".into(),
            ));
        }
        let name = if body.agent.is_empty() {
            "codex"
        } else {
            body.agent.as_str()
        };
        let harness = match crate::ollama::harness(name) {
            Some(harness) => LocalRunner::Builtin(harness),
            None => match local_addon(ctx, name) {
                Some(recipe) => LocalRunner::Addon(Box::new(recipe)),
                None => {
                    return Err((
                        400,
                        format!("local models run with codex, claude, grok, or an add-on that supports them, not '{name}'"),
                    ))
                }
            },
        };
        if crate::ollama::policy_port(&ctx.policy).is_none() {
            return Err((
                400,
                "this daemon's policy does not let sandboxes reach a local model server; add the `upstream: ollama` host rule (policies/ollama.yaml has it)".into(),
            ));
        }
        let kind = if body.server_kind.trim().is_empty() {
            None
        } else {
            Some(
                crate::localserver::ServerKind::parse(body.server_kind.trim()).ok_or_else(
                    || {
                        (
                            400,
                            "server_kind must be ollama, lmstudio, or openai".to_string(),
                        )
                    },
                )?,
            )
        };
        // `--ollama` with no server URL is Ollama, even if a different
        // server was saved earlier. `--server` (or a saved server, when
        // the model was not sent as an Ollama tag alone) names the port.
        let server_url =
            if body.local_server.trim().is_empty() && !body.ollama_model.trim().is_empty() {
                String::new()
            } else {
                body.local_server.clone()
            };
        let mut endpoint = crate::localserver::endpoint_for_run(ctx, &server_url, kind)
            .map_err(|err| (400, err))?;
        if body.local_server.trim().is_empty()
            && !body.ollama_model.trim().is_empty()
            && kind.is_none()
        {
            endpoint = crate::localserver::LocalEndpoint::new(
                crate::ollama::policy_port(&ctx.policy).unwrap_or(crate::ollama::DEFAULT_PORT),
                crate::localserver::ServerKind::Ollama,
            );
        }
        let plain_ollama = body.local_server.trim().is_empty()
            && !body.ollama_model.trim().is_empty()
            && kind.is_none();
        let models = crate::localserver::list_models(&endpoint).map_err(|err| {
            let hint = match endpoint.kind {
                crate::localserver::ServerKind::Ollama => {
                    "Start it with `open -a Ollama` or `ollama serve`.".to_string()
                }
                crate::localserver::ServerKind::LmStudio => {
                    "Start LM Studio's local server, or `lms server start`.".to_string()
                }
                crate::localserver::ServerKind::Openai => {
                    format!("Start the server, or `exeat mlx start {tag}` if this is an MLX model.")
                }
            };
            (
                503,
                format!("nothing answers on {} ({err}). {hint}", endpoint.url),
            )
        })?;
        let Some(found) = models.iter().find(|model| model.matches(&tag)) else {
            let names: Vec<&str> = models.iter().map(|m| m.name.as_str()).take(12).collect();
            let have = if names.is_empty() {
                match endpoint.kind {
                    crate::localserver::ServerKind::Ollama => {
                        "none yet; `ollama pull llama3.2` gets a small one".to_string()
                    }
                    _ => "none yet".to_string(),
                }
            } else {
                names.join(", ")
            };
            return Err((
                400,
                format!("no model '{tag}' on {}. Models there: {have}", endpoint.url),
            ));
        };
        if crate::ollama::is_cloud_tag(&tag) || found.remote {
            return Err((
                400,
                format!(
                    "{tag} is an Ollama cloud model, so the prompt would leave this Mac. Pick a model that runs locally."
                ),
            ));
        }
        if let Some(warning) = found.tool_warning.clone() {
            tool_warnings.push(warning);
        } else if endpoint.kind == crate::localserver::ServerKind::Ollama && found.tools.is_none() {
            if let Ok(Some(caps)) = crate::localserver::show_capabilities(endpoint.port, &tag) {
                if let Some(warning) = crate::localserver::tool_warning(&tag, Some(&caps)) {
                    tool_warnings.push(warning);
                }
            }
        }
        let caps = crate::localserver::cached_capabilities(&ctx.local_server, endpoint.port)
            .map_err(|err| {
                (
                    503,
                    format!("could not check what {} serves ({err})", endpoint.url),
                )
            })?;
        let why = match &harness {
            LocalRunner::Builtin(builtin) => crate::localserver::capability_error(builtin.name, caps),
            LocalRunner::Addon(recipe) if !caps.chat => Some(format!(
                "{} needs /v1/chat/completions. This server does not have it. LM Studio, Ollama and mlx_lm.server all serve it.",
                recipe.title
            )),
            LocalRunner::Addon(_) => None,
        };
        if let Some(why) = why {
            return Err((400, why));
        }
        // A plain `--ollama` run uses Ollama for this run and leaves a saved
        // custom server alone. An explicit server is stored only after the
        // model list and the route probe both succeed.
        if !plain_ollama {
            if let Err(err) = crate::localserver::save(ctx, &endpoint) {
                return Err((500, err));
            }
        }
        // Codex compares the tag exactly with Ollama's list, so pass the full
        // name (`llama3.2:latest`), or it tries to pull the model.
        Some((harness, found.name.clone(), endpoint))
    };
    // Which credential this run gets. An agent with `auth` alternatives
    // gets exactly one; a run without an agent gets each agent's default.
    let mut selected_auth: BTreeSet<String> = BTreeSet::new();
    let mut run_auth: Option<String> = None;
    let (image, mut command) = if let Some((LocalRunner::Builtin(harness), tag, endpoint)) = &local
    {
        let plan = crate::ollama::plan_local_run(
            &ctx.policy,
            harness,
            tag,
            endpoint,
            &body.command,
            &prompt,
        )
        .map_err(|err| (400, err))?;
        local_env = plan.env;
        (plan.image, plan.command)
    } else if let Some((LocalRunner::Addon(recipe), tag, endpoint)) = &local {
        let agent = ctx
            .policy
            .agent(&recipe.name)
            .ok_or_else(|| (404, unknown_agent(ctx, &recipe.name)))?;
        let (args, env) = recipe
            .local_plan(tag, &format!("{}/v1", endpoint.url))
            .ok_or_else(|| {
                (
                    400,
                    format!("{} has no setting for a local model", recipe.title),
                )
            })?;
        local_env = env;
        let mut command = agent.command.clone();
        command.extend(args);
        command.extend(body.command.iter().cloned());
        if !prompt.is_empty() {
            command.extend(agent.effective_prompt_args(&recipe.name));
            command.push(prompt.clone());
        }
        (agent.image.clone(), command)
    } else if !body.agent.is_empty() {
        let Some(agent) = ctx.policy.agent(&body.agent) else {
            return Err((404, unknown_agent(ctx, &body.agent)));
        };
        if agent.image.is_empty() || agent.command.is_empty() {
            return Err((400, "agent profile needs image and command".into()));
        }
        let subscription = crate::subscription::wants_subscription(&body.auth);
        if subscription && !crate::subscription::supports_subscription(&body.agent) {
            return Err((
                400,
                "auth \"subscription\" is only for agy, claude, and codex".into(),
            ));
        }
        if body.login && !subscription {
            return Err((
                400,
                "login needs auth \"subscription\" for agy, claude, or codex".into(),
            ));
        }
        if !subscription {
            if let Some(err) = hosted_credential_error(ctx, body.person.as_deref(), &body.agent) {
                return Err((400, err));
            }
        }
        let forced = (!body.auth.is_empty() && !subscription).then_some(body.auth.as_str());
        if let Some(id) = forced.filter(|_| body.person.is_none()) {
            if ctx.secrets.has(id) && !crate::credhealth::usable(ctx, id) {
                let reason = crate::credhealth::unusable_reason(ctx, id).unwrap_or_else(|| {
                    format!("the credential '{id}' needs to be signed in again")
                });
                return Err((400, reason));
            }
        }
        if subscription {
            run_auth = Some(crate::subscription::AUTH_SUBSCRIPTION.into());
        } else {
            run_auth = exeat_core::select_auth(
                agent,
                |id| crate::people::usable(ctx, body.person.as_deref(), id),
                forced,
            )
            .map_err(|err| (400, err))?;
            selected_auth.extend(run_auth.clone());
        }
        let command = if body.login {
            crate::subscription::login_command(&body.agent).map_err(|err| (400, err.to_string()))?
        } else if body.question {
            crate::plan_models::question(&body.agent)
                .ok_or_else(|| (400, format!("'{}' can't be asked", body.agent)))?
        } else {
            let mut command = agent.command.clone();
            command.extend(body.command);
            if !prompt.is_empty() {
                // One argv element each; nothing goes through a shell.
                command.extend(agent.effective_prompt_args(&body.agent));
                command.push(prompt.clone());
            } else if body.waits {
                command.extend(agent.effective_prompt_args(&body.agent));
                command.extend(crate::waiting::ARGS.map(str::to_string));
            }
            command
        };
        (agent.image.clone(), command)
    } else {
        if !body.auth.is_empty() {
            return Err((
                400,
                "auth picks one of an agent's credentials; name the agent".into(),
            ));
        }
        for agent in ctx.policy.agents.values() {
            if let Ok(Some(id)) = exeat_core::select_auth(
                agent,
                |id| crate::people::usable(ctx, body.person.as_deref(), id),
                None,
            ) {
                selected_auth.insert(id);
            }
        }
        let mut command = body.command;
        if !prompt.is_empty() {
            command.push(prompt.clone());
        }
        (body.image, command)
    };
    if crate::subscription::wants_subscription(&body.auth) && local.is_some() {
        return Err((
            400,
            "a local model needs no credential; leave out auth and model".into(),
        ));
    }
    let mcp_socket = if !body.mcp_bridge_socket.trim().is_empty() {
        let sock = crate::subscription::validate_mcp_bridge_socket(
            &body.mcp_bridge_socket,
            &ctx.state_dir,
        )
        .map_err(|err| (400, err))?;
        crate::subscription::validate_mcp_bridge_name(&body.mcp_bridge_name)
            .map_err(|err| (400, err))?;
        Some(sock)
    } else if !body.mcp_bridge_name.trim().is_empty() {
        return Err((400, "mcp_bridge_name needs mcp_bridge_socket".into()));
    } else {
        None
    };
    if image.is_empty() || command.is_empty() {
        return Err((400, "image and command are required".into()));
    }
    let Some(backend) = backend else {
        return Err((503, "no container backend".into()));
    };
    // The sign-in itself is started in the waiting sandbox afterwards.
    let login_by_exec = body.login && backend.login_by_exec();
    if login_by_exec {
        command = vec!["sleep".into(), LOGIN_HOLD_SECS.to_string()];
    }
    // An installed add-on names a hosted model its own way
    // (`opencode run … --model openrouter/qwen/qwen3-coder`).
    let addon = if local.is_none() && !body.agent.is_empty() {
        crate::addons::installed(&ctx.state_dir, &body.agent)
            .filter(|item| {
                ctx.policy
                    .agent(&body.agent)
                    .is_some_and(|agent| agent.image == item.recipe.image())
            })
            .map(|item| item.recipe)
    } else {
        match &local {
            Some((LocalRunner::Addon(recipe), _, _)) => Some((**recipe).clone()),
            _ => None,
        }
    };
    if !body.model.is_empty() && local.is_none() {
        match &addon {
            Some(recipe) => command.extend(recipe.hosted_model_args(&body.model)),
            None => {
                command.push("--model".into());
                command.push(body.model.clone());
            }
        }
    }
    let network = ctx.network.lock().expect("network").clone();
    let Some(network) = network else {
        return Err((503, "network is not prepared".into()));
    };
    let proxy = format!("http://{}:{}", network.gateway, network.proxy_port);
    let control = format!("http://{}:{}", network.gateway, network.control_port);
    let ca_file = format!("/tmp/{NAME}-ca.crt");
    // No placeholder for a credential the host does not have, nor for an
    // agent credential this run did not select.
    // Nor does a sandbox that only runs commands for `exeat mcp`: a tool
    // call could otherwise spend a hosted credential. The GitHub connection
    // is the one exception (#98): it's what fetching a private repository
    // takes, it costs nothing, and on GitHub's hosts a push asks and
    // merging, deleting and settings are refused, here as in an agent's own.
    let exec_only = !body.agent.is_empty()
        && ctx
            .policy
            .agent(&body.agent)
            .is_some_and(|agent| agent.exec);
    let mut exclude: BTreeSet<String> = ctx
        .policy
        .secrets
        .iter()
        // A local-model run gets no credential placeholder at all.
        .filter(|secret| {
            local.is_some()
                || (exec_only && secret.credential_kind() != "github-app")
                // A Claude plan's agent gets no API key, but it does get the GitHub connection,
                // for the same reason as `exec_only` above: a coding job on the plan has to
                // fetch the private repository it works on.
                || (crate::subscription::wants_subscription(&body.auth)
                    && secret.credential_kind() != "github-app")
                || match body.person.as_deref() {
                    None => !ctx.secrets.has(&secret.id),
                    person => !crate::people::usable(ctx, person, &secret.id),
                }
        })
        .map(|secret| secret.id.clone())
        .collect();
    for agent in ctx.policy.agents.values() {
        for id in &agent.auth {
            if !selected_auth.contains(id) {
                exclude.insert(id.clone());
            }
        }
    }
    let mut guest = exeat_core::guest_environment_excluding(
        &ctx.policy,
        &ctx.session,
        &GuestEndpoints {
            http_proxy: &proxy,
            ca_file: &ca_file,
            control_url: &control,
        },
        &exclude,
    );
    if project.is_some() {
        // The mount keeps the host owner on Docker; git as 65534 would refuse
        // it as dubious ownership. Trust /work only.
        exeat_core::add_git_safe_directory(&mut guest, PROJECT_TARGET);
    }
    if body.person.is_some() || beside.is_some() {
        // GitHub is connected for the Mac's owner; a family member's sandbox
        // gets none of it (the proxy refuses the token for them too).
        guest.remove("GH_TOKEN");
        guest.remove("GITHUB_TOKEN");
    }
    if guest.contains_key("GH_TOKEN") {
        // GitHub is connected: git and gh use the placeholder, and the proxy
        // swaps in the real token on github.com only.
        exeat_core::add_git_config(
            &mut guest,
            "credential.https://github.com.helper",
            crate::github::GIT_CREDENTIAL_HELPER,
        );
        for (key, value) in crate::github::sandbox_git_env(ctx) {
            guest.entry(key).or_insert(value);
        }
    }
    let mut env: Vec<(String, String)> = guest.into_iter().collect();
    let subscription = crate::subscription::wants_subscription(&body.auth);
    if subscription {
        env.push((
            "HOME".into(),
            crate::subscription::guest_home(&body.agent).into(),
        ));
        if body.agent == "agy" {
            env.push(("EXEAT_AGY_AUTH".into(), "subscription".into()));
        }
        if body.agent == "claude" {
            env.push((
                "CLAUDE_CONFIG_DIR".into(),
                format!("{}/.claude", crate::subscription::guest_home("claude")),
            ));
        }
        if body.agent == "codex" {
            env.push((
                "CODEX_HOME".into(),
                format!("{}/.codex", crate::subscription::guest_home("codex")),
            ));
        }
    } else {
        env.push(("HOME".into(), "/tmp".into()));
        if body.agent == "agy" {
            env.push(("EXEAT_AGY_AUTH".into(), "api-key".into()));
        }
    }
    if mcp_socket.is_some() {
        env.push((
            crate::subscription::MCP_BRIDGE_ENV.into(),
            crate::subscription::MCP_BRIDGE_SOCK.into(),
        ));
        let name = crate::subscription::validate_mcp_bridge_name(&body.mcp_bridge_name)
            .unwrap_or_else(|_| crate::subscription::DEFAULT_MCP_BRIDGE_NAME.into());
        env.push(("EXEAT_MCP_BRIDGE_NAME".into(), name));
    }
    // A sandbox that runs commands for `exeat mcp` keeps installed software
    // in /toolbox, the one writable place for it. The folder is mounted
    // below, once the run has its folder.
    if exec_only && beside.is_none() {
        env.extend(crate::installs::environment());
    }
    env.push(("GIT_TERMINAL_PROMPT".into(), "0".into()));
    env.extend(local_env);
    if let Some(tz) = run_tz {
        crate::timezone::set_env(&mut env, "TZ", tz);
    }
    // Claude Code's built-in cron is session-only and dies with the turn.
    // Disable it even when a custom policy omits the variable.
    if crate::timezone::is_claude_run(&body.agent, &command) {
        crate::timezone::set_env(&mut env, "CLAUDE_CODE_DISABLE_CRON", "1".into());
    }
    if let Some(recipe) = &addon {
        let needles = ctx.secrets.needles();
        for (key, value) in &recipe.run.env {
            if needles
                .iter()
                .any(|n| !n.is_empty() && value.contains(n.as_str()))
            {
                return Err((
                    400,
                    format!(
                        "{}'s setting {key} holds one of your real keys",
                        recipe.title
                    ),
                ));
            }
            env.push((key.clone(), value.clone()));
        }
    }
    if !body.model.is_empty() && local.is_none() && addon.is_none() {
        // The old `ollama` agent profile appends `--model` and these
        // variables. A local run sets its own, from the configured server.
        env.push(("OLLAMA_HOST".into(), "http://127.0.0.1:11434".into()));
        env.push(("OLLAMA_MODEL".into(), body.model.clone()));
        env.push((
            "CODEX_OSS_BASE_URL".into(),
            "http://127.0.0.1:11434/v1".into(),
        ));
    }
    // Every apple sandbox start re-checks that the bridge still matches the
    // loaded pf anchor and that pf is enforcing it. If not, the start is refused.
    if backend.name() == "container" && cfg!(target_os = "macos") {
        let check = crate::pf::live_bridge_check();
        if !check.ok() {
            return Err((503, format!("apple container refused: {}", check.message())));
        }
    }
    let id = format!(
        "sbx_{}",
        exeat_core::policy::random_token(4).unwrap_or_else(|_| "demo".into())
    );
    let sandbox_name = format!("{NAME}-{id}");
    // Commands for `exeat mcp` build and test, so they get more than the
    // engine's usual, and a disk for what that leaves behind. So does the
    // coding agent of a job, which tries what it writes (#103).
    let agents_job =
        body.job && !exec_only && !body.login && !body.question && !body.waits && project.is_some();
    let runs_work = (exec_only && beside.is_none() && body.toolbox.is_none()) || agents_job;
    if let Some(project) = project.as_deref().filter(|_| agents_job) {
        hand_over(ctx, backend, project, body.person.as_deref());
    }
    let room = runs_work
        .then(crate::room::Computer::this)
        .flatten()
        .map(|computer| computer.room(body.job, body.more_than));
    if let Some(room) = &room {
        crate::room::set(&mut env, crate::room::environment(room));
    }
    let disk = project
        .as_deref()
        .filter(|_| runs_work)
        .and_then(|project| crate::room::disk(ctx, backend, project, &id, &image, &network.name));
    // Everything mounted from the host lives in a directory of its own. A
    // file mount can share its parent directory with the sandbox VM, and the
    // state directory also holds secrets.env and the CA key.
    let run_dir = match prepare_run_dir(
        &ctx.state_dir,
        &id,
        &sandbox_name,
        backend.name() == "container",
    ) {
        Ok(dir) => dir,
        Err(err) => return Err((500, format!("{err:#}"))),
    };
    let mut mounts = vec![Mount {
        source: run_dir.ca,
        target: format!("/run/{NAME}/ca.crt"),
        readonly: true,
    }];
    if mcp_socket.is_some()
        && body.agent == "claude"
        && !body.login
        && !command
            .iter()
            .any(|arg| arg == "--mcp-config" || arg.starts_with("--mcp-config="))
    {
        // `claude --mcp-config PATH …`
        if command.first().map(String::as_str) == Some("claude") {
            command.insert(1, "/tmp/exeat-claude-mcp.json".into());
            command.insert(1, "--mcp-config".into());
        }
    }
    let input = if body.waits {
        match crate::waiting::prepare(&run_dir.dir) {
            Ok(mount) => mounts.push(mount),
            Err(err) => {
                let _ = std::fs::remove_dir_all(&run_dir.dir);
                return Err((500, format!("prepare the message folder: {err}")));
            }
        }
        Input::Message
    } else if body.login {
        Input::Open
    } else {
        Input::Empty
    };
    let command = wrap_command(&command, GUEST_STATUS_PATH, input);
    for mount in body.mounts {
        if crate::people::holds_sign_ins(&ctx.state_dir, std::path::Path::new(&mount.source)) {
            let _ = std::fs::remove_dir_all(&run_dir.dir);
            return Err((
                400,
                "that folder holds sign-ins and can't be mounted".into(),
            ));
        }
        mounts.push(Mount {
            source: PathBuf::from(mount.source),
            target: mount.target,
            readonly: mount.readonly,
        });
    }
    if subscription {
        let own = crate::people::prepare_state_dir(&ctx.state_dir, body.person.as_deref());
        match own.and_then(|own| crate::subscription::auth_mount(&own, &body.agent)) {
            Ok(mount) => {
                mounts.push(mount);
            }
            Err(err) => {
                let _ = std::fs::remove_dir_all(&run_dir.dir);
                return Err((500, format!("{err:#}")));
            }
        }
    } else if body.agent == "agy" {
        // Ephemeral HOME: still drop a leftover bridge registration by
        // letting the entrypoint rewrite mcp_config.json from the env.
    }
    if let Some(sock) = mcp_socket {
        mounts.push(Mount {
            source: sock,
            target: crate::subscription::MCP_BRIDGE_SOCK.into(),
            readonly: false,
        });
        let name = crate::subscription::validate_mcp_bridge_name(&body.mcp_bridge_name)
            .unwrap_or_else(|_| crate::subscription::DEFAULT_MCP_BRIDGE_NAME.into());
        if body.agent == "claude" {
            let cfg = run_dir.dir.join("claude-mcp.json");
            if let Err(err) = std::fs::write(&cfg, crate::subscription::claude_mcp_config(&name)) {
                let _ = std::fs::remove_dir_all(&run_dir.dir);
                return Err((500, format!("write Claude MCP config: {err}")));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(err) =
                    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644))
                {
                    let _ = std::fs::remove_dir_all(&run_dir.dir);
                    return Err((500, format!("chmod Claude MCP config: {err}")));
                }
            }
            mounts.push(Mount {
                source: cfg,
                target: "/tmp/exeat-claude-mcp.json".into(),
                readonly: true,
            });
        }
        if body.agent == "agy" && subscription {
            let cfg = run_dir.dir.join("agy-mcp.json");
            if let Err(err) = std::fs::write(&cfg, crate::subscription::agy_mcp_config(&name)) {
                let _ = std::fs::remove_dir_all(&run_dir.dir);
                return Err((500, format!("write agy MCP config: {err}")));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(err) =
                    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644))
                {
                    let _ = std::fs::remove_dir_all(&run_dir.dir);
                    return Err((500, format!("chmod agy MCP config: {err}")));
                }
            }
            mounts.push(Mount {
                source: cfg,
                target: "/tmp/agy-home/.gemini/antigravity-cli/mcp_config.json".into(),
                readonly: true,
            });
        }
    }
    let mut warnings = Vec::new();
    let mut guard = None;
    if exec_only && beside.is_none() {
        // The project's own toolbox, or with no project the run's own: what
        // one project installed is never on another's PATH.
        let own = match &body.toolbox {
            Some(dir) => Ok(dir.clone()),
            None => {
                // Whatever is still missing from the software for every
                // sandbox is made ready for the next one.
                crate::kept::catch_up(ctx, backend, &body.agent);
                crate::installs::prepare_toolbox(
                    &ctx.state_dir,
                    project.as_deref(),
                    &run_dir.dir,
                    &ctx.kept,
                )
            }
        };
        let dir = match own {
            Ok(dir) => dir,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&run_dir.dir);
                return Err((500, format!("could not prepare the toolbox folder: {err}")));
            }
        };
        mounts.retain(|mount| mount.target != crate::installs::TOOLBOX);
        mounts.push(Mount {
            source: dir,
            target: crate::installs::TOOLBOX.into(),
            readonly: false,
        });
    }
    if let Some(project) = &project {
        mounts.retain(|mount| {
            mount.target != PROJECT_TARGET && !mount.target.starts_with("/work/.git")
        });
        mounts.push(Mount {
            source: project.clone(),
            target: PROJECT_TARGET.into(),
            readonly: false,
        });
        // `.git` as its own mount point, an empty read-only hooks dir, and a
        // read-only config: the sandbox can commit but not plant hooks or
        // config that would run on the host.
        let git = match crate::gitguard::git_mounts(project, &run_dir.dir.join("empty-hooks")) {
            Ok(git) => git,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&run_dir.dir);
                return Err((500, format!("prepare the .git mounts: {err}")));
            }
        };
        if git.created_hooks {
            eprintln!(
                "{NAME}: created {}/.git/hooks (0755) so the read-only hooks mount has a target",
                project.display()
            );
        }
        mounts.extend(git.mounts);
        warnings.extend(git.warning);
        // Snapshot before the sandbox starts. Without it there is no
        // protection, so the start is refused. An agent that waits does
        // nothing yet, and the person may work in the folder meanwhile: its
        // snapshot is taken with its message.
        guard = if body.waits {
            None
        } else {
            match crate::gitguard::GitGuard::new(
                project,
                &ctx.state_dir.join("guard").join(&id),
                &ctx.state_dir.join("quarantine").join(&id),
            ) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&run_dir.dir);
                    return Err((500, format!("snapshot the project's .git: {err}")));
                }
            }
        };
    }
    mounts.push(Mount {
        source: run_dir.out.clone(),
        target: GUEST_STATUS_DIR.into(),
        readonly: false,
    });
    if let Some(hosts) = run_dir.hosts {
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
        interactive: body.login && !login_by_exec,
        room,
    };
    let egress = match &local {
        Some((_, _, endpoint)) => crate::state::RunEgress::Local {
            port: endpoint.port,
        },
        None if crate::subscription::wants_subscription(&body.auth) => {
            crate::state::RunEgress::Subscription {
                agent: body.agent.clone(),
            }
        }
        None => crate::state::RunEgress::Hosted,
    };
    // Before the container exists, so a packet cannot see another run's
    // policy. The address itself is published before the wrapped command
    // starts the agent. Until then an unknown source is deny-all, and the
    // agent is still waiting on the ready file.
    ctx.bind_person(&id, body.person.as_deref());
    if let Some(parent) = &beside {
        ctx.sites.share(&id, &parent.id);
        ctx.browser.runs_beside(&id, &parent.id);
    }
    let for_nobody = body.question || body.toolbox.is_some();
    if for_nobody {
        ctx.questions.lock().expect("questions").insert(id.clone());
    }
    ctx.bind_run(&id, egress);
    let (started, disk) = crate::room::run(ctx, backend, &spec, disk);
    let container_id = match started {
        Ok(id) => id,
        Err(err) => {
            ctx.unbind_run(&id);
            let _ = std::fs::remove_dir_all(&run_dir.dir);
            let _ = std::fs::remove_dir_all(ctx.state_dir.join("guard").join(&id));
            return Err((500, err.to_string()));
        }
    };
    if let Err(err) = publish_sandbox_address(
        ctx,
        &id,
        backend.as_ref(),
        &container_id,
        &network.name,
        &run_dir.out.join("ready"),
    ) {
        ctx.unbind_run(&id);
        let _ = backend.remove(&container_id);
        let _ = std::fs::remove_dir_all(&run_dir.dir);
        let _ = std::fs::remove_dir_all(ctx.state_dir.join("guard").join(&id));
        return Err((500, err));
    }
    for warning in backend.take_warnings() {
        ctx.warn(warning);
    }
    let log_path = ctx.state_dir.join(format!("{id}.log"));
    let logs = match backend.logs_to_file(&container_id, &log_path) {
        Ok(child) => child,
        Err(err) => {
            ctx.unbind_run(&id);
            let _ = backend.remove(&container_id);
            let _ = std::fs::remove_dir_all(&run_dir.dir);
            return Err((500, err.to_string()));
        }
    };
    let record = SandboxRecord {
        person: body.person.clone(),
        id: id.clone(),
        container_id: container_id.clone(),
        status: "running".into(),
        exit_code: None,
        log_path: log_path.display().to_string(),
        agent: match &local {
            Some((harness, _, _)) => Some(harness.name().to_string()),
            None if body.agent.is_empty() => None,
            None => Some(body.agent.clone()),
        },
        guest_ipv6: None,
        started: Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        project: match &beside {
            Some(parent) => parent.project.clone(),
            None => project.as_ref().map(|path| path.display().to_string()),
        },
        browser: beside.is_some(),
        model: match &local {
            Some((_, tag, _)) => Some(tag.clone()),
            None => (!body.model.is_empty()).then(|| body.model.clone()),
        },
        ollama: local.is_some(),
        memory_mb: room.map(|room| room.memory_mb),
        ran_out: false,
        backend: Some(ctx.backend_name.lock().expect("backend").clone()),
        stop_requested: false,
        idle_stopped_after: None,
        warnings: {
            let mut all = warnings.clone();
            all.extend(tool_warnings.iter().cloned());
            all
        },
        credential: run_auth.as_ref().and_then(|id| {
            if id == crate::subscription::AUTH_SUBSCRIPTION {
                Some(crate::subscription::AUTH_SUBSCRIPTION.into())
            } else {
                ctx.policy
                    .secret(id)
                    .map(|secret| secret.credential_kind().to_string())
            }
        }),
        auth: run_auth.clone(),
    };
    ctx.sandboxes
        .lock()
        .expect("sandboxes")
        .insert(id.clone(), record.clone());
    if body.waits {
        let waiting = crate::waiting::Waiting::new(project.as_deref(), &run_dir.dir);
        ctx.waiting
            .lock()
            .expect("waiting")
            .insert(id.clone(), waiting);
    } else if !for_nobody && beside.is_none() {
        *ctx.active_sandbox.lock().expect("sandbox") = Some(id.clone());
    }
    if let Some((_, _, endpoint)) = &local {
        crate::mlx::note_session(ctx, &id, endpoint.port);
    }
    let reason = if body.question {
        format!("asked {} which models it has", subject(&record))
    } else if for_nobody {
        "preparing the software for every sandbox".to_string()
    } else if body.waits {
        format!("{} is up and waits for a message", subject(&record))
    } else {
        start_reason(&record)
    };
    audit_session(ctx, &record, "start", reason);
    for warning in &warnings {
        audit_guard(
            ctx,
            &record,
            &crate::gitguard::GuardEvent {
                kind: crate::gitguard::TamperKind::Lost,
                path: ".git".into(),
                reason: warning.clone(),
            },
            "warn",
        );
    }
    if let Some(guard) = guard {
        spawn_guard(ctx, &record, guard);
    }
    if agents_job {
        crate::room::watch(Arc::clone(ctx), Arc::clone(backend), id.clone(), None);
    }
    let wait_ctx = Arc::clone(ctx);
    let wait_backend = Arc::clone(backend);
    let events = session_channel(ctx, &id);
    thread::spawn(move || {
        finish_session(
            &wait_ctx,
            wait_backend,
            events,
            &id,
            &container_id,
            logs,
            &log_path,
            &run_dir.dir,
            &run_dir.status,
        );
        // Only now can the next sandbox have it.
        drop(disk);
    });
    Ok(record)
}

/// Watches the project's `.git` while the sandbox runs, and says what it put back.
pub(crate) fn spawn_guard(
    ctx: &Arc<Shared>,
    record: &SandboxRecord,
    guard: crate::gitguard::GitGuard,
) {
    let report_ctx = Arc::clone(ctx);
    let report_record = record.clone();
    let report: crate::gitguard::Reporter = Arc::new(move |events| {
        for event in events {
            audit_guard(&report_ctx, &report_record, event, "tamper");
            if event.kind == crate::gitguard::TamperKind::Lost {
                report_ctx.warn(format!("sandbox {}: {}", report_record.id, event.reason));
                if let Some(record) = report_ctx
                    .sandboxes
                    .lock()
                    .expect("sandboxes")
                    .get_mut(&report_record.id)
                {
                    if !record.warnings.contains(&event.reason) {
                        record.warnings.push(event.reason.clone());
                    }
                }
            }
        }
    });
    let handle = crate::gitguard::spawn(guard, GUARD_INTERVAL, report);
    ctx.git_guards
        .lock()
        .expect("guards")
        .insert(record.id.clone(), handle);
}

/// Stop every running sandbox that works for a family member.
pub(crate) fn stop_sandboxes_of(
    ctx: &Shared,
    person: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> Result<(), String> {
    let running: Vec<String> = ctx
        .sandboxes
        .lock()
        .expect("sandboxes")
        .values()
        .filter(|s| s.person.as_deref() == Some(person) && s.status == "running")
        .map(|s| s.id.clone())
        .collect();
    for id in running {
        let Some(backend) = backend else {
            return Err("no container backend".into());
        };
        let claimed = claim_stop(&mut ctx.sandboxes.lock().expect("sandboxes"), &id, None);
        // One that is already stopping needs nothing more.
        if let Ok(container) = claimed {
            finish_stop(ctx, &id, &container, backend)?;
        }
    }
    Ok(())
}

/// Start a headless subscription login sandbox for `agent`, whose sign-in is
/// `person`'s own.
pub(crate) fn start_login_sandbox(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    person: Option<&str>,
    agent: &str,
) -> Result<SandboxRecord, (u16, String)> {
    launch(
        ctx,
        SessionBody {
            agent: agent.to_string(),
            auth: crate::subscription::AUTH_SUBSCRIPTION.into(),
            login: true,
            person: person.map(str::to_string),
            ..SessionBody::default()
        },
        Some(backend),
    )
}

/// Stop a login sandbox started by [`start_login_sandbox`].
pub(crate) fn stop_login_sandbox(
    ctx: &Shared,
    backend: &Arc<dyn Backend>,
    id: &str,
) -> Result<(), String> {
    let container = {
        let mut sandboxes = ctx.sandboxes.lock().expect("sandboxes");
        match claim_stop(&mut sandboxes, id, None) {
            Ok(container) => container,
            Err((_, error)) => return Err(error),
        }
    };
    finish_stop(ctx, id, &container, backend).map(|_| ())
}

/// Start a sandbox that asks `agent`'s tool which models `person`'s plan has.
/// `auth` is the sign-in it uses. [`forget_question`] ends its record.
pub(crate) fn start_question(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    person: Option<&str>,
    agent: &str,
    auth: &str,
) -> Result<SandboxRecord, (u16, String)> {
    launch(
        ctx,
        SessionBody {
            agent: agent.to_string(),
            auth: auth.to_string(),
            question: true,
            person: person.map(str::to_string),
            ..SessionBody::default()
        },
        Some(backend),
    )
}

/// Drop the record of a finished sandbox from [`start_question`].
pub(crate) fn forget_question(ctx: &Shared, id: &str) {
    ctx.sandboxes.lock().expect("sandboxes").remove(id);
    ctx.questions.lock().expect("questions").remove(id);
}

/// What a sandbox runs, for audit lines: the agent, or the image.
fn subject(record: &SandboxRecord) -> String {
    record
        .agent
        .clone()
        .unwrap_or_else(|| "a sandbox".to_string())
}

fn folder_name(record: &SandboxRecord) -> Option<String> {
    let project = record.project.as_deref()?;
    std::path::Path::new(project)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
}

pub(crate) fn start_reason(record: &SandboxRecord) -> String {
    let mut what = subject(record);
    if record.ollama {
        if let Some(model) = &record.model {
            what = format!("{what} with {model} (local)");
        }
    }
    match folder_name(record) {
        Some(folder) => format!("started {what} in {folder}"),
        None => format!("started {what}"),
    }
}

pub fn exit_reason(record: &SandboxRecord) -> String {
    if let Some(secs) = record.idle_stopped_after {
        return format!(
            "{} stopped by exeat after {secs}s with no command",
            subject(record)
        );
    }
    if record.stop_requested {
        return format!("{} stopped by you", subject(record));
    }
    match record.exit_code {
        Some(code) => format!("{} exited with code {code}", subject(record)),
        None => format!("{} stopped without an exit status", subject(record)),
    }
}

/// How often the git guard compares `.git` with its snapshot.
pub const GUARD_INTERVAL: Duration = Duration::from_secs(1);

/// One `gitguard` channel line. `decision` is `tamper` when the guard put
/// something back, `warn` for a notice. `path` says what: `.git`,
/// `.git/config`, or a hook.
fn audit_guard(
    ctx: &Shared,
    record: &SandboxRecord,
    event: &crate::gitguard::GuardEvent,
    decision: &str,
) {
    let mut audit =
        exeat_core::AuditEvent::new(&ctx.session.id, decision, event.reason.clone(), "gitguard");
    audit.sandbox = Some(record.id.clone());
    audit.command = record.agent.clone();
    audit.path = Some(event.path.clone());
    ctx.publish_audit(&audit);
}

/// One `session` channel line: `start` when a sandbox starts, `exit` when
/// it stops. `command` is the agent.
pub(crate) fn audit_session(ctx: &Shared, record: &SandboxRecord, decision: &str, reason: String) {
    let mut event = exeat_core::AuditEvent::new(&ctx.session.id, decision, reason, "session");
    event.sandbox = Some(record.id.clone());
    event.command = record.agent.clone();
    ctx.publish_audit(&event);
}

/// `prompt` wins. `task` is the same field under the other name.
fn coalesce_prompt(prompt: String, task: String) -> String {
    if prompt.trim().is_empty() {
        task
    } else {
        prompt
    }
}

/// Largest log body returned. A larger file needs `tail_bytes`.
const LOG_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// `GET /v1/sessions/{id}/log`. The bytes are whatever the sandbox printed.
/// Real keys the daemon holds are redacted. ANSI sequences are left in.
/// Host surface only.
fn session_log(ctx: &Shared, request: &HttpRequest) -> crate::httpx::HttpResponse {
    let path = request.target.split('?').next().unwrap_or("/");
    let id = path
        .trim_start_matches("/v1/sessions/")
        .trim_end_matches("/log")
        .trim_matches('/');
    if id.is_empty() || id.contains('/') {
        return json_response(404, &json!({"error":"no such session"}).to_string());
    }
    let record = ctx.sandboxes.lock().expect("sandboxes").get(id).cloned();
    let Some(record) = record else {
        return json_response(404, &json!({"error":"no such session"}).to_string());
    };
    let tail = crate::api::query_value(&request.target, "tail_bytes")
        .and_then(|value| value.parse::<u64>().ok());
    let mut file = match std::fs::File::open(&record.log_path) {
        Ok(file) => file,
        Err(_) => return log_response(200, "", false),
    };
    let len = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    if tail.is_none() && len > LOG_MAX_BYTES {
        return log_response(
            413,
            &format!("log is {len} bytes; pass tail_bytes up to {LOG_MAX_BYTES}\n"),
            true,
        );
    }
    let want = tail.unwrap_or(len).min(LOG_MAX_BYTES);
    let start = len.saturating_sub(want);
    if std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(start)).is_err() {
        return log_response(200, "", false);
    }
    let mut buf = Vec::new();
    if std::io::Read::take(&mut file, want)
        .read_to_end(&mut buf)
        .is_err()
    {
        return log_response(200, "", start > 0);
    }
    let mut needles = ctx.secrets.needles();
    needles.extend(ctx.vault.sandbox_needles(record.person.as_deref(), id));
    let text = exeat_core::redact(&String::from_utf8_lossy(&buf), &needles);
    log_response(200, &text, start > 0)
}

/// `DELETE /v1/sessions/{id}/log`: remove what a finished run printed. A
/// chat's log holds what its tools read, and the app that asked has read it
/// by now. A running sandbox still writes its log, so that is a 409.
fn remove_session_log(ctx: &Shared, path: &str) -> crate::httpx::HttpResponse {
    let id = path
        .trim_start_matches("/v1/sessions/")
        .trim_end_matches("/log")
        .trim_matches('/');
    let record = ctx.sandboxes.lock().expect("sandboxes").get(id).cloned();
    let Some(record) = record else {
        return json_response(404, &json!({"error":"no such session"}).to_string());
    };
    if record.status == "running" {
        return json_response(
            409,
            &json!({"error": format!("session {id} is running")}).to_string(),
        );
    }
    match std::fs::remove_file(&record.log_path) {
        Ok(()) => json_response(200, &json!({"ok": true}).to_string()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            json_response(200, &json!({"ok": true}).to_string())
        }
        Err(err) => json_response(
            500,
            &json!({"error": format!("remove the log of {id}: {err}")}).to_string(),
        ),
    }
}

fn log_response(status: u16, body: &str, truncated: bool) -> crate::httpx::HttpResponse {
    let mut headers = vec![("content-type".into(), "text/plain; charset=utf-8".into())];
    if truncated {
        headers.push(("x-exeat-truncated".into(), "true".into()));
    }
    crate::httpx::HttpResponse {
        status,
        reason: if status == 413 {
            "Payload Too Large".into()
        } else {
            "OK".into()
        },
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn session_status(ctx: &Shared, path: &str) -> crate::httpx::HttpResponse {
    let id = path.trim_start_matches("/v1/sessions/").trim_matches('/');
    let record = ctx.sandboxes.lock().expect("sandboxes").get(id).cloned();
    match record {
        Some(record) => json_response(
            200,
            &session_json(&record, &ctx.secrets.needles()).to_string(),
        ),
        None => json_response(404, &json!({"error":"no such session"}).to_string()),
    }
}

/// `person`: a family member's space hears only its own sandboxes' events.
fn write_events<S: Write>(
    stream: &mut S,
    ctx: &Shared,
    person: Option<&str>,
) -> std::io::Result<()> {
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
    )?;
    stream.flush()?;
    let rx = ctx.events.subscribe();
    loop {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(line) => {
                if line.is_empty() {
                    // `Events::watching` checks for readers with an empty line.
                    continue;
                }
                if person.is_some_and(|p| !crate::people::event_is_theirs(ctx, p, &line)) {
                    continue;
                }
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

/// Where the wrapper writes the exit status inside the sandbox. The parent
/// is a directory mount. Apple container 1.7.1 shares a single-file mount
/// read-only to a non-root guest ("can't create /run/exeat/exit: Permission
/// denied" even at mode 0666), but a directory mount is writable.
pub const GUEST_STATUS_DIR: &str = "/run/exeat-out";
/// How long a login sandbox waits for a sign-in that runs through `exec`:
/// longer than the sign-in may take, so it also ends if the daemon is gone.
const LOGIN_HOLD_SECS: u32 = 20 * 60;
pub const GUEST_STATUS_PATH: &str = "/run/exeat-out/exit";

/// How long the guest waits for the host to register its address. The host
/// inspect is much shorter than this; the bound is only so a missing address
/// ends the container instead of leaving the agent blocked. 100 polls of
/// 0.1s is 10s, past the host's own deadline below.
const READY_POLLS: u32 = 100;

/// Bind `id` to the container address and write `ready` so the guest wrapper
/// may start the agent. Docker and Apple container both assign that address
/// when the container is created, which is after `run` has started the
/// wrapper and before the wrapper execs the agent. Loopback or a shared
/// address does not publish `ready`; the caller removes the container. A
/// runtime that has no per-container address publishes `ready` immediately.
fn publish_sandbox_address(
    ctx: &Shared,
    id: &str,
    backend: &dyn Backend,
    container_id: &str,
    network: &str,
    ready: &std::path::Path,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut last = String::from("no address yet");
    while Instant::now() < deadline {
        match backend.container_ipv4(container_id, network) {
            Ok(ip) => {
                ctx.bind_run_ip(id, &ip);
                if ctx.sandbox_for_ip(&ip).as_deref() == Some(id) {
                    return write_ready(ready);
                }
                // Loopback and a shared address will not become valid by waiting.
                return Err(format!("address {ip} was not registered for this sandbox"));
            }
            // A runtime with no per-container address (the test double). There
            // is nothing to put in the source map, so the agent is not held.
            // Docker and Apple container override this and return an address.
            Err(err)
                if err
                    .to_string()
                    .contains("does not report a container address") =>
            {
                return write_ready(ready);
            }
            Err(err) => last = err.to_string(),
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "sandbox address was not registered before the agent started ({last})"
    ))
}

fn write_ready(ready: &std::path::Path) -> Result<(), String> {
    let mut file = std::fs::File::create(ready)
        .map_err(|err| format!("could not publish sandbox readiness: {err}"))?;
    file.write_all(b"ready\n")
        .map_err(|err| format!("could not publish sandbox readiness: {err}"))?;
    let _ = file.sync_all();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(ready, std::fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

/// What a sandbox's command finds on its standard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// Nothing, at once.
    Empty,
    /// What the runtime gives it: a sign-in's terminal.
    Open,
    /// Its one message, once it's there (`crate::waiting`).
    Message,
}

/// Run `command` under `sh` and record the result in `status_path`:
/// `ipv6=off|on` first, then `exit=<code>` when the command returns. A signal
/// death is `128+n`, as `$?` reports it. Apple container 1.7.1 does not put
/// an exit code in `container inspect`, so this file is the only record once
/// the container stops. The wrapper also checks that IPv6 is off in the
/// guest: no `/proc/sys/net/ipv6` (ipv6.disable=1) or every non-loopback
/// `disable_ipv6` is 1.
///
/// The agent command does not start until `ready` appears beside `status_path`.
/// The host writes that file only after this sandbox's address is in the
/// source map, so the first probe is not denied for lack of a policy. Docker
/// and Apple container both report the address after the container exists,
/// which is why the wait is in the guest rather than before `run`.
///
/// Only a sign-in has an `Open` input. Nobody types anything for the others, and an agent that finds its
/// standard input open but silent waits for it first: Claude Code does so for 3 seconds of every
/// answer (shipyard-media/kip#310). What the runtime leaves there differs, so it's closed here.
///
/// An agent that waits for its message gets it through a pipe, from a file the host writes later.
/// The pipe is held open by a loop beside the agent, so the agent's own exit code still counts.
pub fn wrap_command(command: &[String], status_path: &str, input: Input) -> Vec<String> {
    let (before, input, after) = match input {
        Input::Open => (String::new(), "", ""),
        Input::Empty => (String::new(), " </dev/null", ""),
        Input::Message => (
            crate::waiting::feeder(crate::waiting::GUEST_DIR),
            " <\"$fifo\"",
            "kill \"$feeder\" 2>/dev/null; ",
        ),
    };
    let ready = std::path::Path::new(status_path)
        .parent()
        .map(|dir| dir.join("ready"))
        .unwrap_or_else(|| std::path::PathBuf::from("ready"));
    let ready = ready.display();
    let script = format!(
        "ready='{ready}'; n=0; while [ ! -f \"$ready\" ]; do n=$((n+1)); [ \"$n\" -ge {READY_POLLS} ] && echo 'exeat: the sandbox address was not registered before the agent started' >&2 && exit 75; sleep 0.1; done; \
v6=off; for f in /proc/sys/net/ipv6/conf/*/disable_ipv6; do [ -r \"$f\" ] || continue; case \"$f\" in */lo/*) continue;; esac; [ \"$(cat \"$f\")\" = 1 ] || v6=on; done; \
[ \"$v6\" = on ] && echo 'exeat: warning: IPv6 is enabled inside this sandbox' >&2; \
printf 'ipv6=%s\\n' \"$v6\" > '{status_path}' 2>/dev/null; \
{before}code=0; \"$@\"{input} || code=$?; {after}\
printf 'ipv6=%s\\nexit=%s\\n' \"$v6\" \"$code\" > '{status_path}' 2>/dev/null; \
exit \"$code\""
    );
    let mut wrapped = vec!["sh".into(), "-c".into(), script, "exeat-run".into()];
    wrapped.extend(command.iter().cloned());
    wrapped
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GuestStatus {
    pub exit: Option<i32>,
    /// Some(true) when the in-guest check found IPv6 enabled.
    pub ipv6: Option<bool>,
}

/// Parse the status file. The sandbox can write it, so anything odd is
/// ignored rather than trusted, and only the first 4 KiB are read.
pub fn parse_guest_status(text: &str) -> GuestStatus {
    let mut status = GuestStatus::default();
    for line in text.lines().take(16) {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("exit=") {
            status.exit = value.parse().ok();
        } else if let Some(value) = line.strip_prefix("ipv6=") {
            status.ipv6 = match value {
                "on" => Some(true),
                "off" => Some(false),
                _ => None,
            };
        } else if let Ok(code) = line.parse::<i32>() {
            status.exit = Some(code);
        }
    }
    status
}

fn read_guest_status(path: &std::path::Path) -> GuestStatus {
    use std::io::Read as _;
    let mut text = String::new();
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(4096).read_to_string(&mut text);
    }
    parse_guest_status(&text)
}

/// The runtime's code wins when there is one (Docker reports it; it is the
/// wrapper's own exit). Apple container has none, so the status file is
/// next. With neither, the exit is unknown.
pub fn resolve_exit(file_code: Option<i32>, runtime: Option<i32>) -> Option<i32> {
    runtime.or(file_code)
}

struct RunDir {
    dir: PathBuf,
    ca: PathBuf,
    /// Directory the guest may write; mounted at [`GUEST_STATUS_DIR`].
    out: PathBuf,
    /// `out/exit`, created by the guest.
    status: PathBuf,
    hosts: Option<PathBuf>,
}

/// One run's own folder.
fn run_dir_of(state_dir: &std::path::Path, id: &str) -> std::path::PathBuf {
    state_dir.join("run").join(id)
}

fn prepare_run_dir(
    state_dir: &std::path::Path,
    id: &str,
    sandbox_name: &str,
    with_hosts: bool,
) -> anyhow::Result<RunDir> {
    use anyhow::Context as _;
    let dir = run_dir_of(state_dir, id);
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            state_dir.join("run"),
            std::fs::Permissions::from_mode(0o700),
        );
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let ca = dir.join("ca.crt");
    std::fs::copy(state_dir.join("ca.crt"), &ca).context("copy the CA certificate")?;
    let out = dir.join("out");
    std::fs::create_dir_all(&out).context("create the status directory")?;
    let status = out.join("exit");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o644));
        // The sandbox user (65534) writes into this directory through a bind
        // mount. The directories above it are 0700, so no other host user
        // reaches it.
        let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o777));
    }
    let hosts = if with_hosts {
        let hosts = dir.join("hosts");
        std::fs::write(
            &hosts,
            format!(
                "127.0.0.1 localhost {sandbox_name}\n203.0.113.10 host.docker.internal gateway.docker.internal host.containers.internal host.container.internal\n"
            ),
        )?;
        Some(hosts)
    } else {
        None
    };
    Ok(RunDir {
        dir,
        ca,
        out,
        status,
        hosts,
    })
}

/// Bytes the full log has beyond what the follower already wrote, when the
/// follower's file is a prefix of it.
pub fn missing_tail<'a>(have: &[u8], full: &'a [u8]) -> Option<&'a [u8]> {
    (full.len() > have.len() && full.starts_with(have)).then(|| &full[have.len()..])
}

/// `128 + SIGKILL`: what `docker rm -f` reports, and what a stopped Apple
/// container records when the guest wrote no status of its own.
pub const STOPPED_EXIT: i32 = 137;
/// After a stop, how long to let the backend report the exit itself.
pub const STOP_GRACE: Duration = Duration::from_secs(1);
const STOPPED_LOG_DRAIN: Duration = Duration::from_millis(500);

pub(crate) type SessionChannel = (
    std::sync::mpsc::Sender<WaitEvent>,
    std::sync::mpsc::Receiver<WaitEvent>,
);

/// A channel for one sandbox's wait, registered so `stop_session` can end it.
pub(crate) fn session_channel(ctx: &Shared, id: &str) -> SessionChannel {
    let (sender, receiver) = std::sync::mpsc::channel();
    ctx.stop_signals
        .lock()
        .expect("stop signals")
        .insert(id.to_string(), sender.clone());
    (sender, receiver)
}

/// The backend's exit, or a stop. After a stop, the backend gets `grace` to
/// report a code (Docker does at once); otherwise the exit is unknown here
/// and the caller fills in [`STOPPED_EXIT`]. Returns whether it was a stop.
pub fn await_exit(
    receiver: &std::sync::mpsc::Receiver<WaitEvent>,
    grace: Duration,
) -> (std::result::Result<Option<i32>, String>, bool) {
    match receiver.recv() {
        Ok(WaitEvent::Exited(result)) => (result, false),
        Ok(WaitEvent::Stopped) => match receiver.recv_timeout(grace) {
            Ok(WaitEvent::Exited(Ok(code))) => (Ok(code), true),
            _ => (Ok(None), true),
        },
        Err(_) => (Err("the wait ended without a result".into()), false),
    }
}

/// How long a log follower may take to drain after the container stops.
/// `docker logs -f` exits on its own; `container logs -f` never does.
const LOG_DRAIN: Duration = Duration::from_secs(3);

/// Runs on its own thread for each sandbox: wait for the container, stop and
/// reap the log follower, copy any tail it missed, then publish the exit.
/// The record flips to `exited` only after the log is complete, so a client
/// that reads the log once more after seeing `exited` has every line.
pub(crate) fn finish_session(
    ctx: &Shared,
    backend: Arc<dyn Backend>,
    events: SessionChannel,
    id: &str,
    container_id: &str,
    mut logs: std::process::Child,
    log_path: &std::path::Path,
    run_dir: &std::path::Path,
    status_path: &std::path::Path,
) {
    let (sender, receiver) = events;
    {
        let backend = Arc::clone(&backend);
        let container = container_id.to_string();
        thread::spawn(move || {
            let waited = backend.wait(&container).map_err(|err| format!("{err:#}"));
            let _ = sender.send(WaitEvent::Exited(waited));
        });
    }
    let (waited, stopped) = await_exit(&receiver, STOP_GRACE);
    if let Err(err) = &waited {
        eprintln!("{NAME}: waiting for {container_id}: {err}");
    }
    // A stopped container is already gone; its log follower has nothing
    // more to write.
    let drain = if stopped {
        STOPPED_LOG_DRAIN
    } else {
        LOG_DRAIN
    };
    let deadline = std::time::Instant::now() + drain;
    let mut exited_alone = false;
    while std::time::Instant::now() < deadline {
        if matches!(logs.try_wait(), Ok(Some(_))) {
            exited_alone = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !exited_alone {
        let _ = logs.kill();
    }
    let _ = logs.wait();
    if !exited_alone {
        if let Ok(full) = backend.logs_snapshot(container_id) {
            let have = std::fs::read(log_path).unwrap_or_default();
            if let Some(tail) = missing_tail(&have, &full) {
                if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(log_path) {
                    let _ = file.write_all(tail);
                }
            }
        }
    }
    // One more look at .git now that nothing in the sandbox can change it,
    // before the session reads as finished.
    let guard = ctx.git_guards.lock().expect("guards").remove(id);
    if let Some(guard) = guard {
        guard.finish();
        let _ = std::fs::remove_dir_all(ctx.state_dir.join("guard").join(id));
    }
    let guest = read_guest_status(status_path);
    let mut code = resolve_exit(guest.exit, waited.ok().flatten());
    if code.is_none() && stopped {
        // Force-removed: the same status Docker reports for `rm -f`.
        code = Some(STOPPED_EXIT);
    }
    if code.is_none() {
        eprintln!("{NAME}: {id} stopped without an exit status");
    }
    if guest.ipv6 == Some(true) {
        ctx.warn(format!(
            "sandbox {id} reported IPv6 enabled in the guest. The pf inet6 block is the only IPv6 barrier for it."
        ));
    }
    if let Some(record) = ctx.sandboxes.lock().expect("sandboxes").get_mut(id) {
        record.guest_ipv6 = guest.ipv6;
    }
    crate::mlx::session_ended(ctx, id);
    ctx.vault.forget_run(id);
    mark_exited(ctx, id, code);
    let _ = backend.remove(container_id);
    let _ = std::fs::remove_dir_all(run_dir);
}

pub fn mark_exited(ctx: &Shared, id: &str, code: Option<i32>) {
    ctx.stop_signals.lock().expect("stop signals").remove(id);
    ctx.waiting.lock().expect("waiting").remove(id);
    crate::browser::let_go(ctx, id);
    ctx.browser.ended(id);
    ctx.sites.forget_run(id);
    let exited = {
        let mut sandboxes = ctx.sandboxes.lock().expect("sandboxes");
        sandboxes.get_mut(id).map(|record| {
            record.status = "exited".into();
            record.exit_code = code;
            record.clone()
        })
    };
    if let Some(record) = exited {
        ctx.unbind_run(id);
        audit_session(ctx, &record, "exit", exit_reason(&record));
    }
    let mut active = ctx.active_sandbox.lock().expect("sandbox");
    if active.as_deref() == Some(id) {
        *active = None;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_command_may_wait_two_approval_windows_at_most_half_an_hour() {
        use std::time::Duration;
        assert_eq!(
            super::exec_wait_allowance(Duration::from_secs(600)),
            Duration::from_secs(1200)
        );
        assert_eq!(
            super::exec_wait_allowance(Duration::from_secs(3600)),
            exeat_core::approval::EXEC_WAIT_CAP
        );
    }

    use super::*;
    use crate::backend::NetworkInfo;
    use std::sync::Mutex;

    fn bare_ctx(name: &str) -> (Arc<Shared>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "exeat-{name}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        (ctx, dir)
    }

    fn running(id: &str, log: &std::path::Path) -> SandboxRecord {
        SandboxRecord {
            id: id.into(),
            container_id: "c".into(),
            status: "running".into(),
            exit_code: None,
            log_path: log.display().to_string(),
            agent: None,
            guest_ipv6: None,
            browser: false,
            started: None,
            project: None,
            model: None,
            backend: None,
            stop_requested: false,
            idle_stopped_after: None,
            memory_mb: None,
            ran_out: false,
            warnings: Vec::new(),
            credential: None,
            auth: None,
            ollama: false,
            person: None,
        }
    }

    fn ask_from(ctx: &Shared, id: &str, sandbox: &str) {
        ctx.broker.submit(exeat_core::Approval {
            id: id.into(),
            session_id: ctx.session.id.clone(),
            sandbox_id: Some(sandbox.into()),
            label: "command".into(),
            detail: String::new(),
            created: chrono::Utc::now().to_rfc3339(),
            state: exeat_core::ApprovalState::Pending,
            host: None,
            expires: None,
            push: None,
            pull_request: None,
            site: None,
            sites: Vec::new(),
            page: None,
            install: None,
            secret: None,
        });
    }

    fn as_person(method: &str, target: &str, person: Option<&str>) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            target: target.into(),
            headers: person
                .map(|p| vec![("X-Exeat-Person".to_string(), p.to_string())])
                .unwrap_or_default(),
            body: Vec::new(),
        }
    }

    fn body_of(r: &crate::httpx::HttpResponse) -> serde_json::Value {
        serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null)
    }

    #[test]
    fn each_person_sees_and_answers_only_their_own_approvals() {
        let (ctx, dir) = bare_ctx("people");
        let mut sam = running("sbx_sam", &dir.join("s.log"));
        sam.person = Some("p_sam1".into());
        ctx.sandboxes.lock().unwrap().insert("sbx_sam".into(), sam);
        ctx.sandboxes
            .lock()
            .unwrap()
            .insert("sbx_todd".into(), running("sbx_todd", &dir.join("t.log")));
        ask_from(&ctx, "ap_sam", "sbx_sam");
        ask_from(&ctx, "ap_todd", "sbx_todd");

        let ids = |person: Option<&str>| -> Vec<String> {
            let r = route(
                &as_person("GET", "/v1/approvals", person),
                &ctx,
                Surface::Host,
                None,
            );
            body_of(&r)["approvals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["id"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(ids(None), vec!["ap_todd"]);
        assert_eq!(ids(Some("p_sam1")), vec!["ap_sam"]);
        assert!(ids(Some("p_other")).is_empty());
        let r = route(
            &as_person("GET", "/v1/approvals", Some("p_sam1")),
            &ctx,
            Surface::Host,
            None,
        );
        assert_eq!(body_of(&r)["approvals"][0]["person"], "p_sam1");

        // Answering someone else's is as if it weren't there.
        let r = route(
            &as_person("POST", "/v1/approvals/ap_todd/approve", Some("p_sam1")),
            &ctx,
            Surface::Host,
            None,
        );
        assert_eq!(r.status, 404);
        let r = route(
            &as_person("POST", "/v1/approvals/ap_sam/approve", None),
            &ctx,
            Surface::Host,
            None,
        );
        assert_eq!(r.status, 404);
        let r = route(
            &as_person("POST", "/v1/approvals/ap_sam/approve", Some("p_sam1")),
            &ctx,
            Surface::Host,
            None,
        );
        assert_eq!(r.status, 200);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keys_are_served_to_the_owner_on_the_host_only() {
        let (ctx, dir) = bare_ctx("keys-route");
        let r = route(
            &as_person("GET", "/v1/keys", None),
            &ctx,
            Surface::Host,
            None,
        );
        assert_eq!(r.status, 200);
        let listed = body_of(&r);
        let of = |kind: &str| {
            let rows = listed["keys"].as_array().unwrap();
            rows.iter().filter(|r| r["used_for"] == kind).count()
        };
        assert_eq!((of("model"), of("search")), (6, 3));
        for (method, target, status) in [
            ("PUT", "/v1/keys/openrouter", 400),
            ("PUT", "/v1/keys/tavily", 400),
            ("PUT", "/v1/keys/nobody", 404),
            ("DELETE", "/v1/keys/nobody", 404),
        ] {
            let r = route(&as_person(method, target, None), &ctx, Surface::Host, None);
            assert_eq!(r.status, status, "{method} {target}: {}", body_of(&r));
        }
        let r = route(
            &as_person("GET", "/v1/keys", None),
            &ctx,
            Surface::Sandbox,
            None,
        );
        assert_ne!(r.status, 200, "a sandbox has no route to keys");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn what_the_owner_controls_stays_with_the_owner() {
        let (ctx, dir) = bare_ctx("owner-only");
        for (method, target) in [
            ("PUT", "/v1/usage/limit"),
            ("POST", "/v1/usage/raise"),
            ("DELETE", "/v1/sites/example.com"),
            ("GET", "/v1/access"),
            ("PUT", "/v1/access/new-sites"),
            ("POST", "/v1/access/clients/planloopd"),
            ("DELETE", "/v1/access/clients/planloopd"),
            ("DELETE", "/v1/installs/npm"),
            ("GET", "/v1/keys"),
            ("PUT", "/v1/keys/openrouter"),
            ("DELETE", "/v1/keys/openrouter"),
            ("GET", "/v1/connections/github"),
            ("POST", "/v1/connections/github/sign-in"),
        ] {
            let r = route(
                &as_person(method, target, Some("p_sam1")),
                &ctx,
                Surface::Host,
                None,
            );
            assert_eq!(r.status, 403, "{method} {target}");
            assert_eq!(body_of(&r)["code"], "owner_only");
        }
        // Someone leaving is the owner's to say.
        let forget = as_person("DELETE", "/v1/people/p_sam1", Some("p_alex1"));
        assert_eq!(
            crate::people::refuse_member(&ctx, &forget).map(|r| r.status),
            Some(403)
        );
        let r = route(
            &as_person("GET", "/v1/usage", Some("p_sam1")),
            &ctx,
            Surface::Host,
            None,
        );
        assert_eq!(r.status, 200);
        assert_eq!(body_of(&r)["person"], "p_sam1");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_address_names_one_sandbox_or_none() {
        let (ctx, dir) = bare_ctx("ip");
        ctx.sandboxes
            .lock()
            .unwrap()
            .insert("sbx_a".into(), running("sbx_a", &dir.join("a.log")));
        ctx.remember_sandbox_ip("sbx_a", "172.21.0.2");
        ctx.remember_sandbox_ip("sbx_a", "127.0.0.1");
        assert_eq!(ctx.sandbox_for_ip("172.21.0.2").as_deref(), Some("sbx_a"));
        assert!(ctx.sandbox_for_ip("127.0.0.1").is_none());
        ctx.sandboxes
            .lock()
            .unwrap()
            .insert("sbx_b".into(), running("sbx_b", &dir.join("b.log")));
        ctx.remember_sandbox_ip("sbx_b", "172.21.0.2");
        assert!(
            ctx.sandbox_for_ip("172.21.0.2").is_none(),
            "two sandboxes on one address is not a guess"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_session_log_redacts_keys_and_refuses_an_unbounded_file() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-log-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secrets_path = dir.join("secrets.env");
        std::fs::write(&secrets_path, "ANTHROPIC_API_KEY=sk-real-key\n").unwrap();
        let policy = exeat_core::load_policy_str(
            "version: 1\ndefault: deny\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [api.anthropic.com]\n",
        )
        .unwrap();
        let secrets = crate::secrets::SecretStore::load(&policy, Some(&secrets_path)).unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        let log = dir.join("sbx_log.log");
        std::fs::write(&log, "hello \u{1b}[31msk-real-key\u{1b}[0m\n").unwrap();
        ctx.sandboxes
            .lock()
            .unwrap()
            .insert("sbx_log".into(), running("sbx_log", &log));
        let request = crate::httpx::HttpRequest {
            method: "GET".into(),
            target: "/v1/sessions/sbx_log/log".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = session_log(&ctx, &request);
        assert_eq!(response.status, 200);
        let text = String::from_utf8(response.body).unwrap();
        assert!(text.contains("\u{1b}[31m"), "ANSI stays: {text}");
        assert!(text.contains("[redacted]"));
        assert!(!text.contains("sk-real-key"));
        let big = dir.join("big.log");
        std::fs::write(&big, vec![b'x'; (LOG_MAX_BYTES as usize) + 8]).unwrap();
        ctx.sandboxes
            .lock()
            .unwrap()
            .insert("sbx_big".into(), running("sbx_big", &big));
        let too_big = crate::httpx::HttpRequest {
            method: "GET".into(),
            target: "/v1/sessions/sbx_big/log".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert_eq!(session_log(&ctx, &too_big).status, 413);
        let tail = crate::httpx::HttpRequest {
            method: "GET".into(),
            target: "/v1/sessions/sbx_big/log?tail_bytes=4".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let tailed = session_log(&ctx, &tail);
        assert_eq!(tailed.status, 200);
        assert_eq!(tailed.body, b"xxxx");
        assert!(tailed
            .headers
            .iter()
            .any(|(name, value)| name == "x-exeat-truncated" && value == "true"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_finished_run_s_log_can_be_removed_and_a_running_one_s_cannot() {
        let (ctx, dir) = bare_ctx("remove-log");
        let log = dir.join("sbx_gone.log");
        std::fs::write(&log, "a made-up message\n").unwrap();
        ctx.sandboxes
            .lock()
            .unwrap()
            .insert("sbx_gone".into(), running("sbx_gone", &log));
        let path = "/v1/sessions/sbx_gone/log";
        assert_eq!(remove_session_log(&ctx, path).status, 409);
        assert!(log.exists());
        ctx.sandboxes
            .lock()
            .unwrap()
            .get_mut("sbx_gone")
            .unwrap()
            .status = "exited".into();
        assert_eq!(remove_session_log(&ctx, path).status, 200);
        assert!(!log.exists());
        assert_eq!(remove_session_log(&ctx, path).status, 200, "already gone");
        assert_eq!(
            remove_session_log(&ctx, "/v1/sessions/sbx_none/log").status,
            404
        );
        let list = list_sessions(&ctx, None);
        let list = String::from_utf8(list.body).unwrap();
        assert!(list.contains("sbx_gone"), "the run itself stays: {list}");
        assert!(!list.contains("made-up"), "{list}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_is_an_alias_for_prompt() {
        assert_eq!(
            coalesce_prompt(String::new(), "from task".into()),
            "from task"
        );
        assert_eq!(
            coalesce_prompt("from prompt".into(), "from task".into()),
            "from prompt"
        );
    }

    #[test]
    fn the_runtime_code_wins_and_an_unknown_status_stays_unknown() {
        assert_eq!(resolve_exit(Some(3), None), Some(3));
        assert_eq!(resolve_exit(Some(0), Some(137)), Some(137));
        assert_eq!(resolve_exit(None, Some(0)), Some(0));
        assert_eq!(resolve_exit(None, None), None);
        assert_eq!(
            parse_guest_status("ipv6=off\nexit=143\n"),
            GuestStatus {
                exit: Some(143),
                ipv6: Some(false)
            }
        );
        assert_eq!(parse_guest_status("ipv6=on\n").exit, None);
        assert_eq!(parse_guest_status("ipv6=on\n").ipv6, Some(true));
        assert_eq!(parse_guest_status("7\n").exit, Some(7));
        assert_eq!(parse_guest_status("exit=lots\nipv6=maybe").exit, None);
        assert_eq!(parse_guest_status("").exit, None);
    }

    fn run_wrapped(command: &[&str]) -> (i32, GuestStatus) {
        let dir = std::env::temp_dir().join(format!(
            "exeat-wrap-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let status = dir.join("status");
        std::fs::write(dir.join("ready"), b"ready\n").unwrap();
        let owned: Vec<String> = command.iter().map(|part| part.to_string()).collect();
        let wrapped = wrap_command(&owned, status.to_str().unwrap(), Input::Empty);
        let out = std::process::Command::new(&wrapped[0])
            .args(&wrapped[1..])
            .output()
            .unwrap();
        let code = out.status.code().unwrap_or(-1);
        let guest = read_guest_status(&status);
        let _ = std::fs::remove_dir_all(&dir);
        (code, guest)
    }

    #[test]
    fn the_wrapper_keeps_exit_codes_and_signal_deaths() {
        let (code, guest) = run_wrapped(&["sh", "-c", "exit 3"]);
        assert_eq!(code, 3);
        assert_eq!(guest.exit, Some(3));
        assert!(guest.ipv6.is_some());
        let (code, guest) = run_wrapped(&["true"]);
        assert_eq!((code, guest.exit), (0, Some(0)));
        // A command killed by SIGTERM is 128+15 to the shell.
        let (code, guest) = run_wrapped(&["sh", "-c", "kill -TERM $$"]);
        assert_eq!((code, guest.exit), (143, Some(143)));
        // Arguments with spaces and quotes reach the command unchanged.
        let (code, _) = run_wrapped(&["sh", "-c", "[ \"$1\" = \"a b'c\" ]", "x", "a b'c"]);
        assert_eq!(code, 0);
        let (code, guest) = run_wrapped(&["/nonexistent/agent"]);
        assert_eq!(code, 127);
        assert_eq!(guest.exit, Some(127));
    }

    /// A pipe that stays open and brings nothing: the agent sees an end at once, a sign-in waits.
    #[test]
    fn only_a_sign_in_keeps_its_input() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-input-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let status = dir.join("status");
        std::fs::write(dir.join("ready"), b"ready\n").unwrap();
        for (input, ends) in [(Input::Empty, true), (Input::Open, false)] {
            let wrapped = wrap_command(&["cat".into()], status.to_str().unwrap(), input);
            let mut child = std::process::Command::new(&wrapped[0])
                .args(&wrapped[1..])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let open = child.stdin.take();
            thread::sleep(Duration::from_millis(500));
            assert_eq!(child.try_wait().unwrap().is_some(), ends, "{input:?}");
            drop(open);
            assert!(child.wait().unwrap().success());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_agent_does_not_start_until_its_address_is_registered() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-ready-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let status = dir.join("status");
        let marker = dir.join("marker");
        let ready = dir.join("ready");
        let owned = vec!["touch".into(), marker.display().to_string()];
        let wrapped = wrap_command(&owned, status.to_str().unwrap(), Input::Empty);
        let mut child = std::process::Command::new(&wrapped[0])
            .args(&wrapped[1..])
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(300));
        assert!(
            !marker.exists(),
            "the agent ran before its address was registered"
        );
        std::fs::write(&ready, b"ready\n").unwrap();
        let finished = child.wait().unwrap();
        assert!(finished.success(), "{finished}");
        assert!(marker.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_agent_stops_when_the_address_is_never_registered() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-noready-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let status = dir.join("status");
        let marker = dir.join("marker");
        let owned = vec!["touch".into(), marker.display().to_string()];
        let wrapped = wrap_command(&owned, status.to_str().unwrap(), Input::Empty);
        let out = std::process::Command::new(&wrapped[0])
            .args(&wrapped[1..])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(75));
        assert!(!marker.exists());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("not registered"), "{stderr}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_exit_status_goes_through_a_writable_directory_mount() {
        use std::os::unix::fs::PermissionsExt;
        let state = std::env::temp_dir().join(format!("exeat-rundir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("ca.crt"), "ca").unwrap();
        let run = prepare_run_dir(&state, "sbx_d", "exeat-sbx_d", false).unwrap();
        // A directory the sandbox user can create `exit` in, never a file mount.
        assert!(run.out.is_dir());
        assert_eq!(
            std::fs::metadata(&run.out).unwrap().permissions().mode() & 0o777,
            0o777
        );
        assert_eq!(run.status, run.out.join("exit"));
        assert!(!run.status.exists());
        assert_eq!(
            std::path::Path::new(GUEST_STATUS_PATH).parent().unwrap(),
            std::path::Path::new(GUEST_STATUS_DIR)
        );
        // The run directory itself stays private to the host user.
        assert_eq!(
            std::fs::metadata(&run.dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Nothing written means the exit is unknown, which `exeat run` reports as a failure.
        assert_eq!(read_guest_status(&run.status).exit, None);
        assert_eq!(resolve_exit(None, None), None);
        std::fs::write(&run.status, "ipv6=off\nexit=143\n").unwrap();
        assert_eq!(read_guest_status(&run.status).exit, Some(143));
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn only_a_matching_prefix_gets_a_tail() {
        assert_eq!(missing_tail(b"a\n", b"a\nb\n"), Some(&b"b\n"[..]));
        assert_eq!(missing_tail(b"a\nb\n", b"a\nb\n"), None);
        assert_eq!(missing_tail(b"x\n", b"a\nb\n"), None);
        assert_eq!(missing_tail(b"", b"a\n"), Some(&b"a\n"[..]));
    }

    /// Stands in for `container`: the follower never exits on its own, the
    /// container stops after a moment with no runtime exit code, and the
    /// full log has a line the follower never wrote.
    struct StuckFollower {
        removed: Mutex<Vec<String>>,
    }

    impl Backend for StuckFollower {
        fn name(&self) -> &str {
            "container"
        }
        fn tested(&self) -> bool {
            false
        }
        fn ensure_network(&self, name: &str) -> anyhow::Result<NetworkInfo> {
            Ok(NetworkInfo {
                name: name.into(),
                subnet: String::new(),
                gateway: String::new(),
            })
        }
        fn remove_network(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn run(&self, spec: &SandboxSpec) -> anyhow::Result<String> {
            Ok(spec.name.clone())
        }
        fn logs_to_file(
            &self,
            _: &str,
            log_path: &std::path::Path,
        ) -> anyhow::Result<std::process::Child> {
            let file = crate::auditlog::create_private(log_path, true)?;
            Ok(std::process::Command::new("sh")
                .args(["-c", "echo first; exec sleep 600"])
                .stdout(file)
                .spawn()?)
        }
        fn wait(&self, _: &str) -> anyhow::Result<Option<i32>> {
            thread::sleep(Duration::from_millis(300));
            Ok(None)
        }
        fn remove(&self, id: &str) -> anyhow::Result<()> {
            self.removed.lock().unwrap().push(id.into());
            Ok(())
        }
        fn logs_snapshot(&self, _: &str) -> anyhow::Result<Vec<u8>> {
            Ok(b"first\nlast line\n".to_vec())
        }
    }

    #[test]
    fn a_follower_that_never_exits_is_reaped_and_the_tail_is_kept() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-finish-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        let backend = Arc::new(StuckFollower {
            removed: Mutex::new(Vec::new()),
        });
        let run = prepare_run_dir(&ctx.state_dir, "sbx_t", "exeat-sbx_t", true).unwrap();
        std::fs::write(&run.status, "ipv6=off\nexit=4\n").unwrap();
        let log_path = ctx.state_dir.join("sbx_t.log");
        let logs = backend.logs_to_file("c1", &log_path).unwrap();
        let pid = logs.id();
        ctx.sandboxes.lock().unwrap().insert(
            "sbx_t".into(),
            SandboxRecord {
                id: "sbx_t".into(),
                container_id: "c1".into(),
                status: "running".into(),
                exit_code: None,
                log_path: log_path.display().to_string(),
                agent: None,
                guest_ipv6: None,
                browser: false,
                started: None,
                project: None,
                model: None,
                backend: None,
                stop_requested: false,
                idle_stopped_after: None,
                memory_mb: None,
                ran_out: false,
                warnings: Vec::new(),
                credential: None,
                auth: None,
                ollama: false,
                person: None,
            },
        );
        let started = std::time::Instant::now();
        let events = session_channel(&ctx, "sbx_t");
        finish_session(
            &ctx,
            backend.clone(),
            events,
            "sbx_t",
            "c1",
            logs,
            &log_path,
            &run.dir,
            &run.status,
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(
            std::fs::read_to_string(&log_path).unwrap(),
            "first\nlast line\n"
        );
        let record = ctx.sandboxes.lock().unwrap().get("sbx_t").cloned().unwrap();
        assert_eq!(record.status, "exited");
        assert_eq!(record.exit_code, Some(4));
        assert_eq!(record.guest_ipv6, Some(false));
        assert_eq!(*backend.removed.lock().unwrap(), vec!["c1".to_string()]);
        assert!(!run.dir.exists());
        // The follower was reaped: no process with that pid is left.
        #[cfg(target_os = "linux")]
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        let _ = pid;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Like Apple container 1.7.1: `wait` cannot tell that `remove` deleted
    /// the container, so it blocks for as long as the real one polls.
    struct SlowToNotice {
        removed: Mutex<Vec<String>>,
    }

    impl Backend for SlowToNotice {
        fn name(&self) -> &str {
            "container"
        }
        fn tested(&self) -> bool {
            false
        }
        fn ensure_network(&self, name: &str) -> anyhow::Result<NetworkInfo> {
            Ok(NetworkInfo {
                name: name.into(),
                subnet: String::new(),
                gateway: String::new(),
            })
        }
        fn remove_network(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn run(&self, spec: &SandboxSpec) -> anyhow::Result<String> {
            Ok(spec.name.clone())
        }
        fn logs_to_file(
            &self,
            _: &str,
            log_path: &std::path::Path,
        ) -> anyhow::Result<std::process::Child> {
            let file = crate::auditlog::create_private(log_path, true)?;
            Ok(std::process::Command::new("sh")
                .args(["-c", "echo working; exec sleep 600"])
                .stdout(file)
                .spawn()?)
        }
        fn wait(&self, _: &str) -> anyhow::Result<Option<i32>> {
            thread::sleep(Duration::from_secs(60));
            Ok(None)
        }
        fn remove(&self, id: &str) -> anyhow::Result<()> {
            self.removed.lock().unwrap().push(id.into());
            Ok(())
        }
    }

    #[test]
    fn a_stopped_session_exits_at_once_and_a_second_stop_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-stop-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        let slow = Arc::new(SlowToNotice {
            removed: Mutex::new(Vec::new()),
        });
        let backend: Arc<dyn Backend> = slow.clone();
        let run = prepare_run_dir(&ctx.state_dir, "sbx_s", "exeat-sbx_s", true).unwrap();
        let log_path = ctx.state_dir.join("sbx_s.log");
        let logs = backend.logs_to_file("c9", &log_path).unwrap();
        ctx.sandboxes.lock().unwrap().insert(
            "sbx_s".into(),
            SandboxRecord {
                id: "sbx_s".into(),
                container_id: "c9".into(),
                status: "running".into(),
                exit_code: None,
                log_path: log_path.display().to_string(),
                agent: Some("demo".into()),
                guest_ipv6: None,
                browser: false,
                started: None,
                project: None,
                model: None,
                backend: Some("apple".into()),
                stop_requested: false,
                idle_stopped_after: None,
                memory_mb: None,
                ran_out: false,
                warnings: Vec::new(),
                credential: None,
                auth: None,
                ollama: false,
                person: None,
            },
        );
        let events = session_channel(&ctx, "sbx_s");
        let waiter = {
            let ctx = Arc::clone(&ctx);
            let backend = Arc::clone(&backend);
            let log_path = log_path.clone();
            thread::spawn(move || {
                finish_session(
                    &ctx,
                    backend,
                    events,
                    "sbx_s",
                    "c9",
                    logs,
                    &log_path,
                    &run.dir,
                    &run.status,
                )
            })
        };
        let started = std::time::Instant::now();
        let first = stop_session(&ctx, "/v1/sessions/sbx_s/stop", Some(&backend));
        assert_eq!(first.status, 200);
        let second = stop_session(&ctx, "/v1/sessions/sbx_s/stop", Some(&backend));
        assert_eq!(second.status, 409);
        assert!(String::from_utf8_lossy(&second.body).contains("already stopping"));
        waiter.join().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "took {:?}",
            started.elapsed()
        );
        let record = ctx.sandboxes.lock().unwrap().get("sbx_s").cloned().unwrap();
        assert_eq!(record.status, "exited");
        assert_eq!(record.exit_code, Some(STOPPED_EXIT));
        assert!(ctx.stop_signals.lock().unwrap().is_empty());
        let third = stop_session(&ctx, "/v1/sessions/sbx_s/stop", Some(&backend));
        assert_eq!(third.status, 409);
        let audit = std::fs::read_to_string(ctx.audit.path()).unwrap();
        assert!(audit.contains("demo stopped by you"), "{audit}");
        assert!(slow.removed.lock().unwrap().contains(&"c9".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stop_keeps_a_code_the_backend_reports_in_time() {
        let (sender, receiver) = std::sync::mpsc::channel();
        sender.send(WaitEvent::Stopped).unwrap();
        sender.send(WaitEvent::Exited(Ok(Some(143)))).unwrap();
        assert_eq!(
            await_exit(&receiver, Duration::from_millis(50)),
            (Ok(Some(143)), true)
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        sender.send(WaitEvent::Stopped).unwrap();
        assert_eq!(
            await_exit(&receiver, Duration::from_millis(50)),
            (Ok(None), true)
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        sender.send(WaitEvent::Exited(Ok(Some(0)))).unwrap();
        assert_eq!(
            await_exit(&receiver, Duration::from_millis(50)),
            (Ok(Some(0)), false)
        );
    }

    #[test]
    fn a_task_is_validated_and_quoted_for_the_terminal() {
        let keys = vec!["sk-ant-placeholder-real".to_string()];
        assert!(validate_prompt("Fix the failing tests", &keys).is_ok());
        assert!(validate_prompt("   ", &keys).is_err());
        assert!(validate_prompt("-rf /", &keys).unwrap_err().contains("'-'"));
        assert!(validate_prompt("a\0b", &keys).unwrap_err().contains("NUL"));
        assert!(validate_prompt(&"x".repeat(MAX_PROMPT_BYTES + 1), &keys)
            .unwrap_err()
            .contains("limit"));
        assert!(validate_prompt(&"x".repeat(MAX_PROMPT_BYTES), &keys).is_ok());
        assert!(validate_prompt("use sk-ant-placeholder-real", &keys)
            .unwrap_err()
            .contains("real keys"));

        let claude = vec!["-p".to_string()];
        assert_eq!(
            equivalent_command(
                "/Users/me/app",
                "claude",
                None,
                &claude,
                Some("Fix the tests"),
                None,
                None,
                None
            ),
            "exeat run --project /Users/me/app claude -p 'Fix the tests'"
        );
        assert_eq!(
            equivalent_command(
                "/p",
                "claude",
                None,
                &claude,
                Some("don't break $HOME"),
                None,
                None,
                None
            ),
            "exeat run --project /p claude -p 'don'\\''t break $HOME'"
        );
        assert_eq!(
            equivalent_command(
                "/p",
                "ollama",
                Some("llama3.1"),
                &["exec".to_string()],
                Some("Summarise README"),
                None,
                None,
                None
            ),
            "exeat run --project /p --model llama3.1 ollama exec 'Summarise README'"
        );
        assert_eq!(
            equivalent_command(
                "/p",
                "claude",
                None,
                &claude,
                Some("hi"),
                Some("anthropic"),
                None,
                None
            ),
            "exeat run --project /p --auth anthropic claude -p hi"
        );
        assert_eq!(
            equivalent_command("/p", "claude", None, &claude, None, None, None, None),
            "exeat run --project /p claude"
        );
    }

    #[test]
    fn the_quoted_task_survives_a_real_shell() {
        let task = "don't stop; echo $HOME `id` \"q\" \\ done";
        let line = format!("printf %s {}", shell_quote(task));
        let out = std::process::Command::new("sh")
            .args(["-c", &line])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), task);
    }
}
