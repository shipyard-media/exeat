use crate::ca::install_crypto;
use crate::httpx::{
    encode_request, hop_by_hop, host_header_name, read_http_message, response_bytes,
    split_absolute_url, split_host_port, text_response, write_response, HttpRequest, IoBuf,
    MAX_BODY_BYTES,
};
use crate::state::{Shared, Upstream};
use anyhow::{anyhow, Context, Result};
use exeat_core::{
    decide_network, rewrite_headers, Approval, ApprovalState, AuditEvent, Decision, NetworkRequest,
    NAME,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

static CLIENT: OnceLock<Arc<ClientConfig>> = OnceLock::new();

/// What goes back to the sandbox: a whole response, or a loopback response
/// that is relayed as it arrives (see [`crate::relay`]).
pub(crate) enum Reply {
    Bytes(Vec<u8>),
    Stream(Box<crate::relay::Streaming>),
}

impl From<Vec<u8>> for Reply {
    fn from(bytes: Vec<u8>) -> Self {
        Reply::Bytes(bytes)
    }
}

/// Write `reply` to the client. A relay that fails after the head has
/// already gone out ends the connection; the client sees a cut-off body.
fn deliver(reply: Reply, client: &mut impl Write) -> Result<()> {
    match reply {
        Reply::Bytes(bytes) => {
            client.write_all(&bytes)?;
            client.flush()?;
        }
        Reply::Stream(streaming) => {
            if let Err(err) = crate::relay::relay(*streaming, client) {
                eprintln!("{NAME} proxy: relay ended early: {err:#}");
            }
        }
    }
    Ok(())
}

trait ProxyConn: Read + Write + Sized + Send + 'static {
    fn duplicate(&self) -> std::io::Result<Self>;
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
    fn shutdown_both(&self) -> std::io::Result<()>;
}

impl ProxyConn for TcpStream {
    fn duplicate(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
    fn shutdown_both(&self) -> std::io::Result<()> {
        self.shutdown(Shutdown::Both)
    }
}

impl ProxyConn for UnixStream {
    fn duplicate(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        UnixStream::set_read_timeout(self, timeout)
    }
    fn shutdown_both(&self) -> std::io::Result<()> {
        self.shutdown(Shutdown::Both)
    }
}

pub fn proxy_loop(listener: TcpListener, ctx: Arc<Shared>, shutdown: Arc<AtomicBool>) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                // BSD accept() inherits O_NONBLOCK from the listener. Linux does not.
                stream.set_nonblocking(false).ok();
                let ctx = Arc::clone(&ctx);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let ip = peer.ip();
                    crate::source::set(ctx.sandbox_for_ip(&ip.to_string()));
                    if let Err(err) = handle_client(stream, ctx, Some(ip), &[]) {
                        eprintln!("{NAME} proxy: {err:#}");
                    }
                    crate::source::set(None);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

pub fn proxy_unix_loop(listener: UnixListener, ctx: Arc<Shared>, shutdown: Arc<AtomicBool>) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).ok();
                let ctx = Arc::clone(&ctx);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let (source, prelude) = read_source_preamble(&stream);
                    crate::source::set(source.and_then(|ip| ctx.sandbox_for_ip(&ip.to_string())));
                    if let Err(err) = handle_client(stream, ctx, source, &prelude) {
                        eprintln!("{NAME} proxy: {err:#}");
                    }
                    crate::source::set(None);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

pub(crate) fn drive_proxy(
    stream: TcpStream,
    ctx: Arc<Shared>,
    source: Option<std::net::IpAddr>,
) -> Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    handle_client(stream, ctx, source, &[])
}

/// `EXEAT1 <token> <role> <ip>` written by the forwarder before the bytes it
/// copies. Anything else is the start of the HTTP request.
fn read_source_preamble(
    stream: &std::os::unix::net::UnixStream,
) -> (Option<std::net::IpAddr>, Vec<u8>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut dup = match stream.try_clone() {
        Ok(dup) => dup,
        Err(_) => return (None, Vec::new()),
    };
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match std::io::Read::read(&mut dup, &mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' || buf.len() > 240 {
                    break;
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&buf);
    // EXEAT1 <token> <role> <ip>. An empty token still starts with EXEAT1,
    // and that line is never part of the HTTP request.
    if text.starts_with("EXEAT1 ") || text.starts_with("EXEAT1\n") {
        let ip = text
            .split_whitespace()
            .skip(1)
            .find_map(|part| part.parse().ok());
        return (ip, Vec::new());
    }
    (None, buf)
}

fn handle_client<S: ProxyConn>(
    mut stream: S,
    ctx: Arc<Shared>,
    source: Option<std::net::IpAddr>,
    prelude: &[u8],
) -> Result<()> {
    // The sandbox id comes from this connection's source address, not from
    // whichever run was started most recently. The accept loops set the same
    // value; doing it here covers every caller that already knows the source.
    crate::source::set(source.and_then(|ip| ctx.sandbox_for_ip(&ip.to_string())));
    let mut io = IoBuf::new(stream.duplicate()?);
    io.prepend(prelude);
    let mut request = io.read_request()?;
    // Set for every connection, so nothing is left over from another one.
    crate::source::set_quiet(take_quiet(&mut request));
    stream.set_read_timeout(None).ok();
    if request.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(stream, &request, &ctx, source)
    } else {
        deliver(dispatch_absolute(&ctx, &request, source), &mut stream)?;
        let _ = stream.shutdown_both();
        Ok(())
    }
}

/// Whether the request says not to ask about its site, taking the marker off
/// so no website sees it. The sandbox's browser sets it on everything but the
/// page the agent is opening: files a page loads from other sites, and calls
/// the browser makes by itself. It only ever makes the proxy open less.
fn take_quiet(request: &mut HttpRequest) -> bool {
    let quiet = request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case(crate::httpx::SITE_ASK_HEADER)
            && value.trim().eq_ignore_ascii_case("no")
    });
    request
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case(crate::httpx::SITE_ASK_HEADER));
    quiet
}

fn handle_connect<S: ProxyConn>(
    mut stream: S,
    request: &HttpRequest,
    ctx: &Shared,
    source: Option<std::net::IpAddr>,
) -> Result<()> {
    let (host, port) = split_host_port(&request.target, 443)?;
    let empty = Vec::new();
    let policy = policy_for(ctx, source);
    let decision = decide_network(
        &policy,
        &ctx.session,
        &NetworkRequest {
            destination_host: &host,
            destination_port: port,
            method: "CONNECT",
            path: "",
            host_header: None,
            headers: &empty,
        },
    );
    // A site the person lets a secret go to is read here instead of passed
    // through, so the placeholder can be swapped. The yes to the secret
    // opened it; a request without the placeholder is asked about as usual.
    let for_secret = port == 443 && serves_secret(ctx, &host);
    let opened = match &decision {
        _ if for_secret => Some((None, true, None)),
        Decision::Deny { reason } => {
            record_refused(ctx, &host, "", "CONNECT", reason, "site_blocked", None);
            write_response(&mut stream, &blocked(reason))?;
            return Ok(());
        }
        Decision::Ask {
            label,
            reason,
            mitm,
            upstream,
            site: Some(site),
            ..
        } => match ask_site(ctx, site, label, reason, &host, "", "CONNECT") {
            Ok(id) => Some((id, *mitm, upstream.clone())),
            Err(response) => {
                write_response(&mut stream, &response)?;
                return Ok(());
            }
        },
        Decision::Ask {
            label,
            reason,
            mitm,
            upstream,
            site: None,
            ..
        } => match wait_approval(
            ctx,
            label,
            reason,
            &host,
            "",
            "CONNECT",
            &[],
            &crate::github_gate::Gate::default(),
        ) {
            Ok(id) => Some((id, *mitm, upstream.clone())),
            Err(response) => {
                write_response(&mut stream, &response)?;
                return Ok(());
            }
        },
        Decision::Allow { mitm, upstream, .. } => Some((None, *mitm, upstream.clone())),
    };
    let Some((approval_id, mitm, _upstream)) = opened else {
        return Ok(());
    };
    stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    stream.flush()?;
    if !mitm {
        match connect_public(&host, port) {
            Ok(remote) => {
                record(
                    ctx,
                    "allow",
                    &host,
                    "",
                    "CONNECT",
                    "tunnel",
                    None,
                    approval_id,
                    None,
                );
                tunnel(stream, remote);
            }
            Err(err) => record(
                ctx,
                "deny",
                &host,
                "",
                "CONNECT",
                &format!("upstream dial failed: {err}"),
                None,
                approval_id,
                None,
            ),
        }
        return Ok(());
    }
    let config = ctx.ca.server_config(&host)?;
    let connection = ServerConnection::new(config).map_err(|err| anyhow!("tls server: {err}"))?;
    let mut tls = StreamOwned::new(connection, stream);
    let mut io = IoBuf::new(&mut tls);
    let inner = match io.read_request() {
        Ok(inner) => inner,
        Err(err) => {
            record(
                ctx,
                "deny",
                &host,
                "",
                "CONNECT",
                &format!("mitm read failed: {err}"),
                None,
                approval_id,
                None,
            );
            return Ok(());
        }
    };
    let reply = dispatch_origin(ctx, &host, port, &inner, source);
    deliver(reply, io.stream)?;
    Ok(())
}

fn local_upstream(upstream: &Option<String>) -> bool {
    matches!(
        upstream.as_deref(),
        Some(value) if value.starts_with("http://127.0.0.1") || value.starts_with("ollama")
    )
}

fn policy_for(ctx: &Shared, source: Option<std::net::IpAddr>) -> exeat_core::Policy {
    let ip = source.map(|addr| addr.to_string());
    crate::localserver::effective_policy(ctx, ip.as_deref())
}

fn dispatch_absolute(
    ctx: &Shared,
    request: &HttpRequest,
    source: Option<std::net::IpAddr>,
) -> Reply {
    let (host, port, path, query, https) = match split_absolute_url(&request.target) {
        Ok(parts) => parts,
        Err(err) => {
            return response_bytes(&text_response(400, "Bad Request", &err.to_string())).into()
        }
    };
    finish(
        ctx,
        source,
        &host,
        port,
        &path,
        &query,
        https,
        &request.method,
        request.lower_headers(),
        &request.body,
    )
}

fn dispatch_origin(
    ctx: &Shared,
    host: &str,
    port: u16,
    request: &HttpRequest,
    source: Option<std::net::IpAddr>,
) -> Reply {
    let (path, query) = match request.target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (request.target.clone(), String::new()),
    };
    finish(
        ctx,
        source,
        host,
        port,
        &path,
        &query,
        true,
        &request.method,
        request.lower_headers(),
        &request.body,
    )
}

fn finish(
    ctx: &Shared,
    source: Option<IpAddr>,
    host: &str,
    port: u16,
    path: &str,
    query: &str,
    https: bool,
    method: &str,
    headers: Vec<(String, String)>,
    body: &[u8],
) -> Reply {
    let host_header = headers
        .iter()
        .find(|(name, _)| name == "host")
        .map(|(_, value)| host_header_name(value));
    if let Some(reply) = with_vault(
        ctx,
        host,
        port,
        path,
        query,
        https,
        method,
        host_header.as_deref(),
        &headers,
        body,
    ) {
        return reply;
    }
    let authorize = || {
        let policy = policy_for(ctx, source);
        let decision = decide_network(
            &policy,
            &ctx.session,
            &NetworkRequest {
                destination_host: host,
                destination_port: port,
                method,
                path,
                host_header: host_header.as_deref(),
                headers: &headers,
            },
        );
        crate::github_gate::apply(ctx, &policy, host, method, path, body, decision)
    };
    let (decision, gate) = authorize();
    // The GitHub connection is the Mac's owner's: a family member's sandbox
    // never gets its token, whatever the policy says.
    let github = match &decision {
        Decision::Allow { injections, .. } | Decision::Ask { injections, .. } => {
            injections.iter().any(|plan| plan.secret_id == "github")
        }
        Decision::Deny { .. } => false,
    };
    if github
        && crate::source::current()
            .and_then(|sandbox| ctx.sandbox_person(&sandbox))
            .is_some()
    {
        let reason = "GitHub is connected for the Mac's owner only";
        record(ctx, "deny", host, path, method, reason, None, None, None);
        return response_bytes(&text_response(403, "Forbidden", reason)).into();
    }
    let (injections, upstream, label, approval_id) = match &decision {
        Decision::Deny { reason } if whole_site_denied(ctx, source, host, port) => {
            record_refused(ctx, host, path, method, reason, "site_blocked", None);
            return response_bytes(&blocked(reason)).into();
        }
        Decision::Deny { reason } => {
            record(ctx, "deny", host, path, method, reason, None, None, None);
            return response_bytes(&text_response(403, "Forbidden", reason)).into();
        }
        Decision::Ask {
            label,
            reason,
            upstream,
            site: Some(site),
            ..
        } => match ask_site(ctx, site, label, reason, host, path, method) {
            Ok(id) => {
                return forward_and_audit(
                    ctx,
                    host,
                    port,
                    path,
                    query,
                    https,
                    method,
                    headers,
                    body,
                    upstream.clone(),
                    None,
                    None,
                    id,
                    Some(label.clone()),
                )
            }
            Err(response) => return response_bytes(&response).into(),
        },
        Decision::Ask {
            label,
            reason,
            injections,
            upstream,
            ..
        } => {
            let id = if ctx.allows_host(host) && !gate.always_ask {
                None
            } else {
                if injections
                    .iter()
                    .any(|plan| !ctx.secrets.has(&plan.secret_id))
                {
                    let reason = "The credential is no longer available.";
                    record(
                        ctx,
                        "deny",
                        host,
                        path,
                        method,
                        reason,
                        None,
                        None,
                        Some(label.clone()),
                    );
                    return response_bytes(&rejection(path, body, reason)).into();
                }
                let id = match wait_approval(ctx, label, reason, host, path, method, body, &gate) {
                    Ok(id) => id,
                    Err(response) => return response_bytes(&response).into(),
                };
                let (current, current_gate) = authorize();
                if current != decision
                    || current_gate != gate
                    || source.and_then(|ip| ctx.sandbox_for_ip(&ip.to_string()))
                        != crate::source::current()
                {
                    let reason = "Authorization changed while this request was awaiting approval.";
                    record(
                        ctx,
                        "deny",
                        host,
                        path,
                        method,
                        reason,
                        None,
                        id,
                        Some(label.clone()),
                    );
                    return response_bytes(&rejection(path, body, reason)).into();
                }
                id
            };
            (injections, upstream, Some(label.clone()), id)
        }
        Decision::Allow {
            injections,
            upstream,
            label,
            ..
        } => (injections, upstream, label.clone(), None),
    };
    if crate::ollama::body_requests_cloud_model(body) && local_upstream(upstream) {
        let reason = "an Ollama cloud model would send the prompt off this Mac";
        record(
            ctx,
            "deny",
            host,
            path,
            method,
            reason,
            None,
            approval_id,
            label,
        );
        return response_bytes(&text_response(403, "Forbidden", reason)).into();
    }
    let injected = injections.first().map(|plan| plan.secret_id.clone());
    // A family member's sandbox is sent the family's keys and their own
    // accounts, never the owner's account.
    let person = crate::source::current().and_then(|sandbox| ctx.sandbox_person(&sandbox));
    let person = person.as_deref();
    let headers = if injections.is_empty() {
        headers
    } else {
        match rewrite_headers(&headers, injections, &|id| {
            let value = crate::people::secret_value(ctx, person, id);
            if value.is_none()
                && person.is_none()
                && ctx.secrets.has(id)
                && ctx.secrets.refresh_permanently_failed(id)
            {
                ctx.creds.mark_refresh_failed(ctx, id);
            }
            value
        }) {
            Ok(headers) => headers,
            Err(err) => {
                record(
                    ctx,
                    "deny",
                    host,
                    path,
                    method,
                    &err.to_string(),
                    None,
                    approval_id,
                    label,
                );
                return response_bytes(&rejection(
                    path,
                    body,
                    "The credential is no longer available.",
                ))
                .into();
            }
        }
    };
    // How the owner's sign-in is doing isn't told by an answer to someone
    // else's.
    let checked = injected
        .clone()
        .filter(|id| person.is_none() || !crate::people::is_account(ctx, id));
    forward_and_audit(
        ctx,
        host,
        port,
        path,
        query,
        https,
        method,
        headers,
        body,
        upstream.clone(),
        injected,
        checked,
        approval_id,
        label,
    )
}

/// Whether the sandbox on this connection may send a saved or one-time
/// secret to `host`, by the person's yes and still by the settings.
fn serves_secret(ctx: &Shared, host: &str) -> bool {
    let Some(sandbox) = crate::source::current() else {
        return false;
    };
    let person = ctx.sandbox_person(&sandbox);
    ctx.vault.serves(person.as_deref(), &sandbox, host)
        && crate::vault::api::site_open(ctx, &sandbox, host).is_ok()
}

/// A request that carries a vault placeholder: sent with the value when the
/// person allowed this site and header, refused otherwise. None when it
/// carries none.
fn with_vault(
    ctx: &Shared,
    host: &str,
    port: u16,
    path: &str,
    query: &str,
    https: bool,
    method: &str,
    host_header: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> Option<Reply> {
    use crate::vault::Swap;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.as_str();
    let sandbox = crate::source::current();
    let person = sandbox.as_deref().and_then(|id| ctx.sandbox_person(id));
    let secure = https && port == 443 && host_header.is_none_or(|h| h.eq_ignore_ascii_case(host));
    let refuse = |reason: &str| {
        let mut event = AuditEvent::new(&ctx.session.id, "deny", reason, "vault");
        event.host = Some(host.to_string());
        event.path = Some(path.to_string());
        event.method = Some(method.to_string());
        event.sandbox = sandbox.clone();
        ctx.publish_audit(&event);
        Some(response_bytes(&text_response(403, "Forbidden", reason)).into())
    };
    let (headers, names, mut needles) =
        match ctx
            .vault
            .swap(person.as_deref(), sandbox.as_deref(), host, secure, headers)
        {
            Swap::None => return None,
            Swap::Refused(reason) => return refuse(&reason),
            Swap::Send {
                headers,
                names,
                needles,
            } => (headers, names, needles),
        };
    if let Err(reason) =
        crate::vault::api::site_open(ctx, sandbox.as_deref().unwrap_or_default(), host)
    {
        return refuse(&reason);
    }
    let sent = forward(
        ctx, host, port, path, query, https, method, &headers, body, None,
    );
    needles.extend(ctx.secrets.needles());
    let names = names
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut event = AuditEvent::new(
        &ctx.session.id,
        if sent.is_ok() { "allow" } else { "error" },
        match &sent {
            Ok(_) => format!("{names} used at {host}"),
            Err(err) => exeat_core::redact(
                &format!("{names} for {host}: forward failed: {err}"),
                &needles,
            ),
        },
        "vault",
    );
    event.host = Some(host.to_string());
    event.path = Some(path.to_string());
    event.method = Some(method.to_string());
    event.sandbox = sandbox.clone();
    event.secret_injected = sent.is_ok();
    ctx.publish_audit(&event);
    Some(match sent {
        Ok(Reply::Bytes(bytes)) => {
            crate::httpx::redact_http_response_for(&bytes, &needles, method).into()
        }
        // Only a loopback upstream streams, and a secret never goes to one.
        Ok(Reply::Stream(_)) | Err(_) => response_bytes(&text_response(
            502,
            "Bad Gateway",
            "upstream request failed",
        ))
        .into(),
    })
}

fn forward_and_audit(
    ctx: &Shared,
    host: &str,
    port: u16,
    path: &str,
    query: &str,
    https: bool,
    method: &str,
    headers: Vec<(String, String)>,
    body: &[u8],
    upstream: Option<String>,
    injected: Option<String>,
    checked: Option<String>,
    approval_id: Option<String>,
    label: Option<String>,
) -> Reply {
    match forward(
        ctx,
        host,
        port,
        path,
        query,
        https,
        method,
        &headers,
        body,
        upstream.as_deref(),
    ) {
        Ok(reply) => {
            if let Some(id) = &checked {
                if let Some(status) = crate::credhealth::reply_status(&reply) {
                    // A whole reply has its body, which tells a refused key on a 400.
                    let body = match &reply {
                        Reply::Bytes(bytes) => crate::httpx::find_header_end(bytes)
                            .map_or(&[][..], |end| &bytes[end..]),
                        Reply::Stream(_) => &[][..],
                    };
                    crate::credhealth::observe_reply(ctx, id, status, body);
                }
            }
            record(
                ctx,
                "allow",
                host,
                path,
                method,
                if injected.is_some() {
                    "credential injected"
                } else {
                    "forwarded"
                },
                injected,
                approval_id,
                label,
            );
            match reply {
                Reply::Bytes(bytes) => {
                    crate::httpx::redact_http_response_for(&bytes, &ctx.secrets.needles(), method)
                        .into()
                }
                // Redacted as it streams, in crate::relay.
                stream @ Reply::Stream(_) => stream,
            }
        }
        Err(err) => {
            record(
                ctx,
                "deny",
                host,
                path,
                method,
                &format!("forward failed: {err}"),
                None,
                approval_id,
                label,
            );
            response_bytes(&text_response(
                502,
                "Bad Gateway",
                "upstream request failed",
            ))
            .into()
        }
    }
}

fn wait_approval(
    ctx: &Shared,
    label: &str,
    reason: &str,
    host: &str,
    path: &str,
    method: &str,
    body: &[u8],
    gate: &crate::github_gate::Gate,
) -> std::result::Result<Option<String>, crate::httpx::HttpResponse> {
    if crate::source::quiet() {
        let site = exeat_core::site::site_of(host).unwrap_or_else(|| host.to_string());
        return Err(left_out(ctx, &site, label, host, path, method));
    }
    let id = rid("ap");
    let push = if path.ends_with("/git-receive-pack") {
        crate::pushinfo::for_request(ctx, host, path, body)
    } else {
        None
    };
    if gate.refuse_rewrites {
        if let Some(reason) = crate::github_gate::rewrite_reason(push.as_ref()) {
            record(
                ctx,
                "deny",
                host,
                path,
                method,
                reason,
                None,
                None,
                Some(label.to_string()),
            );
            return Err(rejection(path, body, reason));
        }
    }
    let approval = Approval {
        id: id.clone(),
        session_id: ctx.session.id.clone(),
        sandbox_id: crate::source::current(),
        label: label.to_string(),
        detail: format!("{method} {path} host={host}"),
        created: chrono::Utc::now().to_rfc3339(),
        state: ApprovalState::Pending,
        host: Some(host.to_string()),
        expires: Some((chrono::Utc::now() + ctx.approval_timeout).to_rfc3339()),
        push,
        pull_request: gate.pull_request.clone(),
        site: None,
        sites: Vec::new(),
        page: None,
        install: None,
        secret: None,
    };
    ctx.broker.submit(approval.clone());
    record(
        ctx,
        "ask",
        host,
        path,
        method,
        reason,
        None,
        Some(id.clone()),
        Some(label.to_string()),
    );
    ctx.publish_approval(&approval);
    eprintln!("{NAME}: approval {id} pending ({label})");
    match ctx.broker.wait(&id, ctx.approval_timeout) {
        Ok(ApprovalState::Approved) => Ok(Some(id)),
        Ok(ApprovalState::Denied) => Err(rejection(path, body, "exeat: push denied by human")),
        Ok(ApprovalState::Pending) | Ok(ApprovalState::Expired) | Err(_) => {
            if let Some(expired) = ctx.broker.get(&id) {
                ctx.publish_approval(&expired);
            }
            record(
                ctx,
                "deny",
                host,
                path,
                method,
                "exeat: approval expired",
                None,
                Some(id),
                Some(label.to_string()),
            );
            Err(rejection(path, body, "exeat: approval expired"))
        }
    }
}

/// A host the policy does not list, under `unlisted_sites: ask`. The person
/// is asked once per site for each run: the answer to an earlier ask in the
/// same run is reused, and a second request while the first ask is up waits
/// on that same ask. Nobody is asked when the request cannot be tied to one
/// sandbox, or when no app or agent loop is reading `/v1/events` to show the
/// ask (a headless run): the site is refused at once.
fn ask_site(
    ctx: &Shared,
    site: &str,
    label: &str,
    reason: &str,
    host: &str,
    path: &str,
    method: &str,
) -> std::result::Result<Option<String>, crate::httpx::HttpResponse> {
    let refuse = |why: &str| {
        record_refused(
            ctx,
            host,
            path,
            method,
            why,
            "site_not_asked",
            Some(label.to_string()),
        );
        Err(site_refusal(site, Refusal::NotAsked))
    };
    let Some(sandbox) = crate::source::current() else {
        return refuse("unlisted site from a connection that is not one sandbox");
    };
    match ctx.sites.answer(&sandbox, site) {
        Some(true) => {
            record(
                ctx,
                "allow",
                host,
                path,
                method,
                &format!("{site} allowed earlier in this run"),
                None,
                None,
                Some(label.to_string()),
            );
            return Ok(None);
        }
        Some(false) => {
            record(
                ctx,
                "deny",
                host,
                path,
                method,
                &format!("{site} was not allowed earlier in this run"),
                None,
                None,
                Some(label.to_string()),
            );
            return Err(site_refusal(site, Refusal::Denied));
        }
        None => {}
    }
    if crate::source::quiet() {
        return Err(left_out(ctx, site, label, host, path, method));
    }
    if let Some(open) = ctx.broker.pending().into_iter().find(|ap| {
        ap.asked_sites().any(|asked| asked == site) && ap.sandbox_id.as_deref() == Some(&sandbox)
    }) {
        let answer = ctx.broker.wait(&open.id, ctx.approval_timeout);
        if let Ok(ApprovalState::Approved) = answer {
            return Ok(Some(open.id));
        }
        let why = if let Ok(ApprovalState::Denied) = answer {
            Refusal::Denied
        } else {
            Refusal::Unanswered
        };
        record(
            ctx,
            "deny",
            host,
            path,
            method,
            &format!("{site} was not allowed"),
            None,
            None,
            Some(label.to_string()),
        );
        return Err(site_refusal(site, why));
    }
    if !ctx.events.watching() {
        return refuse(&format!("{site} is not listed and nobody is there to ask"));
    }
    let id = rid("ap");
    let approval = Approval {
        id: id.clone(),
        session_id: ctx.session.id.clone(),
        sandbox_id: Some(sandbox.clone()),
        label: label.to_string(),
        detail: format!("{method} {path} host={host}"),
        created: chrono::Utc::now().to_rfc3339(),
        state: ApprovalState::Pending,
        host: Some(host.to_string()),
        expires: Some((chrono::Utc::now() + ctx.approval_timeout).to_rfc3339()),
        push: None,
        pull_request: None,
        site: Some(site.to_string()),
        sites: Vec::new(),
        page: None,
        install: None,
        secret: None,
    };
    ctx.broker.submit(approval.clone());
    record(
        ctx,
        "ask",
        host,
        path,
        method,
        reason,
        None,
        Some(id.clone()),
        Some(label.to_string()),
    );
    ctx.publish_approval(&approval);
    eprintln!("{NAME}: approval {id} pending ({label})");
    match ctx.broker.wait(&id, ctx.approval_timeout) {
        Ok(ApprovalState::Approved) => Ok(Some(id)),
        Ok(ApprovalState::Denied) => {
            record(
                ctx,
                "deny",
                host,
                path,
                method,
                "human denied",
                None,
                Some(id),
                Some(label.to_string()),
            );
            Err(site_refusal(site, Refusal::Denied))
        }
        Ok(ApprovalState::Pending) | Ok(ApprovalState::Expired) | Err(_) => {
            if let Some(expired) = ctx.broker.get(&id) {
                ctx.publish_approval(&expired);
            }
            record(
                ctx,
                "deny",
                host,
                path,
                method,
                "exeat: approval expired",
                None,
                Some(id),
                Some(label.to_string()),
            );
            Err(site_refusal(site, Refusal::Unanswered))
        }
    }
}

/// A new site the browser reached for by itself: refused with no question,
/// and with a line in the audit log that says so.
fn left_out(
    ctx: &Shared,
    site: &str,
    label: &str,
    host: &str,
    path: &str,
    method: &str,
) -> crate::httpx::HttpResponse {
    record_refused(
        ctx,
        host,
        path,
        method,
        &format!("{site} left out: not the page being opened, so nobody was asked"),
        "site_left_out",
        Some(label.to_string()),
    );
    site_refusal(site, Refusal::LeftOut)
}

/// Whether the policy opens nothing on `host` at all, so the refusal is about
/// the site and not about one request to it.
fn whole_site_denied(ctx: &Shared, source: Option<IpAddr>, host: &str, port: u16) -> bool {
    let headers = Vec::new();
    matches!(
        decide_network(
            &policy_for(ctx, source),
            &ctx.session,
            &NetworkRequest {
                destination_host: host,
                destination_port: port,
                method: "CONNECT",
                path: "",
                host_header: None,
                headers: &headers,
            },
        ),
        Decision::Deny { .. }
    )
}

/// The refusal of a site the settings don't open: nobody was asked, and
/// asking again won't help. `x-site-refusal: blocked` says so.
fn blocked(reason: &str) -> crate::httpx::HttpResponse {
    let mut response = text_response(403, "Forbidden", reason);
    response
        .headers
        .push((crate::httpx::SITE_REFUSAL_HEADER.into(), "blocked".into()));
    response
}

/// Why an unlisted site was not opened.
#[derive(Clone, Copy)]
enum Refusal {
    /// The person answered Don't Allow, now or earlier in the run.
    Denied,
    /// The person was asked and nobody answered in time.
    Unanswered,
    /// Nobody could be asked.
    NotAsked,
    /// Not the page being opened, so it wasn't worth a question.
    LeftOut,
}

/// What the sandbox reads when a site was not opened. The agent passes this
/// on to a person, so it is plain words with no internals. The
/// `x-site-refusal` header says which, also on a refused `CONNECT`, whose
/// body most clients never show.
fn site_refusal(site: &str, why: Refusal) -> crate::httpx::HttpResponse {
    let (kind, body) = match why {
        Refusal::Denied => (
            "denied",
            format!("{site} was not opened because the person chose not to allow it."),
        ),
        Refusal::Unanswered => (
            "unanswered",
            format!("{site} was not opened because nobody answered in time."),
        ),
        Refusal::NotAsked => (
            "not-asked",
            format!("{site} was not opened: it is not one of the allowed sites, and nobody could be asked."),
        ),
        Refusal::LeftOut => (
            "left-out",
            format!("{site} was left out: it is not the page being opened."),
        ),
    };
    let mut response = text_response(403, "Forbidden", &body);
    response
        .headers
        .push((crate::httpx::SITE_REFUSAL_HEADER.into(), kind.into()));
    response
}

fn rejection(path: &str, body: &[u8], reason: &str) -> crate::httpx::HttpResponse {
    if path.contains("git-receive-pack") {
        crate::git::receive_pack_denied(reason, body)
    } else {
        text_response(403, "Forbidden", reason)
    }
}

fn forward(
    ctx: &Shared,
    host: &str,
    port: u16,
    path: &str,
    query: &str,
    https: bool,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    hint: Option<&str>,
) -> Result<Reply> {
    let path_and_query = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let mut headers = headers.to_vec();
    headers.retain(|(name, _)| !hop_by_hop(name) && !name.eq_ignore_ascii_case("content-length"));
    restrict_accept_encoding(&mut headers);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        let host_value = if port == 80 || port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        headers.insert(0, ("host".into(), host_value));
    }
    let payload = encode_request(method, &path_and_query, &headers, body);
    match upstream_for(ctx, host, hint)? {
        Upstream::Git => {
            let content_type = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .map(|(_, value)| value.clone())
                .unwrap_or_default();
            crate::git::handle(&ctx.git_root, method, path, query, &content_type, body)
                .map(Reply::Bytes)
        }
        Upstream::Mock(addr) => exchange_clear(&payload, addr).map(Reply::Bytes),
        #[cfg(feature = "test-harness")]
        Upstream::TlsLoopback { addr, roots } => {
            exchange_tls_loopback(host, addr, &payload, &roots).map(Reply::Bytes)
        }
        // Ollama and other host services named by a loopback hint: stream
        // the response and wait as long as a model load takes.
        Upstream::Loopback(addr) => crate::relay::open(
            &payload,
            addr,
            crate::relay::LOOPBACK_IDLE,
            method,
            ctx.secrets.needles(),
        )
        .map(|streaming| Reply::Stream(Box::new(streaming))),
        Upstream::Dial => {
            if https {
                exchange_tls(host, port, &payload).map(Reply::Bytes)
            } else {
                exchange_clear(&payload, public_addr(host, port)?).map(Reply::Bytes)
            }
        }
    }
}

fn upstream_for(ctx: &Shared, host: &str, hint: Option<&str>) -> Result<Upstream> {
    if let Some(hint) = hint {
        if hint == "mock" {
            return ctx
                .upstreams
                .get(host)
                .cloned()
                .ok_or_else(|| anyhow!("mock upstream is not running"));
        }
        if hint == "git" {
            return Ok(Upstream::Git);
        }
        if let Some(addr) = loopback_hint(hint) {
            return Ok(Upstream::Loopback(addr));
        }
        return Err(anyhow!("refusing upstream hint that is not loopback"));
    }
    if let Some(existing) = ctx.upstreams.get(host) {
        return Ok(existing.clone());
    }
    #[cfg(feature = "test-harness")]
    if let Some((addr, roots)) = ctx
        .test_tls_upstreams
        .lock()
        .expect("test tls upstreams")
        .get(&host.to_ascii_lowercase())
        .cloned()
    {
        return Ok(Upstream::TlsLoopback { addr, roots });
    }
    Ok(Upstream::Dial)
}

/// Point `host` at a loopback HTTPS server for tests. `roots` are DER
/// certificates the proxy should trust for that upstream.
#[cfg(feature = "test-harness")]
pub fn set_tls_upstream_for_tests(ctx: &Shared, host: &str, addr: SocketAddr, roots: Vec<Vec<u8>>) {
    ctx.test_tls_upstreams
        .lock()
        .expect("test tls upstreams")
        .insert(host.to_ascii_lowercase(), (addr, roots));
}

/// Keep only content codings this proxy can decode, so a sandbox cannot
/// steer the upstream onto an encoding that would skip redaction.
fn restrict_accept_encoding(headers: &mut [(String, String)]) {
    for (name, value) in headers.iter_mut() {
        if !name.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        let kept: Vec<&str> = value
            .split(',')
            .filter_map(|part| {
                let coding = part.split(';').next().unwrap_or("").trim();
                matches!(
                    coding.to_ascii_lowercase().as_str(),
                    "gzip" | "x-gzip" | "deflate" | "br" | "zstd" | "identity"
                )
                .then_some(coding)
            })
            .collect();
        *value = if kept.is_empty() {
            "gzip, deflate, br, zstd".into()
        } else {
            kept.join(", ")
        };
    }
}

fn loopback_hint(hint: &str) -> Option<SocketAddr> {
    let rest = hint.strip_prefix("http://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = split_host_port(authority, 80).ok()?;
    if host != "127.0.0.1" && host != "localhost" {
        return None;
    }
    Some(SocketAddr::new("127.0.0.1".parse().ok()?, port))
}

fn exchange_clear(payload: &[u8], addr: SocketAddr) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .with_context(|| format!("connect {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.write_all(payload)?;
    stream.flush()?;
    // No half-close: the request carries Content-Length and
    // `Connection: close`, and some servers (Go's net/http) cancel a
    // request whose client shuts down its write side.
    read_http_message(&mut stream, MAX_BODY_BYTES, payload_method(payload))
}

fn payload_method(payload: &[u8]) -> &str {
    std::str::from_utf8(payload)
        .ok()
        .and_then(|text| text.split_whitespace().next())
        .unwrap_or("GET")
}

pub(crate) fn exchange_tls(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let stream = TcpStream::connect_timeout(&public_addr(host, port)?, Duration::from_secs(10))?;
    exchange_tls_on(stream, host, payload, tls_client_config())
}

fn exchange_tls_on(
    stream: TcpStream,
    host: &str,
    payload: &[u8],
    config: Arc<ClientConfig>,
) -> Result<Vec<u8>> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    install_crypto();
    let name = ServerName::try_from(host.to_string()).map_err(|_| anyhow!("bad server name"))?;
    let conn = ClientConnection::new(config, name).map_err(|err| anyhow!("tls client: {err}"))?;
    let mut tls = StreamOwned::new(conn, stream);
    tls.write_all(payload)?;
    tls.flush()?;
    read_http_message(&mut tls, MAX_BODY_BYTES, payload_method(payload))
}

#[cfg(feature = "test-harness")]
fn exchange_tls_loopback(
    host: &str,
    addr: SocketAddr,
    payload: &[u8],
    roots: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if !addr.ip().is_loopback() {
        return Err(anyhow!("refusing TLS test upstream that is not loopback"));
    }
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    exchange_tls_on(stream, host, payload, tls_client_config_with_roots(roots)?)
}

#[cfg(feature = "test-harness")]
fn tls_client_config_with_roots(roots: &[Vec<u8>]) -> Result<Arc<ClientConfig>> {
    install_crypto();
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in roots {
        store
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .map_err(|err| anyhow!("test tls root: {err}"))?;
    }
    Ok(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(store)
            .with_no_client_auth(),
    ))
}

fn connect_public(host: &str, port: u16) -> Result<TcpStream> {
    TcpStream::connect_timeout(&public_addr(host, port)?, Duration::from_secs(10))
        .map_err(Into::into)
}

pub(crate) fn public_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let mut rejected = Vec::new();
    for addr in (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolve {host}"))?
    {
        if !is_public(addr.ip()) {
            rejected.push(addr.ip().to_string());
            continue;
        }
        return Ok(addr);
    }
    Err(anyhow!(
        "no public address for {host} (rejected {})",
        rejected.join(",")
    ))
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
                || o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || o[0] == 0)
        }
        IpAddr::V6(ip) => {
            // An IPv4-mapped address (`::ffff:10.0.0.1`) is that IPv4 address.
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let o = ip.octets();
            let s = ip.segments();
            // NAT64 (64:ff9b::/96 and the local-use 64:ff9b:1::/48) can reach any IPv4
            // address, private ones included, so it is never public here.
            let nat64 = s[0] == 0x64 && s[1] == 0xff9b && (s[2..6] == [0, 0, 0, 0] || s[2] == 1);
            !(nat64
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (o[0] & 0xfe) == 0xfc
                || (o[0] == 0xfe && (o[1] & 0xc0) == 0x80))
        }
    }
}

fn tunnel<S: ProxyConn>(mut client: S, mut remote: TcpStream) {
    let Ok(mut from_client) = client.duplicate() else {
        return;
    };
    let Ok(mut to_remote) = remote.try_clone() else {
        return;
    };
    thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_remote);
        let _ = to_remote.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut remote, &mut client);
    let _ = client.shutdown_both();
}

fn record(
    ctx: &Shared,
    decision: &str,
    host: &str,
    path: &str,
    method: &str,
    reason: &str,
    injected: Option<String>,
    approval_id: Option<String>,
    command: Option<String>,
) {
    record_with(
        ctx,
        decision,
        host,
        path,
        method,
        reason,
        injected,
        approval_id,
        command,
        None,
    );
}

/// A site refused with nobody asked. `code` (`site_blocked`,
/// `site_not_asked` or `site_left_out`) lets the agent loop tell the model why on
/// `/v1/events`, also for a command whose own output doesn't.
fn record_refused(
    ctx: &Shared,
    host: &str,
    path: &str,
    method: &str,
    reason: &str,
    code: &str,
    command: Option<String>,
) {
    record_with(
        ctx,
        "deny",
        host,
        path,
        method,
        reason,
        None,
        None,
        command,
        Some(code),
    );
}

fn record_with(
    ctx: &Shared,
    decision: &str,
    host: &str,
    path: &str,
    method: &str,
    reason: &str,
    injected: Option<String>,
    approval_id: Option<String>,
    command: Option<String>,
    code: Option<&str>,
) {
    let mut event = AuditEvent::new(&ctx.session.id, decision, reason, "proxy");
    event.code = code.map(str::to_string);
    event.host = Some(host.to_string());
    if !path.is_empty() {
        event.path = Some(path.to_string());
    }
    if !method.is_empty() {
        event.method = Some(method.to_string());
    }
    // Which credential, by kind and id. The value never reaches the log.
    if let Some(id) = &injected {
        event.secret_injected = true;
        event.credential = ctx
            .policy
            .secret(id)
            .map(|secret| secret.credential_kind().to_string());
        event.secret = Some(id.clone());
    }
    event.approval_id = approval_id;
    event.command = command;
    event.sandbox = crate::source::current();
    ctx.publish_audit(&event);
    let credential = event.credential.as_deref().unwrap_or("none");
    eprintln!("{NAME}: {decision} host={host} method={method} path={path} credential={credential}");
}

fn rid(prefix: &str) -> String {
    let token = exeat_core::policy::random_token(6).unwrap_or_else(|_| "x".repeat(12));
    format!("{prefix}_{token}")
}

pub(crate) fn tls_client_config() -> Arc<ClientConfig> {
    CLIENT
        .get_or_init(|| {
            install_crypto();
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

#[cfg(test)]
mod refusal_header_tests {
    use super::{site_refusal, Refusal};
    use crate::httpx::{redact_http_response, response_bytes, SITE_REFUSAL_HEADER};

    fn head_of(raw: &[u8]) -> String {
        let text = String::from_utf8_lossy(raw).to_string();
        text.split("\r\n\r\n").next().unwrap().to_string()
    }

    #[test]
    fn the_proxys_own_refusal_carries_the_header() {
        for (why, kind) in [
            (Refusal::Denied, "denied"),
            (Refusal::Unanswered, "unanswered"),
            (Refusal::NotAsked, "not-asked"),
        ] {
            let response = site_refusal("example.com", why);
            assert_eq!(response.status, 403);
            assert!(response
                .headers
                .iter()
                .any(|(name, value)| name == SITE_REFUSAL_HEADER && value == kind));
        }
    }

    #[test]
    fn an_upstream_response_never_keeps_the_refusal_header() {
        for name in ["x-site-refusal", "X-Site-Refusal", "X-SITE-REFUSAL"] {
            let raw = format!(
                "HTTP/1.1 403 Forbidden\r\n{name}: denied\r\nX-Other: kept\r\nContent-Length: 2\r\n\r\nno"
            );
            let clean = redact_http_response(raw.as_bytes(), &[]);
            let head = head_of(&clean);
            assert!(head.starts_with("HTTP/1.1 403"), "{head}");
            assert!(
                !head.to_ascii_lowercase().contains("x-site-refusal"),
                "{head}"
            );
            assert!(head.contains("X-Other: kept"), "{head}");
            assert!(String::from_utf8_lossy(&clean).ends_with("no"));
        }
        // The proxy's own response is never passed through this: its
        // header is set after, by `site_refusal`, so it stays.
        let own = response_bytes(&site_refusal("example.com", Refusal::Denied));
        assert!(head_of(&own).contains("x-site-refusal: denied"));
    }

    #[test]
    fn a_response_too_odd_to_rebuild_is_not_passed_on_with_the_header() {
        // More headers than the parser takes: the response can't be
        // rebuilt, so it is suppressed rather than forwarded raw.
        let mut raw = String::from("HTTP/1.1 403 Forbidden\r\n");
        for n in 0..300 {
            raw.push_str(&format!("X-Filler-{n}: x\r\n"));
        }
        let plain = format!("{raw}\r\nbody");
        let suppressed = redact_http_response(plain.as_bytes(), &[]);
        assert!(
            head_of(&suppressed).starts_with("HTTP/1.1 502"),
            "{}",
            head_of(&suppressed)
        );
        let forged = format!("{raw}X-Site-Refusal: denied\r\n\r\nbody");
        let out = redact_http_response(forged.as_bytes(), &[]);
        assert!(
            head_of(&out).starts_with("HTTP/1.1 502"),
            "{}",
            head_of(&out)
        );
        assert!(!String::from_utf8_lossy(&out)
            .to_ascii_lowercase()
            .contains("x-site-refusal"));
        // In the body, the words are just words, but an unparseable head
        // is still suppressed.
        let in_body = format!("{raw}\r\nx-site-refusal: denied");
        let out = redact_http_response(in_body.as_bytes(), &[]);
        assert!(
            head_of(&out).starts_with("HTTP/1.1 502"),
            "{}",
            head_of(&out)
        );
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn mapped_and_nat64_ipv6_addresses_are_judged_by_their_ipv4() {
        for private in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.2",
            "64:ff9b::a00:1",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            let ip: std::net::IpAddr = private.parse().unwrap();
            assert!(!super::is_public(ip), "{private}");
        }
        for public in ["::ffff:8.8.8.8", "2606:4700:4700::1111", "8.8.8.8"] {
            let ip: std::net::IpAddr = public.parse().unwrap();
            assert!(super::is_public(ip), "{public}");
        }
    }
    use super::handle_client;
    use crate::harness::assemble;
    use crate::secrets::SecretStore;
    use crate::state::Shared;
    use exeat_core::{load_policy_str, AuditEvent};
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    fn ctx() -> (Arc<Shared>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "exeat-audit-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let policy = load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let secrets = SecretStore::load(&policy, None).unwrap();
        let ctx = assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        (ctx, dir)
    }

    fn github_context() -> (Arc<Shared>, std::path::PathBuf) {
        let state = std::env::temp_dir().join(exeat_core::policy::random_token(16).unwrap());
        std::fs::create_dir_all(state.join("connections")).unwrap();
        std::fs::write(state.join("connections/github.json"), br#"{"login":"fixture","access_token":"fixture-token","repos":["o/r"],"repo_nodes":{"R_chosen":"o/r"},"repos_checked":"today"}"#).unwrap();
        let policy = load_policy_str(include_str!("../../../policies/grok.yaml")).unwrap();
        let secrets = SecretStore::load(&policy, None).unwrap();
        let ctx = assemble(policy, secrets, state.clone(), Duration::from_secs(5)).unwrap();
        ctx.bind_run("sandbox", crate::state::RunEgress::Hosted);
        ctx.bind_client("sandbox", "192.0.2.2");
        (ctx, state)
    }

    fn github_request(ctx: &Shared, host: &str, path: &str, body: Vec<u8>) -> String {
        let req = crate::httpx::HttpRequest {
            method: "POST".into(),
            target: path.into(),
            headers: vec![(
                "authorization".into(),
                format!("token {}", ctx.session.placeholder("github").unwrap()),
            )],
            body,
        };
        crate::source::set(Some("sandbox".into()));
        let reply = super::dispatch_origin(ctx, host, 443, &req, "192.0.2.2".parse().ok());
        crate::source::set(None);
        let super::Reply::Bytes(bytes) = reply else {
            panic!("unexpected upstream stream")
        };
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn github_requests_are_inspected_before_any_approval() {
        let (ctx, dir) = github_context();
        let wrong_repo = serde_json::json!({
            "query":"mutation Open($pr:CreatePullRequestInput!){...Open} fragment Open on Mutation {alias:createPullRequest(input:$pr){clientMutationId}}",
            "variables":{"unused":{"title":"decoy","repositoryId":"R_chosen"},"pr":{"title":"actual","repositoryId":"R_other","headRefName":"topic","baseRefName":"main"}}
        });
        let bad_op = serde_json::json!({"query":"query Read {viewer {login}} # end\rmutation Change { alias:mergePullRequest {clientMutationId} }","operationName":"Change"});
        for (path, request) in [
            ("/graphql", wrong_repo),
            ("/graphql", bad_op),
            (
                "/repos/o/r/pulls",
                serde_json::json!({"issue":2,"head":"topic","base":"main"}),
            ),
        ] {
            let reply = github_request(
                &ctx,
                "API.GITHUB.COM.",
                path,
                serde_json::to_vec(&request).unwrap(),
            );
            assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        }
        let cmd = format!("{} {} refs/heads/topic", "a".repeat(40), "b".repeat(40));
        for body in [
            b"0000".to_vec(),
            format!("{:04x}{cmd}0000", cmd.len() + 4).into_bytes(),
        ] {
            let reply = github_request(&ctx, "github.com", "/o/r.git/git-receive-pack", body);
            assert!(reply.contains("could not be verified"), "{reply}");
        }
        assert!(ctx.broker.pending().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disconnecting_while_approval_is_pending_prevents_forwarding() {
        let (ctx, dir) = github_context();
        let thread_ctx = Arc::clone(&ctx);
        let request = thread::spawn(move || {
            github_request(
                &thread_ctx,
                "api.github.com",
                "/repos/o/r/pulls",
                br#"{"title":"actual","head":"topic","base":"main"}"#.to_vec(),
            )
        });
        let start = std::time::Instant::now();
        let approval = loop {
            if let Some(card) = ctx.broker.pending().pop() {
                break card;
            }
            assert!(start.elapsed() < Duration::from_secs(4), "missing approval");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(ctx.secrets.has("github"));
        ctx.github.disconnect().unwrap();
        assert!(ctx.broker.resolve(&approval.id, true).is_ok());
        let reply = request.join().unwrap();
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        let audit = std::fs::read_to_string(ctx.audit.path()).unwrap();
        assert!(audit.contains("\"decision\":\"deny\""));
        assert!(
            !audit.contains("forward failed")
                && !audit.contains("\"decision\":\"allow\"")
                && !audit.contains("fixture-token")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn deny(ctx: &Arc<Shared>, ip: &str, path: &str) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let request = format!("GET http://example.com{path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        client.write_all(request.as_bytes()).unwrap();
        handle_client(server, Arc::clone(ctx), ip.parse().ok(), &[]).unwrap();
    }

    #[test]
    fn overlapping_runs_keep_their_own_audit_sandbox() {
        let (ctx, dir) = ctx();
        ctx.bind_run("sbx_local", crate::state::RunEgress::Local { port: 11434 });
        ctx.bind_run("sbx_hosted", crate::state::RunEgress::Hosted);
        ctx.bind_client("sbx_local", "10.1.0.8");
        ctx.bind_client("sbx_hosted", "10.1.0.9");
        // The bug was tagging every line with this global, then leaving it
        // blank once that run exited.
        *ctx.active_sandbox.lock().expect("sandbox") = Some("sbx_hosted".into());
        let gate = Arc::new(Barrier::new(2));
        let local_ctx = Arc::clone(&ctx);
        let hosted_ctx = Arc::clone(&ctx);
        let local_gate = Arc::clone(&gate);
        let hosted_gate = Arc::clone(&gate);
        let local = thread::spawn(move || {
            local_gate.wait();
            deny(&local_ctx, "10.1.0.8", "/from-local");
        });
        let hosted = thread::spawn(move || {
            hosted_gate.wait();
            deny(&hosted_ctx, "10.1.0.9", "/from-hosted");
        });
        local.join().unwrap();
        hosted.join().unwrap();
        let during = std::fs::read_to_string(ctx.audit.path()).unwrap();
        let sandbox_of = |path: &str| -> Option<String> {
            during.lines().find_map(|line| {
                if !line.contains(path) {
                    return None;
                }
                let event: AuditEvent = serde_json::from_str(line).unwrap();
                event.sandbox
            })
        };
        assert_eq!(sandbox_of("/from-local").as_deref(), Some("sbx_local"));
        assert_eq!(sandbox_of("/from-hosted").as_deref(), Some("sbx_hosted"));
        ctx.unbind_run("sbx_hosted");
        *ctx.active_sandbox.lock().expect("sandbox") = None;
        deny(&ctx, "10.1.0.8", "/local-after");
        deny(&ctx, "10.1.0.9", "/hosted-after");
        let after = std::fs::read_to_string(ctx.audit.path()).unwrap();
        let sandbox_after = |path: &str| -> Option<String> {
            after.lines().find_map(|line| {
                if !line.contains(path) {
                    return None;
                }
                let event: AuditEvent = serde_json::from_str(line).unwrap();
                event.sandbox
            })
        };
        assert_eq!(
            sandbox_after("/local-after").as_deref(),
            Some("sbx_local"),
            "the local run is still named after the hosted run exits"
        );
        assert_eq!(
            sandbox_after("/hosted-after"),
            None,
            "an address that no longer belongs to a run is not given the other run's id"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rustls_read_survives_a_peer_that_skips_close_notify() {
        use crate::httpx::read_http_message;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::StreamOwned;
        use rustls::{
            ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
        };
        use std::io::Read;

        crate::ca::install_crypto();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let ca_der = CertificateDer::from(ca.der().to_vec());
        let cert_der = CertificateDer::from(leaf.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let server = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der, ca_der.clone()], key_der)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let conn = ServerConnection::new(Arc::clone(&server)).unwrap();
                let mut tls = StreamOwned::new(conn, stream);
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf);
                let body = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
                tls.write_all(body).unwrap();
                tls.flush().unwrap();
                // Drop the TCP socket without close_notify.
            }
        });

        let mut roots = RootCertStore::empty();
        roots.add(ca_der.clone()).unwrap();
        let config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let stream = TcpStream::connect(addr).unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(config, name).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        tls.flush().unwrap();
        let raw = read_http_message(&mut tls, 1024, "GET").unwrap();
        assert!(
            String::from_utf8_lossy(&raw).ends_with("hello"),
            "{}",
            String::from_utf8_lossy(&raw)
        );

        // A reader that waits for a clean TLS shutdown still sees the
        // unexpected EOF this server produces.
        let stream = TcpStream::connect(addr).unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(
            Arc::new(
                ClientConfig::builder()
                    .with_root_certificates({
                        let mut roots = RootCertStore::empty();
                        roots.add(ca_der).unwrap();
                        roots
                    })
                    .with_no_client_auth(),
            ),
            name,
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        tls.flush().unwrap();
        let mut naive = Vec::new();
        let mut tmp = [0u8; 256];
        let naive_err = loop {
            match tls.read(&mut tmp) {
                Ok(0) => break None,
                Ok(n) => naive.extend_from_slice(&tmp[..n]),
                Err(err) => break Some(err),
            }
        };
        let err = naive_err.expect("rustls reports a close without close_notify");
        assert!(
            err.kind() == std::io::ErrorKind::UnexpectedEof
                || err.to_string().contains("close_notify"),
            "{err}"
        );
        assert!(
            String::from_utf8_lossy(&naive).contains("hello"),
            "the body arrived before the unclean close"
        );
    }
}
