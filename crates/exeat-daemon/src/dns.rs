use crate::state::Shared;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Non-recursive sink. Every name gets TEST-NET 203.0.113.10. The server
/// never forwards a query, and the host firewall drops traffic to that address.
pub fn spawn(bind: &str, ctx: Arc<Shared>) -> std::io::Result<std::net::SocketAddr> {
    let socket = UdpSocket::bind(bind)?;
    let addr = socket.local_addr()?;
    thread::spawn(move || {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                continue;
            };
            if n < 12 {
                continue;
            }
            let query = &buf[..n];
            crate::source::set(ctx.sandbox_for_ip(&peer.ip().to_string()));
            let _ = socket.send_to(&record_and_answer(&ctx, query), peer);
            crate::source::set(None);
        }
    });
    Ok(addr)
}

/// One DNS query from the forwarder. The framing is a big-endian length
/// followed by the raw query, then the same framing for the answer. The
/// forwarder never recurses; this process writes the audit line.
pub fn dns_unix_loop(listener: UnixListener, ctx: Arc<Shared>, shutdown: Arc<AtomicBool>) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false).ok();
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let ctx = Arc::clone(&ctx);
                thread::spawn(move || {
                    let _ = answer_stream(&mut stream, &ctx);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

pub(crate) fn drive_dns(stream: &mut TcpStream, ctx: &Shared) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    answer_stream(stream, ctx)
}

fn answer_stream(stream: &mut (impl Read + Write), ctx: &Shared) -> std::io::Result<()> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=1500).contains(&len) {
        return Ok(());
    }
    let mut query = vec![0u8; len];
    stream.read_exact(&mut query)?;
    let answer = record_and_answer(ctx, &query);
    let n = u16::try_from(answer.len()).unwrap_or(0);
    stream.write_all(&n.to_be_bytes())?;
    stream.write_all(&answer)?;
    stream.flush()?;
    Ok(())
}

/// Answer with the sink address and write one audit line per name per 30
/// seconds. A and AAAA for the same name, resolver retries, and search-domain
/// expansions are not separate lines.
pub fn record_and_answer(ctx: &Shared, query: &[u8]) -> Vec<u8> {
    let name = qname(query).unwrap_or_else(|| "-".into());
    if !skip_dns_audit(&name) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        ctx.audit_edge(
            "dns",
            &name,
            &name,
            format!("dns query for {name} answered with a non-routable sink address"),
            crate::source::current(),
        );
    }
    sink_a(query)
}

/// Suffixes a resolver appends from the search list, plus reverse lookups.
const NOISE_SUFFIXES: &[&str] = &[
    ".local",
    ".localdomain",
    ".lan",
    ".home",
    ".home.arpa",
    ".internal",
    ".localhost",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".docker.internal",
];

pub fn skip_dns_audit(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name.is_empty()
        || name == "-"
        || name == "localhost"
        || !name.contains('.')
        || NOISE_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

fn qname(packet: &[u8]) -> Option<String> {
    let mut index = 12;
    let mut labels = Vec::new();
    while index < packet.len() {
        let len = packet[index] as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            return None;
        }
        index += 1;
        if index + len > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[index..index + len]).to_string());
        index += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn sink_a(query: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while end < query.len() {
        let len = query[end] as usize;
        if len == 0 {
            end += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            end += 2;
            break;
        }
        end += 1 + len;
    }
    end = (end + 4).min(query.len());
    let mut out = query[..end].to_vec();
    if out.len() < 12 {
        return Vec::new();
    }
    let rd = query[2] & 0x01;
    out[2] = 0x84 | rd;
    out[3] = 0x00;
    out[6] = 0;
    out[7] = 1;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x05, 0x00, 0x04]);
    out.extend_from_slice(&[203, 0, 113, 10]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&[0, 1]);
        packet
    }

    #[test]
    fn search_domain_and_single_label_lookups_are_not_audited() {
        assert!(skip_dns_audit("printer"));
        assert!(skip_dns_audit("api.github.com.localdomain"));
        assert!(skip_dns_audit("api.github.com.lan."));
        assert!(skip_dns_audit("10.0.0.10.in-addr.arpa"));
        assert!(skip_dns_audit("HOST.DOCKER.INTERNAL"));
        assert!(!skip_dns_audit("api.github.com"));
        assert!(!skip_dns_audit("example.com."));
    }

    #[test]
    fn a_and_aaaa_and_retries_make_one_audit_line() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-dns-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
        let ctx =
            crate::harness::assemble(policy, secrets, dir.clone(), Duration::from_secs(5)).unwrap();
        ctx.remember_sandbox_ip("sbx_dns", "172.21.0.2");
        ctx.sandboxes.lock().unwrap().insert(
            "sbx_dns".into(),
            crate::state::SandboxRecord {
                id: "sbx_dns".into(),
                container_id: "c".into(),
                status: "running".into(),
                exit_code: None,
                log_path: dir.join("sbx_dns.log").display().to_string(),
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
        crate::source::set(ctx.sandbox_for_ip("172.21.0.2"));
        for qtype in [1u16, 28, 1, 28] {
            let answer = record_and_answer(&ctx, &query("example.com", qtype));
            assert_eq!(&answer[answer.len() - 4..], &[203, 0, 113, 10]);
        }
        record_and_answer(&ctx, &query("example.com.localdomain", 1));
        record_and_answer(&ctx, &query("printer", 1));
        let text = std::fs::read_to_string(ctx.audit.path()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "{text}");
        let event: exeat_core::AuditEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(event.channel, "dns");
        assert_eq!(event.decision, "deny");
        assert_eq!(event.host.as_deref(), Some("example.com"));
        assert_eq!(event.sandbox.as_deref(), Some("sbx_dns"));
        crate::source::set(None);
        record_and_answer(&ctx, &query("other.example", 1));
        let again = std::fs::read_to_string(ctx.audit.path()).unwrap();
        let last: exeat_core::AuditEvent =
            serde_json::from_str(again.lines().next_back().unwrap()).unwrap();
        assert_eq!(last.host.as_deref(), Some("other.example"));
        assert!(last.sandbox.is_none(), "no source address, so no sandbox");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
