use crate::auditlog::AuditLog;
use exeat_core::AuditEvent;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Non-recursive sink. Every name gets TEST-NET 203.0.113.10. The server
/// never forwards a query, and the host firewall drops traffic to that address.
pub fn spawn(
    bind: &str,
    audit: Arc<AuditLog>,
    session: String,
) -> std::io::Result<std::net::SocketAddr> {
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
            let _ = socket.send_to(&record_and_answer(&audit, &session, query), peer);
        }
    });
    Ok(addr)
}

/// One DNS query from the forwarder. The framing is a big-endian length
/// followed by the raw query, then the same framing for the answer. The
/// forwarder never recurses; this process writes the audit line.
pub fn dns_unix_loop(
    listener: UnixListener,
    audit: Arc<AuditLog>,
    session: String,
    shutdown: Arc<AtomicBool>,
) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false).ok();
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let audit = Arc::clone(&audit);
                let session = session.clone();
                thread::spawn(move || {
                    let _ = answer_stream(&mut stream, &audit, &session);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => thread::sleep(Duration::from_millis(40)),
        }
    }
}

pub(crate) fn drive_dns(
    stream: &mut TcpStream,
    audit: &AuditLog,
    session: &str,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    answer_stream(stream, audit, session)
}

fn answer_stream(
    stream: &mut (impl Read + Write),
    audit: &AuditLog,
    session: &str,
) -> std::io::Result<()> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=1500).contains(&len) {
        return Ok(());
    }
    let mut query = vec![0u8; len];
    stream.read_exact(&mut query)?;
    let answer = record_and_answer(audit, session, &query);
    let n = u16::try_from(answer.len()).unwrap_or(0);
    stream.write_all(&n.to_be_bytes())?;
    stream.write_all(&answer)?;
    stream.flush()?;
    Ok(())
}

pub fn record_and_answer(audit: &AuditLog, session: &str, query: &[u8]) -> Vec<u8> {
    let name = qname(query).unwrap_or_else(|| "-".into());
    if skip_dns_audit(&name) {
        return sink_a(query);
    }
    let mut event = AuditEvent::new(
        session,
        "deny",
        format!("dns query for {name} answered with a non-routable sink address"),
        "dns",
    );
    event.host = Some(name);
    audit.record(&event);
    sink_a(query)
}

fn skip_dns_audit(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    name.is_empty()
        || name.eq_ignore_ascii_case("localhost")
        || !name.contains('.')
        || name.to_ascii_lowercase().ends_with(".local")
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
