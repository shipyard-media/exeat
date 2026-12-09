use crate::auditlog::AuditLog;
use exeat_core::AuditEvent;
use std::net::UdpSocket;
use std::sync::Arc;
use std::thread;

/// Non-recursive sink. Every name gets TEST-NET 203.0.113.10. The server
/// never forwards a query, and the host firewall drops traffic to that address.
pub fn spawn(bind: &str, audit: Arc<AuditLog>, session: String) -> std::io::Result<std::net::SocketAddr> {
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
            let name = qname(query).unwrap_or_else(|| "-".into());
            let mut event = AuditEvent::new(
                &session,
                "deny",
                format!("dns query for {name} answered with a non-routable sink address"),
                "dns",
            );
            event.host = Some(name);
            audit.record(&event);
            let _ = socket.send_to(&sink_a(query), peer);
        }
    });
    Ok(addr)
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
