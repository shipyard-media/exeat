//! Streaming responses from a loopback upstream such as Ollama.
//!
//! Ollama streams NDJSON by default and can take minutes to load a model,
//! so the response cannot be buffered whole behind a total read timeout.
//! The request is written without a half-close (Ollama's Go server reads a
//! half-closed connection as a client that left and cancels the request),
//! the response head is read with a long idle timeout, and the body is
//! relayed to the sandbox as it arrives. The upstream's framing
//! (Content-Length, chunked, or until EOF) is decoded and re-sent chunked
//! with `Connection: close`, so known secrets can be redacted on the way
//! without breaking the framing.

use crate::httpx::{hop_by_hop, parse_response_head, proxy_only};
use anyhow::{anyhow, Context, Result};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Longest silence from the upstream before the relay gives up: a cold
/// model load, or a long pause between generated tokens.
pub const LOOPBACK_IDLE: Duration = Duration::from_secs(600);
/// Cap on the response head. The body has no cap; it is not buffered.
pub const HEAD_LIMIT: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A response whose head has arrived and whose body has not been read.
pub struct Streaming {
    pub head: Vec<u8>,
    /// Body bytes read along with the head.
    pub rest: Vec<u8>,
    pub upstream: Box<dyn Read + Send>,
    /// The request method, which decides whether a body follows.
    pub method: String,
    /// Real secrets to redact from the head and body.
    pub needles: Vec<String>,
}

/// Send `payload` (a complete request with `Connection: close`) to a
/// loopback address and wait for the response head. The write side stays
/// open until the response is done.
pub fn open(
    payload: &[u8],
    addr: SocketAddr,
    idle: Duration,
    method: &str,
    needles: Vec<String>,
) -> Result<Streaming> {
    if !addr.ip().is_loopback() {
        return Err(anyhow!("refusing to stream from non-loopback {addr}"));
    }
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .with_context(|| format!("connect {addr}"))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(idle))?;
    stream.write_all(payload)?;
    stream.flush()?;
    let (head, rest) = read_head(&mut stream, HEAD_LIMIT)?;
    Ok(Streaming {
        head,
        rest,
        upstream: Box::new(stream),
        method: method.to_string(),
        needles,
    })
}

/// Read up to and including the blank line that ends the head. Returns
/// the head and whatever body bytes came with it.
pub fn read_head(stream: &mut impl Read, limit: usize) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut acc = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(end) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = acc.split_off(end + 4);
            return Ok((acc, rest));
        }
        if acc.len() > limit {
            return Err(anyhow!("upstream response head exceeded {limit} bytes"));
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(anyhow!(if acc.is_empty() {
                "empty upstream response"
            } else {
                "upstream closed before the response head ended"
            }));
        }
        acc.extend_from_slice(&buf[..n]);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    UntilEof,
}

fn framing(method: &str, status: u16, headers: &[(String, String)]) -> Framing {
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Framing::None;
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim().to_ascii_lowercase())
    };
    if header("transfer-encoding").is_some_and(|value| value.contains("chunked")) {
        return Framing::Chunked;
    }
    match header("content-length").and_then(|value| value.parse().ok()) {
        Some(length) => Framing::Length(length),
        None => Framing::UntilEof,
    }
}

/// Replaces known secrets in a byte stream. The last `longest - 1` bytes
/// are held back each time, so a secret split across two reads is still
/// caught; `finish` releases them.
pub struct StreamRedactor {
    needles: Vec<Vec<u8>>,
    keep: usize,
    carry: Vec<u8>,
}

impl StreamRedactor {
    pub fn new(secrets: &[String]) -> Self {
        let mut needles: Vec<Vec<u8>> = secrets
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec())
            .collect();
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        needles.dedup();
        let keep = needles.first().map(|n| n.len() - 1).unwrap_or(0);
        Self {
            needles,
            keep,
            carry: Vec::new(),
        }
    }

    pub fn push(&mut self, data: &[u8]) -> Vec<u8> {
        if self.needles.is_empty() {
            return data.to_vec();
        }
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(data);
        let buf = self.replace(buf);
        let cut = buf.len().saturating_sub(self.keep);
        self.carry = buf[cut..].to_vec();
        buf[..cut].to_vec()
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let rest = std::mem::take(&mut self.carry);
        self.replace(rest)
    }

    fn replace(&self, mut buf: Vec<u8>) -> Vec<u8> {
        for needle in &self.needles {
            buf = replace_all(&buf, needle, b"[redacted]");
        }
        buf
    }
}

fn replace_all(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    if needle.is_empty() || hay.len() < needle.len() {
        return hay.to_vec();
    }
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn write_chunk(client: &mut impl Write, data: &[u8]) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    client.write_all(format!("{:x}\r\n", data.len()).as_bytes())?;
    client.write_all(data)?;
    client.write_all(b"\r\n")?;
    client.flush()
}

/// Copy the response to `client` as it arrives. Returns the body bytes
/// relayed. An error after the head leaves the chunked body unterminated,
/// which the client reports as a cut-off response.
pub fn relay(streaming: Streaming, client: &mut impl Write) -> Result<u64> {
    let Streaming {
        head,
        rest,
        upstream,
        method,
        needles,
    } = streaming;
    let (_, status, reason, headers) =
        parse_response_head(&head).ok_or_else(|| anyhow!("unreadable upstream response head"))?;
    let framing = framing(&method, status, &headers);
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n").into_bytes();
    for (name, value) in &headers {
        let length = name.eq_ignore_ascii_case("content-length");
        if hop_by_hop(name) || proxy_only(name) || (length && framing != Framing::None) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(exeat_core::redact(value, &needles).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if framing != Framing::None {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    client.write_all(&out)?;
    client.flush()?;
    if framing == Framing::None {
        return Ok(0);
    }

    let mut reader = BufReader::new(Cursor::new(rest).chain(upstream));
    let mut redactor = StreamRedactor::new(&needles);
    let mut total = 0u64;
    let mut buf = vec![0u8; 16 * 1024];
    let mut copy = |reader: &mut BufReader<_>, limit: Option<u64>| -> Result<u64> {
        let mut copied = 0u64;
        loop {
            let want = match limit {
                Some(limit) if copied >= limit => break,
                Some(limit) => ((limit - copied) as usize).min(buf.len()),
                None => buf.len(),
            };
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                if limit.is_some() {
                    return Err(anyhow!("upstream closed mid-body"));
                }
                break;
            }
            copied += n as u64;
            write_chunk(client, &redactor.push(&buf[..n]))?;
        }
        Ok(copied)
    };
    match framing {
        Framing::Length(length) => total += copy(&mut reader, Some(length))?,
        Framing::UntilEof => total += copy(&mut reader, None)?,
        Framing::Chunked => loop {
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line)?;
            if line.is_empty() {
                return Err(anyhow!("upstream closed mid-chunk"));
            }
            let text = String::from_utf8_lossy(&line);
            let size_text = text.trim().split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| anyhow!("bad chunk size {size_text:?}"))?;
            if size == 0 {
                // Trailers, up to the blank line. They are dropped.
                loop {
                    let mut trailer = Vec::new();
                    reader.read_until(b'\n', &mut trailer)?;
                    if trailer.is_empty() || trailer == b"\r\n" || trailer == b"\n" {
                        break;
                    }
                }
                break;
            }
            total += copy(&mut reader, Some(size))?;
            let mut crlf = Vec::new();
            reader.read_until(b'\n', &mut crlf)?;
        },
        Framing::None => {}
    }
    write_chunk(client, &redactor.finish())?;
    client.write_all(b"0\r\n\r\n")?;
    client.flush()?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    /// Decode a chunked body as a client would.
    fn dechunk(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut reader = BufReader::new(body);
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let size = usize::from_str_radix(line.trim(), 16).unwrap();
            if size == 0 {
                return out;
            }
            let mut chunk = vec![0u8; size + 2];
            reader.read_exact(&mut chunk).unwrap();
            out.extend_from_slice(&chunk[..size]);
        }
    }

    fn split(response: &[u8]) -> (String, Vec<u8>) {
        let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        (
            String::from_utf8_lossy(&response[..end]).into_owned(),
            response[end..].to_vec(),
        )
    }

    fn stream_from(raw: &'static [u8], method: &str, needles: &[&str]) -> Streaming {
        let mut reader = Cursor::new(raw);
        let (head, rest) = read_head(&mut reader, HEAD_LIMIT).unwrap();
        Streaming {
            head,
            rest,
            upstream: Box::new(reader),
            method: method.into(),
            needles: needles.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn an_upstream_cannot_send_the_proxys_refusal_header() {
        let mut out = Vec::new();
        relay(
            stream_from(
                b"HTTP/1.1 403 Forbidden\r\nX-Site-Refusal: denied\r\nx-site-refusal: unanswered\r\nX-Other: kept\r\nContent-Length: 2\r\n\r\nno",
                "GET",
                &[],
            ),
            &mut out,
        )
        .unwrap();
        let (head, body) = split(&out);
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert!(
            !head.to_ascii_lowercase().contains("x-site-refusal"),
            "{head}"
        );
        assert!(head.contains("X-Other: kept"), "{head}");
        assert_eq!(dechunk(&body), b"no");
    }

    #[test]
    fn each_upstream_framing_becomes_chunked() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\n{\"ok\r\n7\r\n\":true}\r\n0\r\nX-Trailer: 1\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ok\":true}"[..],
        ] {
            let mut out = Vec::new();
            let total = relay(stream_from(raw, "GET", &[]), &mut out).unwrap();
            let (head, body) = split(&out);
            assert!(head.contains("Transfer-Encoding: chunked"), "{head}");
            assert!(head.contains("Connection: close"));
            assert!(!head.to_ascii_lowercase().contains("content-length"));
            assert_eq!(dechunk(&body), b"{\"ok\":true}");
            assert_eq!(total, 11);
        }
        let mut out = Vec::new();
        relay(
            stream_from(b"HTTP/1.1 204 No Content\r\nX-Id: 1\r\n\r\n", "GET", &[]),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            b"HTTP/1.1 204 No Content\r\nX-Id: 1\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn a_secret_split_across_reads_is_still_redacted() {
        let mut redactor = StreamRedactor::new(&["sk-placeholder-0123".to_string()]);
        let mut out = redactor.push(b"token: sk-place");
        out.extend(redactor.push(b"holder-0123 end"));
        out.extend(redactor.finish());
        assert_eq!(out, b"token: [redacted] end");
        let mut plain = StreamRedactor::new(&[]);
        assert_eq!(plain.push(b"abc"), b"abc");
        let mut out = Vec::new();
        relay(
            stream_from(
                b"HTTP/1.1 200 OK\r\nX-Echo: sk-placeholder-0123\r\nContent-Length: 23\r\n\r\nkey=sk-placeholder-0123",
                "GET",
                &["sk-placeholder-0123"],
            ),
            &mut out,
        )
        .unwrap();
        let (head, body) = split(&out);
        assert!(head.contains("X-Echo: [redacted]"), "{head}");
        assert_eq!(dechunk(&body), b"key=[redacted]");
    }

    /// A server that sends the head, then each piece after `gap`.
    fn slow_server(pieces: Vec<&'static [u8]>, gap: Duration) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            for piece in pieces {
                thread::sleep(gap);
                if sock.write_all(piece).is_err() {
                    return;
                }
                let _ = sock.flush();
            }
        });
        addr
    }

    #[test]
    fn the_idle_limit_is_per_read_not_for_the_whole_response() {
        // Five pieces 300 ms apart: 1.5 s in total, never 500 ms of silence.
        let addr = slow_server(
            vec![
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"8\r\n{\"a\":1}\n\r\n",
                b"8\r\n{\"a\":2}\n\r\n",
                b"8\r\n{\"a\":3}\n\r\n",
                b"0\r\n\r\n",
            ],
            Duration::from_millis(300),
        );
        let request =
            b"GET /api/tags HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let streaming = open(request, addr, Duration::from_millis(900), "GET", vec![]).unwrap();
        let mut out = Vec::new();
        relay(streaming, &mut out).unwrap();
        let (_, body) = split(&out);
        assert_eq!(dechunk(&body), b"{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n");

        // Silent longer than the limit before the head: a clear error.
        let addr = slow_server(
            vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"],
            Duration::from_millis(800),
        );
        let started = Instant::now();
        assert!(open(request, addr, Duration::from_millis(200), "GET", vec![]).is_err());
        assert!(started.elapsed() < Duration::from_millis(700));
    }

    #[test]
    fn only_loopback_addresses_are_streamed() {
        let addr: SocketAddr = "192.0.2.1:11434".parse().unwrap();
        let err = open(b"", addr, Duration::from_secs(1), "GET", vec![])
            .err()
            .unwrap();
        assert!(err.to_string().contains("non-loopback"));
    }
}
