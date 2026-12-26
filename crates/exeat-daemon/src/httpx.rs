use anyhow::{anyhow, Result};
use std::io::{self, ErrorKind, Read, Write};

pub const MAX_HEADER_BYTES: usize = 256 * 1024;
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Response header slots. `httparse` fails once this many headers arrive,
/// and an unparseable head is suppressed rather than forwarded raw.
pub const MAX_RESPONSE_HEADERS: usize = 256;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn lower_headers(&self) -> Vec<(String, String)> {
        self.headers
            .iter()
            .map(|(key, value)| (key.to_ascii_lowercase(), value.clone()))
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct IoBuf<S> {
    pub stream: S,
    pending: Vec<u8>,
}

impl<S> IoBuf<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    pub fn prepend(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut pending = bytes.to_vec();
        pending.append(&mut self.pending);
        self.pending = pending;
    }
}

impl<S: Read> IoBuf<S> {
    pub fn read_request(&mut self) -> Result<HttpRequest> {
        let mut acc = std::mem::take(&mut self.pending);
        let header_end = loop {
            if let Some(pos) = find_header_end(&acc) {
                break pos;
            }
            if acc.len() > MAX_HEADER_BYTES {
                return Err(anyhow!("request headers too large"));
            }
            let mut tmp = [0u8; 8192];
            let n = self.stream.read(&mut tmp)?;
            if n == 0 {
                return Err(anyhow!("connection closed before request headers"));
            }
            acc.extend_from_slice(&tmp[..n]);
        };
        let mut slots = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Request::new(&mut slots);
        let status = parsed
            .parse(&acc[..header_end])
            .map_err(|err| anyhow!("bad request: {err}"))?;
        let httparse::Status::Complete(_) = status else {
            return Err(anyhow!("incomplete request"));
        };
        let method = parsed.method.unwrap_or("").to_string();
        let target = parsed.path.unwrap_or("").to_string();
        let mut headers = Vec::new();
        let mut content_length = None;
        let mut chunked = false;
        for header in parsed.headers.iter() {
            let name = header.name.to_string();
            let value = String::from_utf8_lossy(header.value).trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| anyhow!("bad content-length"))?,
                );
            }
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((name, value));
        }
        if chunked && content_length.is_some() {
            return Err(anyhow!(
                "refusing request with both content-length and chunked encoding"
            ));
        }
        let mut rest = acc[header_end..].to_vec();
        let body = if let Some(length) = content_length {
            if length > MAX_BODY_BYTES {
                return Err(anyhow!("request body too large"));
            }
            while rest.len() < length {
                let mut tmp = [0u8; 8192];
                let n = self.stream.read(&mut tmp)?;
                if n == 0 {
                    return Err(anyhow!("connection closed during body"));
                }
                rest.extend_from_slice(&tmp[..n]);
            }
            let body = rest[..length].to_vec();
            self.pending = rest[length..].to_vec();
            body
        } else {
            self.pending = rest;
            Vec::new()
        };
        let _ = chunked;
        Ok(HttpRequest {
            method,
            target,
            headers,
            body,
        })
    }
}

pub fn write_response(stream: &mut impl Write, response: &HttpResponse) -> Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason);
    let mut has_length = false;
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            has_length = true;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !has_length {
        head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
    }
    if !response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("connection"))
    {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()?;
    Ok(())
}

pub fn text_response(status: u16, reason: &str, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        reason: reason.into(),
        headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
        body: body.as_bytes().to_vec(),
    }
}

pub fn json_response(status: u16, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        reason: if status < 300 { "OK" } else { "Error" }.into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    }
}

pub fn response_bytes(response: &HttpResponse) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = write_response(&mut out, response);
    out
}

pub fn encode_request(
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!("{method} {path_and_query} HTTP/1.1\r\n").into_bytes();
    for (name, value) in headers {
        if hop_by_hop(name) || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

pub fn hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

/// `x-site-ask: no` on a request to the proxy: if this site would need the
/// person's OK, refuse it without asking. Taken off before anything goes on.
pub const SITE_ASK_HEADER: &str = "x-site-ask";
/// The header exeat's proxy puts on its own refusal of a site. Only the
/// proxy may send it: it is taken off every upstream response, so a site
/// can't pass its own 403 off as the person's refusal.
pub const SITE_REFUSAL_HEADER: &str = "x-site-refusal";

/// A header only exeat's proxy may set, never forwarded from upstream.
pub fn proxy_only(name: &str) -> bool {
    name.eq_ignore_ascii_case(SITE_REFUSAL_HEADER)
}

/// Read one HTTP response. Stops when the message is complete
/// (Content-Length, chunked, or a no-body status) so a peer that closes
/// without a TLS `close_notify` is not treated as a failed response.
/// Close-delimited bodies still read until EOF.
pub fn read_http_response(stream: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    read_http_message(stream, limit, "GET")
}

pub fn read_http_message(stream: &mut impl Read, limit: usize, method: &str) -> Result<Vec<u8>> {
    let mut acc = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        skip_interim_responses(&mut acc)?;
        match framed_end(&acc, method)? {
            Frame::Complete(end) => {
                acc.truncate(end);
                return Ok(acc);
            }
            Frame::NeedMore | Frame::UntilEof => {}
        }
        let n = read_some(stream, &mut tmp)?;
        if n == 0 {
            break;
        }
        if acc.len() + n > limit {
            return Err(anyhow!("upstream response exceeded {limit} bytes"));
        }
        acc.extend_from_slice(&tmp[..n]);
    }
    skip_interim_responses(&mut acc)?;
    if acc.is_empty() {
        return Err(anyhow!("empty upstream response"));
    }
    match framed_end(&acc, method)? {
        Frame::Complete(end) => {
            acc.truncate(end);
            Ok(acc)
        }
        Frame::UntilEof => Ok(acc),
        Frame::NeedMore => Err(anyhow!("upstream closed mid-body")),
    }
}

/// Drop complete `1xx` interim responses, except `101 Switching Protocols`.
/// `100 Continue` and `103 Early Hints` have no body; the final response
/// follows immediately.
fn skip_interim_responses(acc: &mut Vec<u8>) -> Result<()> {
    loop {
        let Some(header_end) = find_header_end(acc) else {
            return Ok(());
        };
        let Some((_, status, _, _)) = parse_response_head(acc) else {
            return Ok(());
        };
        if (100..200).contains(&status) && status != 101 {
            acc.drain(..header_end);
            continue;
        }
        return Ok(());
    }
}

fn read_some(stream: &mut impl Read, tmp: &mut [u8]) -> Result<usize> {
    loop {
        match stream.read(tmp) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            // rustls reports a TCP close without close_notify as UnexpectedEof.
            // HTTP/1.1 servers, including Google APIs, often close that way
            // after a complete response. Treat it as EOF and then decide
            // from the framing whether the message is complete.
            Err(err) if unclean_close(&err) => return Ok(0),
            Err(err) => return Err(err.into()),
        }
    }
}

fn unclean_close(err: &io::Error) -> bool {
    if err.kind() == ErrorKind::UnexpectedEof {
        return true;
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(item) = current {
        if item.to_string().contains("close_notify") {
            return true;
        }
        current = item.source();
    }
    false
}

enum Frame {
    NeedMore,
    UntilEof,
    Complete(usize),
}

fn framed_end(raw: &[u8], method: &str) -> Result<Frame> {
    let Some(header_end) = find_header_end(raw) else {
        if raw.len() > MAX_HEADER_BYTES {
            return Err(anyhow!("response headers too large"));
        }
        return Ok(Frame::NeedMore);
    };
    let Some((_, status, _, headers)) = parse_response_head(raw) else {
        // Too odd to frame: keep the old until-EOF behaviour.
        return Ok(Frame::UntilEof);
    };
    if no_body(method, status) {
        return Ok(Frame::Complete(header_end));
    }
    if header_has_chunked(&headers) {
        return match chunked_end(&raw[header_end..])? {
            Some(body_len) => {
                let end = header_end
                    .checked_add(body_len)
                    .ok_or_else(|| anyhow!("bad chunk size"))?;
                Ok(Frame::Complete(end))
            }
            None => Ok(Frame::NeedMore),
        };
    }
    if let Some(length) = content_length(&headers)? {
        if length > MAX_BODY_BYTES {
            return Err(anyhow!("upstream response exceeded {MAX_BODY_BYTES} bytes"));
        }
        let have = raw.len().saturating_sub(header_end);
        if have >= length {
            let end = header_end
                .checked_add(length)
                .ok_or_else(|| anyhow!("bad content-length"))?;
            return Ok(Frame::Complete(end));
        }
        return Ok(Frame::NeedMore);
    }
    Ok(Frame::UntilEof)
}

fn no_body(method: &str, status: u16) -> bool {
    method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
}

fn header_has_chunked(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    })
}

fn content_length(headers: &[(String, String)]) -> Result<Option<usize>> {
    let mut found = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let length = value
                .trim()
                .parse::<usize>()
                .map_err(|_| anyhow!("bad content-length"))?;
            found = Some(length);
        }
    }
    Ok(found)
}

/// Byte offset just past a complete chunked body, or None if more is needed.
fn chunked_end(body: &[u8]) -> Result<Option<usize>> {
    let mut rest = body;
    let mut consumed = 0usize;
    loop {
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            if rest.len() > 1024 {
                return Err(anyhow!("bad chunk size"));
            }
            return Ok(None);
        };
        let size_text = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| anyhow!("bad chunk size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| anyhow!("bad chunk size"))?;
        if size > MAX_BODY_BYTES {
            return Err(anyhow!("bad chunk size"));
        }
        let after_size = line_end
            .checked_add(2)
            .ok_or_else(|| anyhow!("bad chunk size"))?;
        if size == 0 {
            let trailers = rest.get(after_size..).unwrap_or(&[]);
            if trailers.starts_with(b"\r\n") {
                let end = consumed
                    .checked_add(after_size)
                    .and_then(|n| n.checked_add(2))
                    .ok_or_else(|| anyhow!("bad chunk size"))?;
                return Ok(Some(end));
            }
            if let Some(end) = trailers.windows(4).position(|w| w == b"\r\n\r\n") {
                let total = consumed
                    .checked_add(after_size)
                    .and_then(|n| n.checked_add(end))
                    .and_then(|n| n.checked_add(4))
                    .ok_or_else(|| anyhow!("bad chunk size"))?;
                return Ok(Some(total));
            }
            if trailers.len() > MAX_HEADER_BYTES {
                return Err(anyhow!("response trailers too large"));
            }
            return Ok(None);
        }
        let data_end = after_size
            .checked_add(size)
            .ok_or_else(|| anyhow!("bad chunk size"))?;
        let step = data_end
            .checked_add(2)
            .ok_or_else(|| anyhow!("bad chunk size"))?;
        if rest.len() < step {
            return Ok(None);
        }
        if rest.get(data_end..step) != Some(&b"\r\n"[..]) {
            return Err(anyhow!("bad chunk"));
        }
        consumed = consumed
            .checked_add(step)
            .ok_or_else(|| anyhow!("bad chunk size"))?;
        rest = rest.get(step..).ok_or_else(|| anyhow!("bad chunk"))?;
        if consumed > MAX_BODY_BYTES {
            return Err(anyhow!("upstream response exceeded {MAX_BODY_BYTES} bytes"));
        }
    }
}

pub(crate) fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    match chunked_end(body)? {
        Some(_) => {}
        None => return Err(anyhow!("truncated chunk")),
    }
    let mut rest = body;
    let mut out = Vec::new();
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("truncated chunk"))?;
        let size_text = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| anyhow!("bad chunk size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| anyhow!("bad chunk size"))?;
        if size > MAX_BODY_BYTES {
            return Err(anyhow!("bad chunk size"));
        }
        let body_at = line_end
            .checked_add(2)
            .ok_or_else(|| anyhow!("bad chunk size"))?;
        rest = rest
            .get(body_at..)
            .ok_or_else(|| anyhow!("truncated chunk"))?;
        if size == 0 {
            return Ok(out);
        }
        let chunk_end = size
            .checked_add(2)
            .ok_or_else(|| anyhow!("bad chunk size"))?;
        if rest.len() < chunk_end {
            return Err(anyhow!("truncated chunk"));
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest
            .get(chunk_end..)
            .ok_or_else(|| anyhow!("truncated chunk"))?;
        if out.len() > MAX_BODY_BYTES {
            return Err(anyhow!("upstream response exceeded {MAX_BODY_BYTES} bytes"));
        }
    }
}

/// Replace secrets in raw bytes. Empty needles are ignored.
pub fn redact_bytes(input: &[u8], needles: &[String]) -> Vec<u8> {
    let mut ordered: Vec<&[u8]> = needles
        .iter()
        .map(|s| s.as_bytes())
        .filter(|s| !s.is_empty())
        .collect();
    ordered.sort_by_key(|s| std::cmp::Reverse(s.len()));
    ordered.dedup();
    let mut out = input.to_vec();
    for needle in ordered {
        out = replace_all_bytes(&out, needle, b"[redacted]");
    }
    out
}

fn replace_all_bytes(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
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

fn suppressed() -> Vec<u8> {
    response_bytes(&text_response(
        502,
        "Bad Gateway",
        "upstream response suppressed\n",
    ))
}

pub fn redact_http_response(raw: &[u8], needles: &[String]) -> Vec<u8> {
    redact_http_response_for(raw, needles, "GET")
}

pub fn redact_http_response_for(raw: &[u8], needles: &[String], method: &str) -> Vec<u8> {
    let Some((head_len, status, reason, headers)) = parse_response_head(raw) else {
        // An unparseable head cannot be redacted safely, including a
        // compressed secret that is not visible in the raw bytes.
        return suppressed();
    };
    let head_only = no_body(method, status);
    let raw_body = &raw[head_len..];
    let chunked = header_has_chunked(&headers);
    let mut body = if head_only {
        Vec::new()
    } else if chunked {
        match decode_chunked(raw_body) {
            Ok(body) => body,
            Err(_) => return suppressed(),
        }
    } else if let Ok(Some(length)) = content_length(&headers) {
        raw_body.get(..length).unwrap_or(raw_body).to_vec()
    } else {
        raw_body.to_vec()
    };

    let encodings = content_encodings(&headers);
    let mut decoded_encoding = false;
    if !encodings.is_empty() {
        if body.is_empty() {
            // Empty 200/204/304/HEAD bodies are not gzip streams. Drop the
            // coding rather than suppressing a valid empty response.
            decoded_encoding = encodings.iter().all(|coding| known_coding(coding));
            if !decoded_encoding {
                return suppressed();
            }
        } else {
            match decode_content_encodings(&body, &encodings) {
                Ok(plain) => {
                    body = plain;
                    decoded_encoding = true;
                }
                Err(_) => return suppressed(),
            }
        }
    }

    let preserved_length = if head_only {
        content_length(&headers).ok().flatten()
    } else {
        None
    };
    let mut clean_headers = Vec::new();
    for (name, value) in headers {
        if hop_by_hop(&name) || proxy_only(&name) || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if decoded_encoding && name.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        clean_headers.push((name, exeat_core::redact(&value, needles)));
    }
    if let Some(length) = preserved_length {
        clean_headers.push(("Content-Length".into(), length.to_string()));
    }
    let clean = redact_bytes(&body, needles);
    response_bytes(&HttpResponse {
        status,
        reason,
        headers: clean_headers,
        body: clean,
    })
}

pub(crate) fn content_encodings(headers: &[(String, String)]) -> Vec<String> {
    let mut encodings = Vec::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        encodings.extend(
            value
                .split(',')
                .map(|part| part.trim().to_ascii_lowercase())
                .filter(|part| !part.is_empty() && part != "identity"),
        );
    }
    encodings
}

fn known_coding(coding: &str) -> bool {
    matches!(coding, "gzip" | "x-gzip" | "deflate" | "br" | "zstd")
}

pub(crate) fn decode_content_encodings(body: &[u8], encodings: &[String]) -> Result<Vec<u8>> {
    let mut current = body.to_vec();
    for coding in encodings.iter().rev() {
        if !known_coding(coding) {
            return Err(anyhow!("unsupported content-encoding {coding}"));
        }
        current = decode_one_coding(&current, coding)?;
        if current.len() > MAX_BODY_BYTES {
            return Err(anyhow!("decoded response exceeded {MAX_BODY_BYTES} bytes"));
        }
    }
    Ok(current)
}

fn decode_one_coding(body: &[u8], coding: &str) -> Result<Vec<u8>> {
    match coding {
        "gzip" | "x-gzip" => read_decoded(flate2::read::MultiGzDecoder::new(body)),
        "deflate" => {
            let zlib = read_decoded(flate2::read::ZlibDecoder::new(body));
            if zlib.is_ok() {
                zlib
            } else {
                read_decoded(flate2::read::DeflateDecoder::new(body))
            }
        }
        "br" => read_decoded(brotli::Decompressor::new(body, 4096)),
        "zstd" => {
            let decoder = ruzstd::decoding::StreamingDecoder::new(body)
                .map_err(|err| anyhow!("zstd: {err}"))?;
            read_decoded(decoder)
        }
        other => Err(anyhow!("unsupported content-encoding {other}")),
    }
}

fn read_decoded(mut reader: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = reader.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        if out.len() + n > MAX_BODY_BYTES {
            return Err(anyhow!("decoded response exceeded {MAX_BODY_BYTES} bytes"));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

pub(crate) fn parse_response_head(
    raw: &[u8],
) -> Option<(usize, u16, String, Vec<(String, String)>)> {
    let header_end = find_header_end(raw)?;
    let mut slots = vec![httparse::EMPTY_HEADER; MAX_RESPONSE_HEADERS];
    let mut parsed = httparse::Response::new(&mut slots);
    let status = parsed.parse(&raw[..header_end]).ok()?;
    let httparse::Status::Complete(len) = status else {
        return None;
    };
    let code = parsed.code?;
    let reason = parsed.reason.unwrap_or("").to_string();
    let mut headers = Vec::new();
    for header in parsed.headers.iter() {
        headers.push((
            header.name.to_string(),
            String::from_utf8_lossy(header.value).to_string(),
        ));
    }
    Some((len, code, reason, headers))
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

pub fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = if let Some((host, port)) = rest.split_once("]:") {
            (host.to_string(), port.parse::<u16>().ok())
        } else if let Some(host) = rest.strip_suffix(']') {
            (host.to_string(), None)
        } else {
            return Err(anyhow!("bad ipv6 authority"));
        };
        return Ok((host, port.unwrap_or(default_port)));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(port) = port.parse::<u16>() {
                return Ok((host.to_string(), port));
            }
        }
    }
    Ok((authority.to_string(), default_port))
}

pub fn split_absolute_url(target: &str) -> Result<(String, u16, String, String, bool)> {
    let https = target.starts_with("https://");
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .ok_or_else(|| anyhow!("proxy request target must be an absolute URL"))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = split_host_port(authority, if https { 443 } else { 80 })?;
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (path_and_query.to_string(), String::new()),
    };
    Ok((host, port, path, query, https))
}

pub fn host_header_name(value: &str) -> String {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        return rest
            .split_once(']')
            .map(|(host, _)| host.to_string())
            .unwrap_or_else(|| value.to_string());
    }
    value.split(':').next().unwrap_or(value).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const SECRET: &str = "demo-real-key-not-in-sandbox";

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn brotli_compress(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            writer.write_all(bytes).unwrap();
        }
        out
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut decoder = flate2::read::GzDecoder::new(bytes);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).unwrap();
        out
    }

    fn unbrotli(bytes: &[u8]) -> Vec<u8> {
        let mut decoder = brotli::Decompressor::new(bytes, 4096);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).unwrap();
        out
    }

    fn body_of(raw: &[u8]) -> &[u8] {
        let end = find_header_end(raw).unwrap();
        &raw[end..]
    }

    fn head_of(raw: &[u8]) -> String {
        let end = find_header_end(raw).unwrap();
        String::from_utf8_lossy(&raw[..end]).into_owned()
    }

    #[test]
    fn uncompressed_secrets_are_redacted() {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\necho:{SECRET}",
            format!("echo:{SECRET}").len()
        );
        let clean = redact_http_response(raw.as_bytes(), &[SECRET.to_string()]);
        let text = String::from_utf8(clean.clone()).unwrap();
        assert!(text.contains("[redacted]"), "{text}");
        assert!(!text.contains(SECRET), "{text}");
    }

    #[test]
    fn gzip_and_brotli_bodies_stay_decodable_and_lose_secrets() {
        let plain = format!("{{\"auth\":\"{SECRET}\",\"ok\":true}}");
        for (coding, encoded) in [
            ("gzip", gzip(plain.as_bytes())),
            ("br", brotli_compress(plain.as_bytes())),
        ] {
            let mut raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                encoded.len()
            )
            .into_bytes();
            raw.extend_from_slice(&encoded);
            let clean = redact_http_response(&raw, &[SECRET.to_string()]);
            let head = head_of(&clean);
            assert!(
                !head.to_ascii_lowercase().contains("content-encoding"),
                "{head}"
            );
            let body = body_of(&clean);
            assert!(
                !body.starts_with(&[0x1f, 0x8b]),
                "{coding} body was left compressed"
            );
            let text = String::from_utf8(body.to_vec()).unwrap();
            assert!(text.contains("[redacted]"), "{coding}: {text}");
            assert!(!text.contains(SECRET), "{coding}: {text}");
            assert!(text.contains("\"ok\":true"), "{coding}: {text}");
            if coding == "gzip" {
                assert_eq!(gunzip(&encoded), plain.as_bytes());
            } else {
                assert_eq!(unbrotli(&encoded), plain.as_bytes());
            }
        }
    }

    #[test]
    fn chunked_gzip_is_decoded_before_redaction() {
        let plain = format!("token={SECRET}");
        let encoded = gzip(plain.as_bytes());
        let mut chunked = format!("{:x}\r\n", encoded.len()).into_bytes();
        chunked.extend_from_slice(&encoded);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let mut raw =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        raw.extend_from_slice(&chunked);
        let clean = redact_http_response(&raw, &[SECRET.to_string()]);
        let text = String::from_utf8(body_of(&clean).to_vec()).unwrap();
        assert_eq!(text, "token=[redacted]");
        let head = head_of(&clean);
        assert!(
            !head.to_ascii_lowercase().contains("transfer-encoding"),
            "{head}"
        );
        assert!(
            head.contains(&format!("Content-Length: {}", text.len()))
                || head
                    .to_ascii_lowercase()
                    .contains(&format!("content-length: {}", text.len())),
            "{head}"
        );
    }

    #[test]
    fn binary_bodies_are_not_rewritten_as_lossy_utf8() {
        let payload = [0xff, 0xfe, 0x00, 0x80, b'o', b'k'];
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        raw.extend_from_slice(&payload);
        let clean = redact_http_response(&raw, &[]);
        assert_eq!(body_of(&clean), payload);
        assert!(!body_of(&clean).windows(3).any(|w| w == [0xef, 0xbf, 0xbd]));
    }

    struct CloseWithoutNotify {
        data: Cursor<Vec<u8>>,
    }

    impl Read for CloseWithoutNotify {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.data.read(buf)?;
            if n == 0 {
                Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                ))
            } else {
                Ok(n)
            }
        }
    }

    #[test]
    fn complete_response_survives_close_without_tls_close_notify() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        let mut stream = CloseWithoutNotify {
            data: Cursor::new(raw.clone()),
        };
        let got = read_http_message(&mut stream, 1024, "GET").unwrap();
        assert_eq!(got, raw);
    }

    #[test]
    fn chunked_response_survives_close_without_tls_close_notify() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            .to_vec();
        let mut stream = CloseWithoutNotify {
            data: Cursor::new(raw.clone()),
        };
        let got = read_http_message(&mut stream, 1024, "GET").unwrap();
        assert_eq!(got, raw);
    }

    #[test]
    fn truncated_content_length_still_fails_after_unclean_close() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello".to_vec();
        let mut stream = CloseWithoutNotify {
            data: Cursor::new(raw),
        };
        let err = read_http_message(&mut stream, 1024, "GET").unwrap_err();
        assert!(
            format!("{err:#}").contains("mid-body") || format!("{err:#}").contains("closed"),
            "{err:#}"
        );
    }

    #[test]
    fn truncated_chunked_body_still_fails() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel".to_vec();
        let mut stream = CloseWithoutNotify {
            data: Cursor::new(raw),
        };
        assert!(read_http_message(&mut stream, 1024, "GET").is_err());
    }

    fn suppressed_text(raw: &[u8]) -> String {
        String::from_utf8_lossy(raw).into_owned()
    }

    #[test]
    fn unknown_or_mixed_content_encoding_fails_closed() {
        let plain = format!("token={SECRET}");
        let compress = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\nContent-Length: {}\r\n\r\n{plain}",
            plain.len()
        );
        let out = redact_http_response(compress.as_bytes(), &[SECRET.to_string()]);
        let text = suppressed_text(&out);
        assert!(text.starts_with("HTTP/1.1 502"), "{text}");
        assert!(!text.contains(SECRET), "{text}");

        let encoded = gzip(plain.as_bytes());
        let mut mixed = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip, compress\r\nContent-Length: {}\r\n\r\n",
            encoded.len()
        )
        .into_bytes();
        mixed.extend_from_slice(&encoded);
        let out = redact_http_response(&mixed, &[SECRET.to_string()]);
        let text = suppressed_text(&out);
        assert!(text.starts_with("HTTP/1.1 502"), "{text}");
        assert!(!text.contains(SECRET), "{text}");
        assert_eq!(gunzip(&encoded), plain.as_bytes());
    }

    #[test]
    fn every_content_encoding_header_is_decoded() {
        let plain = format!("token={SECRET}");
        let once = gzip(plain.as_bytes());
        let twice = gzip(&once);
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            once.len()
        )
        .into_bytes();
        raw.extend_from_slice(&once);
        let clean = redact_http_response(&raw, &[SECRET.to_string()]);
        let text = String::from_utf8(body_of(&clean).to_vec()).unwrap();
        assert_eq!(text, "token=[redacted]");
        assert!(!head_of(&clean)
            .to_ascii_lowercase()
            .contains("content-encoding"));

        let mut doubled = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            twice.len()
        )
        .into_bytes();
        doubled.extend_from_slice(&twice);
        let clean = redact_http_response(&doubled, &[SECRET.to_string()]);
        let text = String::from_utf8(body_of(&clean).to_vec()).unwrap();
        assert_eq!(text, "token=[redacted]");
    }

    #[test]
    fn more_than_sixty_four_headers_are_parsed_and_redacted() {
        let plain = format!("token={SECRET}");
        let encoded = gzip(plain.as_bytes());
        let mut raw = String::from("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n");
        for n in 0..80 {
            raw.push_str(&format!("X-Filler-{n}: x\r\n"));
        }
        raw.push_str(&format!("Content-Length: {}\r\n\r\n", encoded.len()));
        let mut bytes = raw.into_bytes();
        bytes.extend_from_slice(&encoded);
        let clean = redact_http_response(&bytes, &[SECRET.to_string()]);
        let text = String::from_utf8(body_of(&clean).to_vec()).unwrap();
        assert_eq!(text, "token=[redacted]");

        let mut too_many = String::from("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n");
        for n in 0..300 {
            too_many.push_str(&format!("X-Filler-{n}: x\r\n"));
        }
        too_many.push_str(&format!("Content-Length: {}\r\n\r\n", encoded.len()));
        let mut bytes = too_many.into_bytes();
        bytes.extend_from_slice(&encoded);
        let out = redact_http_response(&bytes, &[SECRET.to_string()]);
        let text = suppressed_text(&out);
        assert!(text.starts_with("HTTP/1.1 502"), "{text}");
        assert!(!text.contains(SECRET), "{text}");
    }

    #[test]
    fn interim_responses_are_skipped_until_the_final_one() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let mut stream = Cursor::new(raw.to_vec());
        let got = read_http_message(&mut stream, 1024, "POST").unwrap();
        assert_eq!(got, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    }

    #[test]
    fn oversized_chunk_size_is_rejected_without_panicking() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffe\r\nhello\r\n0\r\n\r\n";
        let mut stream = Cursor::new(raw.to_vec());
        let err = read_http_message(&mut stream, 1024 * 1024, "GET").unwrap_err();
        assert!(
            format!("{err:#}").contains("chunk") || format!("{err:#}").contains("exceeded"),
            "{err:#}"
        );
        let redacted = redact_http_response(raw, &[SECRET.to_string()]);
        assert!(
            suppressed_text(&redacted).starts_with("HTTP/1.1 502"),
            "{}",
            suppressed_text(&redacted)
        );
    }

    #[test]
    fn empty_gzip_body_is_not_suppressed() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n";
        let clean = redact_http_response(raw, &[]);
        let head = head_of(&clean);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(body_of(&clean).is_empty());
        assert!(
            !head.to_ascii_lowercase().contains("content-encoding"),
            "{head}"
        );
    }

    #[test]
    fn multi_member_gzip_keeps_every_member() {
        let first = gzip(b"hello ");
        let second = gzip(SECRET.as_bytes());
        let mut encoded = first;
        encoded.extend_from_slice(&second);
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            encoded.len()
        )
        .into_bytes();
        raw.extend_from_slice(&encoded);
        let clean = redact_http_response(&raw, &[SECRET.to_string()]);
        let text = String::from_utf8(body_of(&clean).to_vec()).unwrap();
        assert_eq!(text, "hello [redacted]");
    }

    #[test]
    fn head_response_keeps_its_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 123\r\n\r\n";
        let clean = redact_http_response_for(raw, &[], "HEAD");
        let head = head_of(&clean);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(
            head.to_ascii_lowercase().contains("content-length: 123"),
            "{head}"
        );
        assert!(body_of(&clean).is_empty());
    }

    #[test]
    fn deflate_and_zstd_bodies_are_decoded_and_redacted() {
        let plain = format!("token={SECRET}");
        let mut deflater =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        deflater.write_all(plain.as_bytes()).unwrap();
        let deflated = deflater.finish().unwrap();
        let zstd = ruzstd::encoding::compress_to_vec(
            plain.as_bytes(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        for (coding, encoded) in [("deflate", deflated), ("zstd", zstd)] {
            let mut raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n",
                encoded.len()
            )
            .into_bytes();
            raw.extend_from_slice(&encoded);
            let clean = redact_http_response(&raw, &[SECRET.to_string()]);
            let text = String::from_utf8(body_of(&clean).to_vec()).unwrap();
            assert_eq!(text, "token=[redacted]", "{coding}");
        }
    }
}
