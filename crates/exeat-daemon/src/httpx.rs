use anyhow::{anyhow, Result};
use std::io::{Read, Write};

pub const MAX_HEADER_BYTES: usize = 256 * 1024;
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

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

/// The header exeat's proxy puts on its own refusal of a site. Only the
/// proxy may send it: it is taken off every upstream response, so a site
/// can't pass its own 403 off as the person's refusal.
pub const SITE_REFUSAL_HEADER: &str = "x-site-refusal";

/// A header only exeat's proxy may set, never forwarded from upstream.
pub fn proxy_only(name: &str) -> bool {
    name.eq_ignore_ascii_case(SITE_REFUSAL_HEADER)
}

/// Whether the head of `raw` (up to the first blank line) names a header
/// only the proxy may set. For a response too odd to parse and rebuild.
fn head_names_proxy_only_header(raw: &[u8]) -> bool {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let needle = SITE_REFUSAL_HEADER.as_bytes();
    raw[..end]
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

pub fn read_http_response(stream: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut acc = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        if acc.len() + n > limit {
            return Err(anyhow!("upstream response exceeded {limit} bytes"));
        }
        acc.extend_from_slice(&tmp[..n]);
    }
    if acc.is_empty() {
        return Err(anyhow!("empty upstream response"));
    }
    Ok(acc)
}

pub fn redact_http_response(raw: &[u8], needles: &[String]) -> Vec<u8> {
    let contains = needles.iter().any(|needle| {
        !needle.is_empty() && raw.windows(needle.len()).any(|w| w == needle.as_bytes())
    });
    let Some((head_len, status, reason, headers)) = parse_response_head(raw) else {
        // Passed on as it is, so it must carry nothing only the proxy may say.
        if contains || head_names_proxy_only_header(raw) {
            return response_bytes(&text_response(
                502,
                "Bad Gateway",
                "upstream response suppressed\n",
            ));
        }
        return raw.to_vec();
    };
    let mut clean_headers = Vec::new();
    for (name, value) in headers {
        if hop_by_hop(&name) || proxy_only(&name) || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        clean_headers.push((name, exeat_core::redact(&value, needles)));
    }
    let body = String::from_utf8_lossy(&raw[head_len..]);
    let clean = exeat_core::redact(&body, needles);
    response_bytes(&HttpResponse {
        status,
        reason,
        headers: clean_headers,
        body: clean.into_bytes(),
    })
}

pub(crate) fn parse_response_head(
    raw: &[u8],
) -> Option<(usize, u16, String, Vec<(String, String)>)> {
    let header_end = find_header_end(raw)?;
    let mut slots = [httparse::EMPTY_HEADER; 64];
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
