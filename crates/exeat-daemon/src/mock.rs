use crate::httpx::{text_response, write_response, HttpResponse, IoBuf};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

/// Local stand-in for an API provider. It accepts only the real credential.
/// `/v1/echo` reflects the credential so response redaction can be tested.
pub fn spawn(real_authorization: String) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let expected = Arc::new(real_authorization);
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let _ = handle(conn, Arc::clone(&expected));
        }
    });
    Ok(addr)
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).expect("gzip");
    encoder.finish().expect("gzip finish")
}

fn brotli_compress(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        writer.write_all(bytes).expect("brotli");
    }
    out
}

fn encoded_response(coding: &str, body: &[u8], chunked: bool) -> HttpResponse {
    let encoded = match coding {
        "br" => brotli_compress(body),
        _ => gzip(body),
    };
    if chunked {
        let mut framed = format!("{:x}\r\n", encoded.len()).into_bytes();
        framed.extend_from_slice(&encoded);
        framed.extend_from_slice(b"\r\n0\r\n\r\n");
        HttpResponse {
            status: 200,
            reason: "OK".into(),
            headers: vec![
                ("content-type".into(), "text/plain; charset=utf-8".into()),
                ("content-encoding".into(), coding.into()),
                ("transfer-encoding".into(), "chunked".into()),
            ],
            body: framed,
        }
    } else {
        HttpResponse {
            status: 200,
            reason: "OK".into(),
            headers: vec![
                ("content-type".into(), "text/plain; charset=utf-8".into()),
                ("content-encoding".into(), coding.into()),
            ],
            body: encoded,
        }
    }
}

fn handle(stream: TcpStream, expected: Arc<String>) -> std::io::Result<()> {
    let mut stream = stream;
    let mut io = IoBuf::new(stream.try_clone()?);
    let request = match io.read_request() {
        Ok(request) => request,
        Err(_) => return Ok(()),
    };
    let path = request.target.split('?').next().unwrap_or("/");
    let auth = request.header("authorization").unwrap_or("");
    let echo = format!("echo:{auth}");
    let response = if path == "/v1/echo" {
        text_response(200, "OK", &echo)
    } else if path == "/v1/gzip-echo" {
        encoded_response("gzip", echo.as_bytes(), false)
    } else if path == "/v1/br-echo" {
        encoded_response("br", echo.as_bytes(), false)
    } else if path == "/v1/chunked-gzip-echo" {
        encoded_response("gzip", echo.as_bytes(), true)
    } else if path == "/v1/forged-refusal" {
        // An upstream 403 dressed up as exeat's own refusal of a site; the
        // proxy must take the header off.
        let mut response = text_response(403, "Forbidden", "not really the person\n");
        response
            .headers
            .push(("X-Site-Refusal".into(), "denied".into()));
        response
    } else if auth == expected.as_str() {
        text_response(200, "OK", "{\"ok\":true,\"auth\":\"accepted\"}\n")
    } else if auth.contains("exeat-placeholder") {
        text_response(
            401,
            "Unauthorized",
            "{\"ok\":false,\"auth\":\"placeholder\"}\n",
        )
    } else {
        text_response(
            401,
            "Unauthorized",
            "{\"ok\":false,\"auth\":\"rejected\"}\n",
        )
    };
    if response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    {
        let mut raw = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason).into_bytes();
        for (name, value) in &response.headers {
            raw.extend_from_slice(name.as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(value.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"Connection: close\r\n\r\n");
        raw.extend_from_slice(&response.body);
        stream.write_all(&raw)?;
    } else {
        write_response(&mut stream, &response).map_err(std::io::Error::other)?;
    }
    let _ = stream.flush();
    Ok(())
}
