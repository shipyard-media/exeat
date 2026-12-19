use crate::httpx::{text_response, write_response, IoBuf};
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

fn handle(stream: TcpStream, expected: Arc<String>) -> std::io::Result<()> {
    let mut stream = stream;
    let mut io = IoBuf::new(stream.try_clone()?);
    let request = match io.read_request() {
        Ok(request) => request,
        Err(_) => return Ok(()),
    };
    let path = request.target.split('?').next().unwrap_or("/");
    let auth = request.header("authorization").unwrap_or("");
    let response = if path == "/v1/echo" {
        text_response(200, "OK", &format!("echo:{auth}"))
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
    write_response(&mut stream, &response).map_err(std::io::Error::other)?;
    let _ = stream.flush();
    Ok(())
}
