use exeat_daemon::harness::start;
use std::io::{Read, Write};
use std::thread;
use std::time::{Duration, Instant};

fn http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).to_string()
}

fn body(response: &str) -> &str {
    response.split("\r\n\r\n").nth(1).unwrap_or("")
}

#[test]
fn host_api_lists_sessions_decisions_and_session_allows() {
    let yaml = r#"
version: 1
default: deny
hosts:
  - host: hooks.example.test
    action: ask
    upstream: http://127.0.0.1:9
"#;
    // The loopback port is replaced after the recorder binds.
    let recorder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = recorder.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in recorder.incoming() {
            if let Ok(mut sock) = conn {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf);
                let _ = sock.write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });
    let yaml = format!(
        r#"
version: 1
default: deny
hosts:
  - host: hooks.example.test
    action: ask
    upstream: http://127.0.0.1:{port}
"#
    );
    let harness = start(&yaml, "").expect("harness");

    let sessions = http(harness.api, "GET /v1/sessions HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(sessions.starts_with("HTTP/1.1 200"), "{sessions}");
    assert!(body(&sessions).contains("\"sessions\":[]"));

    let proxy = harness.proxy;
    let first = thread::spawn(move || {
        http(
            proxy,
            "GET http://hooks.example.test/push HTTP/1.1\r\nHost: hooks.example.test\r\n\r\n",
        )
    });
    let id = wait_id(harness.api);
    let pending = http(
        harness.api,
        "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(body(&pending).contains(&id));
    assert!(body(&pending).contains("hooks.example.test"));

    let payload = r#"{"always":true}"#;
    let approve = http(
        harness.api,
        &format!(
            "POST /v1/approvals/{id}/approve HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        ),
    );
    assert!(approve.starts_with("HTTP/1.1 200"), "{approve}");
    let first_body = first.join().unwrap();
    assert!(
        first_body.starts_with("HTTP/1.1 204") || first_body.contains("204"),
        "{first_body}"
    );

    let second = http(
        harness.proxy,
        "GET http://hooks.example.test/again HTTP/1.1\r\nHost: hooks.example.test\r\n\r\n",
    );
    assert!(
        second.starts_with("HTTP/1.1 204") || second.contains("204"),
        "second request should not wait: {second}"
    );
    let still = http(
        harness.api,
        "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(body(&still).contains("\"approvals\":[]"), "{still}");

    let decisions = http(
        harness.api,
        "GET /v1/decisions?limit=20 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(decisions.starts_with("HTTP/1.1 200"), "{decisions}");
    let decisions_body = body(&decisions);
    assert!(decisions_body.contains("\"decision\":\"ask\""));
    assert!(decisions_body.contains("\"decision\":\"approve\""));
    assert!(decisions_body.contains("hooks.example.test"));
    assert!(!decisions_body.contains("demo-real"));
}

fn wait_id(api: std::net::SocketAddr) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = http(api, "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n");
        if let Some(id) = body(&response)
            .split("\"id\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
        {
            if !id.is_empty() {
                return id.to_string();
            }
        }
        if Instant::now() > deadline {
            panic!("no approval appeared: {response}");
        }
        thread::sleep(Duration::from_millis(40));
    }
}
