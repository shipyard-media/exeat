use exeat_daemon::harness::start;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const REAL_KEY: &str = "demo-real-key-not-in-sandbox";

fn demo_secrets() -> String {
    format!("DEMO_API_KEY={REAL_KEY}\n")
}

fn curl_https(harness: &exeat_daemon::harness::Harness, url: &str) -> String {
    let output = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", harness.proxy),
            "--cacert",
            harness.ca_cert.to_str().unwrap(),
            url,
            "-H",
            "Authorization: Bearer exeat-placeholder-demo",
        ])
        .output()
        .expect("curl");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "curl {url} failed: {stdout} {stderr}"
    );
    stdout
}

fn http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).to_string()
}

#[test]
fn denies_unknown_https_and_injects_only_for_the_matching_host() {
    let harness = start(include_str!("../../../policies/demo.yaml"), &demo_secrets()).unwrap();
    let denied = http(
        harness.proxy,
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    );
    assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
    let ip = http(
        harness.proxy,
        "CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: 1.2.3.4:443\r\n\r\n",
    );
    assert!(ip.starts_with("HTTP/1.1 403"), "{ip}");
    let mismatch = http(
        harness.proxy,
        "GET http://api.demo.exeat.test/v1/ping HTTP/1.1\r\nHost: evil.test\r\nAuthorization: Bearer exeat-placeholder-demo\r\n\r\n",
    );
    assert!(mismatch.starts_with("HTTP/1.1 403"), "{mismatch}");
    assert!(!mismatch.contains(REAL_KEY));
    let cleartext = http(
        harness.proxy,
        "GET http://api.demo.exeat.test/v1/ping HTTP/1.1\r\nHost: api.demo.exeat.test\r\nAuthorization: Bearer exeat-placeholder-demo\r\n\r\n",
    );
    assert!(cleartext.starts_with("HTTP/1.1 403"), "{cleartext}");
    assert!(!cleartext.contains(REAL_KEY));

    let injected = curl_https(&harness, "https://api.demo.exeat.test/v1/ping");
    assert!(injected.contains("\"auth\":\"accepted\""), "{injected}");
    assert!(!injected.contains(REAL_KEY));
    let echo = curl_https(&harness, "https://api.demo.exeat.test/v1/echo");
    assert!(echo.contains("[redacted]"), "{echo}");
    assert!(!echo.contains(REAL_KEY), "{echo}");

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(REAL_KEY), "{audit}");
    assert!(audit.contains("example.com"));
    assert!(audit
        .lines()
        .any(|line| line.contains("\"decision\":\"deny\"")));
    assert!(audit.lines().any(|line| {
        line.contains("\"decision\":\"allow\"") && line.contains("\"secret_injected\":true")
    }));
}

#[test]
fn placeholder_is_not_upgraded_on_a_different_allowed_host() {
    let recorder = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = recorder.local_addr().unwrap().port();
    let seen = thread::spawn(move || {
        let (mut sock, _) = recorder.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).to_string()
    });
    let yaml = format!(
        r#"
version: 1
default: deny
secrets:
  - id: demo
    env: DEMO_API_KEY
    header: authorization
    prefix: "Bearer "
    placeholder: exeat-placeholder-demo
    hosts: ["api.demo.exeat.test"]
hosts:
  - host: registry.npmjs.org
    action: allow
    methods: ["GET", "HEAD"]
    upstream: http://127.0.0.1:{port}
"#
    );
    let harness = start(&yaml, &demo_secrets()).unwrap();
    let blocked = http(
        harness.proxy,
        "GET http://registry.npmjs.org/left-pad HTTP/1.1\r\nHost: registry.npmjs.org\r\nAuthorization: Bearer exeat-placeholder-demo\r\n\r\n",
    );
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    assert!(!blocked.contains(REAL_KEY));
    let _ = http(
        harness.proxy,
        "GET http://registry.npmjs.org/left-pad HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n",
    );
    let recorded = seen.join().unwrap();
    assert!(!recorded.contains(REAL_KEY), "{recorded}");
    assert!(!recorded.contains("exeat-placeholder-demo"), "{recorded}");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(REAL_KEY));
}

#[test]
fn git_push_is_an_approval_and_denial_blocks_the_update() {
    let harness = start(include_str!("../../../policies/demo.yaml"), &demo_secrets()).unwrap();
    let work = harness.state.join("client");
    std::fs::create_dir_all(&work).unwrap();
    let proxy = format!("http://{}", harness.proxy);
    git(
        &work,
        &proxy,
        &["clone", "http://git.demo.exeat.test/repo.git", "repo"],
    )
    .unwrap();
    let repo = work.join("repo");
    git(&repo, &proxy, &["config", "user.email", "demo@example.com"]).unwrap();
    git(&repo, &proxy, &["config", "user.name", "demo"]).unwrap();
    std::fs::write(repo.join("demo.txt"), "one\n").unwrap();
    git(&repo, &proxy, &["add", "demo.txt"]).unwrap();
    git(&repo, &proxy, &["commit", "-m", "one"]).unwrap();

    let repo_push = repo.clone();
    let proxy_push = proxy.clone();
    let denied =
        thread::spawn(move || git(&repo_push, &proxy_push, &["push", "origin", "HEAD:main"]));
    let id = wait_approval(&harness);
    let deny = http(
        harness.api,
        &format!("POST /v1/approvals/{id}/deny HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}"),
    );
    assert!(deny.starts_with("HTTP/1.1 200"), "{deny}");
    let denied_err = denied.join().unwrap().unwrap_err();
    assert!(
        denied_err.contains("exeat: push denied by human"),
        "{denied_err}"
    );
    assert!(!denied_err.contains("hung up"), "{denied_err}");

    let repo_push = repo.clone();
    let proxy_push = proxy;
    let allowed =
        thread::spawn(move || git(&repo_push, &proxy_push, &["push", "origin", "HEAD:main"]));
    let id = wait_approval(&harness);
    let approve = http(
        harness.api,
        &format!("POST /v1/approvals/{id}/approve HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}"),
    );
    assert!(approve.starts_with("HTTP/1.1 200"), "{approve}");
    allowed.join().unwrap().unwrap();

    let head = Command::new("git")
        .arg("--git-dir")
        .arg(harness.state.join("git").join("repo.git"))
        .args(["log", "-1", "--format=%s"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&head.stdout).trim(), "one");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(REAL_KEY), "{audit}");
    assert!(audit.contains("\"decision\":\"ask\""));
    assert!(audit.contains("git push"));
    assert!(audit.contains("\"decision\":\"approve\""));
    let denies = audit
        .lines()
        .filter(|line| line.contains("\"decision\":\"deny\"") && line.contains("git push"))
        .count();
    let approves = audit
        .lines()
        .filter(|line| line.contains("\"decision\":\"approve\"") && line.contains("git push"))
        .count();
    assert_eq!(denies, 1, "{audit}");
    assert_eq!(approves, 1, "{audit}");
}

#[test]
fn an_expired_push_names_the_reason_once() {
    let harness = exeat_daemon::harness::start_with_timeout(
        include_str!("../../../policies/demo.yaml"),
        &demo_secrets(),
        Duration::from_secs(1),
    )
    .unwrap();
    let work = harness.state.join("client");
    std::fs::create_dir_all(&work).unwrap();
    let proxy = format!("http://{}", harness.proxy);
    git(
        &work,
        &proxy,
        &["clone", "http://git.demo.exeat.test/repo.git", "repo"],
    )
    .unwrap();
    let repo = work.join("repo");
    git(&repo, &proxy, &["config", "user.email", "demo@example.com"]).unwrap();
    git(&repo, &proxy, &["config", "user.name", "demo"]).unwrap();
    std::fs::write(repo.join("demo.txt"), "one\n").unwrap();
    git(&repo, &proxy, &["add", "demo.txt"]).unwrap();
    git(&repo, &proxy, &["commit", "-m", "one"]).unwrap();
    let err = git(&repo, &proxy, &["push", "origin", "HEAD:main"]).unwrap_err();
    assert!(err.contains("exeat: approval expired"), "{err}");
    assert!(!err.contains("hung up"), "{err}");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert_eq!(
        audit
            .lines()
            .filter(|line| line.contains("exeat: approval expired"))
            .count(),
        1,
        "{audit}"
    );
}

#[test]
fn ollama_policy_reaches_one_loopback_port_and_audits_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf);
        let _ = sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
        );
    });
    let yaml = format!(
        r#"
version: 1
default: deny
hosts:
  - host: 127.0.0.1
    action: allow
    upstream: ollama://127.0.0.1:{port}
"#
    );
    let harness = start(&yaml, "").unwrap();
    let allowed = http(
        harness.proxy,
        &format!("GET http://127.0.0.1:{port}/api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(allowed.contains("\"ok\":true"), "{allowed}");
    let other = http(
        harness.proxy,
        "GET http://127.0.0.1:22/ HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n",
    );
    assert!(other.starts_with("HTTP/1.1 403"), "{other}");
    assert!(other.contains(&port.to_string()), "{other}");
    let foreign = http(
        harness.proxy,
        "GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
    );
    assert!(foreign.starts_with("HTTP/1.1 403"), "{foreign}");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(
        audit.contains("\"decision\":\"allow\"") && audit.contains("/api/tags"),
        "{audit}"
    );
    assert!(
        audit.contains("\"decision\":\"deny\"") && audit.contains("22"),
        "{audit}"
    );
}

fn wait_approval(harness: &exeat_daemon::harness::Harness) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let body = http(
            harness.api,
            "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        if let Some(id) = body
            .split("\"id\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
        {
            if !id.is_empty() {
                return id.to_string();
            }
        }
        if Instant::now() > deadline {
            panic!("timed out waiting for an approval: {body}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn git(dir: &std::path::Path, proxy: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new("git")
        .arg("-c")
        .arg("safe.directory=*")
        .arg("-c")
        .arg(format!("http.proxy={proxy}"))
        .args(args)
        .current_dir(dir)
        .env("http_proxy", proxy)
        .env("https_proxy", proxy)
        .env("HTTP_PROXY", proxy)
        .env("HTTPS_PROXY", proxy)
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

fn ollama_policy(port: u16) -> String {
    format!(
        "version: 1\ndefault: deny\nhosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama://127.0.0.1:{port}\n"
    )
}

/// Reads one request, then behaves like Ollama's Go server: if the client
/// half-closes, the request is cancelled.
fn cancels_on_half_close() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            sock.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let half_closed = matches!(sock.read(&mut chunk), Ok(0));
            let reply: &[u8] = if half_closed {
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 28\r\n\r\n{\"error\":\"context canceled\"}"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"models\":[]}"
            };
            let _ = sock.write_all(reply);
        }
    });
    port
}

#[test]
fn ollama_is_not_cancelled_by_a_half_close() {
    let port = cancels_on_half_close();
    let harness = start(&ollama_policy(port), "").unwrap();
    let reply = http(
        harness.proxy,
        &format!("GET http://127.0.0.1:{port}/api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.contains("{\"models\":[]}"), "{reply}");
    assert!(!reply.contains("context canceled"), "{reply}");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(
        audit.contains("\"decision\":\"allow\"") && audit.contains("/api/tags"),
        "{audit}"
    );
}

#[test]
fn ollama_ndjson_streams_through_as_it_is_generated() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf);
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap();
        let first = b"{\"response\":\"Hel\",\"done\":false}\n";
        sock.write_all(format!("{:x}\r\n", first.len()).as_bytes())
            .unwrap();
        sock.write_all(first).unwrap();
        sock.write_all(b"\r\n").unwrap();
        sock.flush().unwrap();
        // The last line waits until the test has seen the first one
        // through the proxy. A buffering proxy never delivers it.
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
        let last = b"{\"response\":\"lo\",\"done\":true}\n";
        sock.write_all(format!("{:x}\r\n", last.len()).as_bytes())
            .unwrap();
        sock.write_all(last).unwrap();
        sock.write_all(b"\r\n0\r\n\r\n").unwrap();
    });
    let harness = start(&ollama_policy(port), "").unwrap();
    let mut client = std::net::TcpStream::connect(harness.proxy).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let body = "{\"model\":\"llama3.1\",\"prompt\":\"hi\"}";
    client
        .write_all(
            format!(
                "POST http://127.0.0.1:{port}/api/generate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    let mut seen = Vec::new();
    let mut chunk = [0u8; 4096];
    while !String::from_utf8_lossy(&seen).contains("\"Hel\"") {
        let n = client
            .read(&mut chunk)
            .expect("the first line must arrive before the upstream finishes");
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&seen).to_string();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("Transfer-Encoding: chunked"), "{head}");
    assert!(!head.contains("\"done\":true"));
    release_tx.send(()).unwrap();
    let _ = client.read_to_end(&mut seen);
    let all = String::from_utf8_lossy(&seen);
    assert!(all.contains("{\"response\":\"lo\",\"done\":true}"), "{all}");
    assert!(all.ends_with("0\r\n\r\n"), "{all}");
}
