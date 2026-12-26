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

/// Response headers and status for `url` through the harness proxy.
fn curl_headers(harness: &exeat_daemon::harness::Harness, url: &str) -> String {
    let output = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", harness.proxy),
            "--cacert",
            harness.ca_cert.to_str().unwrap(),
            "-D",
            "-",
            "-o",
            "/dev/null",
            url,
        ])
        .output()
        .expect("curl");
    String::from_utf8_lossy(&output.stdout).to_string()
}

#[test]
fn an_upstream_403_cannot_pass_for_the_proxys_refusal() {
    // Inspected HTTPS: the proxy reads the upstream response and rebuilds it.
    let harness = start(include_str!("../../../policies/demo.yaml"), &demo_secrets()).unwrap();
    let headers = curl_headers(&harness, "https://api.demo.exeat.test/v1/forged-refusal");
    assert!(headers.contains(" 403"), "{headers}");
    assert!(
        !headers.to_ascii_lowercase().contains("x-site-refusal"),
        "{headers}"
    );

    // Plain HTTP to a streamed upstream.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(
                b"HTTP/1.1 403 Forbidden\r\nX-Site-Refusal: denied\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
            );
        }
    });
    let yaml = format!(
        "version: 1\ndefault: deny\nhosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama://127.0.0.1:{port}\n"
    );
    let harness = start(&yaml, "").unwrap();
    let reply = http(
        harness.proxy,
        &format!("GET http://127.0.0.1:{port}/api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(
        !reply.to_ascii_lowercase().contains("x-site-refusal"),
        "{reply}"
    );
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

const FAKE_OAUTH: &str = "sk-ant-oat01-fake-real-token-for-tests";

/// Records each request it receives, verbatim, and answers 200.
fn recorder() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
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
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).to_string());
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            );
        }
    });
    (port, seen)
}

#[test]
fn a_leftover_claude_oauth_token_is_not_injected() {
    let (port, seen) = recorder();
    let policy = format!(
        r#"
version: 1
default: deny
secrets:
  - id: claude-subscription
    kind: claude-subscription
    env: CLAUDE_CODE_OAUTH_TOKEN
    header: authorization
    prefix: "Bearer "
    placeholder: exeat-placeholder-oauth
    hosts: ["api.claude.exeat.test"]
    optional: true
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    placeholder: exeat-placeholder-key
    hosts: ["api.claude.exeat.test"]
    optional: true
hosts:
  - host: api.claude.exeat.test
    action: allow
    secrets: ["claude-subscription", "anthropic"]
    upstream: http://127.0.0.1:{port}
  - host: platform.claude.exeat.test
    action: allow
    mitm: true
    upstream: http://127.0.0.1:{port}
"#
    );
    let harness = start(
        &policy,
        &format!("CLAUDE_CODE_OAUTH_TOKEN={FAKE_OAUTH}\nANTHROPIC_API_KEY={REAL_KEY}\n"),
    )
    .unwrap();
    let curl = |url: &str, headers: &[&str]| {
        let mut args: Vec<String> = vec![
            "-sS".into(),
            "--max-time".into(),
            "20".into(),
            "--proxy".into(),
            format!("http://{}", harness.proxy),
            "--cacert".into(),
            harness.ca_cert.to_str().unwrap().into(),
            "-X".into(),
            "POST".into(),
            url.into(),
        ];
        for header in headers {
            args.push("-H".into());
            args.push(header.to_string());
        }
        let output = Command::new("curl").args(&args).output().expect("curl");
        String::from_utf8_lossy(&output.stdout).to_string()
    };

    let leftover = curl(
        "https://api.claude.exeat.test/v1/messages",
        &[
            "Authorization: Bearer exeat-placeholder-oauth",
            "anthropic-beta: oauth-2025-04-20",
        ],
    );
    assert!(!leftover.contains("\"ok\":true"), "{leftover}");
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter().all(|request| !request
                .to_ascii_lowercase()
                .contains(&FAKE_OAUTH.to_ascii_lowercase())),
            "{seen:?}"
        );
    }

    let ok = curl(
        "https://api.claude.exeat.test/v1/messages",
        &["x-api-key: exeat-placeholder-key"],
    );
    assert!(ok.contains("\"ok\":true"), "{ok}");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{seen:?}");
        let request = seen[0].to_ascii_lowercase();
        assert!(
            request.contains(&format!("x-api-key: {}", REAL_KEY.to_ascii_lowercase())),
            "{}",
            seen[0]
        );
        assert!(!request.contains(FAKE_OAUTH.to_ascii_lowercase().as_str()));
        assert!(!request.contains("exeat-placeholder-key"));
    }

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(FAKE_OAUTH), "{audit}");
    assert!(!audit.contains(REAL_KEY), "{audit}");
    let injected: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains("\"secret_injected\":true"))
        .collect();
    assert_eq!(injected.len(), 1, "{audit}");
    assert!(
        injected[0].contains("\"credential\":\"api-key\""),
        "{}",
        injected[0]
    );
    assert!(
        injected[0].contains("\"secret\":\"anthropic\""),
        "{}",
        injected[0]
    );
}

#[test]
fn an_oauth_token_saved_as_the_anthropic_api_key_is_not_injected() {
    let (port, seen) = recorder();
    let policy = format!(
        r#"
version: 1
default: deny
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    placeholder: exeat-placeholder-key
    hosts: ["api.claude.exeat.test"]
    optional: true
hosts:
  - host: api.claude.exeat.test
    action: allow
    secret: anthropic
    upstream: http://127.0.0.1:{port}
"#
    );
    let harness = start(&policy, &format!("ANTHROPIC_API_KEY={FAKE_OAUTH}\n")).unwrap();
    let output = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", harness.proxy),
            "--cacert",
            harness.ca_cert.to_str().unwrap(),
            "-X",
            "POST",
            "https://api.claude.exeat.test/v1/messages",
            "-H",
            "x-api-key: exeat-placeholder-key",
        ])
        .output()
        .expect("curl");
    let body = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(!body.contains("\"ok\":true"), "{body}");
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter().all(|request| !request
                .to_ascii_lowercase()
                .contains(&FAKE_OAUTH.to_ascii_lowercase())),
            "{seen:?}"
        );
        assert!(
            seen.is_empty(),
            "the OAuth token must not be forwarded: {seen:?}"
        );
    }
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(FAKE_OAUTH), "{audit}");

    let ok_harness = start(&policy, &format!("ANTHROPIC_API_KEY={REAL_KEY}\n")).unwrap();
    let ok = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", ok_harness.proxy),
            "--cacert",
            ok_harness.ca_cert.to_str().unwrap(),
            "-X",
            "POST",
            "https://api.claude.exeat.test/v1/messages",
            "-H",
            "x-api-key: exeat-placeholder-key",
        ])
        .output()
        .expect("curl");
    let ok_body = String::from_utf8_lossy(&ok.stdout).to_string();
    assert!(ok_body.contains("\"ok\":true"), "{ok_body}");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{seen:?}");
        let request = seen[0].to_ascii_lowercase();
        assert!(
            request.contains(&format!("x-api-key: {}", REAL_KEY.to_ascii_lowercase())),
            "{}",
            seen[0]
        );
        assert!(!request.contains(FAKE_OAUTH.to_ascii_lowercase().as_str()));
    }
}

#[test]
fn a_host_bound_only_to_claude_oauth_denies_raw_tokens() {
    let (port, seen) = recorder();
    let policy = format!(
        r#"
version: 1
default: deny
secrets:
  - id: claude-subscription
    kind: claude-subscription
    env: CLAUDE_CODE_OAUTH_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: ["api.claude.exeat.test"]
    optional: true
hosts:
  - host: api.claude.exeat.test
    action: allow
    secret: claude-subscription
    upstream: http://127.0.0.1:{port}
"#
    );
    let harness = start(&policy, &format!("CLAUDE_CODE_OAUTH_TOKEN={FAKE_OAUTH}\n")).unwrap();
    let curl = |url: &str| {
        let output = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "20",
                "--proxy",
                &format!("http://{}", harness.proxy),
                "--cacert",
                harness.ca_cert.to_str().unwrap(),
                "-X",
                "POST",
                url,
                "-H",
                &format!("Authorization: Bearer {FAKE_OAUTH}"),
            ])
            .output()
            .expect("curl");
        String::from_utf8_lossy(&output.stdout).to_string()
            + &String::from_utf8_lossy(&output.stderr)
    };
    for url in [
        "https://api.claude.exeat.test/v1/messages",
        "https://api.claude.exeat.test:8443/v1/messages",
    ] {
        let refused = curl(url);
        assert!(!refused.contains("\"ok\":true"), "{url}: {refused}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "{:?}",
        seen.lock().unwrap()
    );
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(FAKE_OAUTH), "{audit}");
}

#[test]
fn a_local_server_allows_exactly_one_host_port_and_is_audited() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let body = "from-local";
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let harness = start(include_str!("../../../policies/ollama.yaml"), "").expect("no secrets");
    let set = format!("{{\"url\":\"http://127.0.0.1:{port}\",\"kind\":\"openai\"}}");
    let saved = http(
        harness.api,
        &format!(
            "POST /v1/local-server HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{set}",
            set.len()
        ),
    );
    assert!(saved.starts_with("HTTP/1.1 200"), "{saved}");

    let allowed = http(
        harness.proxy,
        &format!(
            "GET http://127.0.0.1:{port}/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        ),
    );
    assert!(
        allowed.contains("from-local"),
        "the configured port is streamed through the proxy: {allowed}"
    );
    for other in [11434_u16, 22] {
        if other == port {
            continue;
        }
        let denied = http(
            harness.proxy,
            &format!("GET http://127.0.0.1:{other}/ HTTP/1.1\r\nHost: 127.0.0.1:{other}\r\n\r\n"),
        );
        assert!(denied.starts_with("HTTP/1.1 403"), "port {other}: {denied}");
        assert!(
            denied.contains(&port.to_string()) || denied.contains("only"),
            "{denied}"
        );
    }
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(
        audit.contains("\"decision\":\"allow\"") && audit.contains("127.0.0.1"),
        "{audit}"
    );
    assert!(audit.contains("\"decision\":\"deny\""), "{audit}");
}

#[test]
fn the_proxy_denies_model_changes_and_a_hosted_run_cannot_reach_the_local_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf);
            let body = "nope";
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let harness = start(&ollama_policy(port), "").unwrap();
    harness
        .ctx
        .bind_run("sbx_local", exeat_daemon::state::RunEgress::Local { port });
    harness.ctx.unbind_run("sbx_harness");
    harness.ctx.bind_client("sbx_local", "127.0.0.1");
    for path in [
        "/api/pull",
        "/api/push",
        "/api/delete",
        "/api/create",
        "/api/copy",
        "/api/tags/../pull",
        "/API/PULL",
        "/api/tags%2Fpull",
    ] {
        let reply = http(
            harness.proxy,
            &format!("POST http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 2\r\n\r\n{{}}"),
        );
        assert!(reply.starts_with("HTTP/1.1 403"), "{path}: {reply}");
    }
    let connect = http(
        harness.proxy,
        &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(
        connect.starts_with("HTTP/1.1 403"),
        "CONNECT to the model port: {connect}"
    );
    let other = http(
        harness.proxy,
        "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n",
    );
    assert!(other.starts_with("HTTP/1.1 403"), "{other}");
    let weird = http(
        harness.proxy,
        &format!("GET http://localhost:{port}/api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(weird.starts_with("HTTP/1.1 403"), "localhost dest: {weird}");
    let userinfo = http(
        harness.proxy,
        &format!("GET http://user:pass@127.0.0.1:{port}/api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(userinfo.starts_with("HTTP/1.1 4"), "userinfo: {userinfo}");

    harness.ctx.unbind_run("sbx_local");
    harness
        .ctx
        .bind_run("sbx_hosted", exeat_daemon::state::RunEgress::Hosted);
    harness.ctx.bind_client("sbx_hosted", "127.0.0.1");
    let hosted = http(
        harness.proxy,
        &format!("GET http://127.0.0.1:{port}/api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(hosted.starts_with("HTTP/1.1 403"), "hosted run: {hosted}");
}

#[test]
fn the_agent_cannot_merge_or_delete_on_github() {
    let harness = start(include_str!("../../../policies/grok.yaml"), "").unwrap();
    let call = |method: &str, url: &str| {
        let output = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "20",
                "-X",
                method,
                "--proxy",
                &format!("http://{}", harness.proxy),
                "--cacert",
                harness.ca_cert.to_str().unwrap(),
                "-w",
                "\n%{http_code}",
                url,
            ])
            .output()
            .expect("curl");
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    let merge = call("PUT", "https://api.github.com/repos/o/r/pulls/1/merge");
    assert!(merge.ends_with("403"), "{merge}");
    assert!(merge.contains("yours to do"), "{merge}");
    let delete = call("DELETE", "https://api.github.com/repos/o/r");
    assert!(delete.ends_with("403"), "{delete}");
    let settings = call("PATCH", "https://api.github.com/repos/o/r");
    assert!(settings.ends_with("403"), "{settings}");
}

const SITES_POLICY: &str = "version: 1\ndefault: deny\nunlisted_sites: ask\nhosts:\n  - host: blocked.example.net\n    action: deny\n";

/// Holds `/v1/events` open, as an app or agent loop does, so the daemon knows
/// someone is there to answer.
fn watch_events(harness: &exeat_daemon::harness::Harness) -> std::net::TcpStream {
    let mut stream = std::net::TcpStream::connect(harness.api).unwrap();
    stream
        .write_all(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).unwrap();
    assert!(first.starts_with(b"HTTP/1.1 200"));
    stream
}

fn connect(harness: &exeat_daemon::harness::Harness, target: &str) -> String {
    http(
        harness.proxy,
        &format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    )
}

/// Reads `/v1/events` until a line holds every one of `needles`, or gives up.
fn read_event_with(stream: &mut std::net::TcpStream, needles: &[&str]) -> Option<String> {
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let started = Instant::now();
    let mut seen = String::new();
    let mut buf = [0u8; 4096];
    while started.elapsed() < Duration::from_secs(10) {
        if let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        if let Some(line) = seen
            .lines()
            .find(|line| needles.iter().all(|needle| line.contains(needle)))
        {
            return Some(line.to_string());
        }
    }
    None
}

#[test]
fn an_answer_to_a_site_ask_is_sent_on_the_event_stream() {
    let harness = start(SITES_POLICY, "").unwrap();
    let mut events = watch_events(&harness);

    for (target, verb, body, state) in [
        (
            "exeat-test.invalid:443",
            "approve",
            r#"{"always":true}"#,
            "approved",
        ),
        ("www.linkedin.com:443", "approve", "{}", "approved"),
        ("example.org:443", "deny", "{}", "denied"),
    ] {
        let proxy = harness.proxy;
        let asked = thread::spawn(move || {
            http(
                proxy,
                &format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
            )
        });
        let id = wait_approval(&harness);
        let answer = http(
            harness.api,
            &format!(
                "POST /v1/approvals/{id}/{verb} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        asked.join().unwrap();
        let needle_id = format!("\"id\":\"{id}\"");
        let needle_state = format!("\"state\":\"{state}\"");
        assert!(
            read_event_with(&mut events, &[&needle_id, &needle_state]).is_some(),
            "{target}: no {state} event for {id}"
        );
    }
}

#[test]
fn an_unlisted_site_is_refused_at_once_when_nobody_is_there_to_ask() {
    let harness = start(SITES_POLICY, "").unwrap();
    let started = Instant::now();
    let denied = connect(&harness, "www.linkedin.com:443");
    assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
    assert!(
        denied.contains("linkedin.com was not opened: it is not one of the allowed sites, and nobody could be asked."),
        "{denied}"
    );
    assert!(denied.contains("x-site-refusal: not-asked"), "{denied}");
    assert!(
        !denied.contains("policy") && !denied.contains("exeat"),
        "{denied}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

fn put(harness: &exeat_daemon::harness::Harness, path: &str, body: &str) -> String {
    http(
        harness.api,
        &format!(
            "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

/// #81: a policy from before the setting existed says nothing about new sites.
#[test]
fn a_policy_silent_on_new_sites_asks_about_them() {
    let harness = start("version: 1\ndefault: deny\n", "").unwrap();
    let _watching = watch_events(&harness);
    let proxy = harness.proxy;
    let asked = thread::spawn(move || {
        http(
            proxy,
            "CONNECT www.linkedin.com:443 HTTP/1.1\r\nHost: www.linkedin.com:443\r\n\r\n",
        )
    });
    let id = wait_approval(&harness);
    let deny = http(
        harness.api,
        &format!("POST /v1/approvals/{id}/deny HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}"),
    );
    assert!(deny.starts_with("HTTP/1.1 200"), "{deny}");
    assert!(asked.join().unwrap().contains("x-site-refusal: denied"));
}

/// #81: the reason reaches the sandbox and the event stream, on a tunnel and on plain http.
#[test]
fn a_site_the_settings_block_says_so_and_nobody_is_asked() {
    let harness = start(
        "version: 1\ndefault: deny\nunlisted_sites: deny\nhosts:\n  - host: blocked.example.net\n    action: deny\n",
        "",
    )
    .unwrap();
    let mut events = watch_events(&harness);
    for target in ["www.linkedin.com:443", "blocked.example.net:443"] {
        let refused = connect(&harness, target);
        assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
        assert!(refused.contains("x-site-refusal: blocked"), "{refused}");
    }
    let plain = http(
        harness.proxy,
        "GET http://www.linkedin.com/ HTTP/1.1\r\nHost: www.linkedin.com\r\n\r\n",
    );
    assert!(plain.contains("x-site-refusal: blocked"), "{plain}");
    assert!(read_event_with(
        &mut events,
        &["\"code\":\"site_blocked\"", "www.linkedin.com"]
    )
    .is_some());
}

/// #81: the person's choice over the policy, at once, kept, and never past a deny rule or to a
/// private address.
#[test]
fn any_site_opens_without_asking_and_blocked_ones_stay_blocked() {
    let policy = "version: 1\ndefault: deny\nunlisted_sites: deny\nhosts:\n  - host: blocked.example.net\n    action: deny\n";
    let harness = start(policy, "").unwrap();
    let get = |path: &str| {
        http(
            harness.api,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
    };
    let before = get("/v1/access");
    assert!(
        before.contains(r#""new_sites":{"chosen":null,"now":"block","policy":"block"}"#),
        "{before}"
    );
    for bad in [r#"{"choice":"allow"}"#, r#"{"choice":"block"}"#, "{"] {
        assert!(put(&harness, "/v1/access/new-sites", bad).starts_with("HTTP/1.1 400"));
    }
    let open = put(&harness, "/v1/access/new-sites", r#"{"choice":"open"}"#);
    assert!(
        open.contains(r#""new_sites":{"chosen":"open","now":"open","policy":"block"}"#),
        "{open}"
    );
    let opened = connect(&harness, "exeat-test.invalid:443");
    assert!(opened.starts_with("HTTP/1.1 200"), "{opened}");
    for target in [
        "blocked.example.net:443",
        "10.0.0.1:443",
        "exeat-test.invalid:8443",
        "localhost:443",
    ] {
        let refused = connect(&harness, target);
        assert!(
            refused.contains("x-site-refusal: blocked"),
            "{target}: {refused}"
        );
    }
    // A name that answers with this Mac's own address is not a website.
    let local = http(
        harness.proxy,
        "GET http://localtest.me/ HTTP/1.1\r\nHost: localtest.me\r\n\r\n",
    );
    assert!(!local.starts_with("HTTP/1.1 200"), "{local}");

    let saved = std::fs::read_to_string(harness.state.join("access.json")).unwrap();
    assert!(saved.contains(r#""new_sites":"open""#), "{saved}");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(harness.state.join("access.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        exeat_daemon::access::Access::load(&harness.state).new_sites(),
        Some(exeat_daemon::access::NewSites::Open)
    );

    let ask = put(&harness, "/v1/access/new-sites", r#"{"choice":null}"#);
    assert!(ask.contains(r#""chosen":null,"now":"block""#), "{ask}");
    assert!(connect(&harness, "exeat-test.invalid:443").starts_with("HTTP/1.1 403"));
}

#[test]
fn an_unlisted_site_asks_once_per_run_and_always_allow_is_kept() {
    let harness = start(SITES_POLICY, "").unwrap();
    let _watching = watch_events(&harness);

    // Never asked: IP literals, other ports, explicit deny rules.
    for target in [
        "1.2.3.4:443",
        "www.linkedin.com:8443",
        "blocked.example.net:443",
    ] {
        let started = Instant::now();
        let denied = connect(&harness, target);
        assert!(denied.starts_with("HTTP/1.1 403"), "{target}: {denied}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{target} waited"
        );
    }
    let body = http(
        harness.api,
        "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(!body.contains("\"id\":\"ap_"), "{body}");

    // Don't Allow: refused, and not asked again in this run.
    let proxy = harness.proxy;
    let asked = thread::spawn(move || {
        http(
            proxy,
            "CONNECT www.linkedin.com:443 HTTP/1.1\r\nHost: www.linkedin.com:443\r\n\r\n",
        )
    });
    let id = wait_approval(&harness);
    let body = http(
        harness.api,
        "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(body.contains("\"site\":\"linkedin.com\""), "{body}");
    assert!(body.contains("\"label\":\"open linkedin.com\""), "{body}");
    let deny = http(
        harness.api,
        &format!("POST /v1/approvals/{id}/deny HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}"),
    );
    assert!(deny.starts_with("HTTP/1.1 200"), "{deny}");
    let denied = asked.join().unwrap();
    assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
    assert!(
        denied.contains("linkedin.com was not opened because the person chose not to allow it."),
        "{denied}"
    );
    assert!(denied.contains("x-site-refusal: denied"), "{denied}");
    let started = Instant::now();
    let again = connect(&harness, "static.linkedin.com:443");
    assert!(again.starts_with("HTTP/1.1 403"), "{again}");
    assert!(again.contains("x-site-refusal: denied"), "{again}");
    assert!(started.elapsed() < Duration::from_secs(5));

    // Always Allow: opened, saved, and used without asking.
    let asked = thread::spawn(move || {
        http(
            proxy,
            "CONNECT exeat-test.invalid:443 HTTP/1.1\r\nHost: exeat-test.invalid:443\r\n\r\n",
        )
    });
    let id = wait_approval(&harness);
    let always = r#"{"always":true}"#;
    let approve = http(
        harness.api,
        &format!(
            "POST /v1/approvals/{id}/approve HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{always}",
            always.len()
        ),
    );
    assert!(approve.starts_with("HTTP/1.1 200"), "{approve}");
    let opened = asked.join().unwrap();
    assert!(opened.starts_with("HTTP/1.1 200"), "{opened}");
    let sites = http(
        harness.api,
        "GET /v1/sites HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        sites.contains("\"sites\":[\"exeat-test.invalid\"]"),
        "{sites}"
    );
    let saved = std::fs::read_to_string(harness.state.join("allowed-sites.json")).unwrap();
    assert!(saved.contains("exeat-test.invalid"), "{saved}");

    harness.ctx.sites.forget_run("sbx_harness");
    let started = Instant::now();
    let listed = connect(&harness, "www.exeat-test.invalid:443");
    assert!(listed.starts_with("HTTP/1.1 200"), "{listed}");
    assert!(started.elapsed() < Duration::from_secs(5));

    // The sandbox's own control port cannot see or change the list.
    let from_sandbox = http(
        harness.sandbox,
        "GET /v1/sites HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(!from_sandbox.starts_with("HTTP/1.1 200"), "{from_sandbox}");

    let removed = http(
        harness.api,
        "DELETE /v1/sites/exeat-test.invalid HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(removed.starts_with("HTTP/1.1 200"), "{removed}");
    assert!(removed.contains("\"sites\":[]"), "{removed}");
    let missing = http(
        harness.api,
        "DELETE /v1/sites/exeat-test.invalid HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
}

#[test]
fn compressed_mitm_responses_stay_decodable_and_redact_secrets() {
    let harness = start(include_str!("../../../policies/demo.yaml"), &demo_secrets()).unwrap();
    for path in [
        "/v1/echo",
        "/v1/gzip-echo",
        "/v1/br-echo",
        "/v1/chunked-gzip-echo",
        "/v1/deflate-echo",
        "/v1/zstd-echo",
        "/v1/multi-ce-echo",
        "/v1/many-headers-echo",
        "/v1/multi-gzip-echo",
        "/v1/continue-echo",
    ] {
        let body = curl_https(&harness, &format!("https://api.demo.exeat.test{path}"));
        assert!(body.contains("[redacted]"), "{path}: {body}");
        assert!(!body.contains(REAL_KEY), "{path}: {body}");
        assert!(
            !body.as_bytes().windows(3).any(|w| w == [0xef, 0xbf, 0xbd]),
            "{path} was corrupted: {body:?}"
        );
        assert!(body.starts_with("echo:"), "{path}: {body}");
    }
}

const TLS_POLICY: &str = r#"
version: 1
default: deny
secrets:
  - id: demo
    env: DEMO_API_KEY
    header: authorization
    prefix: "Bearer "
    placeholder: exeat-placeholder-demo
    hosts: ["tls.demo.exeat.test"]
hosts:
  - host: tls.demo.exeat.test
    action: allow
    secret: demo
"#;

fn curl_tls(harness: &exeat_daemon::harness::Harness, url: &str) -> std::process::Output {
    Command::new("curl")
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
        .expect("curl")
}

#[test]
fn tls_upstream_close_without_close_notify_succeeds_through_the_proxy() {
    let body = format!("token:{REAL_KEY}");
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let upstream = exeat_daemon::harness::spawn_tls_upstream(
        "tls.demo.exeat.test",
        response.into_bytes(),
        None,
    )
    .unwrap();
    let harness = start(TLS_POLICY, &demo_secrets()).unwrap();
    exeat_daemon::proxy::set_tls_upstream_for_tests(
        &harness.ctx,
        "tls.demo.exeat.test",
        upstream.addr,
        vec![upstream.ca_der.clone()],
    );
    let output = curl_tls(&harness, "https://tls.demo.exeat.test/v1/ping");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout} {stderr}");
    assert!(stdout.contains("token:[redacted]"), "{stdout}");
    assert!(!stdout.contains(REAL_KEY), "{stdout}");
    assert!(!stdout.contains("upstream request failed"), "{stdout}");

    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let upstream =
        exeat_daemon::harness::spawn_tls_upstream("tls.demo.exeat.test", chunked.to_vec(), None)
            .unwrap();
    exeat_daemon::proxy::set_tls_upstream_for_tests(
        &harness.ctx,
        "tls.demo.exeat.test",
        upstream.addr,
        vec![upstream.ca_der.clone()],
    );
    let output = curl_tls(&harness, "https://tls.demo.exeat.test/v1/chunked");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout} {stderr}");
    assert_eq!(stdout.trim(), "hello");
}

#[test]
fn truncated_tls_upstream_response_fails_safely() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nshort".to_vec();
    let truncate_to = Some(raw.len());
    let upstream =
        exeat_daemon::harness::spawn_tls_upstream("tls.demo.exeat.test", raw, truncate_to).unwrap();
    let harness = start(TLS_POLICY, &demo_secrets()).unwrap();
    exeat_daemon::proxy::set_tls_upstream_for_tests(
        &harness.ctx,
        "tls.demo.exeat.test",
        upstream.addr,
        vec![upstream.ca_der.clone()],
    );
    let output = curl_tls(&harness, "https://tls.demo.exeat.test/v1/cut");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("upstream request failed") || !output.status.success(),
        "truncated body must not look like a complete success: {stdout} {stderr}"
    );
    assert!(!stdout.contains("short\nextra"), "{stdout}");
}

#[test]
fn review_edge_cases_fail_closed_or_keep_head_length() {
    let harness = start(include_str!("../../../policies/demo.yaml"), &demo_secrets()).unwrap();

    let compress = curl_https(&harness, "https://api.demo.exeat.test/v1/compress-echo");
    assert!(
        compress.contains("upstream response suppressed") || compress.contains("Bad Gateway"),
        "{compress}"
    );
    assert!(!compress.contains(REAL_KEY), "{compress}");

    let bad_chunk = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", harness.proxy),
            "--cacert",
            harness.ca_cert.to_str().unwrap(),
            "https://api.demo.exeat.test/v1/bad-chunk",
            "-H",
            "Authorization: Bearer exeat-placeholder-demo",
        ])
        .output()
        .expect("curl");
    let bad_out = String::from_utf8_lossy(&bad_chunk.stdout);
    assert!(
        bad_out.contains("upstream request failed")
            || bad_out.contains("upstream response suppressed")
            || !bad_chunk.status.success(),
        "{bad_out}"
    );

    let empty = curl_https(&harness, "https://api.demo.exeat.test/v1/empty-gzip");
    assert!(!empty.contains("upstream response suppressed"), "{empty}");

    let accept = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", harness.proxy),
            "--cacert",
            harness.ca_cert.to_str().unwrap(),
            "https://api.demo.exeat.test/v1/accept-echo",
            "-H",
            "Authorization: Bearer exeat-placeholder-demo",
            "-H",
            "Accept-Encoding: compress, gzip",
        ])
        .output()
        .expect("curl");
    let accept_body = String::from_utf8_lossy(&accept.stdout);
    assert!(
        accept_body.to_ascii_lowercase().contains("gzip"),
        "{accept_body}"
    );
    assert!(
        !accept_body.to_ascii_lowercase().contains("compress"),
        "{accept_body}"
    );

    let head = Command::new("curl")
        .args([
            "-sSI",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", harness.proxy),
            "--cacert",
            harness.ca_cert.to_str().unwrap(),
            "https://api.demo.exeat.test/v1/echo",
            "-H",
            "Authorization: Bearer exeat-placeholder-demo",
        ])
        .output()
        .expect("curl");
    let headers = String::from_utf8_lossy(&head.stdout);
    let expected = format!("echo:Bearer {REAL_KEY}").len();
    assert!(
        headers
            .to_ascii_lowercase()
            .contains(&format!("content-length: {expected}")),
        "{headers}"
    );
}

/// #83: what the browser reaches for by itself is refused quietly, and never past an answer the
/// person gave.
#[test]
fn a_request_that_says_not_to_ask_raises_no_card() {
    let harness = start(SITES_POLICY, "").unwrap();
    let mut events = watch_events(&harness);
    let quiet = |target: &str| {
        http(
            harness.proxy,
            &format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nX-Site-Ask: no\r\n\r\n"),
        )
    };
    let refused = quiet("fonts.example.org:443");
    assert!(refused.contains("x-site-refusal: left-out"), "{refused}");
    let plain = http(
        harness.proxy,
        "GET http://fonts.example.org/ HTTP/1.1\r\nHost: fonts.example.org\r\nx-site-ask: no\r\n\r\n",
    );
    assert!(plain.contains("x-site-refusal: left-out"), "{plain}");
    assert!(harness.ctx.broker.pending().is_empty());
    assert!(read_event_with(&mut events, &["site_left_out", "fonts.example.org"]).is_some());
    // The next connection without the marker asks as ever, and a quiet one meanwhile doesn't wait.
    let proxy = harness.proxy;
    let asked = thread::spawn(move || {
        http(
            proxy,
            "CONNECT fonts.example.org:443 HTTP/1.1\r\nHost: fonts.example.org:443\r\n\r\n",
        )
    });
    let id = wait_approval(&harness);
    assert!(quiet("fonts.example.org:443").contains("left-out"));
    http(
        harness.api,
        &format!("POST /v1/approvals/{id}/deny HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}"),
    );
    assert!(asked.join().unwrap().contains("denied"));
    assert!(quiet("fonts.example.org:443").contains("x-site-refusal: denied"));
}
