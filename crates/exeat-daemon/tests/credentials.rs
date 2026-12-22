//! Stale credentials must not be reported as signed in.
//!
//! The proxy and egress watch upstream 401/2xx for a credential they
//! injected. Status endpoints stay local: they never call the provider.

use exeat_daemon::egress::set_upstream_for_tests;
use exeat_daemon::harness::{start, start_in};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

const OAUTH: &str = "sk-ant-oat01-credhealth-oauth-secret";
const API_KEY: &str = "sk-ant-api03-credhealth-api-secret";
const OPENAI_KEY: &str = "sk-credhealth-openai-secret";

/// A short state directory so the harness Unix socket stays under macOS
/// `SUN_LEN` (104). `/var/folders/.../T/` plus a long test name does not.
fn short_state_dir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let base = if std::path::Path::new("/tmp").is_dir() {
        std::path::PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("ex{:x}{:x}", std::process::id() & 0xffff, n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).to_string()
}

fn get(addr: std::net::SocketAddr, path: &str) -> String {
    http(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )
}

fn post(addr: std::net::SocketAddr, path: &str, body: &str) -> String {
    http(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn json_body(response: &str) -> serde_json::Value {
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
    serde_json::from_str(body).unwrap_or(serde_json::Value::Null)
}

fn curl_https(harness: &exeat_daemon::harness::Harness, url: &str, header: &str) -> String {
    let output = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "--proxy",
            &format!("http://{}", harness.proxy),
            "--cacert",
            harness.ca_cert.to_str().unwrap(),
            "-H",
            header,
            url,
        ])
        .output()
        .expect("curl");
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn recorder(status: Arc<AtomicU16>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let code = status.load(Ordering::SeqCst);
            let (reason, body) = if code == 200 {
                ("OK", "{\"ok\":true}")
            } else {
                ("Unauthorized", "{\"error\":\"invalid\"}")
            };
            let _ = sock.write_all(
                format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    port
}

fn claude_policy(port: u16) -> String {
    format!(
        r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [anthropic]
    models: ["claude-*"]
    daily_token_cap: 2000000
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
    auth: ["anthropic"]
    description: Claude Code CLI
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    placeholder: exeat-placeholder-key
    hosts: ["api.anthropic.com"]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secret: anthropic
    upstream: http://127.0.0.1:{port}
"#
    )
}

fn leftover_oauth_policy(port: u16) -> String {
    format!(
        r#"
version: 1
default: deny
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
    auth: ["claude-subscription", "anthropic"]
secrets:
  - id: claude-subscription
    kind: claude-subscription
    env: CLAUDE_CODE_OAUTH_TOKEN
    header: authorization
    prefix: "Bearer "
    placeholder: exeat-placeholder-oauth
    hosts: ["api.anthropic.com"]
    optional: true
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    placeholder: exeat-placeholder-key
    hosts: ["api.anthropic.com"]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secrets: ["claude-subscription", "anthropic"]
    upstream: http://127.0.0.1:{port}
"#
    )
}

fn assert_no_secrets(text: &str) {
    for secret in [OAUTH, API_KEY, OPENAI_KEY] {
        assert!(!text.contains(secret), "secret leaked: {text}");
    }
}

fn claude_signed_in(setup: &serde_json::Value) -> bool {
    setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .map(|agent| agent["auth"] != "none")
        .unwrap_or(false)
}

#[test]
fn proxy_401_marks_the_injected_credential_and_200_restores_it() {
    let status = Arc::new(AtomicU16::new(401));
    let port = recorder(status.clone());
    let dir = short_state_dir();
    let harness = start_in(
        &dir,
        &claude_policy(port),
        &format!("ANTHROPIC_API_KEY={API_KEY}\n"),
    )
    .unwrap();

    let before = json_body(&get(harness.api, "/v1/addons"));
    let claude = before["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["signed_in"], true, "{before}");

    let rejected = curl_https(
        &harness,
        "https://api.anthropic.com/v1/messages",
        "x-api-key: exeat-placeholder-key",
    );
    assert!(
        rejected.contains("invalid") || rejected.contains("error"),
        "{rejected}"
    );

    let setup = get(harness.api, "/v1/setup");
    assert_no_secrets(&setup);
    let setup_json = json_body(&setup);
    assert!(!claude_signed_in(&setup_json), "{setup_json}");
    let claude_setup = setup_json["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    let detail = claude_setup["auth_detail"].as_str().unwrap_or("");
    assert!(
        detail.contains("rejected") || detail.contains("Sign in again"),
        "{detail}"
    );
    let key = setup_json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["secret"] == "anthropic")
        .unwrap();
    assert_eq!(key["configured"], true);
    assert_eq!(key["usable"], false);

    let addons = get(harness.api, "/v1/addons");
    assert_no_secrets(&addons);
    let addons_json = json_body(&addons);
    let claude = addons_json["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["signed_in"], false, "{addons_json}");

    let signin = get(harness.api, "/v1/sign-in/claude");
    assert_no_secrets(&signin);
    let signin_json = json_body(&signin);
    assert_eq!(signin_json["signed_in"], false, "{signin_json}");
    let method = signin_json["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["id"] == "anthropic")
        .unwrap();
    assert_eq!(method["signed_in"], false);
    assert!(method["detail"].as_str().unwrap_or("").contains("rejected"));
    assert!(
        signin_json["methods"]
            .as_array()
            .unwrap()
            .iter()
            .all(|method| method["id"] != "claude-account"),
        "{signin_json}"
    );

    let health = std::fs::read_to_string(harness.state.join("credential-health.json")).unwrap();
    assert_no_secrets(&health);
    assert!(health.contains("anthropic"), "{health}");

    status.store(200, Ordering::SeqCst);
    let ok = curl_https(
        &harness,
        "https://api.anthropic.com/v1/messages",
        "x-api-key: exeat-placeholder-key",
    );
    assert!(ok.contains("\"ok\":true"), "{ok}");

    let signin = json_body(&get(harness.api, "/v1/sign-in/claude"));
    assert_eq!(signin["signed_in"], true, "{signin}");
    let addons = json_body(&get(harness.api, "/v1/addons"));
    let claude = addons["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["signed_in"], true, "{addons}");
    assert!(claude_signed_in(&json_body(&get(harness.api, "/v1/setup"))));
}

#[test]
fn saving_the_credential_again_clears_the_rejected_state() {
    let status = Arc::new(AtomicU16::new(401));
    let port = recorder(status);
    let dir = short_state_dir();
    let harness = start_in(
        &dir,
        &claude_policy(port),
        &format!("ANTHROPIC_API_KEY={API_KEY}\n"),
    )
    .unwrap();
    let _ = curl_https(
        &harness,
        "https://api.anthropic.com/v1/messages",
        "x-api-key: exeat-placeholder-key",
    );
    assert_eq!(
        json_body(&get(harness.api, "/v1/sign-in/claude"))["signed_in"],
        false
    );
    let saved = post(
        harness.api,
        "/v1/sign-in/claude",
        &format!(r#"{{"method":"anthropic","value":"{API_KEY}"}}"#),
    );
    assert!(saved.starts_with("HTTP/1.1 200"), "{saved}");
    assert_no_secrets(&saved);
    let body = json_body(&saved);
    assert_eq!(body["status"]["signed_in"], true, "{body}");
    let refused = post(
        harness.api,
        "/v1/sign-in/claude",
        &format!(r#"{{"method":"claude-account","value":"{OAUTH}"}}"#),
    );
    assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
    let refused = post(
        harness.api,
        "/v1/sign-in/claude",
        &format!(r#"{{"method":"anthropic","value":"{OAUTH}"}}"#),
    );
    assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
    assert!(refused.contains("sk-ant-api"), "{refused}");
    assert!(!refused.contains(OAUTH), "{refused}");
}

#[test]
fn a_leftover_oauth_token_is_not_a_usable_claude_sign_in() {
    let status = Arc::new(AtomicU16::new(200));
    let port = recorder(status);
    let dir = short_state_dir();
    let harness = start_in(
        &dir,
        &leftover_oauth_policy(port),
        &format!("CLAUDE_CODE_OAUTH_TOKEN={OAUTH}\n"),
    )
    .unwrap();
    let setup = get(harness.api, "/v1/setup");
    assert!(setup.starts_with("HTTP/1.1 200"), "{setup}");
    assert_no_secrets(&setup);
    let setup_json = json_body(&setup);
    assert!(!claude_signed_in(&setup_json), "{setup_json}");
    assert!(
        setup_json["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|key| key["secret"] != "claude-subscription"
                && key["env"] != "CLAUDE_CODE_OAUTH_TOKEN"),
        "{setup_json}"
    );
    let addons = get(harness.api, "/v1/addons");
    assert!(addons.starts_with("HTTP/1.1 200"), "{addons}");
    let addons_json = json_body(&addons);
    let claude = addons_json["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["signed_in"], false, "{addons_json}");
    let signin = get(harness.api, "/v1/sign-in/claude");
    assert!(signin.starts_with("HTTP/1.1 200"), "{signin}");
    let signin_json = json_body(&signin);
    assert_eq!(signin_json["signed_in"], false, "{signin_json}");
    let methods = signin_json["methods"].as_array().unwrap();
    assert_eq!(methods.len(), 2, "{signin_json}");
    assert_eq!(methods[0]["id"], "claude-subscription");
    assert_eq!(methods[1]["id"], "anthropic");
    let refused = post(
        harness.api,
        "/v1/sign-in/claude",
        &format!(r#"{{"method":"claude-account","value":"{OAUTH}"}}"#),
    );
    assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
    let injected = curl_https(
        &harness,
        "https://api.anthropic.com/v1/messages",
        "Authorization: Bearer exeat-placeholder-oauth",
    );
    assert!(!injected.contains("\"ok\":true"), "{injected}");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(OAUTH), "{audit}");
    assert!(!audit.contains("claude-subscription"), "{audit}");
}

#[test]
fn a_rejected_api_key_is_not_reported_as_signed_in() {
    let status = Arc::new(AtomicU16::new(401));
    let port = recorder(status.clone());
    let dir = short_state_dir();
    let harness = start_in(
        &dir,
        &claude_policy(port),
        &format!("CLAUDE_CODE_OAUTH_TOKEN={OAUTH}\nANTHROPIC_API_KEY={API_KEY}\n"),
    )
    .unwrap();
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["auth"], "api-key", "{setup}");

    let _ = curl_https(
        &harness,
        "https://api.anthropic.com/v1/messages",
        "x-api-key: exeat-placeholder-key",
    );

    let setup = json_body(&get(harness.api, "/v1/setup"));
    assert_no_secrets(&setup.to_string());
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["auth"], "none", "{setup}");
    let addons = json_body(&get(harness.api, "/v1/addons"));
    let claude = addons["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["signed_in"], false, "{addons}");
    let signin = json_body(&get(harness.api, "/v1/sign-in/claude"));
    assert_eq!(signin["signed_in"], false, "{signin}");
}

#[test]
fn egress_401_marks_the_api_key_and_200_clears_it() {
    let status = Arc::new(AtomicU16::new(401));
    let port = recorder(status.clone());
    let harness = start(
        &claude_policy(port),
        &format!("ANTHROPIC_API_KEY={API_KEY}\n"),
    )
    .unwrap();
    set_upstream_for_tests(&harness.ctx, &format!("http://127.0.0.1:{port}")).unwrap();

    let request = |body: &str| {
        format!(
            "POST /v1/egress/anthropic/v1/messages HTTP/1.1\r\nHost: localhost\r\nx-exeat-client: planloopd\r\nx-api-key: {}\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            exeat_core::egress::ANTHROPIC_PLACEHOLDER,
            body.len()
        )
    };
    let payload =
        r#"{"model":"claude-opus-4","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#;
    let mut stream = std::os::unix::net::UnixStream::connect(&harness.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(request(payload).as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let response = String::from_utf8_lossy(&buf);
    assert!(
        response.contains("401") || response.contains("invalid"),
        "{response}"
    );

    let setup = json_body(&get(harness.api, "/v1/setup"));
    let key = setup["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["secret"] == "anthropic")
        .unwrap();
    assert_eq!(key["usable"], false, "{setup}");
    assert_eq!(
        json_body(&get(harness.api, "/v1/sign-in/claude"))["signed_in"],
        false
    );

    status.store(200, Ordering::SeqCst);
    let mut stream = std::os::unix::net::UnixStream::connect(&harness.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(request(payload).as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);

    let setup = json_body(&get(harness.api, "/v1/setup"));
    let key = setup["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["secret"] == "anthropic")
        .unwrap();
    assert_eq!(key["usable"], true, "{setup}");
    assert_eq!(
        json_body(&get(harness.api, "/v1/sign-in/claude"))["signed_in"],
        true
    );
}

fn grok_auth(expires_at: &str) -> String {
    format!(
        r#"{{"https://auth.x.ai::client": {{"key": "access-grok-secret", "refresh_token": "refresh-grok-secret", "oidc_client_id": "client", "oidc_issuer": "https://auth.x.ai", "expires_at": "{expires_at}"}}}}"#
    )
}

fn grok_policy() -> &'static str {
    r#"
version: 1
default: deny
agents:
  grok:
    image: exeat-grok:local
    command: ["grok"]
    auth: ["grok-subscription", "xai"]
secrets:
  - id: grok-subscription
    kind: grok-subscription
    env: EXEAT_GROK_SESSION_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: ["cli-chat-proxy.grok.com"]
    optional: true
  - id: xai
    env: XAI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: ["api.x.ai"]
    optional: true
"#
}

#[test]
fn a_refreshable_grok_session_stays_signed_in_until_refresh_fails() {
    let dir = short_state_dir();
    std::fs::create_dir_all(dir.join("grok")).unwrap();
    std::fs::write(
        dir.join("grok/auth.json"),
        grok_auth("2020-01-01T00:00:00Z"),
    )
    .unwrap();
    let harness = start_in(&dir, grok_policy(), "").unwrap();

    let signin = json_body(&get(harness.api, "/v1/sign-in/grok"));
    assert_eq!(signin["signed_in"], true, "{signin}");
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let grok = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "grok")
        .unwrap();
    assert_eq!(grok["auth"], "subscription", "{setup}");
    assert!(!setup.to_string().contains("access-grok-secret"));
    assert!(!setup.to_string().contains("refresh-grok-secret"));

    harness
        .ctx
        .creds
        .mark_refresh_failed(&harness.ctx, "grok-subscription");
    let signin = json_body(&get(harness.api, "/v1/sign-in/grok"));
    assert_eq!(signin["signed_in"], false, "{signin}");
    let method = signin["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["id"] == "grok-account")
        .unwrap();
    assert_eq!(method["signed_in"], false);
    let detail = method["detail"].as_str().unwrap_or("");
    assert!(
        detail.contains("refreshed") || detail.contains("expired"),
        "{detail}"
    );
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let grok = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "grok")
        .unwrap();
    assert_eq!(grok["auth"], "none", "{setup}");
    let health = std::fs::read_to_string(dir.join("credential-health.json")).unwrap();
    assert!(!health.contains("access-grok-secret"), "{health}");
    assert!(!health.contains("refresh-grok-secret"), "{health}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_expired_grok_session_falls_back_to_an_api_key() {
    let dir = short_state_dir();
    std::fs::create_dir_all(dir.join("grok")).unwrap();
    std::fs::write(
        dir.join("grok/auth.json"),
        grok_auth("2020-01-01T00:00:00Z"),
    )
    .unwrap();
    let harness = start_in(&dir, grok_policy(), "XAI_API_KEY=xai-credhealth-fallback\n").unwrap();
    harness
        .ctx
        .creds
        .mark_refresh_failed(&harness.ctx, "grok-subscription");
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let grok = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "grok")
        .unwrap();
    assert_eq!(grok["auth"], "api-key", "{setup}");
    let addons = json_body(&get(harness.api, "/v1/addons"));
    let grok = addons["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "grok")
        .unwrap();
    assert_eq!(grok["signed_in"], true, "{addons}");
    assert!(!setup.to_string().contains("xai-credhealth-fallback"));
    let _ = std::fs::remove_dir_all(dir);
}

fn grok_http(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn fake_xai(token_status: u16, token_body: &str) -> Box<exeat_daemon::grok_session::Exchange> {
    let token_body = token_body.to_string();
    Box::new(move |_host: &str, payload: &[u8]| {
        let text = String::from_utf8_lossy(payload);
        if text.starts_with("GET /.well-known/openid-configuration ") {
            return Ok(grok_http(
                200,
                r#"{"issuer":"https://auth.x.ai","token_endpoint":"https://auth.x.ai/oauth2/token"}"#,
            ));
        }
        Ok(grok_http(token_status, &token_body))
    })
}

fn install_fake_grok(harness: &exeat_daemon::harness::Harness, status: u16, body: &str) {
    let path = harness.state.join("grok/auth.json");
    let session = exeat_daemon::grok_session::GrokSession::load_with(&path, fake_xai(status, body))
        .unwrap()
        .unwrap();
    harness
        .ctx
        .secrets
        .set_session_for_tests("grok-subscription", std::sync::Arc::new(session));
}

#[test]
fn a_transient_grok_refresh_error_does_not_lock_out_grok() {
    let dir = short_state_dir();
    std::fs::create_dir_all(dir.join("grok")).unwrap();
    std::fs::write(
        dir.join("grok/auth.json"),
        grok_auth("2020-01-01T00:00:00Z"),
    )
    .unwrap();
    let harness = start_in(&dir, grok_policy(), "").unwrap();
    install_fake_grok(&harness, 503, r#"{"error":"unavailable"}"#);
    assert!(harness.ctx.secrets.get("grok-subscription").is_none());
    assert!(!harness
        .ctx
        .secrets
        .refresh_permanently_failed("grok-subscription"));
    if harness.ctx.secrets.has("grok-subscription")
        && harness
            .ctx
            .secrets
            .refresh_permanently_failed("grok-subscription")
    {
        harness
            .ctx
            .creds
            .mark_refresh_failed(&harness.ctx, "grok-subscription");
    }
    let signin = json_body(&get(harness.api, "/v1/sign-in/grok"));
    assert_eq!(signin["signed_in"], true, "{signin}");
    assert!(exeat_daemon::credhealth::usable(
        &harness.ctx,
        "grok-subscription"
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_permanent_grok_refresh_rejection_marks_the_session_unusable() {
    let dir = short_state_dir();
    std::fs::create_dir_all(dir.join("grok")).unwrap();
    std::fs::write(
        dir.join("grok/auth.json"),
        grok_auth("2020-01-01T00:00:00Z"),
    )
    .unwrap();
    let harness = start_in(&dir, grok_policy(), "").unwrap();
    install_fake_grok(
        &harness,
        400,
        r#"{"error":"invalid_grant","error_description":"spent"}"#,
    );
    assert!(harness.ctx.secrets.get("grok-subscription").is_none());
    assert!(harness
        .ctx
        .secrets
        .refresh_permanently_failed("grok-subscription"));
    harness
        .ctx
        .creds
        .mark_refresh_failed(&harness.ctx, "grok-subscription");
    let signin = json_body(&get(harness.api, "/v1/sign-in/grok"));
    assert_eq!(signin["signed_in"], false, "{signin}");
    let method = signin["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["id"] == "grok-account")
        .unwrap();
    assert_eq!(method["signed_in"], false);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn replacing_a_rejected_key_across_restart_makes_it_usable() {
    let dir = short_state_dir();
    let policy = r#"
version: 1
default: deny
agents:
  codex:
    image: exeat-codex:local
    command: ["codex"]
    auth: ["openai"]
secrets:
  - id: openai
    env: OPENAI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: ["api.openai.com"]
    optional: true
"#;
    {
        let harness = start_in(&dir, policy, "OPENAI_API_KEY=sk-openai-old-restart\n").unwrap();
        exeat_daemon::credhealth::observe_status(&harness.ctx, "openai", 401);
        assert!(!exeat_daemon::credhealth::usable(&harness.ctx, "openai"));
    }
    let harness = start_in(&dir, policy, "OPENAI_API_KEY=sk-openai-new-restart\n").unwrap();
    assert!(exeat_daemon::credhealth::usable(&harness.ctx, "openai"));
    let signin = json_body(&get(harness.api, "/v1/sign-in/codex"));
    assert_eq!(signin["signed_in"], true, "{signin}");
    assert!(!signin.to_string().contains("sk-openai-new-restart"));
    let health = std::fs::read_to_string(dir.join("credential-health.json")).unwrap_or_default();
    assert!(!health.contains("sk-openai-old-restart"), "{health}");
    assert!(!health.contains("sk-openai-new-restart"), "{health}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn agy_sign_in_offers_subscription_and_the_gemini_api_key() {
    let dir = short_state_dir();
    let policy = include_str!("../../../policies/agy.yaml");
    let harness = start_in(
        &dir,
        policy,
        "AGY_OAUTH_TOKEN=agy-oauth-leftover\nGEMINI_API_KEY=\n",
    )
    .unwrap();
    let setup = get(harness.api, "/v1/setup");
    assert!(setup.starts_with("HTTP/1.1 200"), "{setup}");
    let setup_json = json_body(&setup);
    assert!(
        setup_json["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|key| key["env"] != "AGY_OAUTH_TOKEN"),
        "{setup_json}"
    );
    let addons = get(harness.api, "/v1/addons");
    assert!(addons.starts_with("HTTP/1.1 200"), "{addons}");
    let signin = get(harness.api, "/v1/sign-in/agy");
    assert!(signin.starts_with("HTTP/1.1 200"), "{signin}");
    let signin_json = json_body(&signin);
    assert_eq!(signin_json["signed_in"], false, "{signin_json}");
    let methods = signin_json["methods"].as_array().unwrap();
    assert_eq!(methods.len(), 2, "{signin_json}");
    assert_eq!(methods[0]["id"], "agy-subscription");
    assert_eq!(methods[1]["id"], "gemini");
    let refused = post(
        harness.api,
        "/v1/sign-in/agy",
        r#"{"method":"agy-account","value":"agy-oauth-leftover"}"#,
    );
    assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_oauth_token_saved_as_the_anthropic_api_key_is_not_signed_in_or_forwarded() {
    let status = Arc::new(AtomicU16::new(200));
    let port = recorder(status);
    let dir = short_state_dir();
    let harness = start_in(
        &dir,
        &claude_policy(port),
        &format!("ANTHROPIC_API_KEY={OAUTH}\n"),
    )
    .unwrap();
    set_upstream_for_tests(&harness.ctx, &format!("http://127.0.0.1:{port}")).unwrap();

    let setup = get(harness.api, "/v1/setup");
    assert!(setup.starts_with("HTTP/1.1 200"), "{setup}");
    assert_no_secrets(&setup);
    let setup_json = json_body(&setup);
    assert!(!claude_signed_in(&setup_json), "{setup_json}");
    let key = setup_json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["secret"] == "anthropic")
        .unwrap();
    assert_eq!(key["configured"], false, "{setup_json}");
    assert_eq!(key["usable"], false, "{setup_json}");

    let addons = get(harness.api, "/v1/addons");
    assert!(addons.starts_with("HTTP/1.1 200"), "{addons}");
    assert_no_secrets(&addons);
    let addons_json = json_body(&addons);
    let claude = addons_json["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["name"] == "claude")
        .unwrap();
    assert_eq!(claude["signed_in"], false, "{addons_json}");

    let signin = get(harness.api, "/v1/sign-in/claude");
    assert!(signin.starts_with("HTTP/1.1 200"), "{signin}");
    assert_no_secrets(&signin);
    let signin_json = json_body(&signin);
    assert_eq!(signin_json["signed_in"], false, "{signin_json}");

    let injected = curl_https(
        &harness,
        "https://api.anthropic.com/v1/messages",
        "x-api-key: exeat-placeholder-key",
    );
    assert!(!injected.contains("\"ok\":true"), "{injected}");

    let request = format!(
        "POST /v1/egress/anthropic/v1/messages HTTP/1.1\r\nHost: localhost\r\nx-exeat-client: planloopd\r\nx-api-key: {}\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        exeat_core::egress::ANTHROPIC_PLACEHOLDER,
    );
    let mut stream = std::os::unix::net::UnixStream::connect(&harness.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let response = String::from_utf8_lossy(&buf);
    assert!(
        response.contains("403") || response.contains("subscription_token"),
        "{response}"
    );
    assert!(!response.contains(OAUTH), "{response}");

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(OAUTH), "{audit}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_normal_anthropic_api_key_is_still_signed_in() {
    let status = Arc::new(AtomicU16::new(200));
    let port = recorder(status);
    let dir = short_state_dir();
    let harness = start_in(
        &dir,
        &claude_policy(port),
        &format!("ANTHROPIC_API_KEY={API_KEY}\n"),
    )
    .unwrap();
    let setup_json = json_body(&get(harness.api, "/v1/setup"));
    assert!(claude_signed_in(&setup_json), "{setup_json}");
    let signin_json = json_body(&get(harness.api, "/v1/sign-in/claude"));
    assert_eq!(signin_json["signed_in"], true, "{signin_json}");
    let ok = curl_https(
        &harness,
        "https://api.anthropic.com/v1/messages",
        "x-api-key: exeat-placeholder-key",
    );
    assert!(ok.contains("\"ok\":true"), "{ok}");
    let _ = std::fs::remove_dir_all(&dir);
}
