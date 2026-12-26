//! Frontier-model egress on the daemon Unix socket.
//!
//! The upstream is a local HTTP server. Its address is installed with the
//! test hook on the daemon, never taken from the request.

use exeat_core::egress::{
    ANTHROPIC_PLACEHOLDER, BRAVE_PLACEHOLDER, EXA_PLACEHOLDER, GEMINI_PLACEHOLDER,
    GROQ_PLACEHOLDER, OPENAI_PLACEHOLDER, OPENROUTER_PLACEHOLDER, TAVILY_PLACEHOLDER,
    XAI_PLACEHOLDER,
};
use exeat_daemon::egress::{log_text, set_upstream_for_tests};
use exeat_daemon::harness::{start, start_in, Harness};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const OPENAI_KEY: &str = "sk-egress-test-REAL-9f3a";
const ANTHROPIC_KEY: &str = "sk-ant-egress-test-REAL-9f3a";
const OAUTH: &str = "oat-egress-test-REAL-9f3a";
const XAI_KEY: &str = "xai-egress-test-REAL-9f3a";
const GROQ_KEY: &str = "gsk-egress-test-REAL-9f3a";
const OPENROUTER_KEY: &str = "sk-or-egress-test-REAL-9f3a";
const GEMINI_KEY: &str = "AIza-egress-test-REAL-9f3a";
const TAVILY_KEY: &str = "tvly-egress-test-REAL-9f3a";
const EXA_KEY: &str = "exa-egress-test-REAL-9f3a";
const BRAVE_KEY: &str = "BSA-egress-test-REAL-9f3a";

fn policy() -> &'static str {
    r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [anthropic, openai, xai, tavily, exa, brave]
    models: ["claude-*", "gpt-*", "grok-*"]
    daily_token_cap: 2000000
    daily_cost_cap_usd: 20
  groq-tiny:
    providers: [groq]
    models: ["qwen/*"]
    daily_token_cap: 5
  gemini-tiny:
    providers: [gemini]
    models: ["gemini-*"]
    daily_token_cap: 5
  openrouter-tiny:
    providers: [openrouter]
    models: ["qwen/*"]
    daily_token_cap: 5
  or-reported:
    providers: [openrouter]
    models: ["qwen/*"]
    daily_cost_cap_usd: 0.00001
  or-missing:
    providers: [openrouter]
    models: ["qwen/*"]
    daily_cost_cap_usd: 0.00001
  or-stream:
    providers: [openrouter]
    models: ["qwen/*"]
    daily_cost_cap_usd: 1
  tiny:
    providers: [openai]
    models: ["gpt-*"]
    daily_token_cap: 5
  costly:
    providers: [openai]
    models: ["gpt-*"]
    daily_cost_cap_usd: 1
  openai-only:
    providers: [openai]
    models: ["gpt-*"]
secrets:
  - id: openai
    env: OPENAI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [api.openai.com]
    optional: true
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: [api.anthropic.com]
    optional: true
  - id: claude-subscription
    kind: claude-subscription
    env: CLAUDE_CODE_OAUTH_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: [api.anthropic.com]
    optional: true
  - id: xai
    env: XAI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [api.x.ai]
    optional: true
  - id: groq
    env: GROQ_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [api.groq.com]
    optional: true
  - id: openrouter
    env: OPENROUTER_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [openrouter.ai]
    optional: true
  - id: gemini
    env: GEMINI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [generativelanguage.googleapis.com]
    optional: true
  - id: tavily
    env: TAVILY_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: [api.tavily.com]
    optional: true
  - id: exa
    env: EXA_API_KEY
    header: x-api-key
    hosts: [api.exa.ai]
    optional: true
  - id: brave
    env: BRAVE_SEARCH_API_KEY
    header: x-subscription-token
    hosts: [api.search.brave.com]
    optional: true
"#
}

fn secrets_subscription_only() -> String {
    format!(
        "CLAUDE_CODE_OAUTH_TOKEN={OAUTH}\nANTHROPIC_API_KEY=\nOPENAI_API_KEY=\nXAI_API_KEY=\nGROQ_API_KEY=\nOPENROUTER_API_KEY=\nGEMINI_API_KEY=\nTAVILY_API_KEY=\nEXA_API_KEY=\nBRAVE_SEARCH_API_KEY=\n"
    )
}

fn secrets(oauth: bool, xai: bool) -> String {
    let mut text = format!(
        "OPENAI_API_KEY={OPENAI_KEY}\nANTHROPIC_API_KEY={ANTHROPIC_KEY}\nGROQ_API_KEY={GROQ_KEY}\nOPENROUTER_API_KEY={OPENROUTER_KEY}\nGEMINI_API_KEY={GEMINI_KEY}\nTAVILY_API_KEY={TAVILY_KEY}\nEXA_API_KEY={EXA_KEY}\nBRAVE_SEARCH_API_KEY={BRAVE_KEY}\n"
    );
    if oauth {
        text.push_str(&format!("CLAUDE_CODE_OAUTH_TOKEN={OAUTH}\n"));
    }
    if xai {
        text.push_str(&format!("XAI_API_KEY={XAI_KEY}\n"));
    } else {
        // Present and empty so an ambient XAI_API_KEY in the environment
        // is not picked up. Optional empty secrets are not loaded.
        text.push_str("XAI_API_KEY=\n");
    }
    text
}

struct Mock {
    addr: std::net::SocketAddr,
    hits: Arc<Mutex<Vec<String>>>,
}

fn spawn_mock(response: Vec<u8>) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&hits);
    std::thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let req = read_upstream_request(&mut sock);
            recorded.lock().unwrap().push(req);
            let _ = sock.write_all(&response);
            let _ = sock.flush();
        }
    });
    Mock { addr, hits }
}

fn read_upstream_request(sock: &mut TcpStream) -> String {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = sock.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = header_end(&buf) {
            let len = content_length(&buf[..end]);
            if buf.len() >= end + len {
                break;
            }
        }
        if buf.len() > 4_000_000 {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0)
}

fn arm(harness: &Harness, mock: &Mock) {
    set_upstream_for_tests(&harness.ctx, &format!("http://{}", mock.addr)).unwrap();
}

fn unix(path: &Path, request: &str) -> String {
    let mut stream = std::os::unix::net::UnixStream::connect(path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn tcp(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn post(path: &str, client: Option<&str>, auth: &str, body: &str) -> String {
    let client = client
        .map(|name| format!("x-exeat-client: {name}\r\n"))
        .unwrap_or_default();
    format!(
        "POST {path} HTTP/1.1\r\nHost: evil.example\r\n{client}{auth}\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn get(path: &str, client: Option<&str>, auth: &str) -> String {
    let client = client
        .map(|name| format!("x-exeat-client: {name}\r\n"))
        .unwrap_or_default();
    format!(
        "GET {path} HTTP/1.1\r\nHost: evil.example\r\n{client}{auth}\r\naccept: application/json\r\nConnection: close\r\n\r\n"
    )
}

fn openai_auth() -> String {
    format!("Authorization: Bearer {OPENAI_PLACEHOLDER}")
}

fn body_of(response: &str) -> &str {
    response.split("\r\n\r\n").nth(1).unwrap_or("")
}

fn status_of(response: &str) -> u16 {
    response
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}

fn error_code(response: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body_of(response))
        .ok()
        .and_then(|v| v["error"]["code"].as_str().map(str::to_string))
        .unwrap_or_default()
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
}

fn json_ok(usage: &str) -> Vec<u8> {
    let body = format!(r#"{{"id":"ok","usage":{usage}}}"#);
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn has_header(raw: &str, name: &str, value: &str) -> bool {
    raw.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, got)| key.eq_ignore_ascii_case(name) && got.trim() == value)
    })
}

fn no_secret(text: &str) {
    assert!(
        !text.contains(OPENAI_KEY)
            && !text.contains(ANTHROPIC_KEY)
            && !text.contains(OAUTH)
            && !text.contains(XAI_KEY)
            && !text.contains(OPENAI_PLACEHOLDER)
            && !text.contains(ANTHROPIC_PLACEHOLDER)
            && !text.contains(XAI_PLACEHOLDER)
            && !text.contains(GROQ_KEY)
            && !text.contains(GROQ_PLACEHOLDER)
            && !text.contains(OPENROUTER_KEY)
            && !text.contains(OPENROUTER_PLACEHOLDER)
            && !text.contains(GEMINI_KEY)
            && !text.contains(GEMINI_PLACEHOLDER)
            && !text.contains(TAVILY_KEY)
            && !text.contains(TAVILY_PLACEHOLDER)
            && !text.contains(EXA_KEY)
            && !text.contains(EXA_PLACEHOLDER)
            && !text.contains(BRAVE_KEY)
            && !text.contains(BRAVE_PLACEHOLDER),
        "a credential leaked into audit or logs"
    );
}

#[test]
fn each_deny_code_and_the_sandbox_port_is_closed() {
    let mock = spawn_mock(json_ok(r#"{"prompt_tokens":1,"completion_tokens":1}"#));
    let harness = start(policy(), &secrets(true, true)).unwrap();
    arm(&harness, &mock);
    let sock = &harness.socket;

    let cases = [
        (
            post(
                "/v1/egress/openai/v1/chat/completions",
                Some("skipperd"),
                "Authorization: Bearer wrong-token",
                r#"{"model":"gpt-4o"}"#,
            ),
            "bad_credential",
        ),
        (
            post(
                "/v1/egress/azure/v1/chat/completions",
                Some("skipperd"),
                &openai_auth(),
                r#"{"model":"gpt-4o"}"#,
            ),
            "unknown_provider",
        ),
        (
            post(
                "/v1/egress/openai/v1/chat/completions",
                None,
                &openai_auth(),
                r#"{"model":"gpt-4o"}"#,
            ),
            "client_not_allowed",
        ),
        (
            post(
                "/v1/egress/anthropic/v1/messages",
                Some("openai-only"),
                &format!("x-api-key: {ANTHROPIC_PLACEHOLDER}"),
                r#"{"model":"claude-opus-4-5"}"#,
            ),
            "provider_not_allowed",
        ),
        (
            post(
                "/v1/egress/openai/v1/chat/completions",
                Some("skipperd"),
                &openai_auth(),
                r#"{"model":"llama3.2"}"#,
            ),
            "model_not_allowed",
        ),
        (
            post(
                "/v1/egress/openai/v1/chat/completions",
                Some("skipperd"),
                &openai_auth(),
                "{}",
            ),
            "model_not_allowed",
        ),
        (
            post(
                "/v1/egress/openai/https://evil.example/v1/chat/completions",
                Some("skipperd"),
                &openai_auth(),
                r#"{"model":"gpt-4o"}"#,
            ),
            "path_not_allowed",
        ),
        (
            post(
                "/v1/egress/openai/v1/%2e%2e/chat/completions",
                Some("skipperd"),
                &openai_auth(),
                r#"{"model":"gpt-4o"}"#,
            ),
            "path_not_allowed",
        ),
        (
            post(
                "/v1/egress/openai/v1/../../secrets.env",
                Some("skipperd"),
                &openai_auth(),
                r#"{"model":"gpt-4o"}"#,
            ),
            "path_not_allowed",
        ),
        (
            post(
                "/v1/egress/anthropic/v1/files",
                Some("skipperd"),
                &format!("x-api-key: {ANTHROPIC_PLACEHOLDER}"),
                r#"{"model":"claude-sonnet-4-5"}"#,
            ),
            "path_not_allowed",
        ),
    ];
    for (request, code) in cases {
        let response = unix(sock, &request);
        assert_eq!(status_of(&response), 403, "{code}: {response}");
        assert_eq!(error_code(&response), code, "{response}");
        let value: serde_json::Value = serde_json::from_str(body_of(&response)).unwrap();
        assert_eq!(value["error"]["type"], "egress_denied");
        assert!(value["error"]["message"].as_str().unwrap().len() > 3);
    }

    let missing = start(policy(), &secrets(false, false)).unwrap();
    let response = unix(
        &missing.socket,
        &post(
            "/v1/egress/xai/v1/messages",
            Some("skipperd"),
            &format!("Authorization: Bearer {XAI_PLACEHOLDER}"),
            r#"{"model":"grok-4"}"#,
        ),
    );
    assert_eq!(status_of(&response), 403, "{response}");
    assert_eq!(error_code(&response), "no_upstream_key");

    let probe = post(
        "/v1/egress/openai/v1/chat/completions",
        Some("skipperd"),
        &openai_auth(),
        r#"{"model":"gpt-4o"}"#,
    );
    let sandbox = tcp(harness.sandbox, &probe);
    assert_eq!(status_of(&sandbox), 404, "{sandbox}");
    assert!(!body_of(&sandbox).contains("egress_denied"));
    let host_tcp = tcp(harness.api, &probe);
    assert_eq!(status_of(&host_tcp), 404, "{host_tcp}");
    assert!(
        mock.hits.lock().unwrap().is_empty(),
        "a denied request was forwarded"
    );
}

#[test]
fn injects_the_real_credential_and_ignores_the_client_host() {
    let mock = spawn_mock(json_ok(r#"{"prompt_tokens":2,"completion_tokens":3}"#));
    let harness = start(policy(), &secrets(true, true)).unwrap();
    arm(&harness, &mock);

    let response = unix(
        &harness.socket,
        &format!(
            "POST /v1/egress/openai/v1/chat/completions HTTP/1.1\r\nHost: evil.example\r\nx-exeat-upstream: http://evil.example\r\nx-exeat-client: skipperd\r\n{}\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            openai_auth(),
            r#"{"model":"gpt-4o"}"#.len(),
            r#"{"model":"gpt-4o"}"#
        ),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    assert!(body_of(&response).contains("\"id\":\"ok\""));
    let hits = mock.hits.lock().unwrap();
    let hit = hits.last().expect("upstream was called");
    assert!(
        hit.contains("POST /v1/chat/completions HTTP/1.1"),
        "path was rewritten"
    );
    assert!(
        hit.to_ascii_lowercase().contains("host: api.openai.com"),
        "client Host was forwarded"
    );
    assert!(!hit.to_ascii_lowercase().contains("host: evil.example"));
    assert!(!hit.contains("x-exeat-client"));
    assert!(!hit.contains("x-exeat-upstream"));
    assert!(has_header(
        hit,
        "authorization",
        &format!("Bearer {OPENAI_KEY}")
    ));
    assert!(!hit.contains(OPENAI_PLACEHOLDER));
    drop(hits);

    // A stored subscription token does not replace the API key. The beta
    // header the client sent is forwarded unchanged, and the OAuth token is not.
    let response = unix(
        &harness.socket,
        &post(
            "/v1/egress/anthropic/v1/messages",
            Some("skipperd"),
            &format!("x-api-key: {ANTHROPIC_PLACEHOLDER}"),
            r#"{"model":"claude-sonnet-4-5"}"#,
        )
        .replace(
            "content-type: application/json\r\n",
            "content-type: application/json\r\nanthropic-beta: oauth-2025-04-20\r\n",
        ),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    let hits = mock.hits.lock().unwrap();
    let hit = hits.last().unwrap();
    assert!(has_header(hit, "x-api-key", ANTHROPIC_KEY));
    assert!(!hit.to_ascii_lowercase().contains("authorization:"));
    assert!(!hit.contains(OAUTH));
    assert!(!hit.contains(ANTHROPIC_PLACEHOLDER));
    assert!(hit.contains("anthropic-beta: oauth-2025-04-20"));
    assert!(hit.to_ascii_lowercase().contains("host: api.anthropic.com"));
    drop(hits);

    let list = format!(
        "GET /v1/egress/openai/v1/models HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: skipperd\r\n{}\r\nConnection: close\r\n\r\n",
        openai_auth()
    );
    let response = unix(&harness.socket, &list);
    assert_eq!(status_of(&response), 200, "{response}");

    let health = unix(
        &harness.socket,
        "GET /v1/health HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    assert!(body_of(&health).contains("\"ok\":true"), "{health}");
    assert!(body_of(&health).contains("egress.v1"), "{health}");
    assert!(body_of(&health).contains("search_egress"), "{health}");
    assert!(body_of(&health).contains("github_egress"), "{health}");
    let value: serde_json::Value = serde_json::from_str(body_of(&health)).unwrap();
    let providers = value["egress"]["providers"].as_array().unwrap();
    let names: Vec<&str> = providers.iter().filter_map(|v| v.as_str()).collect();
    assert!(names.contains(&"openai"));
    assert!(names.contains(&"anthropic"));
    assert!(names.contains(&"xai"));
    assert!(names.contains(&"groq"));
    assert!(names.contains(&"openrouter"));
    assert!(names.contains(&"tavily"));
    assert!(names.contains(&"exa"));
    assert!(names.contains(&"brave"));
    assert!(value.get("session").is_some());
    assert!(value.get("name").is_some());

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    let logs = log_text(&harness.ctx);
    no_secret(&audit);
    no_secret(&logs);
    assert!(audit.contains("\"kind\":\"egress\""));
    assert!(audit.contains("\"decision\":\"allow\""));
    assert!(audit.contains("\"client\":\"skipperd\""));
    assert!(!audit.contains("evil.example"));
    assert!(!logs.contains(OPENAI_KEY));
}

#[test]
fn api_key_is_injected_when_there_is_no_oauth_token() {
    let mock = spawn_mock(json_ok(r#"{"input_tokens":1,"output_tokens":1}"#));
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let response = unix(
        &harness.socket,
        &post(
            "/v1/egress/anthropic/v1/messages/count_tokens",
            Some("skipperd"),
            &format!("x-api-key: {ANTHROPIC_PLACEHOLDER}"),
            r#"{"model":"claude-haiku-4"}"#,
        ),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(has_header(&hit, "x-api-key", ANTHROPIC_KEY));
    assert!(!hit.to_ascii_lowercase().contains("authorization:"));
    assert!(!hit.contains(ANTHROPIC_PLACEHOLDER));
}

#[test]
fn anthropic_egress_sends_the_api_key_and_refuses_a_subscription_token() {
    let body = r#"{"model":"claude-opus-5-5"}"#;
    let request = format!(
        "POST /v1/egress/anthropic/v1/messages HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\nx-api-key: {ANTHROPIC_PLACEHOLDER}\r\nanthropic-version: 2023-06-01\r\nanthropic-beta: oauth-2025-04-20\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let expected = format!(
        "POST /v1/messages HTTP/1.1\r\nhost: api.anthropic.com\r\nanthropic-version: 2023-06-01\r\nanthropic-beta: oauth-2025-04-20\r\ncontent-type: application/json\r\nx-api-key: {ANTHROPIC_KEY}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );

    let mock = spawn_mock(json_ok(r#"{"input_tokens":1,"output_tokens":1}"#));
    let harness = start(policy(), &secrets(true, false)).unwrap();
    arm(&harness, &mock);
    let response = unix(&harness.socket, &request);
    assert_eq!(status_of(&response), 200, "{response}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert_eq!(hit, expected);
    assert!(!hit.contains(OAUTH));
    assert!(!hit.to_ascii_lowercase().contains("authorization:"));

    let only = start(policy(), &secrets_subscription_only()).unwrap();
    arm(&only, &mock);
    let before = mock.hits.lock().unwrap().len();
    let refused = unix(&only.socket, &request);
    assert_eq!(status_of(&refused), 403, "{refused}");
    assert_eq!(error_code(&refused), "subscription_token");
    let value: serde_json::Value = serde_json::from_str(body_of(&refused)).unwrap();
    assert_eq!(value["error"]["type"], "egress_denied");
    let message = value["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("{} login claude", exeat_core::NAME)),
        "{message}"
    );
    assert!(message.contains("does not proxy"), "{message}");
    assert!(!message.contains(OAUTH));
    assert!(!refused.contains(OAUTH));
    assert_eq!(
        mock.hits.lock().unwrap().len(),
        before,
        "a subscription token was forwarded"
    );
    let health = unix(
        &only.socket,
        "GET /v1/health HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    let health: serde_json::Value = serde_json::from_str(body_of(&health)).unwrap();
    let providers = health["egress"]["providers"].as_array().unwrap();
    assert!(
        !providers.iter().any(|v| v.as_str() == Some("anthropic")),
        "a subscription token is not an egress credential: {providers:?}"
    );
    let audit = std::fs::read_to_string(&only.audit_path).unwrap();
    no_secret(&audit);
    assert!(audit.contains("\"code\":\"subscription_token\""));
}

#[test]
fn an_oauth_token_saved_as_the_anthropic_api_key_is_not_forwarded() {
    const OAT_AS_KEY: &str = "sk-ant-oat01-egress-not-an-api-key";
    let body = r#"{"model":"claude-opus-5-5"}"#;
    let request = format!(
        "POST /v1/egress/anthropic/v1/messages HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\nx-api-key: {ANTHROPIC_PLACEHOLDER}\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mock = spawn_mock(json_ok(r#"{"input_tokens":1,"output_tokens":1}"#));
    let harness = start(
        policy(),
        &format!(
            "ANTHROPIC_API_KEY={OAT_AS_KEY}\nOPENAI_API_KEY=\nXAI_API_KEY=\nGROQ_API_KEY=\nOPENROUTER_API_KEY=\nGEMINI_API_KEY=\nTAVILY_API_KEY=\nEXA_API_KEY=\nBRAVE_SEARCH_API_KEY=\n"
        ),
    )
    .unwrap();
    arm(&harness, &mock);
    let refused = unix(&harness.socket, &request);
    assert_eq!(status_of(&refused), 403, "{refused}");
    assert_eq!(error_code(&refused), "subscription_token");
    assert!(!refused.contains(OAT_AS_KEY), "{refused}");
    assert!(
        mock.hits.lock().unwrap().is_empty(),
        "an OAuth token saved as ANTHROPIC_API_KEY was forwarded"
    );

    let keyed = start(
        policy(),
        &format!(
            "ANTHROPIC_API_KEY={ANTHROPIC_KEY}\nOPENAI_API_KEY=\nXAI_API_KEY=\nGROQ_API_KEY=\nOPENROUTER_API_KEY=\nGEMINI_API_KEY=\nTAVILY_API_KEY=\nEXA_API_KEY=\nBRAVE_SEARCH_API_KEY=\n"
        ),
    )
    .unwrap();
    arm(&keyed, &mock);
    let response = unix(&keyed.socket, &request);
    assert_eq!(status_of(&response), 200, "{response}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(
        hit.contains(&format!("x-api-key: {ANTHROPIC_KEY}")),
        "{hit}"
    );
    assert!(!hit.contains(OAT_AS_KEY), "{hit}");
}

#[test]
fn leftover_antigravity_oauth_does_not_look_like_a_claude_subscription() {
    let body = r#"{"model":"claude-opus-5-5"}"#;
    let request = format!(
        "POST /v1/egress/anthropic/v1/messages HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\nx-api-key: {ANTHROPIC_PLACEHOLDER}\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let harness = start(
        policy(),
        "AGY_OAUTH_TOKEN=agy-oauth-leftover\nANTHROPIC_API_KEY=\nOPENAI_API_KEY=\nXAI_API_KEY=\nGROQ_API_KEY=\nOPENROUTER_API_KEY=\nGEMINI_API_KEY=\nTAVILY_API_KEY=\nEXA_API_KEY=\nBRAVE_SEARCH_API_KEY=\n",
    )
    .unwrap();
    let refused = unix(&harness.socket, &request);
    assert_eq!(status_of(&refused), 403, "{refused}");
    assert_eq!(error_code(&refused), "no_upstream_key");
}

#[test]
fn caps_return_retry_after_and_survive_restart() {
    let usage = r#"{"prompt_tokens":5,"completion_tokens":0}"#;
    let mock = spawn_mock(json_ok(usage));
    let dir = std::env::temp_dir().join(format!(
        "exeat-egress-restart-{}-{}",
        std::process::id(),
        exeat_core::policy::random_token(4).unwrap()
    ));
    let first = start_in(&dir, policy(), &secrets(false, false)).unwrap();
    arm(&first, &mock);
    let request = post(
        "/v1/egress/openai/v1/responses",
        Some("tiny"),
        &openai_auth(),
        r#"{"model":"gpt-4o-mini"}"#,
    );
    let ok = unix(&first.socket, &request);
    assert_eq!(status_of(&ok), 200, "{ok}");
    drop(first);
    std::thread::sleep(Duration::from_millis(80));

    let second = start_in(&dir, policy(), &secrets(false, false)).unwrap();
    arm(&second, &mock);
    let limited = unix(&second.socket, &request);
    assert_eq!(status_of(&limited), 429, "{limited}");
    assert_eq!(error_code(&limited), "daily_tokens");
    let retry = header(&limited, "retry-after")
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(retry > 0 && retry <= 86_400, "{retry}");
    let value: serde_json::Value = serde_json::from_str(body_of(&limited)).unwrap();
    assert_eq!(value["error"]["type"], "egress_cap_exceeded");
    assert_eq!(value["error"]["limit"], serde_json::json!(5));
    assert_eq!(value["error"]["used"], serde_json::json!(5));
    assert!(at_local_midnight(
        value["error"]["resets_at"].as_str().unwrap()
    ));

    // OpenAI does not report a dollar cost. 100k tokens used to be priced at
    // $3 and trip the $1 cap. They no longer do. The token cap above still does.
    let costly = spawn_mock(json_ok(r#"{"prompt_tokens":100000,"completion_tokens":0}"#));
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &costly);
    let request = post(
        "/v1/egress/openai/v1/chat/completions",
        Some("costly"),
        &openai_auth(),
        r#"{"model":"gpt-4"}"#,
    );
    let first = unix(&harness.socket, &request);
    assert_eq!(status_of(&first), 200, "{first}");
    let second = unix(&harness.socket, &request);
    assert_eq!(status_of(&second), 200, "{second}");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    for line in audit
        .lines()
        .filter(|line| line.contains("\"client\":\"costly\""))
    {
        assert!(!line.contains("cost_usd"), "{line}");
        assert!(line.contains("\"input_tokens\":100000"), "{line}");
    }
    let stored = std::fs::read_to_string(harness.state.join("egress-usage.json")).unwrap();
    let file: exeat_core::egress::UsageFile = serde_json::from_str(&stored).unwrap();
    let costly_usage = file
        .days
        .values()
        .find_map(|clients| clients.get("costly"))
        .unwrap();
    assert_eq!(costly_usage.input_tokens, 200_000);
    assert_eq!(costly_usage.cost_micros, 0);
    // OpenAI reports no dollar cost, so this client's only cap does not
    // apply. The second call stays 200. The warning says so.
    let warnings = harness.ctx.warnings.lock().unwrap().clone();
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("costly") && line.contains("No dollar limit is enforced")),
        "{warnings:?}"
    );
}

#[test]
fn sse_is_forwarded_byte_for_byte_and_usage_is_counted() {
    let sse = "data: EARLY-CHUNK\n\ndata: {\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":6}}\n\ndata: [DONE]\n\n";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
        sse.len()
    );
    let split = response.find("EARLY-CHUNK").unwrap() + "EARLY-CHUNK\n\n".len();
    let bytes = response.into_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&hits);
    let rest_at = Arc::new(Mutex::new(None::<Instant>));
    let mark_rest = Arc::clone(&rest_at);
    let payload = bytes.clone();
    std::thread::spawn(move || {
        let mut sock = listener.accept().unwrap().0;
        let req = read_upstream_request(&mut sock);
        recorded.lock().unwrap().push(req);
        sock.write_all(&payload[..split]).unwrap();
        sock.flush().unwrap();
        std::thread::sleep(Duration::from_millis(600));
        *mark_rest.lock().unwrap() = Some(Instant::now());
        sock.write_all(&payload[split..]).unwrap();
        sock.flush().unwrap();
    });

    let harness = start(policy(), &secrets(false, false)).unwrap();
    set_upstream_for_tests(&harness.ctx, &format!("http://{addr}")).unwrap();
    let mut client = std::os::unix::net::UnixStream::connect(&harness.socket).unwrap();
    let request = post(
        "/v1/egress/openai/v1/chat/completions",
        Some("skipperd"),
        &openai_auth(),
        r#"{"model":"gpt-4o","stream":true}"#,
    );
    client.write_all(request.as_bytes()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    let mut tmp = [0u8; 2048];
    let mut saw_early = None;
    while started.elapsed() < Duration::from_secs(2) && saw_early.is_none() {
        match client.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                got.extend_from_slice(&tmp[..n]);
                if got.windows(11).any(|w| w == b"EARLY-CHUNK") {
                    saw_early = Some(Instant::now());
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if saw_early.is_some() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let saw_early = saw_early.expect("the first SSE chunk was held until the upstream finished");
    match *rest_at.lock().unwrap() {
        None => {}
        Some(rest) => assert!(
            saw_early < rest,
            "first chunk arrived only after the rest of the body was sent"
        ),
    }
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    loop {
        match client.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    assert_eq!(got, bytes, "SSE bytes were modified");
    let hit = hits.lock().unwrap().pop().unwrap();
    assert!(hit.to_ascii_lowercase().contains("host: api.openai.com"));
    assert!(!hit.contains("evil.example"));
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    no_secret(&audit);
    no_secret(&log_text(&harness.ctx));
    assert!(audit.contains("\"input_tokens\":4"));
    assert!(audit.contains("\"output_tokens\":6"));
}

#[test]
fn upstream_status_is_forwarded_and_connect_failure_is_502() {
    let body = "{\"error\":\"nope\"}";
    let raw = format!(
        "HTTP/1.1 418 I'm a teapot\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mock = spawn_mock(raw.into_bytes());
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let response = unix(
        &harness.socket,
        &post(
            "/v1/egress/xai/v1/chat/completions",
            Some("skipperd"),
            &format!("Authorization: Bearer {XAI_PLACEHOLDER}"),
            r#"{"model":"grok-4"}"#,
        ),
    );
    // xai key is absent in this harness.
    assert_eq!(error_code(&response), "no_upstream_key");

    let with_key = start(policy(), &secrets(false, true)).unwrap();
    arm(&with_key, &mock);
    let response = unix(
        &with_key.socket,
        &post(
            "/v1/egress/xai/v1/responses",
            Some("skipperd"),
            &format!("Authorization: Bearer {XAI_PLACEHOLDER}"),
            r#"{"model":"grok-3"}"#,
        ),
    );
    assert_eq!(status_of(&response), 418, "{response}");
    assert_eq!(body_of(&response), body);
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(has_header(
        &hit,
        "authorization",
        &format!("Bearer {XAI_KEY}")
    ));
    assert!(hit.to_ascii_lowercase().contains("host: api.x.ai"));

    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = dead.local_addr().unwrap();
    drop(dead);
    set_upstream_for_tests(&with_key.ctx, &format!("http://{addr}")).unwrap();
    let response = unix(
        &with_key.socket,
        &post(
            "/v1/egress/openai/v1/chat/completions",
            Some("skipperd"),
            &openai_auth(),
            r#"{"model":"gpt-4o"}"#,
        ),
    );
    assert_eq!(status_of(&response), 502, "{response}");
    assert_eq!(error_code(&response), "connect_failed");
    let value: serde_json::Value = serde_json::from_str(body_of(&response)).unwrap();
    assert_eq!(value["error"]["type"], "egress_upstream");
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains("api.openai.com"));
    assert!(!message.contains(OPENAI_KEY));
    assert!(!message.contains(OPENAI_PLACEHOLDER));
    let audit = std::fs::read_to_string(&with_key.audit_path).unwrap();
    no_secret(&audit);
    no_secret(&log_text(&with_key.ctx));
}

#[test]
fn a_registered_sandbox_cannot_open_egress_and_the_socket_needs_no_origin() {
    let mock = spawn_mock(json_ok(r#"{"prompt_tokens":1,"completion_tokens":1}"#));
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    // The harness registers 127.0.0.1 as a sandbox before it listens. Every
    // TCP client in this process comes from that address, so these calls are
    // from a source the per-sandbox policy knows.
    assert_eq!(
        harness.ctx.sandbox_for_ip("127.0.0.1").as_deref(),
        Some("sbx_harness")
    );

    let request = post(
        "/v1/egress/openai/v1/chat/completions",
        Some("skipperd"),
        &openai_auth(),
        r#"{"model":"gpt-4o"}"#,
    );
    assert!(
        !request.to_ascii_lowercase().contains("\r\norigin:"),
        "the unix client sends no Origin"
    );

    let sandbox = tcp(harness.sandbox, &request);
    assert_eq!(status_of(&sandbox), 404, "{sandbox}");
    let host_tcp = tcp(harness.api, &request);
    assert_eq!(status_of(&host_tcp), 404, "{host_tcp}");

    let port = harness.api.port();
    let browser = request.replace(
        "Host: evil.example\r\n",
        &format!("Host: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\n"),
    );
    let still_missing = tcp(harness.api, &browser);
    assert_eq!(status_of(&still_missing), 404, "{still_missing}");

    let sessions = format!(
        "GET /v1/sessions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
    );
    let rejected = tcp(harness.api, &sessions);
    assert_eq!(status_of(&rejected), 403, "{rejected}");

    let allowed = unix(&harness.socket, &request);
    assert_eq!(status_of(&allowed), 200, "{allowed}");
    assert_eq!(mock.hits.lock().unwrap().len(), 1);
}

#[test]
fn planloopd_and_skipperd_get_the_same_egress_and_run_decisions() {
    let mock = spawn_mock(json_ok(r#"{"prompt_tokens":1,"completion_tokens":1}"#));
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let sock = &harness.socket;
    // The header is advisory: a name with no rule is refused, and TCP still
    // has no egress route. Both known names take the planloopd rule.
    let stranger = unix(
        sock,
        &post(
            "/v1/egress/openai/v1/chat/completions",
            Some("someone-else"),
            &openai_auth(),
            r#"{"model":"gpt-4o"}"#,
        ),
    );
    assert_eq!(status_of(&stranger), 403, "{stranger}");
    assert_eq!(error_code(&stranger), "client_not_allowed");
    let tcp_denied = tcp(
        harness.api,
        &post(
            "/v1/egress/openai/v1/chat/completions",
            Some("planloopd"),
            &openai_auth(),
            r#"{"model":"gpt-4o"}"#,
        ),
    );
    assert_eq!(status_of(&tcp_denied), 404, "{tcp_denied}");

    for client in ["planloopd", "skipperd"] {
        let allow = unix(
            sock,
            &post(
                "/v1/egress/openai/v1/chat/completions",
                Some(client),
                &openai_auth(),
                r#"{"model":"gpt-4o"}"#,
            ),
        );
        assert_eq!(status_of(&allow), 200, "{client}: {allow}");
        let deny = unix(
            sock,
            &post(
                "/v1/egress/openai/v1/chat/completions",
                Some(client),
                &openai_auth(),
                r#"{"model":"llama3.2"}"#,
            ),
        );
        assert_eq!(status_of(&deny), 403, "{client}: {deny}");
        assert_eq!(error_code(&deny), "model_not_allowed", "{client}");
        let list = format!(
            "GET /v1/egress/openai/v1/models HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: {client}\r\n{}\r\nConnection: close\r\n\r\n",
            openai_auth()
        );
        let listed = unix(sock, &list);
        assert_eq!(status_of(&listed), 200, "{client}: {listed}");
    }
}

#[test]
fn groq_injects_the_key_on_the_openai_chat_path() {
    let mock = spawn_mock(json_ok(r#"{"prompt_tokens":3,"completion_tokens":2}"#));
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let body = r#"{"model":"qwen/qwen-2.5-7b-instruct"}"#;
    let request = post(
        "/v1/egress/groq/v1/chat/completions",
        Some("groq-tiny"),
        &format!("Authorization: Bearer {GROQ_PLACEHOLDER}"),
        body,
    );
    let response = unix(&harness.socket, &request);
    assert_eq!(status_of(&response), 200, "{response}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(
        hit.contains("POST /openai/v1/chat/completions HTTP/1.1"),
        "{hit}"
    );
    assert!(
        hit.to_ascii_lowercase().contains("host: api.groq.com"),
        "{hit}"
    );
    assert!(!hit.to_ascii_lowercase().contains("api.openai.com"));
    assert!(has_header(
        &hit,
        "authorization",
        &format!("Bearer {GROQ_KEY}")
    ));
    assert!(!hit.contains(GROQ_PLACEHOLDER));
    assert!(!hit.contains("x-exeat-client"));
    drop(hit);

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    no_secret(&audit);
    assert!(audit.contains("\"provider\":\"groq\""));
    assert!(audit.contains("\"input_tokens\":3"));
    assert!(audit.contains("\"output_tokens\":2"));

    let limited = unix(&harness.socket, &request);
    assert_eq!(status_of(&limited), 429, "{limited}");
    assert_eq!(error_code(&limited), "daily_tokens");
    no_secret(&limited);
}

#[test]
fn gemini_injects_the_key_on_google_s_openai_compatible_path() {
    let mock = spawn_mock(json_ok(r#"{"prompt_tokens":3,"completion_tokens":2}"#));
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let body = r#"{"model":"gemini-4-neon"}"#;
    let request = post(
        "/v1/egress/gemini/v1/chat/completions",
        Some("gemini-tiny"),
        &format!("Authorization: Bearer {GEMINI_PLACEHOLDER}"),
        body,
    );
    let response = unix(&harness.socket, &request);
    assert_eq!(status_of(&response), 200, "{response}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(
        hit.contains("POST /v1beta/openai/chat/completions HTTP/1.1"),
        "{hit}"
    );
    assert!(
        hit.to_ascii_lowercase()
            .contains("host: generativelanguage.googleapis.com"),
        "{hit}"
    );
    assert!(has_header(
        &hit,
        "authorization",
        &format!("Bearer {GEMINI_KEY}")
    ));
    assert!(!hit.contains(GEMINI_PLACEHOLDER));
    assert!(!hit.contains("x-exeat-client"));
    drop(hit);

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    no_secret(&audit);
    assert!(audit.contains("\"provider\":\"gemini\""));
    assert!(audit.contains("\"input_tokens\":3"));

    // Another provider's placeholder does not open the Gemini route.
    let wrong = post(
        "/v1/egress/gemini/v1/chat/completions",
        Some("gemini-tiny"),
        &format!("Authorization: Bearer {GROQ_PLACEHOLDER}"),
        body,
    );
    let refused = unix(&harness.socket, &wrong);
    assert_eq!(error_code(&refused), "bad_credential", "{refused}");
    no_secret(&refused);
}

#[test]
fn openrouter_injects_the_key_on_the_openai_chat_path() {
    let mock = spawn_mock(json_ok(r#"{"prompt_tokens":3,"completion_tokens":2}"#));
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let body = r#"{"model":"qwen/qwen-2.5-7b-instruct"}"#;
    let request = post(
        "/v1/egress/openrouter/v1/chat/completions",
        Some("openrouter-tiny"),
        &format!("Authorization: Bearer {OPENROUTER_PLACEHOLDER}"),
        body,
    );
    let response = unix(&harness.socket, &request);
    assert_eq!(status_of(&response), 200, "{response}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(
        hit.contains("POST /api/v1/chat/completions HTTP/1.1"),
        "{hit}"
    );
    assert!(
        hit.to_ascii_lowercase().contains("host: openrouter.ai"),
        "{hit}"
    );
    assert!(!hit.to_ascii_lowercase().contains("api.openai.com"));
    assert!(!hit.to_ascii_lowercase().contains("api.groq.com"));
    assert!(has_header(
        &hit,
        "authorization",
        &format!("Bearer {OPENROUTER_KEY}")
    ));
    assert!(!hit.contains(OPENROUTER_PLACEHOLDER));
    assert!(!hit.contains("x-exeat-client"));
    assert!(!hit.to_ascii_lowercase().contains("http-referer"));
    assert!(!hit.to_ascii_lowercase().contains("x-title"));
    drop(hit);

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    no_secret(&audit);
    assert!(audit.contains("\"provider\":\"openrouter\""));
    assert!(audit.contains("\"input_tokens\":3"));
    assert!(audit.contains("\"output_tokens\":2"));

    let limited = unix(&harness.socket, &request);
    assert_eq!(status_of(&limited), 429, "{limited}");
    assert_eq!(error_code(&limited), "daily_tokens");
    no_secret(&limited);
}

fn search_ok() -> Vec<u8> {
    let body =
        r#"{"query":"tide","results":[{"title":"Tide table","url":"https://example.test"}]}"#;
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn search_providers_swap_placeholders_and_forward_query_strings() {
    let mock = spawn_mock(search_ok());
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);

    let tavily_body = r#"{"query":"tide","max_results":2}"#;
    let tavily = unix(
        &harness.socket,
        &post(
            "/v1/egress/tavily/search",
            Some("planloopd"),
            &format!("Authorization: Bearer {TAVILY_PLACEHOLDER}"),
            tavily_body,
        ),
    );
    assert_eq!(status_of(&tavily), 200, "{tavily}");
    assert!(body_of(&tavily).contains("Tide table"));
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(hit.contains("POST /search HTTP/1.1"), "{hit}");
    assert!(
        hit.to_ascii_lowercase().contains("host: api.tavily.com"),
        "{hit}"
    );
    assert!(has_header(
        &hit,
        "authorization",
        &format!("Bearer {TAVILY_KEY}")
    ));
    assert!(!hit.contains(TAVILY_PLACEHOLDER));
    assert!(!hit.contains("x-exeat-client"));
    assert!(hit.contains(tavily_body), "{hit}");
    drop(hit);

    let exa_body = r#"{"query":"tide","numResults":2}"#;
    let exa = unix(
        &harness.socket,
        &post(
            "/v1/egress/exa/search",
            Some("planloopd"),
            &format!("x-api-key: {EXA_PLACEHOLDER}"),
            exa_body,
        ),
    );
    assert_eq!(status_of(&exa), 200, "{exa}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(hit.contains("POST /search HTTP/1.1"), "{hit}");
    assert!(
        hit.to_ascii_lowercase().contains("host: api.exa.ai"),
        "{hit}"
    );
    assert!(has_header(&hit, "x-api-key", EXA_KEY));
    assert!(!hit.contains(EXA_PLACEHOLDER));
    assert!(!hit.to_ascii_lowercase().contains("authorization:"));
    assert!(hit.contains(exa_body), "{hit}");
    drop(hit);

    let brave = unix(
        &harness.socket,
        &get(
            "/v1/egress/brave/res/v1/web/search?q=tide&count=2",
            Some("planloopd"),
            &format!("X-Subscription-Token: {BRAVE_PLACEHOLDER}"),
        ),
    );
    assert_eq!(status_of(&brave), 200, "{brave}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    assert!(
        hit.contains("GET /res/v1/web/search?q=tide&count=2 HTTP/1.1"),
        "{hit}"
    );
    assert!(
        hit.to_ascii_lowercase()
            .contains("host: api.search.brave.com"),
        "{hit}"
    );
    assert!(has_header(&hit, "x-subscription-token", BRAVE_KEY));
    assert!(!hit.contains(BRAVE_PLACEHOLDER));
    assert!(hit
        .to_ascii_lowercase()
        .contains("accept: application/json"));
    drop(hit);

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    no_secret(&audit);
    no_secret(&log_text(&harness.ctx));
    assert!(audit.contains("\"provider\":\"tavily\""));
    assert!(audit.contains("\"provider\":\"exa\""));
    assert!(audit.contains("\"provider\":\"brave\""));
    assert!(audit.contains("\"decision\":\"allow\""));
    assert!(
        !audit.contains("usage_missing"),
        "search JSON is not a completion: {audit}"
    );
    assert!(audit.contains("\"input_tokens\":0"));
    assert!(audit.contains("\"output_tokens\":0"));

    let wrong_tavily = unix(
        &harness.socket,
        &post(
            "/v1/egress/tavily/search",
            Some("planloopd"),
            &format!("Authorization: Bearer {OPENAI_PLACEHOLDER}"),
            tavily_body,
        ),
    );
    assert_eq!(status_of(&wrong_tavily), 403, "{wrong_tavily}");
    assert_eq!(error_code(&wrong_tavily), "bad_credential");
    no_secret(&wrong_tavily);

    let missing_exa = unix(
        &harness.socket,
        &post(
            "/v1/egress/exa/search",
            Some("planloopd"),
            "x-unused: 1",
            exa_body,
        ),
    );
    assert_eq!(error_code(&missing_exa), "bad_credential", "{missing_exa}");

    let missing_tavily = unix(
        &harness.socket,
        &post(
            "/v1/egress/tavily/search",
            Some("planloopd"),
            "x-unused: 1",
            tavily_body,
        ),
    );
    assert_eq!(
        error_code(&missing_tavily),
        "bad_credential",
        "{missing_tavily}"
    );

    let missing_brave = unix(
        &harness.socket,
        &get(
            "/v1/egress/brave/res/v1/web/search?q=tide&count=2",
            Some("planloopd"),
            "x-unused: 1",
        ),
    );
    assert_eq!(
        error_code(&missing_brave),
        "bad_credential",
        "{missing_brave}"
    );

    let denied_client = unix(
        &harness.socket,
        &post(
            "/v1/egress/tavily/search",
            Some("openai-only"),
            &format!("Authorization: Bearer {TAVILY_PLACEHOLDER}"),
            tavily_body,
        ),
    );
    assert_eq!(
        error_code(&denied_client),
        "provider_not_allowed",
        "{denied_client}"
    );

    let wrong_brave = unix(
        &harness.socket,
        &get(
            "/v1/egress/brave/res/v1/web/search?q=tide&count=2",
            Some("planloopd"),
            "X-Subscription-Token: wrong-token",
        ),
    );
    assert_eq!(error_code(&wrong_brave), "bad_credential", "{wrong_brave}");

    let post_brave = unix(
        &harness.socket,
        &post(
            "/v1/egress/brave/res/v1/web/search?q=tide&count=2",
            Some("planloopd"),
            &format!("X-Subscription-Token: {BRAVE_PLACEHOLDER}"),
            "{}",
        ),
    );
    assert_eq!(error_code(&post_brave), "path_not_allowed", "{post_brave}");

    let get_tavily = unix(
        &harness.socket,
        &get(
            "/v1/egress/tavily/search",
            Some("planloopd"),
            &format!("Authorization: Bearer {TAVILY_PLACEHOLDER}"),
        ),
    );
    assert_eq!(error_code(&get_tavily), "path_not_allowed", "{get_tavily}");

    let unconfigured = start(
        policy(),
        "OPENAI_API_KEY=\nANTHROPIC_API_KEY=\nGROQ_API_KEY=\nOPENROUTER_API_KEY=\nGEMINI_API_KEY=\nTAVILY_API_KEY=\nEXA_API_KEY=\nBRAVE_SEARCH_API_KEY=\nXAI_API_KEY=\n",
    )
    .unwrap();
    for (request, provider) in [
        (
            post(
                "/v1/egress/tavily/search",
                Some("planloopd"),
                &format!("Authorization: Bearer {TAVILY_PLACEHOLDER}"),
                tavily_body,
            ),
            "tavily",
        ),
        (
            post(
                "/v1/egress/exa/search",
                Some("planloopd"),
                &format!("x-api-key: {EXA_PLACEHOLDER}"),
                exa_body,
            ),
            "exa",
        ),
        (
            get(
                "/v1/egress/brave/res/v1/web/search?q=tide&count=2",
                Some("planloopd"),
                &format!("X-Subscription-Token: {BRAVE_PLACEHOLDER}"),
            ),
            "brave",
        ),
    ] {
        let response = unix(&unconfigured.socket, &request);
        assert_eq!(status_of(&response), 403, "{provider}: {response}");
        assert_eq!(error_code(&response), "no_upstream_key", "{provider}");
        let value: serde_json::Value = serde_json::from_str(body_of(&response)).unwrap();
        assert_eq!(value["error"]["type"], "egress_denied");
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains(provider), "{message}");
        assert!(!message.contains(TAVILY_KEY));
        assert!(!message.contains(EXA_KEY));
        assert!(!message.contains(BRAVE_KEY));
        no_secret(&response);
    }
}

fn cost_usd_of(line: &str) -> Option<f64> {
    let value: serde_json::Value = serde_json::from_str(line).unwrap();
    value.get("cost_usd").and_then(|cost| cost.as_f64())
}

#[test]
fn reported_cost_counts_and_a_missing_cost_does_not() {
    let harness = start(policy(), &secrets(false, false)).unwrap();
    let auth = format!("Authorization: Bearer {OPENROUTER_PLACEHOLDER}");
    let body = r#"{"model":"qwen/qwen3.5-9b","messages":[]}"#;

    // $0.0000077 rounds to 8 micro-dollars. The cap is $0.00001 (10 micros),
    // so the third call is denied. The same tokens with no reported cost
    // used to be audited at $0.00174 and would have denied the second call.
    let reported = spawn_mock(json_ok(
        r#"{"prompt_tokens":16,"completion_tokens":20,"cost":0.0000077}"#,
    ));
    arm(&harness, &reported);
    let request = post(
        "/v1/egress/openrouter/v1/chat/completions",
        Some("or-reported"),
        &auth,
        body,
    );
    assert_eq!(status_of(&unix(&harness.socket, &request)), 200);
    assert_eq!(status_of(&unix(&harness.socket, &request)), 200);
    let capped = unix(&harness.socket, &request);
    assert_eq!(status_of(&capped), 429, "{capped}");
    assert_eq!(error_code(&capped), "daily_cost");
    let hits = reported.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 2, "the capped call must not be forwarded");
    for hit in &hits {
        assert!(hit.contains(body), "{hit}");
        assert!(!hit.contains("include"), "{hit}");
    }

    // Same cap, no usage.cost. Both calls are allowed and cost_usd is absent.
    let missing = spawn_mock(json_ok(r#"{"prompt_tokens":16,"completion_tokens":20}"#));
    arm(&harness, &missing);
    let request = post(
        "/v1/egress/openrouter/v1/chat/completions",
        Some("or-missing"),
        &auth,
        body,
    );
    assert_eq!(status_of(&unix(&harness.socket, &request)), 200);
    assert_eq!(status_of(&unix(&harness.socket, &request)), 200);

    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"usage\":{\"prompt_tokens\":16,\"completion_tokens\":20,\"cost\":0.0000077}}\n\ndata: [DONE]\n\n";
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
        sse.len()
    );
    let stream = spawn_mock(raw.into_bytes());
    arm(&harness, &stream);
    let streamed = unix(
        &harness.socket,
        &post(
            "/v1/egress/openrouter/v1/chat/completions",
            Some("or-stream"),
            &auth,
            r#"{"model":"qwen/qwen3.5-9b","stream":true}"#,
        ),
    );
    assert_eq!(status_of(&streamed), 200, "{streamed}");
    assert!(body_of(&streamed).contains("0.0000077"), "{streamed}");
    let hit = stream.hits.lock().unwrap().pop().unwrap();
    let sent: serde_json::Value =
        serde_json::from_str(hit.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(sent["stream"], true);
    assert_eq!(sent["stream_options"]["include_usage"], true, "{hit}");

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    no_secret(&audit);
    let mut reported_costs = Vec::new();
    let mut missing_costs = Vec::new();
    let mut stream_costs = Vec::new();
    for line in audit.lines() {
        if line.contains("\"client\":\"or-reported\"") && line.contains("\"decision\":\"allow\"") {
            reported_costs.push(cost_usd_of(line));
        }
        if line.contains("\"client\":\"or-missing\"") {
            assert!(
                !line.contains("cost_usd"),
                "unreported cost must be absent: {line}"
            );
            missing_costs.push(line);
        }
        if line.contains("\"client\":\"or-stream\"") && line.contains("\"decision\":\"allow\"") {
            stream_costs.push(cost_usd_of(line));
        }
    }
    assert_eq!(reported_costs.len(), 2, "{audit}");
    for cost in &reported_costs {
        let cost = cost.expect("reported cost");
        assert!((cost - 0.000008).abs() < 1e-12, "{cost}");
    }
    assert_eq!(missing_costs.len(), 2, "{audit}");
    assert_eq!(stream_costs, vec![Some(0.000008)]);

    let stored = std::fs::read_to_string(harness.state.join("egress-usage.json")).unwrap();
    let file: exeat_core::egress::UsageFile = serde_json::from_str(&stored).unwrap();
    let day = file.days.values().next().unwrap();
    assert_eq!(day.get("or-reported").unwrap().cost_micros, 16);
    assert_eq!(day.get("or-missing").unwrap().cost_micros, 0);
    assert_eq!(day.get("or-missing").unwrap().input_tokens, 32);
    assert_eq!(day.get("or-stream").unwrap().cost_micros, 8);
}

#[test]
fn startup_warns_when_a_dollar_cap_does_not_limit_spend() {
    let harness = start(policy(), &secrets(false, false)).unwrap();
    let warnings = harness.ctx.warnings.lock().unwrap().clone();
    let text = warnings.join("\n");
    assert!(
        text.contains("planloopd") && text.contains("only daily_token_cap is"),
        "{text}"
    );
    assert!(
        text.contains("costly") && text.contains("No dollar limit is enforced"),
        "{text}"
    );
    let health = unix(
        &harness.socket,
        "GET /v1/health HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&health), 200, "{health}");
    let body = body_of(&health);
    assert!(body.contains("No dollar limit is enforced"), "{body}");
    assert!(body.contains("only daily_token_cap is"), "{body}");
}

#[test]
fn a_body_without_usage_is_audited_and_does_not_move_the_token_cap() {
    let mock = spawn_mock(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}"
            .to_vec(),
    );
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let request = post(
        "/v1/egress/openai/v1/chat/completions",
        Some("tiny"),
        &openai_auth(),
        r#"{"model":"gpt-4o-mini"}"#,
    );
    assert_eq!(status_of(&unix(&harness.socket, &request)), 200);
    assert_eq!(status_of(&unix(&harness.socket, &request)), 200);
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    let flagged: Vec<_> = audit
        .lines()
        .filter(|line| line.contains("\"client\":\"tiny\"") && line.contains("usage_missing"))
        .collect();
    assert_eq!(flagged.len(), 2, "{audit}");
    let stored = std::fs::read_to_string(harness.state.join("egress-usage.json")).unwrap();
    let file: exeat_core::egress::UsageFile = serde_json::from_str(&stored).unwrap();
    let tiny = file
        .days
        .values()
        .find_map(|clients| clients.get("tiny"))
        .unwrap();
    assert_eq!(tiny.input_tokens, 0);
    assert_eq!(tiny.output_tokens, 0);
    assert_eq!(tiny.cost_micros, 0);
}

#[test]
fn a_client_that_leaves_mid_stream_still_counts_the_final_usage_chunk() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (partial_tx, partial_rx) = mpsc::channel();
    let (gone_tx, gone_rx) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        let mut sock = listener.accept().unwrap().0;
        let _ = read_upstream_request(&mut sock);
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sock.write_all(head.as_bytes()).unwrap();
        sock.write_all(b"data: EARLY\n\n").unwrap();
        sock.flush().unwrap();
        partial_tx.send(()).unwrap();
        let _ = gone_rx.recv_timeout(Duration::from_secs(3));
        let rest = "data: {\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":8,\"cost\":0.0000077}}\n\ndata: [DONE]\n\n";
        let _ = sock.write_all(rest.as_bytes());
        let _ = sock.flush();
    });

    let harness = start(policy(), &secrets(false, false)).unwrap();
    set_upstream_for_tests(&harness.ctx, &format!("http://{addr}")).unwrap();
    let mut client = std::os::unix::net::UnixStream::connect(&harness.socket).unwrap();
    let request = post(
        "/v1/egress/openrouter/v1/chat/completions",
        Some("or-stream"),
        &format!("Authorization: Bearer {OPENROUTER_PLACEHOLDER}"),
        r#"{"model":"qwen/qwen3.5-9b","stream":true}"#,
    );
    client.write_all(request.as_bytes()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    partial_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let mut got = Vec::new();
    let mut tmp = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !got.windows(5).any(|w| w == b"EARLY") {
        match client.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    assert!(
        got.windows(5).any(|w| w == b"EARLY"),
        "first chunk was not delivered: {}",
        String::from_utf8_lossy(&got)
    );
    drop(client);
    gone_tx.send(()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let audit = loop {
        let text = std::fs::read_to_string(&harness.audit_path).unwrap_or_default();
        if text.contains("\"input_tokens\":9") {
            break text;
        }
        if Instant::now() > deadline {
            panic!("final usage chunk was not counted after the client left: {text}");
        }
        std::thread::sleep(Duration::from_millis(30));
    };
    assert!(audit.contains("\"output_tokens\":8"), "{audit}");
    assert!(audit.contains("\"client\":\"or-stream\""), "{audit}");
    assert!(!audit.contains("usage_missing"), "{audit}");
}

#[test]
fn an_explicit_include_usage_false_is_forced_on() {
    let sse = "data: [DONE]\n\n";
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
        sse.len()
    );
    let mock = spawn_mock(raw.into_bytes());
    let harness = start(policy(), &secrets(false, false)).unwrap();
    arm(&harness, &mock);
    let response = unix(
        &harness.socket,
        &post(
            "/v1/egress/openai/v1/chat/completions",
            Some("tiny"),
            &openai_auth(),
            r#"{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":false}}"#,
        ),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    let hit = mock.hits.lock().unwrap().pop().unwrap();
    let sent: serde_json::Value =
        serde_json::from_str(hit.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(sent["stream_options"]["include_usage"], true, "{hit}");
}

#[test]
fn a_keepalive_upstream_stops_draining_at_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (partial_tx, partial_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut sock = listener.accept().unwrap().0;
        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = read_upstream_request(&mut sock);
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sock.write_all(head.as_bytes()).unwrap();
        sock.write_all(b"data: EARLY\n\n").unwrap();
        sock.flush().unwrap();
        let _ = partial_tx.send(());
        // A byte every few seconds, and no end. A per-read timeout would
        // reset on each of these and keep the drain open.
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(90) {
            std::thread::sleep(Duration::from_secs(2));
            if sock.write_all(b": ka\n\n").is_err() || sock.flush().is_err() {
                break;
            }
        }
    });

    let harness = start(policy(), &secrets(false, false)).unwrap();
    set_upstream_for_tests(&harness.ctx, &format!("http://{addr}")).unwrap();
    let mut client = std::os::unix::net::UnixStream::connect(&harness.socket).unwrap();
    let request = post(
        "/v1/egress/openai/v1/chat/completions",
        Some("tiny"),
        &openai_auth(),
        r#"{"model":"gpt-4o","stream":true}"#,
    );
    client.write_all(request.as_bytes()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    partial_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let mut got = Vec::new();
    let mut tmp = [0u8; 2048];
    let saw = Instant::now() + Duration::from_secs(3);
    while Instant::now() < saw && !got.windows(5).any(|w| w == b"EARLY") {
        match client.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    assert!(
        got.windows(5).any(|w| w == b"EARLY"),
        "first chunk was not delivered: {}",
        String::from_utf8_lossy(&got)
    );
    drop(client);
    let dropped = Instant::now();
    let give_up = dropped + Duration::from_secs(45);
    let audit = loop {
        let text = std::fs::read_to_string(&harness.audit_path).unwrap_or_default();
        if text.contains("\"client\":\"tiny\"") && text.contains("usage_missing") {
            break text;
        }
        if Instant::now() > give_up {
            panic!(
                "drain did not stop near 30s (elapsed {:?}): {text}",
                dropped.elapsed()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let elapsed = dropped.elapsed();
    assert!(
        elapsed >= Duration::from_secs(25),
        "drain stopped too early: {elapsed:?}\n{audit}"
    );
    assert!(
        elapsed <= Duration::from_secs(40),
        "drain ran past the 30s deadline: {elapsed:?}\n{audit}"
    );
}

fn api(method: &str, path: &str, body: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn json_of(response: &str) -> serde_json::Value {
    serde_json::from_str(body_of(response)).unwrap_or(serde_json::Value::Null)
}

#[test]
fn the_daily_limit_can_be_read_changed_and_raised_for_today_without_a_restart() {
    let usage = r#"{"prompt_tokens":4,"completion_tokens":1}"#;
    let mock = spawn_mock(json_ok(usage));
    let dir = std::env::temp_dir().join(format!(
        "exeat-egress-limit-{}-{}",
        std::process::id(),
        exeat_core::policy::random_token(4).unwrap()
    ));
    let first = start_in(&dir, policy(), &secrets(false, false)).unwrap();
    arm(&first, &mock);
    let call = post(
        "/v1/egress/openai/v1/responses",
        Some("tiny"),
        &openai_auth(),
        r#"{"model":"gpt-4o-mini"}"#,
    );
    assert_eq!(status_of(&unix(&first.socket, &call)), 200);
    let limited = unix(&first.socket, &call);
    assert_eq!(status_of(&limited), 429, "{limited}");

    // Today's use, split by model, with the policy's limit.
    let read = unix(&first.socket, &api("GET", "/v1/usage", ""));
    assert_eq!(status_of(&read), 200, "{read}");
    let v = json_of(&read);
    let tiny = &v["clients"]["tiny"];
    assert_eq!(tiny["tokens"], 5);
    assert_eq!(tiny["limit"], 5);
    assert_eq!(tiny["policy_limit"], 5);
    assert_eq!(tiny["raised_today"], 0);
    assert_eq!(tiny["models"]["gpt-4o-mini"]["input_tokens"], 4);
    assert_eq!(tiny["models"]["gpt-4o-mini"]["output_tokens"], 1);
    assert_eq!(v["clients"]["planloopd"]["limit"], 2_000_000);
    assert!(at_local_midnight(v["resets_at"].as_str().unwrap()));

    // Raised for today: the next call goes through at once.
    let raised = unix(
        &first.socket,
        &api(
            "POST",
            "/v1/usage/raise",
            r#"{"client":"tiny","tokens":10000}"#,
        ),
    );
    assert_eq!(status_of(&raised), 200, "{raised}");
    assert_eq!(json_of(&raised)["clients"]["tiny"]["limit"], 10_005);
    assert_eq!(json_of(&raised)["clients"]["tiny"]["raised_today"], 10_000);
    assert_eq!(status_of(&unix(&first.socket, &call)), 200);

    // Out of range and unknown clients are refused and change nothing.
    for (body, status) in [
        (r#"{"client":"tiny","daily_tokens":5}"#, 400),
        (r#"{"client":"tiny","daily_tokens":2000000000}"#, 400),
        (r#"{"client":"nobody","daily_tokens":20000}"#, 404),
        (r#"{"client":"tiny","daily_tokens":"lots"}"#, 400),
    ] {
        let r = unix(&first.socket, &api("PUT", "/v1/usage/limit", body));
        assert_eq!(status_of(&r), status, "{body}: {r}");
    }

    // A limit for every day replaces the policy's and survives a restart.
    let set = unix(
        &first.socket,
        &api(
            "PUT",
            "/v1/usage/limit",
            r#"{"client":"tiny","daily_tokens":20000}"#,
        ),
    );
    assert_eq!(status_of(&set), 200, "{set}");
    assert_eq!(json_of(&set)["clients"]["tiny"]["daily_limit"], 20_000);
    assert_eq!(json_of(&set)["clients"]["tiny"]["limit"], 30_000);
    drop(first);
    std::thread::sleep(Duration::from_millis(80));
    let second = start_in(&dir, policy(), &secrets(false, false)).unwrap();
    arm(&second, &mock);
    let v = json_of(&unix(&second.socket, &api("GET", "/v1/usage", "")));
    assert_eq!(v["clients"]["tiny"]["daily_limit"], 20_000);
    assert_eq!(v["clients"]["tiny"]["tokens"], 10);
    assert_eq!(status_of(&unix(&second.socket, &call)), 200);

    // Back to the policy's limit (today's raise stays for today).
    let back = unix(
        &second.socket,
        &api(
            "PUT",
            "/v1/usage/limit",
            r#"{"client":"tiny","daily_tokens":null}"#,
        ),
    );
    assert_eq!(json_of(&back)["clients"]["tiny"]["daily_limit"], 5);
    assert_eq!(json_of(&back)["clients"]["tiny"]["limit"], 10_005);
    let file = std::fs::read_to_string(dir.join("egress-limits.json")).unwrap();
    assert!(!file.contains("daily_token_cap"), "{file}");
}

#[test]
fn the_usage_routes_are_not_on_the_sandbox_control_api() {
    let harness = start(policy(), &secrets(false, false)).unwrap();
    let r = tcp(
        harness.sandbox,
        &api("POST", "/v1/usage/raise", r#"{"tokens":10000}"#),
    );
    assert_eq!(status_of(&r), 404, "{r}");
}

/// The daily counts start again at midnight on this computer's clock (#72).
fn at_local_midnight(resets_at: &str) -> bool {
    use chrono::Timelike;
    let t = chrono::DateTime::parse_from_rfc3339(resets_at)
        .unwrap()
        .with_timezone(&chrono::Local);
    t > chrono::Local::now() && t.hour() == 0 && t.minute() == 0
}

/// #81: a policy whose client lacks a service gets it from the host API, at once, with the file
/// left alone. A service the policy denies stays out.
#[test]
fn a_service_and_its_models_are_allowed_beside_the_policy() {
    const OLDER: &str = "version: 1\ndefault: deny\nhosts:\n  - host: api.exa.ai\n    action: deny\nclients:\n  skipperd:\n    providers: [openai]\n    models: [\"gpt-*\"]\nsecrets:\n  - id: tavily\n    env: TAVILY_API_KEY\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.tavily.com]\n    optional: true\n";
    let harness = start(OLDER, &format!("TAVILY_API_KEY={TAVILY_KEY}\n")).expect("harness");
    let mock = spawn_mock(json_ok("{}"));
    arm(&harness, &mock);
    let search = || {
        unix(
            &harness.socket,
            &post(
                "/v1/egress/tavily/search",
                Some("planloopd"),
                &format!("Authorization: Bearer {TAVILY_PLACEHOLDER}"),
                r#"{"query":"tide"}"#,
            ),
        )
    };
    assert_eq!(error_code(&search()), "provider_not_allowed");

    let add = |client: &str, body: &str| {
        unix(
            &harness.socket,
            &format!(
                "POST /v1/access/clients/{client} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    };
    assert_eq!(status_of(&add("nobody", "{}")), 404);
    assert_eq!(
        status_of(&add("planloopd", r#"{"providers":["azure"]}"#)),
        400
    );
    assert_eq!(status_of(&add("planloopd", r#"{"models":["a b"]}"#)), 400);
    let added = add(
        "planloopd",
        r#"{"providers":["tavily","exa","openai"],"models":["gpt-*","claude-*"]}"#,
    );
    assert_eq!(status_of(&added), 200, "{added}");
    let v: serde_json::Value = serde_json::from_str(body_of(&added)).unwrap();
    assert_eq!(v["refused"], serde_json::json!(["exa"]));
    let client = &v["clients"]["planloopd"];
    assert_eq!(client["providers"], serde_json::json!(["openai", "tavily"]));
    assert_eq!(client["models"], serde_json::json!(["gpt-*", "claude-*"]));
    assert_eq!(client["blocked"], serde_json::json!(["exa"]));
    assert_eq!(
        client["added"],
        serde_json::json!({"providers": ["tavily"], "models": ["claude-*"]}),
        "only what the policy lacks is kept"
    );
    assert_eq!(status_of(&search()), 200);

    let cleared = unix(
        &harness.socket,
        "DELETE /v1/access/clients/planloopd HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status_of(&cleared), 200);
    assert_eq!(error_code(&search()), "provider_not_allowed");
}
