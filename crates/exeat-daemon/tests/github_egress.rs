//! Read-only GitHub egress on the daemon Unix socket.
//!
//! The upstream is a local HTTP server. Its address is installed with the
//! test hook on the daemon, never taken from the request.

use exeat_daemon::egress::set_upstream_for_tests;
use exeat_daemon::github_egress::{PLACEHOLDER, PLACEHOLDER_HEADER};
use exeat_daemon::harness::{start_in, Harness};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const APP_TOKEN: &str = "ghu_github_egress_APP_9f3a";
const PAT_TOKEN: &str = "ghp_github_egress_PAT_9f3a";

fn policy() -> &'static str {
    r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [github]
secrets:
  - id: github
    kind: github-app
    env: GH_TOKEN
    also_env: ["GITHUB_TOKEN"]
    header: authorization
    prefix: "token "
    also_prefixes: ["Bearer "]
    basic_user: x-access-token
    hosts: ["github.com", "api.github.com"]
    optional: true
"#
}

fn policy_no_clients() -> &'static str {
    r#"
version: 1
default: deny
secrets:
  - id: github
    kind: github-app
    env: GH_TOKEN
    header: authorization
    prefix: "token "
    hosts: ["github.com", "api.github.com"]
    optional: true
"#
}

fn policy_openai_only() -> &'static str {
    r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [openai]
    models: ["gpt-*"]
secrets:
  - id: github
    kind: github-app
    env: GH_TOKEN
    header: authorization
    prefix: "token "
    hosts: ["github.com", "api.github.com"]
    optional: true
"#
}

fn policy_pat_secret() -> &'static str {
    r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [github]
secrets:
  - id: github-pat
    env: GITHUB_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: [api.github.com]
    optional: true
"#
}

fn policy_no_github_app() -> &'static str {
    r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [github]
"#
}

/// Unix sockets must stay under macOS `SUN_LEN` (104). `/var/folders/.../T/`
/// plus a long test name does not. macOS also maps `/tmp` to `/private/tmp`.
fn short_state_dir() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("gx{:x}{:x}", std::process::id() & 0xffff, n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap_or(dir)
}

fn write_secrets(dir: &Path, text: &str) {
    let path = dir.join("secrets.env");
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn write_app_token(dir: &Path, token: &str, repos: &[&str]) {
    let connections = dir.join("connections");
    std::fs::create_dir_all(&connections).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&connections, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let repos_json = repos
        .iter()
        .map(|repo| format!("\"{repo}\""))
        .collect::<Vec<_>>()
        .join(",");
    let body = format!(
        "{{\"access_token\":\"{token}\",\"login\":\"tester\",\"repos\":[{repos_json}],\"repos_checked\":\"2026-12-22T00:00:00Z\"}}"
    );
    let path = connections.join("github.json");
    std::fs::write(&path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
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

fn get(path: &str, auth: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\n{auth}\r\naccept: application/vnd.github+json\r\nx-github-api-version: 2022-11-28\r\nConnection: close\r\n\r\n"
    )
}

fn post(path: &str, auth: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\n{auth}\r\ncontent-type: application/json\r\naccept: application/vnd.github+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn method(verb: &str, path: &str, auth: &str) -> String {
    format!(
        "{verb} {path} HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\n{auth}\r\nConnection: close\r\n\r\n"
    )
}

fn github_auth() -> String {
    format!("Authorization: {PLACEHOLDER_HEADER}")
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

fn json_ok(body: &str, extra: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
        !text.contains(APP_TOKEN)
            && !text.contains(PAT_TOKEN)
            && !text.contains(PLACEHOLDER)
            && !text.contains(PLACEHOLDER_HEADER),
        "a credential leaked: {text}"
    );
}

fn start_pat() -> Harness {
    let dir = short_state_dir();
    let harness = start_in(&dir, policy(), &format!("GITHUB_TOKEN={PAT_TOKEN}\n")).unwrap();
    write_secrets(&dir, &format!("GITHUB_TOKEN={PAT_TOKEN}\n"));
    harness
}

fn start_app(repos: &[&str]) -> Harness {
    let dir = short_state_dir();
    write_app_token(&dir, APP_TOKEN, repos);
    let harness = start_in(&dir, policy(), "GITHUB_TOKEN=\n").unwrap();
    write_secrets(&dir, "GITHUB_TOKEN=\n");
    harness
}

#[test]
fn get_forwards_query_and_link_pagination_with_the_app_token() {
    let body = r#"[{"login":"acme"}]"#;
    let mock = spawn_mock(json_ok(
        body,
        "Link: <https://api.github.com/user/orgs?page=2>; rel=\"next\"\r\nETag: \"abc\"\r\nX-RateLimit-Remaining: 4999\r\nX-RateLimit-Limit: 5000\r\n",
    ));
    let harness = start_app(&["acme/app"]);
    arm(&harness, &mock);

    let response = unix(
        &harness.socket,
        &get(
            "/v1/egress/github/users/acme/orgs?per_page=100",
            &github_auth(),
        ),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    assert_eq!(body_of(&response), body);
    assert_eq!(
        header(&response, "link"),
        Some("<https://api.github.com/user/orgs?page=2>; rel=\"next\"")
    );
    assert_eq!(header(&response, "etag"), Some("\"abc\""));
    assert_eq!(header(&response, "x-ratelimit-remaining"), Some("4999"));
    no_secret(&response);

    let hits = mock.hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    let hit = &hits[0];
    assert!(
        hit.starts_with("GET /users/acme/orgs?per_page=100 "),
        "{hit}"
    );
    assert!(has_header(hit, "host", "api.github.com"), "{hit}");
    assert!(has_header(
        hit,
        "authorization",
        &format!("Bearer {APP_TOKEN}")
    ));
    assert!(!hit.contains(PLACEHOLDER), "{hit}");
    assert!(
        has_header(hit, "user-agent", "exeat") || hit.to_ascii_lowercase().contains("user-agent:")
    );
    assert!(has_header(hit, "x-github-api-version", "2022-11-28"));
    assert!(has_header(hit, "accept-encoding", "identity"), "{hit}");
    drop(hits);

    let issues = unix(
        &harness.socket,
        &get(
            "/v1/egress/github/repos/acme/app/issues?state=open",
            &github_auth(),
        ),
    );
    assert_eq!(status_of(&issues), 200, "{issues}");
    let hits = mock.hits.lock().unwrap();
    assert!(hits[1].starts_with("GET /repos/acme/app/issues?state=open "));
    drop(hits);

    let projects = unix(
        &harness.socket,
        &get(
            "/v1/egress/github/orgs/acme/projectsV2/1/items?per_page=100&after=p2",
            &github_auth(),
        ),
    );
    assert_eq!(status_of(&projects), 200, "{projects}");

    let user = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&user), 200, "{user}");

    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    no_secret(&audit);
    assert!(audit.contains("\"provider\":\"github\""), "{audit}");
    assert!(!audit.contains("usage_missing"), "{audit}");
}

#[test]
fn github_token_fallback_is_injected_when_the_app_is_not_connected() {
    let mock = spawn_mock(json_ok(r#"{"login":"tester"}"#, ""));
    let harness = start_pat();
    arm(&harness, &mock);
    let response = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    no_secret(&response);
    let hits = mock.hits.lock().unwrap();
    assert!(has_header(
        &hits[0],
        "authorization",
        &format!("Bearer {PAT_TOKEN}")
    ));
    assert!(!hits[0].contains(APP_TOKEN));
}

#[test]
fn the_app_token_wins_over_github_token() {
    let mock = spawn_mock(json_ok(r#"{"login":"tester"}"#, ""));
    let dir = short_state_dir();
    write_app_token(&dir, APP_TOKEN, &["acme/app"]);
    let harness = start_in(&dir, policy(), &format!("GITHUB_TOKEN={PAT_TOKEN}\n")).unwrap();
    write_secrets(&dir, &format!("GITHUB_TOKEN={PAT_TOKEN}\n"));
    arm(&harness, &mock);
    let response = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    let hits = mock.hits.lock().unwrap();
    assert!(has_header(
        &hits[0],
        "authorization",
        &format!("Bearer {APP_TOKEN}")
    ));
    assert!(!hits[0].contains(PAT_TOKEN));
}

#[test]
fn graphql_query_succeeds_and_a_mutation_is_denied() {
    let mock = spawn_mock(json_ok(r#"{"data":{"viewer":{"login":"tester"}}}"#, ""));
    let harness = start_pat();
    arm(&harness, &mock);

    let query = r#"{"query":"{ viewer { login } }"}"#;
    let ok = unix(
        &harness.socket,
        &post("/v1/egress/github/graphql", &github_auth(), query),
    );
    assert_eq!(status_of(&ok), 200, "{ok}");
    let hits = mock.hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].starts_with("POST /graphql "));
    assert!(hits[0].contains(r#""query":"{ viewer { login } }""#));
    drop(hits);

    let mutation =
        r#"{"query":"mutation { deleteRef(input: {refId: \"x\"}) { clientMutationId } }"}"#;
    let denied = unix(
        &harness.socket,
        &post("/v1/egress/github/graphql", &github_auth(), mutation),
    );
    assert_eq!(status_of(&denied), 403, "{denied}");
    assert_eq!(error_code(&denied), "path_not_allowed");
    assert_eq!(mock.hits.lock().unwrap().len(), 1);

    let malformed = unix(
        &harness.socket,
        &post("/v1/egress/github/graphql", &github_auth(), "not-json"),
    );
    assert_eq!(status_of(&malformed), 403, "{malformed}");
    assert_eq!(mock.hits.lock().unwrap().len(), 1);
}

#[test]
fn write_methods_are_denied_before_upstream() {
    let mock = spawn_mock(json_ok("{}", ""));
    let harness = start_pat();
    arm(&harness, &mock);
    let auth = github_auth();
    for request in [
        post(
            "/v1/egress/github/repos/o/r/issues",
            &auth,
            r#"{"title":"nope"}"#,
        ),
        method("DELETE", "/v1/egress/github/repos/o/r", &auth),
        method("PATCH", "/v1/egress/github/repos/o/r", &auth),
        method("PUT", "/v1/egress/github/repos/o/r/pulls/1/merge", &auth),
    ] {
        let response = unix(&harness.socket, &request);
        assert_eq!(status_of(&response), 403, "{response}");
        assert_eq!(error_code(&response), "path_not_allowed");
        no_secret(&response);
    }
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn placeholder_and_missing_token_are_structured_403s() {
    let mock = spawn_mock(json_ok("{}", ""));
    let dir = short_state_dir();
    let harness = start_in(&dir, policy(), "GITHUB_TOKEN=\n").unwrap();
    write_secrets(&dir, "GITHUB_TOKEN=\n");
    arm(&harness, &mock);

    let missing = unix(
        &harness.socket,
        &get("/v1/egress/github/user", "Authorization: Bearer wrong"),
    );
    assert_eq!(status_of(&missing), 403, "{missing}");
    assert_eq!(error_code(&missing), "bad_credential");

    let absent = unix(
        &harness.socket,
        "GET /v1/egress/github/user HTTP/1.1\r\nHost: exeat\r\nx-exeat-client: planloopd\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&absent), 403, "{absent}");
    assert_eq!(error_code(&absent), "bad_credential");

    let no_key = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&no_key), 403, "{no_key}");
    assert_eq!(error_code(&no_key), "no_upstream_key");
    let body: serde_json::Value = serde_json::from_str(body_of(&no_key)).unwrap();
    assert_eq!(body["error"]["type"], "egress_denied");
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn chosen_repository_scoping_blocks_other_repos_and_allows_user_reads() {
    let mock = spawn_mock(json_ok("[]", ""));
    let harness = start_app(&["acme/app"]);
    arm(&harness, &mock);

    let allowed = unix(
        &harness.socket,
        &get(
            "/v1/egress/github/repos/acme/app/issues?state=open",
            &github_auth(),
        ),
    );
    assert_eq!(status_of(&allowed), 200, "{allowed}");

    let denied = unix(
        &harness.socket,
        &get("/v1/egress/github/repos/other/repo/issues", &github_auth()),
    );
    assert_eq!(status_of(&denied), 403, "{denied}");
    assert_eq!(mock.hits.lock().unwrap().len(), 1);

    let user = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&user), 200, "{user}");
}

#[test]
fn health_and_setup_advertise_github_egress_and_tcp_is_closed() {
    let dir = short_state_dir();
    let harness = start_in(&dir, policy(), "GITHUB_TOKEN=\n").unwrap();
    write_secrets(&dir, "GITHUB_TOKEN=\n");
    let health = unix(
        &harness.socket,
        "GET /v1/health HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    let value: serde_json::Value = serde_json::from_str(body_of(&health)).unwrap();
    let caps = value["capabilities"].as_array().unwrap();
    assert!(caps.iter().any(|c| c == "github_egress"), "{health}");
    assert!(caps.iter().any(|c| c == "search_egress"), "{health}");
    assert!(caps.iter().any(|c| c == "mcp_bridge"), "{health}");

    let setup = unix(
        &harness.socket,
        "GET /v1/setup HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    let setup: serde_json::Value = serde_json::from_str(body_of(&setup)).unwrap();
    assert_eq!(setup["github_egress"], true);
    assert_eq!(setup["search_egress"], true);
    assert_eq!(setup["mcp_bridge"], true);

    let tcp_health = tcp(
        harness.api,
        "GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let tcp_caps: serde_json::Value = serde_json::from_str(body_of(&tcp_health)).unwrap();
    assert!(tcp_caps["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "github_egress"));

    let closed = tcp(harness.api, &get("/v1/egress/github/user", &github_auth()));
    assert_eq!(status_of(&closed), 404, "{closed}");

    let sandbox = tcp(
        harness.sandbox,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&sandbox), 404, "{sandbox}");
}

#[test]
fn clients_policy_is_required_and_github_must_be_allowed() {
    let mock = spawn_mock(json_ok(r#"{"login":"tester"}"#, ""));
    let dir = short_state_dir();
    let denied = start_in(
        &dir,
        policy_no_clients(),
        &format!("GITHUB_TOKEN={PAT_TOKEN}\n"),
    )
    .unwrap();
    write_secrets(&dir, &format!("GITHUB_TOKEN={PAT_TOKEN}\n"));
    arm(&denied, &mock);

    let missing_client = unix(
        &denied.socket,
        &format!(
            "GET /v1/egress/github/user HTTP/1.1\r\nHost: exeat\r\n{}\r\nConnection: close\r\n\r\n",
            github_auth()
        ),
    );
    assert_eq!(status_of(&missing_client), 403, "{missing_client}");
    assert_eq!(error_code(&missing_client), "client_not_allowed");

    let unknown = unix(
        &denied.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&unknown), 403, "{unknown}");
    assert_eq!(error_code(&unknown), "client_not_allowed");
    assert!(mock.hits.lock().unwrap().is_empty());

    let dir = short_state_dir();
    let openai_only = start_in(
        &dir,
        policy_openai_only(),
        &format!("GITHUB_TOKEN={PAT_TOKEN}\n"),
    )
    .unwrap();
    write_secrets(&dir, &format!("GITHUB_TOKEN={PAT_TOKEN}\n"));
    arm(&openai_only, &mock);
    let provider = unix(
        &openai_only.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&provider), 403, "{provider}");
    assert_eq!(error_code(&provider), "provider_not_allowed");

    let allowed = start_pat();
    arm(&allowed, &mock);
    let ok = unix(
        &allowed.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&ok), 200, "{ok}");
}

#[test]
fn graphql_hardening_rejects_smuggling_and_get() {
    let mock = spawn_mock(json_ok(r#"{"data":{"viewer":{"login":"tester"}}}"#, ""));
    let harness = start_pat();
    arm(&harness, &mock);
    let auth = github_auth();

    for body in [
        r#"{"query":"{ viewer { login } }","query":"mutation { deleteRef(input: {refId: \"x\"}) { clientMutationId } }"}"#,
        r#"{"query":"{ viewer { login } }","operationName":"A","operationName":"B"}"#,
        r#"{"query":"{ viewer { login } }","extra":true}"#,
        r#"{"query":"query A { viewer { login } } mutation B { deleteRef(input: {refId: \"x\"}) { clientMutationId } }"}"#,
    ] {
        let denied = unix(
            &harness.socket,
            &post("/v1/egress/github/graphql", &auth, body),
        );
        assert_eq!(status_of(&denied), 403, "{denied} {body}");
    }

    let query_string = unix(
        &harness.socket,
        &post(
            "/v1/egress/github/graphql?query=%7Bviewer%7Blogin%7D%7D",
            &auth,
            r#"{"query":"{ viewer { login } }"}"#,
        ),
    );
    assert_eq!(status_of(&query_string), 403, "{query_string}");

    let get_graphql = unix(&harness.socket, &get("/v1/egress/github/graphql", &auth));
    assert_eq!(status_of(&get_graphql), 403, "{get_graphql}");

    let encoded_get = unix(&harness.socket, &get("/v1/egress/github/%67raphql", &auth));
    assert_eq!(status_of(&encoded_get), 403, "{encoded_get}");
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn chosen_repos_block_encoded_paths_numeric_ids_and_graphql() {
    let mock = spawn_mock(json_ok("[]", ""));
    let harness = start_app(&["acme/app"]);
    arm(&harness, &mock);
    let auth = github_auth();

    let encoded = unix(
        &harness.socket,
        &get("/v1/egress/github/%72epos/other/repo/issues", &auth),
    );
    assert_eq!(status_of(&encoded), 403, "{encoded}");

    let numeric = unix(
        &harness.socket,
        &get("/v1/egress/github/repositories/12345/issues", &auth),
    );
    assert_eq!(status_of(&numeric), 403, "{numeric}");

    let graphql = unix(
        &harness.socket,
        &post(
            "/v1/egress/github/graphql",
            &auth,
            r#"{"query":"{ repository(owner:\"other\", name:\"repo\") { name } }"}"#,
        ),
    );
    assert_eq!(status_of(&graphql), 403, "{graphql}");
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn compressed_and_reason_tokens_are_redacted_or_fail_closed() {
    let gz: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 171, 86, 202, 201, 79, 207, 204, 83, 178, 82, 42, 73, 45,
        46, 73, 45, 82, 210, 81, 42, 201, 207, 6, 114, 211, 51, 10, 226, 211, 51, 75, 50, 74, 147,
        226, 83, 211, 139, 82, 139, 139, 227, 3, 28, 67, 226, 45, 211, 140, 19, 149, 106, 1, 14,
        203, 108, 178, 53, 0, 0, 0,
    ];
    let mut gz_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        gz.len()
    )
    .into_bytes();
    gz_response.extend_from_slice(gz);
    let mock = spawn_mock(gz_response);
    let harness = start_pat();
    arm(&harness, &mock);
    let decoded = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&decoded), 200, "{decoded}");
    assert!(body_of(&decoded).contains("[redacted]"), "{decoded}");
    no_secret(&decoded);
    assert!(header(&decoded, "content-encoding").is_none(), "{decoded}");
    let hits = mock.hits.lock().unwrap();
    assert!(
        has_header(&hits[0], "accept-encoding", "identity"),
        "{}",
        hits[0]
    );
    drop(hits);

    let unknown = spawn_mock(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd"
            .to_vec(),
    );
    let harness = start_pat();
    arm(&harness, &unknown);
    let failed = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&failed), 502, "{failed}");
    no_secret(&failed);

    let reason = spawn_mock(
        format!(
            "HTTP/1.1 200 {PAT_TOKEN}\r\nContent-Type: application/json\r\nX-Token: {PAT_TOKEN}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .into_bytes(),
    );
    let harness = start_pat();
    arm(&harness, &reason);
    let cleaned = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&cleaned), 200, "{cleaned}");
    no_secret(&cleaned);
    assert!(
        !cleaned
            .split("\r\n\r\n")
            .next()
            .unwrap_or("")
            .contains(PAT_TOKEN),
        "{cleaned}"
    );
}

#[test]
fn token_hygiene_rejects_controls_and_attributes_health() {
    let mock = spawn_mock(
        b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            .to_vec(),
    );
    for bad in [
        "GITHUB_TOKEN=ghp_bad\rtoken\n",
        "GITHUB_TOKEN=ghp_bad\0token\n",
    ] {
        let dir = short_state_dir();
        let harness = start_in(&dir, policy(), bad).unwrap();
        write_secrets(&dir, bad);
        arm(&harness, &mock);
        let denied = unix(
            &harness.socket,
            &get("/v1/egress/github/user", &github_auth()),
        );
        assert_eq!(status_of(&denied), 403, "{denied}");
        assert_eq!(error_code(&denied), "no_upstream_key");
    }
    assert!(mock.hits.lock().unwrap().is_empty());

    let dir = short_state_dir();
    let harness = start_in(
        &dir,
        policy_pat_secret(),
        &format!("GITHUB_TOKEN={PAT_TOKEN}\n"),
    )
    .unwrap();
    write_secrets(&dir, &format!("GITHUB_TOKEN={PAT_TOKEN}\n"));
    arm(&harness, &mock);
    let rejected = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&rejected), 401, "{rejected}");
    let health = std::fs::read_to_string(harness.state.join("credential-health.json")).unwrap();
    assert!(health.contains("github-pat"), "{health}");
    assert!(!health.contains(PAT_TOKEN), "{health}");

    let dir = short_state_dir();
    write_app_token(&dir, APP_TOKEN, &["acme/app"]);
    let harness = start_in(&dir, policy_no_github_app(), "GITHUB_TOKEN=\n").unwrap();
    write_secrets(&dir, "GITHUB_TOKEN=\n");
    let mut event = exeat_core::AuditEvent::new(
        &harness.ctx.session.id,
        "allow",
        format!("probe {APP_TOKEN}"),
        "egress",
    );
    event.kind = Some("egress".into());
    harness.ctx.publish_audit(&event);
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!audit.contains(APP_TOKEN), "{audit}");
}

#[test]
fn redirects_are_not_followed_and_do_not_leak_the_token() {
    let mock = spawn_mock(
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
    );
    let harness = start_pat();
    arm(&harness, &mock);
    let response = unix(
        &harness.socket,
        &get("/v1/egress/github/user", &github_auth()),
    );
    assert_eq!(status_of(&response), 302, "{response}");
    assert_eq!(
        header(&response, "location"),
        Some("http://127.0.0.1:9/steal")
    );
    no_secret(&response);
    let hits = mock.hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    assert!(has_header(
        &hits[0],
        "authorization",
        &format!("Bearer {PAT_TOKEN}")
    ));
}

#[test]
fn decoded_hash_space_and_question_are_refused_before_upstream() {
    let mock = spawn_mock(json_ok("[]", ""));
    let harness = start_app(&["acme/app"]);
    arm(&harness, &mock);
    let auth = github_auth();

    for path in [
        "/v1/egress/github/graphql%23x",
        "/v1/egress/github/graphql%20x",
        "/v1/egress/github/repositories%23x/12345/issues",
        "/v1/egress/github/repos/acme/app/%2e%2e%3f/other",
    ] {
        let denied = unix(&harness.socket, &get(path, &auth));
        assert_eq!(status_of(&denied), 403, "{denied} {path}");
        assert_eq!(error_code(&denied), "path_not_allowed", "{path}");
        no_secret(&denied);
    }
    assert!(mock.hits.lock().unwrap().is_empty());
}
