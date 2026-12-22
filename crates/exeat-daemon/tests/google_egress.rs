//! Gmail and Google Calendar egress on the daemon Unix socket.
//!
//! The upstream is a local HTTP server, installed with the test hook on the
//! daemon. The Google connection is a token file written before start.

use exeat_daemon::egress::set_upstream_for_tests;
use exeat_daemon::google_egress::{PLACEHOLDER, PLACEHOLDER_HEADER};
use exeat_daemon::harness::{start_in, Harness};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "ya29.google_egress_TOKEN_7c1e";
const REFRESH: &str = "1//google_egress_REFRESH_7c1e";
const MAIL: &str = "https://www.googleapis.com/auth/gmail.modify";
const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.events";

fn policy(providers: &str) -> String {
    format!("version: 1\ndefault: deny\nclients:\n  planloopd:\n    providers: [{providers}]\n")
}

fn short_state_dir() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("go{:x}{:x}", std::process::id() & 0xffff, n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap_or(dir)
}

fn write_connection(dir: &Path, scopes: &[&str]) {
    let connections = dir.join("connections");
    std::fs::create_dir_all(&connections).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&connections, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let stored = serde_json::json!({
        "access_token": TOKEN,
        "access_expires": "2099-01-01T00:00:00Z",
        "refresh_token": REFRESH,
        "email": "todd@example.com",
        "scopes": scopes,
    });
    let path = connections.join("google.json");
    std::fs::write(&path, stored.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(
        dir.join("google-oauth.json"),
        r#"{"client_id": "123-abc.apps.googleusercontent.com"}"#,
    )
    .unwrap();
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
            let req = read_request(&mut sock);
            recorded.lock().unwrap().push(req);
            let _ = sock.write_all(&response);
            let _ = sock.flush();
        }
    });
    Mock { addr, hits }
}

fn read_request(sock: &mut TcpStream) -> String {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = sock.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let len = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buf.len() >= end + len {
                break;
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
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

fn request(verb: &str, path: &str, auth: &str, body: &str) -> String {
    format!(
        "{verb} {path} HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\n{auth}\r\ncontent-type: application/json\r\nx-goog-user-project: someone-else\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn auth() -> String {
    format!("Authorization: {PLACEHOLDER_HEADER}")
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
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"]["code"].as_str().map(str::to_string))
        .unwrap_or_default()
}

fn json_ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn start(providers: &str, scopes: &[&str], mock: &Mock) -> Harness {
    let dir = short_state_dir();
    write_connection(&dir, scopes);
    let harness = start_in(&dir, &policy(providers), "").unwrap();
    set_upstream_for_tests(&harness.ctx, &format!("http://{}", mock.addr)).unwrap();
    harness
}

#[test]
fn gmail_read_injects_the_token_on_the_fixed_host() {
    let mock = spawn_mock(json_ok(&format!(
        "{{\"messages\":[{{\"id\":\"18c\"}}],\"echo\":\"{TOKEN}\"}}"
    )));
    let harness = start("google", &[MAIL, CALENDAR], &mock);
    let response = unix(
        &harness.socket,
        &request(
            "GET",
            "/v1/egress/google/gmail/messages?q=from%3Aann&maxResults=5",
            &auth(),
            "",
        ),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    assert!(response.contains("\"18c\""));
    assert!(!response.contains(TOKEN), "token echoed back: {response}");
    let hits = mock.hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    let upstream = &hits[0];
    assert!(
        upstream.starts_with("GET /gmail/v1/users/me/messages?q=from%3Aann&maxResults=5 HTTP/1.1"),
        "{upstream}"
    );
    assert!(upstream.contains(&format!("authorization: Bearer {TOKEN}")));
    assert!(upstream.contains("host: gmail.googleapis.com"));
    assert!(!upstream.contains(PLACEHOLDER));
    assert!(!upstream
        .to_ascii_lowercase()
        .contains("x-goog-user-project"));
}

#[test]
fn calendar_event_create_goes_to_calendar_v3() {
    let mock = spawn_mock(json_ok("{\"id\":\"e1\"}"));
    let harness = start("google", &[MAIL, CALENDAR], &mock);
    let body = r#"{"summary":"Dentist","start":{"dateTime":"2026-12-23T09:00:00-08:00"},"end":{"dateTime":"2026-12-23T10:00:00-08:00"}}"#;
    let response = unix(
        &harness.socket,
        &request(
            "POST",
            "/v1/egress/google/calendar/calendars/primary/events?sendUpdates=all",
            &auth(),
            body,
        ),
    );
    assert_eq!(status_of(&response), 200, "{response}");
    let hits = mock.hits.lock().unwrap();
    assert!(
        hits[0].starts_with("POST /calendar/v3/calendars/primary/events?sendUpdates=all HTTP/1.1")
    );
    assert!(hits[0].contains("host: www.googleapis.com"));
    assert!(hits[0].ends_with(body));
}

#[test]
fn refused_calls_never_reach_google() {
    let mock = spawn_mock(json_ok("{}"));
    let harness = start("google", &[MAIL, CALENDAR], &mock);
    for (verb, path) in [
        ("DELETE", "/v1/egress/google/gmail/messages/18c"),
        ("POST", "/v1/egress/google/gmail/messages/batchDelete"),
        ("POST", "/v1/egress/google/gmail/settings/filters"),
        ("PUT", "/v1/egress/google/gmail/settings/autoForwarding"),
        ("POST", "/v1/egress/google/calendar/calendars/primary/acl"),
        ("GET", "/v1/egress/google/drive/files"),
        ("GET", "/v1/egress/google/gmail/messages/..%2F..%2Fx"),
    ] {
        let response = unix(&harness.socket, &request(verb, path, &auth(), ""));
        assert_eq!(status_of(&response), 403, "{verb} {path}: {response}");
        assert_eq!(error_code(&response), "path_not_allowed", "{verb} {path}");
    }
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn wrong_placeholder_or_client_is_refused() {
    let mock = spawn_mock(json_ok("{}"));
    let harness = start("google", &[MAIL, CALENDAR], &mock);
    let response = unix(
        &harness.socket,
        &request(
            "GET",
            "/v1/egress/google/gmail/messages",
            "Authorization: Bearer something-else",
            "",
        ),
    );
    assert_eq!(error_code(&response), "bad_credential");
    let response = unix(
        &harness.socket,
        &request("GET", "/v1/egress/google/gmail/messages", &auth(), "")
            .replace("x-exeat-client: planloopd", "x-exeat-client: stranger"),
    );
    assert_eq!(error_code(&response), "client_not_allowed");
    assert!(mock.hits.lock().unwrap().is_empty());

    let mock = spawn_mock(json_ok("{}"));
    let harness = start("github", &[MAIL, CALENDAR], &mock);
    let response = unix(
        &harness.socket,
        &request("GET", "/v1/egress/google/gmail/messages", &auth(), ""),
    );
    assert_eq!(error_code(&response), "provider_not_allowed");
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn a_service_not_shared_on_google_is_refused() {
    let mock = spawn_mock(json_ok("{}"));
    let harness = start("google", &[CALENDAR], &mock);
    let response = unix(
        &harness.socket,
        &request("GET", "/v1/egress/google/gmail/messages", &auth(), ""),
    );
    assert_eq!(status_of(&response), 403);
    assert_eq!(error_code(&response), "not_granted");
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn not_connected_says_so() {
    let mock = spawn_mock(json_ok("{}"));
    let dir = short_state_dir();
    let harness = start_in(&dir, &policy("google"), "").unwrap();
    set_upstream_for_tests(&harness.ctx, &format!("http://{}", mock.addr)).unwrap();
    let response = unix(
        &harness.socket,
        &request(
            "GET",
            "/v1/egress/google/calendar/calendars/primary/events",
            &auth(),
            "",
        ),
    );
    assert_eq!(error_code(&response), "no_upstream_key");
    assert!(mock.hits.lock().unwrap().is_empty());
}

#[test]
fn connection_status_never_shows_a_token() {
    let mock = spawn_mock(json_ok("{}"));
    let harness = start("google", &[MAIL, CALENDAR], &mock);
    let response = unix(
        &harness.socket,
        "GET /v1/connections/google HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&response), 200, "{response}");
    assert!(response.contains("\"state\":\"connected\""), "{response}");
    assert!(response.contains("todd@example.com"));
    assert!(!response.contains(TOKEN) && !response.contains(REFRESH));
    let all = unix(
        &harness.socket,
        "GET /v1/connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(all.contains("\"provider\":\"google\"") && all.contains("\"provider\":\"github\""));
    let start = unix(
        &harness.socket,
        "POST /v1/connections/google/sign-in HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&start), 200, "{start}");
    assert!(start.contains("https://accounts.google.com/o/oauth2/v2/auth?"));
    assert!(start.contains("com.googleusercontent.apps.123-abc"));
}
