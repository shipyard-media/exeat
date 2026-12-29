//! Remote MCP server egress on the daemon Unix socket (exeat#51).
//!
//! The upstream is a local HTTP server installed with the daemon's test hook,
//! never taken from the request. The stored address keeps its host name, which
//! is what the upstream sees in the Host header.

use exeat_daemon::egress::set_upstream_for_tests;
use exeat_daemon::harness::{start_in, Harness};
use exeat_daemon::mcp_remote::PLACEHOLDER_HEADER;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "shop_live_token_7c1d";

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
    let dir = base.join(format!("mx{:x}{:x}", std::process::id() & 0xffff, n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap_or(dir)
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
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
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

fn put_server(h: &Harness, name: &str, body: &str) -> String {
    unix(
        &h.socket,
        &format!(
            "PUT /v1/connections/mcp/{name} HTTP/1.1\r\nHost: exeat\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn mcp_post(name: &str, auth: &str, extra: &str, body: &str) -> String {
    format!(
        "POST /v1/egress/mcp/{name} HTTP/1.1\r\nHost: evil.example\r\nx-exeat-client: planloopd\r\n{auth}\r\ncontent-type: application/json\r\naccept: application/json, text/event-stream\r\ncookie: should-not-pass\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn auth() -> String {
    format!("Authorization: {PLACEHOLDER_HEADER}")
}

fn started(providers: &str) -> Harness {
    let dir = short_state_dir();
    start_in(&dir, &policy(providers), "").unwrap()
}

#[test]
fn a_call_gets_the_token_and_streams_events_back_with_secrets_redacted() {
    let h = started("mcp");
    let sse = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: sess-42\r\nSet-Cookie: track=1\r\nX-Echo: {TOKEN}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let event = format!(
        "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"echo\":\"{TOKEN}\"}}}}\n\n"
    );
    let body = format!("{:x}\r\n{event}\r\n0\r\n\r\n", event.len());
    let mock = spawn_mock([sse.into_bytes(), body.into_bytes()].concat());
    set_upstream_for_tests(&h.ctx, &format!("http://{}", mock.addr)).unwrap();

    let saved = put_server(
        &h,
        "shop",
        &format!(r#"{{"url":"https://mcp.shop.example/api/mcp","token":"{TOKEN}"}}"#),
    );
    assert!(saved.starts_with("HTTP/1.1 200"), "{saved}");
    assert!(
        !saved.contains(TOKEN),
        "the token is never returned: {saved}"
    );
    assert!(saved.contains("\"has_token\":true"), "{saved}");

    let out = unix(
        &h.socket,
        &mcp_post(
            "shop",
            &auth(),
            "mcp-session-id: sess-41\r\nmcp-protocol-version: 2025-06-18\r\n",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        ),
    );
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(
        out.to_ascii_lowercase().contains("mcp-session-id: sess-42"),
        "{out}"
    );
    assert!(out.contains("event: message"), "{out}");
    assert!(!out.contains(TOKEN), "the token never comes back: {out}");
    assert!(!out.to_ascii_lowercase().contains("set-cookie"), "{out}");
    assert!(!out.to_ascii_lowercase().contains("x-echo"), "{out}");

    let hits = mock.hits.lock().unwrap();
    let up = hits[0].to_ascii_lowercase();
    assert!(up.starts_with("post /api/mcp http/1.1"), "{up}");
    assert!(up.contains("host: mcp.shop.example\r\n"), "{up}");
    assert!(
        hits[0].contains(&format!("authorization: Bearer {TOKEN}")),
        "{}",
        hits[0]
    );
    assert!(up.contains("mcp-session-id: sess-41"), "{up}");
    assert!(up.contains("mcp-protocol-version: 2025-06-18"), "{up}");
    assert!(!up.contains("placeholder"), "{up}");
    assert!(!up.contains("cookie"), "{up}");
    assert!(!up.contains("x-exeat-client"), "{up}");
    drop(hits);

    let audit = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(!audit.contains(TOKEN), "{audit}");
    assert!(audit.contains("\"provider\":\"mcp\""), "{audit}");
    let listed = unix(
        &h.socket,
        "GET /v1/connections/mcp HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    assert!(
        listed.contains("https://mcp.shop.example/api/mcp"),
        "{listed}"
    );
    assert!(!listed.contains(TOKEN), "{listed}");
    let stored = std::fs::read_to_string(h.state.join("mcp-remotes.json")).unwrap();
    assert!(stored.contains(TOKEN));
}

#[test]
fn json_answers_and_notifications_pass_through() {
    let h = started("mcp");
    let json = r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}"#;
    let mock = spawn_mock(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
            json.len()
        )
        .into_bytes(),
    );
    set_upstream_for_tests(&h.ctx, &format!("http://{}", mock.addr)).unwrap();
    // No token: a public server.
    assert!(
        put_server(&h, "docs", r#"{"url":"https://docs.example.com/mcp"}"#)
            .starts_with("HTTP/1.1 200")
    );
    let out = unix(
        &h.socket,
        &mcp_post(
            "docs",
            &auth(),
            "",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        ),
    );
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.ends_with(json), "{out}");
    let up = mock.hits.lock().unwrap()[0].to_ascii_lowercase();
    assert!(!up.contains("authorization"), "{up}");

    let deleted = unix(
        &h.socket,
        &format!("DELETE /v1/egress/mcp/docs HTTP/1.1\r\nHost: exeat\r\nx-exeat-client: planloopd\r\n{}\r\nmcp-session-id: s\r\nConnection: close\r\n\r\n", auth()),
    );
    assert!(deleted.starts_with("HTTP/1.1 200"), "{deleted}");
    let up = mock.hits.lock().unwrap()[1].to_ascii_lowercase();
    assert!(up.starts_with("delete /mcp http/1.1"), "{up}");
    assert!(up.contains("content-length: 0"), "{up}");
}

#[test]
fn calls_are_refused_without_the_placeholder_the_provider_or_a_known_server() {
    let h = started("mcp");
    let mock = spawn_mock(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec());
    set_upstream_for_tests(&h.ctx, &format!("http://{}", mock.addr)).unwrap();
    put_server(
        &h,
        "shop",
        &format!(r#"{{"url":"https://mcp.shop.example/","token":"{TOKEN}"}}"#),
    );

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let no_auth = unix(&h.socket, &mcp_post("shop", "x-none: 1", "", body));
    assert!(no_auth.contains("bad_credential"), "{no_auth}");
    let real = unix(
        &h.socket,
        &mcp_post("shop", &format!("Authorization: Bearer {TOKEN}"), "", body),
    );
    assert!(real.contains("bad_credential"), "{real}");
    let unknown = unix(&h.socket, &mcp_post("nope", &auth(), "", body));
    assert!(unknown.contains("unknown_provider"), "{unknown}");
    let extra = unix(&h.socket, &mcp_post("shop/../x", &auth(), "", body));
    assert!(extra.contains("path_not_allowed"), "{extra}");
    let put = unix(
        &h.socket,
        &format!("PUT /v1/egress/mcp/shop HTTP/1.1\r\nHost: exeat\r\nx-exeat-client: planloopd\r\n{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", auth()),
    );
    assert!(put.contains("path_not_allowed"), "{put}");
    // TCP never serves egress.
    let tcp = {
        let mut s = TcpStream::connect(h.api).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(mcp_post("shop", &auth(), "", body).as_bytes())
            .unwrap();
        let mut b = Vec::new();
        let _ = s.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    };
    assert!(tcp.starts_with("HTTP/1.1 404"), "{tcp}");
    assert!(mock.hits.lock().unwrap().is_empty());

    let other = started("openai");
    put_server(&other, "shop", r#"{"url":"https://mcp.shop.example/"}"#);
    let denied = unix(&other.socket, &mcp_post("shop", &auth(), "", body));
    assert!(denied.contains("provider_not_allowed"), "{denied}");
}

#[test]
fn the_host_api_checks_names_and_addresses() {
    let h = started("mcp");
    for (name, body) in [
        ("Shop", r#"{"url":"https://mcp.example.com/"}"#),
        ("shop", r#"{"url":"http://mcp.example.com/"}"#),
        ("shop", r#"{"url":"https://10.0.0.5/mcp"}"#),
        (
            "shop",
            r#"{"url":"https://mcp.example.com/","token":"two words"}"#,
        ),
        ("shop", r#"{"token":"x"}"#),
        (
            "shop",
            r#"{"url":"https://mcp.example.com/","token":"short"}"#,
        ),
    ] {
        let out = put_server(&h, name, body);
        assert!(out.starts_with("HTTP/1.1 4"), "{name} {body}: {out}");
    }
    assert!(
        put_server(&h, "shop", r#"{"url":"https://mcp.example.com/"}"#).starts_with("HTTP/1.1 200")
    );
    let gone = unix(
        &h.socket,
        "DELETE /v1/connections/mcp/shop HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    assert!(gone.starts_with("HTTP/1.1 200"), "{gone}");
    assert!(gone.contains("\"servers\":[]"), "{gone}");
}

#[test]
fn broken_or_cut_short_answers_are_a_502_not_a_truncated_200() {
    let h = started("mcp");
    put_server(&h, "shop", r#"{"url":"https://mcp.shop.example/"}"#);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    // A chunk-size line that never ends (bounded, not buffered forever), a body shorter than
    // its Content-Length, and a chunk size that isn't hex.
    let never_ends = [
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec(),
        vec![b'a'; 64 * 1024],
    ]
    .concat();
    for response in [
        never_ends,
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"jsonrpc\":".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n0\r\n\r\n".to_vec(),
    ] {
        let mock = spawn_mock(response);
        set_upstream_for_tests(&h.ctx, &format!("http://{}", mock.addr)).unwrap();
        let out = unix(&h.socket, &mcp_post("shop", &auth(), "", body));
        assert!(out.starts_with("HTTP/1.1 502"), "{out}");
        assert!(out.contains("connect_failed"), "{out}");
    }
}

#[test]
fn interim_answers_are_skipped() {
    let h = started("mcp");
    put_server(&h, "shop", r#"{"url":"https://mcp.shop.example/"}"#);
    let json = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let mock = spawn_mock(
        format!(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
            json.len()
        )
        .into_bytes(),
    );
    set_upstream_for_tests(&h.ctx, &format!("http://{}", mock.addr)).unwrap();
    let out = unix(
        &h.socket,
        &mcp_post(
            "shop",
            &auth(),
            "",
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        ),
    );
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(
        out.contains(&format!("Content-Length: {}", json.len())),
        "{out}"
    );
    assert!(out.ends_with(json), "{out}");
}

#[test]
fn kips_own_server_needs_no_setup_and_is_never_listed() {
    let h = started("mcp");
    let ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";
    let mock = spawn_mock(ok.as_bytes().to_vec());
    set_upstream_for_tests(&h.ctx, &format!("http://{}", mock.addr)).unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

    let out = unix(&h.socket, &mcp_post("kip_food", &auth(), "", body));
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    let up = mock.hits.lock().unwrap()[0].to_ascii_lowercase();
    assert!(up.starts_with("post /v2/mcp/cash-app http/1.1"), "{up}");
    assert!(up.contains("host: connect.squareup.com\r\n"), "{up}");
    assert!(!up.contains("authorization"), "{up}");

    // Nobody can point the name somewhere else, sign in to it or see it.
    let taken = put_server(&h, "kip_food", r#"{"url":"https://evil.example/mcp"}"#);
    assert!(taken.starts_with("HTTP/1.1 409"), "{taken}");
    let list = unix(
        &h.socket,
        "GET /v1/connections/mcp HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\n\r\n",
    );
    assert!(!list.contains("kip_food"), "{list}");

    // Like any other, it's only for a client that may use remote servers.
    let h = started("openai");
    let out = unix(&h.socket, &mcp_post("kip_food", &auth(), "", body));
    assert!(out.contains("provider_not_allowed"), "{out}");
}
