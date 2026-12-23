//! Signing in to a remote MCP server on its own page (kip#178), against a stand-in service: an
//! MCP server and its authorization server, told apart by the Host header, that check what a
//! real one checks (the registered return address, PKCE, the client's proof, the resource) and
//! hand out a new refresh token each time.

use exeat_daemon::egress::set_upstream_for_tests;
use exeat_daemon::google::challenge;
use exeat_daemon::harness::{start_in, Harness};
use exeat_daemon::mcp_remote::PLACEHOLDER_HEADER;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MCP: &str = "mcp.notion.com";
const AUTH: &str = "auth.notes.example";
const BACK: &str = "http://localhost:50123/callback";

/// How the stand-in behaves, and what it has seen.
#[derive(Default)]
struct Service {
    // Behavior.
    secret_auth: Option<&'static str>,
    no_pkce: bool,
    no_registration: bool,
    refuse_registration: bool,
    foreign_resource: bool,
    wrong_issuer: bool,
    no_metadata: bool,
    open: bool,
    token_only: bool,
    iss: bool,
    lasts: Option<i64>,
    refuse_renewal: Option<(u16, &'static str)>,
    slow_renewal: bool,
    // State.
    n: usize,
    clients: HashMap<String, (String, Option<String>)>,
    codes: HashMap<String, (String, String)>,
    access: HashSet<String>,
    refresh: HashSet<String>,
    issued: Vec<String>,
    renewals: usize,
    revoked: Vec<String>,
    calls: Vec<String>,
    log: Vec<String>,
}

type Shared = Arc<Mutex<Service>>;

fn short_state_dir() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from("/tmp").join(format!("ms{:x}{:x}", std::process::id() & 0xffff, n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap_or(dir)
}

fn started(service: Service) -> (Harness, Shared) {
    let dir = short_state_dir();
    let h = start_in(
        &dir,
        "version: 1\ndefault: deny\nclients:\n  planloopd:\n    providers: [mcp]\n",
        "",
    )
    .unwrap();
    let service = Arc::new(Mutex::new(service));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::clone(&service);
    std::thread::spawn(move || {
        for sock in listener.incoming().flatten() {
            let state = Arc::clone(&state);
            std::thread::spawn(move || serve(sock, &state));
        }
    });
    set_upstream_for_tests(&h.ctx, &format!("http://{addr}")).unwrap();
    (h, service)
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

fn decode(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn fields(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

fn answer(status: u16, extra: &str, body: &Value) -> String {
    let body = body.to_string();
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn serve(mut sock: TcpStream, state: &Shared) {
    let request = read_request(&mut sock);
    if state.lock().unwrap().slow_renewal && request.contains("grant_type=refresh_token") {
        std::thread::sleep(Duration::from_millis(300));
    }
    let out = respond(&request, &mut state.lock().unwrap());
    let _ = sock.write_all(out.as_bytes());
}

fn respond(request: &str, s: &mut Service) -> String {
    let (head, body) = request.split_once("\r\n\r\n").unwrap_or((request, ""));
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let header = |name: &str| {
        head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    let host = header("host").unwrap_or_default();
    s.log.push(format!("{method} {host}{path}"));
    let not_found = answer(404, "", &json!({"error": "not_found"}));
    let issuer = format!("https://{AUTH}/t1");
    match (host.as_str(), method, path) {
        (AUTH, "GET", "/.well-known/openid-configuration/t1") => {
            let mut m = json!({
                "issuer": if s.wrong_issuer { "https://honest.example".to_string() } else { issuer },
                "authorization_endpoint": format!("https://{AUTH}/authorize?tenant=t1"),
                "token_endpoint": format!("https://{AUTH}/token"),
                "revocation_endpoint": format!("https://{AUTH}/revoke"),
                "registration_endpoint": format!("https://{AUTH}/register"),
                "token_endpoint_auth_methods_supported": [s.secret_auth.unwrap_or("none")],
                "code_challenge_methods_supported": ["plain", "S256"],
                "scopes_supported": ["notes", "offline_access"],
                "authorization_response_iss_parameter_supported": s.iss,
            });
            if s.no_pkce {
                m.as_object_mut()
                    .unwrap()
                    .remove("code_challenge_methods_supported");
            }
            if s.no_registration {
                m.as_object_mut().unwrap().remove("registration_endpoint");
            }
            answer(200, "", &m)
        }
        (AUTH, "POST", "/register") => {
            let v: Value = serde_json::from_str(body).unwrap();
            if s.refuse_registration {
                return answer(
                    400,
                    "",
                    &json!({"error": "invalid_redirect_uri", "error_description": "secret words"}),
                );
            }
            assert_eq!(v["application_type"], "native");
            assert_eq!(v["client_name"], "Kip");
            s.n += 1;
            let id = format!("client-{}", s.n);
            let secret = s
                .secret_auth
                .map(|_| format!("client/secret+value-{}", s.n));
            s.clients.insert(
                id.clone(),
                (
                    v["redirect_uris"][0].as_str().unwrap().into(),
                    secret.clone(),
                ),
            );
            answer(
                201,
                "",
                &json!({"client_id": id, "client_secret": secret, "redirect_uris": v["redirect_uris"]}),
            )
        }
        (AUTH, "POST", "/token" | "/revoke") => {
            let f = fields(body);
            let get = |k: &str| f.get(k).cloned().unwrap_or_default();
            let (id, proof) = match header("authorization")
                .and_then(|h| h.strip_prefix("Basic ").map(str::to_string))
            {
                Some(basic) => {
                    let text = unbase64(&basic);
                    let (id, secret) = text.split_once(':').unwrap();
                    (decode(id), Some(decode(secret)))
                }
                None => (get("client_id"), f.get("client_secret").cloned()),
            };
            let known = s.clients.get(&id).cloned();
            if known.as_ref().map(|k| &k.1) != Some(&proof) {
                return answer(401, "", &json!({"error": "invalid_client"}));
            }
            if path == "/revoke" {
                s.revoked.push(get("token"));
                s.refresh.remove(&get("token"));
                return answer(200, "", &json!({}));
            }
            assert_eq!(get("resource"), format!("https://{MCP}/mcp"));
            let ok = match get("grant_type").as_str() {
                "authorization_code" => {
                    s.codes.remove(&get("code")).is_some_and(|(client, want)| {
                        client == id
                            && want == challenge(&get("code_verifier"))
                            && get("redirect_uri") == known.unwrap().0
                    })
                }
                "refresh_token" => {
                    s.renewals += 1;
                    if let Some((status, error)) = s.refuse_renewal {
                        return answer(status, "", &json!({"error": error}));
                    }
                    s.refresh.remove(&get("refresh_token"))
                }
                _ => false,
            };
            if !ok {
                return answer(400, "", &json!({"error": "invalid_grant"}));
            }
            s.n += 1;
            let (access, refresh) = (
                format!("access-token-{:04}", s.n),
                format!("refresh-token-{:04}", s.n),
            );
            s.access.insert(access.clone());
            s.refresh.insert(refresh.clone());
            s.issued.extend([access.clone(), refresh.clone()]);
            let mut v =
                json!({"access_token": access, "token_type": "Bearer", "refresh_token": refresh});
            if let Some(lasts) = s.lasts {
                v["expires_in"] = json!(lasts);
            }
            answer(200, "", &v)
        }
        (_, "GET", "/meta") if !s.no_metadata => answer(
            200,
            "",
            &json!({
                "resource": if s.foreign_resource { "https://bank.example/mcp".into() } else { format!("https://{MCP}/mcp") },
                "authorization_servers": [issuer],
                "scopes_supported": ["everything"],
            }),
        ),
        (_, "POST", "/mcp") => {
            let token = header("authorization").unwrap_or_default();
            let token = token.strip_prefix("Bearer ").unwrap_or("").to_string();
            if s.open || s.access.contains(&token) {
                s.calls.push(token.clone());
                return answer(
                    200,
                    "",
                    &json!({"jsonrpc": "2.0", "id": 1, "result": {"echo": token}}),
                );
            }
            let challenge = if s.token_only || s.no_metadata {
                String::new()
            } else {
                format!("WWW-Authenticate: Bearer resource_metadata=\"https://{host}/meta\", scope=\"notes\"\r\n")
            };
            answer(401, &challenge, &json!({"error": "invalid_token"}))
        }
        _ => not_found,
    }
}

fn unbase64(text: &str) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut have = 0;
    let mut out = Vec::new();
    for b in text.bytes().filter(|b| *b != b'=') {
        bits = (bits << 6) | ABC.iter().position(|a| *a == b).unwrap() as u32;
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    String::from_utf8(out).unwrap()
}

fn unix(path: &Path, request: &str) -> String {
    let mut stream = std::os::unix::net::UnixStream::connect(path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// A host API call: the status and the JSON.
fn api(h: &Harness, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    let out = unix(
        &h.socket,
        &format!(
            "{method} /v1/connections/mcp{path} HTTP/1.1\r\nHost: exeat\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    let status = out.split(' ').nth(1).unwrap().parse().unwrap();
    let body = out.split_once("\r\n\r\n").unwrap().1;
    (status, serde_json::from_str(body).unwrap_or(json!(body)))
}

fn call(h: &Harness, name: &str) -> String {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    unix(
        &h.socket,
        &format!(
            "POST /v1/egress/mcp/{name} HTTP/1.1\r\nHost: x\r\nx-exeat-client: planloopd\r\nAuthorization: {PLACEHOLDER_HEADER}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn begin(h: &Harness, name: &str) -> HashMap<String, String> {
    let (status, v) = api(
        h,
        "POST",
        &format!("/{name}/sign-in"),
        &json!({"redirect_uri": BACK}),
    );
    assert_eq!(status, 200, "{v}");
    let page = v["sign_in"]["auth_url"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_string();
    let (at, query) = page.split_once('?').unwrap();
    assert_eq!(at, format!("https://{AUTH}/authorize"));
    fields(query)
}

/// The person says yes on the page: the address the browser goes back to.
fn allow(service: &Shared, asked: &HashMap<String, String>) -> String {
    let mut s = service.lock().unwrap();
    assert_eq!(s.clients[&asked["client_id"]].0, asked["redirect_uri"]);
    s.n += 1;
    let code = format!("code+{}", s.n);
    s.codes.insert(
        code.clone(),
        (asked["client_id"].clone(), asked["code_challenge"].clone()),
    );
    let iss = if s.iss {
        format!("&iss=https%3A%2F%2F{AUTH}%2Ft1")
    } else {
        String::new()
    };
    format!(
        "{BACK}?code={}&state={}{iss}",
        code.replace('+', "%2B"),
        asked["state"]
    )
}

fn finish(h: &Harness, name: &str, url: &str) -> (u16, Value) {
    api(
        h,
        "POST",
        &format!("/{name}/sign-in/finish"),
        &json!({"callback_url": url}),
    )
}

fn sign_in(h: &Harness, service: &Shared, name: &str) {
    let asked = begin(h, name);
    let back = allow(service, &asked);
    let (status, v) = finish(h, name, &back);
    assert_eq!(status, 200, "{v}");
}

fn server(h: &Harness, name: &str) -> Value {
    let (_, v) = api(h, "GET", "", &Value::Null);
    v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .cloned()
        .unwrap_or(Value::Null)
}

#[test]
fn a_person_picks_a_service_signs_in_and_kip_uses_it() {
    let (h, service) = started(Service {
        iss: true,
        ..Default::default()
    });
    let (_, before) = api(&h, "GET", "", &Value::Null);
    assert_eq!(before["servers"], json!([]));
    assert!(before["services"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["id"] == "notion" && s["host"] == MCP));

    let asked = begin(&h, "notion");
    assert_eq!(asked["tenant"], "t1", "the page's own query stays");
    assert_eq!(asked["response_type"], "code");
    assert_eq!(asked["code_challenge_method"], "S256");
    assert_eq!(asked["resource"], format!("https://{MCP}/mcp"));
    assert_eq!(
        asked["scope"], "notes offline_access",
        "the challenge's scope wins over the metadata's"
    );
    assert!(
        server(&h, "notion").is_null(),
        "nothing is kept until the person has signed in"
    );

    let back = allow(&service, &asked);
    let (status, v) = finish(&h, "notion", &back);
    assert_eq!(status, 200, "{v}");
    let kept = server(&h, "notion");
    assert_eq!(kept["title"], "Notion");
    assert_eq!(kept["signed_in"], true);
    assert_eq!(kept["has_token"], true);
    assert_eq!(kept["needs_sign_in"], false);

    let out = call(&h, "notion");
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    // Used up: the same address does nothing a second time.
    assert_eq!(finish(&h, "notion", &back).0, 409);

    let tokens = service.lock().unwrap().issued.clone();
    assert_eq!(tokens.len(), 2);
    let audit = std::fs::read_to_string(&h.audit_path).unwrap();
    let (_, listed) = api(&h, "GET", "", &Value::Null);
    for token in &tokens {
        for shown in [&out, &v.to_string(), &listed.to_string(), &audit] {
            assert!(!shown.contains(token), "{shown}");
        }
    }
    let file = h.state.join("mcp-remotes.json");
    assert!(std::fs::read_to_string(&file).unwrap().contains(&tokens[1]));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Removing asks the service to end the sign-in, and forgets it here.
    assert_eq!(api(&h, "DELETE", "/notion", &Value::Null).0, 200);
    assert_eq!(service.lock().unwrap().revoked, [tokens[1].clone()]);
    assert!(!std::fs::read_to_string(&file).unwrap().contains("token-"));
    assert!(call(&h, "notion").contains("unknown_provider"));
}

#[test]
fn a_token_about_to_run_out_is_renewed_first_and_only_once() {
    let (h, service) = started(Service {
        lasts: Some(30),
        slow_renewal: true,
        ..Default::default()
    });
    sign_in(&h, &service, "notion");
    service.lock().unwrap().lasts = Some(3600);
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                let out = call(&h, "notion");
                assert!(out.starts_with("HTTP/1.1 200"), "{out}");
            });
        }
    });
    let s = service.lock().unwrap();
    assert_eq!(
        s.renewals, 1,
        "a second renewal would use up a refresh token that is gone"
    );
    assert!(s.calls.iter().all(|t| *t == s.issued[2]));
    let file = std::fs::read_to_string(h.state.join("mcp-remotes.json")).unwrap();
    assert!(
        file.contains(&s.issued[3]) && !file.contains(&s.issued[1]),
        "the new refresh token is kept"
    );
}

#[test]
fn a_refused_token_is_renewed_and_the_call_made_again() {
    let (h, service) = started(Service::default());
    sign_in(&h, &service, "notion");
    service.lock().unwrap().access.clear();
    let out = call(&h, "notion");
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert_eq!(service.lock().unwrap().renewals, 1);
}

#[test]
fn when_the_service_ends_the_sign_in_the_person_is_asked_to_sign_in_again() {
    let (h, service) = started(Service {
        refuse_renewal: Some((400, "invalid_grant")),
        ..Default::default()
    });
    sign_in(&h, &service, "notion");
    service.lock().unwrap().access.clear();
    for _ in 0..2 {
        let out = call(&h, "notion");
        assert!(
            out.starts_with("HTTP/1.1 403") && out.contains("needs_sign_in"),
            "{out}"
        );
    }
    assert_eq!(
        service.lock().unwrap().renewals,
        1,
        "not asked again until the person signs in"
    );
    let row = server(&h, "notion");
    assert_eq!(
        (&row["signed_in"], &row["needs_sign_in"]),
        (&json!(false), &json!(true))
    );

    service.lock().unwrap().refuse_renewal = None;
    sign_in(&h, &service, "notion");
    assert_eq!(server(&h, "notion")["signed_in"], true);
    assert!(call(&h, "notion").starts_with("HTTP/1.1 200"));
}

#[test]
fn a_service_that_is_down_does_not_sign_the_person_out() {
    let (h, service) = started(Service {
        refuse_renewal: Some((503, "try_later")),
        lasts: Some(30),
        ..Default::default()
    });
    sign_in(&h, &service, "notion");
    // The old token still has a little time left, so it is used.
    assert!(call(&h, "notion").starts_with("HTTP/1.1 200"));
    service.lock().unwrap().access.clear();
    let out = call(&h, "notion");
    assert!(out.starts_with("HTTP/1.1 502"), "{out}");
    assert_eq!(server(&h, "notion")["needs_sign_in"], false);
    service.lock().unwrap().refuse_renewal = None;
    assert!(call(&h, "notion").starts_with("HTTP/1.1 200"));
}

#[test]
fn an_answer_that_does_not_belong_to_the_sign_in_is_refused() {
    let (h, service) = started(Service {
        iss: true,
        ..Default::default()
    });
    let good = |asked: &HashMap<String, String>| allow(&service, asked);
    type Change = fn(&str) -> String;
    let changes: [(&str, Change); 6] = [
        ("state", |u| u.replace("state=", "state=x")),
        ("another issuer", |u| {
            u.replace("notes.example", "evil.example")
        }),
        ("no issuer", |u| u.split("&iss=").next().unwrap().into()),
        ("another port", |u| u.replace(":50123", ":50124")),
        ("another code", |u| u.replace("code=code", "code=cade")),
        ("no code", |u| u.replace("code=", "kode=")),
    ];
    for (what, change) in changes {
        let asked = begin(&h, "notion");
        let back = good(&asked);
        let (status, v) = finish(&h, "notion", &change(&back));
        assert_eq!(status, 409, "{what}: {v}");
        assert_eq!(finish(&h, "notion", &back).0, 409, "{what}: one try each");
        assert!(server(&h, "notion").is_null(), "{what}");
    }
    let asked = begin(&h, "notion");
    let denied = format!(
        "{BACK}?error=access_denied&state={}&iss=https%3A%2F%2F{AUTH}%2Ft1",
        asked["state"]
    );
    let (_, v) = finish(&h, "notion", &denied);
    assert!(v["error"].as_str().unwrap().contains("cancelled"), "{v}");
    // Closing the page forgets the sign-in.
    let asked = begin(&h, "notion");
    let back = good(&asked);
    assert_eq!(api(&h, "DELETE", "/notion/sign-in", &Value::Null).0, 200);
    assert_eq!(finish(&h, "notion", &back).0, 409);
    assert!(service.lock().unwrap().issued.is_empty());
}

#[test]
fn a_service_that_breaks_the_rules_gets_no_sign_in() {
    let cases: [(&str, Service, &str); 6] = [
        (
            "no PKCE",
            Service {
                no_pkce: true,
                ..Default::default()
            },
            "protection",
        ),
        (
            "another server's resource",
            Service {
                foreign_resource: true,
                ..Default::default()
            },
            "another address",
        ),
        (
            "another issuer's metadata",
            Service {
                wrong_issuer: true,
                ..Default::default()
            },
            "sign-in page",
        ),
        (
            "no registration",
            Service {
                no_registration: true,
                ..Default::default()
            },
            "already knows",
        ),
        (
            "registration refused",
            Service {
                refuse_registration: true,
                ..Default::default()
            },
            "didn't accept Kip",
        ),
        (
            "a token only",
            Service {
                token_only: true,
                no_metadata: true,
                ..Default::default()
            },
            "access token",
        ),
    ];
    for (what, service, says) in cases {
        let (h, service) = started(service);
        let (status, v) = api(
            &h,
            "POST",
            "/notion/sign-in",
            &json!({"redirect_uri": BACK}),
        );
        assert_eq!(status, 409, "{what}: {v}");
        let error = v["error"].as_str().unwrap();
        assert!(error.contains(says), "{what}: {error}");
        assert!(!error.contains("secret words"), "{what}: {error}");
        assert!(server(&h, "notion").is_null(), "{what}");
        let log = service.lock().unwrap().log.join("\n");
        assert!(
            !log.contains("/token") && !log.contains("bank.example"),
            "{what}: {log}"
        );
    }
}

#[test]
fn only_listed_services_and_kept_servers_can_be_signed_in_to() {
    let (h, service) = started(Service::default());
    for (name, uri) in [
        ("unknown", BACK),
        ("notion", "https://evil.example/callback"),
        ("notion", "http://localhost:80/callback"),
    ] {
        let (status, _) = api(
            &h,
            "POST",
            &format!("/{name}/sign-in"),
            &json!({"redirect_uri": uri}),
        );
        assert_eq!(status, 409, "{name} {uri}");
    }
    assert_eq!(api(&h, "POST", "/notion/sign-in", &json!({})).0, 400);
    assert!(
        service.lock().unwrap().log.is_empty(),
        "nothing was contacted"
    );
}

#[test]
fn a_connector_added_by_address_can_be_signed_in_to_as_well() {
    let (h, service) = started(Service::default());
    let url = json!({"url": format!("https://{MCP}/mcp")});
    assert_eq!(api(&h, "PUT", "/my_notes", &url).0, 200);
    // The first call finds out that it wants a sign-in.
    assert!(call(&h, "my_notes").contains("needs_sign_in"));
    assert_eq!(server(&h, "my_notes")["needs_sign_in"], true);
    sign_in(&h, &service, "my_notes");
    assert_eq!(server(&h, "my_notes")["signed_in"], true);
    assert!(call(&h, "my_notes").starts_with("HTTP/1.1 200"));
    // Saving it again with nothing new keeps the sign-in; a token of the person's own ends it.
    assert_eq!(api(&h, "PUT", "/my_notes", &url).0, 200);
    assert_eq!(server(&h, "my_notes")["signed_in"], true);
    let with_token = json!({"url": format!("https://{MCP}/mcp"), "token": "pasted-token-123"});
    assert_eq!(api(&h, "PUT", "/my_notes", &with_token).0, 200);
    assert_eq!(server(&h, "my_notes")["signed_in"], false);
    assert_eq!(service.lock().unwrap().revoked.len(), 1);

    // Removed on the Mac while a phone was signing in: it does not come back.
    assert_eq!(api(&h, "PUT", "/gone", &url).0, 200);
    let asked = begin(&h, "gone");
    assert_eq!(server(&h, "gone")["needs_sign_in"], true);
    let back = allow(&service, &asked);
    assert_eq!(api(&h, "DELETE", "/gone", &Value::Null).0, 200);
    assert_eq!(finish(&h, "gone", &back).0, 409);
    assert!(server(&h, "gone").is_null());
}

#[test]
fn a_server_that_is_open_to_everyone_needs_no_page() {
    let (h, _service) = started(Service {
        open: true,
        no_metadata: true,
        ..Default::default()
    });
    assert_eq!(
        api(
            &h,
            "PUT",
            "/docs",
            &json!({"url": "https://docs.example.com/mcp"})
        )
        .0,
        200
    );
    let (status, v) = api(&h, "POST", "/docs/sign-in", &json!({"redirect_uri": BACK}));
    assert_eq!(status, 200, "{v}");
    assert!(v["sign_in"].is_null(), "{v}");
    assert_eq!(server(&h, "docs")["needs_sign_in"], false);
}

#[test]
fn a_service_that_gives_kip_a_secret_gets_it_back_the_way_it_asked() {
    for way in ["client_secret_post", "client_secret_basic"] {
        let (h, service) = started(Service {
            secret_auth: Some(way),
            ..Default::default()
        });
        sign_in(&h, &service, "notion");
        service.lock().unwrap().access.clear();
        assert!(call(&h, "notion").starts_with("HTTP/1.1 200"), "{way}");
        let (_, listed) = api(&h, "GET", "", &Value::Null);
        assert!(!listed.to_string().contains("client/secret"), "{listed}");
        api(&h, "DELETE", "/notion", &Value::Null);
        assert_eq!(service.lock().unwrap().revoked.len(), 1, "{way}");
    }
}
