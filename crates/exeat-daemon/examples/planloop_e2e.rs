//! In-process egress rig for a local client.
//!
//! Runs the daemon's API router and egress handler on a real Unix socket,
//! with a mock standing in for the providers. The shipped `exeat daemon`
//! binary needs a container engine and has no upstream override, so this
//! example is behind the `test-harness` feature and is not part of a normal
//! or release build.
//!
//! ```text
//! planloop_e2e <state_dir> <policy.yaml> <secrets.env> [usage_tokens_per_call]
//! ```
//!
//! Prints `READY <socket path>` on stdout. The mock writes `$STATE_DIR/upstream.jsonl`
//! and records only whether the injected credential matched. It never writes
//! the credential value.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else { usage() };
    let Some(policy_path) = args.next() else {
        usage()
    };
    let Some(secrets_path) = args.next() else {
        usage()
    };
    let tokens: u64 = match args.next() {
        None => 30,
        Some(text) => match text.parse() {
            Ok(value) => value,
            Err(_) => {
                eprintln!("planloop_e2e: usage_tokens_per_call must be an integer");
                std::process::exit(2);
            }
        },
    };
    let dir = PathBuf::from(dir);
    let policy = read_file(&policy_path, "policy");
    let secrets = read_file(&secrets_path, "secrets");
    let openai = secret_value(&secrets, "OPENAI_API_KEY");
    let anthropic = secret_value(&secrets, "ANTHROPIC_API_KEY");

    let harness = exeat_daemon::harness::start_in(&dir, &policy, &secrets).unwrap_or_else(|err| {
        eprintln!("planloop_e2e: {err:#}");
        std::process::exit(1);
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|err| {
        eprintln!("planloop_e2e: bind mock upstream: {err}");
        std::process::exit(1);
    });
    let mock_addr = listener.local_addr().unwrap_or_else(|err| {
        eprintln!("planloop_e2e: mock address: {err}");
        std::process::exit(1);
    });
    if let Err(err) =
        exeat_daemon::egress::set_upstream_for_tests(&harness.ctx, &format!("http://{mock_addr}"))
    {
        eprintln!("planloop_e2e: {err}");
        std::process::exit(1);
    }
    let log = Arc::new(Mutex::new(
        std::fs::File::create(dir.join("upstream.jsonl")).unwrap_or_else(|err| {
            eprintln!("planloop_e2e: create upstream.jsonl: {err}");
            std::process::exit(1);
        }),
    ));
    println!("READY {}", harness.socket.display());
    let _ = std::io::stdout().flush();
    for sock in listener.incoming().flatten() {
        let (openai, anthropic, log) = (openai.clone(), anthropic.clone(), Arc::clone(&log));
        std::thread::spawn(move || serve(sock, tokens, &openai, &anthropic, &log));
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: planloop_e2e <state_dir> <policy.yaml> <secrets.env> [usage_tokens_per_call]"
    );
    std::process::exit(2);
}

fn read_file(path: &str, what: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|err| {
        eprintln!("planloop_e2e: cannot read {what} {path}: {err}");
        std::process::exit(1);
    })
}

fn secret_value(secrets: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    secrets
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_string))
        .unwrap_or_default()
}

fn serve(
    mut sock: TcpStream,
    tokens: u64,
    openai: &str,
    anthropic: &str,
    log: &Arc<Mutex<std::fs::File>>,
) {
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let (head, body) = loop {
        let n = sock.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let len = content_length(&head);
            if buf.len() >= end + 4 + len {
                let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).into_owned();
                break (head, body);
            }
        }
    };
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let hdrs: Vec<(String, String)> = lines
        .filter_map(|line| {
            line.split_once(':')
                .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect();
    let header = |name: &str| {
        hdrs.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let is_anthropic =
        path.contains("/messages") || header("host").is_some_and(|host| host.contains("anthropic"));
    let injected_ok = if is_anthropic {
        header("x-api-key").is_some_and(|value| value == anthropic)
    } else {
        header("authorization").is_some_and(|value| value == format!("Bearer {openai}"))
    };
    let mut names: Vec<String> = hdrs.iter().map(|(key, _)| key.clone()).collect();
    names.sort();
    // The real placeholders start with this prefix. A test key may contain
    // the word "placeholder" without being the credential the client sent.
    let placeholder_leaked = hdrs
        .iter()
        .any(|(_, value)| value.contains("exeat-egress-"));
    let rec = serde_json::json!({
        "method": method,
        "path": path,
        "injected_credential_ok": injected_ok,
        "header_names": names,
        "client_header_leaked": header("x-exeat-client").is_some(),
        "placeholder_leaked": placeholder_leaked,
        "anthropic_version": header("anthropic-version"),
        "body_len": body.len(),
    });
    if let Ok(mut file) = log.lock() {
        let _ = writeln!(file, "{rec}");
        let _ = file.flush();
    }
    let value: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    if method == "GET" {
        let id = if is_anthropic {
            "claude-sonnet-mock"
        } else {
            "gpt-mock"
        };
        reply(
            &mut sock,
            "200 OK",
            "application/json",
            format!(r#"{{"data":[{{"id":"{id}"}}]}}"#),
        );
        return;
    }
    let model = value["model"].as_str().unwrap_or("?");
    let input = tokens / 2;
    let output = tokens - input;
    let text = if is_anthropic {
        anthropic_stream(model, input, output)
    } else {
        openai_stream(input, output, tokens)
    };
    let content_type = "text/event-stream";
    reply(&mut sock, "200 OK", content_type, text);
}

fn content_length(head: &str) -> usize {
    head.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0)
}

fn reply(sock: &mut TcpStream, status: &str, content_type: &str, text: String) {
    let bytes = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = sock.write_all(bytes.as_bytes());
    let _ = sock.flush();
}

fn anthropic_stream(model: &str, input: u64, output: u64) -> String {
    let input_tokens = input.saturating_sub(2);
    let event = |name: &str, data: serde_json::Value| format!("event: {name}\ndata: {data}\n\n");
    [
        event(
            "message_start",
            serde_json::json!({
                "type": "message_start",
                "message": {
                    "id": "m",
                    "model": model,
                    "usage": {
                        "input_tokens": input_tokens,
                        "cache_creation_input_tokens": 1,
                        "cache_read_input_tokens": 1,
                        "output_tokens": 1
                    }
                }
            }),
        ),
        event(
            "content_block_start",
            serde_json::json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        ),
        event(
            "content_block_delta",
            serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello from "}}),
        ),
        event(
            "content_block_delta",
            serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"mock claude."}}),
        ),
        event(
            "content_block_stop",
            serde_json::json!({"type":"content_block_stop","index":0}),
        ),
        event(
            "message_delta",
            serde_json::json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":output}}),
        ),
        event(
            "message_stop",
            serde_json::json!({"type":"message_stop"}),
        ),
    ]
    .concat()
}

fn openai_stream(input: u64, output: u64, tokens: u64) -> String {
    let chunk = |data: serde_json::Value| format!("data: {data}\n\n");
    [
        chunk(serde_json::json!({"id":"c","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello from "}}]})),
        chunk(serde_json::json!({"id":"c","choices":[{"index":0,"delta":{"content":"mock gpt."},"finish_reason":"stop"}]})),
        chunk(serde_json::json!({"id":"c","choices":[],"usage":{"prompt_tokens":input,"completion_tokens":output,"total_tokens":tokens}})),
        "data: [DONE]\n\n".to_string(),
    ]
    .concat()
}
