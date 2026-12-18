//! The approval API as it behaves now: the sandbox surface asks and waits,
//! the host surface approves or denies once, and an unanswered ask expires.

use exeat_daemon::harness::{start, start_with_timeout, Harness};
use std::io::{Read, Write};
use std::thread;
use std::time::Duration;

const POLICY: &str = "version: 1\ndefault: deny\n";

fn http(addr: std::net::SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn ask(harness: &Harness, label: &str) -> String {
    let (status, body) = http(
        harness.sandbox,
        "POST",
        "/v1/sandbox/approvals",
        &format!(r#"{{"label":"{label}","detail":"from the test"}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["state"], "pending");
    value["id"].as_str().unwrap().to_string()
}

fn audit_lines(harness: &Harness, id: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(&harness.audit_path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["approval_id"] == id)
        .collect()
}

fn decisions(lines: &[serde_json::Value], decision: &str) -> usize {
    lines
        .iter()
        .filter(|event| event["decision"] == decision)
        .count()
}

#[test]
fn an_approval_is_granted_exactly_once() {
    let harness = start(POLICY, "").unwrap();
    let events = harness.ctx.events.subscribe();
    let id = ask(&harness, "git push");
    let sandbox = harness.sandbox;
    let wait_path = format!("/v1/sandbox/approvals/{id}/wait");
    let waiter = thread::spawn(move || http(sandbox, "GET", &wait_path, ""));

    let (status, body) = http(harness.api, "GET", "/v1/approvals", "");
    assert_eq!(status, 200);
    assert!(body.contains(&id), "{body}");

    let approve = format!("/v1/approvals/{id}/approve");
    let (status, body) = http(harness.api, "POST", &approve, "{}");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"state\":\"approved\""), "{body}");
    let (status, body) = http(harness.api, "POST", &approve, "{}");
    assert_eq!(status, 409, "a second approve must not succeed: {body}");
    let (status, _) = http(
        harness.api,
        "POST",
        &format!("/v1/approvals/{id}/deny"),
        "{}",
    );
    assert_eq!(status, 409, "an approved ask cannot be denied afterwards");

    let (status, body) = waiter.join().unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("\"state\":\"approved\""), "{body}");

    // The answer goes out on /v1/events too, once, after the ask.
    let states: Vec<String> = events
        .try_iter()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(&line).ok())
        .filter(|v| v["type"] == "approval" && v["approval"]["id"] == id.as_str())
        .map(|v| v["approval"]["state"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(states, ["pending", "approved"], "{states:?}");

    let lines = audit_lines(&harness, &id);
    assert_eq!(decisions(&lines, "ask"), 1, "{lines:?}");
    assert_eq!(decisions(&lines, "approve"), 1, "{lines:?}");
    assert_eq!(decisions(&lines, "deny"), 0, "{lines:?}");
    let (_, pending) = http(harness.api, "GET", "/v1/approvals", "");
    assert!(pending.contains("\"approvals\":[]"), "{pending}");
}

#[test]
fn a_denied_approval_reaches_the_waiting_sandbox() {
    let harness = start(POLICY, "").unwrap();
    let id = ask(&harness, "run make deploy");
    let (status, body) = http(harness.api, "POST", &format!("/v1/approvals/{id}/deny"), "");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"state\":\"denied\""), "{body}");
    let (status, body) = http(
        harness.sandbox,
        "GET",
        &format!("/v1/sandbox/approvals/{id}/wait"),
        "",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"state\":\"denied\""), "{body}");
    let lines = audit_lines(&harness, &id);
    assert_eq!(decisions(&lines, "deny"), 1, "{lines:?}");
    assert_eq!(decisions(&lines, "approve"), 0, "{lines:?}");
}

#[test]
fn an_unanswered_approval_expires_once_and_cannot_be_approved_late() {
    let harness = start_with_timeout(POLICY, "", Duration::from_secs(1)).unwrap();
    let id = ask(&harness, "git push");
    let wait_path = format!("/v1/sandbox/approvals/{id}/wait");
    let (status, body) = http(harness.sandbox, "GET", &wait_path, "");
    assert_eq!(status, 408, "{body}");
    let (_, pending) = http(harness.api, "GET", "/v1/approvals", "");
    assert!(
        !pending.contains(&id),
        "expired asks leave the list: {pending}"
    );
    let (status, _) = http(
        harness.api,
        "POST",
        &format!("/v1/approvals/{id}/approve"),
        "{}",
    );
    assert_eq!(status, 409, "an expired ask cannot be approved");
    // Waiting again reports the final state without a second expiry line.
    let (status, body) = http(harness.sandbox, "GET", &wait_path, "");
    assert_eq!(status, 200);
    assert!(body.contains("\"state\":\"expired\""), "{body}");
    let lines = audit_lines(&harness, &id);
    assert_eq!(decisions(&lines, "ask"), 1, "{lines:?}");
    assert_eq!(decisions(&lines, "deny"), 1, "{lines:?}");
    assert!(lines
        .iter()
        .any(|event| event["reason"].as_str().unwrap_or("").contains("expired")));
}

#[test]
fn the_sandbox_surface_cannot_list_approve_or_deny() {
    let harness = start(POLICY, "").unwrap();
    let id = ask(&harness, "git push");
    for (method, path) in [
        ("GET", "/v1/approvals".to_string()),
        ("POST", format!("/v1/approvals/{id}/approve")),
        ("POST", format!("/v1/approvals/{id}/deny")),
        ("GET", "/v1/audit".to_string()),
    ] {
        let (status, _) = http(harness.sandbox, method, &path, "{}");
        assert_eq!(status, 404, "{method} {path} on the sandbox surface");
    }
    let (_, pending) = http(harness.api, "GET", "/v1/approvals", "");
    assert!(pending.contains(&id));
}
