//! Smoke test for the planloop_e2e example. Built only with `test-harness`.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn example_bin() -> PathBuf {
    let exe = std::env::current_exe().expect("test executable");
    let mut dir = exe.as_path();
    let profile = loop {
        let name = dir.file_name().and_then(|part| part.to_str()).unwrap_or("");
        if name == "debug" || name == "release" {
            break dir.to_path_buf();
        }
        dir = dir.parent().expect("target profile directory");
    };
    let path = profile.join("examples").join("planloop_e2e");
    assert!(
        path.is_file(),
        "build the rig first: cargo build -p exeat-daemon --example planloop_e2e --features test-harness ({})",
        path.display()
    );
    path
}

/// `sockaddr_un.sun_path` is 104 bytes on macOS and must include a trailing
/// NUL, so a path of 104 bytes or more is rejected before the rig can print
/// READY. GitHub's macOS `TMPDIR` is `/var/folders/…/T`, and a name that also
/// carries a full nanosecond timestamp makes `…/exeat.sock` longer than that.
const MACOS_SUN_PATH_MAX: usize = 103;

fn state_dir() -> PathBuf {
    let name = format!(
        "exeat-e2e-{}-{:04x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
            & 0xffff
    );
    for base in [std::env::temp_dir(), PathBuf::from("/tmp")] {
        let dir = base.join(&name);
        let socket = dir.join("exeat.sock");
        if socket.as_os_str().len() <= MACOS_SUN_PATH_MAX {
            std::fs::create_dir_all(&dir).unwrap();
            return dir;
        }
    }
    panic!("no state directory leaves room for a macOS unix socket");
}

fn stderr_text(guard: &mut ChildGuard) -> String {
    guard
        .0
        .stderr
        .take()
        .map(|mut stderr| {
            let mut buf = String::new();
            let _ = std::io::Read::read_to_string(&mut stderr, &mut buf);
            buf
        })
        .unwrap_or_default()
}

const OPENAI_KEY: &str = "sk-test-placeholder-not-real";
const ANTHROPIC_KEY: &str = "sk-ant-test-placeholder-not-real";
const PLACEHOLDER: &str = "exeat-egress-openai-placeholder";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_rig_injects_the_credential_and_does_not_log_it() {
    let dir = state_dir();
    let policy_path = dir.join("policy.yaml");
    let secrets_path = dir.join("secrets.env");
    std::fs::write(
        &policy_path,
        r#"
version: 1
default: deny
clients:
  planloopd:
    providers: [openai, anthropic]
    models: ["gpt-*", "claude-*"]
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
"#,
    )
    .unwrap();
    std::fs::write(
        &secrets_path,
        format!("OPENAI_API_KEY={OPENAI_KEY}\nANTHROPIC_API_KEY={ANTHROPIC_KEY}\n"),
    )
    .unwrap();

    let bin = example_bin();
    let mut child = Command::new(bin)
        .args([
            dir.as_os_str(),
            policy_path.as_os_str(),
            secrets_path.as_os_str(),
            std::ffi::OsStr::new("30"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start planloop_e2e");
    let stdout = child.stdout.take().expect("stdout");
    let mut guard = ChildGuard(child);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let mut reader = BufReader::new(stdout);
        let _ = reader.read_line(&mut line);
        let _ = tx.send(line);
    });
    let ready = rx
        .recv_timeout(Duration::from_secs(20))
        .unwrap_or_else(|_| {
            let text = stderr_text(&mut guard);
            panic!("planloop_e2e did not print READY\n{text}");
        });
    let socket = ready
        .strip_prefix("READY ")
        .unwrap_or_else(|| {
            let text = stderr_text(&mut guard);
            panic!("expected READY, got {ready:?}\n{text}")
        })
        .trim();
    let socket = PathBuf::from(socket);

    let body = r#"{"model":"gpt-4o","messages":[]}"#;
    let request = format!(
        "POST /v1/egress/openai/v1/chat/completions HTTP/1.1\r\nHost: exeat\r\nx-exeat-client: planloopd\r\nauthorization: Bearer {PLACEHOLDER}\r\ncontent-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let _ = std::io::Read::read_to_end(&mut stream, &mut response);
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "egress response: {response}"
    );

    let log = std::fs::read_to_string(dir.join("upstream.jsonl")).unwrap_or_default();
    let line = log
        .lines()
        .next()
        .unwrap_or_else(|| panic!("no upstream record\n{log}"));
    assert!(line.contains("\"injected_credential_ok\":true"), "{line}");
    assert!(line.contains("\"client_header_leaked\":false"), "{line}");
    assert!(line.contains("\"placeholder_leaked\":false"), "{line}");
    assert!(
        !log.contains(OPENAI_KEY),
        "the credential was written to the log"
    );
    assert!(!log.contains(ANTHROPIC_KEY));
    assert!(!log.contains(PLACEHOLDER));
    assert!(!log.contains("x-exeat-client"));
    let _ = std::fs::remove_dir_all(&dir);
}
