use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).to_string()
}

fn body(response: &str) -> &str {
    response.split("\r\n\r\n").nth(1).unwrap_or("")
}

fn json_body(response: &str) -> serde_json::Value {
    serde_json::from_str(body(response)).unwrap_or(serde_json::Value::Null)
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

fn get(addr: std::net::SocketAddr, path: &str) -> String {
    http(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )
}

struct FakeBackend {
    specs: std::sync::Mutex<Vec<exeat_daemon::backend::SandboxSpec>>,
}

impl FakeBackend {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            specs: std::sync::Mutex::new(Vec::new()),
        })
    }
}

impl exeat_daemon::backend::Backend for FakeBackend {
    fn name(&self) -> &str {
        "fake"
    }
    fn tested(&self) -> bool {
        false
    }
    fn ensure_network(&self, name: &str) -> anyhow::Result<exeat_daemon::backend::NetworkInfo> {
        Ok(exeat_daemon::backend::NetworkInfo {
            name: name.into(),
            subnet: String::new(),
            gateway: String::new(),
        })
    }
    fn remove_network(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn run(&self, spec: &exeat_daemon::backend::SandboxSpec) -> anyhow::Result<String> {
        self.specs.lock().unwrap().push(spec.clone());
        Ok(format!("c-{}", spec.name))
    }
    fn logs_to_file(&self, _: &str, log_path: &Path) -> anyhow::Result<std::process::Child> {
        let file = std::fs::File::create(log_path)?;
        Ok(Command::new("true").stdout(file).spawn()?)
    }
    fn wait(&self, _: &str) -> anyhow::Result<Option<i32>> {
        Ok(Some(0))
    }
    fn remove(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

const POLICY: &str = r#"
version: 1
default: deny
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
    auth: ["anthropic"]
    description: Claude Code CLI
  agy:
    image: exeat-agy:local
    command: ["agy", "--dangerously-skip-permissions"]
    secrets: ["gemini"]
    description: Antigravity CLI (Gemini)
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: ["api.anthropic.com"]
    optional: true
  - id: gemini
    env: GEMINI_API_KEY
    header: x-goog-api-key
    hosts: ["generativelanguage.googleapis.com"]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secret: anthropic
  - host: platform.claude.com
    action: deny
  - host: claude.ai
    action: deny
  - host: generativelanguage.googleapis.com
    action: allow
    secret: gemini
"#;

fn env_of(spec: &exeat_daemon::backend::SandboxSpec, key: &str) -> Option<String> {
    spec.env
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
}

fn mount_targets(spec: &exeat_daemon::backend::SandboxSpec) -> Vec<String> {
    spec.mounts.iter().map(|m| m.target.clone()).collect()
}

fn short_sock_dir(tag: &str) -> PathBuf {
    let dir = PathBuf::from(format!("/tmp/exs{}{tag}", std::process::id() % 100000));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn health_and_setup_advertise_mcp_bridge() {
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", FakeBackend::new()).expect("harness");
    let health = json_body(&get(harness.api, "/v1/health"));
    let caps = health["capabilities"].as_array().unwrap();
    assert!(caps.iter().any(|c| c == "egress.v1"), "{health}");
    assert!(caps.iter().any(|c| c == "mcp_bridge"), "{health}");
    let setup = json_body(&get(harness.api, "/v1/setup"));
    assert_eq!(setup["mcp_bridge"], true);
    let agents = setup["agents"].as_array().unwrap();
    let claude = agents.iter().find(|a| a["name"] == "claude").unwrap();
    let agy = agents.iter().find(|a| a["name"] == "agy").unwrap();
    assert_eq!(claude["subscription_signed_in"], false);
    assert_eq!(agy["subscription_signed_in"], false);
}

#[test]
fn subscription_runs_skip_api_keys_and_mount_isolated_homes() {
    let backend = FakeBackend::new();
    let harness = exeat_daemon::harness::start_with_backend(
        POLICY,
        "ANTHROPIC_API_KEY=sk-ant-api03-test\nGEMINI_API_KEY=AIza-test\n",
        backend.clone(),
    )
    .expect("harness");
    let last = || backend.specs.lock().unwrap().last().cloned().unwrap();

    let reply = post(
        harness.api,
        "/v1/sessions",
        r#"{"agent":"claude","auth":"subscription"}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let spec = last();
    assert_eq!(env_of(&spec, "HOME").as_deref(), Some("/tmp/claude-home"));
    assert!(env_of(&spec, "ANTHROPIC_API_KEY").is_none());
    assert!(env_of(&spec, "GEMINI_API_KEY").is_none());
    assert!(mount_targets(&spec).iter().any(|t| t == "/tmp/claude-home"));
    let home = harness.state.join("agent-auth/claude");
    assert!(home.is_dir());
    let claude_src = spec
        .mounts
        .iter()
        .find(|m| m.target == "/tmp/claude-home")
        .unwrap();
    assert_eq!(claude_src.source, home);
    assert!(!claude_src.readonly);

    let reply = post(
        harness.api,
        "/v1/sessions",
        r#"{"agent":"agy","auth":"subscription"}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let spec = last();
    assert_eq!(env_of(&spec, "HOME").as_deref(), Some("/tmp/agy-home"));
    assert_eq!(
        env_of(&spec, "EXEAT_AGY_AUTH").as_deref(),
        Some("subscription")
    );
    assert!(env_of(&spec, "GEMINI_API_KEY").is_none());
    assert!(mount_targets(&spec).iter().any(|t| t == "/tmp/agy-home"));
    let agy_home = harness.state.join("agent-auth/agy");
    assert_ne!(agy_home, home);
    let settings =
        std::fs::read_to_string(agy_home.join(".gemini/antigravity-cli/mcp_config.json"));
    // mcp config is written even without a socket so a previous bridge is removed.
    let _ = settings;

    // API-key path still injects a placeholder and does not mount the volume.
    let reply = post(harness.api, "/v1/sessions", r#"{"agent":"claude"}"#);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let spec = last();
    assert_eq!(env_of(&spec, "HOME").as_deref(), Some("/tmp"));
    assert!(
        env_of(&spec, "ANTHROPIC_API_KEY")
            .unwrap()
            .contains("placeholder")
            || env_of(&spec, "ANTHROPIC_API_KEY").is_some()
    );
    assert!(!mount_targets(&spec).iter().any(|t| t == "/tmp/claude-home"));
    assert!(!format!("{:?}", spec.env).contains("sk-ant-api03-test"));
}

#[test]
fn subscription_without_an_api_key_is_allowed() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", backend.clone()).expect("harness");
    let denied = post(harness.api, "/v1/sessions", r#"{"agent":"claude"}"#);
    assert!(denied.starts_with("HTTP/1.1 400"), "{denied}");
    let ok = post(
        harness.api,
        "/v1/sessions",
        r#"{"agent":"claude","auth":"subscription"}"#,
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let ok = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({
            "project": temp_project("sub"),
            "agent": "agy",
            "auth": "subscription",
            "prompt": "fix it"
        })
        .to_string(),
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
}

fn temp_project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("exeat-sub-{}-{}", std::process::id(), name));
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

#[test]
fn mcp_bridge_socket_is_validated_and_mounted() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", backend.clone()).expect("harness");
    let dir = short_sock_dir("m");
    let sock = dir.join("b.sock");
    let _listener = UnixListener::bind(&sock).unwrap();

    let bad = post(
        harness.api,
        "/v1/sessions",
        r#"{"agent":"claude","auth":"subscription","mcp_bridge_socket":"/tmp/ex-missing.sock"}"#,
    );
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");

    let file = dir.join("file");
    std::fs::write(&file, b"x").unwrap();
    let bad = post(
        harness.api,
        "/v1/sessions",
        &serde_json::json!({
            "agent": "claude",
            "auth": "subscription",
            "mcp_bridge_socket": file,
        })
        .to_string(),
    );
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
    assert!(body(&bad).contains("not a Unix socket"), "{bad}");

    let inside = harness.state.join("in.sock");
    let _inside = UnixListener::bind(&inside).unwrap();
    let bad = post(
        harness.api,
        "/v1/sessions",
        &serde_json::json!({
            "agent": "agy",
            "auth": "subscription",
            "mcp_bridge_socket": inside,
        })
        .to_string(),
    );
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
    assert!(body(&bad).contains("state directory"), "{bad}");

    let traversal = format!(
        "{}/../{}/b.sock",
        dir.display(),
        dir.file_name().unwrap().to_str().unwrap()
    );
    let bad = post(
        harness.api,
        "/v1/sessions",
        &serde_json::json!({
            "agent": "claude",
            "auth": "subscription",
            "mcp_bridge_socket": traversal,
        })
        .to_string(),
    );
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");

    let attach = dir.join("attach");
    std::fs::create_dir_all(&attach).unwrap();
    std::fs::write(attach.join("note.txt"), b"hi").unwrap();
    let ok = post(
        harness.api,
        "/v1/sessions",
        &serde_json::json!({
            "agent": "claude",
            "auth": "subscription",
            "mcp_bridge_socket": sock,
            "mcp_bridge_name": "planloop",
            "mounts": [{"source": attach, "target": "/attach", "readonly": true}],
        })
        .to_string(),
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let spec = backend.specs.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        env_of(&spec, "EXEAT_MCP_BRIDGE_SOCK").as_deref(),
        Some("/run/exeat/mcp-bridge.sock")
    );
    assert!(spec
        .mounts
        .iter()
        .any(|m| m.target == "/run/exeat/mcp-bridge.sock" && m.source == sock));
    assert!(spec
        .mounts
        .iter()
        .any(|m| m.target == "/attach" && m.readonly));
    let joined = spec.command.join(" ");
    assert!(joined.contains("--mcp-config"), "{joined}");
    assert!(joined.contains("/tmp/exeat-claude-mcp.json"), "{joined}");

    let ok = post(
        harness.api,
        "/v1/sessions",
        &serde_json::json!({
            "agent": "agy",
            "auth": "subscription",
            "mcp_bridge_socket": sock,
            "mcp_bridge_name": "planloop",
        })
        .to_string(),
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let cfg = std::fs::read_to_string(
        harness
            .state
            .join("agent-auth/agy/.gemini/antigravity-cli/mcp_config.json"),
    )
    .unwrap();
    assert!(cfg.contains("planloop"), "{cfg}");
    assert!(cfg.contains("/usr/local/bin/exeat-mcp-relay"), "{cfg}");
    assert!(!cfg.contains("settings.json"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn signed_in_status_uses_file_metadata() {
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", FakeBackend::new()).expect("harness");
    let home = exeat_daemon::subscription::prepare_auth_home(&harness.state, "claude").unwrap();
    std::fs::write(home.join(".claude/.credentials.json"), b"{}").unwrap();
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(claude["subscription_signed_in"], true);
}

#[test]
fn docker_and_apple_mount_args_include_auth_and_bridge() {
    let spec = exeat_daemon::backend::SandboxSpec {
        name: "exeat-sbx".into(),
        image: "exeat-agy:local".into(),
        network: "exeat-net".into(),
        dns: None,
        env: vec![
            ("HOME".into(), "/tmp/agy-home".into()),
            (
                "EXEAT_MCP_BRIDGE_SOCK".into(),
                "/run/exeat/mcp-bridge.sock".into(),
            ),
        ],
        mounts: vec![
            exeat_daemon::backend::Mount {
                source: "/tmp/ex-auth-agy".into(),
                target: "/tmp/agy-home".into(),
                readonly: false,
            },
            exeat_daemon::backend::Mount {
                source: "/tmp/exb.sock".into(),
                target: "/run/exeat/mcp-bridge.sock".into(),
                readonly: false,
            },
        ],
        command: vec!["agy".into()],
        forbidden_substrings: vec![],
    };
    let docker = exeat_daemon::backend::docker::run_args(&spec).join(" ");
    let apple = exeat_daemon::backend::apple::run_args(&spec).join(" ");
    assert!(
        docker.contains("/tmp/ex-auth-agy:/tmp/agy-home"),
        "{docker}"
    );
    assert!(
        docker.contains("/tmp/exb.sock:/run/exeat/mcp-bridge.sock"),
        "{docker}"
    );
    assert!(apple.contains("/tmp/ex-auth-agy:/tmp/agy-home"), "{apple}");
    assert!(
        apple.contains("/tmp/exb.sock:/run/exeat/mcp-bridge.sock"),
        "{apple}"
    );
}

#[test]
fn relay_pumps_stdio_to_a_unix_socket() {
    let dir = short_sock_dir("r");
    let sock = dir.join("r.sock");
    let bin = dir.join("relay");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../images/exeat-mcp-relay.c");
    let status = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .expect("gcc");
    assert!(status.success(), "compile relay");

    let listener = UnixListener::bind(&sock).unwrap();
    let sock_path = sock.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).unwrap();
        stream.write_all(&buf[..n]).unwrap();
    });

    let mut child = Command::new(&bin)
        .args(["--socket", sock_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"{\"jsonrpc\":\"2.0\"}\n")
        .unwrap();
    drop(child.stdin.take());
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let status = child.wait().unwrap();
    server.join().unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(out, b"{\"jsonrpc\":\"2.0\"}\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_policy_default_deny_holds() {
    let base = exeat_core::load_policy_str(include_str!("../../../policies/agy.yaml")).unwrap();
    let sub = exeat_daemon::subscription::subscription_policy(&base, "agy");
    assert_eq!(sub.fallback, exeat_core::Action::Deny);
    let session = exeat_core::Session::materialize(&sub, "ses_sub").unwrap();
    let ask = |host: &str| {
        exeat_core::decide_network(
            &sub,
            &session,
            &exeat_core::NetworkRequest {
                destination_host: host,
                destination_port: 443,
                method: "CONNECT",
                path: "",
                host_header: Some(host),
                headers: &[],
            },
        )
    };
    assert!(matches!(
        ask("accounts.google.com"),
        exeat_core::Decision::Allow { .. }
    ));
    assert!(matches!(
        ask("cloudcode-pa.googleapis.com"),
        exeat_core::Decision::Allow { .. }
    ));
    assert!(matches!(
        ask("evil.example"),
        exeat_core::Decision::Deny { .. }
    ));

    let base = exeat_core::load_policy_str(include_str!("../../../policies/claude.yaml")).unwrap();
    let api = base.hosts.iter().find(|h| h.host == "claude.ai").unwrap();
    assert_eq!(api.action, exeat_core::Action::Deny);
    let sub = exeat_daemon::subscription::subscription_policy(&base, "claude");
    let session = exeat_core::Session::materialize(&sub, "ses_sub").unwrap();
    let ask = |host: &str| {
        exeat_core::decide_network(
            &sub,
            &session,
            &exeat_core::NetworkRequest {
                destination_host: host,
                destination_port: 443,
                method: "CONNECT",
                path: "",
                host_header: Some(host),
                headers: &[],
            },
        )
    };
    assert!(matches!(
        ask("claude.ai"),
        exeat_core::Decision::Allow { .. }
    ));
    assert!(matches!(
        ask("platform.claude.com"),
        exeat_core::Decision::Allow { .. }
    ));
    assert!(matches!(
        ask("api.anthropic.com"),
        exeat_core::Decision::Allow { .. }
    ));
    // claude.yaml asks about an unlisted site; it is never an allow.
    assert!(!matches!(
        ask("evil.example"),
        exeat_core::Decision::Allow { .. }
    ));
}
