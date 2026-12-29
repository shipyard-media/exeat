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
    /// The program exeat runs for image work. "fake" is on no PATH.
    engine: String,
    specs: std::sync::Mutex<Vec<exeat_daemon::backend::SandboxSpec>>,
}

impl FakeBackend {
    fn new() -> std::sync::Arc<Self> {
        Self::with_engine("fake")
    }

    fn with_engine(engine: &str) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            engine: engine.to_string(),
            specs: std::sync::Mutex::new(Vec::new()),
        })
    }
}

impl exeat_daemon::backend::Backend for FakeBackend {
    fn name(&self) -> &str {
        &self.engine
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
    // macOS maps /tmp to /private/tmp; compare mounts against the real path.
    dir.canonicalize().unwrap()
}

#[test]
fn health_and_setup_advertise_mcp_bridge() {
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", FakeBackend::new()).expect("harness");
    let health = json_body(&get(harness.api, "/v1/health"));
    let caps = health["capabilities"].as_array().unwrap();
    assert!(caps.iter().any(|c| c == "egress.v1"), "{health}");
    assert!(caps.iter().any(|c| c == "mcp_bridge"), "{health}");
    assert!(caps.iter().any(|c| c == "subscription_login"), "{health}");
    let setup = json_body(&get(harness.api, "/v1/setup"));
    assert_eq!(setup["mcp_bridge"], true);
    assert_eq!(setup["subscription_login"], true);
    let agents = setup["agents"].as_array().unwrap();
    let claude = agents.iter().find(|a| a["name"] == "claude").unwrap();
    let agy = agents.iter().find(|a| a["name"] == "agy").unwrap();
    assert_eq!(claude["subscription_signed_in"], false);
    assert_eq!(agy["subscription_signed_in"], false);
    let addons = json_body(&get(harness.api, "/v1/addons"));
    let claude_addon = addons["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(claude_addon["subscription_signed_in"], false);
}

/// A Mac that added Claude Code before its image had the MCP relay: the image
/// answers, but exeat has to say it is outdated, and an update has to clear
/// that even when the engine's `image inspect` shows no labels.
#[cfg(unix)]
#[test]
fn an_agent_image_from_an_older_recipe_is_outdated_until_updated() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("exeat-old-image-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let engine = dir.join("engine");
    std::fs::write(
        &engine,
        "#!/bin/sh\n[ \"$1\" = run ] && echo '2.1.400 (Claude Code)' && exit 0\n[ \"$1\" = image ] && [ \"$3\" != exeat-claude:local ] && exit 1\necho '[{}]'\n",
    )
    .unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o755)).unwrap();
    let harness = exeat_daemon::harness::start_with_backend(
        POLICY,
        "",
        FakeBackend::with_engine(engine.to_str().unwrap()),
    )
    .expect("harness");
    let row = |name: &str| {
        json_body(&get(harness.api, "/v1/addons"))["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(row("claude")["installed"], true);
    assert_eq!(row("claude")["outdated"], true);
    assert!(row("claude").get("version").is_none());
    // One that isn't here is not outdated, it is not added.
    assert_eq!(row("codex")["installed"], false);
    assert!(row("codex").get("outdated").is_none());

    let reply = post(harness.api, "/v1/addons/claude/update", "");
    assert!(reply.starts_with("HTTP/1.1 202"), "{reply}");
    // Looking up the newest version may take a while when there is no network.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    while row("claude")["build"]["state"] != "ready" {
        assert!(std::time::Instant::now() < deadline, "{}", row("claude"));
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(row("claude").get("outdated").is_none(), "{}", row("claude"));
    // The tool's own word for its version, and when it was built (kip#304).
    assert_eq!(row("claude")["version"], "2.1.400");
    assert!(row("claude")["updated_at"].is_string());
    assert!(row("codex").get("version").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Tools are updated by themselves until the owner turns that off (kip#304).
#[test]
fn automatic_updates_have_a_switch() {
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", FakeBackend::new()).expect("harness");
    let on = || json_body(&get(harness.api, "/v1/addons"))["automatic_updates"].clone();
    let put = |body: &str| {
        let length = body.len();
        http(
            harness.api,
            &format!("PUT /v1/addons/automatic-updates HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"),
        )
    };
    assert_eq!(on(), true);
    assert!(put(r#"{"on": false}"#).starts_with("HTTP/1.1 200"));
    assert_eq!(on(), false);
    assert!(put(r#"{"on": "yes"}"#).starts_with("HTTP/1.1 400"));
    assert_eq!(on(), false);
    assert!(put(r#"{"on": true}"#).starts_with("HTTP/1.1 200"));
    assert_eq!(on(), true);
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
    assert!(
        !agy_home
            .join(".gemini/antigravity-cli/mcp_config.json")
            .exists(),
        "the host must not write mcp_config.json into the auth volume"
    );

    // API-key path still injects a placeholder and does not mount the volume.
    let reply = post(harness.api, "/v1/sessions", r#"{"agent":"claude"}"#);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let spec = last();
    assert_eq!(env_of(&spec, "HOME").as_deref(), Some("/tmp"));
    let key = env_of(&spec, "ANTHROPIC_API_KEY").expect("API-key run gets a placeholder");
    assert!(
        key.contains("placeholder") || key.starts_with("exeat-"),
        "{key}"
    );
    assert_ne!(key, "sk-ant-api03-test");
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
    let sock_canon = sock.canonicalize().unwrap();
    assert!(spec
        .mounts
        .iter()
        .any(|m| { m.target == "/run/exeat/mcp-bridge.sock" && m.source == sock_canon }));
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
    let spec = backend.specs.lock().unwrap().last().cloned().unwrap();
    let mount = spec
        .mounts
        .iter()
        .find(|m| m.target == "/tmp/agy-home/.gemini/antigravity-cli/mcp_config.json")
        .expect("agy mcp_config.json is a per-run read-only mount");
    assert!(mount.readonly);
    assert!(mount.source.ends_with("agy-mcp.json"));
    let cfg = std::fs::read_to_string(&mount.source).unwrap();
    assert!(cfg.contains("planloop"), "{cfg}");
    assert!(cfg.contains("/usr/local/bin/exeat-mcp-relay"), "{cfg}");
    assert!(!cfg.contains("settings.json"));
    assert!(
        !harness
            .state
            .join("agent-auth/agy/.gemini/antigravity-cli/mcp_config.json")
            .exists(),
        "auth volume must not hold a host-written mcp_config.json"
    );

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
        interactive: false,
        room: None,
    };
    let docker = exeat_daemon::backend::docker::run_args(&spec).join(" ");
    let apple = exeat_daemon::backend::apple::run_args(&spec).join(" ");
    assert!(
        !docker
            .split_whitespace()
            .any(|arg| arg == "-i" || arg == "-t"),
        "headless docker run must not keep stdin open: {docker}"
    );
    assert!(
        !apple.contains("--interactive") && !apple.contains("--tty"),
        "headless apple run must not keep stdin open: {apple}"
    );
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
    let sub = exeat_daemon::subscription::subscription_policy(&base, "agy").unwrap();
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
    // agy.yaml asks about an unlisted site; it is never an allow.
    assert!(!matches!(
        ask("evil.example"),
        exeat_core::Decision::Allow { .. }
    ));

    let base = exeat_core::load_policy_str(include_str!("../../../policies/claude.yaml")).unwrap();
    let api = base.hosts.iter().find(|h| h.host == "claude.ai").unwrap();
    assert_eq!(api.action, exeat_core::Action::Deny);
    let sub = exeat_daemon::subscription::subscription_policy(&base, "claude").unwrap();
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

#[test]
fn login_and_mcp_edge_cases() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", backend.clone()).expect("harness");
    let missing_agent = post(
        harness.api,
        "/v1/sessions",
        r#"{"auth":"subscription","login":true}"#,
    );
    assert!(missing_agent.starts_with("HTTP/1.1 400"), "{missing_agent}");

    let dir = short_sock_dir("e");
    let sock = dir.join("b.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    let login_mcp = post(
        harness.api,
        "/v1/sessions",
        &serde_json::json!({
            "agent": "claude",
            "auth": "subscription",
            "login": true,
            "mcp_bridge_socket": sock,
        })
        .to_string(),
    );
    assert!(login_mcp.starts_with("HTTP/1.1 400"), "{login_mcp}");

    let login = post(
        harness.api,
        "/v1/sessions",
        r#"{"agent":"claude","auth":"subscription","login":true}"#,
    );
    assert!(login.starts_with("HTTP/1.1 200"), "{login}");
    let spec = backend.specs.lock().unwrap().last().cloned().unwrap();
    assert!(spec.interactive, "login keeps stdin open for attach");
    let joined = spec.command.join(" ");
    assert!(joined.contains("auth login --claudeai"), "{joined}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn interactive_flag_is_gated_on_login() {
    let spec = exeat_daemon::backend::SandboxSpec {
        name: "exeat-sbx".into(),
        image: "exeat-claude:local".into(),
        network: "exeat-net".into(),
        dns: None,
        env: vec![],
        mounts: vec![],
        command: vec!["claude".into()],
        forbidden_substrings: vec![],
        interactive: true,
        room: None,
    };
    let docker = exeat_daemon::backend::docker::run_args(&spec).join(" ");
    let apple = exeat_daemon::backend::apple::run_args(&spec).join(" ");
    assert!(docker.contains(" -i "), "{docker}");
    assert!(apple.contains("--interactive"), "{apple}");
}

#[test]
fn relay_handles_large_bidirectional_traffic_and_server_eof() {
    let dir = short_sock_dir("L");
    let sock = dir.join("r.sock");
    let bin = dir.join("relay");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../images/exeat-mcp-relay.c");
    assert!(Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap()
        .success());

    let listener = UnixListener::bind(&sock).unwrap();
    let payload = vec![b'a'; 32 * 1024];
    let expect = payload.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut got = vec![0u8; expect.len()];
        stream.read_exact(&mut got).unwrap();
        assert_eq!(got, expect);
        stream.write_all(&got).unwrap();
        // EOF: close the socket so the relay must exit instead of hanging.
    });

    let mut child = Command::new(&bin)
        .args(["--socket", sock.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(&payload).unwrap();
    drop(child.stdin.take());
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let status = child.wait().unwrap();
    server.join().unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(out, payload);

    let missing = Command::new(&bin)
        .args(["--socket", "/tmp/ex-no-such.sock"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!missing.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn agy_entrypoint_keeps_existing_subscription_settings() {
    let dir = short_sock_dir("p");
    let home = dir.join("home");
    std::fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
    let settings = home.join(".gemini/antigravity-cli/settings.json");
    std::fs::write(&settings, b"{\"keep\":true}\n").unwrap();
    let etc = dir.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("agy-settings-subscription.json"), b"{}\n").unwrap();
    std::fs::write(
        etc.join("agy-settings.json"),
        b"{\"modelProvider\":\"gemini\"}\n",
    )
    .unwrap();
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../images/agy/entrypoint.sh");
    let text = std::fs::read_to_string(&script).unwrap();
    let rewritten = text
        .replace("/etc/exeat", etc.to_str().unwrap())
        .replace("exec /entrypoint.sh \"$@\"", "exit 0");
    let local = dir.join("entrypoint.sh");
    std::fs::write(&local, rewritten).unwrap();
    let status = Command::new("sh")
        .arg(&local)
        .env("HOME", &home)
        .env("EXEAT_AGY_AUTH", "subscription")
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(&settings).unwrap(),
        "{\"keep\":true}\n"
    );
    // What an older image left: agy would ask for a key and refuse the
    // Google account (#66). Only that goes.
    std::fs::write(&settings, b"{\"modelProvider\":\"gemini\",\"keep\":true}\n").unwrap();
    let run = |auth: &str| {
        let status = Command::new("sh")
            .arg(&local)
            .env("HOME", &home)
            .env("EXEAT_AGY_AUTH", auth)
            .status()
            .unwrap();
        assert!(status.success());
        json_text(&settings)
    };
    let after = run("subscription");
    assert!(after.get("modelProvider").is_none(), "{after}");
    // Settings that can't be read are replaced.
    std::fs::write(&settings, b"{\"modelProvider\": broken").unwrap();
    assert_eq!(run("subscription"), serde_json::json!({}));
    // An API-key run still gets its provider.
    assert_eq!(run("api-key")["modelProvider"], "gemini");
    let _ = std::fs::remove_dir_all(&dir);
}

fn json_text(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// An Antigravity image from before subscription runs can't sign in to a
/// Google account, so the sign-in updates it first and says so (#66).
#[test]
fn an_old_antigravity_is_updated_before_its_sign_in() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("exeat-old-agy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let engine = dir.join("engine");
    std::fs::write(&engine, "#!/bin/sh\necho '[{}]'\n").unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o755)).unwrap();
    let backend = FakeBackend::with_engine(engine.to_str().unwrap());
    let harness =
        exeat_daemon::harness::start_with_backend(POLICY, "", backend.clone()).expect("harness");
    let start = || {
        post(
            harness.api,
            "/v1/sign-in/agy",
            r#"{"method":"agy-subscription"}"#,
        )
    };
    let reply = start();
    assert!(reply.starts_with("HTTP/1.1 409"), "{reply}");
    assert!(reply.contains("has to be updated"), "{reply}");
    assert!(backend.specs.lock().unwrap().is_empty());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    while start().contains("has to be updated") {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!backend.specs.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

const MULTI_POLICY: &str = r#"
version: 1
default: deny
unlisted_sites: ask
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
    auth: ["anthropic"]
  agy:
    image: exeat-agy:local
    command: ["agy"]
    secrets: ["gemini"]
  codex:
    image: exeat-codex:local
    command: ["codex"]
    auth: ["openai"]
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
  - id: openai
    env: OPENAI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: ["api.openai.com"]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secret: anthropic
  - host: generativelanguage.googleapis.com
    action: allow
    secret: gemini
  - host: api.openai.com
    action: allow
    secret: openai
"#;

#[test]
fn merged_policy_makes_claude_agy_and_codex_available() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = root.join("policies");
    let paths: Vec<PathBuf> = [
        "agy.yaml",
        "claude.yaml",
        "codex.yaml",
        "default.yaml",
        "grok.yaml",
        "ollama.yaml",
    ]
    .into_iter()
    .map(|name| dir.join(name))
    .collect();
    let merged = exeat_core::load_policy_files(&paths).unwrap();
    for name in ["claude", "agy", "codex"] {
        assert!(merged.agent(name).is_some(), "{name}");
    }
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let agents = setup["agents"].as_array().unwrap();
    for name in ["claude", "agy", "codex"] {
        let agent = agents.iter().find(|a| a["name"] == name).unwrap();
        assert_eq!(agent["available"], true, "{name}: {setup}");
    }
}

#[test]
fn codex_subscription_run_mounts_an_isolated_home() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", backend.clone()).unwrap();
    let reply = post(
        harness.api,
        "/v1/sessions",
        r#"{"agent":"codex","auth":"subscription"}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let spec = backend.specs.lock().unwrap().last().cloned().unwrap();
    assert_eq!(env_of(&spec, "HOME").as_deref(), Some("/tmp/codex-home"));
    assert_eq!(
        env_of(&spec, "CODEX_HOME").as_deref(),
        Some("/tmp/codex-home/.codex")
    );
    assert!(mount_targets(&spec).iter().any(|t| t == "/tmp/codex-home"));
    assert!(env_of(&spec, "OPENAI_API_KEY").is_none());
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let codex = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "codex")
        .unwrap();
    assert_eq!(codex["subscription_signed_in"], false);
}

fn scripted(
    ctx: &exeat_daemon::state::Shared,
    lines: &[&str],
    expect_code: Option<&str>,
    marker: Option<&str>,
    hang: bool,
) {
    exeat_daemon::subscription_login::set_scripted_login(
        ctx,
        exeat_daemon::subscription_login::ScriptedLogin::basic(
            lines.iter().map(|line| (*line).to_string()).collect(),
            expect_code.map(str::to_string),
            marker.map(str::to_string),
            false,
            hang,
        ),
    );
}

#[test]
fn subscription_sign_in_lifecycle_never_leaks_secrets() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    scripted(
        &harness.ctx,
        &[
            "Open https://claude.ai/oauth/authorize?x=1",
            "Paste the authorization code:",
            "leftover sk-ant-oat01-should-not-leak",
        ],
        Some("paste-me"),
        Some(".claude/.credentials.json"),
        true,
    );
    let idle = json_body(&get(harness.api, "/v1/sign-in/claude"));
    assert_eq!(idle["subscription_signed_in"], false);
    assert!(idle["account"].is_null(), "{idle}");
    let methods = idle["methods"].as_array().unwrap();
    assert!(methods.iter().any(|m| m["id"] == "claude-subscription"
        && m["kind"] == "subscription"
        && m["signed_in"] == false));

    let started = json_body(&post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription"}"#,
    ));
    let started_text = started.to_string();
    assert!(!started_text.contains("sk-ant-oat01"), "{started_text}");
    assert_eq!(started["account"]["status"], "needs_code", "{started}");
    assert_eq!(
        started["account"]["url"],
        "https://claude.ai/oauth/authorize?x=1"
    );
    assert_eq!(started["account"]["needs_code"], true);

    let bad = post(
        harness.api,
        "/v1/sign-in/claude",
        "{\"method\":\"claude-subscription\",\"code\":\"bad\\ncode\"}",
    );
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");

    let submitted = json_body(&post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription","code":"paste-me"}"#,
    ));
    assert_eq!(submitted["account"]["status"], "signed_in", "{submitted}");
    assert!(submitted["account"]["url"].is_null(), "{submitted}");
    assert!(submitted["account"]["user_code"].is_null(), "{submitted}");
    assert_eq!(submitted["subscription_signed_in"], true);
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(claude["subscription_signed_in"], true);

    let cancelled = json_body(&http(
        harness.api,
        "DELETE /v1/sign-in/claude/claude-subscription?cancel_only=true HTTP/1.1\r\nHost: localhost\r\n\r\n",
    ));
    assert_eq!(cancelled["subscription_signed_in"], true, "{cancelled}");

    let signed_out = json_body(&http(
        harness.api,
        "DELETE /v1/sign-in/claude/claude-subscription HTTP/1.1\r\nHost: localhost\r\n\r\n",
    ));
    assert_eq!(signed_out["subscription_signed_in"], false, "{signed_out}");
}

#[test]
fn codex_device_login_reports_url_and_user_code() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    scripted(
        &harness.ctx,
        &[
            "Open https://auth.openai.com/codex/device",
            "Enter this one-time code WXYZ-1234",
        ],
        None,
        None,
        true,
    );
    let started = json_body(&post(
        harness.api,
        "/v1/sign-in/codex",
        r#"{"method":"codex-subscription"}"#,
    ));
    assert_eq!(started["account"]["status"], "pending", "{started}");
    assert_eq!(
        started["account"]["url"],
        "https://auth.openai.com/codex/device"
    );
    assert_eq!(started["account"]["user_code"], "WXYZ-1234");
    assert_eq!(started["account"]["needs_code"], false);

    let missing = post(
        harness.api,
        "/v1/sign-in/grok",
        r#"{"method":"claude-subscription"}"#,
    );
    assert!(
        missing.starts_with("HTTP/1.1 400") || missing.starts_with("HTTP/1.1 404"),
        "{missing}"
    );

    let only_claude = r#"
version: 1
default: deny
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
"#;
    let harness =
        exeat_daemon::harness::start_with_backend(only_claude, "", FakeBackend::new()).unwrap();
    scripted(
        &harness.ctx,
        &["Open https://accounts.google.com/o/oauth2"],
        Some("x"),
        Some(".gemini/antigravity-cli/antigravity-oauth-token"),
        true,
    );
    let refused = post(
        harness.api,
        "/v1/sign-in/agy",
        r#"{"method":"agy-subscription"}"#,
    );
    assert!(refused.starts_with("HTTP/1.1 409"), "{refused}");
}

#[test]
fn subscription_login_timeout_and_failure_are_generic() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    exeat_daemon::subscription_login::set_scripted_login(
        &harness.ctx,
        exeat_daemon::subscription_login::ScriptedLogin::basic(
            vec!["starting".into(), "token=super-secret-value".into()],
            None,
            None,
            true,
            false,
        ),
    );
    let failed = json_body(&post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription"}"#,
    ));
    let text = failed.to_string();
    assert_eq!(failed["account"]["status"], "failed", "{failed}");
    assert!(!text.contains("super-secret-value"), "{text}");
    assert_eq!(failed["account"]["error"], "the sign-in didn't finish");
    assert!(failed["account"]["url"].is_null(), "{failed}");
}

/// A CLI that gives up before it shows a page says why, and so does the app
/// (#66). After the page, what it says may repeat the pasted code.
#[test]
fn a_sign_in_that_ends_without_a_page_says_why() {
    let failure = |agent: &str, lines: &[&str]| {
        let harness =
            exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new())
                .unwrap();
        exeat_daemon::subscription_login::set_scripted_login(
            &harness.ctx,
            exeat_daemon::subscription_login::ScriptedLogin::basic(
                lines.iter().map(|l| l.to_string()).collect(),
                None,
                None,
                true,
                false,
            ),
        );
        let reply = json_body(&post(
            harness.api,
            &format!("/v1/sign-in/{agent}"),
            &format!(r#"{{"method":"{agent}-subscription"}}"#),
        ));
        assert_eq!(reply["account"]["status"], "failed", "{reply}");
        reply["account"]["error"].as_str().unwrap().to_string()
    };
    // What agy 1.6.1 said on a Mac, Dec 28.
    let agy = failure(
        "agy",
        &["modelProvider is set to \"gemini\" in settings.json, but the GEMINI_API_KEY environment variable is not set"],
    );
    assert!(
        agy.contains("Antigravity on this Mac is set to use an API key"),
        "{agy}"
    );
    assert_eq!(
        failure(
            "claude",
            &["starting", "Error: the service is not available in your region"]
        ),
        "Claude Code ended the sign-in. It said: Error: the service is not available in your region"
    );
    for doubtful in [
        "Error: bad code ABCD-1234",
        "Error: token=super-secret-value",
        "Error: see https://claude.ai/oauth/authorize?code=1",
        "Error: no account for someone@example.com",
        "Error: rejected sk4ant8abc",
    ] {
        let shown = failure("codex", &[doubtful]);
        assert_eq!(shown, "the sign-in didn't finish", "{doubtful}");
    }
    let after_the_page = failure(
        "claude",
        &[
            "Open https://claude.ai/oauth/authorize?x=1",
            "Error: invalid reply",
        ],
    );
    assert_eq!(after_the_page, "the sign-in didn't finish");
}

#[test]
fn reauth_does_not_finish_before_the_cli_exits() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    let home = exeat_daemon::subscription::prepare_auth_home(&harness.state, "claude").unwrap();
    std::fs::write(home.join(".claude/.credentials.json"), b"expired").unwrap();
    scripted(
        &harness.ctx,
        &[
            "Open https://claude.ai/oauth/authorize?reauth=1",
            "Paste the authorization code:",
        ],
        Some("paste-me"),
        Some(".claude/.credentials.json"),
        true,
    );
    let started = json_body(&post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription"}"#,
    ));
    assert_eq!(started["account"]["status"], "needs_code", "{started}");
    assert_eq!(
        started["account"]["url"],
        "https://claude.ai/oauth/authorize?reauth=1"
    );
    assert_ne!(started["account"]["status"], "signed_in");
}

#[test]
fn concurrent_starts_keep_one_live_session() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut script = exeat_daemon::subscription_login::ScriptedLogin::basic(
        vec![
            "Open https://claude.ai/oauth/authorize?x=1".into(),
            "Paste the authorization code:".into(),
        ],
        Some("paste-me".into()),
        Some(".claude/.credentials.json".into()),
        false,
        true,
    );
    script.start_delay_ms = 150;
    script.live = Some(live.clone());
    exeat_daemon::subscription_login::set_scripted_login(&harness.ctx, script);
    let api = harness.api;
    let first = std::thread::spawn(move || {
        post(
            api,
            "/v1/sign-in/claude",
            r#"{"method":"claude-subscription"}"#,
        )
    });
    std::thread::sleep(Duration::from_millis(30));
    let second = post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription"}"#,
    );
    let first = first.join().unwrap();
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), 1);

    let cancelled = json_body(&http(
        harness.api,
        "DELETE /v1/sign-in/claude/claude-subscription?cancel_only=true HTTP/1.1\r\nHost: localhost\r\n\r\n",
    ));
    assert_eq!(cancelled["account"]["status"], "cancelled", "{cancelled}");
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn cancel_during_spawn_does_not_keep_the_new_session() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut script = exeat_daemon::subscription_login::ScriptedLogin::basic(
        vec!["Open https://claude.ai/oauth/authorize?x=1".into()],
        Some("paste-me".into()),
        Some(".claude/.credentials.json".into()),
        false,
        true,
    );
    script.start_delay_ms = 200;
    script.live = Some(live.clone());
    exeat_daemon::subscription_login::set_scripted_login(&harness.ctx, script);
    let api = harness.api;
    let start = std::thread::spawn(move || {
        post(
            api,
            "/v1/sign-in/claude",
            r#"{"method":"claude-subscription"}"#,
        )
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let status = json_body(&get(harness.api, "/v1/sign-in/claude"));
        let account = status["account"]["status"].as_str();
        if account == Some("pending") || account == Some("needs_code") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "login never reserved a job: {status}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let cancelled = json_body(&http(
        harness.api,
        "DELETE /v1/sign-in/claude/claude-subscription?cancel_only=true HTTP/1.1\r\nHost: localhost\r\n\r\n",
    ));
    let started = start.join().unwrap();
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    assert_eq!(cancelled["account"]["status"], "cancelled", "{cancelled}");
    let status = json_body(&get(harness.api, "/v1/sign-in/claude"));
    assert_eq!(status["account"]["status"], "cancelled", "{status}");
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn split_login_output_still_parses_the_url() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    let mut script = exeat_daemon::subscription_login::ScriptedLogin::basic(
        Vec::new(),
        Some("paste-me".into()),
        Some(".claude/.credentials.json".into()),
        false,
        true,
    );
    script.chunks = Some(vec![
        "Open https://claude.ai/oau".into(),
        "th/authorize?x=1\nPaste the authorization code:\n".into(),
    ]);
    exeat_daemon::subscription_login::set_scripted_login(&harness.ctx, script);
    let started = json_body(&post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription"}"#,
    ));
    assert_eq!(
        started["account"]["url"], "https://claude.ai/oauth/authorize?x=1",
        "{started}"
    );
}

#[test]
fn abandoned_login_is_reaped_without_a_poll() {
    let harness =
        exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", FakeBackend::new()).unwrap();
    let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut script = exeat_daemon::subscription_login::ScriptedLogin::basic(
        vec!["Open https://claude.ai/oauth/authorize?x=1".into()],
        Some("paste-me".into()),
        Some(".claude/.credentials.json".into()),
        false,
        true,
    );
    script.live = Some(live.clone());
    exeat_daemon::subscription_login::set_scripted_login(&harness.ctx, script);
    let started = json_body(&post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription"}"#,
    ));
    assert_eq!(started["account"]["status"], "pending", "{started}");
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), 1);
    exeat_daemon::subscription_login::reap_expired(&harness.ctx, Duration::from_secs(0));
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), 0);
    let status = json_body(&get(harness.api, "/v1/sign-in/claude"));
    assert_eq!(status["account"]["status"], "failed", "{status}");
    assert!(status["account"]["url"].is_null(), "{status}");
}

/// Stands in for Apple's `container` 1.7.1: no `attach`, and no terminal for
/// `--tty`. `run` keeps where the guest's folders are, and `exec` runs its
/// command here with the vendor CLI below on PATH.
const FAKE_CONTAINER: &str = r##"#!/bin/sh
here=$(dirname "$0")
echo "$*" >> "$here/calls"
cmd=$1; shift
case "$cmd" in
  run)
    if [ -f "$here/refuse" ]; then echo "Error: image not found" >&2; exit 1; fi
    for arg in "$@"; do
      case "$arg" in
        --tty|--interactive) echo "Error: no terminal" >&2; exit 1 ;;
        *:/run/exeat-out) out=${arg%:/run/exeat-out} ;;
        *:/tmp/claude-home) home=${arg%:/tmp/claude-home} ;;
      esac
    done
    echo "$home" > "$here/home"
    echo "$out" > "$here/out"
    (sleep 0.3; echo ipv6=off > "$out/exit") >/dev/null 2>&1 &
    ;;
  inspect)
    if [ -f "$here/deleted" ]; then echo "container not found" >&2; exit 1; fi
    echo '[{"status":{"state":"running","networks":[{"ipv4Address":"192.168.220.9/24","ipv4Gateway":"192.168.220.1"}]}}]'
    ;;
  logs) ;;
  delete) touch "$here/deleted" ;;
  exec)
    [ "$1" = --interactive ] || { echo "Error: stdin is closed" >&2; exit 1; }
    shift 2
    [ "$1 $2" = "sh -c" ] || exit 64
    script=$3; shift 4
    HOME=$(cat "$here/home") PATH="$here:$PATH" exec sh -c "$script" "$(cat "$here/out")/exit" "$@"
    ;;
  *) echo "Error: unknown command '$cmd'" >&2; exit 64 ;;
esac
"##;

/// Prints and asks exactly as Claude Code 2.1 does with no terminal: the
/// prompt has no newline, and a code that was cut short is asked for again.
const FAKE_CLAUDE: &str = r##"#!/bin/sh
[ "$*" = "auth login --claudeai" ] || exit 64
echo "Opening browser to sign in…"
echo "If the browser didn't open, visit:"
echo "https://claude.ai/oauth/authorize?x=1"
printf 'Paste code here if prompted > '
while read -r code; do
  case "$code" in
    good#code) mkdir -p "$HOME/.claude"; echo x > "$HOME/.claude/.credentials.json"; exit 0 ;;
    *#*) echo "Couldn't log in: That code wasn't accepted." >&2; exit 1 ;;
    *) echo "That doesn't look like the full code. Copy all of it, including the # in the middle." >&2 ;;
  esac
done
"##;

fn fake_apple(tag: &str) -> (PathBuf, std::sync::Arc<dyn exeat_daemon::backend::Backend>) {
    use std::os::unix::fs::PermissionsExt;
    let dir = short_sock_dir(tag);
    for (name, text) in [("container", FAKE_CONTAINER), ("claude", FAKE_CLAUDE)] {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let backend = exeat_daemon::backend::apple::AppleBackend::from_bin(dir.join("container"));
    (dir, std::sync::Arc::new(backend))
}

fn wait_for_account(
    api: std::net::SocketAddr,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let status = json_body(&get(api, "/v1/sign-in/claude"));
        if done(&status["account"]) || std::time::Instant::now() > deadline {
            return status;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn claude_signs_in_through_apple_container() {
    let (dir, backend) = fake_apple("ap");
    let harness = exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", backend).unwrap();
    let start = r#"{"method":"claude-subscription"}"#;
    let started = post(harness.api, "/v1/sign-in/claude", start);
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let asked = wait_for_account(harness.api, |a| a["needs_code"] == true);
    assert_eq!(
        asked["account"]["url"], "https://claude.ai/oauth/authorize?x=1",
        "{asked}"
    );
    assert_eq!(asked["account"]["status"], "needs_code", "{asked}");

    // A code that was cut short: the CLI waits, so the box comes back.
    post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription","code":"good"}"#,
    );
    let again = wait_for_account(harness.api, |a| a["needs_code"] == true);
    assert_eq!(again["account"]["status"], "needs_code", "{again}");

    post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription","code":"good#code"}"#,
    );
    let signed_in = wait_for_account(harness.api, |a| a["status"] == "signed_in");
    assert_eq!(signed_in["account"]["status"], "signed_in", "{signed_in}");
    assert_eq!(signed_in["subscription_signed_in"], true);

    let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
    assert!(!calls.contains("attach"), "{calls}");
    assert!(calls.contains("claude auth login --claudeai"), "{calls}");
    assert!(calls.contains("delete --force"), "{calls}");
    assert!(!calls.contains("good#code"), "{calls}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_apple_start_says_why_without_the_environment() {
    let (dir, backend) = fake_apple("ar");
    std::fs::write(dir.join("refuse"), "").unwrap();
    let harness = exeat_daemon::harness::start_with_backend(MULTI_POLICY, "", backend).unwrap();
    let refused = post(
        harness.api,
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription"}"#,
    );
    assert!(refused.starts_with("HTTP/1.1 500"), "{refused}");
    assert_eq!(
        json_body(&refused)["error"],
        "container run failed: Error: image not found"
    );
    let status = json_body(&get(harness.api, "/v1/sign-in/claude"));
    assert_eq!(status["account"]["status"], "failed", "{status}");
    assert_eq!(status["account"]["error"], "the sign-in couldn't start");
    let _ = std::fs::remove_dir_all(&dir);
}
