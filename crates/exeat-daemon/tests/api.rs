use exeat_daemon::harness::start;
use std::io::{Read, Write};
use std::thread;
use std::time::{Duration, Instant};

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

#[test]
fn host_api_lists_sessions_decisions_and_session_allows() {
    // The loopback port is filled in after the recorder binds.
    let recorder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = recorder.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in recorder.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let yaml = format!(
        r#"
version: 1
default: deny
hosts:
  - host: hooks.example.test
    action: ask
    upstream: http://127.0.0.1:{port}
"#
    );
    let harness = start(&yaml, "").expect("harness");

    let sessions = http(
        harness.api,
        "GET /v1/sessions HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(sessions.starts_with("HTTP/1.1 200"), "{sessions}");
    assert!(body(&sessions).contains("\"sessions\":[]"));

    let proxy = harness.proxy;
    let first = thread::spawn(move || {
        http(
            proxy,
            "GET http://hooks.example.test/push HTTP/1.1\r\nHost: hooks.example.test\r\n\r\n",
        )
    });
    let id = wait_id(harness.api);
    let pending = http(
        harness.api,
        "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(body(&pending).contains(&id));
    assert!(body(&pending).contains("hooks.example.test"));

    let payload = r#"{"always":true}"#;
    let approve = http(
        harness.api,
        &format!(
            "POST /v1/approvals/{id}/approve HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        ),
    );
    assert!(approve.starts_with("HTTP/1.1 200"), "{approve}");
    let first_body = first.join().unwrap();
    assert!(
        first_body.starts_with("HTTP/1.1 204") || first_body.contains("204"),
        "{first_body}"
    );

    let second = http(
        harness.proxy,
        "GET http://hooks.example.test/again HTTP/1.1\r\nHost: hooks.example.test\r\n\r\n",
    );
    assert!(
        second.starts_with("HTTP/1.1 204") || second.contains("204"),
        "second request should not wait: {second}"
    );
    let still = http(
        harness.api,
        "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(body(&still).contains("\"approvals\":[]"), "{still}");

    let decisions = http(
        harness.api,
        "GET /v1/decisions?limit=20 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(decisions.starts_with("HTTP/1.1 200"), "{decisions}");
    let decisions_body = body(&decisions);
    assert!(decisions_body.contains("\"decision\":\"ask\""));
    assert!(decisions_body.contains("\"decision\":\"approve\""));
    assert!(decisions_body.contains("hooks.example.test"));
    assert!(!decisions_body.contains("demo-real"));
}

fn wait_id(api: std::net::SocketAddr) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = http(api, "GET /v1/approvals HTTP/1.1\r\nHost: localhost\r\n\r\n");
        if let Some(id) = body(&response)
            .split("\"id\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
        {
            if !id.is_empty() {
                return id.to_string();
            }
        }
        if Instant::now() > deadline {
            panic!("no approval appeared: {response}");
        }
        thread::sleep(Duration::from_millis(40));
    }
}

/// Stands in for a container engine: `run` succeeds, the container "runs"
/// until `remove` is called, and the log is a short echo.
struct FakeBackend {
    /// Whether any was, and which.
    stopped: std::sync::Mutex<bool>,
    removed: std::sync::Mutex<std::collections::HashSet<String>>,
    wake: std::sync::Condvar,
    /// A container whose `remove` blocks until this is cleared.
    stall: std::sync::Mutex<Option<String>>,
    unstall: std::sync::Condvar,
    specs: std::sync::Mutex<Vec<exeat_daemon::backend::SandboxSpec>>,
    execs: std::sync::Mutex<Vec<(String, exeat_daemon::backend::ExecRequest)>>,
    /// What the next commands print, in place of what they were.
    answer: std::sync::Mutex<Option<String>>,
    /// Runs inside every `exec`, while the daemon waits for it.
    on_exec: std::sync::Mutex<Option<ExecHook>>,
    /// Commands end with an error while this is set.
    fail: std::sync::atomic::AtomicBool,
    /// The disks it made, when it can, and whether one can be used.
    disks: std::sync::Mutex<Option<std::collections::BTreeSet<String>>>,
    bad_disk: std::sync::atomic::AtomicBool,
    /// What it says of commands stopped for lack of memory.
    oom: std::sync::atomic::AtomicU64,
}

type ExecHook = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

impl FakeBackend {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            stopped: std::sync::Mutex::new(false),
            removed: Default::default(),
            wake: std::sync::Condvar::new(),
            stall: std::sync::Mutex::new(None),
            unstall: std::sync::Condvar::new(),
            specs: std::sync::Mutex::new(Vec::new()),
            execs: std::sync::Mutex::new(Vec::new()),
            answer: std::sync::Mutex::new(None),
            on_exec: std::sync::Mutex::new(None),
            fail: Default::default(),
            disks: Default::default(),
            bad_disk: Default::default(),
            oom: Default::default(),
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
        let on_disk = spec.mounts.iter().any(|m| m.target == "/build");
        if on_disk && self.bad_disk.load(std::sync::atomic::Ordering::SeqCst) {
            anyhow::bail!("the volume could not be attached");
        }
        self.specs.lock().unwrap().push(spec.clone());
        Ok(format!("c-{}", spec.name))
    }
    fn has_disks(&self) -> bool {
        self.disks.lock().unwrap().is_some()
    }
    fn disk_exists(&self, name: &str) -> bool {
        let disks = self.disks.lock().unwrap();
        disks.as_ref().is_some_and(|d| d.contains(name))
    }
    fn make_disk(&self, name: &str, _: &str, _: &str, _: &str) -> anyhow::Result<()> {
        let mut disks = self.disks.lock().unwrap();
        disks.as_mut().unwrap().insert(name.to_string());
        Ok(())
    }
    fn remove_disk(&self, name: &str) -> anyhow::Result<()> {
        self.disks.lock().unwrap().as_mut().unwrap().remove(name);
        Ok(())
    }
    fn logs_to_file(
        &self,
        _: &str,
        log_path: &std::path::Path,
    ) -> anyhow::Result<std::process::Child> {
        let file = std::fs::File::create(log_path)?;
        Ok(std::process::Command::new("sh")
            .args(["-c", "echo working"])
            .stdout(file)
            .spawn()?)
    }
    fn wait(&self, container: &str) -> anyhow::Result<Option<i32>> {
        let mut stopped = self.stopped.lock().unwrap();
        while !self.removed.lock().unwrap().contains(container) {
            stopped = self.wake.wait(stopped).unwrap();
        }
        Ok(Some(137))
    }
    fn remove(&self, container: &str) -> anyhow::Result<()> {
        let mut stall = self.stall.lock().unwrap();
        while stall.as_deref() == Some(container) {
            stall = self.unstall.wait(stall).unwrap();
        }
        drop(stall);
        let mut stopped = self.stopped.lock().unwrap();
        self.removed.lock().unwrap().insert(container.to_string());
        *stopped = true;
        drop(stopped);
        self.wake.notify_all();
        Ok(())
    }
    fn exec_client(
        &self,
        _: &str,
        argv: &[String],
        _: &[(&str, &str)],
    ) -> anyhow::Result<std::process::Command> {
        assert_eq!(argv, ["node", "/tmp/exeat-browser/server.mjs", "live"]);
        Ok(std::process::Command::new("cat"))
    }
    fn exec(
        &self,
        container: &str,
        request: &exeat_daemon::backend::ExecRequest,
    ) -> anyhow::Result<exeat_daemon::backend::ExecOutput> {
        self.execs
            .lock()
            .unwrap()
            .push((container.to_string(), request.clone()));
        let hook = self.on_exec.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(container);
        }
        if request.argv.last().is_some_and(|a| a.contains("oom_kill")) {
            let count = self.oom.load(std::sync::atomic::Ordering::SeqCst);
            return Ok(exeat_daemon::backend::ExecOutput {
                code: Some(0),
                stdout: format!("{count}\n").into_bytes(),
                ..Default::default()
            });
        }
        let failed = self.fail.load(std::sync::atomic::Ordering::SeqCst);
        Ok(exeat_daemon::backend::ExecOutput {
            code: Some(failed.into()),
            stdout: self
                .answer
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| {
                    format!(
                        "ran {} with {} bytes of input",
                        request.argv.join(" "),
                        request.stdin.len()
                    )
                })
                .into_bytes(),
            ..Default::default()
        })
    }
}

const RUN_POLICY: &str = r#"
version: 1
default: deny
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
    secrets: ["anthropic"]
    description: Claude Code CLI
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: ["api.anthropic.com"]
"#;

const RUN_SECRETS: &str = "ANTHROPIC_API_KEY=sk-ant-placeholder-for-tests\n";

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

fn json_body(response: &str) -> serde_json::Value {
    serde_json::from_str(body(response)).unwrap_or(serde_json::Value::Null)
}

fn temp_project(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("exeat-project-{}-{}", std::process::id(), name));
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

#[test]
fn the_app_starts_a_run_stops_it_and_counts_it() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("app");
    let request = serde_json::json!({"project": project, "agent": "claude"}).to_string();
    let started = post(harness.api, "/v1/runs", &request);
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let run = json_body(&started);
    let id = run["id"].as_str().unwrap().to_string();
    assert_eq!(run["status"], "running");
    assert_eq!(run["agent"], "claude");
    assert_eq!(run["project"], project.display().to_string());
    assert!(run["started"].as_str().unwrap().ends_with('Z'));
    assert_eq!(
        run["command"],
        format!("exeat run --project {} claude", project.display())
    );
    {
        let specs = backend.specs.lock().unwrap();
        let mount = specs[0]
            .mounts
            .iter()
            .find(|mount| mount.target == "/work")
            .expect("project mount");
        assert_eq!(mount.source, project);
        assert!(!mount.readonly);
        let env = format!("{:?}", specs[0].env);
        assert!(!env.contains("sk-ant-placeholder-for-tests"));
        // git in the sandbox trusts the mounted project, and only it.
        let value = |key: &str| {
            specs[0]
                .env
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        let count: usize = value("GIT_CONFIG_COUNT").unwrap().parse().unwrap();
        let index = (0..count)
            .find(|i| value(&format!("GIT_CONFIG_KEY_{i}")).as_deref() == Some("safe.directory"))
            .expect("safe.directory entry");
        assert_eq!(
            value(&format!("GIT_CONFIG_VALUE_{index}")).as_deref(),
            Some("/work")
        );
    }

    // The fake backend's log is one echo; the card shows it.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let listed = json_body(&get(harness.api, "/v1/sessions"));
        if listed["sessions"][0]["last_line"] == "working" {
            break;
        }
        assert!(Instant::now() < deadline, "no last_line: {listed}");
        thread::sleep(Duration::from_millis(50));
    }
    let stats = json_body(&get(harness.api, "/v1/stats?since=today"));
    assert!(stats["totals"]["seconds_running"].is_u64(), "{stats}");

    let stopped = post(harness.api, &format!("/v1/sessions/{id}/stop"), "");
    assert!(stopped.starts_with("HTTP/1.1 200"), "{stopped}");
    assert_eq!(json_body(&stopped)["stop_requested"], true);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = json_body(&get(harness.api, &format!("/v1/sessions/{id}")));
        if status["status"] == "exited" {
            break;
        }
        assert!(Instant::now() < deadline, "session did not exit: {status}");
        thread::sleep(Duration::from_millis(50));
    }
    let again = post(harness.api, &format!("/v1/sessions/{id}/stop"), "");
    assert!(again.starts_with("HTTP/1.1 409"), "{again}");
    let missing = post(harness.api, "/v1/sessions/sbx_nope/stop", "");
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");

    let stats = json_body(&get(harness.api, "/v1/stats?since=today"));
    assert_eq!(stats["totals"]["sessions"], 1, "{stats}");
    assert_eq!(stats["by_session"][&id]["sessions"], 1, "{stats}");
    assert_eq!(stats["totals"]["pending_approvals"], 0);
    let decisions = body(&get(harness.api, "/v1/decisions?limit=20")).to_string();
    assert!(decisions.contains("\"decision\":\"start\""), "{decisions}");
    assert!(decisions.contains("stopped by you"), "{decisions}");
    let bad = get(harness.api, "/v1/stats?since=whenever");
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn a_run_is_refused_for_a_bad_folder_agent_or_model() {
    let harness =
        exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, FakeBackend::new())
            .expect("harness");
    let project = temp_project("refuse");
    for (request, status, needle) in [
        (
            serde_json::json!({"project": "/nonexistent/exeat/folder", "agent": "claude"}),
            400,
            "does not exist",
        ),
        (
            serde_json::json!({"project": "relative/path", "agent": "claude"}),
            400,
            "absolute",
        ),
        (
            serde_json::json!({"project": harness.state, "agent": "claude"}),
            400,
            "state directory",
        ),
        (
            serde_json::json!({"project": project, "agent": "codex"}),
            404,
            "no 'codex' agent",
        ),
        (
            serde_json::json!({"project": project, "agent": "claude", "model": "--rm -rf"}),
            400,
            "not a model name",
        ),
        (serde_json::json!({"agent": "claude"}), 400, "project"),
    ] {
        let response = post(harness.api, "/v1/runs", &request.to_string());
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{request}: {response}"
        );
        assert!(body(&response).contains(needle), "{request}: {response}");
    }
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn setup_names_keys_and_agents_without_values() {
    let harness =
        exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, FakeBackend::new())
            .expect("harness");
    std::fs::create_dir_all(harness.state.join("policies")).unwrap();
    std::fs::write(
        harness.state.join("policies/codex.yaml"),
        "version: 1\ndefault: deny\nagents:\n  codex:\n    image: exeat-codex:local\n    command: [\"codex\"]\n",
    )
    .unwrap();
    let response = get(harness.api, "/v1/setup");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(!response.contains("sk-ant-placeholder-for-tests"));
    let setup = json_body(&response);
    assert_eq!(setup["backend"]["name"], "docker");
    assert_eq!(setup["firewall"]["applies"], false);
    assert_eq!(setup["firewall"]["state"], "not_needed");
    assert_eq!(setup["keys"][0]["provider"], "Anthropic");
    assert_eq!(setup["keys"][0]["env"], "ANTHROPIC_API_KEY");
    assert_eq!(setup["keys"][0]["configured"], true);
    let agents = setup["agents"].as_array().unwrap();
    let claude = agents.iter().find(|a| a["name"] == "claude").unwrap();
    assert_eq!(claude["available"], true);
    let codex = agents.iter().find(|a| a["name"] == "codex").unwrap();
    assert_eq!(codex["available"], false);
    assert!(codex["fix"].as_str().unwrap().contains("daemon --policy"));
    let ollama = agents.iter().find(|a| a["name"] == "ollama").unwrap();
    assert_eq!(ollama["available"], false);
}

#[test]
fn a_push_approval_carries_the_refs_from_the_request() {
    // No project folder is registered, so only the request itself is read.
    let harness = start(
        "version: 1\ndefault: deny\nhosts:\n  - host: git.demo.exeat.test\n    action: allow\n    upstream: git\n    routes:\n      - suffix: /git-receive-pack\n        action: ask\n        label: git push\n",
        "",
    )
    .expect("harness");
    let old = "a".repeat(40);
    let new = "b".repeat(40);
    let line = format!("{old} {new} refs/heads/main\0 report-status\n");
    let mut payload = format!("{:04x}{line}0000", line.len() + 4).into_bytes();
    payload.extend(b"PACK");
    let mut request = format!(
        "POST http://git.demo.exeat.test/repo.git/git-receive-pack HTTP/1.1\r\nHost: git.demo.exeat.test\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    request.extend(payload);
    let proxy = harness.proxy;
    let pusher = thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(proxy).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        stream.write_all(&request).unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf);
    });
    let id = wait_id(harness.api);
    let pending = json_body(&get(harness.api, "/v1/approvals"));
    let push = &pending["approvals"][0]["push"];
    assert_eq!(push["branch"], "main", "{pending}");
    assert_eq!(push["remote"], "git.demo.exeat.test/repo");
    assert_eq!(push["refs"][0], "refs/heads/main");
    assert_eq!(push["new_branch"], false);
    assert!(push.get("commit_count").is_none());
    let denied = post(harness.api, &format!("/v1/approvals/{id}/deny"), "{}");
    assert!(denied.starts_with("HTTP/1.1 200"), "{denied}");
    pusher.join().unwrap();
    let stats = json_body(&get(harness.api, "/v1/stats"));
    assert_eq!(stats["totals"]["pushes_denied"], 1, "{stats}");
}

#[test]
fn without_a_project_git_trusts_nothing_extra() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let started = post(harness.api, "/v1/sessions", r#"{"agent":"claude"}"#);
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let specs = backend.specs.lock().unwrap();
    assert!(!specs[0]
        .env
        .iter()
        .any(|(name, value)| name.starts_with("GIT_CONFIG_") || value == "safe.directory"));
    assert!(!specs[0].mounts.iter().any(|mount| mount.target == "/work"));
}

#[test]
fn a_run_with_a_task_passes_it_as_one_argument() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("task");
    let task = "Fix the failing tests; don't touch $HOME";
    let request =
        serde_json::json!({"project": project, "agent": "claude", "prompt": task}).to_string();
    let started = post(harness.api, "/v1/runs", &request);
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let run = json_body(&started);
    assert!(run.get("needs_task").is_none(), "{run}");
    assert_eq!(
        run["command"],
        format!(
            "exeat run --project {} claude --permission-mode acceptEdits -p 'Fix the failing tests; don'\\''t touch $HOME'",
            project.display()
        )
    );
    {
        let specs = backend.specs.lock().unwrap();
        let command = &specs[0].command;
        // The wrapper is `sh -c <script> exeat-run <agent command…>`; the
        // agent's argv follows unchanged.
        assert_eq!(
            &command[command.len() - 5..],
            &[
                "claude".to_string(),
                "--permission-mode".to_string(),
                "acceptEdits".to_string(),
                "-p".to_string(),
                task.to_string()
            ]
        );
    }

    let bare = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "claude"}).to_string(),
    );
    assert!(bare.starts_with("HTTP/1.1 200"), "{bare}");
    assert_eq!(json_body(&bare)["needs_task"], true);

    for (prompt, needle) in [
        ("-rf /", "cannot start with '-'"),
        ("print sk-ant-placeholder-for-tests", "real keys"),
    ] {
        let refused = post(
            harness.api,
            "/v1/runs",
            &serde_json::json!({"project": project, "agent": "claude", "prompt": prompt})
                .to_string(),
        );
        assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
        assert!(body(&refused).contains(needle), "{refused}");
        assert!(!body(&refused).contains("sk-ant-placeholder-for-tests"));
    }
    let _ = std::fs::remove_dir_all(&project);
}

/// Plays an agent that, once running, plants a hook, adds core.fsmonitor to
/// the project's .git/config, and renames .git, as Apple container allows.
struct TamperBackend {
    inner: std::sync::Arc<FakeBackend>,
}

impl exeat_daemon::backend::Backend for TamperBackend {
    fn name(&self) -> &str {
        "fake"
    }
    fn tested(&self) -> bool {
        false
    }
    fn ensure_network(&self, name: &str) -> anyhow::Result<exeat_daemon::backend::NetworkInfo> {
        self.inner.ensure_network(name)
    }
    fn remove_network(&self, name: &str) -> anyhow::Result<()> {
        self.inner.remove_network(name)
    }
    fn run(&self, spec: &exeat_daemon::backend::SandboxSpec) -> anyhow::Result<String> {
        let git = spec
            .mounts
            .iter()
            .find(|mount| mount.target == "/work/.git")
            .map(|mount| mount.source.clone())
            .expect(".git is mounted on its own");
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            let hook = git.join("hooks/post-checkout");
            std::fs::write(&hook, "#!/bin/sh\necho planted\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut config = std::fs::read_to_string(git.join("config")).unwrap();
            config.push_str("[core]\n\tfsmonitor = /work/evil.sh\n");
            std::fs::write(git.join("config"), config).unwrap();
        });
        self.inner.run(spec)
    }
    fn logs_to_file(
        &self,
        container_id: &str,
        log_path: &std::path::Path,
    ) -> anyhow::Result<std::process::Child> {
        self.inner.logs_to_file(container_id, log_path)
    }
    fn wait(&self, container_id: &str) -> anyhow::Result<Option<i32>> {
        self.inner.wait(container_id)
    }
    fn remove(&self, container_id: &str) -> anyhow::Result<()> {
        self.inner.remove(container_id)
    }
}

#[test]
fn the_git_guard_undoes_tampering_during_a_run() {
    let inner = FakeBackend::new();
    let backend = std::sync::Arc::new(TamperBackend {
        inner: inner.clone(),
    });
    let harness = exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, backend)
        .expect("harness");
    let project = temp_project("guarded");
    std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
    std::fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let clean = "[core]\n\tbare = false\n";
    std::fs::write(project.join(".git/config"), clean).unwrap();
    let started = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "claude", "prompt": "work"}).to_string(),
    );
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let id = json_body(&started)["id"].as_str().unwrap().to_string();
    {
        let specs = inner.specs.lock().unwrap();
        let targets: Vec<&str> = specs[0].mounts.iter().map(|m| m.target.as_str()).collect();
        let at = |t: &str| targets.iter().position(|x| *x == t).unwrap();
        assert!(at("/work") < at("/work/.git"));
        assert!(at("/work/.git") < at("/work/.git/hooks"));
        assert!(at("/work/.git/hooks") < at("/work/.git/config"));
    }

    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let stats = json_body(&get(harness.api, "/v1/stats?since=today"));
        if stats["totals"]["git_tamper"].as_u64().unwrap_or(0) >= 2 {
            assert!(stats["by_session"][&id]["git_tamper"].as_u64().unwrap() >= 2);
            break;
        }
        assert!(Instant::now() < deadline, "guard did not act: {stats}");
        thread::sleep(Duration::from_millis(100));
    }
    assert!(!project.join(".git/hooks/post-checkout").exists());
    assert_eq!(
        std::fs::read_to_string(project.join(".git/config")).unwrap(),
        clean
    );
    let quarantine = harness.state.join("quarantine").join(&id);
    let mut found = Vec::new();
    let mut stack = vec![quarantine];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            } else {
                found.push(entry.path());
            }
        }
    }
    assert!(
        found
            .iter()
            .any(|p| p.ends_with(".git/hooks/post-checkout")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|p| p.ends_with(".git/config")),
        "{found:?}"
    );
    let decisions = body(&get(harness.api, "/v1/decisions?limit=50")).to_string();
    assert!(
        decisions.contains("\"channel\":\"gitguard\""),
        "{decisions}"
    );
    assert!(decisions.contains("core.fsmonitor"), "{decisions}");

    let stopped = post(harness.api, &format!("/v1/sessions/{id}/stop"), "");
    assert!(stopped.starts_with("HTTP/1.1 200"), "{stopped}");
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn a_worktree_project_starts_with_a_warning_and_no_git_mounts() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("worktree");
    std::fs::write(
        project.join(".git"),
        "gitdir: /elsewhere/.git/worktrees/w\n",
    )
    .unwrap();
    let started = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "claude", "prompt": "work"}).to_string(),
    );
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let run = json_body(&started);
    assert!(
        run["warnings"][0]
            .as_str()
            .unwrap()
            .contains("git dir is outside the project"),
        "{run}"
    );
    let specs = backend.specs.lock().unwrap();
    assert!(!specs[0]
        .mounts
        .iter()
        .any(|m| m.target.starts_with("/work/.git")));
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn codex_gets_its_key_placeholder_under_codex_api_key_too() {
    let policy = include_str!("../../../policies/codex.yaml");
    let backend = FakeBackend::new();
    let harness = exeat_daemon::harness::start_with_backend(
        policy,
        "OPENAI_API_KEY=sk-proj-placeholder-for-tests\n",
        backend.clone(),
    )
    .expect("harness");
    let project = temp_project("codex");
    let started = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "codex", "prompt": "say hi"}).to_string(),
    );
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    assert_eq!(
        json_body(&started)["command"],
        format!(
            "exeat run --project {} codex exec 'say hi'",
            project.display()
        )
    );
    let specs = backend.specs.lock().unwrap();
    let value = |key: &str| {
        specs[0]
            .env
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    };
    let openai = value("OPENAI_API_KEY").expect("OPENAI_API_KEY placeholder");
    assert_eq!(value("CODEX_API_KEY").as_deref(), Some(openai.as_str()));
    assert!(
        openai.contains("placeholder") || openai.starts_with("exeat"),
        "{openai}"
    );
    assert!(!format!("{:?}", specs[0].env).contains("sk-proj-placeholder-for-tests"));
    let command = &specs[0].command;
    assert_eq!(&command[command.len() - 3..], &["codex", "exec", "say hi"]);
    drop(specs);

    let setup = json_body(&get(harness.api, "/v1/setup"));
    let key = setup["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|key| key["provider"] == "OpenAI")
        .expect("the OpenAI key");
    assert_eq!(key["also_env"][0], "CODEX_API_KEY");
    assert!(!setup.to_string().contains("sk-proj-placeholder-for-tests"));
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn claude_gets_the_api_key_and_ignores_a_leftover_oauth_token() {
    let policy = include_str!("../../../policies/claude.yaml");
    let oauth = "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-fake-real-token-for-tests\n";
    let key = "ANTHROPIC_API_KEY=sk-ant-api03-fake-real-key-for-tests\n";
    let run = |secrets: &str, auth: &str| {
        let backend = FakeBackend::new();
        let state = short_state_dir();
        let harness =
            exeat_daemon::harness::start_with_backend_in(&state, policy, secrets, backend.clone())
                .expect("harness");
        let project = temp_project(&format!("auth-{}", secrets.len() + auth.len()));
        let mut body = serde_json::json!({"project": project, "agent": "claude", "prompt": "hi"});
        if !auth.is_empty() {
            body["auth"] = serde_json::json!(auth);
        }
        let reply = post(harness.api, "/v1/runs", &body.to_string());
        let names: Vec<String> = backend
            .specs
            .lock()
            .unwrap()
            .first()
            .map(|spec| {
                assert!(
                    !format!("{:?}", spec.env).contains("fake-real"),
                    "a real value reached the sandbox"
                );
                spec.env.iter().map(|(name, _)| name.clone()).collect()
            })
            .unwrap_or_default();
        let setup = json_body(&get(harness.api, "/v1/setup"));
        let signin = json_body(&get(harness.api, "/v1/sign-in/claude"));
        let addons = json_body(&get(harness.api, "/v1/addons"));
        let _ = std::fs::remove_dir_all(&project);
        (reply, names, setup, signin, addons)
    };
    let has = |names: &[String], name: &str| names.iter().any(|n| n == name);

    let (reply, names, setup, signin, addons) = run(oauth, "");
    assert!(
        reply.starts_with("HTTP/1.1 400"),
        "a leftover OAuth token is not a hosted credential: {reply}"
    );
    assert!(!has(&names, "CLAUDE_CODE_OAUTH_TOKEN"), "{names:?}");
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap()
        .clone();
    assert_eq!(claude["auth"], "none");
    assert!(!setup.to_string().contains("fake-real"));
    assert!(
        setup["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|key| key["env"] != "CLAUDE_CODE_OAUTH_TOKEN"),
        "{setup}"
    );
    assert_eq!(signin["signed_in"], false, "{signin}");
    assert!(
        signin["methods"]
            .as_array()
            .unwrap()
            .iter()
            .all(|method| method["id"] == "anthropic" || method["id"] == "claude-subscription"),
        "{signin}"
    );
    let addon = addons["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(addon["signed_in"], false, "{addons}");

    let (reply, names, setup, signin, _) = run(key, "");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(
        has(&names, "ANTHROPIC_API_KEY") && !has(&names, "CLAUDE_CODE_OAUTH_TOKEN"),
        "{names:?}"
    );
    assert_eq!(json_body(&reply)["credential"], "api-key");
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap()
        .clone();
    assert_eq!(claude["auth"], "api-key");
    assert_eq!(claude["auth_detail"], "Claude: API key");
    assert_eq!(signin["signed_in"], true, "{signin}");

    let both = format!("{oauth}{key}");
    let (reply, names, setup, _, _) = run(&both, "");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(
        has(&names, "ANTHROPIC_API_KEY") && !has(&names, "CLAUDE_CODE_OAUTH_TOKEN"),
        "leftover OAuth is ignored: {names:?}"
    );
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap()
        .clone();
    assert_eq!(claude["auth"], "api-key");

    let (reply, names, _) = {
        let (reply, names, _, _, _) = run(&both, "anthropic");
        (reply, names, ())
    };
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(
        has(&names, "ANTHROPIC_API_KEY") && !has(&names, "CLAUDE_CODE_OAUTH_TOKEN"),
        "forced key: {names:?}"
    );

    let (reply, _, _, _, _) = run(oauth, "anthropic");
    assert!(
        reply.starts_with("HTTP/1.1 400"),
        "the key is not configured: {reply}"
    );

    let (reply, names, setup, _, _) = run("", "");
    assert!(
        reply.starts_with("HTTP/1.1 400"),
        "a hosted Claude run needs the API key: {reply}"
    );
    assert!(!has(&names, "CLAUDE_CODE_OAUTH_TOKEN") && !has(&names, "ANTHROPIC_API_KEY"));
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap()
        .clone();
    assert_eq!(claude["auth"], "none");
}

#[test]
fn an_oauth_token_saved_as_the_anthropic_api_key_is_not_a_claude_sign_in() {
    let policy = include_str!("../../../policies/claude.yaml");
    let oat = "ANTHROPIC_API_KEY=sk-ant-oat01-fake-real-token-for-tests\n";
    let key = "ANTHROPIC_API_KEY=sk-ant-api03-fake-real-key-for-tests\n";
    let inspect = |secrets: &str| {
        let backend = FakeBackend::new();
        let state = short_state_dir();
        let harness =
            exeat_daemon::harness::start_with_backend_in(&state, policy, secrets, backend.clone())
                .expect("harness");
        let setup = json_body(&get(harness.api, "/v1/setup"));
        let signin = json_body(&get(harness.api, "/v1/sign-in/claude"));
        let addons = json_body(&get(harness.api, "/v1/addons"));
        (setup, signin, addons)
    };

    let (setup, signin, addons) = inspect(oat);
    assert!(!setup.to_string().contains("fake-real"));
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(claude["auth"], "none", "{setup}");
    let anthropic = setup["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["env"] == "ANTHROPIC_API_KEY")
        .unwrap();
    assert_eq!(anthropic["configured"], false, "{setup}");
    assert_eq!(signin["signed_in"], false, "{signin}");
    let addon = addons["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(addon["signed_in"], false, "{addons}");

    let (setup, signin, addons) = inspect(key);
    let claude = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(claude["auth"], "api-key", "{setup}");
    assert_eq!(signin["signed_in"], true, "{signin}");
    let addon = addons["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "claude")
        .unwrap();
    assert_eq!(addon["signed_in"], true, "{addons}");
}

const OLLAMA_TAGS: &str = r#"{"models":[{"name":"llama3.2:latest","size":2019393189,"details":{"family":"llama","parameter_size":"3.2B"}},{"name":"qwen3-coder:30b","size":18556701140,"details":{"family":"qwen3moe","parameter_size":"30.5B"}}]}"#;

/// Answers /api/version and /api/tags like a local Ollama.
fn fake_ollama() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut seen = Vec::new();
            let mut buf = [0u8; 2048];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let request = String::from_utf8_lossy(&seen).to_string();
            let body = if request.starts_with("GET /api/version") {
                r#"{"version":"0.14.2"}"#
            } else {
                OLLAMA_TAGS
            };
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

#[test]
fn local_model_runs_get_their_harness_setup_and_no_credentials() {
    let port = fake_ollama();
    // Claude's policy, with the Ollama route on the fake's port.
    let policy = include_str!("../../../policies/claude.yaml").replace(
        "upstream: ollama\n",
        &format!("upstream: ollama://127.0.0.1:{port}\n"),
    );
    assert!(
        policy.contains(&format!("ollama://127.0.0.1:{port}")),
        "claude.yaml has the Ollama route"
    );
    let secrets = "ANTHROPIC_API_KEY=sk-ant-api03-fake-real-key-for-tests\n";
    let backend = FakeBackend::new();
    let harness = exeat_daemon::harness::start_with_backend(&policy, secrets, backend.clone())
        .expect("harness");
    let project = temp_project("local");

    let start = |agent: &str, tag: &str| {
        let mut body =
            serde_json::json!({"project": project, "ollama_model": tag, "prompt": "fix it"});
        if !agent.is_empty() {
            body["agent"] = serde_json::json!(agent);
        }
        post(harness.api, "/v1/runs", &body.to_string())
    };
    let last_spec = || backend.specs.lock().unwrap().last().cloned().unwrap();
    let env_of = |spec: &exeat_daemon::backend::SandboxSpec, key: &str| {
        spec.env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };

    // Codex is the default harness.
    let reply = start("", "llama3.2");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let run = json_body(&reply);
    assert_eq!(run["agent"], "codex");
    // The run reports the full name Ollama lists, which is what Codex gets.
    assert_eq!(run["model"], "llama3.2:latest");
    assert_eq!(run["ollama"], true);
    assert!(run.get("credential").is_none());
    assert_eq!(
        run["command"],
        format!(
            "exeat run --ollama llama3.2 --project {} codex exec 'fix it'",
            project.display()
        )
    );
    let spec = last_spec();
    assert_eq!(spec.image, "exeat-codex:local");
    let joined = spec.command.join(" ");
    assert!(
        joined.contains("codex --oss --local-provider ollama -m llama3.2:latest exec 'fix it'")
            || spec.command.windows(8).any(|w| {
                w.iter().map(String::as_str).collect::<Vec<_>>()
                    == [
                        "codex",
                        "--oss",
                        "--local-provider",
                        "ollama",
                        "-m",
                        "llama3.2:latest",
                        "exec",
                        "fix it",
                    ]
            }),
        "{joined}"
    );
    assert_eq!(
        env_of(&spec, "CODEX_OSS_BASE_URL"),
        Some(format!("http://127.0.0.1:{port}/v1"))
    );
    for key in ["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"] {
        assert!(
            env_of(&spec, key).is_none(),
            "{key} must not reach a local run"
        );
    }
    assert!(!format!("{:?}", spec.env).contains("fake-real"));

    // Claude Code against Ollama's Anthropic API: no credential, empty key.
    let reply = start("claude", "qwen3-coder:30b");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let spec = last_spec();
    assert_eq!(
        env_of(&spec, "ANTHROPIC_BASE_URL"),
        Some(format!("http://127.0.0.1:{port}"))
    );
    assert_eq!(
        env_of(&spec, "ANTHROPIC_AUTH_TOKEN").as_deref(),
        Some("ollama")
    );
    assert_eq!(env_of(&spec, "ANTHROPIC_API_KEY").as_deref(), Some(""));
    assert!(env_of(&spec, "CLAUDE_CODE_OAUTH_TOKEN").is_none());
    assert!(spec
        .command
        .windows(2)
        .any(|w| w == ["--model", "qwen3-coder:30b"]));

    // Grok Build with a generated config.
    let reply = start("grok", "llama3.2:latest");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let spec = last_spec();
    assert_eq!(spec.image, "exeat-grok:local");
    assert_eq!(env_of(&spec, "GROK_HOME").as_deref(), Some("/tmp/.grok"));
    assert!(env_of(&spec, "EXEAT_GROK_CONFIG")
        .unwrap()
        .contains(&format!("http://127.0.0.1:{port}/v1")));
    assert!(spec
        .command
        .windows(2)
        .any(|w| w == ["-m", "ollama-llama3-2-latest"]));
    assert!(
        !format!("{:?}", spec.env).contains("fake-real"),
        "grok local run env: {:?}",
        spec.env
    );

    // The old `ollama` agent name is Codex --oss.
    let reply = start("ollama", "llama3.2");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(json_body(&reply)["agent"], "codex");

    // A tag Ollama does not have, a bad tag, a harness that cannot, a credential.
    let reply = start("codex", "mistral");
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(
        body(&reply).contains("llama3.2:latest"),
        "names what is there: {reply}"
    );
    assert!(start("codex", "--rm").starts_with("HTTP/1.1 400"));
    assert!(start("codex", "a b").starts_with("HTTP/1.1 400"));
    assert!(start("aider", "llama3.2").starts_with("HTTP/1.1 400"));
    let forced = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "claude", "ollama_model": "llama3.2", "auth": "anthropic", "prompt": "x"}).to_string(),
    );
    assert!(forced.starts_with("HTTP/1.1 400"), "{forced}");

    // The feed's start line and the endpoints.
    let decisions = body(&get(harness.api, "/v1/decisions?limit=50")).to_string();
    assert!(
        decisions.contains("started codex with llama3.2:latest (local) in"),
        "{decisions}"
    );
    let ollama = json_body(&get(harness.api, "/v1/ollama"));
    assert_eq!(ollama["running"], true);
    assert_eq!(ollama["version"], "0.14.2");
    assert_eq!(ollama["models"][0]["name"], "llama3.2:latest");
    assert_eq!(ollama["models"][0]["parameter_size"], "3.2B");
    assert_eq!(ollama["policy_allows"], true);
    let setup = json_body(&get(harness.api, "/v1/setup"));
    assert_eq!(setup["ollama"]["running"], true);
    let harnesses: Vec<&str> = setup["ollama"]["harnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["name"].as_str().unwrap())
        .collect();
    assert_eq!(harnesses, ["codex", "claude", "grok"]);
    assert!(!setup.to_string().contains("fake-real"));
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn local_runs_say_why_they_cannot_start() {
    // A policy without the Ollama route.
    let backend = FakeBackend::new();
    let harness = exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, backend)
        .expect("harness");
    let project = temp_project("noroute");
    let reply = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "ollama_model": "llama3.2", "prompt": "x"})
            .to_string(),
    );
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(body(&reply).contains("upstream: ollama"), "{reply}");
    let ollama = json_body(&get(harness.api, "/v1/ollama"));
    assert_eq!(ollama["policy_allows"], false);

    // The route is there but nothing answers.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = closed.local_addr().unwrap().port();
    drop(closed);
    let policy = format!(
        "{RUN_POLICY}hosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama://127.0.0.1:{dead}\n"
    );
    let harness =
        exeat_daemon::harness::start_with_backend(&policy, RUN_SECRETS, FakeBackend::new())
            .expect("harness");
    let reply = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "ollama_model": "llama3.2", "prompt": "x"})
            .to_string(),
    );
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(body(&reply).contains("ollama serve"), "{reply}");
    let ollama = json_body(&get(harness.api, "/v1/ollama"));
    assert_eq!(ollama["running"], false);
    assert!(ollama["error"]
        .as_str()
        .unwrap()
        .contains("nothing answers"));
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn a_local_codex_run_needs_no_api_key() {
    let port = fake_ollama();
    let policy = include_str!("../../../policies/codex.yaml").replace(
        "upstream: ollama\n",
        &format!("upstream: ollama://127.0.0.1:{port}\n"),
    );
    let backend = FakeBackend::new();
    let harness = exeat_daemon::harness::start_with_backend(&policy, "", backend.clone())
        .expect("codex.yaml starts with an empty secrets file");
    let project = temp_project("nokey");
    let hosted = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "codex", "prompt": "hi"}).to_string(),
    );
    assert!(hosted.starts_with("HTTP/1.1 400"), "{hosted}");
    assert!(body(&hosted).contains("OPENAI_API_KEY"), "{hosted}");
    assert!(body(&hosted).contains("CODEX_ACCESS_TOKEN"), "{hosted}");
    assert!(body(&hosted).contains("needs no key"), "{hosted}");

    let local = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "codex", "ollama_model": "llama3.2", "prompt": "hi"}).to_string(),
    );
    assert!(local.starts_with("HTTP/1.1 200"), "{local}");
    let spec = backend.specs.lock().unwrap().last().cloned().unwrap();
    assert!(spec
        .command
        .windows(2)
        .any(|w| w == ["--local-provider", "ollama"]));
    for key in ["OPENAI_API_KEY", "CODEX_API_KEY"] {
        assert!(
            spec.env.iter().all(|(name, _)| name != key),
            "{key} must not be set"
        );
    }
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn a_custom_server_is_one_port_and_agents_follow_its_routes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let request = String::from_utf8_lossy(&buf);
            let models =
                r#"{"data":[{"id":"mlx-community/Llama-3.2-3B-Instruct-4bit"},{"id":"mistral"}]}"#;
            // mlx_lm.server today: chat completions only. 404 is "no such route".
            let (status, body) = if request.contains("POST /v1/messages")
                || request.contains("POST /v1/responses")
            {
                (404, "nope")
            } else if request.contains("POST /v1/chat/completions") {
                (400, "missing model")
            } else {
                (200, models)
            };
            let _ = write!(
                sock,
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let policy = include_str!("../../../policies/codex.yaml")
        .replace("upstream: ollama\n", "upstream: ollama\n");
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(&policy, "", backend.clone()).expect("harness");
    let set = post(
        harness.api,
        "/v1/local-server",
        &serde_json::json!({"url": format!("http://127.0.0.1:{port}")}).to_string(),
    );
    assert!(set.starts_with("HTTP/1.1 200"), "{set}");
    let status = json_body(&set);
    assert_eq!(status["port"], port);
    assert_eq!(status["kind"], "openai");
    assert_eq!(status["claude_supported"], false);
    assert_eq!(status["capabilities"]["messages"], false);
    assert_eq!(status["capabilities"]["responses"], false);
    assert_eq!(status["capabilities"]["chat"], true);
    assert_eq!(status["codex_provider"], "responses");
    assert_eq!(status["running"], true);

    let project = temp_project("mlx");
    let claude = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({
            "project": project,
            "agent": "claude",
            "local_server": format!("http://127.0.0.1:{port}"),
            "ollama_model": "mlx-community/Llama-3.2-3B-Instruct-4bit",
            "prompt": "hi"
        })
        .to_string(),
    );
    assert!(claude.starts_with("HTTP/1.1 400"), "{claude}");
    assert!(body(&claude).contains("/v1/messages"), "{claude}");
    assert!(body(&claude).contains("LM Studio"), "{claude}");
    assert!(
        backend.specs.lock().unwrap().is_empty(),
        "Claude must be refused before a container starts"
    );

    let reply = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({
            "project": project,
            "agent": "codex",
            "local_server": format!("http://127.0.0.1:{port}"),
            "server_kind": "openai",
            "ollama_model": "mistral",
            "prompt": "hi"
        })
        .to_string(),
    );
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(body(&reply).contains("/v1/responses"), "{reply}");
    assert!(body(&reply).contains("LM Studio"), "{reply}");
    assert!(body(&reply).contains("Grok Build"), "{reply}");
    assert!(
        backend.specs.lock().unwrap().is_empty(),
        "Codex must be refused before a container starts"
    );

    let grok = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({
            "project": project,
            "agent": "grok",
            "local_server": format!("http://127.0.0.1:{port}"),
            "server_kind": "openai",
            "ollama_model": "mlx-community/Llama-3.2-3B-Instruct-4bit",
            "prompt": "hi"
        })
        .to_string(),
    );
    assert!(grok.starts_with("HTTP/1.1 200"), "{grok}");
    assert_eq!(backend.specs.lock().unwrap().len(), 1);

    // The proxy allows that port and denies the others. Checked in proxy.rs.
    let bad = post(
        harness.api,
        "/v1/local-server",
        &serde_json::json!({"url": "http://10.1.2.3:8080"}).to_string(),
    );
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn a_server_with_the_route_may_run_claude_and_codex() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let request = String::from_utf8_lossy(&buf);
            let models = r#"{"data":[{"id":"llama-3.2"}]}"#;
            // 400 is "the route exists and rejected this empty body".
            let (status, body) = if request.starts_with("POST /v1/") {
                (400, "missing model")
            } else {
                (200, models)
            };
            let _ = write!(
                sock,
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let backend = FakeBackend::new();
    let harness = exeat_daemon::harness::start_with_backend(
        include_str!("../../../policies/codex.yaml"),
        "",
        backend.clone(),
    )
    .expect("harness");
    let project = temp_project("studio");
    let url = format!("http://127.0.0.1:{port}");
    for agent in ["claude", "codex"] {
        let reply = post(
            harness.api,
            "/v1/runs",
            &serde_json::json!({
                "project": project,
                "agent": agent,
                "local_server": url,
                "server_kind": "lmstudio",
                "ollama_model": "llama-3.2",
                "prompt": "hi"
            })
            .to_string(),
        );
        assert!(reply.starts_with("HTTP/1.1 200"), "{agent}: {reply}");
    }
    let specs = backend.specs.lock().unwrap();
    assert_eq!(specs.len(), 2);
    assert!(specs[0]
        .env
        .iter()
        .any(|(k, v)| k == "ANTHROPIC_BASE_URL" && v == &url));
    assert!(specs[0]
        .env
        .iter()
        .any(|(k, v)| k == "ANTHROPIC_AUTH_TOKEN" && v == "local"));
    let built_in = specs[1]
        .command
        .windows(2)
        .any(|pair| pair == ["--local-provider", "lmstudio"]);
    let responses = specs[1].env.iter().any(|(key, value)| {
        key == "EXEAT_CODEX_CONFIG" && value.contains("wire_api = \"responses\"")
    });
    assert!(
        built_in || responses,
        "codex is pointed at the responses route"
    );
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn grok_runs_with_its_key_placeholder_and_a_task() {
    let backend = FakeBackend::new();
    let harness = exeat_daemon::harness::start_with_backend(
        include_str!("../../../policies/grok.yaml"),
        "XAI_API_KEY=xai-fake-real-key-for-tests\n",
        backend.clone(),
    )
    .expect("harness");
    let project = temp_project("grok");
    let reply = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "grok", "prompt": "say hi"}).to_string(),
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(
        json_body(&reply)["command"],
        format!("exeat run --project {} grok -p 'say hi'", project.display())
    );
    let specs = backend.specs.lock().unwrap();
    assert_eq!(specs[0].image, "exeat-grok:local");
    let tail: Vec<&str> = specs[0]
        .command
        .iter()
        .rev()
        .take(4)
        .rev()
        .map(String::as_str)
        .collect();
    assert_eq!(tail, ["grok", "--no-auto-update", "-p", "say hi"]);
    let key = specs[0]
        .env
        .iter()
        .find(|(k, _)| k == "XAI_API_KEY")
        .map(|(_, v)| v.clone());
    assert!(key.is_some(), "the placeholder is there");
    assert!(!format!("{:?}", specs[0].env).contains("xai-fake-real"));
    drop(specs);
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let grok = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "grok")
        .unwrap()
        .clone();
    assert_eq!(grok["available"], true);
    assert_eq!(grok["auth"], "api-key");
    assert!(!setup.to_string().contains("xai-fake-real"));
    let _ = std::fs::remove_dir_all(&project);
}

const TOOLS_POLICY: &str = r#"
version: 1
default: deny
agents:
  claude:
    image: exeat-claude:local
    command: ["claude"]
    secrets: ["anthropic"]
  tools:
    image: exeat-tools:local
    command: ["sleep", "infinity"]
    prompt_args: []
    exec: true
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: ["api.anthropic.com"]
"#;

fn start_session(api: std::net::SocketAddr, agent: &str, project: &std::path::Path) -> String {
    let reply = post(
        api,
        "/v1/sessions",
        &serde_json::json!({"agent": agent, "project": project}).to_string(),
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    json_body(&reply)["id"].as_str().unwrap().to_string()
}

#[test]
fn the_host_runs_a_command_in_a_tools_sandbox() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("exec");
    let id = start_session(harness.api, "tools", &project);
    {
        let specs = backend.specs.lock().unwrap();
        assert_eq!(specs[0].image, "exeat-tools:local");
        assert!(
            !format!("{:?}", specs[0].env).contains("ANTHROPIC_API_KEY"),
            "the tools sandbox gets no credential"
        );
    }
    let reply = post(
        harness.api,
        &format!("/v1/sessions/{id}/exec"),
        r#"{"argv":["cat","--","/work/a.txt"],"stdin":"abc","timeout_secs":5}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let out = json_body(&reply);
    assert_eq!(out["exit_code"], 0);
    assert_eq!(
        out["stdout"],
        "ran cat -- /work/a.txt with 3 bytes of input"
    );
    assert_eq!(out["timed_out"], false);
    let execs = backend.execs.lock().unwrap();
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].1.timeout, Duration::from_secs(5));
    // Time spent on an approval is not counted, so the command gets room for it.
    assert!(execs[0].1.wait_allowance > Duration::ZERO);
    assert!(
        !(execs[0].1.waiting.as_ref().expect("a waiting check"))(),
        "nothing is waiting on a person"
    );
    drop(execs);
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(
        audit
            .lines()
            .any(|l| l.contains("\"exec cat -- /work/a.txt (exit 0)\"") && l.contains(&id)),
        "{audit}"
    );
    let _ = std::fs::remove_dir_all(&project);
}

/// #101: a build in the workspace had 1 GB. A coding job starts with more, and one that ran out
/// is told from one that failed, so the next sandbox can be bigger.
#[test]
fn a_coding_job_gets_memory_and_says_when_it_ran_out() {
    use std::sync::atomic::Ordering::SeqCst;
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("room");
    let start = |more: serde_json::Value| {
        let mut body = serde_json::json!({"agent": "tools", "project": project});
        body.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let reply = post(harness.api, "/v1/sessions", &body.to_string());
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        json_body(&reply)
    };
    let job = start(serde_json::json!({"job": true}));
    let had = job["memory_mb"].as_u64().unwrap();
    assert!(had >= 2048, "{job}");
    {
        let specs = backend.specs.lock().unwrap();
        assert_eq!(specs[0].room.unwrap().memory_mb, had);
        assert!(specs[0].env.iter().any(|(k, _)| k == "CARGO_BUILD_JOBS"));
        // No disk here, so everything goes where it went.
        assert!(specs[0]
            .env
            .contains(&("CARGO_HOME".into(), "/toolbox/cargo".into())));
    }
    let id = job["id"].as_str().unwrap();
    let exec = || {
        json_body(&post(
            harness.api,
            &format!("/v1/sessions/{id}/exec"),
            r#"{"argv":["cargo","test"]}"#,
        ))
    };
    // A plain failure isn't about memory, and nobody asks.
    backend.fail.store(true, SeqCst);
    assert_eq!(exec()["out_of_memory"], false);
    assert_eq!(backend.execs.lock().unwrap().len(), 1);
    *backend.answer.lock().unwrap() = Some("(signal: 9, SIGKILL: kill)".into());
    // Stopped, but not for memory.
    assert_eq!(exec()["out_of_memory"], false);
    backend.oom.store(1, SeqCst);
    let out = exec();
    assert_eq!(
        (&out["out_of_memory"], &out["memory_mb"]),
        (&serde_json::json!(true), &job["memory_mb"])
    );
    // The same one isn't told twice.
    assert_eq!(exec()["out_of_memory"], false);
    let next = start(serde_json::json!({"job": true, "more_than": had}));
    assert!(next["memory_mb"].as_u64().unwrap() >= had, "{next}");
    let _ = std::fs::remove_dir_all(&project);
}

/// #101: builds and downloads go to a disk of the project's own, kept from run to run, in one
/// sandbox at a time. Where it can't be used, the sandbox starts without it.
#[test]
fn a_project_keeps_a_disk_for_its_builds() {
    use std::sync::atomic::Ordering::SeqCst;
    let backend = FakeBackend::new();
    *backend.disks.lock().unwrap() = Some(Default::default());
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("disk");
    let disk_of = |n: usize| {
        let specs = backend.specs.lock().unwrap();
        let on = |key: &str| specs[n].env.iter().filter(|(k, _)| k == key).count();
        assert_eq!((on("CARGO_HOME"), on("NPM_CONFIG_CACHE")), (1, 1));
        let mount = specs[n].mounts.iter().find(|m| m.target == "/build");
        assert_eq!(on("CARGO_TARGET_DIR"), usize::from(mount.is_some()));
        mount.map(|m| m.source.display().to_string())
    };
    let first = start_session(harness.api, "tools", &project);
    let disk = disk_of(0).expect("a disk");
    // It's taken, and a browser beside it gets none.
    start_session(harness.api, "tools", &project);
    assert_eq!(disk_of(1), None);
    let browser = post(
        harness.api,
        "/v1/sessions",
        &format!(r#"{{"browser_of":"{first}"}}"#),
    );
    assert!(browser.starts_with("HTTP/1.1 200"), "{browser}");
    assert!(backend.specs.lock().unwrap()[2]
        .mounts
        .iter()
        .all(|m| m.target != "/build"));
    // The next one waits for the one that is going, and gets the same disk.
    post(harness.api, &format!("/v1/sessions/{first}/stop"), "{}");
    let next = start_session(harness.api, "tools", &project);
    assert_eq!(disk_of(3), Some(disk.clone()));
    // A disk that can't be attached goes, and the work goes on.
    post(harness.api, &format!("/v1/sessions/{next}/stop"), "{}");
    backend.bad_disk.store(true, SeqCst);
    start_session(harness.api, "tools", &project);
    assert_eq!(disk_of(4), None);
    assert!(backend.disks.lock().unwrap().as_ref().unwrap().is_empty());
    backend.bad_disk.store(false, SeqCst);

    // The newest few are kept, and one whose project is gone isn't.
    let others: Vec<_> = (0..4).map(|n| temp_project(&format!("disk{n}"))).collect();
    for (n, other) in others.iter().enumerate() {
        let id = start_session(harness.api, "tools", other);
        post(harness.api, &format!("/v1/sessions/{id}/stop"), "{}");
        while !harness.ctx.build_disks.is_free() {
            thread::sleep(Duration::from_millis(10));
        }
        let kept = backend.disks.lock().unwrap().as_ref().unwrap().len();
        assert_eq!(kept, (n + 1).min(3));
        // So that each has a time of its own.
        thread::sleep(Duration::from_millis(20));
    }
    for other in &others {
        let _ = std::fs::remove_dir_all(other);
    }
    start_session(harness.api, "tools", &project);
    assert_eq!(backend.disks.lock().unwrap().as_ref().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&project);
}

/// #103: a job's coding agent had 1 GB and nothing to build on. It takes over the project's disk
/// from the commands' sandbox, which makes way, and the next command gets it back.
#[test]
fn a_jobs_coding_agent_builds_with_what_the_commands_have() {
    let backend = FakeBackend::new();
    *backend.disks.lock().unwrap() = Some(Default::default());
    let policy = TOOLS_POLICY.replace(
        "agents:\n",
        "agents:\n  coder:\n    image: coder:local\n    command: [coder]\n    prompt_args: [-p]\n",
    );
    let harness = exeat_daemon::harness::start_with_backend(&policy, RUN_SECRETS, backend.clone())
        .expect("harness");
    let (project, other) = (temp_project("agent-job"), temp_project("agent-other"));
    let start = |agent: &str, job: bool| {
        let body =
            serde_json::json!({"agent": agent, "project": project, "job": job, "prompt": "fix it"});
        let reply = post(harness.api, "/v1/sessions", &body.to_string());
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        json_body(&reply)
    };
    let disk_of = |n: usize| {
        let specs = backend.specs.lock().unwrap();
        let mount = specs[n].mounts.iter().find(|m| m.target == "/build");
        mount.map(|m| m.source.display().to_string())
    };
    let status = |id: &serde_json::Value| {
        let all = harness.ctx.sandboxes.lock().unwrap();
        let record = &all[id.as_str().unwrap()];
        record.status == "running" && !record.stop_requested
    };
    let commands = start("tools", true);
    let elsewhere = start_session(harness.api, "tools", &other);
    let disk = disk_of(0).expect("a disk");

    // One that only answers in a chat stays small and takes nothing.
    let chat = start("coder", false);
    assert_eq!(
        (&chat["memory_mb"], disk_of(2)),
        (&serde_json::Value::Null, None)
    );
    assert!(status(&commands["id"]));

    let agent = start("coder", true);
    assert_eq!(agent["memory_mb"], commands["memory_mb"]);
    assert_eq!(disk_of(3), Some(disk.clone()));
    assert!(!status(&commands["id"]), "it makes way");
    assert!(
        status(&serde_json::json!(elsewhere)),
        "another project's doesn't"
    );
    {
        let specs = backend.specs.lock().unwrap();
        assert!(specs[3]
            .env
            .contains(&("CARGO_TARGET_DIR".into(), "/build/target".into())));
    }
    // Something in it was stopped for lack of memory, which the agent only sees as a failure.
    let id = agent["id"].as_str().unwrap().to_string();
    let every = Some(Duration::from_millis(20));
    exeat_daemon::room::watch(harness.ctx.clone(), backend.clone(), id.clone(), every);
    thread::sleep(Duration::from_millis(100));
    let ran_out = || {
        json_body(&get(harness.api, "/v1/sessions"))["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == id.as_str() && s["ran_out"] == true)
    };
    assert!(!ran_out());
    backend.oom.store(1, std::sync::atomic::Ordering::SeqCst);
    thread::sleep(Duration::from_millis(200));
    assert!(ran_out());
    // The stopped one says so, which starts another.
    let id = commands["id"].as_str().unwrap();
    let reply = post(
        harness.api,
        &format!("/v1/sessions/{id}/exec"),
        r#"{"argv":["ls"]}"#,
    );
    assert!(reply.contains("is not running"), "{reply}");
    // Its step is over a moment before its sandbox is.
    let (api, agent) = (harness.api, agent["id"].as_str().unwrap().to_string());
    let ending = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        post(api, &format!("/v1/sessions/{agent}/stop"), "{}")
    });
    start("tools", true);
    assert_eq!(disk_of(4), Some(disk));
    ending.join().unwrap();
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&other);
}

/// #98: with GitHub connected, a tools sandbox can fetch a private repository. It gets the
/// connection's placeholder and nothing else.
#[test]
fn a_tools_sandbox_gets_the_github_connection_and_no_other_credential() {
    let policy = include_str!("../../../policies/claude.yaml");
    for connected in [true, false] {
        let backend = FakeBackend::new();
        let state = temp_project("tools-github-state");
        if connected {
            std::fs::create_dir_all(state.join("connections")).unwrap();
            std::fs::write(
                state.join("connections/github.json"),
                r#"{"login":"fixture","access_token":"fixture-token","repos":["o/r"],"repos_checked":"today"}"#,
            )
            .unwrap();
        }
        let harness = exeat_daemon::harness::start_with_backend_in(
            &state,
            policy,
            RUN_SECRETS,
            backend.clone(),
        )
        .expect("harness");
        let project = temp_project("tools-github");
        let id = start_session(harness.api, "tools", &project);
        // The browser's own sandbox beside it gets none of it.
        let browser = post(
            harness.api,
            "/v1/sessions",
            &format!(r#"{{"browser_of":"{id}"}}"#),
        );
        assert!(browser.starts_with("HTTP/1.1 200"), "{browser}");
        let specs = backend.specs.lock().unwrap();
        let env: std::collections::BTreeMap<_, _> = specs[0].env.iter().cloned().collect();
        let all = format!("{:?}", specs[0].env);
        assert!(specs[1].env.iter().all(|(k, _)| !k.contains("TOKEN")));
        assert!(!all.contains("fixture-token"), "the real token stays here");
        assert!(!all.contains("ANTHROPIC_API_KEY"));
        if connected {
            let placeholder = harness.ctx.session.placeholder("github").unwrap();
            assert_eq!(env["GH_TOKEN"], placeholder);
            assert_eq!(env["GITHUB_TOKEN"], placeholder);
            assert!(env
                .values()
                .any(|v| v == exeat_daemon::github::GIT_CREDENTIAL_HELPER));
        } else {
            assert!(!env.contains_key("GH_TOKEN") && !env.contains_key("GITHUB_TOKEN"));
        }
        drop(specs);
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&state);
    }
}

/// A coding job on a Claude plan fetches the private repository it works on: its sandbox gets
/// the GitHub connection's placeholder too, and still no API key.
#[test]
fn a_claude_plan_sandbox_gets_the_github_connection_and_no_api_key() {
    let policy = include_str!("../../../policies/claude.yaml");
    let backend = FakeBackend::new();
    let state = temp_project("plan-github-state");
    std::fs::create_dir_all(state.join("connections")).unwrap();
    std::fs::write(
        state.join("connections/github.json"),
        r#"{"login":"fixture","access_token":"fixture-token","repos":["o/r"],"repos_checked":"today"}"#,
    )
    .unwrap();
    let harness =
        exeat_daemon::harness::start_with_backend_in(&state, policy, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("plan-github");
    let reply = post(
        harness.api,
        "/v1/sessions",
        &serde_json::json!({"agent": "claude", "auth": "subscription", "project": project})
            .to_string(),
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let specs = backend.specs.lock().unwrap();
    let env: std::collections::BTreeMap<_, _> = specs[0].env.iter().cloned().collect();
    let all = format!("{:?}", specs[0].env);
    assert!(!all.contains("fixture-token"), "the real token stays here");
    assert!(!env.contains_key("ANTHROPIC_API_KEY"), "{all}");
    let placeholder = harness.ctx.session.placeholder("github").unwrap();
    assert_eq!(env["GH_TOKEN"], placeholder);
    drop(specs);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

/// #100: a job on a plan reads a private repository with real git, through the proxy, with rules
/// from before the GitHub connection: the site gets the sign-in, the sandbox only its stand-in.
/// Each file is one a person may have; the first is what the shipped rules said then.
#[test]
fn git_in_a_plan_sandbox_reads_a_private_repository_whatever_the_rules_file_says() {
    const NOW: &str = include_str!("../../../policies/claude.yaml");
    let connected = &NOW[NOW.find("  - id: github\n").unwrap()..NOW.find("\nhosts:\n").unwrap()];
    let api = &NOW[NOW.find("  - host: api.github.com\n").unwrap()
        ..NOW.find("  - host: \"*.githubusercontent.com\"").unwrap()];
    let before = NOW
        .replacen(connected, "", 1)
        .replacen(api, "", 1)
        .replacen(
            "    secret: github\n    credential_optional: true\n    inspect: github-git\n",
            "",
            1,
        );
    assert!(!before.contains("secret: github") && before.contains("host: github.com"));
    let looked_into = before.replacen(
        "  - host: github.com\n    action: allow\n    mitm: true\n",
        "  - host: github.com\n    action: allow\n    mitm: true\n    inspect: github-git\n",
        1,
    );
    let from = before.find("  - host: github.com\n").unwrap();
    let to = before
        .find("  - host: \"*.githubusercontent.com\"")
        .unwrap();
    let plain = format!(
        "{}  - host: github.com\n    action: allow\n{}",
        &before[..from],
        &before[to..]
    );
    for (n, rules) in [before.as_str(), &looked_into, &plain, NOW]
        .iter()
        .enumerate()
    {
        let backend = FakeBackend::new();
        let state = temp_project(&format!("pg{n}"));
        std::fs::create_dir_all(state.join("connections")).unwrap();
        std::fs::write(
            state.join("connections/github.json"),
            r#"{"login":"fixture","access_token":"fixture-token","repos":["o/r"],"repos_checked":"today"}"#,
        )
        .unwrap();
        let file = state.join("claude.yaml");
        std::fs::write(&file, rules).unwrap();
        let harness = exeat_daemon::harness::start_with_policy_files(
            &state,
            std::slice::from_ref(&file),
            RUN_SECRETS,
            backend.clone(),
        )
        .expect("harness");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), **rules);

        // GitHub, with one private repository.
        let head = "a".repeat(40);
        let wanted = format!(
            "Basic {}",
            exeat_core::b64::encode(b"x-access-token:fixture-token")
        );
        let github = exeat_daemon::harness::spawn_tls_responder(
            "github.com",
            std::sync::Arc::new(move |request| {
                let request = String::from_utf8_lossy(request);
                if !request.contains(&wanted) {
                    return b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"GitHub\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
                }
                let line = |s: String| format!("{:04x}{s}", s.len() + 4);
                let body = format!(
                    "{}0000{}0000",
                    line("# service=git-upload-pack\n".into()),
                    line(format!("{head} refs/heads/main\0agent=test\n")),
                );
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
            }),
        )
        .unwrap();
        exeat_daemon::proxy::set_tls_upstream_for_tests(
            &harness.ctx,
            "github.com",
            github.addr,
            vec![github.ca_der.clone()],
        );

        let project = temp_project(&format!("pgp{n}"));
        let reply = post(
            harness.api,
            "/v1/sessions",
            &serde_json::json!({"agent": "claude", "auth": "subscription", "project": project})
                .to_string(),
        );
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        let env = backend.specs.lock().unwrap()[0].env.clone();
        assert!(!format!("{env:?}").contains("fixture-token"));
        harness.ctx.unbind_run("sbx_harness");
        harness.ctx.bind_run(
            "sbx_plan",
            exeat_daemon::state::RunEgress::Subscription {
                agent: "claude".into(),
            },
        );
        harness.ctx.bind_client("sbx_plan", "127.0.0.1");
        let mut git = std::process::Command::new("git");
        git.args(["ls-remote", "https://github.com/o/r.git"])
            .current_dir(&project)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        for (key, value) in env
            .iter()
            .filter(|(key, _)| !key.eq_ignore_ascii_case("HOME"))
        {
            git.env(key, value);
        }
        for key in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
            git.env(key, format!("http://{}", harness.proxy));
        }
        let out = git
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("HOME", &project)
            .env("GIT_SSL_CAINFO", &harness.ca_cert)
            .output()
            .unwrap();
        let said = format!(
            "rules {n}: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && said.contains("refs/heads/main"),
            "{said}"
        );
        let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
        assert!(
            !audit.contains("fixture-token") && !audit.contains("\"tunnel\""),
            "{audit}"
        );
        assert!(
            audit
                .lines()
                .any(|line| line.contains("\"secret_injected\":true")),
            "{audit}"
        );
        drop(harness);
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&state);
    }
}

#[test]
fn a_person_watches_the_browser_and_nothing_is_written_down() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("watch");
    let id = start_session(harness.api, "tools", &project);
    let ask = |id: &str, body: &str| post(harness.api, &format!("/v1/sessions/{id}/browser"), body);
    let picture = r#"{"ok":true,"image":"cGljdHVyZQ==","site":"shop.test"}"#;
    *backend.answer.lock().unwrap() = Some(picture.into());
    let reply = ask(&id, r#"{"cmd":"look","size":"full"}"#);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(json_body(&reply)["image"], "cGljdHVyZQ==");
    assert!(ask(&id, r#"{"cmd":"stop"}"#).starts_with("HTTP/1.1 200"));
    let sent: Vec<String> = backend
        .execs
        .lock()
        .unwrap()
        .iter()
        .map(|(_, e)| {
            assert_eq!(e.argv[0], "curl");
            assert_eq!(e.argv.last().unwrap(), "http://browser/");
            e.argv[e.argv.len() - 2].clone()
        })
        .collect();
    assert_eq!(
        sent,
        [r#"{"cmd":"look","size":"full"}"#, r#"{"cmd":"stop"}"#]
    );
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(
        !audit.contains("curl") && !audit.contains("cGljdHVyZQ"),
        "{audit}"
    );

    // Only those two, only a tools sandbox, and nothing when no page is open.
    for bad in [
        r#"{"cmd":"handoff"}"#,
        r#"{"cmd":"look","size":"huge"}"#,
        r#"{"cmd":"stop","url":"x"}"#,
        r#"{"cmd":"hold","kind":"pay"}"#,
        "{}",
    ] {
        assert!(ask(&id, bad).starts_with("HTTP/1.1 400"), "{bad}");
    }
    *backend.answer.lock().unwrap() = None;
    assert!(ask(&id, r#"{"cmd":"look"}"#).starts_with("HTTP/1.1 409"));
    // Where the agent's commands run too, nobody is handed a page to type in.
    let shared = ask(&id, r#"{"cmd":"hold","kind":"sign_in"}"#);
    assert!(shared.contains("no sandbox of its own"), "{shared}");
    assert!(ask("sbx_nope", r#"{"cmd":"look"}"#).starts_with("HTTP/1.1 404"));
    let claude = start_session(harness.api, "claude", &project);
    assert!(ask(&claude, r#"{"cmd":"look"}"#).starts_with("HTTP/1.1 403"));
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn the_browser_gets_a_sandbox_with_nothing_of_the_agents_in_it() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("browser-of");
    let id = start_session(harness.api, "tools", &project);
    let start = |body: &str| post(harness.api, "/v1/sessions", body);
    let reply = start(&format!(
        r#"{{"browser_of":"{id}","project":"/etc","command":["sh"],"mounts":[{{"source":"/etc","target":"/x"}}]}}"#
    ));
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let record = json_body(&reply);
    let browser = record["id"].as_str().unwrap().to_string();
    // It is told apart, and still counts as this project's work.
    assert_eq!(record["browser"], true);
    assert_eq!(record["agent"], "tools");
    assert_eq!(
        record["project"].as_str().unwrap(),
        project.canonicalize().unwrap().to_str().unwrap()
    );
    let specs = backend.specs.lock().unwrap();
    let (shell, own) = (&specs[0], &specs[1]);
    assert_eq!(shell.image, own.image);
    let targets = |spec: &exeat_daemon::backend::SandboxSpec| -> Vec<String> {
        spec.mounts.iter().map(|m| m.target.clone()).collect()
    };
    assert!(targets(shell).iter().any(|t| t == "/work"));
    assert!(targets(shell).iter().any(|t| t == "/toolbox"));
    assert!(
        targets(own).iter().all(|t| t.starts_with("/run/exeat")),
        "{:?}",
        targets(own)
    );
    assert!(own
        .env
        .iter()
        .all(|(k, v)| !k.contains("TOKEN") && !v.contains("/toolbox")));
    drop(specs);

    // Somebody at the browser keeps the commands' sandbox up too.
    let dyn_backend: std::sync::Arc<dyn exeat_daemon::backend::Backend> = backend.clone();
    let reap = |mins: u64| {
        let at = Instant::now() + Duration::from_secs(mins * 60);
        exeat_daemon::api::reap_idle(&harness.ctx, &dyn_backend, at)
    };
    assert!(reap(0).is_empty());
    {
        let mut activity = harness.ctx.exec_activity.lock().unwrap();
        activity.get_mut(&browser).unwrap().running = 1;
    }
    assert!(reap(31).is_empty());
    {
        let mut activity = harness.ctx.exec_activity.lock().unwrap();
        activity.get_mut(&browser).unwrap().running = 0;
    }

    // An answer about a site holds in both.
    harness.ctx.sites.remember(&id, "shop.test", true);
    assert_eq!(harness.ctx.sites.answer(&browser, "shop.test"), Some(true));

    for (path, body) in [
        ("install", r#"{"kind":"npm","packages":["x"],"why":"y"}"#),
        (
            "secret",
            r#"{"name":"Key","site":"api.shop.test","why":"y"}"#,
        ),
        (
            "exec",
            r#"{"argv":["env"],"secrets":[{"name":"Key","env":"KEY"}],"why":"y"}"#,
        ),
    ] {
        let no = post(harness.api, &format!("/v1/sessions/{browser}/{path}"), body);
        assert!(no.starts_with("HTTP/1.1 403"), "{path}: {no}");
    }
    assert!(start(&format!(r#"{{"browser_of":"{browser}"}}"#)).starts_with("HTTP/1.1 400"));
    assert!(start(r#"{"browser_of":"sbx_nope"}"#).starts_with("HTTP/1.1 404"));
    let claude = start_session(harness.api, "claude", &project);
    assert!(start(&format!(r#"{{"browser_of":"{claude}"}}"#)).starts_with("HTTP/1.1 400"));
    let _ = std::fs::remove_dir_all(&project);
}

/// A page is handed over, one device at a time has it, and what is typed gets there without
/// anything in between being able to read it.
#[test]
fn a_person_has_the_page_over_one_connection_and_types_sealed() {
    use std::io::{BufRead, Read, Write};
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("hand-over");
    let shell = start_session(harness.api, "tools", &project);
    let reply = post(
        harness.api,
        "/v1/sessions",
        &format!(r#"{{"browser_of":"{shell}"}}"#),
    );
    let id = json_body(&reply)["id"].as_str().unwrap().to_string();
    let at = |tail: &str, body: &str| {
        post(
            harness.api,
            &format!("/v1/sessions/{id}/browser{tail}"),
            body,
        )
    };
    *backend.answer.lock().unwrap() = Some(r#"{"ok":true,"hold":"token-1"}"#.into());
    let reply = at(
        "",
        r#"{"cmd":"hold","kind":"check","loads":["cloudflare.com","evil.test"]}"#,
    );
    assert_eq!(json_body(&reply)["hold"], "token-1");
    let sent = backend
        .execs
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .1
        .argv
        .join(" ");
    assert!(sent.contains("cloudflare.com") && !sent.contains("evil.test"));
    let open = |site: &str| harness.ctx.sites.person_sites(&id).contains(site);
    assert!(open("cloudflare.com") && !open("evil.test"));

    let live = |hold: &str| {
        let mut conn = std::net::TcpStream::connect(harness.api).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            conn,
            "GET /v1/sessions/{id}/browser/live?hold={hold}&w=393&h=600&scale=3 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .unwrap();
        std::io::BufReader::new(conn)
    };
    let line = |conn: &mut std::io::BufReader<std::net::TcpStream>| {
        let mut line = String::new();
        conn.read_line(&mut line).unwrap();
        line.trim().to_string()
    };
    assert!(line(&mut live("guess")).contains("409"));
    // The stand-in for the browser answers with every line it was sent.
    let mut phone = live("token-1");
    while !line(&mut phone).is_empty() {}
    let hello: serde_json::Value = serde_json::from_str(&line(&mut phone)).unwrap();
    assert_eq!(
        hello,
        serde_json::json!({"hold": "token-1", "size": {"w": 393.0, "h": 600.0, "scale": 3.0}})
    );
    let ok = at(
        "/input",
        r#"{"hold":"token-1","moves":[{"tap":{"x":4,"y":5}},{"move":{"x":6,"y":5},"held":true}]}"#,
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert_eq!(line(&mut phone), r#"{"tap":{"x":4.0,"y":5.0}}"#);
    assert_eq!(
        line(&mut phone),
        r#"{"move":{"x":6.0,"y":5.0},"held":true}"#
    );
    // Typing can't go this way, where it could be read.
    assert!(at(
        "/input",
        r#"{"hold":"token-1","moves":[{"type":{"text":"x"}}]}"#
    )
    .starts_with("HTTP/1.1 400"));
    assert!(at("/input", r#"{"hold":"guess","moves":[]}"#).starts_with("HTTP/1.1 409"));

    let typed = |said: [&str; 3], site: &str| {
        let key = json_body(&post(harness.api, "/v1/vault/key", "{}"));
        let public = exeat_core::b64::decode(key["public"].as_str().unwrap()).unwrap();
        let (sender, sealed) = exeat_daemon::vault::seal::seal_for_tests(
            &public,
            &exeat_daemon::vault::seal::context(&said),
            br#"{"value":"correct horse 9"}"#,
        );
        at(
            "/type",
            &serde_json::json!({"hold": "token-1", "site": site, "enter": true,
                "key": key["key"], "sender": sender, "sealed": sealed})
            .to_string(),
        )
    };
    let ok = typed(["browser", "token-1", "camp.test"], "camp.test");
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let got: serde_json::Value = serde_json::from_str(&line(&mut phone)).unwrap();
    assert_eq!(
        got["type"],
        serde_json::json!({"text": "correct horse 9", "site": "camp.test", "enter": true})
    );
    // Sealed for one site, it can't be sent to another.
    assert!(typed(["browser", "token-1", "camp.test"], "evil.test").starts_with("HTTP/1.1 400"));

    // Another device takes over, and what is done from now on goes there.
    let mut mac = live("token-1");
    while !line(&mut mac).is_empty() {}
    line(&mut mac);
    at("/input", r#"{"hold":"token-1","moves":[{"key":"Tab"}]}"#);
    assert_eq!(line(&mut mac), r#"{"key":"Tab"}"#);

    *backend.answer.lock().unwrap() = Some(r#"{"ok":true,"held":false}"#.into());
    assert!(at("", r#"{"cmd":"release","how":"back"}"#).starts_with("HTTP/1.1 200"));
    assert!(!open("cloudflare.com"));
    assert!(
        at("/input", r#"{"hold":"token-1","moves":[{"key":"Tab"}]}"#).starts_with("HTTP/1.1 409")
    );
    let mut rest = Vec::new();
    mac.read_to_end(&mut rest).unwrap();
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(audit.contains("the person took the browser's page"));
    assert!(!audit.contains("correct horse") && !audit.contains("camp.test"));
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn an_idle_tools_sandbox_is_stopped() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let dyn_backend: std::sync::Arc<dyn exeat_daemon::backend::Backend> = backend.clone();
    let project = temp_project("idle");
    let id = start_session(harness.api, "tools", &project);
    let reap = |after: Duration| {
        exeat_daemon::api::reap_idle(&harness.ctx, &dyn_backend, Instant::now() + after)
    };
    assert!(reap(Duration::ZERO).is_empty(), "first seen now");
    let reply = post(
        harness.api,
        &format!("/v1/sessions/{id}/exec"),
        r#"{"argv":["true"]}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(
        reap(Duration::from_secs(29 * 60)).is_empty(),
        "a command was run within the last 30 minutes"
    );
    assert_eq!(reap(Duration::from_secs(31 * 60)), vec![id.clone()]);
    assert!(
        *backend.stopped.lock().unwrap(),
        "the container was removed"
    );
    assert!(
        reap(Duration::from_secs(62 * 60)).is_empty(),
        "stopped once"
    );
    let after = post(
        harness.api,
        &format!("/v1/sessions/{id}/exec"),
        r#"{"argv":["true"]}"#,
    );
    assert!(after.starts_with("HTTP/1.1 409"), "{after}");
    let audit = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(
        audit
            .lines()
            .any(|l| l.contains("stopped after 1800s with no command") && l.contains(&id)),
        "{audit}"
    );
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn the_daemon_stops_an_idle_tools_sandbox_on_its_own() {
    let backend = FakeBackend::new();
    let policy = TOOLS_POLICY.replace(
        "    exec: true\n",
        "    exec: true\n    idle_stop_secs: 1\n",
    );
    let harness = exeat_daemon::harness::start_with_backend(&policy, RUN_SECRETS, backend.clone())
        .expect("harness");
    let project = temp_project("idle-e2e");
    let id = start_session(harness.api, "tools", &project);
    let ran = post(
        harness.api,
        &format!("/v1/sessions/{id}/exec"),
        r#"{"argv":["true"]}"#,
    );
    assert!(ran.starts_with("HTTP/1.1 200"), "{ran}");
    let last_command = Instant::now();
    let deadline = last_command + Duration::from_secs(15);
    let status = loop {
        let status = json_body(&get(harness.api, &format!("/v1/sessions/{id}")));
        if status["status"] == "exited" {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the idle sandbox was not stopped: {status}"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert!(
        last_command.elapsed() >= Duration::from_secs(1),
        "stopped before its idle limit"
    );
    assert_eq!(status["idle_stopped_after"], 1, "{status}");
    assert!(
        *backend.stopped.lock().unwrap(),
        "the container was removed"
    );
    let after = post(
        harness.api,
        &format!("/v1/sessions/{id}/exec"),
        r#"{"argv":["true"]}"#,
    );
    assert!(after.starts_with("HTTP/1.1 409"), "{after}");
    let decisions = body(&get(harness.api, "/v1/decisions?limit=50")).to_string();
    assert!(
        decisions.contains("stopped after 1s with no command"),
        "{decisions}"
    );
    assert!(
        decisions.contains("tools stopped by exeat after 1s with no command"),
        "{decisions}"
    );
    assert!(!decisions.contains("stopped by you"), "{decisions}");
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn a_stalled_idle_stop_does_not_hold_the_other_sandboxes() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let dyn_backend: std::sync::Arc<dyn exeat_daemon::backend::Backend> = backend.clone();
    let stuck_project = temp_project("idle-stuck");
    let free_project = temp_project("idle-free");
    let stuck = start_session(harness.api, "tools", &stuck_project);
    let free = start_session(harness.api, "tools", &free_project);
    let container = harness.ctx.sandboxes.lock().unwrap()[&stuck]
        .container_id
        .clone();
    *backend.stall.lock().unwrap() = Some(container);
    let reap = |after: Duration, wait: Duration| {
        exeat_daemon::api::reap_idle_within(
            &harness.ctx,
            &dyn_backend,
            Instant::now() + after,
            wait,
        )
    };
    assert!(
        reap(Duration::ZERO, Duration::ZERO).is_empty(),
        "first seen now"
    );
    let began = Instant::now();
    let stopped = reap(Duration::from_secs(31 * 60), Duration::from_millis(500));
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "the pass waited on the stalled removal"
    );
    assert_eq!(stopped, vec![free.clone()]);
    let audit_has = |id: &str, text: &str| {
        std::fs::read_to_string(&harness.audit_path)
            .unwrap()
            .lines()
            .any(|l| l.contains(text) && l.contains(id))
    };
    assert!(audit_has(&free, "stopped after 1800s with no command"));
    assert!(audit_has(
        &stuck,
        "idle stop still waiting on the container engine"
    ));

    *backend.stall.lock().unwrap() = None;
    backend.unstall.notify_all();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !audit_has(&stuck, "stopped after 1800s with no command") {
        assert!(Instant::now() < deadline, "the stalled stop never finished");
        thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_dir_all(&stuck_project);
    let _ = std::fs::remove_dir_all(&free_project);
}

#[test]
fn idle_stop_can_be_turned_off_and_skips_agent_sandboxes() {
    for (agent, policy) in [
        (
            "tools",
            TOOLS_POLICY.replace(
                "    exec: true\n",
                "    exec: true\n    idle_stop_secs: 0\n",
            ),
        ),
        ("claude", TOOLS_POLICY.to_string()),
    ] {
        let backend = FakeBackend::new();
        let harness =
            exeat_daemon::harness::start_with_backend(&policy, RUN_SECRETS, backend.clone())
                .expect("harness");
        let dyn_backend: std::sync::Arc<dyn exeat_daemon::backend::Backend> = backend.clone();
        let project = temp_project("idle-off");
        start_session(harness.api, agent, &project);
        for after in [0, 24 * 3600] {
            let stopped = exeat_daemon::api::reap_idle(
                &harness.ctx,
                &dyn_backend,
                Instant::now() + Duration::from_secs(after),
            );
            assert!(stopped.is_empty(), "{agent}: {stopped:?}");
        }
        assert!(!*backend.stopped.lock().unwrap(), "{agent}");
        let _ = std::fs::remove_dir_all(&project);
    }
}

#[test]
fn exec_is_refused_for_an_agent_sandbox_a_secret_or_a_bad_request() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("exec-refused");
    let claude = start_session(harness.api, "claude", &project);
    let reply = post(
        harness.api,
        &format!("/v1/sessions/{claude}/exec"),
        r#"{"argv":["ls"]}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(body(&reply).contains("exec: true"), "{reply}");

    let missing = post(
        harness.api,
        "/v1/sessions/sbx_nope/exec",
        r#"{"argv":["ls"]}"#,
    );
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");

    let tools = start_session(harness.api, "tools", &project);
    let path = format!("/v1/sessions/{tools}/exec");
    let secret = post(
        harness.api,
        &path,
        r#"{"argv":["echo","sk-ant-placeholder-for-tests"]}"#,
    );
    assert!(secret.starts_with("HTTP/1.1 400"), "{secret}");
    assert!(!body(&secret).contains("sk-ant-placeholder-for-tests"));
    for bad in [
        r#"{"argv":[]}"#,
        r#"{"argv":["ls"],"timeout_secs":0}"#,
        r#"{"argv":["ls"],"timeout_secs":601}"#,
        r#"{"argv":["ls"],"shell":true}"#,
    ] {
        let reply = post(harness.api, &path, bad);
        assert!(reply.starts_with("HTTP/1.1 400"), "{bad}: {reply}");
    }
    assert!(backend.execs.lock().unwrap().is_empty());

    // The sandbox's own control port has no exec.
    let from_inside = post(harness.sandbox, &path, r#"{"argv":["ls"]}"#);
    assert!(from_inside.starts_with("HTTP/1.1 404"), "{from_inside}");
    assert!(backend.execs.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn the_tools_profile_is_not_offered_as_an_agent() {
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, FakeBackend::new())
            .expect("harness");
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let names: Vec<&str> = setup["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"claude"));
    assert!(!names.contains(&"tools"), "{names:?}");
}

#[test]
fn the_github_connection_is_host_only_and_waits_for_the_app() {
    let policy = include_str!("../../../policies/grok.yaml");
    let harness =
        exeat_daemon::harness::start_with_backend(policy, "", FakeBackend::new()).expect("harness");
    let response = get(harness.api, "/v1/connections");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let status = json_body(&response);
    assert_eq!(status["connections"][0]["provider"], "github");
    // Until Shipyard's GitHub App is registered, the build has placeholders.
    assert_eq!(status["connections"][0]["state"], "not_set_up");
    let sign_in = post(harness.api, "/v1/connections/github/sign-in", "");
    assert!(sign_in.starts_with("HTTP/1.1 409"), "{sign_in}");
    // A sandbox can't see or change the connection.
    let from_sandbox = get(harness.sandbox, "/v1/connections");
    assert!(from_sandbox.starts_with("HTTP/1.1 404"), "{from_sandbox}");
    let merge = post(
        harness.sandbox,
        "/v1/connections/github/pulls/o/r/1/merge",
        "{}",
    );
    assert!(merge.starts_with("HTTP/1.1 404"), "{merge}");
    let missing_sha = post(
        harness.api,
        "/v1/connections/github/pulls/o/r/1/merge",
        r#"{"method":"squash"}"#,
    );
    assert!(missing_sha.starts_with("HTTP/1.1 400"), "{missing_sha}");
    assert!(missing_sha.contains("reviewed"));
    // Not connected: setup lists no GitHub key to paste.
    let setup = json_body(&get(harness.api, "/v1/setup"));
    let keys = setup["keys"].as_array().unwrap();
    assert!(keys.iter().all(|k| k["env"] != "GH_TOKEN"), "{setup}");
}

/// Holds `/v1/events` open, as an agent loop does, so the daemon knows
/// someone is there to answer an ask.
fn watch_events(api: std::net::SocketAddr) -> std::net::TcpStream {
    let mut stream = std::net::TcpStream::connect(api).unwrap();
    stream
        .write_all(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).unwrap();
    assert!(first.starts_with(b"HTTP/1.1 200"));
    stream
}

#[test]
fn a_tools_sandbox_gets_a_toolbox_that_lasts_and_an_agent_sandbox_does_not() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("toolbox");
    start_session(harness.api, "tools", &project);
    start_session(harness.api, "claude", &project);
    let specs = backend.specs.lock().unwrap();
    let toolbox: Vec<_> = specs[0]
        .mounts
        .iter()
        .filter(|m| m.target == "/toolbox")
        .collect();
    assert_eq!(toolbox.len(), 1);
    assert!(!toolbox[0].readonly);
    assert_eq!(
        toolbox[0].source,
        exeat_daemon::installs::project_toolbox_dir(&harness.ctx.state_dir, &project)
    );
    assert!(toolbox[0].source.is_dir());
    let env: std::collections::BTreeMap<_, _> = specs[0].env.iter().cloned().collect();
    assert_eq!(env["NPM_CONFIG_PREFIX"], "/toolbox/npm");
    assert!(env["PATH"].contains("/toolbox/cargo/bin"));
    assert!(specs[1].mounts.iter().all(|m| m.target != "/toolbox"));
    assert!(specs[1].env.iter().all(|(k, _)| k != "NPM_CONFIG_PREFIX"));
    drop(specs);
    let _ = std::fs::remove_dir_all(&project);
}

fn toolbox_of(spec: &exeat_daemon::backend::SandboxSpec) -> std::path::PathBuf {
    let found: Vec<_> = spec
        .mounts
        .iter()
        .filter(|m| m.target == "/toolbox")
        .collect();
    assert_eq!(found.len(), 1, "one toolbox mount");
    assert!(!found[0].readonly);
    found[0].source.clone()
}

#[test]
fn two_projects_never_share_a_toolbox_and_one_project_keeps_its_own() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let a = temp_project("toolbox-a");
    let b = temp_project("toolbox-b");
    start_session(harness.api, "tools", &a);
    start_session(harness.api, "tools", &b);
    start_session(harness.api, "tools", &a);
    let reply = post(harness.api, "/v1/sessions", r#"{"agent":"tools"}"#);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let reply = post(harness.api, "/v1/sessions", r#"{"agent":"tools"}"#);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let specs = backend.specs.lock().unwrap();
    let boxes: Vec<_> = specs.iter().map(toolbox_of).collect();
    assert_eq!(boxes.len(), 5);
    assert_ne!(boxes[0], boxes[1], "project B can't reach what A installed");
    assert_eq!(boxes[0], boxes[2], "project A gets its own toolbox back");
    let shared = harness.ctx.state_dir.join("toolboxes");
    for (n, dir) in boxes[..3].iter().enumerate() {
        assert!(dir.is_dir(), "{n}");
        assert!(dir.starts_with(&shared), "{}", dir.display());
    }
    // Without a project, each sandbox gets a toolbox of its own, in its run
    // folder, never the shared one of the old layout or another project's.
    assert_ne!(boxes[3], boxes[4]);
    for dir in &boxes[3..] {
        assert!(
            dir.starts_with(harness.ctx.state_dir.join("run")),
            "{}",
            dir.display()
        );
        assert!(!boxes[..3].contains(dir));
    }
    assert!(!harness.ctx.state_dir.join("toolbox").exists());
    drop(specs);
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

/// `unlisted_sites: deny`: nothing outside the policy is asked about.
const TOOLS_DENY_POLICY: &str = r#"
version: 1
default: deny
unlisted_sites: deny
agents:
  tools:
    image: exeat-tools:local
    command: ["sleep", "infinity"]
    prompt_args: []
    exec: true
"#;

/// Whether the proxy would open `host:443` for a connection from `ip`.
fn opens(ctx: &exeat_daemon::state::Shared, ip: &str, host: &str) -> bool {
    let policy = exeat_daemon::localserver::effective_policy(ctx, Some(ip));
    let headers = Vec::new();
    let decision = exeat_core::decide::decide_network(
        &policy,
        &ctx.session,
        &exeat_core::decide::NetworkRequest {
            destination_host: host,
            destination_port: 443,
            method: "CONNECT",
            path: "/",
            host_header: None,
            headers: &headers,
        },
    );
    matches!(decision, exeat_core::decide::Decision::Allow { .. })
}

#[test]
fn an_allowed_install_opens_its_registry_only_while_it_runs_even_under_deny() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_DENY_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let ctx = harness.ctx.clone();
    let project = temp_project("install-deny");
    let id = start_session(harness.api, "tools", &project);
    let other = start_session(harness.api, "tools", &project);
    ctx.bind_run_ip(&id, "10.77.0.2");
    ctx.bind_run_ip(&other, "10.77.0.3");
    ctx.installs.allow("npm").unwrap();
    // The person said no to the registry earlier in this run.
    ctx.sites.remember(&id, "npmjs.org", false);
    assert!(!opens(&ctx, "10.77.0.2", "registry.npmjs.org"));

    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    *backend.on_exec.lock().unwrap() = Some({
        let ctx = ctx.clone();
        let seen = seen.clone();
        std::sync::Arc::new(move |_container: &str| {
            seen.lock().unwrap().push((
                opens(&ctx, "10.77.0.2", "registry.npmjs.org"),
                opens(&ctx, "10.77.0.2", "registry.yarnpkg.com"),
                opens(&ctx, "10.77.0.3", "registry.npmjs.org"),
                opens(&ctx, "10.77.0.2", "pypi.org"),
            ));
        })
    });
    let reply = post(
        harness.api,
        &format!("/v1/sessions/{id}/install"),
        r#"{"kind":"npm","packages":["vite"],"global":true}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(json_body(&reply)["allowed"], "always");
    assert_eq!(
        *seen.lock().unwrap(),
        [(true, true, false, false)],
        "open for this sandbox during the install only, and only its kind's sites"
    );
    // Closed again, and the person's own answer is as they gave it.
    assert!(!opens(&ctx, "10.77.0.2", "registry.npmjs.org"));
    assert!(ctx.sites.install_sites(&id).is_empty());
    assert_eq!(ctx.sites.answer(&id, "npmjs.org"), Some(false));
    assert_eq!(ctx.sites.answer(&id, "yarnpkg.com"), None);
    assert_eq!(ctx.sites.answer(&other, "npmjs.org"), None);
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn overlapping_installs_in_one_sandbox_take_turns_and_leave_nothing_open() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let ctx = harness.ctx.clone();
    let project = temp_project("install-overlap");
    let id = start_session(harness.api, "tools", &project);
    ctx.installs.allow("npm").unwrap();
    ctx.installs.allow("pip").unwrap();
    let running = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let most = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let open_sites = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    *backend.on_exec.lock().unwrap() = Some({
        let (ctx, id) = (ctx.clone(), id.clone());
        let (running, most, open_sites) = (running.clone(), most.clone(), open_sites.clone());
        std::sync::Arc::new(move |_container: &str| {
            use std::sync::atomic::Ordering;
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            open_sites
                .lock()
                .unwrap()
                .push(ctx.sites.install_sites(&id).into_iter().collect::<Vec<_>>());
            thread::sleep(Duration::from_millis(150));
            running.fetch_sub(1, Ordering::SeqCst);
        })
    });
    let api = harness.api;
    let installs: Vec<_> = [
        r#"{"kind":"npm","packages":["vite"],"global":true}"#,
        r#"{"kind":"pip","packages":["requests"]}"#,
        r#"{"kind":"npm","packages":["three"],"global":true}"#,
    ]
    .into_iter()
    .map(|body| {
        let path = format!("/v1/sessions/{id}/install");
        thread::spawn(move || post(api, &path, body))
    })
    .collect();
    for install in installs {
        let reply = install.join().unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }
    assert_eq!(
        most.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "installs in one sandbox run one at a time"
    );
    let open_sites = open_sites.lock().unwrap();
    assert_eq!(open_sites.len(), 3);
    for sites in open_sites.iter() {
        // Each install saw only its own kind's sites, never a leftover.
        assert!(
            sites == &["npmjs.org", "yarnpkg.com"] || sites == &["pypi.org", "pythonhosted.org"],
            "{sites:?}"
        );
    }
    assert!(ctx.sites.install_sites(&id).is_empty());
    for site in ["npmjs.org", "yarnpkg.com", "pypi.org", "pythonhosted.org"] {
        assert_eq!(ctx.sites.answer(&id, site), None, "{site} left open");
    }
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn an_install_waits_for_the_person_and_always_allow_covers_its_kind() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("install");
    let id = start_session(harness.api, "tools", &project);
    let path = format!("/v1/sessions/{id}/install");
    let body = r#"{"kind":"npm","packages":["vite","three"],"global":true,"why":"to build the tugboat page"}"#;

    // Nobody is there to ask: refused, nothing runs.
    let reply = post(harness.api, &path, body);
    assert!(reply.starts_with("HTTP/1.1 409"), "{reply}");
    assert!(backend.execs.lock().unwrap().is_empty());

    // Bad requests are refused before anyone is asked.
    let reply = post(
        harness.api,
        &path,
        r#"{"kind":"npm","packages":["--registry=http://x"]}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");

    let _watching = watch_events(harness.api);
    let api = harness.api;
    let ask = {
        let path = path.clone();
        thread::spawn(move || post(api, &path, body))
    };
    let approval = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let list = json_body(&get(api, "/v1/approvals"));
            if let Some(first) = list["approvals"].as_array().and_then(|a| a.first()) {
                break first.clone();
            }
            assert!(Instant::now() < deadline, "no approval showed up");
            thread::sleep(Duration::from_millis(20));
        }
    };
    assert_eq!(approval["label"], "install Node packages vite, three");
    assert_eq!(approval["detail"], "npm install -g vite three");
    assert_eq!(approval["install"]["kind"], "npm");
    assert_eq!(approval["install"]["what"], "Node packages");
    assert_eq!(approval["install"]["why"], "to build the tugboat page");
    assert_eq!(approval["sandbox"], id.as_str());
    assert!(
        backend.execs.lock().unwrap().is_empty(),
        "nothing runs before the OK"
    );
    let decided = post(
        api,
        &format!("/v1/approvals/{}/approve", approval["id"].as_str().unwrap()),
        r#"{"always":true}"#,
    );
    assert!(decided.starts_with("HTTP/1.1 200"), "{decided}");
    let reply = ask.join().unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let out = json_body(&reply);
    assert_eq!(out["allowed"], "person");
    assert_eq!(out["label"], "install Node packages vite, three");
    {
        let execs = backend.execs.lock().unwrap();
        assert_eq!(execs.len(), 1);
        let argv = &execs[0].1.argv;
        assert_eq!(&argv[..2], &["sh", "-c"]);
        assert!(argv[2].contains("exeat-install"));
        assert_eq!(
            &argv[3..],
            &["exeat-install", "npm", "/work", "1", "vite", "three"]
        );
    }
    // The registry was open for that command only.
    assert_eq!(harness.ctx.sites.answer(&id, "npmjs.org"), None);
    let saved =
        std::fs::read_to_string(harness.ctx.state_dir.join("allowed-installs.json")).unwrap();
    assert!(saved.contains("\"npm\""), "{saved}");
    let listed = json_body(&get(api, "/v1/installs"));
    assert_eq!(listed["allowed"][0]["kind"], "npm");
    assert_eq!(listed["allowed"][0]["what"], "Node packages");

    // Now npm installs go ahead without a card; other kinds still ask.
    let reply = post(
        api,
        &path,
        r#"{"kind":"npm","why":"the project's own packages"}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(json_body(&reply)["allowed"], "always");
    assert!(json_body(&get(api, "/v1/approvals"))["approvals"]
        .as_array()
        .unwrap()
        .is_empty());

    // Don't Allow: nothing runs.
    let ask = {
        let path = path.clone();
        thread::spawn(move || post(api, &path, r#"{"kind":"rust","why":"to build the tool"}"#))
    };
    let approval = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let list = json_body(&get(api, "/v1/approvals"));
            if let Some(first) = list["approvals"].as_array().and_then(|a| a.first()) {
                break first.clone();
            }
            assert!(Instant::now() < deadline, "no approval showed up");
            thread::sleep(Duration::from_millis(20));
        }
    };
    assert_eq!(approval["label"], "install Rust");
    post(
        api,
        &format!("/v1/approvals/{}/deny", approval["id"].as_str().unwrap()),
        "",
    );
    let reply = ask.join().unwrap();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert_eq!(json_body(&reply)["denied"], true);
    assert_eq!(backend.execs.lock().unwrap().len(), 2);

    // Taking npm off the list asks again.
    let reply = http(
        api,
        "DELETE /v1/installs/npm HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(!harness.ctx.installs.is_allowed("npm"));
    let _ = std::fs::remove_dir_all(&project);
}

/// Waits for the one ask that is up.
fn one_approval(api: std::net::SocketAddr) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let list = json_body(&get(api, "/v1/approvals"));
        if let Some(first) = list["approvals"].as_array().and_then(|a| a.first()) {
            return first.clone();
        }
        assert!(Instant::now() < deadline, "no approval showed up");
        thread::sleep(Duration::from_millis(20));
    }
}

fn kept_state(api: std::net::SocketAddr) -> serde_json::Value {
    json_body(&get(api, "/v1/installs"))["kept"].clone()
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn software_kept_for_every_sandbox_is_installed_apart_and_each_gets_a_copy() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let ctx = harness.ctx.clone();
    let api = harness.api;
    let (a, b, c) = (
        temp_project("kept-a"),
        temp_project("kept-b"),
        temp_project("kept-c"),
    );
    let _watching = watch_events(api);
    let rust = r#"{"kind":"rust","why":"to build it","wait_secs":43200}"#;
    let ask = |id: &str, body: &'static str| {
        let path = format!("/v1/sessions/{id}/install");
        thread::spawn(move || post(api, &path, body))
    };
    let answer = |approval: &serde_json::Value, body: &str| {
        let id = approval["id"].as_str().unwrap();
        let reply = post(api, &format!("/v1/approvals/{id}/approve"), body);
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    };

    // Every command: which sandbox's, and what.
    let commands = |from: usize| -> Vec<(String, Vec<String>)> {
        let execs = backend.execs.lock().unwrap();
        let all = execs.iter().skip(from);
        all.map(|(c, e)| (c.clone(), e.argv.clone())).collect()
    };
    let downloads = |argv: &[String]| argv.get(3).map(String::as_str) == Some("exeat-install");

    // The first project: it can be kept, and nothing is suggested yet.
    let first = start_session(api, "tools", &a);
    let waiting = ask(&first, rust);
    let approval = one_approval(api);
    assert_eq!(approval["install"]["every"], true);
    assert!(approval["install"].get("times").is_none());
    let expires = approval["expires"].as_str().unwrap();
    let left = chrono::DateTime::parse_from_rfc3339(expires).unwrap()
        - chrono::DateTime::parse_from_rfc3339(approval["created"].as_str().unwrap()).unwrap();
    assert!(left.num_hours() >= 11, "it waits half a day: {left}");
    answer(&approval, "{}");
    assert_eq!(json_body(&waiting.join().unwrap())["allowed"], "person");
    assert_eq!(kept_state(api), serde_json::json!([]));
    // What this project's agent left in its own toolbox.
    let own = exeat_daemon::installs::project_toolbox_dir(&ctx.state_dir, &a);
    std::fs::create_dir_all(own.join("bin")).unwrap();
    std::fs::write(own.join("bin/git"), "planted").unwrap();

    // A project's own dependencies can't be kept.
    let waiting = ask(&first, r#"{"kind":"npm"}"#);
    let approval = one_approval(api);
    assert!(approval["install"].get("every").is_none());
    answer(&approval, "{}");
    waiting.join().unwrap();

    // The second project needs it too, and the person keeps it.
    let second = start_session(api, "tools", &b);
    let runs = backend.specs.lock().unwrap().len();
    // Each sandbox's install leaves a file in its toolbox, as a real one would.
    *backend.on_exec.lock().unwrap() = Some({
        let dir = ctx.state_dir.join("kept-toolbox/next");
        std::sync::Arc::new(move |_: &str| {
            if dir.is_dir() {
                std::fs::write(dir.join("rustc"), "real").unwrap();
            }
        })
    });
    let before = backend.execs.lock().unwrap().len();
    let waiting = ask(&second, rust);
    let approval = one_approval(api);
    assert_eq!(approval["install"]["times"], 2);
    answer(&approval, r#"{"every":true}"#);
    let reply = json_body(&waiting.join().unwrap());
    assert_eq!(reply["kept"], true, "{reply}");
    assert_eq!(reply["exit_code"], 0, "{reply}");
    assert_eq!(kept_state(api)[0]["state"], "ready");
    // One download, apart; then this project's toolbox gets a copy, which a command of its own
    // sandbox sorts in.
    let ran = commands(before);
    assert_eq!(ran.len(), 2, "{ran:?}");
    assert!(downloads(&ran[0].1) && !downloads(&ran[1].1), "{ran:?}");
    assert_ne!(ran[0].0, ran[1].0);
    let own = exeat_daemon::installs::project_toolbox_dir(&ctx.state_dir, &b);
    let staged = ran[1].1[4].strip_prefix("/toolbox/").unwrap();
    assert_eq!(
        std::fs::read_to_string(own.join(staged).join("rustc")).unwrap(),
        "real"
    );
    assert_eq!(kept_state(api)[0]["name"], "Rust");
    let base = ctx.state_dir.join("kept-toolbox/base");
    assert!(base.join("rustc").is_file());
    assert!(
        !base.join("bin").exists(),
        "nothing of a project's is in it"
    );
    {
        let specs = backend.specs.lock().unwrap();
        let apart = &specs[runs];
        assert!(apart.mounts.iter().all(|m| m.target != "/work"));
        let toolbox = toolbox_of(apart);
        assert!(toolbox.ends_with("kept-toolbox/next"));
        // And no sandbox ever has the folder the others start from.
        assert!(specs
            .iter()
            .all(|s| s.mounts.iter().all(|m| m.source != base)));
    }
    // It isn't one of anybody's sessions.
    let sessions = json_body(&get(api, "/v1/sessions"));
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 2);

    // A new project starts with it, and can only change its own copy.
    let third = start_session(api, "tools", &c);
    let copy = exeat_daemon::installs::project_toolbox_dir(&ctx.state_dir, &c);
    assert_eq!(std::fs::read_to_string(copy.join("rustc")).unwrap(), "real");
    std::fs::write(copy.join("rustc"), "planted").unwrap();
    assert_eq!(std::fs::read_to_string(base.join("rustc")).unwrap(), "real");
    // An ask for it, there or in an older project, needs no card.
    let before = backend.execs.lock().unwrap().len();
    let reply = json_body(&ask(&third, rust).join().unwrap());
    assert_eq!(reply["allowed"], "kept");
    let reply = json_body(&ask(&first, rust).join().unwrap());
    assert_eq!(reply["allowed"], "kept");
    assert!(commands(before).iter().all(|(_, argv)| !downloads(argv)));
    // Asked for once more in the same place, the copy didn't do it: installed as any other.
    json_body(&ask(&first, rust).join().unwrap());
    assert!(downloads(&commands(before).last().unwrap().1));
    assert!(!ctx.installs.is_allowed("rust"), "only this, not the kind");

    // Taken off the list, new projects start without it.
    let id = kept_state(api)[0]["id"].as_str().unwrap().to_string();
    let reply = http(
        api,
        &format!("DELETE /v1/installs/{id} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    until("it never went away", || !base.exists());
    for dir in [&a, &b, &c] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn an_install_nobody_answered_ends_with_its_sandbox() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let api = harness.api;
    let project = temp_project("kept-stop");
    let id = start_session(api, "tools", &project);
    let _watching = watch_events(api);
    let path = format!("/v1/sessions/{id}/install");
    let waiting = thread::spawn(move || post(api, &path, r#"{"kind":"rust","wait_secs":43200}"#));
    one_approval(api);
    post(api, &format!("/v1/sessions/{id}/stop"), "");
    let reply = waiting.join().unwrap();
    assert!(reply.starts_with("HTTP/1.1 408"), "{reply}");
    assert!(json_body(&get(api, "/v1/approvals"))["approvals"]
        .as_array()
        .unwrap()
        .is_empty());
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn every_is_kept_only_when_the_card_offered_it() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let api = harness.api;
    let project = temp_project("kept-every");
    let id = start_session(api, "tools", &project);
    let _watching = watch_events(api);
    let ask = |body: &'static str| {
        let path = format!("/v1/sessions/{id}/install");
        thread::spawn(move || post(api, &path, body))
    };

    // A project's own packages cannot be kept, even if the answer says so.
    let waiting = ask(r#"{"kind":"npm"}"#);
    let approval = one_approval(api);
    assert!(approval["install"].get("every").is_none());
    let reply = post(
        api,
        &format!("/v1/approvals/{}/approve", approval["id"].as_str().unwrap()),
        r#"{"every":true}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    waiting.join().unwrap();
    assert_eq!(kept_state(api), serde_json::json!([]));

    // The same answer on a keepable install does keep it, and a second
    // answer on that card is refused without recording another promise.
    let waiting = ask(r#"{"kind":"rust","why":"to build it"}"#);
    let approval = one_approval(api);
    assert_eq!(approval["install"]["every"], true);
    let approval_id = approval["id"].as_str().unwrap().to_string();
    let reply = post(
        api,
        &format!("/v1/approvals/{approval_id}/approve"),
        r#"{"every":true}"#,
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let again = post(
        api,
        &format!("/v1/approvals/{approval_id}/approve"),
        r#"{"every":true}"#,
    );
    assert!(again.starts_with("HTTP/1.1 409"), "{again}");
    let reply = json_body(&waiting.join().unwrap());
    assert_eq!(reply["kept"], true, "{reply}");
    until("it was never kept", || {
        kept_state(api)
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item["name"] == "Rust"))
    });
    let _ = std::fs::remove_dir_all(&project);
}

/// Kept for every sandbox, but the copy apart can't be made: it is installed where it was asked for.
/// When that fails too, it isn't kept.
#[test]
fn software_that_cannot_be_kept_is_installed_where_it_was_asked_for() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let api = harness.api;
    let project = temp_project("kept-fallback");
    let id = start_session(api, "tools", &project);
    let _watching = watch_events(api);
    // Nothing can be made there.
    let broken = harness.ctx.state_dir.join("kept-toolbox");
    std::fs::write(&broken, "in the way").unwrap();
    let path = format!("/v1/sessions/{id}/install");
    let blender = r#"{"kind":"apt","packages":["blender","python3-numpy"],"why":"to make models"}"#;
    let ask = || {
        let path = path.clone();
        let waiting = thread::spawn(move || post(api, &path, blender));
        let approval = one_approval(api);
        let reply = post(
            api,
            &format!("/v1/approvals/{}/approve", approval["id"].as_str().unwrap()),
            r#"{"every":true}"#,
        );
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        (approval, json_body(&waiting.join().unwrap()))
    };
    backend
        .fail
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (approval, reply) = ask();
    assert_eq!(approval["install"]["download_mb"], 120);
    assert_eq!(reply["exit_code"], 1, "{reply}");
    assert_eq!(reply["kept"], false, "{reply}");
    assert_eq!(kept_state(api), serde_json::json!([]));

    backend
        .fail
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (_, reply) = ask();
    assert_eq!(reply["exit_code"], 0, "{reply}");
    assert_eq!(reply["kept"], true, "{reply}");
    assert_eq!(backend.execs.lock().unwrap().len(), 2);
    let _ = std::fs::remove_dir_all(&project);
}

/// Unix sockets must stay under macOS `SUN_LEN` (104). `/var/folders/.../T/`
/// plus a long test name does not.
fn short_state_dir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let base = if std::path::Path::new("/tmp").is_dir() {
        std::path::PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("ex{:x}{:x}", std::process::id() & 0xffff, n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn spec_env(spec: &exeat_daemon::backend::SandboxSpec, key: &str) -> Option<String> {
    spec.env
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
}

#[test]
fn claude_runs_accept_edits_and_disable_session_cron() {
    let policy = include_str!("../../../policies/claude.yaml");
    let backend = FakeBackend::new();
    let state = short_state_dir();
    let harness =
        exeat_daemon::harness::start_with_backend_in(&state, policy, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("claude-perm");
    let started = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "claude", "prompt": "write a file"})
            .to_string(),
    );
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let command = json_body(&started)["command"].as_str().unwrap().to_string();
    assert!(
        command.contains("--permission-mode acceptEdits -p"),
        "{command}"
    );
    assert!(
        !command.contains("--dangerously-skip-permissions"),
        "{command}"
    );
    {
        let specs = backend.specs.lock().unwrap();
        let spec = &specs[0];
        assert!(
            spec.command
                .windows(4)
                .any(|window| { window == ["claude", "--permission-mode", "acceptEdits", "-p",] }),
            "{:?}",
            spec.command
        );
        assert_eq!(
            spec_env(spec, "CLAUDE_CODE_DISABLE_CRON").as_deref(),
            Some("1")
        );
    }
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn a_custom_claude_policy_still_disables_session_cron() {
    let backend = FakeBackend::new();
    let state = short_state_dir();
    let harness = exeat_daemon::harness::start_with_backend_in(
        &state,
        RUN_POLICY,
        RUN_SECRETS,
        backend.clone(),
    )
    .expect("harness");
    let project = temp_project("claude-cron");
    let started = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "claude", "prompt": "hi"}).to_string(),
    );
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    {
        let specs = backend.specs.lock().unwrap();
        assert_eq!(
            spec_env(&specs[0], "CLAUDE_CODE_DISABLE_CRON").as_deref(),
            Some("1")
        );
        assert!(
            specs[0]
                .command
                .windows(3)
                .any(|window| { window == ["--permission-mode", "acceptEdits", "-p"] }),
            "{:?}",
            specs[0].command
        );
    }
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn runs_forward_request_tz_or_the_host_zone() {
    let backend = FakeBackend::new();
    let state = short_state_dir();
    let harness = exeat_daemon::harness::start_with_backend_in(
        &state,
        RUN_POLICY,
        RUN_SECRETS,
        backend.clone(),
    )
    .expect("harness");
    let project = temp_project("tz");

    let requested = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({
            "project": project,
            "agent": "claude",
            "prompt": "hi",
            "tz": "America/Los_Angeles"
        })
        .to_string(),
    );
    assert!(requested.starts_with("HTTP/1.1 200"), "{requested}");
    {
        let specs = backend.specs.lock().unwrap();
        assert_eq!(
            spec_env(specs.last().unwrap(), "TZ").as_deref(),
            Some("America/Los_Angeles")
        );
    }

    let alias = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({
            "project": project,
            "agent": "claude",
            "prompt": "hi",
            "TZ": "Europe/Paris"
        })
        .to_string(),
    );
    assert!(alias.starts_with("HTTP/1.1 200"), "{alias}");
    {
        let specs = backend.specs.lock().unwrap();
        assert_eq!(
            spec_env(specs.last().unwrap(), "TZ").as_deref(),
            Some("Europe/Paris")
        );
    }

    let fallback = post(
        harness.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "claude", "prompt": "hi"}).to_string(),
    );
    assert!(fallback.starts_with("HTTP/1.1 200"), "{fallback}");
    {
        let specs = backend.specs.lock().unwrap();
        let got = spec_env(specs.last().unwrap(), "TZ");
        match exeat_daemon::timezone::host_timezone() {
            Some(host) => assert_eq!(got.as_deref(), Some(host.as_str())),
            None => assert!(got.is_none(), "{got:?}"),
        }
    }

    for bad in [
        "America/Los_Angeles\n",
        "../etc/passwd",
        "/etc/localtime",
        "America/../UTC",
        "UTC\u{0}",
    ] {
        let refused = post(
            harness.api,
            "/v1/runs",
            &serde_json::json!({
                "project": project,
                "agent": "claude",
                "prompt": "hi",
                "tz": bad
            })
            .to_string(),
        );
        assert!(refused.starts_with("HTTP/1.1 400"), "{bad:?} {refused}");
    }

    let helper_policy = r#"
version: 1
default: deny
agents:
  helper:
    image: exeat-tools:local
    command: ["sleep", "infinity"]
"#;
    let helper_backend = FakeBackend::new();
    let helper_state = short_state_dir();
    let helper = exeat_daemon::harness::start_with_backend_in(
        &helper_state,
        helper_policy,
        "",
        helper_backend.clone(),
    )
    .expect("harness");
    let helper_started = post(
        helper.api,
        "/v1/runs",
        &serde_json::json!({"project": project, "agent": "helper"}).to_string(),
    );
    assert!(
        helper_started.starts_with("HTTP/1.1 200"),
        "{helper_started}"
    );
    {
        let specs = helper_backend.specs.lock().unwrap();
        assert!(
            spec_env(&specs[0], "CLAUDE_CODE_DISABLE_CRON").is_none(),
            "non-Claude runs must not get Claude's cron flag"
        );
        match exeat_daemon::timezone::host_timezone() {
            Some(host) => assert_eq!(spec_env(&specs[0], "TZ").as_deref(), Some(host.as_str())),
            None => assert!(spec_env(&specs[0], "TZ").is_none()),
        }
    }

    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&helper_state);
}

/// #83: a page that needs files from several sites is one question, which waits for the person
/// and opens each site for that run.
#[test]
fn one_question_covers_every_site_a_page_needs() {
    let harness =
        exeat_daemon::harness::start_with_backend(TOOLS_POLICY, RUN_SECRETS, FakeBackend::new())
            .expect("harness");
    let project = temp_project("sites");
    let api = harness.api;
    let id = start_session(api, "tools", &project);
    let path = format!("/v1/sessions/{id}/sites");
    for bad in [
        r#"{"sites":[]}"#,
        r#"{"sites":["10.0.0.1"]}"#,
        r#"{"sites":["https://a.com/x"]}"#,
    ] {
        assert!(post(api, &path, bad).starts_with("HTTP/1.1 400"), "{bad}");
    }
    let body = r#"{"sites":["shopcdn.com","fonts.net","shopcdn.com"],"page":"shop.com"}"#;
    let nobody = json_body(&post(api, &path, body));
    assert_eq!(
        nobody["not_asked"],
        serde_json::json!(["shopcdn.com", "fonts.net"])
    );

    let _watching = watch_events(api);
    let answer = |approve: &str, body: &'static str| {
        let path = path.clone();
        let ask = thread::spawn(move || post(api, &path, body));
        let deadline = Instant::now() + Duration::from_secs(5);
        let approval = loop {
            let list = json_body(&get(api, "/v1/approvals"));
            if let Some(first) = list["approvals"].as_array().and_then(|a| a.first()) {
                break first.clone();
            }
            assert!(Instant::now() < deadline, "no approval showed up");
            thread::sleep(Duration::from_millis(20));
        };
        assert!(!ask.is_finished());
        let ap = approval["id"].as_str().unwrap();
        post(api, &format!("/v1/approvals/{ap}/{approve}"), "{}");
        (approval, json_body(&ask.join().unwrap()))
    };
    let (approval, reply) = answer("approve", body);
    assert_eq!(
        approval["sites"],
        serde_json::json!(["shopcdn.com", "fonts.net"])
    );
    assert_eq!(approval["page"], "shop.com");
    assert!(approval.get("site").is_none());
    assert_eq!(
        reply["open"],
        serde_json::json!(["shopcdn.com", "fonts.net"])
    );
    assert_eq!(harness.ctx.sites.answer(&id, "fonts.net"), Some(true));

    // Only what is new is asked about.
    let (approval, reply) = answer("deny", r#"{"sites":["shopcdn.com","ads.net"]}"#);
    assert_eq!(approval["sites"], serde_json::json!(["ads.net"]));
    assert_eq!(reply["open"], serde_json::json!(["shopcdn.com"]));
    assert_eq!(reply["denied"], serde_json::json!(["ads.net"]));
    let again = json_body(&post(api, &path, r#"{"sites":["ads.net","fonts.net"]}"#));
    assert_eq!(again["denied"], serde_json::json!(["ads.net"]));
    assert_eq!(again["open"], serde_json::json!(["fonts.net"]));
    assert!(harness.ctx.sites.allowed().is_empty());
    let _ = std::fs::remove_dir_all(&project);
}

/// shipyard-media/kip#310: an agent can be up before its task. It isn't a session yet, takes one
/// message, and ends with the sign-in it would use.
#[test]
fn an_agent_can_wait_for_its_message() {
    let backend = FakeBackend::new();
    let harness =
        exeat_daemon::harness::start_with_backend(RUN_POLICY, RUN_SECRETS, backend.clone())
            .expect("harness");
    let project = temp_project("waits");
    let start = |extra: serde_json::Value| {
        let mut body = serde_json::json!({"project": project, "agent": "claude",
            "command": ["--output-format", "stream-json"], "waits": true});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        post(harness.api, "/v1/sessions", &body.to_string())
    };
    for bad in [
        serde_json::json!({"prompt": "Now"}),
        serde_json::json!({"agent": "tools"}),
    ] {
        assert!(start(bad).starts_with("HTTP/1.1 400"));
    }
    let started = start(serde_json::json!({}));
    assert!(started.starts_with("HTTP/1.1 200"), "{started}");
    let id = json_body(&started)["id"].as_str().unwrap().to_string();
    let folder = {
        let specs = backend.specs.lock().unwrap();
        let spec = specs.last().unwrap();
        let tail = &spec.command[spec.command.len() - 2..];
        assert_eq!(tail, ["--input-format", "stream-json"]);
        let mount = spec
            .mounts
            .iter()
            .find(|m| m.target == "/run/exeat-in")
            .expect("the message's folder");
        assert!(mount.readonly);
        mount.source.clone()
    };
    let listed = || json_body(&get(harness.api, "/v1/sessions"))["sessions"].clone();
    assert_eq!(listed(), serde_json::json!([]), "nothing runs yet");

    let path = format!("/v1/sessions/{id}/message");
    let hello = r#"{"prompt": "Hello"}"#;
    assert!(post(harness.api, &path, r#"{"prompt": " "}"#).starts_with("HTTP/1.1 400"));
    assert!(!folder.join("message").exists());
    assert!(post(harness.api, &path, hello).starts_with("HTTP/1.1 200"));
    let message = std::fs::read_to_string(folder.join("message")).unwrap();
    assert!(message.contains(r#""text":"Hello""#) && message.ends_with("}\n"));
    assert_eq!(listed()[0]["id"], id.as_str());
    assert!(
        post(harness.api, &path, hello).starts_with("HTTP/1.1 409"),
        "one message"
    );
    assert!(post(harness.api, "/v1/sessions/sbx_no/message", hello).starts_with("HTTP/1.1 404"));

    // Its folder became a repository meanwhile: what is mounted isn't what is there.
    let id = json_body(&start(serde_json::json!({})))["id"]
        .as_str()
        .unwrap()
        .to_string();
    std::fs::create_dir(project.join(".git")).unwrap();
    let late = post(harness.api, &format!("/v1/sessions/{id}/message"), hello);
    assert!(late.starts_with("HTTP/1.1 409"), "{late}");
    let _ = std::fs::remove_dir_all(&project);
}
