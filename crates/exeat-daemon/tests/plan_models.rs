//! What each plan offers comes from the plan's own tool (#82): asked in the
//! background, of the person's own sign-in, with nobody bothered about it.

use exeat_daemon::backend::{Backend, NetworkInfo, SandboxSpec};
use exeat_daemon::harness::{start_with_backend, Harness};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const SAM: Option<&str> = Some("p_sam1");
const OWNER: Option<&str> = None;

/// One tool is asked at a time in the whole process, so the tests take turns.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

fn ask(h: &Harness, person: Option<&str>, path: &str) -> Value {
    let who = person.map_or(String::new(), |p| format!("X-Exeat-Person: {p}\r\n"));
    let mut stream = TcpStream::connect(h.api).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\n{who}\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).to_string();
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    serde_json::from_str(body).unwrap_or(Value::Null)
}

/// A container engine whose `image inspect` prints `inspect`, and whose
/// sandboxes answer with the text for their person's home folder.
struct FakeEngine {
    name: String,
    specs: Mutex<Vec<SandboxSpec>>,
    answers: Mutex<Vec<(&'static str, String)>>,
    /// Keeps a sandbox running while true.
    slow: AtomicBool,
}

impl FakeEngine {
    fn new(dir: &Path) -> Arc<Self> {
        let bin = dir.join("engine");
        std::fs::write(&bin, "#!/bin/sh\ncat \"$(dirname \"$0\")/inspect\"\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.join("inspect"), "sha256:one").unwrap();
        Arc::new(Self {
            name: bin.display().to_string(),
            specs: Mutex::default(),
            answers: Mutex::default(),
            slow: AtomicBool::new(false),
        })
    }

    fn answer(&self, home: &'static str, text: String) {
        let mut answers = self.answers.lock().unwrap();
        answers.retain(|(h, _)| *h != home);
        answers.push((home, text));
    }

    fn asked(&self) -> usize {
        self.specs.lock().unwrap().len()
    }
}

impl Backend for FakeEngine {
    fn name(&self) -> &str {
        &self.name
    }
    fn tested(&self) -> bool {
        false
    }
    fn ensure_network(&self, name: &str) -> anyhow::Result<NetworkInfo> {
        Ok(NetworkInfo {
            name: name.into(),
            subnet: String::new(),
            gateway: String::new(),
        })
    }
    fn remove_network(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn run(&self, spec: &SandboxSpec) -> anyhow::Result<String> {
        self.specs.lock().unwrap().push(spec.clone());
        Ok(format!("c-{}", spec.name))
    }
    fn logs_to_file(&self, id: &str, log_path: &Path) -> anyhow::Result<std::process::Child> {
        let specs = self.specs.lock().unwrap();
        let spec = specs.iter().find(|s| format!("c-{}", s.name) == id);
        let home = spec
            .and_then(|s| s.mounts.iter().find(|m| m.target.ends_with("-home")))
            .map(|m| m.source.display().to_string())
            .unwrap_or_default();
        let answers = self.answers.lock().unwrap();
        let text = answers
            .iter()
            .find(|(part, _)| home.contains(part))
            .map_or("", |(_, text)| text);
        std::fs::write(log_path, text)?;
        Ok(Command::new("true").spawn()?)
    }
    fn wait(&self, _: &str) -> anyhow::Result<Option<i32>> {
        while self.slow.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
        }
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
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: ["api.anthropic.com"]
    optional: true
"#;

fn claude_with(models: &[&str]) -> String {
    let mut rows = vec![json!({"value": "default", "resolvedModel": models[0]})];
    rows.extend(
        models
            .iter()
            .map(|m| json!({"value": m, "resolvedModel": m})),
    );
    let answer = json!({"type": "control_response", "response": {"response": {"models": rows}}});
    format!("{answer}\n")
}

fn sign_in(h: &Harness, person: Option<&str>) -> PathBuf {
    let own = exeat_daemon::people::prepare_state_dir(&h.ctx.state_dir, person).unwrap();
    let home = exeat_daemon::subscription::prepare_auth_home(&own, "claude").unwrap();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude/.credentials.json"), b"present").unwrap();
    own
}

fn models(h: &Harness, person: Option<&str>) -> Value {
    let addons = ask(h, person, "/v1/addons");
    let agents = addons["agents"].as_array().unwrap();
    let claude = agents.iter().find(|a| a["name"] == "claude").unwrap();
    claude["models"].clone()
}

fn ids(models: &Value) -> Vec<&str> {
    let rows = models.as_array().map(Vec::as_slice).unwrap_or_default();
    rows.iter().filter_map(|m| m["id"].as_str()).collect()
}

/// Asks until the answer is `want`, as an app that looks now and then does.
fn wait_for(h: &Harness, person: Option<&str>, want: &[&str]) -> Value {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let now = models(h, person);
        if ids(&now) == want {
            return now;
        }
        assert!(Instant::now() < end, "still {now}, not {want:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn harness(tag: &str) -> (Harness, Arc<FakeEngine>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("exeat-plan-models-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let engine = FakeEngine::new(&dir);
    let h = start_with_backend(POLICY, "", engine.clone()).unwrap();
    (h, engine, dir)
}

#[test]
fn a_new_model_shows_up_once_the_tool_can_run_it() {
    let _turn = turn();
    let (h, engine, dir) = harness("new");
    engine.answer("agent-auth", claude_with(&["claude-opus-5-5"]));

    // No plan, so there's nothing to ask.
    assert_eq!(models(&h, OWNER), Value::Null);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(engine.asked(), 0);

    // The first look doesn't wait for the tool.
    sign_in(&h, OWNER);
    assert_eq!(models(&h, OWNER), Value::Null);
    let first = wait_for(&h, OWNER, &["claude-opus-5-5"]);
    assert_eq!(first[0]["default"], true);

    // Only the question ran, with the person's own sign-in, and it's gone.
    {
        let specs = engine.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        let command = specs[0].command.join(" ");
        assert!(command.contains(r#""subtype":"initialize""#), "{command}");
        assert!(!command.contains("acceptEdits"));
        assert!(specs[0]
            .mounts
            .iter()
            .any(|m| m.source.ends_with("agent-auth/claude")));
    }
    assert!(h.ctx.sandboxes.lock().unwrap().is_empty());
    assert!(h.ctx.questions.lock().unwrap().is_empty());

    // The same answer serves until the tool is updated.
    engine.answer(
        "agent-auth",
        claude_with(&["claude-opus-5-6", "claude-opus-5-5"]),
    );
    for _ in 0..3 {
        assert_eq!(ids(&models(&h, OWNER)), ["claude-opus-5-5"]);
    }
    assert_eq!(engine.asked(), 1);
    std::fs::write(dir.join("inspect"), "sha256:two").unwrap();
    assert_eq!(
        ids(&models(&h, OWNER)),
        ["claude-opus-5-5"],
        "until it says"
    );
    wait_for(&h, OWNER, &["claude-opus-5-6", "claude-opus-5-5"]);
    assert_eq!(engine.asked(), 2);
}

#[test]
fn a_family_member_sees_their_own_plan_and_a_sign_out_forgets_it() {
    let _turn = turn();
    let (h, engine, _) = harness("family");
    engine.answer("p_sam1", claude_with(&["claude-sonnet-5-6"]));
    let own = sign_in(&h, SAM);
    wait_for(&h, SAM, &["claude-sonnet-5-6"]);
    assert_eq!(models(&h, OWNER), Value::Null);

    exeat_daemon::subscription::clear_auth_home(&own, "claude").unwrap();
    assert_eq!(models(&h, SAM), Value::Null);
    sign_in(&h, SAM);
    assert_eq!(models(&h, SAM), Value::Null, "the last account's list");
}

#[test]
fn nobody_sees_the_question_and_a_tool_with_no_answer_is_left_alone() {
    let _turn = turn();
    let (h, engine, _) = harness("quiet");
    engine.answer("agent-auth", "error: unknown option\n".into());
    engine.slow.store(true, Ordering::SeqCst);
    sign_in(&h, OWNER);
    // Another test's question may still be ending, and one runs at a time.
    let end = Instant::now() + Duration::from_secs(5);
    while h.ctx.sandboxes.lock().unwrap().is_empty() && Instant::now() < end {
        models(&h, OWNER);
        std::thread::sleep(Duration::from_millis(10));
    }
    let id = h.ctx.sandboxes.lock().unwrap().keys().next().cloned();
    let id = id.expect("it is being asked");
    assert_eq!(ask(&h, OWNER, "/v1/sessions")["sessions"], json!([]));
    assert!(h.ctx.active_sandbox.lock().unwrap().is_none());
    // An unlisted site is refused, not asked about.
    h.ctx.bind_run_ip(&id, "10.9.9.9");
    let policy = exeat_daemon::localserver::effective_policy(&h.ctx, Some("10.9.9.9"));
    assert_eq!(policy.unlisted_sites, Some(exeat_core::Action::Deny));

    engine.slow.store(false, Ordering::SeqCst);
    let end = Instant::now() + Duration::from_secs(8);
    while !h.ctx.sandboxes.lock().unwrap().is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    for _ in 0..5 {
        assert_eq!(models(&h, OWNER), Value::Null);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(engine.asked(), 1);
}
