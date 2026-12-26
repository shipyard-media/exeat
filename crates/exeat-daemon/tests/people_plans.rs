//! Each person on a shared Mac signs in to their own plans (kip#137). Nobody
//! uses, sees, cancels or removes anyone else's, and the owner's stay where
//! they were before there were people.

use exeat_daemon::backend::{Backend, NetworkInfo, SandboxSpec};
use exeat_daemon::harness::{start_in, start_with_backend, Harness};
use exeat_daemon::subscription_login::{set_scripted_login, ScriptedLogin};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SAM: Option<&str> = Some("p_sam1");
const ALEX: Option<&str> = Some("p_alex1");
const OWNER: Option<&str> = None;

fn ask(h: &Harness, person: Option<&str>, method: &str, path: &str, body: &str) -> (u16, Value) {
    let who = person.map_or(String::new(), |p| format!("X-Exeat-Person: {p}\r\n"));
    let mut stream = TcpStream::connect(h.api).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{who}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).to_string();
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[derive(Default)]
struct FakeBackend {
    specs: Mutex<Vec<SandboxSpec>>,
}

impl Backend for FakeBackend {
    fn name(&self) -> &str {
        "fake"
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
  codex:
    image: exeat-codex:local
    command: ["codex"]
    auth: ["codex-access-token", "openai"]
  agy:
    image: exeat-agy:local
    command: ["agy"]
  grok:
    image: exeat-grok:local
    command: ["grok"]
    auth: ["grok-subscription", "xai"]
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: ["api.anthropic.com"]
    optional: true
  - id: openai
    env: OPENAI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: ["api.openai.com"]
    optional: true
  - id: codex-access-token
    kind: codex-access-token
    env: CODEX_ACCESS_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: ["chatgpt.com"]
    optional: true
  - id: grok-subscription
    kind: grok-subscription
    env: EXEAT_GROK_SESSION_TOKEN
    placeholder: exeat-grok-placeholder
    header: authorization
    prefix: "Bearer "
    hosts: ["cli-chat-proxy.grok.com"]
    optional: true
  - id: xai
    env: XAI_API_KEY
    header: authorization
    prefix: "Bearer "
    hosts: ["api.x.ai"]
    optional: true
hosts:
  - host: cli-chat-proxy.grok.com
    action: allow
    secret: grok-subscription
    upstream: http://127.0.0.1:PORT
"#;

const KEYS: &str =
    "ANTHROPIC_API_KEY=sk-ant-api03-family\nOPENAI_API_KEY=sk-family\nCODEX_ACCESS_TOKEN=at-owner\n";

fn harness() -> (Harness, Arc<FakeBackend>) {
    let backend = Arc::new(FakeBackend::default());
    let policy = POLICY.replace("PORT", "9");
    let h = start_with_backend(&policy, KEYS, backend.clone()).unwrap();
    (h, backend)
}

/// A Claude sign-in that shows a page, then waits for `code`.
fn claude_waits_for(h: &Harness, page: &str, code: &str) {
    set_scripted_login(
        &h.ctx,
        ScriptedLogin::basic(
            vec![
                format!("Open https://claude.ai/oauth/authorize?x={page}"),
                "Paste the authorization code:".into(),
            ],
            Some(code.into()),
            Some(".claude/.credentials.json".into()),
            false,
            true,
        ),
    );
}

const CLAUDE: &str = r#"{"method":"claude-subscription"}"#;

fn signed_in(h: &Harness, person: Option<&str>, agent: &str) -> bool {
    let (_, setup) = ask(h, person, "GET", "/v1/setup", "");
    let (_, addons) = ask(h, person, "GET", "/v1/addons", "");
    assert_eq!(setup["person"].as_str(), person);
    assert_eq!(addons["person"].as_str(), person);
    let of = |v: &Value| {
        v["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == agent)
            .unwrap()["subscription_signed_in"]
            .clone()
    };
    assert_eq!(of(&setup), of(&addons), "{agent}");
    of(&setup) == json!(true)
}

fn sign_in(state: &Path, person: Option<&str>, agent: &str, marker: &str) -> PathBuf {
    let own = exeat_daemon::people::prepare_state_dir(state, person).unwrap();
    let home = exeat_daemon::subscription::prepare_auth_home(&own, agent).unwrap();
    std::fs::write(home.join(marker), b"present").unwrap();
    home
}

#[test]
fn two_people_sign_in_to_the_same_agent_at_once_and_each_gets_their_own() {
    let (h, _) = harness();
    let (_, health) = ask(&h, OWNER, "GET", "/v1/health", "");
    assert!(health["capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!("person_sign_in")));

    claude_waits_for(&h, "sam", "sams-code");
    let (s, sam) = ask(&h, SAM, "POST", "/v1/sign-in/claude", CLAUDE);
    assert_eq!(s, 200, "{sam}");
    let left = sam["account"]["expires_in"].as_u64().unwrap();
    assert!((890..=900).contains(&left), "{sam}");
    claude_waits_for(&h, "alex", "alexs-code");
    let (_, alex) = ask(&h, ALEX, "POST", "/v1/sign-in/claude", CLAUDE);
    assert_eq!(
        sam["account"]["url"],
        "https://claude.ai/oauth/authorize?x=sam"
    );
    assert_eq!(
        alex["account"]["url"],
        "https://claude.ai/oauth/authorize?x=alex"
    );
    // Nobody sees a sign-in that isn't theirs.
    let (_, owner) = ask(&h, OWNER, "GET", "/v1/sign-in/claude", "");
    assert!(owner["account"].is_null(), "{owner}");

    let (_, done) = ask(
        &h,
        SAM,
        "POST",
        "/v1/sign-in/claude",
        r#"{"method":"claude-subscription","code":"sams-code"}"#,
    );
    assert_eq!(done["account"]["status"], "signed_in", "{done}");
    assert_eq!(done["person"], "p_sam1");
    assert!(done["account"].get("expires_in").is_none(), "{done}");
    assert!(signed_in(&h, SAM, "claude"));
    assert!(!signed_in(&h, ALEX, "claude"));
    assert!(!signed_in(&h, OWNER, "claude"));
    assert!(h
        .state
        .join("people/p_sam1/agent-auth/claude/.claude/.credentials.json")
        .is_file());
    use std::os::unix::fs::PermissionsExt;
    for dir in ["people", "people/p_sam1", "people/p_sam1/agent-auth"] {
        let mode = std::fs::metadata(h.state.join(dir))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{dir}");
    }

    // Alex's is still waiting, and stopping it leaves Sam's alone.
    let (_, stopped) = ask(
        &h,
        ALEX,
        "DELETE",
        "/v1/sign-in/claude/claude-subscription",
        "",
    );
    assert_eq!(stopped["account"]["status"], "cancelled", "{stopped}");
    assert!(signed_in(&h, SAM, "claude"));
}

#[test]
fn the_owners_sign_in_stays_where_it_was_and_out_of_everyones_reach() {
    let (h, _) = harness();
    let home = sign_in(&h.state, OWNER, "claude", ".claude/.credentials.json");
    assert_eq!(home, h.state.join("agent-auth/claude"));
    assert!(signed_in(&h, OWNER, "claude"));
    assert!(!signed_in(&h, SAM, "claude"));

    let (s, _) = ask(
        &h,
        SAM,
        "DELETE",
        "/v1/sign-in/claude/claude-subscription",
        "",
    );
    assert_eq!(s, 200);
    assert!(signed_in(&h, OWNER, "claude"));

    // A member is told of the family's keys, never of the owner's accounts.
    let (_, setup) = ask(&h, SAM, "GET", "/v1/setup", "");
    let keys = setup["keys"].to_string();
    assert!(keys.contains("ANTHROPIC_API_KEY"), "{keys}");
    assert!(!keys.contains("CODEX_ACCESS_TOKEN"), "{keys}");
    assert!(!keys.contains("EXEAT_GROK_SESSION_TOKEN"), "{keys}");
}

/// Most Macs have one person, and nothing about them changes: the sign-in made
/// before there were people is used from where it is, and nobody is named.
#[test]
fn a_mac_with_one_person_works_as_it_did() {
    let (h, backend) = harness();
    let home = sign_in(&h.state, OWNER, "claude", ".claude/.credentials.json");
    for path in ["/v1/setup", "/v1/addons", "/v1/sign-in/claude"] {
        let (s, v) = ask(&h, OWNER, "GET", path, "");
        assert_eq!(s, 200);
        assert!(v.get("person").is_none(), "{path} {v}");
    }
    let (_, v) = ask(&h, OWNER, "GET", "/v1/sign-in/claude", "");
    let kinds: Vec<_> = v["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["kind"].clone())
        .collect();
    assert_eq!(kinds, [json!("subscription"), json!("key")]);

    // A run with no `auth` still goes on the key, and one that asks for the plan on the plan.
    let (s, v) = ask(&h, OWNER, "POST", "/v1/sessions", r#"{"agent":"claude"}"#);
    assert_eq!((s, &v["auth"]), (200, &json!("anthropic")), "{v}");
    let body = r#"{"agent":"claude","auth":"subscription"}"#;
    let (s, v) = ask(&h, OWNER, "POST", "/v1/sessions", body);
    assert_eq!((s, &v["auth"]), (200, &json!("subscription")), "{v}");
    let specs = backend.specs.lock().unwrap();
    assert!(specs
        .last()
        .unwrap()
        .mounts
        .iter()
        .any(|m| m.source == home));
    assert!(!h.state.join("people").exists());
}

#[test]
fn a_member_signs_in_with_accounts_and_never_touches_a_key() {
    let (h, _) = harness();
    for agent in ["claude", "codex", "grok", "agy"] {
        let (s, v) = ask(&h, SAM, "GET", &format!("/v1/sign-in/{agent}"), "");
        assert_eq!(s, 200, "{v}");
        let methods = v["methods"].as_array().unwrap();
        assert_eq!(methods.len(), 1, "{v}");
        assert!(["account", "subscription"].contains(&methods[0]["kind"].as_str().unwrap()));
    }
    let (s, _) = ask(
        &h,
        SAM,
        "POST",
        "/v1/sign-in/claude",
        r#"{"method":"anthropic","value":"sk-ant-api03-mine"}"#,
    );
    assert_eq!(s, 400);
    let (s, _) = ask(&h, SAM, "DELETE", "/v1/sign-in/claude/anthropic", "");
    assert_eq!(s, 404);
    assert!(h.ctx.secrets.has("anthropic"));
    let (s, _) = ask(
        &h,
        SAM,
        "POST",
        "/v1/sessions",
        r#"{"agent":"claude","auth":"subscription","login":true}"#,
    );
    assert_eq!(s, 403);
    // A plan's own tool may be added for them, and no other software.
    for body in [r#"{"name":"opencode"}"#, r#"{"name":"grok"}"#] {
        let (s, v) = ask(&h, SAM, "POST", "/v1/addons", body);
        assert_eq!((s, &v["code"]), (403, &json!("owner_only")), "{body}");
    }
}

#[test]
fn a_members_run_uses_their_own_plan_or_none() {
    let (h, backend) = harness();
    sign_in(&h.state, OWNER, "claude", ".claude/.credentials.json");
    sign_in(&h.state, OWNER, "codex", ".codex/auth.json");
    let run = |person, body: &str| ask(&h, person, "POST", "/v1/sessions", body);
    let last = || backend.specs.lock().unwrap().last().cloned().unwrap();
    let home = |spec: &SandboxSpec, target: &str| {
        spec.mounts
            .iter()
            .find(|m| m.target == target)
            .map(|m| m.source.clone())
    };
    let has_env = |spec: &SandboxSpec, key: &str| spec.env.iter().any(|(k, _)| k == key);

    // Asked for a plan Sam doesn't have: refused, not run on the owner's or a key.
    for agent in ["claude", "codex", "grok", "agy"] {
        let (s, v) = run(
            SAM,
            &json!({"agent": agent, "auth": "subscription"}).to_string(),
        );
        assert_eq!(s, 403, "{agent} {v}");
        assert!(
            v["error"].as_str().unwrap().contains("account of your own"),
            "{v}"
        );
    }
    assert!(backend.specs.lock().unwrap().is_empty());

    // With no plan, what the family shares still works.
    let (s, v) = run(SAM, r#"{"agent":"claude"}"#);
    assert_eq!(s, 200, "{v}");
    assert!(has_env(&last(), "ANTHROPIC_API_KEY"));
    // The owner's ChatGPT token isn't among it, though the policy prefers it.
    let (s, v) = run(SAM, r#"{"agent":"codex"}"#);
    assert_eq!(s, 200, "{v}");
    assert!(has_env(&last(), "OPENAI_API_KEY"));
    assert!(!has_env(&last(), "CODEX_ACCESS_TOKEN"));

    // Signed in: their plan is used without asking, and the key isn't.
    let sams = sign_in(&h.state, SAM, "claude", ".claude/.credentials.json");
    for body in [
        r#"{"agent":"claude"}"#,
        r#"{"agent":"claude","auth":"subscription"}"#,
    ] {
        let (s, v) = run(SAM, body);
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["auth"], "subscription", "{v}");
        assert_eq!(home(&last(), "/tmp/claude-home"), Some(sams.clone()));
        assert!(!has_env(&last(), "ANTHROPIC_API_KEY"));
    }
    // The owner's and Alex's are untouched by that.
    let (_, _) = run(OWNER, r#"{"agent":"claude","auth":"subscription"}"#);
    assert_eq!(
        home(&last(), "/tmp/claude-home"),
        Some(h.state.join("agent-auth/claude"))
    );
    let (s, _) = run(ALEX, r#"{"agent":"claude","auth":"subscription"}"#);
    assert_eq!(s, 403);

    // Nor can a run ask for the folder itself.
    for dir in ["agent-auth/claude", "people", "people/p_sam1/agent-auth"] {
        let source = h.state.join(dir);
        let (s, v) = run(
            ALEX,
            &json!({"agent": "claude", "mounts": [{"source": source, "target": "/x"}]}).to_string(),
        );
        assert_eq!(s, 400, "{dir} {v}");
    }
}

fn grok_auth(who: &str) -> String {
    json!({"https://auth.x.ai::client": {
        "key": format!("access-{who}"), "refresh_token": format!("refresh-{who}"),
        "oidc_client_id": "client", "oidc_issuer": "https://auth.x.ai",
        "expires_at": "2999-01-01T00:00:00Z"
    }})
    .to_string()
}

/// Answers every request, and keeps the Authorization header each one had.
fn recorder(status: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let auth = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .unwrap_or("")
                .to_string();
            log.lock().unwrap().push(auth);
            let _ = write!(
                sock,
                "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
        }
    });
    (port, seen)
}

#[test]
fn grok_requests_carry_the_account_of_the_person_whose_sandbox_it_is() {
    let dir = PathBuf::from(format!("/tmp/exppl{:x}", std::process::id() & 0xffff));
    let _ = std::fs::remove_dir_all(&dir);
    for (home, who) in [("grok", "owner"), ("people/p_sam1/grok", "sam")] {
        std::fs::create_dir_all(dir.join(home)).unwrap();
        std::fs::write(dir.join(home).join("auth.json"), grok_auth(who)).unwrap();
    }
    let (port, seen) = recorder("401 Unauthorized");
    let policy = POLICY.replace("PORT", &port.to_string());
    let h = start_in(&dir, &policy, "XAI_API_KEY=xai-family\n").unwrap();
    let call = || {
        let out = Command::new("curl")
            .args(["-sS", "--max-time", "20", "-o", "/dev/null"])
            .args(["-w", "%{http_code}", "--proxy"])
            .arg(format!("http://{}", h.proxy))
            .arg("--cacert")
            .arg(&h.ca_cert)
            .args(["-H", "authorization: Bearer exeat-grok-placeholder"])
            .arg("https://cli-chat-proxy.grok.com/v1/models")
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    assert!(signed_in(&h, SAM, "grok"));
    assert!(!signed_in(&h, ALEX, "grok"));

    h.ctx.bind_person("sbx_harness", SAM);
    call();
    assert!(seen.lock().unwrap()[0].ends_with("access-sam"));
    // The service refusing Sam's says nothing about the owner's.
    assert!(exeat_daemon::credhealth::usable(
        &h.ctx,
        "grok-subscription"
    ));

    // Alex has no account, so nothing is sent for them.
    h.ctx.bind_person("sbx_harness", ALEX);
    assert_ne!(call(), "200");
    assert_eq!(seen.lock().unwrap().len(), 1);

    // Sam signs out; the owner's stays.
    let (s, _) = ask(&h, SAM, "DELETE", "/v1/sign-in/grok/grok-account", "");
    assert_eq!(s, 200);
    h.ctx.bind_person("sbx_harness", SAM);
    call();
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(
        h.ctx.secrets.get("grok-subscription").as_deref(),
        Some("access-owner")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn someone_who_leaves_takes_their_sign_ins_with_them() {
    let (h, _) = harness();
    sign_in(&h.state, OWNER, "claude", ".claude/.credentials.json");
    sign_in(&h.state, SAM, "claude", ".claude/.credentials.json");
    sign_in(&h.state, ALEX, "claude", ".claude/.credentials.json");

    // Only the owner says who leaves.
    for who in [SAM, ALEX] {
        let (s, v) = ask(&h, who, "DELETE", "/v1/people/p_sam1", "");
        assert_eq!((s, &v["code"]), (403, &json!("owner_only")));
    }
    let (s, v) = ask(&h, OWNER, "DELETE", "/v1/people/p_sam1", "");
    assert_eq!((s, &v["removed"]), (200, &json!(true)), "{v}");
    assert!(!h.state.join("people/p_sam1").exists());
    assert!(!signed_in(&h, SAM, "claude"));
    assert!(signed_in(&h, ALEX, "claude"));
    assert!(signed_in(&h, OWNER, "claude"));
    let (s, v) = ask(&h, OWNER, "DELETE", "/v1/people/p_sam1", "");
    assert_eq!((s, &v["removed"]), (200, &json!(false)));
    let (s, _) = ask(&h, OWNER, "DELETE", "/v1/people/..", "");
    assert_eq!(s, 404);
}
