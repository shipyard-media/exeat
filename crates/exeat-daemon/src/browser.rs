//! The browser of a tools sandbox, from the person's side: watching it, stopping it, and
//! taking the page for a step that is theirs (a sign-in, a check for a person).
//!
//! The browser runs in a sandbox of its own, started with `browser_of`. The agent's commands
//! run in another one, so they can't reach the browser's pages, its sign-ins or what somebody
//! types into it. A page is handed over only in a sandbox like that.
//!
//! While the person has the page, their device holds one connection to it (`live`): pictures
//! come out, what they do goes in. What they type is sealed on their device and opened here
//! (`vault::seal`), so whatever carries it in between sees only sealed bytes. Nothing of any of
//! this is written down: no picture, no address, no key press.

use crate::backend::Backend;
use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::{SandboxRecord, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{ChildStdin, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Where the browser's server keeps its files in its sandbox. The same as `HOME` in
/// `exeat mcp`'s `BROWSER_SCRIPT`.
const HOME: &str = "/tmp/exeat-browser";

/// How long the browser gets to answer. Its own limit for a picture is 8 s.
const ANSWER_SECS: u64 = 12;
/// Handing the page over may load it again, with the files a check needs.
const HOLD_SECS: u64 = 30;

/// Where the checks that tell people from programs are loaded from. A page that shows one can
/// name these and no others, and they are open only for its own browser and only while the
/// person has the page.
const CHECKS: &[&str] = &[
    "arkoselabs.com",
    "awswaf.com",
    "captcha-delivery.com",
    "cloudflare.com",
    "funcaptcha.com",
    "google.com",
    "gstatic.com",
    "hcaptcha.com",
    "perimeterx.net",
    "px-cdn.net",
    "px-cloud.net",
    "recaptcha.net",
];

/// A page the person has.
struct Held {
    /// What their device has to name to get to it.
    token: String,
    /// The connection their device has open, and which one it is.
    input: Option<(u64, ChildStdin)>,
    /// Connections another device took over from. They stay open until the browser has told
    /// them so, or their device would only see a lost connection and come back.
    before: Vec<(u64, ChildStdin)>,
}

/// The pages people have right now, by sandbox.
#[derive(Default)]
pub struct Holds {
    held: Mutex<BTreeMap<String, Held>>,
    /// Each browser's sandbox, and the one its agent's commands run in.
    beside: Mutex<BTreeMap<String, String>>,
    count: std::sync::atomic::AtomicU64,
}

impl Holds {
    pub(crate) fn runs_beside(&self, id: &str, parent: &str) {
        let mut beside = self.beside.lock().expect("beside");
        beside.insert(id.to_string(), parent.to_string());
    }

    pub(crate) fn ended(&self, id: &str) {
        self.beside.lock().expect("beside").remove(id);
    }

    /// Browsers and the sandbox each belongs to.
    pub(crate) fn pairs(&self) -> Vec<(String, String)> {
        let beside = self.beside.lock().expect("beside");
        beside.iter().map(|(b, p)| (b.clone(), p.clone())).collect()
    }

    fn known(&self, id: &str, token: &str) -> bool {
        let held = self.held.lock().expect("holds");
        held.get(id).is_some_and(|h| h.token == token)
    }

    /// One line to the page, on the open connection.
    fn send(&self, id: &str, token: &str, line: &[u8]) -> Result<(), HttpResponse> {
        let mut held = self.held.lock().expect("holds");
        let input = held
            .get_mut(id)
            .filter(|h| h.token == token)
            .and_then(|h| h.input.as_mut())
            .ok_or_else(gone)?;
        input
            .1
            .write_all(line)
            .and_then(|()| input.1.flush())
            .map_err(|_| gone())
    }
}

fn error(status: u16, message: impl Into<String>) -> HttpResponse {
    json_response(status, &json!({"error": message.into()}).to_string())
}

fn gone() -> HttpResponse {
    error(409, "the page isn't yours right now")
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase", tag = "cmd", deny_unknown_fields)]
enum Ask {
    Look {
        #[serde(default)]
        size: Size,
    },
    Stop {},
    /// Nothing, except that the sandbox isn't idle: the person is being asked something.
    Awake {},
    Hold {
        kind: Kind,
        #[serde(default)]
        loads: Vec<String>,
    },
    Release {
        how: How,
    },
}

#[derive(Deserialize, Serialize, Clone, Copy, Default)]
#[serde(rename_all = "lowercase")]
enum Size {
    #[default]
    Card,
    Full,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Kind {
    SignIn,
    Check,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum How {
    Back,
    Cancel,
}

/// The sandbox a path names, when a browser may run in it.
fn sandbox(ctx: &Shared, id: &str) -> Result<SandboxRecord, HttpResponse> {
    let record = match ctx.sandboxes.lock().expect("sandboxes").get(id) {
        None => return Err(error(404, "no such session")),
        Some(r) if r.status != "running" || r.stop_requested => {
            return Err(error(409, "that sandbox is not running"))
        }
        Some(r) => r.clone(),
    };
    let allowed = record
        .agent
        .as_deref()
        .and_then(|agent| ctx.policy.agent(agent))
        .is_some_and(|profile| profile.exec);
    if allowed {
        Ok(record)
    } else {
        Err(error(403, "that sandbox has no browser to watch"))
    }
}

fn say(
    backend: &Arc<dyn Backend>,
    record: &SandboxRecord,
    body: &Value,
    secs: u64,
) -> Option<Value> {
    let argv = [
        "curl",
        "-s",
        "--unix-socket",
        &format!("{HOME}/door"),
        "-m",
        &(secs - 2).to_string(),
        "-H",
        "content-type: application/json",
        "--data-binary",
        &body.to_string(),
        "http://browser/",
    ]
    .map(str::to_string)
    .to_vec();
    let out = backend.exec(
        &record.container_id,
        &crate::backend::ExecRequest {
            argv,
            stdin: Vec::new(),
            env: Vec::new(),
            timeout: Duration::from_secs(secs),
            max_output: crate::api::MAX_EXEC_OUTPUT,
            wait_allowance: Duration::ZERO,
            waiting: None,
        },
    );
    out.ok()
        .filter(|o| o.code == Some(0) && !o.truncated)
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .filter(Value::is_object)
}

/// `POST /v1/sessions/{id}/browser`: for the person, not for the agent. A picture
/// (`{"cmd": "look", "size": "card"|"full"}`) and `{"cmd": "stop"}` run beside a step that is
/// still going. `hold` hands the page to the person and `release` takes it back. A picture is
/// passed on and kept nowhere, and the audit log says nothing of it.
pub fn ask(
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    id: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> HttpResponse {
    let Some(backend) = backend else {
        return error(503, "no container backend");
    };
    let ask: Ask = match serde_json::from_slice(&request.body) {
        Ok(ask) => ask,
        Err(err) => return error(400, err.to_string()),
    };
    let _running = crate::api::ExecGuard::new(ctx, id);
    let record = match sandbox(ctx, id) {
        Ok(record) => record,
        Err(refused) => return refused,
    };
    let answer = match ask {
        Ask::Look { size } => say(
            backend,
            &record,
            &json!({"cmd": "look", "size": size}),
            ANSWER_SECS,
        ),
        Ask::Stop {} => {
            let answer = say(backend, &record, &json!({"cmd": "stop"}), ANSWER_SECS);
            let_go(ctx, id);
            answer
        }
        Ask::Awake {} => say(
            backend,
            &record,
            &json!({"cmd": "wait", "ms": 0}),
            ANSWER_SECS,
        ),
        Ask::Hold { kind, loads } => {
            if !record.browser {
                // Somewhere the agent's commands run too, they could read what is typed.
                return error(409, "this browser has no sandbox of its own");
            }
            let loads: Vec<&str> = CHECKS
                .iter()
                .copied()
                .filter(|site| loads.iter().any(|l| l == site))
                .collect();
            ctx.sites.open_for_person(id, &loads);
            let answer = say(
                backend,
                &record,
                &json!({"cmd": "hold", "kind": kind, "loads": loads}),
                HOLD_SECS,
            );
            match answer.as_ref().and_then(|a| a["hold"].as_str()) {
                Some(token) => {
                    ctx.browser.held.lock().expect("holds").insert(
                        id.to_string(),
                        Held {
                            token: token.to_string(),
                            input: None,
                            before: Vec::new(),
                        },
                    );
                    audit(ctx, id, "the person took the browser's page");
                }
                None => let_go(ctx, id),
            }
            answer
        }
        Ask::Release { how } => {
            let answer = say(
                backend,
                &record,
                &json!({"cmd": "release", "how": how}),
                HOLD_SECS,
            );
            let_go(ctx, id);
            audit(ctx, id, "the person gave the browser's page back");
            answer
        }
    };
    match answer {
        Some(answer) => json_response(200, &answer.to_string()),
        None => error(409, "no page is open"),
    }
}

fn audit(ctx: &Shared, id: &str, what: &str) {
    let mut event = exeat_core::AuditEvent::new(&ctx.session.id, "allow", what, "browser");
    event.sandbox = Some(id.to_string());
    ctx.publish_audit(&event);
}

/// The page is nobody's any more: its connection ends and what was open for it closes.
pub fn let_go(ctx: &Shared, id: &str) {
    ctx.browser.held.lock().expect("holds").remove(id);
    ctx.sites.close_for_person(id);
}

fn query<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = target.split_once('?')?;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

/// The id in `/v1/sessions/{id}/browser/live`.
pub fn live_id(request: &HttpRequest) -> Option<&str> {
    let path = request.target.split('?').next()?;
    (request.method == "GET").then_some(())?;
    path.strip_prefix("/v1/sessions/")?
        .strip_suffix("/browser/live")
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

/// `GET /v1/sessions/{id}/browser/live?hold=…&w=…&h=…&scale=…`: the page as it is, for the one
/// device that has it. One JSON message a line: `{"frame", "w", "h", "at"}`, `{"page"}`,
/// `{"dialog"}`, `{"tick"}`, `{"ended"}` and what became of something typed. It ends when the
/// page is given back, or when another device takes over.
pub fn live<S: Write>(
    stream: &mut S,
    ctx: &Arc<Shared>,
    request: &HttpRequest,
    id: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> std::io::Result<()> {
    let refuse = |stream: &mut S, response: HttpResponse| {
        crate::httpx::write_response(stream, &response).ok();
        Ok(())
    };
    let token = query(&request.target, "hold").unwrap_or("").to_string();
    let _running = crate::api::ExecGuard::new(ctx, id);
    let record = match sandbox(ctx, id) {
        Ok(record) if ctx.browser.known(id, &token) => record,
        Ok(_) => return refuse(stream, gone()),
        Err(refused) => return refuse(stream, refused),
    };
    let Some(backend) = backend else {
        return refuse(stream, error(503, "no container backend"));
    };
    let number = |key: &str| query(&request.target, key).and_then(|v| v.parse::<f64>().ok());
    let hello = json!({"hold": token, "size": {"w": number("w"), "h": number("h"), "scale": number("scale")}});
    let argv = ["node", &format!("{HOME}/server.mjs"), "live"].map(str::to_string);
    let child = backend
        .exec_client(&record.container_id, &argv, &[("HOME", HOME)])
        .and_then(|mut cmd| {
            Ok(cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?)
        });
    let Ok(mut child) = child else {
        return refuse(stream, error(409, "the page can't be shown"));
    };
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return refuse(stream, error(409, "the page can't be shown"));
    };
    let mine = ctx
        .browser
        .count
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let greeted = stdin
        .write_all(format!("{hello}\n").as_bytes())
        .and_then(|()| stdin.flush());
    let taken = greeted.is_ok() && {
        let mut held = ctx.browser.held.lock().expect("holds");
        match held.get_mut(id).filter(|h| h.token == token) {
            // The browser tells the device before this one that it is over there.
            Some(h) => {
                h.before.extend(h.input.replace((mine, stdin)));
                true
            }
            None => false,
        }
    };
    let result = if taken {
        pass_on(stream, &mut stdout)
    } else {
        refuse(stream, gone())
    };
    if let Some(h) = ctx.browser.held.lock().expect("holds").get_mut(id) {
        if h.input.as_ref().is_some_and(|(n, _)| *n == mine) {
            h.input = None;
        }
        h.before.retain(|(n, _)| *n != mine);
    }
    // Its input is closed by now, so it ends by itself; this is for one that doesn't.
    let _ = child.kill();
    let _ = child.wait();
    result
}

/// Every line as it comes. The browser says something every second, so a device that is gone is
/// noticed soon.
fn pass_on<S: Write>(stream: &mut S, from: &mut impl Read) -> std::io::Result<()> {
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
    )?;
    stream.flush()?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        stream.write_all(&buf[..n])?;
        stream.flush()?;
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spot {
    x: f64,
    y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dx: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dy: Option<f64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Window {
    w: f64,
    h: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scale: Option<f64>,
}

/// One thing the person did, except typing.
#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Move {
    #[serde(skip_serializing_if = "Option::is_none")]
    tap: Option<Spot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    down: Option<Spot>,
    #[serde(rename = "move", skip_serializing_if = "Option::is_none")]
    to: Option<Spot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    held: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    up: Option<Spot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scroll: Option<Spot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pick: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<Window>,
    #[serde(skip_serializing_if = "Option::is_none")]
    go: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dialog: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    hold: String,
    moves: Vec<Move>,
}

/// `POST /v1/sessions/{id}/browser/input` `{"hold", "moves": [{"tap": {"x", "y"}}, …]}`.
pub fn input(ctx: &Shared, request: &HttpRequest, id: &str) -> HttpResponse {
    let body: Input = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, err.to_string()),
    };
    let mut lines = Vec::new();
    for m in body.moves.iter().take(200) {
        lines.extend(serde_json::to_vec(m).unwrap_or_default());
        lines.push(b'\n');
    }
    match ctx.browser.send(id, &body.hold, &lines) {
        Ok(()) => json_response(200, "{}"),
        Err(refused) => refused,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Typed {
    hold: String,
    /// The site the device showed above the page. The text goes in only while the page is
    /// still there.
    site: String,
    #[serde(default)]
    enter: bool,
    key: String,
    sender: String,
    sealed: String,
}

/// `POST /v1/sessions/{id}/browser/type`: text for the box the person is in, sealed on their
/// device to a key from `POST /v1/vault/key` together with `browser`, the hold and the site.
pub fn type_text(ctx: &Shared, request: &HttpRequest, id: &str) -> HttpResponse {
    let Ok(body) = serde_json::from_slice::<Typed>(&request.body) else {
        return error(400, "hold, site, key, sender and sealed are needed");
    };
    if !ctx.browser.known(id, &body.hold) {
        return gone();
    }
    let sealed = crate::vault::seal::Sealed {
        key: body.key,
        sender: body.sender,
        sealed: body.sealed,
    };
    let text = match crate::vault::api::opened(
        &ctx.vault,
        &sealed,
        &["browser", &body.hold, &body.site],
    ) {
        Ok(text) => text,
        Err(refused) => return refused,
    };
    // Before it goes anywhere, so no line about this sandbox can hold it.
    if text.len() >= 8 {
        ctx.audit.add_needles(crate::vault::shapes(&text));
    }
    let line = zeroize::Zeroizing::new(format!(
        "{}\n",
        json!({"type": {"text": text.as_str(), "site": body.site, "enter": body.enter}})
    ));
    match ctx.browser.send(id, &body.hold, line.as_bytes()) {
        Ok(()) => json_response(200, "{}"),
        Err(refused) => refused,
    }
}
