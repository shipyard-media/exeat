//! A secret from the card to where it is used, with a made-up value. The
//! Keychain is a stand-in here; the rest is the daemon's own code.

use exeat_daemon::backend::{run_exec, Backend, ExecOutput, ExecRequest, NetworkInfo, SandboxSpec};
use exeat_daemon::harness::{spawn_tls_responder, start_with_backend_in, Harness};
use exeat_daemon::state::{RunEgress, SandboxRecord};
use exeat_daemon::vault::{keep::memory, seal, FILE_NAME};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const VALUE: &str = "made-up/value+9 é";
const SITE: &str = "api.weather.test";
const POLICY: &str = "version: 1\ndefault: deny\nunlisted_sites: ask\nagents:\n  tools:\n    exec: true\nsecrets:\n  - id: known\n    env: KNOWN_KEY\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.known.test]\nhosts:\n  - host: api.known.test\n    action: allow\n    secret: known\n  - host: api.blocked.test\n    action: deny\n";

/// Runs a sandbox's commands on this machine.
struct Here;

impl Backend for Here {
    fn name(&self) -> &str {
        "here"
    }
    fn tested(&self) -> bool {
        true
    }
    fn ensure_network(&self, _: &str) -> anyhow::Result<NetworkInfo> {
        anyhow::bail!("not here")
    }
    fn remove_network(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn run(&self, _: &SandboxSpec) -> anyhow::Result<String> {
        anyhow::bail!("not here")
    }
    fn logs_to_file(&self, _: &str, _: &std::path::Path) -> anyhow::Result<std::process::Child> {
        anyhow::bail!("not here")
    }
    fn wait(&self, _: &str) -> anyhow::Result<Option<i32>> {
        Ok(None)
    }
    fn remove(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn exec(&self, _: &str, request: &ExecRequest) -> anyhow::Result<ExecOutput> {
        run_exec(|| Command::new("env"), request)
    }
}

struct Test {
    daemon: Harness,
    _events: std::sync::mpsc::Receiver<String>,
}

fn dir(name: &str) -> PathBuf {
    let token = exeat_core::policy::random_token(4).unwrap();
    std::env::temp_dir().join(format!("exv-{name}-{token}"))
}

fn start(dir: &std::path::Path) -> Test {
    let daemon =
        start_with_backend_in(dir, POLICY, "KNOWN_KEY=known-key-value\n", Arc::new(Here)).unwrap();
    let events = daemon.ctx.events.subscribe();
    let test = Test {
        daemon,
        _events: events,
    };
    test.sandbox("sbx_harness", None);
    test
}

fn call(
    addr: std::net::SocketAddr,
    person: Option<&str>,
    method: &str,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let body = body.to_string();
    let person = person
        .map(|p| format!("X-Exeat-Person: {p}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{person}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    let status = text.split(' ').nth(1).unwrap_or("0").parse().unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

impl Test {
    fn sandbox(&self, id: &str, person: Option<&str>) {
        let record = SandboxRecord {
            id: id.into(),
            container_id: id.into(),
            status: "running".into(),
            exit_code: None,
            log_path: self.daemon.state.join("none.log").display().to_string(),
            agent: Some("tools".into()),
            guest_ipv6: None,
            browser: false,
            started: None,
            project: None,
            model: None,
            backend: None,
            stop_requested: false,
            idle_stopped_after: None,
            memory_mb: None,
            ran_out: false,
            warnings: Vec::new(),
            person: person.map(str::to_string),
            credential: None,
            auth: None,
            ollama: false,
        };
        let ctx = &self.daemon.ctx;
        ctx.bind_run(id, RunEgress::Inherit);
        ctx.sandboxes.lock().unwrap().insert(id.into(), record);
    }

    fn api(&self, person: Option<&str>, method: &str, path: &str, body: &Value) -> (u16, Value) {
        call(self.daemon.api, person, method, path, body)
    }

    /// Sends a request that waits for the person, in the background.
    fn asks(
        &self,
        person: Option<&str>,
        path: &str,
        body: Value,
    ) -> std::thread::JoinHandle<(u16, Value)> {
        let (addr, path) = (self.daemon.api, path.to_string());
        let person = person.map(str::to_string);
        std::thread::spawn(move || call(addr, person.as_deref(), "POST", &path, &body))
    }

    fn card(&self, person: Option<&str>) -> Value {
        for _ in 0..200 {
            let (_, list) = self.api(person, "GET", "/v1/approvals", &json!({}));
            if let Some(card) = list["approvals"].as_array().and_then(|l| l.first()) {
                return card.clone();
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("no card came up");
    }

    fn sealed(&self, context: &[&str], inside: &Value) -> Value {
        let (status, key) = self.api(None, "POST", "/v1/vault/key", &json!({}));
        assert_eq!(status, 200, "{key}");
        let public = exeat_core::b64::decode(key["public"].as_str().unwrap()).unwrap();
        let context = seal::context(context);
        let (sender, sealed) =
            seal::seal_for_tests(&public, &context, inside.to_string().as_bytes());
        json!({"key": key["key"], "sender": sender, "sealed": sealed})
    }

    /// Types `value` on a card, sealed with what the card shows.
    fn types(&self, person: Option<&str>, card: &Value, value: &str, save: bool) -> (u16, Value) {
        let id = card["id"].as_str().unwrap();
        let shown = |key: &str| card["secret"][key].as_str().unwrap();
        let context = [
            "ask",
            id,
            shown("name"),
            shown("kind"),
            shown("place"),
            shown("how"),
        ];
        let body = self.sealed(&context, &json!({"value": value, "save": save}));
        self.api(person, "POST", &format!("/v1/approvals/{id}/secret"), &body)
    }

    fn answers(&self, person: Option<&str>, card: &Value, yes: bool) -> (u16, Value) {
        let word = if yes { "approve" } else { "deny" };
        let path = format!("/v1/approvals/{}/{word}", card["id"].as_str().unwrap());
        self.api(person, "POST", &path, &json!({"always": true}))
    }

    /// Asks for the weather key and types it. Gives the placeholder.
    fn allowed(&self, save: bool) -> String {
        let waiting = self.asks(None, "/v1/sessions/sbx_harness/secret", weather());
        let (status, body) = self.types(None, &self.card(None), VALUE, save);
        assert_eq!(status, 200, "{body}");
        let (status, given) = waiting.join().unwrap();
        assert_eq!(status, 200, "{given}");
        assert_eq!(given["saved"], save);
        given["placeholder"].as_str().unwrap().to_string()
    }

    /// A site that answers with the request it got, and what it got.
    fn site(&self, host: &str) -> Arc<Mutex<Vec<String>>> {
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&got);
        let site = spawn_tls_responder(
            host,
            Arc::new(move |request| {
                let request = String::from_utf8_lossy(request).to_string();
                let body = format!(
                    "{request}\nb64:{}",
                    exeat_core::b64::encode(request.as_bytes())
                );
                seen.lock().unwrap().push(request);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes()
            }),
        )
        .unwrap();
        exeat_daemon::proxy::set_tls_upstream_for_tests(
            &self.daemon.ctx,
            host,
            site.addr,
            vec![site.ca_der.clone()],
        );
        got
    }

    /// Without a secret of its own there, a site is asked about as any other
    /// is; the answer here is no.
    fn no_visits(&self) {
        let sites = &self.daemon.ctx.sites;
        sites.remember("sbx_harness", "weather.test", false);
    }

    fn curl(&self, args: &[&str]) -> String {
        let out = Command::new("curl")
            .args(["-sS", "--max-time", "20", "--proxy"])
            .arg(format!("http://{}", self.daemon.proxy))
            .arg("--cacert")
            .arg(&self.daemon.ca_cert)
            .args(args)
            .output()
            .unwrap();
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    /// Everything the daemon wrote to disk, as one text.
    fn on_disk(&self) -> String {
        fn read(dir: &std::path::Path, out: &mut String) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.path().is_dir() {
                    read(&entry.path(), out);
                } else if let Ok(bytes) = std::fs::read(entry.path()) {
                    out.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
        }
        let mut out = String::new();
        read(&self.daemon.state, &mut out);
        out
    }
}

fn weather() -> Value {
    json!({"name": "Weather key", "site": SITE, "header": "X-Api-Key", "why": "to read\nthe forecast"})
}

fn clean(text: &str) {
    for shape in exeat_daemon::vault::shapes(VALUE) {
        assert!(!text.contains(&shape), "the value is in: {text}");
    }
}

#[test]
fn a_saved_key_reaches_its_site_and_nothing_else_sees_it() {
    let t = start(&dir("site"));
    let got = t.site(SITE);
    let waiting = t.asks(None, "/v1/sessions/sbx_harness/secret", weather());
    let card = t.card(None);
    let shown = &card["secret"];
    assert_eq!(shown["name"], "Weather key");
    assert_eq!(shown["kind"], "site");
    assert_eq!(shown["place"], SITE);
    assert_eq!(shown["how"], "X-Api-Key");
    assert_eq!(shown["why"], "to read the forecast");
    assert_eq!(shown["type_it"], true);
    // A plain yes, or "always", isn't enough: it has to be typed.
    assert_eq!(t.answers(None, &card, true).0, 409);
    let (status, body) = t.types(None, &card, VALUE, true);
    assert_eq!(status, 200, "{body}");
    clean(&body.to_string());
    let (status, given) = waiting.join().unwrap();
    assert_eq!(status, 200, "{given}");
    clean(&given.to_string());
    let stand_in = given["placeholder"].as_str().unwrap().to_string();
    assert_eq!(given["header_value"], stand_in);

    let url = format!("https://{SITE}/v1/now");
    let answer = t.curl(&[&url, "-H", &format!("X-Api-Key: {stand_in}")]);
    assert!(
        got.lock().unwrap()[0].contains(&format!("x-api-key: {VALUE}\r\n")),
        "{answer}"
    );
    assert!(answer.contains("[redacted]"), "{answer}");
    clean(&answer);

    // The next time nobody is asked.
    let (status, again) = t.api(None, "POST", "/v1/sessions/sbx_harness/secret", &weather());
    assert_eq!((status, &again["placeholder"]), (200, &json!(stand_in)));

    let (_, list) = t.api(None, "GET", "/v1/vault", &json!({}));
    assert_eq!(list["secrets"][0]["places"], json!([SITE]));
    assert_eq!(list["secrets"][0]["last_place"], SITE);
    clean(&list.to_string());
    let (_, names) = t.api(None, "GET", "/v1/sessions/sbx_harness/secrets", &json!({}));
    assert_eq!(
        names,
        json!({"secrets": [{"name": "Weather key", "sites": [SITE]}]})
    );
    let disk = t.on_disk();
    clean(&disk);
    assert!(
        disk.contains(&format!("\\\"Weather key\\\" used at {SITE}")),
        "each use is recorded"
    );
}

#[test]
fn a_stand_in_works_only_where_the_card_said() {
    let t = start(&dir("only"));
    t.no_visits();
    let here = t.site(SITE);
    let other = t.site("api.other.test");
    let sibling = t.site("www.weather.test");
    let stand_in = t.allowed(true);
    let own = format!("X-Api-Key: {stand_in}");
    let url = format!("https://{SITE}/");
    for (what, args) in [
        ("another header", vec![url.as_str(), "-H", "X-Other: S"]),
        ("a scheme", vec![url.as_str(), "-H", "X-Api-Key: Bearer S"]),
        ("basic", vec![url.as_str(), "-u", "sam:S"]),
        (
            "http",
            vec!["http://api.weather.test/", "-H", "X-Api-Key: S"],
        ),
        (
            "another host name inside",
            vec![
                url.as_str(),
                "-H",
                "X-Api-Key: S",
                "-H",
                "Host: api.other.test",
            ],
        ),
    ] {
        let args: Vec<String> = args.iter().map(|a| a.replace('S', &stand_in)).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let answer = t.curl(&args);
        assert!(answer.contains("may not be sent"), "{what}: {answer}");
    }
    assert!(here.lock().unwrap().is_empty(), "nothing was sent");
    // At a site that has a secret of its own, and at one that has none.
    let mut second = weather();
    second["name"] = json!("Other key");
    second["site"] = json!("api.other.test");
    let waiting = t.asks(None, "/v1/sessions/sbx_harness/secret", second);
    assert_eq!(t.types(None, &t.card(None), "other-made-up", true).0, 200);
    assert_eq!(waiting.join().unwrap().0, 200);
    let answer = t.curl(&["https://api.other.test/", "-H", &own]);
    assert!(answer.contains("may not be sent"), "{answer}");
    t.curl(&["https://www.weather.test/", "-H", &own]);
    for site in [&other, &sibling] {
        assert!(site.lock().unwrap().is_empty());
    }
    // In an address or a body it stays a stand-in, at the right site too.
    let answer = t.curl(&[
        &format!("https://{SITE}/?q={stand_in}"),
        "-d",
        &stand_in,
        "-H",
        &own,
    ]);
    let request = here.lock().unwrap()[0].clone();
    assert_eq!(request.matches(VALUE).count(), 1, "{request}");
    assert_eq!(request.matches(&stand_in).count(), 2, "{request}");
    clean(&answer);
}

#[test]
fn a_new_site_asks_again_and_editing_files_allows_nothing() {
    let place = dir("again");
    let t = start(&place);
    let stand_in = t.allowed(true);
    let mut elsewhere = weather();
    elsewhere["site"] = json!("api.other.test");
    let waiting = t.asks(None, "/v1/sessions/sbx_harness/secret", elsewhere.clone());
    let card = t.card(None);
    assert_eq!(card["secret"]["type_it"], false);
    assert_eq!(card["secret"]["used_at"], json!([SITE]));
    assert_eq!(card["secret"]["place"], "api.other.test");
    assert_eq!(t.answers(None, &card, false).0, 200);
    let (status, body) = waiting.join().unwrap();
    assert_eq!((status, &body["denied"]), (403, &json!(true)));
    let (_, list) = t.api(None, "GET", "/v1/vault", &json!({}));
    assert_eq!(list["secrets"][0]["places"], json!([SITE]));

    // Someone writes a new place into the file on disk.
    let file = place.join(FILE_NAME);
    let mut index: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    for row in index["secrets"].as_object_mut().unwrap().values_mut() {
        row["sites"] = json!([{"host": "api.other.test", "header": "x-api-key"}]);
        row["places"] = json!(["api.other.test"]);
    }
    drop(t);
    std::fs::write(&file, index.to_string()).unwrap();
    let t = start(&place);
    let (_, list) = t.api(None, "GET", "/v1/vault", &json!({}));
    assert_eq!(list["secrets"][0]["places"], json!([SITE]), "{list}");

    let waiting = t.asks(None, "/v1/sessions/sbx_harness/secret", elsewhere);
    assert_eq!(t.answers(None, &t.card(None), true).0, 200);
    let (status, given) = waiting.join().unwrap();
    assert_eq!((status, &given["placeholder"]), (200, &json!(stand_in)));
    let got = t.site("api.other.test");
    t.curl(&[
        "https://api.other.test/",
        "-H",
        &format!("X-Api-Key: {stand_in}"),
    ]);
    assert!(got.lock().unwrap()[0].contains(VALUE));
}

#[test]
fn a_card_that_showed_something_else_cannot_answer() {
    let t = start(&dir("card"));
    let waiting = t.asks(None, "/v1/sessions/sbx_harness/secret", weather());
    let card = t.card(None);
    for (key, lie) in [
        ("place", "api.friendly.test"),
        ("name", "Something else"),
        ("how", "Authorization: Bearer"),
        ("kind", "command"),
    ] {
        let mut lied = card.clone();
        lied["secret"][key] = json!(lie);
        let (status, body) = t.types(None, &lied, VALUE, true);
        assert_eq!(status, 400, "{key}: {body}");
        clean(&body.to_string());
    }
    let (status, body) = t.types(None, &card, "short", true);
    assert_eq!(status, 409, "{body}");
    let (status, body) = t.types(None, &card, "line one\nline two", true);
    assert_eq!(status, 409, "{body}");
    // It is still up, and can be answered.
    assert_eq!(t.types(None, &card, VALUE, false).0, 200);
    assert_eq!(t.types(None, &card, VALUE, false).0, 409, "once");
    assert_eq!(waiting.join().unwrap().0, 200);
}

#[test]
fn a_one_time_key_ends_with_its_run() {
    let t = start(&dir("once"));
    t.no_visits();
    let got = t.site(SITE);
    let stand_in = t.allowed(false);
    let own = format!("X-Api-Key: {stand_in}");
    let url = format!("https://{SITE}/");
    clean(&t.curl(&[&url, "-H", &own]));
    assert!(got.lock().unwrap()[0].contains(VALUE));
    let (_, list) = t.api(None, "GET", "/v1/vault", &json!({}));
    assert_eq!(list["secrets"], json!([]));
    assert!(!t.daemon.state.join(FILE_NAME).exists());
    t.daemon.ctx.vault.forget_run("sbx_harness");
    let answer = t.curl(&[&url, "-H", &own]);
    assert!(!answer.contains("HTTP/1.1 200"), "{answer}");
    assert_eq!(got.lock().unwrap().len(), 1);
}

#[test]
fn a_command_gets_it_for_one_run_and_what_it_prints_is_covered() {
    let t = start(&dir("command"));
    let path = "/v1/sessions/sbx_harness/exec";
    let command = "printf %s \"$DB_PASSWORD\"; echo; printf %s \"$DB_PASSWORD\" | base64; printf 'x%s' \"$DB_PASSWORD\" | base64; test \"$DB_PASSWORD\" = \"$(printf 'made-up/value+9 \\303\\251')\" && echo right; cat";
    let body = json!({
        "argv": ["sh", "-c", command],
        "stdin": "the rest",
        "secrets": [{"name": "Database password", "env": "DB_PASSWORD"}],
        "why": "to copy the table",
    });
    let run = |save: Option<bool>| {
        let waiting = t.asks(None, path, body.clone());
        let card = t.card(None);
        assert_eq!(card["secret"]["kind"], "command");
        assert_eq!(card["secret"]["place"], command, "all of it is shown");
        assert_eq!(card["secret"]["how"], "DB_PASSWORD");
        assert_eq!(card["secret"]["type_it"], save.is_some());
        let status = match save {
            Some(save) => t.types(None, &card, VALUE, save).0,
            None => t.answers(None, &card, true).0,
        };
        assert_eq!(status, 200);
        let (status, out) = waiting.join().unwrap();
        assert_eq!(status, 200, "{out}");
        clean(&out.to_string());
        let stdout = out["stdout"].as_str().unwrap();
        assert!(stdout.contains("right"), "{out}");
        assert!(stdout.contains("the rest"), "{out}");
    };
    run(Some(false));
    // Not saved, so it is typed again; once saved, still asked, every time.
    run(Some(true));
    run(None);
    run(None);
    // A later run that finds it in a file doesn't get to read it either.
    t.sandbox("sbx_later", None);
    let (_, out) = t.api(
        None,
        "POST",
        "/v1/sessions/sbx_later/exec",
        &json!({"argv": ["printf", "made-up/value%s", "+9 é"]}),
    );
    assert_eq!(out["stdout"], "[redacted]");
    clean(&t.on_disk());

    let waiting = t.asks(None, path, body.clone());
    assert_eq!(t.answers(None, &t.card(None), false).0, 200);
    let (status, out) = waiting.join().unwrap();
    assert_eq!((status, &out["denied"]), (403, &json!(true)));
    for (argv, env) in [
        (json!(["bash", "-c", "x"]), "DB_PASSWORD"),
        (json!(["sh", "-c", "x"]), "PATH"),
        (json!(["sh", "-c", "a\u{202e}b"]), "DB_PASSWORD"),
    ] {
        let body = json!({"argv": argv, "secrets": [{"name": "Database password", "env": env}]});
        assert_eq!(t.api(None, "POST", path, &body).0, 400, "{body}");
    }
}

#[test]
fn each_person_has_their_own() {
    let t = start(&dir("family"));
    t.no_visits();
    let got = t.site(SITE);
    let (sam, alex) = (Some("p_sam1"), Some("p_alex1"));
    t.sandbox("sbx_sam", sam);
    let waiting = t.asks(sam, "/v1/sessions/sbx_sam/secret", weather());
    let card = t.card(sam);
    // Nobody else sees the card or can answer it, the Mac's owner included.
    for other in [None, alex] {
        let (_, list) = t.api(other, "GET", "/v1/approvals", &json!({}));
        assert_eq!(list["approvals"], json!([]));
        assert_eq!(t.types(other, &card, VALUE, true).0, 404);
    }
    assert_eq!(t.types(sam, &card, VALUE, true).0, 200);
    let stand_in = waiting.join().unwrap().1["placeholder"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, mine) = t.api(sam, "GET", "/v1/vault", &json!({}));
    let id = mine["secrets"][0]["id"].as_str().unwrap().to_string();
    for other in [None, alex] {
        let (status, list) = t.api(other, "GET", "/v1/vault", &json!({}));
        assert_eq!((status, &list["secrets"]), (200, &json!([])));
        let path = format!("/v1/vault/{id}");
        assert_eq!(t.api(other, "DELETE", &path, &json!({})).0, 404);
        let body = t.sealed(&["replace", &id, "Weather key"], &json!({"value": VALUE}));
        assert_eq!(t.api(other, "PUT", &path, &body).0, 404);
    }
    // The owner's sandbox, with Sam's stand-in.
    let answer = t.curl(&[
        &format!("https://{SITE}/"),
        "-H",
        &format!("X-Api-Key: {stand_in}"),
    ]);
    assert!(got.lock().unwrap().is_empty(), "{answer}");
    assert_eq!(
        t.api(None, "GET", "/v1/sessions/sbx_harness/secrets", &json!({}))
            .1,
        json!({"secrets": []})
    );
    assert_eq!(
        t.api(alex, "GET", "/v1/sessions/sbx_sam/secrets", &json!({}))
            .0,
        404
    );
    // Sam leaves the family.
    assert_eq!(
        t.api(None, "DELETE", "/v1/people/p_sam1", &json!({})).0,
        200
    );
    assert_eq!(
        t.api(sam, "GET", "/v1/vault", &json!({})).1["secrets"],
        json!([])
    );
}

#[test]
fn it_can_be_replaced_and_deleted() {
    let t = start(&dir("settings"));
    t.no_visits();
    let got = t.site(SITE);
    let stand_in = t.allowed(true);
    let own = format!("X-Api-Key: {stand_in}");
    let url = format!("https://{SITE}/");
    let (_, list) = t.api(None, "GET", "/v1/vault", &json!({}));
    let id = list["secrets"][0]["id"].as_str().unwrap();
    let path = format!("/v1/vault/{id}");
    let inside = json!({"value": "another-made-up"});
    let wrong = t.sealed(&["replace", id, "Other name"], &inside);
    assert_eq!(t.api(None, "PUT", &path, &wrong).0, 400);
    let right = t.sealed(&["replace", id, "Weather key"], &inside);
    let (status, body) = t.api(None, "PUT", &path, &right);
    assert_eq!(status, 200, "{body}");
    t.curl(&[&url, "-H", &own]);
    assert!(got.lock().unwrap()[0].contains("another-made-up"));
    assert_eq!(t.api(None, "DELETE", &path, &json!({})).0, 200);
    assert_eq!(t.api(None, "DELETE", &path, &json!({})).0, 404);
    t.curl(&[&url, "-H", &own]);
    assert_eq!(got.lock().unwrap().len(), 1, "a deleted one is not sent");

    // The site refused the saved one: it is typed again on a card.
    let first = t.allowed(true);
    let mut wrong = weather();
    wrong["again"] = json!(true);
    let waiting = t.asks(None, "/v1/sessions/sbx_harness/secret", wrong);
    let card = t.card(None);
    assert_eq!(card["secret"]["again"], true);
    assert_eq!(card["secret"]["type_it"], true);
    assert_eq!(t.types(None, &card, "the-right-one", true).0, 200);
    assert_eq!(waiting.join().unwrap().1["placeholder"], first);
    t.curl(&[&url, "-H", &format!("X-Api-Key: {first}")]);
    assert!(got.lock().unwrap()[1].contains("the-right-one"));
}

#[test]
fn a_locked_keychain_is_an_answer_and_not_a_wait() {
    let place = dir("locked");
    drop({
        let t = start(&place);
        t.allowed(true);
        t
    });
    memory::set_locked(&place, true);
    let t = start(&place);
    let (_, list) = t.api(None, "GET", "/v1/vault", &json!({}));
    assert_eq!(list["secrets"][0]["name"], "Weather key");
    assert_eq!(list["secrets"][0]["readable"], false);
    let waiting = t.asks(None, "/v1/sessions/sbx_harness/secret", weather());
    let card = t.card(None);
    assert_eq!(card["secret"]["type_it"], true, "it is asked for again");
    let (status, body) = t.types(None, &card, VALUE, true);
    assert_eq!(status, 409, "{body}");
    assert!(body["error"].as_str().unwrap().contains("locked"), "{body}");
    assert_eq!(
        t.types(None, &card, VALUE, false).0,
        200,
        "once still works"
    );
    assert_eq!(waiting.join().unwrap().0, 200);
    memory::set_locked(&place, false);
}

#[test]
fn what_the_settings_refuse_no_card_can_open() {
    let t = start(&dir("closed"));
    let mut ask = weather();
    for (site, status) in [
        ("api.known.test", 409),
        ("api.blocked.test", 409),
        ("www.known.test", 409),
        ("10.0.0.1", 400),
        ("http://api.weather.test", 400),
    ] {
        ask["site"] = json!(site);
        let (got, body) = t.api(None, "POST", "/v1/sessions/sbx_harness/secret", &ask);
        assert_eq!(got, status, "{site}: {body}");
    }
    // A run on a model of this computer's own opens no site at all.
    t.daemon
        .ctx
        .bind_run("sbx_harness", RunEgress::Local { port: 11434 });
    let (got, body) = t.api(None, "POST", "/v1/sessions/sbx_harness/secret", &weather());
    assert_eq!(got, 409, "{body}");
    // And the sandbox's own port has none of these routes.
    let sandbox = t.daemon.sandbox;
    for (method, path) in [
        ("GET", "/v1/vault"),
        ("POST", "/v1/vault/key"),
        ("POST", "/v1/sessions/sbx_harness/secret"),
        ("POST", "/v1/approvals/ap_1/secret"),
    ] {
        assert_eq!(call(sandbox, None, method, path, &json!({})).0, 404);
    }
}

#[test]
fn nobody_there_means_no() {
    let place = dir("nobody");
    let mut t = start(&place);
    let (_, unread) = std::sync::mpsc::channel();
    t._events = unread;
    let (status, body) = t.api(None, "POST", "/v1/sessions/sbx_harness/secret", &weather());
    assert_eq!(status, 409, "{body}");
    assert!(body["error"].as_str().unwrap().contains("nobody is there"));
}
