//! Coding tools keep themselves up to date (kip#304).
//!
//! A tool's image holds the version it was built with, and the sandbox can't
//! reach the hosts it would update itself from. So once a day exeat looks up
//! the newest version of each tool that is on this Mac, and when there is a
//! newer one, builds the image again in the background:
//!
//! - A run starts from the image its tool has at that moment. One that is
//!   already running keeps the version it started with.
//! - Every image runs its tool once while it builds, so a version that can't
//!   start is a failed build, and the image that works stays.
//! - An add-on from someone's own recipe is never updated by itself: nobody
//!   has checked its install steps, so each run of them is the person's call.
//!
//! `automatic-updates.json` in the state directory holds the person's switch
//! (on unless they turned it off) and, for each tool, its version, when that
//! was built and when exeat last looked.

use crate::addons::engine_program;
use crate::backend::Backend;
use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::setup::ImageCheck;
use crate::state::Shared;
use crate::toolimages::{AgentImage, AGENTS};
use anyhow::{anyhow, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use exeat_core::recipe::Recipe;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const FILE_NAME: &str = "automatic-updates.json";

/// How long after exeat starts it first looks, so a Mac that just started up
/// has settled.
const FIRST_LOOK: Duration = Duration::from_secs(10 * 60);

/// An image that an older exeat made is built again sooner: it lacks what
/// this one counts on (#103).
const RENEW: Duration = Duration::from_secs(60);

/// How often it checks whether a tool is due.
const TICK: Duration = Duration::from_secs(60 * 60);

/// A tool is due once this many seconds have passed. A little under a day, so
/// the hour it happens at doesn't creep later.
const DUE: i64 = 23 * 60 * 60;

/// After an update that didn't work, look again after about this long.
const RETRY: i64 = 4 * 60 * 60;

const NPM: &str = "registry.npmjs.org";
const GITHUB_RAW: &str = "raw.githubusercontent.com";

/// The most of an answer that is read. npm's is a few KB; the changelog's
/// newest version is in its first lines.
const MAX_ANSWER: u64 = 256 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Record {
    /// What the tool in the image says its version is.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    /// The newest version there was when the image was last built.
    #[serde(skip_serializing_if = "Option::is_none")]
    asked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<i64>,
    /// Not to be looked at again before this. Both are Unix times.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_look: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default)]
struct File {
    automatic: bool,
    tools: BTreeMap<String, Record>,
}

impl Default for File {
    fn default() -> Self {
        Self {
            automatic: true,
            tools: BTreeMap::new(),
        }
    }
}

/// What `GET /v1/addons` says about a tool's version.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Kept {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// One writer at a time; the file is small and rarely written.
static WRITING: Mutex<()> = Mutex::new(());

fn read(state_dir: &Path) -> File {
    fs::read(state_dir.join(FILE_NAME))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn change(state_dir: &Path, edit: impl FnOnce(&mut File)) -> std::io::Result<()> {
    let _one = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    let mut file = read(state_dir);
    edit(&mut file);
    let path = state_dir.join(FILE_NAME);
    let part = path.with_extension("json.part");
    fs::write(&part, serde_json::to_vec_pretty(&file)?)?;
    fs::rename(&part, &path)
}

fn change_record(state_dir: &Path, engine: &str, tool: &str, edit: impl FnOnce(&mut Record)) {
    let result = change(state_dir, |file| {
        edit(file.tools.entry(key(engine, tool)).or_default())
    });
    if let Err(e) = result {
        eprintln!("{}: note {tool}'s version: {e}", exeat_core::NAME);
    }
}

/// Docker and Apple's `container` keep separate images.
fn key(engine: &str, tool: &str) -> String {
    format!("{engine}/{tool}")
}

/// Whether tools are updated without anyone asking.
pub fn automatic(state_dir: &Path) -> bool {
    read(state_dir).automatic
}

pub fn kept(state_dir: &Path, engine: &str, tool: &str) -> Kept {
    let record = read(state_dir)
        .tools
        .remove(&key(engine, tool))
        .unwrap_or_default();
    Kept {
        version: record.version,
        updated_at: record
            .updated_at
            .and_then(|at| DateTime::from_timestamp(at, 0))
            .map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)),
    }
}

/// `PUT /v1/addons/automatic-updates` `{"on": false}`. The owner's: a family
/// member's request never gets here (`people::member_route`).
pub fn set_response(ctx: &Shared, request: &HttpRequest) -> HttpResponse {
    let Some(on) = serde_json::from_slice::<Value>(&request.body)
        .ok()
        .and_then(|body| body["on"].as_bool())
    else {
        return json_response(
            400,
            &json!({"error": "send {\"on\": true} or {\"on\": false}"}).to_string(),
        );
    };
    match change(&ctx.state_dir, |file| file.automatic = on) {
        Ok(()) => json_response(200, &json!({"automatic_updates": on}).to_string()),
        Err(e) => json_response(
            500,
            &json!({"error": format!("save the setting: {e}")}).to_string(),
        ),
    }
}

/// Notes what a finished build holds, and clears away the image it replaced.
/// `ask` is the tool's own version command; `asked_for` answers when it can't.
pub fn built(
    state_dir: &Path,
    engine: &str,
    tool: &str,
    image: &str,
    ask: &[&str],
    asked_for: Option<&str>,
) {
    let program = engine_program(engine);
    let version =
        installed_version(&program, tool, image, ask).or_else(|| asked_for.map(str::to_string));
    change_record(state_dir, engine, tool, |record| {
        record.version = version;
        record.updated_at = Some(Utc::now().timestamp());
    });
    clear_replaced(&program, engine, image);
}

/// The tool's image is gone, and what was known about it.
pub fn forget(state_dir: &Path, engine: &str, tool: &str) {
    let known = read(state_dir).tools.contains_key(&key(engine, tool));
    if known {
        let _ = change(state_dir, |file| {
            file.tools.remove(&key(engine, tool));
        });
    }
}

/// Antigravity's image from before exeat had subscription runs writes the
/// API-key settings into the sign-in's own home, and with those agy asks for
/// a key and refuses a Google account (#45, #66). So an image from an older
/// recipe is updated first, and this says so; `None` means go ahead.
pub fn update_before_sign_in(
    ctx: &Shared,
    backend: Option<&Arc<dyn Backend>>,
    agent: &str,
) -> Option<String> {
    let agent = crate::toolimages::agent(agent).filter(|a| a.name == "agy")?;
    let backend = backend?;
    let images = [agent.image.to_string()];
    let old = crate::setup::check_images(backend.as_ref(), &images)
        .into_iter()
        .any(|check| match check {
            ImageCheck::Present(text) => agent.outdated(&ctx.state_dir, backend.name(), &text),
            _ => false,
        });
    if !old {
        return None;
    }
    crate::toolimages::start_build(&ctx.state_dir, backend.name(), agent, true);
    Some(format!(
        "{} on this Mac has to be updated before it can sign in, and that has started. Try again in a few minutes.",
        agent.title
    ))
}

/// Runs the tool's version command in its image, with no network and none of
/// the person's sign-ins.
fn installed_version(program: &Path, tool: &str, image: &str, ask: &[&str]) -> Option<String> {
    let (command, args) = ask.split_first()?;
    let name = format!("{}-version-{tool}-{}", exeat_core::NAME, std::process::id());
    let mut child = engine_command(program)
        .args(["run", "--rm", "--name", &name, "--network", "none"])
        .args(["--entrypoint", command, image])
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    if crate::setup::wait_exit(&mut child, Duration::from_secs(60)) != Some(true) {
        let _ = quiet(engine_command(program).args(["rm", "-f", &name]));
        return None;
    }
    let mut text = String::new();
    child
        .stdout
        .take()?
        .take(4096)
        .read_to_string(&mut text)
        .ok()?;
    first_version(&text)
}

/// A rebuilt image leaves the one it replaced behind with no name, and a tool
/// that updates most days would fill the disk. Only images exeat built go.
fn clear_replaced(program: &Path, engine: &str, image: &str) {
    if engine == "container" || engine == "apple" {
        // Apple's tool has no filter to say "only exeat's", but removing any
        // image also clears what no name points at. So give this one a
        // second name and remove that.
        let second = format!("{}:replaced", image.split(':').next().unwrap_or(image));
        if quiet(engine_command(program).args(["image", "tag", image, &second])) {
            quiet(engine_command(program).args(["image", "rm", &second]));
        }
        return;
    }
    for label in [
        crate::toolimages::RECIPE_LABEL.to_string(),
        format!("{}.addon", exeat_core::NAME),
    ] {
        let filter = format!("label={label}");
        quiet(engine_command(program).args(["image", "prune", "-f", "--filter", &filter]));
    }
}

fn engine_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn quiet(command: &mut Command) -> bool {
    command.spawn().is_ok_and(|mut child| {
        crate::setup::wait_exit(&mut child, Duration::from_secs(120)) == Some(true)
    })
}

/// The first thing in `text` that looks like a version: `2.1.400` in
/// `2.1.400 (Claude Code)`, `0.180.0` in `codex-cli 0.180.0`.
fn first_version(text: &str) -> Option<String> {
    text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | '"'))
        .map(|word| word.trim_start_matches('v').trim_end_matches('.'))
        .find(|word| valid_version(word))
        .map(str::to_string)
}

/// Safe on a command line, and really a version: it starts with two numbers.
fn valid_version(text: &str) -> bool {
    text.len() <= 64
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        && numbers(text).len() >= 2
}

/// `2.1.400` as `[2, 1, 400]`; what follows a dash or a plus is left out.
fn numbers(version: &str) -> Vec<u64> {
    let core = version.split(['-', '+']).next().unwrap_or("");
    core.split('.').map_while(|n| n.parse().ok()).collect()
}

fn newer(candidate: &str, than: &str) -> bool {
    numbers(candidate) > numbers(than)
}

/// Whether a tool with this record should be built again for `latest`.
fn needs(record: &Record, latest: &str) -> bool {
    match &record.version {
        Some(version) => newer(latest, version),
        // Built before exeat noted versions, or a tool that wouldn't say:
        // once for each new version.
        None => record.asked.as_deref() != Some(latest),
    }
}

fn due(record: &Record, now: i64) -> bool {
    match record.next_look {
        // A clock that was set back must not put it off for good.
        Some(at) => now >= at || at - now > DUE,
        None => true,
    }
}

/// One tool on this Mac that exeat may update by itself.
enum Tool {
    Agent(&'static AgentImage),
    Addon(Box<Recipe>),
}

impl Tool {
    fn name(&self) -> &str {
        match self {
            Tool::Agent(agent) => agent.name,
            Tool::Addon(recipe) => &recipe.name,
        }
    }

    fn image(&self) -> String {
        match self {
            Tool::Agent(agent) => agent.image.to_string(),
            Tool::Addon(recipe) => recipe.image(),
        }
    }

    fn update(&self, state_dir: &Path, engine: &str, latest: &str) -> bool {
        match self {
            Tool::Agent(agent) => crate::toolimages::update_to(state_dir, engine, agent, latest),
            Tool::Addon(recipe) => crate::addons::update_now(state_dir, engine, recipe),
        }
    }
}

/// Where to read the newest version of something.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    /// An npm package, and the version it must stay under (`1` in `name@1`).
    Npm(String, Option<String>),
    /// Google lists Antigravity's versions in its public changelog.
    Antigravity,
}

fn agent_source(agent: &AgentImage) -> Source {
    match agent.npm {
        Some(package) => Source::Npm(package.to_string(), None),
        None => Source::Antigravity,
    }
}

/// An add-on's agent is its recipe's first npm package. One that installs
/// some other way has nothing to look up, so only Update brings a new one.
fn addon_source(recipe: &Recipe) -> Option<Source> {
    let spec = recipe.install.npm.first()?;
    // The first character may be the @ of a scope.
    let (name, range) = match spec.get(1..)?.find('@') {
        Some(at) => (&spec[..at + 1], Some(spec[at + 2..].to_string())),
        None => (spec.as_str(), None),
    };
    Some(Source::Npm(name.to_string(), range))
}

pub fn latest_agent(agent: &AgentImage) -> Result<String> {
    latest(&agent_source(agent))
}

/// Asks the tool's maker for its newest version. Nothing about this Mac or
/// the person is in the question.
fn latest(source: &Source) -> Result<String> {
    match source {
        Source::Npm(package, range) => {
            let raw = fetch(NPM, &format!("/{package}/latest"))?;
            npm_version(&raw, range.as_deref())
        }
        Source::Antigravity => {
            let raw = fetch(
                GITHUB_RAW,
                "/google-antigravity/antigravity-cli/main/CHANGELOG.md",
            )?;
            changelog_version(&String::from_utf8_lossy(&raw))
        }
    }
}

fn npm_version(raw: &[u8], range: Option<&str>) -> Result<String> {
    let body: Value = serde_json::from_slice(raw)?;
    let version = body["version"]
        .as_str()
        .filter(|v| valid_version(v))
        .ok_or_else(|| anyhow!("no version in npm's answer"))?;
    if let Some(range) = range.filter(|r| *r != "latest") {
        let within = numbers(range);
        if within.is_empty() || !numbers(version).starts_with(&within) {
            return Err(anyhow!("{version} is outside the recipe's {range}"));
        }
    }
    Ok(version.to_string())
}

/// The version in the first heading that has one (`## 1.6.4`).
fn changelog_version(text: &str) -> Result<String> {
    text.lines()
        .filter_map(|line| line.strip_prefix("## "))
        .find_map(first_version)
        .ok_or_else(|| anyhow!("no version in the changelog"))
}

/// The body of `GET https://{host}{path}`, or its start.
fn fetch(host: &str, path: &str) -> Result<Vec<u8>> {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, StreamOwned};
    let headers = [
        ("Host".to_string(), host.to_string()),
        ("Accept".to_string(), "*/*".to_string()),
        ("User-Agent".to_string(), exeat_core::NAME.to_string()),
    ];
    let request = crate::httpx::encode_request("GET", path, &headers, b"");
    let addr = crate::proxy::public_addr(host, 443)?;
    let stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| anyhow!("bad name"))?;
    let conn = ClientConnection::new(crate::proxy::tls_client_config(), name)
        .map_err(|e| anyhow!("tls: {e}"))?;
    let mut tls = StreamOwned::new(conn, stream);
    tls.write_all(&request)?;
    tls.flush()?;
    let mut raw = Vec::new();
    if let Err(e) = tls.take(MAX_ANSWER).read_to_end(&mut raw) {
        // Some servers close without TLS's goodbye. A cut answer has no
        // version in it, and that is an error of its own.
        if e.kind() != std::io::ErrorKind::UnexpectedEof {
            return Err(e.into());
        }
    }
    let (status, body) = crate::github::split_response(&raw)?;
    if status != 200 {
        return Err(anyhow!("{host} answered {status}"));
    }
    Ok(body)
}

/// Looks for updates once a day until `shutdown`.
pub fn update_loop(ctx: Arc<Shared>, backend: Arc<dyn Backend>, shutdown: Arc<AtomicBool>) {
    let mut next = Instant::now() + FIRST_LOOK;
    let mut renew = Some(Instant::now() + RENEW);
    while !shutdown.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(500));
        if renew.is_some_and(|at| Instant::now() >= at) {
            // With no network, or no engine yet, again in an hour.
            let done = renew_old(&ctx, &backend, &shutdown);
            renew = (!done).then(|| Instant::now() + TICK);
        }
        if Instant::now() >= next {
            look(&ctx, &backend, &shutdown);
            next = Instant::now() + TICK;
        }
    }
}

/// Builds each agent's image again that came from an older recipe. A run
/// uses the old one until the new one is there. `false` when one is left.
/// Someone who turned updates off gets the same version in the new image.
fn renew_old(ctx: &Shared, backend: &Arc<dyn Backend>, shutdown: &AtomicBool) -> bool {
    let images: Vec<String> = AGENTS.iter().map(|agent| agent.image.to_string()).collect();
    let checks = crate::setup::check_images(backend.as_ref(), &images);
    let engine = backend.name();
    let mut all = true;
    for (agent, check) in AGENTS.iter().zip(checks) {
        if shutdown.load(Ordering::Relaxed) {
            return true;
        }
        let old = match check {
            ImageCheck::Present(text) => agent.outdated(&ctx.state_dir, engine, &text),
            ImageCheck::Unknown => {
                all = false;
                false
            }
            _ => false,
        };
        if !old {
            continue;
        }
        eprintln!(
            "{}: making {}'s workspace again, with what this version adds",
            exeat_core::NAME,
            agent.title
        );
        let same = (!automatic(&ctx.state_dir))
            .then(|| kept(&ctx.state_dir, engine, agent.name).version)
            .flatten();
        let made = same
            .or_else(|| latest_agent(agent).ok())
            .is_some_and(|v| crate::toolimages::update_to(&ctx.state_dir, engine, agent, &v));
        all &= made;
    }
    all
}

fn look(ctx: &Shared, backend: &Arc<dyn Backend>, shutdown: &AtomicBool) {
    if !automatic(&ctx.state_dir) {
        return;
    }
    let mut tools: Vec<(Tool, Source)> = AGENTS
        .iter()
        .map(|agent| (Tool::Agent(agent), agent_source(agent)))
        .collect();
    for item in crate::addons::installed_all(&ctx.state_dir) {
        if !item.checked {
            continue;
        }
        if let Some(source) = addon_source(&item.recipe) {
            tools.push((Tool::Addon(Box::new(item.recipe)), source));
        }
    }
    let engine = backend.name();
    let now = Utc::now().timestamp();
    let known = read(&ctx.state_dir).tools;
    tools.retain(|(tool, _)| {
        known
            .get(&key(engine, tool.name()))
            .is_none_or(|record| due(record, now))
    });
    if tools.is_empty() {
        return;
    }
    let images: Vec<String> = tools.iter().map(|(tool, _)| tool.image()).collect();
    let checks = crate::setup::check_images(backend.as_ref(), &images);
    for ((tool, source), check) in tools.iter().zip(checks) {
        // One at a time, so an update never takes the whole Mac, and the
        // switch and a shutdown count between two of them.
        if shutdown.load(Ordering::Relaxed) || !automatic(&ctx.state_dir) {
            return;
        }
        if matches!(check, ImageCheck::Present(_)) {
            check_one(&ctx.state_dir, engine, tool.name(), &latest(source), |v| {
                tool.update(&ctx.state_dir, engine, v)
            });
        }
    }
}

/// Updates one tool if its maker has something newer, and notes when to look
/// next. With no answer from the maker (no network, mostly) nothing is noted,
/// so the next hour tries again.
fn check_one(
    state_dir: &Path,
    engine: &str,
    tool: &str,
    latest: &Result<String>,
    update: impl FnOnce(&str) -> bool,
) {
    let latest = match latest {
        Ok(latest) => latest,
        Err(e) => {
            eprintln!("{}: look for a newer {tool}: {e}", exeat_core::NAME);
            return;
        }
    };
    let record = read(state_dir)
        .tools
        .remove(&key(engine, tool))
        .unwrap_or_default();
    let mut wait = DUE;
    let mut asked = false;
    if needs(&record, latest) {
        eprintln!("{}: updating {tool} to {latest}", exeat_core::NAME);
        if update(latest) {
            asked = true;
        } else {
            wait = RETRY;
        }
    }
    change_record(state_dir, engine, tool, |record| {
        if asked {
            record.asked = Some(latest.clone());
        }
        record.next_look = Some(Utc::now().timestamp() + wait);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("exeat-updates-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_version_is_found_in_what_each_tool_prints() {
        for (text, version) in [
            ("2.1.400 (Claude Code)\n", Some("2.1.400")),
            ("codex-cli 0.180.0\n", Some("0.180.0")),
            ("grok v0.3.11\n", Some("0.3.11")),
            ("1.6.4\n", Some("1.6.4")),
            ("command not found\n", None),
            ("error 404\n", None),
        ] {
            assert_eq!(first_version(text).as_deref(), version, "{text}");
        }
        assert!(!valid_version("1.0;rm"));
        assert!(!valid_version("latest"));
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert!(newer("2.1.400", "2.1.99"));
        assert!(newer("0.10.0", "0.9.9"));
        assert!(!newer("1.6.4", "1.6.4"));
        assert!(!newer("1.6.3", "1.6.4"));
    }

    #[test]
    fn the_newest_version_comes_from_the_maker() {
        let npm = br#"{"name":"@openai/codex","version":"0.180.0"}"#;
        assert_eq!(npm_version(npm, None).unwrap(), "0.180.0");
        assert!(npm_version(br#"{"version":"1.0;rm"}"#, None).is_err());
        assert!(npm_version(b"\"not found\"", None).is_err());
        // A recipe that stays on one major version isn't moved off it.
        let two = br#"{"version":"2.0.1"}"#;
        assert!(npm_version(two, Some("1")).is_err());
        assert_eq!(npm_version(two, Some("2")).unwrap(), "2.0.1");
        assert_eq!(npm_version(two, Some("latest")).unwrap(), "2.0.1");
        assert!(npm_version(two, Some("^1")).is_err());

        let changelog =
            "# Antigravity CLI Changelog\n\nSince 0.1.2.\n\n## 1.6.4\n\n- Fixed\n\n## 1.6.3\n";
        assert_eq!(changelog_version(changelog).unwrap(), "1.6.4");
        assert!(changelog_version("<html>").is_err());
    }

    #[test]
    fn an_add_on_is_looked_up_by_its_npm_package() {
        let mut recipe = exeat_core::recipe::builtin("opencode").unwrap();
        let npm = |name: &str, range: Option<&str>| {
            Some(Source::Npm(name.into(), range.map(str::to_string)))
        };
        assert_eq!(addon_source(&recipe), npm("opencode-ai", Some("1")));
        recipe.install.npm = vec!["@some/agent@2.3".into()];
        assert_eq!(addon_source(&recipe), npm("@some/agent", Some("2.3")));
        recipe.install.npm = vec!["@some/agent".into()];
        assert_eq!(addon_source(&recipe), npm("@some/agent", None));
        recipe.install.npm.clear();
        assert_eq!(addon_source(&recipe), None);
    }

    #[test]
    fn a_tool_is_updated_once_a_day_and_only_to_something_newer() {
        let state = temp_state("daily");
        let record = || {
            read(&state)
                .tools
                .remove("container/claude")
                .unwrap_or_default()
        };
        let now = Utc::now().timestamp();
        let new = |v: &str| -> Result<String> { Ok(v.to_string()) };

        // An image from before exeat noted versions is built again, once.
        let mut built = None;
        check_one(&state, "container", "claude", &new("2.1.400"), |v| {
            built = Some(v.to_string());
            true
        });
        assert_eq!(built.as_deref(), Some("2.1.400"));
        assert!(!due(&record(), now));
        assert!(due(&record(), now + 24 * 3600));
        check_one(&state, "container", "claude", &new("2.1.400"), |_| {
            panic!("nothing newer")
        });

        // Once the version is known, only a newer one is built.
        change_record(&state, "container", "claude", |r| {
            r.version = Some("2.1.400".into());
            r.updated_at = Some(now);
        });
        check_one(&state, "container", "claude", &new("2.1.399"), |_| {
            panic!("older")
        });
        let kept = kept(&state, "container", "claude");
        assert_eq!(kept.version.as_deref(), Some("2.1.400"));
        assert!(kept.updated_at.is_some());

        // One that fails keeps what is known and is tried again the same day.
        check_one(&state, "container", "claude", &new("2.1.401"), |_| false);
        assert_eq!(record().version.as_deref(), Some("2.1.400"));
        assert!(!due(&record(), now));
        assert!(due(&record(), now + 5 * 3600));

        // No answer from the maker leaves it due.
        let before = record();
        check_one(
            &state,
            "container",
            "claude",
            &Err(anyhow!("offline")),
            |_| panic!("no version to build"),
        );
        assert_eq!(record(), before);

        forget(&state, "container", "claude");
        assert_eq!(record(), Record::default());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn updates_are_on_until_someone_turns_them_off() {
        let state = temp_state("switch");
        assert!(automatic(&state));
        change(&state, |file| file.automatic = false).unwrap();
        assert!(!automatic(&state));
        // What is known about a tool doesn't turn them back on.
        change_record(&state, "docker", "codex", |r| {
            r.asked = Some("1.0.0".into())
        });
        assert!(!automatic(&state));
        let _ = fs::remove_dir_all(&state);
    }
}
