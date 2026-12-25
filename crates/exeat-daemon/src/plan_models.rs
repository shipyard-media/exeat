//! Which models a person's plan offers, asked of the plan's own command line
//! tool (#82).
//!
//! A tool knows better than any list written down here: which models it is
//! new enough to run, and which ones this account has. Each is asked in its
//! own way, none of which sends a message to a model or uses up anything:
//!
//! - Claude Code answers the Agent SDK's `initialize` request with its models.
//! - Codex prints its catalog with `codex debug models`.
//! - Grok Build and Antigravity have a `models` command.
//!
//! The question runs in a sandbox like any other run of that tool, with the
//! person's own sign-in, except that it never raises an approval and isn't
//! listed as a session. The answer is kept beside the sign-in it came from
//! and goes out with it. Asking happens in the background, one tool at a
//! time, so nothing waits on it: until there is an answer, there is no list.

use crate::backend::Backend;
use crate::state::Shared;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// Folder, beside a person's sign-ins, that holds what their tools answered.
const DIR: &str = "plan-models";

/// How long an answer is good for. A new image is asked at once.
const FRESH: Duration = Duration::from_secs(12 * 60 * 60);

/// How long to leave a tool alone after it didn't answer.
const RETRY: Duration = Duration::from_secs(10 * 60);

/// How long the sandbox may take, its start included.
const LIMIT: Duration = Duration::from_secs(90);

/// The most of a tool's answer that is read. Codex's catalog is about 1 MB.
const MAX_ANSWER: u64 = 8 * 1024 * 1024;

const MAX_MODELS: usize = 200;

/// One model a tool says it can run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanModel {
    /// What the tool's `--model` takes.
    pub id: String,
    /// The tool's own name for it, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What the tool runs when nobody picked a model.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Answer {
    /// Digest of the image that answered.
    image: String,
    models: Vec<PlanModel>,
}

/// The command that makes `agent`'s tool list its models. Only fixed text
/// goes to the shell.
pub fn question(agent: &str) -> Option<Vec<String>> {
    let script = match agent {
        "claude" => {
            r#"printf '%s\n' '{"type":"control_request","request_id":"models","request":{"subtype":"initialize"}}' | timeout 60 claude -p --input-format stream-json --output-format stream-json --verbose --no-session-persistence --strict-mcp-config 2>/dev/null"#
        }
        "codex" => "timeout 60 codex debug models 2>/dev/null",
        "grok" => "timeout 60 grok --no-auto-update models 2>/dev/null",
        "agy" => "timeout 60 agy models 2>/dev/null",
        _ => return None,
    };
    Some(vec!["sh".into(), "-c".into(), script.into()])
}

/// What `agent`'s tool answered. `None` when there is no list in it, as when
/// the tool is too old to be asked or says it isn't signed in.
pub fn parse(agent: &str, text: &str) -> Option<Vec<PlanModel>> {
    let found = match agent {
        "claude" => parse_claude(text),
        "codex" => parse_codex(text),
        "grok" => parse_grok(text),
        "agy" => parse_agy(text),
        _ => None,
    }?;
    let mut models: Vec<PlanModel> = Vec::new();
    for model in found {
        if !valid_id(&model.id) {
            continue;
        }
        if let Some(first) = models.iter_mut().find(|m| m.id == model.id) {
            first.default |= model.default;
        } else if models.len() < MAX_MODELS {
            models.push(model);
        }
    }
    (!models.is_empty()).then_some(models)
}

/// A model id that is safe to hand back to a tool as an argument.
fn valid_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
}

/// A name of the tool's, fit to show: one short line.
fn name(raw: &str) -> Option<String> {
    let name: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    (!name.is_empty() && name.chars().count() <= 80).then_some(name)
}

/// Claude Code's rows are its short names (`opus`, `sonnet`) with the model
/// each stands for now, and `default`, which stands for one of them.
fn parse_claude(text: &str) -> Option<Vec<PlanModel>> {
    let rows = json_lines(text).find_map(|v| {
        let rows = v.pointer("/response/response/models")?.as_array()?.clone();
        (v["type"] == "control_response").then_some(rows)
    })?;
    let resolved = |row: &Value| -> Option<String> {
        // `[1m]` only asks for a longer context.
        let id = row["resolvedModel"].as_str()?;
        Some(id.split('[').next().unwrap_or(id).to_string())
    };
    let default = rows
        .iter()
        .find(|row| row["value"] == "default")
        .and_then(&resolved);
    Some(
        rows.iter()
            .filter(|row| row["value"] != "default" && row["disabled"] != true)
            .filter_map(|row| {
                let short = row["value"].as_str()?;
                Some(match resolved(row) {
                    Some(id) => PlanModel {
                        default: default.as_ref() == Some(&id),
                        id,
                        name: None,
                    },
                    // A Claude Code that doesn't say what a short name stands
                    // for still takes it, and it's always the newest.
                    None => PlanModel {
                        id: short.to_string(),
                        name: row["displayName"]
                            .as_str()
                            .and_then(name)
                            .map(|n| format!("Claude {n}")),
                        default: false,
                    },
                })
            })
            .collect(),
    )
}

/// Codex's catalog, best first. The first one it lists is its default.
fn parse_codex(text: &str) -> Option<Vec<PlanModel>> {
    let mut rows = json_lines(text).find_map(|v| v["models"].as_array().cloned())?;
    rows.retain(|row| row["visibility"] == "list");
    rows.sort_by_key(|row| row["priority"].as_i64().unwrap_or(i64::MAX));
    Some(
        rows.iter()
            .filter_map(|row| row["slug"].as_str().map(|id| (id, row)))
            .enumerate()
            .map(|(i, (id, row))| PlanModel {
                id: id.to_string(),
                name: row["display_name"].as_str().and_then(name),
                default: i == 0,
            })
            .collect(),
    )
}

/// ```text
/// You are logged in with grok.com.
///
/// Default model: grok-4.7
///
/// Available models:
///   * grok-4.7 (default)
///   - grok-4.6
/// ```
/// Signed out it still prints a list, but not this person's.
fn parse_grok(text: &str) -> Option<Vec<PlanModel>> {
    if text.to_ascii_lowercase().contains("not authenticated") {
        return None;
    }
    let mut lines = text.lines().map(str::trim);
    let default = lines
        .find_map(|l| l.strip_prefix("Default model:"))?
        .trim()
        .to_string();
    lines.find(|l| l.starts_with("Available models"))?;
    Some(
        lines
            .map(|l| l.trim_start_matches(['*', '-', '•', '>']).trim())
            // An id, or an id and "(default)". Anything else is a sentence.
            .filter_map(|l| {
                let (id, rest) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
                let rest = rest.trim();
                (rest.is_empty() || rest.starts_with('(')).then_some(id)
            })
            .filter(|id| !id.is_empty())
            .map(|id| PlanModel {
                default: id == default,
                id: id.to_string(),
                name: None,
            })
            .collect(),
    )
}

/// `<id>\t<name>` or a plain `<id>` on each line. Its default isn't said.
fn parse_agy(text: &str) -> Option<Vec<PlanModel>> {
    Some(
        text.lines()
            .filter_map(|line| {
                let line = line.trim();
                let (id, title) = line.split_once('\t').unwrap_or((line, ""));
                Some(PlanModel {
                    id: id.trim().to_string(),
                    name: name(title),
                    default: false,
                })
                .filter(|m| valid_id(&m.id))
            })
            .collect(),
    )
}

/// The lines of a log that are JSON objects.
fn json_lines(text: &str) -> impl Iterator<Item = Value> + '_ {
    text.lines()
        .filter(|l| l.trim_start().starts_with('{'))
        .filter_map(|l| serde_json::from_str(l).ok())
}

/// How `person`'s run of `agent` uses their plan: the `auth` of a run, or
/// `None` when they have no plan with it.
fn plan_auth(ctx: &Shared, person: Option<&str>, agent: &str) -> Option<String> {
    if agent == "grok" {
        let id = crate::people::grok_secret(ctx)?;
        return crate::people::usable(ctx, person, id).then(|| id.to_string());
    }
    let own = crate::people::state_dir(&ctx.state_dir, person);
    if crate::subscription::subscription_signed_in(&own, agent) {
        return Some(crate::subscription::AUTH_SUBSCRIPTION.into());
    }
    if agent != "codex" || person.is_some() {
        return None;
    }
    let token = ctx
        .policy
        .secrets
        .iter()
        .find(|secret| secret.credential_kind() == "codex-access-token")?;
    crate::people::usable(ctx, None, &token.id).then(|| token.id.clone())
}

fn file(own: &Path, agent: &str) -> PathBuf {
    own.join(DIR).join(format!("{agent}.json"))
}

fn read(own: &Path, agent: &str) -> Option<(Answer, Duration)> {
    let path = file(own, agent);
    let meta = fs::symlink_metadata(&path).ok().filter(|m| m.is_file())?;
    let age = meta
        .modified()
        .ok()
        .and_then(|at| SystemTime::now().duration_since(at).ok())
        .unwrap_or_default();
    let answer = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    Some((answer, age))
}

fn write(own: &Path, agent: &str, answer: &Answer) -> anyhow::Result<()> {
    crate::subscription::ensure_dir(&own.join(DIR), 0o700)?;
    let path = file(own, agent);
    let part = path.with_extension("part");
    fs::write(&part, serde_json::to_vec(answer)?)?;
    fs::rename(part, path)?;
    Ok(())
}

/// Forget what `agent` answered in `own`: the sign-in it came from is gone.
pub fn forget(own: &Path, agent: &str) {
    let _ = fs::remove_file(file(own, agent));
}

fn digest(image: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, image.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// When each file was last asked for without an answer, and the image then.
#[derive(Default)]
struct Asking {
    busy: bool,
    failed: BTreeMap<PathBuf, (Instant, String)>,
}

fn asking() -> &'static Mutex<Asking> {
    static ASKING: OnceLock<Mutex<Asking>> = OnceLock::new();
    ASKING.get_or_init(Mutex::default)
}

/// Lets the next tool be asked, however asking this one ended.
struct Busy;

impl Drop for Busy {
    fn drop(&mut self) {
        asking().lock().expect("asking for models").busy = false;
    }
}

/// Whether to ask again, going by the last answer and the last failure.
fn due(last: Option<(&Answer, Duration)>, failed: Option<&(Instant, String)>, image: &str) -> bool {
    if last.is_some_and(|(answer, age)| answer.image == image && age < FRESH) {
        return false;
    }
    !failed.is_some_and(|(at, with)| with == image && at.elapsed() < RETRY)
}

/// The models `person`'s plan offers with `agent`, as its tool last said.
/// Asks again in the background when that is old or came from another image.
/// `image` is what the engine printed about the tool's image.
pub fn of(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    person: Option<&str>,
    agent: &str,
    image: &str,
) -> Option<Vec<PlanModel>> {
    question(agent)?;
    let own = crate::people::state_dir(&ctx.state_dir, person);
    let Some(auth) = plan_auth(ctx, person, agent) else {
        forget(&own, agent);
        return None;
    };
    let image = digest(image);
    let last = read(&own, agent);
    let path = file(&own, agent);
    {
        let mut asking = asking().lock().expect("asking for models");
        let known = last.as_ref().map(|(answer, age)| (answer, *age));
        if !asking.busy && due(known, asking.failed.get(&path), &image) {
            asking.busy = true;
            let (ctx, backend) = (Arc::clone(ctx), Arc::clone(backend));
            let (person, agent) = (person.map(str::to_string), agent.to_string());
            std::thread::spawn(move || {
                let _busy = Busy;
                let found = ask(&ctx, &backend, person.as_deref(), &agent, &auth);
                // Signed out meanwhile: the answer was about that sign-in.
                let still = plan_auth(&ctx, person.as_deref(), &agent).is_some();
                let kept = found.and_then(|models| {
                    let answer = Answer {
                        image: image.clone(),
                        models,
                    };
                    if !still {
                        return Ok(());
                    }
                    write(&own, &agent, &answer).map_err(|e| format!("{e:#}"))
                });
                let mut asking = self::asking().lock().expect("asking for models");
                match kept {
                    Ok(()) => {
                        asking.failed.remove(&path);
                    }
                    Err(why) => {
                        eprintln!(
                            "{}: {agent} didn't say which models it has: {why}",
                            exeat_core::NAME
                        );
                        asking.failed.insert(path, (Instant::now(), image));
                    }
                }
            });
        }
    }
    last.map(|(answer, _)| answer.models)
}

/// Runs the question in a sandbox and reads the answer from its log, which
/// is removed: it holds nothing anyone needs later.
fn ask(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    person: Option<&str>,
    agent: &str,
    auth: &str,
) -> Result<Vec<PlanModel>, String> {
    let record =
        crate::api::start_question(ctx, backend, person, agent, auth).map_err(|(_, why)| why)?;
    let deadline = Instant::now() + LIMIT;
    let mut stopped = false;
    loop {
        let running = ctx
            .sandboxes
            .lock()
            .expect("sandboxes")
            .get(&record.id)
            .is_some_and(|s| s.status == "running");
        if !running {
            break;
        }
        if Instant::now() >= deadline {
            if stopped {
                break;
            }
            // Long enough again for it to be taken down.
            let _ = crate::api::stop_login_sandbox(ctx, backend, &record.id);
            stopped = true;
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut text = Vec::new();
    if let Ok(log) = fs::File::open(&record.log_path) {
        let _ = log.take(MAX_ANSWER).read_to_end(&mut text);
    }
    let _ = fs::remove_file(&record.log_path);
    crate::api::forget_question(ctx, &record.id);
    if stopped {
        return Err("it took too long".into());
    }
    parse(agent, &String::from_utf8_lossy(&text)).ok_or_else(|| "there was no list".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(models: &[PlanModel]) -> Vec<&str> {
        models.iter().map(|m| m.id.as_str()).collect()
    }

    fn default(models: &[PlanModel]) -> Vec<&str> {
        models
            .iter()
            .filter(|m| m.default)
            .map(|m| m.id.as_str())
            .collect()
    }

    /// The answer of Claude Code 2.1.358, without the parts nobody reads.
    const CLAUDE: &str = r#"exeat: warning: IPv6 is enabled inside this sandbox
{"type":"system","subtype":"status"}
{"type":"control_response","response":{"subtype":"success","request_id":"models","response":{"models":[{"value":"default","resolvedModel":"claude-opus-5-6","displayName":"Default (recommended)"},{"value":"opus","resolvedModel":"claude-opus-5-6[1m]","displayName":"Opus"},{"value":"fable","resolvedModel":"claude-fable-5-2","displayName":"Fable"},{"value":"sonnet","resolvedModel":"claude-sonnet-5-6","displayName":"Sonnet"},{"value":"haiku","resolvedModel":"claude-haiku-5-5","displayName":"Haiku"}]}}}"#;

    #[test]
    fn claude_code_names_the_models_its_short_names_stand_for() {
        let models = parse("claude", CLAUDE).unwrap();
        assert_eq!(
            ids(&models),
            [
                "claude-opus-5-6",
                "claude-fable-5-2",
                "claude-sonnet-5-6",
                "claude-haiku-5-5"
            ]
        );
        assert_eq!(default(&models), ["claude-opus-5-6"]);

        // One that doesn't say what they stand for, and one that can't run a model.
        let old = r#"{"type":"control_response","response":{"response":{"models":[{"value":"default","displayName":"Default"},{"value":"opus","displayName":"Opus"},{"value":"fable","displayName":"Fable","disabled":true}]}}}"#;
        let models = parse("claude", old).unwrap();
        assert_eq!(ids(&models), ["opus"]);
        assert_eq!(models[0].name.as_deref(), Some("Claude Opus"));
        assert!(default(&models).is_empty());
    }

    #[test]
    fn codex_lists_what_it_shows_people_best_first() {
        let text = r#"{"models":[{"slug":"gpt-6.2-sol","display_name":"GPT-6.2-Sol","visibility":"list","priority":2},{"slug":"codex-auto-review","display_name":"Codex Auto Review","visibility":"hide","priority":43},{"slug":"gpt-6.3-astra","display_name":"GPT-6.3-Astra","visibility":"list","priority":1}]}"#;
        let models = parse("codex", text).unwrap();
        assert_eq!(ids(&models), ["gpt-6.3-astra", "gpt-6.2-sol"]);
        assert_eq!(models[0].name.as_deref(), Some("GPT-6.3-Astra"));
        assert_eq!(default(&models), ["gpt-6.3-astra"]);
    }

    #[test]
    fn grok_build_is_believed_only_when_signed_in() {
        let list = "Default model: grok-4.7\n\nAvailable models:\n  * grok-4.7 (default)\n  - grok-4.7-build-fast\n    grok-4.6\n\nRun grok --help for more.\n";
        let models = parse(
            "grok",
            &format!("You are logged in with grok.com.\n\n{list}"),
        )
        .unwrap();
        assert_eq!(
            ids(&models),
            ["grok-4.7", "grok-4.7-build-fast", "grok-4.6"]
        );
        assert_eq!(default(&models), ["grok-4.7"]);
        assert_eq!(
            parse("grok", &format!("You are not authenticated.\n\n{list}")),
            None
        );
    }

    #[test]
    fn antigravity_gives_an_id_and_a_name_on_each_line() {
        let text = "Loading models...\ngemini-4-neon-high\tGemini Neon (High)\nplain-id\n";
        let models = parse("agy", text).unwrap();
        assert_eq!(ids(&models), ["gemini-4-neon-high", "plain-id"]);
        assert_eq!(models[0].name.as_deref(), Some("Gemini Neon (High)"));
        assert!(default(&models).is_empty());
    }

    #[test]
    fn anything_else_is_no_list() {
        for agent in ["claude", "codex", "grok", "agy"] {
            assert!(question(agent).is_some());
            for text in ["", "error: unknown command 'models'\n", "{\"models\":[]}\n"] {
                assert_eq!(parse(agent, text), None, "{agent}: {text}");
            }
        }
        assert_eq!(question("tools"), None);
        // Never something a tool would take for an option.
        let text = "--dangerous\n../x y\n$(id)\n";
        assert_eq!(parse("agy", text), None);
    }

    #[test]
    fn a_tool_is_asked_again_when_its_image_changes_or_the_answer_is_old() {
        let answer = Answer {
            image: "a".into(),
            models: vec![],
        };
        let young = Duration::from_secs(60);
        assert!(due(None, None, "a"));
        assert!(!due(Some((&answer, young)), None, "a"));
        assert!(due(Some((&answer, FRESH)), None, "a"));
        assert!(due(Some((&answer, young)), None, "b"), "it was updated");
        // One that didn't answer is left alone for a while, unless updated.
        let failed = (Instant::now(), "a".to_string());
        assert!(!due(None, Some(&failed), "a"));
        assert!(due(None, Some(&failed), "b"));
    }
}
