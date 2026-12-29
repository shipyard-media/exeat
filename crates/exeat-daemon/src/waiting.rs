//! An agent that is up before its task (shipyard-media/kip#310).
//!
//! Starting a sandbox and the agent in it takes seconds that a person in a chat waits for each
//! time. `POST /v1/sessions` with `"waits": true` starts both ahead, and
//! `POST /v1/sessions/{id}/message` brings the one task. Everything else is as for any run: the
//! same image, network rules, mounts and sign-in, one task, and the sandbox is gone after it.
//!
//! It's Claude Code's own way of being given a message by another program: `--input-format
//! stream-json` (<https://code.claude.com/docs/en/headless>). Until the message comes it sends
//! nothing to any model.
//!
//! The message goes in as a file in a folder the sandbox can only read. A loop beside the agent
//! looks for it and passes it on, so that no terminal and no `exec` is needed.

use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use exeat_core::NAME;
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What Claude Code gets in place of a task, after the profile's `prompt_args`.
pub const ARGS: [&str; 2] = ["--input-format", "stream-json"];

/// Where the message appears in the sandbox.
pub const GUEST_DIR: &str = "/run/exeat-in";
const FILE: &str = "message";

/// An agent nobody gave a message ends by itself after ten minutes, also when the app that
/// started it is gone.
const LOOKS: u32 = 6000;

/// A sandbox whose agent waits.
#[derive(Debug, Clone)]
pub struct Waiting {
    project: Option<PathBuf>,
    git: GitMarks,
    dir: PathBuf,
}

/// Which `.git`, config and hooks were mounted. Git replaces its config when it changes it, and
/// the sandbox would go on seeing the old one.
type GitMarks = [Option<(u64, u64)>; 3];

fn git_marks(project: Option<&Path>) -> GitMarks {
    use std::os::unix::fs::MetadataExt;
    [".git", ".git/config", ".git/hooks"].map(|part| {
        let meta = std::fs::symlink_metadata(project?.join(part)).ok()?;
        Some((meta.dev(), meta.ino()))
    })
}

impl Waiting {
    pub fn new(project: Option<&Path>, run_dir: &Path) -> Self {
        Self {
            project: project.map(Path::to_path_buf),
            git: git_marks(project),
            dir: folder(run_dir),
        }
    }
}

fn folder(run_dir: &Path) -> PathBuf {
    run_dir.join("in")
}

/// The empty folder the message will come to, and its mount.
pub fn prepare(run_dir: &Path) -> std::io::Result<crate::backend::Mount> {
    use std::os::unix::fs::PermissionsExt;
    let dir = folder(run_dir);
    std::fs::create_dir_all(&dir)?;
    // The folders above it are 0700, so no other host user reaches it.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
    Ok(crate::backend::Mount {
        source: dir,
        target: GUEST_DIR.into(),
        readonly: true,
    })
}

/// The part of the wrapper that brings the message from `dir` to `$fifo`, beside the agent.
pub fn feeder(dir: &str) -> String {
    format!(
        "fifo=$(mktemp -u /tmp/exeat-in.XXXXXX); mkfifo -m 600 \"$fifo\"; \
( n=0; while [ ! -f '{dir}/{FILE}' ]; do n=$((n+1)); [ \"$n\" -ge {LOOKS} ] && exit 0; sleep 0.1; done; cat '{dir}/{FILE}' ) >\"$fifo\" & feeder=$!; "
    )
}

/// One message as Claude Code reads it.
fn line(prompt: &str) -> String {
    let message = json!({"type": "user", "message": {
        "role": "user", "content": [{"type": "text", "text": prompt}]}});
    format!("{message}\n")
}

/// Whole or not there at all.
fn put(dir: &Path, prompt: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let part = dir.join(".part");
    std::fs::write(&part, line(prompt))?;
    std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(part, dir.join(FILE))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageBody {
    prompt: String,
}

/// `POST /v1/sessions/{id}/message` `{"prompt": "…"}`: the task of an agent that waits for it. It
/// takes one. `409` when it can't take it (any more): the caller starts a new sandbox then.
pub fn message_response(ctx: &Arc<Shared>, request: &HttpRequest, path: &str) -> HttpResponse {
    let error = |status: u16, message: String| {
        json_response(status, &json!({ "error": message }).to_string())
    };
    let id = path
        .trim_start_matches("/v1/sessions/")
        .trim_end_matches("/message")
        .trim_matches('/');
    let body: MessageBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, err.to_string()),
    };
    let prompt = body.prompt.trim();
    if let Err(err) = crate::api::validate_prompt(prompt, &ctx.secrets.needles()) {
        return error(400, err);
    }
    let record = {
        let sandboxes = ctx.sandboxes.lock().expect("sandboxes");
        match sandboxes.get(id) {
            None => return error(404, "no such session".into()),
            Some(r) if r.status != "running" || r.stop_requested => {
                return error(409, format!("session {id} is not running"))
            }
            Some(r) => r.clone(),
        }
    };
    // Taken out here, so a second message finds nothing that waits.
    let Some(waiting) = ctx.waiting.lock().expect("waiting").remove(id) else {
        return error(409, format!("session {id} doesn't wait for a message"));
    };
    if git_marks(waiting.project.as_deref()) != waiting.git {
        return error(409, "the project's .git changed since it started".into());
    }
    if let Some(project) = &waiting.project {
        // From here on the agent works in the folder. Without a snapshot there is no protection.
        match crate::gitguard::GitGuard::new(
            project,
            &ctx.state_dir.join("guard").join(id),
            &ctx.state_dir.join("quarantine").join(id),
        ) {
            Ok(guard) => crate::api::spawn_guard(ctx, &record, guard),
            Err(err) => return error(500, format!("snapshot the project's .git: {err}")),
        }
    }
    if let Err(err) = put(&waiting.dir, prompt) {
        return error(500, format!("write the message: {err}"));
    }
    *ctx.active_sandbox.lock().expect("sandbox") = Some(id.to_string());
    crate::api::audit_session(ctx, &record, "start", crate::api::start_reason(&record));
    json_response(
        200,
        &serde_json::to_string(&record).unwrap_or_else(|_| "{}".into()),
    )
}

/// Ends the agents of `agent` that wait for `person`, whose sign-in goes. They do nothing yet, so
/// nothing is lost.
pub fn stop_all(ctx: &Shared, agent: &str, person: Option<&str>) {
    stop_where(ctx, |r| {
        r.agent.as_deref() == Some(agent) && r.person.as_deref() == person
    });
}

/// Ends all that wait of `agent`, which is about to go. Whether there was one.
pub fn stop_all_of(ctx: &Shared, agent: &str) -> bool {
    stop_where(ctx, |r| r.agent.as_deref() == Some(agent)) > 0
}

fn stop_where(ctx: &Shared, which: impl Fn(&crate::state::SandboxRecord) -> bool) -> usize {
    let mut waiting = ctx.waiting.lock().expect("waiting");
    let before = waiting.len();
    let sandboxes = ctx.sandboxes.lock().expect("sandboxes");
    waiting.retain(|id, one| {
        let goes = sandboxes.get(id).is_some_and(&which);
        if goes {
            // An empty input is the end of it for the agent.
            if let Err(err) = std::fs::write(one.dir.join(FILE), "") {
                eprintln!("{NAME}: {id} waits on: {err}");
            }
        }
        !goes
    });
    before - waiting.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{wrap_command, Input};

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-waiting-{name}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The real wrapper around a stand-in agent, with the message's folder where the test can
    /// write to it.
    fn start(dir: &Path, agent: &[&str]) -> std::process::Child {
        let status = dir.join("status");
        std::fs::write(dir.join("ready"), b"ready\n").unwrap();
        let command: Vec<String> = agent.iter().map(|a| a.to_string()).collect();
        let mut wrapped = wrap_command(&command, status.to_str().unwrap(), Input::Message);
        wrapped[2] = wrapped[2].replace(GUEST_DIR, folder(dir).to_str().unwrap());
        std::process::Command::new(&wrapped[0])
            .args(&wrapped[1..])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[test]
    fn an_agent_that_waits_gets_its_one_message_and_ends() {
        let dir = temp("one");
        prepare(&dir).unwrap();
        let mut child = start(&dir, &["sh", "-c", "cat; exit 3"]);
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(child.try_wait().unwrap().is_none(), "it waits");
        put(&folder(&dir), "What's \"on\"\ntoday?").unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(3), "the agent's own exit code");
        let said: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            said["message"]["content"][0]["text"],
            "What's \"on\"\ntoday?"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_agent_that_ends_early_leaves_nothing_behind() {
        let dir = temp("early");
        prepare(&dir).unwrap();
        let started = std::time::Instant::now();
        let out = start(&dir, &["sh", "-c", "exit 1"])
            .wait_with_output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        // `wait_with_output` also waits for a loop that still held the pipe.
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_git_folder_that_changed_is_noticed() {
        let dir = temp("git");
        let before = git_marks(Some(&dir));
        assert_eq!(before, git_marks(Some(&dir)));
        std::fs::create_dir(dir.join(".git")).unwrap();
        let made = git_marks(Some(&dir));
        assert_ne!(before, made);
        std::fs::write(dir.join(".git/config.new"), "[a]\n").unwrap();
        std::fs::rename(dir.join(".git/config.new"), dir.join(".git/config")).unwrap();
        assert_ne!(made, git_marks(Some(&dir)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
