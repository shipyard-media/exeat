//! exeat's own coding agents as one-click downloads.
//!
//! Each agent already has its own image (`exeat-claude:local`, …) and a run
//! starts only the one it needs. This module lets an app build exactly the
//! ones a person picks, from the same Dockerfiles as `images/`, packaged
//! with the daemon so an installed exeat needs no source tree. An image that
//! is present counts as added; removing it takes the agent's space back.

use crate::addons::{BuildState, BuildStatus};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

/// One of exeat's own agents.
#[derive(Debug, Clone, Copy)]
pub struct AgentImage {
    /// The agent's name in exeat's policies and `POST /v1/runs`.
    pub name: &'static str,
    /// The name people know it by.
    pub title: &'static str,
    pub description: &'static str,
    pub image: &'static str,
    /// Path of its Dockerfile inside the build context.
    pub dockerfile: &'static str,
    /// Every file the Dockerfile copies, by its path in the build context.
    pub files: &'static [(&'static str, &'static str)],
    /// Variables in secrets.env that sign it in, any one of them.
    pub key_env: &'static [&'static str],
    /// A sign-in exeat keeps itself, relative to the state directory.
    pub sign_in_file: Option<&'static str>,
}

const ENTRYPOINT: (&str, &str) = (
    "demo/entrypoint.sh",
    include_str!("../assets/agent-images/demo/entrypoint.sh"),
);

/// Grok Build first: it is the default coding agent.
pub const AGENTS: &[AgentImage] = &[
    AgentImage {
        name: "grok",
        title: "Grok Build",
        description: "xAI's coding agent. Signs in with your SuperGrok or X Premium account, or an xAI API key.",
        image: "exeat-grok:local",
        dockerfile: "images/Dockerfile.grok",
        files: &[
            (
                "images/Dockerfile.grok",
                include_str!("../assets/agent-images/images/Dockerfile.grok"),
            ),
            ENTRYPOINT,
            (
                "images/grok/entrypoint.sh",
                include_str!("../assets/agent-images/images/grok/entrypoint.sh"),
            ),
            (
                "images/grok/exeat-grok-token",
                include_str!("../assets/agent-images/images/grok/exeat-grok-token"),
            ),
        ],
        key_env: &["XAI_API_KEY"],
        sign_in_file: Some("grok/auth.json"),
    },
    AgentImage {
        name: "claude",
        title: "Claude Code",
        description: "Anthropic's coding agent. Signs in with your Claude subscription or an Anthropic API key.",
        image: "exeat-claude:local",
        dockerfile: "images/Dockerfile.claude",
        files: &[
            (
                "images/Dockerfile.claude",
                include_str!("../assets/agent-images/images/Dockerfile.claude"),
            ),
            ENTRYPOINT,
        ],
        key_env: &["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"],
        sign_in_file: None,
    },
    AgentImage {
        name: "codex",
        title: "Codex",
        description: "OpenAI's coding agent. Signs in with a Codex access token or an OpenAI API key.",
        image: "exeat-codex:local",
        dockerfile: "images/Dockerfile.codex",
        files: &[
            (
                "images/Dockerfile.codex",
                include_str!("../assets/agent-images/images/Dockerfile.codex"),
            ),
            ENTRYPOINT,
        ],
        key_env: &["CODEX_ACCESS_TOKEN", "OPENAI_API_KEY"],
        sign_in_file: None,
    },
    AgentImage {
        name: "agy",
        title: "Antigravity",
        description: "Google's coding agent. Signs in with a Gemini API key.",
        image: "exeat-agy:local",
        dockerfile: "images/Dockerfile.agy",
        files: &[
            (
                "images/Dockerfile.agy",
                include_str!("../assets/agent-images/images/Dockerfile.agy"),
            ),
            ENTRYPOINT,
            (
                "images/agy/entrypoint.sh",
                include_str!("../assets/agent-images/images/agy/entrypoint.sh"),
            ),
            (
                "images/agy/settings.json",
                include_str!("../assets/agent-images/images/agy/settings.json"),
            ),
        ],
        key_env: &["GEMINI_API_KEY"],
        sign_in_file: None,
    },
];

pub fn agent(name: &str) -> Option<&'static AgentImage> {
    let name = match name {
        "claude-code" => "claude",
        "codex-cli" => "codex",
        other => other,
    };
    AGENTS.iter().find(|a| a.name == name)
}

impl AgentImage {
    /// Whether this Mac has a sign-in or key for it. Only names are read.
    pub fn signed_in(&self, state_dir: &Path) -> bool {
        self.key_env
            .iter()
            .any(|env| crate::setup::configured_names_has(state_dir, env))
            || self
                .sign_in_file
                .is_some_and(|file| state_dir.join(file).is_file())
    }
}

fn builds() -> &'static Mutex<HashMap<String, BuildStatus>> {
    static BUILDS: OnceLock<Mutex<HashMap<String, BuildStatus>>> = OnceLock::new();
    BUILDS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn build_status(name: &str) -> Option<BuildStatus> {
    builds().lock().expect("builds").get(name).cloned()
}

/// Lay the agent's files out as they are in the source tree and build.
pub fn build_image(program: &Path, agent: &AgentImage, fresh: bool) -> Result<(), String> {
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "{}-agent-{}-{}",
        exeat_core::NAME,
        agent.name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let result = (|| {
        for (path, text) in agent.files {
            let target = dir.join(path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&target, text).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            if !path.starts_with("images/Dockerfile") && !path.ends_with(".json") {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o755));
            }
        }
        let mut command = Command::new(program);
        command.arg("build").arg("-t").arg(agent.image);
        if fresh {
            command.arg("--pull").arg("--no-cache");
        }
        command.arg("-f").arg(dir.join(agent.dockerfile)).arg(&dir);
        command.env("PATH", std::env::var("PATH").unwrap_or_default());
        let output = command
            .output()
            .map_err(|e| format!("run {}: {e}", program.display()))?;
        if output.status.success() {
            Ok(())
        } else {
            let text = String::from_utf8_lossy(&output.stderr);
            let tail: Vec<&str> = text.lines().rev().take(12).collect();
            Err(tail.into_iter().rev().collect::<Vec<_>>().join("\n"))
        }
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Build in the background; a second call while one runs does nothing.
pub fn start_build(program: PathBuf, agent: &'static AgentImage, fresh: bool) {
    {
        let mut map = builds().lock().expect("builds");
        if map
            .get(agent.name)
            .is_some_and(|s| s.state == BuildState::Building)
        {
            return;
        }
        map.insert(
            agent.name.to_string(),
            BuildStatus {
                state: BuildState::Building,
                error: None,
            },
        );
    }
    std::thread::spawn(move || {
        let status = match build_image(&program, agent, fresh) {
            Ok(()) => BuildStatus {
                state: BuildState::Ready,
                error: None,
            },
            Err(error) => BuildStatus {
                state: BuildState::Failed,
                error: Some(error),
            },
        };
        builds()
            .lock()
            .expect("builds")
            .insert(agent.name.to_string(), status);
    });
}

/// Remove the image. Its policy stays, so adding it again is one build.
pub fn remove_image(program: &Path, agent: &AgentImage) -> Result<(), String> {
    let output = Command::new(program)
        .args(["image", "rm", agent.image])
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .map_err(|e| format!("run {}: {e}", program.display()))?;
    builds().lock().expect("builds").remove(agent.name);
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_file_a_dockerfile_copies_is_packaged() {
        for agent in AGENTS {
            let (_, dockerfile) = agent
                .files
                .iter()
                .find(|(path, _)| *path == agent.dockerfile)
                .expect("dockerfile packaged");
            for line in dockerfile.lines() {
                let Some(rest) = line.strip_prefix("COPY ") else {
                    continue;
                };
                let source = rest.split_whitespace().next().unwrap();
                assert!(
                    agent.files.iter().any(|(path, _)| *path == source),
                    "{}: {source} is not packaged",
                    agent.name
                );
            }
            assert!(dockerfile.contains(&format!("-t {}", agent.image)));
        }
    }

    #[test]
    fn grok_build_comes_first() {
        assert_eq!(AGENTS[0].name, "grok");
        assert_eq!(agent("claude-code").unwrap().name, "claude");
    }
}
