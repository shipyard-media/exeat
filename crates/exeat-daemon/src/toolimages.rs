//! exeat's own coding agents as one-click downloads.
//!
//! Each agent already has its own image (`exeat-claude:local`, …) and a run
//! starts only the one it needs. This module lets an app build exactly the
//! ones a person picks, from the same Dockerfiles as `images/`, packaged
//! with the daemon so an installed exeat needs no source tree. An image that
//! is present counts as added; removing it takes the agent's space back.
//!
//! An image keeps working after exeat's own recipe for it changes, but it
//! lacks whatever the recipe gained (the MCP relay, for one). Each build is
//! labelled with [`AgentImage::recipe_id`] and noted in the state directory,
//! so `GET /v1/addons` can say that an image is outdated.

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
}

/// The image label that holds the recipe's id.
pub const RECIPE_LABEL: &str = "dev.exeat.recipe";

impl AgentImage {
    /// A digest of everything exeat packages for this agent's image.
    pub fn recipe_id(&self) -> String {
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        for (path, text) in self.files {
            for part in [path, text] {
                context.update(&(part.len() as u64).to_be_bytes());
                context.update(part.as_bytes());
            }
        }
        context
            .finish()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Whether an image on this Mac came from an older recipe. `inspect` is
    /// what `image inspect` printed for it. Either sign of the current recipe
    /// is enough: the label, or the note exeat left after its own build.
    pub fn outdated(&self, state_dir: &Path, engine: &str, inspect: &str) -> bool {
        let id = self.recipe_id();
        let noted = fs::read_to_string(note_path(state_dir, engine, self)).unwrap_or_default();
        !inspect.contains(&id) && noted.trim() != id
    }
}

/// Where exeat notes the recipe it last built for an agent. One per engine,
/// because Docker and Apple's `container` keep separate images.
fn note_path(state_dir: &Path, engine: &str, agent: &AgentImage) -> PathBuf {
    let engine = engine.replace('/', "_");
    state_dir
        .join("agent-images")
        .join(format!("{engine}-{}", agent.name))
}

fn note_build(state_dir: &Path, engine: &str, agent: &AgentImage) -> std::io::Result<()> {
    let path = note_path(state_dir, engine, agent);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, agent.recipe_id())
}

const ENTRYPOINT: (&str, &str) = (
    "demo/entrypoint.sh",
    include_str!("../assets/agent-images/demo/entrypoint.sh"),
);

/// Python 3 with pip and venv and the other basics every agent image has.
const BASE_PACKAGES: (&str, &str) = (
    "images/base-packages.sh",
    include_str!("../assets/agent-images/images/base-packages.sh"),
);

/// Claude Code first: it is the default coding agent.
/// Grok Build is the first fallback.
pub const AGENTS: &[AgentImage] = &[
    AgentImage {
        name: "claude",
        title: "Claude Code",
        description: "Anthropic's coding agent. Signs in with an Anthropic API key or a Claude Pro/Max subscription.",
        image: "exeat-claude:local",
        dockerfile: "images/Dockerfile.claude",
        files: &[
            (
                "images/Dockerfile.claude",
                include_str!("../assets/agent-images/images/Dockerfile.claude"),
            ),
            ENTRYPOINT,
            BASE_PACKAGES,
            (
                "images/exeat-mcp-relay.c",
                include_str!("../assets/agent-images/images/exeat-mcp-relay.c"),
            ),
        ],
    },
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
            BASE_PACKAGES,
            (
                "images/grok/entrypoint.sh",
                include_str!("../assets/agent-images/images/grok/entrypoint.sh"),
            ),
            (
                "images/grok/exeat-grok-token",
                include_str!("../assets/agent-images/images/grok/exeat-grok-token"),
            ),
        ],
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
            BASE_PACKAGES,
        ],
    },
    AgentImage {
        name: "agy",
        title: "Antigravity",
        description: "Google's coding agent. Signs in with a Gemini API key or a Google account subscription.",
        image: "exeat-agy:local",
        dockerfile: "images/Dockerfile.agy",
        files: &[
            (
                "images/Dockerfile.agy",
                include_str!("../assets/agent-images/images/Dockerfile.agy"),
            ),
            ENTRYPOINT,
            BASE_PACKAGES,
            (
                "images/agy/entrypoint.sh",
                include_str!("../assets/agent-images/images/agy/entrypoint.sh"),
            ),
            (
                "images/agy/settings.json",
                include_str!("../assets/agent-images/images/agy/settings.json"),
            ),
            (
                "images/agy/settings-subscription.json",
                include_str!("../assets/agent-images/images/agy/settings-subscription.json"),
            ),
            (
                "images/exeat-mcp-relay.c",
                include_str!("../assets/agent-images/images/exeat-mcp-relay.c"),
            ),
        ],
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
            if !path.starts_with("images/Dockerfile")
                && !path.ends_with(".json")
                && !path.ends_with(".c")
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o755));
            }
        }
        let mut command = Command::new(program);
        command.arg("build").arg("-t").arg(agent.image);
        command
            .arg("--label")
            .arg(format!("{RECIPE_LABEL}={}", agent.recipe_id()));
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
pub fn start_build(state_dir: &Path, engine: &str, agent: &'static AgentImage, fresh: bool) {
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
    let program = crate::addons::engine_program(engine);
    let state_dir = state_dir.to_path_buf();
    let engine = engine.to_string();
    std::thread::spawn(move || {
        let status = match build_image(&program, agent, fresh) {
            Ok(()) => {
                if let Err(e) = note_build(&state_dir, &engine, agent) {
                    eprintln!("{}: note the {} image: {e}", exeat_core::NAME, agent.title);
                }
                BuildStatus {
                    state: BuildState::Ready,
                    error: None,
                }
            }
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
pub fn remove_image(state_dir: &Path, engine: &str, agent: &AgentImage) -> Result<(), String> {
    let program = crate::addons::engine_program(engine);
    // A minute at most (kip#210): the container tool can take a long time to delete an image,
    // or never answer, and the app waits for this reply.
    let mut child = Command::new(&program)
        .args(["image", "rm", agent.image])
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("run {}: {e}", program.display()))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{} didn't finish removing {} within a minute; try again",
                    program.display(),
                    agent.image
                ));
            }
            Err(e) => return Err(format!("wait for {}: {e}", program.display())),
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("run {}: {e}", program.display()))?;
    builds().lock().expect("builds").remove(agent.name);
    if output.status.success() {
        let _ = fs::remove_file(note_path(state_dir, engine, agent));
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
    fn an_image_from_an_older_recipe_is_outdated_until_rebuilt() {
        let state = std::env::temp_dir().join(format!("exeat-toolimages-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let claude = agent("claude").unwrap();
        // What a Mac that added Claude Code before the relay has: an image
        // with no label, and no note.
        assert!(claude.outdated(&state, "container", "[{\"Labels\":{}}]"));
        // The label alone is enough,
        let labelled = format!("{{\"{RECIPE_LABEL}\":\"{}\"}}", claude.recipe_id());
        assert!(!claude.outdated(&state, "container", &labelled));
        // and so is exeat's own note, for the engine that built it only.
        note_build(&state, "container", claude).unwrap();
        assert!(!claude.outdated(&state, "container", "[]"));
        assert!(claude.outdated(&state, "docker", "[]"));
        // A note about an older recipe is not.
        fs::write(note_path(&state, "container", claude), "older").unwrap();
        assert!(claude.outdated(&state, "container", "[]"));
        let _ = fs::remove_dir_all(&state);
    }

    /// Every agent image gets Python 3 with pip and venv and the other basics from one
    /// script, and the packaged copies match the repository's (receipt test, Dec 22).
    #[test]
    fn every_agent_image_has_the_base_packages_and_matches_the_repo() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for agent in AGENTS {
            assert!(
                agent
                    .files
                    .iter()
                    .any(|(p, _)| *p == "images/base-packages.sh"),
                "{} has no base packages",
                agent.name
            );
            let dockerfile = agent
                .files
                .iter()
                .find(|(p, _)| *p == agent.dockerfile)
                .unwrap()
                .1;
            assert!(
                dockerfile.contains("RUN sh /tmp/base-packages.sh"),
                "{}",
                agent.name
            );
            for (path, text) in agent.files {
                let on_disk = std::fs::read_to_string(repo.join(path)).unwrap();
                assert_eq!(&on_disk, text, "{path} differs from the packaged copy");
            }
        }
        let tools = std::fs::read_to_string(repo.join("images/Dockerfile.tools")).unwrap();
        assert!(tools.contains("RUN sh /tmp/base-packages.sh"));
        let base = std::fs::read_to_string(repo.join("images/base-packages.sh")).unwrap();
        for package in [
            "python3-pip",
            "python3-venv",
            "python3-pytest",
            "python-is-python3",
            "jq",
            "ripgrep",
            "sqlite3",
            "poppler-utils",
        ] {
            assert!(base.contains(package), "{package}");
        }
    }

    #[test]
    fn recipe_ids_follow_the_packaged_files() {
        let ids: std::collections::HashSet<String> =
            AGENTS.iter().map(AgentImage::recipe_id).collect();
        assert_eq!(ids.len(), AGENTS.len());
        let claude = *agent("claude").unwrap();
        let without_relay = AgentImage {
            files: &claude.files[..2],
            ..claude
        };
        assert_ne!(claude.recipe_id(), without_relay.recipe_id());
    }

    #[cfg(unix)]
    #[test]
    fn a_build_is_labelled_with_its_recipe() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("exeat-build-label-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let engine = dir.join("engine");
        fs::write(
            &engine,
            format!("#!/bin/sh\necho \"$@\" > {}/argv\n", dir.display()),
        )
        .unwrap();
        fs::set_permissions(&engine, fs::Permissions::from_mode(0o755)).unwrap();
        let grok = agent("grok").unwrap();
        build_image(&engine, grok, true).unwrap();
        let argv = fs::read_to_string(dir.join("argv")).unwrap();
        assert!(
            argv.contains(&format!("--label {RECIPE_LABEL}={}", grok.recipe_id())),
            "{argv}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_code_comes_first_then_grok_build() {
        assert_eq!(AGENTS[0].name, "claude");
        assert_eq!(AGENTS[1].name, "grok");
        assert_eq!(agent("claude-code").unwrap().name, "claude");
    }
}
