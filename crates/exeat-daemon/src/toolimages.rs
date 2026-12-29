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
    /// Its package on npm, or nothing for one with an installer of its own.
    pub npm: Option<&'static str>,
    /// Every file the Dockerfile copies, by its path in the build context.
    pub files: &'static [(&'static str, &'static str)],
}

/// The image label that holds the recipe's id.
pub const RECIPE_LABEL: &str = "dev.exeat.recipe";

impl AgentImage {
    /// The program the image runs, which is also what answers `--version`.
    pub fn command(&self) -> &'static str {
        self.name
    }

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

/// Rust and a C compiler: a coding agent builds and tests what it changes.
const RUST: (&str, &str) = (
    "images/rust.sh",
    include_str!("../assets/agent-images/images/rust.sh"),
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
        npm: Some("@anthropic-ai/claude-code"),
        files: &[
            (
                "images/Dockerfile.claude",
                include_str!("../assets/agent-images/images/Dockerfile.claude"),
            ),
            ENTRYPOINT,
            BASE_PACKAGES,
            RUST,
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
        npm: Some("@xai-official/grok"),
        files: &[
            (
                "images/Dockerfile.grok",
                include_str!("../assets/agent-images/images/Dockerfile.grok"),
            ),
            ENTRYPOINT,
            BASE_PACKAGES,
            RUST,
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
        npm: Some("@openai/codex"),
        files: &[
            (
                "images/Dockerfile.codex",
                include_str!("../assets/agent-images/images/Dockerfile.codex"),
            ),
            ENTRYPOINT,
            BASE_PACKAGES,
            RUST,
        ],
    },
    AgentImage {
        name: "agy",
        title: "Antigravity",
        description: "Google's coding agent. Signs in with a Gemini API key or a Google account subscription.",
        image: "exeat-agy:local",
        dockerfile: "images/Dockerfile.agy",
        npm: None,
        files: &[
            (
                "images/Dockerfile.agy",
                include_str!("../assets/agent-images/images/Dockerfile.agy"),
            ),
            ENTRYPOINT,
            BASE_PACKAGES,
            RUST,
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
/// `version` is the release to install, and makes the build skip a cached
/// layer that holds another one; without it, the newest.
pub fn build_image(
    program: &Path,
    agent: &AgentImage,
    fresh: bool,
    version: Option<&str>,
) -> Result<(), String> {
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
        if let Some(version) = version {
            command
                .arg("--build-arg")
                .arg(format!("AGENT_VERSION={version}"));
        }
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
    if !claim(agent) {
        return;
    }
    let state_dir = state_dir.to_path_buf();
    let engine = engine.to_string();
    std::thread::spawn(move || {
        // The newest version by name, so a cached layer can't bring back an older one.
        let version = crate::toolupdates::latest_agent(agent).ok();
        build(&state_dir, &engine, agent, fresh, version.as_deref());
    });
}

/// Updates the image to `version` and waits for it. `false` when it couldn't be built, or
/// when a build of it is already running.
pub fn update_to(
    state_dir: &Path,
    engine: &str,
    agent: &'static AgentImage,
    version: &str,
) -> bool {
    claim(agent) && build(state_dir, engine, agent, false, Some(version))
}

/// Marks the agent as building, unless it already is.
fn claim(agent: &AgentImage) -> bool {
    let mut map = builds().lock().expect("builds");
    if map
        .get(agent.name)
        .is_some_and(|s| s.state == BuildState::Building)
    {
        return false;
    }
    map.insert(
        agent.name.to_string(),
        BuildStatus {
            state: BuildState::Building,
            error: None,
        },
    );
    true
}

fn build(
    state_dir: &Path,
    engine: &str,
    agent: &AgentImage,
    fresh: bool,
    version: Option<&str>,
) -> bool {
    let program = crate::addons::engine_program(engine);
    let status = match build_image(&program, agent, fresh, version) {
        Ok(()) => {
            if let Err(e) = note_build(state_dir, engine, agent) {
                eprintln!("{}: note the {} image: {e}", exeat_core::NAME, agent.title);
            }
            crate::toolupdates::built(
                state_dir,
                engine,
                agent.name,
                agent.image,
                &[agent.command(), "--version"],
                // What npm was asked for is what it installed.
                version.filter(|_| agent.npm.is_some()),
            );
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
    let ok = status.state == BuildState::Ready;
    builds()
        .lock()
        .expect("builds")
        .insert(agent.name.to_string(), status);
    ok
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
        crate::toolupdates::forget(state_dir, engine, agent.name);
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
        assert!(
            tools.contains(" gh git "),
            "gh, for a connected GitHub (#98)"
        );
        for part in [
            " gcc g++ libc6-dev make pkg-config ",
            "--component clippy --component rustfmt --default-toolchain stable",
        ] {
            assert!(tools.contains(part), "Rust and its linker (#102): {part}");
        }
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
        build_image(&engine, grok, true, Some("0.3.11")).unwrap();
        let argv = fs::read_to_string(dir.join("argv")).unwrap();
        assert!(
            argv.contains(&format!("--label {RECIPE_LABEL}={}", grok.recipe_id())),
            "{argv}"
        );
        assert!(argv.contains("--build-arg AGENT_VERSION=0.3.11"), "{argv}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An update names its version, or a cached layer would answer with the old one, and a
    /// tool that can't start fails its build, or it would replace one that works.
    #[test]
    fn every_agent_image_takes_a_version_and_tries_its_tool() {
        for agent in AGENTS {
            let dockerfile = agent.files[0].1;
            let arg = dockerfile.find("ARG AGENT_VERSION=").expect(agent.name);
            let used = dockerfile.find("${AGENT_VERSION}").expect(agent.name);
            assert!(arg < used, "{}", agent.name);
            assert!(
                dockerfile.contains(&format!("{} --version", agent.command())),
                "{}",
                agent.name
            );
            if let Some(package) = agent.npm {
                assert!(dockerfile.contains(&format!("{package}@${{AGENT_VERSION}}")));
            }
        }
    }

    #[test]
    fn claude_code_comes_first_then_grok_build() {
        assert_eq!(AGENTS[0].name, "claude");
        assert_eq!(AGENTS[1].name, "grok");
        assert_eq!(agent("claude-code").unwrap().name, "claude");
    }
}
