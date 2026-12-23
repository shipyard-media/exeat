//! Which container engine the daemon uses.
//!
//! A Mac uses Apple container (macOS 26 or later, Apple silicon, with
//! `container` installed, its API server answering, and the pf anchor
//! active). When something is missing the daemon says what and stops: it
//! never picks Docker by itself there. Docker on a Mac is a choice, made with
//! `--backend docker` or `EXEAT_BACKEND=docker`. Linux uses Docker.

use anyhow::{anyhow, Result};
use serde::Serialize;
use std::path::Path;

pub const APPLE_RELEASES: &str = "https://github.com/apple/container/releases/latest";
pub const DESIGNED_AGAINST: &str =
    "apple/container 1.7.1 (command reference on that tag; main branch docs as of 2026-12-10)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChosenBackend {
    Apple,
    Docker,
}

impl ChosenBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            ChosenBackend::Apple => "apple",
            ChosenBackend::Docker => "docker",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub backend: ChosenBackend,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Facts {
    pub os: String,
    pub arch: String,
    pub macos_major: u32,
    pub apple_cli: bool,
    pub apple_status_ok: bool,
    pub docker_ok: bool,
    /// The macOS pf anchor from `sudo exeat setup-firewall` is loaded.
    pub pf_anchor_ok: bool,
}

pub fn choose(explicit: Option<&str>, facts: &Facts) -> Result<Choice> {
    if let Some(value) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return match value {
            "apple" | "container" => {
                if !facts.apple_runtime() {
                    Err(anyhow!(
                        "apple container was requested but is not usable ({}). {}",
                        facts.apple_gap(),
                        install_hint()
                    ))
                } else if facts.pf_anchor_ok {
                    Ok(Choice {
                        backend: ChosenBackend::Apple,
                        reason:
                            "EXEAT_BACKEND requested apple container and the pf anchor is active"
                                .into(),
                    })
                } else {
                    Ok(Choice {
                        backend: ChosenBackend::Apple,
                        reason: "EXEAT_BACKEND requested apple container WITHOUT the pf anchor. The bridge and public TCP are not blocked. Run `sudo exeat setup-firewall`.".into(),
                    })
                }
            }
            "docker" | "podman" => Ok(Choice {
                backend: ChosenBackend::Docker,
                reason: format!("EXEAT_BACKEND requested {value}"),
            }),
            other => Err(anyhow!(
                "unknown backend '{other}' (use apple, docker, or podman)"
            )),
        };
    }
    if facts.apple_ready() {
        return Ok(Choice {
            backend: ChosenBackend::Apple,
            reason: "macOS 26+ on Apple silicon, the container service answers, and the pf anchor is active".into(),
        });
    }
    if facts.os == "macos" {
        let hint = if facts.apple_cli {
            String::new()
        } else {
            format!(" {}", install_hint())
        };
        return Err(anyhow!(
            "Apple container cannot run sandboxes on this Mac yet: {}.{hint} To use Docker instead, choose it with `--backend docker` or EXEAT_BACKEND=docker.",
            facts.apple_gap()
        ));
    }
    if facts.docker_ok {
        return Ok(Choice {
            backend: ChosenBackend::Docker,
            reason: "docker is available".into(),
        });
    }
    Err(anyhow!(
        "no container engine is usable. Install Docker or Podman and start it."
    ))
}

impl Facts {
    pub fn apple_runtime(&self) -> bool {
        self.os == "macos"
            && self.arch == "aarch64"
            && self.macos_major >= 26
            && self.apple_cli
            && self.apple_status_ok
    }

    pub fn apple_ready(&self) -> bool {
        self.apple_runtime() && self.pf_anchor_ok
    }

    pub fn apple_gap(&self) -> String {
        if self.os != "macos" {
            return "this host is not macOS".into();
        }
        if self.arch != "aarch64" {
            return "Apple container requires Apple silicon".into();
        }
        if self.macos_major < 26 {
            return format!("macOS {} is older than 26", self.macos_major);
        }
        if !self.apple_cli {
            return "the container CLI is not on PATH".into();
        }
        if !self.apple_status_ok {
            return "the container API server did not answer (`container system status` and `container list` failed); run `container system start`".into();
        }
        if !self.pf_anchor_ok {
            return "the pf anchor is not active; run `sudo exeat setup-firewall`".into();
        }
        "apple container is ready".into()
    }
}

/// [`Facts`] for Apple container alone. Runs no Docker command, so
/// `docker_ok` is always false: for a daemon told to use Apple container,
/// and for [`engine_report`].
pub fn apple_facts() -> Facts {
    let bin = crate::backend::apple::container_bin();
    let apple_cli = std::process::Command::new(&bin)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    let apple_status_ok = apple_cli && apple_service_ok(&bin);
    Facts {
        os: if cfg!(target_os = "macos") {
            "macos".into()
        } else {
            "linux".into()
        },
        arch: std::env::consts::ARCH.into(),
        macos_major: macos_product_major(),
        apple_cli,
        apple_status_ok,
        docker_ok: false,
        pf_anchor_ok: cfg!(target_os = "macos") && crate::pf::anchor_active(),
    }
}

/// [`Facts`] for this host. Docker is looked for only off macOS, where it can
/// be picked without being asked for.
pub fn current_facts() -> Facts {
    if cfg!(target_os = "macos") {
        return apple_facts();
    }
    let docker_ok = std::process::Command::new("docker")
        .arg("info")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
        || std::process::Command::new("sudo")
            .args(["-n", "docker", "info"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
    Facts {
        docker_ok,
        ..apple_facts()
    }
}

/// The first thing that keeps Apple container from running a sandbox here,
/// in the order a person fixes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    /// Not Apple silicon, or macOS older than 26.
    Unsupported,
    NotInstalled,
    NotRunning,
    /// The pf anchor is not in force, so sandboxes are refused.
    Unprotected,
    Ready,
}

/// What `exeat engine` prints: whether Apple container can run a sandbox on
/// this Mac, without a daemon. An app that only ever uses Apple container
/// asks this to say what is missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EngineReport {
    pub name: &'static str,
    pub state: EngineState,
    pub detail: String,
    pub arch: String,
    pub macos_major: u32,
    pub install_url: &'static str,
}

/// Pure. `refused` is why the last daemon start refused Apple container, if
/// that still stands ([`standing_refusal`]).
pub fn engine_report(facts: &Facts, refused: Option<&str>) -> EngineReport {
    let state = if facts.os != "macos" || facts.arch != "aarch64" || facts.macos_major < 26 {
        EngineState::Unsupported
    } else if !facts.apple_cli {
        EngineState::NotInstalled
    } else if !facts.apple_status_ok {
        EngineState::NotRunning
    } else if !facts.pf_anchor_ok || refused.is_some() {
        EngineState::Unprotected
    } else {
        EngineState::Ready
    };
    let detail = match refused {
        Some(why) if state == EngineState::Unprotected && facts.pf_anchor_ok => why.to_string(),
        _ => facts.apple_gap(),
    };
    EngineReport {
        name: "apple",
        state,
        detail,
        arch: facts.arch.clone(),
        macos_major: facts.macos_major,
        install_url: APPLE_RELEASES,
    }
}

const REFUSAL_FILE: &str = "apple-refused";

/// Keep why a daemon start refused Apple container. Some reasons show only
/// while the sandbox bridge is up (it has another name than the one the
/// firewall protects), and the bridge goes away with the daemon.
pub fn note_refusal(state_dir: &Path, why: &str) {
    let _ = std::fs::write(state_dir.join(REFUSAL_FILE), why);
}

pub fn clear_refusal(state_dir: &Path) {
    let _ = std::fs::remove_file(state_dir.join(REFUSAL_FILE));
}

/// The kept refusal, unless `setup-firewall` ran after it (`pf_status` is
/// the file setup writes).
pub fn standing_refusal(state_dir: &Path, pf_status: &Path) -> Option<String> {
    let path = state_dir.join(REFUSAL_FILE);
    let modified = |path: &Path| {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
    };
    let refused = modified(&path)?;
    if modified(pf_status).is_some_and(|setup| setup > refused) {
        return None;
    }
    std::fs::read_to_string(&path).ok()
}

/// The user's container API server answers. `container system status`
/// first asks launchd about the apiserver in the caller's session domain:
/// `gui/<uid>` from a login session, but `user/<uid>` from a process whose
/// launchd session is Background, which a daemonized tmux server is. The
/// apiserver is registered only in `gui/<uid>`, so from tmux `status` says
/// "unregistered" and exits 1 while every other command still reaches the
/// server over XPC. `container list --all --quiet` talks to the server
/// itself, so it is the fallback that decides.
pub fn apple_service_ok(bin: impl AsRef<std::ffi::OsStr>) -> bool {
    let quiet = |args: &[&str]| {
        std::process::Command::new(bin.as_ref())
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    };
    quiet(&["system", "status"]) || quiet(&["list", "--all", "--quiet"])
}

fn macos_product_major() -> u32 {
    if !cfg!(target_os = "macos") {
        return 0;
    }
    let output = std::process::Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok();
    output
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| {
            text.trim()
                .split('.')
                .next()
                .and_then(|part| part.parse().ok())
        })
        .unwrap_or(0)
}

pub fn install_hint() -> String {
    format!(
        "Install the signed package from {APPLE_RELEASES} or run `brew install container`, then `container system start`. Homebrew also needs `container system kernel set --recommended` before the first run."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac() -> Facts {
        Facts {
            os: "macos".into(),
            arch: "aarch64".into(),
            macos_major: 27,
            apple_cli: true,
            apple_status_ok: true,
            docker_ok: true,
            pf_anchor_ok: true,
        }
    }

    #[test]
    fn macos_prefers_apple_container_when_it_is_up() {
        let choice = choose(None, &mac()).unwrap();
        assert_eq!(choice.backend, ChosenBackend::Apple);
        assert!(choice.reason.contains("container service answers"));
    }

    #[test]
    fn linux_uses_docker_and_a_mac_never_picks_it() {
        let linux = Facts {
            os: "linux".into(),
            arch: "x86_64".into(),
            macos_major: 0,
            apple_cli: false,
            apple_status_ok: false,
            docker_ok: true,
            pf_anchor_ok: false,
        };
        assert_eq!(choose(None, &linux).unwrap().backend, ChosenBackend::Docker);
        let mut no_engine = linux.clone();
        no_engine.docker_ok = false;
        let err = choose(None, &no_engine).unwrap_err().to_string();
        assert!(err.contains("Install Docker"), "{err}");

        // Docker is up on this Mac, and still isn't used unless asked for.
        let mut mac_no_cli = mac();
        mac_no_cli.apple_cli = false;
        mac_no_cli.apple_status_ok = false;
        let err = choose(None, &mac_no_cli).unwrap_err().to_string();
        assert!(err.contains("not on PATH"), "{err}");
        assert!(err.contains(APPLE_RELEASES), "{err}");
        assert!(err.contains("--backend docker"), "{err}");
        let mut old = mac();
        old.macos_major = 15;
        assert!(choose(None, &old).is_err());
        assert_eq!(
            choose(Some("docker"), &mac_no_cli).unwrap().backend,
            ChosenBackend::Docker
        );
    }

    #[test]
    fn explicit_backend_overrides_and_a_missing_cli_is_an_error() {
        assert_eq!(
            choose(Some("docker"), &mac()).unwrap().backend,
            ChosenBackend::Docker
        );
        let mut down = mac();
        down.apple_status_ok = false;
        let err = choose(Some("apple"), &down).unwrap_err();
        assert!(err.to_string().contains("container system start"));
        assert!(err.to_string().contains(APPLE_RELEASES));
    }

    #[test]
    fn apple_without_the_pf_anchor_is_not_the_default() {
        let mut facts = mac();
        facts.pf_anchor_ok = false;
        let err = choose(None, &facts).unwrap_err().to_string();
        assert!(err.contains("setup-firewall"), "{err}");
        assert!(!err.contains(APPLE_RELEASES), "it is installed: {err}");
        let forced = choose(Some("apple"), &mac_without_pf()).unwrap();
        assert_eq!(forced.backend, ChosenBackend::Apple);
        assert!(forced.reason.contains("WITHOUT the pf anchor"));
    }

    #[test]
    fn the_engine_report_names_the_first_thing_missing() {
        let state = |facts: &Facts| engine_report(facts, None).state;
        assert_eq!(state(&mac()), EngineState::Ready);
        assert_eq!(state(&mac_without_pf()), EngineState::Unprotected);
        let mut facts = mac_without_pf();
        facts.apple_status_ok = false;
        assert_eq!(state(&facts), EngineState::NotRunning);
        facts.apple_cli = false;
        assert_eq!(state(&facts), EngineState::NotInstalled);
        facts.macos_major = 15;
        let old = engine_report(&facts, Some("kept from before"));
        assert_eq!(old.state, EngineState::Unsupported);
        assert!(old.detail.contains("older than 26"), "{}", old.detail);
        let mut intel = mac();
        intel.arch = "x86_64".into();
        assert_eq!(state(&intel), EngineState::Unsupported);

        let refused = engine_report(&mac(), Some("the bridge is now bridge101"));
        assert_eq!(refused.state, EngineState::Unprotected);
        assert_eq!(refused.detail, "the bridge is now bridge101");
        let json = serde_json::to_value(&refused).unwrap();
        assert_eq!(json["state"], "unprotected");
        assert_eq!(json["name"], "apple");
        assert_eq!(json["install_url"], APPLE_RELEASES);
    }

    #[test]
    fn a_refusal_stands_until_setup_runs_or_a_start_works() {
        let dir = std::env::temp_dir().join(format!("exeat-refusal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let status = dir.join("pf.status");
        assert_eq!(standing_refusal(&dir, &status), None);
        std::fs::write(&status, "active").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&status)
            .unwrap()
            .set_modified(old)
            .unwrap();
        note_refusal(&dir, "moved");
        assert_eq!(standing_refusal(&dir, &status).as_deref(), Some("moved"));
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&status)
            .unwrap()
            .set_modified(later)
            .unwrap();
        assert_eq!(standing_refusal(&dir, &status), None);
        clear_refusal(&dir);
        assert_eq!(standing_refusal(&dir, &dir.join("none")), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn mac_without_pf() -> Facts {
        let mut facts = mac();
        facts.pf_anchor_ok = false;
        facts
    }
}
