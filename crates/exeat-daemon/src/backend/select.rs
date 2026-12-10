//! Which container engine the daemon uses.
//!
//! On macOS 26 or later, Apple silicon, with `container` installed and
//! its API server answering, Apple container is the default.
//! Docker is the default on Linux and the fallback everywhere else.

use anyhow::{anyhow, Result};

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
    if facts.docker_ok {
        return Ok(Choice {
            backend: ChosenBackend::Docker,
            reason: format!("docker is available ({})", facts.apple_gap()),
        });
    }
    if facts.apple_runtime() {
        return Err(anyhow!(
            "Apple container is installed but the pf anchor is not active, and Docker is not available. The weaker lockdown is not the default. Run `sudo exeat setup-firewall`, or install Docker. {}",
            install_hint()
        ));
    }
    Err(anyhow!("no container engine is usable. {}", install_hint()))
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

pub fn current_facts() -> Facts {
    let bin = crate::backend::apple::container_bin();
    let apple_cli = std::process::Command::new(&bin)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    let apple_status_ok = apple_cli && apple_service_ok(&bin);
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
        os: if cfg!(target_os = "macos") {
            "macos".into()
        } else {
            "linux".into()
        },
        arch: std::env::consts::ARCH.into(),
        macos_major: macos_product_major(),
        apple_cli,
        apple_status_ok,
        docker_ok,
        pf_anchor_ok: cfg!(target_os = "macos") && crate::pf::anchor_active(),
    }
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
    fn linux_and_a_mac_without_container_use_docker() {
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
        let mut mac_no_cli = mac();
        mac_no_cli.apple_cli = false;
        mac_no_cli.apple_status_ok = false;
        let choice = choose(None, &mac_no_cli).unwrap();
        assert_eq!(choice.backend, ChosenBackend::Docker);
        assert!(choice.reason.contains("not on PATH"));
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
        let choice = choose(None, &facts).unwrap();
        assert_eq!(choice.backend, ChosenBackend::Docker);
        assert!(choice.reason.contains("setup-firewall"));
        facts.docker_ok = false;
        let err = choose(None, &facts).unwrap_err();
        assert!(err.to_string().contains("weaker lockdown"));
        let forced = choose(Some("apple"), &mac_without_pf()).unwrap();
        assert_eq!(forced.backend, ChosenBackend::Apple);
        assert!(forced.reason.contains("WITHOUT the pf anchor"));
    }

    fn mac_without_pf() -> Facts {
        let mut facts = mac();
        facts.pf_anchor_ok = false;
        facts
    }
}
