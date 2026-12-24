//! First-run checks and the files `exeat init` writes.
//!
//! `assess` is pure so tests can cover every failure without Docker.

use anyhow::{Context, Result};
use exeat_core::NAME;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const CLAUDE_POLICY: &str = include_str!("../assets/policies/claude.yaml");
pub const CODEX_POLICY: &str = include_str!("../assets/policies/codex.yaml");
pub const DEFAULT_POLICY: &str = include_str!("../assets/policies/default.yaml");
pub const OLLAMA_POLICY: &str = include_str!("../assets/policies/ollama.yaml");
pub const GROK_POLICY: &str = include_str!("../assets/policies/grok.yaml");
pub const AGY_POLICY: &str = include_str!("../assets/policies/agy.yaml");

/// Each policy `init` writes, and the SHA-256 of every version of it exeat has shipped. A
/// copy on disk that is one of those versions was never edited, so an update may replace it
/// with the current one (#55); an edited copy is always kept. When a shipped policy changes,
/// add its new hash here (a test checks that the current one is listed).
const SHIPPED_POLICIES: &[(&str, &str, &[&str])] = &[
    (
        "claude.yaml",
        CLAUDE_POLICY,
        &[
            "2779f5eb3a1300b592aaada015fb32b39723f8e89bcbe9596bbf699d603b9899",
            "2cfe6800de986df79315e06a89f3a4b29df14fc4e197a44ba2c122297010c1bc",
            "3002181830c5e69456fa123dab8fb0f3ba4f0fc6ef399fb9ebfb96566781cb11",
            "3ffa5e23d36cf93cb7f2e30066cd8e79a9ebfc7aa527a103c9c2d35b6535e6fd",
            "5e564879d791d2be9d7aeb3f7d965a3c325db881c0cb63f1cb1f289ab0b0ad56",
            "610262a4f5da47980157b11a0fa8ce7f9f09c399d96ff0dbc3e243fe75b2098a",
            "65e51f40c5138797aea24a4bfc0329ebad21f62218dc25e45b8299f3bcf30333",
            "68d1c3bf40b0007a47e6840adc4cb50fc7449a3f73a04aa1c8fcde6720b46750",
            "9e8d6d715ffa869c98e20853e93d17ae4e0fc4cde2388497a1413d7832f08087",
            "a6117a4cd9affa80aa1eebbc2706afcd3e912f53961377b4eab55cad44058350",
            "ce57368905fcf4725dea931c8269f6c5b24f690014c22b0a61f77ff6b9ed8082",
            "f7822a9e9b426a3e4cac1095d06766e9190ac97041e7d49c2c07e7133403c888",
        ],
    ),
    (
        "codex.yaml",
        CODEX_POLICY,
        &[
            "2996eeaac71ebfe0df0397cbe0cc76668982f00916bc455e34b83e6c558309d8",
            "2d0616708966a1c56a9f354ad128a70fa56595eea6bee65a463a9a29b2ffce7f",
            "6065676190ac285cbee885bcc69da4f0ed260405fc2179ff3332e39c64bb4015",
            "686fe0946c80be6e0d0cf36fb8d07192eb4fd3f4bb5fe3071d72061539078407",
            "748feb03fe9d0dea3c2ecf3533941082d6a590454a924cbf3e389be93aca0e81",
            "91eb16e0f803c46803dbee778edf201c789f6ac684bcfbe0f1bc9fe694876f35",
            "a9a73912cd9be45149e16beb534632715a5ffb6b0e3e456237de9090d7ee0792",
            "c1b3efa328d8226f696f4a1efb2dd50d3aecdad54ac18e119f18df804511273c",
            "d5b423ffc64ac14feea2da770d31fac02a887d5cb365445d7d00a89d0e7785b1",
            "f310655a4f3ba83d9ccbd173471026329b321a094764771a69c77e67999d0d74",
        ],
    ),
    (
        "default.yaml",
        DEFAULT_POLICY,
        &[
            "120928a01434e5430a02327454c7e0379c8db1b8050445617c3e6e0154277723",
            "282ecc8a0d2eea50c6ce5ae91639210951133159298b915640434955982f9fa3",
            "a52ee56e8c0a44c82a2b31d9953f43655ad6f792704b475ed99b93fe90d38aa3",
        ],
    ),
    (
        "ollama.yaml",
        OLLAMA_POLICY,
        &[
            "02af705990902cf6053634807367bdb2370225693da0888decc3d32915ba3c8b",
            "079210d83694265aee59d147c278b24049ebb3606e47011524fa46deec04c59e",
            "0f7d42b4280c18063da956673753943849147dd649e4aa86dc1484817b53b7e7",
            "20b1774431b96c2d6f3a509d98c1df42071a3115f2ba6447b6770ae3054028b9",
            "239ea7a3df0ad19c40d0698d87ac19fec15084ada7795a14261f38d575ed82aa",
            "7d94c48c5cc274a0fbe05514ef1136d1e9b406066fe843d3425fbc5c8356a1f9",
            "f6353c8f46fca5dc4e1598958c1d7c710d1a16fe8ceae1bf843eb665a3d07a1f",
        ],
    ),
    (
        "grok.yaml",
        GROK_POLICY,
        &[
            "2c625fb2727bd8ca365bc55aba38504ddd9ac27e2612c1ce4667e7c137f578f2",
            "2e26cc1938c4a593dd652d3b29a42e3c8e98e9cd8c78797d9a5898f759fb2e56",
            "2e4e0348f69331ee92ec58bc4c6487b8e330880252e703e88b50ff212970333c",
            "62f142a34c3c72b034c73205e708c616c2026d4bf0003a22b316614304644494",
            "c3c60c592df6d67edc51c6df501855aa811e6d10d0ced2f906f6b31bf5d15e89",
            "fa5cb9ec4be51d2da3aa669e0b801f6316c1e6fb61a40cb3865575250e7b741d",
        ],
    ),
    (
        "agy.yaml",
        AGY_POLICY,
        &[
            "13c83b653e3f923806f580c446e2297829825aedc6230cc51ece916ca1e943fc",
            "2ed3cd7f2a9b402bf9e09340902b479a6b2297195d41cb10d9b221bf07dbebb5",
            "890a7ecc2aab83304f66344e5504172b12552754aa27828bf36b1957ed12e71d",
            "9cee18902e4b1c5840b221e13b5fe24f93a19f95fe8a6fff55581347de0504e2",
            "d8984eff26711be801265734d55790aaa600c615efa0c0645d5caea6eb77ae77",
        ],
    ),
];

const SECRETS_TEMPLATE: &str = "\
# Real keys stay in this file. The sandbox only sees a placeholder.
# One KEY=value per line. Keep the mode at 0600.
# `exeat login claude`, `exeat login codex`, `exeat login grok` and
# `exeat login agy` write the API keys below. A local Ollama model needs
# none. `exeat login grok --subscription` keeps its sign-in in
# grok/auth.json beside this file, not here. A leftover
# CLAUDE_CODE_OAUTH_TOKEN from an older install is ignored.
# ANTHROPIC_API_KEY=
# OPENAI_API_KEY=
# XAI_API_KEY=
# Gemini, for agy in the sandbox and for Gemini through egress.
# GEMINI_API_KEY=
# Groq (api.groq.com) and OpenRouter (openrouter.ai) for frontier egress.
# Not written by `exeat login`.
# GROQ_API_KEY=
# OPENROUTER_API_KEY=
# GitHub personal access token, used for read-only GitHub egress when
# the GitHub App connection is not signed in.
# GITHUB_TOKEN=
# Web search through frontier egress. Not written by `exeat login`.
# TAVILY_API_KEY=
# EXA_API_KEY=
# BRAVE_SEARCH_API_KEY=
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
    pub fix: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    /// The engine someone chose: `EXEAT_BACKEND`, or what the running daemon
    /// uses. None leaves the choice to exeat.
    pub chosen: Option<String>,
    pub docker_ok: bool,
    pub docker_detail: String,
    pub podman_ok: bool,
    pub apple_present: bool,
    pub apple_status_ok: bool,
    /// macOS: pflog0 exists (None when not checked).
    pub pflog_present: Option<bool>,
    pub pf_anchor_ok: bool,
    pub pf_anchor_file: bool,
    pub pf_inet6_ok: bool,
    /// Why the anchor is not active, from `exeat_daemon::pf::PfReport::gap`.
    pub pf_gap: String,
    /// `pfctl -nf` on the anchor setup-firewall would write. None off macOS.
    pub pf_syntax: Option<exeat_daemon::pf::SyntaxCheck>,
    /// The same bridge check an apple sandbox start runs. None off macOS or
    /// without Apple container.
    pub bridge: Option<exeat_daemon::pf::BridgeCheck>,
    pub ip_forwarding: bool,
    pub ip6_forwarding: bool,
    pub socket_listening: bool,
    pub os: String,
    pub arch: String,
    pub macos_major: u32,
    pub state_dir_exists: bool,
    pub state_dir_mode: u32,
    pub secrets_exists: bool,
    pub secrets_mode: u32,
    pub secrets_has_assignment: bool,
    /// A leftover Claude consumer OAuth token (`CLAUDE_CODE_OAUTH_TOKEN`)
    /// is set. It is ignored; names only, values are not read.
    pub claude_subscription: bool,
    /// An Anthropic API key (`ANTHROPIC_API_KEY`) is set.
    pub anthropic_key: bool,
    pub policy_claude: bool,
    pub policy_codex: bool,
    pub socket_exists: bool,
    pub socket_mode: u32,
    pub daemon_reachable: bool,
    pub net_mode: Option<String>,
    pub claude_image: bool,
    pub codex_image: bool,
    pub images_checked: bool,
}

impl Snapshot {
    pub fn unavailable() -> Self {
        Self {
            chosen: None,
            docker_ok: false,
            docker_detail: String::new(),
            podman_ok: false,
            apple_present: false,
            apple_status_ok: false,
            pflog_present: None,
            pf_anchor_ok: false,
            pf_anchor_file: false,
            pf_inet6_ok: false,
            pf_gap: String::new(),
            pf_syntax: None,
            bridge: None,
            ip_forwarding: false,
            ip6_forwarding: false,
            socket_listening: false,
            os: "linux".into(),
            arch: "x86_64".into(),
            macos_major: 0,
            state_dir_exists: false,
            state_dir_mode: 0,
            secrets_exists: false,
            secrets_mode: 0,
            secrets_has_assignment: false,
            claude_subscription: false,
            anthropic_key: false,
            policy_claude: false,
            policy_codex: false,
            socket_exists: false,
            socket_mode: 0,
            daemon_reachable: false,
            net_mode: None,
            claude_image: false,
            codex_image: false,
            images_checked: false,
        }
    }
}

fn facts_of(snapshot: &Snapshot) -> exeat_daemon::Facts {
    exeat_daemon::Facts {
        os: snapshot.os.clone(),
        arch: snapshot.arch.clone(),
        macos_major: snapshot.macos_major,
        apple_cli: snapshot.apple_present,
        apple_status_ok: snapshot.apple_status_ok,
        docker_ok: snapshot.docker_ok || snapshot.podman_ok,
        pf_anchor_ok: snapshot.pf_anchor_ok,
    }
}

const APPLE_FIREWALL_OK: &str = "pf anchor exeat is active. It allows the sandbox subnet to reach only the token channel, blocks other host ports and forwarding, and blocks all IPv6 on the sandbox bridge.";

/// macOS 26+ on Apple silicon with the container CLI installed.
fn apple_host(snapshot: &Snapshot) -> bool {
    snapshot.os == "macos"
        && snapshot.arch == "aarch64"
        && snapshot.macos_major >= 26
        && snapshot.apple_present
}

pub fn assess(snapshot: &Snapshot) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut image_tool = "docker";
    let facts = facts_of(snapshot);
    let choice = exeat_daemon::choose(snapshot.chosen.as_deref(), &facts);
    match &choice {
        Ok(choice) if choice.backend == exeat_daemon::ChosenBackend::Docker && !facts.docker_ok => {
            findings.push(Finding {
                name: "engine",
                status: Status::Fail,
                detail: "Docker was chosen, but it is not running".into(),
                fix: Some("Start Docker".into()),
            })
        }
        Ok(choice) => {
            let mut detail = format!("{} — {}", choice.backend.as_str(), choice.reason);
            if choice.backend == exeat_daemon::ChosenBackend::Docker
                && snapshot
                    .docker_detail
                    .to_ascii_lowercase()
                    .contains("docker desktop")
            {
                detail.push_str(" (tcp channel; Docker Desktop 4.25 or newer)");
            }
            findings.push(Finding {
                name: "backend",
                status: Status::Ok,
                detail,
                fix: None,
            });
        }
        Err(err) => findings.push(Finding {
            name: "engine",
            status: Status::Fail,
            detail: err.to_string(),
            fix: None,
        }),
    }
    let docker = choice.is_ok_and(|choice| choice.backend == exeat_daemon::ChosenBackend::Docker);
    if snapshot.os == "macos" && !docker {
        image_tool = "container";
    }
    if apple_host(snapshot) && !docker && facts.apple_ready() {
        findings.push(Finding {
            name: "apple-firewall",
            status: Status::Ok,
            detail: APPLE_FIREWALL_OK.into(),
            fix: None,
        });
    } else if apple_host(snapshot) {
        // The firewall verdict does not depend on whether the container
        // service answered: a broken anchor matters either way, and a good
        // one should say so.
        if !snapshot.apple_status_ok {
            findings.push(Finding {
                name: "apple-service",
                status: Status::Warn,
                detail: "the container CLI is installed but its API server did not answer `container system status` or `container list`, so apple sandboxes cannot start".into(),
                fix: Some("`container system start`".into()),
            });
        }
        if snapshot.pf_anchor_ok {
            findings.push(Finding {
                name: "apple-firewall",
                status: Status::Ok,
                detail: APPLE_FIREWALL_OK.into(),
                fix: None,
            });
        } else {
            let detail = if snapshot.pf_anchor_file && !snapshot.pf_gap.is_empty() {
                format!("apple sandboxes are refused: {}.", snapshot.pf_gap)
            } else {
                "the pf anchor is not active, so apple sandboxes are refused.".to_string()
            };
            findings.push(Finding {
                name: "apple-firewall",
                status: Status::Warn,
                detail,
                fix: Some("`sudo exeat setup-firewall`".into()),
            });
        }
    }
    if snapshot.pf_anchor_ok && snapshot.pflog_present == Some(false) {
        findings.push(Finding {
                    name: "pflog",
                    status: Status::Warn,
                    detail: "pflog0 does not exist, so the drops the exeat anchor logs are not copied to the audit log. Blocking still works.".into(),
                    fix: Some("`sudo exeat setup-firewall` creates pflog0".into()),
                });
    }
    if snapshot.ip_forwarding || snapshot.ip6_forwarding {
        let apple_installed = snapshot.os == "macos" && snapshot.apple_present;
        let (status, detail, fix) = if snapshot.pf_anchor_ok {
            (
                        Status::Ok,
                        "IP forwarding is on. Apple container's network needs it, so this is expected. The exeat anchor keeps sandbox traffic from being forwarded.".to_string(),
                        None,
                    )
        } else if apple_installed {
            (
                        Status::Warn,
                        "IP forwarding is on (Apple container turns it on). Until the pf anchor is active, an Apple container sandbox could route through this Mac. Docker sandboxes are not affected.".to_string(),
                        Some("`sudo exeat setup-firewall`".to_string()),
                    )
        } else {
            (
                Status::Ok,
                "IP forwarding is on. The Docker backend does not use it.".to_string(),
                None,
            )
        };
        findings.push(Finding {
            name: "forwarding",
            status,
            detail,
            fix,
        });
    }
    match &snapshot.bridge {
                Some(exeat_daemon::pf::BridgeCheck::Covered(iface)) => findings.push(Finding {
                    name: "apple-bridge",
                    status: Status::Ok,
                    detail: format!(
                        "{iface} holds 192.168.220.1 and the loaded anchor blocks IPv6 on it"
                    ),
                    fix: None,
                }),
                // No sandbox is up, so there is no bridge to compare. The
                // daemon runs this check again at every apple sandbox start.
                Some(exeat_daemon::pf::BridgeCheck::NoBridge {
                    protected: Some(iface),
                }) => findings.push(Finding {
                    name: "apple-bridge",
                    status: Status::Ok,
                    detail: format!(
                        "no sandbox bridge is up now. The firewall protects {iface}; each apple sandbox start checks that the bridge is still {iface}"
                    ),
                    fix: None,
                }),
                Some(other) => findings.push(Finding {
                    name: "apple-bridge",
                    status: Status::Warn,
                    detail: format!(
                        "apple sandboxes will be refused: {}",
                        other.message()
                    ),
                    fix: Some("`sudo exeat setup-firewall`".into()),
                }),
                None => {}
            }
    match &snapshot.pf_syntax {
        Some(exeat_daemon::pf::SyntaxCheck::Ok) => findings.push(Finding {
            name: "pf-syntax",
            status: Status::Ok,
            detail: "the anchor setup-firewall writes parses with `pfctl -nf`".into(),
            fix: None,
        }),
        Some(exeat_daemon::pf::SyntaxCheck::Skipped(why)) => findings.push(Finding {
            name: "pf-syntax",
            status: Status::Ok,
            detail: format!("pf rule parse check skipped ({why})"),
            fix: None,
        }),
        Some(exeat_daemon::pf::SyntaxCheck::Failed(err)) => findings.push(Finding {
            name: "pf-syntax",
            status: Status::Fail,
            detail: format!("pfctl rejects the anchor setup-firewall would write: {err}"),
            fix: Some("Report this; `exeat setup-firewall --print` shows the rules".into()),
        }),
        None => {}
    }

    if !snapshot.state_dir_exists {
        findings.push(Finding {
            name: "state",
            status: Status::Fail,
            detail: "state directory is missing".into(),
            fix: Some(format!("`{NAME} init` creates it")),
        });
    } else if snapshot.state_dir_mode & 0o077 != 0 {
        findings.push(Finding {
            name: "state",
            status: Status::Warn,
            detail: format!("state directory mode is {:o}", snapshot.state_dir_mode),
            fix: Some("chmod 700 the state directory".into()),
        });
    } else {
        findings.push(Finding {
            name: "state",
            status: Status::Ok,
            detail: "state directory is private".into(),
            fix: None,
        });
    }

    if !snapshot.policy_claude {
        findings.push(Finding {
            name: "policy",
            status: Status::Fail,
            detail: format!("no Claude policy under {}", state_hint()),
            fix: Some(format!(
                "run `{NAME} init`. It writes ~/.{NAME}/policies/claude.yaml and a mode 0600 secrets file"
            )),
        });
    } else {
        let codex = if snapshot.policy_codex {
            "Claude and Codex policies are present"
        } else {
            "Claude policy is present. Codex policy is missing"
        };
        findings.push(Finding {
            name: "policy",
            status: if snapshot.policy_codex {
                Status::Ok
            } else {
                Status::Warn
            },
            detail: codex.into(),
            fix: if snapshot.policy_codex {
                None
            } else {
                Some(format!(
                    "`{NAME} init` writes the missing Codex policy without touching secrets"
                ))
            },
        });
    }

    if !snapshot.secrets_exists {
        findings.push(Finding {
            name: "secrets",
            status: Status::Fail,
            detail: "secrets.env is missing".into(),
            fix: Some(format!(
                "`{NAME} init` creates it. Add ANTHROPIC_API_KEY= or OPENAI_API_KEY=, then chmod 600"
            )),
        });
    } else if snapshot.secrets_mode & 0o077 != 0 {
        findings.push(Finding {
            name: "secrets",
            status: Status::Fail,
            detail: format!("secrets.env mode is {:o}", snapshot.secrets_mode),
            fix: Some(
                "chmod 600 the secrets file. Other users on this machine can read it.".into(),
            ),
        });
    } else if !snapshot.secrets_has_assignment {
        findings.push(Finding {
            name: "secrets",
            status: Status::Warn,
            detail: "secrets.env has no KEY=value line yet".into(),
            fix: Some(
                "A local model needs no key. Add ANTHROPIC_API_KEY= or OPENAI_API_KEY= only for a hosted agent.".into(),
            ),
        });
    } else {
        findings.push(Finding {
            name: "secrets",
            status: Status::Ok,
            detail: "secrets.env is mode 0600 and has an assignment".into(),
            fix: None,
        });
    }
    findings.push(claude_sign_in(snapshot));

    if snapshot.daemon_reachable {
        let mode = snapshot.net_mode.as_deref().unwrap_or("unknown");
        findings.push(Finding {
            name: "daemon",
            status: Status::Ok,
            detail: format!("daemon is up, net mode {mode}"),
            fix: None,
        });
    } else {
        findings.push(Finding {
            name: "daemon",
            status: Status::Warn,
            detail: format!("daemon not running (start with `{NAME} daemon`)"),
            fix: Some(format!(
                "`{NAME} daemon --policy ~/.{NAME}/policies/claude.yaml --secrets ~/.{NAME}/secrets.env`"
            )),
        });
    }

    if snapshot.socket_exists && snapshot.socket_mode & 0o077 != 0 {
        findings.push(Finding {
            name: "socket",
            status: Status::Fail,
            detail: format!("API socket mode is {:o}", snapshot.socket_mode),
            fix: Some(
                "Stop the daemon and start it again. It creates the socket as mode 0600.".into(),
            ),
        });
    } else if snapshot.socket_exists && !snapshot.socket_listening && !snapshot.daemon_reachable {
        findings.push(Finding {
            name: "socket",
            status: Status::Warn,
            detail: "stale socket; nothing is listening".into(),
            fix: Some(
                "Start the daemon again. It removes a leftover socket, and it removes the socket on SIGINT and SIGTERM.".into(),
            ),
        });
    } else if snapshot.socket_exists {
        findings.push(Finding {
            name: "socket",
            status: Status::Ok,
            detail: "API socket is mode 0600".into(),
            fix: None,
        });
    } else if snapshot.daemon_reachable {
        findings.push(Finding {
            name: "socket",
            status: Status::Warn,
            detail: "daemon answered HTTP but the Unix socket file is missing".into(),
            fix: Some(
                "Restart the daemon so it binds the socket under the state directory.".into(),
            ),
        });
    }

    if !snapshot.images_checked {
        findings.push(Finding {
            name: "images",
            status: Status::Warn,
            detail: "agent images were not checked because no engine responded".into(),
            fix: None,
        });
    } else {
        if !snapshot.claude_image {
            findings.push(Finding {
                name: "image claude",
                status: Status::Warn,
                detail: "exeat-claude:local is not built".into(),
                fix: Some(format!(
                    "{image_tool} build -f images/Dockerfile.claude -t exeat-claude:local ."
                )),
            });
        } else {
            findings.push(Finding {
                name: "image claude",
                status: Status::Ok,
                detail: "exeat-claude:local is present".into(),
                fix: None,
            });
        }
        if !snapshot.codex_image {
            findings.push(Finding {
                name: "image codex",
                status: Status::Warn,
                detail: "exeat-codex:local is not built".into(),
                fix: Some(format!(
                    "{image_tool} build -f images/Dockerfile.codex -t exeat-codex:local ."
                )),
            });
        } else {
            findings.push(Finding {
                name: "image codex",
                status: Status::Ok,
                detail: "exeat-codex:local is present".into(),
                fix: None,
            });
        }
    }
    findings
}

pub fn has_failure(findings: &[Finding]) -> bool {
    findings
        .iter()
        .any(|finding| finding.status == Status::Fail)
}

fn state_hint() -> String {
    format!("~/.{NAME}")
}

/// How Claude Code will sign in, from which names are set.
pub fn claude_sign_in(snapshot: &Snapshot) -> Finding {
    let (status, detail, fix) = match (snapshot.claude_subscription, snapshot.anthropic_key) {
        (_, true) => (Status::Ok, "Claude: API key".to_string(), None),
        (true, false) => (
            Status::Warn,
            "Claude: a leftover consumer OAuth token is ignored".to_string(),
            Some("Run `exeat login claude` to store an Anthropic API key. exeat does not proxy Claude.ai OAuth tokens.".to_string()),
        ),
        (false, false) => (
            Status::Warn,
            "Claude: not signed in".to_string(),
            Some("Run `exeat login claude` to store an Anthropic API key, or add ANTHROPIC_API_KEY= to secrets.env.".to_string()),
        ),
    };
    Finding {
        name: "claude",
        status,
        detail,
        fix,
    }
}

pub fn render(findings: &[Finding]) -> String {
    let mut out = String::new();
    for finding in findings {
        let mark = match finding.status {
            Status::Ok => "ok  ",
            Status::Warn => "warn",
            Status::Fail => "fail",
        };
        out.push_str(&format!(
            "{mark}  {:<14} {}\n",
            finding.name, finding.detail
        ));
        if let Some(fix) = &finding.fix {
            out.push_str(&format!("      fix: {fix}\n"));
        }
    }
    out
}

/// `--policy` wins. Otherwise use the Claude policy `init` wrote.
pub fn resolve_policy(
    explicit: Option<&Path>,
    state: &Path,
) -> std::result::Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err("--policy needs a file path".into());
        }
        return Ok(path.to_path_buf());
    }
    let default = state.join("policies").join("claude.yaml");
    if default.is_file() {
        Ok(default)
    } else {
        Err(format!(
            "--policy is required. `{NAME} init` writes {}",
            default.display()
        ))
    }
}

/// `backend` is what the running daemon reported in `/v1/health`; image
/// hints name `container build` for the apple backend.
pub fn explain_run_error(message: &str, agent: Option<&str>, backend: Option<&str>) -> String {
    let mut out = message.trim().to_string();
    let lower = message.to_ascii_lowercase();
    if lower.contains("daemon")
        || lower.contains("endpoint.json")
        || lower.contains("connection refused")
    {
        out.push_str(&format!(
            "\n`{NAME} doctor` checks the daemon, Docker, and the socket."
        ));
    }
    if lower.contains("unknown agent") {
        out.push_str(&format!(
            "\n`{NAME} init` writes the Claude and Codex policies. Start the daemon with ~/.{NAME}/policies/claude.yaml (or codex.yaml)."
        ));
    }
    if lower.contains("unable to find image")
        || lower.contains("no such image")
        || lower.contains("pull access denied")
        || lower.contains("image not found")
        || (lower.contains("notfound") && lower.contains("image"))
        || (lower.contains("failed to fetch") && lower.contains("exeat-"))
    {
        let (file, tag) = if agent == Some("codex") {
            ("images/Dockerfile.codex", "exeat-codex:local")
        } else {
            ("images/Dockerfile.claude", "exeat-claude:local")
        };
        let tool = if matches!(backend, Some("apple") | Some("container")) {
            "container"
        } else {
            "docker"
        };
        out.push_str(&format!(
            "\nFrom the repo: {tool} build -f {file} -t {tag} ."
        ));
    }
    out
}

/// First `exeat run` and `exeat daemon` call this when the Claude policy
/// is not in the state directory yet. An existing secrets file is kept.
/// Every call also brings unedited older copies of the shipped policies up
/// to date (#55).
pub fn ensure_initialized(state: &Path) -> Result<()> {
    if state.join("policies/claude.yaml").is_file() {
        for note in refresh_unedited_policies(&state.join("policies"))? {
            eprintln!("{NAME}: {note}");
        }
        return Ok(());
    }
    let notes = init_state(state)?;
    for note in &notes {
        eprintln!("{NAME}: {note}");
    }
    eprintln!(
        "{NAME}: add a key to {}, then `{NAME} doctor`",
        state.join("secrets.env").display()
    );
    Ok(())
}

pub fn init_state(state: &Path) -> Result<Vec<String>> {
    fs::create_dir_all(state.join("policies")).context("create state directory")?;
    set_mode(state, 0o700)?;
    let mut notes = Vec::new();
    write_missing(
        &state.join("policies/claude.yaml"),
        CLAUDE_POLICY,
        &mut notes,
    )?;
    write_missing(&state.join("policies/codex.yaml"), CODEX_POLICY, &mut notes)?;
    write_missing(
        &state.join("policies/default.yaml"),
        DEFAULT_POLICY,
        &mut notes,
    )?;
    write_missing(
        &state.join("policies/ollama.yaml"),
        OLLAMA_POLICY,
        &mut notes,
    )?;
    write_missing(&state.join("policies/grok.yaml"), GROK_POLICY, &mut notes)?;
    write_missing(&state.join("policies/agy.yaml"), AGY_POLICY, &mut notes)?;
    notes.extend(refresh_unedited_policies(&state.join("policies"))?);
    let secrets = state.join("secrets.env");
    if secrets.exists() {
        notes.push(format!("kept {}", secrets.display()));
    } else {
        fs::write(&secrets, SECRETS_TEMPLATE).context("write secrets.env")?;
        set_mode(&secrets, 0o600)?;
        notes.push(format!("wrote {}", secrets.display()));
    }
    Ok(notes)
}

/// Replaces each shipped policy in `dir` that is an unedited older version with the current
/// one, keeping the old copy beside it as `<name>.previous`. After an update, an old copy and
/// a newer one could define the same host differently, and the daemon wouldn't start (#55).
/// A copy someone edited, or one that is already current, is left alone.
pub fn refresh_unedited_policies(dir: &Path) -> Result<Vec<String>> {
    refresh_policies_in(dir, SHIPPED_POLICIES)
}

fn refresh_policies_in(dir: &Path, table: &[(&str, &str, &[&str])]) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    for (name, current, shipped) in table {
        let path = dir.join(name);
        let Ok(on_disk) = fs::read(&path) else {
            continue;
        };
        let hash = sha256_hex(&on_disk);
        if on_disk == current.as_bytes() || !shipped.contains(&hash.as_str()) {
            continue;
        }
        let previous = dir.join(format!("{name}.previous"));
        fs::write(&previous, &on_disk).with_context(|| format!("write {}", previous.display()))?;
        fs::write(&path, current).with_context(|| format!("write {}", path.display()))?;
        notes.push(format!(
            "updated {} to this version's (it was an unedited older copy; the old one is {})",
            path.display(),
            previous.display()
        ));
    }
    Ok(notes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn write_missing(path: &Path, contents: &str, notes: &mut Vec<String>) -> Result<()> {
    if path.exists() {
        notes.push(format!("kept {}", path.display()));
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents).with_context(|| format!("write {}", path.display()))?;
    notes.push(format!("wrote {}", path.display()));
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {}", path.display()))?;
    }
    let _ = mode;
    Ok(())
}

fn sysctl_is_one(key: &str) -> bool {
    Command::new("sysctl")
        .args(["-n", key])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim() == "1")
        .unwrap_or(false)
}

pub fn collect(state: &Path) -> Snapshot {
    let mut snapshot = Snapshot::unavailable();
    let docker = command_ok("docker", &["info"]);
    snapshot.docker_ok = docker;
    if docker {
        snapshot.docker_detail =
            command_stdout("docker", &["info", "--format", "{{.OperatingSystem}}"]);
        if snapshot.docker_detail.is_empty() {
            snapshot.docker_detail = "docker info succeeded".into();
        }
    }
    snapshot.podman_ok = command_ok("podman", &["info"]);
    let facts = exeat_daemon::current_facts();
    snapshot.os = facts.os;
    snapshot.arch = facts.arch;
    snapshot.macos_major = facts.macos_major;
    snapshot.apple_present = facts.apple_cli;
    snapshot.apple_status_ok = facts.apple_status_ok;
    snapshot.pf_anchor_ok = facts.pf_anchor_ok;
    if snapshot.os == "macos" {
        let report = exeat_daemon::pf::report();
        snapshot.pf_anchor_file = report.anchor_file;
        snapshot.pf_inet6_ok = report.iface.is_some();
        snapshot.pf_gap = report.gap();
        snapshot.pflog_present = Some(exeat_daemon::pf::pflog_present());
        if snapshot.apple_present {
            snapshot.bridge = Some(exeat_daemon::pf::live_bridge_check());
        }
        snapshot.pf_syntax = Some(exeat_daemon::pf::syntax_check(
            &exeat_daemon::pf::current_rules(None),
        ));
    }
    snapshot.ip_forwarding = sysctl_is_one("net.inet.ip.forwarding");
    snapshot.ip6_forwarding = sysctl_is_one("net.inet6.ip6.forwarding");
    if facts.docker_ok {
        snapshot.docker_ok = true;
    }
    if state.is_dir() {
        snapshot.state_dir_exists = true;
        snapshot.state_dir_mode = file_mode(state);
    }
    let secrets = state.join("secrets.env");
    if secrets.is_file() {
        snapshot.secrets_exists = true;
        snapshot.secrets_mode = file_mode(&secrets);
        snapshot.secrets_has_assignment = fs::read_to_string(&secrets)
            .unwrap_or_default()
            .lines()
            .any(|line| {
                let line = line.trim();
                !line.is_empty() && !line.starts_with('#') && line.contains('=')
            });
    }
    let names =
        exeat_daemon::setup::configured_names(&fs::read_to_string(&secrets).unwrap_or_default());
    let set = |name: &str| {
        names.iter().any(|n| n == name)
            || std::env::var(name)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
    };
    snapshot.claude_subscription = [
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_OAUTH_TOKEN",
        "CLAUDE_SUBSCRIPTION",
    ]
    .iter()
    .any(|name| set(name));
    snapshot.anthropic_key = set("ANTHROPIC_API_KEY");
    snapshot.policy_claude = state.join("policies/claude.yaml").is_file();
    snapshot.policy_codex = state.join("policies/codex.yaml").is_file();
    let socket = state.join(exeat_core::brand::socket_file_name());
    if socket.exists() {
        snapshot.socket_exists = true;
        snapshot.socket_mode = file_mode(&socket);
        snapshot.socket_listening = std::os::unix::net::UnixStream::connect(&socket).is_ok();
    }
    if let Some((mode, health_ok)) = read_daemon(state) {
        snapshot.net_mode = mode;
        snapshot.daemon_reachable = health_ok;
    }
    // A Mac uses Docker only when someone chose it.
    snapshot.chosen = std::env::var("EXEAT_BACKEND")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            let running = snapshot.net_mode.as_deref()?;
            (snapshot.daemon_reachable && running != "apple-container").then(|| "docker".into())
        });
    let docker = exeat_daemon::choose(snapshot.chosen.as_deref(), &facts_of(&snapshot))
        .is_ok_and(|choice| choice.backend == exeat_daemon::ChosenBackend::Docker);
    let bin = if snapshot.os == "macos" && !docker {
        snapshot.apple_status_ok.then_some("container")
    } else if snapshot.docker_ok {
        Some("docker")
    } else {
        snapshot.podman_ok.then_some("podman")
    };
    if let Some(bin) = bin {
        snapshot.images_checked = true;
        snapshot.claude_image = command_ok(bin, &["image", "inspect", "exeat-claude:local"]);
        snapshot.codex_image = command_ok(bin, &["image", "inspect", "exeat-codex:local"]);
    }
    snapshot
}

fn read_daemon(state: &Path) -> Option<(Option<String>, bool)> {
    let text = fs::read_to_string(state.join("endpoint.json")).ok()?;
    let endpoint: serde_json::Value = serde_json::from_str(&text).ok()?;
    let mode = endpoint
        .get("net_mode")
        .and_then(|item| item.as_str())
        .map(str::to_string);
    let api = endpoint.get("api").and_then(|item| item.as_str())?;
    let addr = api.trim_start_matches("http://");
    let mut stream =
        std::net::TcpStream::connect_timeout(&addr.parse().ok()?, Duration::from_millis(400))
            .ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    use std::io::{Read, Write};
    let request = format!("GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let text = String::from_utf8_lossy(&response);
    let ok = text.starts_with("HTTP/1.1 2");
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    let health_mode = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("net_mode")
                .and_then(|item| item.as_str())
                .map(str::to_string)
        });
    Some((health_mode.or(mode), ok))
}

fn file_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|meta| meta.permissions().mode() & 0o777)
            .unwrap_or(0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0
    }
}

fn command_ok(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn command_stdout(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #55: every policy exeat writes has its current version listed as shipped.
    #[test]
    fn the_current_version_of_each_shipped_policy_is_listed() {
        for (name, current, shipped) in SHIPPED_POLICIES {
            let hash = sha256_hex(current.as_bytes());
            assert!(
                shipped.contains(&hash.as_str()),
                "add {hash} for {name} to SHIPPED_POLICIES"
            );
        }
    }

    #[test]
    fn an_unedited_old_policy_is_updated_and_an_edited_one_kept() {
        let dir = std::env::temp_dir().join(format!("exeat-refresh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let old = "version: 1\n# old\n";
        let old_hash = sha256_hex(old.as_bytes());
        let table: &[(&str, &str, &[&str])] = &[
            ("a.yaml", "version: 1\n# new\n", &[old_hash.as_str()]),
            ("b.yaml", "version: 1\n# new\n", &[old_hash.as_str()]),
            ("c.yaml", "version: 1\n# new\n", &[old_hash.as_str()]),
        ];
        fs::write(dir.join("a.yaml"), old).unwrap();
        fs::write(dir.join("b.yaml"), "version: 1\n# old, with my own line\n").unwrap();
        fs::write(dir.join("c.yaml"), "version: 1\n# new\n").unwrap();
        let notes = refresh_policies_in(&dir, table).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(
            fs::read_to_string(dir.join("a.yaml")).unwrap(),
            "version: 1\n# new\n"
        );
        assert_eq!(
            fs::read_to_string(dir.join("a.yaml.previous")).unwrap(),
            old
        );
        assert_eq!(
            fs::read_to_string(dir.join("b.yaml")).unwrap(),
            "version: 1\n# old, with my own line\n"
        );
        assert!(!dir.join("b.yaml.previous").exists());
        assert!(!dir.join("c.yaml.previous").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    fn ready() -> Snapshot {
        let mut snapshot = Snapshot::unavailable();
        snapshot.docker_ok = true;
        snapshot.docker_detail = "Docker Desktop".into();
        snapshot.state_dir_exists = true;
        snapshot.state_dir_mode = 0o700;
        snapshot.secrets_exists = true;
        snapshot.secrets_mode = 0o600;
        snapshot.secrets_has_assignment = true;
        snapshot.anthropic_key = true;
        snapshot.policy_claude = true;
        snapshot.policy_codex = true;
        snapshot.socket_exists = true;
        snapshot.socket_mode = 0o600;
        snapshot.daemon_reachable = true;
        snapshot.net_mode = Some("proxy-container".into());
        snapshot.images_checked = true;
        snapshot.claude_image = true;
        snapshot.codex_image = true;
        snapshot
    }

    #[test]
    fn doctor_says_how_claude_signs_in() {
        let mut snapshot = Snapshot::unavailable();
        let detail = |s: &Snapshot| claude_sign_in(s).detail;
        assert_eq!(detail(&snapshot), "Claude: not signed in");
        assert!(matches!(claude_sign_in(&snapshot).status, Status::Warn));
        snapshot.anthropic_key = true;
        assert_eq!(detail(&snapshot), "Claude: API key");
        snapshot.claude_subscription = true;
        assert_eq!(detail(&snapshot), "Claude: API key");
        snapshot.anthropic_key = false;
        assert_eq!(
            detail(&snapshot),
            "Claude: a leftover consumer OAuth token is ignored"
        );
        assert!(matches!(claude_sign_in(&snapshot).status, Status::Warn));
    }

    #[test]
    fn a_private_running_install_passes() {
        let findings = assess(&ready());
        assert!(!has_failure(&findings));
        assert!(findings.iter().all(|finding| finding.status == Status::Ok));
        let text = render(&findings);
        assert!(text.contains("net mode proxy-container"));
    }

    #[test]
    fn macos_selects_apple_container_when_the_anchor_is_active() {
        let mut snapshot = ready();
        snapshot.os = "macos".into();
        snapshot.arch = "aarch64".into();
        snapshot.macos_major = 27;
        snapshot.apple_present = true;
        snapshot.apple_status_ok = true;
        snapshot.pf_anchor_ok = true;
        let findings = assess(&snapshot);
        assert!(findings
            .iter()
            .any(|finding| { finding.name == "backend" && finding.detail.contains("apple") }));
        let anchor = findings
            .iter()
            .find(|finding| finding.name == "apple-firewall")
            .expect("anchor");
        assert_eq!(anchor.status, Status::Ok);
    }

    #[test]
    fn docker_on_a_mac_is_used_only_when_chosen() {
        let mut snapshot = ready();
        snapshot.os = "macos".into();
        snapshot.arch = "aarch64".into();
        snapshot.macos_major = 26;
        snapshot.apple_present = true;
        snapshot.apple_status_ok = true;
        let findings = assess(&snapshot);
        let engine = findings.iter().find(|f| f.name == "engine").unwrap();
        assert_eq!(engine.status, Status::Fail);
        assert!(engine.detail.contains("setup-firewall"), "{engine:?}");
        assert!(!findings.iter().any(|f| f.name == "backend"));

        snapshot.chosen = Some("docker".into());
        let findings = assess(&snapshot);
        assert!(!has_failure(&findings));
        let backend = findings.iter().find(|f| f.name == "backend").unwrap();
        assert!(backend.detail.starts_with("docker"), "{backend:?}");
        snapshot.docker_ok = false;
        assert!(has_failure(&assess(&snapshot)));
    }

    #[test]
    fn a_fresh_install_warns_that_the_daemon_is_not_running() {
        let mut snapshot = ready();
        snapshot.daemon_reachable = false;
        snapshot.socket_exists = false;
        snapshot.socket_listening = false;
        let findings = assess(&snapshot);
        assert!(!has_failure(&findings));
        let daemon = findings
            .iter()
            .find(|finding| finding.name == "daemon")
            .expect("daemon");
        assert_eq!(daemon.status, Status::Warn);
        assert!(daemon.detail.contains("daemon not running"));
    }

    #[test]
    fn a_stale_socket_is_a_warning() {
        let mut snapshot = ready();
        snapshot.daemon_reachable = false;
        snapshot.socket_exists = true;
        snapshot.socket_listening = false;
        snapshot.socket_mode = 0o600;
        let findings = assess(&snapshot);
        assert!(!has_failure(&findings));
        assert!(findings.iter().any(|finding| {
            finding.name == "socket" && finding.detail.contains("stale socket")
        }));
    }

    #[test]
    fn missing_engine_loose_secrets_and_socket_fail() {
        let mut snapshot = ready();
        snapshot.docker_ok = false;
        snapshot.docker_detail.clear();
        snapshot.images_checked = false;
        snapshot.secrets_mode = 0o644;
        snapshot.socket_mode = 0o666;
        snapshot.daemon_reachable = false;
        let findings = assess(&snapshot);
        assert!(has_failure(&findings));
        let names: Vec<_> = findings
            .iter()
            .filter(|finding| finding.status == Status::Fail)
            .map(|finding| finding.name)
            .collect();
        assert!(names.contains(&"engine"));
        assert!(names.contains(&"secrets"));
        assert!(names.contains(&"socket"));
        assert!(!names.contains(&"daemon"));
        assert!(findings
            .iter()
            .any(|finding| { finding.name == "daemon" && finding.status == Status::Warn }));
        assert!(render(&findings).contains("chmod 600"));
    }

    #[test]
    fn empty_secrets_file_warns_without_failing_that_check() {
        let mut snapshot = ready();
        snapshot.secrets_has_assignment = false;
        let findings = assess(&snapshot);
        let secrets = findings
            .iter()
            .find(|finding| finding.name == "secrets")
            .unwrap();
        assert_eq!(secrets.status, Status::Warn);
        assert!(!has_failure(&findings));
    }

    #[test]
    fn explicit_policy_wins_over_the_init_default() {
        let state = std::env::temp_dir().join(format!("{NAME}-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        fs::create_dir_all(state.join("policies")).unwrap();
        fs::write(state.join("policies/claude.yaml"), "version: 1\n").unwrap();
        let chosen = resolve_policy(Some(Path::new("/tmp/other.yaml")), &state).unwrap();
        assert_eq!(chosen, PathBuf::from("/tmp/other.yaml"));
        let fallback = resolve_policy(None, &state).unwrap();
        assert!(fallback.ends_with("policies/claude.yaml"));
        let _ = fs::remove_dir_all(&state);
        let missing = std::env::temp_dir().join(format!("{NAME}-nopolicy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&missing);
        let err = resolve_policy(None, &missing).unwrap_err();
        assert!(err.contains("init"));
    }

    #[test]
    fn forwarding_is_calm_when_the_anchor_covers_it_and_pf_parse_failures_fail() {
        let mut snapshot = ready();
        snapshot.os = "macos".into();
        snapshot.arch = "aarch64".into();
        snapshot.macos_major = 27;
        snapshot.apple_present = true;
        snapshot.apple_status_ok = true;
        snapshot.pf_anchor_ok = true;
        snapshot.ip_forwarding = true;
        snapshot.pf_syntax = Some(exeat_daemon::pf::SyntaxCheck::Skipped("needs root".into()));
        let findings = assess(&snapshot);
        let forwarding = findings.iter().find(|f| f.name == "forwarding").unwrap();
        assert_eq!(forwarding.status, Status::Ok);
        assert!(forwarding.detail.contains("expected"));
        assert!(forwarding.fix.is_none());
        let syntax = findings.iter().find(|f| f.name == "pf-syntax").unwrap();
        assert_eq!(syntax.status, Status::Ok);
        assert!(syntax.detail.contains("skipped"));

        snapshot.pf_anchor_ok = false;
        snapshot.pf_anchor_file = true;
        snapshot.pf_gap = "pf is disabled, so the anchor enforces nothing".into();
        snapshot.pf_syntax = Some(exeat_daemon::pf::SyntaxCheck::Failed(
            "6: syntax error".into(),
        ));
        let findings = assess(&snapshot);
        let forwarding = findings.iter().find(|f| f.name == "forwarding").unwrap();
        assert_eq!(forwarding.status, Status::Warn);
        let anchor = findings
            .iter()
            .find(|f| f.name == "apple-firewall")
            .unwrap();
        assert!(
            anchor.detail.contains("pf is disabled"),
            "{}",
            anchor.detail
        );
        assert!(has_failure(&findings));

        snapshot.bridge = Some(exeat_daemon::pf::BridgeCheck::Mismatch {
            live: "bridge101".into(),
            protected: "bridge100".into(),
        });
        let findings = assess(&snapshot);
        let bridge = findings.iter().find(|f| f.name == "apple-bridge").unwrap();
        assert_eq!(bridge.status, Status::Warn);
        assert!(bridge.detail.contains("now bridge101"), "{}", bridge.detail);
        assert!(
            bridge.detail.contains("protects bridge100"),
            "{}",
            bridge.detail
        );
        snapshot.bridge = Some(exeat_daemon::pf::BridgeCheck::NoBridge {
            protected: Some("bridge100".into()),
        });
        let findings = assess(&snapshot);
        let bridge = findings.iter().find(|f| f.name == "apple-bridge").unwrap();
        assert_eq!(bridge.status, Status::Ok);

        let mut linux = ready();
        linux.os = "linux".into();
        linux.ip_forwarding = true;
        let findings = assess(&linux);
        let forwarding = findings.iter().find(|f| f.name == "forwarding").unwrap();
        assert_eq!(forwarding.status, Status::Ok);
    }

    #[test]
    fn run_errors_name_the_next_command() {
        let down = explain_run_error(
            "read /tmp/endpoint.json (is `exeat daemon` running?)",
            None,
            None,
        );
        assert!(down.contains("doctor"));
        let unknown = explain_run_error("unknown agent 'claude'", Some("claude"), None);
        assert!(unknown.contains("init"));
        let image = explain_run_error(
            "container run failed: Unable to find image 'exeat-codex:local'",
            Some("codex"),
            Some("docker"),
        );
        assert!(image.contains("Dockerfile.codex"));
        assert!(image.contains("exeat-codex:local"));
        assert!(image.contains("docker build"));
        let apple = explain_run_error(
            "container run failed: Error: notFound: \"image not found: exeat-claude:local\"",
            Some("claude"),
            Some("apple"),
        );
        assert!(
            apple.contains("container build -f images/Dockerfile.claude"),
            "{apple}"
        );
        let mut snapshot = ready();
        snapshot.os = "macos".into();
        snapshot.arch = "aarch64".into();
        snapshot.macos_major = 27;
        snapshot.apple_present = true;
        snapshot.apple_status_ok = true;
        snapshot.pf_anchor_ok = true;
        snapshot.claude_image = false;
        let findings = assess(&snapshot);
        let hint = findings.iter().find(|f| f.name == "image claude").unwrap();
        assert!(hint.fix.as_deref().unwrap().starts_with("container build"));
    }

    #[test]
    fn init_writes_policies_once_and_keeps_secrets() {
        let state = std::env::temp_dir().join(format!("{NAME}-init-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let notes = init_state(&state).unwrap();
        assert!(notes
            .iter()
            .any(|note| note.contains("claude.yaml") && note.starts_with("wrote")));
        assert!(state.join("policies/codex.yaml").is_file());
        assert!(state.join("policies/default.yaml").is_file());
        let secrets = fs::read_to_string(state.join("secrets.env")).unwrap();
        assert!(secrets.contains("ANTHROPIC_API_KEY"));
        assert!(!secrets.contains("sk-"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state.join("secrets.env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = fs::metadata(&state).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        fs::write(state.join("secrets.env"), "ANTHROPIC_API_KEY=kept-secret\n").unwrap();
        let again = init_state(&state).unwrap();
        assert!(again
            .iter()
            .any(|note| note.starts_with("kept") && note.contains("secrets.env")));
        assert!(fs::read_to_string(state.join("secrets.env"))
            .unwrap()
            .contains("kept-secret"));
        let _ = fs::remove_dir_all(&state);
    }
}
