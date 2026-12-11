//! `GET /v1/setup`: is this Mac ready to run an agent? Backend, firewall,
//! keys (names only), and the agents the loaded policy offers.

use crate::backend::Backend;
use crate::httpx::{json_response, HttpResponse};
use crate::pf::BridgeCheck;
use crate::state::Shared;
use exeat_core::NAME;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendStatus {
    /// `apple` or `docker`.
    pub name: String,
    pub running: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirewallStatus {
    /// Only the Apple container backend relies on the pf anchor.
    pub applies: bool,
    /// `active`, `stale`, `missing`, or `not_needed`.
    pub state: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyStatus {
    /// `Anthropic`, `OpenAI`, …
    pub provider: String,
    /// Environment variable name. Never the value.
    pub env: String,
    /// Other names the sandbox sees the same placeholder under.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also_env: Vec<String>,
    /// Policy secret id, when the loaded policy uses this key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub hosts: Vec<String>,
    pub configured: bool,
    /// The loaded policy injects this key.
    pub in_policy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentStatus {
    pub name: String,
    pub description: String,
    pub image: String,
    /// The loaded policy defines this agent, so it can start now.
    pub available: bool,
    /// For an agent the loaded policy lacks: a policy under the state
    /// directory that has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// The command that starts a daemon with that policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupReport {
    pub ready: bool,
    pub backend: BackendStatus,
    pub firewall: FirewallStatus,
    pub keys: Vec<KeyStatus>,
    pub agents: Vec<AgentStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub warnings: Vec<String>,
}

pub const FIREWALL_FIX: &str = "sudo exeat setup-firewall";

/// Pure: what the pf check and the anchor file say, as one of
/// `active`, `stale`, or `missing`.
pub fn firewall_state(check: &BridgeCheck, anchor_installed: bool) -> FirewallStatus {
    let (state, detail) = match check {
        BridgeCheck::Covered(iface) => (
            "active",
            format!("pf blocks every route out of the sandbox bridge {iface} except the proxy"),
        ),
        BridgeCheck::NotLoaded { .. } if !anchor_installed => (
            "missing",
            "the pf anchor is not installed, so Apple container sandboxes cannot start".into(),
        ),
        other => ("stale", other.message()),
    };
    FirewallStatus {
        applies: true,
        state: state.into(),
        detail,
        fix: (state != "active").then(|| FIREWALL_FIX.to_string()),
    }
}

pub fn firewall_not_needed(backend: &str) -> FirewallStatus {
    FirewallStatus {
        applies: false,
        state: "not_needed".into(),
        detail: format!("the {backend} backend does not use the pf anchor"),
        fix: None,
    }
}

/// A display name for a key's environment variable.
pub fn provider_name(env: &str, fallback: &str) -> String {
    let upper = env.to_ascii_uppercase();
    let known = [
        ("ANTHROPIC", "Anthropic"),
        ("OPENAI", "OpenAI"),
        ("CODEX", "OpenAI"),
        ("GEMINI", "Google Gemini"),
        ("GOOGLE", "Google"),
        ("MISTRAL", "Mistral"),
        ("GROQ", "Groq"),
        ("OPENROUTER", "OpenRouter"),
        ("GITHUB", "GitHub"),
        ("GH_", "GitHub"),
    ];
    for (needle, name) in known {
        if upper.starts_with(needle) {
            return name.into();
        }
    }
    let mut chars = fallback.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => env.into(),
    }
}

/// Names of keys with a non-empty value in a `KEY=value` file. Values are
/// read only to tell empty from set and are dropped immediately.
pub fn configured_names(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .filter(|(_, value)| !value.trim().is_empty())
        .map(|(key, _)| key.trim().to_string())
        .collect()
}

/// Keys the policy injects (configured, or the daemon would not have
/// started), then other provider keys in `secrets.env`.
pub fn key_statuses(policy: &exeat_core::Policy, secrets_file: &str) -> Vec<KeyStatus> {
    let mut keys: Vec<KeyStatus> = policy
        .secrets
        .iter()
        .map(|secret| KeyStatus {
            provider: provider_name(&secret.env, &secret.id),
            env: secret.env.clone(),
            also_env: secret.also_env.clone(),
            secret: Some(secret.id.clone()),
            hosts: secret.hosts.clone(),
            configured: true,
            in_policy: true,
        })
        .collect();
    for name in configured_names(secrets_file) {
        if !name.ends_with("_KEY") && !name.ends_with("_TOKEN") {
            continue;
        }
        if keys
            .iter()
            .any(|key| key.env == name || key.also_env.contains(&name))
        {
            continue;
        }
        keys.push(KeyStatus {
            provider: provider_name(&name, &name),
            also_env: Vec::new(),
            env: name,
            secret: None,
            hosts: Vec::new(),
            configured: true,
            in_policy: false,
        });
    }
    keys
}

/// The policy file under `<state>/policies` that defines `agent`.
pub fn policy_for_agent(state_dir: &Path, agent: &str) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(state_dir.join("policies"))
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().map(|e| e == "yaml").unwrap_or(false))
        .collect();
    entries.sort();
    entries.into_iter().find(|path| {
        exeat_core::load_policy_file(path)
            .map(|policy| policy.agent(agent).is_some())
            .unwrap_or(false)
    })
}

/// The three agents the app offers, plus any other the policy defines.
pub fn agent_statuses(policy: &exeat_core::Policy, state_dir: &Path) -> Vec<AgentStatus> {
    let mut names: Vec<String> = ["claude", "codex", "ollama"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for name in policy.agents.keys() {
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    names
        .into_iter()
        .map(|name| match policy.agent(&name) {
            Some(profile) => AgentStatus {
                description: profile.description.clone(),
                image: profile.image.clone(),
                available: true,
                policy: None,
                fix: None,
                name,
            },
            None => {
                let found = policy_for_agent(state_dir, &name);
                AgentStatus {
                    description: String::new(),
                    image: String::new(),
                    available: false,
                    fix: found
                        .as_ref()
                        .map(|path| format!("{NAME} daemon --policy {}", path.display())),
                    policy: found.map(|path| path.display().to_string()),
                    name,
                }
            }
        })
        .collect()
}

/// Exit status of a short command, or false after `timeout`.
fn quick_ok(mut command: Command, timeout: Duration) -> bool {
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn backend_status(name: &str, backend: Option<&Arc<dyn Backend>>) -> BackendStatus {
    let Some(backend) = backend else {
        return BackendStatus {
            name: name.into(),
            running: false,
            detail: "this daemon has no container backend".into(),
            fix: Some(format!("{NAME} daemon")),
        };
    };
    let apple = backend.name() == "container";
    let mut command = if apple {
        let mut command = Command::new(crate::backend::apple::container_bin());
        command.args(["system", "status"]);
        command
    } else {
        let mut command = Command::new(backend.name());
        command.arg("info");
        command
    };
    command.env("PATH", std::env::var("PATH").unwrap_or_default());
    let running = quick_ok(command, Duration::from_secs(3));
    let (detail, fix) = match (apple, running) {
        (true, true) => ("Apple container is running".to_string(), None),
        (true, false) => (
            "Apple container is not running".to_string(),
            Some("container system start".to_string()),
        ),
        (false, true) => (format!("{} is running", backend.name()), None),
        (false, false) => (
            format!("{} is not responding", backend.name()),
            Some("open -a Docker".to_string()),
        ),
    };
    BackendStatus {
        name: name.into(),
        running,
        detail,
        fix,
    }
}

pub fn report(ctx: &Shared, backend: Option<&Arc<dyn Backend>>) -> SetupReport {
    let name = ctx.backend_name.lock().expect("backend").clone();
    let backend_status = backend_status(&name, backend);
    let firewall = if name == "apple" && cfg!(target_os = "macos") {
        firewall_state(
            &crate::pf::live_bridge_check(),
            crate::pf::anchor_installed(),
        )
    } else {
        firewall_not_needed(&name)
    };
    let secrets_file =
        std::fs::read_to_string(ctx.state_dir.join("secrets.env")).unwrap_or_default();
    let keys = key_statuses(&ctx.policy, &secrets_file);
    drop(secrets_file);
    let agents = agent_statuses(&ctx.policy, &ctx.state_dir);
    let ready = backend_status.running
        && (!firewall.applies || firewall.state == "active")
        && agents.iter().any(|agent| agent.available);
    SetupReport {
        ready,
        backend: backend_status,
        firewall,
        keys,
        agents,
        policy: ctx.policy.source.clone(),
        warnings: ctx.warnings.lock().expect("warnings").clone(),
    }
}

pub fn setup_response(ctx: &Shared, backend: Option<&Arc<dyn Backend>>) -> HttpResponse {
    let report = report(ctx, backend);
    json_response(
        200,
        &serde_json::to_string(&report).unwrap_or_else(|_| "{}".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_states_map_from_the_bridge_check() {
        let active = firewall_state(&BridgeCheck::Covered("bridge100".into()), true);
        assert_eq!(active.state, "active");
        assert_eq!(active.fix, None);
        let missing = firewall_state(&BridgeCheck::NotLoaded { live: None }, false);
        assert_eq!(missing.state, "missing");
        assert_eq!(missing.fix.as_deref(), Some(FIREWALL_FIX));
        let stale = firewall_state(&BridgeCheck::NotLoaded { live: None }, true);
        assert_eq!(stale.state, "stale");
        for check in [
            BridgeCheck::PfDisabled,
            BridgeCheck::PfUnconfirmed,
            BridgeCheck::Mismatch {
                live: "bridge101".into(),
                protected: "bridge100".into(),
            },
        ] {
            assert_eq!(firewall_state(&check, true).state, "stale", "{check:?}");
        }
        let docker = firewall_not_needed("docker");
        assert!(!docker.applies);
        assert_eq!(docker.state, "not_needed");
    }

    #[test]
    fn keys_are_named_never_shown() {
        let policy = exeat_core::load_policy_str(
            "version: 1\ndefault: deny\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [\"api.anthropic.com\"]\n",
        )
        .unwrap();
        let file = "# comment\nANTHROPIC_API_KEY=sk-placeholder-one\nOPENAI_API_KEY=sk-placeholder-two\nEMPTY_KEY=\nSOMETHING=else\n";
        let keys = key_statuses(&policy, file);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].provider, "Anthropic");
        assert!(keys[0].in_policy);
        assert_eq!(keys[0].hosts, vec!["api.anthropic.com".to_string()]);
        assert_eq!(keys[1].provider, "OpenAI");
        assert!(!keys[1].in_policy);
        let json = serde_json::to_string(&keys).unwrap();
        assert!(!json.contains("placeholder"));
        assert_eq!(provider_name("CUSTOM_TOKEN", "custom"), "Custom");

        // Codex: one OpenAI key, also offered as CODEX_API_KEY. A
        // CODEX_API_KEY line in secrets.env is not a second key.
        let codex = exeat_core::load_policy_str(
            "version: 1\nsecrets:\n  - id: openai\n    env: OPENAI_API_KEY\n    also_env: [CODEX_API_KEY]\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [\"api.openai.com\"]\n",
        )
        .unwrap();
        let keys = key_statuses(
            &codex,
            "OPENAI_API_KEY=sk-placeholder\nCODEX_API_KEY=sk-placeholder\n",
        );
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].provider, "OpenAI");
        assert_eq!(keys[0].also_env, vec!["CODEX_API_KEY".to_string()]);
        assert!(!serde_json::to_string(&keys)
            .unwrap()
            .contains("sk-placeholder"));
        assert_eq!(provider_name("CODEX_API_KEY", "codex"), "OpenAI");
    }
}
