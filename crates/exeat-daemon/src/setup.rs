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
    /// The stored credential is present and not known to be expired or
    /// rejected. False when `configured` is false.
    pub usable: bool,
    /// Why a configured credential is not usable. Left out when it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The loaded policy injects this key.
    pub in_policy: bool,
    /// `api-key`, `grok-subscription` or `codex-access-token`.
    pub kind: String,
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
    /// Why an agent isn't available, when its policy was given but left out because it
    /// conflicts with another (#59).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// How the agent signs in, for an agent the policy defines:
    /// `subscription`, `api-key`, `none` (nothing configured), or
    /// `not-needed` (a local model).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// The same as a sentence: "Claude: signed in with your subscription".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_detail: Option<String>,
    /// For `agy`, `claude`, and `codex`: the CLI's own auth file exists and is
    /// non-empty in the persistent subscription home. Checked with
    /// metadata only; token bytes are never read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_signed_in: Option<bool>,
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
    /// Ollama on this Mac, and which coding agents can run against it.
    pub ollama: OllamaSetup,
    /// The one local server sandboxes may dial. The default is Ollama.
    pub local_server: crate::localserver::LocalServerStatus,
    /// `mlx_lm.server` on the host, if it is installed or running.
    pub mlx: crate::mlx::MlxStatus,
    /// The daemon can mount an MCP bridge Unix socket into agent sandboxes.
    pub mcp_bridge: bool,
    /// The host Unix socket can proxy read-only GitHub API calls.
    pub github_egress: bool,
    /// The host Unix socket can proxy Tavily, Exa, and Brave Search.
    pub search_egress: bool,
    /// The daemon can start an in-app subscription login for `claude`,
    /// `agy`, and `codex` through `POST /v1/sign-in/{agent}`.
    pub subscription_login: bool,
    /// The host Unix socket can proxy Gmail and Google Calendar calls.
    pub google_egress: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OllamaSetup {
    #[serde(flatten)]
    pub status: crate::ollama::OllamaStatus,
    pub harnesses: Vec<HarnessStatus>,
    /// Routes Ollama answered with, when it is running. The picker uses this
    /// instead of assuming every agent works.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<crate::localserver::ServerCapabilities>,
}

/// A coding agent that can run against a local model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarnessStatus {
    /// `codex`, `claude`, `grok`.
    pub name: String,
    pub title: String,
    pub image: String,
    /// The image is built for the running engine. Null when it could not
    /// be checked (no engine).
    pub image_present: Option<bool>,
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
        ("EXEAT_GROK_SESSION", "Grok subscription"),
        ("CODEX_ACCESS_TOKEN", "Codex access token"),
        ("ANTHROPIC", "Anthropic"),
        ("OPENROUTER", "OpenRouter"),
        ("OPENAI", "OpenAI"),
        ("CODEX", "OpenAI"),
        ("GEMINI", "Google Gemini"),
        ("GOOGLE", "Google"),
        ("MISTRAL", "Mistral"),
        ("GROQ", "Groq"),
        ("TAVILY", "Tavily"),
        ("EXA", "Exa"),
        ("BRAVE", "Brave Search"),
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
/// Keys the policy injects, configured or not (an optional one may be
/// missing), then other provider keys in `secrets.env`. `has` says whether
/// the daemon loaded a secret; values are never looked at here.
pub fn key_statuses(
    policy: &exeat_core::Policy,
    secrets_file: &str,
    has: &dyn Fn(&str) -> bool,
) -> Vec<KeyStatus> {
    // The GitHub connection is a sign-in, not a key to paste: it shows in
    // `/v1/connections`, and a GH_TOKEN line in secrets.env is not read.
    let connection_env: Vec<&String> = policy
        .secrets
        .iter()
        .filter(|secret| secret.kind == "github-app")
        .flat_map(|secret| std::iter::once(&secret.env).chain(secret.also_env.iter()))
        .collect();
    let mut keys: Vec<KeyStatus> = policy
        .secrets
        .iter()
        .filter(|secret| {
            secret.kind != "github-app" && !exeat_core::is_forbidden_consumer_oauth(secret)
        })
        .map(|secret| KeyStatus {
            provider: provider_name(&secret.env, &secret.id),
            env: secret.env.clone(),
            also_env: secret.also_env.clone(),
            secret: Some(secret.id.clone()),
            hosts: secret.hosts.clone(),
            configured: has(&secret.id),
            usable: has(&secret.id),
            detail: None,
            in_policy: true,
            kind: secret.credential_kind().to_string(),
        })
        .collect();
    for name in configured_names(secrets_file) {
        if !name.ends_with("_KEY") && !name.ends_with("_TOKEN") {
            continue;
        }
        if connection_env.contains(&&name) {
            continue;
        }
        if exeat_core::is_forbidden_consumer_oauth_env(&name) {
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
            usable: true,
            detail: None,
            in_policy: false,
            kind: "api-key".into(),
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

fn display_name(agent: &str) -> String {
    if agent == "agy" {
        return "Antigravity".into();
    }
    let mut chars = agent.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// How an agent signs in, from the policy and which secrets the host has.
pub fn agent_auth(
    policy: &exeat_core::Policy,
    name: &str,
    profile: &exeat_core::AgentProfile,
    has: &dyn Fn(&str) -> bool,
) -> (String, String) {
    let who = display_name(name);
    let kind_of = |id: &str| {
        policy
            .secret(id)
            .map(|secret| secret.credential_kind().to_string())
            .unwrap_or_default()
    };
    if !profile.auth.is_empty() {
        let selected = exeat_core::select_auth(profile, has, None).ok().flatten();
        let subscription_login = if profile
            .auth
            .iter()
            .any(|id| kind_of(id) == "grok-subscription")
        {
            format!("`{NAME} login {name} --subscription`")
        } else if profile
            .auth
            .iter()
            .any(|id| kind_of(id) == "codex-access-token")
        {
            format!("`{NAME} login {name} --access-token`")
        } else {
            format!("`{NAME} login {name}`")
        };
        let has_subscription_option = profile
            .auth
            .iter()
            .any(|id| exeat_core::policy::is_subscription_kind(&kind_of(id)));
        return match selected {
            Some(id) if exeat_core::policy::is_subscription_kind(&kind_of(&id)) => {
                let key = profile
                    .auth
                    .iter()
                    .find(|other| **other != id && has(other) && kind_of(other) == "api-key");
                let detail = match key {
                    Some(key) => format!(
                        "{who}: signed in with your subscription. An API key is also set; `{NAME} run --auth {key} {name}` uses it instead."
                    ),
                    None => format!("{who}: signed in with your subscription"),
                };
                ("subscription".into(), detail)
            }
            Some(_) if has_subscription_option => (
                "api-key".into(),
                format!("{who}: API key. {subscription_login} signs in with your subscription instead."),
            ),
            Some(_) => ("api-key".into(), format!("{who}: API key")),
            None if has_subscription_option => (
                "none".into(),
                format!("{who}: not signed in. Run {subscription_login}, or add an API key to ~/.{NAME}/secrets.env."),
            ),
            None => (
                "none".into(),
                format!("{who}: not signed in. Run `{NAME} login {name}`, or add an API key to ~/.{NAME}/secrets.env."),
            ),
        };
    }
    if profile.secrets.is_empty() {
        return ("not-needed".into(), format!("{who}: no key needed"));
    }
    if profile.secrets.iter().all(|id| has(id)) {
        ("api-key".into(), format!("{who}: API key"))
    } else {
        ("none".into(), format!("{who}: no API key configured"))
    }
}

/// The agents the app offers, plus any other the policy defines. A
/// profile with `exec: true` only holds a sandbox open for `exeat mcp`, so
/// it is not an agent to start and is left out.
pub fn agent_statuses(
    policy: &exeat_core::Policy,
    state_dir: &Path,
    has: &dyn Fn(&str) -> bool,
) -> Vec<AgentStatus> {
    let mut names: Vec<String> = ["claude", "codex", "grok", "agy", "ollama"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for (name, profile) in &policy.agents {
        if !profile.exec && !names.contains(name) {
            names.push(name.clone());
        }
    }
    names
        .into_iter()
        .map(|name| match policy.agent(&name) {
            Some(profile) => {
                let (auth, detail) = agent_auth(policy, &name, profile, has);
                AgentStatus {
                    description: profile.description.clone(),
                    image: profile.image.clone(),
                    available: true,
                    policy: None,
                    fix: None,
                    reason: None,
                    auth: Some(auth),
                    auth_detail: Some(detail),
                    subscription_signed_in: crate::subscription::supports_subscription(&name)
                        .then(|| crate::subscription::subscription_signed_in(state_dir, &name)),
                    name,
                }
            }
            None => {
                let found = policy_for_agent(state_dir, &name);
                AgentStatus {
                    description: String::new(),
                    image: String::new(),
                    available: false,
                    reason: None,
                    fix: found.as_ref().map(|_| {
                        format!(
                            "{NAME} daemon --policy-dir {}",
                            state_dir.join("policies").display()
                        )
                    }),
                    policy: found.map(|path| path.display().to_string()),
                    auth: None,
                    auth_detail: None,
                    subscription_signed_in: crate::subscription::supports_subscription(&name)
                        .then(|| crate::subscription::subscription_signed_in(state_dir, &name)),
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
    wait_exit(&mut child, timeout) == Some(true)
}

/// Whether the child succeeded, or `None` when it was still running at the
/// timeout and was stopped.
pub(crate) fn wait_exit(child: &mut std::process::Child, timeout: Duration) -> Option<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.success()),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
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

/// The image each local harness would use (the policy's profile, else the
/// built-in one) and whether the engine has it.
pub fn harness_statuses(
    policy: &exeat_core::Policy,
    backend: Option<&Arc<dyn Backend>>,
) -> Vec<HarnessStatus> {
    let images: Vec<String> = crate::ollama::HARNESSES
        .iter()
        .map(|harness| {
            policy
                .agent(harness.name)
                .map(|profile| profile.image.clone())
                .filter(|image| !image.is_empty())
                .unwrap_or_else(|| harness.image.to_string())
        })
        .collect();
    let checks = backend.map(|backend| check_images(backend.as_ref(), &images));
    crate::ollama::HARNESSES
        .iter()
        .zip(images)
        .enumerate()
        .map(|(i, (harness, image))| HarnessStatus {
            name: harness.name.into(),
            title: harness.title.into(),
            image,
            image_present: checks
                .as_ref()
                .map(|checks| matches!(checks[i], ImageCheck::Present(_))),
        })
        .collect()
}

/// Whether `secrets.env` under `state_dir` has a value for `env`. Only the
/// names are read; values are never looked at.
pub fn configured_names_has(state_dir: &Path, env: &str) -> bool {
    let text = std::fs::read_to_string(state_dir.join("secrets.env")).unwrap_or_default();
    configured_names(&text).iter().any(|name| name == env)
}

/// [`image_present`] for the add-on list.
pub fn image_present_pub(backend: &dyn Backend, image: &str) -> bool {
    image_present(backend, image)
}

fn image_present(backend: &dyn Backend, image: &str) -> bool {
    quick_ok(inspect_command(backend, image), Duration::from_secs(3))
}

/// What the engine says about an image.
#[derive(Debug, PartialEq, Eq)]
pub enum ImageCheck {
    /// It is on this Mac; `image inspect` printed this.
    Present(String),
    Absent,
    /// The engine didn't answer in time, as when it is busy building. That is
    /// not "absent": an app would tell the person an agent they use is gone.
    Unknown,
}

/// What the engine says about each image, asked all at once. Each check starts the engine's
/// CLI, which takes a good part of a second with Apple's `container`; one
/// after the other they outlast a client that waits a couple of seconds.
pub fn check_images(backend: &dyn Backend, images: &[String]) -> Vec<ImageCheck> {
    let commands: Vec<Command> = images
        .iter()
        .map(|image| inspect_command(backend, image))
        .collect();
    check_all(commands, Duration::from_secs(3))
}

fn check_all(commands: Vec<Command>, timeout: Duration) -> Vec<ImageCheck> {
    std::thread::scope(|scope| {
        let checks: Vec<_> = commands
            .into_iter()
            .map(|command| scope.spawn(move || check_with(command, timeout)))
            .collect();
        checks
            .into_iter()
            .map(|check| check.join().unwrap_or(ImageCheck::Unknown))
            .collect()
    })
}

fn check_with(mut command: Command, timeout: Duration) -> ImageCheck {
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return ImageCheck::Absent;
    };
    // Read on another thread, so a long answer never fills the pipe and
    // stalls the wait below.
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(mut stdout) = stdout {
            let _ = std::io::Read::read_to_end(&mut stdout, &mut text);
        }
        text
    });
    match wait_exit(&mut child, timeout) {
        Some(true) => ImageCheck::Present(
            String::from_utf8_lossy(&reader.join().unwrap_or_default()).into_owned(),
        ),
        Some(false) => ImageCheck::Absent,
        None => ImageCheck::Unknown,
    }
}

fn inspect_command(backend: &dyn Backend, image: &str) -> Command {
    let mut command = if backend.name() == "container" {
        Command::new(crate::backend::apple::container_bin())
    } else {
        Command::new(backend.name())
    };
    command.args(["image", "inspect", image]);
    command.env("PATH", std::env::var("PATH").unwrap_or_default());
    command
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
    let stored = |id: &str| ctx.secrets.has(id);
    let usable = |id: &str| crate::credhealth::usable(ctx, id);
    let mut keys = key_statuses(&ctx.policy, &secrets_file, &stored);
    drop(secrets_file);
    for key in &mut keys {
        if let Some(id) = key.secret.clone() {
            key.usable = usable(&id);
            key.detail = crate::credhealth::unusable_reason(ctx, &id);
        } else {
            key.usable = key.configured;
        }
    }
    let mut agents = agent_statuses(&ctx.policy, &ctx.state_dir, &usable);
    // An agent whose own policy was left out at startup says why it's off (#59).
    for agent in agents.iter_mut().filter(|a| !a.available) {
        let left_out = ctx.policies_left_out.lock().expect("policies left out");
        if let Some((file, why)) = left_out.iter().find(|(file, _)| {
            std::path::Path::new(file)
                .file_stem()
                .and_then(|s| s.to_str())
                == Some(agent.name.as_str())
        }) {
            agent.reason = Some(format!("Its policy {file} was left out: {why}"));
        }
    }
    for agent in &mut agents {
        if agent.auth.as_deref() != Some("none") {
            continue;
        }
        let Some(profile) = ctx.policy.agent(&agent.name) else {
            continue;
        };
        let ids = if profile.auth.is_empty() {
            &profile.secrets
        } else {
            &profile.auth
        };
        if let Some(reason) = ids
            .iter()
            .find_map(|id| crate::credhealth::unusable_reason(ctx, id))
        {
            let who = display_name(&agent.name);
            agent.auth_detail = Some(format!("{who}: {reason}"));
        }
    }
    let ready = backend_status.running
        && (!firewall.applies || firewall.state == "active")
        && agents.iter().any(|agent| agent.available);
    let ollama_status = crate::ollama::status(&ctx.policy);
    let ollama_capabilities = if ollama_status.running {
        crate::ollama::policy_port(&ctx.policy)
            .and_then(|port| crate::localserver::cached_capabilities(&ctx.local_server, port).ok())
    } else {
        None
    };
    SetupReport {
        ready,
        backend: backend_status,
        firewall,
        keys,
        agents,
        policy: ctx.policy.source.clone(),
        warnings: ctx.warnings.lock().expect("warnings").clone(),
        ollama: OllamaSetup {
            status: ollama_status,
            harnesses: harness_statuses(&ctx.policy, backend),
            capabilities: ollama_capabilities,
        },
        local_server: crate::localserver::status(ctx),
        mlx: crate::mlx::status_of(&ctx.mlx),
        mcp_bridge: true,
        github_egress: true,
        search_egress: true,
        subscription_login: true,
        google_egress: true,
    }
}

/// `GET /v1/setup`. A family member gets it from their own side: `person` says
/// whose it is, each agent's sign-in is their own, and nothing tells of the
/// owner's accounts.
pub fn setup_response(
    ctx: &Shared,
    backend: Option<&Arc<dyn Backend>>,
    person: Option<String>,
) -> HttpResponse {
    let mut report = report(ctx, backend);
    if let Some(me) = &person {
        report.keys.retain(|key| {
            !key.secret
                .as_deref()
                .is_some_and(|id| crate::people::is_account(ctx, id))
        });
        let usable = |id: &str| crate::people::usable(ctx, person.as_deref(), id);
        for agent in &mut report.agents {
            if let Some(profile) = ctx.policy.agent(&agent.name) {
                let (auth, detail) = agent_auth(&ctx.policy, &agent.name, profile, &usable);
                agent.auth = Some(auth);
                agent.auth_detail = Some(detail);
            }
            agent.subscription_signed_in = crate::people::has_plan(&agent.name)
                .then(|| crate::people::plan_signed_in(ctx, me, &agent.name));
        }
    }
    let mut body = serde_json::to_value(&report).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(me) = person {
        body["person"] = serde_json::json!(me);
    }
    json_response(200, &body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #59: an agent whose own policy was left out at startup is off, and says why.
    #[test]
    fn an_agent_whose_policy_was_left_out_says_why() {
        let dir = std::env::temp_dir().join(format!("exeat-left-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let policy = exeat_core::load_policy_str(
            "version: 1\nagents:\n  claude:\n    image: exeat-claude:local\n    command: [claude]\n",
        )
        .unwrap();
        let secrets =
            crate::secrets::SecretStore::load_with_state(&policy, None, Some(&dir)).unwrap();
        let ctx = crate::harness::assemble(
            policy,
            secrets,
            dir.clone(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        crate::serve::note_policies_left_out(
            &ctx,
            &[exeat_core::LeftOut {
                path: dir.join("policies/agy.yaml"),
                why: "conflicting host 'github.com' between claude.yaml and agy.yaml".into(),
            }],
        );
        let report = report(&ctx, None);
        let agy = report.agents.iter().find(|a| a.name == "agy").unwrap();
        assert!(!agy.available);
        let reason = agy.reason.as_deref().unwrap();
        assert!(
            reason.contains("agy.yaml") && reason.contains("github.com"),
            "{reason}"
        );
        let claude = report.agents.iter().find(|a| a.name == "claude").unwrap();
        assert!(claude.available && claude.reason.is_none());
        let warnings = ctx.warnings.lock().unwrap().clone();
        assert!(
            warnings.iter().any(|w| w.contains("agy.yaml")),
            "{warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_reports_how_it_signs_in() {
        let policy = exeat_core::load_policy_str(
            "version: 1\nagents:\n  claude:\n    image: i\n    command: [claude]\n    auth: [anthropic]\n  ollama:\n    image: i\n    command: [codex]\nsecrets:\n  - id: anthropic\n    env: ANTHROPIC_API_KEY\n    header: x-api-key\n    hosts: [api.anthropic.com]\n    optional: true\n",
        )
        .unwrap();
        let claude = policy.agent("claude").unwrap();
        let key = |id: &str| id == "anthropic";
        let none = |_: &str| false;
        let (auth, detail) = agent_auth(&policy, "claude", claude, &key);
        assert_eq!(auth, "api-key");
        assert_eq!(detail, "Claude: API key");
        let (auth, detail) = agent_auth(&policy, "claude", claude, &none);
        assert_eq!(auth, "none");
        assert!(detail.starts_with("Claude: not signed in"), "{detail}");
        let (auth, _) = agent_auth(&policy, "ollama", policy.agent("ollama").unwrap(), &none);
        assert_eq!(auth, "not-needed");
        let keys = key_statuses(&policy, "CLAUDE_CODE_OAUTH_TOKEN=leftover\n", &none);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].provider, "Anthropic");
        assert_eq!(keys[0].kind, "api-key");
        assert!(!keys[0].configured, "the optional API key is missing");
        assert!(
            !keys.iter().any(|key| key.env == "CLAUDE_CODE_OAUTH_TOKEN"),
            "a leftover consumer OAuth token is not a usable sign-in"
        );
    }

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
        let keys = key_statuses(&policy, file, &|_| true);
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
            &|_| true,
        );
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].provider, "OpenAI");
        assert_eq!(keys[0].also_env, vec!["CODEX_API_KEY".to_string()]);
        assert!(!serde_json::to_string(&keys)
            .unwrap()
            .contains("sk-placeholder"));
        assert_eq!(provider_name("CODEX_API_KEY", "codex"), "OpenAI");
        assert_eq!(
            provider_name("OPENROUTER_API_KEY", "openrouter"),
            "OpenRouter"
        );
        assert_eq!(provider_name("TAVILY_API_KEY", "tavily"), "Tavily");
        assert_eq!(provider_name("EXA_API_KEY", "exa"), "Exa");
        assert_eq!(
            provider_name("BRAVE_SEARCH_API_KEY", "brave"),
            "Brave Search"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_busy_engine_is_not_a_missing_image() {
        let sh = |script: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            command
        };
        let long = Duration::from_secs(10);
        assert_eq!(
            check_with(sh("echo '[]'"), long),
            ImageCheck::Present("[]\n".into())
        );
        assert_eq!(check_with(sh("exit 1"), long), ImageCheck::Absent);
        // Together they take as long as the slowest, and keep their order.
        let started = Instant::now();
        assert_eq!(
            check_all(
                vec![
                    sh("sleep 1; echo a"),
                    sh("sleep 1; exit 1"),
                    sh("sleep 1; echo c")
                ],
                long
            ),
            [
                ImageCheck::Present("a\n".into()),
                ImageCheck::Absent,
                ImageCheck::Present("c\n".into())
            ]
        );
        assert!(started.elapsed() < Duration::from_millis(2500));
        assert_eq!(
            check_with(sh("exec sleep 30"), Duration::from_millis(50)),
            ImageCheck::Unknown
        );
    }
}
