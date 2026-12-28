//! One local model server on this Mac.
//!
//! The default is Ollama at `127.0.0.1:11434`. A setting or a run can point
//! the same policy route at another loopback port (MLX's `mlx_lm.server` on
//! 8080, LM Studio on 1234, or any OpenAI-compatible server). The proxy
//! allows exactly that port and denies every other port on the host.
//!
//! exeat does not store or manage model files.

use crate::httpx::{json_response, HttpRequest};
use crate::state::Shared;
use exeat_core::Policy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_millis(1500);
const FILE_NAME: &str = "local-server.json";

/// What the server speaks, which decides how each harness is pointed at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerKind {
    /// Ollama: `/api/tags`, and the Anthropic Messages API.
    Ollama,
    /// LM Studio's OpenAI-compatible server. Codex's provider id is `lmstudio`.
    #[serde(rename = "lmstudio")]
    LmStudio,
    /// Any other OpenAI chat-completions server, including `mlx_lm.server`.
    Openai,
}

impl ServerKind {
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "ollama" => Some(Self::Ollama),
            "lmstudio" | "lm-studio" | "lm_studio" => Some(Self::LmStudio),
            "openai" => Some(Self::Openai),
            _ => None,
        }
    }

    /// Guess from the port when the user did not name a kind.
    /// 11434 is Ollama, 1234 is LM Studio, anything else is a generic server.
    pub fn infer_port(port: u16) -> Self {
        match port {
            11434 => Self::Ollama,
            1234 => Self::LmStudio,
            _ => Self::Openai,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ollama => "Ollama",
            Self::LmStudio => "LM Studio",
            Self::Openai => "local",
        }
    }
}

/// `http://127.0.0.1:<port>` and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalEndpoint {
    pub url: String,
    pub port: u16,
    pub kind: ServerKind,
}

impl LocalEndpoint {
    pub fn new(port: u16, kind: ServerKind) -> Self {
        Self {
            url: format!("http://127.0.0.1:{port}"),
            port,
            kind,
        }
    }

    /// Codex's `--local-provider` value, or `"responses"` when Codex has no
    /// built-in provider and the server must be checked for `/v1/responses`.
    /// LM Studio's provider is hard-wired to port 1234.
    pub fn codex_provider(&self) -> &'static str {
        match self.kind {
            ServerKind::Ollama => "ollama",
            ServerKind::LmStudio if self.port == 1234 => "lmstudio",
            ServerKind::LmStudio | ServerKind::Openai => "responses",
        }
    }
}

/// Parse a local server URL. Only `http://127.0.0.1:port` or
/// `http://localhost:port` (and the same without the scheme). No other host,
/// no userinfo, no path, no query.
pub fn parse_server_url(input: &str, kind: Option<ServerKind>) -> Result<LocalEndpoint, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("a local server URL is required, such as http://127.0.0.1:11434".into());
    }
    let with_scheme = if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    if with_scheme.starts_with("https://") {
        return Err("a local model server must be http://127.0.0.1:<port>, not https".into());
    }
    let rest = with_scheme
        .strip_prefix("http://")
        .ok_or_else(|| "a local server URL must start with http://".to_string())?;
    if rest.contains('@') {
        return Err("a local server URL cannot contain a username or password".into());
    }
    if rest.contains('?') || rest.contains('#') {
        return Err("a local server URL cannot contain a query or fragment".into());
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, path),
        None => (rest, ""),
    };
    if !path.is_empty() {
        return Err("a local server URL cannot contain a path".into());
    }
    let (host, port_text) = authority.rsplit_once(':').ok_or_else(|| {
        "a local server URL needs a port, such as http://127.0.0.1:11434".to_string()
    })?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err(format!(
            "a local model server must be on 127.0.0.1 (got {host}). exeat will not dial any other host."
        ));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| format!("'{port_text}' is not a port"))?;
    if port == 0 {
        return Err("port 0 is not a local server".into());
    }
    let kind = kind.unwrap_or_else(|| ServerKind::infer_port(port));
    Ok(LocalEndpoint::new(port, kind))
}

/// Families that cannot call tools, so they cannot work as coding agents.
/// Matched on the name before `:` and after the last `/`, so `mistral:7b`
/// matches and `mistral-nemo` does not.
const NO_TOOL_FAMILIES: &[&str] = &[
    "mistral",
    "codellama",
    "llama2",
    "vicuna",
    "wizardcoder",
    "starcoder",
    "starcoder2",
    "deepseek-coder",
    "phi",
    "gemma",
    "orca-mini",
    "wizardlm",
];

pub fn model_family(name: &str) -> String {
    let leaf = name.rsplit('/').next().unwrap_or(name);
    let base = leaf.split(':').next().unwrap_or(leaf);
    base.to_ascii_lowercase()
}

pub fn known_lacks_tools(name: &str) -> bool {
    let family = model_family(name);
    NO_TOOL_FAMILIES.contains(&family.as_str())
}

fn warning_text(name: &str, from_server: bool) -> String {
    if from_server {
        format!(
            "{name} does not list tool support, so it cannot work as a coding agent. Small models are weaker at agent work. Verified so far: llama3.2 and qwen3:14b with Claude Code and Grok Build."
        )
    } else {
        format!(
            "{name} likely cannot call tools (models such as mistral and codellama cannot), so it cannot work as a coding agent. Try llama3.2 or a Qwen model. Small models are weaker at agent work."
        )
    }
}

/// `capabilities` comes from Ollama `/api/show` or `/api/tags` when the
/// server sent the field. `None` means the server did not say, and the
/// known list is used. A listed `tools` capability is trusted either way.
pub fn tool_warning(name: &str, capabilities: Option<&[String]>) -> Option<String> {
    if let Some(caps) = capabilities {
        let has_tools = caps.iter().any(|cap| {
            let cap = cap.to_ascii_lowercase();
            cap == "tools" || cap == "tool_calling" || cap == "tool"
        });
        if has_tools {
            return None;
        }
        if !caps.is_empty() {
            return Some(warning_text(name, true));
        }
    }
    known_lacks_tools(name).then(|| warning_text(name, false))
}

/// `(tools, warning)` for a model record.
pub fn tool_fields(name: &str, capabilities: Option<&[String]>) -> (Option<bool>, Option<String>) {
    let warning = tool_warning(name, capabilities);
    let tools = match capabilities {
        Some(caps)
            if caps.iter().any(|cap| {
                let cap = cap.to_ascii_lowercase();
                cap == "tools" || cap == "tool_calling" || cap == "tool"
            }) =>
        {
            Some(true)
        }
        Some(caps) if !caps.is_empty() => Some(false),
        _ => known_lacks_tools(name).then_some(false),
    };
    (tools, warning)
}

/// The policy's local route (`upstream: ollama` or `ollama://127.0.0.1:port`)
/// rewritten so it allows exactly `port` and no other port on the host.
/// A policy with no such route is unchanged: the setting cannot open a hole
/// the policy did not already allow.
pub fn policy_with_local_port(policy: &Policy, port: u16) -> Policy {
    let mut policy = policy.clone();
    for host in &mut policy.hosts {
        if host.host == "127.0.0.1" && is_local_upstream(host.upstream.as_deref()) {
            host.upstream = Some(format!("ollama://127.0.0.1:{port}"));
        }
    }
    policy
}

/// A policy for a local-model run: the one loopback port, and no other host.
/// GitHub and the rest of the agent's hosted allow-list are not copied.
pub fn local_only_policy(policy: &Policy, port: u16) -> Policy {
    let mut policy = policy_with_local_port(policy, port);
    policy
        .hosts
        .retain(|host| host.host == "127.0.0.1" && is_local_upstream(host.upstream.as_deref()));
    // A local run reaches nothing else: no asks for unlisted sites, and the
    // sites the person allowed for hosted runs do not apply.
    policy.unlisted_sites = Some(exeat_core::Action::Deny);
    policy.allowed_sites.clear();
    policy
}

pub fn is_local_upstream(upstream: Option<&str>) -> bool {
    match upstream {
        Some("ollama" | "local") => true,
        Some(other) => other.starts_with("ollama://") || other.starts_with("local://"),
        None => false,
    }
}

/// The policy for a connection from `source` (a container address).
///
/// Each run registers its egress before the container starts, then its
/// address once the runtime reports one. An unknown address, or one that
/// belongs to more than one run, is deny-all. A local run may use only its
/// one loopback port. A hosted run keeps the rest of its policy and loses
/// the local-model route.
pub fn effective_policy(ctx: &Shared, source: Option<&str>) -> Policy {
    let Some(ip) = source.map(str::trim).filter(|ip| !ip.is_empty()) else {
        return deny_all();
    };
    match ctx.sandbox_for_ip(ip) {
        Some(id) => policy_of_sandbox(ctx, &id),
        None => deny_all(),
    }
}

/// [`effective_policy`] for a sandbox known by its id.
pub fn policy_of_sandbox(ctx: &Shared, id: &str) -> Policy {
    let policy = match ctx.egress_of(id) {
        Some(crate::state::RunEgress::Local { port }) => local_only_policy(&ctx.policy, port),
        Some(crate::state::RunEgress::Hosted) => with_sites(ctx, hosted_policy(&ctx.policy)),
        Some(crate::state::RunEgress::Subscription { agent }) => {
            match crate::subscription::subscription_policy(&hosted_policy(&ctx.policy), &agent) {
                Ok(policy) => with_sites(ctx, policy),
                Err(_) => return deny_all(),
            }
        }
        Some(crate::state::RunEgress::Inherit) => with_sites(ctx, inherit_policy(ctx)),
        None => return deny_all(),
    };
    let nobody_asked = ctx.questions.lock().expect("questions").contains(id);
    let policy = if nobody_asked {
        never_asking(policy)
    } else {
        policy
    };
    with_install_sites(ctx, id, policy)
}

/// `policy` for a run nobody started: what it would ask a person is refused.
fn never_asking(mut policy: Policy) -> Policy {
    policy.unlisted_sites = Some(exeat_core::Action::Deny);
    for host in &mut policy.hosts {
        if host.action == exeat_core::Action::Ask {
            host.action = exeat_core::Action::Deny;
        }
    }
    policy
}

/// The person's allowed sites and their choice for new ones, for a hosted run.
fn with_sites(ctx: &Shared, mut policy: Policy) -> Policy {
    policy.allowed_sites = ctx.sites.allowed();
    if let Some(choice) = ctx.access.new_sites() {
        policy.unlisted_sites = Some(choice.action());
    }
    policy
}

/// The registry sites an install the person allowed has open for sandbox
/// `id` right now, added to its allowed sites. They apply under
/// `unlisted_sites: deny` and in a local run too, since the person said yes
/// to that install, and only to this sandbox, only until the install ends.
fn with_install_sites(ctx: &Shared, id: &str, mut policy: Policy) -> Policy {
    policy.allowed_sites.extend(ctx.sites.install_sites(id));
    // And what a check for a person is loaded from, while they do it.
    policy.allowed_sites.extend(ctx.sites.person_sites(id));
    policy
}

fn deny_all() -> Policy {
    exeat_core::load_policy_str("version: 1\ndefault: deny\nunlisted_sites: deny\n")
        .expect("deny-all policy")
}

/// The loaded policy with every local-model route removed.
pub fn hosted_policy(policy: &Policy) -> Policy {
    let mut policy = policy.clone();
    policy
        .hosts
        .retain(|host| !(host.host == "127.0.0.1" && is_local_upstream(host.upstream.as_deref())));
    policy
}

fn inherit_policy(ctx: &Shared) -> Policy {
    let state = ctx.local_server.lock().expect("local server").clone();
    let port = state
        .current()
        .map(|endpoint| endpoint.port)
        .or_else(|| crate::ollama::policy_port(&ctx.policy));
    match port {
        Some(port) => policy_with_local_port(&ctx.policy, port),
        None => ctx.policy.clone(),
    }
}

/// Which agent routes this server answered with anything but 404.
/// Claude Code needs `messages`, Codex needs `responses`, Grok Build needs `chat`.
/// There is no translation: a missing route is a missing route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCapabilities {
    pub messages: bool,
    pub responses: bool,
    pub chat: bool,
}

impl ServerCapabilities {
    pub fn allows(self, harness: &str) -> bool {
        match harness {
            "claude" => self.messages,
            "codex" => self.responses,
            "grok" => self.chat,
            _ => false,
        }
    }
}

/// Why this harness cannot use this server, or `None` when the route exists.
/// A chat-only server (what `mlx_lm.server` is today) names Grok Build and
/// points Claude Code and Codex at LM Studio or Ollama.
pub fn capability_error(harness: &str, caps: ServerCapabilities) -> Option<String> {
    if caps.allows(harness) {
        return None;
    }
    let (title, route) = match harness {
        "claude" => ("Claude Code", "/v1/messages"),
        "codex" => ("Codex", "/v1/responses"),
        "grok" => ("Grok Build", "/v1/chat/completions"),
        _ => return None,
    };
    let chat_only = caps.chat && !caps.messages && !caps.responses;
    if chat_only && (harness == "claude" || harness == "codex") {
        return Some(format!(
            "{title} needs {route}. This server only has chat completions, so it runs Grok Build. For Claude Code or Codex with an MLX model, use LM Studio. Ollama serves all three."
        ));
    }
    Some(format!(
        "{title} needs {route}. This server does not have it. For an MLX model, LM Studio serves it. Ollama does too."
    ))
}

/// POST `{}` and treat any HTTP status other than 404 as "this route exists".
/// A 400 or 405 is enough: the body is not a real request, and nothing is translated.
pub fn route_exists(port: u16, path: &str) -> Result<bool, String> {
    match exchange(port, "POST", path, Some("{}")) {
        Ok((404, _)) => Ok(false),
        Ok(_) => Ok(true),
        Err(err) => Err(err),
    }
}

/// The three routes, from the host, before a container starts.
pub fn probe_server(port: u16) -> Result<ServerCapabilities, String> {
    Ok(ServerCapabilities {
        messages: route_exists(port, "/v1/messages")?,
        responses: route_exists(port, "/v1/responses")?,
        chat: route_exists(port, "/v1/chat/completions")?,
    })
}

const PROBE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default)]
pub struct LocalServerState {
    /// Written by `exeat local-server set` and by a run's `--server`.
    pub saved: Option<LocalEndpoint>,
    /// An MLX port exeat chose. Not written to disk. `current` prefers it.
    pub memory: Option<LocalEndpoint>,
    probes: HashMap<u16, (Instant, ServerCapabilities)>,
}

impl LocalServerState {
    pub fn load(state_dir: &Path) -> Self {
        let path = state_dir.join(FILE_NAME);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let saved = serde_json::from_str::<LocalEndpoint>(&text).ok();
        Self {
            saved,
            memory: None,
            probes: HashMap::new(),
        }
    }

    pub fn current(&self) -> Option<LocalEndpoint> {
        self.memory.clone().or_else(|| self.saved.clone())
    }
}

pub fn save(ctx: &Shared, endpoint: &LocalEndpoint) -> Result<(), String> {
    if ctx.port_is_reserved(endpoint.port) {
        return Err(format!(
            "port {} belongs to exeat itself; pick another port for the model server",
            endpoint.port
        ));
    }
    let path = ctx.state_dir.join(FILE_NAME);
    let body = serde_json::to_string_pretty(endpoint).map_err(|err| err.to_string())?;
    fs::write(&path, body + "\n").map_err(|err| format!("write {}: {err}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    let mut state = ctx.local_server.lock().expect("local server");
    state.saved = Some(endpoint.clone());
    // The next run probes again. Status polls keep the previous answer until then.
    state.probes.remove(&endpoint.port);
    Ok(())
}

/// Probe `port`, or return the answer from the last half minute.
pub fn cached_capabilities(
    state: &Mutex<LocalServerState>,
    port: u16,
) -> Result<ServerCapabilities, String> {
    let fresh = {
        let guard = state.lock().expect("local server");
        guard
            .probes
            .get(&port)
            .and_then(|(at, caps)| (at.elapsed() < PROBE_TTL).then_some(*caps))
    };
    if let Some(caps) = fresh {
        return Ok(caps);
    }
    let caps = probe_server(port)?;
    state
        .lock()
        .expect("local server")
        .probes
        .insert(port, (Instant::now(), caps));
    Ok(caps)
}

/// Remember a port for this process only. Used for an MLX server whose port
/// was chosen for it. Not written to `local-server.json`.
pub fn hold_in_memory(ctx: &Shared, endpoint: &LocalEndpoint) {
    ctx.local_server.lock().expect("local server").memory = Some(endpoint.clone());
}

/// Drop the in-memory port when it is `port`. The saved server is left as it was.
pub fn release_memory(ctx: &Shared, port: u16) {
    let mut state = ctx.local_server.lock().expect("local server");
    if state.memory.as_ref().is_some_and(|item| item.port == port) {
        state.memory = None;
    }
}

pub fn clear(ctx: &Shared) -> Result<(), String> {
    let path = ctx.state_dir.join(FILE_NAME);
    if path.exists() {
        fs::remove_file(&path).map_err(|err| err.to_string())?;
    }
    let mut state = ctx.local_server.lock().expect("local server");
    state.saved = None;
    state.probes.clear();
    Ok(())
}

/// The port sandboxes may dial, when the policy has a local route.
/// A saved server replaces the policy's port. With nothing saved, the
/// policy's own port stands (`ollama` is 11434).
pub fn allowed_port(ctx: &Shared) -> Option<u16> {
    let policy_port = crate::ollama::policy_port(&ctx.policy)?;
    let state = ctx.local_server.lock().expect("local server").clone();
    Some(
        state
            .current()
            .map(|endpoint| endpoint.port)
            .unwrap_or(policy_port),
    )
}

/// Where a local run should send the model. `--server` wins. Otherwise a
/// saved server. Otherwise Ollama at the policy port.
pub fn endpoint_for_run(
    ctx: &Shared,
    server: &str,
    kind: Option<ServerKind>,
) -> Result<LocalEndpoint, String> {
    if !server.trim().is_empty() {
        return parse_server_url(server, kind);
    }
    if let Some(mut saved) = ctx.local_server.lock().expect("local server").current() {
        if let Some(kind) = kind {
            saved.kind = kind;
        }
        return Ok(saved);
    }
    let port = crate::ollama::policy_port(&ctx.policy).unwrap_or(crate::ollama::DEFAULT_PORT);
    Ok(LocalEndpoint::new(port, kind.unwrap_or(ServerKind::Ollama)))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListedModel {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_warning: Option<String>,
    /// The server says this model runs off this machine.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote: bool,
}

impl ListedModel {
    pub fn matches(&self, tag: &str) -> bool {
        self.name == tag || (!tag.contains(':') && self.name == format!("{tag}:latest"))
    }
}

/// Models the server reports. Ollama uses `/api/tags`. Everything else uses
/// `/v1/models`.
pub fn list_models(endpoint: &LocalEndpoint) -> Result<Vec<ListedModel>, String> {
    match endpoint.kind {
        ServerKind::Ollama => {
            let body = http(endpoint.port, "GET", "/api/tags", None)?;
            let models = crate::ollama::parse_tags(&body)?;
            Ok(models
                .into_iter()
                .map(|model| ListedModel {
                    name: model.name,
                    size: Some(model.size),
                    tools: model.tools,
                    tool_warning: model.tool_warning,
                    remote: model.remote,
                })
                .collect())
        }
        ServerKind::LmStudio | ServerKind::Openai => {
            let body = http(endpoint.port, "GET", "/v1/models", None)?;
            parse_openai_models(&body)
        }
    }
}

/// Ollama `/api/show` capabilities for one model, when the tags list did
/// not already say. Errors are ignored by the caller: the known list remains.
pub fn show_capabilities(port: u16, model: &str) -> Result<Option<Vec<String>>, String> {
    let payload = serde_json::json!({"model": model}).to_string();
    let body = http(port, "POST", "/api/show", Some(&payload))?;
    parse_show_capabilities(&body)
}

pub fn parse_show_capabilities(body: &str) -> Result<Option<Vec<String>>, String> {
    #[derive(Deserialize)]
    struct Show {
        capabilities: Option<Vec<String>>,
    }
    let show: Show =
        serde_json::from_str(body).map_err(|err| format!("unreadable /api/show: {err}"))?;
    Ok(show.capabilities)
}

pub fn parse_openai_models(body: &str) -> Result<Vec<ListedModel>, String> {
    #[derive(Deserialize)]
    struct Doc {
        #[serde(default)]
        data: Vec<Item>,
    }
    #[derive(Deserialize)]
    struct Item {
        #[serde(default)]
        id: String,
    }
    let doc: Doc =
        serde_json::from_str(body).map_err(|err| format!("unreadable /v1/models: {err}"))?;
    Ok(doc
        .data
        .into_iter()
        .filter(|item| !item.id.is_empty())
        .map(|item| {
            let (tools, tool_warning) = tool_fields(&item.id, None);
            let remote = crate::ollama::is_cloud_tag(&item.id);
            ListedModel {
                name: item.id,
                size: None,
                tools,
                tool_warning,
                remote,
            }
        })
        .collect())
}

pub fn http(port: u16, method: &str, path: &str, body: Option<&str>) -> Result<String, String> {
    let (status, resp) = exchange(port, method, path, body)?;
    if status != 200 {
        return Err(format!("{path} answered {status}"));
    }
    Ok(resp)
}

/// Status code and body. A missing status line is an error; 404 is a real answer.
fn exchange(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|err| format!("nothing answers on 127.0.0.1:{port} ({err})"))?;
    let _ = stream.set_read_timeout(Some(TIMEOUT));
    let _ = stream.set_write_timeout(Some(TIMEOUT));
    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| err.to_string())?;
    let mut raw = Vec::new();
    let _ = (&mut stream).take(8 * 1024 * 1024).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (head, resp) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("no HTTP response on 127.0.0.1:{port}"))?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("no HTTP status on 127.0.0.1:{port}"))?;
    let resp = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(resp)
    } else {
        resp.to_string()
    };
    Ok((status, resp))
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].trim_start_matches("\r\n");
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalServerStatus {
    pub url: String,
    pub port: u16,
    pub kind: ServerKind,
    /// True once someone set a server. False means the policy default.
    pub explicit: bool,
    pub running: bool,
    /// True when the probe saw POST `/v1/messages`. False when it did not, or the server is down.
    pub claude_supported: bool,
    /// `ollama`, `lmstudio`, or `responses`: how Codex is pointed once `/v1/responses` exists.
    pub codex_provider: String,
    /// Probed routes. Absent when the server is not answering.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<ServerCapabilities>,
    pub models: Vec<ListedModel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn status(ctx: &Shared) -> LocalServerStatus {
    let saved = ctx.local_server.lock().expect("local server").current();
    let endpoint = saved.clone().unwrap_or_else(|| {
        let port = crate::ollama::policy_port(&ctx.policy).unwrap_or(crate::ollama::DEFAULT_PORT);
        LocalEndpoint::new(port, ServerKind::Ollama)
    });
    let mut report = LocalServerStatus {
        url: endpoint.url.clone(),
        port: endpoint.port,
        kind: endpoint.kind,
        explicit: saved.is_some(),
        running: false,
        claude_supported: false,
        codex_provider: endpoint.codex_provider().to_string(),
        capabilities: None,
        models: Vec::new(),
        error: None,
    };
    match list_models(&endpoint) {
        Ok(models) => {
            report.running = true;
            report.models = models;
        }
        Err(err) => report.error = Some(err),
    }
    if report.running {
        match cached_capabilities(&ctx.local_server, endpoint.port) {
            Ok(caps) => {
                report.claude_supported = caps.messages;
                report.capabilities = Some(caps);
            }
            Err(err) => report.error = Some(err),
        }
    }
    report
}

pub fn status_response(ctx: &Shared) -> crate::httpx::HttpResponse {
    json_response(
        200,
        &serde_json::to_string(&status(ctx)).unwrap_or_else(|_| "{}".into()),
    )
}

#[derive(Deserialize)]
struct SetBody {
    #[serde(default)]
    url: String,
    #[serde(default)]
    kind: String,
}

pub fn set_response(ctx: &Shared, request: &HttpRequest) -> crate::httpx::HttpResponse {
    let body: SetBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return json_response(400, &format!("{{\"error\":\"{err}\"}}")),
    };
    let kind = if body.kind.is_empty() {
        None
    } else {
        match ServerKind::parse(&body.kind) {
            Some(kind) => Some(kind),
            None => {
                return json_response(
                    400,
                    "{\"error\":\"kind must be ollama, lmstudio, or openai\"}",
                )
            }
        }
    };
    let endpoint = match parse_server_url(&body.url, kind) {
        Ok(endpoint) => endpoint,
        Err(err) => return json_response(400, &serde_json::json!({"error": err}).to_string()),
    };
    if crate::ollama::policy_port(&ctx.policy).is_none() {
        return json_response(
            400,
            "{\"error\":\"this daemon's policy does not let sandboxes reach a local model server; add the upstream: ollama host rule\"}",
        );
    }
    if let Err(err) = save(ctx, &endpoint) {
        return json_response(500, &serde_json::json!({"error": err}).to_string());
    }
    status_response(ctx)
}

pub fn clear_response(ctx: &Shared) -> crate::httpx::HttpResponse {
    if let Err(err) = clear(ctx) {
        return json_response(500, &serde_json::json!({"error": err}).to_string());
    }
    status_response(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_only_loopback_with_a_port() {
        let ollama = parse_server_url("http://127.0.0.1:11434", None).unwrap();
        assert_eq!(ollama.port, 11434);
        assert_eq!(ollama.kind, ServerKind::Ollama);
        assert_eq!(ollama.url, "http://127.0.0.1:11434");
        assert_eq!(ollama.codex_provider(), "ollama");

        let local = parse_server_url("localhost:8080", None).unwrap();
        assert_eq!(local.port, 8080);
        assert_eq!(local.kind, ServerKind::Openai);
        assert_eq!(local.url, "http://127.0.0.1:8080");
        assert_eq!(local.codex_provider(), "responses");

        let studio = parse_server_url("http://127.0.0.1:1234/", None).unwrap();
        assert_eq!(studio.kind, ServerKind::LmStudio);
        assert_eq!(studio.codex_provider(), "lmstudio");
        // LM Studio on any other port is not the built-in provider.
        let moved = parse_server_url("http://127.0.0.1:1235", Some(ServerKind::LmStudio)).unwrap();
        assert_eq!(moved.codex_provider(), "responses");

        for bad in [
            "https://127.0.0.1:11434",
            "http://192.168.1.2:11434",
            "http://0.0.0.0:11434",
            "http://example.com:11434",
            "http://127.0.0.1",
            "http://127.0.0.1:11434/v1",
            "http://user:pass@127.0.0.1:11434",
            "http://10.0.0.1:8080",
            "",
        ] {
            assert!(
                parse_server_url(bad, None).is_err(),
                "{bad} should be refused"
            );
        }
    }

    #[test]
    fn tool_support_trusts_capabilities_then_a_known_list() {
        assert!(tool_warning("mistral", Some(&["tools".into()])).is_none());
        let listed = tool_warning("llama3.2", Some(&["completion".into()])).unwrap();
        assert!(listed.contains("does not list tool support"), "{listed}");
        assert!(tool_warning("llama3.2", None).is_none());
        assert!(tool_warning("llama3.2:latest", Some(&[])).is_none());
        for name in [
            "mistral",
            "mistral:7b",
            "library/codellama:13b",
            "phi",
            "gemma:2b",
        ] {
            let warning = tool_warning(name, None).unwrap();
            assert!(warning.contains("cannot call tools"), "{name}: {warning}");
        }
        for name in [
            "mistral-nemo",
            "mistral-small",
            "phi3",
            "gemma2",
            "llama3.2",
            "qwen3:14b",
        ] {
            assert!(
                tool_warning(name, None).is_none(),
                "{name} should not be warned"
            );
        }
        let (tools, warning) = tool_fields("mistral", None);
        assert_eq!(tools, Some(false));
        assert!(warning.is_some());
    }

    #[test]
    fn openai_model_lists_parse() {
        let models = parse_openai_models(
            r#"{"object":"list","data":[{"id":"mlx-community/Llama-3.2-3B-Instruct-4bit"},{"id":""},{"id":"mistral"}]}"#,
        )
        .unwrap();
        assert_eq!(models.len(), 2);
        assert!(models[0].matches("mlx-community/Llama-3.2-3B-Instruct-4bit"));
        assert!(models[1].tool_warning.is_some());
        assert!(parse_openai_models("nope").is_err());
        assert_eq!(
            parse_show_capabilities(r#"{"capabilities":["completion","tools"]}"#)
                .unwrap()
                .unwrap(),
            vec!["completion", "tools"]
        );
        assert!(parse_show_capabilities("{}").unwrap().is_none());
    }

    #[test]
    fn the_configured_port_is_the_only_loopback_port() {
        let policy = exeat_core::load_policy_str(
            "version: 1\ndefault: deny\nhosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama\n",
        )
        .unwrap();
        let shifted = policy_with_local_port(&policy, 8080);
        let session = exeat_core::Session::materialize(&shifted, "ses").unwrap();
        let empty = Vec::new();
        let allow = |port: u16| {
            exeat_core::decide_network(
                &shifted,
                &session,
                &exeat_core::NetworkRequest {
                    destination_host: "127.0.0.1",
                    destination_port: port,
                    method: "POST",
                    path: "/v1/chat/completions",
                    host_header: None,
                    headers: &empty,
                },
            )
        };
        match allow(8080) {
            exeat_core::Decision::Allow { upstream, .. } => {
                assert_eq!(upstream.as_deref(), Some("http://127.0.0.1:8080"));
            }
            other => panic!("8080 should be allowed, got {other:?}"),
        }
        for port in [11434_u16, 22, 1234] {
            let decision = allow(port);
            assert!(
                matches!(decision, exeat_core::Decision::Deny { .. }),
                "port {port} should be denied: {decision:?}"
            );
            assert!(decision.reason().contains("8080"), "{}", decision.reason());
        }
        // A policy with no local route is not given one by the setting.
        let closed = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let still = policy_with_local_port(&closed, 8080);
        assert!(still.hosts.is_empty());
    }

    #[test]
    fn a_local_run_policy_allows_only_the_one_port() {
        let policy = exeat_core::load_policy_str(
            r#"
version: 1
default: deny
hosts:
  - host: 127.0.0.1
    action: allow
    upstream: ollama
  - host: github.com
    action: allow
  - host: api.openai.com
    action: allow
"#,
        )
        .unwrap();
        let local = local_only_policy(&policy, 8080);
        assert_eq!(local.hosts.len(), 1);
        assert_eq!(local.hosts[0].host, "127.0.0.1");
        assert_eq!(
            local.hosts[0].upstream.as_deref(),
            Some("ollama://127.0.0.1:8080")
        );
        let session = exeat_core::Session::materialize(&local, "ses").unwrap();
        let empty = Vec::new();
        let allow = exeat_core::decide_network(
            &local,
            &session,
            &exeat_core::NetworkRequest {
                destination_host: "127.0.0.1",
                destination_port: 8080,
                method: "POST",
                path: "/v1/chat/completions",
                host_header: None,
                headers: &empty,
            },
        );
        assert!(matches!(allow, exeat_core::Decision::Allow { .. }));
        for (host, port) in [
            ("github.com", 443u16),
            ("api.openai.com", 443),
            ("127.0.0.1", 11434),
        ] {
            let decision = exeat_core::decide_network(
                &local,
                &session,
                &exeat_core::NetworkRequest {
                    destination_host: host,
                    destination_port: port,
                    method: "GET",
                    path: "/openai/plugins.git/info/refs",
                    host_header: None,
                    headers: &empty,
                },
            );
            assert!(
                matches!(decision, exeat_core::Decision::Deny { .. }),
                "{host}:{port} should be denied, got {decision:?}"
            );
        }
    }

    #[test]
    fn the_capability_gate_follows_the_routes_not_the_server_kind() {
        let chat_only = ServerCapabilities {
            messages: false,
            responses: false,
            chat: true,
        };
        assert!(capability_error("grok", chat_only).is_none());
        let claude = capability_error("claude", chat_only).unwrap();
        assert!(claude.contains("/v1/messages"), "{claude}");
        assert!(claude.contains("Grok Build"), "{claude}");
        assert!(claude.contains("LM Studio"), "{claude}");
        assert!(claude.contains("Ollama"), "{claude}");
        let codex = capability_error("codex", chat_only).unwrap();
        assert!(codex.contains("/v1/responses"), "{codex}");
        assert!(codex.contains("LM Studio"), "{codex}");
        assert!(!codex.contains("only on Ollama"), "{codex}");

        let studio = ServerCapabilities {
            messages: true,
            responses: true,
            chat: true,
        };
        for harness in ["claude", "codex", "grok"] {
            assert!(capability_error(harness, studio).is_none(), "{harness}");
        }

        let no_chat = ServerCapabilities {
            messages: true,
            responses: false,
            chat: false,
        };
        assert!(capability_error("claude", no_chat).is_none());
        let grok = capability_error("grok", no_chat).unwrap();
        assert!(grok.contains("/v1/chat/completions"), "{grok}");
        assert!(grok.contains("LM Studio"), "{grok}");
        let responses = capability_error("codex", no_chat).unwrap();
        assert!(responses.contains("/v1/responses"), "{responses}");
    }

    #[test]
    fn a_probe_counts_any_non_404_and_is_cached_per_port() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits2 = std::sync::Arc::clone(&hits);
        std::thread::spawn(move || {
            for mut sock in listener.incoming().flatten() {
                hits2.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf);
                let request = String::from_utf8_lossy(&buf);
                let status = if request.contains("POST /v1/messages ") {
                    404
                } else if request.contains("POST /v1/responses ") {
                    400
                } else {
                    200
                };
                let body = "nope";
                let _ = write!(
                    sock,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let state = Mutex::new(LocalServerState::default());
        let caps = cached_capabilities(&state, port).unwrap();
        assert!(!caps.messages);
        assert!(caps.responses, "400 means the route exists");
        assert!(caps.chat);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        let again = cached_capabilities(&state, port).unwrap();
        assert_eq!(again, caps);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "the second look uses the cache"
        );

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(cached_capabilities(&state, dead).is_err());
    }

    #[test]
    fn each_run_keeps_its_own_policy_and_an_unknown_source_is_denied() {
        let dir = std::env::temp_dir().join(format!("exeat-egress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let policy = exeat_core::load_policy_str(
            "version: 1\ndefault: deny\nhosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama\n  - host: github.com\n    action: allow\n",
        )
        .unwrap();
        let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
        let ctx = crate::harness::assemble(
            policy,
            secrets,
            dir.clone(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        ctx.bind_run("sbx_local", crate::state::RunEgress::Local { port: 8080 });
        ctx.bind_run("sbx_hosted", crate::state::RunEgress::Hosted);
        // Registered, but no address yet: the container has not reported one.
        let gap = effective_policy(&ctx, Some("10.0.0.8"));
        assert!(gap.hosts.is_empty(), "startup gap is deny-all");
        ctx.bind_run_ip("sbx_local", "10.0.0.8");
        ctx.bind_run_ip("sbx_hosted", "10.0.0.9");
        let local = effective_policy(&ctx, Some("10.0.0.8"));
        assert_eq!(local.hosts.len(), 1);
        assert_eq!(
            local.hosts[0].upstream.as_deref(),
            Some("ollama://127.0.0.1:8080")
        );
        let hosted = effective_policy(&ctx, Some("10.0.0.9"));
        assert!(
            hosted.hosts.iter().all(|host| host.host != "127.0.0.1"),
            "a hosted run does not reach the local model server"
        );
        assert!(hosted.hosts.iter().any(|host| host.host == "github.com"));
        ctx.unbind_run("sbx_hosted");
        let still = effective_policy(&ctx, Some("10.0.0.8"));
        assert_eq!(
            still.hosts.len(),
            1,
            "the other run exiting leaves this one"
        );
        assert!(effective_policy(&ctx, Some("10.0.0.9")).hosts.is_empty());
        ctx.bind_run("sbx_other", crate::state::RunEgress::Hosted);
        ctx.bind_run_ip("sbx_other", "10.0.0.8");
        assert!(
            effective_policy(&ctx, Some("10.0.0.8")).hosts.is_empty(),
            "two runs on one address is deny-all"
        );
        ctx.reserve_port(17331);
        let own = LocalEndpoint::new(17331, ServerKind::Openai);
        assert!(save(&ctx, &own).unwrap_err().contains("exeat"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_install_grant_opens_its_registry_for_that_sandbox_only_even_under_deny() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-install-grant-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = exeat_core::load_policy_str(
            "version: 1\ndefault: deny\nunlisted_sites: deny\nhosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama\n  - host: github.com\n    action: allow\n",
        )
        .unwrap();
        assert_eq!(policy.unlisted_sites, Some(exeat_core::Action::Deny));
        let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
        let ctx = crate::harness::assemble(
            policy,
            secrets,
            dir.clone(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        ctx.bind_run("sbx_tools", crate::state::RunEgress::Hosted);
        ctx.bind_run_ip("sbx_tools", "10.0.0.20");
        ctx.bind_run("sbx_other", crate::state::RunEgress::Hosted);
        ctx.bind_run_ip("sbx_other", "10.0.0.21");
        ctx.bind_run("sbx_local", crate::state::RunEgress::Local { port: 8080 });
        ctx.bind_run_ip("sbx_local", "10.0.0.22");
        let opens = |ip: &str| {
            let policy = effective_policy(&ctx, Some(ip));
            let headers = Vec::new();
            let decision = exeat_core::decide::decide_network(
                &policy,
                &ctx.session,
                &exeat_core::decide::NetworkRequest {
                    destination_host: "registry.npmjs.org",
                    destination_port: 443,
                    method: "CONNECT",
                    path: "/",
                    host_header: None,
                    headers: &headers,
                },
            );
            matches!(decision, exeat_core::decide::Decision::Allow { .. })
        };
        assert!(!opens("10.0.0.20"), "closed before the install");
        let grant = ctx
            .sites
            .open_for_install("sbx_tools", &["npmjs.org", "yarnpkg.com"]);
        assert!(opens("10.0.0.20"), "open during the install, under deny");
        assert!(!opens("10.0.0.21"), "not for another sandbox");
        assert!(!opens("10.0.0.22"), "not for a local run without a grant");
        assert!(
            effective_policy(&ctx, Some("10.0.0.99"))
                .allowed_sites
                .is_empty(),
            "an unknown source gets nothing"
        );
        let local = ctx.sites.grant("sbx_local", &["npmjs.org"]);
        assert!(opens("10.0.0.22"), "a local run's own install");
        assert_eq!(effective_policy(&ctx, Some("10.0.0.22")).hosts.len(), 1);
        drop(local);
        drop(grant);
        assert!(
            !opens("10.0.0.20"),
            "closed again when the grant is dropped"
        );
        assert!(!opens("10.0.0.22"));
        assert_eq!(ctx.sites.answer("sbx_tools", "npmjs.org"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_network_mode_refuses_the_daemons_own_ports() {
        use crate::state::HostListeners;

        // api, proxy, control, bridge. Zero is a socket that mode does not have.
        // 3128 and 3129 are the forwarder's in-guest ports, not host listeners,
        // except where a case below says that port is the host channel.
        let cases = [
            (
                "host-bridge",
                HostListeners {
                    api: 18080,
                    proxy: 18081,
                    control: 18082,
                    bridge: 18081,
                },
                vec![18080u16, 18081, 18082],
            ),
            (
                "proxy-container",
                HostListeners {
                    api: 18080,
                    proxy: 18090,
                    control: 18090,
                    bridge: 0,
                },
                vec![18080u16, 18090],
            ),
            (
                "apple-container",
                HostListeners {
                    api: 18080,
                    proxy: 17332,
                    control: 17332,
                    bridge: 17332,
                },
                vec![18080u16, 17332],
            ),
        ];
        for (mode, listeners, reserved) in cases {
            let dir =
                std::env::temp_dir().join(format!("exeat-ports-{}-{}", mode, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let policy = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
            let secrets = crate::secrets::SecretStore::load(&policy, None).unwrap();
            let ctx = crate::harness::assemble(
                policy,
                secrets,
                dir.clone(),
                std::time::Duration::from_secs(5),
            )
            .unwrap();
            ctx.reserve_host_listeners(listeners);
            for port in &reserved {
                assert!(ctx.port_is_reserved(*port), "{mode} reserves {port}");
                let err = save(&ctx, &LocalEndpoint::new(*port, ServerKind::Ollama)).unwrap_err();
                assert!(
                    err.contains(&format!("port {port} belongs to exeat itself")),
                    "{mode}: {err}"
                );
            }
            for port in [11434u16, 3128, 3129] {
                if reserved.contains(&port) {
                    continue;
                }
                assert!(
                    !ctx.port_is_reserved(port),
                    "{mode} does not reserve {port}"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
