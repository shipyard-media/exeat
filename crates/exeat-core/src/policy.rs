use crate::brand::placeholder_prefix;
use crate::error::{Error, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Ask,
}

fn action_deny() -> Action {
    Action::Deny
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRule {
    pub id: String,
    /// Host environment variable that holds the real secret. The sandbox
    /// receives a placeholder under this same name.
    pub env: String,
    /// More names the sandbox gets the same placeholder under, for agents
    /// that read a different variable (Codex's `exec` reads
    /// `CODEX_API_KEY`). The real value is still read from `env` only.
    #[serde(default)]
    pub also_env: Vec<String>,
    /// Header the proxy rewrites, matched case-insensitively.
    pub header: String,
    /// Prepended to both the placeholder check and the outgoing value.
    /// Use `"Bearer "` for Authorization bearer tokens.
    #[serde(default)]
    pub prefix: String,
    /// More prefixes accepted with the same placeholder in the same header.
    /// The outgoing value keeps the prefix the request used. `gh` sends
    /// `token <value>` and other GitHub clients send `Bearer <value>`.
    #[serde(default)]
    pub also_prefixes: Vec<String>,
    /// Also accept HTTP Basic auth whose user is this name and whose
    /// password is exactly the placeholder (git over HTTPS). The outgoing
    /// header is Basic auth with the same user and the real secret.
    #[serde(default)]
    pub basic_user: String,
    /// When empty, a per-session placeholder is generated.
    #[serde(default)]
    pub placeholder: String,
    pub hosts: Vec<String>,
    /// What the credential is, for the audit log and the setup check:
    /// `api-key` (the default), `grok-subscription` (an exeat-owned Grok
    /// sign-in whose access token the daemon refreshes on the host; see
    /// `exeat login grok --subscription`), or `codex-access-token`.
    /// `claude-subscription` still parses so an older policy file loads;
    /// that secret is then dropped and never injected.
    #[serde(default)]
    pub kind: String,
    /// The daemon starts without it. A missing optional secret gets no
    /// placeholder in any sandbox and is never injected.
    #[serde(default)]
    pub optional: bool,
}

/// Credential kinds a secret may declare.
/// `github-app` is the user token of the GitHub connection: the daemon reads
/// it from the connection it keeps on this Mac, never from `secrets.env`.
/// `claude-subscription` is accepted only so an older policy still loads;
/// [`Policy::normalize_and_validate`] then drops that secret.
pub const CREDENTIAL_KINDS: &[&str] = &[
    "api-key",
    "claude-subscription",
    "grok-subscription",
    "codex-access-token",
    "github-app",
];

/// Host variable names that hold a consumer Claude or Antigravity OAuth
/// token. exeat never loads, stores, or injects these.
pub const FORBIDDEN_CONSUMER_OAUTH_ENV: &[&str] = &[
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_OAUTH_TOKEN",
    "CLAUDE_SUBSCRIPTION",
    "ANTIGRAVITY_OAUTH_TOKEN",
    "AGY_OAUTH_TOKEN",
    "GOOGLE_ANTIGRAVITY_TOKEN",
];

/// True when `env` names a consumer subscription OAuth token that exeat
/// must not proxy.
pub fn is_forbidden_consumer_oauth_env(env: &str) -> bool {
    let upper = env.to_ascii_uppercase();
    FORBIDDEN_CONSUMER_OAUTH_ENV
        .iter()
        .any(|name| upper == *name)
}

/// True when `env` is a leftover Claude consumer OAuth variable.
pub fn is_claude_consumer_oauth_env(env: &str) -> bool {
    matches!(
        env.to_ascii_uppercase().as_str(),
        "CLAUDE_CODE_OAUTH_TOKEN" | "CLAUDE_OAUTH_TOKEN" | "CLAUDE_SUBSCRIPTION"
    )
}

/// True when `value` looks like a Claude consumer OAuth token
/// (`sk-ant-oat…`), not an Anthropic API key (`sk-ant-api…`).
pub fn is_claude_consumer_oauth_token(value: &str) -> bool {
    value.trim().starts_with("sk-ant-oat")
}

/// True when this policy secret is a consumer Claude or Antigravity OAuth
/// token. Those secrets are dropped at load and never injected.
pub fn is_forbidden_consumer_oauth(secret: &SecretRule) -> bool {
    secret.credential_kind() == "claude-subscription"
        || secret.id.eq_ignore_ascii_case("claude-subscription")
        || is_forbidden_consumer_oauth_env(&secret.env)
        || secret
            .also_env
            .iter()
            .any(|name| is_forbidden_consumer_oauth_env(name))
}

/// Request inspectors a host rule may name.
pub const INSPECTORS: &[&str] = &["github-git", "github-api"];

/// A sign-in with a subscription account rather than an API key.
/// Claude consumer OAuth is not a usable kind: it is dropped at load.
pub fn is_subscription_kind(kind: &str) -> bool {
    matches!(kind, "grok-subscription" | "codex-access-token")
}

/// What a kind's placeholder must start with for the agent to accept it.
/// Codex reads `CODEX_ACCESS_TOKEN` as a workspace access token only when it
/// starts with `at-`; anything else it parses as a JWT and refuses.
pub fn placeholder_start(kind: &str) -> &'static str {
    match kind {
        "codex-access-token" => "at-",
        _ => "",
    }
}

impl SecretRule {
    /// `api-key` unless the policy says otherwise.
    pub fn credential_kind(&self) -> &str {
        if self.kind.is_empty() {
            "api-key"
        } else {
            &self.kind
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRule {
    #[serde(default)]
    pub suffix: String,
    #[serde(default)]
    pub prefix_path: String,
    pub action: Action,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub methods: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRule {
    pub host: String,
    pub action: Action,
    /// When true, HTTPS is intercepted so the proxy can see the request.
    /// Forced on when `secret` is set.
    #[serde(default)]
    pub mitm: bool,
    #[serde(default)]
    pub secret: Option<String>,
    /// More than one credential for the host, for example a Claude
    /// subscription token or an API key for `api.anthropic.com`. The
    /// request is injected with the one whose placeholder it carries.
    /// After loading, this holds `secret` first and `secret` holds the first.
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub routes: Vec<RouteRule>,
    /// The host's credential is used only when a request presents its
    /// placeholder. A request with no credential header at all passes
    /// without one (public GitHub reads before a connection exists). A
    /// request with any other credential is still denied.
    #[serde(default)]
    pub credential_optional: bool,
    /// Named request inspector the daemon runs on the decrypted request
    /// (`github-git`, `github-api`). It can only make a decision stricter.
    #[serde(default)]
    pub inspect: String,
    /// Daemon-interpreted upstream hint: `mock`, `git`, or `http://127.0.0.1:port`.
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRule {
    pub argv0: String,
    #[serde(default)]
    pub args_prefix: Vec<String>,
    pub action: Action,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProfile {
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Arguments placed before a task prompt so the agent runs it without a
    /// terminal: `claude --permission-mode acceptEdits -p "task"`,
    /// `codex exec "task"`. When absent the default comes from the
    /// command's program name; see [`default_prompt_args`].
    #[serde(default)]
    pub prompt_args: Option<Vec<String>>,
    /// Alternative credentials, most preferred first. A run gets the
    /// placeholder of exactly one: the first configured on the host, or
    /// the one asked for (`exeat run --auth <id>`). The others get none,
    /// so a client that would prefer them (Claude Code prefers an API key
    /// over its OAuth token) cannot see them.
    #[serde(default)]
    pub auth: Vec<String>,
    /// The host may run single commands in this agent's sandboxes through
    /// `POST /v1/sessions/{id}/exec`. Set it on a profile that only keeps
    /// the sandbox open (`exeat mcp` uses the `tools` profile), not on one
    /// that runs its own agent.
    #[serde(default)]
    pub exec: bool,
    /// For an `exec: true` profile: stop the sandbox once no command has
    /// run in it for this many seconds, so a sandbox whose client went
    /// away without stopping it does not run on. Default 1800; 0 never
    /// stops it.
    #[serde(default)]
    pub idle_stop_secs: Option<u64>,
}

/// How long an `exec: true` sandbox may sit with no command before the
/// daemon stops it, unless its profile says otherwise.
pub const DEFAULT_IDLE_STOP_SECS: u64 = 1800;

impl AgentProfile {
    /// How long this profile's sandboxes may go without a command before
    /// the daemon stops them. None for agent profiles and for
    /// `idle_stop_secs: 0`.
    pub fn idle_stop(&self) -> Option<std::time::Duration> {
        if !self.exec {
            return None;
        }
        match self.idle_stop_secs.unwrap_or(DEFAULT_IDLE_STOP_SECS) {
            0 => None,
            secs => Some(std::time::Duration::from_secs(secs)),
        }
    }

    /// The profile's `prompt_args`, or the default for its program.
    pub fn effective_prompt_args(&self, name: &str) -> Vec<String> {
        if let Some(args) = &self.prompt_args {
            return args.clone();
        }
        let program = self
            .command
            .first()
            .map(|cmd| cmd.rsplit('/').next().unwrap_or(cmd).to_string())
            .unwrap_or_default();
        let by_program = default_prompt_args(&program);
        if by_program.is_empty() {
            default_prompt_args(name)
        } else {
            by_program
        }
    }
}

/// Which of an agent's `auth` secrets a run gets. `available` says whether
/// the host has the secret. `forced` is the one asked for by id; it must be
/// in the list and available. Otherwise the first available one, or none.
pub fn select_auth(
    agent: &AgentProfile,
    available: impl Fn(&str) -> bool,
    forced: Option<&str>,
) -> std::result::Result<Option<String>, String> {
    if let Some(id) = forced.filter(|id| !id.is_empty()) {
        if !agent.auth.iter().any(|candidate| candidate == id) {
            return Err(format!(
                "'{id}' is not one of this agent's credentials ({})",
                agent.auth.join(", ")
            ));
        }
        if !available(id) {
            return Err(format!(
                "the credential '{id}' is not configured on this Mac"
            ));
        }
        return Ok(Some(id.to_string()));
    }
    Ok(agent.auth.iter().find(|id| available(id)).cloned())
}

/// `A-Z`, `a-z`, digits, and `_`, not starting with a digit.
fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Non-interactive task arguments for the agents exeat knows: Claude Code
/// accepts workspace edits and prints one answer with
/// `--permission-mode acceptEdits -p`, Codex CLI (also under `--oss` for
/// Ollama) runs one task with `exec`, Grok Build runs one with `-p`.
/// Anything else gets none.
pub fn default_prompt_args(program_or_agent: &str) -> Vec<String> {
    match program_or_agent {
        "claude" | "claude-code" => {
            vec![
                "--permission-mode".into(),
                "acceptEdits".into(),
                "-p".into(),
            ]
        }
        "codex" | "codex-cli" | "ollama" => vec!["exec".into()],
        "grok" => vec!["-p".into()],
        "agy" => vec!["-p".into()],
        _ => Vec::new(),
    }
}

/// A local program allowed to call frontier models through the daemon
/// socket. Absent clients are denied. This is not on by default.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientRule {
    /// Provider names: `anthropic`, `brave`, `exa`, `gemini`, `groq`, `openai`, `openrouter`, `tavily`, `xai`,
    /// `github` for read-only GitHub egress, and `google` for Gmail and
    /// Calendar egress on the host socket.
    #[serde(default)]
    pub providers: Vec<String>,
    /// Globs matched against the JSON body's `model` (`claude-*`).
    #[serde(default)]
    pub models: Vec<String>,
    /// Input plus output tokens, UTC day. Absent means no token cap.
    #[serde(default)]
    pub daily_token_cap: Option<u64>,
    /// USD, UTC day. Absent means no cost cap. YAML integers are accepted.
    #[serde(default, deserialize_with = "de_opt_f64")]
    pub daily_cost_cap_usd: Option<f64>,
}

fn de_opt_f64<'de, D>(deserializer: D) -> std::result::Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_yaml::Value::deserialize(deserializer)?;
    match value {
        serde_yaml::Value::Null => Ok(None),
        serde_yaml::Value::Number(number) => {
            if let Some(value) = number.as_f64() {
                Ok(Some(value))
            } else if let Some(value) = number.as_i64() {
                Ok(Some(value as f64))
            } else if let Some(value) = number.as_u64() {
                Ok(Some(value as f64))
            } else {
                Err(serde::de::Error::custom("bad daily_cost_cap_usd"))
            }
        }
        serde_yaml::Value::String(text) => text
            .parse::<f64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("bad daily_cost_cap_usd")),
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "one")]
    pub version: u32,
    #[serde(rename = "default", default = "action_deny")]
    pub fallback: Action,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentProfile>,
    #[serde(default)]
    pub secrets: Vec<SecretRule>,
    #[serde(default)]
    pub hosts: Vec<HostRule>,
    #[serde(default)]
    pub commands: Vec<CommandRule>,
    /// Local egress clients. Empty denies every caller. `planloopd` is the
    /// client; `skipperd` is only an alias for that rule (see [`client_rule`]).
    #[serde(default)]
    pub clients: BTreeMap<String, ClientRule>,
    /// How long an ask waits for a person, in seconds. Git receives a 403
    /// when this elapses, so the push does not hang past it.
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    /// What happens to a host the policy does not list when `default` is
    /// `deny`: `ask` asks the person whether the sandbox may open that site,
    /// on ports 80 and 443 only, and `deny` refuses it. A file that doesn't
    /// say means `ask` (see [`Policy::new_sites`]): files written before the
    /// setting existed say nothing, and asking opens nothing by itself.
    /// IP literals, explicit deny rules and every other refusal are not
    /// affected. A file can't say `allow`: only the person's choice in an
    /// app can open any site, and the daemon sets that here for hosted runs.
    #[serde(default)]
    pub unlisted_sites: Option<Action>,
    /// Sites the person chose "Always Allow" for. Never read from the
    /// policy file: the daemon fills it from its own state for hosted runs.
    #[serde(skip)]
    pub allowed_sites: BTreeSet<String>,
    #[serde(skip)]
    pub source: Option<String>,
    /// What the file didn't have and was added when it was loaded
    /// ([`crate::policy_github`]). The file itself stays as it is.
    #[serde(skip)]
    pub filled_in: Vec<String>,
}

fn default_approval_timeout() -> u64 {
    600
}

fn one() -> u32 {
    1
}

impl Policy {
    /// How a host the policy doesn't list is treated: what it says, or `ask`.
    pub fn new_sites(&self) -> Action {
        self.unlisted_sites.unwrap_or(Action::Ask)
    }

    pub fn secret(&self, id: &str) -> Option<&SecretRule> {
        self.secrets.iter().find(|s| s.id == id)
    }

    pub fn agent(&self, name: &str) -> Option<&AgentProfile> {
        self.agents.get(name).or_else(|| match name {
            "claude-code" => self.agents.get("claude"),
            "codex-cli" => self.agents.get("codex"),
            _ => None,
        })
    }

    pub fn normalize_and_validate(&mut self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::new(format!(
                "unsupported policy version {} (want 1)",
                self.version
            )));
        }
        if self.unlisted_sites == Some(Action::Allow) {
            return Err(Error::new(
                "unlisted_sites may be deny or ask; list a host to allow it",
            ));
        }
        let mut ids = BTreeSet::new();
        for secret in &mut self.secrets {
            if secret.id.is_empty() || !ids.insert(secret.id.clone()) {
                return Err(Error::new(format!(
                    "duplicate or empty secret id '{}'",
                    secret.id
                )));
            }
            if secret.env.is_empty() || secret.header.is_empty() {
                return Err(Error::new(format!(
                    "secret '{}' needs env and header",
                    secret.id
                )));
            }
            if secret.hosts.is_empty() {
                return Err(Error::new(format!(
                    "secret '{}' must list at least one host",
                    secret.id
                )));
            }
            for name in &secret.also_env {
                if !valid_env_name(name) || *name == secret.env {
                    return Err(Error::new(format!(
                        "secret '{}' has an invalid also_env name '{name}'",
                        secret.id
                    )));
                }
            }
            if !secret.kind.is_empty() && !CREDENTIAL_KINDS.contains(&secret.kind.as_str()) {
                return Err(Error::new(format!(
                    "secret '{}' has unknown kind '{}' (expected {})",
                    secret.id,
                    secret.kind,
                    CREDENTIAL_KINDS.join(" or ")
                )));
            }
            if !secret.basic_user.is_empty()
                && (secret.basic_user.contains(':')
                    || !secret.header.eq_ignore_ascii_case("authorization"))
            {
                return Err(Error::new(format!(
                    "secret '{}' basic_user needs header authorization and a name without ':'",
                    secret.id
                )));
            }
            if secret.kind == "github-app" && !secret.placeholder.is_empty() {
                return Err(Error::new(format!(
                    "secret '{}' is the GitHub connection and gets a per-session placeholder",
                    secret.id
                )));
            }
            secret.header = secret.header.to_ascii_lowercase();
            for host in &mut secret.hosts {
                *host = normalize_host(host)?;
            }
        }
        let secret_hosts: Vec<(String, Vec<String>)> = self
            .secrets
            .iter()
            .map(|secret| (secret.id.clone(), secret.hosts.clone()))
            .collect();
        let mut exact_hosts = BTreeSet::new();
        for host in &mut self.hosts {
            host.host = normalize_host(&host.host)?;
            if let Some(first) = host.secret.clone() {
                host.secrets.retain(|id| id != &first);
                host.secrets.insert(0, first);
            }
            host.secret = host.secrets.first().cloned();
            if !host.secrets.is_empty() {
                host.mitm = true;
            }
            if !host.host.starts_with("*.") && !exact_hosts.insert(host.host.clone()) {
                return Err(Error::new(format!("duplicate host rule '{}'", host.host)));
            }
            for id in &host.secrets {
                let Some((_, hosts)) = secret_hosts.iter().find(|(secret_id, _)| secret_id == id)
                else {
                    return Err(Error::new(format!(
                        "host '{}' references unknown secret '{id}'",
                        host.host
                    )));
                };
                if !hosts.iter().any(|pattern| pattern == &host.host) {
                    return Err(Error::new(format!(
                        "secret '{id}' does not list host '{}'",
                        host.host
                    )));
                }
            }
            if host.credential_optional && host.secrets.is_empty() {
                return Err(Error::new(format!(
                    "host '{}' has credential_optional but no secret",
                    host.host
                )));
            }
            if !host.inspect.is_empty() && !INSPECTORS.contains(&host.inspect.as_str()) {
                return Err(Error::new(format!(
                    "host '{}' has unknown inspect '{}' (expected {})",
                    host.host,
                    host.inspect,
                    INSPECTORS.join(" or ")
                )));
            }
            if !host.inspect.is_empty() && !host.mitm {
                return Err(Error::new(format!(
                    "inspector on '{}' requires MITM decryption",
                    host.host
                )));
            }
            for method in &mut host.methods {
                *method = method.to_ascii_uppercase();
            }
            for route in &mut host.routes {
                if route.suffix.is_empty() && route.prefix_path.is_empty() {
                    return Err(Error::new(format!(
                        "route on '{}' needs suffix or prefix_path",
                        host.host
                    )));
                }
                for method in &mut route.methods {
                    *method = method.to_ascii_uppercase();
                }
                if route.label.is_empty() && route.action == Action::Ask {
                    route.label = "approval required".to_string();
                }
            }
        }
        let mut commands = BTreeSet::new();
        for command in &mut self.commands {
            command.argv0 = basename(&command.argv0).to_ascii_lowercase();
            if command.argv0.is_empty() {
                return Err(Error::new("command rule missing argv0"));
            }
            if command.label.is_empty() {
                command.label = format!("{} {}", command.argv0, command.args_prefix.join(" "));
                command.label = command.label.trim().to_string();
            }
            let key = format!("{}:{:?}", command.argv0, command.args_prefix);
            if !commands.insert(key) {
                return Err(Error::new(format!(
                    "duplicate command rule for {}",
                    command.argv0
                )));
            }
        }
        for (name, agent) in &self.agents {
            for id in &agent.auth {
                if self.secret(id).is_none() {
                    return Err(Error::new(format!(
                        "agent '{name}' lists unknown auth secret '{id}'"
                    )));
                }
            }
            for id in &agent.secrets {
                if self.secret(id).is_none() {
                    return Err(Error::new(format!(
                        "agent '{name}' references unknown secret '{id}'"
                    )));
                }
            }
        }
        for (name, client) in &self.clients {
            if !valid_client_name(name) {
                return Err(Error::new(format!(
                    "client '{name}' must be 1-64 of A-Z, a-z, digits, '.', '_' or '-'"
                )));
            }
            for provider in &client.providers {
                if provider != "github"
                    && provider != "google"
                    && provider != "mcp"
                    && !crate::egress::KNOWN_PROVIDERS.contains(&provider.as_str())
                {
                    return Err(Error::new(format!(
                        "client '{name}' lists unknown provider '{provider}'"
                    )));
                }
            }
            for pattern in &client.models {
                if pattern.is_empty()
                    || pattern.chars().any(|c| c.is_control() || c == ' ')
                    || pattern.len() > 128
                {
                    return Err(Error::new(format!(
                        "client '{name}' has an invalid model glob"
                    )));
                }
            }
            if let Some(cost) = client.daily_cost_cap_usd {
                if !cost.is_finite() || cost < 0.0 {
                    return Err(Error::new(format!(
                        "client '{name}' has a negative daily_cost_cap_usd"
                    )));
                }
            }
        }
        self.drop_forbidden_consumer_oauth();
        Ok(())
    }

    /// Drop Claude and Antigravity consumer OAuth secrets after the file
    /// has been validated, so an older policy still loads and the daemon
    /// never injects those tokens.
    fn drop_forbidden_consumer_oauth(&mut self) {
        let dropped: BTreeSet<String> = self
            .secrets
            .iter()
            .filter(|secret| is_forbidden_consumer_oauth(secret))
            .map(|secret| secret.id.clone())
            .collect();
        if dropped.is_empty() {
            return;
        }
        self.secrets.retain(|secret| !dropped.contains(&secret.id));
        for host in &mut self.hosts {
            let had_secrets = !host.secrets.is_empty() || host.secret.is_some();
            host.secrets.retain(|id| !dropped.contains(id));
            if host.secret.as_ref().is_none_or(|id| {
                dropped.contains(id) || !host.secrets.iter().any(|keep| keep == id)
            }) {
                host.secret = host.secrets.first().cloned();
            }
            // A host whose only credential was a dropped consumer OAuth
            // token must not become an open pass-through.
            if had_secrets && host.secrets.is_empty() {
                host.action = Action::Deny;
                host.secret = None;
                host.routes.clear();
                host.credential_optional = false;
            }
        }
        for agent in self.agents.values_mut() {
            agent.auth.retain(|id| !dropped.contains(id));
            agent.secrets.retain(|id| !dropped.contains(id));
        }
    }
}

/// Load-time notes for a dollar cap that does not cover every call. The
/// policy still loads. Only OpenRouter reports `usage.cost`.
pub fn cost_cap_warnings(policy: &Policy) -> Vec<String> {
    let mut warnings = Vec::new();
    for (name, client) in &policy.clients {
        if client.daily_cost_cap_usd.is_none() {
            continue;
        }
        let silent: Vec<&str> = client
            .providers
            .iter()
            .filter(|provider| !crate::egress::provider_reports_cost(provider))
            .map(String::as_str)
            .collect();
        let reports = client.providers.len() - silent.len();
        if reports == 0 {
            let listed = if silent.is_empty() {
                "none".to_string()
            } else {
                silent.join(", ")
            };
            if client.daily_token_cap.is_none() {
                warnings.push(format!(
                    "client '{name}' has daily_cost_cap_usd but none of its providers report a cost ({listed}) and it has no daily_token_cap. No dollar limit is enforced for this client"
                ));
            } else {
                warnings.push(format!(
                    "client '{name}' has daily_cost_cap_usd but none of its providers report a cost ({listed}). The dollar cap is not enforced; only daily_token_cap is"
                ));
            }
        } else if !silent.is_empty() {
            warnings.push(format!(
                "client '{name}' has daily_cost_cap_usd, but these providers do not report a cost and their calls do not add to it: {}. OpenRouter calls still do",
                silent.join(", ")
            ));
        }
    }
    warnings
}

/// `planloopd` is the local egress client. `skipperd` is its previous name.
/// Remove the alias after planloop repins.
pub const PLANLOOPD_CLIENT: &str = "planloopd";
/// Temporary. Remove after planloop repins.
pub const SKIPPERD_CLIENT_ALIAS: &str = "skipperd";

/// Id used for the daily cap. The deprecated header counts against `planloopd`.
pub fn policy_client_name(name: &str) -> &str {
    if name == SKIPPERD_CLIENT_ALIAS {
        PLANLOOPD_CLIENT
    } else {
        name
    }
}

/// The rule for `name`. `skipperd` and `planloopd` are one client: the
/// `planloopd` entry wins, and a file that still only lists `skipperd` is
/// used for both headers. Any other name is exact. The header is advisory
/// and does not allow a caller the socket would otherwise refuse.
pub fn client_rule<'a>(policy: &'a Policy, name: &str) -> Option<&'a ClientRule> {
    let canonical = policy_client_name(name);
    policy.clients.get(canonical).or_else(|| {
        if canonical == PLANLOOPD_CLIENT {
            policy.clients.get(SKIPPERD_CLIENT_ALIAS)
        } else {
            None
        }
    })
}

fn valid_client_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

pub fn load_policy_str(text: &str) -> Result<Policy> {
    let mut policy: Policy =
        serde_yaml::from_str(text).map_err(|e| Error::new(format!("policy YAML: {e}")))?;
    policy.normalize_and_validate()?;
    Ok(policy)
}

/// Per-session placeholder material. Real secrets are not stored here.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    /// secret id -> placeholder token (without prefix)
    pub placeholders: BTreeMap<String, String>,
}

impl Session {
    pub fn materialize(policy: &Policy, id: impl Into<String>) -> Result<Self> {
        let mut placeholders = BTreeMap::new();
        for secret in &policy.secrets {
            let placeholder = if secret.placeholder.is_empty() {
                format!(
                    "{}{}{}",
                    placeholder_start(secret.credential_kind()),
                    placeholder_prefix(),
                    random_token(16)?
                )
            } else {
                secret.placeholder.clone()
            };
            if placeholder.contains('\n') || placeholder.contains('\r') {
                return Err(Error::new(format!(
                    "placeholder for '{}' contains a newline",
                    secret.id
                )));
            }
            placeholders.insert(secret.id.clone(), placeholder);
        }
        Ok(Self {
            id: id.into(),
            placeholders,
        })
    }

    pub fn placeholder(&self, secret_id: &str) -> Option<&str> {
        self.placeholders.get(secret_id).map(String::as_str)
    }
}

pub fn normalize_host(host: &str) -> Result<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(Error::new("empty host"));
    }
    if let Some(rest) = host.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || rest.starts_with('.') || rest.ends_with('.') {
            return Err(Error::new(format!("bad wildcard host '{host}'")));
        }
    } else if host.contains('*') {
        return Err(Error::new(format!(
            "only a leading '*.' wildcard is supported, got '{host}'"
        )));
    }
    Ok(host)
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = pattern.strip_prefix("*.") {
        host.len() > rest.len() + 1 && host.ends_with(&format!(".{rest}"))
    } else {
        pattern == host
    }
}

pub fn is_ip_host(host: &str) -> bool {
    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    trimmed.parse::<std::net::IpAddr>().is_ok()
}

pub fn basename(argv0: &str) -> &str {
    argv0.rsplit(['/', '\\']).next().unwrap_or(argv0)
}

pub fn random_token(nbytes: usize) -> Result<String> {
    let mut buf = vec![0u8; nbytes];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| Error::new(format!("open urandom: {e}")))?;
    std::io::Read::read_exact(&mut file, &mut buf)
        .map_err(|e| Error::new(format!("read urandom: {e}")))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspector_requires_decryption() {
        let policy =
            "version: 1\nhosts:\n  - host: github.com\n    action: allow\n    inspect: github-git";
        assert!(load_policy_str(policy)
            .unwrap_err()
            .to_string()
            .contains("MITM"));
    }

    #[test]
    fn a_secret_can_name_more_sandbox_variables() {
        let ok = load_policy_str(
            "version: 1\nsecrets:\n  - id: openai\n    env: OPENAI_API_KEY\n    also_env: [CODEX_API_KEY]\n    header: authorization\n    prefix: \"Bearer \"\n    hosts: [api.openai.com]\n",
        )
        .unwrap();
        assert_eq!(ok.secrets[0].also_env, vec!["CODEX_API_KEY"]);
        let old = load_policy_str(
            "version: 1\nsecrets:\n  - id: a\n    env: A_KEY\n    header: x-api-key\n    hosts: [a.example.com]\n",
        )
        .unwrap();
        assert!(old.secrets[0].also_env.is_empty(), "env alone still works");
        for bad in ["\"BAD NAME\"", "\"1KEY\"", "OPENAI_API_KEY", "\"\""] {
            let yaml = format!(
                "version: 1\nsecrets:\n  - id: openai\n    env: OPENAI_API_KEY\n    also_env: [{bad}]\n    header: authorization\n    hosts: [api.openai.com]\n"
            );
            assert!(load_policy_str(&yaml).is_err(), "{bad}");
        }
    }

    #[test]
    fn prompt_args_come_from_the_profile_or_the_program() {
        let policy = load_policy_str(
            "version: 1\nagents:\n  claude:\n    image: i\n    command: [\"claude\"]\n  ollama:\n    image: i\n    command: [\"codex\", \"--oss\"]\n  mine:\n    image: i\n    command: [\"/usr/bin/aider\"]\n    prompt_args: [\"--message\"]\n  other:\n    image: i\n    command: [\"sh\"]\n",
        )
        .unwrap();
        let args = |name: &str| policy.agent(name).unwrap().effective_prompt_args(name);
        assert_eq!(
            args("claude"),
            vec!["--permission-mode", "acceptEdits", "-p"]
        );
        assert_eq!(args("ollama"), vec!["exec"]);
        assert_eq!(args("mine"), vec!["--message"]);
        assert!(args("other").is_empty());
        assert_eq!(default_prompt_args("codex"), vec!["exec"]);
        assert_eq!(
            default_prompt_args("claude"),
            vec!["--permission-mode", "acceptEdits", "-p"]
        );
        assert_eq!(
            default_prompt_args("claude-code"),
            vec!["--permission-mode", "acceptEdits", "-p"]
        );
    }

    #[test]
    fn claude_policy_accepts_edits_in_headless_runs() {
        let policy = load_policy_str(include_str!("../../../policies/claude.yaml")).unwrap();
        let args = policy
            .agent("claude")
            .unwrap()
            .effective_prompt_args("claude");
        assert_eq!(args, vec!["--permission-mode", "acceptEdits", "-p"]);
        assert!(
            !args.iter().any(|arg| arg == "--dangerously-skip-permissions"),
            "Claude keeps its other permission checks; the sandbox already gates egress and git push"
        );
        assert!(policy.secret("claude-subscription").is_none());
        assert!(policy.secret("anthropic").is_some());
        assert_eq!(
            policy.agent("claude").unwrap().auth,
            vec!["anthropic".to_string()]
        );
        let yaml = include_str!("../../../policies/claude.yaml");
        assert!(!yaml.contains("kind: claude-subscription"));
        assert!(!yaml.contains("env: CLAUDE_CODE_OAUTH_TOKEN"));
        assert!(!yaml.contains("id: claude-subscription"));
        let packaged = include_str!("../../exeat-cli/assets/policies/claude.yaml");
        assert_eq!(yaml, packaged);
        let agy = include_str!("../../../policies/agy.yaml");
        assert!(!agy.contains("kind: claude-subscription"));
        assert!(!agy.to_ascii_lowercase().contains("oauth_token"));
        assert!(agy.contains("GEMINI_API_KEY"));
        assert!(!agy.contains("secret: agy") && !agy.contains("id: agy-oauth"));
        let packaged_agy = include_str!("../../exeat-cli/assets/policies/agy.yaml");
        assert_eq!(agy, packaged_agy);
    }

    #[test]
    fn an_older_claude_oauth_policy_loads_and_drops_the_token() {
        let policy = load_policy_str(
            r#"
version: 1
default: deny
agents:
  claude:
    image: i
    command: [claude]
    auth: [claude-subscription, anthropic]
secrets:
  - id: claude-subscription
    kind: claude-subscription
    env: CLAUDE_CODE_OAUTH_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: [api.anthropic.com]
    optional: true
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: [api.anthropic.com]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secrets: [claude-subscription, anthropic]
"#,
        )
        .unwrap();
        assert!(policy.secret("claude-subscription").is_none());
        assert!(policy.secret("anthropic").is_some());
        assert_eq!(
            policy.agent("claude").unwrap().auth,
            vec!["anthropic".to_string()]
        );
        assert_eq!(policy.hosts[0].secrets, vec!["anthropic".to_string()]);
        assert_eq!(policy.hosts[0].secret.as_deref(), Some("anthropic"));
        assert_eq!(policy.hosts[0].action, Action::Allow);
    }

    #[test]
    fn a_host_bound_only_to_claude_oauth_fails_closed() {
        let policy = load_policy_str(
            r#"
version: 1
default: deny
secrets:
  - id: claude-subscription
    kind: claude-subscription
    env: CLAUDE_CODE_OAUTH_TOKEN
    header: authorization
    prefix: "Bearer "
    hosts: [api.anthropic.com]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secret: claude-subscription
    methods: [GET, POST]
    routes:
      - prefix_path: /v1
        action: allow
"#,
        )
        .unwrap();
        assert!(policy.secret("claude-subscription").is_none());
        assert!(policy.hosts[0].secrets.is_empty());
        assert!(policy.hosts[0].secret.is_none());
        assert_eq!(policy.hosts[0].action, Action::Deny);
        assert!(policy.hosts[0].routes.is_empty());
    }

    #[test]
    fn wildcard_does_not_match_apex_or_sibling() {
        assert!(host_matches(
            "*.githubusercontent.com",
            "raw.githubusercontent.com"
        ));
        assert!(!host_matches(
            "*.githubusercontent.com",
            "githubusercontent.com"
        ));
        assert!(!host_matches(
            "*.githubusercontent.com",
            "raw.githubusercontent.com.evil.test"
        ));
        assert!(!host_matches("github.com", "notgithub.com"));
    }

    #[test]
    fn egress_clients_default_to_empty_and_accept_an_integer_cost_cap() {
        let bare = load_policy_str("version: 1\ndefault: deny\n").unwrap();
        assert!(bare.clients.is_empty());
        let policy = load_policy_str(
            "version: 1\nclients:\n  planloopd:\n    providers: [openai]\n    models: [\"gpt-*\"]\n    daily_token_cap: 10\n    daily_cost_cap_usd: 20\n",
        )
        .unwrap();
        let client = policy.clients.get("planloopd").unwrap();
        assert_eq!(client.daily_token_cap, Some(10));
        assert_eq!(client.daily_cost_cap_usd, Some(20.0));
        assert!(load_policy_str(
            "version: 1\nclients:\n  skipperd:\n    providers: [azure]\n    models: [\"gpt-*\"]\n"
        )
        .is_err());
        let shared = client_rule(&policy, "planloopd").unwrap();
        assert!(std::ptr::eq(
            shared,
            client_rule(&policy, "skipperd").unwrap()
        ));
        assert!(client_rule(&policy, "other").is_none());
        let legacy = load_policy_str(
            "version: 1\nclients:\n  skipperd:\n    providers: [openai]\n    models: [\"gpt-*\"]\n",
        )
        .unwrap();
        assert!(std::ptr::eq(
            client_rule(&legacy, "skipperd").unwrap(),
            client_rule(&legacy, "planloopd").unwrap()
        ));
        // An older file with a dollar cap still loads. OpenAI does not
        // report a cost, so the load warns instead of rejecting the file.
        assert_eq!(cost_cap_warnings(&policy).len(), 1);
        assert!(cost_cap_warnings(&legacy).is_empty());
    }

    #[test]
    fn dollar_cap_warns_only_when_no_provider_reports_cost() {
        let openai = load_policy_str(
            "version: 1\nclients:\n  bench:\n    providers: [anthropic, groq, openai, xai]\n    models: [\"*\"]\n    daily_token_cap: 10\n    daily_cost_cap_usd: 20\n",
        )
        .unwrap();
        let warnings = cost_cap_warnings(&openai);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("bench"));
        assert!(warnings[0].contains("only daily_token_cap is"));
        assert!(!warnings[0].contains("No dollar limit is enforced"));
        let mixed = load_policy_str(
            "version: 1\nclients:\n  bench:\n    providers: [openai, openrouter]\n    daily_cost_cap_usd: 1\n",
        )
        .unwrap();
        let mixed_warnings = cost_cap_warnings(&mixed);
        assert_eq!(mixed_warnings.len(), 1, "{mixed_warnings:?}");
        assert!(mixed_warnings[0].contains("openai"));
        assert!(mixed_warnings[0].contains("do not add"));
        let unlimited = load_policy_str(
            "version: 1\nclients:\n  costly:\n    providers: [openai]\n    daily_cost_cap_usd: 1\n",
        )
        .unwrap();
        let unlimited_warnings = cost_cap_warnings(&unlimited);
        assert_eq!(unlimited_warnings.len(), 1, "{unlimited_warnings:?}");
        assert!(unlimited_warnings[0].contains("No dollar limit is enforced"));
        assert!(unlimited_warnings[0].contains("costly"));
        let tokens = load_policy_str(
            "version: 1\nclients:\n  bench:\n    providers: [openai]\n    daily_token_cap: 10\n",
        )
        .unwrap();
        assert!(cost_cap_warnings(&tokens).is_empty());
        let priced = load_policy_str(
            "version: 1\nclients:\n  bench:\n    providers: [openrouter]\n    daily_cost_cap_usd: 1\n",
        )
        .unwrap();
        assert!(cost_cap_warnings(&priced).is_empty());
    }
}
