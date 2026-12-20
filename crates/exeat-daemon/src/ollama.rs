//! `GET /v1/ollama`: is Ollama installed and running on this Mac, and which
//! models does it have. Every part is best effort: a missing binary or a
//! stopped server is reported in fields, never as a failed call.
//!
//! The daemon talks to Ollama the way the sandbox does, on 127.0.0.1 at the
//! port the policy's `ollama` upstream names (11434 by default). It does
//! not pull models; that stays the user's explicit choice.

use exeat_core::Policy;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Ollama's own default port.
pub const DEFAULT_PORT: u16 = 11434;
const TIMEOUT: Duration = Duration::from_millis(1500);
/// Where Ollama is installed on a Mac when it is not on PATH.
const EXTRA_DIRS: &[&str] = &["/usr/local/bin", "/opt/homebrew/bin"];
const APP_PATH: &str = "/Applications/Ollama.app";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OllamaModel {
    /// The tag to run, such as `llama3.2:latest`.
    pub name: String,
    /// Bytes on disk.
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// `Some(true)` when Ollama lists a tools capability, `Some(false)` when
    /// it lists capabilities without tools, `None` when it did not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<bool>,
    /// Why this model likely cannot work as a coding agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_warning: Option<String>,
    /// Ollama would run this model off this Mac.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote: bool,
}

/// A tag Ollama runs in its cloud, so the prompt would leave this Mac.
pub fn is_cloud_tag(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    name.ends_with("-cloud") || name.ends_with(":cloud")
}

/// True when a JSON request body names a cloud model.
pub fn body_requests_cloud_model(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    value
        .get("model")
        .and_then(|item| item.as_str())
        .is_some_and(is_cloud_tag)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OllamaStatus {
    pub installed: bool,
    /// The binary or app that was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub models: Vec<OllamaModel>,
    /// `http://127.0.0.1:11434`, as the sandbox reaches it through the proxy.
    pub endpoint: String,
    /// The loaded policy lets sandboxes reach Ollama.
    pub policy_allows: bool,
    /// Why `running` is false or `models` is empty, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The port the policy's `ollama` upstream names, if any host rule has one.
pub fn policy_port(policy: &Policy) -> Option<u16> {
    policy.hosts.iter().find_map(|host| {
        let upstream = host.upstream.as_deref()?;
        if upstream == "ollama" {
            return Some(DEFAULT_PORT);
        }
        let rest = upstream.strip_prefix("ollama://")?;
        let (ip, port) = rest.rsplit_once(':')?;
        (ip == "127.0.0.1" || ip == "localhost")
            .then(|| port.parse().ok())
            .flatten()
    })
}

/// The first `ollama` binary in `path_dirs` or the extra directories, or the
/// app bundle. `exists` is injectable for tests.
pub fn find_install(path_var: &str, exists: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    let dirs = path_var
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .chain(EXTRA_DIRS.iter().map(PathBuf::from));
    for dir in dirs {
        let candidate = dir.join("ollama");
        if exists(&candidate) {
            return Some(candidate);
        }
    }
    let app = PathBuf::from(APP_PATH);
    exists(&app).then_some(app)
}

#[derive(Deserialize)]
struct Tags {
    #[serde(default)]
    models: Vec<TagModel>,
}

#[derive(Deserialize)]
struct TagModel {
    #[serde(default)]
    name: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    details: Option<TagDetails>,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
    #[serde(default)]
    remote_model: Option<String>,
    #[serde(default)]
    remote_host: Option<String>,
}

#[derive(Deserialize)]
struct TagDetails {
    #[serde(default)]
    parameter_size: Option<String>,
    #[serde(default)]
    family: Option<String>,
}

/// Models from an `/api/tags` body.
pub fn parse_tags(body: &str) -> Result<Vec<OllamaModel>, String> {
    let tags: Tags =
        serde_json::from_str(body).map_err(|err| format!("unreadable /api/tags: {err}"))?;
    Ok(tags
        .models
        .into_iter()
        .filter_map(|model| {
            let name = if model.name.is_empty() {
                model.model
            } else {
                model.name
            };
            (!name.is_empty()).then(|| {
                let (tools, tool_warning) =
                    crate::localserver::tool_fields(&name, model.capabilities.as_deref());
                let remote = is_cloud_tag(&name)
                    || model
                        .remote_model
                        .as_deref()
                        .is_some_and(|value| !value.is_empty())
                    || model
                        .remote_host
                        .as_deref()
                        .is_some_and(|value| !value.is_empty());
                OllamaModel {
                    name,
                    size: model.size,
                    parameter_size: model
                        .details
                        .as_ref()
                        .and_then(|d| d.parameter_size.clone())
                        .filter(|s| !s.is_empty()),
                    family: model
                        .details
                        .and_then(|d| d.family)
                        .filter(|s| !s.is_empty()),
                    tools,
                    tool_warning,
                    remote,
                }
            })
        })
        .collect())
}

/// The version from an `/api/version` body.
pub fn parse_version(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Version {
        version: String,
    }
    serde_json::from_str::<Version>(body)
        .ok()
        .map(|v| v.version)
        .filter(|v| !v.is_empty())
}

/// True when `tag` names one of `models`. `llama3.2` matches
/// `llama3.2:latest`, as Ollama itself resolves it.
pub fn has_model(models: &[OllamaModel], tag: &str) -> bool {
    models.iter().any(|model| {
        model.name == tag || (!tag.contains(':') && model.name == format!("{tag}:latest"))
    })
}

/// A short GET to 127.0.0.1:`port`. Returns the body of a 200.
pub fn get(port: u16, path: &str) -> Result<String, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|err| format!("nothing answers on 127.0.0.1:{port} ({err})"))?;
    let _ = stream.set_read_timeout(Some(TIMEOUT));
    let _ = stream.set_write_timeout(Some(TIMEOUT));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| err.to_string())?;
    let mut raw = Vec::new();
    let _ = (&mut stream).take(8 * 1024 * 1024).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("no HTTP response on 127.0.0.1:{port}"))?;
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        return Err(format!("{path} answered {status}"));
    }
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return Ok(dechunk(body));
    }
    Ok(body.to_string())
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

/// Everything `/v1/ollama` reports.
pub fn status(policy: &Policy) -> OllamaStatus {
    let path_var = std::env::var("PATH").unwrap_or_default();
    let install = find_install(&path_var, &|path: &Path| path.exists());
    probe(policy, install)
}

/// [`status`] with the install already looked up.
pub fn probe(policy: &Policy, install: Option<PathBuf>) -> OllamaStatus {
    let allowed = policy_port(policy);
    let port = allowed.unwrap_or(DEFAULT_PORT);
    let mut status = OllamaStatus {
        installed: install.is_some(),
        install_path: install.map(|path| path.display().to_string()),
        running: false,
        version: None,
        models: Vec::new(),
        endpoint: format!("http://127.0.0.1:{port}"),
        policy_allows: allowed.is_some(),
        error: None,
    };
    match get(port, "/api/version") {
        Ok(body) => {
            status.running = true;
            status.version = parse_version(&body);
        }
        Err(err) => {
            status.error = Some(err);
            return status;
        }
    }
    match get(port, "/api/tags").and_then(|body| parse_tags(&body)) {
        Ok(models) => status.models = models,
        Err(err) => status.error = Some(err),
    }
    // A server answering means Ollama is there, even if not where we look.
    status.installed = true;
    status
}

/// A coding agent that can run against a local model, with the image and
/// command used when the loaded policy does not define that agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalHarness {
    pub name: &'static str,
    pub title: &'static str,
    pub image: &'static str,
    pub command: &'static [&'static str],
}

/// Codex first: `codex --oss` is Ollama's own documented path.
pub const HARNESSES: &[LocalHarness] = &[
    LocalHarness {
        name: "codex",
        title: "Codex",
        image: "exeat-codex:local",
        command: &["codex"],
    },
    LocalHarness {
        name: "claude",
        title: "Claude Code",
        image: "exeat-claude:local",
        command: &["claude"],
    },
    LocalHarness {
        name: "grok",
        title: "Grok Build",
        image: "exeat-grok:local",
        command: &["grok", "--no-auto-update"],
    },
];

/// The harness for an agent name. `ollama` is the old name for Codex
/// against Ollama.
pub fn harness(name: &str) -> Option<&'static LocalHarness> {
    let name = match name {
        "ollama" | "codex-cli" => "codex",
        "claude-code" => "claude",
        other => other,
    };
    HARNESSES.iter().find(|h| h.name == name)
}

/// Image, argv, and extra environment for a run against a local model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRun {
    pub image: String,
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Writes `$EXEAT_GROK_CONFIG` to `$GROK_HOME/config.toml`, then runs the
/// rest. The config arrives in an environment variable, so nothing from
/// the request is ever shell code.
pub const GROK_SETUP_SCRIPT: &str =
    "mkdir -p \"$GROK_HOME\" && printf '%s' \"$EXEAT_GROK_CONFIG\" > \"$GROK_HOME/config.toml\" && exec \"$@\"";
/// Grok Build's home in the sandbox: the /tmp tmpfs, gone with the sandbox.
pub const GROK_HOME: &str = "/tmp/.grok";

/// `ollama-llama3-2-latest` for `llama3.2:latest`: a TOML-safe key.
pub fn grok_model_id(tag: &str) -> String {
    let body: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("ollama-{body}")
}

/// A Grok Build `config.toml` with one custom model on a local
/// OpenAI-compatible server. `tag` is already validated (letters, digits,
/// `._:/@-`), so it needs no TOML escaping. `label` is "Ollama" or "local".
pub fn grok_config(tag: &str, port: u16, label: &str) -> String {
    format!(
        "[model.{id}]\nmodel = \"{tag}\"\nname = \"{tag} ({label})\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\napi_key = \"local\"\napi_backend = \"chat_completions\"\ncontext_window = 32768\n",
        id = grok_model_id(tag)
    )
}

/// Writes `$EXEAT_CODEX_CONFIG` to `$CODEX_HOME/config.toml`, then runs the
/// rest. Used for a local server Codex's built-in providers do not cover
/// (anything that is not Ollama or LM Studio). The config is data, not shell.
pub const CODEX_SETUP_SCRIPT: &str =
    "mkdir -p \"$CODEX_HOME\" && printf '%s' \"$EXEAT_CODEX_CONFIG\" > \"$CODEX_HOME/config.toml\" && exec \"$@\"";
/// Codex's home in the sandbox: the /tmp tmpfs, gone with the sandbox.
pub const CODEX_HOME: &str = "/tmp/.codex";

/// A Codex `config.toml` for a server that answered `/v1/responses`.
/// `wire_api = "chat"` is rejected by current Codex. `tag` is already validated.
/// Callers must refuse the run before this when the server has no Responses route.
pub fn codex_responses_config(tag: &str, port: u16) -> String {
    format!(
        "model_provider = \"exeat-local\"\nmodel = \"{tag}\"\n\n[model_providers.exeat-local]\nname = \"Local server\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\nwire_api = \"responses\"\nrequires_openai_auth = false\n"
    )
}

/// How to run `harness` against a local model. The policy's profile for the
/// agent supplies image and command when it has one. `extra` are arguments
/// from the request; `prompt` is the task (may be empty).
///
/// Codex on Ollama or LM Studio's port 1234 uses `--local-provider`. Any other
/// server that has `/v1/responses` gets a Responses config. Claude Code is
/// pointed at `ANTHROPIC_BASE_URL` on whatever server the caller already
/// checked for `/v1/messages`. The capability gate lives with the probe, not here.
pub fn plan_local_run(
    policy: &Policy,
    harness: &LocalHarness,
    tag: &str,
    endpoint: &crate::localserver::LocalEndpoint,
    extra: &[String],
    prompt: &str,
) -> Result<LocalRun, String> {
    let profile = policy
        .agent(harness.name)
        .filter(|p| !p.image.is_empty() && !p.command.is_empty());
    let image = profile
        .map(|p| p.image.clone())
        .unwrap_or_else(|| harness.image.to_string());
    let base: Vec<String> = profile
        .map(|p| p.command.clone())
        .unwrap_or_else(|| harness.command.iter().map(|s| s.to_string()).collect());
    let prompt_args = profile
        .map(|p| p.effective_prompt_args(harness.name))
        .unwrap_or_else(|| exeat_core::default_prompt_args(harness.name));
    let port = endpoint.port;
    let origin = endpoint.url.clone();
    let mut command = Vec::new();
    let mut env: Vec<(String, String)> = Vec::new();
    match harness.name {
        "claude" => {
            // Claude Code requires a token. Local servers ignore it.
            // Ollama's own docs use "ollama"; anything else gets "local".
            let token = if endpoint.kind == crate::localserver::ServerKind::Ollama {
                "ollama"
            } else {
                "local"
            };
            command.extend(base);
            command.extend(["--model".to_string(), tag.to_string()]);
            env.push(("ANTHROPIC_BASE_URL".into(), origin.clone()));
            env.push(("ANTHROPIC_AUTH_TOKEN".into(), token.into()));
            env.push(("ANTHROPIC_API_KEY".into(), String::new()));
        }
        "grok" => {
            let label = if endpoint.kind == crate::localserver::ServerKind::Ollama {
                "Ollama"
            } else {
                "local"
            };
            command.extend([
                "sh".to_string(),
                "-c".to_string(),
                GROK_SETUP_SCRIPT.to_string(),
                "exeat-grok".to_string(),
            ]);
            let has_flag = base.iter().any(|arg| arg == "--no-auto-update");
            command.extend(base);
            if !has_flag {
                command.push("--no-auto-update".into());
            }
            command.extend(["-m".to_string(), grok_model_id(tag)]);
            env.push(("GROK_HOME".into(), GROK_HOME.into()));
            env.push(("EXEAT_GROK_CONFIG".into(), grok_config(tag, port, label)));
        }
        _ => plan_codex(&mut command, &mut env, &base, tag, endpoint)?,
    }
    env.push(("OLLAMA_MODEL".into(), tag.to_string()));
    command.extend(extra.iter().cloned());
    if !prompt.is_empty() {
        command.extend(prompt_args);
        command.push(prompt.to_string());
    }
    Ok(LocalRun {
        image,
        command,
        env,
    })
}

fn push_once(command: &mut Vec<String>, flag: &str) {
    if !command.iter().any(|arg| arg == flag) {
        command.push(flag.to_string());
    }
}

/// Codex flags that must precede the `exec` subcommand.
fn plan_codex(
    command: &mut Vec<String>,
    env: &mut Vec<(String, String)>,
    base: &[String],
    tag: &str,
    endpoint: &crate::localserver::LocalEndpoint,
) -> Result<(), String> {
    let port = endpoint.port;
    let origin = &endpoint.url;
    match endpoint.codex_provider() {
        "responses" => {
            command.extend([
                "sh".to_string(),
                "-c".to_string(),
                CODEX_SETUP_SCRIPT.to_string(),
                "exeat-codex".to_string(),
            ]);
            command.extend(base.iter().cloned());
            command.extend(["-m".to_string(), tag.to_string()]);
            env.push(("CODEX_HOME".into(), CODEX_HOME.into()));
            env.push((
                "EXEAT_CODEX_CONFIG".into(),
                codex_responses_config(tag, port),
            ));
        }
        provider => {
            // `--oss` without a provider exits with
            // "No default OSS provider configured".
            command.extend(base.iter().cloned());
            push_once(command, "--oss");
            if !command.iter().any(|arg| arg == "--local-provider") {
                command.push("--local-provider".into());
                command.push(provider.to_string());
            }
            command.extend(["-m".to_string(), tag.to_string()]);
            env.push(("OLLAMA_HOST".into(), origin.clone()));
            env.push(("CODEX_OSS_BASE_URL".into(), format!("{origin}/v1")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    pub const TAGS: &str = r#"{"models":[
        {"name":"llama3.2:latest","model":"llama3.2:latest","size":2019393189,"details":{"family":"llama","parameter_size":"3.2B","quantization_level":"Q4_K_M"}},
        {"name":"qwen3-coder:30b","model":"qwen3-coder:30b","size":18556701140,"details":{"family":"qwen3moe","parameter_size":"30.5B"}},
        {"model":"bare:1b","size":1}
    ]}"#;

    #[test]
    fn a_cloud_tag_is_refused() {
        assert!(is_cloud_tag("qwen3:cloud"));
        assert!(is_cloud_tag("gpt-oss-cloud"));
        assert!(!is_cloud_tag("llama3.2:latest"));
        assert!(!is_cloud_tag("qwen3-coder:30b"));
        let tags = r#"{"models":[{"name":"qwen3:latest","remote_host":"https://ollama.com"}]}"#;
        assert!(parse_tags(tags).unwrap()[0].remote);
        assert!(body_requests_cloud_model(br#"{"model":"llama3.2:cloud"}"#));
        assert!(!body_requests_cloud_model(br#"{"model":"llama3.2"}"#));
    }

    #[test]
    fn tags_and_versions_parse() {
        let models = parse_tags(TAGS).unwrap();
        assert_eq!(models.len(), 3);
        assert_eq!(models[0].name, "llama3.2:latest");
        assert_eq!(models[0].size, 2_019_393_189);
        assert_eq!(models[0].parameter_size.as_deref(), Some("3.2B"));
        assert_eq!(models[1].family.as_deref(), Some("qwen3moe"));
        assert_eq!(models[2].name, "bare:1b");
        assert!(models[2].family.is_none());
        assert_eq!(parse_tags(r#"{"models":[]}"#).unwrap(), vec![]);
        assert!(parse_tags("not json").is_err());
        assert_eq!(
            parse_version(r#"{"version":"0.14.2"}"#).as_deref(),
            Some("0.14.2")
        );
        assert_eq!(parse_version("{}"), None);
        assert!(has_model(&models, "llama3.2"));
        assert!(has_model(&models, "llama3.2:latest"));
        assert!(has_model(&models, "qwen3-coder:30b"));
        assert!(!has_model(&models, "qwen3-coder"));
        assert!(!has_model(&models, "mistral"));
        assert_eq!(
            dechunk("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
            "hello world"
        );
    }

    #[test]
    fn the_install_is_found_on_path_extra_dirs_or_the_app() {
        let only = |hit: &'static str| move |p: &Path| p == Path::new(hit);
        assert_eq!(
            find_install("/usr/bin:/home/me/bin", &only("/home/me/bin/ollama")),
            Some(PathBuf::from("/home/me/bin/ollama"))
        );
        assert_eq!(
            find_install("/usr/bin", &only("/opt/homebrew/bin/ollama")),
            Some(PathBuf::from("/opt/homebrew/bin/ollama"))
        );
        assert_eq!(
            find_install("", &only(APP_PATH)),
            Some(PathBuf::from(APP_PATH))
        );
        assert_eq!(find_install("/usr/bin", &|_: &Path| false), None);
    }

    fn policy(port: u16) -> Policy {
        exeat_core::load_policy_str(&format!(
            "version: 1\ndefault: deny\nhosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama://127.0.0.1:{port}\n"
        ))
        .unwrap()
    }

    /// Answers `/api/version` and `/api/tags` like Ollama.
    pub fn fake_ollama(tags: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut sock in listener.incoming().flatten() {
                let mut seen = Vec::new();
                let mut buf = [0u8; 2048];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let request = String::from_utf8_lossy(&seen).to_string();
                let body = if request.starts_with("GET /api/version") {
                    r#"{"version":"0.14.2"}"#
                } else {
                    tags
                };
                let _ = write!(
                    sock,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        port
    }

    #[test]
    fn status_reports_running_models_or_why_not() {
        let port = fake_ollama(TAGS);
        let up = probe(&policy(port), None);
        assert!(up.running && up.installed && up.policy_allows);
        assert_eq!(up.version.as_deref(), Some("0.14.2"));
        assert_eq!(up.models.len(), 3);
        assert_eq!(up.endpoint, format!("http://127.0.0.1:{port}"));
        assert!(up.error.is_none());

        // Down: a port nothing listens on.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = closed.local_addr().unwrap().port();
        drop(closed);
        let down = probe(&policy(dead), Some(PathBuf::from("/usr/local/bin/ollama")));
        assert!(!down.running);
        assert!(down.installed);
        assert!(down.models.is_empty());
        assert!(down.error.unwrap().contains("nothing answers"));

        // Not installed and the policy has no Ollama route.
        let none = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        assert_eq!(policy_port(&none), None);
        let status = OllamaStatus {
            policy_allows: false,
            ..probe(&policy(dead), None)
        };
        assert!(!status.installed && !status.running && !status.policy_allows);
        assert_eq!(policy_port(&policy(4242)), Some(4242));
        let default = exeat_core::load_policy_str(
            "version: 1\nhosts:\n  - host: 127.0.0.1\n    action: allow\n    upstream: ollama\n",
        )
        .unwrap();
        assert_eq!(policy_port(&default), Some(DEFAULT_PORT));

        // Running with no models.
        let empty = fake_ollama(r#"{"models":[]}"#);
        let bare = probe(&policy(empty), None);
        assert!(bare.running && bare.models.is_empty() && bare.error.is_none());
    }

    fn endpoint(
        port: u16,
        kind: crate::localserver::ServerKind,
    ) -> crate::localserver::LocalEndpoint {
        crate::localserver::LocalEndpoint::new(port, kind)
    }

    #[test]
    fn each_harness_gets_its_local_model_setup() {
        let none = exeat_core::load_policy_str("version: 1\ndefault: deny\n").unwrap();
        let run = |name: &str| {
            plan_local_run(
                &none,
                harness(name).unwrap(),
                "llama3.2",
                &endpoint(4242, crate::localserver::ServerKind::Ollama),
                &[],
                "fix it",
            )
            .unwrap()
        };
        let env = |run: &LocalRun, key: &str| {
            run.env
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        };

        let codex = run("codex");
        assert_eq!(codex.image, "exeat-codex:local");
        assert_eq!(
            codex.command,
            [
                "codex",
                "--oss",
                "--local-provider",
                "ollama",
                "-m",
                "llama3.2",
                "exec",
                "fix it"
            ]
        );
        assert_eq!(
            env(&codex, "CODEX_OSS_BASE_URL").as_deref(),
            Some("http://127.0.0.1:4242/v1")
        );
        assert_eq!(run("ollama"), codex, "the old ollama agent is Codex --oss");

        let claude = run("claude");
        assert_eq!(claude.image, "exeat-claude:local");
        assert_eq!(
            claude.command,
            [
                "claude",
                "--model",
                "llama3.2",
                "--permission-mode",
                "acceptEdits",
                "-p",
                "fix it"
            ]
        );
        assert_eq!(
            env(&claude, "ANTHROPIC_BASE_URL").as_deref(),
            Some("http://127.0.0.1:4242")
        );
        assert_eq!(
            env(&claude, "ANTHROPIC_AUTH_TOKEN").as_deref(),
            Some("ollama")
        );
        assert_eq!(env(&claude, "ANTHROPIC_API_KEY").as_deref(), Some(""));
        assert!(env(&claude, "CLAUDE_CODE_OAUTH_TOKEN").is_none());

        let grok = run("grok");
        assert_eq!(grok.image, "exeat-grok:local");
        assert_eq!(
            grok.command,
            [
                "sh",
                "-c",
                GROK_SETUP_SCRIPT,
                "exeat-grok",
                "grok",
                "--no-auto-update",
                "-m",
                "ollama-llama3-2",
                "-p",
                "fix it"
            ]
        );
        assert_eq!(env(&grok, "GROK_HOME").as_deref(), Some("/tmp/.grok"));
        let config = env(&grok, "EXEAT_GROK_CONFIG").unwrap();
        assert!(config.starts_with("[model.ollama-llama3-2]\n"), "{config}");
        assert!(config.contains("model = \"llama3.2\""));
        assert!(config.contains("base_url = \"http://127.0.0.1:4242/v1\""));
        assert!(config.contains("api_key = \"local\""));
        assert!(config.contains("api_backend = \"chat_completions\""));
        assert!(config.contains("context_window = 32768"));
        assert_eq!(grok_model_id("qwen3-coder:30b"), "ollama-qwen3-coder-30b");

        // The policy's profile wins for image and command; flags are not doubled.
        let policy = exeat_core::load_policy_str(
            "version: 1\nagents:\n  codex:\n    image: my-codex\n    command: [codex, --oss]\n",
        )
        .unwrap();
        let mine = plan_local_run(
            &policy,
            harness("codex").unwrap(),
            "m",
            &endpoint(11434, crate::localserver::ServerKind::Ollama),
            &["--full-auto".into()],
            "",
        )
        .unwrap();
        assert_eq!(mine.image, "my-codex");
        assert_eq!(
            mine.command,
            [
                "codex",
                "--oss",
                "--local-provider",
                "ollama",
                "-m",
                "m",
                "--full-auto"
            ]
        );

        let lm = plan_local_run(
            &none,
            harness("codex").unwrap(),
            "granite",
            &endpoint(1234, crate::localserver::ServerKind::LmStudio),
            &[],
            "",
        )
        .unwrap();
        assert!(lm
            .command
            .windows(2)
            .any(|w| w == ["--local-provider", "lmstudio"]));

        let mlx = plan_local_run(
            &none,
            harness("codex").unwrap(),
            "mlx-community/Llama-3.2-3B-Instruct-4bit",
            &endpoint(8080, crate::localserver::ServerKind::Openai),
            &[],
            "fix it",
        )
        .unwrap();
        assert!(mlx.command.contains(&CODEX_SETUP_SCRIPT.to_string()));
        assert!(!mlx.command.iter().any(|arg| arg == "--oss"));
        let chat = env(&mlx, "EXEAT_CODEX_CONFIG").unwrap();
        assert!(chat.contains("wire_api = \"responses\""));
        assert!(!chat.contains("wire_api = \"chat\""));
        assert!(chat.contains("requires_openai_auth = false"));
        assert!(chat.contains("base_url = \"http://127.0.0.1:8080/v1\""));
        assert_eq!(env(&mlx, "CODEX_HOME").as_deref(), Some("/tmp/.codex"));

        let claude_mlx = plan_local_run(
            &none,
            harness("claude").unwrap(),
            "mlx-community/Llama-3.2-3B-Instruct-4bit",
            &endpoint(8080, crate::localserver::ServerKind::Openai),
            &[],
            "",
        )
        .unwrap();
        assert_eq!(
            env(&claude_mlx, "ANTHROPIC_BASE_URL").as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            env(&claude_mlx, "ANTHROPIC_AUTH_TOKEN").as_deref(),
            Some("local")
        );
    }

    #[test]
    fn the_grok_setup_script_writes_the_config_without_running_it() {
        let dir = std::env::temp_dir().join(format!("exeat-grok-{}", std::process::id()));
        let home = dir.join("home");
        let tricky = "[model.x]\nname = \"$(touch PWNED) `id`\"\n";
        let out = std::process::Command::new("sh")
            .args([
                "-c",
                GROK_SETUP_SCRIPT,
                "exeat-grok",
                "cat",
                &format!("{}/config.toml", home.display()),
            ])
            .env("GROK_HOME", &home)
            .env("EXEAT_GROK_CONFIG", tricky)
            .current_dir(std::env::temp_dir())
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), tricky);
        assert!(!std::env::temp_dir().join("PWNED").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
