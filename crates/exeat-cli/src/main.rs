mod doctor;
mod login;
mod mcp;
mod shopify;

/// `println!` panics when stdout is a closed pipe (`exeat approvals | head`).
/// These exit 0 quietly instead.
macro_rules! outln {
    ($($arg:tt)*) => {{
        let _ = emit(&format!($($arg)*));
    }};
}

macro_rules! out {
    ($($arg:tt)*) => {{
        let _ = emit_raw(&format!($($arg)*));
    }};
}

use anyhow::{anyhow, Context, Result};
use doctor::{ensure_initialized, explain_run_error, init_state, resolve_policy};
use exeat_core::NAME;
use exeat_daemon::{serve, BackendChoice, ServeConfig};
use serde_json::Value;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

fn main() {
    if let Err(err) = run() {
        eprintln!("{NAME}: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return Ok(());
    }
    let state = take_state(&mut args);
    if args
        .iter()
        .any(|arg| arg == "--version" || arg == "-V" || arg == "version")
    {
        // A test build says so wherever it says what it is.
        let test = if exeat_daemon::vault::keep::TEST_KEYCHAIN {
            " (test build: saves only in its own test Keychain)"
        } else {
            ""
        };
        outln!("{NAME} {}{test}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    match args.first().map(String::as_str) {
        Some("init") => cmd_init(&state),
        Some("doctor") => cmd_doctor(&state),
        Some("engine") => cmd_engine(&state),
        Some("daemon") => cmd_daemon(&args[1..], state),
        Some("health") => {
            outln!("{}", api(&state, "GET", "/v1/health", None)?);
            Ok(())
        }
        Some("approvals") => cmd_approvals(state),
        Some("approve") => cmd_decision(state, args.get(1).map(String::as_str), true),
        Some("deny") => cmd_decision(state, args.get(1).map(String::as_str), false),
        Some("inbox") => cmd_inbox(state, args.iter().any(|arg| arg == "--once")),
        Some("run") => {
            let code = cmd_run(state, &args[1..])?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Some("login") => cmd_login(&state, &args[1..]),
        Some("logout") => cmd_logout(&state, &args[1..]),
        Some("mlx") => cmd_mlx(&state, &args[1..]),
        Some("local-server") => cmd_local_server(&state, &args[1..]),
        Some("egress") => cmd_egress(&state, &args[1..]),
        Some("addon") | Some("addons") => cmd_addon(&state, &args[1..]),
        Some("policy") => cmd_policy(&state, &args[1..]),
        Some("mcp") => cmd_mcp(state, &args[1..]),
        Some("setup-firewall") => cmd_firewall(true, &args[1..]),
        Some("prepare-network") => cmd_prepare_network(),
        Some("remove-firewall") | Some("uninstall-firewall") => cmd_firewall(false, &[]),
        Some("help") | Some("--help") | Some("-h") => {
            print_usage();
            Ok(())
        }
        Some(other) => Err(anyhow!("unknown command '{other}'")),
        None => Ok(()),
    }
}

fn print_usage() {
    outln!(
        "\
{NAME} — a sandbox for coding agents

  {NAME} init
  {NAME} doctor
  {NAME} daemon [--policy ~/.{NAME}/policies/claude.yaml] [--policy-dir ~/.{NAME}/policies] [--secrets ~/.{NAME}/secrets.env] [--backend apple|docker] [--approval-timeout 600]
  {NAME} run claude
  {NAME} run codex
  {NAME} run --project ~/code/app claude
  {NAME} run --project ~/code/app --model llama3.1 ollama
  {NAME} run --ollama llama3.2 --project . codex exec 'task'   (a local model; also claude or grok)
  {NAME} run --server http://127.0.0.1:8080 --ollama MODEL grok   (the agent has to match a route the server has)
  {NAME} local-server                         (the one host port sandboxes may dial)
  {NAME} local-server set http://127.0.0.1:1234 --kind lmstudio
  {NAME} mlx status
  {NAME} mlx start mlx-community/Llama-3.2-3B-Instruct-4bit   (stays up until mlx stop)
  {NAME} mlx stop
  {NAME} addon list                               (coding agents you can add, and their state)
  {NAME} addon add grok|claude|codex|agy|opencode (downloads and builds its image)
  {NAME} addon add --file my-agent.yaml --unchecked   (a recipe exeat has not checked)
  {NAME} addon update NAME | {NAME} addon remove NAME
  {NAME} egress status                            (today's tokens and reported upstream cost)
  {NAME} policy check [--policy FILE]             (print dollar-cap warnings)
  {NAME} mcp [--project ~/code/app] [--profile tools]   (agent tools over MCP on stdio, run in a sandbox)
  {NAME} run --auth anthropic claude -p 'task'    (use the Anthropic API key)
  {NAME} run --auth subscription claude -p 'task' (Claude Pro/Max inside the sandbox)
  {NAME} run --auth subscription agy -p 'task'    (Google AI Pro or Ultra inside the sandbox)
  {NAME} run --auth subscription codex exec 'task' (ChatGPT subscription inside the sandbox)
  {NAME} run --image <image> [--mount src:dst:ro] -- <command...>
  {NAME} login claude [--api-key] [--stdin]     (an Anthropic API key)
  {NAME} login claude --subscription           (Claude Pro/Max, inside the sandbox)
  {NAME} login codex --subscription            (ChatGPT subscription, inside the sandbox)
  {NAME} logout claude
  {NAME} login codex [--stdin]
  {NAME} login codex --access-token [--stdin]     (a ChatGPT Business or Enterprise Codex token)
  {NAME} logout codex
  {NAME} login grok [--stdin]
  {NAME} login grok --subscription [--device-auth]   (your Grok subscription sign-in)
  {NAME} logout grok
  {NAME} login agy [--stdin]                     (a Gemini API key for the Antigravity CLI)
  {NAME} login agy --subscription                (Google AI Pro or Ultra, inside the sandbox)
  {NAME} --version
  {NAME} inbox
  {NAME} setup-firewall [--iface bridge100] [--print | --print-conf]
  {NAME} prepare-network
  {NAME} engine                               (JSON: can Apple container run a sandbox here, and what is missing)
  {NAME} remove-firewall
  {NAME} approvals
  {NAME} approve <id>
  {NAME} deny <id>
  {NAME} health

`init` writes a private state directory, the Claude and Codex policies, and a secrets file.
`doctor` checks the container engine, the daemon, socket permissions, and the agent images."
    );
}

fn default_state() -> PathBuf {
    env::var_os(format!("{}_STATE", exeat_core::brand::env_prefix()))
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(format!(".{NAME}"))))
        .unwrap_or_else(|| PathBuf::from(format!(".{NAME}")))
}

fn take_state(args: &mut Vec<String>) -> PathBuf {
    let mut state = default_state();
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--state" {
            if let Some(value) = args.get(index + 1) {
                state = PathBuf::from(value);
                args.drain(index..index + 2);
                continue;
            }
        }
        index += 1;
    }
    state
}

/// `exeat mcp`: serve read, write, edit, glob, grep, exec and web_fetch to
/// an MCP client on stdio. Each call runs in one sandbox of the `tools`
/// profile (or `--profile`), started on the first call.
fn cmd_mcp(state: PathBuf, args: &[String]) -> Result<()> {
    let mut project = None;
    let mut profile = "tools".to_string();
    let mut job = false;
    let mut index = 0;
    while index < args.len() {
        let value = || {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| anyhow!("{} needs a value", args[index]))
        };
        match args[index].as_str() {
            "--project" => {
                let dir = PathBuf::from(value()?);
                let dir = dir
                    .canonicalize()
                    .with_context(|| format!("project folder {}", dir.display()))?;
                project = Some(dir);
                index += 2;
            }
            "--profile" => {
                profile = value()?;
                index += 2;
            }
            // A coding job's: the sandbox starts with more memory.
            "--job" => {
                job = true;
                index += 1;
            }
            other => return Err(anyhow!("unknown mcp option '{other}'")),
        }
    }
    let sandbox = mcp::DaemonSandbox::new(state, profile, project.clone(), job);
    let mut tools = mcp::Tools::new(sandbox, project);
    let stdin = std::io::stdin();
    mcp::serve(&mut tools, stdin.lock(), std::io::stdout())
}

fn cmd_policy(state: &std::path::Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("check") => {
            // Every --policy counts, merged the way the daemon merges them, so a host two
            // files define differently fails here and not only when the daemon starts (#58).
            let mut policy_paths = Vec::new();
            let mut index = 1;
            while index < args.len() {
                if args[index] == "--policy" {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| anyhow!("usage: {NAME} policy check [--policy FILE]..."))?;
                    policy_paths.push(PathBuf::from(value));
                    index += 2;
                    continue;
                }
                return Err(anyhow!("usage: {NAME} policy check [--policy FILE]..."));
            }
            let paths = if policy_paths.len() > 1 {
                policy_paths
            } else {
                vec![
                    resolve_policy(policy_paths.first().map(PathBuf::as_path), state)
                        .map_err(|err| anyhow!(err))?,
                ]
            };
            let warnings = policy_check_warnings(&paths)?;
            if warnings.is_empty() {
                let shown: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
                outln!("ok  {}", shown.join(", "));
            } else {
                for warning in &warnings {
                    eprintln!("{NAME}: {warning}");
                    outln!("warn  {warning}");
                }
            }
            Ok(())
        }
        _ => Err(anyhow!("usage: {NAME} policy check [--policy FILE]...")),
    }
}

/// Warnings from policy files that loaded and merged. An unreadable or
/// invalid file, or two that disagree, is an error. A dollar cap that cannot
/// move is a warning, not a refusal.
fn policy_check_warnings(paths: &[PathBuf]) -> Result<Vec<String>> {
    let policy = match paths {
        [one] => exeat_core::load_policy_file(one)?,
        many => exeat_core::load_policy_files(many)?,
    };
    let mut warnings = exeat_core::policy::cost_cap_warnings(&policy);
    if !policy.filled_in.is_empty() {
        warnings.push(format!(
            "from before the GitHub connection; the daemon adds {}",
            policy.filled_in.join(", ")
        ));
    }
    if let Some(why) = exeat_core::policy_github::no_sign_in(&policy) {
        warnings.push(format!(
            "github.com is open without the GitHub connection's sign-in: {why}"
        ));
    }
    Ok(warnings)
}

fn cmd_egress(state: &std::path::Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("status") => {
            let (day, clients) = exeat_daemon::egress::today_usage(state);
            outln!("{day}");
            if clients.is_empty() {
                outln!("no egress usage recorded");
                return Ok(());
            }
            for (name, usage) in clients {
                let tokens = usage.input_tokens.saturating_add(usage.output_tokens);
                outln!(
                    "{name}  tokens {tokens} (in {}, out {})  reported cost ${}",
                    usage.input_tokens,
                    usage.output_tokens,
                    exeat_core::audit::format_usd(usage.cost_micros)
                );
            }
            Ok(())
        }
        _ => Err(anyhow!("usage: {NAME} egress status")),
    }
}

fn cmd_daemon(args: &[String], mut state: PathBuf) -> Result<()> {
    let mut policies: Vec<PathBuf> = Vec::new();
    let mut policy_dir = None;
    let mut secrets = None;
    let mut api_addr = "127.0.0.1:17331".to_string();
    let mut backend = std::env::var("EXEAT_BACKEND").ok();
    let mut net_mode = std::env::var("EXEAT_NET_MODE").ok();
    let mut approval_timeout = None;
    let mut index = 0;
    while index < args.len() {
        let value = args.get(index + 1).map(String::as_str);
        match args[index].as_str() {
            "--policy" => {
                let path = value.ok_or_else(|| anyhow!("--policy needs a file path"))?;
                if path.is_empty() {
                    return Err(anyhow!("--policy needs a file path"));
                }
                policies.push(PathBuf::from(path));
            }
            "--policy-dir" => {
                let path = value.ok_or_else(|| anyhow!("--policy-dir needs a directory path"))?;
                if path.is_empty() {
                    return Err(anyhow!("--policy-dir needs a directory path"));
                }
                policy_dir = Some(PathBuf::from(path));
            }
            "--secrets" => secrets = value.map(PathBuf::from),
            "--api" => {
                if let Some(value) = value {
                    api_addr = value.to_string();
                }
            }
            "--backend" => {
                backend = value.map(str::to_string);
            }
            "--state" => {
                if let Some(value) = value {
                    state = PathBuf::from(value);
                }
            }
            "--net-mode" => {
                if let Some(value) = value {
                    net_mode = Some(value.to_string());
                }
            }
            "--approval-timeout" => {
                let secs = value
                    .ok_or_else(|| anyhow!("--approval-timeout needs a number of seconds"))?
                    .parse::<u64>()
                    .context("--approval-timeout")?;
                if secs == 0 {
                    return Err(anyhow!("--approval-timeout must be at least 1 second"));
                }
                approval_timeout = Some(Duration::from_secs(secs));
            }
            other => return Err(anyhow!("unknown daemon flag {other}")),
        }
        index += 2;
    }
    if policies.is_empty() && policy_dir.is_none() {
        ensure_initialized(&state)?;
    }
    // `exeat init` and `exeat login` write keys here; read it unless told
    // otherwise.
    if secrets.is_none() && state.join("secrets.env").exists() {
        secrets = Some(state.join("secrets.env"));
    }
    let mut policy_paths = policies;
    if let Some(dir) = policy_dir {
        let from_dir = exeat_core::collect_policy_dir(&dir).map_err(|err| anyhow!("{err}"))?;
        policy_paths.extend(from_dir);
    }
    if policy_paths.is_empty() {
        policy_paths.push(resolve_policy(None, &state).map_err(|err| anyhow!(err))?);
    }
    let backend = match backend.as_deref() {
        None => BackendChoice::Auto,
        Some("docker") => BackendChoice::Docker,
        Some("podman") => BackendChoice::Podman,
        Some("apple") | Some("container") => BackendChoice::Apple,
        Some(other) => return Err(anyhow!("unknown backend {other}")),
    };
    serve(ServeConfig {
        policy_paths,
        secrets_path: secrets,
        state_dir: state,
        api_addr: api_addr.parse().context("parse --api")?,
        backend,
        prepare_network: true,
        approval_timeout,
        net_mode,
    })
}

/// True when a daemon answers on this state directory's endpoint.
fn daemon_running(state: &std::path::Path) -> bool {
    api(state, "GET", "/v1/health", None).is_ok()
}

fn cmd_login(state: &std::path::Path, args: &[String]) -> Result<()> {
    let options = login::LoginOptions {
        stdin: args.iter().any(|arg| arg == "--stdin"),
    };
    let api_key = args.iter().any(|arg| arg == "--api-key");
    let subscription = args.iter().any(|arg| arg == "--subscription");
    let device_auth = args.iter().any(|arg| arg == "--device-auth");
    let access_token = args.iter().any(|arg| arg == "--access-token");
    let running = daemon_running(state);
    match args.first().map(String::as_str) {
        Some("claude") if subscription => login_cli_subscription(state, "claude", running),
        Some("claude") => {
            let _ = api_key;
            login::login_claude(state, &options, running)
        }
        Some("codex") if subscription => login_cli_subscription(state, "codex", running),
        Some("codex") if access_token => {
            if !options.stdin {
                eprintln!("{}\n", login::CODEX_ACCESS_DECISION);
            }
            login::login_codex_access_token(state, options.stdin, running)
        }
        Some("codex") => {
            if !options.stdin {
                eprintln!("{}\n", login::CODEX_DECISION);
            }
            login::login_key(state, &login::OPENAI_KEY, true, running).map(|_| ())
        }
        Some("grok") if subscription => {
            login::login_grok_subscription(state, device_auth, running)
        }
        Some("grok") => {
            if !options.stdin {
                eprintln!("{}\n", login::GROK_DECISION);
            }
            login::login_key(state, &login::XAI_KEY, false, running).map(|_| ())
        }
        Some("agy") | Some("gemini") if subscription => {
            login_cli_subscription(state, "agy", running)
        }
        Some("agy") | Some("gemini") => {
            if !options.stdin {
                eprintln!("{}\n", login::AGY_DECISION);
            }
            login::login_key(state, &login::GEMINI_KEY, false, running).map(|_| ())
        }
        _ => Err(anyhow!(
            "usage: {NAME} login claude [--api-key] [--stdin] | {NAME} login claude --subscription | {NAME} login codex [--stdin] | {NAME} login codex --access-token [--stdin] | {NAME} login codex --subscription | {NAME} login grok [--stdin] | {NAME} login grok --subscription [--device-auth] | {NAME} login agy [--stdin] | {NAME} login agy --subscription"
        )),
    }
}

/// Headless consumer-subscription login inside an exeat sandbox. The
/// official CLI prints its own OAuth URL and reads a pasted code. exeat
/// never reads the resulting auth files.
fn login_cli_subscription(state: &std::path::Path, agent: &str, running: bool) -> Result<()> {
    if !running {
        return Err(anyhow!(
            "start `{NAME} daemon` first, then `{NAME} login {agent} --subscription`"
        ));
    }
    let note = if agent == "agy" {
        "Sign in the Antigravity CLI with your Google account inside the sandbox.\n\
         The CLI prints a URL. Open it on this Mac, then paste the authorization code.\n\
         exeat does not read or store the resulting tokens; they stay in the CLI's own files."
    } else if agent == "codex" {
        "Sign in Codex with your ChatGPT account inside the sandbox.\n\
         The CLI prints a URL and a one-time code. Open the URL on this Mac and enter the code.\n\
         exeat does not read or store the resulting tokens; they stay in the CLI's own files."
    } else {
        "Sign in Claude Code with your Claude Pro or Max account inside the sandbox.\n\
         The CLI prints a URL. Open it on this Mac, then paste the authorization code.\n\
         exeat does not read or store the resulting tokens; they stay in the CLI's own files."
    };
    eprintln!("{note}\n");
    let body = serde_json::json!({
        "agent": agent,
        "auth": "subscription",
        "login": true,
    });
    let value = api(state, "POST", "/v1/sessions", Some(&body.to_string()))?;
    let parsed: Value = serde_json::from_str(&value)?;
    if parsed.get("error").is_some() {
        return Err(anyhow!("{value}"));
    }
    let id = parsed
        .get("id")
        .and_then(|item| item.as_str())
        .ok_or_else(|| anyhow!("session response missing id: {value}"))?;
    let container = parsed
        .get("container_id")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    let backend = parsed
        .get("backend")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    eprintln!("{NAME}: session {id}");
    let log_path = parsed
        .get("log_path")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string();
    // Replay whatever the CLI already printed so the OAuth URL is visible
    // even if it landed before attach connected. With Apple container the
    // CLI starts only when this process connects.
    let apple = backend == "apple" || backend == "container";
    if !apple {
        wait_and_print_login_log(&log_path);
    }
    if let Err(err) = attach_login(apple, container, agent) {
        eprintln!("{NAME}: could not attach to the login sandbox ({err}); log: {log_path}");
        print_login_log_now(&log_path);
    }
    let _ = api(
        state,
        "POST",
        &format!("/v1/sessions/{id}/stop"),
        Some("{}"),
    );
    if exeat_daemon::subscription::subscription_signed_in(state, agent) {
        println!("Signed in {agent} inside the sandbox.");
        Ok(())
    } else {
        Err(anyhow!(
            "{agent} login did not leave a sign-in in the sandbox auth volume. Run `{NAME} login {agent} --subscription` again."
        ))
    }
}

fn print_login_log_now(log_path: &str) {
    if log_path.is_empty() {
        return;
    }
    if let Ok(bytes) = fs::read(log_path) {
        let mut out = std::io::stdout();
        let _ = std::io::Write::write_all(&mut out, &bytes);
        let _ = std::io::Write::flush(&mut out);
    }
}

fn wait_and_print_login_log(log_path: &str) {
    if log_path.is_empty() {
        return;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let mut printed = 0usize;
    while std::time::Instant::now() < deadline {
        if let Ok(bytes) = fs::read(log_path) {
            if bytes.len() > printed {
                let mut out = std::io::stdout();
                let _ = std::io::Write::write_all(&mut out, &bytes[printed..]);
                let _ = std::io::Write::flush(&mut out);
                printed = bytes.len();
                let text = String::from_utf8_lossy(&bytes);
                if text.contains("http://") || text.contains("https://") {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn attach_login(apple: bool, container: &str, agent: &str) -> Result<()> {
    use std::io::IsTerminal;
    if container.is_empty() {
        return Err(anyhow!("session has no container id"));
    }
    let mut cmd = if apple {
        let login = exeat_daemon::subscription::login_command(agent)?;
        let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let mut c = std::process::Command::new("container");
        c.args(exeat_daemon::backend::apple::login_exec_args(
            container, &login, tty,
        ));
        c
    } else {
        let mut c = std::process::Command::new("docker");
        c.args(["attach", "--sig-proxy=true", container]);
        c
    };
    let status = cmd
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .context("attach to the login sandbox")?;
    if status.success() {
        Ok(())
    } else {
        Err(anyhow!("login attach exited with {status}"))
    }
}

fn cmd_logout(state: &std::path::Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("claude") => login::logout_claude(state, daemon_running(state)),
        Some("grok") => login::logout_grok(state, daemon_running(state)),
        Some("codex") => login::logout_codex(state, daemon_running(state)),
        _ => Err(anyhow!(
            "usage: {NAME} logout claude | {NAME} logout codex | {NAME} logout grok"
        )),
    }
}

fn cmd_init(state: &std::path::Path) -> Result<()> {
    let notes = init_state(state)?;
    for note in notes {
        outln!("{note}");
    }
    outln!(
        "Next: edit {} and add a key, then `{NAME} doctor`.",
        state.join("secrets.env").display()
    );
    Ok(())
}

fn cmd_doctor(state: &std::path::Path) -> Result<()> {
    let findings = doctor::assess(&doctor::collect(state));
    out!("{}", doctor::render(&findings));
    if doctor::has_failure(&findings) {
        return Err(anyhow!("doctor found a problem"));
    }
    Ok(())
}

/// `exeat engine`: one JSON object saying whether Apple container can run a
/// sandbox here, and what is missing. Needs no daemon and never runs Docker.
fn cmd_engine(state: &std::path::Path) -> Result<()> {
    use exeat_daemon::pf::{live_bridge_check, BridgeCheck, STATUS_PATH};
    // While a sandbox bridge is up, it can be compared with the firewall now.
    let refused = match live_bridge_check() {
        check @ BridgeCheck::Mismatch { .. } => Some(check.message()),
        BridgeCheck::Covered(_) => None,
        _ => exeat_daemon::standing_refusal(state, std::path::Path::new(STATUS_PATH)),
    };
    let report = exeat_daemon::engine_report(&exeat_daemon::apple_facts(), refused.as_deref());
    outln!("{}", serde_json::to_string(&report)?);
    Ok(())
}

fn cmd_approvals(state: PathBuf) -> Result<()> {
    let value = api(&state, "GET", "/v1/approvals", None)?;
    let parsed: Value = serde_json::from_str(&value).unwrap_or(Value::Null);
    let Some(items) = parsed.get("approvals").and_then(|item| item.as_array()) else {
        outln!("{value}");
        return Ok(());
    };
    if items.is_empty() {
        outln!("no pending approvals");
        return Ok(());
    }
    for item in items {
        emit(&format!(
            "{}\t{}\t{}",
            item.get("id").and_then(|v| v.as_str()).unwrap_or(""),
            item.get("label").and_then(|v| v.as_str()).unwrap_or(""),
            item.get("detail").and_then(|v| v.as_str()).unwrap_or("")
        ))?;
    }
    Ok(())
}

fn emit_raw(text: &str) -> Result<()> {
    let mut out = std::io::stdout();
    match out.write_all(text.as_bytes()).and_then(|_| out.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
        Err(err) => Err(err.into()),
    }
}

fn emit(line: &str) -> Result<()> {
    match writeln!(std::io::stdout(), "{line}") {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
        Err(err) => Err(err.into()),
    }
}

fn cmd_firewall(install: bool, args: &[String]) -> Result<()> {
    if !install {
        outln!("{}", exeat_daemon::uninstall_pf()?);
        return Ok(());
    }
    let mut iface = None;
    let mut print = false;
    let mut print_conf = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--iface" => {
                iface = Some(
                    args.get(index + 1)
                        .ok_or_else(|| anyhow!("--iface needs an interface name"))?
                        .clone(),
                );
                index += 2;
                continue;
            }
            "--print" => print = true,
            "--print-conf" => print_conf = true,
            other => return Err(anyhow!("unknown setup-firewall flag {other}")),
        }
        index += 1;
    }
    if let Some(name) = iface.as_deref() {
        if !exeat_daemon::pf::valid_iface(name) {
            return Err(anyhow!(
                "--iface '{name}' is not an interface name (like bridge100)"
            ));
        }
    }
    // --print and --print-conf need no root. CI parses their output with pfctl -nf.
    if print {
        emit_raw(&exeat_daemon::pf::current_rules(iface.as_deref()))?;
        return Ok(());
    }
    if print_conf {
        let conf = fs::read_to_string("/etc/pf.conf").unwrap_or_default();
        emit_raw(&exeat_daemon::pf::merge_pf_conf(&conf))?;
        return Ok(());
    }
    let iface = iface.or_else(|| exeat_daemon::pf::bridge_interface(exeat_daemon::pf::GATEWAY));
    // No bridge yet: bring one up so the inet6 rule can name it. The probe
    // stays up while the anchor loads and is removed afterwards.
    let mut probe = None;
    let iface = match iface {
        Some(iface) => Some(iface),
        None if cfg!(target_os = "macos") && apple_cli_present() => {
            let found = bring_up_bridge_for_setup()?;
            let name = found.iface.clone();
            probe = Some(found);
            Some(name)
        }
        None => None,
    };
    let result = exeat_daemon::pf::install_for(iface);
    drop(probe);
    outln!("{}", result?);
    Ok(())
}

fn apple_cli_present() -> bool {
    use exeat_daemon::backend::apple::container_bin;
    std::process::Command::new(container_bin())
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn bring_up_bridge_for_setup() -> Result<exeat_daemon::backend::apple::BridgeProbe> {
    use exeat_daemon::backend::apple::{bring_up_bridge, probe_user, AppleBackend};
    let user = probe_user(
        exeat_daemon::pf::is_root(),
        env::var("SUDO_USER").ok().as_deref(),
        env::var("SUDO_UID").ok().as_deref(),
    )
    .map_err(|err| anyhow!(err))?;
    eprintln!(
        "{NAME}: no interface holds {}; starting a short-lived container on the exeat network so the bridge appears",
        exeat_daemon::pf::GATEWAY
    );
    bring_up_bridge(AppleBackend::for_user(&user), 120, Duration::from_secs(15)).map_err(|err| {
        anyhow!(
            "{err:#}\nRun `{NAME} prepare-network` as yourself (no sudo), then `sudo {NAME} setup-firewall` within ten minutes."
        )
    })
}

/// Without sudo: bring the sandbox bridge up and leave it for ten minutes,
/// so `sudo exeat setup-firewall` can name it.
fn cmd_prepare_network() -> Result<()> {
    use exeat_daemon::backend::apple::{bring_up_bridge, AppleBackend, ProbeUser};
    if exeat_daemon::pf::is_root() {
        return Err(anyhow!(
            "run `{NAME} prepare-network` without sudo. Root cannot reach your Apple container service."
        ));
    }
    if let Some(iface) = exeat_daemon::pf::bridge_interface(exeat_daemon::pf::GATEWAY) {
        outln!(
            "{iface} already holds {}. Run `sudo {NAME} setup-firewall`.",
            exeat_daemon::pf::GATEWAY
        );
        return Ok(());
    }
    let probe = bring_up_bridge(
        AppleBackend::for_user(&ProbeUser::Current),
        600,
        Duration::from_secs(15),
    )?;
    let iface = probe.iface.clone();
    probe.keep();
    outln!(
        "{iface} holds {} for the next ten minutes. Run `sudo {NAME} setup-firewall` now.",
        exeat_daemon::pf::GATEWAY
    );
    Ok(())
}

fn cmd_decision(state: PathBuf, id: Option<&str>, approve: bool) -> Result<()> {
    let id = id.ok_or_else(|| anyhow!("missing approval id"))?;
    let path = if approve {
        format!("/v1/approvals/{id}/approve")
    } else {
        format!("/v1/approvals/{id}/deny")
    };
    let body = api(&state, "POST", &path, Some("{}"))?;
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let label = parsed
        .get("label")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let verb = if approve { "approved" } else { "denied" };
    outln!("{verb} {id} {label}");
    Ok(())
}

fn cmd_inbox(state: PathBuf, once: bool) -> Result<()> {
    if once {
        print_pending(&pending(&state)?)?;
        return Ok(());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let watch_state = state.clone();
    let watch_tx = tx.clone();
    std::thread::spawn(move || {
        let _ = watch_approvals(&watch_state, &watch_tx);
    });
    let input_tx = tx;
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        loop {
            let mut line = String::new();
            if stdin.read_line(&mut line).is_err() {
                break;
            }
            if input_tx.send(InboxNote::Line(line)).is_err() {
                break;
            }
        }
    });
    print_pending(&pending(&state)?)?;
    print_inbox_prompt();
    while let Ok(note) = rx.recv() {
        match note {
            InboxNote::Line(line) => {
                let items = pending(&state).unwrap_or_default();
                match line.trim() {
                    "q" => return Ok(()),
                    "a" | "d" if !items.is_empty() => {
                        let id = items[0].get("id").and_then(|v| v.as_str()).unwrap_or("");
                        cmd_decision(state.clone(), Some(id), line.trim() == "a")?;
                    }
                    _ => {}
                }
                print_pending(&pending(&state)?)?;
                print_inbox_prompt();
            }
            InboxNote::Refresh => {
                print_pending(&pending(&state)?)?;
                print_inbox_prompt();
            }
        }
    }
    Ok(())
}

enum InboxNote {
    Line(String),
    Refresh,
}

fn pending(state: &std::path::Path) -> Result<Vec<Value>> {
    let value = api(state, "GET", "/v1/approvals", None)?;
    let parsed: Value = serde_json::from_str(&value).unwrap_or(Value::Null);
    Ok(parsed
        .get("approvals")
        .and_then(|item| item.as_array())
        .cloned()
        .unwrap_or_default())
}

fn print_pending(items: &[Value]) -> Result<()> {
    if items.is_empty() {
        outln!("no pending approvals");
        return Ok(());
    }
    outln!("pending approvals:");
    for (index, item) in items.iter().enumerate() {
        let sandbox = item
            .get("sandbox")
            .or_else(|| item.get("sandbox_id"))
            .and_then(|value| value.as_str())
            .unwrap_or("");
        emit(&format!(
            "  [{}] {}  {}  {}  {}",
            index + 1,
            item.get("id").and_then(|v| v.as_str()).unwrap_or(""),
            item.get("label").and_then(|v| v.as_str()).unwrap_or(""),
            sandbox,
            item.get("detail").and_then(|v| v.as_str()).unwrap_or("")
        ))?;
    }
    Ok(())
}

fn print_inbox_prompt() {
    out!("[a]pprove first  [d]eny first  [r]efresh  [q]uit > ");
    let _ = std::io::stdout().flush();
}

fn watch_approvals(state: &std::path::Path, tx: &std::sync::mpsc::Sender<InboxNote>) -> Result<()> {
    let endpoint = fs::read_to_string(state.join("endpoint.json"))?;
    let endpoint: Value = serde_json::from_str(&endpoint)?;
    let api = endpoint
        .get("api")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    let addr = api.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(None)?;
    write!(
        stream,
        "GET /v1/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut buf = [0u8; 4096];
    let mut carry = String::new();
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        carry.push_str(&String::from_utf8_lossy(&buf[..n]));
        while let Some(split) = carry.find("\n\n") {
            let event = carry[..split].to_string();
            carry = carry[split + 2..].to_string();
            if event.contains("\"approval\"") && tx.send(InboxNote::Refresh).is_err() {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn cmd_mlx(state: &std::path::Path, args: &[String]) -> Result<()> {
    let action = args.first().map(String::as_str).unwrap_or("status");
    match action {
        "status" => {
            let text = api(state, "GET", "/v1/mlx", None)?;
            print_mlx(&text);
            Ok(())
        }
        "start" => {
            let model = args
                .get(1)
                .ok_or_else(|| anyhow!("mlx start needs a Hugging Face repo id"))?;
            let mut port: Option<u16> = None;
            let mut index = 2;
            while index < args.len() {
                match args[index].as_str() {
                    "--port" => {
                        let text = args
                            .get(index + 1)
                            .ok_or_else(|| anyhow!("--port needs a number"))?;
                        port = Some(text.parse().map_err(|_| anyhow!("--port needs a number"))?);
                        index += 2;
                    }
                    // Accepted so older commands still parse. An explicit
                    // start already stays up until `mlx stop` or the daemon exits.
                    "--keep" => index += 1,
                    other => return Err(anyhow!("unknown mlx flag {other}")),
                }
            }
            let body = serde_json::json!({"model": model, "port": port});
            let text = api(state, "POST", "/v1/mlx/start", Some(&body.to_string()))?;
            print_mlx(&text);
            Ok(())
        }
        "stop" => {
            let text = api(state, "POST", "/v1/mlx/stop", Some("{}"))?;
            print_mlx(&text);
            Ok(())
        }
        other => Err(anyhow!(
            "unknown mlx command '{other}'. Try status, start, or stop"
        )),
    }
}

fn print_mlx(text: &str) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        outln!("{text}");
        return;
    };
    if let Some(err) = value.get("error").and_then(|item| item.as_str()) {
        eprintln!("{NAME}: {err}");
        return;
    }
    let installed = value.get("installed").and_then(|item| item.as_bool()) == Some(true);
    let running = value.get("running").and_then(|item| item.as_bool()) == Some(true);
    let ready = value.get("ready").and_then(|item| item.as_bool()) == Some(true);
    if !installed {
        if let Some(hint) = value.get("install_hint").and_then(|item| item.as_str()) {
            eprintln!("{NAME}: {hint}");
        }
        return;
    }
    let invoke = value
        .get("invoke")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    if running {
        let model = value
            .get("model")
            .and_then(|item| item.as_str())
            .unwrap_or("");
        let port = value
            .get("port")
            .and_then(|item| item.as_u64())
            .unwrap_or(0);
        if ready {
            outln!("{NAME}: MLX server ready, {model} on 127.0.0.1:{port}");
        } else {
            outln!("{NAME}: MLX server starting, {model} on 127.0.0.1:{port} ({invoke})");
            if let Some(progress) = value.get("progress").and_then(|item| item.as_str()) {
                outln!("{NAME}: {progress}");
            }
        }
    } else {
        outln!("{NAME}: mlx-lm is installed ({invoke}) and no server is running");
        outln!("{NAME}: models stay in the Hugging Face cache. exeat does not download them.");
    }
    if let Some(curated) = value.get("curated").and_then(|item| item.as_array()) {
        outln!("{NAME}: tool-capable models you can start:");
        for model in curated {
            let id = model.get("id").and_then(|item| item.as_str()).unwrap_or("");
            let note = model
                .get("note")
                .and_then(|item| item.as_str())
                .unwrap_or("");
            outln!("  {id}  {note}");
        }
    }
}

fn cmd_local_server(state: &std::path::Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None | Some("status") => {
            outln!("{}", api(state, "GET", "/v1/local-server", None)?);
            Ok(())
        }
        Some("clear") => {
            outln!(
                "{}",
                api(state, "POST", "/v1/local-server/clear", Some("{}"))?
            );
            Ok(())
        }
        Some("set") => {
            let url = args.get(1).ok_or_else(|| {
                anyhow!("local-server set needs a URL, such as http://127.0.0.1:8080")
            })?;
            let mut kind = String::new();
            let mut index = 2;
            while index < args.len() {
                if args[index] == "--kind" {
                    kind = args
                        .get(index + 1)
                        .ok_or_else(|| anyhow!("--kind needs ollama, lmstudio, or openai"))?
                        .clone();
                    index += 2;
                } else {
                    return Err(anyhow!("unknown local-server flag {}", args[index]));
                }
            }
            let body = serde_json::json!({"url": url, "kind": kind});
            outln!(
                "{}",
                api(state, "POST", "/v1/local-server", Some(&body.to_string()))?
            );
            Ok(())
        }
        Some(other) => Err(anyhow!("unknown local-server command '{other}'")),
    }
}

fn cmd_run(state: PathBuf, args: &[String]) -> Result<i32> {
    ensure_initialized(&state)?;
    let mut image = None;
    let mut agent = None;
    let mut mounts = Vec::new();
    let mut command = Vec::new();
    let mut project = None;
    let mut model = None;
    let mut auth: Option<String> = None;
    let mut ollama: Option<String> = None;
    let mut server: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--image" => {
                image = args.get(index + 1).cloned();
                index += 2;
            }
            "--project" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| anyhow!("--project needs a folder"))?;
                let path =
                    fs::canonicalize(value).with_context(|| format!("project folder {value}"))?;
                project = Some(path.display().to_string());
                index += 2;
            }
            "--ollama" => {
                ollama = Some(
                    args.get(index + 1)
                        .ok_or_else(|| anyhow!("--ollama needs a model tag, such as llama3.2"))?
                        .clone(),
                );
                index += 2;
            }
            "--server" => {
                server = Some(
                    args.get(index + 1)
                        .ok_or_else(|| {
                            anyhow!("--server needs a URL, such as http://127.0.0.1:8080")
                        })?
                        .clone(),
                );
                index += 2;
            }
            "--kind" => {
                kind = Some(
                    args.get(index + 1)
                        .ok_or_else(|| anyhow!("--kind needs ollama, lmstudio, or openai"))?
                        .clone(),
                );
                index += 2;
            }
            "--auth" => {
                auth = Some(
                    args.get(index + 1)
                        .ok_or_else(|| anyhow!("--auth needs a credential id, such as anthropic"))?
                        .clone(),
                );
                index += 2;
            }
            "--model" => {
                model = Some(
                    args.get(index + 1)
                        .ok_or_else(|| anyhow!("--model needs a model name"))?
                        .clone(),
                );
                index += 2;
            }
            "--mount" => {
                if let Some(value) = args.get(index + 1) {
                    mounts.push(value.clone());
                }
                index += 2;
            }
            "--" => {
                command.extend(args[index + 1..].iter().cloned());
                break;
            }
            other if other.starts_with('-') => return Err(anyhow!("unknown run flag {other}")),
            other => {
                agent = Some(other.to_string());
                command.extend(args[index + 1..].iter().cloned());
                break;
            }
        }
    }
    let mut mount_json = Vec::new();
    for mount in mounts {
        let mut parts = mount.split(':');
        let source = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let mode = parts.next().unwrap_or("ro");
        mount_json.push(serde_json::json!({
            "source": source,
            "target": target,
            "readonly": mode != "rw",
        }));
    }
    // A local model with no agent named runs Codex (`codex --oss --local-provider …`).
    let agent = if (ollama.is_some() || server.is_some()) && agent.is_none() {
        Some("codex".to_string())
    } else {
        agent
    };
    let agent_name = agent.clone();
    let mut body = if let Some(agent) = agent {
        serde_json::json!({"agent": agent, "command": command, "mounts": mount_json})
    } else {
        let image = image.ok_or_else(|| anyhow!("--image or an agent name is required"))?;
        if command.is_empty() {
            return Err(anyhow!("command is required after --"));
        }
        serde_json::json!({"image": image, "command": command, "mounts": mount_json})
    };
    if let Some(project) = project {
        body["project"] = serde_json::json!(project);
    }
    if let Some(model) = model {
        body["model"] = serde_json::json!(model);
    }
    if let Some(auth) = auth {
        body["auth"] = serde_json::json!(auth);
    }
    if let Some(tag) = ollama {
        body["ollama_model"] = serde_json::json!(tag);
    }
    if let Some(server) = server {
        body["local_server"] = serde_json::json!(server);
    }
    if let Some(kind) = kind {
        body["server_kind"] = serde_json::json!(kind);
    }
    let value = api(&state, "POST", "/v1/sessions", Some(&body.to_string())).map_err(|err| {
        let backend = api(&state, "GET", "/v1/health", None)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|health| health.get("backend")?.as_str().map(str::to_string));
        anyhow!(
            "{}",
            explain_run_error(
                &format!("{err:#}"),
                agent_name.as_deref(),
                backend.as_deref()
            )
        )
    })?;
    let parsed: Value = serde_json::from_str(&value)?;
    if parsed.get("error").is_some() {
        return Err(anyhow!("{value}"));
    }
    let id = parsed
        .get("id")
        .and_then(|item| item.as_str())
        .ok_or_else(|| anyhow!("session response missing id: {value}"))?;
    let log_path = parsed
        .get("log_path")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(warnings) = parsed.get("warnings").and_then(|item| item.as_array()) {
        for warning in warnings {
            if let Some(text) = warning.as_str() {
                eprintln!("{NAME}: {text}");
            }
        }
    }
    eprintln!("{NAME}: session {id}");
    let mut log = LogTail::new(&log_path);
    loop {
        log.pump();
        let status: Value =
            serde_json::from_str(&api(&state, "GET", &format!("/v1/sessions/{id}"), None)?)
                .unwrap_or(Value::Null);
        if status.get("status").and_then(|item| item.as_str()) == Some("exited") {
            // The daemon marks the session exited only after the log is
            // complete, so one more read gets the last lines.
            log.pump();
            let code = status.get("exit_code").and_then(|item| item.as_i64());
            if code.is_none() {
                eprintln!("{NAME}: session {id} stopped without an exit status");
            } else if code != Some(0) {
                eprintln!("{NAME}: session {id} exited {}", code.unwrap_or(1));
            }
            return Ok(process_exit_code(code));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Exit status for `exeat run`: the sandbox's own code when it fits in a
/// process status (signal deaths arrive as 128+n), 1 when it is unknown or
/// out of range.
pub fn process_exit_code(code: Option<i64>) -> i32 {
    match code {
        Some(code) if (0..=255).contains(&code) => code as i32,
        _ => 1,
    }
}

/// Copies new bytes of the sandbox log to stdout. Reads from the last offset
/// rather than the whole file each time.
struct LogTail {
    path: String,
    offset: u64,
}

impl LogTail {
    fn new(path: &str) -> Self {
        Self {
            path: path.to_string(),
            offset: 0,
        }
    }

    fn pump(&mut self) {
        use std::io::{Seek, SeekFrom};
        if self.path.is_empty() {
            return;
        }
        let Ok(mut file) = fs::File::open(&self.path) else {
            return;
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return;
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() || buf.is_empty() {
            return;
        }
        self.offset += buf.len() as u64;
        let mut out = std::io::stdout();
        if let Err(err) = out.write_all(&buf).and_then(|_| out.flush()) {
            if err.kind() == std::io::ErrorKind::BrokenPipe {
                // `exeat run ... | head`: the reader left. Stop printing; the
                // sandbox keeps running until it exits on its own.
                self.path.clear();
            }
        }
    }
}

/// `exeat addon list|add|update|remove`: the coding agents on this Mac.
fn cmd_addon(state: &std::path::Path, args: &[String]) -> Result<()> {
    let line = |row: &Value, kind: &str| {
        let text = |key: &str| {
            row.get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let added = row
            .get("installed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let building = row
            .pointer("/build/state")
            .and_then(Value::as_str)
            .unwrap_or("");
        let signed_in = match row.get("signed_in") {
            Some(Value::Bool(b)) => *b,
            Some(Value::Array(a)) => !a.is_empty(),
            _ => false,
        };
        let state = match building {
            "building" => "building".to_string(),
            "failed" => format!(
                "build failed: {}",
                row.pointer("/build/error")
                    .and_then(Value::as_str)
                    .and_then(|e| e.lines().last())
                    .unwrap_or("")
            ),
            _ if added => "added".to_string(),
            _ => "not added".to_string(),
        };
        let mut notes = vec![state];
        if added {
            notes.push(
                if signed_in {
                    "signed in"
                } else {
                    "not signed in"
                }
                .to_string(),
            );
        }
        if row.get("outdated").and_then(Value::as_bool) == Some(true) {
            notes.push(format!(
                "outdated: run `{NAME} addon update {}`",
                text("name")
            ));
        }
        if row.get("checked").and_then(Value::as_bool) == Some(false) {
            notes.push("not checked by exeat".to_string());
        }
        if row.get("default").and_then(Value::as_bool) == Some(true) {
            notes.push("default".to_string());
        }
        outln!(
            "  {:<10} {:<14} {:<8} {}",
            text("name"),
            text("title"),
            kind,
            notes.join(", ")
        );
    };
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let list: Value = serde_json::from_str(&api(state, "GET", "/v1/addons", None)?)?;
            for row in list["agents"].as_array().into_iter().flatten() {
                line(row, "built-in");
            }
            for row in list["addons"].as_array().into_iter().flatten() {
                line(row, "add-on");
            }
            Ok(())
        }
        Some("add") => {
            let rest = &args[1..];
            let unchecked = rest.iter().any(|a| a == "--unchecked");
            let body = if let Some(i) = rest.iter().position(|a| a == "--file") {
                let path = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--file needs a path"))?;
                let text = fs::read_to_string(path).with_context(|| format!("read {path}"))?;
                serde_json::json!({"recipe": text, "unchecked": unchecked})
            } else {
                let name = rest.iter().find(|a| !a.starts_with("--")).ok_or_else(|| {
                    anyhow!("usage: {NAME} addon add NAME, or --file FILE --unchecked")
                })?;
                serde_json::json!({"name": name})
            };
            let reply: Value =
                serde_json::from_str(&api(state, "POST", "/v1/addons", Some(&body.to_string()))?)?;
            if reply["building"].as_bool() == Some(true) {
                outln!("Building its image. `{NAME} addon list` shows when it is ready.");
            } else {
                outln!("Added. Its image is not built yet.");
            }
            Ok(())
        }
        Some("update") => {
            let name = args
                .get(1)
                .ok_or_else(|| anyhow!("usage: {NAME} addon update NAME"))?;
            api(
                state,
                "POST",
                &format!("/v1/addons/{name}/update"),
                Some(""),
            )?;
            outln!("Rebuilding {name} from fresh packages.");
            Ok(())
        }
        Some("remove") | Some("rm") => {
            let name = args
                .get(1)
                .ok_or_else(|| anyhow!("usage: {NAME} addon remove NAME"))?;
            api(state, "DELETE", &format!("/v1/addons/{name}"), None)?;
            outln!("Removed {name}.");
            Ok(())
        }
        Some(other) => Err(anyhow!("unknown addon command '{other}'")),
    }
}

fn api(state: &std::path::Path, method: &str, path: &str, body: Option<&str>) -> Result<String> {
    let endpoint = fs::read_to_string(state.join("endpoint.json")).with_context(|| {
        format!(
            "read {} (is `{NAME} daemon` running?)",
            state.join("endpoint.json").display()
        )
    })?;
    let endpoint: Value = serde_json::from_str(&endpoint)?;
    let api = endpoint
        .get("api")
        .and_then(|item| item.as_str())
        .ok_or_else(|| anyhow!("endpoint.json has no api"))?;
    let addr = api.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).with_context(|| format!("connect {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(150)))?;
    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let text = String::from_utf8_lossy(&response);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    if !text.starts_with("HTTP/1.1 2") {
        return Err(anyhow!("{body}"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_check_warns_that_a_dollar_only_cap_is_not_enforced() {
        let dir = std::env::temp_dir().join(format!("exeat-policy-check-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("costly.yaml");
        fs::write(
            &path,
            "version: 1\ndefault: deny\nclients:\n  costly:\n    providers: [openai]\n    daily_cost_cap_usd: 1\n",
        )
        .unwrap();
        let warnings = policy_check_warnings(std::slice::from_ref(&path)).unwrap();
        assert!(
            warnings
                .iter()
                .any(|line| line.contains("costly") && line.contains("No dollar limit is enforced")),
            "{warnings:?}"
        );
        let priced = dir.join("openrouter.yaml");
        fs::write(
            &priced,
            "version: 1\ndefault: deny\nclients:\n  bench:\n    providers: [openrouter]\n    daily_cost_cap_usd: 1\n",
        )
        .unwrap();
        assert!(policy_check_warnings(std::slice::from_ref(&priced))
            .unwrap()
            .is_empty());
        assert!(policy_check_warnings(&[dir.join("missing.yaml")]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// #58: several --policy files are checked together, the way the daemon loads them.
    #[test]
    fn policy_check_merges_every_file_and_finds_a_conflicting_host() {
        let dir = std::env::temp_dir().join(format!("exeat-policy-merge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let plain = dir.join("claude.yaml");
        fs::write(
            &plain,
            "version: 1\ndefault: deny\nhosts:\n  - host: github.com\n    action: allow\n",
        )
        .unwrap();
        let same = dir.join("codex.yaml");
        fs::write(
            &same,
            "version: 1\ndefault: deny\nhosts:\n  - host: github.com\n    action: allow\n",
        )
        .unwrap();
        let other = dir.join("agy.yaml");
        fs::write(
            &other,
            "version: 1\ndefault: deny\nhosts:\n  - host: github.com\n    action: deny\n",
        )
        .unwrap();
        assert!(policy_check_warnings(&[plain.clone(), same.clone()]).is_ok());
        let err = policy_check_warnings(&[plain.clone(), same, other.clone()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("github.com"), "{err}");
        // Each file alone still checks.
        assert!(policy_check_warnings(&[other]).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_codes_pass_through_and_unknown_is_a_failure() {
        assert_eq!(process_exit_code(Some(0)), 0);
        assert_eq!(process_exit_code(Some(3)), 3);
        assert_eq!(process_exit_code(Some(137)), 137);
        assert_eq!(process_exit_code(Some(255)), 255);
        assert_eq!(process_exit_code(Some(-1)), 1);
        assert_eq!(process_exit_code(Some(256)), 1);
        assert_eq!(process_exit_code(None), 1);
    }

    #[test]
    fn the_log_tail_reads_only_new_bytes() {
        let path = std::env::temp_dir().join(format!("exeat-tail-{}", std::process::id()));
        fs::write(&path, "one\n").unwrap();
        let mut tail = LogTail::new(path.to_str().unwrap());
        tail.pump();
        assert_eq!(tail.offset, 4);
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"two\n").unwrap();
        tail.pump();
        assert_eq!(tail.offset, 8);
        let _ = fs::remove_file(&path);
    }
}
