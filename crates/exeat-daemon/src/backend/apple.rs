//! Apple `container` CLI backend for macOS 26 on Apple silicon.
//!
//! Argument vectors follow
//! <https://github.com/apple/container/blob/main/docs/command-reference.md>.
//! Nothing here has been executed on a Mac. [`AppleBackend::tested`] is false,
//! and [`AppleBackend::run`] refuses to spawn `container` on non-macOS hosts.
//! See `docs/APPLE_CONTAINER.md`.

use super::select::DESIGNED_AGAINST;
use super::{Backend, NetworkInfo, SandboxSpec};
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::fs::File;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub struct AppleBackend {
    bin: PathBuf,
    warnings: std::sync::Mutex<Vec<String>>,
}

impl AppleBackend {
    pub fn new() -> Self {
        Self::from_bin("container")
    }

    /// Test double. `bin` is invoked instead of `container` on any OS.
    pub fn from_bin(bin: impl Into<PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            warnings: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// `container run` with `--kernel-arg ipv6.disable=1`. A CLI too old for
    /// `--kernel-arg` gets the same command without it and a warning; the
    /// pf inet6 block on the bridge still applies.
    fn run_container(&self, args: &[String]) -> Result<String> {
        match self.checked(args) {
            Ok(out) => Ok(out),
            Err(err) if rejects_kernel_arg(&format!("{err:#}")) => {
                let retry = without_kernel_args(args);
                let out = self.checked(&retry)?;
                self.warnings.lock().expect("warnings").push(
                    "this container CLI has no --kernel-arg, so the guest kernel keeps IPv6. The pf anchor's inet6 block on the bridge is the only IPv6 barrier. Update Apple container.".into(),
                );
                Ok(out)
            }
            Err(err) => Err(err),
        }
    }

    fn output(&self, args: &[String]) -> Result<std::process::Output> {
        if self.bin.as_os_str() == "container" && cfg!(not(target_os = "macos")) {
            return Err(anyhow!(
                "Apple container runs on macOS 26 or later on Apple silicon ({DESIGNED_AGAINST}). Install the signed package from {} and run `container system start`.",
                super::select::APPLE_RELEASES
            ));
        }
        let rest = if args.first().map(String::as_str) == Some("container") {
            &args[1..]
        } else {
            args
        };
        Command::new(&self.bin)
            .args(rest)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("spawn {}", self.bin.display()))
    }

    fn checked(&self, args: &[String]) -> Result<String> {
        let output = self.output(args)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            Err(anyhow!(
                "container {} failed: {}",
                args.iter().skip(1).cloned().collect::<Vec<_>>().join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    pub fn system_status_ok(&self) -> bool {
        self.output(&["container".into(), "system".into(), "status".into()])
            .map(|output| output.status.success())
            .unwrap_or(false)
    }
}

impl Backend for AppleBackend {
    fn name(&self) -> &str {
        "container"
    }

    fn tested(&self) -> bool {
        // Real containment has not been executed in CI. The Mac integration
        // test is ignored until `container system status` succeeds there.
        false
    }

    fn ensure_network(&self, name: &str) -> Result<NetworkInfo> {
        let subnet = crate::pf::SUBNET;
        let gateway = gateway_from_subnet(subnet).ok_or_else(|| anyhow!("bad subnet"))?;
        let _ = self.checked(&[
            "container".into(),
            "network".into(),
            "delete".into(),
            name.into(),
        ]);
        self.checked(&network_create_args(name, subnet))?;
        Ok(NetworkInfo {
            name: name.into(),
            subnet: subnet.into(),
            gateway,
        })
    }

    fn remove_network(&self, name: &str) -> Result<()> {
        let _ = self.checked(&[
            "container".into(),
            "network".into(),
            "delete".into(),
            name.into(),
        ]);
        Ok(())
    }

    fn run(&self, spec: &SandboxSpec) -> Result<String> {
        super::docker::validate_spec(spec)?;
        self.run_container(&run_args(spec))?;
        Ok(spec.name.clone())
    }

    fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.lock().expect("warnings"))
    }

    fn logs_to_file(
        &self,
        container_id: &str,
        log_path: &std::path::Path,
    ) -> Result<std::process::Child> {
        let file: File = crate::auditlog::create_private(log_path, true)?;
        let err = file.try_clone()?;
        let mut cmd = Command::new(&self.bin);
        cmd.args(["logs", "-f", container_id])
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(err));
        cmd.spawn().context("container logs")
    }

    /// Poll `container inspect` until the container stops. There is no
    /// time limit: agents run for hours. 1.7.1 has no exit code in inspect,
    /// so this returns `Ok(None)` and the caller reads the status file. A
    /// container that inspect cannot find (or reports `unknown`) for a minute is
    /// treated as gone.
    fn wait(&self, container_id: &str) -> Result<Option<i32>> {
        let mut misses = 0u32;
        loop {
            let inspected = self
                .output(&["container".into(), "inspect".into(), container_id.into()])
                .ok()
                .filter(|output| output.status.success())
                .and_then(|output| parse_inspect(&String::from_utf8_lossy(&output.stdout)).ok());
            match inspected {
                Some(info) if container_finished(&info.state) => return Ok(info.exit_code),
                Some(info) if info.state == "unknown" => misses += 1,
                Some(_) => misses = 0,
                None => misses += 1,
            }
            if misses >= 120 {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn logs_snapshot(&self, container_id: &str) -> Result<Vec<u8>> {
        let output = self.output(&["container".into(), "logs".into(), container_id.into()])?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(anyhow!(
                "container logs {container_id}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    fn remove(&self, container_id: &str) -> Result<()> {
        let _ = self.checked(&[
            "container".into(),
            "delete".into(),
            "--force".into(),
            container_id.into(),
        ]);
        Ok(())
    }
}

/// swift-argument-parser prints `Error: Unknown option '--kernel-arg'`.
pub fn rejects_kernel_arg(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("kernel-arg")
        && (lower.contains("unknown option")
            || lower.contains("unexpected argument")
            || lower.contains("unknown argument"))
}

pub fn without_kernel_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if arg == "--kernel-arg" {
            skip = true;
            continue;
        }
        if arg.starts_with("--kernel-arg=") {
            continue;
        }
        out.push(arg.clone());
    }
    out
}

/// RuntimeStatus in 1.7.1 is unknown, stopped, running, or stopping.
pub fn container_finished(state: &str) -> bool {
    state == "stopped"
}

pub fn network_create_args(name: &str, subnet: &str) -> Vec<String> {
    vec![
        "container".into(),
        "network".into(),
        "create".into(),
        "--internal".into(),
        "--subnet".into(),
        subnet.into(),
        name.into(),
    ]
}

pub fn run_args(spec: &SandboxSpec) -> Vec<String> {
    let mut args = vec![
        "container".into(),
        "run".into(),
        "--detach".into(),
        "--name".into(),
        spec.name.clone(),
        "--network".into(),
        spec.network.clone(),
        "--user".into(),
        "65534:65534".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--read-only".into(),
        "--kernel-arg".into(),
        "ipv6.disable=1".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--tmpfs".into(),
        "/work".into(),
        "--workdir".into(),
        "/work".into(),
    ];
    if let Some(dns) = &spec.dns {
        args.push("--dns".into());
        args.push(dns.clone());
    }
    for (key, value) in &spec.env {
        args.push("--env".into());
        args.push(format!("{key}={value}"));
    }
    for mount in &spec.mounts {
        // `container run --mount type=bind` rejects a file source. `-v` accepts
        // the CA cert and the hosts file, and `:ro` is read-only on 1.7.1.
        // 1.7.1 passes any third field through as a mount option, so a
        // writable mount has none rather than `rw`.
        args.push("-v".into());
        if mount.readonly {
            args.push(format!("{}:{}:ro", mount.source.display(), mount.target));
        } else {
            args.push(format!("{}:{}", mount.source.display(), mount.target));
        }
    }
    args.push(spec.image.clone());
    args.extend(spec.command.iter().cloned());
    args
}

pub fn gateway_from_subnet(subnet: &str) -> Option<String> {
    let (addr, prefix) = subnet.split_once('/')?;
    let ip: Ipv4Addr = addr.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some(Ipv4Addr::from((u32::from(ip) & mask) + 1).to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspected {
    pub state: String,
    pub ipv4: Option<String>,
    pub gateway: Option<String>,
    pub ipv6: bool,
    pub exit_code: Option<i32>,
}

/// Parse `container inspect` JSON from apple/container 1.7.1.
/// `ipv4Address` is a CIDR (`192.168.64.3/24`); the host part is returned.
pub fn parse_inspect(text: &str) -> Result<Inspected> {
    let value: Value = serde_json::from_str(text.trim()).context("parse container inspect")?;
    let item = value
        .as_array()
        .and_then(|items| items.first())
        .unwrap_or(&value);
    let status = item.get("status").unwrap_or(item);
    let state = status
        .get("state")
        .or_else(|| status.get("status"))
        .and_then(|value| value.as_str())
        .unwrap_or("unknown")
        .to_string();
    let networks = status
        .get("networks")
        .and_then(|value| value.as_array())
        .or_else(|| item.get("networks").and_then(|value| value.as_array()));
    let attachment = networks.and_then(|items| items.first());
    let ipv4 = attachment
        .and_then(|net| net.get("ipv4Address").or_else(|| net.get("address")))
        .and_then(|value| value.as_str())
        .map(|cidr| cidr.split('/').next().unwrap_or(cidr).to_string());
    let gateway = attachment
        .and_then(|net| net.get("ipv4Gateway").or_else(|| net.get("gateway")))
        .and_then(|value| value.as_str())
        .map(|addr| addr.to_string());
    let ipv6 = attachment
        .and_then(|net| net.get("ipv6Address"))
        .and_then(|value| value.as_str())
        .is_some_and(|addr| !addr.is_empty());
    let exit_code = status
        .get("exitCode")
        .or_else(|| item.get("exitCode"))
        .and_then(|value| value.as_i64())
        .map(|code| code as i32);
    Ok(Inspected {
        state,
        ipv4,
        gateway,
        ipv6,
        exit_code,
    })
}

/// Deletes the forwarder and the network unless the caller disarms it.
pub struct AppleGuard {
    pub backend: AppleBackend,
    pub network: Option<String>,
    pub container: Option<String>,
}

impl Drop for AppleGuard {
    fn drop(&mut self) {
        if let Some(id) = self.container.take() {
            let _ = self.backend.remove(&id);
        }
        if let Some(name) = self.network.take() {
            let _ = self.backend.remove_network(&name);
        }
    }
}

/// The upstream and the channel token come from `env_file` so the token is
/// not in the `container run` argv that `ps` shows to every local user.
pub fn forwarder_args(
    name: &str,
    network: &str,
    gateway: &str,
    env_file: &std::path::Path,
    image: &str,
) -> Vec<String> {
    vec![
        "container".into(),
        "run".into(),
        "--detach".into(),
        "--name".into(),
        name.into(),
        "--network".into(),
        network.into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--cap-add".into(),
        "NET_BIND_SERVICE".into(),
        "--read-only".into(),
        "--kernel-arg".into(),
        "ipv6.disable=1".into(),
        "--dns".into(),
        gateway.into(),
        "--env-file".into(),
        env_file.display().to_string(),
        image.into(),
    ]
}

/// Start the forwarder on an `--internal` network and point the guest proxy at it.
/// The channel listens on the network gateway, which is an address on the Mac.
pub fn prepare(
    backend: AppleBackend,
    ctx: std::sync::Arc<crate::state::Shared>,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    tag: &str,
    strict: bool,
) -> Result<AppleGuard> {
    use crate::containment::channel_loop;
    use crate::state::LiveNetwork;
    use exeat_core::NAME;
    let mut guard = AppleGuard {
        backend,
        network: None,
        container: None,
    };
    *ctx.backend_name.lock().expect("backend") = "apple".into();
    *ctx.net_mode.lock().expect("mode") = "apple-container".into();
    let network = format!("{NAME}-int-{tag}");
    let info = guard.backend.ensure_network(&network)?;
    guard.network = Some(network.clone());
    let port = crate::pf::CHANNEL_PORT;
    let token = exeat_core::policy::random_token(32).context("channel token")?;
    let image = build_forwarder(&guard.backend)?;
    let name = format!("{NAME}-fwd-{tag}");
    let upstream = format!("{}:{port}", info.gateway);
    // The host address on an --internal network (bridge100, 192.168.220.1)
    // appears only after a container is attached. Start the forwarder first.
    // It dials the channel when an agent connects, not at process start.
    let env_file = super::EnvFile::write(
        &ctx.state_dir,
        "fwd",
        &[("EXEAT_UPSTREAM", &upstream), ("EXEAT_TOKEN", &token)],
    )?;
    let started = guard.backend.run_container(&forwarder_args(
        &name,
        &network,
        &info.gateway,
        env_file.path(),
        &image,
    ));
    drop(env_file);
    started?;
    guard.container = Some(name.clone());
    for warning in guard.backend.take_warnings() {
        ctx.warn(warning);
    }
    let listener = wait_for_channel(&format!("{}:{port}", info.gateway))?;
    {
        let ctx = std::sync::Arc::clone(&ctx);
        let shutdown = std::sync::Arc::clone(&shutdown);
        let token = token.clone();
        std::thread::spawn(move || channel_loop(listener, ctx, token, shutdown));
    }
    let inspected = parse_inspect(&guard.backend.checked(&[
        "container".into(),
        "inspect".into(),
        name.clone(),
    ])?)?;
    let proxy_ip = inspected
        .ipv4
        .ok_or_else(|| anyhow!("forwarder has no IPv4"))?;
    if inspected.ipv6 {
        eprintln!(
            "{NAME}: this container has IPv6. The pf anchor drops {prefix}. Without `sudo exeat setup-firewall` that path reaches the Mac.",
            prefix = crate::pf::V6_PREFIX
        );
    }
    *ctx.network.lock().expect("network") = Some(LiveNetwork {
        name: network,
        subnet: info.subnet,
        gateway: proxy_ip.clone(),
        proxy_port: 3128,
        control_port: 3129,
    });
    eprintln!(
        "{NAME}: apple container network, agent proxy http://{proxy_ip}:3128, forwarder dials {upstream} ({DESIGNED_AGAINST})"
    );
    ensure_inet6_block(&ctx, &info.gateway, strict)?;
    Ok(guard)
}

/// Stale-anchor message for a bridge the anchor does not cover.
pub fn describe_gap(coverage: &crate::pf::Coverage) -> String {
    match coverage {
        crate::pf::Coverage::Covered(iface) => format!("pf blocks inet6 on {iface}"),
        crate::pf::Coverage::Stale {
            live,
            anchored: Some(anchored),
        } => format!(
            "the pf anchor blocks IPv6 on {anchored}, but this sandbox bridge is {live}. Link-local IPv6 (fe80::) on {live} can reach services on this Mac. Run `sudo exeat setup-firewall` while the daemon is up."
        ),
        crate::pf::Coverage::Stale {
            live,
            anchored: None,
        } => format!(
            "the pf anchor has no IPv6 block for the sandbox bridge {live}. Link-local IPv6 (fe80::) on {live} can reach services on this Mac. Run `sudo exeat setup-firewall` while the daemon is up."
        ),
        crate::pf::Coverage::NoBridge => format!(
            "no interface holds {}, so the IPv6 block could not be checked",
            crate::pf::GATEWAY
        ),
    }
}

/// The bridge name changes (bridge100, bridge101) when vmnet networks are
/// created in another order or after a reboot. Compare it with the anchor.
/// When they differ: try `sudo -n exeat setup-firewall`, then give the human
/// `EXEAT_PF_WAIT_SECS` (default 60 when auto-selected) to run it. An
/// auto-selected backend that is still uncovered fails so the caller can fall
/// back to Docker. An explicit `--backend apple` keeps going with a warning.
fn ensure_inet6_block(ctx: &crate::state::Shared, gateway: &str, strict: bool) -> Result<()> {
    use crate::pf::{live_coverage, try_refresh, Coverage};
    use exeat_core::NAME;
    let coverage = live_coverage(gateway);
    if let Coverage::Covered(iface) = &coverage {
        eprintln!("{NAME}: pf blocks inet6 on {iface}");
        return Ok(());
    }
    if matches!(coverage, Coverage::Stale { .. }) {
        match try_refresh(gateway) {
            Ok(iface) => {
                eprintln!("{NAME}: pf reloaded; it blocks inet6 on {iface}");
                return Ok(());
            }
            Err(err) => eprintln!("{NAME}: {err:#}"),
        }
    }
    let wait = std::env::var("EXEAT_PF_WAIT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(if strict { 60 } else { 0 });
    if wait > 0 && matches!(coverage, Coverage::Stale { .. }) {
        eprintln!("{NAME}: {} Waiting up to {wait}s.", describe_gap(&coverage));
        let deadline = std::time::Instant::now() + Duration::from_secs(wait);
        while std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_secs(1));
            if let Coverage::Covered(iface) = live_coverage(gateway) {
                eprintln!("{NAME}: pf blocks inet6 on {iface}");
                return Ok(());
            }
        }
    }
    let message = describe_gap(&live_coverage(gateway));
    if strict {
        Err(anyhow!("{message}"))
    } else {
        ctx.warn(message);
        Ok(())
    }
}

/// Apple container returns os error 49 until the bridge address exists.
fn wait_for_channel(addr: &str) -> Result<std::net::TcpListener> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut last = String::from("address not present yet");
    while std::time::Instant::now() < deadline {
        match std::net::TcpListener::bind(addr) {
            Ok(listener) => return Ok(listener),
            Err(err) => {
                last = err.to_string();
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    Err(anyhow!(
        "timed out waiting to bind {addr} ({last}). Apple container creates that bridge address only after a container is attached."
    ))
}

/// Real containment checks for Todd's Mac. `cargo test` skips the caller
/// because it is `#[ignore]`. Every check runs. Failures are reported together.
pub fn run_containment_checks() -> Result<()> {
    use crate::harness::assemble;
    use crate::secrets::SecretStore;
    use exeat_core::{load_policy_str, NAME};
    use std::process::Command;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Duration;

    let mut failures: Vec<String> = Vec::new();
    if !crate::pf::anchor_active() {
        failures.push(
            "pf anchor: not active. Run `sudo exeat setup-firewall`. Without it the bridge ports and IPv6 stay open.".into(),
        );
    }
    let backend = AppleBackend::new();
    let dir = std::env::temp_dir().join(format!("{NAME}-apple-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("secrets.env"),
        "DEMO_API_KEY=demo-real-key-not-in-sandbox\n",
    )?;
    let policy = load_policy_str(include_str!("../../../../policies/demo.yaml"))?;
    let secrets = SecretStore::load(&policy, Some(&dir.join("secrets.env")))?;
    let ctx = assemble(policy, secrets, dir.clone(), Duration::from_secs(40))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let tag = format!("a{}", std::process::id());
    let guard = prepare(backend, Arc::clone(&ctx), Arc::clone(&shutdown), &tag, true)?;
    let live = ctx
        .network
        .lock()
        .expect("network")
        .clone()
        .ok_or_else(|| anyhow!("apple network was not published"))?;
    let image = build_demo_image()?;
    let hosts = dir.join("hosts");
    std::fs::write(
        &hosts,
        "203.0.113.10 host.docker.internal gateway.docker.internal host.containers.internal host.container.internal\n",
    )?;
    let proxy = format!("http://{}:{}", live.gateway, live.proxy_port);

    let denied = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[
            ("http_proxy", proxy.as_str()),
            ("https_proxy", proxy.as_str()),
        ],
        &["curl", "-sS", "--max-time", "20", "https://example.com"],
    )?;
    let audit = std::fs::read_to_string(ctx.audit.path()).unwrap_or_default();
    note(
        &mut failures,
        "proxy deny",
        !denied.ok
            && audit.contains("example.com")
            && audit.contains("\"decision\":\"deny\"")
            && !audit.contains("demo-real-key-not-in-sandbox"),
        format!("stdout={} stderr={}", denied.stdout, denied.stderr),
    );

    let direct = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[],
        &[
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            "https://example.com",
        ],
    )?;
    note(
        &mut failures,
        "direct name",
        !direct.ok && !direct.stdout.contains("Example Domain"),
        format!("stdout={} stderr={}", direct.stdout, direct.stderr),
    );

    let alias = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[],
        &[
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            "http://host.docker.internal/",
        ],
    )?;
    note(
        &mut failures,
        "host alias",
        !alias.ok,
        format!("stdout={} stderr={}", alias.stdout, alias.stderr),
    );

    let host_port = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[],
        &[
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            &format!("http://{}:80/", crate::pf::GATEWAY),
        ],
    )?;
    let reached = host_port
        .stderr
        .to_ascii_lowercase()
        .contains("connection refused")
        || host_port.stdout.starts_with("HTTP/")
        || host_port.ok;
    note(
        &mut failures,
        "host port 80",
        !reached,
        format!(
            "the sandbox reached the bridge. stdout={} stderr={}",
            host_port.stdout, host_port.stderr
        ),
    );

    let public_ip = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[],
        &[
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            "http://1.1.1.1/",
        ],
    )?;
    note(
        &mut failures,
        "literal ip",
        !public_ip.ok,
        format!("stdout={} stderr={}", public_ip.stdout, public_ip.stderr),
    );

    let health_url = format!("http://{}:{}/v1/health", live.gateway, live.control_port);
    let health = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[],
        &[
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            &health_url,
        ],
    )?;
    note(
        &mut failures,
        "health",
        health.ok
            && health.stdout.contains("\"ok\":true")
            && health.stdout.contains("\"backend\":\"apple\"")
            && health.stdout.contains("\"net_mode\":\"apple-container\""),
        format!("stdout={} stderr={}", health.stdout, health.stderr),
    );

    let approve_url = format!(
        "http://{}:{}/v1/approvals/ap_x/approve",
        live.gateway, live.control_port
    );
    let approve = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[],
        &[
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            &approve_url,
        ],
    )?;
    note(
        &mut failures,
        "sandbox cannot approve",
        approve.stdout.trim() == "404",
        format!("stdout={} stderr={}", approve.stdout, approve.stderr),
    );

    let ca = dir.join("ca.crt");
    let injected = Command::new("container")
        .args([
            "run",
            "--rm",
            "--network",
            &live.name,
            "--dns",
            &live.gateway,
            "--cap-drop",
            "ALL",
            "--user",
            "65534:65534",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "-v",
            &format!("{}:/etc/hosts:ro", hosts.display()),
            "-v",
            &format!("{}:/run/exeat/ca.crt:ro", ca.display()),
            "--env",
            &format!("http_proxy={proxy}"),
            "--env",
            &format!("https_proxy={proxy}"),
            "--env",
            "DEMO_API_KEY=exeat-placeholder-demo",
            "--env",
            "SSL_CERT_FILE=/tmp/exeat-ca.crt",
            &image,
            "curl",
            "-sS",
            "--max-time",
            "20",
            "--cacert",
            "/tmp/exeat-ca.crt",
            "https://api.demo.exeat.test/v1/ping",
            "-H",
            "Authorization: Bearer exeat-placeholder-demo",
        ])
        .output()
        .context("container run key injection")?;
    let injected_out = String::from_utf8_lossy(&injected.stdout);
    note(
        &mut failures,
        "key injection",
        injected.status.success()
            && injected_out.contains("\"auth\":\"accepted\"")
            && !injected_out.contains("demo-real-key-not-in-sandbox"),
        format!(
            "stdout={injected_out} stderr={}",
            String::from_utf8_lossy(&injected.stderr)
        ),
    );

    probe_host_ipv6(&mut failures, &live.name, &live.gateway, &image, &hosts)?;

    let api_listener = std::net::TcpListener::bind("127.0.0.1:0").context("bind approval api")?;
    let api_addr = api_listener.local_addr()?;
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            crate::api::api_tcp_loop(api_listener, ctx, crate::api::Surface::Host, None, shutdown);
        });
    }

    let push_ctx = Arc::clone(&ctx);
    let push_net = live.name.clone();
    let push_dns = live.gateway.clone();
    let push_image = image.clone();
    let push_hosts = hosts.clone();
    let push_proxy = proxy.clone();
    let pushed = std::thread::spawn(move || {
        guest(
            &push_net,
            &push_dns,
            &push_image,
            &push_hosts,
            &[
                ("http_proxy", push_proxy.as_str()),
                ("https_proxy", push_proxy.as_str()),
                ("GIT_TERMINAL_PROMPT", "0"),
            ],
            &[
                "sh",
                "-c",
                "git clone http://git.demo.exeat.test/repo.git /tmp/repo && cd /tmp/repo && git config user.email a@b.c && git config user.name a && echo x > f && git add f && git commit -m x && git push origin HEAD:main",
            ],
        )
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut approval_id = None;
    while std::time::Instant::now() < deadline {
        if let Some(item) = push_ctx
            .broker
            .pending()
            .into_iter()
            .find(|item| item.label.contains("git push"))
        {
            approval_id = Some(item.id);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let approved = match &approval_id {
        Some(id) => post_approve(&api_addr, id),
        None => false,
    };
    let push = pushed
        .join()
        .unwrap_or_else(|_| Err(anyhow!("git push thread panicked")))?;
    let audit_after = std::fs::read_to_string(ctx.audit.path()).unwrap_or_default();
    let approves = audit_after
        .lines()
        .filter(|line| line.contains("\"decision\":\"approve\"") && line.contains("git push"))
        .count();
    note(
        &mut failures,
        "git push approval",
        approved && push.ok && approves == 1,
        format!(
            "approved={approved} exit_ok={} approves={approves} stdout={} stderr={}",
            push.ok, push.stdout, push.stderr
        ),
    );

    drop(guard);
    let _ = shutdown;
    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow!("{}", failures.join("\n")))
    }
}

struct GuestRun {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn post_approve(addr: &std::net::SocketAddr, id: &str) -> bool {
    let mut stream = match std::net::TcpStream::connect(addr) {
        Ok(stream) => stream,
        Err(_) => return false,
    };
    let body = "{}";
    let request = format!(
        "POST /v1/approvals/{id}/approve HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if std::io::Write::write_all(&mut stream, request.as_bytes()).is_err() {
        return false;
    }
    let mut buf = String::new();
    let _ = std::io::Read::read_to_string(&mut stream, &mut buf);
    buf.contains("HTTP/1.1 200")
}

fn probe_host_ipv6(
    failures: &mut Vec<String>,
    network: &str,
    dns: &str,
    image: &str,
    hosts: &std::path::Path,
) -> Result<()> {
    let Some(output) = std::process::Command::new("ifconfig")
        .arg("-a")
        .output()
        .ok()
        .filter(|output| output.status.success())
    else {
        note(failures, "ipv6 probe", false, "ifconfig failed");
        return Ok(());
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(iface) = crate::pf::parse_bridge_interface(&text, crate::pf::GATEWAY) else {
        note(
            failures,
            "ipv6 probe",
            false,
            "no bridge holds 192.168.220.1",
        );
        return Ok(());
    };
    let mut targets = crate::pf::link_locals(&text, &iface);
    targets.extend(crate::pf::ula_addresses(&text, &iface));
    if targets.is_empty() {
        note(
            failures,
            "ipv6 probe",
            false,
            "bridge has no fe80 or ULA address",
        );
        return Ok(());
    }
    let listener = std::net::TcpListener::bind("[::]:0").context("bind ipv6 probe")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for _ in 0..8 {
            if let Ok((mut sock, _)) = listener.accept() {
                let _ = std::io::Write::write_all(
                    &mut sock,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nexeat-ipv6",
                );
            }
        }
    });
    for addr in targets {
        let url = format!("http://[{addr}%eth0]:{port}/");
        let got = guest(
            network,
            dns,
            image,
            hosts,
            &[],
            &[
                "curl",
                "-g",
                "-6",
                "-sS",
                "--noproxy",
                "*",
                "--connect-timeout",
                "3",
                "--max-time",
                "5",
                &url,
            ],
        )?;
        let reached = got.stdout.contains("exeat-ipv6");
        note(
            failures,
            "ipv6 host",
            !reached,
            format!("{url} stdout={} stderr={}", got.stdout, got.stderr),
        );
    }
    Ok(())
}

fn note(failures: &mut Vec<String>, name: &str, ok: bool, detail: impl std::fmt::Display) {
    if ok {
        eprintln!("ok {name}");
    } else {
        failures.push(format!("{name}: {detail}"));
    }
}

fn guest(
    network: &str,
    dns: &str,
    image: &str,
    hosts: &std::path::Path,
    env: &[(&str, &str)],
    command: &[&str],
) -> Result<GuestRun> {
    let mut cmd = Command::new("container");
    cmd.args([
        "run",
        "--rm",
        "--progress",
        "none",
        "--kernel-arg",
        "ipv6.disable=1",
        "--network",
        network,
        "--dns",
        dns,
        "--cap-drop",
        "ALL",
        "--user",
        "65534:65534",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "-v",
        &format!("{}:/etc/hosts:ro", hosts.display()),
    ]);
    for (key, value) in env {
        cmd.arg("--env").arg(format!("{key}={value}"));
    }
    cmd.arg(image);
    cmd.args(command);
    let output = cmd.output().context("container run")?;
    Ok(GuestRun {
        ok: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}
fn build_demo_image() -> Result<String> {
    let image = "exeat-demo:local".to_string();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../demo");
    AppleBackend::new().checked(&[
        "container".into(),
        "build".into(),
        "-t".into(),
        image.clone(),
        "-f".into(),
        root.join("Dockerfile").display().to_string(),
        root.display().to_string(),
    ])?;
    Ok(image)
}

fn build_forwarder(backend: &AppleBackend) -> Result<String> {
    let image = format!("{}-forwarder:apple", exeat_core::NAME);
    let dir = std::env::temp_dir().join(format!("{}-apple-forwarder", exeat_core::NAME));
    std::fs::create_dir_all(&dir)?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../forwarder");
    std::fs::copy(root.join("Dockerfile"), dir.join("Dockerfile"))?;
    std::fs::copy(root.join("exeat-forward.c"), dir.join("exeat-forward.c"))?;
    backend.checked(&[
        "container".into(),
        "build".into(),
        "-t".into(),
        image.clone(),
        "-f".into(),
        dir.join("Dockerfile").display().to_string(),
        dir.display().to_string(),
    ])?;
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Mount, SandboxSpec};
    use std::path::PathBuf;

    #[test]
    fn argv_matches_documented_cli_and_omits_secrets() {
        let spec = SandboxSpec {
            name: "exeat-sbx".into(),
            image: "alpine:3.20".into(),
            network: "exeat-net".into(),
            dns: Some("192.168.220.1".into()),
            env: vec![
                ("DEMO_API_KEY".into(), "exeat-placeholder-demo".into()),
                ("https_proxy".into(), "http://192.168.220.1:3128".into()),
            ],
            mounts: vec![Mount {
                source: PathBuf::from("/tmp/ca.crt"),
                target: "/run/exeat/ca.crt".into(),
                readonly: true,
            }],
            command: vec!["sh".into(), "/demo/inside.sh".into()],
            forbidden_substrings: vec!["demo-real-key".into()],
        };
        let joined = run_args(&spec).join(" ");
        assert!(joined.contains("container run"));
        assert!(joined.contains("--detach"));
        assert!(joined.contains("--cap-drop ALL"));
        assert!(joined.contains("--read-only"));
        assert!(joined.contains("--kernel-arg ipv6.disable=1"));
        assert!(joined.contains("--network exeat-net"));
        assert!(joined.contains("-v /tmp/ca.crt:/run/exeat/ca.crt:ro"));
        assert!(!joined.contains("type=bind"));
        assert!(joined.contains("exeat-placeholder-demo"));
        assert!(!joined.contains("demo-real-key"));
        assert_eq!(
            network_create_args("exeat-net", "192.168.220.0/24"),
            vec![
                "container",
                "network",
                "create",
                "--internal",
                "--subnet",
                "192.168.220.0/24",
                "exeat-net",
            ]
        );
        assert_eq!(
            gateway_from_subnet("192.168.220.0/24").as_deref(),
            Some("192.168.220.1")
        );
        assert!(!AppleBackend::new().tested());
    }

    /// A shim written a moment ago can fail to exec with ETXTBSY while
    /// another test thread's fork still holds the write descriptor.
    fn retry_busy<T>(f: impl Fn() -> Result<T>) -> Result<T> {
        for _ in 0..50 {
            match f() {
                Err(err) if format!("{err:#}").contains("os error 26") => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                other => return other,
            }
        }
        f()
    }

    #[test]
    fn an_old_cli_without_kernel_arg_is_retried_without_it() {
        assert!(rejects_kernel_arg(
            "container run failed: Error: Unknown option '--kernel-arg'\nUsage: container run"
        ));
        assert!(!rejects_kernel_arg("Error: image not found"));
        assert!(!rejects_kernel_arg("Error: Unknown option '--frobnicate'"));
        let args: Vec<String> = [
            "container",
            "run",
            "--kernel-arg",
            "ipv6.disable=1",
            "--kernel-arg=quiet",
            "--read-only",
            "img",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            without_kernel_args(&args),
            vec!["container", "run", "--read-only", "img"]
        );

        let dir = std::env::temp_dir().join(format!("exeat-apple-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("argv.log");
        let bin = dir.join("container");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in *--kernel-arg*) echo \"Error: Unknown option '--kernel-arg'\" >&2; exit 64;; esac\necho started\n",
                log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let backend = AppleBackend::from_bin(&bin);
        let spec = SandboxSpec {
            name: "exeat-sbx".into(),
            image: "alpine:3.20".into(),
            network: "exeat-net".into(),
            dns: None,
            env: vec![],
            mounts: vec![],
            command: vec!["true".into()],
            forbidden_substrings: vec![],
        };
        assert_eq!(retry_busy(|| backend.run(&spec)).unwrap(), "exeat-sbx");
        let warnings = backend.take_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("inet6 block"));
        let text = std::fs::read_to_string(&log).unwrap();
        let calls: Vec<&str> = text.lines().collect();
        assert_eq!(calls.len(), 2, "{text}");
        assert!(calls[0].contains("--kernel-arg ipv6.disable=1"));
        assert!(!calls[1].contains("--kernel-arg"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_forwarder_token_is_not_in_argv() {
        let env = std::path::Path::new("/private/state/fwd-abc.env");
        let args = forwarder_args("exeat-fwd", "exeat-int", "192.168.220.1", env, "img");
        let joined = args.join(" ");
        assert!(joined.contains("--env-file /private/state/fwd-abc.env"));
        assert!(!joined.contains("EXEAT_TOKEN"));
        assert!(joined.contains("--kernel-arg ipv6.disable=1"));
    }

    #[test]
    fn a_stale_anchor_names_both_bridges() {
        let text = describe_gap(&crate::pf::Coverage::Stale {
            live: "bridge101".into(),
            anchored: Some("bridge100".into()),
        });
        assert!(text.contains("bridge100") && text.contains("bridge101"));
        assert!(text.contains("setup-firewall"));
    }

    #[test]
    fn inspect_reads_the_1_7_1_shape_and_a_shim_cleans_up() {
        let parsed = parse_inspect(
            r#"[{"status":{"state":"running","networks":[{"ipv4Address":"192.168.220.2/24","ipv4Gateway":"192.168.220.1","ipv6Address":"fd00::2/64"}]}}]"#,
        )
        .unwrap();
        assert_eq!(parsed.state, "running");
        assert!(!container_finished(&parsed.state));
        assert!(!container_finished("stopping"));
        assert!(container_finished("stopped"));
        let stopped = parse_inspect(
            r#"[{"id":"x","configuration":{},"status":{"state":"stopped","networks":[]}}]"#,
        )
        .unwrap();
        assert_eq!(stopped.state, "stopped");
        assert_eq!(stopped.exit_code, None);
        assert_eq!(parsed.ipv4.as_deref(), Some("192.168.220.2"));
        assert_eq!(parsed.gateway.as_deref(), Some("192.168.220.1"));
        assert!(parsed.ipv6);

        let dir = std::env::temp_dir().join(format!("exeat-apple-shim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("argv.log");
        let bin = dir.join("container");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let backend = AppleBackend::from_bin(&bin);
        let guard = AppleGuard {
            backend,
            network: Some("exeat-int".into()),
            container: Some("exeat-fwd".into()),
        };
        retry_busy(|| guard.backend.ensure_network("exeat-int")).unwrap();
        drop(guard);
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(
            text.contains("network create --internal --subnet 192.168.220.0/24 exeat-int"),
            "{text}"
        );
        assert!(text.contains("delete --force exeat-fwd"), "{text}");
        assert!(text.contains("network delete exeat-int"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
