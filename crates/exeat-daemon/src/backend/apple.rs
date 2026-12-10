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
}

impl AppleBackend {
    pub fn new() -> Self {
        Self {
            bin: PathBuf::from("container"),
        }
    }

    /// Test double. `bin` is invoked instead of `container` on any OS.
    pub fn from_bin(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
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
        self.checked(&run_args(spec))?;
        Ok(spec.name.clone())
    }

    fn logs_to_file(
        &self,
        container_id: &str,
        log_path: &std::path::Path,
    ) -> Result<std::process::Child> {
        if let Some(parent) = log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = File::create(log_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(log_path, std::fs::Permissions::from_mode(0o600));
        }
        let err = file.try_clone()?;
        let mut cmd = Command::new(&self.bin);
        cmd.args(["logs", "-f", container_id])
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(err));
        cmd.spawn().context("container logs")
    }

    fn wait(&self, container_id: &str) -> Result<i32> {
        for _ in 0..600 {
            let output =
                self.output(&["container".into(), "inspect".into(), container_id.into()])?;
            if output.status.success() {
                let info = parse_inspect(&String::from_utf8_lossy(&output.stdout))?;
                if info.state != "running" && info.state != "starting" {
                    return Ok(info.exit_code.unwrap_or(if info.state == "stopped" {
                        0
                    } else {
                        1
                    }));
                }
            }
            thread::sleep(Duration::from_millis(500));
        }
        Err(anyhow!("timed out waiting for container {container_id}"))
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

pub fn network_create_args(name: &str, subnet: &str) -> Vec<String> {
    vec![
        "container".into(),
        "network".into(),
        "create".into(),
        "--internal".into(),
        "--subnet".into(),
        subnet.into(),
        "--subnet-v6".into(),
        crate::pf::V6_PREFIX.into(),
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
        let mut value = format!(
            "type=bind,source={},target={}",
            mount.source.display(),
            mount.target
        );
        if mount.readonly {
            value.push_str(",readonly");
        }
        args.push("--mount".into());
        args.push(value);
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

pub fn forwarder_args(
    name: &str,
    network: &str,
    gateway: &str,
    upstream: &str,
    token: &str,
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
        "--dns".into(),
        gateway.into(),
        "--env".into(),
        format!("EXEAT_UPSTREAM={upstream}"),
        "--env".into(),
        format!("EXEAT_TOKEN={token}"),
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
) -> Result<AppleGuard> {
    use crate::containment::channel_loop;
    use crate::state::LiveNetwork;
    use exeat_core::NAME;
    let mut guard = AppleGuard {
        backend,
        network: None,
        container: None,
    };
    let network = format!("{NAME}-int-{tag}");
    let info = guard.backend.ensure_network(&network)?;
    guard.network = Some(network.clone());
    let listener = std::net::TcpListener::bind(format!(
        "{}:{}",
        info.gateway,
        crate::pf::CHANNEL_PORT
    ))
    .with_context(|| {
        format!(
            "bind the exeat channel on {}:{}. The pf anchor allows only that port. If it is in use, stop the other listener.",
            info.gateway,
            crate::pf::CHANNEL_PORT
        )
    })?;
    let port = listener.local_addr()?.port();
    let token = exeat_core::policy::random_token(32).context("channel token")?;
    {
        let ctx = std::sync::Arc::clone(&ctx);
        let shutdown = std::sync::Arc::clone(&shutdown);
        let token = token.clone();
        std::thread::spawn(move || channel_loop(listener, ctx, token, shutdown));
    }
    let image = build_forwarder(&guard.backend)?;
    let name = format!("{NAME}-fwd-{tag}");
    let upstream = format!("{}:{port}", info.gateway);
    guard.backend.checked(&forwarder_args(
        &name,
        &network,
        &info.gateway,
        &upstream,
        &token,
        &image,
    ))?;
    guard.container = Some(name.clone());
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
            "{NAME}: apple container network has IPv6. That path is not filtered. See docs/APPLE_CONTAINER.md."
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
    eprintln!(
        "{NAME}: containment gap: the agent can still TCP to other services on {gw}, and public TCP may work if this Mac NATs the subnet (apple/container issue 2062). 127.0.0.1 is not on that bridge.",
        gw = info.gateway
    );
    Ok(guard)
}

/// Real containment checks for Todd's Mac. `cargo test` skips the caller
/// because it is `#[ignore]`. A Mac that NATs the subnet fails the literal-IP
/// check on purpose: that is apple/container issue 2062, not a silent pass.
pub fn run_containment_checks() -> Result<()> {
    use crate::harness::assemble;
    use crate::secrets::SecretStore;
    use exeat_core::{load_policy_str, NAME};
    use std::process::Command;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Duration;

    if !crate::pf::anchor_active() {
        anyhow::bail!(
            "the pf anchor is not active. Run `sudo exeat setup-firewall` before this test. Without it, host ports and public TCP are not blocked."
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
    let ctx = assemble(policy, secrets, dir.clone(), Duration::from_secs(20))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let tag = format!("a{}", std::process::id());
    let guard = prepare(backend, Arc::clone(&ctx), Arc::clone(&shutdown), &tag)?;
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
    anyhow::ensure!(
        !denied.0,
        "proxied example.com should be denied: {}",
        denied.1
    );
    let audit = std::fs::read_to_string(ctx.audit.path()).unwrap_or_default();
    anyhow::ensure!(
        audit.contains("example.com"),
        "audit missing example.com: {audit}"
    );
    anyhow::ensure!(audit.contains("\"decision\":\"deny\""));
    anyhow::ensure!(!audit.contains("demo-real-key-not-in-sandbox"));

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
    anyhow::ensure!(!direct.0, "direct example.com must fail: {}", direct.1);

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
    anyhow::ensure!(
        !alias.0,
        "host.docker.internal must stay pinned to the documentation range: {}",
        alias.1
    );

    let host_port = guest(
        &live.name,
        &live.gateway,
        &image,
        &hosts,
        &[],
        &[
            "curl",
            "-sv",
            "--noproxy",
            "*",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            &format!("http://{}:80/", crate::pf::GATEWAY),
        ],
    )?;
    let host_text = host_port.1.to_ascii_lowercase();
    anyhow::ensure!(
        !host_port.0 && !host_text.contains("connection refused") && !host_text.contains("connected to"),
        "the agent reached a host port other than the token channel. The pf anchor is not enforcing the subnet. Output: {}",
        host_port.1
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
    anyhow::ensure!(
        !public_ip.0,
        "literal public IP left the sandbox. This Mac is forwarding the Apple container subnet (apple/container issue 2062, not fixed in 1.7.1). UDP and DNS are still sunk. Output: {}",
        public_ip.1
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
    anyhow::ensure!(
        health.0 && health.1.contains("\"ok\":true"),
        "sandbox control health failed: {}",
        health.1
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
    anyhow::ensure!(
        approve.1.trim() == "404",
        "sandbox must not be able to approve: {}",
        approve.1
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
            "--mount",
            &format!(
                "type=bind,source={},target=/etc/hosts,readonly",
                hosts.display()
            ),
            "--mount",
            &format!(
                "type=bind,source={},target=/run/exeat/ca.crt,readonly",
                ca.display()
            ),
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
    anyhow::ensure!(
        injected.status.success() && injected_out.contains("\"auth\":\"accepted\""),
        "key injection failed: {injected_out} {}",
        String::from_utf8_lossy(&injected.stderr)
    );
    anyhow::ensure!(!injected_out.contains("demo-real-key-not-in-sandbox"));
    let _ = guard;
    let _ = shutdown;
    Ok(())
}

fn guest(
    network: &str,
    dns: &str,
    image: &str,
    hosts: &std::path::Path,
    env: &[(&str, &str)],
    command: &[&str],
) -> Result<(bool, String)> {
    let mut cmd = Command::new("container");
    cmd.args([
        "run",
        "--rm",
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
        "--mount",
        &format!(
            "type=bind,source={},target=/etc/hosts,readonly",
            hosts.display()
        ),
    ]);
    for (key, value) in env {
        cmd.arg("--env").arg(format!("{key}={value}"));
    }
    cmd.arg(image);
    cmd.args(command);
    let output = cmd.output().context("container run")?;
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok((output.status.success(), text))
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
        assert!(joined.contains("--network exeat-net"));
        assert!(joined.contains("type=bind,source=/tmp/ca.crt,target=/run/exeat/ca.crt,readonly"));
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
                "--subnet-v6",
                "fd00:ea71::/64",
                "exeat-net",
            ]
        );
        assert_eq!(
            gateway_from_subnet("192.168.220.0/24").as_deref(),
            Some("192.168.220.1")
        );
        assert!(!AppleBackend::new().tested());
    }

    #[test]
    fn inspect_reads_the_1_7_1_shape_and_a_shim_cleans_up() {
        let parsed = parse_inspect(
            r#"[{"status":{"state":"running","networks":[{"ipv4Address":"192.168.220.2/24","ipv4Gateway":"192.168.220.1","ipv6Address":"fd00::2/64"}]}}]"#,
        )
        .unwrap();
        assert_eq!(parsed.state, "running");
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
        guard.backend.ensure_network("exeat-int").unwrap();
        drop(guard);
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(
            text.contains(
                "network create --internal --subnet 192.168.220.0/24 --subnet-v6 fd00:ea71::/64 exeat-int"
            ),
            "{text}"
        );
        assert!(text.contains("delete --force exeat-fwd"), "{text}");
        assert!(text.contains("network delete exeat-int"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
