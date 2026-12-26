//! Proxy-container containment.
//!
//! The agent container is attached only to an internal Docker network. Its
//! HTTP(S)_PROXY and DNS point at a forwarder container on that same network.
//! On Linux the forwarder copies bytes to Unix sockets. Docker Desktop 4.25
//! file sharing does not show socket inodes, so that path dials a loopback TCP
//! port on the host (`host.docker.internal`) and sends a per-session token
//! first. The forwarder then has a second, normal network so it can reach the
//! host, with forwarding switched off and without NET_ADMIN, so it cannot
//! route for the agent. The agent stays on the internal network only.

use crate::api::{api_unix_loop, Surface};
use crate::backend::docker::DockerBackend;
use crate::dns;
use crate::firewall::{self, Firewall, VmFirewall};
use crate::netmode::ForwarderLink;
use crate::proxy::{drive_proxy, proxy_unix_loop};
use crate::state::{LiveNetwork, Shared};
use anyhow::{anyhow, Context, Result};
use exeat_core::NAME;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub(crate) const DOCKERFILE: &str = include_str!("../assets/forwarder/Dockerfile");
pub(crate) const FORWARDER_SOURCE: &str = include_str!("../assets/forwarder/exeat-forward.c");
const PROXY_PORT: u16 = 3128;
const CONTROL_PORT: u16 = 3129;

pub(crate) fn image_ref() -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    DOCKERFILE.hash(&mut hasher);
    FORWARDER_SOURCE.hash(&mut hasher);
    format!("{NAME}-forwarder:{:016x}", hasher.finish())
}

pub struct ProxyPlane {
    backend: DockerBackend,
    pub network: String,
    pub egress: Option<String>,
    pub forwarder_id: String,
    pub proxy_ip: String,
    /// Host the forwarder dials. Empty in Unix mode.
    pub channel_host: Option<String>,
    pub channel_port: u16,
    socket_dir: PathBuf,
    firewall: Option<Firewall>,
    vm_firewall: Option<VmFirewall>,
}

impl ProxyPlane {
    pub fn bring_up(
        backend: DockerBackend,
        ctx: Arc<Shared>,
        shutdown: Arc<AtomicBool>,
        tag: &str,
        link: ForwarderLink,
        install_firewall: bool,
    ) -> Result<Self> {
        let socket_dir = ctx.state_dir.join("fwd");
        ensure_image(&backend)?;
        let network_name = format!("{NAME}-int-{tag}");
        let mut sweep = Sweep::new(backend.clone());
        let info = backend.create_internal_network(&network_name)?;
        sweep.track_network(&network_name);
        let (forwarder_id, egress, channel_host, channel_port) = match link {
            ForwarderLink::Unix => {
                listen_unix(&socket_dir, Arc::clone(&ctx), Arc::clone(&shutdown))?;
                let id = start_forwarder_unix(&backend, &network_name, &socket_dir, tag)?;
                sweep.track_container(&id);
                (id, None, None, 0)
            }
            ForwarderLink::TcpLoopback | ForwarderLink::TcpGateway => {
                let token = exeat_core::policy::random_token(32).context("channel token")?;
                let egress_name = format!("{NAME}-egr-{tag}");
                let egress_info = backend.create_egress_network(&egress_name)?;
                sweep.track_network(&egress_name);
                let bind_ip = match link {
                    ForwarderLink::TcpLoopback => "127.0.0.1".to_string(),
                    ForwarderLink::TcpGateway => egress_info.gateway.clone(),
                    ForwarderLink::Unix => unreachable!(),
                };
                let dial_host = match link {
                    ForwarderLink::TcpLoopback => "host.docker.internal".to_string(),
                    ForwarderLink::TcpGateway => egress_info.gateway.clone(),
                    ForwarderLink::Unix => unreachable!(),
                };
                let listener = TcpListener::bind(format!("{bind_ip}:0"))
                    .with_context(|| format!("bind channel on {bind_ip}"))?;
                let port = listener.local_addr()?.port();
                let upstream = format!("{dial_host}:{port}");
                {
                    let ctx = Arc::clone(&ctx);
                    let shutdown = Arc::clone(&shutdown);
                    let token = token.clone();
                    std::thread::spawn(move || channel_loop(listener, ctx, token, shutdown));
                }
                let id = match start_forwarder_tcp(
                    &backend,
                    &network_name,
                    &egress_name,
                    &upstream,
                    &token,
                    tag,
                    &ctx.state_dir,
                ) {
                    Ok(id) => {
                        sweep.track_container(&id);
                        id
                    }
                    Err(err) => {
                        let _ = backend
                            .command()
                            .args(["network", "rm", &egress_name])
                            .output();
                        let _ = backend
                            .command()
                            .args(["network", "rm", &network_name])
                            .output();
                        return Err(err);
                    }
                };
                (id, Some(egress_name), Some(dial_host), port)
            }
        };
        let proxy_ip = match backend.inspect_ipv4(&forwarder_id, &network_name) {
            Ok(ip) => ip,
            Err(err) => {
                let _ = backend.command().args(["rm", "-f", &forwarder_id]).output();
                if let Some(name) = &egress {
                    let _ = backend.command().args(["network", "rm", name]).output();
                }
                let _ = backend
                    .command()
                    .args(["network", "rm", &network_name])
                    .output();
                return Err(err);
            }
        };
        let (firewall, vm_firewall) = match isolate(
            &info.subnet,
            &proxy_ip,
            &format!("{NAME}-{tag}"),
            install_firewall,
        ) {
            Ok(guards) => guards,
            Err(err) => {
                let _ = backend.command().args(["rm", "-f", &forwarder_id]).output();
                if let Some(name) = &egress {
                    let _ = backend.command().args(["network", "rm", name]).output();
                }
                let _ = backend
                    .command()
                    .args(["network", "rm", &network_name])
                    .output();
                return Err(err);
            }
        };
        *ctx.network.lock().expect("network") = Some(LiveNetwork {
            name: network_name.clone(),
            subnet: info.subnet,
            gateway: proxy_ip.clone(),
            proxy_port: PROXY_PORT,
            control_port: CONTROL_PORT,
        });
        match &channel_host {
            Some(host) => eprintln!(
                "{NAME}: proxy-container mode, agent proxy http://{proxy_ip}:{PROXY_PORT}, forwarder dials {host}:{channel_port} with a session token ({})",
                link.as_str()
            ),
            None => eprintln!(
                "{NAME}: proxy-container mode, agent proxy http://{proxy_ip}:{PROXY_PORT} via {}",
                socket_dir.display()
            ),
        }
        std::mem::forget(sweep);
        Ok(Self {
            backend,
            network: network_name,
            egress,
            forwarder_id,
            proxy_ip,
            channel_host,
            channel_port,
            socket_dir,
            firewall,
            vm_firewall,
        })
    }
}

/// Removes networks and containers if `bring_up` returns early or panics.
/// Disarmed with `mem::forget` only after `ProxyPlane` owns the same names.
struct Sweep {
    backend: DockerBackend,
    networks: Vec<String>,
    containers: Vec<String>,
}

impl Sweep {
    fn new(backend: DockerBackend) -> Self {
        Self {
            backend,
            networks: Vec::new(),
            containers: Vec::new(),
        }
    }

    fn track_network(&mut self, name: &str) {
        self.networks.push(name.to_string());
    }

    fn track_container(&mut self, id: &str) {
        self.containers.push(id.to_string());
    }
}

impl Drop for Sweep {
    fn drop(&mut self) {
        for id in &self.containers {
            let _ = self.backend.command().args(["rm", "-f", id]).output();
        }
        for name in &self.networks {
            let _ = self
                .backend
                .command()
                .args(["network", "rm", name])
                .output();
        }
    }
}

fn listen_unix(socket_dir: &Path, ctx: Arc<Shared>, shutdown: Arc<AtomicBool>) -> Result<()> {
    let _ = fs::remove_dir_all(socket_dir);
    fs::create_dir_all(socket_dir).context("create forwarder socket dir")?;
    let _ = fs::set_permissions(socket_dir, fs::Permissions::from_mode(0o700));
    let proxy_path = socket_dir.join("proxy.sock");
    let control_path = socket_dir.join("control.sock");
    let dns_path = socket_dir.join("dns.sock");
    let proxy_listener = UnixListener::bind(&proxy_path).context("bind proxy socket")?;
    let control_listener = UnixListener::bind(&control_path).context("bind control socket")?;
    let dns_listener = UnixListener::bind(&dns_path).context("bind dns socket")?;
    for path in [&proxy_path, &control_path, &dns_path] {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || proxy_unix_loop(proxy_listener, ctx, shutdown));
    }
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            api_unix_loop(
                control_listener,
                ctx,
                Surface::Sandbox,
                None,
                shutdown,
                false,
            )
        });
    }
    {
        let ctx = Arc::clone(&ctx);
        std::thread::spawn(move || dns::dns_unix_loop(dns_listener, ctx, shutdown));
    }
    Ok(())
}

fn isolate(
    subnet: &str,
    proxy_ip: &str,
    tag: &str,
    install_firewall: bool,
) -> Result<(Option<Firewall>, Option<VmFirewall>)> {
    if !install_firewall {
        eprintln!(
            "{NAME}: firewall helper skipped. The agent network is internal and the channel is not on it."
        );
        return Ok((None, None));
    }
    if firewall::iptables_present() {
        let fw = Firewall::isolate_subnet(subnet, proxy_ip, tag).context(
            "refusing to start the sandbox without a host firewall in front of the bridge gateway",
        )?;
        return Ok((Some(fw), None));
    }
    match VmFirewall::isolate_subnet(DockerBackend::detect(), subnet, proxy_ip, tag) {
        Ok(fw) => {
            eprintln!("{NAME}: installed the bridge drop rules inside the Docker VM");
            Ok((None, Some(fw)))
        }
        Err(err) => {
            eprintln!(
                "{NAME}: could not install firewall rules inside the Docker VM ({err:#}). The channel is not on the internal gateway, and that network has no default route."
            );
            Ok((None, None))
        }
    }
}

impl Drop for ProxyPlane {
    fn drop(&mut self) {
        let _ = self
            .backend
            .command()
            .args(["rm", "-f", &self.forwarder_id])
            .output();
        let _ = self
            .backend
            .command()
            .args(["network", "rm", &self.network])
            .output();
        if let Some(egress) = &self.egress {
            let _ = self
                .backend
                .command()
                .args(["network", "rm", egress])
                .output();
        }
        if let Some(fw) = self.firewall.take() {
            fw.remove();
        }
        drop(self.vm_firewall.take());
        let _ = fs::remove_dir_all(&self.socket_dir);
    }
}

fn ensure_image(backend: &DockerBackend) -> Result<()> {
    let image = image_ref();
    let inspect = backend.output(&["image", "inspect", &image])?;
    if inspect.status.success() {
        return Ok(());
    }
    let dir = std::env::temp_dir().join(format!("{NAME}-forwarder-src"));
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("Dockerfile"), DOCKERFILE)?;
    fs::write(dir.join("exeat-forward.c"), FORWARDER_SOURCE)?;
    let build = backend
        .command()
        .args(["build", "-t", &image, "-f"])
        .arg(dir.join("Dockerfile"))
        .arg(&dir)
        .output()
        .context("build forwarder image")?;
    if !build.status.success() {
        return Err(anyhow!(
            "forwarder image build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        ));
    }
    Ok(())
}

fn start_forwarder_unix(
    backend: &DockerBackend,
    network: &str,
    socket_dir: &Path,
    tag: &str,
) -> Result<String> {
    let name = format!("{NAME}-fwd-{tag}");
    let _ = backend.command().args(["rm", "-f", &name]).output();
    let mount = format!("{}:/run/exeat", socket_dir.display());
    let image = image_ref();
    let output = backend
        .command()
        .args([
            "run",
            "-d",
            "--name",
            &name,
            "--network",
            network,
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_BIND_SERVICE",
            "--cap-add",
            "DAC_OVERRIDE",
            "--security-opt",
            "no-new-privileges:true",
            "--read-only",
            "--sysctl",
            "net.ipv6.conf.all.disable_ipv6=1",
            "-v",
            &mount,
            &image,
        ])
        .output()
        .context("start forwarder")?;
    if !output.status.success() {
        return Err(anyhow!(
            "forwarder start failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if id.is_empty() {
        return Err(anyhow!("forwarder did not return a container id"));
    }
    // Give the process a moment to bind, then fail if it already exited.
    std::thread::sleep(std::time::Duration::from_millis(400));
    let state = backend.output(&["inspect", &id, "-f", "{{.State.Running}}"])?;
    if String::from_utf8_lossy(&state.stdout).trim() != "true" {
        let logs = backend
            .output(&["logs", &id])
            .unwrap_or_else(|_| std::process::Output {
                status: Default::default(),
                stdout: Vec::new(),
                stderr: b"no logs".to_vec(),
            });
        return Err(anyhow!(
            "forwarder exited: {}",
            String::from_utf8_lossy(&logs.stderr)
        ));
    }
    Ok(id)
}

fn start_forwarder_tcp(
    backend: &DockerBackend,
    internal: &str,
    egress: &str,
    upstream: &str,
    token: &str,
    tag: &str,
    env_dir: &std::path::Path,
) -> Result<String> {
    let name = format!("{NAME}-fwd-{tag}");
    // The token goes through a 0600 env file, not argv, so `ps` on the host
    // does not show it.
    let env_file = crate::backend::EnvFile::write(
        env_dir,
        "fwd",
        &[("EXEAT_UPSTREAM", upstream), ("EXEAT_TOKEN", token)],
    )?;
    let env_path = env_file.path().display().to_string();
    let _ = backend.command().args(["rm", "-f", &name]).output();
    let image = image_ref();
    // Start on the egress network so the default route can reach the host.
    // The internal network is attached second and does not replace that route.
    // ip_forward is forced off. No NET_ADMIN, so the process cannot turn it
    // back on or add routes. A rejected sysctl is retried without it; the
    // binary also writes the sysctl itself.
    let mut args = vec![
        "run".to_string(),
        "-d".into(),
        "--name".into(),
        name.clone(),
        "--network".into(),
        egress.into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--cap-add".into(),
        "NET_BIND_SERVICE".into(),
        "--security-opt".into(),
        "no-new-privileges:true".into(),
        "--read-only".into(),
        "--sysctl".into(),
        "net.ipv4.ip_forward=0".into(),
        "--sysctl".into(),
        "net.ipv6.conf.all.forwarding=0".into(),
        "--sysctl".into(),
        "net.ipv6.conf.all.disable_ipv6=1".into(),
        "--env-file".into(),
        env_path.clone(),
        image.clone(),
    ];
    let mut output = backend
        .command()
        .args(&args)
        .output()
        .context("start forwarder")?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).to_string();
        if err.contains("sysctl") {
            args = vec![
                "run".into(),
                "-d".into(),
                "--name".into(),
                name.clone(),
                "--network".into(),
                egress.into(),
                "--cap-drop".into(),
                "ALL".into(),
                "--cap-add".into(),
                "NET_BIND_SERVICE".into(),
                "--security-opt".into(),
                "no-new-privileges:true".into(),
                "--read-only".into(),
                "--sysctl".into(),
                "net.ipv6.conf.all.disable_ipv6=1".into(),
                "--env-file".into(),
                env_path.clone(),
                image,
            ];
            output = backend
                .command()
                .args(&args)
                .output()
                .context("start forwarder without forwarding sysctl")?;
        }
    }
    if !output.status.success() {
        return Err(anyhow!(
            "forwarder start failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if id.is_empty() {
        return Err(anyhow!("forwarder did not return a container id"));
    }
    let connect = backend
        .command()
        .args(["network", "connect", internal, &id])
        .output()
        .context("attach forwarder to the internal network")?;
    if !connect.status.success() {
        let _ = backend.command().args(["rm", "-f", &id]).output();
        return Err(anyhow!(
            "forwarder network connect failed: {}",
            String::from_utf8_lossy(&connect.stderr)
        ));
    }
    std::thread::sleep(std::time::Duration::from_millis(400));
    let state = backend.output(&["inspect", &id, "-f", "{{.State.Running}}"])?;
    if String::from_utf8_lossy(&state.stdout).trim() != "true" {
        let logs = backend
            .output(&["logs", &id])
            .unwrap_or_else(|_| std::process::Output {
                status: Default::default(),
                stdout: Vec::new(),
                stderr: b"no logs".to_vec(),
            });
        return Err(anyhow!(
            "forwarder exited: {} {}",
            String::from_utf8_lossy(&logs.stdout),
            String::from_utf8_lossy(&logs.stderr)
        ));
    }
    Ok(id)
}

pub(crate) fn channel_loop(
    listener: TcpListener,
    ctx: Arc<Shared>,
    token: String,
    shutdown: Arc<AtomicBool>,
) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).ok();
                let ctx = Arc::clone(&ctx);
                let token = token.clone();
                std::thread::spawn(move || {
                    if let Err(err) = drive_channel(stream, &ctx, &token) {
                        eprintln!("{NAME} channel: {err:#}");
                    }
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(40)),
        }
    }
}

fn drive_channel(mut stream: std::net::TcpStream, ctx: &Arc<Shared>, token: &str) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let line = read_preamble_line(&mut stream)?;
    let (role, source) = accepted_role(&line, token)?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    crate::source::set(source.and_then(|ip| ctx.sandbox_for_ip(&ip.to_string())));
    let result = match role {
        "proxy" => drive_proxy(stream, Arc::clone(ctx), source),
        "control" => {
            crate::api::drive_sandbox(stream, Arc::clone(ctx));
            Ok(())
        }
        "dns" => {
            dns::drive_dns(&mut stream, ctx).map_err(|err| anyhow!("dns channel: {err}"))?;
            Ok(())
        }
        other => Err(anyhow!("unknown channel role {other}")),
    };
    crate::source::set(None);
    result
}

fn read_preamble_line(stream: &mut impl Read) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(anyhow!("channel closed before the handshake"));
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() > 240 {
            return Err(anyhow!("channel handshake too long"));
        }
        line.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&line).trim().to_string())
}

fn accepted_role(line: &str, token: &str) -> Result<(&'static str, Option<std::net::IpAddr>)> {
    let mut parts = line.split_whitespace();
    let magic = parts.next().unwrap_or("");
    let got = parts.next().unwrap_or("");
    let role = parts.next().unwrap_or("");
    if magic != "EXEAT1" || !tokens_match(got, token) {
        return Err(anyhow!("rejected channel handshake"));
    }
    let source = parts.next().and_then(|text| text.parse().ok());
    match role {
        "proxy" => Ok(("proxy", source)),
        "control" => Ok(("control", source)),
        "dns" => Ok(("dns", source)),
        _ => Err(anyhow!("rejected channel handshake")),
    }
}

fn tokens_match(got: &str, expect: &str) -> bool {
    let got = got.as_bytes();
    let expect = expect.as_bytes();
    if got.len() != expect.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in got.iter().zip(expect) {
        diff |= left ^ right;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::assemble;
    use crate::secrets::SecretStore;
    use exeat_core::load_policy_str;
    use std::sync::atomic::AtomicBool;

    fn docker_ready() -> Option<DockerBackend> {
        let backend = DockerBackend::detect();
        match backend.output(&["info"]) {
            Ok(output) if output.status.success() => Some(backend),
            _ => None,
        }
    }

    fn ensure_demo(backend: &DockerBackend) -> Result<()> {
        if backend
            .output(&["image", "inspect", "exeat-demo:local"])
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            return Ok(());
        }
        let demo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../demo");
        let output = backend
            .command()
            .args(["build", "-t", "exeat-demo:local", "-f"])
            .arg(demo.join("Dockerfile"))
            .arg(&demo)
            .output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(anyhow!(
                "demo image build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    }

    fn run_shell(backend: &DockerBackend, args: &[&str]) -> Result<std::process::Output> {
        backend.command().args(args).output().context("docker run")
    }

    /// Run `cmd` in a container on `network` whose address is registered
    /// before the command starts. An unregistered source is deny-all, so a
    /// curl that must be allowed cannot be a one-shot `docker run`.
    fn exec_registered(
        backend: &DockerBackend,
        ctx: &crate::state::Shared,
        network: &str,
        flags: &[&str],
        cmd: &[&str],
    ) -> std::process::Output {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "exeat-reg-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let mut run: Vec<String> = vec![
            "run".into(),
            "-d".into(),
            "--name".into(),
            name.clone(),
            "--network".into(),
            network.into(),
        ];
        run.extend(flags.iter().copied().map(str::to_string));
        run.extend(["exeat-demo:local".into(), "sleep".into(), "60".into()]);
        let run_ref: Vec<&str> = run.iter().map(String::as_str).collect();
        let started = backend.output(&run_ref).expect("start registered sandbox");
        assert!(
            started.status.success(),
            "could not start sandbox: {}",
            String::from_utf8_lossy(&started.stderr)
        );
        let ip = backend
            .inspect_ipv4(&name, network)
            .unwrap_or_else(|err| panic!("sandbox address: {err}"));
        let id = format!("sbx-{name}");
        ctx.bind_run(&id, crate::state::RunEgress::Inherit);
        ctx.bind_client(&id, &ip);
        let mut exec: Vec<String> = vec!["exec".into(), name.clone()];
        exec.extend(cmd.iter().copied().map(str::to_string));
        let exec_ref: Vec<&str> = exec.iter().map(String::as_str).collect();
        let out = backend.output(&exec_ref).expect("exec in sandbox");
        ctx.unbind_run(&id);
        let _ = backend.output(&["rm", "-f", &name]);
        out
    }

    #[test]
    fn proxy_container_is_the_only_egress() {
        let Some(backend) = docker_ready() else {
            eprintln!("skipping proxy-container containment test: docker is not available");
            return;
        };
        ensure_demo(&backend).expect("demo image");
        let dir = std::env::temp_dir().join(format!("{NAME}-contain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("secrets.env"),
            "DEMO_API_KEY=demo-real-key-not-in-sandbox\n",
        )
        .unwrap();
        let policy = load_policy_str(include_str!("../../../policies/demo.yaml")).unwrap();
        let secrets = SecretStore::load(&policy, Some(&dir.join("secrets.env"))).unwrap();
        let ctx = assemble(
            policy,
            secrets,
            dir.clone(),
            std::time::Duration::from_secs(20),
        )
        .unwrap();
        *ctx.net_mode.lock().unwrap() = "proxy-container".into();
        let shutdown = Arc::new(AtomicBool::new(false));
        let tag = format!("t{}", std::process::id());
        let link = crate::netmode::select_link(
            None,
            crate::netmode::host_os(),
            &backend.operating_system(),
        )
        .expect("link");
        let plane = ProxyPlane::bring_up(
            DockerBackend::detect(),
            Arc::clone(&ctx),
            shutdown,
            &tag,
            link,
            true,
        )
        .expect("proxy plane");

        let proxy = format!("http://{}:3128", plane.proxy_ip);
        let network = plane.network.clone();
        let denied = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "-e",
                &format!("http_proxy={proxy}"),
                "-e",
                &format!("https_proxy={proxy}"),
                "-e",
                &format!("HTTP_PROXY={proxy}"),
                "-e",
                &format!("HTTPS_PROXY={proxy}"),
                "exeat-demo:local",
                "curl",
                "-sS",
                "--max-time",
                "20",
                "https://example.com",
            ],
        )
        .unwrap();
        assert!(
            !denied.status.success(),
            "proxied example.com should be denied: {}",
            String::from_utf8_lossy(&denied.stderr)
        );
        let audit = fs::read_to_string(ctx.audit.path()).unwrap_or_else(|err| {
            panic!(
                "no audit ({err}); curl: {}",
                String::from_utf8_lossy(&denied.stderr)
            )
        });
        assert!(audit.contains("example.com"), "{audit}");
        assert!(audit.contains("\"decision\":\"deny\""));
        assert!(!audit.contains("demo-real-key-not-in-sandbox"), "{audit}");

        let direct = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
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
        )
        .unwrap();
        assert!(
            !direct.status.success(),
            "direct example.com must fail: {}",
            String::from_utf8_lossy(&direct.stderr)
        );

        let ip = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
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
        )
        .unwrap();
        assert!(!ip.status.success(), "direct IP must fail");

        let host_name = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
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
        )
        .unwrap();
        assert!(
            !host_name.status.success(),
            "host.docker.internal must not be reachable"
        );

        let sock = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
                "ls",
                "/var/run/docker.sock",
            ],
        )
        .unwrap();
        assert!(!sock.status.success(), "docker socket must not be mounted");

        let gateway = backend.inspect_network(&network).unwrap().gateway;
        let gateway_url = format!("http://{gateway}/");
        let gw = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
                "curl",
                "-sS",
                "--noproxy",
                "*",
                "--connect-timeout",
                "2",
                "--max-time",
                "3",
                &gateway_url,
            ],
        )
        .unwrap();
        let gw_err = format!(
            "{} {}",
            String::from_utf8_lossy(&gw.stdout),
            String::from_utf8_lossy(&gw.stderr)
        );
        assert!(
            !gw.status.success(),
            "bridge gateway must not answer: {gw_err}"
        );
        assert!(
            !gw_err.to_ascii_lowercase().contains("connection refused"),
            "bridge gateway is reachable from the sandbox: {gw_err}"
        );

        let health_url = format!("http://{}:3129/v1/health", plane.proxy_ip);
        let approve_url = format!("http://{}:3129/v1/approvals/ap_x/approve", plane.proxy_ip);
        let health = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
                "curl",
                "-sS",
                "--noproxy",
                "*",
                "--max-time",
                "5",
                &health_url,
            ],
        )
        .unwrap();
        let health_out = String::from_utf8_lossy(&health.stdout);
        assert!(
            health.status.success() && health_out.contains("\"ok\":true"),
            "sandbox control health failed: {health_out} {}",
            String::from_utf8_lossy(&health.stderr)
        );
        let approve = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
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
        )
        .unwrap();
        let approve_code = String::from_utf8_lossy(&approve.stdout);
        assert_eq!(
            approve_code.trim(),
            "404",
            "sandbox must not be able to approve: {approve_code} {}",
            String::from_utf8_lossy(&approve.stderr)
        );

        let audit_after = fs::read_to_string(ctx.audit.path()).unwrap();
        assert!(
            audit_after.contains("\"channel\":\"dns\""),
            "dns queries must be audited by the daemon: {audit_after}"
        );

        let ca = format!(
            "{}:/run/exeat/ca.crt:ro",
            ctx.state_dir.join("ca.crt").display()
        );
        let http_proxy = format!("http_proxy={proxy}");
        let https_proxy = format!("https_proxy={proxy}");
        let injected = exec_registered(
            &backend,
            &ctx,
            &network,
            &[
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "-e",
                &http_proxy,
                "-e",
                &https_proxy,
                "-e",
                "DEMO_API_KEY=exeat-placeholder-demo",
                "-e",
                "SSL_CERT_FILE=/tmp/exeat-ca.crt",
                "-v",
                &ca,
            ],
            &[
                "curl",
                "-sS",
                "--max-time",
                "20",
                "--cacert",
                "/tmp/exeat-ca.crt",
                "https://api.demo.exeat.test/v1/ping",
                "-H",
                "Authorization: Bearer exeat-placeholder-demo",
            ],
        );
        let injected_out = String::from_utf8_lossy(&injected.stdout);
        assert!(
            injected.status.success() && injected_out.contains("\"auth\":\"accepted\""),
            "key injection via the forwarder failed: {injected_out} {}",
            String::from_utf8_lossy(&injected.stderr)
        );
        assert!(!injected_out.contains("demo-real-key-not-in-sandbox"));

        let env_out = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--cap-drop",
                "ALL",
                "-e",
                "DEMO_API_KEY=exeat-placeholder-demo",
                "exeat-demo:local",
                "env",
            ],
        )
        .unwrap();
        let env_text = String::from_utf8_lossy(&env_out.stdout);
        assert!(env_text.contains("exeat-placeholder-demo"));
        assert!(!env_text.contains("demo-real-key-not-in-sandbox"));

        let fwd = backend.output(&["inspect", &plane.forwarder_id]).unwrap();
        let fwd_text = String::from_utf8_lossy(&fwd.stdout);
        assert!(!fwd_text.contains("demo-real-key-not-in-sandbox"));
        let _ = plane;
    }

    #[test]
    fn handshake_rejects_a_missing_token() {
        assert!(accepted_role("GET / HTTP/1.1", "abc").is_err());
        assert!(accepted_role("EXEAT1 wrong proxy", "abc").is_err());
        assert_eq!(accepted_role("EXEAT1 abc proxy", "abc").unwrap().0, "proxy");
        assert_eq!(accepted_role("EXEAT1 abc dns", "abc").unwrap().0, "dns");
        let (role, ip) = accepted_role("EXEAT1 abc proxy 172.21.0.4", "abc").unwrap();
        assert_eq!(role, "proxy");
        assert_eq!(ip, Some("172.21.0.4".parse().unwrap()));
    }

    #[test]
    fn tcp_channel_is_the_only_egress_without_sockets_or_iptables() {
        let Some(backend) = docker_ready() else {
            eprintln!("SKIP tcp_channel_is_the_only_egress_without_sockets_or_iptables: docker is not available");
            return;
        };
        ensure_demo(&backend).expect("demo image");
        let dir = std::env::temp_dir().join(format!("{NAME}-tcp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("secrets.env"),
            "DEMO_API_KEY=demo-real-key-not-in-sandbox\n",
        )
        .unwrap();
        let policy = load_policy_str(include_str!("../../../policies/demo.yaml")).unwrap();
        let secrets = SecretStore::load(&policy, Some(&dir.join("secrets.env"))).unwrap();
        let ctx = assemble(
            policy,
            secrets,
            dir.clone(),
            std::time::Duration::from_secs(20),
        )
        .unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let tag = format!("p{}", std::process::id());
        let link = crate::netmode::select_link(
            Some("tcp"),
            crate::netmode::host_os(),
            &backend.operating_system(),
        )
        .expect("tcp link");
        let plane = ProxyPlane::bring_up(
            DockerBackend::detect(),
            Arc::clone(&ctx),
            shutdown,
            &tag,
            link,
            false,
        )
        .expect("tcp proxy plane");
        let proxy = format!("http://{}:3128", plane.proxy_ip);
        let network = plane.network.clone();
        let channel = format!(
            "http://{}:{}/",
            plane.channel_host.as_deref().unwrap(),
            plane.channel_port
        );

        let denied = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "--add-host",
                "host.docker.internal:203.0.113.10",
                "-e",
                &format!("http_proxy={proxy}"),
                "-e",
                &format!("https_proxy={proxy}"),
                "exeat-demo:local",
                "curl",
                "-sS",
                "--max-time",
                "20",
                "https://example.com",
            ],
        )
        .unwrap();
        assert!(
            !denied.status.success(),
            "proxied example.com should be denied: {}",
            String::from_utf8_lossy(&denied.stderr)
        );
        let audit = fs::read_to_string(ctx.audit.path()).unwrap_or_else(|err| {
            panic!(
                "no audit ({err}); curl {}",
                String::from_utf8_lossy(&denied.stderr)
            )
        });
        assert!(audit.contains("example.com"), "{audit}");
        assert!(!audit.contains("demo-real-key-not-in-sandbox"), "{audit}");

        let direct = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--cap-drop",
                "ALL",
                "--add-host",
                "host.docker.internal:203.0.113.10",
                "exeat-demo:local",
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
        )
        .unwrap();
        assert!(!direct.status.success(), "direct IP must fail");

        let host_name = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--cap-drop",
                "ALL",
                "--add-host",
                "host.docker.internal:203.0.113.10",
                "exeat-demo:local",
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
        )
        .unwrap();
        assert!(
            !host_name.status.success(),
            "host.docker.internal must not be reachable from the agent"
        );

        let channel_hit = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &network,
                "--cap-drop",
                "ALL",
                "exeat-demo:local",
                "curl",
                "-sS",
                "--noproxy",
                "*",
                "--connect-timeout",
                "2",
                "--max-time",
                "3",
                &channel,
            ],
        )
        .unwrap();
        let channel_err = format!(
            "{} {}",
            String::from_utf8_lossy(&channel_hit.stdout),
            String::from_utf8_lossy(&channel_hit.stderr)
        );
        assert!(
            !channel_hit.status.success(),
            "agent reached the host channel: {channel_err}"
        );
        // "403" alone matches a port such as 40353. An answer is an HTTP
        // status, or the old curl wording for a refused connection.
        let channel_lower = channel_err.to_ascii_lowercase();
        assert!(
            !channel_lower.contains("connection refused")
                && !channel_hit.stdout.starts_with(b"HTTP")
                && !channel_lower.contains("http/1.")
                && !channel_lower.contains("403 forbidden"),
            "agent got a response from the channel at {channel}: {channel_err}"
        );

        let egress = plane.egress.clone().unwrap();
        let bare = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &egress,
                "exeat-demo:local",
                "curl",
                "-sS",
                "--noproxy",
                "*",
                "--connect-timeout",
                "3",
                "--max-time",
                "5",
                &channel,
            ],
        )
        .unwrap();
        let bare_out = String::from_utf8_lossy(&bare.stdout);
        assert!(
            !bare.status.success() && !bare_out.contains("example"),
            "a neighbor without the token drove the proxy: {bare_out} {}",
            String::from_utf8_lossy(&bare.stderr)
        );

        let ca = format!(
            "{}:/run/exeat/ca.crt:ro",
            ctx.state_dir.join("ca.crt").display()
        );
        let http_proxy = format!("http_proxy={proxy}");
        let https_proxy = format!("https_proxy={proxy}");
        let injected = exec_registered(
            &backend,
            &ctx,
            &network,
            &[
                "--dns",
                &plane.proxy_ip,
                "--cap-drop",
                "ALL",
                "-e",
                &http_proxy,
                "-e",
                &https_proxy,
                "-e",
                "DEMO_API_KEY=exeat-placeholder-demo",
                "-e",
                "SSL_CERT_FILE=/tmp/exeat-ca.crt",
                "-v",
                &ca,
            ],
            &[
                "curl",
                "-sS",
                "--max-time",
                "20",
                "--cacert",
                "/tmp/exeat-ca.crt",
                "https://api.demo.exeat.test/v1/ping",
                "-H",
                "Authorization: Bearer exeat-placeholder-demo",
            ],
        );
        let injected_out = String::from_utf8_lossy(&injected.stdout);
        assert!(
            injected.status.success() && injected_out.contains("\"auth\":\"accepted\""),
            "key injection via tcp failed: {injected_out} {}",
            String::from_utf8_lossy(&injected.stderr)
        );
        assert!(!injected_out.contains("demo-real-key-not-in-sandbox"));

        let fwd_pid = backend
            .output(&["inspect", &plane.forwarder_id, "-f", "{{.State.Pid}}"])
            .unwrap();
        let pid = String::from_utf8_lossy(&fwd_pid.stdout).trim().to_string();
        let fwd_net = format!("container:{}", plane.forwarder_id);
        let forward_flag = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &fwd_net,
                "exeat-demo:local",
                "cat",
                "/proc/sys/net/ipv4/ip_forward",
            ],
        )
        .unwrap();
        assert!(
            forward_flag.status.success(),
            "could not read forwarder ip_forward: {}",
            String::from_utf8_lossy(&forward_flag.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&forward_flag.stdout).trim(),
            "0",
            "forwarder ip_forward must stay off (pid {pid})"
        );
        let _ = plane;
    }

    #[test]
    fn vm_iptables_drops_the_bridge_gateway() {
        let Some(backend) = docker_ready() else {
            eprintln!("SKIP vm_iptables_drops_the_bridge_gateway: docker is not available");
            return;
        };
        let name = format!("{NAME}-vm-{}", std::process::id());
        let info = backend.create_internal_network(&name).expect("network");
        let fw = VmFirewall::isolate_subnet(
            DockerBackend::detect(),
            &info.subnet,
            "203.0.113.10",
            &name,
        )
        .expect("vm iptables");
        let url = format!("http://{}/", info.gateway);
        let blocked = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &name,
                "--cap-drop",
                "ALL",
                "alpine:3.20",
                "wget",
                "-O-",
                "--timeout=2",
                &url,
            ],
        )
        .unwrap();
        let blocked_err = format!(
            "{} {}",
            String::from_utf8_lossy(&blocked.stdout),
            String::from_utf8_lossy(&blocked.stderr)
        );
        assert!(
            !blocked.status.success(),
            "gateway should fail while isolated: {blocked_err}"
        );
        assert!(
            !blocked_err
                .to_ascii_lowercase()
                .contains("connection refused"),
            "gateway still answered through the VM firewall: {blocked_err}"
        );
        drop(fw);
        let opened = run_shell(
            &backend,
            &[
                "run",
                "--rm",
                "--network",
                &name,
                "--cap-drop",
                "ALL",
                "alpine:3.20",
                "wget",
                "-O-",
                "--timeout=2",
                &url,
            ],
        )
        .unwrap();
        let opened_err = format!(
            "{} {}",
            String::from_utf8_lossy(&opened.stdout),
            String::from_utf8_lossy(&opened.stderr)
        );
        assert!(
            opened_err
                .to_ascii_lowercase()
                .contains("connection refused")
                || opened_err.to_ascii_lowercase().contains("can't connect"),
            "gateway should be reachable again after rule removal: {opened_err}"
        );
        let _ = backend.command().args(["network", "rm", &name]).output();
    }
}
