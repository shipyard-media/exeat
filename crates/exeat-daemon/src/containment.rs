//! Proxy-container containment.
//!
//! The agent container is attached only to an internal Docker network. Its
//! HTTP(S)_PROXY and DNS point at a forwarder container on that same network.
//! The forwarder copies TCP to the daemon's proxy and control sockets, and
//! relays DNS to the daemon so the audit line is written on the host. It has
//! no second interface, so it is not a router, and it has no secrets. The
//! socket directory is mounted only into the forwarder.

use crate::api::{api_unix_loop, Surface};
use crate::backend::docker::DockerBackend;
use crate::dns;
use crate::firewall::{self, Firewall, VmFirewall};
use crate::proxy::proxy_unix_loop;
use crate::state::{LiveNetwork, Shared};
use anyhow::{anyhow, Context, Result};
use exeat_core::NAME;
use std::fs;
use std::hash::{Hash, Hasher};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const DOCKERFILE: &str = include_str!("../../../forwarder/Dockerfile");
const FORWARDER_SOURCE: &str = include_str!("../../../forwarder/exeat-forward.c");
const PROXY_PORT: u16 = 3128;
const CONTROL_PORT: u16 = 3129;

fn image_ref() -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    DOCKERFILE.hash(&mut hasher);
    FORWARDER_SOURCE.hash(&mut hasher);
    format!("{NAME}-forwarder:{:016x}", hasher.finish())
}

pub struct ProxyPlane {
    backend: DockerBackend,
    pub network: String,
    pub forwarder_id: String,
    pub proxy_ip: String,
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
    ) -> Result<Self> {
        // 0700 directory and 0600 sockets, so other host users cannot connect
        // and use the proxy. The forwarder gets CAP_DAC_OVERRIDE because
        // Docker Desktop does not preserve the host uid. That capability
        // applies only inside the forwarder's mount namespace, which has no
        // secrets. The directory is mounted only into the forwarder.
        let socket_dir = ctx.state_dir.join("fwd");
        let _ = fs::remove_dir_all(&socket_dir);
        fs::create_dir_all(&socket_dir).context("create forwarder socket dir")?;
        let _ = fs::set_permissions(&socket_dir, fs::Permissions::from_mode(0o700));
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
                api_unix_loop(control_listener, ctx, Surface::Sandbox, None, shutdown)
            });
        }
        {
            let audit = Arc::clone(&ctx.audit);
            let session = ctx.session.id.clone();
            let shutdown = Arc::clone(&shutdown);
            std::thread::spawn(move || dns::dns_unix_loop(dns_listener, audit, session, shutdown));
        }

        ensure_image(&backend)?;
        let network_name = format!("{NAME}-int-{tag}");
        let info = backend.create_internal_network(&network_name)?;
        let forwarder_id = start_forwarder(&backend, &network_name, &socket_dir, tag)?;
        let proxy_ip = backend.container_ipv4(&forwarder_id, &network_name)?;
        let (firewall, vm_firewall) = match isolate(
            &backend,
            &info.subnet,
            &proxy_ip,
            &format!("{NAME}-{tag}"),
        ) {
            Ok(guards) => guards,
            Err(err) => {
                let _ = backend.command().args(["rm", "-f", &forwarder_id]).output();
                let _ = backend.command().args(["network", "rm", &network_name]).output();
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
        eprintln!(
            "{NAME}: proxy-container mode, agent proxy http://{proxy_ip}:{PROXY_PORT} control {CONTROL_PORT} via {}",
            socket_dir.display()
        );
        Ok(Self {
            backend,
            network: network_name,
            forwarder_id,
            proxy_ip,
            socket_dir,
            firewall,
            vm_firewall,
        })
    }
}

fn isolate(
    _backend: &DockerBackend,
    subnet: &str,
    proxy_ip: &str,
    tag: &str,
) -> Result<(Option<Firewall>, Option<VmFirewall>)> {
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
                "{NAME}: could not install firewall rules inside the Docker VM ({err:#}). The internal network has no default route; the bridge gateway may still be reachable from the sandbox."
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

fn start_forwarder(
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
    let state = backend.output(&[
        "inspect",
        &id,
        "-f",
        "{{.State.Running}}",
    ])?;
    if String::from_utf8_lossy(&state.stdout).trim() != "true" {
        let logs = backend.output(&["logs", &id]).unwrap_or_else(|_| {
            std::process::Output {
                status: Default::default(),
                stdout: Vec::new(),
                stderr: b"no logs".to_vec(),
            }
        });
        return Err(anyhow!(
            "forwarder exited: {}",
            String::from_utf8_lossy(&logs.stderr)
        ));
    }
    Ok(id)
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

    #[test]
    fn proxy_container_is_the_only_egress() {
        let Some(backend) = docker_ready() else {
            eprintln!("skipping proxy-container containment test: docker is not available");
            return;
        };
        ensure_demo(&backend).expect("demo image");
        let dir = std::env::temp_dir().join(format!(
            "{NAME}-contain-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("secrets.env"), "DEMO_API_KEY=demo-real-key-not-in-sandbox\n").unwrap();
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
        let plane = ProxyPlane::bring_up(DockerBackend::detect(), Arc::clone(&ctx), shutdown, &tag)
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
        assert!(!gw.status.success(), "bridge gateway must not answer: {gw_err}");
        assert!(
            !gw_err.to_ascii_lowercase().contains("connection refused"),
            "bridge gateway is reachable from the sandbox: {gw_err}"
        );

        let health_url = format!("http://{}:3129/v1/health", plane.proxy_ip);
        let approve_url = format!(
            "http://{}:3129/v1/approvals/ap_x/approve",
            plane.proxy_ip
        );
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

        let injected = run_shell(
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
                "DEMO_API_KEY=exeat-placeholder-demo",
                "-e",
                "SSL_CERT_FILE=/tmp/exeat-ca.crt",
                "-v",
                &format!("{}:/run/exeat/ca.crt:ro", ctx.state_dir.join("ca.crt").display()),
                "exeat-demo:local",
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
        )
        .unwrap();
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

        let fwd = backend
            .output(&["inspect", &plane.forwarder_id])
            .unwrap();
        let fwd_text = String::from_utf8_lossy(&fwd.stdout);
        assert!(!fwd_text.contains("demo-real-key-not-in-sandbox"));
        let _ = plane;
    }

    #[test]
    fn vm_iptables_drops_the_bridge_gateway() {
        let Some(backend) = docker_ready() else {
            eprintln!("skipping vm firewall test: docker is not available");
            return;
        };
        if !backend
            .output(&["image", "inspect", "alpine:3.20"])
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            eprintln!("skipping vm firewall test: alpine:3.20 is not present");
            return;
        }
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
            !blocked_err.to_ascii_lowercase().contains("connection refused"),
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
            opened_err.to_ascii_lowercase().contains("connection refused")
                || opened_err.to_ascii_lowercase().contains("can't connect"),
            "gateway should be reachable again after rule removal: {opened_err}"
        );
        let _ = backend.command().args(["network", "rm", &name]).output();
    }
}
