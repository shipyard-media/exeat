use crate::api::{api_tcp_loop, api_unix_loop, Surface};
use crate::backend::docker::DockerBackend;
use crate::backend::Backend;
use crate::containment::ProxyPlane;
use crate::dns;
use crate::firewall::Firewall;
use crate::harness::assemble;
use crate::netmode::{self, NetMode};
use crate::proxy::proxy_loop;
use crate::secrets::SecretStore;
use crate::state::LiveNetwork;
use anyhow::{anyhow, Context, Result};
use exeat_core::{load_policy_files_leaving_out_conflicts, NAME};
use serde_json::json;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendChoice {
    Auto,
    Docker,
    Podman,
    Apple,
}

pub struct ServeConfig {
    /// One or more policy files. Several files are merged.
    pub policy_paths: Vec<PathBuf>,
    pub secrets_path: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub api_addr: SocketAddr,
    pub backend: BackendChoice,
    pub prepare_network: bool,
    /// When set, overrides `approval_timeout_secs` in the policy.
    pub approval_timeout: Option<Duration>,
    /// `host-bridge`, `proxy-container`, or empty for automatic detection.
    pub net_mode: Option<String>,
}

pub fn serve(config: ServeConfig) -> Result<()> {
    // The first --policy is the main one and must load. A further one that conflicts is left
    // out, so one add-on agent's policy never stops everything else (#59).
    let (mut policy, left_out) = load_policy_files_leaving_out_conflicts(&config.policy_paths)?;
    exeat_core::egress::bind_service_keys(&mut policy);
    let secrets = SecretStore::load_with_state(
        &policy,
        config.secrets_path.as_deref(),
        Some(&config.state_dir),
    )?;
    let approval_timeout = config
        .approval_timeout
        .unwrap_or_else(|| Duration::from_secs(policy.approval_timeout_secs.max(1)));
    fs::create_dir_all(&config.state_dir)?;
    // Private before anything is created in it, including the socket: bind()
    // makes the socket with the umask's mode, and the chmod to 0600 comes
    // after. A 0700 directory closes that window for other users.
    fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod 700 {}", config.state_dir.display()))?;
    restrict_private_logs(&config.state_dir);
    let ctx = assemble(policy, secrets, config.state_dir.clone(), approval_timeout)?;
    note_policies_left_out(&ctx, &left_out);
    if !ctx.policy.filled_in.is_empty() {
        // Not a warning: nothing is wrong and nobody has to do anything (#99).
        eprintln!(
            "{NAME}: the rules file is from before the GitHub connection, so these are added while it runs: {}",
            ctx.policy.filled_in.join(", ")
        );
    }
    if let Some(why) = exeat_core::policy_github::no_sign_in(&ctx.policy) {
        eprintln!(
            "{NAME}: github.com is open without the GitHub connection's sign-in, so a private repository can't be read: {why}"
        );
    }
    ctx.mlx.set_state_dir(&config.state_dir);
    crate::mlx::reap_stale(&ctx);
    let shutdown = Arc::new(AtomicBool::new(false));
    let explicit = match config.backend {
        BackendChoice::Auto => None,
        BackendChoice::Apple => Some("apple"),
        BackendChoice::Docker | BackendChoice::Podman => Some("docker"),
    };
    // Told to use Apple container: never look for Docker.
    let facts = if config.backend == BackendChoice::Apple {
        crate::backend::select::apple_facts()
    } else {
        crate::backend::select::current_facts()
    };
    let choice = crate::backend::select::choose(explicit, &facts)?;
    *ctx.backend_name.lock().expect("backend") = choice.backend.as_str().to_string();
    eprintln!(
        "{NAME}: backend {} ({})",
        choice.backend.as_str(),
        choice.reason
    );
    let apple_guard = if choice.backend == crate::backend::select::ChosenBackend::Apple {
        *ctx.net_mode.lock().expect("mode") = "apple-container".into();
        eprintln!("{NAME}: network mode apple-container");
        if config.prepare_network {
            crate::backend::select::clear_refusal(&config.state_dir);
            match crate::backend::apple::prepare(
                crate::backend::apple::AppleBackend::new(),
                Arc::clone(&ctx),
                Arc::clone(&shutdown),
                &ctx.session.id.replace('_', "-"),
            ) {
                Ok(guard) => Some(guard),
                // The guard inside prepare already removed the forwarder.
                // Nothing falls back to Docker: on a Mac that is a choice.
                Err(err) => return Err(err.context("Apple container could not start")),
            }
        } else {
            None
        }
    } else {
        None
    };
    let mut firewall = None;
    let mut network_name = None;
    let mut plane = None;
    let mode_name = if apple_guard.is_none() {
        let docker = DockerBackend::detect();
        let mode = netmode::select(
            config.net_mode.as_deref(),
            netmode::host_os(),
            &docker.operating_system(),
        )?;
        *ctx.net_mode.lock().expect("mode") = mode.as_str().to_string();
        eprintln!("{NAME}: network mode {}", mode.as_str());
        if config.prepare_network {
            let net_name = format!("{NAME}-{}", ctx.session.id.replace('_', "-"));
            if mode == NetMode::ProxyContainer {
                let link = netmode::select_link(
                    std::env::var("EXEAT_CHANNEL").ok().as_deref(),
                    netmode::host_os(),
                    &docker.operating_system(),
                )?;
                let install_firewall = std::env::var("EXEAT_VM_IPTABLES")
                    .map(|value| value != "0")
                    .unwrap_or(true);
                eprintln!("{NAME}: forwarder link {}", link.as_str());
                plane = Some(ProxyPlane::bring_up(
                    DockerBackend::detect(),
                    Arc::clone(&ctx),
                    Arc::clone(&shutdown),
                    &ctx.session.id.replace('_', "-"),
                    link,
                    install_firewall,
                )?);
            }
            if mode == NetMode::HostBridge {
                let info = docker.ensure_network(&net_name)?;
                let proxy_listener = std::net::TcpListener::bind(format!("{}:0", info.gateway))
                    .with_context(|| format!("bind proxy on {}", info.gateway))?;
                let control_listener =
                    std::net::TcpListener::bind(format!("{}:0", info.gateway))
                        .with_context(|| format!("bind control on {}", info.gateway))?;
                let proxy_port = proxy_listener.local_addr()?.port();
                let control_port = control_listener.local_addr()?.port();
                // The proxy socket is the one on the bridge gateway.
                ctx.reserve_host_listeners(crate::state::HostListeners {
                    api: 0,
                    proxy: proxy_port,
                    control: control_port,
                    bridge: proxy_port,
                });
                let (dns_addr, redirect_dns) =
                    match dns::spawn(&format!("{}:53", info.gateway), Arc::clone(&ctx)) {
                        Ok(addr) => (addr, false),
                        Err(err) => {
                            eprintln!("{NAME}: dns port 53 unavailable ({err}); using a high port");
                            (
                                dns::spawn(&format!("{}:0", info.gateway), Arc::clone(&ctx))?,
                                true,
                            )
                        }
                    };
                ctx.reserve_port(dns_addr.port());
                firewall = Some(
                    Firewall::install(
                        &info.subnet,
                        &info.gateway,
                        proxy_port,
                        control_port,
                        dns_addr.port(),
                        redirect_dns,
                        &net_name,
                    )
                    .map_err(|err| anyhow!("{err:#}"))?,
                );
                *ctx.network.lock().expect("network") = Some(LiveNetwork {
                    name: info.name.clone(),
                    subnet: info.subnet.clone(),
                    gateway: info.gateway.clone(),
                    proxy_port,
                    control_port,
                });
                network_name = Some(info.name);
                {
                    let ctx = Arc::clone(&ctx);
                    let shutdown = Arc::clone(&shutdown);
                    std::thread::spawn(move || proxy_loop(proxy_listener, ctx, shutdown));
                }
                {
                    let ctx = Arc::clone(&ctx);
                    let shutdown = Arc::clone(&shutdown);
                    std::thread::spawn(move || {
                        api_tcp_loop(control_listener, ctx, Surface::Sandbox, None, shutdown)
                    });
                }
                let gateway = ctx
                    .network
                    .lock()
                    .expect("net")
                    .as_ref()
                    .unwrap()
                    .gateway
                    .clone();
                eprintln!(
            "{NAME}: sandbox proxy http://{gateway}:{proxy_port} (control {control_port}, dns {})",
            dns_addr
        );
            }
        }
        mode.as_str().to_string()
    } else {
        "apple-container".to_string()
    };
    // Host-bridge reserved its gateway sockets above. The other modes listen
    // on one host channel that carries proxy, control, and DNS. Apple binds
    // that channel on the bridge. A port of 0 (the Unix forwarder link) is
    // not a TCP socket and is not reserved.
    if mode_name == "apple-container" {
        let port = crate::pf::CHANNEL_PORT;
        ctx.reserve_host_listeners(crate::state::HostListeners {
            api: 0,
            proxy: port,
            control: port,
            bridge: port,
        });
    } else if let Some(plane) = &plane {
        let port = plane.channel_port;
        ctx.reserve_host_listeners(crate::state::HostListeners {
            api: 0,
            proxy: port,
            control: port,
            bridge: 0,
        });
    }

    // pf logs exeat's blocks to pflog0 on macOS; iptables LOG lines land in
    // the Linux kernel log. Either follower starts only when it can run
    // without a password, and stops with the daemon.
    let drop_source = if apple_guard.is_some() && cfg!(target_os = "macos") {
        Some(crate::firewall::DropSource::Pflog)
    } else if cfg!(target_os = "linux") {
        Some(crate::firewall::DropSource::Kmsg)
    } else {
        None
    };
    let mut drop_audit = drop_source.and_then(|source| {
        if source == crate::firewall::DropSource::Pflog && !crate::pf::pflog_present() {
            eprintln!(
                "{NAME}: firewall drops are enforced but not copied to the audit log: pflog0 does not exist. `sudo {NAME} setup-firewall` creates it."
            );
            return None;
        }
        let follower =
            crate::firewall::spawn_drop_audit(Arc::clone(&ctx), source, Arc::clone(&shutdown));
        if follower.is_none() {
            eprintln!(
                "{NAME}: firewall drops are enforced but not copied to the audit log ({} needs root without a password)",
                crate::firewall::drop_source_argv(source).join(" ")
            );
        }
        follower
    });
    let backend: Arc<dyn Backend> = if apple_guard.is_some() {
        Arc::new(crate::backend::apple::AppleBackend::new())
    } else {
        Arc::new(DockerBackend::detect())
    };
    let api_listener = std::net::TcpListener::bind(config.api_addr).context("bind host api")?;
    let api_addr = api_listener.local_addr()?;
    ctx.reserve_port(api_addr.port());
    *ctx.host_api_port.lock().expect("api port") = Some(api_addr.port());
    let socket_path = config.state_dir.join(exeat_core::brand::socket_file_name());
    let _ = fs::remove_file(&socket_path);
    let unix_listener = UnixListener::bind(&socket_path).context("bind unix socket")?;
    let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
    let _socket_guard = RemoveOnDrop(socket_path.clone());
    let endpoint = json!({
        "name": NAME,
        "api": format!("http://{api_addr}"),
        "socket": socket_path,
        "audit": ctx.audit.path(),
        "ca_cert": config.state_dir.join("ca.crt"),
        "session": ctx.session.id,
        "network": ctx.network.lock().expect("net").clone(),
        "net_mode": mode_name,
    });
    fs::write(
        config.state_dir.join("endpoint.json"),
        serde_json::to_vec_pretty(&endpoint)?,
    )?;
    // The directory stays private. The files the CLI reads are mode 0644,
    // and the owner of the daemon can traverse a 0700 directory.
    let _ = fs::set_permissions(
        config.state_dir.join("endpoint.json"),
        fs::Permissions::from_mode(0o644),
    );
    let _ = fs::set_permissions(ctx.audit.path(), fs::Permissions::from_mode(0o600));
    let _ = fs::set_permissions(
        config.state_dir.join("ca.crt"),
        fs::Permissions::from_mode(0o644),
    );
    eprintln!("{NAME}: api http://{api_addr}");
    eprintln!("{NAME}: socket {}", socket_path.display());

    {
        let ctx = Arc::clone(&ctx);
        let backend = Arc::clone(&backend);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            api_tcp_loop(api_listener, ctx, Surface::Host, Some(backend), shutdown)
        });
    }
    {
        let ctx = Arc::clone(&ctx);
        let backend = Arc::clone(&backend);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            api_unix_loop(
                unix_listener,
                ctx,
                Surface::Host,
                Some(backend),
                shutdown,
                true,
            )
        });
    }

    {
        let ctx = Arc::clone(&ctx);
        let backend = Arc::clone(&backend);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || crate::api::idle_reaper_loop(ctx, backend, shutdown));
    }

    {
        let ctx = Arc::clone(&ctx);
        let backend = Arc::clone(&backend);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || crate::toolupdates::update_loop(ctx, backend, shutdown));
    }

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .context("install ctrl-c handler")?;
    let _ = rx.recv();
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    // An explicit MLX server outlives sandboxes, and stops with the daemon.
    crate::mlx::stop(&ctx);
    if let Some(follower) = drop_audit.as_mut() {
        follower.stop();
    }
    if let Some(fw) = firewall.take() {
        fw.remove();
    }
    drop(plane);
    if let Some(name) = network_name {
        let _ = backend.remove_network(&name);
    }
    eprintln!("{NAME}: stopped");
    Ok(())
}

fn restrict_private_logs(dir: &std::path::Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("audit.jsonl") || name.ends_with(".log") || name.ends_with(".exit") {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Says which policies were left out at startup and why, in `/v1/health` warnings and on
/// stderr, and keeps them for `/v1/setup` (#59).
pub fn note_policies_left_out(ctx: &crate::state::Shared, left_out: &[exeat_core::LeftOut]) {
    for item in left_out {
        let file = item
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| item.path.display().to_string());
        ctx.warn(format!(
            "Left out the policy {file}, so its agent is off: {}",
            item.why
        ));
        ctx.policies_left_out
            .lock()
            .expect("policies left out")
            .push((file, item.why.clone()));
    }
}
