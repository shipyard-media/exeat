use crate::auditlog::AuditLog;
use crate::broker::Broker;
use crate::ca::CertificateAuthority;
use crate::httpx::split_host_port;
use crate::secrets::SecretStore;
use crate::state::{Events, Shared, Upstream};
use anyhow::{anyhow, Context, Result};
use exeat_core::{outgoing_credential, Policy, Session};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "test-harness")]
use crate::api::{api_tcp_loop, api_unix_loop, Surface};
#[cfg(feature = "test-harness")]
use crate::backend::Backend;
#[cfg(feature = "test-harness")]
use crate::proxy::proxy_loop;
#[cfg(feature = "test-harness")]
use exeat_core::NAME;
#[cfg(feature = "test-harness")]
use std::net::TcpListener;
#[cfg(feature = "test-harness")]
use std::os::unix::net::UnixListener;
#[cfg(feature = "test-harness")]
use std::path::Path;
#[cfg(feature = "test-harness")]
use std::sync::atomic::AtomicBool;

/// In-process daemon. Not compiled into a normal or release build: it listens
/// without a container engine. Enable the `test-harness` feature.
#[cfg(feature = "test-harness")]
pub struct Harness {
    pub proxy: SocketAddr,
    pub api: SocketAddr,
    /// The sandbox control surface: it can ask for an approval, not grant one.
    pub sandbox: SocketAddr,
    /// Daemon Unix socket. Egress is served only here.
    pub socket: PathBuf,
    pub audit_path: PathBuf,
    pub ca_cert: PathBuf,
    pub state: PathBuf,
    pub shutdown: Arc<AtomicBool>,
    /// Daemon state, for tests that set up a sandbox record directly.
    pub ctx: Arc<Shared>,
}

#[cfg(feature = "test-harness")]
impl Drop for Harness {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(feature = "test-harness")]
pub fn start(policy_yaml: &str, secrets_env: &str) -> Result<Harness> {
    start_with_timeout(policy_yaml, secrets_env, Duration::from_secs(20))
}

#[cfg(feature = "test-harness")]
pub fn start_with_timeout(
    policy_yaml: &str,
    secrets_env: &str,
    timeout: Duration,
) -> Result<Harness> {
    let policy = exeat_core::load_policy_str(policy_yaml)?;
    start_full(policy, secrets_env, timeout, None, None)
}

/// A harness whose host API can start sandboxes on `backend`. The network
/// is a stand-in; nothing is dialed through it.
#[cfg(feature = "test-harness")]
pub fn start_with_backend(
    policy_yaml: &str,
    secrets_env: &str,
    backend: Arc<dyn Backend>,
) -> Result<Harness> {
    start_full(
        exeat_core::load_policy_str(policy_yaml)?,
        secrets_env,
        Duration::from_secs(20),
        Some(backend),
        None,
    )
}

/// Like [`start_with_backend`], in `dir`. Keep `dir` short: macOS rejects a
/// Unix socket path longer than 104 bytes.
#[cfg(feature = "test-harness")]
pub fn start_with_backend_in(
    dir: &Path,
    policy_yaml: &str,
    secrets_env: &str,
    backend: Arc<dyn Backend>,
) -> Result<Harness> {
    std::fs::create_dir_all(dir)?;
    start_full(
        exeat_core::load_policy_str(policy_yaml)?,
        secrets_env,
        Duration::from_secs(20),
        Some(backend),
        Some(dir.to_path_buf()),
    )
}

/// Start in an existing state directory so egress counters on disk survive
/// a daemon restart. The directory is created if it is missing.
#[cfg(feature = "test-harness")]
pub fn start_in(dir: &Path, policy_yaml: &str, secrets_env: &str) -> Result<Harness> {
    std::fs::create_dir_all(dir)?;
    start_full(
        exeat_core::load_policy_str(policy_yaml)?,
        secrets_env,
        Duration::from_secs(20),
        None,
        Some(dir.to_path_buf()),
    )
}

/// Like [`start_with_backend_in`], with the rules read from files as the daemon reads them.
#[cfg(feature = "test-harness")]
pub fn start_with_policy_files(
    dir: &Path,
    policies: &[PathBuf],
    secrets_env: &str,
    backend: Arc<dyn Backend>,
) -> Result<Harness> {
    std::fs::create_dir_all(dir)?;
    let (mut policy, _) = exeat_core::load_policy_files_leaving_out_conflicts(policies)?;
    exeat_core::egress::bind_service_keys(&mut policy);
    start_full(
        policy,
        secrets_env,
        Duration::from_secs(20),
        Some(backend),
        Some(dir.to_path_buf()),
    )
}

#[cfg(feature = "test-harness")]
fn start_full(
    policy: Policy,
    secrets_env: &str,
    timeout: Duration,
    backend: Option<Arc<dyn Backend>>,
    state_dir: Option<PathBuf>,
) -> Result<Harness> {
    let dir = match state_dir {
        Some(dir) => dir,
        None => std::env::temp_dir().join(format!(
            "{NAME}-test-{}/{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap_or_else(|_| "t".into())
        )),
    };
    std::fs::create_dir_all(&dir)?;
    let secrets_path = dir.join("secrets.env");
    std::fs::write(&secrets_path, secrets_env)?;
    let secrets = SecretStore::load_with_state(&policy, Some(&secrets_path), Some(&dir))?;
    let ctx = assemble(policy, secrets, dir.clone(), timeout)?;
    if backend.is_some() {
        *ctx.network.lock().expect("network") = Some(crate::state::LiveNetwork {
            name: format!("{NAME}-test"),
            subnet: "192.0.2.0/24".into(),
            gateway: "192.0.2.1".into(),
            proxy_port: 3128,
            control_port: 3129,
        });
    }
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    let api_listener = TcpListener::bind("127.0.0.1:0")?;
    let sandbox_listener = TcpListener::bind("127.0.0.1:0")?;
    let socket_path = dir.join(exeat_core::brand::socket_file_name());
    let _ = std::fs::remove_file(&socket_path);
    let unix_listener = UnixListener::bind(&socket_path).context("bind test unix socket")?;
    let proxy = proxy_listener.local_addr()?;
    let api = api_listener.local_addr()?;
    let sandbox = sandbox_listener.local_addr()?;
    ctx.reserve_port(proxy.port());
    ctx.reserve_port(api.port());
    ctx.reserve_port(sandbox.port());
    *ctx.host_api_port.lock().expect("api port") = Some(api.port());
    // The test client connects from 127.0.0.1. A real sandbox is registered
    // as Local or Hosted before its container starts.
    ctx.bind_run("sbx_harness", crate::state::RunEgress::Inherit);
    ctx.bind_client("sbx_harness", "127.0.0.1");
    let shutdown = Arc::new(AtomicBool::new(false));
    let audit_path = ctx.audit.path().to_path_buf();
    let ca_cert = dir.join("ca.crt");
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || proxy_loop(proxy_listener, ctx, shutdown));
    }
    if let Some(backend) = backend.clone() {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || crate::api::idle_reaper_loop(ctx, backend, shutdown));
    }
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        let backend = backend.clone();
        std::thread::spawn(move || {
            api_tcp_loop(api_listener, ctx, Surface::Host, backend, shutdown)
        });
    }
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            api_tcp_loop(sandbox_listener, ctx, Surface::Sandbox, None, shutdown)
        });
    }
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            api_unix_loop(
                unix_listener,
                ctx,
                Surface::Host,
                backend.clone(),
                shutdown,
                true,
            )
        });
    }
    Ok(Harness {
        proxy,
        api,
        sandbox,
        socket: socket_path,
        audit_path,
        ca_cert,
        state: dir,
        shutdown,
        ctx,
    })
}

pub fn assemble(
    policy: Policy,
    secrets: SecretStore,
    state: PathBuf,
    timeout: Duration,
) -> Result<Arc<Shared>> {
    let cost_warnings = exeat_core::policy::cost_cap_warnings(&policy);
    let session = Session::materialize(&policy, format!("ses_{}", std::process::id()))?;
    let github = Arc::new(crate::github::GithubConnection::new(
        &state,
        Arc::new(crate::github::Tls),
    ));
    let google = Arc::new(crate::google::GoogleConnection::new(
        &state,
        Arc::new(crate::google::GoogleTls),
    ));
    for secret in &policy.secrets {
        if secret.kind == "github-app" {
            secrets.attach(&secret.id, github.clone());
        }
    }
    secrets.ensure_session_placeholders(&policy, &session)?;
    let audit = Arc::new(AuditLog::open(
        state.join("audit.jsonl"),
        secrets.needles(),
    )?);
    audit.add_needles(github.needles());
    audit.add_needles(google.needles());
    {
        let audit = Arc::clone(&audit);
        github.set_token_listener(Box::new(move |token| audit.add_needle(token)));
    }
    {
        let audit = Arc::clone(&audit);
        google.set_token_listener(Box::new(move |token| audit.add_needle(token)));
    }
    let ca = CertificateAuthority::generate()?;
    ca.write_files(&state)?;
    let local_server = crate::localserver::LocalServerState::load(&state);
    let mut upstreams = BTreeMap::new();
    let mut git_root = state.join("git");
    for host in &policy.hosts {
        match host.upstream.as_deref() {
            Some("mock") => {
                let secret_id = host
                    .secret
                    .as_deref()
                    .ok_or_else(|| anyhow!("mock host {} has no secret", host.host))?;
                let rule = policy
                    .secret(secret_id)
                    .ok_or_else(|| anyhow!("unknown secret {secret_id}"))?;
                let real = secrets
                    .get(secret_id)
                    .ok_or_else(|| anyhow!("missing secret {secret_id}"))?;
                let addr = crate::mock::spawn(outgoing_credential(&rule.prefix, &real))
                    .context("spawn mock")?;
                upstreams.insert(host.host.clone(), Upstream::Mock(addr));
            }
            Some("git") => {
                git_root = crate::git::ensure_seed_repo(&git_root)?;
                upstreams.insert(host.host.clone(), Upstream::Git);
            }
            Some(other) => {
                if let Some(addr) = parse_loopback(other) {
                    upstreams.insert(host.host.clone(), Upstream::Loopback(addr));
                }
            }
            None => {}
        }
    }
    let egress = Mutex::new(crate::egress::Runtime::open(&state));
    let creds = crate::credhealth::CredentialHealth::load(&state);
    let mcp_remotes = crate::mcp_remote::McpRemotes::load(&state);
    secrets.attach(crate::mcp_remote::SECRET_ID, mcp_remotes.redaction_source());
    audit.add_needles(mcp_remotes.needles());
    let vault = crate::vault::Vault::open(&state);
    audit.add_needles(vault.needles());
    let shared = Arc::new(Shared {
        vault,
        policy,
        session,
        secrets,
        github,
        google,
        broker: Broker::new(),
        audit,
        ca,
        upstreams,
        #[cfg(feature = "test-harness")]
        test_tls_upstreams: Mutex::new(BTreeMap::new()),
        git_root,
        approval_timeout: timeout,
        events: Events::new(),
        sandboxes: Mutex::new(BTreeMap::new()),
        build_disks: crate::room::Disks::default(),
        ran_out: Mutex::new(BTreeMap::new()),
        network: Mutex::new(None),
        state_dir: state.clone(),
        session_allows: Mutex::new(BTreeSet::new()),
        sites: crate::sites::Sites::load(&state),
        browser: crate::browser::Holds::default(),
        access: crate::access::Access::load(&state),
        installs: crate::installs::Installs::load(&state),
        kept: crate::kept::Kept::load(&state),
        net_mode: Mutex::new("host-bridge".into()),
        backend_name: Mutex::new("docker".into()),
        active_sandbox: Mutex::new(None),
        run_egress: Mutex::new(BTreeMap::new()),
        run_person: Mutex::new(BTreeMap::new()),
        questions: Mutex::new(BTreeSet::new()),
        waiting: Mutex::new(BTreeMap::new()),
        sandbox_ips: Mutex::new(BTreeMap::new()),
        daemon_ports: Mutex::new(BTreeSet::new()),
        host_api_port: Mutex::new(None),
        warnings: Mutex::new(Vec::new()),
        policies_left_out: Mutex::new(Vec::new()),
        dedup: crate::auditlog::Dedup::new(Duration::from_secs(30)),
        stop_signals: Mutex::new(BTreeMap::new()),
        exec_activity: Mutex::new(BTreeMap::new()),
        git_guards: Mutex::new(BTreeMap::new()),
        local_server: Mutex::new(local_server),
        mlx: {
            let handle = crate::mlx::MlxHandle::new();
            handle.set_state_dir(&state);
            handle
        },
        egress,
        creds,
        subscription_login: Mutex::new(crate::subscription_login::LoginHub::new()),
        mcp_remotes,
    });
    for line in cost_warnings {
        shared.warn(line);
    }
    Ok(shared)
}

fn parse_loopback(hint: &str) -> Option<SocketAddr> {
    let rest = hint.strip_prefix("http://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = split_host_port(authority, 80).ok()?;
    if host != "127.0.0.1" && host != "localhost" {
        return None;
    }
    Some(SocketAddr::new("127.0.0.1".parse().ok()?, port))
}

/// Loopback HTTPS server used by proxy tests. Dropping a connection after
/// the response, without `close_notify`, matches Google API frontends.
#[cfg(feature = "test-harness")]
pub struct TestTlsUpstream {
    pub addr: SocketAddr,
    pub ca_der: Vec<u8>,
}

/// Serve `response` for every request on a TLS listener for `host`. When
/// `truncate_to` is set, only that many response bytes are written before
/// the TCP connection is dropped.
#[cfg(feature = "test-harness")]
pub fn spawn_tls_upstream(
    host: &str,
    response: Vec<u8>,
    truncate_to: Option<usize>,
) -> Result<TestTlsUpstream> {
    let cut = truncate_to.unwrap_or(response.len()).min(response.len());
    let bytes = response[..cut].to_vec();
    spawn_tls_responder(host, Arc::new(move |_| bytes.clone()))
}

/// What a test server answers to the start of a request.
#[cfg(feature = "test-harness")]
pub type Responder = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// [`spawn_tls_upstream`], with an answer made from each request.
#[cfg(feature = "test-harness")]
pub fn spawn_tls_responder(host: &str, respond: Responder) -> Result<TestTlsUpstream> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    crate::ca::install_crypto();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().context("test ca key")?;
    let ca = params.self_signed(&ca_key).context("test ca")?;
    let mut leaf = rcgen::CertificateParams::new(vec![host.to_string()])
        .map_err(|err| anyhow!("leaf params: {err}"))?;
    leaf.is_ca = rcgen::IsCa::NoCa;
    let leaf_key = rcgen::KeyPair::generate().context("test leaf key")?;
    let leaf_cert = leaf
        .signed_by(&leaf_key, &ca, &ca_key)
        .map_err(|err| anyhow!("sign leaf: {err}"))?;
    let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|err| anyhow!("test tls server: {err}"))?;
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = Arc::clone(&config);
            let respond = Arc::clone(&respond);
            std::thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(config) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, stream);
                let mut buf = [0u8; 4096];
                let got = tls.read(&mut buf).unwrap_or(0);
                let _ = tls.write_all(&respond(&buf[..got]));
                let _ = tls.flush();
                // Drop without close_notify: the TCP socket goes away while
                // the TLS session is still open.
            });
        }
    });
    Ok(TestTlsUpstream {
        addr,
        ca_der: ca.der().to_vec(),
    })
}
