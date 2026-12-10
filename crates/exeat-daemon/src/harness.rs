use crate::api::{api_tcp_loop, Surface};
use crate::auditlog::AuditLog;
use crate::broker::Broker;
use crate::ca::CertificateAuthority;
use crate::httpx::split_host_port;
use crate::proxy::proxy_loop;
use crate::secrets::SecretStore;
use crate::state::{Events, Shared, Upstream};
use anyhow::{anyhow, Context, Result};
use exeat_core::{outgoing_credential, Policy, Session, NAME};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Harness {
    pub proxy: SocketAddr,
    pub api: SocketAddr,
    /// The sandbox control surface: it can ask for an approval, not grant one.
    pub sandbox: SocketAddr,
    pub audit_path: PathBuf,
    pub ca_cert: PathBuf,
    pub state: PathBuf,
    pub shutdown: Arc<AtomicBool>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn start(policy_yaml: &str, secrets_env: &str) -> Result<Harness> {
    start_with_timeout(policy_yaml, secrets_env, Duration::from_secs(20))
}

pub fn start_with_timeout(
    policy_yaml: &str,
    secrets_env: &str,
    timeout: Duration,
) -> Result<Harness> {
    let policy = exeat_core::load_policy_str(policy_yaml)?;
    let dir = std::env::temp_dir().join(format!(
        "{NAME}-test-{}/{}",
        std::process::id(),
        exeat_core::policy::random_token(4).unwrap_or_else(|_| "t".into())
    ));
    std::fs::create_dir_all(&dir)?;
    let secrets_path = dir.join("secrets.env");
    std::fs::write(&secrets_path, secrets_env)?;
    let secrets = SecretStore::load(&policy, Some(&secrets_path))?;
    let ctx = assemble(policy, secrets, dir.clone(), timeout)?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    let api_listener = TcpListener::bind("127.0.0.1:0")?;
    let sandbox_listener = TcpListener::bind("127.0.0.1:0")?;
    let proxy = proxy_listener.local_addr()?;
    let api = api_listener.local_addr()?;
    let sandbox = sandbox_listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let audit_path = ctx.audit.path().to_path_buf();
    let ca_cert = dir.join("ca.crt");
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || proxy_loop(proxy_listener, ctx, shutdown));
    }
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || api_tcp_loop(api_listener, ctx, Surface::Host, None, shutdown));
    }
    {
        let ctx = Arc::clone(&ctx);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            api_tcp_loop(sandbox_listener, ctx, Surface::Sandbox, None, shutdown)
        });
    }
    Ok(Harness {
        proxy,
        api,
        sandbox,
        audit_path,
        ca_cert,
        state: dir,
        shutdown,
    })
}

pub fn assemble(
    policy: Policy,
    secrets: SecretStore,
    state: PathBuf,
    timeout: Duration,
) -> Result<Arc<Shared>> {
    let session = Session::materialize(&policy, format!("ses_{}", std::process::id()))?;
    secrets.ensure_session_placeholders(&policy, &session)?;
    let audit = Arc::new(AuditLog::open(
        state.join("audit.jsonl"),
        secrets.needles(),
    )?);
    let ca = CertificateAuthority::generate()?;
    ca.write_files(&state)?;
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
    Ok(Arc::new(Shared {
        policy,
        session,
        secrets,
        broker: Broker::new(),
        audit,
        ca,
        upstreams,
        git_root,
        approval_timeout: timeout,
        events: Events::new(),
        sandboxes: Mutex::new(BTreeMap::new()),
        network: Mutex::new(None),
        state_dir: state,
        session_allows: Mutex::new(BTreeSet::new()),
        net_mode: Mutex::new("host-bridge".into()),
        backend_name: Mutex::new("docker".into()),
        active_sandbox: Mutex::new(None),
        warnings: Mutex::new(Vec::new()),
        dedup: crate::auditlog::Dedup::new(Duration::from_secs(30)),
    }))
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
