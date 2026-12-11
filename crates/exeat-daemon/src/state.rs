use crate::auditlog::AuditLog;
use crate::broker::Broker;
use crate::ca::CertificateAuthority;
use crate::secrets::SecretStore;
use exeat_core::AuditEvent;
use exeat_core::{Approval, Policy, Session};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub enum Upstream {
    Mock(SocketAddr),
    Git,
    Loopback(SocketAddr),
    Dial,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxRecord {
    pub id: String,
    pub container_id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub log_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// What the in-guest check reported: true means IPv6 was enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_ipv6: Option<bool>,
    /// RFC3339 time the sandbox started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<String>,
    /// Host folder mounted at the sandbox's working directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Local model name, for an Ollama run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Container engine that runs it (`apple` or `docker`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// True once someone asked the daemon to stop it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stop_requested: bool,
    /// Things the human should know about this sandbox, such as a project
    /// whose `.git` is a worktree pointer or a `.git` the guard lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// The kind of credential this run's agent got (`claude-subscription`,
    /// `api-key`). Never the value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// The policy secret id behind `credential`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// The agent runs against a local Ollama model (`model` names it).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ollama: bool,
}

/// What ends the wait for a sandbox: the backend saw it stop, or a human
/// stopped it through `POST /v1/sessions/{id}/stop`.
#[derive(Debug)]
pub enum WaitEvent {
    Exited(std::result::Result<Option<i32>, String>),
    Stopped,
}

/// Tagged payload on `GET /v1/events`. The `type` field is `audit` or `approval`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireEvent {
    Audit { event: AuditEvent },
    Approval { approval: exeat_core::Approval },
}

#[derive(Clone, serde::Serialize)]
pub struct LiveNetwork {
    pub name: String,
    pub subnet: String,
    pub gateway: String,
    pub proxy_port: u16,
    pub control_port: u16,
}

pub struct Events {
    subs: Mutex<Vec<Sender<String>>>,
}

impl Events {
    pub fn new() -> Self {
        Self {
            subs: Mutex::new(Vec::new()),
        }
    }

    pub fn publish(&self, value: &impl Serialize) {
        let Ok(line) = serde_json::to_string(value) else {
            return;
        };
        let mut subs = self.subs.lock().expect("events");
        subs.retain(|sender| sender.send(line.clone()).is_ok());
    }

    pub fn subscribe(&self) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel();
        self.subs.lock().expect("events").push(tx);
        rx
    }
}

pub struct Shared {
    pub policy: Policy,
    pub session: Session,
    pub secrets: SecretStore,
    pub broker: Broker,
    pub audit: Arc<AuditLog>,
    pub ca: CertificateAuthority,
    pub upstreams: BTreeMap<String, Upstream>,
    pub git_root: PathBuf,
    pub approval_timeout: Duration,
    pub events: Events,
    pub sandboxes: Mutex<BTreeMap<String, SandboxRecord>>,
    pub network: Mutex<Option<LiveNetwork>>,
    pub state_dir: PathBuf,
    /// Hosts the human marked "always allow" for this daemon process.
    pub session_allows: Mutex<BTreeSet<String>>,
    pub net_mode: Mutex<String>,
    pub backend_name: Mutex<String>,
    /// `sbx_…` of the sandbox started most recently and not yet exited.
    /// Not a source of attribution: a request is tied to a sandbox only
    /// when its address matches one recorded here.
    pub active_sandbox: Mutex<Option<String>>,
    /// Container address to sandbox id. An address that belongs to two
    /// sandboxes is left out, so a lookup never picks one of them.
    pub sandbox_ips: Mutex<BTreeMap<String, String>>,
    /// Degraded protections the human should know about. Shown by
    /// `/v1/health` and printed once on stderr.
    pub warnings: Mutex<Vec<String>>,
    /// Collapses repeated DNS lookups and firewall drops.
    pub dedup: crate::auditlog::Dedup,
    /// One sender per running sandbox. `stop_session` sends `Stopped` after
    /// it removes the container, so `finish_session` does not wait for a
    /// backend that cannot tell a deletion from a slow inspect.
    pub stop_signals: Mutex<BTreeMap<String, Sender<WaitEvent>>>,
    /// The git guard of each running sandbox with a project folder.
    /// `finish_session` takes it out for one last check before the record
    /// is marked exited.
    pub git_guards: Mutex<BTreeMap<String, crate::gitguard::GuardHandle>>,
    /// The one local model server sandboxes may dial, when set.
    pub local_server: Mutex<crate::localserver::LocalServerState>,
    /// An `mlx_lm.server` process on the host, if exeat started one.
    pub mlx: crate::mlx::MlxHandle,
    /// Frontier-model egress counters, log lines, and the test upstream.
    pub egress: Mutex<crate::egress::Runtime>,
}

impl Shared {
    pub fn allows_host(&self, host: &str) -> bool {
        self.session_allows
            .lock()
            .expect("allows")
            .contains(&host.to_ascii_lowercase())
    }

    pub fn allow_host(&self, host: &str) {
        self.session_allows
            .lock()
            .expect("allows")
            .insert(host.to_ascii_lowercase());
    }

    pub fn publish_audit(&self, event: &AuditEvent) {
        self.audit.record(event);
        self.events.publish(&WireEvent::Audit {
            event: event.clone(),
        });
    }

    pub fn publish_approval(&self, approval: &Approval) {
        self.events.publish(&WireEvent::Approval {
            approval: approval.clone(),
        });
    }

    /// One deny line for a DNS lookup or a firewall drop. The same key within
    /// 30 seconds is not written again. The event carries the sandbox and goes
    /// to `/v1/events` like proxy decisions do.
    pub fn audit_edge(
        &self,
        channel: &str,
        key: &str,
        host: &str,
        reason: String,
        sandbox: Option<String>,
    ) {
        if !self.dedup.first(&format!("{channel}|{key}")) {
            return;
        }
        let mut event = AuditEvent::new(&self.session.id, "deny", reason, channel);
        event.host = Some(host.to_string());
        event.sandbox = sandbox;
        self.publish_audit(&event);
    }

    pub fn warn(&self, message: impl Into<String>) {
        let message = message.into();
        let mut warnings = self.warnings.lock().expect("warnings");
        if !warnings.contains(&message) {
            eprintln!("{}: warning: {message}", exeat_core::NAME);
            warnings.push(message);
        }
    }

    pub fn sandbox_id(&self) -> Option<String> {
        self.active_sandbox.lock().expect("sandbox").clone()
    }

    /// Remember `ip` as belonging to `id`. A second sandbox on the same
    /// address drops the mapping: the next lookup will not guess.
    pub fn remember_sandbox_ip(&self, id: &str, ip: &str) {
        let ip = ip.trim();
        if ip.is_empty() || ip == "0.0.0.0" || ip.starts_with("127.") {
            return;
        }
        let mut map = self.sandbox_ips.lock().expect("sandbox ips");
        map.retain(|_, existing| existing != id);
        if map.get(ip).is_some_and(|other| other != id) {
            map.remove(ip);
            return;
        }
        map.insert(ip.to_string(), id.to_string());
    }

    pub fn forget_sandbox_ip(&self, id: &str) {
        self.sandbox_ips
            .lock()
            .expect("sandbox ips")
            .retain(|_, existing| existing != id);
    }

    /// The running sandbox at `ip`, when exactly one was recorded there.
    pub fn sandbox_for_ip(&self, ip: &str) -> Option<String> {
        let id = self
            .sandbox_ips
            .lock()
            .expect("sandbox ips")
            .get(ip)?
            .clone();
        let running = self
            .sandboxes
            .lock()
            .expect("sandboxes")
            .get(&id)
            .is_some_and(|record| record.status == "running");
        running.then_some(id)
    }

    pub fn audit_approval(&self, approval: &Approval, decision: &str, reason: &str) {
        let mut event = AuditEvent::new(&approval.session_id, decision, reason, "approval");
        event.approval_id = Some(approval.id.clone());
        event.command = Some(approval.label.clone());
        event.host = approval.host.clone();
        event.sandbox = approval.sandbox_id.clone();
        self.publish_audit(&event);
    }
}
