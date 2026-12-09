use crate::auditlog::AuditLog;
use crate::broker::Broker;
use crate::ca::CertificateAuthority;
use crate::secrets::SecretStore;
use exeat_core::{Approval, Policy, Session};
use serde::Serialize;
use std::collections::BTreeMap;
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
}

impl Shared {
    pub fn audit_approval(&self, approval: &Approval, decision: &str, reason: &str) {
        let mut event = exeat_core::AuditEvent::new(&approval.session_id, decision, reason, "approval");
        event.approval_id = Some(approval.id.clone());
        event.command = Some(approval.label.clone());
        self.audit.record(&event);
        self.events.publish(&event);
    }
}
