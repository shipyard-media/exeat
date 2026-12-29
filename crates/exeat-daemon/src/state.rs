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
    /// Test-only HTTPS upstream on loopback, with extra trust roots.
    #[cfg(feature = "test-harness")]
    TlsLoopback {
        addr: SocketAddr,
        roots: Vec<Vec<u8>>,
    },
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
    /// The browser of another sandbox runs here, and nothing else (`browser_of`). `project`
    /// then says whose work it is for; the folder isn't mounted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser: bool,
    /// Host folder mounted at the sandbox's working directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Local model name, for an Ollama run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The most memory it can use, in megabytes, when exeat chose it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    /// Something in it was stopped for lack of memory. Only said of a coding
    /// job's agent; a command's reply says it for a command.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ran_out: bool,
    /// Container engine that runs it (`apple` or `docker`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// True once someone asked the daemon to stop it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stop_requested: bool,
    /// Set when the daemon stopped it on its own because it ran no command
    /// for this many seconds (the profile's `idle_stop_secs`), so the exit
    /// is not put down to a person.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_stopped_after: Option<u64>,
    /// Things the human should know about this sandbox, such as a project
    /// whose `.git` is a worktree pointer or a `.git` the guard lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// The family member whose work this is (`X-Exeat-Person` on the request
    /// that started it). None is the Mac's owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// The kind of credential this run's agent got (`api-key`,
    /// `grok-subscription`, `codex-access-token`). Never the value.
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
// Built, written out and dropped, never kept in bulk.
#[allow(clippy::large_enum_variant)]
pub enum WireEvent {
    Audit { event: AuditEvent },
    Approval { approval: exeat_core::Approval },
}

/// How one sandbox may use the network. Chosen before the container starts
/// and applied only to connections from that sandbox's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEgress {
    /// One loopback port and no other host.
    Local { port: u16 },
    /// The loaded policy with every local-model route removed.
    Hosted,
    /// A consumer-subscription run of `agy`, `claude`, or `codex`: the hosted
    /// policy plus that vendor's OAuth and model hosts, with API-key injection
    /// removed. `default: deny` still holds.
    Subscription { agent: String },
    /// The loaded policy, including a rewritten local port. The test harness
    /// client uses this. A real sandbox is `Local`, `Hosted`, or `Subscription`.
    Inherit,
}

/// Host sockets the daemon itself is listening on. Zero means this mode has
/// no separate socket of that kind. In proxy-container mode the forwarder's
/// in-guest 3128/3129 are not host sockets; the host socket is the channel
/// the forwarder dials, and that port is both `proxy` and `control`. On
/// Apple container that channel is the bridge listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostListeners {
    pub api: u16,
    pub proxy: u16,
    pub control: u16,
    pub bridge: u16,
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

    /// True when a client is reading `/v1/events` and could show an ask to
    /// a person. A reader that went away is noticed on its next keepalive,
    /// so this can lag by up to 15 seconds.
    pub fn watching(&self) -> bool {
        let mut subs = self.subs.lock().expect("events");
        subs.retain(|sender| sender.send(String::new()).is_ok());
        !subs.is_empty()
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

/// What the idle reaper knows about one `exec: true` sandbox.
#[derive(Debug, Clone, Copy)]
pub struct ExecActivity {
    /// When the last command ended, or when the reaper first saw the
    /// sandbox.
    pub last: std::time::Instant,
    /// Commands running now.
    pub running: u32,
}

pub struct Shared {
    pub policy: Policy,
    pub session: Session,
    pub secrets: SecretStore,
    /// The GitHub connection on this Mac, signed in or not.
    pub github: Arc<crate::github::GithubConnection>,
    /// The Google connection (Gmail and Calendar) on this Mac, signed in or not.
    pub google: Arc<crate::google::GoogleConnection>,
    pub broker: Broker,
    pub audit: Arc<AuditLog>,
    pub ca: CertificateAuthority,
    pub upstreams: BTreeMap<String, Upstream>,
    /// HTTPS test upstreams keyed by destination host. Empty outside tests.
    #[cfg(feature = "test-harness")]
    pub test_tls_upstreams: Mutex<BTreeMap<String, (SocketAddr, Vec<Vec<u8>>)>>,
    pub git_root: PathBuf,
    pub approval_timeout: Duration,
    pub events: Events,
    pub sandboxes: Mutex<BTreeMap<String, SandboxRecord>>,
    /// Which sandbox has which project's disk for builds.
    pub build_disks: crate::room::Disks,
    /// How often each sandbox was seen to stop something for lack of memory.
    pub ran_out: Mutex<BTreeMap<String, u64>>,
    pub network: Mutex<Option<LiveNetwork>>,
    pub state_dir: PathBuf,
    /// Hosts the human marked "always allow" for this daemon process.
    pub session_allows: Mutex<BTreeSet<String>>,
    /// Sites the person allowed for hosts the policy does not list, kept in
    /// `allowed-sites.json`, and their answers for the run that asked.
    pub sites: crate::sites::Sites,
    /// `access.json`: the person's choice for new sites, and what they let
    /// a client use beside the policy.
    pub access: crate::access::Access,
    /// Kinds of install the person chose "Always Allow" for.
    pub installs: crate::installs::Installs,
    /// Software every new sandbox starts with (`kept-installs.json`).
    pub kept: crate::kept::Kept,
    pub net_mode: Mutex<String>,
    pub backend_name: Mutex<String>,
    /// `sbx_…` of the sandbox started most recently and not yet exited.
    /// Not a source of attribution and not used to choose a network policy.
    pub active_sandbox: Mutex<Option<String>>,
    /// Egress registered for a sandbox before its container is started.
    pub run_egress: Mutex<BTreeMap<String, RunEgress>>,
    /// The family member each running sandbox works for. See `bind_person`.
    pub run_person: Mutex<BTreeMap<String, String>>,
    /// Sandboxes exeat started to ask a tool something (`plan_models`). They
    /// never raise an approval and aren't listed as sessions.
    pub questions: Mutex<BTreeSet<String>>,
    /// Sandboxes whose agent is up and waits for its one message (`crate::waiting`). They aren't
    /// listed as sessions until it has come.
    pub waiting: Mutex<BTreeMap<String, crate::waiting::Waiting>>,
    /// Source address to sandbox id. An address claimed by two runs is dropped.
    pub sandbox_ips: Mutex<BTreeMap<String, String>>,
    /// Ports this daemon is listening on. A local model server must not use one.
    pub daemon_ports: Mutex<BTreeSet<u16>>,
    /// The host TCP API port, for the Host header check. None on the Unix socket.
    pub host_api_port: Mutex<Option<u16>>,
    /// Degraded protections the human should know about. Shown by
    /// `/v1/health` and printed once on stderr.
    pub warnings: Mutex<Vec<String>>,
    /// Policies given at startup that were left out because they conflict (#59): the file
    /// name and why. Their agents are not available, and setup says why.
    pub policies_left_out: Mutex<Vec<(String, String)>>,
    /// Collapses repeated DNS lookups and firewall drops.
    pub dedup: crate::auditlog::Dedup,
    /// One sender per running sandbox. `stop_session` sends `Stopped` after
    /// it removes the container, so `finish_session` does not wait for a
    /// backend that cannot tell a deletion from a slow inspect.
    pub stop_signals: Mutex<BTreeMap<String, Sender<WaitEvent>>>,
    /// Commands in flight and the time of the last one, for each running
    /// `exec: true` sandbox. The idle reaper reads it.
    pub exec_activity: Mutex<BTreeMap<String, ExecActivity>>,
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
    /// Credentials known to be expired or rejected. Status reads this;
    /// the proxy and egress update it. Never holds a secret value.
    pub creds: crate::credhealth::CredentialHealth,
    /// In-flight consumer-subscription logins started from `/v1/sign-in`.
    pub subscription_login: Mutex<crate::subscription_login::LoginHub>,
    /// Remote MCP servers the person added, with their tokens.
    pub mcp_remotes: crate::mcp_remote::McpRemotes,
    /// Passwords and keys people handed over, each for one place.
    pub vault: crate::vault::Vault,
    /// Browser pages that are a person's right now.
    pub browser: crate::browser::Holds,
}

impl Shared {
    /// Whose work a sandbox is: a family member's id, or None for the Mac's
    /// owner (and for a sandbox it doesn't know).
    pub fn sandbox_person(&self, sandbox: &str) -> Option<String> {
        if let Some(person) = self.run_person.lock().expect("run person").get(sandbox) {
            return Some(person.clone());
        }
        self.sandboxes
            .lock()
            .expect("sandboxes")
            .get(sandbox)
            .and_then(|record| record.person.clone())
    }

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

    /// Record whose run this is before its container exists, so its first
    /// request is already theirs: the sandbox record comes a moment later.
    pub fn bind_person(&self, id: &str, person: Option<&str>) {
        if let Some(person) = person {
            self.run_person
                .lock()
                .expect("run person")
                .insert(id.to_string(), person.to_string());
        }
    }

    pub fn bind_run(&self, id: &str, egress: RunEgress) {
        self.run_egress
            .lock()
            .expect("run egress")
            .insert(id.to_string(), egress);
    }

    /// Record `ip` as this run's source address. Loopback is ignored: a
    /// container that reports 127.0.0.1 is not on the bridge. A second run
    /// on the same address drops the mapping, so neither is guessed.
    pub fn bind_run_ip(&self, id: &str, ip: &str) {
        let ip = ip.trim();
        if ip.is_empty() || ip == "0.0.0.0" || ip.starts_with("127.") || ip == "::1" {
            return;
        }
        self.bind_client(id, ip);
    }

    /// Same rules as [`bind_run_ip`]. Kept for callers that record an address
    /// without also choosing egress.
    pub fn remember_sandbox_ip(&self, id: &str, ip: &str) {
        self.bind_run_ip(id, ip);
    }

    /// Bind any address, including the test harness client on 127.0.0.1.
    pub fn bind_client(&self, id: &str, ip: &str) {
        let ip = ip.trim();
        if ip.is_empty() {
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

    pub fn unbind_run(&self, id: &str) {
        self.run_egress.lock().expect("run egress").remove(id);
        self.run_person.lock().expect("run person").remove(id);
        // One that never got a record has nothing left to hide.
        if !self.sandboxes.lock().expect("sandboxes").contains_key(id) {
            self.questions.lock().expect("questions").remove(id);
        }
        self.forget_sandbox_ip(id);
    }

    /// The sandbox at `ip`, when exactly one run owns that address.
    pub fn sandbox_for_ip(&self, ip: &str) -> Option<String> {
        self.sandbox_ips
            .lock()
            .expect("sandbox ips")
            .get(ip)
            .cloned()
    }

    pub fn egress_of(&self, id: &str) -> Option<RunEgress> {
        self.run_egress.lock().expect("run egress").get(id).cloned()
    }

    pub fn reserve_port(&self, port: u16) {
        if port != 0 {
            self.daemon_ports.lock().expect("ports").insert(port);
        }
    }

    /// Reserve every host socket this daemon is listening on. A zero port is
    /// a mode that has no socket of that kind. `local-server set` then refuses
    /// the port in every network mode, the same way it refuses the API port.
    pub fn reserve_host_listeners(&self, listeners: HostListeners) {
        self.reserve_port(listeners.api);
        self.reserve_port(listeners.proxy);
        self.reserve_port(listeners.control);
        self.reserve_port(listeners.bridge);
    }

    pub fn port_is_reserved(&self, port: u16) -> bool {
        self.daemon_ports.lock().expect("ports").contains(&port)
    }

    /// An audit line for a change to the allowed sites.
    pub fn audit_site(&self, site: &str, reason: &str) {
        let mut event = AuditEvent::new(&self.session.id, "site", reason, "approval");
        event.host = Some(site.to_string());
        self.publish_audit(&event);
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
