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
    /// Run `container` as this user through `sudo -u`. setup-firewall runs
    /// as root, and the container XPC server rejects a client whose euid is
    /// not its own, so root cannot use the invoking user's service directly.
    run_as: Option<String>,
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
            run_as: None,
            warnings: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// `container` for `user`, for a root process started with sudo.
    pub fn for_user(user: &ProbeUser) -> Self {
        let mut backend = Self::from_bin(container_bin());
        if let ProbeUser::AsUser(name) = user {
            backend.run_as = Some(name.clone());
        }
        backend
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
        let rest = if args.first().map(String::as_str) == Some("container") {
            &args[1..]
        } else {
            args
        };
        let mut cmd = self.base_command()?;
        cmd.args(rest)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("spawn {}", self.bin.display()))
    }

    /// The `container` CLI, as the user that owns the containers.
    fn base_command(&self) -> Result<Command> {
        if self.bin.as_os_str() == "container" && cfg!(not(target_os = "macos")) {
            return Err(anyhow!(
                "Apple container runs on macOS 26 or later on Apple silicon ({DESIGNED_AGAINST}). Install the signed package from {} and run `container system start`.",
                super::select::APPLE_RELEASES
            ));
        }
        Ok(match &self.run_as {
            Some(user) => {
                let mut cmd = Command::new("sudo");
                cmd.args(["-u", user, "-H", "--"]).arg(&self.bin);
                cmd
            }
            None => Command::new(&self.bin),
        })
    }

    fn checked(&self, args: &[String]) -> Result<String> {
        let output = self.output(args)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            Err(anyhow!(
                "{} failed: {}",
                command_name(args),
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    /// See [`crate::backend::select::apple_service_ok`]: `system status`
    /// alone fails from a Background launchd session such as tmux.
    pub fn system_status_ok(&self) -> bool {
        let ok = |args: &[&str]| {
            let mut full = vec!["container".to_string()];
            full.extend(args.iter().map(|arg| arg.to_string()));
            self.output(&full)
                .map(|output| output.status.success())
                .unwrap_or(false)
        };
        ok(&["system", "status"]) || ok(&["list", "--all", "--quiet"])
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

    fn has_disks(&self) -> bool {
        true
    }

    fn disk_exists(&self, name: &str) -> bool {
        self.checked(&volume_args("inspect", &[name])).is_ok()
    }

    fn make_disk(&self, name: &str, size: &str, image: &str, network: &str) -> Result<()> {
        if !self.disk_exists(name) {
            self.checked(&volume_args(
                "create",
                &["-s", size, "--label", "com.exeat.role=build-disk", name],
            ))?;
        }
        // On exeat's own network, so it never brings up another one first:
        // the firewall names the interface that comes up with the first.
        let args = [
            "container",
            "run",
            "--rm",
            "--network",
            network,
            "--user",
            "0:0",
            "--cap-drop",
            "ALL",
            "--read-only",
            "-v",
            &format!("{name}:{}", crate::room::DISK),
            image,
            "chmod",
            "1777",
            crate::room::DISK,
        ];
        self.checked(&args.map(String::from))?;
        Ok(())
    }

    fn remove_disk(&self, name: &str) -> Result<()> {
        self.checked(&volume_args("delete", &[name])).map(drop)
    }

    fn oom_count(&self) -> &'static str {
        // Each sandbox is a machine of its own here.
        crate::room::OOM_COUNT
    }

    /// Reuse the exeat network when it already holds the sandbox subnet,
    /// and create it otherwise. Only one network can hold 192.168.220.0/24
    /// (1.7.1 refuses an overlapping subnet), so a second, per-session
    /// network would fail whenever the first is still there. Leftover exeat
    /// networks on the subnet from earlier builds are deleted first.
    fn ensure_network(&self, name: &str) -> Result<NetworkInfo> {
        let subnet = crate::pf::SUBNET;
        let gateway = gateway_from_subnet(subnet).ok_or_else(|| anyhow!("bad subnet"))?;
        let listed = self.checked(&[
            "container".into(),
            "network".into(),
            "list".into(),
            "--format".into(),
            "json".into(),
        ])?;
        let entries = parse_network_list(&listed)?;
        match plan_network(&entries, name, subnet) {
            NetworkPlan::Reuse => {}
            NetworkPlan::Create => create_network(self, name)?,
            NetworkPlan::Replace(stale) => {
                for old in &stale {
                    if old == LEGACY_SETUP_NETWORK {
                        remove_bridge_probe(self);
                    }
                    self.checked(&[
                        "container".into(),
                        "network".into(),
                        "delete".into(),
                        old.clone(),
                    ])
                    .with_context(|| {
                        format!("network {old} holds {subnet}, and exeat needs that subnet for {name}; stop what uses {old}")
                    })?;
                }
                create_network(self, name)?;
            }
            NetworkPlan::Refuse(why) => return Err(anyhow!(why)),
        }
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
        let mut seen = false;
        loop {
            let output = self
                .output(&["container".into(), "inspect".into(), container_id.into()])
                .ok();
            let inspected = output
                .as_ref()
                .filter(|output| output.status.success())
                .and_then(|output| parse_inspect(&String::from_utf8_lossy(&output.stdout)).ok());
            let gone = output
                .as_ref()
                .filter(|output| !output.status.success())
                .map(|output| inspect_says_gone(&String::from_utf8_lossy(&output.stderr)))
                .unwrap_or(false);
            match inspected {
                Some(info) if container_finished(&info.state) => return Ok(info.exit_code),
                Some(info) if info.state == "unknown" => misses += 1,
                Some(_) => {
                    seen = true;
                    misses = 0;
                }
                // Deleted after it was seen: `container delete --force` (a
                // stop) or another client. No runtime exit code exists.
                None if seen && gone => return Ok(None),
                None => misses += 1,
            }
            if misses >= 120 {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn container_ipv4(&self, id: &str, _network: &str) -> Result<String> {
        let text = self.checked(&["container".into(), "inspect".into(), id.into()])?;
        parse_inspect(&text)?
            .ipv4
            .filter(|ip| !ip.is_empty())
            .ok_or_else(|| anyhow!("container {id} has no IPv4"))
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

    /// Apple container has no `attach`, and the daemon has no terminal for
    /// `run --interactive --tty`, so the sign-in runs through `exec`.
    fn login_by_exec(&self) -> bool {
        true
    }

    fn login_client(&self, container_id: &str, login: &[String]) -> Result<Command> {
        let mut cmd = self.base_command()?;
        cmd.args(login_exec_args(container_id, login, false));
        Ok(cmd)
    }

    fn exec_client(
        &self,
        container_id: &str,
        argv: &[String],
        env: &[(&str, &str)],
    ) -> Result<Command> {
        let mut cmd = self.base_command()?;
        cmd.args(super::exec_client_args(container_id, argv, env));
        Ok(cmd)
    }

    fn exec(&self, container_id: &str, request: &super::ExecRequest) -> Result<super::ExecOutput> {
        self.base_command()?; // refuses early where Apple container cannot run
        super::run_exec(
            || {
                let mut cmd = self
                    .base_command()
                    .unwrap_or_else(|_| Command::new(&self.bin));
                cmd.args(["exec", "-i", container_id]);
                cmd
            },
            request,
        )
    }
}

/// `args` up to the first option, for an error message. The options of
/// `container run` hold the sandbox's whole environment, which says nothing
/// about what went wrong and can be mistaken for it.
fn command_name(args: &[String]) -> String {
    let words: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .take_while(|arg| !arg.starts_with('-'))
        .collect();
    words.join(" ")
}

/// Arguments for `container` that run the sign-in command `login` in a login
/// sandbox that is already up. `tty` only when the caller has a terminal.
/// The command starts once the sandbox's own wrapper is past its setup (it
/// has written [`crate::api::GUEST_STATUS_PATH`]), so the CA bundle and the
/// agent's settings are in place.
pub fn login_exec_args(container_id: &str, login: &[String], tty: bool) -> Vec<String> {
    let mut args: Vec<String> = vec!["exec".into(), "--interactive".into()];
    if tty {
        args.push("--tty".into());
    }
    args.extend([
        container_id.to_string(),
        "sh".into(),
        "-c".into(),
        "n=0; while [ ! -s \"$0\" ]; do n=$((n+1)); [ \"$n\" -ge 200 ] && echo 'exeat: the sandbox was not ready for the sign-in' >&2 && exit 75; sleep 0.1; done; exec \"$@\"".into(),
        crate::api::GUEST_STATUS_PATH.into(),
    ]);
    args.extend(login.iter().cloned());
    args
}

/// `container inspect` on a deleted container fails with
/// `container not found: <id>` (1.7.1, ContainerInspect.swift).
pub fn inspect_says_gone(stderr: &str) -> bool {
    stderr.to_ascii_lowercase().contains("not found")
}

/// swift-argument-parser prints `Error: Unknown option '--kernel-arg'`.
pub fn rejects_option(stderr: &str, option: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains(option)
        && (lower.contains("unknown option")
            || lower.contains("unexpected argument")
            || lower.contains("unknown argument"))
}

pub fn rejects_kernel_arg(stderr: &str) -> bool {
    rejects_option(stderr, "--kernel-arg")
}

/// Drop `option` and the value after it.
pub fn without_option(args: &[String], option: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if arg == option {
            skip = true;
            continue;
        }
        out.push(arg.clone());
    }
    out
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

/// Who runs `container` while setting up the firewall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeUser {
    /// Not root: this process is already the user whose service it is.
    Current,
    /// Root through sudo: run `container` as the invoking user.
    AsUser(String),
}

/// Root has no container service of its own, and the user's service
/// rejects root (euid mismatch in ContainerXPC). Under sudo, SUDO_USER and
/// SUDO_UID name the user; anything else is refused with what to run.
pub fn probe_user(
    is_root: bool,
    sudo_user: Option<&str>,
    sudo_uid: Option<&str>,
) -> std::result::Result<ProbeUser, String> {
    if !is_root {
        return Ok(ProbeUser::Current);
    }
    let refuse = "setup-firewall is running as root without a sudo user, and root cannot reach your Apple container service. Run `exeat prepare-network` as yourself, then `sudo exeat setup-firewall` within ten minutes.".to_string();
    let Some(user) = sudo_user.map(str::trim).filter(|user| !user.is_empty()) else {
        return Err(refuse);
    };
    let valid = user.len() <= 64
        && user != "root"
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !user.starts_with('-');
    let uid_ok = sudo_uid
        .and_then(|uid| uid.trim().parse::<u32>().ok())
        .is_some_and(|uid| uid != 0);
    if valid && uid_ok {
        Ok(ProbeUser::AsUser(user.to_string()))
    } else {
        Err(refuse)
    }
}

/// The installed CLI. sudo's PATH may not include Homebrew's directory.
pub fn container_bin() -> PathBuf {
    for path in ["/usr/local/bin/container", "/opt/homebrew/bin/container"] {
        if std::path::Path::new(path).exists() {
            return PathBuf::from(path);
        }
    }
    PathBuf::from("container")
}

/// The one host-only network every apple sandbox and the bridge probe
/// use. It persists between runs, so the bridge the pf anchor protects is
/// the bridge sandboxes attach to, and nothing else can take the subnet.
pub const NETWORK: &str = "exeat-int";
/// Setup network of earlier builds. Deleted when found on the subnet.
pub const LEGACY_SETUP_NETWORK: &str = "exeat-int-setup";
/// Label on the network exeat creates.
pub const NETWORK_LABEL: &str = "com.exeat.role=sandbox-network";
pub const PROBE_NAME: &str = "exeat-bridge-probe";
/// Any small image with `sleep`. `EXEAT_PROBE_IMAGE` overrides it.
pub const PROBE_IMAGE: &str = "alpine:3.20";

/// A container that only sleeps, so vmnet starts the host side of the
/// network. 1.7.1 reserves the network at `network create` but the bridgeN
/// interface with 192.168.220.1 appears only when a VM attaches.
pub fn probe_run_args(image: &str, seconds: u32) -> Vec<String> {
    [
        "container",
        "run",
        "--detach",
        "--rm",
        "--name",
        PROBE_NAME,
        "--network",
        NETWORK,
        "--kernel-arg",
        "ipv6.disable=1",
        "--cap-drop",
        "ALL",
        "--read-only",
        "--user",
        "65534:65534",
        image,
        "sleep",
    ]
    .iter()
    .map(|part| part.to_string())
    .chain(std::iter::once(seconds.to_string()))
    .collect()
}

/// Poll `probe` every `interval` until it returns Some or `timeout` passes.
pub fn wait_for<T>(
    timeout: Duration,
    interval: Duration,
    mut probe: impl FnMut() -> Option<T>,
) -> Option<T> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(found) = probe() {
            return Some(found);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        thread::sleep(interval);
    }
}

/// Remove the probe container, and the setup network of earlier builds.
/// The exeat network itself stays.
fn remove_bridge_probe(backend: &AppleBackend) {
    let _ = backend.checked(&[
        "container".into(),
        "delete".into(),
        "--force".into(),
        PROBE_NAME.into(),
    ]);
    let _ = backend.checked(&[
        "container".into(),
        "network".into(),
        "delete".into(),
        LEGACY_SETUP_NETWORK.into(),
    ]);
}

/// One row of `container network list --format json` (1.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkEntry {
    pub name: String,
    pub subnet: Option<String>,
    pub host_only: bool,
}

/// 1.7.1 prints `[{"id":..,"configuration":{"name","mode","ipv4Subnet"},
/// "status":{"ipv4Subnet",..}}]`. Empty output is an empty list.
pub fn parse_network_list(json: &str) -> Result<Vec<NetworkEntry>> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    let value: serde_json::Value =
        serde_json::from_str(json).context("parse `container network list --format json`")?;
    let items = value
        .as_array()
        .ok_or_else(|| anyhow!("`container network list` did not print a JSON array"))?;
    Ok(items
        .iter()
        .filter_map(|item| {
            let config = item.get("configuration");
            let name = config
                .and_then(|c| c.get("name"))
                .or_else(|| item.get("id"))
                .and_then(|v| v.as_str())?
                .to_string();
            let subnet = item
                .get("status")
                .and_then(|s| s.get("ipv4Subnet"))
                .or_else(|| config.and_then(|c| c.get("ipv4Subnet")))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let host_only = config
                .and_then(|c| c.get("mode"))
                .and_then(|v| v.as_str())
                .is_some_and(|mode| mode == "hostOnly");
            Some(NetworkEntry {
                name,
                subnet,
                host_only,
            })
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkPlan {
    Reuse,
    Create,
    /// Delete these exeat networks, then create.
    Replace(Vec<String>),
    Refuse(String),
}

/// What to do so `name` is the host-only network on `subnet`.
pub fn plan_network(entries: &[NetworkEntry], name: &str, subnet: &str) -> NetworkPlan {
    let holders: Vec<&NetworkEntry> = entries
        .iter()
        .filter(|entry| entry.subnet.as_deref() == Some(subnet))
        .collect();
    if let Some(foreign) = holders
        .iter()
        .find(|entry| entry.name != name && !entry.name.starts_with("exeat-"))
    {
        return NetworkPlan::Refuse(format!(
            "network {} already uses {subnet}, which exeat's firewall protects. Delete it (`container network delete {}`) or move it to another subnet.",
            foreign.name, foreign.name
        ));
    }
    let ours = entries.iter().find(|entry| entry.name == name);
    if let Some(ours) = ours {
        if ours.subnet.as_deref() == Some(subnet) && ours.host_only && holders.len() == 1 {
            return NetworkPlan::Reuse;
        }
    }
    let mut stale: Vec<String> = holders
        .iter()
        .filter(|entry| entry.name != name)
        .map(|entry| entry.name.clone())
        .collect();
    if ours.is_some() {
        // Wrong subnet or not --internal: it cannot be the sandbox network.
        stale.push(name.to_string());
    }
    if stale.is_empty() {
        NetworkPlan::Create
    } else {
        NetworkPlan::Replace(stale)
    }
}

/// A probe container holding the bridge up. Dropping it removes the
/// container and the setup network unless `keep` was called.
pub struct BridgeProbe {
    backend: AppleBackend,
    pub iface: String,
    armed: bool,
}

impl BridgeProbe {
    /// Leave the probe running (it removes itself when `sleep` ends).
    pub fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for BridgeProbe {
    fn drop(&mut self) {
        if self.armed {
            remove_bridge_probe(&self.backend);
        }
    }
}

/// Make the sandbox bridge exist: ensure the exeat network, start a probe
/// on it, and wait up to `timeout` for an interface to hold 192.168.220.1.
pub fn bring_up_bridge(
    backend: AppleBackend,
    probe_seconds: u32,
    timeout: Duration,
) -> Result<BridgeProbe> {
    let gateway = crate::pf::GATEWAY;
    remove_bridge_probe(&backend);
    backend
        .ensure_network(NETWORK)
        .context("create the exeat network to bring up its bridge")?;
    let mut probe = BridgeProbe {
        backend,
        iface: String::new(),
        armed: true,
    };
    let image = std::env::var("EXEAT_PROBE_IMAGE").unwrap_or_else(|_| PROBE_IMAGE.into());
    probe
        .backend
        .run_container(&probe_run_args(&image, probe_seconds))
        .context("start a short-lived container so the bridge appears")?;
    probe.iface = wait_for(timeout, Duration::from_millis(250), || {
        crate::pf::bridge_interface(gateway)
    })
    .ok_or_else(|| {
        anyhow!(
            "no interface took {gateway} within {}s of starting {PROBE_NAME}",
            timeout.as_secs()
        )
    })?;
    Ok(probe)
}

/// RuntimeStatus in 1.7.1 is unknown, stopped, running, or stopping.
pub fn container_finished(state: &str) -> bool {
    state == "stopped"
}

/// `--subnet-v6` pins the ULA so the fd00:ea71::/64 rules match this
/// network. That is belt and braces only; the interface rule protects.
pub fn network_create_args(name: &str, subnet: &str) -> Vec<String> {
    vec![
        "container".into(),
        "network".into(),
        "create".into(),
        "--internal".into(),
        "--label".into(),
        NETWORK_LABEL.into(),
        "--subnet".into(),
        subnet.into(),
        "--subnet-v6".into(),
        crate::pf::V6_PREFIX.into(),
        name.into(),
    ]
}

/// Create the exeat host-only network. A CLI without `--subnet-v6` gets
/// the command again without it.
pub fn create_network(backend: &AppleBackend, name: &str) -> Result<()> {
    let args = network_create_args(name, crate::pf::SUBNET);
    match backend.checked(&args) {
        Ok(_) => Ok(()),
        Err(err) if rejects_option(&format!("{err:#}"), "--subnet-v6") => {
            backend.checked(&without_option(&args, "--subnet-v6"))?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn volume_args(what: &str, rest: &[&str]) -> Vec<String> {
    ["container", "volume", what]
        .iter()
        .chain(rest)
        .map(|s| s.to_string())
        .collect()
}

pub fn run_args(spec: &SandboxSpec) -> Vec<String> {
    let mut args = vec!["container".into(), "run".into(), "--detach".into()];
    if spec.interactive {
        args.push("--interactive".into());
        args.push("--tty".into());
    }
    args.extend([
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
        "--workdir".into(),
        "/work".into(),
    ]);
    if let Some(room) = &spec.room {
        // Without these it gets 1 GB and 4 processors.
        args.push("--memory".into());
        args.push(format!("{}M", room.memory_mb));
        args.push("--cpus".into());
        args.push(room.cpus.to_string());
    }
    if !spec.work_is_mounted() {
        args.push("--tmpfs".into());
        args.push("/work".into());
    }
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
    // The network outlives the session; only the forwarder is removed.
    let network = NETWORK.to_string();
    let info = guard.backend.ensure_network(&network)?;
    let port = crate::pf::CHANNEL_PORT;
    let token = exeat_core::policy::random_token(32).context("channel token")?;
    let image = ensure_forwarder(&guard.backend, &ctx.state_dir)?;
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
    // The bridge exists now. It must be the interface the loaded anchor
    // blocks IPv6 on, with pf enforcing it, or this backend is refused for
    // this start.
    let check = crate::pf::live_bridge_check();
    if !check.ok() {
        super::select::note_refusal(&ctx.state_dir, &check.message());
        return Err(anyhow!("apple container refused: {}", check.message()));
    }
    eprintln!("{NAME}: {}", check.message());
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
        // The ULA prefix is not stable across networks, so the fd00 rules are
        // not what protects this. The per-interface inet6 block checked above is.
        eprintln!(
            "{NAME}: the forwarder has an IPv6 address; the pf inet6 block on the bridge drops it"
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
    Ok(guard)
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
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("secrets.env"),
            std::fs::Permissions::from_mode(0o600),
        )?;
    }
    let policy = load_policy_str(include_str!("../../assets/policies/demo.yaml"))?;
    let secrets = SecretStore::load(&policy, Some(&dir.join("secrets.env")))?;
    let ctx = assemble(policy, secrets, dir.clone(), Duration::from_secs(40))?;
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

/// In the state directory while the daemon builds what it needs before it can
/// answer. Holds the daemon's process id, so an app that supervises it can tell
/// a first start from one that hangs, and a file left behind by a daemon that
/// was killed from its own.
pub const PREPARING: &str = "preparing";

struct Preparing(PathBuf);

impl Preparing {
    fn begin(state_dir: &std::path::Path) -> Self {
        let path = state_dir.join(PREPARING);
        // Only a hint for whoever waits: the build goes on without it.
        let _ = std::fs::write(&path, std::process::id().to_string());
        Self(path)
    }
}

impl Drop for Preparing {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The forwarder image. Its two source files are packaged with the daemon, so
/// this works on a Mac that has no exeat source tree. The tag names their
/// content: the image is built once, and again only when they change.
///
/// Building it downloads what it's built from, which takes minutes on a slow
/// connection, and the API opens only afterwards. [`PREPARING`] says so meanwhile.
fn ensure_forwarder(backend: &AppleBackend, state_dir: &std::path::Path) -> Result<String> {
    use crate::containment::{DOCKERFILE, FORWARDER_SOURCE};
    let image = crate::containment::image_ref();
    let inspect = backend.output(&[
        "container".into(),
        "image".into(),
        "inspect".into(),
        image.clone(),
    ])?;
    if inspect.status.success() {
        return Ok(image);
    }
    eprintln!(
        "{}: building the forwarder image, once on this Mac",
        exeat_core::NAME
    );
    let _preparing = Preparing::begin(state_dir);
    let dir = std::env::temp_dir().join(format!(
        "{}-apple-forwarder-{}",
        exeat_core::NAME,
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    let built = std::fs::write(dir.join("Dockerfile"), DOCKERFILE)
        .and_then(|()| std::fs::write(dir.join("exeat-forward.c"), FORWARDER_SOURCE))
        .context("write the forwarder's build files")
        .and_then(|()| {
            backend.checked(&[
                "container".into(),
                "build".into(),
                "-t".into(),
                image.clone(),
                "-f".into(),
                dir.join("Dockerfile").display().to_string(),
                dir.display().to_string(),
            ])
        });
    let _ = std::fs::remove_dir_all(&dir);
    built?;
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Mount, SandboxSpec};
    use std::path::PathBuf;

    #[test]
    fn a_deleted_container_is_recognised_from_inspect() {
        assert!(inspect_says_gone(
            "Error: container not found: exeat-sbx_ab12\n"
        ));
        assert!(!inspect_says_gone("Error: XPC connection interrupted"));
        assert!(!inspect_says_gone(""));
    }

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
            interactive: false,
            room: Some(crate::room::Room {
                memory_mb: 4096,
                cpus: 6,
                at_once: 4,
            }),
        };
        let joined = run_args(&spec).join(" ");
        assert!(joined.contains("container run"));
        assert!(joined.contains("--memory 4096M --cpus 6"));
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
                "--label",
                "com.exeat.role=sandbox-network",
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
            interactive: false,
            room: None,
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

    /// A stand-in for `container` that has an image only after building it,
    /// and that keeps a copy of what it was given to build.
    #[test]
    fn the_forwarder_is_built_once_from_the_files_in_the_binary() {
        let dir = std::env::temp_dir().join(format!("exeat-apple-fwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("got")).unwrap();
        let bin = dir.join("container");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\ncd '{}' || exit 1\nprintf '%s\\n' \"$*\" >> argv.log\ncase \"$1\" in\nimage) test -e built;;\nbuild) for last; do :; done; cp \"$last\"/* got/ && cp preparing got/ && touch built;;\nesac\n",
                dir.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let backend = AppleBackend::from_bin(&bin);
        let image = retry_busy(|| ensure_forwarder(&backend, &dir)).unwrap();
        assert_eq!(ensure_forwarder(&backend, &dir).unwrap(), image);
        assert_eq!(image, crate::containment::image_ref());

        let log = std::fs::read_to_string(dir.join("argv.log")).unwrap();
        let builds: Vec<&str> = log.lines().filter(|l| l.starts_with("build ")).collect();
        assert_eq!(builds.len(), 1, "{log}");
        // The folder this was compiled in is not on anyone else's Mac.
        assert!(!log.contains(env!("CARGO_MANIFEST_DIR")), "{log}");
        for (name, text) in [
            ("Dockerfile", crate::containment::DOCKERFILE),
            ("exeat-forward.c", crate::containment::FORWARDER_SOURCE),
        ] {
            let got = std::fs::read_to_string(dir.join("got").join(name)).unwrap();
            assert_eq!(got, text, "{name}");
        }
        // Whoever waits for the daemon can see it's building, and when it's done.
        let pid = std::fs::read_to_string(dir.join("got").join(PREPARING)).unwrap();
        assert_eq!(pid, std::process::id().to_string());
        assert!(!dir.join(PREPARING).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_runs_container_as_the_sudo_user_or_refuses() {
        assert_eq!(probe_user(false, None, None), Ok(ProbeUser::Current));
        assert_eq!(
            probe_user(true, Some("todd"), Some("501")),
            Ok(ProbeUser::AsUser("todd".into()))
        );
        for (user, uid) in [
            (None, None),
            (Some(""), Some("501")),
            (Some("root"), Some("0")),
            (Some("todd"), None),
            (Some("todd"), Some("0")),
            (Some("-n"), Some("501")),
            (Some("a b"), Some("501")),
            (Some("x;rm"), Some("501")),
        ] {
            let err = probe_user(true, user, uid).unwrap_err();
            assert!(err.contains("exeat prepare-network"), "{err}");
        }
    }

    #[test]
    fn the_probe_is_a_locked_down_sleep_on_the_exeat_network() {
        let joined = probe_run_args("alpine:3.20", 120).join(" ");
        assert!(joined.starts_with("container run --detach --rm --name exeat-bridge-probe"));
        assert!(joined.contains("--network exeat-int "));
        assert!(joined.contains("--kernel-arg ipv6.disable=1"));
        assert!(joined.contains("--cap-drop ALL --read-only"));
        assert!(joined.ends_with("alpine:3.20 sleep 120"));
        let mut calls = 0;
        let found = wait_for(Duration::from_secs(5), Duration::from_millis(1), || {
            calls += 1;
            (calls == 3).then_some("bridge101")
        });
        assert_eq!(found, Some("bridge101"));
        let never: Option<()> =
            wait_for(Duration::from_millis(20), Duration::from_millis(5), || None);
        assert_eq!(never, None);
    }

    #[test]
    fn container_runs_through_sudo_u_for_the_invoking_user() {
        let dir = std::env::temp_dir().join(format!("exeat-apple-asuser-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("argv.log");
        let bin = dir.join("container");
        std::fs::write(
            &bin,
            format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n", log.display()),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        // run_as only changes the program; argv after the binary is the same.
        let backend = AppleBackend::from_bin(&bin);
        retry_busy(|| create_network(&backend, NETWORK)).unwrap();
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(
            text.contains("network create --internal --label com.exeat.role=sandbox-network --subnet 192.168.220.0/24 --subnet-v6 fd00:ea71::/64 exeat-int"),
            "{text}"
        );
        let as_user = AppleBackend::for_user(&ProbeUser::AsUser("todd".into()));
        assert_eq!(as_user.run_as.as_deref(), Some("todd"));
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
            text.contains(
                "network create --internal --label com.exeat.role=sandbox-network --subnet 192.168.220.0/24 --subnet-v6 fd00:ea71::/64 exeat-int"
            ),
            "{text}"
        );
        assert!(text.contains("delete --force exeat-fwd"), "{text}");
        assert!(text.contains("network delete exeat-int"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_sandbox_network_is_reused_not_duplicated() {
        // Captured from `container network list --format json` on 1.7.1.
        let listed = r#"[{"configuration":{"creationDate":"2026-12-10T18:01:16Z","labels":{"com.apple.container.resource.role":"builtin"},"mode":"nat","name":"default","options":{},"plugin":"container-network-vmnet"},"id":"default","status":{"ipv4Gateway":"192.168.64.1","ipv4Subnet":"192.168.64.0/24","ipv6Subnet":"fd30:2966:ac9d:71c3::/64"}},{"configuration":{"creationDate":"2026-12-10T21:02:11Z","ipv4Subnet":"192.168.220.0/24","labels":{},"mode":"hostOnly","name":"exeat-int","options":{},"plugin":"container-network-vmnet"},"id":"exeat-int","status":{"ipv4Gateway":"192.168.220.1","ipv4Subnet":"192.168.220.0/24","ipv6Subnet":"fdb9:e44c:4855:63cc::/64"}}]"#;
        let entries = parse_network_list(listed).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].host_only && !entries[0].host_only);
        let subnet = "192.168.220.0/24";
        assert_eq!(plan_network(&entries, NETWORK, subnet), NetworkPlan::Reuse);
        assert_eq!(
            plan_network(&entries[..1], NETWORK, subnet),
            NetworkPlan::Create
        );
        assert_eq!(parse_network_list("").unwrap(), Vec::new());

        let entry = |name: &str, subnet: &str, host_only: bool| NetworkEntry {
            name: name.into(),
            subnet: Some(subnet.into()),
            host_only,
        };
        // A per-session network from an earlier build holds the subnet.
        let legacy = [entry("exeat-int-ses-1a2b", subnet, true)];
        assert_eq!(
            plan_network(&legacy, NETWORK, subnet),
            NetworkPlan::Replace(vec!["exeat-int-ses-1a2b".into()])
        );
        // exeat-int exists but is NAT or on another subnet.
        let nat = [entry(NETWORK, subnet, false)];
        assert_eq!(
            plan_network(&nat, NETWORK, subnet),
            NetworkPlan::Replace(vec![NETWORK.into()])
        );
        let moved = [entry(NETWORK, "192.168.221.0/24", true)];
        assert_eq!(
            plan_network(&moved, NETWORK, subnet),
            NetworkPlan::Replace(vec![NETWORK.into()])
        );
        // Someone else's network on the subnet is never deleted.
        let foreign = [entry("lab", subnet, true)];
        match plan_network(&foreign, NETWORK, subnet) {
            NetworkPlan::Refuse(why) => assert!(why.contains("network lab already uses"), "{why}"),
            other => panic!("{other:?}"),
        }
    }
}
