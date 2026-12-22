//! macOS pf anchor that brings Apple container up to the Docker lockdown.
//!
//! `sudo exeat setup-firewall` writes `/etc/pf.anchors/exeat` and loads it.
//! Without that anchor, auto-selection does not pick Apple container.

use anyhow::{anyhow, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const ANCHOR: &str = "exeat";
pub const SUBNET: &str = "192.168.220.0/24";
pub const GATEWAY: &str = "192.168.220.1";
pub const CHANNEL_PORT: u16 = 17332;
/// The ULA prefix exeat asks for on its network. Not a protection by itself:
/// a network created without it got fdb9:e44c:4855:63cc::/64 on a real Mac.
pub const V6_PREFIX: &str = "fd00:ea71::/64";
pub const ANCHOR_PATH: &str = "/etc/pf.anchors/exeat";
pub const STATUS_PATH: &str = "/Library/Application Support/exeat/pf.status";

pub fn anchor_rules(iface: Option<&str>) -> String {
    let mut rules = format!(
        "\
# exeat Apple container lockdown. Loaded by `sudo exeat setup-firewall`.
# The pass is first and quick, so the token channel is the only host port.
# The fd00:ea71::/64 lines are belt and braces: Apple container can give a
# network another ULA prefix. The per-interface inet6 lines are the IPv6 barrier.
pass in quick inet proto tcp from {SUBNET} to {GATEWAY} port {CHANNEL_PORT} flags S/SA keep state
block drop log quick inet from {SUBNET} to {GATEWAY}
block drop log quick inet from {SUBNET} to ! {SUBNET}
block drop log quick inet6 from {V6_PREFIX} to any
block drop log quick inet6 from any to {V6_PREFIX}
"
    );
    if let Some(iface) = iface.filter(|name| valid_iface(name)) {
        rules.push_str(&format!(
            "block drop in log quick on {iface} inet6 all\nblock drop out log quick on {iface} inet6 all\n# exeat-inet6-interface: {iface}\n"
        ));
    } else {
        rules.push_str("# exeat-inet6-interface: unset\n");
    }
    rules
}

/// Interface named by the two inet6 block rules, in and out, when both are
/// present for the same interface. Comments are ignored, so a commented-out
/// rule or the `exeat-inet6-interface` marker never counts. Works on the
/// anchor file and on `pfctl -a exeat -sr`, which prints rules in the same
/// order (`block drop in log quick on bridge100 inet6 all`).
pub fn inet6_block_iface(rules: &str) -> Option<String> {
    let mut inbound: Vec<String> = Vec::new();
    let mut outbound: Vec<String> = Vec::new();
    for line in rules.lines() {
        let code = line.split('#').next().unwrap_or("");
        let tokens: Vec<&str> = code.split_whitespace().collect();
        if let ["block", "drop", direction, "log", "quick", "on", iface, "inet6", "all"] =
            tokens.as_slice()
        {
            if !valid_iface(iface) {
                continue;
            }
            match *direction {
                "in" => inbound.push((*iface).to_string()),
                "out" => outbound.push((*iface).to_string()),
                _ => {}
            }
        }
    }
    inbound
        .into_iter()
        .find(|iface| outbound.iter().any(|other| other == iface))
}

pub fn blocks_inet6(rules: &str) -> bool {
    inet6_block_iface(rules).is_some()
}

/// The interface named by the `# exeat-inet6-interface:` marker in the
/// anchor file. `unset` (setup ran before any bridge existed) is None.
pub fn marker_iface(anchor_file: &str) -> Option<String> {
    anchor_file.lines().find_map(|line| {
        let value = line.trim().strip_prefix("# exeat-inet6-interface:")?.trim();
        (value != "unset" && valid_iface(value)).then(|| value.to_string())
    })
}

/// The rules exeat can see, most authoritative first.
///
/// - `loaded`: `pfctl -a exeat -sr`, what pf enforces now. Needs root or a
///   passwordless `sudo -n`. When it can be read, nothing else is consulted.
/// - `status`: the same `pfctl -sr` output, captured by `setup-firewall`
///   when it loaded the anchor (`pf.status`). Readable by anyone.
/// - `anchor_file`: `/etc/pf.anchors/exeat`, what pf.conf loads at boot.
///   Only used when neither of the above exists, and only when its marker
///   agrees with its rule lines.
///
/// pfctl output has no comments, so the interface always comes from the two
/// `block drop in|out log quick on <iface> inet6 all` rule lines.
#[derive(Debug, Clone, Copy, Default)]
pub struct RulesView<'a> {
    pub loaded: Option<&'a str>,
    pub status: Option<&'a str>,
    pub anchor_file: Option<&'a str>,
}

/// The interface the firewall protects, or None when the best source has
/// no complete anchor. The fd00:ea71::/64 rules never count on their own.
pub fn protected_iface(rules: &RulesView) -> Option<String> {
    if let Some(loaded) = rules.loaded {
        return rules_complete(loaded)
            .then(|| inet6_block_iface(loaded))
            .flatten();
    }
    if let Some(status) = rules.status.filter(|text| text.starts_with("active")) {
        return rules_complete(status)
            .then(|| inet6_block_iface(status))
            .flatten();
    }
    let file = rules.anchor_file?;
    let iface = rules_complete(file)
        .then(|| inet6_block_iface(file))
        .flatten()?;
    (marker_iface(file).as_deref() == Some(iface.as_str())).then_some(iface)
}

/// Whether an apple sandbox may start: the interface that holds the gateway
/// right now must be the one the loaded anchor blocks inet6 on, and pf must
/// be enforcing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeCheck {
    Covered(String),
    Mismatch {
        live: String,
        protected: String,
    },
    NoBridge {
        protected: Option<String>,
    },
    NotLoaded {
        live: Option<String>,
    },
    PfDisabled,
    /// pf state needs root to read, and setup ran before the last boot.
    PfUnconfirmed,
}

impl BridgeCheck {
    pub fn ok(&self) -> bool {
        matches!(self, BridgeCheck::Covered(_))
    }

    pub fn message(&self) -> String {
        let fix = "Run `sudo exeat setup-firewall`.";
        match self {
            BridgeCheck::Covered(iface) => {
                format!("the sandbox bridge {iface} holds {GATEWAY}, and the firewall blocks IPv6 on it")
            }
            BridgeCheck::Mismatch { live, protected } => format!(
                "the sandbox bridge is now {live}, but the firewall protects {protected}. Link-local IPv6 on {live} would reach this Mac. {fix}"
            ),
            BridgeCheck::NoBridge { protected } => format!(
                "no interface holds {GATEWAY}, so the sandbox bridge cannot be matched with the firewall (it protects {}). {fix}",
                protected.as_deref().unwrap_or("no interface")
            ),
            BridgeCheck::NotLoaded { live } => format!(
                "the sandbox bridge is {}, but the loaded pf anchor has no inet6 block for any interface. The {V6_PREFIX} rules alone do not protect it. {fix}",
                live.as_deref().unwrap_or("not up")
            ),
            BridgeCheck::PfDisabled => {
                format!("pf is disabled, so the exeat anchor protects nothing. {fix}")
            }
            BridgeCheck::PfUnconfirmed => format!(
                "pf cannot be queried without root and the Mac restarted since setup-firewall, so pf may be disabled. {fix}"
            ),
        }
    }
}

/// Pure: `ifconfig -a` output, the rules exeat can see, pf's state, and
/// whether `setup-firewall` ran during this boot.
pub fn check_bridge(
    ifconfig: &str,
    rules: &RulesView,
    pf: PfState,
    same_boot: Option<bool>,
) -> BridgeCheck {
    if pf == PfState::Disabled {
        return BridgeCheck::PfDisabled;
    }
    if pf == PfState::Unknown && rules.loaded.is_none() && same_boot != Some(true) {
        return BridgeCheck::PfUnconfirmed;
    }
    let live = parse_bridge_interface(ifconfig, GATEWAY);
    let Some(protected) = protected_iface(rules) else {
        return BridgeCheck::NotLoaded { live };
    };
    match live {
        None => BridgeCheck::NoBridge {
            protected: Some(protected),
        },
        Some(live) if live == protected => BridgeCheck::Covered(live),
        Some(live) => BridgeCheck::Mismatch { live, protected },
    }
}

fn ifconfig_text() -> String {
    Command::new("ifconfig")
        .arg("-a")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default()
}

/// [`check_bridge`] on this Mac, now. Run at every apple sandbox start.
pub fn live_bridge_check() -> BridgeCheck {
    let loaded = pfctl_anchor_rules();
    let status = fs::read_to_string(STATUS_PATH).ok();
    let anchor_file = fs::read_to_string(ANCHOR_PATH).ok();
    let same_boot = written_this_boot(status.as_deref().unwrap_or_default());
    check_bridge(
        &ifconfig_text(),
        &RulesView {
            loaded: loaded.as_deref(),
            status: status.as_deref(),
            anchor_file: anchor_file.as_deref(),
        },
        pf_state(),
        same_boot,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PfState {
    Enabled,
    Disabled,
    /// `pfctl -s info` needs root and `sudo -n` was refused.
    Unknown,
}

/// `pfctl -s info` prints `Status: Enabled for 0 days 00:01:02 ...`.
pub fn parse_pf_status(info: &str) -> PfState {
    for line in info.lines() {
        if let Some(rest) = line.trim().strip_prefix("Status:") {
            let word = rest.split_whitespace().next().unwrap_or("");
            return match word {
                "Enabled" => PfState::Enabled,
                "Disabled" => PfState::Disabled,
                _ => PfState::Unknown,
            };
        }
    }
    PfState::Unknown
}

pub fn pf_state() -> PfState {
    if !cfg!(target_os = "macos") {
        return PfState::Unknown;
    }
    let bin = pfctl_bin();
    pfctl_output(bin, &["-s", "info"])
        .or_else(|| pfctl_output("sudo", &["-n", bin, "-s", "info"]))
        .map(|text| parse_pf_status(&text))
        .unwrap_or(PfState::Unknown)
}

/// `sysctl -n kern.boottime` prints `{ sec = 1765390000, usec = 1 } Thu ...`.
pub fn parse_boot_time(text: &str) -> Option<u64> {
    let rest = text.split("sec =").nth(1)?;
    rest.trim()
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

pub fn boot_time() -> Option<u64> {
    let output = Command::new("sysctl")
        .args(["-n", "kern.boottime"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_boot_time(&String::from_utf8_lossy(&output.stdout))
}

/// Boot time recorded by the last `setup-firewall`. pf comes up disabled
/// after a reboot unless something enables it, so a status file from an
/// earlier boot does not prove the anchor is enforcing anything.
pub fn status_boot(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("boot "))
        .and_then(|value| value.trim().parse().ok())
}

/// An id macOS makes at each start. Unlike the boot time, it does not move
/// when the clock is corrected.
pub fn boot_session() -> Option<String> {
    let output = Command::new("sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (output.status.success() && !id.is_empty()).then_some(id)
}

/// Pure: whether a status file was written during this start of the Mac. The
/// session id decides when both sides have one, else the boot time does.
pub fn same_boot(status: &str, session: Option<&str>, boot: Option<u64>) -> Option<bool> {
    let recorded = status
        .lines()
        .find_map(|line| line.strip_prefix("session "))
        .map(str::trim)
        .filter(|id| !id.is_empty());
    if let (Some(recorded), Some(session)) = (recorded, session) {
        return Some(recorded == session);
    }
    Some(status_boot(status)? == boot?)
}

fn written_this_boot(status: &str) -> Option<bool> {
    same_boot(status, boot_session().as_deref(), boot_time())
}

pub fn valid_iface(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && name.len() < 16
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Interface whose IPv4 address is the Apple container bridge gateway.
pub fn parse_bridge_interface(ifconfig: &str, gateway: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in ifconfig.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            let name = line.split(':').next()?.trim();
            if valid_iface(name) {
                current = Some(name.to_string());
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("inet ") {
            let addr = trimmed.split_whitespace().nth(1).unwrap_or("");
            if addr == gateway {
                return current;
            }
        }
    }
    None
}

pub fn bridge_interface(gateway: &str) -> Option<String> {
    parse_bridge_interface(&ifconfig_text(), gateway)
}

pub fn link_locals(ifconfig: &str, iface: &str) -> Vec<String> {
    addresses_on(ifconfig, iface, |addr| addr.starts_with("fe80:"))
}

pub fn ula_addresses(ifconfig: &str, iface: &str) -> Vec<String> {
    addresses_on(ifconfig, iface, |addr| {
        let lower = addr.to_ascii_lowercase();
        lower.starts_with("fd") || lower.starts_with("fc")
    })
}

fn addresses_on(ifconfig: &str, iface: &str, pred: impl Fn(&str) -> bool) -> Vec<String> {
    let mut current = "";
    let mut found = Vec::new();
    for line in ifconfig.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            current = line.split(':').next().unwrap_or("").trim();
            continue;
        }
        if current != iface {
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet6 ") {
            let addr = rest
                .split('%')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .next()
                .unwrap_or("");
            if pred(addr) && !found.iter().any(|have| have == addr) {
                found.push(addr.to_string());
            }
        }
    }
    found
}

pub fn inet6_rule_present() -> bool {
    let loaded = pfctl_anchor_rules();
    let status = fs::read_to_string(STATUS_PATH).ok();
    let anchor_file = fs::read_to_string(ANCHOR_PATH).ok();
    protected_iface(&RulesView {
        loaded: loaded.as_deref(),
        status: status.as_deref(),
        anchor_file: anchor_file.as_deref(),
    })
    .is_some()
}

pub fn anchor_file_has_subnet() -> bool {
    fs::read_to_string(ANCHOR_PATH)
        .map(|text| text.contains(SUBNET))
        .unwrap_or(false)
}

pub const PF_CONF_ANCHOR: &str = "anchor \"exeat\"";
pub const PF_CONF_LOAD: &str = "load anchor \"exeat\" from \"/etc/pf.anchors/exeat\"";

pub fn pf_conf_lines() -> String {
    format!("{PF_CONF_ANCHOR}\n{PF_CONF_LOAD}\n")
}

fn is_exeat_conf_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed == PF_CONF_ANCHOR || trimmed.starts_with("load anchor \"exeat\"")
}

/// `/etc/pf.conf` with the exeat lines in place. The filter anchor goes
/// before the first filter rule or filter anchor (on a stock Mac that is
/// `anchor "com.apple/*"`), so a `pass quick` in Apple's anchors or in the
/// main ruleset cannot match sandbox traffic before the exeat blocks do.
/// pf.conf wants translation rules before filter rules; `nat-anchor` and
/// `rdr-anchor` lines stay above. The `load anchor` line goes last.
pub fn merge_pf_conf(conf: &str) -> String {
    let kept: Vec<&str> = conf
        .lines()
        .filter(|line| !is_exeat_conf_line(line))
        .collect();
    let first_filter = kept.iter().position(|line| {
        let first = line.split_whitespace().next().unwrap_or("");
        matches!(first, "anchor" | "pass" | "block" | "match")
    });
    let mut lines: Vec<&str> = Vec::with_capacity(kept.len() + 2);
    match first_filter {
        Some(index) => {
            lines.extend_from_slice(&kept[..index]);
            lines.push(PF_CONF_ANCHOR);
            lines.extend_from_slice(&kept[index..]);
        }
        None => {
            lines.extend_from_slice(&kept);
            lines.push(PF_CONF_ANCHOR);
        }
    }
    lines.push(PF_CONF_LOAD);
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// `/etc/pf.conf` with the exeat lines removed.
pub fn strip_pf_conf(conf: &str) -> String {
    let mut out = conf
        .lines()
        .filter(|line| !is_exeat_conf_line(line))
        .collect::<Vec<_>>()
        .join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

pub fn anchor_installed() -> bool {
    fs::read_to_string(ANCHOR_PATH)
        .map(|text| text.contains(SUBNET) && text.contains(&CHANNEL_PORT.to_string()))
        .unwrap_or(false)
}

fn rules_complete(rules: &str) -> bool {
    rules.contains(SUBNET) && rules.contains(&CHANNEL_PORT.to_string()) && blocks_inet6(rules)
}

/// What auto-selection and doctor know about the anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfReport {
    pub anchor_file: bool,
    /// Rules pfctl shows now, when pfctl could be read.
    pub loaded_complete: Option<bool>,
    pub status_complete: bool,
    pub state: PfState,
    /// The status file was written during this boot.
    pub same_boot: Option<bool>,
    pub iface: Option<String>,
}

impl PfReport {
    /// The anchor is loaded, has the inet6 block, and pf is enforcing it.
    /// A disabled pf fails. When pf state cannot be read without root, the
    /// status file must come from this boot, because pf starts disabled
    /// after a reboot unless something enables it.
    pub fn active(&self) -> bool {
        if !self.anchor_file || self.state == PfState::Disabled {
            return false;
        }
        let loaded = match self.loaded_complete {
            Some(loaded) => loaded,
            None => self.status_complete,
        };
        if !loaded {
            return false;
        }
        match self.state {
            PfState::Enabled => true,
            PfState::Disabled => false,
            PfState::Unknown => self.same_boot == Some(true),
        }
    }

    pub fn gap(&self) -> String {
        if !self.anchor_file {
            return "the pf anchor is not installed; run `sudo exeat setup-firewall`".into();
        }
        if self.state == PfState::Disabled {
            return "pf is disabled, so the anchor enforces nothing; run `sudo exeat setup-firewall` (it enables pf)".into();
        }
        let loaded = self.loaded_complete.unwrap_or(self.status_complete);
        if !loaded {
            return "the loaded anchor is missing the IPv4 lockdown or the bridge inet6 block; run `sudo exeat setup-firewall` while a sandbox is up".into();
        }
        if self.state == PfState::Unknown && self.same_boot != Some(true) {
            return "the Mac restarted since `setup-firewall`, and pf may be disabled; run `sudo exeat setup-firewall` again".into();
        }
        "the pf anchor is active".into()
    }
}

pub fn report() -> PfReport {
    let anchor_file = anchor_installed();
    let loaded = pfctl_anchor_rules();
    let status = fs::read_to_string(STATUS_PATH).unwrap_or_default();
    let status_complete = status.starts_with("active") && rules_complete(&status);
    let same_boot = written_this_boot(&status);
    let iface = loaded
        .as_deref()
        .and_then(inet6_block_iface)
        .or_else(|| inet6_block_iface(&status));
    PfReport {
        anchor_file,
        loaded_complete: loaded.as_deref().map(rules_complete),
        status_complete,
        state: pf_state(),
        same_boot,
        iface,
    }
}

/// True when the anchor is installed, loaded with the inet6 block, and pf
/// is enforcing it (or, without root to ask, was set up during this boot).
pub fn anchor_active() -> bool {
    report().active()
}

fn pfctl_anchor_rules() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let bin = pfctl_bin();
    pfctl_output(bin, &["-a", ANCHOR, "-sr"])
        .or_else(|| pfctl_output("sudo", &["-n", bin, "-a", ANCHOR, "-sr"]))
}

fn pfctl_output(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

/// Result of `pfctl -nf` on generated rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyntaxCheck {
    Ok,
    /// pfctl is missing or wants root even for a parse.
    Skipped(String),
    Failed(String),
}

/// pfctl's answer to a parse-only run, sorted into ok, skipped, or failed.
pub fn classify_parse(success: bool, stderr: &str) -> SyntaxCheck {
    if success {
        return SyntaxCheck::Ok;
    }
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("/dev/pf")
    {
        SyntaxCheck::Skipped(format!("pfctl -n needs root here: {}", stderr.trim()))
    } else {
        SyntaxCheck::Failed(stderr.trim().to_string())
    }
}

/// Parse `text` with `pfctl -nf` from a private temporary file. Nothing
/// is loaded. Off macOS this is skipped.
pub fn syntax_check(text: &str) -> SyntaxCheck {
    if !cfg!(target_os = "macos") {
        return SyntaxCheck::Skipped("pfctl is macOS only".into());
    }
    let file = match PrivateTemp::write("exeat-pf-check", text) {
        Ok(file) => file,
        Err(err) => return SyntaxCheck::Skipped(format!("temporary file: {err:#}")),
    };
    let output = match Command::new(pfctl_bin())
        .arg("-nf")
        .arg(file.path())
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => output,
        Err(err) => return SyntaxCheck::Skipped(format!("run pfctl: {err}")),
    };
    classify_parse(
        output.status.success(),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// A 0600 file with an unguessable name, created with O_EXCL so another
/// user cannot pre-plant it or a symlink in its place. Removed on drop.
pub struct PrivateTemp(PathBuf);

impl PrivateTemp {
    pub fn write(stem: &str, text: &str) -> Result<Self> {
        use std::io::Write;
        let suffix = exeat_core::policy::random_token(8).context("random name")?;
        let path = std::env::temp_dir().join(format!("{stem}-{suffix}"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .with_context(|| format!("create {}", path.display()))?;
        file.write_all(text.as_bytes())?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTemp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The rules `setup-firewall` would write right now, for `--print`.
pub fn current_rules(iface: Option<&str>) -> String {
    match iface {
        Some(name) => anchor_rules(Some(name)),
        None => anchor_rules(bridge_interface(GATEWAY).as_deref()),
    }
}

pub fn install() -> Result<String> {
    install_for(bridge_interface(GATEWAY))
}

/// Write and load the anchor for `iface`. The generated rules are parsed
/// with `pfctl -nf` first; a parse failure stops before any file changes.
pub fn install_for(iface: Option<String>) -> Result<String> {
    if let Some(name) = iface.as_deref() {
        if !valid_iface(name) {
            return Err(anyhow!("'{name}' is not an interface name"));
        }
    }
    let rules = anchor_rules(iface.as_deref());
    if let SyntaxCheck::Failed(err) = syntax_check(&rules) {
        return Err(anyhow!(
            "pfctl rejected the generated anchor, so nothing was changed: {err}"
        ));
    }
    let anchor = Path::new(ANCHOR_PATH);
    if let Some(parent) = anchor.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    if iface.is_none() {
        eprintln!(
            "exeat: no interface has {GATEWAY} yet. IPv4 rules will load, but the inet6 block needs the bridge. Run `exeat prepare-network`, then `sudo exeat setup-firewall`."
        );
    }
    fs::write(anchor, &rules).with_context(|| format!("write {}", anchor.display()))?;
    let pf_conf = Path::new("/etc/pf.conf");
    let conf = fs::read_to_string(pf_conf).unwrap_or_default();
    let merged = merge_pf_conf(&conf);
    if merged != conf {
        if let SyntaxCheck::Failed(err) = syntax_check(&merged) {
            return Err(anyhow!(
                "pfctl rejected /etc/pf.conf with the exeat lines, so it was not changed: {err}"
            ));
        }
        fs::write(pf_conf, &merged).context("update /etc/pf.conf")?;
    }
    run_pfctl(&["-f", "/etc/pf.conf"]).context("reload /etc/pf.conf")?;
    run_pfctl(&["-a", ANCHOR, "-f", ANCHOR_PATH]).context("load the exeat anchor")?;
    // -E takes a reference on pf, so it stays enabled when another tool
    // releases its own reference.
    run_pfctl(&["-E"]).ok();
    if let Err(err) = ensure_pflog() {
        eprintln!("exeat: {err:#}. Blocking still works; drops are not copied to the audit log.");
    }
    let shown = pfctl_anchor_rules().unwrap_or_default();
    if !shown.contains(SUBNET) {
        return Err(anyhow!(
            "pf loaded the anchor file but `pfctl -a exeat -sr` does not show {SUBNET}"
        ));
    }
    let state = pf_state();
    if state == PfState::Disabled {
        return Err(anyhow!(
            "the anchor is loaded but pf is disabled (`pfctl -s info`). Run `sudo pfctl -E`."
        ));
    }
    let status_path = PathBuf::from(STATUS_PATH);
    if let Some(parent) = status_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let boot = boot_time().map(|sec| sec.to_string()).unwrap_or_default();
    let session = boot_session().unwrap_or_default();
    fs::write(
        &status_path,
        format!(
            "active\nboot {boot}\nsession {session}\niface {}\nport {CHANNEL_PORT}\nsubnet {SUBNET}\n{shown}",
            iface.as_deref().unwrap_or("unset")
        ),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&status_path, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(anchor, fs::Permissions::from_mode(0o644));
    }
    let Some(iface) = iface.filter(|_| blocks_inet6(&shown)) else {
        return Err(anyhow!(
            "the anchor has no inet6 block on the sandbox bridge, so apple sandboxes stay refused. Run `exeat prepare-network`, then `sudo exeat setup-firewall` again."
        ));
    };
    if let Err(err) = install_boot_job() {
        eprintln!("exeat: {err:#}. The anchor is active now; after a restart, run `sudo exeat setup-firewall` again.");
    }
    Ok(format!(
        "pf anchor \"{ANCHOR}\" is active on {iface}. It allows {SUBNET} to reach {GATEWAY}:{CHANNEL_PORT} only, blocks other host ports and forwarding, and blocks all inet6 on that bridge."
    ))
}

/// macOS starts with pf disabled. This launchd job turns it on again with
/// the installed anchor at each start and records that in [`STATUS_PATH`], so
/// setup asks for a password once and not after every restart.
pub const BOOT_JOB_PATH: &str = "/Library/LaunchDaemons/com.exeat.firewall.plist";

/// What the job runs as root. It names only programs and files that root
/// owns, never the exeat binary, which the user can replace. The status file
/// is written last, and only when pf is enabled and shows the anchor.
pub fn boot_script(pfctl: &str, ifconfig: &str, sysctl: &str, status: &str) -> String {
    format!(
        r#"rm -f "{status}"
{ifconfig} {PFLOG_IFACE} create 2>/dev/null
{pfctl} -E -f /etc/pf.conf || exit 1
rules=$({pfctl} -a {ANCHOR} -sr) || exit 1
case "$rules" in *"{SUBNET}"*) ;; *) exit 1 ;; esac
{pfctl} -s info | grep -q "Status: Enabled" || exit 1
umask 022
{{
  echo active
  echo "session $({sysctl} -n kern.bootsessionuuid)"
  echo "port {CHANNEL_PORT}"
  echo "subnet {SUBNET}"
  echo "$rules"
}} > "{status}.new" && mv "{status}.new" "{status}"
"#
    )
}

pub fn boot_job() -> String {
    let script = boot_script(
        "/sbin/pfctl",
        "/sbin/ifconfig",
        "/usr/sbin/sysctl",
        STATUS_PATH,
    )
    .replace('&', "&amp;")
    .replace('<', "&lt;")
    .replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by `sudo exeat setup-firewall`. `sudo exeat remove-firewall` removes it. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.exeat.firewall</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{script}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#
    )
}

/// launchd reads the file at the next start; nothing runs now. It refuses a
/// job that anyone but root can write.
fn install_boot_job() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    fs::write(BOOT_JOB_PATH, boot_job()).with_context(|| format!("write {BOOT_JOB_PATH}"))?;
    fs::set_permissions(BOOT_JOB_PATH, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("chmod {BOOT_JOB_PATH}"))
}

/// The interface pf copies `log` rules to. macOS does not create it at
/// boot, and without it `tcpdump -i pflog0` fails with "No such device",
/// so the daemon cannot copy drops into the audit log.
pub const PFLOG_IFACE: &str = "pflog0";

/// pflog0 exists. `ifconfig pflog0` needs no root.
pub fn pflog_present() -> bool {
    Command::new("/sbin/ifconfig")
        .arg(PFLOG_IFACE)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Create pflog0 when it is missing (root). It lasts until the next
/// restart, when the boot job creates it again.
pub fn ensure_pflog() -> Result<()> {
    if pflog_present() {
        return Ok(());
    }
    let output = Command::new("/sbin/ifconfig")
        .args([PFLOG_IFACE, "create"])
        .stdin(Stdio::null())
        .output()
        .context("run ifconfig pflog0 create")?;
    if output.status.success() && pflog_present() {
        Ok(())
    } else {
        Err(anyhow!(
            "ifconfig {PFLOG_IFACE} create failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .stdin(Stdio::null())
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim() == "0")
        .unwrap_or(false)
}

fn pfctl_bin() -> &'static str {
    if Path::new("/sbin/pfctl").exists() {
        "/sbin/pfctl"
    } else {
        "pfctl"
    }
}

pub fn uninstall() -> Result<String> {
    let _ = run_pfctl(&["-a", ANCHOR, "-F", "all"]);
    let pf_conf = Path::new("/etc/pf.conf");
    if let Ok(conf) = fs::read_to_string(pf_conf) {
        let cleaned = strip_pf_conf(&conf);
        if cleaned != conf {
            fs::write(pf_conf, cleaned).context("update /etc/pf.conf")?;
        }
        let _ = run_pfctl(&["-f", "/etc/pf.conf"]);
    }
    let _ = fs::remove_file(BOOT_JOB_PATH);
    let _ = fs::remove_file(ANCHOR_PATH);
    let _ = fs::remove_file(STATUS_PATH);
    Ok("removed the exeat pf anchor".into())
}

fn run_pfctl(args: &[&str]) -> Result<String> {
    let output = Command::new(pfctl_bin())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("run pfctl")?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(anyhow!(
            "pfctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boot_session_outlasts_a_clock_change() {
        let status = "active\nboot 100\nsession AAA\n";
        assert_eq!(same_boot(status, Some("AAA"), Some(103)), Some(true));
        assert_eq!(same_boot(status, Some("BBB"), Some(100)), Some(false));
        // A file from before the session line, or a Mac that gives none.
        assert_eq!(
            same_boot("active\nboot 100\n", Some("AAA"), Some(100)),
            Some(true)
        );
        assert_eq!(same_boot(status, None, Some(103)), Some(false));
        assert_eq!(same_boot("active\n", Some("AAA"), Some(100)), None);
    }

    /// The boot job's script, run with stand-ins for pfctl and sysctl.
    #[test]
    fn the_boot_job_records_the_anchor_only_when_pf_enforces_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("exeat-boot-job-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tool = |name: &str, body: String| {
            let path = dir.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path.display().to_string()
        };
        let status = dir.join("pf status");
        let run = |pf: &str, rules: &str| {
            fs::write(dir.join("rules"), rules).unwrap();
            fs::write(&status, "active\nsession OLD\n").unwrap();
            let pfctl = tool(
                "pfctl",
                format!(
                    "case \"$*\" in *-sr) cat '{}' ;; '-s info') echo 'Status: {pf} for 0 days' ;; esac",
                    dir.join("rules").display()
                ),
            );
            let sysctl = tool("sysctl", "echo NEW".into());
            let script = boot_script(&pfctl, "/bin/true", &sysctl, &status.display().to_string());
            Command::new("/bin/sh")
                .args(["-c", &script])
                .status()
                .unwrap();
            fs::read_to_string(&status).ok()
        };
        let rules = anchor_rules(Some("bridge100"));
        let written = run("Enabled", &rules).expect("status");
        assert_eq!(same_boot(&written, Some("NEW"), None), Some(true));
        let view = RulesView {
            status: Some(&written),
            ..RulesView::default()
        };
        assert_eq!(protected_iface(&view).as_deref(), Some("bridge100"));
        assert_eq!(run("Disabled", &rules), None, "an old status never stays");
        assert_eq!(run("Enabled", ""), None);
        fs::remove_dir_all(&dir).unwrap();

        let job = boot_job();
        assert!(!job.contains("2>/dev/null"), "XML needs escaping");
        assert!(job.contains("2&gt;/dev/null"));
    }

    /// Check one rule line against the pf.conf(5) order:
    /// action [direction] [log] [quick] [on iface] [af] [proto p]
    /// (all | from addr [port p] to addr [port p]) [flags a/b] [keep state].
    fn check_rule_order(line: &str) -> std::result::Result<(), String> {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut i = 0;
        let at = |i: usize| tokens.get(i).copied();
        match at(i) {
            Some("pass") => i += 1,
            Some("block") => {
                i += 1;
                if matches!(at(i), Some("drop") | Some("return")) {
                    i += 1;
                }
            }
            other => return Err(format!("action expected, got {other:?}")),
        }
        if matches!(at(i), Some("in") | Some("out")) {
            i += 1;
        }
        if at(i) == Some("log") {
            i += 1;
        }
        if at(i) == Some("quick") {
            i += 1;
        }
        if at(i) == Some("on") {
            let iface = at(i + 1).ok_or("interface expected after on")?;
            if !valid_iface(iface) {
                return Err(format!("bad interface {iface}"));
            }
            i += 2;
        }
        if matches!(at(i), Some("inet") | Some("inet6")) {
            i += 1;
        }
        if at(i) == Some("proto") {
            at(i + 1).ok_or("protocol expected after proto")?;
            i += 2;
        }
        let address = |i: &mut usize| -> std::result::Result<(), String> {
            if at(*i) == Some("!") {
                *i += 1;
            }
            let addr = at(*i).ok_or("address expected")?;
            if matches!(
                addr,
                "in" | "out" | "log" | "quick" | "on" | "inet" | "inet6" | "proto" | "to" | "from"
            ) {
                return Err(format!("keyword {addr} where an address belongs"));
            }
            *i += 1;
            if at(*i) == Some("port") {
                at(*i + 1).ok_or("port expected")?;
                *i += 2;
            }
            Ok(())
        };
        if at(i) == Some("all") {
            i += 1;
        } else {
            if at(i) != Some("from") {
                return Err(format!("from or all expected, got {:?}", at(i)));
            }
            i += 1;
            address(&mut i)?;
            if at(i) != Some("to") {
                return Err(format!("to expected, got {:?}", at(i)));
            }
            i += 1;
            address(&mut i)?;
        }
        if at(i) == Some("flags") {
            at(i + 1).ok_or("flags value expected")?;
            i += 2;
        }
        if at(i) == Some("keep") {
            if at(i + 1) != Some("state") {
                return Err("keep state expected".into());
            }
            i += 2;
        }
        if i != tokens.len() {
            return Err(format!("unexpected trailing tokens {:?}", &tokens[i..]));
        }
        Ok(())
    }

    fn rule_lines(rules: &str) -> Vec<&str> {
        rules
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    }

    #[test]
    fn every_generated_rule_follows_pf_conf_order() {
        for rules in [anchor_rules(Some("bridge100")), anchor_rules(None)] {
            let lines = rule_lines(&rules);
            assert!(!lines.is_empty());
            for line in lines {
                check_rule_order(line).unwrap_or_else(|err| panic!("{line}: {err}"));
            }
        }
        // The checker itself rejects the order that broke setup-firewall.
        assert!(check_rule_order("block drop log in quick on bridge100 inet6 all").is_err());
        assert!(check_rule_order("block drop quick in on bridge100 inet6 all").is_err());
        assert!(check_rule_order("pass in quick inet6 on bridge100 all").is_err());
    }

    #[test]
    fn the_inet6_lines_are_byte_identical_to_what_the_mac_parsed() {
        let rules = anchor_rules(Some("bridge100"));
        let lines: Vec<&str> = rules.lines().collect();
        assert!(lines.contains(&"block drop in log quick on bridge100 inet6 all"));
        assert!(lines.contains(&"block drop out log quick on bridge100 inet6 all"));
        assert!(rules.contains(
            "block drop in log quick on bridge100 inet6 all\nblock drop out log quick on bridge100 inet6 all\n"
        ));
    }

    #[test]
    fn the_anchor_blocks_the_subnet_except_the_channel_port() {
        let rules = anchor_rules(Some("bridge100"));
        let lines = rule_lines(&rules);
        assert!(lines[0].starts_with("pass in quick inet proto tcp"));
        assert!(rules.contains("192.168.220.1 port 17332"));
        assert!(
            rules.contains("block drop log quick inet from 192.168.220.0/24 to ! 192.168.220.0/24")
        );
        assert_eq!(inet6_block_iface(&rules).as_deref(), Some("bridge100"));
        assert!(!blocks_inet6(&anchor_rules(None)));
        // A bad name never reaches the rules.
        assert!(!anchor_rules(Some("bridge100 inet6 all\npass all")).contains("pass all"));
    }

    #[test]
    fn comments_and_one_direction_do_not_count_as_the_inet6_block() {
        let commented = "# block drop in log quick on bridge100 inet6 all\n# block drop out log quick on bridge100 inet6 all\n# exeat-inet6-interface: bridge100\n";
        assert_eq!(inet6_block_iface(commented), None);
        let trailing = "pass all # block drop in log quick on bridge100 inet6 all\n";
        assert_eq!(inet6_block_iface(trailing), None);
        let inbound_only = "block drop in log quick on bridge100 inet6 all\n";
        assert_eq!(inet6_block_iface(inbound_only), None);
        let split = "block drop in log quick on bridge100 inet6 all\nblock drop out log quick on bridge101 inet6 all\n";
        assert_eq!(inet6_block_iface(split), None);
        // The old, unparseable order is not accepted as present either.
        let old = "block drop log in quick on bridge100 inet6 all\nblock drop log out quick on bridge100 inet6 all\n";
        assert_eq!(inet6_block_iface(old), None);
    }

    #[test]
    fn pfctl_show_rules_output_is_read() {
        // `pfctl -a exeat -sr` prints ports with `=` and keeps this order.
        let shown = "\
pass in quick inet proto tcp from 192.168.220.0/24 to 192.168.220.1 port = 17332 flags S/SA keep state
block drop log quick inet from 192.168.220.0/24 to 192.168.220.1
block drop log quick inet from 192.168.220.0/24 to ! 192.168.220.0/24
block drop log quick inet6 from fd00:ea71::/64 to any
block drop log quick inet6 from any to fd00:ea71::/64
block drop in log quick on bridge101 inet6 all
block drop out log quick on bridge101 inet6 all
";
        assert_eq!(inet6_block_iface(shown).as_deref(), Some("bridge101"));
        assert!(rules_complete(shown));
    }

    fn ifconfig_with(bridge: &str) -> String {
        format!(
            "en0: flags=8863<UP> mtu 1500\n\tinet 192.168.1.20 netmask 0xffffff00\n{bridge}: flags=8863<UP> mtu 1500\n\tinet 192.168.220.1 netmask 0xffffff00 broadcast 192.168.220.255\n\tinet6 fe80::1%{bridge} prefixlen 64 scopeid 0x15\n"
        )
    }

    fn shown(iface: &str) -> String {
        format!(
            "pass in quick inet proto tcp from 192.168.220.0/24 to 192.168.220.1 port = 17332 flags S/SA keep state\nblock drop log quick inet from 192.168.220.0/24 to 192.168.220.1\nblock drop log quick inet from 192.168.220.0/24 to ! 192.168.220.0/24\nblock drop log quick inet6 from fd00:ea71::/64 to any\nblock drop log quick inet6 from any to fd00:ea71::/64\nblock drop in log quick on {iface} inet6 all\nblock drop out log quick on {iface} inet6 all\n"
        )
    }

    fn loaded(text: &str) -> RulesView<'_> {
        RulesView {
            loaded: Some(text),
            ..RulesView::default()
        }
    }

    #[test]
    fn the_live_bridge_must_match_the_loaded_anchor() {
        let rules = shown("bridge100");
        let check = check_bridge(
            &ifconfig_with("bridge100"),
            &loaded(&rules),
            PfState::Enabled,
            None,
        );
        assert_eq!(check, BridgeCheck::Covered("bridge100".into()));
        assert!(check.ok());
    }

    #[test]
    fn a_renamed_bridge_is_refused_with_both_names() {
        let rules = shown("bridge100");
        let check = check_bridge(
            &ifconfig_with("bridge101"),
            &loaded(&rules),
            PfState::Enabled,
            None,
        );
        assert_eq!(
            check,
            BridgeCheck::Mismatch {
                live: "bridge101".into(),
                protected: "bridge100".into()
            }
        );
        assert!(!check.ok());
        let message = check.message();
        assert!(
            message.contains("the sandbox bridge is now bridge101"),
            "{message}"
        );
        assert!(
            message.contains("the firewall protects bridge100"),
            "{message}"
        );
        assert!(message.contains("sudo exeat setup-firewall"), "{message}");
    }

    #[test]
    fn a_missing_bridge_is_refused() {
        let rules = shown("bridge100");
        let check = check_bridge(
            "en0: flags=8863<UP> mtu 1500\n\tinet 192.168.1.20 netmask 0xffffff00\n",
            &loaded(&rules),
            PfState::Enabled,
            None,
        );
        assert_eq!(
            check,
            BridgeCheck::NoBridge {
                protected: Some("bridge100".into())
            }
        );
        assert!(!check.ok());
        assert!(check.message().contains("bridge100"));
    }

    #[test]
    fn an_unset_marker_or_only_the_ula_rules_is_not_protection() {
        // setup ran before any bridge existed: no interface lines, marker unset.
        let unset = anchor_rules(None);
        assert_eq!(marker_iface(&unset), None);
        let file_only = RulesView {
            anchor_file: Some(&unset),
            ..RulesView::default()
        };
        let check = check_bridge(
            &ifconfig_with("bridge100"),
            &file_only,
            PfState::Enabled,
            None,
        );
        assert_eq!(
            check,
            BridgeCheck::NotLoaded {
                live: Some("bridge100".into())
            }
        );
        assert!(check
            .message()
            .contains("fd00:ea71::/64 rules alone do not protect"));
        // Loaded rules with the fd00 lines and no interface lines are not enough.
        let ula_only: String = shown("bridge100")
            .lines()
            .filter(|line| !line.contains(" on bridge100 "))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(ula_only.contains("fd00:ea71::/64"));
        assert!(!check_bridge(
            &ifconfig_with("bridge100"),
            &loaded(&ula_only),
            PfState::Enabled,
            None
        )
        .ok());
        // A file whose marker disagrees with its rule lines is not trusted.
        let edited = anchor_rules(Some("bridge100")).replace(
            "# exeat-inet6-interface: bridge100",
            "# exeat-inet6-interface: unset",
        );
        assert_eq!(
            protected_iface(&RulesView {
                anchor_file: Some(&edited),
                ..RulesView::default()
            }),
            None
        );
        let good = anchor_rules(Some("bridge100"));
        assert_eq!(marker_iface(&good).as_deref(), Some("bridge100"));
        assert_eq!(
            protected_iface(&RulesView {
                anchor_file: Some(&good),
                ..RulesView::default()
            })
            .as_deref(),
            Some("bridge100")
        );
    }

    #[test]
    fn a_disabled_or_unconfirmed_pf_is_refused() {
        let rules = shown("bridge100");
        let ifconfig = ifconfig_with("bridge100");
        assert_eq!(
            check_bridge(&ifconfig, &loaded(&rules), PfState::Disabled, Some(true)),
            BridgeCheck::PfDisabled
        );
        // Without root: the status snapshot counts only from this boot.
        let status = format!("active\nboot 1\niface bridge100\n{rules}");
        let view = RulesView {
            status: Some(&status),
            ..RulesView::default()
        };
        assert_eq!(
            check_bridge(&ifconfig, &view, PfState::Unknown, Some(false)),
            BridgeCheck::PfUnconfirmed
        );
        assert_eq!(
            check_bridge(&ifconfig, &view, PfState::Unknown, Some(true)),
            BridgeCheck::Covered("bridge100".into())
        );
    }

    #[test]
    fn loaded_rules_win_over_the_files() {
        let loaded_text = shown("bridge101");
        let status = format!("active\nboot 1\n{}", shown("bridge100"));
        let file = anchor_rules(Some("bridge100"));
        let view = RulesView {
            loaded: Some(&loaded_text),
            status: Some(&status),
            anchor_file: Some(&file),
        };
        assert_eq!(protected_iface(&view).as_deref(), Some("bridge101"));
        // Loaded but flushed (empty) is not covered, whatever the files say.
        let empty = RulesView {
            loaded: Some(""),
            status: Some(&status),
            anchor_file: Some(&file),
        };
        assert_eq!(protected_iface(&empty), None);
    }

    #[test]
    fn pf_status_and_boot_time_parse() {
        assert_eq!(
            parse_pf_status("Status: Enabled for 0 days 00:10:02           Debug: Urgent\n"),
            PfState::Enabled
        );
        assert_eq!(
            parse_pf_status("No ALTQ support in kernel\nStatus: Disabled for 3 days\n"),
            PfState::Disabled
        );
        assert_eq!(
            parse_pf_status("pfctl: /dev/pf: Permission denied"),
            PfState::Unknown
        );
        assert_eq!(
            parse_boot_time("{ sec = 1765390000, usec = 123456 } Wed Dec 10 08:00:00 2026\n"),
            Some(1765390000)
        );
        assert_eq!(parse_boot_time("garbage"), None);
        assert_eq!(
            status_boot("active\nboot 1765390000\niface bridge100\n"),
            Some(1765390000)
        );
    }

    fn report(state: PfState, same_boot: Option<bool>) -> PfReport {
        PfReport {
            anchor_file: true,
            loaded_complete: None,
            status_complete: true,
            state,
            same_boot,
            iface: Some("bridge100".into()),
        }
    }

    #[test]
    fn a_disabled_pf_or_a_reboot_is_not_active() {
        assert!(report(PfState::Enabled, None).active());
        assert!(!report(PfState::Disabled, Some(true)).active());
        assert!(report(PfState::Unknown, Some(true)).active());
        assert!(!report(PfState::Unknown, Some(false)).active());
        assert!(!report(PfState::Unknown, None).active());
        assert!(report(PfState::Disabled, Some(true))
            .gap()
            .contains("disabled"));
        assert!(report(PfState::Unknown, Some(false))
            .gap()
            .contains("restarted"));
        let mut loaded_without_v6 = report(PfState::Enabled, Some(true));
        loaded_without_v6.loaded_complete = Some(false);
        assert!(!loaded_without_v6.active());
        let mut missing = report(PfState::Enabled, Some(true));
        missing.anchor_file = false;
        assert!(!missing.active());
    }

    const STOCK_PF_CONF: &str = "\
#
# Default PF configuration file.
#
scrub-anchor \"com.apple/*\"
nat-anchor \"com.apple/*\"
rdr-anchor \"com.apple/*\"
dummynet-anchor \"com.apple/*\"
anchor \"com.apple/*\"
load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"
";

    #[test]
    fn the_exeat_anchor_is_evaluated_before_apples_filter_anchor() {
        let merged = merge_pf_conf(STOCK_PF_CONF);
        let lines: Vec<&str> = merged.lines().collect();
        let ours = lines
            .iter()
            .position(|line| *line == PF_CONF_ANCHOR)
            .unwrap();
        let apple = lines
            .iter()
            .position(|line| *line == "anchor \"com.apple/*\"")
            .unwrap();
        let rdr = lines
            .iter()
            .position(|line| line.starts_with("rdr-anchor"))
            .unwrap();
        assert!(rdr < ours && ours < apple, "{merged}");
        assert_eq!(lines.last(), Some(&PF_CONF_LOAD));
        // Idempotent, and an older install that appended both lines moves up.
        assert_eq!(merge_pf_conf(&merged), merged);
        let appended = format!("{STOCK_PF_CONF}{}", pf_conf_lines());
        assert_eq!(merge_pf_conf(&appended), merged);
        assert_eq!(strip_pf_conf(&merged), STOCK_PF_CONF);
        assert_eq!(merge_pf_conf(""), pf_conf_lines());
        // The generated pf.conf lines are well formed.
        assert_eq!(PF_CONF_ANCHOR, "anchor \"exeat\"");
        assert_eq!(
            PF_CONF_LOAD,
            "load anchor \"exeat\" from \"/etc/pf.anchors/exeat\""
        );
    }

    #[test]
    fn a_parse_error_fails_and_a_root_requirement_skips() {
        assert_eq!(classify_parse(true, ""), SyntaxCheck::Ok);
        assert!(matches!(
            classify_parse(false, "/tmp/x:6: syntax error"),
            SyntaxCheck::Failed(err) if err.contains("syntax error")
        ));
        assert!(matches!(
            classify_parse(false, "pfctl: /dev/pf: Permission denied"),
            SyntaxCheck::Skipped(_)
        ));
    }

    #[test]
    fn private_temp_files_are_0600_and_removed() {
        let file = PrivateTemp::write("exeat-pf-test", "pass all\n").unwrap();
        let path = file.path().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn the_bridge_is_the_interface_that_holds_the_gateway() {
        let sample = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
	inet6 fe80::1%en0 prefixlen 64 scopeid 0x4
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
bridge101: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.220.1 netmask 0xffffff00 broadcast 192.168.220.255
	inet6 fe80::abcd:1%bridge101 prefixlen 64 scopeid 0x15
	inet6 fd00:ea71::1 prefixlen 64
";
        assert_eq!(
            parse_bridge_interface(sample, "192.168.220.1").as_deref(),
            Some("bridge101")
        );
        assert_eq!(
            link_locals(sample, "bridge101"),
            vec!["fe80::abcd:1".to_string()]
        );
        assert_eq!(
            ula_addresses(sample, "bridge101"),
            vec!["fd00:ea71::1".to_string()]
        );
    }
}
