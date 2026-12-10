//! macOS pf anchor that brings Apple container up to the Docker lockdown.
//!
//! `sudo exeat setup-firewall` writes `/etc/pf.anchors/exeat` and loads it.
//! Without that anchor, auto-selection does not pick Apple container.

use anyhow::{anyhow, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ANCHOR: &str = "exeat";
pub const SUBNET: &str = "192.168.220.0/24";
pub const GATEWAY: &str = "192.168.220.1";
pub const CHANNEL_PORT: u16 = 17332;
pub const V6_PREFIX: &str = "fd00:ea71::/64";
pub const ANCHOR_PATH: &str = "/etc/pf.anchors/exeat";
pub const STATUS_PATH: &str = "/Library/Application Support/exeat/pf.status";

pub fn anchor_rules(iface: Option<&str>) -> String {
    let mut rules = format!(
        "\
# exeat Apple container lockdown. Loaded by `sudo exeat setup-firewall`.
# The pass is first and quick, so the token channel is the only host port.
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

pub fn blocks_inet6(rules: &str) -> bool {
    rules.contains("inet6 all")
        && rules.contains("exeat-inet6-interface:")
        && !rules.contains("exeat-inet6-interface: unset")
}

fn valid_iface(name: &str) -> bool {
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
    let output = Command::new("ifconfig").arg("-a").output().ok()?;
    if !output.status.success() {
        return None;
    }
    parse_bridge_interface(&String::from_utf8_lossy(&output.stdout), gateway)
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
    if fs::read_to_string(ANCHOR_PATH)
        .map(|text| blocks_inet6(&text))
        .unwrap_or(false)
    {
        return true;
    }
    pfctl_anchor_rules()
        .map(|text| text.contains("inet6 all"))
        .unwrap_or(false)
}

pub fn anchor_file_has_subnet() -> bool {
    fs::read_to_string(ANCHOR_PATH)
        .map(|text| text.contains(SUBNET))
        .unwrap_or(false)
}

pub fn pf_conf_lines() -> &'static str {
    "\
anchor \"exeat\"
load anchor \"exeat\" from \"/etc/pf.anchors/exeat\"
"
}

pub fn anchor_installed() -> bool {
    fs::read_to_string(ANCHOR_PATH)
        .map(|text| text.contains(SUBNET) && text.contains(&CHANNEL_PORT.to_string()))
        .unwrap_or(false)
}

/// True when the anchor file is present and pf is either showing the rules
/// or the last `setup-firewall` recorded them as loaded. `pfctl` often
/// refuses a non-root caller; the status file is what doctor can read then.
pub fn anchor_active() -> bool {
    if !anchor_installed() || !inet6_rule_present() {
        return false;
    }
    if let Some(rules) = pfctl_anchor_rules() {
        return rules.contains(SUBNET)
            && rules.contains(&CHANNEL_PORT.to_string())
            && rules.contains("inet6 all");
    }
    fs::read_to_string(STATUS_PATH)
        .map(|text| {
            text.contains("active")
                && text.contains(&CHANNEL_PORT.to_string())
                && text.contains("inet6 all")
        })
        .unwrap_or(false)
}

fn pfctl_anchor_rules() -> Option<String> {
    for bin in ["pfctl", "/sbin/pfctl"] {
        if let Some(text) = pfctl_output(bin, &["-a", ANCHOR, "-sr"]) {
            return Some(text);
        }
        if let Some(text) = pfctl_output("sudo", &["-n", bin, "-a", ANCHOR, "-sr"]) {
            return Some(text);
        }
    }
    None
}

fn pfctl_output(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

pub fn install() -> Result<String> {
    let anchor = Path::new(ANCHOR_PATH);
    if let Some(parent) = anchor.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let iface = bridge_interface(GATEWAY);
    if iface.is_none() {
        eprintln!(
            "exeat: no interface has {GATEWAY} yet. IPv4 rules will load, but the inet6 block needs the bridge. Start a container, then run `sudo exeat setup-firewall` again."
        );
    }
    fs::write(anchor, anchor_rules(iface.as_deref()))
        .with_context(|| format!("write {}", anchor.display()))?;
    let pf_conf = Path::new("/etc/pf.conf");
    let mut conf = fs::read_to_string(pf_conf).unwrap_or_default();
    if !conf.contains("anchor \"exeat\"") {
        if !conf.is_empty() && !conf.ends_with('\n') {
            conf.push('\n');
        }
        conf.push_str(pf_conf_lines());
        fs::write(pf_conf, &conf).context("update /etc/pf.conf")?;
    }
    run_pfctl(&["-f", "/etc/pf.conf"]).context("reload /etc/pf.conf")?;
    run_pfctl(&["-a", ANCHOR, "-f", ANCHOR_PATH]).context("load the exeat anchor")?;
    run_pfctl(&["-E"]).ok();
    let shown = pfctl_anchor_rules().unwrap_or_default();
    if !shown.contains(SUBNET) {
        return Err(anyhow!(
            "pf loaded the anchor file but `pfctl -a exeat -sr` does not show {SUBNET}"
        ));
    }
    if !blocks_inet6(&fs::read_to_string(anchor).unwrap_or_default())
        && !shown.contains("inet6 all")
    {
        return Err(anyhow!(
            "the anchor has no inet6 block on the sandbox bridge. Link-local fe80 can still reach the Mac. Start a container so {GATEWAY} exists, then run `sudo exeat setup-firewall` again."
        ));
    }
    let status_path = PathBuf::from(STATUS_PATH);
    if let Some(parent) = status_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        &status_path,
        format!("active\nport {CHANNEL_PORT}\nsubnet {SUBNET}\n{shown}"),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&status_path, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(anchor, fs::Permissions::from_mode(0o644));
    }
    Ok(format!(
        "pf anchor \"{ANCHOR}\" is active on {}. It allows {SUBNET} to reach {GATEWAY}:{CHANNEL_PORT} only, blocks other host ports and forwarding, and blocks all inet6 on that bridge.",
        iface.unwrap_or_else(|| "the sandbox bridge".into())
    ))
}

/// After a container attaches, the bridge exists and this can name it.
/// A non-root daemon tries `sudo -n` and does not fail the session if that is refused.
pub fn try_refresh(gateway: &str) -> Result<String> {
    let iface = bridge_interface(gateway).ok_or_else(|| anyhow!("no interface has {gateway}"))?;
    let rules = anchor_rules(Some(&iface));
    let tmp = std::env::temp_dir().join("exeat-pf-anchor");
    fs::write(&tmp, &rules)?;
    if fs::write(ANCHOR_PATH, &rules).is_ok()
        && run_pfctl(&["-a", ANCHOR, "-f", ANCHOR_PATH]).is_ok()
    {
        return Ok(iface);
    }
    let script = format!(
        "cp '{}' '{}' && '{}' -a {} -f '{}'",
        tmp.display(),
        ANCHOR_PATH,
        pfctl_bin(),
        ANCHOR,
        ANCHOR_PATH
    );
    let output = Command::new("sudo")
        .args(["-n", "sh", "-c", &script])
        .output()
        .context("sudo -n pfctl")?;
    if output.status.success() && inet6_rule_present() {
        Ok(iface)
    } else {
        Err(anyhow!(
            "could not reload the anchor for {iface}. Run `sudo exeat setup-firewall` so link-local IPv6 on the bridge is blocked."
        ))
    }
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
        let cleaned: String = conf
            .lines()
            .filter(|line| {
                !line.contains("anchor \"exeat\"") && !line.contains("/etc/pf.anchors/exeat")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut cleaned = cleaned;
        if !cleaned.is_empty() && !cleaned.ends_with('\n') {
            cleaned.push('\n');
        }
        fs::write(pf_conf, cleaned).context("update /etc/pf.conf")?;
        let _ = run_pfctl(&["-f", "/etc/pf.conf"]);
    }
    let _ = fs::remove_file(ANCHOR_PATH);
    let _ = fs::remove_file(STATUS_PATH);
    Ok("removed the exeat pf anchor".into())
}

fn run_pfctl(args: &[&str]) -> Result<String> {
    let output = Command::new(pfctl_bin())
        .args(args)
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
    fn the_anchor_blocks_the_subnet_except_the_channel_port() {
        let rules = anchor_rules(Some("bridge100"));
        assert!(rules.contains("pass in quick inet proto tcp"));
        assert!(rules.contains("192.168.220.1 port 17332"));
        assert!(
            rules.contains("block drop log quick inet from 192.168.220.0/24 to ! 192.168.220.0/24")
        );
        assert!(rules.contains("on bridge100 inet6 all"));
        assert!(blocks_inet6(&rules));
        assert!(!blocks_inet6(&anchor_rules(None)));
    }

    #[test]
    fn the_bridge_is_the_interface_that_holds_the_gateway() {
        let sample = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
	inet6 fe80::1%en0 prefixlen 64 scopeid 0x4
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.220.1 netmask 0xffffff00 broadcast 192.168.220.255
	inet6 fe80::abcd:1%bridge100 prefixlen 64 scopeid 0x15
	inet6 fd00:ea71::1 prefixlen 64
";
        assert_eq!(
            parse_bridge_interface(sample, "192.168.220.1").as_deref(),
            Some("bridge100")
        );
        assert_eq!(
            link_locals(sample, "bridge100"),
            vec!["fe80::abcd:1".to_string()]
        );
        assert_eq!(
            ula_addresses(sample, "bridge100"),
            vec!["fd00:ea71::1".to_string()]
        );
    }
}
