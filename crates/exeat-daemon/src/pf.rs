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

pub fn anchor_rules() -> String {
    format!(
        "\
# exeat Apple container lockdown. Loaded by `sudo exeat setup-firewall`.
# The pass is first and quick, so the token channel is the only host port.
pass in quick inet proto tcp from {SUBNET} to {GATEWAY} port {CHANNEL_PORT} flags S/SA keep state
block drop quick inet from {SUBNET} to {GATEWAY}
block drop quick inet from {SUBNET} to ! {SUBNET}
block drop quick inet6 from {V6_PREFIX} to any
block drop quick inet6 from any to {V6_PREFIX}
block drop quick inet6 from fe80::/10 to {V6_PREFIX}
"
    )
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
    if !anchor_installed() {
        return false;
    }
    if let Some(rules) = pfctl_anchor_rules() {
        return rules.contains(SUBNET) && rules.contains(&CHANNEL_PORT.to_string());
    }
    fs::read_to_string(STATUS_PATH)
        .map(|text| text.contains("active") && text.contains(&CHANNEL_PORT.to_string()))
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
    fs::write(anchor, anchor_rules()).with_context(|| format!("write {}", anchor.display()))?;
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
        "pf anchor \"{ANCHOR}\" is active. It allows {SUBNET} to reach {GATEWAY}:{CHANNEL_PORT} only, blocks other host ports, blocks forwarding off that subnet, and blocks {V6_PREFIX}."
    ))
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
    let bin = if Path::new("/sbin/pfctl").exists() {
        "/sbin/pfctl"
    } else {
        "pfctl"
    };
    let output = Command::new(bin).args(args).output().context("run pfctl")?;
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
        let rules = anchor_rules();
        assert!(rules.contains("pass in quick inet proto tcp"));
        assert!(rules.contains("192.168.220.1 port 17332"));
        assert!(rules.contains("block drop quick inet from 192.168.220.0/24 to ! 192.168.220.0/24"));
        assert!(rules.contains("fd00:ea71::/64"));
        assert!(rules.contains("block drop quick inet from 192.168.220.0/24 to 192.168.220.1"));
        assert!(rules.contains("fe80::/10"));
    }
}
