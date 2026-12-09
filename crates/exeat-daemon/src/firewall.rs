use anyhow::{anyhow, Context, Result};
use std::path::Path;
use std::process::Command;

/// Host firewall for one sandbox network. Rules are removed on drop.
/// `iptables -w 2` fails instead of waiting forever on the xtables lock.
pub struct Firewall {
    bin: String,
    use_sudo: bool,
    deletes: Vec<Vec<String>>,
}

impl Firewall {
    pub fn install(
        subnet: &str,
        gateway: &str,
        proxy_port: u16,
        control_port: u16,
        dns_port: u16,
        redirect_dns: bool,
        tag: &str,
    ) -> Result<Self> {
        let bin = if Path::new("/usr/sbin/iptables").exists() {
            "/usr/sbin/iptables".to_string()
        } else {
            "iptables".to_string()
        };
        let mut fw = Self {
            bin,
            use_sudo: !is_root(),
            deletes: Vec::new(),
        };
        let comment = tag.to_string();
        let proxy = proxy_port.to_string();
        let control = control_port.to_string();
        let dns = dns_port.to_string();
        // Insert DROP first, then ACCEPTs, so the accepts sit above the drop.
        // Separate rules avoid the multiport match, which this environment's
        // kernel does not provide.
        fw.insert(
            "filter",
            "INPUT",
            &["-s", subnet, "-m", "comment", "--comment", &comment, "-j", "DROP"],
        )?;
        fw.allow_tcp("INPUT", subnet, gateway, &proxy, &comment)?;
        fw.allow_tcp("INPUT", subnet, gateway, &control, &comment)?;
        fw.insert(
            "filter",
            "INPUT",
            &[
                "-s", subnet, "-d", gateway, "-p", "udp", "--dport", &dns, "-m", "comment",
                "--comment", &comment, "-j", "ACCEPT",
            ],
        )?;
        fw.ensure_docker_user()?;
        fw.insert(
            "filter",
            "DOCKER-USER",
            &["-s", subnet, "-m", "comment", "--comment", &comment, "-j", "DROP"],
        )?;
        fw.allow_tcp("DOCKER-USER", subnet, gateway, &proxy, &comment)?;
        fw.allow_tcp("DOCKER-USER", subnet, gateway, &control, &comment)?;
        if redirect_dns {
            fw.insert(
                "nat",
                "PREROUTING",
                &[
                    "-s", subnet, "-p", "udp", "--dport", "53", "-m", "comment", "--comment",
                    &comment, "-j", "REDIRECT", "--to-ports", &dns,
                ],
            )?;
        }
        Ok(fw)
    }

    fn allow_tcp(
        &mut self,
        chain: &str,
        subnet: &str,
        gateway: &str,
        port: &str,
        comment: &str,
    ) -> Result<()> {
        self.insert(
            "filter",
            chain,
            &[
                "-s", subnet, "-d", gateway, "-p", "tcp", "--dport", port, "-m", "comment",
                "--comment", comment, "-j", "ACCEPT",
            ],
        )
    }

    fn ensure_docker_user(&mut self) -> Result<()> {
        let _ = self.run(&["-t", "filter", "-N", "DOCKER-USER"]);
        if self.run(&["-t", "filter", "-C", "FORWARD", "-j", "DOCKER-USER"]).is_err() {
            self.run(&["-t", "filter", "-I", "FORWARD", "1", "-j", "DOCKER-USER"])
                .context("link DOCKER-USER into FORWARD")?;
        }
        Ok(())
    }

    fn insert(&mut self, table: &str, chain: &str, spec: &[&str]) -> Result<()> {
        let mut args = vec!["-t", table, "-I", chain, "1"];
        args.extend_from_slice(spec);
        self.run(&args)
            .with_context(|| format!("iptables insert {chain}: {}", spec.join(" ")))?;
        let mut delete = vec!["-t".into(), table.into(), "-D".into(), chain.into()];
        delete.extend(spec.iter().map(|part| (*part).to_string()));
        self.deletes.push(delete);
        Ok(())
    }

    fn run(&self, args: &[&str]) -> Result<()> {
        let mut cmd = if self.use_sudo {
            let mut cmd = Command::new("sudo");
            cmd.arg("-n").arg(&self.bin);
            cmd
        } else {
            Command::new(&self.bin)
        };
        let output = cmd
            .arg("-w")
            .arg("2")
            .args(args)
            .output()
            .with_context(|| format!("spawn {}", self.bin))?;
        if output.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&output.stderr);
            Err(anyhow!(
                "iptables {} failed: {}",
                args.join(" "),
                err.trim()
            ))
        }
    }

    pub fn remove(mut self) {
        self.clear();
    }

    fn clear(&mut self) {
        while let Some(args) = self.deletes.pop() {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = self.run(&refs);
        }
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        self.clear();
    }
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim() == "0")
        .unwrap_or(false)
}
