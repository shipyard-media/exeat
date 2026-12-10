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
    /// Drop packets from the sandbox subnet except the ones between the agent
    /// and the forwarder. Container-to-container traffic on a Docker bridge
    /// still traverses DOCKER-USER when bridge netfilter is on, so a blanket
    /// drop would also drop the agent-to-forwarder path and the forwarder's
    /// replies (its address is inside the subnet). The forwarder is the only
    /// host the agent may talk to. Traffic to the bridge gateway is dropped
    /// on both INPUT and DOCKER-USER.
    pub fn isolate_subnet(subnet: &str, proxy_ip: &str, tag: &str) -> Result<Self> {
        let bin = iptables_bin();
        let mut fw = Self {
            bin,
            use_sudo: !is_root(),
            deletes: Vec::new(),
        };
        let comment = tag.to_string();
        fw.insert(
            "filter",
            "INPUT",
            &[
                "-s",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ],
        )?;
        fw.ensure_docker_user()?;
        // Insert the drop first. Each later insert lands at the head, so the
        // accepts end up above it.
        fw.insert(
            "filter",
            "DOCKER-USER",
            &[
                "-s",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ],
        )?;
        fw.insert(
            "filter",
            "DOCKER-USER",
            &[
                "-s",
                proxy_ip,
                "-d",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "ACCEPT",
            ],
        )?;
        fw.insert(
            "filter",
            "DOCKER-USER",
            &[
                "-s",
                subnet,
                "-d",
                proxy_ip,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "ACCEPT",
            ],
        )?;
        Ok(fw)
    }

    pub fn install(
        subnet: &str,
        gateway: &str,
        proxy_port: u16,
        control_port: u16,
        dns_port: u16,
        redirect_dns: bool,
        tag: &str,
    ) -> Result<Self> {
        let bin = iptables_bin();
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
            &[
                "-s",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ],
        )?;
        fw.allow_tcp("INPUT", subnet, gateway, &proxy, &comment)?;
        fw.allow_tcp("INPUT", subnet, gateway, &control, &comment)?;
        fw.insert(
            "filter",
            "INPUT",
            &[
                "-s",
                subnet,
                "-d",
                gateway,
                "-p",
                "udp",
                "--dport",
                &dns,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "ACCEPT",
            ],
        )?;
        fw.ensure_docker_user()?;
        fw.insert(
            "filter",
            "DOCKER-USER",
            &[
                "-s",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ],
        )?;
        fw.allow_tcp("DOCKER-USER", subnet, gateway, &proxy, &comment)?;
        fw.allow_tcp("DOCKER-USER", subnet, gateway, &control, &comment)?;
        if redirect_dns {
            fw.insert(
                "nat",
                "PREROUTING",
                &[
                    "-s",
                    subnet,
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-m",
                    "comment",
                    "--comment",
                    &comment,
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    &dns,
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
                "-s",
                subnet,
                "-d",
                gateway,
                "-p",
                "tcp",
                "--dport",
                port,
                "-m",
                "comment",
                "--comment",
                comment,
                "-j",
                "ACCEPT",
            ],
        )
    }

    fn ensure_docker_user(&mut self) -> Result<()> {
        let _ = self.run(&["-t", "filter", "-N", "DOCKER-USER"]);
        if self
            .run(&["-t", "filter", "-C", "FORWARD", "-j", "DOCKER-USER"])
            .is_err()
        {
            self.run(&["-t", "filter", "-I", "FORWARD", "1", "-j", "DOCKER-USER"])
                .context("link DOCKER-USER into FORWARD")?;
        }
        Ok(())
    }

    fn insert(&mut self, table: &str, chain: &str, spec: &[&str]) -> Result<()> {
        self.insert_raw(table, chain, spec)?;
        if spec.len() >= 2 && spec[spec.len() - 2] == "-j" && spec[spec.len() - 1] == "DROP" {
            let mut logged = spec[..spec.len() - 2].to_vec();
            logged.extend_from_slice(&[
                "-j",
                "LOG",
                "--log-prefix",
                "exeat-drop: ",
                "--log-level",
                "4",
            ]);
            if self.insert_raw(table, chain, &logged).is_err() {
                eprintln!("exeat: iptables LOG is unavailable; drops stay enforced and are not copied to the audit");
            }
        }
        Ok(())
    }

    fn insert_raw(&mut self, table: &str, chain: &str, spec: &[&str]) -> Result<()> {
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

fn iptables_bin() -> String {
    if Path::new("/usr/sbin/iptables").exists() {
        "/usr/sbin/iptables".to_string()
    } else {
        "iptables".to_string()
    }
}

pub fn parse_drop_line(line: &str) -> Option<(String, String, String)> {
    if !line.contains("exeat-drop:")
        && !line.contains("pflog")
        && !line.contains("rule ")
        && !line.contains("SRC=")
        && !line.contains(" > ")
    {
        return None;
    }
    if line.contains("SRC=") && line.contains("DST=") {
        let src = field(line, "SRC=")?;
        let dst = field(line, "DST=")?;
        let port = field(line, "DPT=").unwrap_or_else(|| "-".into());
        return Some((src, dst, port));
    }
    None
}

fn follow_pflog(
    audit: std::sync::Arc<crate::auditlog::AuditLog>,
    session: String,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let Ok(mut child) = Command::new("sudo")
        .args(["-n", "tcpdump", "-n", "-l", "-i", "pflog0"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };
    let Some(stdout) = child.stdout.take() else {
        return;
    };
    let reader = std::io::BufReader::new(stdout);
    for line in std::io::BufRead::lines(reader) {
        if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let Ok(line) = line else { break };
        if let Some((src, dst, port)) = parse_pflog_line(&line) {
            let mut event = exeat_core::AuditEvent::new(
                &session,
                "deny",
                format!("firewall dropped {src} -> {dst}:{port}"),
                "firewall",
            );
            event.host = Some(dst);
            audit.record(&event);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn field(line: &str, key: &str) -> Option<String> {
    let rest = line.split(key).nth(1)?;
    Some(
        rest.split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches(':')
            .to_string(),
    )
}

pub fn parse_pflog_line(line: &str) -> Option<(String, String, String)> {
    let arrow = line.split(" > ").nth(1)?;
    let dst = arrow.split(':').next()?.trim();
    let src = line.split(" > ").next()?.split_whitespace().last()?.trim();
    let (dst_host, dst_port) = split_host_port(dst)?;
    let (src_host, _) = split_host_port(src).unwrap_or((src.to_string(), "-".into()));
    Some((src_host, dst_host, dst_port))
}

fn split_host_port(addr: &str) -> Option<(String, String)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_string(), port.to_string()));
    }
    let (host, port) = addr.rsplit_once('.')?;
    if port.chars().all(|c| c.is_ascii_digit()) {
        Some((host.to_string(), port.to_string()))
    } else {
        None
    }
}

pub fn spawn_drop_audit(
    audit: std::sync::Arc<crate::auditlog::AuditLog>,
    session: String,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let audit_pf = std::sync::Arc::clone(&audit);
    let session_pf = session.clone();
    let shutdown_pf = std::sync::Arc::clone(&shutdown);
    std::thread::spawn(move || follow_pflog(audit_pf, session_pf, shutdown_pf));
    std::thread::spawn(move || {
        let mut command = Command::new("dmesg");
        command.args(["-W"]);
        if !is_root() {
            let mut sudo = Command::new("sudo");
            sudo.arg("-n").arg("dmesg").arg("-W");
            command = sudo;
        }
        let Ok(mut child) = command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return;
        };
        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let reader = std::io::BufReader::new(stdout);
        for line in std::io::BufRead::lines(reader) {
            if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let Ok(line) = line else { break };
            if let Some((src, dst, port)) = parse_drop_line(&line) {
                let mut event = exeat_core::AuditEvent::new(
                    &session,
                    "deny",
                    format!("firewall dropped {src} -> {dst}:{port}"),
                    "firewall",
                );
                event.host = Some(dst);
                audit.record(&event);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    });
}

pub fn iptables_present() -> bool {
    Command::new(iptables_bin())
        .arg("-w")
        .arg("2")
        .arg("-V")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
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

/// iptables inside the Docker VM. macOS has no iptables, but Docker Desktop's
/// Linux VM does, and that is where the bridge lives. A short-lived privileged
/// container enters the VM's namespaces and installs the same drop rules the
/// Linux host would. The agent container is never that container.
pub struct VmFirewall {
    docker: crate::backend::docker::DockerBackend,
    bin: String,
    deletes: Vec<Vec<String>>,
}

impl VmFirewall {
    pub fn isolate_subnet(
        docker: crate::backend::docker::DockerBackend,
        subnet: &str,
        proxy_ip: &str,
        tag: &str,
    ) -> Result<Self> {
        for value in [subnet, proxy_ip, tag] {
            if !safe_iptables_token(value) {
                return Err(anyhow!("refusing to pass '{value}' to iptables"));
            }
        }
        ensure_iptables_image(&docker)?;
        let mut fw = Self {
            docker,
            bin: "iptables".into(),
            deletes: Vec::new(),
        };
        let comment = tag.to_string();
        fw.ensure_docker_user()?;
        fw.insert(
            "filter",
            "INPUT",
            &[
                "-s",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ],
        )?;
        fw.insert(
            "filter",
            "DOCKER-USER",
            &[
                "-s",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ],
        )?;
        fw.insert(
            "filter",
            "DOCKER-USER",
            &[
                "-s",
                proxy_ip,
                "-d",
                subnet,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "ACCEPT",
            ],
        )?;
        fw.insert(
            "filter",
            "DOCKER-USER",
            &[
                "-s",
                subnet,
                "-d",
                proxy_ip,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "ACCEPT",
            ],
        )?;
        Ok(fw)
    }

    fn ensure_docker_user(&mut self) -> Result<()> {
        let _ = self.run_strs(&["-t", "filter", "-N", "DOCKER-USER"]);
        if self
            .run_strs(&["-t", "filter", "-C", "FORWARD", "-j", "DOCKER-USER"])
            .is_err()
        {
            self.run_strs(&["-t", "filter", "-I", "FORWARD", "1", "-j", "DOCKER-USER"])
                .context("link DOCKER-USER inside the Docker VM")?;
        }
        Ok(())
    }

    fn run_strs(&self, args: &[&str]) -> Result<()> {
        self.run(
            &args
                .iter()
                .map(|part| (*part).to_string())
                .collect::<Vec<_>>(),
        )
    }

    fn insert(&mut self, table: &str, chain: &str, spec: &[&str]) -> Result<()> {
        self.insert_raw(table, chain, spec)?;
        if spec.len() >= 2 && spec[spec.len() - 2] == "-j" && spec[spec.len() - 1] == "DROP" {
            let mut logged: Vec<String> = spec[..spec.len() - 2]
                .iter()
                .map(|part| (*part).to_string())
                .collect();
            for part in [
                "-j",
                "LOG",
                "--log-prefix",
                "exeat-drop: ",
                "--log-level",
                "4",
            ] {
                logged.push(part.into());
            }
            if self.insert_owned(table, chain, &logged).is_err() {
                eprintln!("exeat: iptables LOG is unavailable; drops stay enforced and are not copied to the audit");
            }
        }
        Ok(())
    }

    fn insert_raw(&mut self, table: &str, chain: &str, spec: &[&str]) -> Result<()> {
        let owned: Vec<String> = spec.iter().map(|part| (*part).to_string()).collect();
        self.insert_owned(table, chain, &owned)
    }

    fn insert_owned(&mut self, table: &str, chain: &str, spec: &[String]) -> Result<()> {
        let mut args = vec![
            "-t".to_string(),
            table.into(),
            "-I".into(),
            chain.into(),
            "1".into(),
        ];
        args.extend(spec.iter().cloned());
        self.run(&args)
            .with_context(|| format!("vm iptables insert {chain}"))?;
        let mut delete = vec!["-t".into(), table.into(), "-D".into(), chain.into()];
        delete.extend(spec.iter().cloned());
        self.deletes.push(delete);
        Ok(())
    }

    fn run(&self, iptables_args: &[String]) -> Result<()> {
        let mut cmd = self.docker.command();
        cmd.args([
            "run",
            "--rm",
            "--privileged",
            "--pid",
            "host",
            "--network",
            "host",
            IPTABLES_IMAGE,
            "nsenter",
            "-t",
            "1",
            "-n",
            "--",
            &self.bin,
            "-w",
            "2",
        ]);
        cmd.args(iptables_args);
        let output = cmd.output().context("run iptables in the Docker VM")?;
        if output.status.success() {
            Ok(())
        } else {
            Err(anyhow!(
                "vm iptables {} failed: {}",
                iptables_args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    fn clear(&mut self) {
        while let Some(args) = self.deletes.pop() {
            let _ = self.run(&args);
        }
    }
}

impl Drop for VmFirewall {
    fn drop(&mut self) {
        self.clear();
    }
}

const IPTABLES_IMAGE: &str = "exeat-iptables:1";
const IPTABLES_DOCKERFILE: &str = "FROM alpine:3.20\nRUN apk add --no-cache iptables\n";

/// The Desktop VM has no iptables binary. This image carries one, and
/// `nsenter -n` (network namespace only) applies it to the VM's netns.
fn ensure_iptables_image(docker: &crate::backend::docker::DockerBackend) -> Result<()> {
    let inspect = docker.output(&["image", "inspect", IPTABLES_IMAGE])?;
    if inspect.status.success() {
        return Ok(());
    }
    let dir = std::env::temp_dir().join("exeat-iptables-src");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("Dockerfile"), IPTABLES_DOCKERFILE)?;
    let build = docker
        .command()
        .args(["build", "-t", IPTABLES_IMAGE])
        .arg(&dir)
        .output()
        .context("build iptables helper image")?;
    if build.status.success() {
        Ok(())
    } else {
        Err(anyhow!(
            "iptables helper image build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        ))
    }
}

fn safe_iptables_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '/' | ':' | '-' | '_'))
}

#[cfg(test)]
mod tests {
    use super::parse_drop_line;

    #[test]
    fn a_kernel_drop_line_becomes_an_audit_target() {
        let line = "exeat-drop: IN=br SRC=192.168.220.2 DST=1.1.1.1 PROTO=TCP SPT=1 DPT=443";
        assert_eq!(
            parse_drop_line(line),
            Some(("192.168.220.2".into(), "1.1.1.1".into(), "443".into()))
        );
        let pf = "rule 1/0(match): block in on bridge100: 192.168.220.2.40000 > 192.168.220.1.18081: Flags [S]";
        assert_eq!(
            super::parse_pflog_line(pf),
            Some((
                "192.168.220.2".into(),
                "192.168.220.1".into(),
                "18081".into()
            ))
        );
    }
}
