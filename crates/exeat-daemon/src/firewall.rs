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

/// A dropped packet worth one audit line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub src: String,
    pub dst: String,
    /// Destination port, or `-` for ICMP and other portless packets.
    pub port: String,
}

impl Dropped {
    fn key(&self) -> String {
        format!("{}>{}:{}", self.src, self.dst, self.port)
    }

    fn reason(&self) -> String {
        format!(
            "firewall dropped {} -> {}:{}",
            self.src, self.dst, self.port
        )
    }
}

/// An iptables LOG line from one of exeat's own rules. Other LOG rules on
/// the host (ufw, firewalld) also print SRC= and DST=, so the prefix is
/// required.
pub fn parse_drop_line(line: &str) -> Option<Dropped> {
    let rest = line.split("exeat-drop:").nth(1)?;
    Some(Dropped {
        src: field(rest, "SRC=")?,
        dst: field(rest, "DST=")?,
        port: field(rest, "DPT=").unwrap_or_else(|| "-".into()),
    })
}

fn field(line: &str, key: &str) -> Option<String> {
    let rest = line.split(key).nth(1)?;
    let value = rest
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(':');
    (!value.is_empty()).then(|| value.to_string())
}

/// One line of `tcpdump -n -e -l -i pflog0`, kept only when an exeat rule
/// logged it. With `-e` the header names the ruleset:
/// `rule 2.exeat.5/0(match): block in on bridge101: 192.168.220.2.40000 > 192.168.220.1.80: Flags [S]`.
/// A header without a ruleset still counts when the source is the sandbox
/// subnet, since only the exeat anchor logs that traffic.
pub fn parse_pflog_line(line: &str) -> Option<Dropped> {
    let (header, packet) = line.split_once("): ")?;
    if !header.contains("rule ") {
        return None;
    }
    let packet = packet.split_once(": ").map_or(packet, |(_, rest)| rest);
    let (left, right) = packet.split_once(" > ")?;
    let src = left.split_whitespace().last()?;
    let dst = right.split(": ").next()?.split_whitespace().next()?;
    let (src_host, _) = split_endpoint(src);
    let (dst_host, port) = split_endpoint(dst);
    let ours = header.contains(".exeat.") || in_sandbox_subnet(&src_host);
    ours.then_some(Dropped {
        src: src_host,
        dst: dst_host,
        port,
    })
}

fn in_sandbox_subnet(addr: &str) -> bool {
    let prefix = crate::pf::GATEWAY
        .rsplit_once('.')
        .map(|(net, _)| net)
        .unwrap_or("");
    addr.rsplit_once('.').map(|(net, _)| net) == Some(prefix)
}

/// tcpdump writes `host.port` for IPv4 and IPv6 alike, and just `host`
/// when there is no port. IPv4 has four dots with a port, three without.
fn split_endpoint(addr: &str) -> (String, String) {
    let addr = addr.trim_end_matches(',');
    let has_port = if addr.contains(':') {
        addr.contains('.')
    } else {
        addr.matches('.').count() == 4
    };
    match addr.rsplit_once('.') {
        Some((host, port)) if has_port && port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.to_string())
        }
        _ => (addr.to_string(), "-".into()),
    }
}

/// Where kernel drop lines come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropSource {
    /// macOS pf with the exeat anchor: `tcpdump -i pflog0` as root.
    Pflog,
    /// Linux iptables LOG lines: `dmesg -W`.
    Kmsg,
}

/// The followers started by [`spawn_drop_audit`]. `stop` (or drop) sends
/// SIGTERM. With sudo in front, sudo relays it to tcpdump or dmesg; a
/// SIGKILL to sudo would leave the root child running.
pub struct DropAudit {
    pids: Vec<u32>,
}

impl DropAudit {
    pub fn stop(&mut self) {
        for pid in self.pids.drain(..) {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

impl Drop for DropAudit {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The command for a follower, or None when it would need a password.
/// `sudo -n -l <cmd>` answers without prompting, so a follower is never
/// started that could hang on a password or print a prompt.
fn follower_command(argv: &[&str]) -> Option<Command> {
    if is_root() {
        let mut cmd = Command::new(argv[0]);
        cmd.args(&argv[1..]);
        return Some(cmd);
    }
    let allowed = Command::new("sudo")
        .arg("-n")
        .arg("-l")
        .args(argv)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !allowed {
        return None;
    }
    let mut cmd = Command::new("sudo");
    cmd.arg("-n").args(argv);
    Some(cmd)
}

pub fn drop_source_argv(source: DropSource) -> &'static [&'static str] {
    match source {
        DropSource::Pflog => &["/usr/sbin/tcpdump", "-n", "-e", "-l", "-i", "pflog0"],
        DropSource::Kmsg => &["dmesg", "-W"],
    }
}

/// Copy kernel drops into the audit log, one line per source, destination,
/// and port per 30 seconds. Returns None, and starts nothing, when the
/// follower needs a password. Kmsg on Linux can run `dmesg` unprivileged
/// when `kernel.dmesg_restrict` is 0.
pub fn spawn_drop_audit(
    ctx: std::sync::Arc<crate::state::Shared>,
    source: DropSource,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Option<DropAudit> {
    let argv = drop_source_argv(source);
    let mut cmd = if source == DropSource::Kmsg && !is_root() && dmesg_readable() {
        let mut cmd = Command::new(argv[0]);
        cmd.args(&argv[1..]);
        cmd
    } else {
        follower_command(argv)?
    };
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let pid = child.id();
    std::thread::spawn(move || {
        let reader = std::io::BufReader::new(stdout);
        for line in std::io::BufRead::lines(reader) {
            if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let Ok(line) = line else { break };
            let dropped = match source {
                DropSource::Pflog => parse_pflog_line(&line),
                DropSource::Kmsg => parse_drop_line(&line),
            };
            if let Some(dropped) = dropped {
                ctx.audit_edge(
                    "firewall",
                    &dropped.key(),
                    &dropped.dst,
                    dropped.reason(),
                    ctx.sandbox_for_ip(&dropped.src),
                );
            }
        }
        let _ = child.wait();
    });
    Some(DropAudit { pids: vec![pid] })
}

fn dmesg_readable() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/dmesg_restrict")
        .map(|text| text.trim() == "0")
        .unwrap_or(false)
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
    use super::*;

    #[test]
    fn a_kernel_drop_line_becomes_an_audit_target() {
        let line = "[12.3] exeat-drop: IN=br OUT= SRC=172.21.0.2 DST=1.1.1.1 LEN=60 PROTO=TCP SPT=1 DPT=443";
        assert_eq!(
            parse_drop_line(line),
            Some(Dropped {
                src: "172.21.0.2".into(),
                dst: "1.1.1.1".into(),
                port: "443".into()
            })
        );
        let icmp = "exeat-drop: IN=br SRC=172.21.0.2 DST=1.1.1.1 PROTO=ICMP TYPE=8";
        assert_eq!(parse_drop_line(icmp).unwrap().port, "-");
        // Another tool's LOG rule is not ours.
        assert_eq!(
            parse_drop_line("[UFW BLOCK] IN=eth0 SRC=10.0.0.5 DST=10.0.0.1 DPT=22"),
            None
        );
    }

    #[test]
    fn pflog_lines_from_the_exeat_anchor_become_drops() {
        let v4 = "12:00:00.000000 rule 2.exeat.5/0(match): block in on bridge101: 192.168.220.2.40000 > 192.168.220.1.18081: Flags [S], seq 1, win 64240, length 0";
        assert_eq!(
            parse_pflog_line(v4),
            Some(Dropped {
                src: "192.168.220.2".into(),
                dst: "192.168.220.1".into(),
                port: "18081".into()
            })
        );
        let v6 = "12:00:00.000000 rule 2.exeat.6/0(match): block in on bridge101: fe80::1c2b:3cff:fe4d:5e6f.51000 > fe80::1.22: Flags [S], seq 1, length 0";
        assert_eq!(
            parse_pflog_line(v6),
            Some(Dropped {
                src: "fe80::1c2b:3cff:fe4d:5e6f".into(),
                dst: "fe80::1".into(),
                port: "22".into()
            })
        );
        let icmp6 = "12:00:00.000000 rule 2.exeat.6/0(match): block in on bridge101: fe80::2 > ff02::2: ICMP6, router solicitation, length 16";
        assert_eq!(
            parse_pflog_line(icmp6),
            Some(Dropped {
                src: "fe80::2".into(),
                dst: "ff02::2".into(),
                port: "-".into()
            })
        );
        let ping = "12:00:00.000000 rule 2.exeat.1/0(match): block in on bridge101: 192.168.220.2 > 192.168.220.1: ICMP echo request, id 1, seq 1, length 64";
        assert_eq!(parse_pflog_line(ping).unwrap().port, "-");
        assert_eq!(parse_pflog_line(ping).unwrap().dst, "192.168.220.1");
        // A block from some other ruleset, from another subnet, is not ours.
        let other = "12:00:00.000000 rule 0.com.apple.4/0(match): block in on en0: 10.0.0.5.5353 > 224.0.0.251.5353: UDP, length 40";
        assert_eq!(parse_pflog_line(other), None);
        assert_eq!(parse_pflog_line("tcpdump: listening on pflog0"), None);
    }

    /// macOS 27.2.1 ships tcpdump 4.99.1 (Apple version 161). Its pflog
    /// printer, read from the strings in /usr/sbin/tcpdump, writes
    /// `rule %u.%s.%u/` + `0(match)` + `: %s %s on ` + ifname + `: ` when
    /// `-e` is given, then the IPv4 or IPv6 packet. A ruleset-less header
    /// is `rule %u/`. Some builds put the protocol (`IP`, `IP6`) first.
    #[test]
    fn pflog_lines_in_the_macos_27_tcpdump_format() {
        let gateway = "13:01:22.418903 rule 0.exeat.1/0(match): block in on bridge100: 192.168.220.3.49152 > 192.168.220.1.18081: Flags [S], seq 3735928559, win 64240, options [mss 1460,sackOK,TS val 1 ecr 0,nop,wscale 7], length 0";
        assert_eq!(
            parse_pflog_line(gateway),
            Some(Dropped {
                src: "192.168.220.3".into(),
                dst: "192.168.220.1".into(),
                port: "18081".into()
            })
        );
        let with_proto = "13:01:22.418903 rule 0.exeat.1/0(match): block in on bridge100: IP 192.168.220.3.49153 > 192.168.220.1.5000: Flags [S], seq 1, length 0";
        assert_eq!(parse_pflog_line(with_proto).unwrap().port, "5000");
        let fe80 = "13:01:23.001200 rule 0.exeat.3/0(match): block in on bridge100: IP6 fe80::a8b1:2ff:fe3c:4d5e.49154 > fe80::1c:42ff:fe00:6401.18081: Flags [S], seq 1, win 64800, length 0";
        assert_eq!(
            parse_pflog_line(fe80),
            Some(Dropped {
                src: "fe80::a8b1:2ff:fe3c:4d5e".into(),
                dst: "fe80::1c:42ff:fe00:6401".into(),
                port: "18081".into()
            })
        );
        let out = "13:01:24.000001 rule 0.exeat.4/0(match): block out on bridge100: fe80::1 > ff02::1: ICMP6, router advertisement, length 64";
        assert_eq!(parse_pflog_line(out).unwrap().dst, "ff02::1");
        let forward = "13:01:25.5 rule 0.exeat.2/0(match): block in on bridge100: 192.168.220.3.40000 > 1.1.1.1.80: Flags [S], seq 1, length 0";
        assert_eq!(parse_pflog_line(forward).unwrap().dst, "1.1.1.1");
        let no_ruleset = "13:01:26.0 rule 7/0(match): block in on bridge100: 192.168.220.3.40001 > 192.168.220.1.80: Flags [S], seq 1, length 0";
        assert_eq!(parse_pflog_line(no_ruleset).unwrap().port, "80");
        assert_eq!(
            parse_pflog_line("tcpdump: pflog0: No such device exists"),
            None
        );
    }

    #[test]
    fn followers_are_root_commands_with_absolute_paths() {
        assert_eq!(drop_source_argv(DropSource::Pflog)[0], "/usr/sbin/tcpdump");
        assert!(drop_source_argv(DropSource::Pflog).contains(&"-e"));
        assert_eq!(drop_source_argv(DropSource::Kmsg), &["dmesg", "-W"]);
    }
}
