use super::{Backend, Mount, NetworkInfo, SandboxSpec};
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Clone)]
pub struct DockerBackend {
    bin: String,
    sudo: bool,
}

impl DockerBackend {
    pub fn detect() -> Self {
        if command_ok("docker", &["info"]) {
            Self {
                bin: "docker".into(),
                sudo: false,
            }
        } else if command_ok("sudo", &["-n", "docker", "info"]) {
            Self {
                bin: "docker".into(),
                sudo: true,
            }
        } else if command_ok("podman", &["info"]) {
            Self {
                bin: "podman".into(),
                sudo: false,
            }
        } else {
            Self {
                bin: "docker".into(),
                sudo: true,
            }
        }
    }

    pub(crate) fn command(&self) -> Command {
        if self.sudo {
            let mut cmd = Command::new("sudo");
            cmd.arg("-n").arg(&self.bin);
            cmd
        } else {
            Command::new(&self.bin)
        }
    }
}

impl DockerBackend {
    pub(crate) fn output(&self, args: &[&str]) -> Result<std::process::Output> {
        self.command().args(args).output().context("docker command")
    }

    pub(crate) fn operating_system(&self) -> String {
        self.output(&["info", "--format", "{{.OperatingSystem}}"])
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .unwrap_or_default()
    }

    pub(crate) fn create_internal_network(&self, name: &str) -> Result<NetworkInfo> {
        self.create_network(name, true)
    }

    pub(crate) fn create_egress_network(&self, name: &str) -> Result<NetworkInfo> {
        self.create_network(name, false)
    }

    fn create_network(&self, name: &str, internal: bool) -> Result<NetworkInfo> {
        let _ = self.command().args(["network", "rm", name]).output();
        let mut args = vec!["network", "create", "--ipv6=false"];
        if internal {
            args.push("--internal");
        }
        args.push(name);
        let create = self
            .command()
            .args(&args)
            .output()
            .context("create network")?;
        if !create.status.success() {
            return Err(anyhow!(
                "network create failed: {}\nIs the container engine running? `exeat doctor` prints what to fix.",
                String::from_utf8_lossy(&create.stderr).trim()
            ));
        }
        self.inspect_network(name)
    }

    pub(crate) fn inspect_network(&self, name: &str) -> Result<NetworkInfo> {
        let inspect = self
            .command()
            .args(["network", "inspect", name, "-f", "{{json .IPAM.Config}}"])
            .output()
            .context("inspect network")?;
        if !inspect.status.success() {
            return Err(anyhow!(
                "network inspect failed: {}",
                String::from_utf8_lossy(&inspect.stderr)
            ));
        }
        let value: Value = serde_json::from_str(String::from_utf8_lossy(&inspect.stdout).trim())
            .context("parse network inspect")?;
        let config = value
            .as_array()
            .and_then(|items| items.first())
            .ok_or_else(|| anyhow!("network has no IPAM config"))?;
        Ok(NetworkInfo {
            name: name.into(),
            subnet: config
                .get("Subnet")
                .and_then(|item| item.as_str())
                .ok_or_else(|| anyhow!("network subnet missing"))?
                .to_string(),
            gateway: config
                .get("Gateway")
                .and_then(|item| item.as_str())
                .ok_or_else(|| anyhow!("network gateway missing"))?
                .to_string(),
        })
    }

    pub(crate) fn inspect_ipv4(&self, id: &str, network: &str) -> Result<String> {
        let inspect = self
            .command()
            .args(["inspect", id, "-f", "{{json .NetworkSettings.Networks}}"])
            .output()
            .context("inspect container networks")?;
        if !inspect.status.success() {
            return Err(anyhow!(
                "container inspect failed: {}",
                String::from_utf8_lossy(&inspect.stderr)
            ));
        }
        let value: Value = serde_json::from_str(String::from_utf8_lossy(&inspect.stdout).trim())
            .context("parse container networks")?;
        value
            .get(network)
            .and_then(|net| net.get("IPAddress"))
            .and_then(|ip| ip.as_str())
            .filter(|ip| !ip.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("container {id} has no IPv4 on {network}"))
    }
}

impl Backend for DockerBackend {
    fn name(&self) -> &str {
        &self.bin
    }

    fn tested(&self) -> bool {
        self.bin == "docker"
    }

    fn ensure_network(&self, name: &str) -> Result<NetworkInfo> {
        let _ = self.command().args(["network", "rm", name]).output();
        let create = self
            .command()
            .args(["network", "create", "--ipv6=false", name])
            .output()
            .context("create network")?;
        if !create.status.success() {
            return Err(anyhow!(
                "network create failed: {}\nIs the container engine running? `exeat doctor` prints what to fix.",
                String::from_utf8_lossy(&create.stderr).trim()
            ));
        }
        let inspect = self
            .command()
            .args(["network", "inspect", name, "-f", "{{json .IPAM.Config}}"])
            .output()
            .context("inspect network")?;
        if !inspect.status.success() {
            return Err(anyhow!(
                "network inspect failed: {}",
                String::from_utf8_lossy(&inspect.stderr)
            ));
        }
        let value: Value = serde_json::from_str(String::from_utf8_lossy(&inspect.stdout).trim())
            .context("parse network inspect")?;
        let config = value
            .as_array()
            .and_then(|items| items.first())
            .ok_or_else(|| anyhow!("network has no IPAM config"))?;
        Ok(NetworkInfo {
            name: name.into(),
            subnet: config
                .get("Subnet")
                .and_then(|item| item.as_str())
                .ok_or_else(|| anyhow!("network subnet missing"))?
                .to_string(),
            gateway: config
                .get("Gateway")
                .and_then(|item| item.as_str())
                .ok_or_else(|| anyhow!("network gateway missing"))?
                .to_string(),
        })
    }

    fn remove_network(&self, name: &str) -> Result<()> {
        let _ = self.command().args(["network", "rm", name]).output();
        Ok(())
    }

    fn run(&self, spec: &SandboxSpec) -> Result<String> {
        validate_spec(spec)?;
        let mut args = run_args(spec);
        let output = self
            .command()
            .args(&args)
            .output()
            .context("container run")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            if stderr.contains("sysctl") || stderr.contains("disable_ipv6") {
                if let Some(pos) = args.iter().position(|arg| arg == "--sysctl") {
                    args.drain(pos..pos + 2);
                }
                // `docker run -d` creates the container before the runtime
                // rejects the sysctl, so the name is still taken. Remove the
                // leftover or the retry fails with a name conflict.
                let _ = self.remove(&spec.name);
                let output = self
                    .command()
                    .args(&args)
                    .output()
                    .context("container run retry")?;
                if !output.status.success() {
                    return Err(anyhow!(
                        "container run failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
                return parse_id(&output.stdout);
            }
            return Err(anyhow!(
                "container run failed: {}\nIf the image is missing, build it from images/Dockerfile.claude or images/Dockerfile.codex.",
                stderr.trim()
            ));
        }
        parse_id(&output.stdout)
    }

    fn logs_to_file(&self, container_id: &str, log_path: &Path) -> Result<std::process::Child> {
        let file = crate::auditlog::create_private(log_path, true)?;
        let err = file.try_clone()?;
        self.command()
            .args(["logs", "-f", container_id])
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(err))
            .spawn()
            .context("container logs")
    }

    fn wait(&self, container_id: &str) -> Result<Option<i32>> {
        let output = self
            .command()
            .args(["wait", container_id])
            .stdin(Stdio::null())
            .output()
            .context("container wait")?;
        if !output.status.success() {
            return Err(anyhow!(
                "docker wait {container_id}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(parse_wait_status(&String::from_utf8_lossy(&output.stdout)))
    }

    fn remove(&self, container_id: &str) -> Result<()> {
        let _ = self.command().args(["rm", "-f", container_id]).output();
        Ok(())
    }

    fn container_ipv4(&self, id: &str, network: &str) -> Result<String> {
        self.inspect_ipv4(id, network)
    }

    fn exec_client(
        &self,
        container_id: &str,
        argv: &[String],
        env: &[(&str, &str)],
    ) -> Result<Command> {
        let mut cmd = self.command();
        cmd.args(super::exec_client_args(container_id, argv, env));
        Ok(cmd)
    }

    fn exec(&self, container_id: &str, request: &super::ExecRequest) -> Result<super::ExecOutput> {
        super::run_exec(
            || {
                let mut cmd = self.command();
                cmd.args(["exec", "-i", container_id]);
                cmd
            },
            request,
        )
    }
}

pub fn run_args(spec: &SandboxSpec) -> Vec<String> {
    let (memory, tmp) = match &spec.room {
        // What is in /tmp counts as memory.
        Some(room) => (format!("{}m", room.memory_mb), room.memory_mb / 4),
        None => ("512m".to_string(), 64),
    };
    let mut args = vec!["run".into(), "-d".into()];
    if spec.interactive {
        args.push("-i".into());
        args.push("-t".into());
    }
    args.extend([
        "--name".into(),
        spec.name.clone(),
        "--network".into(),
        spec.network.clone(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges:true".into(),
        "--pids-limit".into(),
        if spec.room.is_some() { "1024" } else { "256" }.into(),
        "--memory".into(),
        memory,
        "--read-only".into(),
        "--tmpfs".into(),
        format!("/tmp:rw,nosuid,mode=1777,size={tmp}m"),
        "--user".into(),
        "65534:65534".into(),
        "-w".into(),
        "/work".into(),
        "--sysctl".into(),
        "net.ipv6.conf.all.disable_ipv6=1".into(),
    ]);
    if !spec.work_is_mounted() {
        args.push("--tmpfs".into());
        args.push("/work:rw,nosuid,mode=1777,size=128m".into());
    }
    if let Some(dns) = &spec.dns {
        args.push("--dns".into());
        args.push(dns.clone());
        // Docker Desktop injects these names into /etc/hosts, which bypasses
        // --dns. Pin them to the non-routable sink so they cannot name the host.
        for host in [
            "host.docker.internal",
            "gateway.docker.internal",
            "host.containers.internal",
        ] {
            args.push("--add-host".into());
            args.push(format!("{host}:203.0.113.10"));
        }
    }
    for (key, value) in &spec.env {
        args.push("-e".into());
        args.push(format!("{key}={value}"));
    }
    for mount in &spec.mounts {
        let mode = if mount.readonly { "ro" } else { "rw" };
        args.push("-v".into());
        args.push(format!(
            "{}:{}:{mode}",
            mount.source.display(),
            mount.target
        ));
    }
    args.push(spec.image.clone());
    args.extend(spec.command.iter().cloned());
    args
}

pub fn validate_spec(spec: &SandboxSpec) -> Result<()> {
    for (key, value) in &spec.env {
        ensure_clean(key, &spec.forbidden_substrings)?;
        ensure_clean(value, &spec.forbidden_substrings)?;
    }
    for mount in &spec.mounts {
        validate_mount(mount, &spec.forbidden_substrings)?;
    }
    for arg in &spec.command {
        ensure_clean(arg, &spec.forbidden_substrings)?;
    }
    Ok(())
}

fn validate_mount(mount: &Mount, forbidden: &[String]) -> Result<()> {
    let source = mount.source.display().to_string();
    if source.contains("docker.sock") || source.contains("podman.sock") {
        return Err(anyhow!("refusing to mount a container engine socket"));
    }
    if mount.target.ends_with("/ca.key") || mount.target.ends_with("/secrets.env") {
        return Err(anyhow!(
            "refusing to mount host secret material into the sandbox"
        ));
    }
    ensure_clean(&source, forbidden)
}

fn ensure_clean(value: &str, forbidden: &[String]) -> Result<()> {
    for needle in forbidden {
        if !needle.is_empty() && value.contains(needle) {
            return Err(anyhow!(
                "refusing to pass a real secret into the sandbox environment or mounts"
            ));
        }
    }
    Ok(())
}

/// `docker wait` prints the exit code. 128+n is a signal death.
pub fn parse_wait_status(stdout: &str) -> Option<i32> {
    stdout.trim().lines().last()?.trim().parse().ok()
}

fn parse_id(stdout: &[u8]) -> Result<String> {
    let id = String::from_utf8_lossy(stdout).trim().to_string();
    if id.is_empty() {
        Err(anyhow!("container runtime returned an empty id"))
    } else {
        Ok(id)
    }
}

fn command_ok(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_wait_output_is_the_exit_code() {
        assert_eq!(parse_wait_status("0\n"), Some(0));
        assert_eq!(parse_wait_status("137\n"), Some(137));
        assert_eq!(parse_wait_status(""), None);
        assert_eq!(parse_wait_status("Error: No such container"), None);
    }

    #[test]
    fn rejects_secret_in_the_sandbox_env() {
        let spec = SandboxSpec {
            name: "exeat-sbx".into(),
            image: "alpine:3.20".into(),
            network: "exeat-net".into(),
            dns: None,
            env: vec![("DEMO_API_KEY".into(), "demo-real-key-not-in-sandbox".into())],
            mounts: vec![],
            command: vec!["true".into()],
            forbidden_substrings: vec!["demo-real-key-not-in-sandbox".into()],
            interactive: false,
            room: None,
        };
        assert!(validate_spec(&spec).is_err());
        let args = run_args(&SandboxSpec {
            env: vec![("DEMO_API_KEY".into(), "exeat-placeholder-demo".into())],
            dns: Some("172.21.0.2".into()),
            ..spec
        });
        let joined = args.join(" ");
        assert!(joined.contains("exeat-placeholder-demo"));
        assert!(!joined.contains("demo-real-key-not-in-sandbox"));
        assert!(joined.contains("--add-host host.docker.internal:203.0.113.10"));
    }

    #[test]
    fn a_project_mount_replaces_the_work_tmpfs() {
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
        assert!(run_args(&spec).join(" ").contains("--tmpfs /work:"));
        let mounted = SandboxSpec {
            mounts: vec![crate::backend::Mount {
                source: "/Users/me/code/app".into(),
                target: "/work".into(),
                readonly: false,
            }],
            ..spec
        };
        let joined = run_args(&mounted).join(" ");
        assert!(!joined.contains("--tmpfs /work"));
        assert!(joined.contains("-v /Users/me/code/app:/work:rw"));
        assert!(joined.contains("-w /work"));
        let apple = crate::backend::apple::run_args(&mounted).join(" ");
        assert!(!apple.contains("--tmpfs /work"));
        assert!(apple.contains("--workdir /work"));
    }

    #[test]
    fn nested_git_mounts_come_out_in_order_on_both_backends() {
        let mount = |source: &str, target: &str, readonly: bool| crate::backend::Mount {
            source: source.into(),
            target: target.into(),
            readonly,
        };
        let spec = SandboxSpec {
            name: "exeat-sbx".into(),
            image: "alpine:3.20".into(),
            network: "exeat-net".into(),
            dns: None,
            env: vec![],
            mounts: vec![
                mount("/p", "/work", false),
                mount("/p/.git", "/work/.git", false),
                mount("/s/run/sbx/empty-hooks", "/work/.git/hooks", true),
                mount("/p/.git/config", "/work/.git/config", true),
            ],
            command: vec!["true".into()],
            forbidden_substrings: vec![],
            interactive: false,
            room: None,
        };
        assert!(validate_spec(&spec).is_ok());
        let volumes = |args: Vec<String>| -> Vec<String> {
            args.windows(2)
                .filter(|pair| pair[0] == "-v")
                .map(|pair| pair[1].clone())
                .collect()
        };
        assert_eq!(
            volumes(run_args(&spec)),
            [
                "/p:/work:rw",
                "/p/.git:/work/.git:rw",
                "/s/run/sbx/empty-hooks:/work/.git/hooks:ro",
                "/p/.git/config:/work/.git/config:ro",
            ]
        );
        assert_eq!(
            volumes(crate::backend::apple::run_args(&spec)),
            [
                "/p:/work",
                "/p/.git:/work/.git",
                "/s/run/sbx/empty-hooks:/work/.git/hooks:ro",
                "/p/.git/config:/work/.git/config:ro",
            ]
        );
    }
}
