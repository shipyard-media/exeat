//! Apple `container` CLI backend for macOS 26 on Apple silicon.
//!
//! Argument vectors follow
//! <https://github.com/apple/container/blob/main/docs/command-reference.md>.
//! Nothing here has been executed on a Mac. [`AppleBackend::tested`] is false,
//! and [`AppleBackend::run`] refuses to spawn `container` on non-macOS hosts.
//! See `docs/APPLE_CONTAINER.md`.

use super::{Backend, NetworkInfo, SandboxSpec};
use anyhow::{anyhow, Result};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

pub struct AppleBackend;

impl AppleBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Backend for AppleBackend {
    fn name(&self) -> &str {
        "container"
    }

    fn tested(&self) -> bool {
        false
    }

    fn ensure_network(&self, name: &str) -> Result<NetworkInfo> {
        let subnet = "192.168.220.0/24";
        let gateway = gateway_from_subnet(subnet).ok_or_else(|| anyhow!("bad subnet"))?;
        let args = network_create_args(name, subnet);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_on_mac(&refs)?;
        Ok(NetworkInfo {
            name: name.into(),
            subnet: subnet.into(),
            gateway,
        })
    }

    fn remove_network(&self, name: &str) -> Result<()> {
        run_on_mac(&["container", "network", "delete", name])
    }

    fn run(&self, spec: &SandboxSpec) -> Result<String> {
        super::docker::validate_spec(spec)?;
        let args = run_args(spec);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_on_mac(&refs)?;
        Ok(spec.name.clone())
    }

    fn logs_to_file(
        &self,
        container_id: &str,
        _log_path: &std::path::Path,
    ) -> Result<std::process::Child> {
        Err(anyhow!(
            "Apple container log streaming is untested; the documented command is `container logs {container_id}`"
        ))
    }

    fn wait(&self, container_id: &str) -> Result<i32> {
        Err(anyhow!(
            "Apple container wait is untested for {container_id}; poll `container list --format json`"
        ))
    }

    fn remove(&self, container_id: &str) -> Result<()> {
        run_on_mac(&["container", "delete", "--force", container_id])
    }
}

pub fn network_create_args(name: &str, subnet: &str) -> Vec<String> {
    vec![
        "container".into(),
        "network".into(),
        "create".into(),
        "--internal".into(),
        "--subnet".into(),
        subnet.into(),
        name.into(),
    ]
}

pub fn run_args(spec: &SandboxSpec) -> Vec<String> {
    let mut args = vec![
        "container".into(),
        "run".into(),
        "--detach".into(),
        "--rm".into(),
        "--name".into(),
        spec.name.clone(),
        "--network".into(),
        spec.network.clone(),
        "--user".into(),
        "65534:65534".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--tmpfs".into(),
        "/work".into(),
        "--workdir".into(),
        "/work".into(),
    ];
    if let Some(dns) = &spec.dns {
        args.push("--dns".into());
        args.push(dns.clone());
    }
    for (key, value) in &spec.env {
        args.push("--env".into());
        args.push(format!("{key}={value}"));
    }
    for mount in &spec.mounts {
        let mut value = format!(
            "type=bind,source={},target={}",
            mount.source.display(),
            mount.target
        );
        if mount.readonly {
            value.push_str(",readonly");
        }
        args.push("--mount".into());
        args.push(value);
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

fn run_on_mac(args: &[&str]) -> Result<()> {
    if cfg!(not(target_os = "macos")) {
        return Err(anyhow!(
            "Apple container backend is untested and only implemented for macOS 26 on Apple silicon; refusing to run `{}` here",
            args.join(" ")
        ));
    }
    let status = Command::new(args[0])
        .args(&args[1..])
        .stdin(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(anyhow!("container command failed: {}", args.join(" ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Mount, SandboxSpec};
    use std::path::PathBuf;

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
        };
        let joined = run_args(&spec).join(" ");
        assert!(joined.contains("container run"));
        assert!(joined.contains("--detach"));
        assert!(joined.contains("--cap-drop ALL"));
        assert!(joined.contains("--read-only"));
        assert!(joined.contains("--network exeat-net"));
        assert!(joined.contains("type=bind,source=/tmp/ca.crt,target=/run/exeat/ca.crt,readonly"));
        assert!(joined.contains("exeat-placeholder-demo"));
        assert!(!joined.contains("demo-real-key"));
        assert_eq!(
            network_create_args("exeat-net", "192.168.220.0/24"),
            vec![
                "container",
                "network",
                "create",
                "--internal",
                "--subnet",
                "192.168.220.0/24",
                "exeat-net",
            ]
        );
        assert_eq!(
            gateway_from_subnet("192.168.220.0/24").as_deref(),
            Some("192.168.220.1")
        );
        assert!(!AppleBackend::new().tested());
    }
}
