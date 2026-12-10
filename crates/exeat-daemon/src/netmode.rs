//! Which network containment the daemon uses.
//!
//! `host-bridge` is the Linux model: the proxy listens on the Docker bridge
//! and iptables drops every other path out of the sandbox subnet.
//! `proxy-container` is for Docker Desktop, where that bridge address is not
//! on the host and the host has no iptables. The agent joins an internal
//! network and can only talk to a forwarder container. The forwarder copies
//! bytes to the daemon over a Unix socket. Policy, keys, and the audit log
//! stay in the host process.

use anyhow::{anyhow, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    HostBridge,
    ProxyContainer,
}

impl NetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NetMode::HostBridge => "host-bridge",
            NetMode::ProxyContainer => "proxy-container",
        }
    }
}

/// `explicit` is `EXEAT_NET_MODE` or `--net-mode`. `host_os` is `linux` or
/// `macos`. `docker_os` is `docker info`'s OperatingSystem string.
pub fn select(explicit: Option<&str>, host_os: &str, docker_os: &str) -> Result<NetMode> {
    if let Some(value) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return match value.to_ascii_lowercase().as_str() {
            "host-bridge" | "bridge" => Ok(NetMode::HostBridge),
            "proxy-container" | "container" => Ok(NetMode::ProxyContainer),
            other => Err(anyhow!(
                "unknown net mode '{other}' (use host-bridge or proxy-container)"
            )),
        };
    }
    let docker_desktop = docker_os.to_ascii_lowercase().contains("docker desktop");
    if host_os == "macos" || docker_desktop {
        Ok(NetMode::ProxyContainer)
    } else {
        Ok(NetMode::HostBridge)
    }
}

/// How the forwarder reaches the daemon.
///
/// Docker Desktop 4.25 file sharing (`fakeowner`) does not pass Unix socket
/// inodes, so the Desktop path is TCP. Linux dockerd keeps the socket mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwarderLink {
    Unix,
    /// Bind 127.0.0.1. The forwarder dials `host.docker.internal` (vpnkit on
    /// Docker Desktop forwards that to the Mac's loopback).
    TcpLoopback,
    /// Bind the egress bridge gateway. Used on Linux to exercise the TCP path
    /// without a Unix socket mount. The agent is not on that network.
    TcpGateway,
}

impl ForwarderLink {
    pub fn as_str(self) -> &'static str {
        match self {
            ForwarderLink::Unix => "unix",
            ForwarderLink::TcpLoopback => "tcp-loopback",
            ForwarderLink::TcpGateway => "tcp-gateway",
        }
    }
}

/// `explicit` is `EXEAT_CHANNEL`. `tcp` is loopback on macOS and Docker
/// Desktop, and the gateway stand-in on Linux.
pub fn select_link(
    explicit: Option<&str>,
    host_os: &str,
    docker_os: &str,
) -> Result<ForwarderLink> {
    let desktop = docker_os.to_ascii_lowercase().contains("docker desktop") || host_os == "macos";
    if let Some(value) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return match value.to_ascii_lowercase().as_str() {
            "unix" | "socket" => Ok(ForwarderLink::Unix),
            "tcp-loopback" => Ok(ForwarderLink::TcpLoopback),
            "tcp-gateway" => Ok(ForwarderLink::TcpGateway),
            "tcp" if desktop => Ok(ForwarderLink::TcpLoopback),
            "tcp" => Ok(ForwarderLink::TcpGateway),
            other => Err(anyhow!(
                "unknown channel '{other}' (use unix, tcp, tcp-loopback, or tcp-gateway)"
            )),
        };
    }
    if desktop {
        Ok(ForwarderLink::TcpLoopback)
    } else {
        Ok(ForwarderLink::Unix)
    }
}

pub fn host_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_dockerd_stays_on_the_host_bridge() {
        let mode = select(None, "linux", "Ubuntu 24.04.5 LTS").unwrap();
        assert_eq!(mode, NetMode::HostBridge);
    }

    #[test]
    fn macos_and_docker_desktop_use_the_proxy_container() {
        assert_eq!(
            select(None, "macos", "Docker Desktop").unwrap(),
            NetMode::ProxyContainer
        );
        assert_eq!(
            select(None, "linux", "Docker Desktop").unwrap(),
            NetMode::ProxyContainer
        );
    }

    #[test]
    fn explicit_mode_overrides_detection() {
        assert_eq!(
            select(Some("proxy-container"), "linux", "Ubuntu").unwrap(),
            NetMode::ProxyContainer
        );
        assert_eq!(
            select(Some("host-bridge"), "macos", "Docker Desktop").unwrap(),
            NetMode::HostBridge
        );
        assert!(select(Some("nat"), "linux", "Ubuntu").is_err());
    }

    #[test]
    fn desktop_uses_tcp_because_sockets_do_not_pass_through() {
        assert_eq!(
            select_link(None, "macos", "Docker Desktop").unwrap(),
            ForwarderLink::TcpLoopback
        );
        assert_eq!(
            select_link(None, "linux", "Ubuntu 24.04").unwrap(),
            ForwarderLink::Unix
        );
        assert_eq!(
            select_link(Some("tcp"), "linux", "Ubuntu").unwrap(),
            ForwarderLink::TcpGateway
        );
        assert_eq!(
            select_link(Some("tcp"), "macos", "Docker Desktop").unwrap(),
            ForwarderLink::TcpLoopback
        );
        assert!(select_link(Some("vsock"), "linux", "Ubuntu").is_err());
    }
}
