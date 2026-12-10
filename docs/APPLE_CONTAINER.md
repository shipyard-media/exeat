# Apple container

Designed against [apple/container 1.7.1](https://github.com/apple/container/releases/tag/1.7.1) (published 2026-11-06, Containerization 0.54.0). The command reference on `main` is ahead of that tag. [PR 2509](https://github.com/apple/container/pull/2509), which would drop the default gateway on a host-only network, is not in 1.7.1. `AppleBackend::tested()` stays false until the ignored test below has been run on a Mac.

On macOS 26 or later, Apple silicon, exeat uses this backend when `container` is on `PATH` and `container system status` succeeds. Linux uses Docker. A Mac that cannot run Apple container uses Docker. `EXEAT_BACKEND` or `exeat daemon --backend apple|container|docker|podman` overrides the choice. `exeat doctor` prints the choice, why, and the install hint when Apple container was not selected.

## Install

Apple publishes a signed package on the [releases page](https://github.com/apple/container/releases/latest). It installs into `/usr/local`. Homebrew is the other path, on macOS 26 or later, arm64:

```sh
brew install container
container system kernel set --recommended
container system start
container system status
```

The signed package does not need the kernel command. Homebrew's service starts with kernel install disabled, so set the recommended kernel before the first `container system start`. Todd's machine is an Apple silicon M1 on macOS 27.2.1. `container` is not installed there yet.

## Network

`container system start` creates a vmnet network named `default` in NAT mode. exeat does not use it.

Each container is its own lightweight VM. `container run` attaches a container to one network. Networks are isolated from each other, so the forwarder cannot sit on an internal network and an egress network at the same time the way the Docker Desktop forwarder does. exeat uses one host-only network instead:

```sh
container network create --internal --subnet 192.168.220.0/24 exeat-int-…
```

`--internal` is `VMNET_HOST_MODE` (`hostOnly` in the 1.7.1 sources). Containers on that subnet can reach each other and the host address on the bridge. They are not given a route onto other networks. The gateway exeat uses is `192.168.220.1`.

There is no `--add-host`. The agent bind-mounts an `/etc/hosts` that pins `host.docker.internal`, `gateway.docker.internal`, `host.containers.internal`, and `host.container.internal` to `203.0.113.10`.

The forwarder and the agent are separate VMs on this network. The forwarder dials `192.168.220.1` on an ephemeral port with the same `EXEAT1 <token>` preamble the Docker Desktop channel uses. The token is only in the forwarder's environment. The agent's `HTTP_PROXY`, `HTTPS_PROXY`, and `--dns` point at the forwarder's address on that network (ports 3128, 3129, and 53). The approval API stays on `127.0.0.1` and the Unix socket.

`container system dns create --localhost` is not used. That command redirects one address to every loopback port on the Mac, for every container.

The agent is `--user 65534:65534 --cap-drop ALL --read-only`. The forwarder is `--cap-drop ALL --cap-add NET_BIND_SERVICE` so it can bind port 53. Because the two are different VMs, the forwarder is not a router for the agent. Dropping every capability on the agent stops it from adding its own routes. If `192.168.220.1` cannot be bound, the daemon stops. It does not listen on `0.0.0.0`.

## What is the same as Docker proxy-container mode

- The agent has no policy, no real keys, and no engine socket.
- The only intended way out is the forwarder, which copies bytes to the daemon.
- The daemon still decides allow, deny, and ask, injects a key only for the matching host, and writes the JSONL audit.
- The host aliases above are pinned to the documentation range.
- The sandbox control port can read health and cannot approve. Approve and deny stay on `127.0.0.1`.

## What is not the same

These are weaker than the Docker iptables path. `exeat doctor` warns on both when this backend is selected. The daemon also prints them at startup.

1. **Bridge TCP.** The agent can open TCP to any service the Mac listens on the vmnet gateway address. That is usually a process bound to `0.0.0.0`. It is not `127.0.0.1`. Docker drops this path. Here the exeat channel on that address requires the session token. Any other listener on the bridge address does not.
2. **Public TCP when the Mac NATs the subnet.** [apple/container issue 2062](https://github.com/apple/container/issues/2062) is open. It was reproduced on 1.2.0 and was still discussed in November 2026: `--internal` does not block outbound TCP to a public IP if `net.inet.ip.forwarding` is 1 and a broad pf NAT rule covers the subnet (`nat on en0 from any to any`, or a rule that names the subnet). UDP, DNS, and ICMP are not forwarded. The agent's DNS points at the forwarder, which does not recurse, so a name does not leave. A literal IP can. PR 2509 is not in 1.7.1.
3. **IPv6.** An address can be allocated even when `--subnet-v6` was not passed. If `container inspect` shows `ipv6Address`, the daemon prints a warning. That path is not filtered. Do not treat IPv6 as disabled.

Per-container VMs are the part that is stronger than Docker: the forwarder cannot route for the agent, and a process in the agent is not in the forwarder's network namespace.

## Ollama

`policies/ollama.yaml` allows exactly one host socket, `127.0.0.1:11434`, through the proxy. The proxy dials that socket. The call is an ordinary audit line. Port 22 on the same host, and every other address, is denied. This is enforced in the daemon, so Docker and Apple container behave the same. Nothing else on the Mac becomes reachable.

## Test on the Mac

```sh
brew install container
container system kernel set --recommended
container system start
container system status

EXEAT_APPLE_INTEGRATION=1 cargo test -p exeat-daemon --test apple_integration -- --ignored --nocapture
```

The test builds the forwarder and the demo image with `container build`, then checks denied egress through the proxy, a direct name that must fail, the pinned host alias, key injection, and a fake approve that must return 404. If `http://1.1.1.1/` succeeds, the test fails and names issue 2062. That failure means this Mac is forwarding the subnet. It is not a pass.

`cargo test` without `--ignored` does not run it. On Linux the same command panics with the install hint instead of passing.
