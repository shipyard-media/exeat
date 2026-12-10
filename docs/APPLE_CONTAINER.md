# Apple container

Designed against [apple/container 1.7.1](https://github.com/apple/container/releases/tag/1.7.1) (published 2026-11-06, Containerization 0.54.0). The command reference on `main` is ahead of that tag. [PR 2509](https://github.com/apple/container/pull/2509), which would drop the default gateway on a host-only network, is not in 1.7.1. `AppleBackend::tested()` stays false until the ignored test below has been run on a Mac.

On macOS 26 or later, Apple silicon, exeat uses this backend when `container` is on `PATH`, `container system status` succeeds, and the pf anchor from `sudo exeat setup-firewall` is active. Linux uses Docker. A Mac without the anchor uses Docker when Docker is available, and refuses to start when it is not, because the anchor is what makes this path as locked down as Docker. `EXEAT_BACKEND=apple` still starts Apple container without the anchor and says so. `exeat doctor` prints the choice and why.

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

`container run --mount type=bind` rejects a file. The hosts file and the CA certificate are mounted with `-v source:target:ro`.

Apple container creates the host side of an `--internal` network, a `bridgeN` interface at `192.168.220.1`, only after a container is attached. The number is not fixed: it is `bridge100` when this is the first vmnet network up, and `bridge101` or higher when the `default` network or another VM got there first, or after a reboot. The daemon starts the forwarder first, then waits up to 30 seconds for that address before it binds the channel. Binding earlier fails with `os error 49`.

The forwarder and the agent are separate VMs on this network. The forwarder dials `192.168.220.1:17332` with the same `EXEAT1 <token>` preamble the Docker Desktop channel uses. The port is fixed so the pf anchor can name it. The token is only in the forwarder's environment, and it reaches `container run` through a 0600 `--env-file` that is deleted as soon as the container starts, so `ps` never shows it. The agent's `HTTP_PROXY`, `HTTPS_PROXY`, and `--dns` point at the forwarder's address on that network (ports 3128, 3129, and 53). The approval API stays on `127.0.0.1` and the Unix socket. Guest kernels are booted with `--kernel-arg ipv6.disable=1` (the flag is in 1.4.1 through 1.7.1; an older CLI that rejects it is retried without it and the daemon warns). The agent's wrapper checks `/proc/sys/net/ipv6` and reports IPv6 that is still on; the warning shows in `/v1/health` and the menu. The network is not given an IPv6 prefix. Link-local `fe80::` can still appear on the bridge, and that is what the interface-wide inet6 block is for.

`container system dns create --localhost` is not used. That command redirects one address to every loopback port on the Mac, for every container.

The agent is `--user 65534:65534 --cap-drop ALL --read-only`. The forwarder is `--cap-drop ALL --cap-add NET_BIND_SERVICE` so it can bind port 53. Because the two are different VMs, the forwarder is not a router for the agent. Dropping every capability on the agent stops it from adding its own routes. If `192.168.220.1` cannot be bound, the daemon stops. It does not listen on `0.0.0.0`.

## What is the same as Docker proxy-container mode

- The agent has no policy, no real keys, and no engine socket.
- The only intended way out is the forwarder, which copies bytes to the daemon.
- The daemon still decides allow, deny, and ask, injects a key only for the matching host, and writes the JSONL audit.
- The host aliases above are pinned to the documentation range.
- The sandbox control port can read health and cannot approve. Approve and deny stay on `127.0.0.1`.

## pf anchor

`--internal` on 1.7.1 does not match Docker's iptables by itself. Three holes stay open until pf is loaded:

1. **Bridge TCP.** The agent can open TCP to any service the Mac listens on the vmnet gateway. That is usually a process bound to `0.0.0.0`. It is not `127.0.0.1`. The exeat channel requires the session token. Other listeners on that address do not.
2. **Public TCP when the Mac NATs the subnet.** [apple/container issue 2062](https://github.com/apple/container/issues/2062) is open and the fix is not in 1.7.1. If `net.inet.ip.forwarding` is 1 and a broad pf NAT rule covers the subnet, a literal public IP can leave. DNS still points at the forwarder, which does not recurse.
3. **IPv6.** The runtime can assign an address even when no prefix was requested. This build requests `fd00:ea71::/64` and the anchor drops it.

`sudo exeat setup-firewall` looks up the interface that holds `192.168.220.1` and writes `/etc/pf.anchors/exeat`:

```
pass in quick inet proto tcp from 192.168.220.0/24 to 192.168.220.1 port 17332 flags S/SA keep state
block drop log quick inet from 192.168.220.0/24 to 192.168.220.1
block drop log quick inet from 192.168.220.0/24 to ! 192.168.220.0/24
block drop log quick inet6 from fd00:ea71::/64 to any
block drop log quick inet6 from any to fd00:ea71::/64
block drop in log quick on bridge100 inet6 all
block drop out log quick on bridge100 inet6 all
```

The last two lines cover link-local `fe80::` and any ULA on that bridge. pf.conf(5) wants action, direction, then `log`; the first build put `log` first and pf rejected the file. Before anything is written, the anchor and the merged `/etc/pf.conf` are parsed with `pfctl -nf`. A parse error stops the command with pfctl's message and leaves `/etc/pf.conf` alone. `exeat setup-firewall --print [--iface bridge101]` and `--print-conf` print both files without root.

`anchor "exeat"` is inserted in `/etc/pf.conf` just above Apple's `anchor "com.apple/*"`, after the `nat-anchor` and `rdr-anchor` lines, so every exeat `quick` rule is evaluated before any `pass quick` in Apple's anchors or the main ruleset. The `load anchor` line goes at the end. Then the command reloads pf.conf, loads the anchor, enables pf with a reference (`pfctl -E`), and records the boot time and the rules pfctl shows in `/Library/Application Support/exeat/pf.status`.

The anchor counts as active only when pf is enabled (`pfctl -s info`). pf starts disabled after a reboot unless something enables it, so when a normal user cannot run `pfctl -s info`, a status file from an earlier boot counts as inactive and auto-select stays on Docker until you run setup again. `exeat doctor` names the reason, and runs the same `pfctl -nf` parse check (reported as skipped when pfctl wants root even to parse).

The inet6 rule is read from rule lines only; a comment or the `# exeat-inet6-interface:` marker never counts, and both directions must name the same interface. Each time the daemon starts the apple backend it compares the live bridge with that interface. When they differ it tries `sudo -n exeat setup-firewall` (which works only with a sudoers entry for that exact command), then prints what is wrong and waits `EXEAT_PF_WAIT_SECS` seconds, 60 by default when the backend was auto-selected, for you to run `sudo exeat setup-firewall` in another terminal. If the bridge is still uncovered, an auto-selected apple backend tears down and falls back to Docker; `--backend apple` keeps going and reports the gap in `/v1/health` and the menu.

`sudo exeat remove-firewall` removes the anchor and the pf.conf lines. Installing `container` turns on `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding`. Doctor mentions that; once the anchor is active it says this is expected.

Every block rule has `log`. When `sudo -n -l /usr/sbin/tcpdump -n -e -l -i pflog0` succeeds (root, or a sudoers entry), the daemon follows pflog0, keeps lines from the `exeat` ruleset or the sandbox subnet, and writes one `firewall` audit event per source, destination, and port per 30 seconds. Without that entry nothing is started, so the daemon never waits on a password, and drops stay enforced but unaudited. The follower gets SIGTERM when the daemon stops.

Per-container VMs are the part that is stronger than Docker: the forwarder cannot route for the agent, and a process in the agent is not in the forwarder's network namespace. See `SECURITY.md`.

## Exit codes and logs

`container inspect` in 1.7.1 has no exit code. The agent runs under a small `sh` wrapper that writes `ipv6=off|on` and `exit=<code>` to a status file mounted from a per-sandbox directory, and exits with the same code. A signal death is 128+n. `exeat run` exits with that code; with no status it reports the exit as unknown and exits 1. The daemon polls `container inspect` until the state is `stopped`, with no time limit. `container logs -f` never exits on its own, so three seconds after the stop it is killed and reaped, and anything it had not written yet is copied from `container logs` before the session is marked exited.

## Ollama

`policies/ollama.yaml` allows exactly one host socket, `127.0.0.1:11434`, through the proxy. The proxy dials that socket. The call is an ordinary audit line. Port 22 on the same host, and every other address, is denied. This is enforced in the daemon, so Docker and Apple container behave the same. Nothing else on the Mac becomes reachable.

## Test on the Mac

```sh
brew install container
container system kernel set --recommended
container system start
container system status
exeat setup-firewall --print --iface bridge100 > /tmp/exeat.anchor && sudo pfctl -nvf /tmp/exeat.anchor
sudo exeat setup-firewall
sudo pfctl -a exeat -sr
sudo pfctl -s info | grep Status

EXEAT_APPLE_INTEGRATION=1 cargo test -p exeat-daemon --test apple_integration -- --ignored --nocapture
```

`pfctl -a exeat -sr` should show the pass for port 17332, the block to the gateway, the block from `192.168.220.0/24` to anywhere outside that subnet, and the IPv6 blocks. The test builds the forwarder and the demo image with `container build`, then checks denied egress through the proxy, a direct name that must fail, the pinned host alias, key injection, a fake approve that must return 404, a connection to `192.168.220.1:80` that must time out rather than be refused, and `http://1.1.1.1/`. If the anchor is missing the test stops and names `sudo exeat setup-firewall`.

Remove it with `sudo exeat remove-firewall`.

`cargo test` without `--ignored` does not run it. On Linux the same command panics with the install hint instead of passing.
