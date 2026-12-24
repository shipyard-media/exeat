# Apple container

Designed against [apple/container 1.7.1](https://github.com/apple/container/releases/tag/1.7.1) (published 2026-11-06, Containerization 0.54.0). The command reference on `main` is ahead of that tag. [PR 2509](https://github.com/apple/container/pull/2509), which would drop the default gateway on a host-only network, is not in 1.7.1. `AppleBackend::tested()` stays false until the ignored test below has been run on a Mac.

On macOS 26 or later, Apple silicon, exeat uses this backend when `container` is on `PATH`, `container system status` succeeds, and the pf anchor from `sudo exeat setup-firewall` is active. Linux uses Docker. A Mac without the anchor refuses to start, because the anchor is what makes this path as locked down as Docker. The daemon never picks Docker by itself on a Mac: `--backend docker` or `EXEAT_BACKEND=docker` chooses it. `exeat doctor` prints the choice and why.

`exeat engine` prints one JSON object for an app: `state` is the first thing in the way (`unsupported`, `not_installed`, `not_running`, `unprotected`, then `ready`), with `detail` and `install_url`. It needs no daemon. With `--backend apple`, neither it nor the daemon runs a Docker command.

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
3. **IPv6.** The runtime gives the network an IPv6 prefix even when none was requested, and link-local `fe80::` is always there. The prefix is not stable: a network created without exeat's prefix got `fdb9:e44c:4855:63cc::/64` on a real Mac. exeat asks for `fd00:ea71::/64` (`--subnet-v6`) and the anchor drops that prefix too, but those two rules are belt and braces. The per-interface `inet6 all` rules are the IPv6 protection, and nothing counts the prefix rules as protection on their own.

`sudo exeat setup-firewall` looks up the interface that holds `192.168.220.1` and writes `/etc/pf.anchors/exeat`. `exeat setup-firewall --print --iface bridge100` prints that file without root. This is the current output:

```
# exeat Apple container lockdown. Loaded by `sudo exeat setup-firewall`.
# The pass is first and quick, so the token channel is the only host port.
# The fd00:ea71::/64 lines are belt and braces: Apple container can give a
# network another ULA prefix. The per-interface inet6 lines are the IPv6 barrier.
pass in quick inet proto tcp from 192.168.220.0/24 to 192.168.220.1 port 17332 flags S/SA keep state
block drop log quick inet from 192.168.220.0/24 to 192.168.220.1
block drop log quick inet from 192.168.220.0/24 to ! 192.168.220.0/24
block drop log quick inet6 from fd00:ea71::/64 to any
block drop log quick inet6 from any to fd00:ea71::/64
block drop in log quick on bridge100 inet6 all
block drop out log quick on bridge100 inet6 all
# exeat-inet6-interface: bridge100
```

The two `on bridge100 inet6 all` lines cover link-local `fe80::` and any ULA on that bridge, whatever prefix vmnet picked. With them loaded, a sandbox on bridge100 could not reach Mac services over `fe80::`, a ULA, or a test port 5000 on a real Mac. pf.conf(5) wants action, direction, then `log`; the first build put `log` first and pf rejected the file. Before anything is written, the anchor and the merged `/etc/pf.conf` are parsed with `pfctl -nf`. A parse error stops the command with pfctl's message and leaves `/etc/pf.conf` alone. `exeat setup-firewall --print [--iface bridge101]` and `--print-conf` print both files without root.

`anchor "exeat"` is inserted in `/etc/pf.conf` just above Apple's `anchor "com.apple/*"`, after the `nat-anchor` and `rdr-anchor` lines, so every exeat `quick` rule is evaluated before any `pass quick` in Apple's anchors or the main ruleset. The `load anchor` line goes at the end. Then the command reloads pf.conf, loads the anchor, enables pf with a reference (`pfctl -E`), and records the start of the Mac (`kern.bootsessionuuid`) and the rules pfctl shows in `/Library/Application Support/exeat/pf.status`. Last, it installs `/Library/LaunchDaemons/com.exeat.firewall.plist`, which enables pf with the same anchor at every start and rewrites that file, so setup asks for a password once. The job runs only programs and files that root owns, never the exeat binary.

The anchor counts as active only when pf is enabled (`pfctl -s info`). pf starts disabled after a reboot until the job above enables it, so when a normal user cannot run `pfctl -s info`, a status file from an earlier boot counts as inactive and the daemon refuses to start until you run setup again. `exeat doctor` names the reason, and runs the same `pfctl -nf` parse check (reported as skipped when pfctl wants root even to parse).

The inet6 rule is read from rule lines only; a comment never counts, and both directions must name the same interface. It binds to the name the bridge had when setup ran. Apple container picks the next free `bridgeN` when a VM first attaches to a network, so the name can change after a reboot or when another vmnet network came up first.

At every apple sandbox start (daemon start, and each `exeat run`), the daemon checks four things:

1. pf is enabled.
2. The loaded anchor has the IPv4 rules and an inet6 rule pair for an interface.
3. An interface holds `192.168.220.1`.
4. That interface is the one the inet6 rules name.

The loaded rules from `pfctl -a exeat -sr` are authoritative, because they are what pf enforces. pfctl needs root, so a normal user falls back to the copy of that same pfctl output that `setup-firewall` saved in `pf.status`, and only then to `/etc/pf.anchors/exeat`. The anchor file counts only when its `# exeat-inet6-interface:` marker matches its rule lines; `unset` never counts. Without pfctl, `pf.status` also has to come from this boot.

If any check fails, apple is refused for that run with a message such as `the sandbox bridge is now bridge101, but the firewall protects bridge100 ... Run sudo exeat setup-firewall.` The daemon stops with that message, and `exeat engine` reports `unprotected` until setup runs again. A refused `exeat run` gets a 503 with the same text. `exeat doctor` runs the same check (`apple-bridge`); when no sandbox is up it reports which interface is protected.

### When the bridge does not exist yet

The bridge exists only while a VM is attached to the network. When no interface holds `192.168.220.1`, `sudo exeat setup-firewall` does the following:

1. Creates the network `exeat-int-setup` with the same flags as the daemon: `container network create --internal --subnet 192.168.220.0/24 --subnet-v6 fd00:ea71::/64`.
2. Starts `exeat-bridge-probe`, an `alpine:3.20` container (`EXEAT_PROBE_IMAGE` overrides it) that runs `sleep` with `--cap-drop ALL --read-only --kernel-arg ipv6.disable=1`.
3. Waits up to 15 seconds for the bridge, writes and loads the anchor for it, then deletes the probe and the network.

The container service is per user, and its XPC server refuses a client whose euid differs from its own, so root cannot use it. Under sudo, those `container` commands run as `sudo -u "$SUDO_USER" -H` with `/usr/local/bin/container` or `/opt/homebrew/bin/container`. If there is no usable `SUDO_USER`, or the probe fails, setup refuses and tells you to run `exeat prepare-network` (no sudo) first. That command brings the bridge up for ten minutes; then run `sudo exeat setup-firewall`. The daemon deletes the probe and `exeat-int-setup` before it creates its own network on the same subnet.

`sudo exeat remove-firewall` removes the anchor, the pf.conf lines and the launchd job. Installing `container` turns on `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding`. Doctor mentions that; once the anchor is active it says this is expected.

Every block rule has `log`. When `sudo -n -l /usr/sbin/tcpdump -n -e -l -i pflog0` succeeds (root, or a sudoers entry), the daemon follows pflog0, keeps lines from the `exeat` ruleset or the sandbox subnet, and writes one `firewall` audit event per source, destination, and port per 30 seconds. Without that entry nothing is started, so the daemon never waits on a password, and drops stay enforced but unaudited. The follower gets SIGTERM when the daemon stops.

Per-container VMs are the part that is stronger than Docker: the forwarder cannot route for the agent, and a process in the agent is not in the forwarder's network namespace. See `SECURITY.md`.

## Exit codes and logs

`container inspect` in 1.7.1 has no exit code. The agent runs under a small `sh` wrapper that writes `ipv6=off|on` and `exit=<code>` to a status file mounted from a per-sandbox directory, and exits with the same code. A signal death is 128+n. `exeat run` exits with that code; with no status it reports the exit as unknown and exits 1. The daemon polls `container inspect` until the state is `stopped`, with no time limit. `container logs -f` never exits on its own, so three seconds after the stop it is killed and reaped, and anything it had not written yet is copied from `container logs` before the session is marked exited.

## Subscription sign-in

1.7.1 has no `container attach`, and the daemon has no terminal to give `container run --interactive --tty`. So a login sandbox is started detached and only waits (`sleep`), and the vendor's CLI runs its sign-in through `container exec --interactive`, on plain pipes. The daemon reads the page's address from its output and writes a pasted code to its input. `exeat login <agent> --subscription` does the same and adds `--tty` when it has a terminal. The sandbox is deleted when the CLI ends, and stops by itself after 20 minutes.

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
