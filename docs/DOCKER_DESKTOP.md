# Docker Desktop

Apple container is the default on a Mac that can run it. This page is for people who choose Docker Desktop with `--backend docker` or `EXEAT_BACKEND=docker`. exeat never picks it by itself on a Mac.

`exeat daemon` on a Mac with Docker Desktop used to die at startup:

```text
bind proxy on 172.18.0.1: Can't assign requested address
```

The bridge address exists only inside Docker Desktop's Linux VM. The Mac has no `iptables`, so the Linux model (bind the proxy on the bridge, then drop every other packet from the sandbox subnet) cannot run on the host.

## What the daemon does

It picks the mode from the host and from `docker info`.

| Host | `docker info` OperatingSystem | Mode |
| --- | --- | --- |
| Linux | not Docker Desktop | `host-bridge` (unchanged) |
| macOS | anything | `proxy-container` |
| Linux | contains "Docker Desktop" | `proxy-container` |

`EXEAT_NET_MODE` or `exeat daemon --net-mode host-bridge|proxy-container` overrides that. Linux CI forces `proxy-container` that way. The default on Linux dockerd stays `host-bridge`.

`proxy-container` does not put the proxy, the keys, or the policy in a container. A dual-homed proxy that forwards packets would be a router, and it would hold the real keys. Instead:

1. The agent container joins only an `internal` Docker network with IPv6 disabled. That network has no default route.
2. A forwarder container listens on that network (TCP 3128 for the proxy, TCP 3129 for the sandbox control API, UDP 53). On Linux it copies those bytes to Unix sockets. Docker Desktop 4.25's file sharing does not pass socket inodes (`type fakeowner`), so there the forwarder also joins a normal network and dials `host.docker.internal` on the Mac's loopback. The first line of each connection is a per-session token. The forwarder is started with forwarding off and without `NET_ADMIN`, so it cannot route packets for the agent. Minimum Docker Desktop is 4.25. `exeat doctor` says so.
3. The daemon process on the host answers: allow, deny, ask, key injection, and the JSONL audit log, including `channel: dns`. The token never goes into the agent container.
4. `HTTP_PROXY` and `HTTPS_PROXY` in the agent point at the forwarder's address, port 3128. `--dns` is that same address. `host.docker.internal`, `gateway.docker.internal`, and `host.containers.internal` are pinned to `203.0.113.10`, because Docker Desktop writes those names into `/etc/hosts` and that file bypasses `--dns`.
5. On Linux the daemon drops the sandbox subnet in `iptables`, except traffic to and from the forwarder. On a Mac it installs those rules inside the Docker VM, using a short-lived privileged container that runs the VM's `iptables`. The agent is not that container: it is `--cap-drop ALL`, `no-new-privileges`, read-only, and it does not get the engine socket or the sockets the forwarder uses.

The forwarder image is built from `forwarder/` the first time this mode starts. It has no secrets. The sockets are mode `0600` in a `0700` directory, mounted only into the forwarder. The forwarder is given `CAP_DAC_OVERRIDE` so it can connect when Docker Desktop does not keep the host uid. That capability does not extend outside its mount namespace.

The sandbox control port can create an approval and wait. It cannot approve. Approve and deny stay on `127.0.0.1` and `~/.exeat/exeat.sock`.

## Check it on a Mac

Docker Desktop is running, and `docker info` works without sudo. From the repo:

```sh
cargo build -p exeat-cli
export PATH="$PWD/target/debug:$PATH"

# Scripted demo. Prints the network mode, blocks a direct connection,
# injects a placeholder key, and requires a git-push approval and a denial.
sh demo/demo.sh
```

The demo's daemon log and `endpoint.json` should say `proxy-container`. The sandbox log should contain `EXEAT_DEMO_DIRECT_BLOCKED`, `"auth":"accepted"`, `EXEAT_DEMO_PUSH1_OK`, and `EXEAT_DEMO_PUSH2_DENIED`, and it should not contain `demo-real-key-not-in-sandbox`.

For a real agent, after the demo image is not what you want:

```sh
docker build -f images/Dockerfile.claude -t exeat-claude:local .
mkdir -p ~/.exeat
chmod 700 ~/.exeat
umask 077
printf 'ANTHROPIC_API_KEY=%s\n' "$ANTHROPIC_API_KEY" > ~/.exeat/secrets.env

exeat daemon --policy policies/claude.yaml --secrets ~/.exeat/secrets.env
```

In another terminal:

```sh
curl --unix-socket ~/.exeat/exeat.sock http://exeat/v1/health
exeat run claude
```

`/v1/health` includes `"net_mode":"proxy-container"`. A `git push` over HTTPS to a host the policy marks `ask` shows up in `exeat inbox` and in the menu-bar app. Approving it is what lets the push finish. The agent container's environment has `exeat-placeholder-…`, not the real key.

To see the containment without trusting the proxy variables, the demo's `inside.sh` already runs `curl --noproxy '*'`. These are the same checks, against a sandbox that is still running:

```sh
# public name, public IP, and the Docker host alias must fail
docker exec "$(docker ps -q --filter name=exeat-sbx)" \
  curl -sS --noproxy '*' --connect-timeout 3 --max-time 5 https://example.com
docker exec "$(docker ps -q --filter name=exeat-sbx)" \
  curl -sS --noproxy '*' --connect-timeout 3 --max-time 5 http://1.1.1.1/
docker exec "$(docker ps -q --filter name=exeat-sbx)" \
  curl -sS --noproxy '*' --connect-timeout 3 --max-time 5 http://host.docker.internal/
```

Each of those should fail. `https://example.com` through the proxy (no `--noproxy`) should be a logged deny, not a page. `docker logs` on the `exeat-fwd-…` container should show it listening, and should not contain a real API key.

The daemon log should include `forwarder link tcp-loopback` and `forwarder dials host.docker.internal:<port>`. `docker logs` on `exeat-fwd-…` should not say `Not supported` or `dns relay unavailable`.

## Re-test on Docker Desktop 4.25

From a tree that contains this fix:

```sh
cargo build -p exeat-cli
export PATH="$PWD/target/debug:$PATH"
sh demo/demo.sh
```

Expect `network mode: proxy-container`, then a git-push approval and a denial, and `audit ok`. The daemon log line is `forwarder link tcp-loopback`. Direct `curl --noproxy '*'` still fails. The sandbox log does not contain the real key.

If the demo fails, these two commands show which half broke:

```sh
docker logs "$(docker ps -aq --filter name=exeat-fwd- | head -n 1)"
docker exec "$(docker ps -q --filter name=exeat-sbx)" \
  curl -sv --max-time 10 https://example.com
```

A reset with `Not supported` in the forwarder log means it is still on the Unix-socket path. `EXEAT_CHANNEL=tcp exeat daemon ...` forces the TCP path.

## If the proxy never answers

`docker logs` on `exeat-fwd-…` should show `connect daemon` when the dial fails. Egress stays closed. It does not fall open to the internet.

If the daemon printed that it could not install firewall rules inside the VM, that is the helper image's iptables failing in the VM network namespace. The channel port is on the Mac's loopback, not on the internal bridge. The agent network still has no default route. `host.docker.internal` inside the agent is pinned to `203.0.113.10`.
