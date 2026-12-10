# Docker Desktop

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

`proxy-container` does not put the proxy, the keys, or the policy in a container. A dual-homed proxy container would be a router (`ip_forward` is often already 1) and would hold the real keys. Instead:

1. The agent container joins only an `internal` Docker network with IPv6 disabled. That network has no default route.
2. A forwarder container joins that same network and no other. It listens on TCP 3128 (the proxy), TCP 3129 (the sandbox control API), and UDP 53.
3. TCP is copied to Unix sockets in the daemon's state directory. DNS queries are relayed there too. The daemon process answers them: allow, deny, ask, key injection, and the JSONL audit log, including `channel: dns`.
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

## If the proxy never answers

`docker logs` on `exeat-fwd-…` says whether the forwarder reached the sockets. `Permission denied` or `No such file` on `/run/exeat/proxy.sock` means the VM did not pass the host socket through. Egress stays closed (the agent gets a reset). It does not fall open to the internet.

If the daemon printed that it could not install firewall rules inside the VM, the internal network still has no default route, but the bridge gateway address may answer. That is the gap in SECURITY.md. Privileged containers have to be allowed for the helper, and the VM needs `iptables` at `/usr/sbin/iptables` or `/sbin/iptables`.
