# Security model

exeat is a sandbox for a coding agent, not a claim that the host is safe from a kernel exploit. The host user who starts the daemon is trusted. Root on that host can read the secret file and the daemon's memory. The sandbox is not.

## What is enforced

- **Default deny.** A destination that is not listed in the policy is refused at the proxy and written to the JSONL log as `deny`.
- **No raw IP egress.** Connecting to an IP literal is denied unless that exact address is an allow rule. Resolved public addresses are dialed only after the hostname is allowed. Private, loopback, link-local, and CGNAT answers are refused, which blocks the usual cloud metadata address and DNS rebinding onto the host network.
- **Credential hosts are port 443 only.** Sending the placeholder to that host on any other port is denied, so the real key is not offered to a lookalike port.
- **Injection is exact and host-scoped.** The proxy inserts the real secret only when the request host is the one bound to that secret and the header value is exactly `prefix + placeholder`. The same placeholder on any other header or host is a deny. The real value is not an input to the guest environment builder.
- **Response redaction is literal.** If an allowed upstream copies the secret into a response header or body, the proxy replaces that exact byte string with `[redacted]` before the bytes reach the sandbox. The audit writer does the same and, if a line would still contain a secret, replaces the whole line with a suppression record.
- **The sandbox cannot approve itself.** Approve and deny are served on `127.0.0.1` and the Unix socket. The control port reachable from the container can only create an approval and wait.
- **Container hardening on Docker.** The sandbox is not privileged, drops all capabilities, sets `no-new-privileges`, gets a pid and memory limit, and has a read-only root. The engine socket and the secret file are rejected as mounts. IPv6 inside the container is turned off when the runtime accepts that sysctl.
- **Firewall, Linux.** For each sandbox network the daemon inserts `iptables` rules (waiting at most two seconds for the xtables lock) that drop forwarded traffic from the sandbox subnet and drop traffic from that subnet to the host except the proxy, the control port, and DNS. If those rules cannot be installed, the daemon exits and does not start a sandbox.
- **Firewall, Docker Desktop.** The agent joins only an internal network. A forwarder on that network also joins a normal network so it can dial `host.docker.internal` on the Mac. Forwarding is off and the forwarder has no `NET_ADMIN`, so it cannot route. Each connection begins with a session token that is not placed in the agent. Linux dockerd still uses a Unix-socket mount instead of that dial. The daemon on the host still does allow, deny, ask, key injection, and the JSONL log. A helper image installs iptables inside the Docker VM when the kernel accepts it. The agent container is never privileged. See `docs/DOCKER_DESKTOP.md`.
- **DNS.** The sandbox is pointed at a resolver that answers every name with TEST-NET `203.0.113.10` and does not recurse. Direct use of that address is dropped. Queries are audited as `deny` on the `dns` channel. In proxy-container mode the forwarder relays the query to that resolver; it does not answer from its own policy.

## Known limitations

These are real gaps. They are not blocked by the current code.

1. **Docker's embedded DNS.** On a user-defined network the container resolver is `127.0.0.11`, and `dockerd` forwards to the `--dns` address. We set that address to our non-recursive sink. If a future Docker release ignores `--dns` and falls back to the host resolver, names could leak through `dockerd`. Check with a packet capture on a new Docker version.
2. **Dropped packets are not all in the JSONL log.** Traffic that never reaches the proxy (a client that clears `https_proxy` and dials an IP) is dropped by iptables and does not become a proxy `deny` line. The demo checks this path separately. A transparent redirect that logs those attempts is future work.
3. **DNS sink address.** Clients that resolve a name and then connect to `203.0.113.10` are dropped, but the name itself was visible to the sink on the host. That is logged. It is not sent to a recursive resolver.
4. **Redaction is a literal string match.** Base64, splitting, encryption, or a slightly altered copy of the key will pass through. Use credential rules only for services you trust, and keep their methods narrow. An allowed model API can also be used to exfiltrate whatever the agent can read. The allow list is the control for that.
5. **git over SSH is not mediated.** Port 22 is not allowed through the firewall, so `git push git@github.com` fails closed instead of becoming an approval. HTTPS smart HTTP is the path that can be approved.
6. **Clients that pin a public CA fail closed.** Interception works only when the process trusts the exeat CA (`SSL_CERT_FILE` and the related variables the daemon sets). A binary that ignores those variables and also ignores the proxy cannot reach the network, but it also cannot be inspected.
7. **Policy is trusted.** Whoever can write the policy or the secrets file can allow a host or point an upstream at loopback. The sandbox cannot change either file.
8. **Host root is the trust boundary.** `/proc/<daemon>/mem` or a core dump can reveal keys. The proxy process stays on the host in both network modes. The forwarder container has no secrets, no policy, and no audit file; `docker inspect` of it does not contain them. The sockets it uses are mode `0600` in a `0700` directory mounted only into that container. Do not mount the secrets file into the sandbox; the backend refuses paths that end in `secrets.env` or `ca.key`.
9. **Podman.** The same CLI is used when `docker` is absent and `podman` is present. The firewall rules assume Docker's `DOCKER-USER` chain. Podman with netavark may need different rules. Treat Podman as best-effort until it has been run through `demo/demo.sh`.
10. **Apple `container`.** Implemented from the published CLI reference and not run. See `docs/APPLE_CONTAINER.md`. vmnet isolation is not the iptables model above, so the network story on macOS 26 is unproven.
11. **Container escape.** A kernel or runtime bug can leave this network policy behind. There is no second machine boundary.
12. **Approval identity.** Approvals are accepted from any client that can connect to the host API. Binding it to localhost and a `0600` socket is the access control. Do not publish that port.
13. **Docker Desktop gateway if the VM firewall helper fails.** An internal network has no default route, so a public IP is unreachable, but the bridge gateway address is on-link. The daemon closes that path with iptables inside the VM. If that helper cannot run (privileged containers disabled, or no `iptables` binary in the VM), the daemon still starts and logs the failure, and a connection to the gateway address may succeed. It does not reach the Mac's `127.0.0.1` or the approval API. Check with the `noproxy` curls in `docs/DOCKER_DESKTOP.md`. `host.docker.internal`, `gateway.docker.internal`, and `host.containers.internal` are pinned to `203.0.113.10` so Docker Desktop's `/etc/hosts` entries cannot name the host.

## Reporting

Report a vulnerability through GitHub private vulnerability reporting on [toddw/exeat](https://github.com/toddw/exeat/security): open the Security tab and choose Report a vulnerability. Do not open a public issue, and do not send the report to an email address.

Describe the request the sandbox can make and where the secret or the packet ends up. Do not include a live key. The gaps already known are the list above.
