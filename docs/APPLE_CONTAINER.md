# Apple container backend

Status: **implemented, untested.** This repository was developed on Linux. The `container` CLI from [apple/container](https://github.com/apple/container) runs on macOS 26 on Apple silicon and is not available in this environment. `AppleBackend::tested()` returns false, and `exeat daemon --backend apple` refuses to create a network here.

The argv is built from the command reference in that repository (current `main` as of December 2026):

- `container network create --internal --subnet 192.168.220.0/24 <name>`
- `container run --detach --rm --name … --network … --user 65534:65534 --cap-drop ALL --read-only --tmpfs /tmp --tmpfs /work --workdir /work --dns <gateway> --env KEY=VALUE --mount type=bind,source=…,target=…,readonly <image> <command>`
- `container delete --force <id>`
- `container network delete <name>`

A unit test locks those strings and checks that a real secret is not among the `--env` values. The gateway is assumed to be the first host address of the subnet (`192.168.220.1`). That assumption has not been checked against `container network inspect`.

## How to test on a Mac

1. Install the `container` tool and run `container system start` on macOS 26, Apple silicon.
2. Build exeat: `cargo build -p exeat-cli`.
3. Discover the bridge before trusting the assumed gateway:

   ```sh
   container network create --internal --subnet 192.168.220.0/24 exeat-probe-net
   container run --detach --name exeat-probe --network exeat-probe-net --rm alpine:3.20 sleep 60
   container ls
   container network inspect exeat-probe-net
   ```

   Note the subnet, the container IP, and whether any IPv6 prefix was assigned. From the container, try to reach the host:

   ```sh
   container exec exeat-probe wget -qO- --timeout=3 http://192.168.220.1:17331/v1/health || true
   ```

4. If that request reaches a daemon bound on the gateway, start `exeat daemon --backend apple --policy policies/demo.yaml --secrets ./secrets.env` and run `demo/inside.sh` with `container run` flags equivalent to the ones in `apple::run_args`.
5. If the gateway is not reachable, the host proxy cannot sit on the vmnet bridge the way it sits on a Docker bridge. Stop there and record the inspect output. Do not weaken `--internal` just to get a demo.
6. Confirm IPv6: if inspect shows a v6 subnet, an IPv6 path may exist that the current backend does not filter. Treat that as an open bypass until it is closed.
7. Remove the probe: `container delete --force exeat-probe` and `container network delete exeat-probe-net`.

Until those steps have been run, the Docker backend is the one the demo and the firewall tests describe.
