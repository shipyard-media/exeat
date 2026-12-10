# Architecture

exeat is three crates so a Mac app can grow beside the daemon without absorbing it.

```
exeat-core     policy, decide_network, decide_command, audit and approval types
exeat-daemon   proxy, firewall, container backends, HTTP API
exeat          CLI (`exeat daemon`, `exeat run claude`, `exeat inbox`)
```

`exeat-core` does not open sockets and does not store real secrets. `rewrite_headers` is the only function that receives a secret, and only for a header the decision already planned. The guest environment builder cannot see secrets at all.

## Process split

The daemon is the long-running process. On a Mac it is meant to be a launchd agent (`contrib/launchd/com.exeat.daemon.plist`) so sandboxes keep running after the app quits. The app talks to it over the Unix socket:

- `GET /v1/approvals` and `POST /v1/approvals/{id}/approve|deny`
- `GET /v1/events` as `text/event-stream`
- `GET /v1/audit` for the JSONL tail
- `POST /v1/sessions` to start a sandbox

The same routes are on `127.0.0.1`. The socket file is mode `0600`.

A second listener accepts approval *requests* from inside the container. On Linux it is bound to the sandbox bridge address. In proxy-container mode the forwarder carries it on its own port. It does not expose approve or deny. `docs/DOCKER_DESKTOP.md` is that mode.

## C ABI

`exeat-ffi` is a static library. cbindgen writes `crates/exeat-ffi/include/exeat.h`. The calls are `exeat_policy_parse`, `exeat_policy_summary`, `exeat_decide_network`, and `exeat_policy_free`. Decisions are JSON and do not contain secrets. `scripts/build-xcframework.sh` builds a universal static library and an xcframework on macOS.

The menu-bar app links that library only for policy validation. The inbox and the event stream stay on the Unix socket. See `docs/API.md` and `docs/MAC_APP.md`.

## Still open, in agent time

- Compiling the SwiftUI target and the xcframework on a Mac, then fixing whatever the socket layer or the linker reports: a few hours.
- Run the ignored Apple container test on a Mac after `container system start`. The design is in the tree; this environment cannot execute `container`.
- Transparent redirect so connections that skip the proxy are logged as well as dropped.
