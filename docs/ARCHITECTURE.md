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

A second listener, bound only to the sandbox bridge address, accepts approval *requests* from inside the container. It does not expose approve or deny.

## Future C ABI

No C bindings are built in this milestone. The intended shape, matching the way Ghostty publishes `libghostty`, is a later `exeat-ffi` crate with `crate-type = ["staticlib", "cdylib"]` and a small `extern "C"` surface over the core:

```c
/* JSON in, JSON out. err is a caller buffer. Returns 0 on success. */
int exeat_policy_parse(const char *yaml, size_t len, char *err, size_t err_len);
int exeat_decide_network(const char *request_json, char *out, size_t out_len);
int exeat_decide_command(const char *request_json, char *out, size_t out_len);
```

`decide_network` already serializes to JSON and the payload has no secret field. A SwiftUI app would link the static library to validate a policy offline, and would use the Unix socket for the live inbox. The daemon stays a separate process. Rust is the implementation language because an `extern "C"` boundary on this core crate links into Swift as a static library, and the CLI and daemon still ship as one static binary.

## What is left, in agent time

- The `exeat-ffi` crate and a Swift package that parses a policy: a few hours.
- A SwiftUI inbox on the Unix socket, plus the launchd plist wired into an app bundle: on the order of a day.
- Running the Apple `container` backend on a Mac and fixing whatever vmnet does with the bridge address: a few hours once the machine is available, longer if the host proxy is not reachable from an `--internal` network.
- Transparent redirect so connections that skip the proxy are logged, not only dropped.
