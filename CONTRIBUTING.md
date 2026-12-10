# Contributing

exeat is Apache-2.0. The Mac app under `apps/mac` is MIT. Copyright is "a software engineer". Do not add an employer, and do not put a real API key in a commit, a log, or an issue.

## Check

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd apps/mac && swift test
```

Proxy tests do not need Docker. The containment tests skip themselves when `docker info` fails. `sh -n install.sh` is enough for the install script. `scripts/build-dmg.sh` and `scripts/build-xcframework.sh` run on macOS.

## Changes

Keep a change small enough to read. Commit as yourself. Do not add `Co-authored-by` trailers for tools. Do not force-push a branch someone else is using.

`crates/exeat-core/src/brand.rs` is the only place the product name is spelled out. New paths and environment variables should come from that constant.

The network containment in `crates/exeat-daemon/src/containment.rs` and `forwarder/` is security-sensitive. A behavior change there needs a test that shows the agent still cannot reach the network except through the proxy.

## Reporting a bypass

Describe the request the sandbox can make and where the packet or the secret ends up. Do not include a live key. `SECURITY.md` lists the gaps that are already known.
