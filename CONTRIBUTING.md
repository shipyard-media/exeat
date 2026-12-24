# Contributing

exeat is Apache-2.0. The Mac app under `apps/mac` is MIT. Copyright is "a software engineer". Do not add an employer, and do not put a real API key in a commit, a log, or an issue.

## Check

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd apps/mac && swift test
```

CI runs on Linux only. GitHub's Mac runners were a bottleneck, so before merging also run these on a Mac:

```sh
cargo clippy --workspace --all-targets --features test-harness -- -D warnings
cargo test --workspace --features test-harness
./scripts/build-xcframework.sh && (cd apps/mac && swift test)   # with the Mac app, which Linux leaves out
cargo build -p exeat-cli
./target/debug/exeat setup-firewall --print --iface bridge100 | sudo pfctl -nvf -   # parses the rules, loads nothing
```

Proxy tests do not need Docker. The containment tests skip themselves when `docker info` fails. `sh -n install.sh` is enough for the install script. `scripts/build-dmg.sh` and `scripts/build-xcframework.sh` run on macOS.

## Changes

Keep a change small enough to read. Commit as yourself. Do not add `Co-authored-by` trailers for tools. Do not force-push a branch someone else is using.

`crates/exeat-core/src/brand.rs` is the only place the product name is spelled out. New paths and environment variables should come from that constant.

The network containment in `crates/exeat-daemon/src/containment.rs` and `forwarder/` is security-sensitive. A behavior change there needs a test that shows the agent still cannot reach the network except through the proxy.

## Reporting a bypass

Use GitHub private vulnerability reporting on [shipyard-media/exeat](https://github.com/shipyard-media/exeat/security): Security tab, Report a vulnerability. Do not open a public issue and do not email a key. Describe the request the sandbox can make and where the packet or the secret ends up. `SECURITY.md` is the threat model and lists the gaps that are already known.

The repository is [github.com/shipyard-media/exeat](https://github.com/shipyard-media/exeat). The site is [exeat.dev](https://exeat.dev).
