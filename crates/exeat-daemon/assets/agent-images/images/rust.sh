#!/bin/sh
# The newest stable Rust, whole and read-only, with the C compiler and linker it needs, for a
# coding agent that builds and tests the project it changes. Dockerfile.tools has the same steps
# for the commands an app runs.
set -eu
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gcc g++ libc6-dev make pkg-config
rm -rf /var/lib/apt/lists/*
export RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/tmp/cargo
curl --proto '=https' --tlsv1.2 -fsSL \
  "https://static.rust-lang.org/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init" -o /tmp/rustup-init
chmod 755 /tmp/rustup-init
/tmp/rustup-init -y --no-modify-path --profile minimal --component clippy --component rustfmt --default-toolchain stable
rm -rf /tmp/rustup-init /tmp/cargo
# Linked straight from the toolchain, past rustup's own stand-ins, which want a home to write to.
for program in /usr/local/rustup/toolchains/*/bin/*; do ln -s "$program" /usr/local/bin/; done
unset RUSTUP_HOME CARGO_HOME
cargo --version
cargo clippy --version
cargo fmt --version
# Builds and runs a program: an image that can't isn't finished.
echo 'fn main() {}' > /tmp/a.rs
rustc -o /tmp/a /tmp/a.rs
/tmp/a
rm -rf /tmp/a /tmp/a.rs /root/.cargo
