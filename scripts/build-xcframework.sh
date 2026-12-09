#!/bin/sh
# Build a universal static library and an xcframework for the exeat C ABI.
# Run this on macOS. Linux builds the static library for the host only.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "xcframework creation needs macOS (lipo and xcodebuild)."
  echo "On this machine: cargo build --release -p exeat-ffi"
  echo "The generated header is written next to the build, and a copy is committed at crates/exeat-ffi/include/exeat.h"
  exit 2
fi

rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --target aarch64-apple-darwin -p exeat-ffi
cargo build --release --target x86_64-apple-darwin -p exeat-ffi
mkdir -p dist
lipo -create \
  target/aarch64-apple-darwin/release/libexeat_ffi.a \
  target/x86_64-apple-darwin/release/libexeat_ffi.a \
  -output dist/libexeat_ffi.a
rm -rf dist/ExeatFFI.xcframework
xcodebuild -create-xcframework \
  -library target/aarch64-apple-darwin/release/libexeat_ffi.a -headers crates/exeat-ffi/include \
  -library target/x86_64-apple-darwin/release/libexeat_ffi.a -headers crates/exeat-ffi/include \
  -output dist/ExeatFFI.xcframework
echo "Wrote dist/libexeat_ffi.a and dist/ExeatFFI.xcframework"
