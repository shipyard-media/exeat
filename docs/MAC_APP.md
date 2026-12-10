# Mac app

`apps/mac` is the reference menu-bar client. The app directory is MIT licensed. The Rust core it links stays Apache-2.0.

This tree was written on Linux. On macOS 27.2 with Xcode and Swift 6.4, `swift test`, `swift build`, and a headless `xcodebuild build` pass, and the Unix-socket client and `ExeatPolicyCheck` were exercised from a command-line harness. The SwiftUI windows, notifications, and the launch agent / SMAppService paths have **not been run**. The Codable and HTTP helpers in `ExeatClient` have unit tests that also run with the Swift toolchain on Linux.

## What the app does

- Menu-bar shield. A count sits next to the icon while approvals are waiting.
- Popover lists agent sessions and a live feed of allow, deny, and ask decisions, including whether a key was injected.
- An approval card offers Approve, Deny, and Always allow for this session. A notification carries the same actions.
- Settings stores the policy path and socket path, validates the policy through `exeat-ffi`, opens the audit log, and installs or removes the launch agent.

The popover uses system materials and SF Symbols. Cards are filled rounded rectangles. Status is a separate symbol, not a one-sided stripe on a rounded card.

`EXEAT_MOCK=1` fills the popover from `ExeatFixtures` so SwiftUI previews and a local run can be inspected without a daemon.

## Build the C library

On a Mac, from the repository root:

```sh
chmod +x scripts/build-xcframework.sh
./scripts/build-xcframework.sh
```

That produces `dist/libexeat_ffi.a` (universal) and `dist/ExeatFFI.xcframework`. The script exits 2 on Linux; there, `cargo build --release -p exeat-ffi` is enough to refresh the header at `crates/exeat-ffi/include/exeat.h`. The copy the Swift module compiles is `apps/mac/Sources/CExeat/include/exeat.h`. Keep those two headers the same after a signature change.

## Build and run the app

The package builds with Swift Package Manager. Xcode drives the same package.

```sh
cd apps/mac
swift build \
  -Xlinker -L -Xlinker "$PWD/../../dist" \
  -Xlinker -L -Xlinker "$PWD/../../target/release"
swift run ExeatApp \
  -Xlinker -L -Xlinker "$PWD/../../dist"
```

Or open the package in Xcode and add `dist` to Library Search Paths, then:

```sh
xcodebuild -scheme ExeatApp -destination 'platform=macOS' \
  OTHER_LDFLAGS='-L$SRCROOT/../../dist -lexeat_ffi'
```

`ExeatClient` alone does not link Rust. On Linux `swift test` builds only that library. On macOS it also builds `ExeatApp`, so run `./scripts/build-xcframework.sh` first. `Package.swift` adds `dist` to the linker search path, so the `-L` flags above and `OTHER_LDFLAGS` are optional.

## Verify on a Mac

1. `cargo test --workspace` still passes.
2. `./scripts/build-xcframework.sh` writes `dist/ExeatFFI.xcframework`. `lipo -info dist/libexeat_ffi.a` lists `x86_64` and `arm64`.
3. `cd apps/mac && swift test` passes.
4. `swift build` of `ExeatApp` with the linker path above succeeds.
5. Start a daemon: `exeat daemon --policy policies/claude.yaml --secrets ~/.exeat/secrets.env`. On Apple silicon with macOS 26 or later, Apple container is selected when `container system status` succeeds. Otherwise Docker Desktop selects proxy-container mode. The menu-bar status line shows the backend from `/v1/health`. `docs/APPLE_CONTAINER.md` and `docs/DOCKER_DESKTOP.md` cover the two network designs.
6. `EXEAT_MOCK=1 swift run ExeatApp` shows the fixture session, the git-push card, and the three feed rows. Approve and Deny only change the preview list.
7. Run it again without `EXEAT_MOCK`. The menu bar connects to `~/.exeat/exeat.sock`. `curl --unix-socket ~/.exeat/exeat.sock http://exeat/v1/health` matches the status line.
8. From a sandbox, trigger `git push`. The card and a notification appear. Approve lets the push finish. Always allow makes a second push to that host proceed without a new card. Deny returns a 403 to the agent.
9. Settings → Validate policy on `policies/claude.yaml` prints a JSON summary from `exeat_policy_summary` (`"name":"exeat"`). A file with `version: 99` shows the parse error.
10. Settings → Install launch agent copies `com.exeat.daemon.plist` into `~/Library/LaunchAgents` and bootstraps it. Remove unloads it. If you later embed the plist at `Contents/Library/LaunchAgents` inside an app bundle, Install uses `SMAppService` instead. Confirm with `launchctl print gui/$UID/com.exeat.daemon`.

Rough agent time to do that pass on a Mac and fix what the compiler or the socket layer rejects: a few hours, longer if the xcframework link line or `sockaddr_un` layout needs a second edit.
