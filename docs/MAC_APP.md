# Mac app

`apps/mac` is the reference menu-bar client. The app directory is MIT licensed. The Rust core it links stays Apache-2.0.

This tree was written on Linux. On macOS 27.2 with Xcode and Swift 6.4, `swift test`, `swift build`, and a headless `xcodebuild build` passed for an earlier version, and the Unix-socket client and `ExeatPolicyCheck` were exercised from a command-line harness. The redesigned window (`ExeatUI`), the rewired `AppModel`, and `ExeatSnapshots` described below have **not been compiled on a Mac yet**; they were parse-checked with the Linux Swift 6.2.3 toolchain and reviewed against the macOS 14 SDK. Everything they display is computed in `ExeatClient`, which builds and is unit-tested on Linux.

## What the app is for

Your AI agent is working; exeat keeps it on a leash; you stay in control. The window answers three questions in that order: does anything need me, what is the agent doing right now, and what did exeat stop or protect today.

## The window

The menu bar window is 400 points wide and grows with its content up to 640 points, then scrolls. It has the standard macOS look: system fonts, SF Symbols, the menu bar window's own material, and semantic system colors that follow light and dark mode. The system accent (System Settings → Appearance, blue by default) marks the primary action and the selected or active state: Start and Approve (standard prominent buttons, so the system picks the text color), the selected agent tile, the running dot, the header door, the countdown pill, and links. Green means protected or OK, red means blocked, yellow is a warning; everything else is `.primary`/`.secondary`. Cards use the control background color with a full separator-colored border, and section labels are small uppercase captions. A card that needs you is filled faintly and bordered all the way round in the accent. Nothing has a one-sided accent stripe.

The roles are named once in `ExeatTheme` (ExeatUI). Accent-colored elements draw with SwiftUI's `.tint` shape style, which is the system accent in the app; there is no hard-coded brand color. Focus rings are the system's.

**Needs you.** Each pending approval is a card at the top, filled faintly and bordered all the way round in the accent. For a `git push` it reads "claude wants to push 3 commits to origin/main", then the branch, tags for a new branch, rewritten history, or a delete, up to five commit subjects with short hashes, and the number of files changed with the first three paths. A countdown in an accent-bordered pill shows how long until the request is refused, red under a minute. Approve is the prominent button and Deny a plain bordered one; on the first card, ⌘↩ approves and ⌘⌫ denies. "Always allow github.com until the daemon restarts" is a smaller link under them. Push details come from the daemon's `push` field (`docs/API.md`); without them the card shows the request line.

**Running.** A protection strip counts, for today: requests allowed, requests blocked, keys kept out (requests where the daemon added the real key on the way out), and requests awaiting you. Under it, one card per sandbox shows the agent's letter badge and name ("Sandbox" for a run started without an agent), a running dot in the accent, the project folder, elapsed time (ticking every second), the engine, and a quiet Stop button, then the latest line the agent printed in a small monospaced field (from `last_line`, single line, truncated in the middle, escapes stripped, at most 200 characters). When the git guard has put something back for that sandbox, or the daemon has a warning about it (a worktree project whose git dir is outside the folder), the card shows a yellow warning row, filled and bordered all the way round: "exeat undid 2 changes the sandbox made to .git (hooks, config, or .git itself). What it removed is in ~/.exeat/quarantine." The count is `git_tamper` for that sandbox from `/v1/stats`. The feed says what happened: "Stopped claude from planting a git hook in billing-api", "Stopped claude from changing .git/config in billing-api", "Stopped claude from replacing .git in billing-api". `SECURITY.md` ("Git hooks and config") explains the mounts and the guard. The feed below reads in plain English, newest first: "Blocked claude from reaching pastebin.com", "Added your Claude sign-in for api.anthropic.com — never visible to the agent" (or "Added your Anthropic key…" for an API key), "claude wants to push 3 commits to origin/main", "You stopped claude", "Started a sandbox in proj-gui". "Audit log" opens the JSONL file. "Start another" in the footer opens the Start panel.

**First run and idle.** With no agent run today, the window opens on a local model. The headline is "Run any open model as a coding agent." and the subhead is "Sandboxed, on this Mac, with nothing to sign up for." Under that: Ollama runs the model and MLX and LM Studio work too (exeat does not store model files); a local run reaches only that one local port; a local model needs no account and no API key; git push waits for you. A caption says small models are weaker at agent work, and that llama3.2 and qwen3:14b are what has been verified with Claude Code and Grok Build. Setup comes next, then the start panel. The panel keeps the project folder row (an open panel; the choice is kept in the app model, so it survives the window closing while the panel is up, and the last folder is remembered) and "What should it do?". For a local model it then has an Ollama / Local server switch, a model picker (or a text field), a warning when the model likely cannot call tools, a "Run with" picker limited to the routes that server probed (Claude Code needs /v1/messages, Codex needs /v1/responses, Grok Build needs /v1/chat/completions), and a "Local server or MLX" disclosure: the URL (127.0.0.1 only), the install commands when mlx-lm is missing (`pip install mlx-lm`, `uv tool install mlx-lm`, and exeat does not install it), curated models that start the server, and download progress while it runs. Signed-in agents sit under "Also works with". The sandbox has no terminal, so the agent runs that one task on its own and stops. The button reads "Start llama3.2 in weather-app" for a local model, or "Start Claude in weather-app" for a hosted one. It stays disabled until there is a folder, a task, and (for a local run) a model, with the reason under it. Claude against a non-Ollama server stays disabled and says the server does not speak the Anthropic API. It starts through `POST /v1/runs`. The equivalent Terminal command is shown with a Copy button. After a successful start the folder is kept and the task is cleared. A setup check sits above the panel on first run, and beside it later:

- Sandbox engine: Apple container or Docker, running or not. The fix is a Start button (`container system start`) or Open Docker.
- Firewall, on Apple container only: active, stale (installed but not covering the bridge in use, pf disabled, or a restart since setup), or missing, with `sudo exeat setup-firewall` to copy.
- Ollama, when the daemon reports it: installed (Download Ollama opens ollama.com), the server running, and models. With none, the row copies `ollama pull llama3.2`. exeat does not download the model.
- Claude sign-in: "Claude: signed in with your subscription", "Claude: API key", or, when Claude has no credential, one short line (it opens your browser to sign in and keeps the sign-in on this Mac, never in the sandbox). When a local model can run, that row is a note, not a problem. Otherwise a prominent "Sign in with Claude" button copies `exeat login claude`, and "or use an API key" opens `~/.exeat/secrets.env`. The Keys row under it is then a neutral note ("No API keys. Optional if you sign in with Claude; a local Ollama model needs none.") rather than a second warning. Text in the window has no backticks; commands from the daemon are shown plain. While Claude has no credential, Start for Claude stays disabled and says to sign in first. A local model does not need that sign-in.
- Keys: which API keys are configured, by name only. With none and no way for Claude to sign in shown above, it warns and a button opens `~/.exeat/secrets.env`.

After the first run, the idle window shows a compact row with a prominent "Start an agent" button that opens the same panel, the setup check only when something is wrong, and the day's summary.

**What exeat did today.** A headline from real counts, "2 agents ran for 1h 30m." ("1 agent ran for 7m.", "2 agents and 1 sandbox ran for 1h 42m.", "1 sandbox ran for 7m.", or "No agents ran today."), then what happened at the edge: "Blocked 14 requests. Nothing escaped." when anything was blocked, otherwise "Nothing escaped." exeat lets a request out only when the policy allows it or you approved it, which is why that sentence holds. The time is wall clock, `active_seconds` from `/v1/stats`: two agents that ran side by side for an hour "ran for 1h", not 2h. A "sandbox" is a run started without an agent (`plain_sessions`); a sandbox started before midnight and still running counts as having run today. Six counts follow: sessions, allowed, blocked, keys added, pushes approved, pushes refused. It comes from `GET /v1/stats?since=<local midnight>`.

**Daemon not running.** The window says so, explains that the daemon holds the keys and the queue, and shows `exeat daemon` to copy.

**Menu bar icon.** One template image per state, so the menu bar tints it. `door.left.hand.open` is the brand mark: it shows while agents run, and with the count drawn beside it when requests wait for you. Ready is `door.left.hand.closed`. When the daemon is not running, the closed door gets a diagonal slash drawn into the same image (SF Symbols 5 has no slashed door), so it never looks like Ready. Each state lists a fallback symbol; then the bundled `MenuBarIcon.png`; then a doorway drawn in code, slashed the same way when disconnected. The accessibility label says the state in words ("exeat, 2 requests waiting for you").

Every control has an accessibility label; counts and countdowns are read as words ("4 minutes 10 seconds left").

## How it is built

- `ExeatClient` (Foundation only, builds on Linux): models and decoding for every endpoint, `FeedPhrasing` (audit event → sentence), `ProtectionTally`, `TodaySummary`, `MenuBarState`, `SetupChecklist`, countdown and elapsed formatting, `RunCommand` (the `exeat run` line, quoted like the daemon quotes it), `StartRunForm`, and `AppSnapshot`, which bundles one poll. `ExeatFixtures` has recorded JSON for every state and `ExeatFixtures.snapshot(_:)` builds an `AppSnapshot` for each. `swift test` covers all of it.
- `ExeatUI` (macOS): the SwiftUI views. They take an `AppSnapshot`, a binding to the form, and a `PopoverActions` value of closures, so they hold no daemon state and render the same in the app, in Xcode previews, and in the snapshot tool. An environment value (`exeatFixedNow`) pins the clock for previews and snapshots. `Previews.swift` has a `#Preview` for each state.
- `ExeatApp`: the `App`, `AppModel` (polls health, sessions, approvals, decisions, and stats every 2 seconds and setup every 30), notifications, settings, and the Unix-socket client. It is the only target that links `ExeatFFI`.
- `ExeatSnapshots`: renders the states to PNG. It depends on `ExeatUI` and `ExeatClient` only, so it builds without `dist/libexeat_ffi.a`.

## Screenshots

On a Mac with macOS 14 or later:

```sh
scripts/app-screenshots.sh            # writes ./app-screenshots
scripts/app-screenshots.sh /tmp/shots
```

It runs `swift run -c release ExeatSnapshots <outdir>` in `apps/mac` and writes `<state>-light@2x.png` and `<state>-dark@2x.png` for every `PreviewState`, including `first-run`, `ollama-missing`, `ollama-no-models`, `tool-warning`, `local-server`, `mlx-missing`, `mlx-running`, `signed-out`, `setup-problems`, `running`, `needs-approval`, `today`, and `disconnected`, plus `first-run-start`, `first-run-ollama`, `running-start-another`, and `menu-bar-icons`. Each view is hosted in an offscreen window at 400 points with a blue tint and cached at twice its size, which draws AppKit-backed controls. `--image-renderer` uses SwiftUI's `ImageRenderer` instead; it draws buttons, pickers, and text fields as placeholders. On Linux the script exits 2 and points at `swift test`.

`EXEAT_MOCK=<state>` (for example `EXEAT_MOCK=today swift run ExeatApp`) fills the live window from the same fixtures without a daemon; any other value, such as `1`, shows `needs-approval`.

### Launch switches for live screenshots and debugging

Read once at launch (`LaunchOptions` in `ExeatClient`). Nothing here is saved to Settings.

- `EXEAT_SOCKET=/path/to/exeat.sock` talks to that daemon socket. It wins over the path saved in Settings → Daemon and does not overwrite it; Settings shows a note while it is in effect. `~` is expanded.
- `EXEAT_DEBUG_WINDOW=1` (also `true`, `yes`, `on`) opens, besides the menu bar item, an ordinary titled window named "exeat (debug)" with the same content at its natural width (400 points). The app switches to a regular activation policy and comes to the front, so `screencapture -l` or AppleScript can find the window. It shows live daemon data, or fixture data with `EXEAT_MOCK`, and its buttons do what the menu bar window's do. The status item keeps working.

```sh
# A second daemon's socket, in a window a script can capture:
EXEAT_SOCKET=/tmp/e2e/exeat.sock EXEAT_DEBUG_WINDOW=1 swift run ExeatApp
# Fixture data, same window:
EXEAT_MOCK=running EXEAT_DEBUG_WINDOW=1 swift run ExeatApp
# From the bundle:
EXEAT_DEBUG_WINDOW=1 dist/dmg-root/Exeat.app/Contents/MacOS/ExeatApp
```

## Notifications

`UNUserNotificationCenter` traps when the process is not an app bundle, so the app touches it only when `Bundle.main.bundleIdentifier` is set and the bundle path ends in `.app` (the `Exeat.app` from `scripts/build-dmg.sh`). Then it:

- asks for `.alert` and `.sound` at launch,
- registers category `exeat.approval` with Approve and Always allow (both require unlocking the Mac) and Deny (destructive), which call the daemon over the Unix socket,
- sets itself as delegate, so actions work and banners show while Exeat is frontmost,
- posts one notification per approval id, with the id as the request identifier, and removes it once the approval is approved, denied, or expired. The title is "Approve git push?"; for a push with details the body is the same headline as the card plus the first three commit subjects.

Outside a bundle (`swift run`), or when notifications are turned off, a new approval plays the Glass sound and the menu bar count is the signal. Settings → Notifications → Send test notification posts a sample banner, or says why it cannot.

Settings stores the policy path and socket path, validates the policy through `exeat-ffi`, opens the audit log, and installs or removes the launch agent.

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
5. Start a daemon: `exeat daemon --policy policies/claude.yaml --secrets ~/.exeat/secrets.env`. On Apple silicon with macOS 26 or later, Apple container is selected when `container system status` succeeds. Otherwise Docker Desktop selects proxy-container mode. The setup check names the engine from `/v1/setup`, and each session card shows it. `docs/APPLE_CONTAINER.md` and `docs/DOCKER_DESKTOP.md` cover the two network designs.
6. `scripts/app-screenshots.sh` writes 22 PNGs without `dist/libexeat_ffi.a`. Open them: every state is legible in light and dark, `first-run` shows Claude signed in and `signed-out` shows the Sign in with Claude row, the accent is a fixed blue (the snapshot tool sets `.tint(.blue)` so images do not depend on the Mac's settings) on Start, Approve, the selected tile, the running dot, the door, and the countdown, buttons and tiles are drawn (not placeholders), and no card has a one-sided colored edge. The today image reads "2 agents ran for 1h 30m." for two one-hour runs that overlapped.
7. `EXEAT_MOCK=first-run swift run ExeatApp`, then `running`, `needs-approval`, `today`, `setup-problems`, `disconnected`: each matches its screenshot, elapsed times and countdowns tick, and Approve or Deny removes the mock card. ⌘↩ and ⌘⌫ act on the first card.
8. Run it without `EXEAT_MOCK` against a daemon. The window connects to `~/.exeat/exeat.sock`, and `curl --unix-socket ~/.exeat/exeat.sock http://exeat/v1/setup` matches the setup check. Start an agent: choose a folder (the window closes behind the panel and reopens with the folder filled in), pick Claude; Start stays disabled until you type a task such as "say hi". Start. A session card appears with the folder and a ticking time, and the container log shows Claude answering (or "Invalid API key" with a placeholder key) instead of "Input must be provided"; `exeat run --project … claude --permission-mode acceptEdits -p 'say hi'` in the window matches what `/v1/runs` returned. Stop removes it and the feed says "You stopped claude".
9. Build `Exeat.app` with `scripts/build-dmg.sh` and launch it from `dist/dmg-root`. Allow notifications when asked. Without opening the menu, commit twice in the project folder from inside the sandbox and `git push`: a banner "Approve git push?" with "claude wants to push 2 commits to origin/main" and the subjects appears once, and the card shows the same with the files. Approve from the banner (it asks to unlock first if the screen is locked) and the push finishes; the banner goes away. With notifications turned off for Exeat, a new approval plays a sound instead. `swift run ExeatApp` must not crash; it plays the sound.
10. From a sandbox, trigger `git push`. The card and a notification appear. Approve lets the push finish. "Always allow github.com until the daemon restarts" makes a second push to that host proceed without a new card. Deny makes git print `exeat: push denied by human`. The protection strip's "Awaiting you" goes to 1 and back to 0, and the today summary counts the push.
11. Settings → Validate policy on `policies/claude.yaml` prints a JSON summary from `exeat_policy_summary` (`"name":"exeat"`). A file with `version: 99` shows the parse error.
12. Settings → Install launch agent copies `com.exeat.daemon.plist` into `~/Library/LaunchAgents` and bootstraps it. Remove unloads it. If you later embed the plist at `Contents/Library/LaunchAgents` inside an app bundle, Install uses `SMAppService` instead. Confirm with `launchctl print gui/$UID/com.exeat.daemon`.

Rough agent time to do that pass on a Mac and fix what the compiler or the socket layer rejects: a few hours, longer if the xcframework link line or `sockaddr_un` layout needs a second edit.
