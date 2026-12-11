import Foundation

// MARK: - Menu bar

/// What the status item shows.
public enum MenuBarState: Equatable {
    case disconnected
    case idle
    case running(agents: Int)
    case needsYou(pending: Int)

    public static func derive(connected: Bool, sessions: [SandboxSession], approvals: [Approval]) -> MenuBarState {
        let pending = approvals.filter(\.isPending).count
        if pending > 0 {
            // A pending approval matters even if the poll just failed.
            return .needsYou(pending: pending)
        }
        guard connected else { return .disconnected }
        let running = sessions.filter(\.isRunning).count
        return running > 0 ? .running(agents: running) : .idle
    }

    /// SF Symbols to try in order. The app falls back to a bundled image
    /// and then a drawn doorway if none exists on this macOS. The open door
    /// is the brand mark: it stays for running and for needs-you, where the
    /// count is drawn next to it.
    public var symbolNames: [String] {
        switch self {
        case .disconnected: return ["door.left.hand.closed", "door.left.hand.open"]
        case .idle: return ["door.left.hand.closed", "door.left.hand.open"]
        case .running: return ["door.left.hand.open", "door.left.hand.closed"]
        case .needsYou: return ["door.left.hand.open", "door.left.hand.closed"]
        }
    }

    /// Disconnected draws a diagonal slash over the closed door, so it never
    /// looks like Ready. SF Symbols 5 has no slashed door, so the slash is
    /// drawn into the same template image.
    public var isSlashed: Bool {
        self == .disconnected
    }

    /// Number drawn next to the symbol.
    public var badge: String? {
        switch self {
        case .needsYou(let pending): return pending > 99 ? "99+" : "\(pending)"
        default: return nil
        }
    }

    public var accessibilityLabel: String {
        switch self {
        case .disconnected: return "exeat, not connected to the daemon"
        case .idle: return "exeat, no agents running"
        case .running(let agents): return "exeat, \(Plural.count(agents, "agent")) running"
        case .needsYou(let pending): return "exeat, \(Plural.count(pending, "request")) waiting for you"
        }
    }

    /// The header pill: `Ready`, `2 running`, `1 pending`, `Not running`.
    public var pillText: String {
        switch self {
        case .disconnected: return "Not running"
        case .idle: return "Ready"
        case .running(let agents): return "\(agents) running"
        case .needsYou(let pending): return "\(pending) pending"
        }
    }

    /// The header's one-line status.
    public var headline: String {
        switch self {
        case .disconnected: return "Daemon not running"
        case .idle: return "Ready"
        case .running(let agents): return agents == 1 ? "Watching 1 agent" : "Watching \(agents) agents"
        case .needsYou(let pending): return pending == 1 ? "1 request needs you" : "\(pending) requests need you"
        }
    }
}

// MARK: - Protection strip

/// The four numbers in the protection strip.
public struct ProtectionTally: Equatable {
    public var allowed: Int
    public var blocked: Int
    public var keysKeptOut: Int
    public var awaiting: Int

    public init(allowed: Int = 0, blocked: Int = 0, keysKeptOut: Int = 0, awaiting: Int = 0) {
        self.allowed = allowed
        self.blocked = blocked
        self.keysKeptOut = keysKeptOut
        self.awaiting = awaiting
    }

    /// Counts from `/v1/stats` when there are some, else counted from the
    /// events at hand. `awaiting` is always the live approval list.
    public static func from(stats: Tally?, events: [DecisionEvent], approvals: [Approval]) -> ProtectionTally {
        let awaiting = approvals.filter(\.isPending).count
        if let stats {
            return ProtectionTally(
                allowed: stats.allowed,
                blocked: stats.blocked,
                keysKeptOut: stats.keysInjected,
                awaiting: awaiting
            )
        }
        var tally = ProtectionTally(awaiting: awaiting)
        for event in events {
            switch (event.channel, event.decision) {
            case ("session", _), ("approval", _), ("audit", _):
                continue
            case (_, "allow"):
                tally.allowed += 1
                if event.keyWasInjected { tally.keysKeptOut += 1 }
            case (_, "deny"):
                tally.blocked += 1
            default:
                continue
            }
        }
        return tally
    }
}

// MARK: - First run

public enum WelcomeCopy {
    public static let headline = "Run any open model as a coding agent."
    public static let subhead = "Sandboxed, on this Mac, with nothing to sign up for."
    /// SF Symbol and text under the headline. Ollama is the way in.
    /// exeat is the safe layer, not a model store.
    public static let promises: [(symbol: String, text: String)] = [
        ("desktopcomputer", "Ollama runs the model. MLX and LM Studio work too. exeat does not store model files."),
        ("network", "The sandbox reaches only that one local port, and the sites your policy lists."),
        ("key", "No account and no API key for a local model. A hosted agent keeps its sign-in on this Mac."),
        ("hand.raised", "git push waits for your OK, with the commits in front of you."),
    ]
    /// Honest limit. Not a claim about every model.
    public static let honest = "Small models are weaker at agent work. Verified so far: llama3.2 and qwen3:14b with Claude Code and Grok Build."
}

// MARK: - Session notices

public enum SessionNotice {
    /// Lines for the warning row on a session card: what the git guard
    /// undid, then the daemon's warnings for this sandbox.
    public static func lines(for session: SandboxSession, gitTamper: Int) -> [String] {
        var lines: [String] = []
        if gitTamper > 0 {
            let changes = Plural.count(gitTamper, "change")
            lines.append("exeat undid \(changes) the sandbox made to .git (hooks, config, or .git itself). What it removed is in ~/.exeat/quarantine.")
        }
        for warning in session.warnings ?? [] where !warning.isEmpty {
            let line = DisplayText.sentence(warning)
            lines.append(line.hasSuffix(".") ? line : line + ".")
        }
        return lines
    }
}

// MARK: - Today

public struct TodaySummary: Equatable {
    public var sessions: Int
    public var allowed: Int
    public var blocked: Int
    public var keysInjected: Int
    public var pushesApproved: Int
    public var pushesDenied: Int
    public var secondsRunning: Int
    /// Wall-clock time at least one sandbox ran; overlapping runs count once.
    public var activeSeconds: Int
    public var plainSessions: Int
    /// Sandboxes running now, and how many of them have no agent. One that
    /// started before midnight is not in `sessions` but did run today.
    public var runningNow: Int
    public var runningPlainNow: Int

    public init(_ tally: Tally, runningNow: Int = 0, runningPlainNow: Int = 0) {
        sessions = tally.sessions
        allowed = tally.allowed
        blocked = tally.blocked
        keysInjected = tally.keysInjected
        pushesApproved = tally.pushesApproved
        pushesDenied = tally.pushesDenied
        secondsRunning = tally.secondsRunning
        activeSeconds = tally.activeSeconds
        plainSessions = tally.plainSessions
        self.runningNow = runningNow
        self.runningPlainNow = runningPlainNow
    }

    /// Runs today, with and without an agent.
    public var runs: Int { max(sessions, runningNow) }
    public var sandboxes: Int { min(runs, max(plainSessions, runningPlainNow)) }
    public var agents: Int { runs - sandboxes }

    /// The time in the headline: wall clock when the daemon reports it, the
    /// plain sum from an older daemon.
    public var headlineSeconds: Int {
        activeSeconds > 0 ? activeSeconds : secondsRunning
    }

    /// `2 agents ran for 1h 42m.`, `2 agents and 1 sandbox ran for 1h 42m.`,
    /// `1 sandbox ran for 7m.`, or `No agents ran today.` The time is wall
    /// clock: two agents side by side for an hour "ran for 1h".
    public var headline: String {
        guard runs > 0 else { return "No agents ran today." }
        var parts: [String] = []
        if agents > 0 { parts.append(Plural.count(agents, "agent")) }
        if sandboxes > 0 { parts.append(Plural.count(sandboxes, "sandbox", "sandboxes")) }
        let who = parts.joined(separator: " and ")
        if headlineSeconds > 0 {
            return "\(who) ran for \(RunTime.short(headlineSeconds))."
        }
        return "\(who) ran."
    }

    /// What happened at the edge, from the counts. exeat lets a request out
    /// only when the policy allows it or you approved it, so "Nothing
    /// escaped" holds whenever anything ran; with blocks, they come first.
    public var outcome: String? {
        guard runs > 0 || allowed > 0 || blocked > 0 else { return nil }
        if blocked > 0 {
            return "Blocked \(Plural.count(blocked, "request")). Nothing escaped."
        }
        return "Nothing escaped."
    }

    public var isEmpty: Bool {
        sessions == 0 && allowed == 0 && blocked == 0 && keysInjected == 0 && pushesApproved == 0 && pushesDenied == 0
    }

}

// MARK: - Time

public enum RunTime {
    /// `42s`, `7m`, `1h 42m`, `3h`.
    public static func short(_ seconds: Int) -> String {
        let total = max(0, seconds)
        if total < 60 { return "\(total)s" }
        if total < 3600 { return "\(total / 60)m" }
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        return minutes == 0 ? "\(hours)h" : "\(hours)h \(minutes)m"
    }
}

/// A sandbox output line, ready for one line of UI.
public enum LogLine {
    public static let maxCharacters = 200

    /// Strip escape sequences and control characters the daemon may have
    /// missed (an older daemon), collapse whitespace, and cap the length.
    /// Nil when nothing visible is left.
    public static func display(_ raw: String) -> String? {
        var out = ""
        var scalars = raw.unicodeScalars.makeIterator()
        while let scalar = scalars.next() {
            if scalar == "\u{1B}" {
                // ESC [ … final byte, ESC ] … BEL, or ESC x.
                guard let next = scalars.next() else { break }
                if next == "[" {
                    while let c = scalars.next(), !(0x40...0x7E).contains(c.value) {}
                } else if next == "]" {
                    while let c = scalars.next(), c != "\u{07}" {}
                }
                continue
            }
            if scalar == "\t" || scalar == "\n" || scalar == "\r" {
                out.unicodeScalars.append(" ")
            } else if !CharacterSet.controlCharacters.contains(scalar) {
                out.unicodeScalars.append(scalar)
            }
        }
        let collapsed = out.split(whereSeparator: { $0 == " " }).joined(separator: " ")
        guard !collapsed.isEmpty else { return nil }
        if collapsed.count > maxCharacters {
            return String(collapsed.prefix(maxCharacters - 1)) + "…"
        }
        return collapsed
    }
}

public enum Elapsed {
    /// `0:42`, `12:05`, `1:02:03`.
    public static func clock(from start: Date, to now: Date) -> String {
        let total = max(0, Int(now.timeIntervalSince(start)))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let seconds = total % 60
        if hours > 0 {
            return String(format: "%d:%02d:%02d", hours, minutes, seconds)
        }
        return String(format: "%d:%02d", minutes, seconds)
    }

    /// `running for 12 minutes` style, for VoiceOver.
    public static func spoken(from start: Date, to now: Date) -> String {
        let total = max(0, Int(now.timeIntervalSince(start)))
        if total < 60 { return Plural.count(total, "second") }
        if total < 3600 { return Plural.count(total / 60, "minute") }
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        return minutes == 0 ? Plural.count(hours, "hour") : "\(Plural.count(hours, "hour")) \(Plural.count(minutes, "minute"))"
    }
}

extension ApprovalTiming {
    /// Under a minute left: the countdown turns to a warning color.
    public static func isUrgent(until expires: Date, now: Date) -> Bool {
        expires.timeIntervalSince(now) < 60
    }

    /// Share of the wait that is left, 0...1, for a progress ring.
    public static func fractionLeft(created: Date?, expires: Date, now: Date) -> Double {
        guard let created else { return expires > now ? 1 : 0 }
        let whole = expires.timeIntervalSince(created)
        guard whole > 0 else { return 0 }
        return min(1, max(0, expires.timeIntervalSince(now) / whole))
    }

    /// `4 minutes 10 seconds left`, for VoiceOver.
    public static func spoken(until expires: Date, now: Date) -> String {
        let seconds = Int(expires.timeIntervalSince(now))
        if seconds <= 0 { return "expired" }
        let minutes = seconds / 60
        let rest = seconds % 60
        if minutes == 0 { return "\(Plural.count(rest, "second")) left" }
        return "\(Plural.count(minutes, "minute")) \(Plural.count(rest, "second")) left"
    }
}

// MARK: - Setup checklist

public enum CheckStatus: String, Equatable {
    /// `neutral`: nothing to fix, just so you know.
    case ok, neutral, warning, problem
}

/// How a setup row offers its fix.
public enum SetupFix: Equatable {
    /// Show the command with a Copy button (it needs Terminal or sudo).
    case copy(command: String)
    /// A button that opens an app (`Docker`).
    case openApp(name: String, label: String)
    /// A button that runs a command as the user (`container system start`).
    case run(arguments: [String], label: String, display: String)
    /// A button that opens a file (`~/.exeat/secrets.env`).
    case openFile(path: String, label: String)
    /// "Sign in with Claude": copy the login command to run in Terminal,
    /// with an API key file as the second choice.
    case signIn(command: String, alternativePath: String)
    /// A button that opens a web page (`Download Ollama`).
    case openURL(url: String, label: String)
}

public struct SetupRow: Equatable, Identifiable {
    public var id: String
    public var title: String
    public var status: CheckStatus
    public var detail: String
    public var symbolName: String
    public var fix: SetupFix?

    public init(id: String, title: String, status: CheckStatus, detail: String, symbolName: String, fix: SetupFix? = nil) {
        self.id = id
        self.title = title
        self.status = status
        self.detail = detail
        self.symbolName = symbolName
        self.fix = fix
    }
}

public enum SetupChecklist {
    public static let secretsPath = "~/.exeat/secrets.env"

    public static func rows(_ report: SetupReport) -> [SetupRow] {
        var rows: [SetupRow] = []
        let backend = report.backend
        let engine = backend.name == "apple" ? "Apple container" : (backend.name == "docker" ? "Docker" : backend.name)
        var backendFix: SetupFix?
        if !backend.running {
            if backend.name == "apple" {
                backendFix = .run(arguments: ["container", "system", "start"], label: "Start", display: "container system start")
            } else if backend.name == "docker" {
                backendFix = .openApp(name: "Docker", label: "Open Docker")
            } else if let fix = backend.fix {
                backendFix = .copy(command: fix)
            }
        }
        rows.append(SetupRow(
            id: "backend",
            title: "Sandbox engine",
            status: backend.running ? .ok : .problem,
            detail: backend.running ? "\(engine) is running" : "\(engine) is not running",
            symbolName: "shippingbox",
            fix: backendFix
        ))

        let firewall = report.firewall
        if firewall.applies {
            let state = firewall.firewallState
            let status: CheckStatus = state == .active ? .ok : .problem
            let detail: String
            switch state {
            case .active: detail = "Active. The sandbox can only reach the exeat proxy."
            case .stale: detail = "Out of date. Run setup again so it covers the current bridge."
            case .missing: detail = "Not installed. Apple container sandboxes cannot start without it."
            case .notNeeded, .unknown: detail = DisplayText.sentence(firewall.detail)
            }
            rows.append(SetupRow(
                id: "firewall",
                title: "Firewall",
                status: status,
                detail: detail,
                symbolName: "flame",
                fix: status == .ok ? nil : .copy(command: firewall.fix ?? "sudo exeat setup-firewall")
            ))
        }

        rows.append(contentsOf: ollamaRows(report))
        if let mlx = mlxRow(report) {
            rows.append(mlx)
        }

        if let claude = claudeRow(report) {
            rows.append(claude)
        }

        // API keys. The Claude sign-in has its own row above.
        let configured = report.keys.filter { $0.configured && !$0.isClaudeSubscription }
        let claudeSignedIn = report.agent(.claude)?.auth == "subscription"
        let keyDetail: String
        let keyStatus: CheckStatus
        // The sign-in row is shown (as a problem, or as optional because a
        // local model works): a missing key is not a second warning.
        let claudeNeedsSignIn = claudeRow(report).map { $0.status != .ok } ?? false
        let localUsable = report.localRuntimeUp
        if configured.isEmpty && claudeSignedIn {
            keyDetail = "No API keys; Claude uses your sign-in. Codex needs OPENAI_API_KEY in \(secretsPath)."
            keyStatus = .ok
        } else if configured.isEmpty && (claudeNeedsSignIn || localUsable) {
            // The sign-in row above is the thing to do; no second warning.
            keyDetail = "No API keys. Optional if you sign in with Claude; a local Ollama model needs none."
            keyStatus = .neutral
        } else if configured.isEmpty {
            keyDetail = "No provider keys. Add one to \(secretsPath); a local Ollama model needs none."
            keyStatus = .warning
        } else {
            let names = configured.map(\.provider)
            keyDetail = names.joined(separator: ", ") + (names.count == 1 ? " key" : " keys") + " on this Mac, never in the sandbox"
            keyStatus = .ok
        }
        rows.append(SetupRow(
            id: "keys",
            title: "Keys",
            status: keyStatus,
            detail: keyDetail,
            symbolName: "key",
            fix: keyStatus == .warning ? .openFile(path: secretsPath, label: "Open secrets file") : nil
        ))
        return rows
    }

    public static let claudeLoginCommand = "exeat login claude"

    /// How Claude Code signs in: the subscription is the default path.
    /// Nil when the daemon's policy has no Claude agent or does not say.
    public static func claudeRow(_ report: SetupReport) -> SetupRow? {
        guard let claude = report.agent(.claude), claude.available, let auth = claude.auth else {
            return nil
        }
        let title = "Claude sign-in"
        switch auth {
        case "subscription":
            return SetupRow(
                id: "claude", title: title, status: .ok,
                detail: "Claude: signed in with your subscription",
                symbolName: "person.badge.key"
            )
        case "api-key":
            return SetupRow(
                id: "claude", title: title, status: .ok,
                detail: "Claude: API key. Sign in with Claude to use your subscription instead.",
                symbolName: "person.badge.key"
            )
        default:
            // With a local model that works, Claude is optional, not a problem.
            let localUsable = report.localRuntimeUp
            return SetupRow(
                id: "claude", title: title, status: localUsable ? .neutral : .problem,
                detail: localUsable
                    ? "Optional. Sign in to use Claude Code with Anthropic's models; local models need no sign-in."
                    : "Opens your browser to sign in to Claude, then keeps the sign-in on this Mac, never in the sandbox.",
                symbolName: "person.badge.key",
                fix: .signIn(command: claudeLoginCommand, alternativePath: secretsPath)
            )
        }
    }

    public static let ollamaDownloadURL = "https://ollama.com/download"
    public static let ollamaPullCommand = "ollama pull llama3.2"

    /// Installed, running, models: each row only once the one before is fine.
    /// Nil `ollama` (an older daemon) gives no rows.
    public static func ollamaRows(_ report: SetupReport) -> [SetupRow] {
        guard let ollama = report.ollama else { return [] }
        var rows: [SetupRow] = []
        if !ollama.installed {
            rows.append(SetupRow(
                id: "ollama-installed", title: "Ollama", status: .warning,
                detail: "Not installed. Ollama runs the model on this Mac. exeat does not download or store model files.",
                symbolName: "desktopcomputer",
                fix: .openURL(url: ollamaDownloadURL, label: "Download Ollama")
            ))
            return rows
        }
        rows.append(SetupRow(
            id: "ollama-installed", title: "Ollama", status: .ok,
            detail: ollama.version.map { "Installed, version \($0)" } ?? "Installed",
            symbolName: "desktopcomputer"
        ))
        if !ollama.running {
            // MLX or another local server is the runtime. Ollama being down
            // is not a warning, and a local model needs no provider key.
            if report.mlx?.running == true || report.localServer?.running == true && report.localServer?.explicit == true {
                return rows
            }
            rows.append(SetupRow(
                id: "ollama-running", title: "Ollama server", status: .warning,
                detail: "Not running. Open the Ollama app, or run ollama serve in Terminal.",
                symbolName: "play.circle",
                fix: .run(arguments: ["open", "-a", "Ollama"], label: "Open Ollama", display: "open -a Ollama")
            ))
            return rows
        }
        if !ollama.policyAllows {
            rows.append(SetupRow(
                id: "ollama-running", title: "Ollama server", status: .warning,
                detail: "Running, but the daemon's policy does not route sandboxes to it.",
                symbolName: "play.circle",
                fix: .copy(command: "exeat daemon --policy ~/.exeat/policies/ollama.yaml")
            ))
            return rows
        }
        rows.append(SetupRow(
            id: "ollama-running", title: "Ollama server", status: .ok,
            detail: "Running on this Mac. Sandboxes reach it through the proxy, and nothing else on this Mac.",
            symbolName: "play.circle"
        ))
        if ollama.models.isEmpty {
            rows.append(SetupRow(
                id: "ollama-models", title: "Models", status: .warning,
                detail: "No models yet. ollama pull llama3.2 gets a small one, about 2 GB. Small models are weaker at agent work. exeat never downloads one for you.",
                symbolName: "shippingbox",
                fix: .copy(command: ollamaPullCommand)
            ))
        } else {
            rows.append(SetupRow(
                id: "ollama-models", title: "Models", status: .ok,
                detail: "\(Plural.count(ollama.models.count, "model")) available",
                symbolName: "shippingbox"
            ))
        }
        return rows
    }

    /// MLX on the host, when the daemon reports it running.
    public static func mlxRow(_ report: SetupReport) -> SetupRow? {
        guard let mlx = report.mlx, mlx.running else { return nil }
        let model = mlx.model ?? "a model"
        let port = mlx.port.map(PortText.decimal) ?? "?"
        let state = mlx.ready ? "Ready" : "Starting"
        return SetupRow(
            id: "mlx",
            title: "MLX",
            status: .ok,
            detail: "\(state). \(model) on 127.0.0.1:\(port).",
            symbolName: "desktopcomputer"
        )
    }

    /// True when every row is fine (a neutral note is fine).
    public static func allClear(_ report: SetupReport) -> Bool {
        rows(report).allSatisfy { $0.status == .ok || $0.status == .neutral }
    }
}

// MARK: - Everything the popover shows

/// One immutable picture of the daemon, built by the app model each poll
/// and by `ExeatFixtures` for previews and snapshots.
public struct AppSnapshot: Equatable {
    public var connected: Bool
    public var health: DaemonHealth?
    public var setup: SetupReport?
    public var sessions: [SandboxSession]
    public var approvals: [Approval]
    /// Audit events, any order.
    public var decisions: [DecisionEvent]
    public var stats: StatsDocument?
    /// Last error from starting or stopping a run.
    public var message: String?

    public init(
        connected: Bool,
        health: DaemonHealth? = nil,
        setup: SetupReport? = nil,
        sessions: [SandboxSession] = [],
        approvals: [Approval] = [],
        decisions: [DecisionEvent] = [],
        stats: StatsDocument? = nil,
        message: String? = nil
    ) {
        self.connected = connected
        self.health = health
        self.setup = setup
        self.sessions = sessions
        self.approvals = approvals
        self.decisions = decisions
        self.stats = stats
        self.message = message
    }

    public static let disconnected = AppSnapshot(connected: false)

    public var running: [SandboxSession] {
        sessions.filter(\.isRunning).sorted { ($0.started ?? "") > ($1.started ?? "") }
    }

    public var pending: [Approval] {
        approvals.filter(\.isPending).sorted { ($0.expires ?? "") < ($1.expires ?? "") }
    }

    public var menuBarState: MenuBarState {
        MenuBarState.derive(connected: connected, sessions: sessions, approvals: approvals)
    }

    public var protection: ProtectionTally {
        ProtectionTally.from(stats: stats?.totals, events: decisions, approvals: approvals)
    }

    /// The warning row lines for a session card.
    public func notices(for session: SandboxSession) -> [String] {
        let fromStats = stats?.bySession[session.id]?.gitTamper
        let fromEvents = decisions.filter { $0.sandbox == session.id && $0.channel == "gitguard" && $0.decision == "tamper" }.count
        return SessionNotice.lines(for: session, gitTamper: fromStats ?? fromEvents)
    }

    public func protection(for session: SandboxSession) -> ProtectionTally {
        let pending = approvals.filter { $0.sandboxId == session.id }
        let events = decisions.filter { $0.sandbox == session.id }
        return ProtectionTally.from(stats: stats?.bySession[session.id], events: events, approvals: pending)
    }

    public var feed: [FeedLine] {
        FeedPhrasing.lines(events: decisions, sessions: sessions, approvals: approvals, limit: 30)
    }

    public var today: TodaySummary {
        TodaySummary(
            stats?.totals ?? .zero,
            runningNow: running.count,
            runningPlainNow: running.filter { ($0.agent ?? "").isEmpty }.count
        )
    }

    /// No agent ever ran today and none runs now: lead with the pitch.
    public var isFirstRun: Bool {
        running.isEmpty && (stats?.totals.sessions ?? 0) == 0 && sessions.isEmpty
    }

    /// Daemon warnings, sentence-cased for display and without repeats.
    public var warnings: [String] {
        let fromSetup = setup?.warnings ?? []
        let fromHealth = health?.warnings ?? []
        var seen = Set<String>()
        return (fromSetup + fromHealth)
            .map(DisplayText.sentence)
            .filter { seen.insert($0).inserted }
    }

    public func agentName(for approval: Approval) -> String? {
        sessions.first { $0.id == approval.sandboxId }?.agent
    }
}

// MARK: - Display text

public enum DisplayText {
    /// Daemon reasons are written to follow a colon ("the sandbox bridge is
    /// now bridge101, …"). Shown on their own they start with a capital.
    /// The lowercase brand name and text starting with a symbol or a
    /// backtick are left alone.
    public static func sentence(_ text: String) -> String {
        // Daemon text marks commands with backticks; the window shows plain text.
        let plain = text.replacingOccurrences(of: "`", with: "")
        let trimmed = plain.drop { $0.isWhitespace }
        guard let first = trimmed.first, first.isLowercase else { return String(trimmed) }
        if trimmed.hasPrefix("exeat") { return String(trimmed) }
        return first.uppercased() + trimmed.dropFirst()
    }
}
