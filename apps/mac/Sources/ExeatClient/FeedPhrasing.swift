import Foundation

/// How a feed line is drawn. Views map each tone to a symbol color.
public enum FeedTone: String, Equatable {
    case allowed
    case blocked
    case keyInjected
    case waiting
    case approved
    case denied
    case session
    case neutral
}

/// One plain-English line in the activity feed.
public struct FeedLine: Equatable, Identifiable {
    public var id: String
    public var text: String
    public var symbolName: String
    public var tone: FeedTone
    public var date: Date?
    public var sandbox: String?

    public init(id: String, text: String, symbolName: String, tone: FeedTone, date: Date?, sandbox: String?) {
        self.id = id
        self.text = text
        self.symbolName = symbolName
        self.tone = tone
        self.date = date
        self.sandbox = sandbox
    }
}

/// What the phrasing needs besides the event: which agent and folder each
/// sandbox is, and the approvals an ask refers to.
public struct FeedContext: Equatable {
    public var agentBySandbox: [String: String]
    public var folderBySandbox: [String: String]
    public var approvalsById: [String: Approval]
    /// Sandboxes started without an agent (`exeat run --image … -- cmd`).
    public var plainSandboxes: Set<String>
    /// The Ollama model of each sandbox that runs a local model.
    public var localModelBySandbox: [String: String] = [:]

    public init(
        agentBySandbox: [String: String] = [:],
        folderBySandbox: [String: String] = [:],
        approvalsById: [String: Approval] = [:],
        plainSandboxes: Set<String> = []
    ) {
        self.agentBySandbox = agentBySandbox
        self.folderBySandbox = folderBySandbox
        self.approvalsById = approvalsById
        self.plainSandboxes = plainSandboxes
    }

    public init(sessions: [SandboxSession], approvals: [Approval]) {
        var agents: [String: String] = [:]
        var folders: [String: String] = [:]
        var plain: Set<String> = []
        for session in sessions {
            if let agent = session.agent, !agent.isEmpty {
                agents[session.id] = agent
            } else {
                plain.insert(session.id)
            }
            if let folder = session.folderName { folders[session.id] = folder }
        }
        self.init(
            agentBySandbox: agents,
            folderBySandbox: folders,
            approvalsById: Dictionary(approvals.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first }),
            plainSandboxes: plain
        )
        for session in sessions where session.isLocal {
            if let model = session.model, !model.isEmpty {
                localModelBySandbox[session.id] = model
            }
        }
    }
}

public enum Plural {
    /// `1 commit`, `3 commits`.
    public static func count(_ n: Int, _ singular: String, _ plural: String? = nil) -> String {
        "\(n.formatted(.number)) \(n == 1 ? singular : (plural ?? singular + "s"))"
    }
}

public enum FeedPhrasing {
    /// Display name of the provider whose key is injected for `host`.
    public static func provider(forHost host: String) -> String? {
        let host = host.lowercased()
        let known: [(String, String)] = [
            ("anthropic.com", "Anthropic"),
            ("openai.com", "OpenAI"),
            ("googleapis.com", "Google"),
            ("mistral.ai", "Mistral"),
            ("groq.com", "Groq"),
            ("openrouter.ai", "OpenRouter"),
            ("github.com", "GitHub"),
            ("githubusercontent.com", "GitHub"),
        ]
        return known.first { host == $0.0 || host.hasSuffix("." + $0.0) }?.1
    }

    /// Who acted: a named agent, a sandbox started without one, or an
    /// agent this window knows nothing about.
    enum Actor: Equatable {
        case agent(String)
        case sandbox
        case unknown

        /// For the start of a sentence: `claude`, `A sandbox`, `Your agent`.
        /// Agent names stay as written ("claude wants to …").
        var sentenceStart: String {
            switch self {
            case .agent(let name): return name
            case .sandbox: return "A sandbox"
            case .unknown: return "Your agent"
            }
        }

        /// Mid-sentence: `claude`, `a sandbox`, `your agent`.
        var inline: String {
            switch self {
            case .agent(let name): return name
            case .sandbox: return "a sandbox"
            case .unknown: return "your agent"
            }
        }
    }

    static func actor(_ event: DecisionEvent, _ context: FeedContext) -> Actor {
        if let sandbox = event.sandbox {
            if let agent = context.agentBySandbox[sandbox] {
                return .agent(agent)
            }
            if context.plainSandboxes.contains(sandbox) {
                return .sandbox
            }
        }
        if event.channel == "session" {
            // The daemon puts the agent in `command`; a run without one has none.
            if let agent = event.command, !agent.isEmpty {
                return .agent(agent)
            }
            return .sandbox
        }
        return .unknown
    }

    static func who(_ event: DecisionEvent, _ context: FeedContext) -> String {
        actor(event, context).sentenceStart
    }

    static func whoInline(_ event: DecisionEvent, _ context: FeedContext) -> String {
        actor(event, context).inline
    }

    static func isPush(label: String?, path: String?) -> Bool {
        (label ?? "").lowercased().contains("push") || (path ?? "").hasSuffix("/git-receive-pack")
    }

    /// `push 3 commits to origin/main`, or `push to github.com`.
    public static func pushPhrase(_ approval: Approval?, host: String?) -> String {
        if let push = approval?.push {
            if push.delete {
                return "delete \(push.destination)"
            }
            let verb = push.forced == true ? "force-push" : "push"
            if let count = push.commitCount, count > 0 {
                return "\(verb) \(Plural.count(count, "commit")) to \(push.destination)"
            }
            return "\(verb) to \(push.destination)"
        }
        if let host, !host.isEmpty {
            return "push to \(host)"
        }
        return "push"
    }

    /// The sentence for one audit event.
    public static func line(for event: DecisionEvent, context: FeedContext = FeedContext()) -> FeedLine {
        let who = who(event, context)
        let whoInline = whoInline(event, context)
        let host = event.host ?? ""
        let approval = event.approvalId.flatMap { context.approvalsById[$0] }
        let label = event.command ?? approval?.label
        let push = isPush(label: label, path: event.path ?? approval?.detail)
        var text: String
        var symbol: String
        var tone: FeedTone

        switch (event.channel, event.decision) {
        case ("session", "start"):
            let folder = event.sandbox.flatMap { context.folderBySandbox[$0] }
            var subject = whoInline
            if let model = event.sandbox.flatMap({ context.localModelBySandbox[$0] }) {
                // "Started Codex with llama3.2 (local) in billing-api".
                let title = AgentChoice(daemonName: whoInline)?.title ?? whoInline
                subject = "\(title) with \(model) (local)"
            }
            text = folder.map { "Started \(subject) in \($0)" } ?? "Started \(subject)"
            symbol = "play.circle"
            tone = .session
        case ("session", _):
            if event.reason.contains("stopped by you") {
                text = "You stopped \(whoInline)"
            } else if let code = exitCode(in: event.reason) {
                text = code == 0 ? "\(who) finished" : "\(who) exited with code \(code)"
            } else {
                text = "\(who) stopped"
            }
            symbol = "stop.circle"
            tone = .session
        case (_, "allow") where event.keyWasInjected && event.credential == "claude-subscription":
            text = "Added your Claude sign-in for \(host.isEmpty ? "the request" : host) — never visible to the agent"
            symbol = "person.badge.key.fill"
            tone = .keyInjected
        case (_, "allow") where event.keyWasInjected:
            let provider = provider(forHost: host).map { "your \($0) key" } ?? "your key"
            text = "Added \(provider) for \(host.isEmpty ? "the request" : host) — never visible to the agent"
            symbol = "key.fill"
            tone = .keyInjected
        case (_, "allow"):
            if event.approvalId != nil {
                text = push ? "Sent \(whoInline)'s approved push to \(host)" : "Sent \(whoInline)'s approved request to \(host)"
                symbol = "checkmark.circle"
                tone = .approved
            } else {
                text = "Let \(whoInline) reach \(host.isEmpty ? "an allowed host" : host)"
                symbol = "arrow.up.right.circle"
                tone = .allowed
            }
        case (_, "ask"):
            if push {
                text = "\(who) wants to \(pushPhrase(approval, host: event.host))"
            } else if let label, !label.isEmpty {
                text = "\(who) is asking to run \(label)"
            } else {
                text = "\(who) is waiting for your approval"
            }
            symbol = "hand.raised"
            tone = .waiting
        case ("approval", "approve"):
            let what = push ? pushPhrase(approval, host: event.host) : (label ?? "request")
            text = push ? "You let \(whoInline) \(what)" : "You approved \(whoInline)'s \(what)"
            if event.reason.contains("for this session"), !host.isEmpty {
                text += ", and allowed \(host) for the rest of this session"
            }
            symbol = "checkmark.seal"
            tone = .approved
        case (_, "deny") where event.channel == "approval"
            || (event.approvalId != nil && event.reason.contains("approval")):
            let what = push ? "push" : (label ?? "request")
            if event.reason.contains("expired") {
                text = "\(who)'s \(what) waited too long and was refused"
            } else {
                text = "You refused \(whoInline)'s \(what)"
            }
            symbol = "xmark.seal"
            tone = .denied
        case ("dns", "deny"):
            text = "Blocked \(whoInline) from looking up \(host.isEmpty ? "a name" : host)"
            symbol = "nosign"
            tone = .blocked
        case ("firewall", "deny"):
            text = "Blocked a direct connection from \(whoInline) to \(host.isEmpty ? "the network" : host)"
            symbol = "nosign"
            tone = .blocked
        case ("command", "deny"):
            text = "Blocked \(whoInline) from running \(label ?? "a command")"
            symbol = "nosign"
            tone = .blocked
        case ("gitguard", "tamper"):
            text = gitGuardSentence(event, context)
            symbol = "lock.shield"
            tone = .blocked
        case ("gitguard", _):
            text = DisplayText.sentence(event.reason)
            symbol = "exclamationmark.triangle"
            tone = .neutral
        case ("audit", "deny"):
            text = "Hid an audit line that contained a key"
            symbol = "eye.slash"
            tone = .neutral
        case (_, "deny") where event.reason.hasPrefix("forward failed"):
            text = "\(who) could not reach \(host.isEmpty ? "an allowed host" : host); it did not answer"
            symbol = "exclamationmark.circle"
            tone = .neutral
        case (_, "deny"):
            text = "Blocked \(whoInline) from reaching \(host.isEmpty ? "an unlisted host" : host)"
            symbol = "nosign"
            tone = .blocked
        default:
            text = "\(event.decision.capitalized) \(host.isEmpty ? event.channel : host)"
            symbol = "circle"
            tone = .neutral
        }
        return FeedLine(
            id: event.id,
            text: capitalizeFirst(text),
            symbolName: symbol,
            tone: tone,
            date: ExeatDate.parse(event.ts),
            sandbox: event.sandbox
        )
    }

    /// Feed lines, newest first. `events` may be in either order.
    public static func lines(
        events: [DecisionEvent],
        sessions: [SandboxSession] = [],
        approvals: [Approval] = [],
        limit: Int = 50
    ) -> [FeedLine] {
        let context = FeedContext(sessions: sessions, approvals: approvals)
        let sorted = events.sorted { $0.ts > $1.ts }
        var seen = Set<String>()
        var out: [FeedLine] = []
        for event in sorted {
            let line = line(for: event, context: context)
            guard seen.insert(line.id).inserted else { continue }
            out.append(line)
            if out.count >= limit { break }
        }
        return out
    }

    /// The git guard put something back. `path` says what (`.git`,
    /// `.git/config`, a hook) and `reason` how.
    static func gitGuardSentence(_ event: DecisionEvent, _ context: FeedContext) -> String {
        let who = whoInline(event, context)
        let place = event.sandbox.flatMap { context.folderBySandbox[$0] }.map { " in \($0)" } ?? ""
        let path = event.path ?? ""
        let reason = event.reason
        if path == ".git" {
            if reason.contains("disarmed") {
                return "Disarmed a .git that \(who) put\(place)"
            }
            if reason.contains("could not find") {
                return "\(capitalizeAgentless(who)) moved .git out of reach\(place); exeat could not put it back"
            }
            return "Stopped \(who) from replacing .git\(place)"
        }
        if path.contains("/hooks/") || path.hasSuffix("/hooks") {
            if reason.contains("added") {
                return "Stopped \(who) from planting a git hook\(place)"
            }
            if reason.contains("removed it") {
                return "Stopped \(who) from removing a git hook\(place)"
            }
            return "Stopped \(who) from changing a git hook\(place)"
        }
        let file = path.isEmpty ? ".git/config" : path
        return "Stopped \(who) from changing \(file)\(place)"
    }

    private static func capitalizeAgentless(_ text: String) -> String {
        guard let first = text.first, text.hasPrefix("your ") || text.hasPrefix("a ") else { return text }
        return first.uppercased() + text.dropFirst()
    }

    /// `claude exited with code 3` → 3.
    static func exitCode(in reason: String) -> Int? {
        guard let range = reason.range(of: "code ") else { return nil }
        let digits = reason[range.upperBound...].prefix { $0.isNumber || $0 == "-" }
        return Int(digits)
    }

    static func capitalizeFirst(_ text: String) -> String {
        guard let first = text.first, first.isLowercase else { return text }
        // Agent names stay as written at the start ("claude wants to …").
        let agentStarts = ["claude", "codex", "ollama"]
        if agentStarts.contains(where: { text.hasPrefix($0 + " ") || text.hasPrefix($0 + "'") }) {
            return text
        }
        return first.uppercased() + text.dropFirst()
    }
}

/// Approval card and notification text built from push details.
extension ApprovalWording {
    /// `claude wants to push 3 commits to origin/main`.
    public static func headline(for approval: Approval, agent: String?) -> String {
        let who = agent.flatMap { $0.isEmpty ? nil : $0 } ?? "Your agent"
        if FeedPhrasing.isPush(label: approval.label, path: approval.detail) {
            return "\(who) wants to \(FeedPhrasing.pushPhrase(approval, host: approval.host))"
        }
        let label = approval.label.trimmingCharacters(in: .whitespaces)
        return label.isEmpty ? "\(who) is waiting for your approval" : "\(who) wants to run \(label)"
    }

    /// Notification body: the headline, then up to three commit subjects.
    public static func richBody(for approval: Approval, agent: String?) -> String {
        guard let push = approval.push, !push.commits.isEmpty else {
            return body(for: approval, agent: agent)
        }
        var lines = [headline(for: approval, agent: agent)]
        lines += push.commits.prefix(3).map { "• \($0.subject)" }
        let more = (push.commitCount ?? push.commits.count) - min(3, push.commits.count)
        if more > 0 {
            lines.append("and \(Plural.count(more, "more commit"))")
        }
        return lines.joined(separator: "\n")
    }
}
