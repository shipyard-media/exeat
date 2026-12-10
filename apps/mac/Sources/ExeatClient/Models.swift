import Foundation

public struct DaemonHealth: Codable, Equatable {
    public var ok: Bool
    public var name: String
    public var session: String
    public var proxy: String?
    public var audit: String
    public var policy: String?
    public var socket: String?
    public var backend: String?
    /// Degraded protections the daemon reported, such as a stale pf anchor.
    public var warnings: [String]?

    public init(ok: Bool, name: String, session: String, proxy: String?, audit: String, policy: String?, socket: String?, backend: String? = nil, warnings: [String]? = nil) {
        self.ok = ok
        self.name = name
        self.session = session
        self.proxy = proxy
        self.audit = audit
        self.policy = policy
        self.socket = socket
        self.backend = backend
        self.warnings = warnings
    }
}

public struct Approval: Codable, Equatable, Identifiable {
    public var id: String
    public var sessionId: String
    public var label: String
    public var detail: String
    public var created: String
    public var state: String
    public var host: String?
    public var expires: String?
    public var sandboxId: String?

    enum CodingKeys: String, CodingKey {
        case id, label, detail, created, state, host, expires
        case sessionId = "session_id"
        case sandboxId = "sandbox_id"
    }

    public init(id: String, sessionId: String, label: String, detail: String, created: String, state: String, host: String?, expires: String? = nil, sandboxId: String? = nil) {
        self.id = id
        self.sessionId = sessionId
        self.label = label
        self.detail = detail
        self.created = created
        self.state = state
        self.host = host
        self.expires = expires
        self.sandboxId = sandboxId
    }

    public var isPending: Bool { state == "pending" }

    public var expiresDate: Date? {
        guard let expires else { return nil }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: expires) {
            return date
        }
        return ISO8601DateFormatter().date(from: expires)
    }
}

/// Plain-English notification text for an approval. The daemon's detail
/// is `METHOD /path host=HOST`; the host is not repeated in the body.
public enum ApprovalWording {
    static func parts(_ approval: Approval) -> (method: String, path: String) {
        let tokens = approval.detail.split(separator: " ").map(String.init)
        let method = tokens.first ?? ""
        let path = tokens.count > 1 && tokens[1].hasPrefix("/") ? tokens[1] : ""
        return (method, path)
    }

    static func isPush(_ approval: Approval) -> Bool {
        approval.label.lowercased().hasPrefix("git push") || parts(approval).path.hasSuffix("/git-receive-pack")
    }

    static func isForce(_ approval: Approval) -> Bool {
        approval.label.lowercased().contains("--force")
    }

    public static func title(for approval: Approval) -> String {
        if isPush(approval) {
            return isForce(approval) ? "Approve force push?" : "Approve git push?"
        }
        let label = approval.label.trimmingCharacters(in: .whitespaces)
        return label.isEmpty ? "Approve request?" : "Approve \(label)?"
    }

    /// `<agent> in <sandbox> wants to push to <host>/<repo>`.
    public static func body(for approval: Approval, agent: String?) -> String {
        let who = agent.flatMap { $0.isEmpty ? nil : $0 } ?? "The agent"
        let sandbox = approval.sandboxId.flatMap { $0.isEmpty ? nil : $0 } ?? "its sandbox"
        let host = approval.host ?? ""
        let (method, path) = parts(approval)
        if isPush(approval) {
            var repo = path
            if repo.hasSuffix("/git-receive-pack") {
                repo = String(repo.dropLast("/git-receive-pack".count))
            }
            while repo.hasPrefix("/") { repo.removeFirst() }
            if repo.hasSuffix(".git") { repo = String(repo.dropLast(4)) }
            let target = [host, repo].filter { !$0.isEmpty }.joined(separator: "/")
            let verb = isForce(approval) ? "force-push" : "push"
            return "\(who) in \(sandbox) wants to \(verb) to \(target.isEmpty ? "a repository" : target)"
        }
        let target = host + path
        if method.isEmpty || target.isEmpty {
            return "\(who) in \(sandbox) is waiting for your approval"
        }
        return "\(who) in \(sandbox) wants to send \(method) to \(target)"
    }
}

public enum ApprovalList {
    /// Pending approvals stay. Any other state, including `expired`, drops the card.
    public static func apply(_ approval: Approval, to approvals: inout [Approval]) {
        if approval.isPending {
            if let index = approvals.firstIndex(where: { $0.id == approval.id }) {
                approvals[index] = approval
            } else {
                approvals.append(approval)
            }
        } else {
            approvals.removeAll { $0.id == approval.id }
        }
    }
}

public enum ApprovalTiming {
    public static func remaining(until expires: Date, now: Date) -> String {
        let seconds = Int(expires.timeIntervalSince(now))
        if seconds <= 0 {
            return "expired"
        }
        return String(format: "%d:%02d left", seconds / 60, seconds % 60)
    }
}

public struct ApprovalsDocument: Codable, Equatable {
    public var approvals: [Approval]
}

public struct SandboxSession: Codable, Equatable, Identifiable {
    public var id: String
    public var containerId: String
    public var status: String
    public var exitCode: Int?
    public var logPath: String
    public var agent: String?

    enum CodingKeys: String, CodingKey {
        case id, status, agent
        case containerId = "container_id"
        case exitCode = "exit_code"
        case logPath = "log_path"
    }

    public init(id: String, containerId: String, status: String, exitCode: Int?, logPath: String, agent: String?) {
        self.id = id
        self.containerId = containerId
        self.status = status
        self.exitCode = exitCode
        self.logPath = logPath
        self.agent = agent
    }

    public var title: String {
        if let agent, !agent.isEmpty {
            return agent
        }
        return id
    }
}

public struct SessionsDocument: Codable, Equatable {
    public var sessions: [SandboxSession]
}

public struct DecisionEvent: Codable, Equatable, Identifiable {
    public var ts: String
    public var session: String
    public var decision: String
    public var host: String?
    public var path: String?
    public var method: String?
    public var reason: String
    public var secretInjected: Bool?
    public var approvalId: String?
    public var command: String?
    public var channel: String
    public var sandbox: String?

    enum CodingKeys: String, CodingKey {
        case ts, session, decision, host, path, method, reason, command, channel, sandbox
        case secretInjected = "secret_injected"
        case approvalId = "approval_id"
    }

    public var id: String {
        "\(ts)|\(decision)|\(host ?? "")|\(approvalId ?? "")|\(channel)"
    }

    public var keyWasInjected: Bool {
        secretInjected ?? false
    }

    public init(
        ts: String,
        session: String,
        decision: String,
        host: String?,
        path: String?,
        method: String?,
        reason: String,
        secretInjected: Bool?,
        approvalId: String?,
        command: String?,
        channel: String,
        sandbox: String? = nil
    ) {
        self.ts = ts
        self.session = session
        self.decision = decision
        self.host = host
        self.path = path
        self.method = method
        self.reason = reason
        self.secretInjected = secretInjected
        self.approvalId = approvalId
        self.command = command
        self.channel = channel
        self.sandbox = sandbox
    }
}

public struct DecisionsDocument: Codable, Equatable {
    public var decisions: [DecisionEvent]
}

public enum FeedItem: Equatable {
    case audit(DecisionEvent)
    case approval(Approval)
}

public struct DecisionBody: Encodable, Equatable {
    public var always: Bool

    public init(always: Bool) {
        self.always = always
    }
}
