import Foundation

public struct DaemonHealth: Codable, Equatable {
    public var ok: Bool
    public var name: String
    public var session: String
    public var proxy: String?
    public var audit: String
    public var policy: String?
    public var socket: String?

    public init(ok: Bool, name: String, session: String, proxy: String?, audit: String, policy: String?, socket: String?) {
        self.ok = ok
        self.name = name
        self.session = session
        self.proxy = proxy
        self.audit = audit
        self.policy = policy
        self.socket = socket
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

    enum CodingKeys: String, CodingKey {
        case id, label, detail, created, state, host
        case sessionId = "session_id"
    }

    public init(id: String, sessionId: String, label: String, detail: String, created: String, state: String, host: String?) {
        self.id = id
        self.sessionId = sessionId
        self.label = label
        self.detail = detail
        self.created = created
        self.state = state
        self.host = host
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

    enum CodingKeys: String, CodingKey {
        case ts, session, decision, host, path, method, reason, command, channel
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
        channel: String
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
