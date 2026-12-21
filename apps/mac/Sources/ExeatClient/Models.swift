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
    /// Present for a `git push` the daemon could read.
    public var push: PushDetails?

    enum CodingKeys: String, CodingKey {
        case id, label, detail, created, state, host, expires, push
        case sessionId = "session_id"
        case sandbox
        case sandboxId = "sandbox_id"
    }

    public init(id: String, sessionId: String, label: String, detail: String, created: String, state: String, host: String?, expires: String? = nil, sandboxId: String? = nil, push: PushDetails? = nil) {
        self.id = id
        self.sessionId = sessionId
        self.label = label
        self.detail = detail
        self.created = created
        self.state = state
        self.host = host
        self.expires = expires
        self.sandboxId = sandboxId
        self.push = push
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        sessionId = try c.decode(String.self, forKey: .sessionId)
        label = try c.decode(String.self, forKey: .label)
        detail = try c.decode(String.self, forKey: .detail)
        created = try c.decode(String.self, forKey: .created)
        state = try c.decode(String.self, forKey: .state)
        host = try c.decodeIfPresent(String.self, forKey: .host)
        expires = try c.decodeIfPresent(String.self, forKey: .expires)
        sandboxId = try c.decodeIfPresent(String.self, forKey: .sandbox)
            ?? c.decodeIfPresent(String.self, forKey: .sandboxId)
        push = try c.decodeIfPresent(PushDetails.self, forKey: .push)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(sessionId, forKey: .sessionId)
        try c.encode(label, forKey: .label)
        try c.encode(detail, forKey: .detail)
        try c.encode(created, forKey: .created)
        try c.encode(state, forKey: .state)
        try c.encodeIfPresent(host, forKey: .host)
        try c.encodeIfPresent(expires, forKey: .expires)
        try c.encodeIfPresent(sandboxId, forKey: .sandbox)
        try c.encodeIfPresent(push, forKey: .push)
    }

    public var isPending: Bool { state == "pending" }

    public var expiresDate: Date? {
        guard let expires else { return nil }
        return ExeatDate.parse(expires)
    }

    public var createdDate: Date? {
        ExeatDate.parse(created)
    }
}

/// RFC3339 with or without fractional seconds, as the daemon writes them.
public enum ExeatDate {
    public static func parse(_ text: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: text) {
            return date
        }
        return ISO8601DateFormatter().date(from: text)
    }
}

public struct PushCommit: Codable, Equatable, Hashable {
    public var sha: String
    public var subject: String

    public init(sha: String, subject: String) {
        self.sha = sha
        self.subject = subject
    }

    public var shortSHA: String { String(sha.prefix(7)) }
}

/// What a push would send, from `approval.push`. Counts are nil when the
/// daemon could not read the commits from the project folder.
public struct PushDetails: Codable, Equatable {
    public var remote: String
    public var remoteUrl: String
    public var branch: String
    public var refs: [String]
    public var commitCount: Int?
    public var commits: [PushCommit]
    public var filesChanged: Int?
    public var files: [String]
    public var newBranch: Bool
    public var delete: Bool
    public var forced: Bool?

    enum CodingKeys: String, CodingKey {
        case remote, branch, refs, commits, files, delete, forced
        case remoteUrl = "remote_url"
        case commitCount = "commit_count"
        case filesChanged = "files_changed"
        case newBranch = "new_branch"
    }

    public init(
        remote: String,
        remoteUrl: String = "",
        branch: String,
        refs: [String] = [],
        commitCount: Int? = nil,
        commits: [PushCommit] = [],
        filesChanged: Int? = nil,
        files: [String] = [],
        newBranch: Bool = false,
        delete: Bool = false,
        forced: Bool? = nil
    ) {
        self.remote = remote
        self.remoteUrl = remoteUrl
        self.branch = branch
        self.refs = refs
        self.commitCount = commitCount
        self.commits = commits
        self.filesChanged = filesChanged
        self.files = files
        self.newBranch = newBranch
        self.delete = delete
        self.forced = forced
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        remote = try c.decodeIfPresent(String.self, forKey: .remote) ?? ""
        remoteUrl = try c.decodeIfPresent(String.self, forKey: .remoteUrl) ?? ""
        branch = try c.decodeIfPresent(String.self, forKey: .branch) ?? ""
        refs = try c.decodeIfPresent([String].self, forKey: .refs) ?? []
        commitCount = try c.decodeIfPresent(Int.self, forKey: .commitCount)
        commits = try c.decodeIfPresent([PushCommit].self, forKey: .commits) ?? []
        filesChanged = try c.decodeIfPresent(Int.self, forKey: .filesChanged)
        files = try c.decodeIfPresent([String].self, forKey: .files) ?? []
        newBranch = try c.decodeIfPresent(Bool.self, forKey: .newBranch) ?? false
        delete = try c.decodeIfPresent(Bool.self, forKey: .delete) ?? false
        forced = try c.decodeIfPresent(Bool.self, forKey: .forced)
    }

    /// `origin/main`, or `github.com/o/r (main)` when no remote name matched.
    public var destination: String {
        if branch.isEmpty { return remote }
        if remote.contains("/") { return "\(remote) (\(branch))" }
        return "\(remote)/\(branch)"
    }

    /// Commits the card does not list.
    public var moreCommits: Int {
        max(0, (commitCount ?? commits.count) - commits.count)
    }

    /// Files the card does not list.
    public var moreFiles: Int {
        max(0, (filesChanged ?? files.count) - files.count)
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
    public var started: String?
    /// Host folder mounted at the sandbox's working directory.
    public var project: String?
    public var model: String?
    public var backend: String?
    public var stopRequested: Bool?
    /// The latest line the sandbox printed, cleaned by the daemon.
    public var lastLine: String?
    /// Notices from the daemon, such as a worktree `.git` it cannot mount.
    public var warnings: [String]?
    /// The agent runs against a local Ollama model (`model` names it).
    public var ollama: Bool?

    enum CodingKeys: String, CodingKey {
        case id, status, agent, started, project, model, backend
        case containerId = "container_id"
        case exitCode = "exit_code"
        case logPath = "log_path"
        case stopRequested = "stop_requested"
        case lastLine = "last_line"
        case warnings, ollama
    }

    public init(
        id: String,
        containerId: String,
        status: String,
        exitCode: Int?,
        logPath: String,
        agent: String?,
        started: String? = nil,
        project: String? = nil,
        model: String? = nil,
        backend: String? = nil,
        stopRequested: Bool? = nil,
        lastLine: String? = nil,
        warnings: [String]? = nil,
        ollama: Bool? = nil
    ) {
        self.id = id
        self.containerId = containerId
        self.status = status
        self.exitCode = exitCode
        self.logPath = logPath
        self.agent = agent
        self.started = started
        self.project = project
        self.model = model
        self.backend = backend
        self.stopRequested = stopRequested
        self.lastLine = lastLine
        self.warnings = warnings
        self.ollama = ollama
    }

    public var isLocal: Bool { ollama ?? false }

    /// `lastLine` made safe to draw on one line, or nil.
    public var displayLastLine: String? {
        lastLine.flatMap(LogLine.display)
    }

    public var isRunning: Bool { status == "running" }

    public var startedDate: Date? {
        started.flatMap(ExeatDate.parse)
    }

    /// Last path component of the project folder.
    public var folderName: String? {
        guard let project, !project.isEmpty else { return nil }
        let trimmed = project.hasSuffix("/") ? String(project.dropLast()) : project
        return trimmed.split(separator: "/").last.map(String.init)
    }

    /// `Claude Code`, `Codex`, `Ollama · llama3.1`, the raw agent name, or
    /// `Sandbox` for a run started without an agent.
    public var agentDisplayName: String {
        let named = agent.flatMap { $0.isEmpty ? nil : $0 }
        let base = named.map { AgentChoice(daemonName: $0)?.title ?? $0 } ?? "Sandbox"
        if let model, !model.isEmpty {
            return isLocal ? "\(base) · \(model) (local)" : "\(base) · \(model)"
        }
        return base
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
    /// With `secretInjected`: `api-key`, or a leftover kind from an older daemon.
    public var credential: String?
    /// With `secretInjected`: the policy secret id.
    public var secret: String?

    enum CodingKeys: String, CodingKey {
        case ts, session, decision, host, path, method, reason, command, channel, sandbox, credential, secret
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
        sandbox: String? = nil,
        credential: String? = nil,
        secret: String? = nil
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
        self.credential = credential
        self.secret = secret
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
