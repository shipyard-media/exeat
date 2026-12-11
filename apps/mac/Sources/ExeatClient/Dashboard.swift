import Foundation

// MARK: - GET /v1/stats

/// One set of counts from `/v1/stats`. Missing keys decode as zero so an
/// older or newer daemon never breaks the summary.
public struct Tally: Codable, Equatable {
    public var allowed: Int
    public var blocked: Int
    public var keysInjected: Int
    public var pendingApprovals: Int
    public var pushesApproved: Int
    public var pushesDenied: Int
    public var approvalsApproved: Int
    public var approvalsDenied: Int
    public var sessions: Int
    /// Seconds sandboxes ran since `since`.
    public var secondsRunning: Int
    /// Times the git guard put back a hook, config file, or `.git`.
    public var gitTamper: Int
    /// Runs started without an agent; included in `sessions`.
    public var plainSessions: Int
    /// Wall-clock seconds when at least one sandbox ran (totals only).
    public var activeSeconds: Int

    enum CodingKeys: String, CodingKey {
        case allowed, blocked, sessions
        case secondsRunning = "seconds_running"
        case gitTamper = "git_tamper"
        case plainSessions = "plain_sessions"
        case activeSeconds = "active_seconds"
        case keysInjected = "keys_injected"
        case pendingApprovals = "pending_approvals"
        case pushesApproved = "pushes_approved"
        case pushesDenied = "pushes_denied"
        case approvalsApproved = "approvals_approved"
        case approvalsDenied = "approvals_denied"
    }

    public static let zero = Tally()

    public init(
        allowed: Int = 0,
        blocked: Int = 0,
        keysInjected: Int = 0,
        pendingApprovals: Int = 0,
        pushesApproved: Int = 0,
        pushesDenied: Int = 0,
        approvalsApproved: Int = 0,
        approvalsDenied: Int = 0,
        sessions: Int = 0,
        secondsRunning: Int = 0,
        gitTamper: Int = 0,
        plainSessions: Int = 0,
        activeSeconds: Int = 0
    ) {
        self.allowed = allowed
        self.blocked = blocked
        self.keysInjected = keysInjected
        self.pendingApprovals = pendingApprovals
        self.pushesApproved = pushesApproved
        self.pushesDenied = pushesDenied
        self.approvalsApproved = approvalsApproved
        self.approvalsDenied = approvalsDenied
        self.sessions = sessions
        self.secondsRunning = secondsRunning
        self.gitTamper = gitTamper
        self.plainSessions = plainSessions
        self.activeSeconds = activeSeconds
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func int(_ key: CodingKeys) throws -> Int {
            try c.decodeIfPresent(Int.self, forKey: key) ?? 0
        }
        allowed = try int(.allowed)
        blocked = try int(.blocked)
        keysInjected = try int(.keysInjected)
        pendingApprovals = try int(.pendingApprovals)
        pushesApproved = try int(.pushesApproved)
        pushesDenied = try int(.pushesDenied)
        approvalsApproved = try int(.approvalsApproved)
        approvalsDenied = try int(.approvalsDenied)
        sessions = try int(.sessions)
        secondsRunning = try int(.secondsRunning)
        gitTamper = try int(.gitTamper)
        plainSessions = try int(.plainSessions)
        activeSeconds = try int(.activeSeconds)
    }
}

public struct StatsDocument: Codable, Equatable {
    public var since: String
    public var totals: Tally
    public var bySession: [String: Tally]

    enum CodingKeys: String, CodingKey {
        case since, totals
        case bySession = "by_session"
    }

    public init(since: String, totals: Tally, bySession: [String: Tally] = [:]) {
        self.since = since
        self.totals = totals
        self.bySession = bySession
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        since = try c.decodeIfPresent(String.self, forKey: .since) ?? ""
        totals = try c.decodeIfPresent(Tally.self, forKey: .totals) ?? .zero
        bySession = try c.decodeIfPresent([String: Tally].self, forKey: .bySession) ?? [:]
    }
}

// MARK: - GET /v1/setup

public struct BackendCheck: Codable, Equatable {
    public var name: String
    public var running: Bool
    public var detail: String
    public var fix: String?

    public init(name: String, running: Bool, detail: String, fix: String? = nil) {
        self.name = name
        self.running = running
        self.detail = detail
        self.fix = fix
    }
}

public enum FirewallState: String, Equatable {
    case active, stale, missing
    case notNeeded = "not_needed"
    case unknown
}

public struct FirewallCheck: Codable, Equatable {
    public var applies: Bool
    public var state: String
    public var detail: String
    public var fix: String?

    public init(applies: Bool, state: String, detail: String, fix: String? = nil) {
        self.applies = applies
        self.state = state
        self.detail = detail
        self.fix = fix
    }

    public var firewallState: FirewallState {
        FirewallState(rawValue: state) ?? .unknown
    }
}

public struct KeyCheck: Codable, Equatable, Identifiable {
    public var provider: String
    public var env: String
    public var secret: String?
    public var hosts: [String]
    public var configured: Bool
    public var inPolicy: Bool
    /// `api-key` or `claude-subscription`.
    public var kind: String

    enum CodingKeys: String, CodingKey {
        case provider, env, secret, hosts, configured, kind
        case inPolicy = "in_policy"
    }

    public var id: String { env }

    public var isClaudeSubscription: Bool { kind == "claude-subscription" }

    public init(provider: String, env: String, secret: String? = nil, hosts: [String] = [], configured: Bool, inPolicy: Bool, kind: String = "api-key") {
        self.provider = provider
        self.env = env
        self.secret = secret
        self.hosts = hosts
        self.configured = configured
        self.inPolicy = inPolicy
        self.kind = kind
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        provider = try c.decode(String.self, forKey: .provider)
        env = try c.decode(String.self, forKey: .env)
        secret = try c.decodeIfPresent(String.self, forKey: .secret)
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        configured = try c.decodeIfPresent(Bool.self, forKey: .configured) ?? false
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "api-key"
        inPolicy = try c.decodeIfPresent(Bool.self, forKey: .inPolicy) ?? false
    }
}

public struct AgentOption: Codable, Equatable, Identifiable {
    public var name: String
    public var description: String
    public var image: String
    public var available: Bool
    public var policy: String?
    public var fix: String?
    /// How the agent signs in: `subscription`, `api-key`, `none`, or
    /// `not-needed`; nil from an older daemon or for an agent not in the policy.
    public var auth: String?
    /// "Claude: signed in with your subscription".
    public var authDetail: String?

    enum CodingKeys: String, CodingKey {
        case name, description, image, available, policy, fix, auth
        case authDetail = "auth_detail"
    }

    public var id: String { name }

    public init(name: String, description: String = "", image: String = "", available: Bool, policy: String? = nil, fix: String? = nil, auth: String? = nil, authDetail: String? = nil) {
        self.name = name
        self.description = description
        self.image = image
        self.available = available
        self.policy = policy
        self.fix = fix
        self.auth = auth
        self.authDetail = authDetail
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        image = try c.decodeIfPresent(String.self, forKey: .image) ?? ""
        available = try c.decodeIfPresent(Bool.self, forKey: .available) ?? false
        policy = try c.decodeIfPresent(String.self, forKey: .policy)
        fix = try c.decodeIfPresent(String.self, forKey: .fix)
        auth = try c.decodeIfPresent(String.self, forKey: .auth)
        authDetail = try c.decodeIfPresent(String.self, forKey: .authDetail)
    }
}

public struct SetupReport: Codable, Equatable {
    public var ready: Bool
    public var backend: BackendCheck
    public var firewall: FirewallCheck
    public var keys: [KeyCheck]
    public var agents: [AgentOption]
    public var policy: String?
    public var warnings: [String]

    public init(ready: Bool, backend: BackendCheck, firewall: FirewallCheck, keys: [KeyCheck], agents: [AgentOption], policy: String? = nil, warnings: [String] = []) {
        self.ready = ready
        self.backend = backend
        self.firewall = firewall
        self.keys = keys
        self.agents = agents
        self.policy = policy
        self.warnings = warnings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ready = try c.decodeIfPresent(Bool.self, forKey: .ready) ?? false
        backend = try c.decode(BackendCheck.self, forKey: .backend)
        firewall = try c.decode(FirewallCheck.self, forKey: .firewall)
        keys = try c.decodeIfPresent([KeyCheck].self, forKey: .keys) ?? []
        agents = try c.decodeIfPresent([AgentOption].self, forKey: .agents) ?? []
        policy = try c.decodeIfPresent(String.self, forKey: .policy)
        warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
    }

    public func agent(_ choice: AgentChoice) -> AgentOption? {
        agents.first { $0.name == choice.daemonName }
    }
}

// MARK: - POST /v1/runs

public struct StartRunRequest: Codable, Equatable {
    public var project: String
    public var agent: String
    public var model: String?
    /// The task. Sent as `prompt`; omitted when nil.
    public var prompt: String?

    public init(project: String, agent: String, model: String? = nil, prompt: String? = nil) {
        self.project = project
        self.agent = agent
        self.model = model
        self.prompt = prompt
    }
}

/// The session record plus `command`; an error body carries `error` and,
/// for `/v1/runs`, `command` as well.
public struct StartRunResponse: Codable, Equatable {
    public var id: String?
    public var status: String?
    public var command: String?
    public var error: String?
    /// Set when the run started without a task for an agent that needs one.
    public var needsTask: Bool?

    enum CodingKeys: String, CodingKey {
        case id, status, command, error
        case needsTask = "needs_task"
    }
}

// MARK: - Agent choice and the CLI command

public enum AgentChoice: String, CaseIterable, Identifiable, Equatable {
    case claude, codex, ollama

    public var id: String { rawValue }

    public init?(daemonName: String) {
        switch daemonName {
        case "claude", "claude-code": self = .claude
        case "codex", "codex-cli": self = .codex
        case "ollama": self = .ollama
        default: return nil
        }
    }

    /// The agent profile name in the policy.
    public var daemonName: String { rawValue }

    public var title: String {
        switch self {
        case .claude: return "Claude Code"
        case .codex: return "Codex"
        case .ollama: return "Ollama"
        }
    }

    public var pickerTitle: String {
        switch self {
        case .claude: return "Claude"
        case .codex: return "Codex"
        case .ollama: return "Local model"
        }
    }

    public var subtitle: String {
        switch self {
        case .claude: return "Anthropic key stays on this Mac"
        case .codex: return "OpenAI key stays on this Mac"
        case .ollama: return "Runs against Ollama on this Mac; nothing leaves it"
        }
    }

    public var symbolName: String {
        switch self {
        case .claude: return "sparkles"
        case .codex: return "chevron.left.forwardslash.chevron.right"
        case .ollama: return "desktopcomputer"
        }
    }

    public var needsModel: Bool { self == .ollama }

    /// The tile and button name: `Claude`, `Codex`, `Ollama`.
    public var shortName: String {
        switch self {
        case .claude: return "Claude"
        case .codex: return "Codex"
        case .ollama: return "Ollama"
        }
    }

    /// One line under the tile name.
    public var tileSubtitle: String {
        switch self {
        case .claude: return "Claude Code"
        case .codex: return "OpenAI CLI"
        case .ollama: return "Local model"
        }
    }

    /// The letter in the tile badge.
    public var badgeLetter: String {
        switch self {
        case .claude: return "C"
        case .codex: return "X"
        case .ollama: return "O"
        }
    }

    /// Arguments before the task, as the shipped policies declare them:
    /// `claude -p "task"`, `codex exec "task"`, `codex --oss exec "task"`.
    public var promptArgs: [String] {
        switch self {
        case .claude: return ["-p"]
        case .codex, .ollama: return ["exec"]
        }
    }
}

public enum RunCommand {
    /// Same rule as the daemon's `shell_quote`: plain words stay bare,
    /// everything else is single-quoted.
    public static func shellQuote(_ word: String) -> String {
        let safe = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:@=+,%")
        if !word.isEmpty && word.allSatisfy({ safe.contains($0) }) {
            return word
        }
        return "'" + word.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// `exeat run --project /path [--model m] agent [-p 'task']`, matching
    /// what `POST /v1/runs` returns. `exeat run` passes everything after
    /// the agent through to it.
    public static func cli(project: String, agent: AgentChoice, model: String? = nil, task: String? = nil) -> String {
        var parts = ["exeat", "run"]
        if !project.isEmpty {
            parts += ["--project", shellQuote(project)]
        }
        if let model, !model.isEmpty, agent.needsModel {
            parts += ["--model", shellQuote(model)]
        }
        parts.append(shellQuote(agent.daemonName))
        let trimmed = task?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmed.isEmpty {
            parts += agent.promptArgs.map(shellQuote)
            parts.append(shellQuote(trimmed))
        }
        return parts.joined(separator: " ")
    }

    /// The daemon's limit on a task, in UTF-8 bytes.
    public static let maxTaskBytes = 8 * 1024

    /// Mirrors the daemon's model-name rule so the form can say no early.
    public static func isValidModel(_ model: String) -> Bool {
        guard let first = model.unicodeScalars.first, model.count <= 128 else { return false }
        let alnum = CharacterSet.alphanumerics
        let ascii = { (s: Unicode.Scalar) in s.isASCII }
        guard ascii(first), alnum.contains(first) else { return false }
        let extra = Set("._:/@-".unicodeScalars)
        return model.unicodeScalars.allSatisfy { ascii($0) && (alnum.contains($0) || extra.contains($0)) }
    }
}

/// The Start-an-agent form. It lives in the app model, not in view state,
/// so it survives the popover closing while the folder panel is open.
public struct StartRunForm: Equatable {
    public var projectPath: String
    public var agent: AgentChoice
    public var model: String
    /// What the agent should do. The sandbox has no terminal, so every
    /// agent the app offers runs one task and exits.
    public var task: String

    public init(projectPath: String = "", agent: AgentChoice = .claude, model: String = "", task: String = "") {
        self.projectPath = projectPath
        self.agent = agent
        self.model = model
        self.task = task
    }

    public var trimmedTask: String {
        task.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var folderName: String {
        projectPath.split(separator: "/").last.map(String.init) ?? ""
    }

    public var trimmedModel: String {
        model.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Why Start is disabled, or nil when the form can be sent.
    public func problem(setup: SetupReport?) -> String? {
        if projectPath.isEmpty {
            return "Choose the project folder the agent may edit."
        }
        if trimmedTask.isEmpty {
            return "Say what the agent should do."
        }
        if trimmedTask.hasPrefix("-") {
            return "Start the task with a word, not '-'."
        }
        if trimmedTask.utf8.count > RunCommand.maxTaskBytes {
            return "The task is too long; keep it under 8 KB."
        }
        if trimmedTask.contains("\u{0}") {
            return "The task contains a NUL character."
        }
        if agent.needsModel {
            if trimmedModel.isEmpty {
                return "Enter the Ollama model name, such as llama3.1."
            }
            if !RunCommand.isValidModel(trimmedModel) {
                return "Model names use letters, digits, and . _ : / @ -"
            }
        }
        if agent == .claude, setup?.agent(.claude)?.auth == "none" {
            return "Sign in with Claude first: run `exeat login claude` in Terminal (Setup below), or add an API key."
        }
        if let option = setup?.agent(agent), !option.available {
            if let fix = option.fix {
                return "The running daemon has no \(agent.title) profile. Restart it with: \(fix)"
            }
            return "The running daemon's policy has no \(agent.title) profile."
        }
        return nil
    }

    /// The primary button: `Start Claude in acme-web`, following the
    /// selected agent and folder.
    public var startButtonTitle: String {
        folderName.isEmpty ? "Start \(agent.shortName)" : "Start \(agent.shortName) in \(folderName)"
    }

    public var request: StartRunRequest {
        StartRunRequest(
            project: projectPath,
            agent: agent.daemonName,
            model: agent.needsModel ? trimmedModel : nil,
            prompt: trimmedTask.isEmpty ? nil : trimmedTask
        )
    }

    public var command: String {
        RunCommand.cli(
            project: projectPath.isEmpty ? "/path/to/project" : projectPath,
            agent: agent,
            model: agent.needsModel ? (trimmedModel.isEmpty ? "MODEL" : trimmedModel) : nil,
            task: trimmedTask.isEmpty ? "TASK" : trimmedTask
        )
    }
}
