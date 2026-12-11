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
    /// Ollama on this Mac; nil from an older daemon.
    public var ollama: OllamaStatus?

    public init(ready: Bool, backend: BackendCheck, firewall: FirewallCheck, keys: [KeyCheck], agents: [AgentOption], policy: String? = nil, warnings: [String] = [], ollama: OllamaStatus? = nil) {
        self.ready = ready
        self.backend = backend
        self.firewall = firewall
        self.keys = keys
        self.agents = agents
        self.policy = policy
        self.warnings = warnings
        self.ollama = ollama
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
        ollama = try c.decodeIfPresent(OllamaStatus.self, forKey: .ollama)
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
    /// An Ollama model tag: run `agent` against the local model.
    public var ollamaModel: String?

    enum CodingKeys: String, CodingKey {
        case project, agent, model, prompt
        case ollamaModel = "ollama_model"
    }

    public init(project: String, agent: String, model: String? = nil, prompt: String? = nil, ollamaModel: String? = nil) {
        self.project = project
        self.agent = agent
        self.model = model
        self.prompt = prompt
        self.ollamaModel = ollamaModel
    }
}

// MARK: - GET /v1/ollama

public struct OllamaModel: Codable, Equatable, Identifiable, Hashable {
    public var name: String
    public var size: Int64
    public var parameterSize: String?
    public var family: String?

    enum CodingKeys: String, CodingKey {
        case name, size, family
        case parameterSize = "parameter_size"
    }

    public var id: String { name }

    public init(name: String, size: Int64 = 0, parameterSize: String? = nil, family: String? = nil) {
        self.name = name
        self.size = size
        self.parameterSize = parameterSize
        self.family = family
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        size = try c.decodeIfPresent(Int64.self, forKey: .size) ?? 0
        parameterSize = try c.decodeIfPresent(String.self, forKey: .parameterSize)
        family = try c.decodeIfPresent(String.self, forKey: .family)
    }

    /// `llama3.2:latest · 2.0 GB` for the model picker.
    public var pickerLabel: String {
        size > 0 ? "\(name) · \(OllamaModel.sizeText(size))" : name
    }

    /// `2.0 GB`, `850 MB`: decimal units, as Ollama prints them.
    public static func sizeText(_ bytes: Int64) -> String {
        let gb = Double(bytes) / 1_000_000_000
        if gb >= 1 { return String(format: "%.1f GB", gb) }
        return "\(Int((Double(bytes) / 1_000_000).rounded())) MB"
    }
}

/// A coding agent that can run against a local model, and its image.
public struct HarnessStatus: Codable, Equatable {
    public var name: String
    public var title: String
    public var image: String
    /// Nil when the daemon could not check (no engine).
    public var imagePresent: Bool?

    enum CodingKeys: String, CodingKey {
        case name, title, image
        case imagePresent = "image_present"
    }

    public init(name: String, title: String, image: String, imagePresent: Bool?) {
        self.name = name
        self.title = title
        self.image = image
        self.imagePresent = imagePresent
    }
}

/// Ollama on this Mac, from `/v1/ollama` or the `ollama` part of `/v1/setup`.
public struct OllamaStatus: Codable, Equatable {
    public var installed: Bool
    public var installPath: String?
    public var running: Bool
    public var version: String?
    public var models: [OllamaModel]
    public var endpoint: String
    public var policyAllows: Bool
    public var error: String?
    /// Only in `/v1/setup`.
    public var harnesses: [HarnessStatus]

    enum CodingKeys: String, CodingKey {
        case installed, running, version, models, endpoint, error, harnesses
        case installPath = "install_path"
        case policyAllows = "policy_allows"
    }

    public init(
        installed: Bool, installPath: String? = nil, running: Bool, version: String? = nil,
        models: [OllamaModel] = [], endpoint: String = "http://127.0.0.1:11434",
        policyAllows: Bool = true, error: String? = nil, harnesses: [HarnessStatus] = []
    ) {
        self.installed = installed
        self.installPath = installPath
        self.running = running
        self.version = version
        self.models = models
        self.endpoint = endpoint
        self.policyAllows = policyAllows
        self.error = error
        self.harnesses = harnesses
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        installed = try c.decodeIfPresent(Bool.self, forKey: .installed) ?? false
        installPath = try c.decodeIfPresent(String.self, forKey: .installPath)
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        version = try c.decodeIfPresent(String.self, forKey: .version)
        models = try c.decodeIfPresent([OllamaModel].self, forKey: .models) ?? []
        endpoint = try c.decodeIfPresent(String.self, forKey: .endpoint) ?? "http://127.0.0.1:11434"
        policyAllows = try c.decodeIfPresent(Bool.self, forKey: .policyAllows) ?? false
        error = try c.decodeIfPresent(String.self, forKey: .error)
        harnesses = try c.decodeIfPresent([HarnessStatus].self, forKey: .harnesses) ?? []
    }

    /// A local run can start: running, routed, with a model.
    public var usable: Bool { running && policyAllows && !models.isEmpty }

    public func harness(_ harness: LocalHarness) -> HarnessStatus? {
        harnesses.first { $0.name == harness.daemonName }
    }

    /// Harnesses whose image is built, or not known to be missing.
    public var readyHarnesses: [LocalHarness] {
        LocalHarness.allCases.filter { harness($0)?.imagePresent != false }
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

/// The agent tiles, in order: a local model first, then the hosted agents
/// ("Also works with").
public enum AgentChoice: String, CaseIterable, Identifiable, Equatable {
    case ollama, claude, codex, grok

    public var id: String { rawValue }

    public init?(daemonName: String) {
        switch daemonName {
        case "claude", "claude-code": self = .claude
        case "codex", "codex-cli": self = .codex
        case "grok": self = .grok
        case "ollama": self = .ollama
        default: return nil
        }
    }

    /// The agent profile name in the policy.
    public var daemonName: String { rawValue }

    /// A model on this Mac, through Ollama.
    public var isLocal: Bool { self == .ollama }

    /// The hosted agents, shown under "Also works with".
    public static let hosted: [AgentChoice] = [.claude, .codex, .grok]

    public var title: String {
        switch self {
        case .claude: return "Claude Code"
        case .codex: return "Codex"
        case .grok: return "Grok Build"
        case .ollama: return "Local model (Ollama)"
        }
    }

    public var pickerTitle: String {
        switch self {
        case .claude: return "Claude"
        case .codex: return "Codex"
        case .grok: return "Grok"
        case .ollama: return "Local model"
        }
    }

    public var subtitle: String {
        switch self {
        case .claude: return "Your Claude sign-in or key stays on this Mac"
        case .codex: return "OpenAI key stays on this Mac"
        case .grok: return "xAI key stays on this Mac"
        case .ollama: return "Any model you run in Ollama; no account needed"
        }
    }

    public var symbolName: String {
        switch self {
        case .claude: return "sparkles"
        case .codex: return "chevron.left.forwardslash.chevron.right"
        case .grok: return "bolt"
        case .ollama: return "desktopcomputer"
        }
    }

    public var needsModel: Bool { self == .ollama }

    /// The tile and button name.
    public var shortName: String {
        switch self {
        case .claude: return "Claude"
        case .codex: return "Codex"
        case .grok: return "Grok"
        case .ollama: return "Local model"
        }
    }

    /// One line under the tile name.
    public var tileSubtitle: String {
        switch self {
        case .claude: return "Claude Code"
        case .codex: return "OpenAI CLI"
        case .grok: return "Grok Build"
        case .ollama: return "Ollama, on this Mac"
        }
    }

    /// The letter in the tile badge.
    public var badgeLetter: String {
        switch self {
        case .claude: return "C"
        case .codex: return "X"
        case .grok: return "G"
        case .ollama: return "O"
        }
    }

    /// Arguments before the task, as the shipped policies declare them:
    /// `claude -p "task"`, `codex exec "task"`, `grok -p "task"`.
    public var promptArgs: [String] {
        switch self {
        case .claude, .grok: return ["-p"]
        case .codex, .ollama: return ["exec"]
        }
    }
}

/// The coding agent that drives a local model ("Run with").
public enum LocalHarness: String, CaseIterable, Identifiable, Equatable {
    case codex, claude, grok

    public var id: String { rawValue }
    public var daemonName: String { rawValue }

    public var title: String {
        switch self {
        case .codex: return "Codex"
        case .claude: return "Claude Code"
        case .grok: return "Grok Build"
        }
    }

    public var promptArgs: [String] {
        switch self {
        case .codex: return ["exec"]
        case .claude, .grok: return ["-p"]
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

    /// `exeat run [--ollama tag] --project /path agent [-p 'task']`,
    /// matching what `POST /v1/runs` returns. For a local model, `model` is
    /// the Ollama tag and `harness` the agent that drives it.
    public static func cli(
        project: String,
        agent: AgentChoice,
        model: String? = nil,
        task: String? = nil,
        harness: LocalHarness = .codex
    ) -> String {
        var parts = ["exeat", "run"]
        if agent.isLocal, let model, !model.isEmpty {
            parts += ["--ollama", shellQuote(model)]
        }
        if !project.isEmpty {
            parts += ["--project", shellQuote(project)]
        }
        parts.append(shellQuote(agent.isLocal ? harness.daemonName : agent.daemonName))
        let trimmed = task?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmed.isEmpty {
            parts += (agent.isLocal ? harness.promptArgs : agent.promptArgs).map(shellQuote)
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
    /// The Ollama model tag, for a local model.
    public var model: String
    /// What the agent should do. The sandbox has no terminal, so every
    /// agent the app offers runs one task and exits.
    public var task: String
    /// The agent that drives a local model.
    public var harness: LocalHarness
    /// The user picked a tile; defaults no longer move the selection.
    public var agentChosen: Bool

    public init(
        projectPath: String = "",
        agent: AgentChoice = .claude,
        model: String = "",
        task: String = "",
        harness: LocalHarness = .codex,
        agentChosen: Bool = false
    ) {
        self.projectPath = projectPath
        self.agent = agent
        self.model = model
        self.task = task
        self.harness = harness
        self.agentChosen = agentChosen
    }

    /// Prefer a local model when Ollama has one, unless the user chose a
    /// tile; fill in the first model; use a harness whose image is built.
    public mutating func applyDefaults(setup: SetupReport?) {
        guard let ollama = setup?.ollama else { return }
        if !agentChosen && ollama.usable {
            agent = .ollama
        }
        guard agent == .ollama else { return }
        if model.isEmpty || !ollama.models.contains(where: { $0.name == model }) {
            model = ollama.models.first?.name ?? model
        }
        let ready = ollama.readyHarnesses
        if !ready.isEmpty && !ready.contains(harness) {
            harness = ready[0]
        }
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
        if agent.isLocal {
            if let ollama = setup?.ollama {
                if !ollama.installed {
                    return "Install Ollama first (Setup below)."
                }
                if !ollama.running {
                    return "Start Ollama first (Setup below)."
                }
                if !ollama.policyAllows {
                    return "The running daemon does not route sandboxes to Ollama (Setup below)."
                }
                if ollama.models.isEmpty {
                    return "Pull a model first: ollama pull llama3.2 (Setup below)."
                }
                if ollama.harness(harness)?.imagePresent == false {
                    let image = ollama.harness(harness)?.image ?? ""
                    return "Build the \(harness.title) image first (\(image))."
                }
            }
            if trimmedModel.isEmpty {
                return "Pick a model."
            }
            if !RunCommand.isValidModel(trimmedModel) {
                return "Model names use letters, digits, and . _ : / @ -"
            }
        }
        if agent == .claude, setup?.agent(.claude)?.auth == "none" {
            return "Sign in with Claude first (Setup below), or add an API key."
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
    /// `Start Claude in acme-web`; for a local model, `Start llama3.2 in acme-web`.
    public var startButtonTitle: String {
        let who = agent.isLocal ? (trimmedModel.isEmpty ? "a local model" : trimmedModel) : agent.shortName
        return folderName.isEmpty ? "Start \(who)" : "Start \(who) in \(folderName)"
    }

    public var request: StartRunRequest {
        if agent.isLocal {
            return StartRunRequest(
                project: projectPath,
                agent: harness.daemonName,
                prompt: trimmedTask.isEmpty ? nil : trimmedTask,
                ollamaModel: trimmedModel
            )
        }
        return StartRunRequest(
            project: projectPath,
            agent: agent.daemonName,
            prompt: trimmedTask.isEmpty ? nil : trimmedTask
        )
    }

    public var command: String {
        RunCommand.cli(
            project: projectPath.isEmpty ? "/path/to/project" : projectPath,
            agent: agent,
            model: agent.isLocal ? (trimmedModel.isEmpty ? "MODEL" : trimmedModel) : nil,
            task: trimmedTask.isEmpty ? "TASK" : trimmedTask,
            harness: harness
        )
    }
}
