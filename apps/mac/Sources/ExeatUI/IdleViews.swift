import ExeatClient
import SwiftUI

/// First run: what exeat is for, in one breath. The start panel follows
/// it directly; there is no separate "Start an agent" step.
public struct WelcomeView: View {
    public init() {}

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(WelcomeCopy.headline)
                    .font(.system(size: 15, weight: .semibold))
                Text(WelcomeCopy.subhead)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)

            VStack(alignment: .leading, spacing: 6) {
                ForEach(WelcomeCopy.promises.indices, id: \.self) { index in
                    promise(WelcomeCopy.promises[index].symbol, WelcomeCopy.promises[index].text)
                }
            }
            Text(WelcomeCopy.honest)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .card()
    }

    private func promise(_ symbol: String, _ text: String) -> some View {
        Label {
            Text(text)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: symbol)
                .foregroundStyle(ExeatTheme.accent)
                .frame(width: 18)
        }
    }
}

/// A square letter badge for an agent, as on the tiles and session cards.
struct AgentBadge: View {
    var agent: AgentChoice?
    var size: CGFloat = 22

    var body: some View {
        Group {
            if let agent {
                Text(agent.badgeLetter)
                    .font(.system(size: size * 0.5, weight: .bold, design: .monospaced))
                    .foregroundStyle(Color.white)
                    .frame(width: size, height: size)
                    .background(RoundedRectangle(cornerRadius: size * 0.27, style: .continuous).fill(Color(nsColor: .systemGray)))
            } else {
                Image(systemName: "shippingbox")
                    .font(.system(size: size * 0.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .frame(width: size, height: size)
                    .background(RoundedRectangle(cornerRadius: size * 0.27, style: .continuous).fill(ExeatTheme.surface))
                    .overlay(RoundedRectangle(cornerRadius: size * 0.27, style: .continuous).strokeBorder(ExeatTheme.border, lineWidth: 1))
            }
        }
        .accessibilityHidden(true)
    }
}

/// One agent choice. Selected: a full accent border over a faint accent
/// fill. The border goes all the way round.
struct AgentTile: View {
    var choice: AgentChoice
    var selected: Bool
    var available: Bool
    var action: () -> Void

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: Theme.controlRadius, style: .continuous)
        Button(action: action) {
            VStack(spacing: 4) {
                AgentBadge(agent: choice)
                Text(choice.shortName)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(.primary)
                Text(choice.tileSubtitle)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 9)
            .padding(.horizontal, 4)
            .background(shape.fill(ExeatTheme.card))
            .overlay(shape.fill(selected ? ExeatTheme.accentSoft : AnyShapeStyle(Color.clear)))
            .overlay(shape.strokeBorder(selected ? ExeatTheme.accent : AnyShapeStyle(ExeatTheme.border), lineWidth: selected ? 2 : 1))
            .opacity(available || selected ? 1 : 0.75)
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(choice.shortName), \(choice.tileSubtitle)")
        .accessibilityValue(available ? "" : "Not in the running daemon's policy")
        .accessibilityAddTraits(selected ? [.isSelected] : [])
        .help(choice.subtitle)
    }
}

/// Pick an agent, a folder, and a task, start it, and see the Terminal
/// equivalent. The first-run screen shows it inline; "Start another"
/// opens the same panel.
public struct StartAgentView: View {
    @Binding var form: StartRunForm
    var setup: SetupReport?
    var isStarting: Bool
    var message: String?
    var actions: PopoverActions

    public init(form: Binding<StartRunForm>, setup: SetupReport?, isStarting: Bool, message: String?, actions: PopoverActions) {
        _form = form
        self.setup = setup
        self.isStarting = isStarting
        self.message = message
        self.actions = actions
    }

    private var problem: String? { form.problem(setup: setup) }

    private var unavailableFix: String? {
        // A local model uses Codex, Claude Code, or Grok Build. It does not
        // need an agent profile named ollama.
        guard !form.agent.isLocal else { return nil }
        guard let option = setup?.agent(form.agent), !option.available else { return nil }
        return option.fix
    }

    private func isAvailable(_ choice: AgentChoice) -> Bool {
        setup?.agent(choice)?.available ?? true
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            SectionTitle(title: form.agent.isLocal ? "Run a local model" : "Start an agent")
            VStack(alignment: .leading, spacing: 11) {
                folderRow

                if form.agent.isLocal {
                    localModelSection
                    Text("Also works with")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    hostedTiles
                } else {
                    hostedTiles
                    Button("Run a local model instead") {
                        form.agent = .ollama
                        form.agentChosen = true
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                    .foregroundStyle(ExeatTheme.accent)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("What should it do?")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    TextField("Fix the failing tests in this folder", text: $form.task, axis: .vertical)
                        .textFieldStyle(.roundedBorder)
                        .lineLimit(2...5)
                        .accessibilityLabel("Task for the agent")
                        .accessibilityHint("The agent runs this one task in the sandbox, then stops")
                }

                if let fix = unavailableFix {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("The running daemon has no \(form.agent.title) profile. Restart it with:", systemImage: "info.circle")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        CopyableCommand(fix)
                    }
                }

                if let message {
                    Label(message, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(ExeatTheme.red)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }

                VStack(spacing: 5) {
                    Button {
                        actions.start()
                    } label: {
                        HStack(spacing: 6) {
                            if isStarting {
                                ProgressView()
                                    .controlSize(.small)
                                    .accessibilityLabel("Starting")
                            }
                            Text(form.startButtonTitle)
                                .truncationMode(.middle)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(problem != nil || isStarting)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityHint(problem ?? "Starts the agent in a sandbox on this folder")
                    if let problem, unavailableFix == nil {
                        Text(problem)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text("The agent runs this task on its own, then stops. Pushes still wait for you.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Same thing from Terminal")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    CopyableCommand(form.command)
                }
            }
            .card()
        }
    }

    private var folderRow: some View {
        HStack(spacing: 8) {
            Image(systemName: "folder")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(form.projectPath.isEmpty ? "Choose the project folder" : form.projectPath.abbreviatingHome)
                .foregroundStyle(form.projectPath.isEmpty ? Color.secondary : Color.primary)
                .lineLimit(1)
                .truncationMode(.head)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(form.projectPath.isEmpty ? "Choose…" : "Change…") {
                actions.chooseFolder()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .font(.callout)
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .modifier(CardSurface(radius: Theme.controlRadius))
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Project folder: \(form.projectPath.isEmpty ? "none chosen" : form.folderName)")
        .help("The agent can edit this folder and nothing else on your Mac.")
    }

    private var hostedTiles: some View {
        HStack(spacing: 7) {
            ForEach(AgentChoice.hosted) { choice in
                AgentTile(choice: choice, selected: form.agent == choice, available: isAvailable(choice)) {
                    form.agent = choice
                    form.agentChosen = true
                }
            }
        }
    }

    @ViewBuilder
    private var localModelSection: some View {
        Picker("Model from", selection: $form.source) {
            Text("Ollama").tag(LocalModelSource.ollama)
            Text("Local server").tag(LocalModelSource.server)
        }
        .pickerStyle(.segmented)
        .accessibilityLabel("Where the model runs")

        if form.source == .ollama, let models = setup?.ollama?.models, !models.isEmpty {
            Picker("Model", selection: $form.model) {
                if !models.contains(where: { $0.name == form.model }) {
                    Text("Choose a model").tag("")
                }
                ForEach(models) { model in
                    Text(model.pickerLabel).tag(model.name)
                }
            }
            .accessibilityLabel("Local model")
        } else {
            TextField(form.source == .ollama ? "Model name, such as llama3.2" : "Model id", text: $form.model)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel("Local model name")
        }

        if let warning = form.toolWarning(setup: setup) {
            Label(warning, systemImage: "exclamationmark.triangle.fill")
                .font(.caption)
                .foregroundStyle(.yellow)
                .fixedSize(horizontal: false, vertical: true)
        }

        Picker("Run with", selection: $form.harness) {
            ForEach(LocalHarness.allCases.filter { form.allowsHarness($0, setup: setup) }) { harness in
                Text(harness.title).tag(harness)
            }
        }
        .pickerStyle(.segmented)
        .accessibilityLabel("Coding agent")
        .onChange(of: form.source) { _ in form.useAllowedHarness(setup: setup) }
        .onChange(of: form.serverURL) { _ in form.useAllowedHarness(setup: setup) }
        .onChange(of: setup?.localServer?.capabilities) { _ in form.useAllowedHarness(setup: setup) }
        .onChange(of: setup?.ollama?.capabilities) { _ in form.useAllowedHarness(setup: setup) }

        if let note = form.capabilityNote(setup: setup) {
            Text(note)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }

        DisclosureGroup {
            localServerDetails
        } label: {
            Text("Local server or MLX")
                .font(.callout)
        }
    }

    @ViewBuilder
    private var localServerDetails: some View {
        TextField("http://127.0.0.1:8080", text: $form.serverURL)
            .textFieldStyle(.roundedBorder)
            .accessibilityLabel("Local server URL")
        Text("Ollama is 11434, LM Studio is 1234. An MLX server exeat starts picks its own port. Only 127.0.0.1.")
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)

        if let mlx = setup?.mlx {
            if !mlx.installed {
                Text(mlx.installHint ?? "mlx-lm is not installed. exeat will not install it for you.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                CopyableCommand("pip install mlx-lm")
                CopyableCommand("uv tool install mlx-lm")
            } else if mlx.running {
                let model = mlx.model ?? "a model"
                let address = PortText.loopback(mlx.port ?? 0)
                Text(verbatim: mlx.ready ? "Ready. \(model) on \(address)." : "Starting \(model) on \(address).")
                    .font(.caption)
                if !mlx.ready, let progress = mlx.progress {
                    Text(progress)
                        .font(.system(.caption, design: .monospaced))
                        .lineLimit(2)
                }
                Button("Stop MLX") { actions.mlxStop() }
                    .controlSize(.small)
            } else {
                Text("MLX is installed. A start stays up until Stop, or until the daemon exits. Models stay in the Hugging Face cache.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ForEach(mlx.curated) { model in
                    Button(model.note.isEmpty ? model.id : "\(model.id) — \(model.note)") {
                        form.source = .server
                        form.model = model.id
                        form.agent = .ollama
                        form.agentChosen = true
                        actions.mlxStart(model.id)
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                    .multilineTextAlignment(.leading)
                }
            }
        } else {
            Text("The daemon reports MLX here once it is new enough. A pasted Hugging Face id is checked when you start.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Backend, firewall, and keys, each with its status and fix.
public struct SetupChecklistView: View {
    var report: SetupReport
    var actions: PopoverActions

    public init(report: SetupReport, actions: PopoverActions) {
        self.report = report
        self.actions = actions
    }

    public var body: some View {
        let rows = SetupChecklist.rows(report)
        let clear = rows.allSatisfy { $0.status == .ok }
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                SectionTitle(title: clear ? "Protection is on" : "Setup needs attention",
                             systemImage: clear ? "checkmark.shield" : "exclamationmark.shield")
                Spacer()
                Button {
                    actions.refresh()
                } label: {
                    Label("Check again", systemImage: "arrow.clockwise")
                        .labelStyle(.iconOnly)
                }
                .buttonStyle(.borderless)
                .help("Check again")
                .accessibilityLabel("Check setup again")
            }
            VStack(spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { Divider() }
                    SetupRowView(row: row, actions: actions)
                        .padding(.vertical, 8)
                }
            }
            .padding(.horizontal, 12)
            .modifier(CardSurface())
        }
    }
}

struct SetupRowView: View {
    var row: SetupRow
    var actions: PopoverActions

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: Theme.symbol(for: row.status))
                .foregroundStyle(Theme.color(for: row.status))
                .frame(width: 18)
                .accessibilityLabel(accessibilityStatus)
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline) {
                    Text(row.title)
                        .font(.callout.weight(.medium))
                    Spacer()
                    fixButton
                }
                Text(row.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if case .copy(let command) = row.fix {
                    CopyableCommand(command)
                }
                if case .signIn(let command, let alternativePath) = row.fix {
                    SignInWithClaude(command: command, alternativePath: alternativePath, actions: actions)
                }
            }
        }
        .accessibilityElement(children: .contain)
    }

    private var accessibilityStatus: String {
        switch row.status {
        case .ok: return "OK"
        case .neutral: return "Note"
        case .warning: return "Warning"
        case .problem: return "Problem"
        }
    }

    @ViewBuilder
    private var fixButton: some View {
        switch row.fix {
        case .openApp(_, let label)?, .openFile(_, let label)?:
            Button(label) { actions.runFix(row.fix!) }
                .controlSize(.small)
        case .run(_, let label, let display)?:
            Button(label) { actions.runFix(row.fix!) }
                .controlSize(.small)
                .help("Runs: \(display)")
        case .openURL(_, let label)?:
            Button(label) { actions.runFix(row.fix!) }
                .controlSize(.small)
        case .copy?, .signIn?, nil:
            EmptyView()
        }
    }
}

/// The default way to give Claude Code a credential: sign in with the
/// Claude subscription. Running `exeat login claude` in Terminal opens the
/// browser (`claude setup-token`) and keeps the token on this Mac; the
/// button copies that command. An API key is the second choice.
struct SignInWithClaude: View {
    var command: String
    var alternativePath: String
    var actions: PopoverActions
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button {
                actions.runFix(.signIn(command: command, alternativePath: alternativePath))
                copied = true
            } label: {
                Label(copied ? "Copied. Paste it in Terminal" : "Sign in with Claude", systemImage: copied ? "checkmark" : "person.badge.key")
                    .frame(maxWidth: .infinity)
            }
            // The row's primary action: the prominent, accent-filled style.
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .help("Copies the sign-in command. Run it in Terminal.")
            .accessibilityHint("Copies the sign-in command to run in Terminal")
            CopyableCommand(command)
            Button("or use an API key") {
                actions.runFix(.openFile(path: alternativePath, label: "Open secrets file"))
            }
            .buttonStyle(.plain)
            .font(.caption)
            .foregroundStyle(ExeatTheme.accent)
            .help("Opens \(alternativePath); add ANTHROPIC_API_KEY=... there")
        }
    }
}

/// What exeat did since midnight: a headline from real counts, then the
/// numbers.
public struct TodaySummaryView: View {
    var summary: TodaySummary

    public init(summary: TodaySummary) {
        self.summary = summary
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            SectionTitle(title: "What exeat did today")
            VStack(alignment: .leading, spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(summary.headline)
                        .font(.system(size: 14, weight: .semibold))
                    if let outcome = summary.outcome {
                        Label {
                            Text(outcome)
                        } icon: {
                            Image(systemName: "checkmark.shield.fill")
                                .foregroundStyle(ExeatTheme.green)
                        }
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
                if !summary.isEmpty {
                    Divider()
                    Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                        GridRow {
                            stat(summary.sessions, "Sessions", "play.circle", .secondary)
                            stat(summary.allowed, "Allowed", "checkmark.circle", ExeatTheme.green)
                            stat(summary.blocked, "Blocked", "nosign", ExeatTheme.red)
                        }
                        GridRow {
                            stat(summary.keysInjected, "Keys added", "key.fill", .blue)
                            stat(summary.pushesApproved, "Pushes approved", "checkmark.seal", ExeatTheme.green)
                            stat(summary.pushesDenied, "Pushes refused", "xmark.seal", .secondary)
                        }
                    }
                }
            }
            .card()
        }
    }

    private func stat(_ value: Int, _ label: String, _ symbol: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value.formatted(.number))
                .font(.system(.title3, design: .rounded).weight(.semibold))
                .monospacedDigit()
            Label {
                Text(label)
            } icon: {
                Image(systemName: symbol).foregroundStyle(color)
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(label): \(value)")
    }
}

/// The daemon is not answering on the socket.
public struct DisconnectedView: View {
    var actions: PopoverActions

    public init(actions: PopoverActions) {
        self.actions = actions
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label {
                Text("exeat isn't running")
                    .font(.title3.weight(.semibold))
            } icon: {
                Image(systemName: "powerplug")
                    .foregroundStyle(.secondary)
            }
            Text("The daemon holds your keys, the allow list, and the approval queue. Start it, and this window fills in.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            CopyableCommand("exeat daemon")
            Text("To start it at login, use Settings → Install launch agent.")
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Try again") { actions.refresh() }
            }
        }
        .card()
    }
}

/// Health warnings, such as a pf anchor that no longer covers the bridge.
struct WarningsView: View {
    var warnings: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label {
                Text("Reduced protection")
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(Color.yellow)
            }
            .font(.subheadline.weight(.semibold))
            ForEach(warnings, id: \.self) { warning in
                Text(warning)
                    .font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
        .card(tint: AnyShapeStyle(Color.yellow))
    }
}
