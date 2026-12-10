import ExeatClient
import SwiftUI

/// First run: what exeat is for, in one breath, and the way in.
public struct WelcomeView: View {
    var showsStartButton: Bool
    var onStart: () -> Void

    public init(showsStartButton: Bool, onStart: @escaping () -> Void) {
        self.showsStartButton = showsStartButton
        self.onStart = onStart
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Run AI coding agents in a sandbox.")
                    .font(.title3.weight(.semibold))
                Text("Your keys stay out. Risky actions wait for you.")
                    .font(.body)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)

            VStack(alignment: .leading, spacing: 7) {
                promise("network", "The agent reaches only the sites your policy lists.")
                promise("key", "Real API keys are added on the way out, never inside.")
                promise("hand.raised", "git push waits for your OK, with the commits in front of you.")
            }

            if showsStartButton {
                Button(action: onStart) {
                    Label("Start an agent", systemImage: "play.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
            }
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
                .foregroundStyle(Color.accentColor)
                .frame(width: 18)
        }
    }
}

/// Pick a folder and an agent, start it, and see the Terminal equivalent.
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
        guard let option = setup?.agent(form.agent), !option.available else { return nil }
        return option.fix
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Start an agent")
                .font(.headline)

            VStack(alignment: .leading, spacing: 4) {
                Text("Project folder")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                HStack(spacing: 8) {
                    Image(systemName: "folder")
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    Text(form.projectPath.isEmpty ? "None chosen" : form.projectPath.abbreviatingHome)
                        .foregroundStyle(form.projectPath.isEmpty ? Color.secondary : Color.primary)
                        .lineLimit(1)
                        .truncationMode(.head)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button(form.projectPath.isEmpty ? "Choose…" : "Change…") {
                        actions.chooseFolder()
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityLabel("Project folder: \(form.projectPath.isEmpty ? "none chosen" : form.folderName)")
                Text("The agent can edit this folder and nothing else on your Mac.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Agent")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Picker("Agent", selection: $form.agent) {
                    ForEach(AgentChoice.allCases) { choice in
                        Text(choice.pickerTitle).tag(choice)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                Text(form.agent.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if form.agent.needsModel {
                    TextField("Model name, such as llama3.1", text: $form.model)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("Ollama model name")
                }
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
                Text("The agent runs this task on its own, then stops. Pushes still wait for you.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let fix = unavailableFix {
                VStack(alignment: .leading, spacing: 4) {
                    Label("The running daemon has no \(form.agent.title) profile. Restart it with:", systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    CopyableCommand(fix)
                }
            } else if let problem {
                Label(problem, systemImage: "info.circle")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let message {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }

            HStack {
                if isStarting {
                    ProgressView()
                        .controlSize(.small)
                        .accessibilityLabel("Starting")
                }
                Spacer()
                Button {
                    actions.start()
                } label: {
                    Label("Start in sandbox", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(problem != nil || isStarting)
                .keyboardShortcut(.defaultAction)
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
        VStack(alignment: .leading, spacing: 10) {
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
            .background(
                Color.primary.opacity(0.045),
                in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.09), lineWidth: 1)
            )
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
                .accessibilityLabel(row.status == .ok ? "OK" : (row.status == .warning ? "Warning" : "Problem"))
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
            }
        }
        .accessibilityElement(children: .contain)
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
                .help("Runs `\(display)`")
        case .copy?, nil:
            EmptyView()
        }
    }
}

/// What exeat did since midnight.
public struct TodaySummaryView: View {
    var summary: TodaySummary

    public init(summary: TodaySummary) {
        self.summary = summary
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle(title: "What exeat did today", systemImage: "calendar")
            Text(summary.headline)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            if !summary.isEmpty {
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                    GridRow {
                        stat(summary.sessions, "Sessions", "play.circle", .secondary)
                        stat(summary.allowed, "Allowed", "checkmark.circle", .green)
                        stat(summary.blocked, "Blocked", "nosign", .red)
                    }
                    GridRow {
                        stat(summary.keysInjected, "Keys added", "key.fill", .blue)
                        stat(summary.pushesApproved, "Pushes approved", "checkmark.seal", .green)
                        stat(summary.pushesDenied, "Pushes refused", "xmark.seal", .secondary)
                    }
                }
            }
        }
        .card()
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
            Label("Reduced protection", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.orange)
            ForEach(warnings, id: \.self) { warning in
                Text(warning)
                    .font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
        .card(tint: .orange)
    }
}
