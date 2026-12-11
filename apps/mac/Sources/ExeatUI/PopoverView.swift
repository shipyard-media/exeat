import ExeatClient
import SwiftUI

/// The menu bar window. Order follows urgency: what needs you, then what
/// is running and what exeat is doing about it, then setup and the day.
public struct PopoverView: View {
    var snapshot: AppSnapshot
    @Binding var form: StartRunForm
    @Binding var startExpanded: Bool
    var isStarting: Bool
    var actions: PopoverActions
    /// False for snapshots, which need the full natural height.
    var scrolls: Bool

    public init(
        snapshot: AppSnapshot,
        form: Binding<StartRunForm>,
        startExpanded: Binding<Bool>,
        isStarting: Bool,
        actions: PopoverActions,
        scrolls: Bool = true
    ) {
        self.snapshot = snapshot
        _form = form
        _startExpanded = startExpanded
        self.isStarting = isStarting
        self.actions = actions
        self.scrolls = scrolls
    }

    public var body: some View {
        VStack(spacing: 0) {
            HeaderView(state: snapshot.menuBarState, actions: actions)
            Divider()
            if scrolls {
                // Content height up to the cap, then it scrolls. The window
                // sizes to this ideal height.
                ScrollView {
                    content
                }
                .frame(maxHeight: Theme.popoverMaxHeight)
                .fixedSize(horizontal: false, vertical: true)
            } else {
                content
            }
            Divider()
            FooterView(
                showsStart: snapshot.connected && !snapshot.running.isEmpty && !startExpanded,
                startExpanded: $startExpanded,
                actions: actions
            )
        }
        .frame(width: Theme.popoverWidth)
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: Theme.spacing) {
            if !snapshot.connected {
                if !snapshot.pending.isEmpty {
                    approvals
                }
                DisconnectedView(actions: actions)
            } else {
                if !snapshot.warnings.isEmpty {
                    WarningsView(warnings: snapshot.warnings)
                }
                if !snapshot.pending.isEmpty {
                    approvals
                }
                if snapshot.running.isEmpty {
                    idle
                } else {
                    running
                }
            }
        }
        .padding(Theme.padding)
    }

    private var approvals: some View {
        VStack(alignment: .leading, spacing: Theme.spacing) {
            ForEach(Array(snapshot.pending.enumerated()), id: \.element.id) { index, approval in
                ApprovalCardView(
                    approval: approval,
                    agent: snapshot.agentName(for: approval),
                    hasShortcuts: index == 0,
                    actions: actions
                )
            }
        }
    }

    @ViewBuilder
    private var running: some View {
        ProtectionStripView(tally: snapshot.protection)
        ForEach(snapshot.running) { session in
            SessionCardView(
                session: session,
                tally: snapshot.protection(for: session),
                actions: actions,
                notices: snapshot.notices(for: session)
            )
        }
        if startExpanded {
            StartAgentView(form: $form, setup: snapshot.setup, isStarting: isStarting, message: snapshot.message, actions: actions)
        }
        FeedView(lines: snapshot.feed, actions: actions)
    }

    @ViewBuilder
    private var idle: some View {
        let setupClear = snapshot.setup.map(SetupChecklist.allClear) ?? true
        if snapshot.isFirstRun {
            // First run is Ollama: what this is, then whether the model
            // runtime is ready, then the model and the harness.
            WelcomeView()
            if let setup = snapshot.setup {
                SetupChecklistView(report: setup, actions: actions)
            }
            StartAgentView(form: $form, setup: snapshot.setup, isStarting: isStarting, message: snapshot.message, actions: actions)
        } else if !startExpanded {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("No agent running")
                        .font(.headline)
                    Text("Start one on a project folder. It runs sandboxed, keys stay out.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button {
                    startExpanded = true
                } label: {
                    Label("Start an agent", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
            .card()
        }
        if startExpanded && !snapshot.isFirstRun {
            StartAgentView(form: $form, setup: snapshot.setup, isStarting: isStarting, message: snapshot.message, actions: actions)
        }
        if let setup = snapshot.setup, !snapshot.isFirstRun && (!setupClear || startExpanded) {
            SetupChecklistView(report: setup, actions: actions)
        }
        if !snapshot.isFirstRun {
            TodaySummaryView(summary: snapshot.today)
            if !snapshot.feed.isEmpty {
                FeedView(lines: snapshot.feed, limit: 4, actions: actions)
            }
        }
    }
}

struct HeaderView: View {
    var state: MenuBarState
    var actions: PopoverActions

    var body: some View {
        HStack(spacing: 9) {
            // The same door as the menu bar item, in the accent.
            Image(systemName: "door.left.hand.open")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(ExeatTheme.accent)
                .frame(width: 20, height: 20)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text("exeat")
                    .font(.system(size: 14, weight: .semibold))
                Text(state.headline)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel("exeat. \(state.headline)")
            Spacer()
            Pill(text: state.pillText, color: Theme.color(for: state), showsDot: true)
                .accessibilityHidden(true)
            Menu {
                SettingsLink {
                    Text("Settings…")
                }
                Button("Open Audit Log") { actions.openAuditLog() }
                Divider()
                Button("Quit exeat") { actions.quit() }
            } label: {
                Image(systemName: "gearshape")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Settings and more")
            .accessibilityLabel("Settings and more")
        }
        .padding(.horizontal, Theme.padding)
        .padding(.vertical, 10)
    }
}

struct FooterView: View {
    var showsStart: Bool
    @Binding var startExpanded: Bool
    var actions: PopoverActions

    var body: some View {
        HStack {
            Label("Keys stay on this Mac", systemImage: "lock.fill")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            if showsStart {
                Button {
                    startExpanded = true
                } label: {
                    Label("Start another", systemImage: "plus")
                }
                .buttonStyle(.plain)
                .font(.caption.weight(.semibold))
                .foregroundStyle(ExeatTheme.accent)
            }
        }
        .padding(.horizontal, Theme.padding)
        .padding(.vertical, 8)
    }
}

/// A popover with its own form state, for previews and snapshots.
public struct PopoverPreview: View {
    var state: ExeatFixtures.PreviewState
    @State private var form: StartRunForm
    @State private var expanded: Bool
    var scrolls: Bool

    public init(_ state: ExeatFixtures.PreviewState, startExpanded: Bool = false, form: StartRunForm = StartRunForm(), scrolls: Bool = true) {
        self.state = state
        var resolved = form
        if form == StartRunForm() {
            resolved.applyDefaults(setup: ExeatFixtures.snapshot(state).setup)
        }
        _form = State(initialValue: resolved)
        _expanded = State(initialValue: startExpanded)
        self.scrolls = scrolls
    }

    public var body: some View {
        PopoverView(
            snapshot: ExeatFixtures.snapshot(state),
            form: $form,
            startExpanded: $expanded,
            isStarting: false,
            actions: .preview,
            scrolls: scrolls
        )
        .environment(\.exeatFixedNow, ExeatFixtures.now)
    }
}
