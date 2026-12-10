import AppKit
import ExeatClient
import ExeatFFI
import ExeatUI
import SwiftUI

@main
struct ExeatApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel.shared

    var body: some Scene {
        MenuBarExtra {
            PopoverView(
                snapshot: model.snapshot,
                form: $model.form,
                startExpanded: $model.startExpanded,
                isStarting: model.isStarting,
                actions: model.actions
            )
            .task { model.start() }
        } label: {
            // One template image, count included. A label with several views
            // is not reliably drawn in the status item.
            let state = model.snapshot.menuBarState
            Image(nsImage: MenuBarIcon.image(for: state))
                .accessibilityLabel(state.accessibilityLabel)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
                .environmentObject(model)
        }
    }
}

/// Polling and notifications start at launch, not when the menu is first
/// opened; the popover's `.task` only runs once the window appears.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        AppModel.shared.start()
    }
}

@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    /// Everything the popover draws, replaced as a whole each poll.
    @Published var snapshot: AppSnapshot = .disconnected
    @Published var form = StartRunForm()
    @Published var startExpanded = false
    @Published var isStarting = false
    @Published var mockMode = false
    @Published var validationMessage = ""

    @AppStorage("policyPath") var policyPath = ""
    @AppStorage("socketPath") var socketPath = ""
    @AppStorage("lastProjectPath") var lastProjectPath = ""

    private var started = false
    private var lastSetupCheck = Date.distantPast

    /// Older call sites (notifications) read these.
    var approvals: [Approval] { snapshot.approvals }
    var sessions: [SandboxSession] { snapshot.sessions }

    var actions: PopoverActions {
        PopoverActions(
            approve: { [weak self] approval, always in
                Task { await self?.approve(approval, always: always) }
            },
            deny: { [weak self] approval in
                Task { await self?.deny(approval) }
            },
            stop: { [weak self] session in
                Task { await self?.stop(session) }
            },
            chooseFolder: { [weak self] in self?.chooseFolder() },
            start: { [weak self] in
                Task { await self?.startRun() }
            },
            runFix: { [weak self] fix in self?.runFix(fix) },
            refresh: { [weak self] in
                Task { await self?.refresh(forceSetup: true) }
            },
            openAuditLog: { [weak self] in self?.openAuditLog() },
            quit: { NSApp.terminate(nil) }
        )
    }

    /// Safe to call more than once; the second call does nothing.
    func start() {
        guard !started else { return }
        started = true
        if form.projectPath.isEmpty, !lastProjectPath.isEmpty,
           FileManager.default.fileExists(atPath: lastProjectPath) {
            form.projectPath = lastProjectPath
        }
        if let raw = ProcessInfo.processInfo.environment["EXEAT_MOCK"] {
            let state = ExeatFixtures.PreviewState(rawValue: raw) ?? .needsApproval
            snapshot = ExeatFixtures.snapshot(state)
            mockMode = true
            return
        }
        ApprovalNotifier.install(model: self)
        Task {
            while !Task.isCancelled {
                await refresh()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    func ingest(_ item: FeedItem) {
        switch item {
        case .approval(let approval):
            ApprovalList.apply(approval, to: &snapshot.approvals)
            if approval.isPending {
                ApprovalNotifier.announce(approval)
            } else {
                ApprovalNotifier.withdraw([approval.id])
            }
        case .audit(let event):
            snapshot.decisions.append(event)
        }
    }

    /// One poll. Setup runs `container system status` or `docker info` in
    /// the daemon, so it is checked every 30 seconds rather than every poll.
    func refresh(forceSetup: Bool = false) async {
        if mockMode { return }
        let socket = resolvedSocket()
        do {
            let health = try await socket.get("/v1/health", as: DaemonHealth.self)
            let sessions = try await socket.get("/v1/sessions", as: SessionsDocument.self).sessions
            let latest = try await socket.get("/v1/approvals", as: ApprovalsDocument.self).approvals
            let decisions = try await socket.get("/v1/decisions?limit=60", as: DecisionsDocument.self).decisions
            // Older daemons have no /v1/stats or /v1/setup; the popover then
            // counts from the decisions it has.
            let stats = try? await socket.get(DaemonDecoding.statsPath(since: Date()), as: StatsDocument.self)
            var setup = snapshot.setup
            if forceSetup || setup == nil || Date().timeIntervalSince(lastSetupCheck) > 30 {
                setup = try? await socket.get("/v1/setup", as: SetupReport.self)
                lastSetupCheck = Date()
            }
            let gone = snapshot.approvals.map(\.id).filter { id in !latest.contains { $0.id == id } }
            snapshot = AppSnapshot(
                connected: health.ok,
                health: health,
                setup: setup,
                sessions: sessions,
                approvals: latest,
                decisions: decisions,
                stats: stats,
                message: snapshot.message
            )
            ApprovalNotifier.withdraw(gone)
            for approval in latest {
                ApprovalNotifier.announce(approval)
            }
        } catch {
            // Keep the approvals on screen: a hiccup must not hide a request.
            snapshot = AppSnapshot(connected: false, approvals: snapshot.approvals)
        }
    }

    func approve(_ approval: Approval, always: Bool) async {
        if mockMode {
            snapshot.approvals.removeAll { $0.id == approval.id }
            return
        }
        let body = try? JSONEncoder().encode(DecisionBody(always: always))
        _ = try? await resolvedSocket().send(method: "POST", path: "/v1/approvals/\(approval.id)/approve", body: body)
        await refresh()
    }

    func deny(_ approval: Approval) async {
        if mockMode {
            snapshot.approvals.removeAll { $0.id == approval.id }
            return
        }
        _ = try? await resolvedSocket().send(method: "POST", path: "/v1/approvals/\(approval.id)/deny", body: Data("{}".utf8))
        await refresh()
    }

    /// Approve or deny by id, from a notification action.
    func decide(approvalId: String, approve: Bool, always: Bool) async {
        let known = snapshot.approvals.first { $0.id == approvalId }
        let approval = known ?? Approval(
            id: approvalId, sessionId: "", label: "", detail: "", created: "", state: "pending", host: nil
        )
        if approve {
            await self.approve(approval, always: always)
        } else {
            await deny(approval)
        }
    }

    func stop(_ session: SandboxSession) async {
        if mockMode {
            snapshot.sessions.removeAll { $0.id == session.id }
            return
        }
        let reply = try? await resolvedSocket().sendRaw(method: "POST", path: "/v1/sessions/\(session.id)/stop", body: Data())
        if let reply, !(200..<300).contains(reply.status) {
            snapshot.message = DaemonDecoding.errorMessage(reply.body) ?? "Could not stop \(session.agentDisplayName)."
        }
        await refresh()
    }

    func startRun() async {
        guard form.problem(setup: snapshot.setup) == nil, !isStarting else { return }
        if mockMode {
            startExpanded = false
            return
        }
        isStarting = true
        defer { isStarting = false }
        snapshot.message = nil
        do {
            let body = try JSONEncoder().encode(form.request)
            let reply = try await resolvedSocket().sendRaw(method: "POST", path: "/v1/runs", body: body)
            if (200..<300).contains(reply.status) {
                lastProjectPath = form.projectPath
                startExpanded = false
            } else {
                snapshot.message = DaemonDecoding.errorMessage(reply.body) ?? "The daemon refused to start the agent (HTTP \(reply.status))."
            }
        } catch {
            snapshot.message = "Could not reach the exeat daemon."
        }
        await refresh()
    }

    /// The popover window closes while the panel is up; the form lives here
    /// so the choice is still there when it reopens.
    func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        panel.prompt = "Choose"
        panel.message = "Choose the project folder the agent may edit."
        if !form.projectPath.isEmpty {
            panel.directoryURL = URL(fileURLWithPath: form.projectPath)
        }
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, let url = panel.url {
            form.projectPath = url.standardizedFileURL.path
            startExpanded = true
        }
    }

    func runFix(_ fix: SetupFix) {
        switch fix {
        case .copy(let command):
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(command, forType: .string)
        case .openApp(let name, _):
            let workspace = NSWorkspace.shared
            if let url = workspace.urlForApplication(withBundleIdentifier: "com.docker.docker"), name == "Docker" {
                workspace.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
            } else {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
                process.arguments = ["-a", name]
                try? process.run()
            }
        case .run(let arguments, _, _):
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = arguments
            process.terminationHandler = { _ in
                Task { @MainActor in await AppModel.shared.refresh(forceSetup: true) }
            }
            try? process.run()
        case .openFile(let path, _):
            let expanded = (path as NSString).expandingTildeInPath
            NSWorkspace.shared.open(URL(fileURLWithPath: expanded))
        }
    }

    func openAuditLog() {
        if let path = snapshot.health?.audit {
            NSWorkspace.shared.open(URL(fileURLWithPath: path))
        }
    }

    func validatePolicy() {
        let path = policyPath
        guard !path.isEmpty else {
            validationMessage = "Choose a policy file."
            return
        }
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else {
            validationMessage = "Could not read \(path)"
            return
        }
        do {
            validationMessage = try ExeatPolicyCheck.summary(yaml: text)
        } catch {
            validationMessage = String(describing: error)
        }
    }

    private func resolvedSocket() -> UnixSocketDaemon {
        let path = socketPath.isEmpty ? defaultSocketPath() : socketPath
        return UnixSocketDaemon(path: path)
    }

    private func defaultSocketPath() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/.exeat/exeat.sock"
    }
}
