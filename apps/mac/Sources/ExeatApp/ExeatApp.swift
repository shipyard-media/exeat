import AppKit
import ExeatClient
import ExeatFFI
import SwiftUI

@main
struct ExeatApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel.shared

    var body: some Scene {
        MenuBarExtra {
            MenuContent()
                .environmentObject(model)
        } label: {
            // One template image, count included. A label with several views
            // is not reliably drawn in the status item.
            Image(nsImage: MenuBarIcon.image(pendingCount: model.approvals.count))
                .accessibilityLabel(model.approvals.isEmpty ? "exeat" : "exeat, \(model.approvals.count) pending")
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
                .environmentObject(model)
        }
    }
}

/// Polling and notifications start at launch, not when the menu is first
/// opened; MenuContent's `.task` only runs once the window appears.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        AppModel.shared.start()
    }
}

@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    @Published var connected = false
    @Published var statusLine = "Connecting"
    @Published var sessions: [SandboxSession] = []
    @Published var approvals: [Approval] = []
    @Published var feed: [DecisionEvent] = []
    @Published var mockMode = false
    @Published var validationMessage = ""
    @Published var warnings: [String] = []

    @AppStorage("policyPath") var policyPath = ""
    @AppStorage("socketPath") var socketPath = ""

    private var started = false

    static var preview: AppModel {
        let model = AppModel()
        model.mockMode = true
        model.connected = true
        model.statusLine = "Preview"
        model.sessions = (try? ExeatFixtures.previewSessions()) ?? []
        model.approvals = (try? ExeatFixtures.previewApprovals()) ?? []
        model.feed = (try? ExeatFixtures.previewDecisions()) ?? []
        return model
    }

    /// Safe to call more than once; the second call does nothing.
    func start() {
        guard !started else { return }
        started = true
        if ProcessInfo.processInfo.environment["EXEAT_MOCK"] == "1" {
            sessions = (try? ExeatFixtures.previewSessions()) ?? []
            approvals = (try? ExeatFixtures.previewApprovals()) ?? []
            feed = (try? ExeatFixtures.previewDecisions()) ?? []
            mockMode = true
            connected = true
            statusLine = "Mock daemon"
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
            ApprovalList.apply(approval, to: &approvals)
            if approval.isPending {
                ApprovalNotifier.announce(approval)
            } else {
                ApprovalNotifier.withdraw([approval.id])
            }
        case .audit(let event):
            feed.insert(event, at: 0)
        }
    }

    func refresh() async {
        if mockMode { return }
        let socket = resolvedSocket()
        do {
            let health = try await socket.get("/v1/health", as: DaemonHealth.self)
            connected = health.ok
            statusLine = health.backend ?? "connected"
            warnings = health.warnings ?? []
            sessions = try await socket.get("/v1/sessions", as: SessionsDocument.self).sessions
            let latest = try await socket.get("/v1/approvals", as: ApprovalsDocument.self).approvals
            let gone = approvals.map(\.id).filter { id in !latest.contains { $0.id == id } }
            approvals = latest
            let decisions = try await socket.get("/v1/decisions?limit=40", as: DecisionsDocument.self).decisions
            feed = decisions.reversed().filter { $0.session == health.session }
            ApprovalNotifier.withdraw(gone)
            for approval in approvals {
                ApprovalNotifier.announce(approval)
            }
        } catch {
            connected = false
            statusLine = "Daemon unreachable"
        }
    }

    func approve(_ approval: Approval, always: Bool) async {
        if mockMode {
            approvals.removeAll { $0.id == approval.id }
            return
        }
        let body = try? JSONEncoder().encode(DecisionBody(always: always))
        _ = try? await resolvedSocket().send(method: "POST", path: "/v1/approvals/\(approval.id)/approve", body: body)
        await refresh()
    }

    func deny(_ approval: Approval) async {
        if mockMode {
            approvals.removeAll { $0.id == approval.id }
            return
        }
        _ = try? await resolvedSocket().send(method: "POST", path: "/v1/approvals/\(approval.id)/deny", body: Data("{}".utf8))
        await refresh()
    }

    /// Approve or deny by id, from a notification action.
    func decide(approvalId: String, approve: Bool, always: Bool) async {
        let known = approvals.first { $0.id == approvalId }
        let approval = known ?? Approval(
            id: approvalId,
            sessionId: "",
            label: "",
            detail: "",
            created: "",
            state: "pending",
            host: nil,
            expires: nil
        )
        if approve {
            await self.approve(approval, always: always)
        } else {
            await deny(approval)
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
