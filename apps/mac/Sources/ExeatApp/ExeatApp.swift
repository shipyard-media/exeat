import ExeatClient
import ExeatFFI
import SwiftUI

@main
struct ExeatApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuContent()
                .environmentObject(model)
        } label: {
            DoorwayMark()
                .fill(.primary, style: FillStyle(eoFill: true))
                .frame(width: 18, height: 18)
                .accessibilityLabel("exeat")
            if !model.approvals.isEmpty {
                Text("\(model.approvals.count)")
            }
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
                .environmentObject(model)
        }
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var connected = false
    @Published var statusLine = "Connecting"
    @Published var sessions: [SandboxSession] = []
    @Published var approvals: [Approval] = []
    @Published var feed: [DecisionEvent] = []
    @Published var mockMode = false
    @Published var validationMessage = ""

    @AppStorage("policyPath") var policyPath = ""
    @AppStorage("socketPath") var socketPath = ""

    private var notified: Set<String> = []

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

    func start() {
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
            let wasNew = approval.isPending && !approvals.contains { $0.id == approval.id }
            ApprovalList.apply(approval, to: &approvals)
            if wasNew, let current = approvals.first(where: { $0.id == approval.id }), notified.insert(current.id).inserted {
                ApprovalNotifier.post(current)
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
            sessions = try await socket.get("/v1/sessions", as: SessionsDocument.self).sessions
            approvals = try await socket.get("/v1/approvals", as: ApprovalsDocument.self).approvals
            let decisions = try await socket.get("/v1/decisions?limit=40", as: DecisionsDocument.self).decisions
            feed = decisions.reversed().filter { $0.session == health.session }
            for approval in approvals where notified.insert(approval.id).inserted {
                ApprovalNotifier.post(approval)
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
