import AppKit
import Darwin
import ExeatClient
import ServiceManagement
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var notificationStatus = ""

    var body: some View {
        Form {
            Section("Policy") {
                TextField("Policy file", text: $model.policyPath)
                    .textFieldStyle(.roundedBorder)
                Button("Validate policy") { model.validatePolicy() }
                if !model.validationMessage.isEmpty {
                    Text(model.validationMessage)
                        .font(.callout)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                        .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
            }
            Section("Notifications") {
                Button("Send test notification") {
                    Task { notificationStatus = await ApprovalNotifier.sendTest() }
                }
                if !notificationStatus.isEmpty {
                    Text(notificationStatus)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text("Pending approvals show a banner with Approve, Always allow, and Deny. Approve asks you to unlock first. Without notification permission, a sound plays and the menu bar shows the count.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("Daemon") {
                TextField("Unix socket", text: $model.socketPath, prompt: Text("~/.exeat/exeat.sock"))
                if let override = model.options.socketOverride {
                    Text("EXEAT_SOCKET is set, so this run uses \(override). The path above is kept for later runs.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button("Open audit log") { openAudit() }
                HStack {
                    Button("Install launch agent") { LaunchAgent.install() }
                    Button("Remove launch agent") { LaunchAgent.remove() }
                }
                Text("Install copies com.exeat.daemon.plist into ~/Library/LaunchAgents. When that plist is inside the app bundle at Contents/Library/LaunchAgents, Install uses SMAppService instead.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .frame(width: 480)
        .padding(12)
    }

    private func openAudit() {
        Task {
            if let health = try? await model.resolvedSocket().get("/v1/health", as: DaemonHealth.self) {
                NSWorkspace.shared.open(URL(fileURLWithPath: health.audit))
            }
        }
    }
}

enum LaunchAgent {
    static func install() {
        if registerWithServiceManagement() { return }
        do {
            let destination = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/LaunchAgents/com.exeat.daemon.plist")
            try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
            if let bundled = Bundle.main.url(forResource: "com.exeat.daemon", withExtension: "plist") {
                if FileManager.default.fileExists(atPath: destination.path) {
                    try FileManager.default.removeItem(at: destination)
                }
                try FileManager.default.copyItem(at: bundled, to: destination)
            }
            let uid = getuid()
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = ["bootstrap", "gui/\(uid)", destination.path]
            try process.run()
        } catch {
            NSLog("exeat launch agent install failed: \(error)")
        }
    }

    static func remove() {
        if #available(macOS 13.0, *) {
            let service = SMAppService.agent(plistName: "com.exeat.daemon.plist")
            try? service.unregister()
        }
        let destination = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/com.exeat.daemon.plist")
        let uid = getuid()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["bootout", "gui/\(uid)", destination.path]
        try? process.run()
        try? FileManager.default.removeItem(at: destination)
    }

    private static func registerWithServiceManagement() -> Bool {
        guard #available(macOS 13.0, *) else { return false }
        let bundled = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/LaunchAgents/com.exeat.daemon.plist")
        guard FileManager.default.fileExists(atPath: bundled.path) else { return false }
        do {
            try SMAppService.agent(plistName: "com.exeat.daemon.plist").register()
            return true
        } catch {
            return false
        }
    }
}
