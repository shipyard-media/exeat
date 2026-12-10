import Foundation

/// Environment switches read once at launch. They exist for scripted live
/// screenshots and debugging; none of them is stored in the app's settings.
///
/// - `EXEAT_SOCKET=/path/to/exeat.sock` talks to that daemon socket. It
///   wins over the socket path saved in Settings and is not written there.
/// - `EXEAT_DEBUG_WINDOW=1` also opens an ordinary titled window with the
///   same content as the menu bar window, and brings the app to the front.
/// - `EXEAT_MOCK=<state>` fills the window from `ExeatFixtures` instead of
///   a daemon (`first-run`, `running`, …; any other value is
///   `needs-approval`).
public struct LaunchOptions: Equatable {
    public var socketOverride: String?
    public var debugWindow: Bool
    public var mockState: ExeatFixtures.PreviewState?

    public static let debugWindowTitle = "exeat (debug)"

    public init(socketOverride: String? = nil, debugWindow: Bool = false, mockState: ExeatFixtures.PreviewState? = nil) {
        self.socketOverride = socketOverride
        self.debugWindow = debugWindow
        self.mockState = mockState
    }

    public init(environment: [String: String]) {
        let socket = environment["EXEAT_SOCKET"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        socketOverride = socket.isEmpty ? nil : (socket as NSString).expandingTildeInPath
        debugWindow = Self.isOn(environment["EXEAT_DEBUG_WINDOW"])
        if let raw = environment["EXEAT_MOCK"], !raw.isEmpty {
            mockState = ExeatFixtures.PreviewState(rawValue: raw) ?? .needsApproval
        } else {
            mockState = nil
        }
    }

    public static var current: LaunchOptions {
        LaunchOptions(environment: ProcessInfo.processInfo.environment)
    }

    /// `1`, `true`, `yes`, and `on`, in any case.
    static func isOn(_ value: String?) -> Bool {
        guard let value else { return false }
        return ["1", "true", "yes", "on"].contains(value.trimmingCharacters(in: .whitespaces).lowercased())
    }

    /// The socket to use: the override, then the saved setting, then the
    /// default under the home folder.
    public func socketPath(saved: String, home: String) -> String {
        if let socketOverride { return socketOverride }
        if !saved.isEmpty { return saved }
        return home + "/.exeat/exeat.sock"
    }
}
