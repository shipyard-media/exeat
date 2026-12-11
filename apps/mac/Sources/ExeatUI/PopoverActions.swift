import ExeatClient
import SwiftUI

/// Everything the popover can ask the app to do. The app model supplies
/// real closures; previews and snapshots use `.preview`, which does nothing.
public struct PopoverActions {
    public var approve: @MainActor (Approval, _ always: Bool) -> Void
    public var deny: @MainActor (Approval) -> Void
    public var stop: @MainActor (SandboxSession) -> Void
    public var chooseFolder: @MainActor () -> Void
    public var start: @MainActor () -> Void
    public var runFix: @MainActor (SetupFix) -> Void
    public var refresh: @MainActor () -> Void
    public var openAuditLog: @MainActor () -> Void
    public var quit: @MainActor () -> Void
    public var mlxStart: @MainActor (String) -> Void
    public var mlxStop: @MainActor () -> Void

    public init(
        approve: @escaping @MainActor (Approval, Bool) -> Void,
        deny: @escaping @MainActor (Approval) -> Void,
        stop: @escaping @MainActor (SandboxSession) -> Void,
        chooseFolder: @escaping @MainActor () -> Void,
        start: @escaping @MainActor () -> Void,
        runFix: @escaping @MainActor (SetupFix) -> Void,
        refresh: @escaping @MainActor () -> Void,
        openAuditLog: @escaping @MainActor () -> Void,
        quit: @escaping @MainActor () -> Void,
        mlxStart: @escaping @MainActor (String) -> Void,
        mlxStop: @escaping @MainActor () -> Void
    ) {
        self.approve = approve
        self.deny = deny
        self.stop = stop
        self.chooseFolder = chooseFolder
        self.start = start
        self.runFix = runFix
        self.refresh = refresh
        self.openAuditLog = openAuditLog
        self.quit = quit
        self.mlxStart = mlxStart
        self.mlxStop = mlxStop
    }

    /// Computed, not stored, so no global holds non-Sendable closures.
    public static var preview: PopoverActions {
        PopoverActions(
            approve: { _, _ in },
            deny: { _ in },
            stop: { _ in },
            chooseFolder: {},
            start: {},
            runFix: { _ in },
            refresh: {},
            openAuditLog: {},
            quit: {},
            mlxStart: { _ in },
            mlxStop: {}
        )
    }
}
