import AppKit
import ExeatClient
import SwiftUI

/// Layout constants and colors shared by every popover view.
public enum Theme {
    public static let popoverWidth: CGFloat = 400
    public static let popoverMaxHeight: CGFloat = 640
    public static let cardRadius: CGFloat = 12
    public static let padding: CGFloat = 14
    public static let spacing: CGFloat = 12

    static func color(for tone: FeedTone) -> Color {
        switch tone {
        case .allowed: return .green
        case .blocked: return .red
        case .keyInjected: return .blue
        case .waiting: return .orange
        case .approved: return .green
        case .denied: return .red
        case .session: return .secondary
        case .neutral: return .secondary
        }
    }

    static func color(for status: CheckStatus) -> Color {
        switch status {
        case .ok: return .green
        case .warning: return .orange
        case .problem: return .red
        }
    }

    static func symbol(for status: CheckStatus) -> String {
        switch status {
        case .ok: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .problem: return "xmark.octagon.fill"
        }
    }

    static func color(for state: MenuBarState) -> Color {
        switch state {
        case .disconnected: return .secondary
        case .idle: return .secondary
        case .running: return .green
        case .needsYou: return .orange
        }
    }

    static func symbol(for agent: String?) -> String {
        AgentChoice(daemonName: agent ?? "")?.symbolName ?? "terminal"
    }
}

/// A filled rounded rectangle with a full hairline border. Emphasis comes
/// from the fill and border tint together, never from a one-sided stripe.
struct CardBackground: ViewModifier {
    var tint: Color?

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
        content
            .padding(Theme.padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape.fill(tint.map { $0.opacity(0.09) } ?? Color.primary.opacity(0.045))
            }
            .overlay {
                shape.strokeBorder(tint.map { $0.opacity(0.35) } ?? Color.primary.opacity(0.09), lineWidth: 1)
            }
    }
}

extension View {
    func card(tint: Color? = nil) -> some View {
        modifier(CardBackground(tint: tint))
    }
}

/// Small caps-style heading above a section.
struct SectionTitle: View {
    var title: String
    var systemImage: String?

    var body: some View {
        HStack(spacing: 6) {
            if let systemImage {
                Image(systemName: systemImage)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
        }
        .accessibilityAddTraits(.isHeader)
    }
}

// MARK: - Clock

private struct FixedNowKey: EnvironmentKey {
    static let defaultValue: Date? = nil
}

extension EnvironmentValues {
    /// Set by previews and snapshots so elapsed times and countdowns are
    /// the same on every render. Nil in the app: views tick every second.
    public var exeatFixedNow: Date? {
        get { self[FixedNowKey.self] }
        set { self[FixedNowKey.self] = newValue }
    }
}

/// Calls `content` with the current time once a second, or with the fixed
/// time from the environment.
struct Clock<Content: View>: View {
    @Environment(\.exeatFixedNow) private var fixedNow
    var content: (Date) -> Content

    init(@ViewBuilder content: @escaping (Date) -> Content) {
        self.content = content
    }

    var body: some View {
        if let fixedNow {
            content(fixedNow)
        } else {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                content(context.date)
            }
        }
    }
}

// MARK: - Copyable command

/// A command in monospace with a Copy button. Used wherever the fix is a
/// Terminal command (anything with sudo), and for the `exeat run` line.
public struct CopyableCommand: View {
    var command: String
    @State private var copied = false

    public init(_ command: String) {
        self.command = command
    }

    public var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(command)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(3)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                let board = NSPasteboard.general
                board.clearContents()
                board.setString(command, forType: .string)
                copied = true
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 1_500_000_000)
                    copied = false
                }
            } label: {
                Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
                    .labelStyle(.iconOnly)
                    .frame(width: 16, height: 16)
            }
            .buttonStyle(.borderless)
            .help(copied ? "Copied" : "Copy command")
            .accessibilityLabel(copied ? "Copied" : "Copy command")
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(
            Color.primary.opacity(0.06),
            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
        )
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Command: \(command)")
    }
}

/// Doorway outline with a square passing through: the exeat mark.
public struct DoorwayMark: Shape {
    public init() {}

    public func path(in rect: CGRect) -> Path {
        var path = Path()
        let inset = rect.width * 0.08
        path.addRect(rect.insetBy(dx: inset, dy: inset))
        let inner = rect.width * 0.22
        path.addRect(rect.insetBy(dx: inner, dy: inner))
        let side = rect.width * 0.22
        path.addRect(CGRect(x: rect.midX - side / 2, y: rect.midY - side / 2, width: side, height: side))
        return path
    }
}

extension String {
    /// `/Users/me/code/app` → `~/code/app`.
    var abbreviatingHome: String {
        let home = NSHomeDirectory()
        if hasPrefix(home + "/") {
            return "~" + dropFirst(home.count)
        }
        return self
    }
}
