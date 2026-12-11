import AppKit
import ExeatClient
import SwiftUI

/// exeat's colors: the system accent and semantic system colors, so the
/// window follows System Settings and light and dark mode. Accent-colored
/// elements draw with the `.tint` shape style, which is the system accent
/// unless a parent sets `.tint(…)` (the snapshot tool sets blue).
public enum ExeatTheme {
    /// Selected tile border, running dot, header door, countdown, links.
    public static var accent: AnyShapeStyle { AnyShapeStyle(TintShapeStyle.tint) }
    /// The faint fill under a selected tile.
    public static var accentSoft: AnyShapeStyle { AnyShapeStyle(TintShapeStyle.tint.opacity(0.12)) }
    /// Behind fields inside a card.
    public static let surface = Color(nsColor: .windowBackgroundColor)
    /// Cards and tiles.
    public static let card = Color(nsColor: .controlBackgroundColor)
    /// Card and tile borders.
    public static let border = Color(nsColor: .separatorColor)
    /// Protected / OK.
    public static let green = Color.green
    /// Blocked.
    public static let red = Color.red
}

/// Layout constants and color roles shared by every popover view.
public enum Theme {
    public static let popoverWidth: CGFloat = 400
    public static let popoverMaxHeight: CGFloat = 640
    public static let cardRadius: CGFloat = 10
    public static let controlRadius: CGFloat = 8
    public static let padding: CGFloat = 12
    public static let spacing: CGFloat = 11

    static func color(for tone: FeedTone) -> AnyShapeStyle {
        switch tone {
        case .allowed: return AnyShapeStyle(ExeatTheme.green)
        case .blocked: return AnyShapeStyle(ExeatTheme.red)
        case .keyInjected: return AnyShapeStyle(Color.blue)
        case .waiting: return ExeatTheme.accent
        case .approved: return AnyShapeStyle(ExeatTheme.green)
        case .denied: return AnyShapeStyle(ExeatTheme.red)
        case .session: return AnyShapeStyle(HierarchicalShapeStyle.secondary)
        case .neutral: return AnyShapeStyle(HierarchicalShapeStyle.secondary)
        }
    }

    static func color(for status: CheckStatus) -> Color {
        switch status {
        case .ok: return ExeatTheme.green
        case .neutral: return .secondary
        case .warning: return .yellow
        case .problem: return ExeatTheme.red
        }
    }

    static func symbol(for status: CheckStatus) -> String {
        switch status {
        case .ok: return "checkmark.circle.fill"
        case .neutral: return "minus.circle"
        case .warning: return "exclamationmark.triangle.fill"
        case .problem: return "xmark.octagon.fill"
        }
    }

    /// The header pill's text and dot color.
    static func color(for state: MenuBarState) -> AnyShapeStyle {
        switch state {
        case .disconnected: return AnyShapeStyle(HierarchicalShapeStyle.secondary)
        case .idle: return AnyShapeStyle(ExeatTheme.green)
        case .running: return ExeatTheme.accent
        case .needsYou: return ExeatTheme.accent
        }
    }

    static func symbol(for agent: String?) -> String {
        AgentChoice(daemonName: agent ?? "")?.symbolName ?? "shippingbox"
    }
}

/// A rounded card in the control background color with a full hairline
/// separator border. A tinted card fills and borders all the way round in
/// the tint; emphasis is never a one-sided stripe.
struct CardBackground: ViewModifier {
    var tint: AnyShapeStyle?

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
        content
            .padding(Theme.padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                if let tint {
                    shape.fill(ExeatTheme.card).overlay(shape.fill(tint.opacity(0.08)))
                } else {
                    shape.fill(ExeatTheme.card)
                }
            }
            .overlay {
                if let tint {
                    shape.strokeBorder(tint.opacity(0.5), lineWidth: 1)
                } else {
                    shape.strokeBorder(ExeatTheme.border, lineWidth: 1)
                }
            }
    }
}

/// The same card fill and full border for content that pads itself.
struct CardSurface: ViewModifier {
    var radius: CGFloat = Theme.cardRadius

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content
            .background(shape.fill(ExeatTheme.card))
            .overlay(shape.strokeBorder(ExeatTheme.border, lineWidth: 1))
    }
}

/// A small capsule: header status, countdown. Filled, or filled with a
/// full border; never edged on one side.
struct Pill: View {
    var text: String
    var color: AnyShapeStyle
    var systemImage: String?
    var showsDot = false
    var bordered = false

    var body: some View {
        HStack(spacing: 4) {
            if showsDot {
                Circle().fill(color).frame(width: 6, height: 6)
            }
            if let systemImage {
                Image(systemName: systemImage)
            }
            Text(text)
        }
        .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
        .foregroundStyle(color)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(Capsule().fill(color.opacity(0.12)))
        .overlay {
            if bordered {
                Capsule().strokeBorder(color, lineWidth: 1)
            }
        }
    }
}

extension View {
    func card(tint: AnyShapeStyle? = nil) -> some View {
        modifier(CardBackground(tint: tint))
    }
}

/// Small uppercase label above a section, as macOS lists do.
struct SectionTitle: View {
    var title: String
    var systemImage: String?

    var body: some View {
        HStack(spacing: 5) {
            if let systemImage {
                Image(systemName: systemImage)
                    .accessibilityHidden(true)
            }
            Text(title)
                .textCase(.uppercase)
                .tracking(0.4)
        }
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(.secondary)
        .padding(.horizontal, 2)
        .accessibilityElement(children: .combine)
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
        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(ExeatTheme.surface))
        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(ExeatTheme.border, lineWidth: 1))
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
