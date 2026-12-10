import AppKit
import ExeatClient
import SwiftUI

/// exeat's colors as SwiftUI colors that follow light and dark mode. The
/// values and their contrast checks live in `ExeatPalette` (ExeatClient).
public enum ExeatTheme {
    /// Primary buttons, the selected agent tile, the running dot.
    public static let accent = Color(palette: ExeatPalette.accent)
    /// Orange text and symbols on a surface.
    public static let accentText = Color(palette: ExeatPalette.accentText)
    /// Text on an accent fill.
    public static let onAccent = Color(palette: ExeatPalette.onAccent)
    /// The faint fill under a selected tile or an orange pill.
    public static let accentSoft = Color(palette: ExeatPalette.accentSoft)
    /// The window behind the cards.
    public static let surface = Color(palette: ExeatPalette.surface)
    public static let card = Color(palette: ExeatPalette.card)
    public static let border = Color(palette: ExeatPalette.border)
    /// Protected / OK.
    public static let green = Color(palette: ExeatPalette.green)
    /// Blocked.
    public static let red = Color(palette: ExeatPalette.red)
}

extension Color {
    /// A fixed sRGB color.
    init(rgba: RGBA) {
        self.init(.sRGB, red: rgba.red / 255, green: rgba.green / 255, blue: rgba.blue / 255, opacity: rgba.alpha)
    }

    /// Resolves to the light or dark value for the appearance it is drawn in.
    init(palette: PaletteColor) {
        func ns(_ rgba: RGBA) -> NSColor {
            NSColor(srgbRed: rgba.red / 255, green: rgba.green / 255, blue: rgba.blue / 255, alpha: rgba.alpha)
        }
        let light = ns(palette.light)
        let dark = ns(palette.dark)
        self.init(nsColor: NSColor(name: nil) { appearance in
            appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
        })
    }
}

/// Layout constants and color roles shared by every popover view.
public enum Theme {
    public static let popoverWidth: CGFloat = 400
    public static let popoverMaxHeight: CGFloat = 640
    public static let cardRadius: CGFloat = 10
    public static let controlRadius: CGFloat = 8
    public static let padding: CGFloat = 12
    public static let spacing: CGFloat = 11

    static func color(for tone: FeedTone) -> Color {
        switch tone {
        case .allowed: return ExeatTheme.green
        case .blocked: return ExeatTheme.red
        case .keyInjected: return .blue
        case .waiting: return ExeatTheme.accentText
        case .approved: return ExeatTheme.green
        case .denied: return ExeatTheme.red
        case .session: return .secondary
        case .neutral: return .secondary
        }
    }

    static func color(for status: CheckStatus) -> Color {
        switch status {
        case .ok: return ExeatTheme.green
        case .warning: return .orange
        case .problem: return ExeatTheme.red
        }
    }

    static func symbol(for status: CheckStatus) -> String {
        switch status {
        case .ok: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .problem: return "xmark.octagon.fill"
        }
    }

    /// The header pill's text and dot color.
    static func color(for state: MenuBarState) -> Color {
        switch state {
        case .disconnected: return .secondary
        case .idle: return ExeatTheme.green
        case .running: return ExeatTheme.accentText
        case .needsYou: return ExeatTheme.accentText
        }
    }

    static func symbol(for agent: String?) -> String {
        AgentChoice(daemonName: agent ?? "")?.symbolName ?? "shippingbox"
    }
}

/// A white (light) or elevated (dark) rounded card with a full hairline
/// border. A tinted card fills and borders all the way round in the tint;
/// emphasis is never a one-sided stripe.
struct CardBackground: ViewModifier {
    var tint: Color?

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
                shape.strokeBorder(tint.map { $0.opacity(0.45) } ?? ExeatTheme.border, lineWidth: 1)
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

/// The one orange action on a screen: Start, Approve. Dark text on the
/// accent (white on #FF5700 is under 4.5:1).
public struct PrimaryButtonStyle: ButtonStyle {
    var fullWidth: Bool

    public init(fullWidth: Bool = true) {
        self.fullWidth = fullWidth
    }

    public func makeBody(configuration: Configuration) -> some View {
        PrimaryButtonBody(configuration: configuration, fullWidth: fullWidth)
    }

    struct PrimaryButtonBody: View {
        let configuration: ButtonStyleConfiguration
        let fullWidth: Bool
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: Theme.controlRadius, style: .continuous)
            configuration.label
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(ExeatTheme.onAccent.opacity(isEnabled ? 1 : 0.55))
                .lineLimit(1)
                .padding(.horizontal, 14)
                .frame(maxWidth: fullWidth ? .infinity : nil, minHeight: 32)
                .background(shape.fill(ExeatTheme.accent.opacity(isEnabled ? 1 : 0.35)))
                .opacity(configuration.isPressed ? 0.82 : 1)
                .contentShape(shape)
        }
    }
}

/// A secondary action next to a primary one: Deny, Stop, Choose…. Card
/// fill with a full border.
public struct QuietButtonStyle: ButtonStyle {
    var fullWidth: Bool
    var compact: Bool

    public init(fullWidth: Bool = false, compact: Bool = false) {
        self.fullWidth = fullWidth
        self.compact = compact
    }

    public func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: compact ? 6 : Theme.controlRadius, style: .continuous)
        return configuration.label
            .font(.system(size: compact ? 11.5 : 13, weight: .medium))
            .foregroundStyle(Color.primary)
            .lineLimit(1)
            .padding(.horizontal, compact ? 9 : 14)
            .frame(maxWidth: fullWidth ? .infinity : nil, minHeight: compact ? 22 : 32)
            .background(shape.fill(configuration.isPressed ? ExeatTheme.border : ExeatTheme.card))
            .overlay(shape.strokeBorder(ExeatTheme.border, lineWidth: 1))
            .contentShape(shape)
    }
}

/// A small capsule: header status, countdown. Filled, or filled with a
/// full border; never edged on one side.
struct Pill: View {
    var text: String
    var color: Color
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
    func card(tint: Color? = nil) -> some View {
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
