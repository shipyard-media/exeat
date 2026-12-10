import Foundation

/// An sRGB color as 0...255 channels plus alpha. Plain values so the
/// palette and its contrast checks run on Linux; ExeatUI turns them into
/// appearance-aware SwiftUI colors.
public struct RGBA: Equatable {
    public var red: Double
    public var green: Double
    public var blue: Double
    public var alpha: Double

    public init(hex: UInt32, alpha: Double = 1) {
        red = Double((hex >> 16) & 0xFF)
        green = Double((hex >> 8) & 0xFF)
        blue = Double(hex & 0xFF)
        self.alpha = alpha
    }

    /// WCAG 2 relative luminance.
    public var luminance: Double {
        func linear(_ channel: Double) -> Double {
            let c = channel / 255
            return c <= 0.04045 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
    }

    /// WCAG 2 contrast ratio between two opaque colors, 1...21.
    public static func contrast(_ a: RGBA, _ b: RGBA) -> Double {
        let (hi, lo) = a.luminance >= b.luminance ? (a.luminance, b.luminance) : (b.luminance, a.luminance)
        return (hi + 0.05) / (lo + 0.05)
    }
}

/// A light and a dark value for one role.
public struct PaletteColor: Equatable {
    public var light: RGBA
    public var dark: RGBA

    public init(light: RGBA, dark: RGBA) {
        self.light = light
        self.dark = dark
    }
}

/// exeat's colors. One warm orange accent for primary actions and the
/// selected state; green and red keep their meaning; the rest is system
/// semantic color. Surfaces are a warm off-white in light mode and
/// elevated warm grays in dark mode.
///
/// White text on #FF5700 is only about 3.2:1, and no orange with a full
/// red channel reaches 4.5:1 against white, so text on an accent fill is
/// dark ink (about 5.5:1 in light, 6.7:1 in dark). Orange used as text on
/// a light surface is the deeper `accentText` (about 5:1).
public enum ExeatPalette {
    /// Fills and borders: primary buttons, the selected tile, the running dot.
    public static let accent = PaletteColor(light: RGBA(hex: 0xFF5700), dark: RGBA(hex: 0xFF7A33))
    /// Orange text and symbols on surfaces (pills, the door mark).
    public static let accentText = PaletteColor(light: RGBA(hex: 0xC24100), dark: RGBA(hex: 0xFF8A4C))
    /// Text and symbols on an accent fill.
    public static let onAccent = PaletteColor(light: RGBA(hex: 0x1A1A18), dark: RGBA(hex: 0x1A1A18))
    /// The faint fill behind a selected tile or an orange pill.
    public static let accentSoft = PaletteColor(
        light: RGBA(hex: 0xFF5700, alpha: 0.10),
        dark: RGBA(hex: 0xFF7A33, alpha: 0.16)
    )
    /// The window behind the cards.
    public static let surface = PaletteColor(light: RGBA(hex: 0xFAF9F6), dark: RGBA(hex: 0x222220))
    /// Cards and tiles.
    public static let card = PaletteColor(light: RGBA(hex: 0xFFFFFF), dark: RGBA(hex: 0x2E2E2B))
    /// Card and tile borders, dividers.
    public static let border = PaletteColor(light: RGBA(hex: 0xE8E8E3), dark: RGBA(hex: 0x3D3D39))
    /// Protected / OK.
    public static let green = PaletteColor(light: RGBA(hex: 0x127A50), dark: RGBA(hex: 0x4ADE9E))
    /// Blocked.
    public static let red = PaletteColor(light: RGBA(hex: 0xC93B2B), dark: RGBA(hex: 0xF2796B))

    /// Agent tile badges, with a white letter.
    public static func badge(_ agent: AgentChoice) -> RGBA {
        switch agent {
        case .claude: return RGBA(hex: 0xC24100)
        case .codex: return RGBA(hex: 0x127A50)
        case .ollama: return RGBA(hex: 0x3D3D36)
        }
    }
}
