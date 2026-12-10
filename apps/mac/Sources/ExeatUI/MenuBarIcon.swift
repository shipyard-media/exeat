import AppKit
import ExeatClient

/// The status item image. Always a template image, so the menu bar tints
/// it for light, dark, and highlighted states, and never empty: the state's
/// SF Symbols in order, then the bundled PNG, then a doorway drawn in code.
public enum MenuBarIcon {
    public static let side: CGFloat = 18

    public static func image(for state: MenuBarState) -> NSImage {
        let base = baseImage(for: state)
        guard let badge = state.badge else { return base }
        return badged(base, text: badge, description: state.accessibilityLabel)
    }

    public static func baseImage(for state: MenuBarState) -> NSImage {
        for name in state.symbolNames {
            if let symbol = NSImage(systemSymbolName: name, accessibilityDescription: state.accessibilityLabel) {
                let configured = symbol.withSymbolConfiguration(
                    NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
                ) ?? symbol
                configured.isTemplate = true
                return configured
            }
        }
        // build-dmg.sh copies the PNG into Contents/Resources. Bundle.module
        // is not used: it traps when SwiftPM's resource bundle is missing.
        if let url = Bundle.main.url(forResource: "MenuBarIcon", withExtension: "png"),
           let png = NSImage(contentsOf: url) {
            png.size = NSSize(width: side, height: side)
            png.isTemplate = true
            png.accessibilityDescription = state.accessibilityLabel
            return png
        }
        return drawnDoorway(description: state.accessibilityLabel)
    }

    /// The same doorway as `DoorwayMark`, drawn with AppKit.
    public static func drawnDoorway(description: String = "exeat") -> NSImage {
        let image = NSImage(size: NSSize(width: side, height: side), flipped: false) { rect in
            let path = NSBezierPath()
            path.windingRule = .evenOdd
            let outer = rect.insetBy(dx: rect.width * 0.08, dy: rect.height * 0.08)
            let inner = rect.insetBy(dx: rect.width * 0.22, dy: rect.height * 0.22)
            let block = rect.width * 0.22
            path.appendRect(outer)
            path.appendRect(inner)
            path.appendRect(NSRect(x: rect.midX - block / 2, y: rect.midY - block / 2, width: block, height: block))
            NSColor.black.setFill()
            path.fill()
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = description
        return image
    }

    /// The icon with the count to its right, as one template image. One
    /// image keeps the MenuBarExtra label to a single view.
    public static func badged(_ base: NSImage, text: String, description: String) -> NSImage {
        let attributes: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .semibold),
            .foregroundColor: NSColor.black,
        ]
        let textSize = (text as NSString).size(withAttributes: attributes)
        let baseSize = base.size
        let height = max(baseSize.height, side)
        let gap: CGFloat = 2
        let size = NSSize(width: baseSize.width + gap + ceil(textSize.width), height: height)
        let image = NSImage(size: size, flipped: false) { rect in
            let iconRect = NSRect(x: 0, y: (rect.height - baseSize.height) / 2, width: baseSize.width, height: baseSize.height)
            base.draw(in: iconRect)
            // Symbol images can draw in a non-black color outside a status
            // item. Paint what was drawn black so the template mask is exact.
            NSColor.black.set()
            iconRect.fill(using: .sourceAtop)
            (text as NSString).draw(
                at: NSPoint(x: baseSize.width + gap, y: (rect.height - textSize.height) / 2),
                withAttributes: attributes
            )
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = description
        return image
    }
}
