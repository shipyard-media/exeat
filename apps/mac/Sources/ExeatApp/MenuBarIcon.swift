import AppKit

/// The status item image. It is always a template image, so the menu bar
/// tints it for light, dark, and highlighted states, and it is never empty:
/// SF Symbol first, then the bundled PNG, then a doorway drawn in code.
enum MenuBarIcon {
    static let symbolName = "door.left.hand.open"
    static let side: CGFloat = 18

    static func image(pendingCount: Int) -> NSImage {
        let base = baseImage()
        guard pendingCount > 0 else { return base }
        return badged(base, count: pendingCount)
    }

    static func baseImage() -> NSImage {
        if let symbol = NSImage(systemSymbolName: symbolName, accessibilityDescription: "exeat") {
            let configured = symbol.withSymbolConfiguration(
                NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
            ) ?? symbol
            configured.isTemplate = true
            return configured
        }
        // build-dmg.sh copies the PNG into Contents/Resources. Bundle.module
        // is not used: it traps when SwiftPM's resource bundle is missing.
        if let url = Bundle.main.url(forResource: "MenuBarIcon", withExtension: "png"),
           let png = NSImage(contentsOf: url) {
            png.size = NSSize(width: side, height: side)
            png.isTemplate = true
            png.accessibilityDescription = "exeat"
            return png
        }
        return drawnDoorway()
    }

    /// The same doorway as `DoorwayMark`, drawn with AppKit.
    static func drawnDoorway() -> NSImage {
        let image = NSImage(size: NSSize(width: side, height: side), flipped: false) { rect in
            let path = NSBezierPath()
            path.windingRule = .evenOdd
            let outer = rect.insetBy(dx: rect.width * 0.08, dy: rect.height * 0.08)
            let inner = rect.insetBy(dx: rect.width * 0.22, dy: rect.height * 0.22)
            let block = rect.width * 0.22
            path.appendRect(outer)
            path.appendRect(inner)
            path.appendRect(NSRect(
                x: rect.midX - block / 2,
                y: rect.midY - block / 2,
                width: block,
                height: block
            ))
            NSColor.black.setFill()
            path.fill()
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "exeat"
        return image
    }

    /// The icon with the pending count to its right, as one template image.
    /// One image keeps the MenuBarExtra label to a single view.
    static func badged(_ base: NSImage, count: Int) -> NSImage {
        let text = count > 99 ? "99+" : "\(count)"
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
            let iconRect = NSRect(
                x: 0,
                y: (rect.height - baseSize.height) / 2,
                width: baseSize.width,
                height: baseSize.height
            )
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
        image.accessibilityDescription = "exeat, \(count) pending"
        return image
    }
}
