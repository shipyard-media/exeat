import AppKit
import ExeatClient
import ExeatUI
import SwiftUI

/// Renders every popover state from ExeatFixtures to PNGs, light and dark,
/// at 2x: `swift run -c release ExeatSnapshots [outdir] [--image-renderer]`.
///
/// The default renderer hosts the view in an offscreen NSWindow and caches
/// its display, which draws AppKit-backed controls (buttons, the segmented
/// picker, text fields). `--image-renderer` uses SwiftUI's ImageRenderer
/// instead; it is faster but draws those controls as placeholders.
@main
struct ExeatSnapshots {
    struct Shot {
        var name: String
        var view: AnyView
    }

    @MainActor
    static func main() {
        var arguments = Array(CommandLine.arguments.dropFirst())
        let useImageRenderer = arguments.contains("--image-renderer")
        arguments.removeAll { $0.hasPrefix("--") }
        let outdir = URL(fileURLWithPath: arguments.first ?? "app-screenshots", isDirectory: true)

        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)

        do {
            try FileManager.default.createDirectory(at: outdir, withIntermediateDirectories: true)
        } catch {
            fail("cannot create \(outdir.path): \(error.localizedDescription)")
        }

        var written: [String] = []
        for shot in shots() {
            for dark in [false, true] {
                let file = outdir.appendingPathComponent("\(shot.name)-\(dark ? "dark" : "light")@2x.png")
                do {
                    let png = useImageRenderer
                        ? try renderWithImageRenderer(shot.view, dark: dark)
                        : try renderHosted(shot.view, dark: dark)
                    try png.write(to: file)
                    written.append(file.path)
                } catch {
                    fail("\(file.lastPathComponent): \(error.localizedDescription)")
                }
            }
        }
        for path in written {
            print(path)
        }
        print("wrote \(written.count) images to \(outdir.path)")
    }

    @MainActor
    static func shots() -> [Shot] {
        var shots: [Shot] = ExeatFixtures.PreviewState.allCases.map { state in
            Shot(name: state.rawValue, view: AnyView(PopoverPreview(state, scrolls: false)))
        }
        shots.insert(
            Shot(
                name: "first-run-start",
                view: AnyView(PopoverPreview(
                    .firstRun,
                    startExpanded: true,
                    form: StartRunForm(
                        projectPath: "/Users/me/code/weather-app",
                        agent: .claude,
                        task: "Fix the failing forecast tests"
                    ),
                    scrolls: false
                ))
            ),
            at: 1
        )
        shots.insert(
            Shot(
                name: "first-run-ollama",
                view: AnyView(PopoverPreview(
                    .firstRun,
                    form: StartRunForm(
                        projectPath: "/Users/me/code/notes",
                        agent: .ollama,
                        model: "llama3.1",
                        task: "Summarise the open TODOs"
                    ),
                    scrolls: false
                ))
            ),
            at: 2
        )
        shots.append(
            Shot(
                name: "running-start-another",
                view: AnyView(PopoverPreview(
                    .running,
                    startExpanded: true,
                    form: StartRunForm(projectPath: "/Users/me/code/billing-api", agent: .codex),
                    scrolls: false
                ))
            )
        )
        shots.append(Shot(name: "menu-bar-icons", view: AnyView(MenuBarStrip())))
        return shots
    }

    enum RenderError: LocalizedError {
        case bitmap, png

        var errorDescription: String? {
            switch self {
            case .bitmap: return "could not make a bitmap"
            case .png: return "could not encode a PNG"
            }
        }
    }

    /// Lay the view out at the popover width and its natural height on the
    /// window background, as the menu bar window would draw it.
    @MainActor
    static func framed(_ view: AnyView, dark: Bool) -> some View {
        view
            .fixedSize(horizontal: false, vertical: true)
            .background(Color(nsColor: .windowBackgroundColor))
            // A fixed blue accent, so images do not depend on this Mac's
            // System Settings. The app itself uses the system accent.
            .tint(.blue)
            // Draw controls as in a focused window. An offscreen window is
            // never key, and AppKit draws prominent buttons there in gray.
            .environment(\.controlActiveState, .key)
            .environment(\.colorScheme, dark ? .dark : .light)
    }

    @MainActor
    static func renderHosted(_ view: AnyView, dark: Bool) throws -> Data {
        guard let appearance = NSAppearance(named: dark ? .darkAqua : .aqua) else { throw RenderError.bitmap }
        let host = NSHostingView(rootView: framed(view, dark: dark))
        host.appearance = appearance
        let size = host.fittingSize
        host.frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(
            contentRect: host.frame,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.appearance = appearance
        window.contentView = host
        host.layoutSubtreeIfNeeded()

        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: Int(size.width * 2),
            pixelsHigh: Int(size.height * 2),
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else { throw RenderError.bitmap }
        // Points stay the view's size; the pixel count makes it @2x.
        rep.size = size
        appearance.performAsCurrentDrawingAppearance {
            host.cacheDisplay(in: host.bounds, to: rep)
        }
        guard let png = rep.representation(using: .png, properties: [:]) else { throw RenderError.png }
        return png
    }

    @MainActor
    static func renderWithImageRenderer(_ view: AnyView, dark: Bool) throws -> Data {
        let renderer = ImageRenderer(content: framed(view, dark: dark))
        renderer.scale = 2
        renderer.proposedSize = ProposedViewSize(width: Theme.popoverWidth, height: nil)
        guard let cgImage = renderer.cgImage else { throw RenderError.bitmap }
        let rep = NSBitmapImageRep(cgImage: cgImage)
        guard let png = rep.representation(using: .png, properties: [:]) else { throw RenderError.png }
        return png
    }

    static func fail(_ message: String) -> Never {
        FileHandle.standardError.write(Data("ExeatSnapshots: \(message)\n".utf8))
        exit(1)
    }
}

/// The four status item images side by side on a menu-bar-like strip.
struct MenuBarStrip: View {
    /// Not running (slashed closed door), Ready (closed door), running
    /// (open door), and needs you (open door with the count).
    let states: [MenuBarState] = [.disconnected, .idle, .running(agents: 2), .needsYou(pending: 3)]

    var body: some View {
        HStack(spacing: 24) {
            ForEach(Array(states.enumerated()), id: \.offset) { _, state in
                VStack(spacing: 6) {
                    Image(nsImage: MenuBarIcon.image(for: state))
                        .renderingMode(.template)
                        .foregroundStyle(.primary)
                    Text(state.headline)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(state.accessibilityLabel)
            }
        }
        .padding(16)
        .frame(width: Theme.popoverWidth)
    }
}
