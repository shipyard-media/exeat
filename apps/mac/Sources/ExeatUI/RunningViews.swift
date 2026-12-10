import ExeatClient
import SwiftUI

/// One running sandbox: who, where, how long, and a Stop button.
public struct SessionCardView: View {
    var session: SandboxSession
    var tally: ProtectionTally
    var actions: PopoverActions

    public init(session: SandboxSession, tally: ProtectionTally, actions: PopoverActions) {
        self.session = session
        self.tally = tally
        self.actions = actions
    }

    private var backendName: String {
        guard let backend = session.backend else { return "Sandbox" }
        switch backend {
        case "apple": return "Apple container"
        case "docker": return "Docker"
        default: return backend
        }
    }

    public var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: Theme.symbol(for: session.agent))
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .frame(width: 32, height: 32)
                .background(Color.accentColor.opacity(0.14), in: Circle())
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(session.agentDisplayName)
                        .font(.headline)
                    RunningDot()
                }
                if let folder = session.folderName {
                    Label(folder, systemImage: "folder")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .help(session.project ?? folder)
                }
                HStack(spacing: 6) {
                    if let started = session.startedDate {
                        Clock { now in
                            Text(Elapsed.clock(from: started, to: now))
                                .monospacedDigit()
                                .accessibilityLabel("Running for \(Elapsed.spoken(from: started, to: now))")
                        }
                        Text("·").accessibilityHidden(true)
                    }
                    Text(backendName)
                    if tally.blocked > 0 {
                        Text("·").accessibilityHidden(true)
                        Text("\(tally.blocked) blocked")
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            Spacer(minLength: 0)

            Button(role: .destructive) {
                actions.stop(session)
            } label: {
                Label("Stop", systemImage: "stop.fill")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("Stop this sandbox. The agent is ended and its container removed; the project folder keeps its changes.")
            .accessibilityLabel("Stop \(session.agentDisplayName)")
        }
        .card()
        .accessibilityElement(children: .contain)
        .accessibilityLabel("\(session.agentDisplayName) running in \(session.folderName ?? "a sandbox")")
    }
}

/// A steady green dot. Steady, not pulsing: motion in a menu bar popover
/// draws the eye when nothing needs attention.
struct RunningDot: View {
    var body: some View {
        Circle()
            .fill(Color.green)
            .frame(width: 7, height: 7)
            .accessibilityLabel("Running")
    }
}

/// Four live counts: what got through, what did not, the keys exeat added
/// on the way out, and what is waiting for you.
public struct ProtectionStripView: View {
    var tally: ProtectionTally

    public init(tally: ProtectionTally) {
        self.tally = tally
    }

    public var body: some View {
        HStack(spacing: 0) {
            tile(tally.allowed, "Allowed", "checkmark.circle", .green,
                 help: "Requests to allow-listed hosts that went through")
            Divider()
            tile(tally.blocked, "Blocked", "nosign", .red,
                 help: "Requests, lookups, and connections exeat refused")
            Divider()
            tile(tally.keysKeptOut, "Keys kept out", "key.fill", .blue,
                 help: "Requests where exeat added your real key on the way out. The sandbox only ever held a placeholder.")
            Divider()
            tile(tally.awaiting, "Awaiting you", "hand.raised", tally.awaiting > 0 ? .orange : .secondary,
                 help: "Requests paused until you approve or deny them")
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(.vertical, 10)
        .background(
            Color.primary.opacity(0.045),
            in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.09), lineWidth: 1)
        )
    }

    private func tile(_ value: Int, _ label: String, _ symbol: String, _ color: Color, help: String) -> some View {
        VStack(spacing: 3) {
            Image(systemName: symbol)
                .font(.caption)
                .foregroundStyle(color)
                .accessibilityHidden(true)
            Text(value.formatted(.number))
                .font(.system(.title3, design: .rounded).weight(.semibold))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity)
        .help(help)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(label): \(value)")
        .accessibilityHint(help)
    }
}

/// The plain-English activity feed, newest first.
public struct FeedView: View {
    var lines: [FeedLine]
    var limit: Int
    var actions: PopoverActions

    public init(lines: [FeedLine], limit: Int = 8, actions: PopoverActions) {
        self.lines = lines
        self.limit = limit
        self.actions = actions
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                SectionTitle(title: "What's happening", systemImage: "list.bullet")
                Spacer()
                Button("Audit log") { actions.openAuditLog() }
                    .buttonStyle(.link)
                    .font(.caption)
                    .help("Open the full audit log")
            }
            if lines.isEmpty {
                Text("Nothing yet. Every request the agent makes will show up here.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 7) {
                    ForEach(lines.prefix(limit)) { line in
                        FeedRow(line: line)
                    }
                }
            }
        }
    }
}

struct FeedRow: View {
    var line: FeedLine

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: line.symbolName)
                .font(.callout)
                .foregroundStyle(Theme.color(for: line.tone))
                .frame(width: 16)
                .accessibilityHidden(true)
            Text(line.text)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let date = line.date {
                Text(date, format: .dateTime.hour().minute())
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
