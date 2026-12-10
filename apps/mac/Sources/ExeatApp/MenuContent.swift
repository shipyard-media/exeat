import ExeatClient
import SwiftUI

struct MenuContent: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if !model.warnings.isEmpty {
                        warningList
                    }
                    sessions
                    approvals
                    feed
                }
                .padding(14)
            }
        }
        .frame(width: 380, height: 520)
        .background(.regularMaterial)
        .task { model.start() }
    }

    private var header: some View {
        HStack(spacing: 8) {
            DoorwayMark()
                .fill(model.connected ? Color.primary : Color.secondary, style: FillStyle(eoFill: true))
                .frame(width: 16, height: 16)
                .accessibilityLabel("exeat")
            Text("exeat")
                .font(.headline)
            Spacer()
            Text(model.statusLine)
                .font(.caption)
                .foregroundStyle(.secondary)
            SettingsLink()
                .labelStyle(.iconOnly)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    /// Full border and fill, no one-sided accent edge.
    private var warningList: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("Reduced protection", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.orange)
            ForEach(model.warnings, id: \.self) { warning in
                Text(warning)
                    .font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.4), lineWidth: 1)
        )
    }

    private var sessions: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Sessions")
                .font(.subheadline.weight(.semibold))
            if model.sessions.isEmpty {
                Text(model.mockMode ? "No live sessions in this preview." : "No agent is running.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.sessions) { session in
                    HStack {
                        Image(systemName: "terminal")
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(session.title)
                            Text(session.status)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
            }
        }
    }

    private var approvals: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Approvals")
                .font(.subheadline.weight(.semibold))
            if model.approvals.isEmpty {
                Text("Nothing is waiting.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.approvals) { approval in
                    ApprovalCard(approval: approval)
                }
            }
        }
    }

    private var feed: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Activity")
                .font(.subheadline.weight(.semibold))
            if model.feed.isEmpty {
                Text("No decisions yet.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.feed) { event in
                    ActivityRow(event: event)
                }
            }
        }
    }
}

struct ApprovalCard: View {
    @EnvironmentObject private var model: AppModel
    var approval: Approval

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "questionmark.circle.fill")
                    .foregroundStyle(.orange)
                Text(approval.label)
                    .font(.headline)
                Spacer()
            }
            Text(approval.detail)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(sessionLine)
                .font(.caption)
                .foregroundStyle(.secondary)
            if let expires = approval.expiresDate {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    Text(ApprovalTiming.remaining(until: expires, now: context.date))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            HStack {
                Button("Deny") { Task { await model.deny(approval) } }
                    .accessibilityLabel("Deny")
                Button("Approve") { Task { await model.approve(approval, always: false) } }
                    .buttonStyle(.borderedProminent)
                    .accessibilityLabel("Approve")
                Button("Always allow") { Task { await model.approve(approval, always: true) } }
                    .accessibilityLabel("Always allow")
            }
            .controlSize(.small)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var sessionLine: String {
        var parts = [String]()
        if let sandbox = approval.sandboxId, !sandbox.isEmpty {
            parts.append("Sandbox \(sandbox)")
        }
        parts.append("Session \(approval.sessionId)")
        if let host = approval.host, !host.isEmpty {
            parts.append(host)
        }
        return parts.joined(separator: " · ")
    }
}

struct ActivityRow: View {
    var event: DecisionEvent

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: symbol)
                .foregroundStyle(tint)
                .frame(width: 16)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(when)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
            Spacer(minLength: 0)
        }
    }

    private var title: String {
        let host = event.host ?? event.command ?? event.channel
        return "\(event.decision) \(host)"
    }

    private var subtitle: String {
        var text = event.keyWasInjected ? "\(event.reason) · key injected" : event.reason
        if let sandbox = event.sandbox, !sandbox.isEmpty {
            text += " · \(sandbox)"
        }
        return text
    }

    private var when: String {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let date = fractional.date(from: event.ts) ?? ISO8601DateFormatter().date(from: event.ts)
        guard let date else { return event.ts }
        return date.formatted(date: .omitted, time: .standard)
    }

    private var symbol: String {
        switch event.decision {
        case "allow", "approve":
            return "checkmark.circle.fill"
        case "deny":
            return "xmark.circle.fill"
        case "ask":
            return "questionmark.circle.fill"
        default:
            return "circle"
        }
    }

    private var tint: Color {
        switch event.decision {
        case "allow", "approve":
            return .green
        case "deny":
            return .red
        case "ask":
            return .orange
        default:
            return .secondary
        }
    }
}

/// Menu-bar template mark: a doorway outline with a small square passing through.
struct DoorwayMark: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let inset = rect.width * 0.08
        path.addRect(rect.insetBy(dx: inset, dy: inset))
        let inner = rect.width * 0.22
        path.addRect(rect.insetBy(dx: inner, dy: inner))
        let side = rect.width * 0.22
        path.addRect(CGRect(
            x: rect.midX - side / 2,
            y: rect.midY - side / 2,
            width: side,
            height: side
        ))
        return path
    }
}

#Preview {
    MenuContent()
        .environmentObject(AppModel.preview)
}
