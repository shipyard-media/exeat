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
            Image(systemName: model.connected ? "circle.fill" : "circle")
                .font(.caption2)
                .foregroundStyle(model.connected ? Color.green : Color.secondary)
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
                Button("Approve") { Task { await model.approve(approval, always: false) } }
                    .buttonStyle(.borderedProminent)
                Button("Always allow") { Task { await model.approve(approval, always: true) } }
            }
            .controlSize(.small)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var sessionLine: String {
        var parts = ["Session \(approval.sessionId)"]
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
            }
            Spacer(minLength: 0)
        }
    }

    private var title: String {
        let host = event.host ?? event.command ?? event.channel
        return "\(event.decision) \(host)"
    }

    private var subtitle: String {
        event.keyWasInjected ? "\(event.reason) · key injected" : event.reason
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

#Preview {
    MenuContent()
        .environmentObject(AppModel.preview)
}
