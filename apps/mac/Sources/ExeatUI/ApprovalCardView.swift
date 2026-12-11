import ExeatClient
import SwiftUI

/// A request waiting for the human: what the agent wants, what it would
/// send, and two large buttons. The first card on screen owns the keyboard
/// shortcuts (⌘↩ approve, ⌘⌫ deny) so two cards never fight over them.
public struct ApprovalCardView: View {
    var approval: Approval
    var agent: String?
    var hasShortcuts: Bool
    var actions: PopoverActions

    public init(approval: Approval, agent: String?, hasShortcuts: Bool, actions: PopoverActions) {
        self.approval = approval
        self.agent = agent
        self.hasShortcuts = hasShortcuts
        self.actions = actions
    }

    private var headline: String {
        ApprovalWording.headline(for: approval, agent: agent)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "hand.raised.fill")
                    .foregroundStyle(ExeatTheme.accent)
                    .accessibilityHidden(true)
                Text("Needs you")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(ExeatTheme.accent)
                Spacer()
                if let expires = approval.expiresDate {
                    CountdownLabel(expires: expires)
                }
            }

            Text(headline)
                .font(.system(size: 13, weight: .semibold))
                .fixedSize(horizontal: false, vertical: true)

            if let push = approval.push {
                PushSummary(push: push)
            } else {
                Text(approval.detail)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }

            HStack(spacing: 8) {
                denyButton
                approveButton
            }

            if let host = approval.host, !host.isEmpty {
                Button("Always allow \(host) until the daemon restarts") {
                    actions.approve(approval, true)
                }
                .buttonStyle(.plain)
                .foregroundStyle(ExeatTheme.accent)
                .font(.caption)
                .help("Approve this and let later requests to \(host) through without asking, for this daemon session only. The policy file is not changed.")
            }
        }
        .card(tint: ExeatTheme.accent)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Approval request. \(headline)")
    }

    @ViewBuilder
    private var approveButton: some View {
        let button = Button {
            actions.approve(approval, false)
        } label: {
            Label("Approve", systemImage: "checkmark")
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)
        .help(hasShortcuts ? "Approve (⌘↩)" : "Approve")
        .accessibilityHint("Lets the agent go ahead with this request")
        if hasShortcuts {
            button.keyboardShortcut(.return, modifiers: .command)
        } else {
            button
        }
    }

    @ViewBuilder
    private var denyButton: some View {
        let button = Button(role: .destructive) {
            actions.deny(approval)
        } label: {
            Label("Deny", systemImage: "xmark")
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .controlSize(.large)
        .help(hasShortcuts ? "Deny (⌘⌫)" : "Deny")
        .accessibilityHint("Refuses the request; the agent sees it fail")
        if hasShortcuts {
            button.keyboardShortcut(.delete, modifiers: .command)
        } else {
            button
        }
    }
}

/// Remote, branch, commits, and files for a push.
struct PushSummary: View {
    var push: PushDetails

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Label(push.destination, systemImage: "arrow.triangle.branch")
                    .font(.callout.weight(.medium))
                if push.newBranch {
                    Tag(text: "new branch", color: .blue)
                }
                if push.forced == true {
                    Tag(text: "rewrites history", color: ExeatTheme.red)
                }
                if push.delete {
                    Tag(text: "deletes branch", color: ExeatTheme.red)
                }
            }

            if !push.commits.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(push.commits.prefix(5), id: \.sha) { commit in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Text(commit.shortSHA)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                            Text(commit.subject)
                                .font(.callout)
                                .lineLimit(2)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel("Commit: \(commit.subject)")
                    }
                    let more = max(0, (push.commitCount ?? push.commits.count) - min(5, push.commits.count))
                    if more > 0 {
                        Text("and \(Plural.count(more, "more commit"))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            } else if push.commitCount == nil && !push.delete {
                Text("exeat could not read these commits from the project folder.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let files = push.filesChanged, files > 0 {
                VStack(alignment: .leading, spacing: 2) {
                    Label(Plural.count(files, "file") + " changed", systemImage: "doc.on.doc")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    ForEach(push.files.prefix(3), id: \.self) { path in
                        Text(path)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    let more = files - min(3, push.files.count)
                    if more > 0 {
                        Text("and \(more) more")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
                }
            }
        }
    }
}

/// Small filled capsule label. A full fill, no edge stripe.
struct Tag: View {
    var text: String
    var color: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }
}

/// `4:10 left` in an orange bordered pill, red under a minute.
struct CountdownLabel: View {
    var expires: Date

    var body: some View {
        Clock { now in
            let urgent = ApprovalTiming.isUrgent(until: expires, now: now)
            Pill(
                text: ApprovalTiming.remaining(until: expires, now: now),
                color: urgent ? AnyShapeStyle(ExeatTheme.red) : ExeatTheme.accent,
                systemImage: "timer",
                bordered: true
            )
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(ApprovalTiming.spoken(until: expires, now: now))
            .help("If you do not answer, the request is refused when the timer ends.")
        }
    }
}
