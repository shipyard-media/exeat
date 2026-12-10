import AppKit
import ExeatClient
import UserNotifications

/// Banners for pending approvals with Approve, Always allow, and Deny.
///
/// UNUserNotificationCenter traps in a process that is not an .app bundle
/// (`swift run`, the bare executable), so it is only touched when
/// `canUseNotificationCenter` is true. Without it, or when the user turned
/// notifications off, a new approval plays a sound and the menu bar count
/// is the signal.
@MainActor
enum ApprovalNotifier {
    static let categoryIdentifier = "exeat.approval"

    /// True once the user refused banners. Until the authorization answer
    /// arrives, banners are attempted; a refused `add` falls back to sound.
    private(set) static var bannersDenied = false
    /// Approval ids that already produced a banner or a sound.
    private static var announced: Set<String> = []

    static var canUseNotificationCenter: Bool {
        guard Bundle.main.bundleIdentifier != nil else { return false }
        return Bundle.main.bundleURL.pathExtension == "app"
    }

    static func install(model: AppModel) {
        NotificationBridge.shared.model = model
        guard canUseNotificationCenter else { return }
        let center = UNUserNotificationCenter.current()
        // Approving from a locked screen needs the user to unlock first.
        let approve = UNNotificationAction(
            identifier: NotificationBridge.approveAction,
            title: "Approve",
            options: [.authenticationRequired]
        )
        let always = UNNotificationAction(
            identifier: NotificationBridge.alwaysAction,
            title: "Always allow for this session",
            options: [.authenticationRequired]
        )
        let deny = UNNotificationAction(
            identifier: NotificationBridge.denyAction,
            title: "Deny",
            options: [.destructive]
        )
        let category = UNNotificationCategory(
            identifier: categoryIdentifier,
            actions: [approve, always, deny],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([category])
        center.delegate = NotificationBridge.shared
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            Task { @MainActor in
                bannersDenied = !granted
            }
        }
    }

    /// Announce a pending approval once per id, however many times the poll
    /// or the event stream reports it.
    static func announce(_ approval: Approval) {
        guard approval.isPending, announced.insert(approval.id).inserted else { return }
        guard canUseNotificationCenter, !bannersDenied else {
            playFallbackSound()
            return
        }
        let content = UNMutableNotificationContent()
        let agent = NotificationBridge.shared.model?.snapshot.agentName(for: approval)
        content.title = ApprovalWording.title(for: approval)
        // With push details: "claude wants to push 3 commits to origin/main"
        // and the first commit subjects. Without: the plain-English body.
        content.body = ApprovalWording.richBody(for: approval, agent: agent)
        content.categoryIdentifier = categoryIdentifier
        content.userInfo = ["id": approval.id]
        content.sound = .default
        content.threadIdentifier = approval.sessionId
        // The approval id is the request id, so a repeat would replace the
        // banner rather than add a second one.
        let request = UNNotificationRequest(identifier: approval.id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if error != nil {
                Task { @MainActor in
                    playFallbackSound()
                }
            }
        }
    }

    /// Take banners down once their approvals are no longer pending.
    static func withdraw(_ ids: [String]) {
        guard !ids.isEmpty, canUseNotificationCenter else { return }
        let center = UNUserNotificationCenter.current()
        center.removeDeliveredNotifications(withIdentifiers: ids)
        center.removePendingNotificationRequests(withIdentifiers: ids)
    }

    /// Settings > Notifications > Send test notification.
    static func sendTest() async -> String {
        guard canUseNotificationCenter else {
            playFallbackSound()
            return "Notifications need Exeat.app. This copy is not inside an app bundle, so it played a sound instead."
        }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional:
            bannersDenied = false
        case .notDetermined:
            let granted = (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
            bannersDenied = !granted
            if !granted {
                playFallbackSound()
                return "Notifications were not allowed. Played a sound instead."
            }
        default:
            bannersDenied = true
            playFallbackSound()
            return "Notifications are off for Exeat in System Settings > Notifications. Played a sound instead."
        }
        let content = UNMutableNotificationContent()
        content.title = "exeat test"
        content.body = "Approval requests will look like this."
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: "exeat.test.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        do {
            try await center.add(request)
            return "Sent. If no banner appeared, check Focus and System Settings > Notifications > Exeat."
        } catch {
            playFallbackSound()
            return "Could not post a notification: \(error.localizedDescription)"
        }
    }

    static func playFallbackSound() {
        if let sound = NSSound(named: NSSound.Name("Glass")) {
            sound.play()
        } else {
            NSSound.beep()
        }
    }
}

final class NotificationBridge: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationBridge()
    static let approveAction = "approve"
    static let alwaysAction = "always"
    static let denyAction = "deny"

    weak var model: AppModel?

    /// Show the banner even while Exeat is the active app.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        guard let id = response.notification.request.content.userInfo["id"] as? String,
              let model else { return }
        let action = response.actionIdentifier
        guard action == Self.approveAction || action == Self.alwaysAction || action == Self.denyAction else {
            return
        }
        await model.decide(approvalId: id, approve: action != Self.denyAction, always: action == Self.alwaysAction)
    }
}
