import ExeatClient
import UserNotifications

enum ApprovalNotifier {
    static func install(model: AppModel) {
        let center = UNUserNotificationCenter.current()
        let approve = UNNotificationAction(identifier: "approve", title: "Approve", options: [])
        let deny = UNNotificationAction(identifier: "deny", title: "Deny", options: [.destructive])
        let always = UNNotificationAction(identifier: "always", title: "Always allow for this session", options: [])
        let category = UNNotificationCategory(identifier: "exeat.approval", actions: [approve, always, deny], intentIdentifiers: [], options: [])
        center.setNotificationCategories([category])
        center.delegate = NotificationBridge.shared
        NotificationBridge.shared.model = model
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    static func post(_ approval: Approval) {
        let content = UNMutableNotificationContent()
        content.title = approval.label
        content.body = approval.host.map { "\($0) · \(approval.detail)" } ?? approval.detail
        content.categoryIdentifier = "exeat.approval"
        content.userInfo = ["id": approval.id]
        let request = UNNotificationRequest(identifier: approval.id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}

final class NotificationBridge: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationBridge()
    weak var model: AppModel?

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        let id = response.notification.request.content.userInfo["id"] as? String
        guard let id, let model else { return }
        let existing = await MainActor.run { model.approvals.first { $0.id == id } }
        let approval = existing ?? Approval(
            id: id,
            sessionId: "",
            label: "",
            detail: "",
            created: "",
            state: "pending",
            host: nil,
            expires: nil
        )
        switch response.actionIdentifier {
        case "approve":
            await model.approve(approval, always: false)
        case "always":
            await model.approve(approval, always: true)
        case "deny":
            await model.deny(approval)
        default:
            break
        }
    }
}
