import Foundation

/// Recorded daemon JSON used by tests and by the menu-bar preview.
public enum ExeatFixtures {
    public static let health = """
    {"ok":true,"name":"exeat","session":"ses_demo","audit":"/tmp/exeat/audit.jsonl","policy":"/tmp/exeat/claude.yaml","socket":"/tmp/exeat/exeat.sock"}
    """

    public static let approvals = """
    {"approvals":[{"id":"ap_1","session_id":"sbx_claude","label":"git push","detail":"POST /repo.git/git-receive-pack host=github.com","created":"2026-12-09T23:00:00Z","state":"pending","host":"github.com"}]}
    """

    public static let sessions = """
    {"sessions":[{"id":"sbx_claude","container_id":"abc123","status":"running","log_path":"/tmp/exeat/sbx_claude.log","agent":"claude"}]}
    """

    public static let decisions = """
    {"decisions":[{"ts":"2026-12-09T23:00:01Z","session":"ses_demo","decision":"deny","host":"example.com","method":"CONNECT","reason":"example.com is not on the allow list","channel":"proxy"},{"ts":"2026-12-09T23:00:02Z","session":"ses_demo","decision":"allow","host":"api.anthropic.com","method":"POST","path":"/v1/messages","reason":"credential injected","secret_injected":true,"channel":"proxy"},{"ts":"2026-12-09T23:00:03Z","session":"ses_demo","decision":"ask","host":"github.com","method":"POST","path":"/repo.git/git-receive-pack","reason":"policy asks before contacting github.com","command":"git push","channel":"proxy"}]}
    """

    public static let sse = """
    data: {"type":"audit","event":{"ts":"2026-12-09T23:00:02Z","session":"ses_demo","decision":"allow","host":"api.anthropic.com","reason":"credential injected","secret_injected":true,"channel":"proxy"}}

    data: {"type":"approval","approval":{"id":"ap_1","session_id":"sbx_claude","label":"git push","detail":"POST /repo.git/git-receive-pack host=github.com","created":"2026-12-09T23:00:00Z","state":"pending","host":"github.com"}}

    """

    public static func previewSessions() throws -> [SandboxSession] {
        try DaemonDecoding.sessions(Data(sessions.utf8))
    }

    public static func previewApprovals() throws -> [Approval] {
        try DaemonDecoding.approvals(Data(approvals.utf8))
    }

    public static func previewDecisions() throws -> [DecisionEvent] {
        try DaemonDecoding.decisions(Data(decisions.utf8))
    }
}
