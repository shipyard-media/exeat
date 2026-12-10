import ExeatClient
import XCTest

final class DaemonDecodingTests: XCTestCase {
    func testHealthApprovalsSessionsAndDecisions() throws {
        let health = try DaemonDecoding.health(Data(ExeatFixtures.health.utf8))
        XCTAssertEqual(health.name, "exeat")
        XCTAssertEqual(health.policy, "/tmp/exeat/claude.yaml")
        XCTAssertNil(health.proxy)
        XCTAssertNil(health.backend)
        let named = try DaemonDecoding.health(
            Data(#"{"ok":true,"name":"exeat","session":"ses_demo","audit":"/tmp/a","backend":"apple"}"#.utf8)
        )
        XCTAssertEqual(named.backend, "apple")
        XCTAssertNil(named.warnings)
        let warned = try DaemonDecoding.health(
            Data(#"{"ok":true,"name":"exeat","session":"ses_demo","audit":"/tmp/a","backend":"apple","warnings":["the pf anchor blocks IPv6 on bridge100, but this sandbox bridge is bridge101."]}"#.utf8)
        )
        XCTAssertEqual(warned.warnings?.count, 1)
        XCTAssertTrue(warned.warnings?.first?.contains("bridge101") ?? false)

        let approvals = try DaemonDecoding.approvals(Data(ExeatFixtures.approvals.utf8))
        XCTAssertEqual(approvals.count, 1)
        XCTAssertEqual(approvals[0].id, "ap_1")
        XCTAssertEqual(approvals[0].sessionId, "sbx_claude")
        XCTAssertEqual(approvals[0].host, "github.com")
        XCTAssertEqual(approvals[0].label, "git push")

        let sessions = try DaemonDecoding.sessions(Data(ExeatFixtures.sessions.utf8))
        XCTAssertEqual(sessions[0].title, "claude")
        XCTAssertEqual(sessions[0].status, "running")
        XCTAssertNil(sessions[0].exitCode)

        let decisions = try DaemonDecoding.decisions(Data(ExeatFixtures.decisions.utf8))
        XCTAssertEqual(decisions.map(\.decision), ["deny", "allow", "ask"])
        XCTAssertFalse(decisions[0].keyWasInjected)
        XCTAssertTrue(decisions[1].keyWasInjected)
        XCTAssertEqual(decisions[1].host, "api.anthropic.com")
        XCTAssertEqual(decisions[2].command, "git push")
    }

    func testSSEFeed() throws {
        let items = try DaemonDecoding.feedItems(fromSSE: ExeatFixtures.sse)
        XCTAssertEqual(items.count, 2)
        guard case .audit(let event) = items[0] else {
            return XCTFail("expected an audit event")
        }
        XCTAssertEqual(event.decision, "allow")
        XCTAssertTrue(event.keyWasInjected)
        guard case .approval(let approval) = items[1] else {
            return XCTFail("expected an approval")
        }
        XCTAssertEqual(approval.id, "ap_1")
    }

    func testHTTPRequestAndResponseSplit() throws {
        let body = try JSONEncoder().encode(DecisionBody(always: true))
        let raw = DaemonHTTP.request(method: "POST", path: "/v1/approvals/ap_1/approve", body: body)
        let text = String(decoding: raw, as: UTF8.self)
        XCTAssertTrue(text.hasPrefix("POST /v1/approvals/ap_1/approve HTTP/1.1\r\n"))
        XCTAssertTrue(text.contains("Content-Length: \(body.count)\r\n"))
        XCTAssertTrue(text.contains("\"always\":true"))

        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".utf8)
        let split = DaemonHTTP.splitResponse(response)
        XCTAssertEqual(split.status, 200)
        XCTAssertEqual(split.body, Data("{}".utf8))
    }

    func testExpiredApprovalDropsTheCard() throws {
        let json = """
        {"id":"ap_9","session_id":"s","label":"git push","detail":"push","created":"2026-12-10T00:00:00Z","state":"expired","host":"github.com","expires":"2026-12-10T00:10:00Z"}
        """
        let approval = try JSONDecoder().decode(Approval.self, from: Data(json.utf8))
        XCTAssertEqual(approval.state, "expired")
        XCTAssertFalse(approval.isPending)
        XCTAssertNotNil(approval.expiresDate)
        var list = [approval]
        list[0].state = "pending"
        ApprovalList.apply(approval, to: &list)
        XCTAssertTrue(list.isEmpty)

        let expires = approval.expiresDate!
        XCTAssertEqual(ApprovalTiming.remaining(until: expires, now: expires.addingTimeInterval(-125)), "2:05 left")
        XCTAssertEqual(ApprovalTiming.remaining(until: expires, now: expires.addingTimeInterval(5)), "expired")
    }

    func testMissingSecretInjectedDefaultsToFalse() throws {
        let json = """
        {"decisions":[{"ts":"t","session":"s","decision":"deny","reason":"no","channel":"proxy"}]}
        """
        let decisions = try DaemonDecoding.decisions(Data(json.utf8))
        XCTAssertFalse(decisions[0].keyWasInjected)
        XCTAssertNil(decisions[0].host)
    }

    func testApprovalNotificationReadsAsPlainEnglish() {
        let push = Approval(
            id: "ap_1", sessionId: "ses_1", label: "git push",
            detail: "POST /repo.git/git-receive-pack host=git.demo.exeat.test",
            created: "", state: "pending", host: "git.demo.exeat.test", sandboxId: "sbx_ab12"
        )
        XCTAssertEqual(ApprovalWording.title(for: push), "Approve git push?")
        XCTAssertEqual(
            ApprovalWording.body(for: push, agent: "claude"),
            "claude in sbx_ab12 wants to push to git.demo.exeat.test/repo"
        )
        XCTAssertEqual(
            ApprovalWording.body(for: push, agent: nil),
            "The agent in sbx_ab12 wants to push to git.demo.exeat.test/repo"
        )
        var force = push
        force.label = "git push --force"
        XCTAssertEqual(ApprovalWording.title(for: force), "Approve force push?")
        let other = Approval(
            id: "ap_2", sessionId: "ses_1", label: "upload",
            detail: "PUT /v1/files host=api.example.com",
            created: "", state: "pending", host: "api.example.com", sandboxId: nil
        )
        XCTAssertEqual(ApprovalWording.title(for: other), "Approve upload?")
        XCTAssertEqual(
            ApprovalWording.body(for: other, agent: "codex"),
            "codex in its sandbox wants to send PUT to api.example.com/v1/files"
        )
        XCTAssertFalse(ApprovalWording.body(for: push, agent: "claude").contains("host="))
    }
}
