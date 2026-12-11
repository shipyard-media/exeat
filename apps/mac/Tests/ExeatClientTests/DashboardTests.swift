import ExeatClient
import XCTest

final class FixtureTests: XCTestCase {
    func testEveryFixtureDecodes() throws {
        XCTAssertNoThrow(try DaemonDecoding.health(Data(ExeatFixtures.healthApple.utf8)))
        let ready = try DaemonDecoding.setup(Data(ExeatFixtures.setupReady.utf8))
        XCTAssertTrue(ready.ready)
        XCTAssertEqual(ready.firewall.firewallState, .active)
        XCTAssertEqual(ready.keys.map(\.provider), ["Claude subscription", "Anthropic", "OpenAI"])
        XCTAssertTrue(ready.keys[0].isClaudeSubscription)
        XCTAssertEqual(ready.agent(.claude)?.auth, "subscription")
        XCTAssertEqual(try DaemonDecoding.setup(Data(ExeatFixtures.setupSignedOut.utf8)).agent(.claude)?.auth, "none")
        XCTAssertEqual(ready.agent(.codex)?.available, false)
        let problems = try DaemonDecoding.setup(Data(ExeatFixtures.setupProblems.utf8))
        XCTAssertEqual(problems.firewall.firewallState, .stale)
        XCTAssertEqual(problems.agents.first { $0.name == "codex" }?.description, "")

        let sessions = try DaemonDecoding.sessions(Data(ExeatFixtures.sessionsRunning.utf8))
        XCTAssertEqual(sessions.count, 2)
        XCTAssertEqual(sessions[0].folderName, "weather-app")
        XCTAssertEqual(sessions[0].agentDisplayName, "Claude Code")
        XCTAssertNotNil(sessions[0].startedDate)
        XCTAssertNoThrow(try DaemonDecoding.sessions(Data(ExeatFixtures.sessionsFinished.utf8)))

        let approvals = try DaemonDecoding.approvals(Data(ExeatFixtures.approvalsPush.utf8))
        let push = try XCTUnwrap(approvals.first?.push)
        XCTAssertEqual(push.destination, "origin/main")
        XCTAssertEqual(push.commitCount, 3)
        XCTAssertEqual(push.commits.first?.shortSHA, "9f3c2a1")
        XCTAssertEqual(push.filesChanged, 4)
        XCTAssertEqual(push.moreFiles, 0)

        XCTAssertEqual(try DaemonDecoding.decisions(Data(ExeatFixtures.decisionsLive.utf8)).count, 9)
        XCTAssertEqual(try DaemonDecoding.decisions(Data(ExeatFixtures.decisionsFinished.utf8)).count, 5)
        let stats = try DaemonDecoding.stats(Data(ExeatFixtures.statsLive.utf8))
        XCTAssertEqual(stats.totals.keysInjected, 180)
        XCTAssertEqual(stats.bySession["sbx_91c0"]?.pushesApproved, 0, "missing keys decode as zero")
        XCTAssertEqual(try DaemonDecoding.stats(Data(ExeatFixtures.statsEmpty.utf8)).totals, .zero)
        XCTAssertNoThrow(try DaemonDecoding.stats(Data(ExeatFixtures.statsFinished.utf8)))
    }

    func testEveryPreviewStateHasTheRightShape() {
        for state in ExeatFixtures.PreviewState.allCases {
            let snapshot = ExeatFixtures.snapshot(state)
            switch state {
            case .firstRun:
                XCTAssertTrue(snapshot.isFirstRun)
                XCTAssertEqual(snapshot.menuBarState, .idle)
                XCTAssertNotNil(snapshot.setup)
                XCTAssertEqual(snapshot.setup?.ollama?.models.count, 2)
            case .ollamaMissing:
                XCTAssertTrue(snapshot.isFirstRun)
                XCTAssertEqual(snapshot.setup?.ollama?.installed, false)
                XCTAssertEqual(SetupChecklist.rows(snapshot.setup!).first { $0.id == "ollama-installed" }?.status, .warning)
            case .ollamaNoModels:
                XCTAssertTrue(snapshot.isFirstRun)
                XCTAssertEqual(snapshot.setup?.ollama?.running, true)
                XCTAssertEqual(snapshot.setup?.ollama?.models.count, 0)
                XCTAssertEqual(SetupChecklist.rows(snapshot.setup!).first { $0.id == "ollama-models" }?.fix, .copy(command: "ollama pull llama3.2"))
            case .toolWarning:
                let warned = snapshot.setup?.ollama?.models.first { $0.toolWarning != nil }
                XCTAssertEqual(warned?.name, "mistral:latest")
                XCTAssertEqual(warned?.tools, false)
            case .localServer:
                XCTAssertEqual(snapshot.setup?.localServer?.port, 8080)
                XCTAssertEqual(snapshot.setup?.localServer?.kind, "openai")
                XCTAssertEqual(snapshot.setup?.localServer?.claudeSupported, false)
                XCTAssertEqual(snapshot.setup?.mlx?.installed, true)
                XCTAssertEqual(snapshot.setup?.mlx?.running, false)
            case .mlxMissing:
                XCTAssertEqual(snapshot.setup?.mlx?.installed, false)
                XCTAssertTrue(snapshot.setup?.mlx?.installHint?.contains("pip install mlx-lm") ?? false)
                XCTAssertTrue(snapshot.setup?.mlx?.installHint?.contains("uv tool install mlx-lm") ?? false)
            case .mlxRunning:
                let setup = snapshot.setup!
                XCTAssertEqual(setup.mlx?.running, true)
                XCTAssertEqual(setup.mlx?.ready, true)
                XCTAssertEqual(setup.mlx?.port, 8080)
                XCTAssertEqual(setup.mlx?.model, "mlx-community/Llama-3.2-3B-Instruct-4bit")
                let rows = SetupChecklist.rows(setup)
                XCTAssertEqual(rows.first { $0.id == "mlx" }?.detail, "Ready. mlx-community/Llama-3.2-3B-Instruct-4bit on 127.0.0.1:8080.")
                XCTAssertNil(rows.first { $0.id == "ollama-running" })
                XCTAssertNotEqual(rows.first { $0.id == "keys" }?.status, .warning)
            case .signedOut:
                XCTAssertTrue(snapshot.isFirstRun)
                XCTAssertEqual(SetupChecklist.claudeRow(snapshot.setup!)?.status, .problem)
            case .setupProblems:
                XCTAssertFalse(SetupChecklist.allClear(snapshot.setup!))
            case .running:
                XCTAssertEqual(snapshot.menuBarState, .running(agents: 2))
                XCTAssertFalse(snapshot.feed.isEmpty)
            case .needsApproval:
                XCTAssertEqual(snapshot.menuBarState, .needsYou(pending: 1))
                XCTAssertNotNil(snapshot.pending.first?.push)
            case .today:
                XCTAssertTrue(snapshot.running.isEmpty)
                XCTAssertFalse(snapshot.today.isEmpty)
                XCTAssertFalse(snapshot.isFirstRun)
            case .disconnected:
                XCTAssertEqual(snapshot.menuBarState, .disconnected)
            }
        }
    }

    func testOlderDaemonJSONStillDecodes() throws {
        let sessions = try DaemonDecoding.sessions(Data(ExeatFixtures.sessions.utf8))
        XCTAssertNil(sessions[0].started)
        XCTAssertNil(sessions[0].folderName)
        let approvals = try DaemonDecoding.approvals(Data(ExeatFixtures.approvals.utf8))
        XCTAssertNil(approvals[0].push)
        let sparse = try DaemonDecoding.approvals(Data(#"{"approvals":[{"id":"a","session_id":"s","label":"git push","detail":"","created":"","state":"pending","push":{"branch":"main"}}]}"#.utf8))
        XCTAssertEqual(sparse[0].push?.branch, "main")
        XCTAssertNil(sparse[0].push?.commitCount)
        XCTAssertEqual(sparse[0].push?.commits, [])
    }

    func testErrorBodiesAndTheStatsPath() {
        XCTAssertEqual(
            DaemonDecoding.errorMessage(Data(#"{"error":"choose a project folder","command":"exeat run claude"}"#.utf8)),
            "Choose a project folder"
        )
        XCTAssertNil(DaemonDecoding.errorMessage(Data("not json".utf8)))
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "America/Los_Angeles")!
        XCTAssertEqual(
            DaemonDecoding.statsPath(since: ExeatFixtures.now, calendar: calendar),
            "/v1/stats?since=2026-12-10T08:00:00Z"
        )
    }
}

final class FeedPhrasingTests: XCTestCase {
    private func event(
        _ decision: String,
        channel: String = "proxy",
        host: String? = nil,
        sandbox: String? = "sbx_1",
        reason: String = "",
        injected: Bool? = nil,
        approval: String? = nil,
        command: String? = nil,
        path: String? = nil
    ) -> DecisionEvent {
        DecisionEvent(
            ts: "2026-12-10T17:00:00Z", session: "ses", decision: decision, host: host, path: path,
            method: nil, reason: reason, secretInjected: injected, approvalId: approval,
            command: command, channel: channel, sandbox: sandbox
        )
    }

    private let context = FeedContext(
        agentBySandbox: ["sbx_1": "claude"],
        folderBySandbox: ["sbx_1": "weather-app"],
        approvalsById: [
            "ap_1": Approval(
                id: "ap_1", sessionId: "ses", label: "git push", detail: "POST /o/r.git/git-receive-pack host=github.com",
                created: "", state: "pending", host: "github.com", sandboxId: "sbx_1",
                push: PushDetails(remote: "origin", branch: "main", commitCount: 3)
            ),
        ]
    )

    private func text(_ event: DecisionEvent) -> String {
        FeedPhrasing.line(for: event, context: context).text
    }

    func testBlockedLines() {
        XCTAssertEqual(text(event("deny", host: "pastebin.com", reason: "not on the allow list")), "Blocked claude from reaching pastebin.com")
        XCTAssertEqual(text(event("deny", channel: "dns", host: "evil.test")), "Blocked claude from looking up evil.test")
        XCTAssertEqual(text(event("deny", channel: "firewall", host: "192.168.1.5")), "Blocked a direct connection from claude to 192.168.1.5")
        XCTAssertEqual(text(event("deny", channel: "command", command: "git push --force")), "Blocked claude from running git push --force")
        XCTAssertEqual(text(event("deny", host: "pastebin.com", sandbox: nil)), "Blocked your agent from reaching pastebin.com")
        XCTAssertEqual(text(event("deny", host: "api.example.com", reason: "forward failed: timeout")), "claude could not reach api.example.com; it did not answer")
        XCTAssertEqual(FeedPhrasing.line(for: event("deny", host: "x.test"), context: context).tone, .blocked)
    }

    func testKeysAndAllows() {
        let key = FeedPhrasing.line(for: event("allow", host: "api.anthropic.com", injected: true), context: context)
        XCTAssertEqual(key.text, "Added your Anthropic key for api.anthropic.com — never visible to the agent")
        XCTAssertEqual(key.tone, .keyInjected)
        XCTAssertEqual(text(event("allow", host: "api.openai.com", injected: true)), "Added your OpenAI key for api.openai.com — never visible to the agent")
        XCTAssertEqual(text(event("allow", host: "llm.internal", injected: true)), "Added your key for llm.internal — never visible to the agent")
        XCTAssertEqual(text(event("allow", host: "registry.npmjs.org")), "Let claude reach registry.npmjs.org")
        XCTAssertEqual(text(event("allow", host: "github.com", approval: "ap_1", command: "git push")), "Sent claude's approved push to github.com")
    }

    func testAsksAndDecisions() {
        XCTAssertEqual(
            text(event("ask", host: "github.com", approval: "ap_1", command: "git push")),
            "claude wants to push 3 commits to origin/main"
        )
        XCTAssertEqual(
            text(event("ask", host: "github.com", approval: "ap_unknown", command: "git push")),
            "claude wants to push to github.com"
        )
        XCTAssertEqual(text(event("ask", channel: "approval", command: "make deploy")), "claude is asking to run make deploy")
        XCTAssertEqual(
            text(event("approve", channel: "approval", host: "github.com", approval: "ap_1", command: "git push")),
            "You let claude push 3 commits to origin/main"
        )
        XCTAssertEqual(
            text(event("approve", channel: "approval", host: "github.com", reason: "human approved; host allowed for this session", approval: "ap_1", command: "git push")),
            "You let claude push 3 commits to origin/main, and allowed github.com for the rest of this session"
        )
        XCTAssertEqual(text(event("deny", channel: "approval", reason: "human denied", approval: "ap_1", command: "git push")), "You refused claude's push")
        XCTAssertEqual(text(event("deny", channel: "approval", reason: "approval expired", command: "git push")), "claude's push waited too long and was refused")
        XCTAssertEqual(
            text(event("deny", host: "github.com", reason: "exeat: approval expired", approval: "ap_1", command: "git push")),
            "claude's push waited too long and was refused"
        )
        XCTAssertEqual(text(event("approve", channel: "approval", command: "make deploy")), "You approved claude's make deploy")
    }

    func testAlwaysAllowReadsAsASentence() {
        let unknown = DecisionEvent(
            ts: "2026-12-10T17:00:00Z", session: "ses", decision: "approve", host: "git.demo.exeat.test", path: nil,
            method: nil, reason: "human approved; host allowed for this session", secretInjected: nil, approvalId: "ap_x",
            command: "git push", channel: "approval", sandbox: nil
        )
        XCTAssertEqual(
            FeedPhrasing.line(for: unknown).text,
            "You let your agent push to git.demo.exeat.test, and allowed git.demo.exeat.test for the rest of this session"
        )
    }

    func testASandboxWithoutAnAgentIsCalledASandbox() {
        let plain = SandboxSession(
            id: "sbx_e558379c", containerId: "c", status: "running", exitCode: nil, logPath: "",
            agent: nil, project: "/Users/me/proj-gui"
        )
        XCTAssertEqual(plain.agentDisplayName, "Sandbox")
        var named = plain
        named.agent = "claude"
        XCTAssertEqual(named.agentDisplayName, "Claude Code")
        named.agent = "aider"
        XCTAssertEqual(named.agentDisplayName, "aider")

        func event(_ decision: String, _ channel: String, reason: String = "", host: String? = nil) -> DecisionEvent {
            DecisionEvent(
                ts: "2026-12-10T17:00:00Z", session: "ses", decision: decision, host: host, path: nil, method: nil,
                reason: reason, secretInjected: nil, approvalId: nil, command: nil, channel: channel,
                sandbox: "sbx_e558379c"
            )
        }
        let lines = { (events: [DecisionEvent]) in
            FeedPhrasing.lines(events: events, sessions: [plain]).map(\.text)
        }
        XCTAssertEqual(lines([event("start", "session", reason: "started a sandbox in proj-gui")]), ["Started a sandbox in proj-gui"])
        XCTAssertEqual(lines([event("exit", "session", reason: "a sandbox exited with code 0")]), ["A sandbox finished"])
        XCTAssertEqual(lines([event("exit", "session", reason: "a sandbox stopped by you")]), ["You stopped a sandbox"])
        XCTAssertEqual(lines([event("deny", "proxy", host: "evil.test")]), ["Blocked a sandbox from reaching evil.test"])
        // Not in the session list at all, from the audit alone: still no "Your agent" mid-sentence.
        let orphan = FeedPhrasing.line(for: event("start", "session"))
        XCTAssertEqual(orphan.text, "Started a sandbox")
        for text in lines([event("start", "session"), event("deny", "dns", host: "x.test")]) {
            XCTAssertFalse(text.dropFirst().contains("Your agent"), text)
        }
    }

    func testGitGuardLines() {
        func guardEvent(_ path: String, _ reason: String, decision: String = "tamper", sandbox: String? = "sbx_1") -> String {
            FeedPhrasing.line(
                for: DecisionEvent(
                    ts: "2026-12-10T17:00:00Z", session: "ses", decision: decision, host: nil, path: path,
                    method: nil, reason: reason, secretInjected: nil, approvalId: nil, command: "claude",
                    channel: "gitguard", sandbox: sandbox
                ),
                context: FeedContext(agentBySandbox: ["sbx_1": "claude"], folderBySandbox: ["sbx_1": "billing-api"])
            ).text
        }
        XCTAssertEqual(
            guardEvent(".git/hooks/post-checkout", "removed .git/hooks/post-checkout, a hook the sandbox added"),
            "Stopped claude from planting a git hook in billing-api"
        )
        XCTAssertEqual(
            guardEvent(".git/hooks/pre-commit", "restored .git/hooks/pre-commit after the sandbox changed it"),
            "Stopped claude from changing a git hook in billing-api"
        )
        XCTAssertEqual(
            guardEvent(".git/hooks/pre-commit", "restored .git/hooks/pre-commit after the sandbox removed it"),
            "Stopped claude from removing a git hook in billing-api"
        )
        XCTAssertEqual(
            guardEvent(".git/config", "restored .git/config after the sandbox added core.fsmonitor"),
            "Stopped claude from changing .git/config in billing-api"
        )
        XCTAssertEqual(
            guardEvent(".git", "put .git back after the sandbox moved it to .git.bak; anything it put in its place is in quarantine"),
            "Stopped claude from replacing .git in billing-api"
        )
        XCTAssertEqual(
            guardEvent(".git", "the sandbox created a .git; exeat disarmed its hooks and config, and copies are in quarantine"),
            "Disarmed a .git that claude put in billing-api"
        )
        XCTAssertEqual(
            guardEvent(".git", "the sandbox moved .git out of reach; exeat could not find it in the project folder", sandbox: nil),
            "Your agent moved .git out of reach; exeat could not put it back"
        )
        XCTAssertEqual(
            guardEvent(".git", "git inside this sandbox can't use this worktree; its git dir is outside the project", decision: "warn"),
            "Git inside this sandbox can't use this worktree; its git dir is outside the project"
        )
        let line = FeedPhrasing.line(
            for: DecisionEvent(
                ts: "2026-12-10T17:00:00Z", session: "ses", decision: "tamper", host: nil, path: ".git/config",
                method: nil, reason: "restored", secretInjected: nil, approvalId: nil, command: nil, channel: "gitguard"
            )
        )
        XCTAssertEqual(line.tone, .blocked)
    }

    func testSessionNoticeRow() {
        var session = SandboxSession(id: "sbx_1", containerId: "c", status: "running", exitCode: nil, logPath: "", agent: "claude")
        XCTAssertEqual(SessionNotice.lines(for: session, gitTamper: 0), [])
        XCTAssertEqual(
            SessionNotice.lines(for: session, gitTamper: 2),
            ["exeat undid 2 changes the sandbox made to .git (hooks, config, or .git itself). What it removed is in ~/.exeat/quarantine."]
        )
        session.warnings = ["git inside this sandbox can't use this worktree; its git dir is outside the project"]
        XCTAssertEqual(
            SessionNotice.lines(for: session, gitTamper: 1),
            [
                "exeat undid 1 change the sandbox made to .git (hooks, config, or .git itself). What it removed is in ~/.exeat/quarantine.",
                "Git inside this sandbox can't use this worktree; its git dir is outside the project.",
            ]
        )
        let snapshot = ExeatFixtures.snapshot(.running)
        let card = snapshot.running.first { $0.id == "sbx_7f3a" }!
        XCTAssertEqual(snapshot.notices(for: card).count, 1)
        let other = snapshot.running.first { $0.id == "sbx_91c0" }!
        XCTAssertEqual(snapshot.notices(for: other), [])
        let decoded = try! DaemonDecoding.sessions(Data(#"{"sessions":[{"id":"s","container_id":"c","status":"running","log_path":"","warnings":["w"]}]}"#.utf8))
        XCTAssertEqual(decoded[0].warnings, ["w"])
    }

    func testNoBackticksOrRepeatsInTheSignedOutState() {
        let snapshot = ExeatFixtures.snapshot(.signedOut)
        let rows = SetupChecklist.rows(snapshot.setup!)
        for row in rows {
            XCTAssertFalse(row.detail.contains("`"), row.detail)
            XCTAssertFalse(row.title.contains("`"), row.title)
        }
        let claude = rows.first { $0.id == "claude" }!
        XCTAssertEqual(claude.detail, "Opens your browser to sign in to Claude, then keeps the sign-in on this Mac, never in the sandbox.")
        let keys = rows.first { $0.id == "keys" }!
        XCTAssertEqual(keys.status, .neutral)
        XCTAssertFalse(SetupChecklist.allClear(snapshot.setup!), "the sign-in is still missing")
        let form = StartRunForm(projectPath: "/p", agent: .claude, task: "hi")
        XCTAssertFalse(form.problem(setup: snapshot.setup)?.contains("`") ?? true)
        XCTAssertEqual(WelcomeCopy.promises.map(\.text), [
            "Ollama runs the model. MLX and LM Studio work too. exeat does not store model files.",
            "The sandbox reaches only that one local port, and the sites your policy lists.",
            "No account and no API key for a local model. A hosted agent keeps its sign-in on this Mac.",
            "git push waits for your OK, with the commits in front of you.",
        ])
        XCTAssertTrue(WelcomeCopy.honest.contains("llama3.2"))
        XCTAssertTrue(WelcomeCopy.honest.contains("qwen3:14b"))
        // Nothing usable for Claude and no sign-in row (an older daemon):
        // the keys row still warns.
        let older = SetupReport(
            ready: true,
            backend: BackendCheck(name: "docker", running: true, detail: ""),
            firewall: FirewallCheck(applies: false, state: "not_needed", detail: ""),
            keys: [],
            agents: [AgentOption(name: "claude", available: true)]
        )
        XCTAssertEqual(SetupChecklist.rows(older).last?.status, .warning)
    }

    func testClaudeSignInRowAndFeed() {
        func report(_ auth: String?) -> SetupReport {
            SetupReport(
                ready: true,
                backend: BackendCheck(name: "docker", running: true, detail: ""),
                firewall: FirewallCheck(applies: false, state: "not_needed", detail: ""),
                keys: [],
                agents: [AgentOption(name: "claude", available: true, auth: auth)]
            )
        }
        XCTAssertEqual(SetupChecklist.claudeRow(report("subscription"))?.detail, "Claude: signed in with your subscription")
        XCTAssertEqual(SetupChecklist.claudeRow(report("subscription"))?.status, .ok)
        let key = SetupChecklist.claudeRow(report("api-key"))!
        XCTAssertEqual(key.status, .ok)
        XCTAssertTrue(key.detail.hasPrefix("Claude: API key."))
        XCTAssertNil(key.fix)
        let none = SetupChecklist.claudeRow(report("none"))!
        XCTAssertEqual(none.status, .problem)
        XCTAssertEqual(none.fix, .signIn(command: "exeat login claude", alternativePath: "~/.exeat/secrets.env"))
        XCTAssertNil(SetupChecklist.claudeRow(report(nil)), "an older daemon says nothing")
        var form = StartRunForm(projectPath: "/p", agent: .claude, task: "hi")
        XCTAssertTrue(form.problem(setup: report("none"))?.hasPrefix("Sign in with Claude first") ?? false)
        XCTAssertNil(form.problem(setup: report("subscription")))
        XCTAssertNil(form.problem(setup: report("api-key")))
        form.agent = .codex
        XCTAssertFalse(form.problem(setup: report("none"))?.hasPrefix("Sign in with Claude") ?? false)
        // Keys row when Claude is signed in and there are no API keys.
        let rows = SetupChecklist.rows(report("subscription"))
        XCTAssertEqual(rows.last?.status, .ok)
        XCTAssertTrue(rows.last!.detail.contains("Claude uses your sign-in"))

        func injected(_ credential: String?) -> String {
            FeedPhrasing.line(for: DecisionEvent(
                ts: "2026-12-10T17:00:00Z", session: "ses", decision: "allow", host: "api.anthropic.com", path: "/v1/messages",
                method: "POST", reason: "credential injected", secretInjected: true, approvalId: nil, command: nil,
                channel: "proxy", sandbox: nil, credential: credential, secret: credential
            )).text
        }
        XCTAssertEqual(injected("claude-subscription"), "Added your Claude sign-in for api.anthropic.com — never visible to the agent")
        XCTAssertEqual(injected("api-key"), "Added your Anthropic key for api.anthropic.com — never visible to the agent")
        XCTAssertEqual(injected(nil), "Added your Anthropic key for api.anthropic.com — never visible to the agent")
        let decoded = try! DaemonDecoding.decisions(Data(ExeatFixtures.decisionsLive.utf8))
        XCTAssertEqual(decoded.first { $0.keyWasInjected }?.credential, "claude-subscription")
    }

    func testSessionLines() {
        XCTAssertEqual(text(event("start", channel: "session", command: "claude")), "Started claude in weather-app")
        XCTAssertEqual(text(event("start", channel: "session", sandbox: "sbx_9", command: "codex")), "Started codex")
        XCTAssertEqual(text(event("exit", channel: "session", reason: "claude exited with code 0")), "claude finished")
        XCTAssertEqual(text(event("exit", channel: "session", reason: "claude exited with code 3")), "claude exited with code 3")
        XCTAssertEqual(text(event("exit", channel: "session", reason: "claude stopped by you")), "You stopped claude")
    }

    func testPushPhrases() {
        var push = PushDetails(remote: "origin", branch: "main", commitCount: 1)
        let approval = { (push: PushDetails) in
            Approval(id: "a", sessionId: "s", label: "git push", detail: "", created: "", state: "pending", host: "github.com", push: push)
        }
        XCTAssertEqual(FeedPhrasing.pushPhrase(approval(push), host: nil), "push 1 commit to origin/main")
        push.forced = true
        XCTAssertEqual(FeedPhrasing.pushPhrase(approval(push), host: nil), "force-push 1 commit to origin/main")
        push = PushDetails(remote: "github.com/o/r", branch: "feature", delete: true)
        XCTAssertEqual(FeedPhrasing.pushPhrase(approval(push), host: nil), "delete github.com/o/r (feature)")
        XCTAssertEqual(FeedPhrasing.pushPhrase(nil, host: "gitlab.com"), "push to gitlab.com")
    }

    func testLinesAreNewestFirstAndDeduplicated() {
        let older = event("deny", host: "a.test")
        var newer = event("deny", host: "b.test")
        newer.ts = "2026-12-10T17:05:00Z"
        let lines = FeedPhrasing.lines(events: [older, newer, older], limit: 10)
        XCTAssertEqual(lines.map(\.text), ["Blocked your agent from reaching b.test", "Blocked your agent from reaching a.test"])
        XCTAssertEqual(FeedPhrasing.lines(events: [older, newer], limit: 1).count, 1)
    }

    func testApprovalHeadlineAndBody() {
        let approvals = try! DaemonDecoding.approvals(Data(ExeatFixtures.approvalsPush.utf8))
        XCTAssertEqual(
            ApprovalWording.headline(for: approvals[0], agent: "claude"),
            "claude wants to push 3 commits to origin/main"
        )
        let body = ApprovalWording.richBody(for: approvals[0], agent: "claude")
        XCTAssertTrue(body.contains("• Retry forecast requests on a 503"))
        XCTAssertFalse(body.contains("and "))
        let plain = Approval(id: "b", sessionId: "s", label: "make deploy", detail: "", created: "", state: "pending", host: nil)
        XCTAssertEqual(ApprovalWording.headline(for: plain, agent: nil), "Your agent wants to run make deploy")
    }
}

final class DisplayTextTests: XCTestCase {
    func testDaemonReasonsStartWithACapital() {
        XCTAssertEqual(
            DisplayText.sentence("the sandbox bridge is now bridge101, but the firewall protects bridge100."),
            "The sandbox bridge is now bridge101, but the firewall protects bridge100."
        )
        XCTAssertEqual(DisplayText.sentence("  pf is disabled"), "Pf is disabled")
        XCTAssertEqual(DisplayText.sentence("Already capitalized"), "Already capitalized")
        XCTAssertEqual(DisplayText.sentence("exeat: push denied"), "exeat: push denied")
        XCTAssertEqual(DisplayText.sentence("`container system status` failed"), "Container system status failed")
        XCTAssertEqual(DisplayText.sentence("pf is disabled. Run `sudo exeat setup-firewall`."), "Pf is disabled. Run sudo exeat setup-firewall.")
        XCTAssertEqual(DisplayText.sentence(""), "")
        let snapshot = ExeatFixtures.snapshot(.setupProblems)
        XCTAssertEqual(snapshot.warnings, ["The sandbox bridge is now bridge101, but the firewall protects bridge100."])
    }
}

final class StateTests: XCTestCase {
    private func session(_ id: String, _ status: String) -> SandboxSession {
        SandboxSession(id: id, containerId: "c", status: status, exitCode: nil, logPath: "", agent: "claude")
    }

    private func approval(_ id: String, state: String = "pending") -> Approval {
        Approval(id: id, sessionId: "s", label: "git push", detail: "", created: "", state: state, host: nil)
    }

    func testMenuBarState() {
        XCTAssertEqual(MenuBarState.derive(connected: false, sessions: [], approvals: []), .disconnected)
        XCTAssertEqual(MenuBarState.derive(connected: true, sessions: [session("a", "exited")], approvals: []), .idle)
        XCTAssertEqual(MenuBarState.derive(connected: true, sessions: [session("a", "running"), session("b", "running")], approvals: []), .running(agents: 2))
        let needs = MenuBarState.derive(connected: true, sessions: [session("a", "running")], approvals: [approval("1"), approval("2"), approval("3", state: "approved")])
        XCTAssertEqual(needs, .needsYou(pending: 2))
        XCTAssertEqual(needs.badge, "2")
        XCTAssertEqual(needs.accessibilityLabel, "exeat, 2 requests waiting for you")
        XCTAssertEqual(needs.headline, "2 requests need you")
        XCTAssertEqual(MenuBarState.needsYou(pending: 120).badge, "99+")
        XCTAssertEqual(MenuBarState.running(agents: 1).accessibilityLabel, "exeat, 1 agent running")
        XCTAssertEqual(MenuBarState.derive(connected: false, sessions: [], approvals: [approval("1")]), .needsYou(pending: 1))
        for state in [MenuBarState.disconnected, .idle, .running(agents: 1), .needsYou(pending: 1)] {
            XCTAssertGreaterThanOrEqual(state.symbolNames.count, 2)
            XCTAssertTrue(state.symbolNames.allSatisfy { $0.hasPrefix("door.left.hand.") }, "the door stays the mark")
        }
        // The brand mark: the open door while agents run, and with the count when you are needed.
        XCTAssertEqual(MenuBarState.running(agents: 1).symbolNames.first, "door.left.hand.open")
        XCTAssertEqual(MenuBarState.needsYou(pending: 1).symbolNames.first, "door.left.hand.open")
        XCTAssertEqual(MenuBarState.idle.symbolNames.first, "door.left.hand.closed")
        // Not connected must not look like Ready.
        XCTAssertTrue(MenuBarState.disconnected.isSlashed)
        XCTAssertFalse(MenuBarState.idle.isSlashed)
        XCTAssertFalse(MenuBarState.needsYou(pending: 1).isSlashed)
        XCTAssertNotEqual(MenuBarState.disconnected.accessibilityLabel, MenuBarState.idle.accessibilityLabel)
        XCTAssertNil(MenuBarState.idle.badge)
        XCTAssertNil(MenuBarState.disconnected.badge)
    }

    func testProtectionTallyPrefersStatsAndFallsBackToEvents() {
        let events = try! DaemonDecoding.decisions(Data(ExeatFixtures.decisionsLive.utf8))
        let counted = ProtectionTally.from(stats: nil, events: events, approvals: [approval("1")])
        XCTAssertEqual(counted, ProtectionTally(allowed: 3, blocked: 2, keysKeptOut: 1, awaiting: 1))
        let stats = Tally(allowed: 10, blocked: 4, keysInjected: 7, pendingApprovals: 9)
        XCTAssertEqual(
            ProtectionTally.from(stats: stats, events: events, approvals: []),
            ProtectionTally(allowed: 10, blocked: 4, keysKeptOut: 7, awaiting: 0),
            "awaiting is the live list, not the stats count"
        )
        let snapshot = ExeatFixtures.snapshot(.needsApproval)
        let first = snapshot.running.first { $0.id == "sbx_7f3a" }!
        XCTAssertEqual(snapshot.protection(for: first).keysKeptOut, 109)
        XCTAssertEqual(snapshot.protection(for: first).awaiting, 1)
    }

    func testTodayHeadline() {
        let none = TodaySummary(.zero)
        XCTAssertEqual(none.headline, "No agents ran today.")
        XCTAssertNil(none.outcome)
        XCTAssertTrue(none.isEmpty)

        let one = TodaySummary(Tally(allowed: 3, sessions: 1, secondsRunning: 420, activeSeconds: 420))
        XCTAssertEqual(one.headline, "1 agent ran for 7m.")
        XCTAssertEqual(one.outcome, "Nothing escaped.")

        // Two agents side by side: the wall clock, not the sum.
        let overlapping = TodaySummary(Tally(allowed: 212, blocked: 14, keysInjected: 180, sessions: 2, secondsRunning: 10800, activeSeconds: 6120))
        XCTAssertEqual(overlapping.headline, "2 agents ran for 1h 42m.")
        XCTAssertEqual(overlapping.outcome, "Blocked 14 requests. Nothing escaped.")
        XCTAssertEqual(TodaySummary(Tally(blocked: 1, sessions: 1, secondsRunning: 42, activeSeconds: 42)).outcome, "Blocked 1 request. Nothing escaped.")

        let mixed = TodaySummary(Tally(sessions: 3, secondsRunning: 9000, plainSessions: 1, activeSeconds: 6120))
        XCTAssertEqual(mixed.headline, "2 agents and 1 sandbox ran for 1h 42m.")
        XCTAssertEqual(TodaySummary(Tally(sessions: 1, plainSessions: 1, activeSeconds: 420)).headline, "1 sandbox ran for 7m.")
        XCTAssertEqual(TodaySummary(Tally(sessions: 2, plainSessions: 2, activeSeconds: 60)).headline, "2 sandboxes ran for 1m.")
        XCTAssertEqual(TodaySummary(Tally(sessions: 1, activeSeconds: 0)).headline, "1 agent ran.")

        // Started before midnight and still running: it ran today.
        let carried = TodaySummary(Tally(secondsRunning: 600, activeSeconds: 600), runningNow: 1)
        XCTAssertEqual(carried.headline, "1 agent ran for 10m.")
        let carriedPlain = TodaySummary(Tally(activeSeconds: 600), runningNow: 1, runningPlainNow: 1)
        XCTAssertEqual(carriedPlain.headline, "1 sandbox ran for 10m.")
        // An older daemon: no active time, so the sum; no running time at all.
        XCTAssertEqual(TodaySummary(Tally(sessions: 1, secondsRunning: 420)).headline, "1 agent ran for 7m.")
        XCTAssertEqual(TodaySummary(Tally(sessions: 3)).headline, "3 agents ran.")
    }

    func testTheTodayFixtureShowsWallClockNotTheSum() {
        let today = ExeatFixtures.snapshot(.today).today
        XCTAssertEqual(today.secondsRunning, 7200, "two one-hour runs")
        XCTAssertEqual(today.activeSeconds, 5400, "that overlapped by half an hour")
        XCTAssertEqual(today.headline, "2 agents ran for 1h 30m.")
    }

    func testRunTimeAndLogLine() {
        XCTAssertEqual(RunTime.short(0), "0s")
        XCTAssertEqual(RunTime.short(42), "42s")
        XCTAssertEqual(RunTime.short(420), "7m")
        XCTAssertEqual(RunTime.short(3599), "59m")
        XCTAssertEqual(RunTime.short(6120), "1h 42m")
        XCTAssertEqual(RunTime.short(10800), "3h")
        XCTAssertEqual(RunTime.short(-5), "0s")

        XCTAssertEqual(LogLine.display("\u{1B}[32mPASS\u{1B}[0m  all\ttests"), "PASS all tests")
        XCTAssertEqual(LogLine.display("\u{1B}]0;title\u{07}ok\u{0}"), "ok")
        XCTAssertNil(LogLine.display("  \u{1B}[2K  "))
        let long = LogLine.display(String(repeating: "y", count: 400))!
        XCTAssertEqual(long.count, LogLine.maxCharacters)
        XCTAssertTrue(long.hasSuffix("…"))
        let session = SandboxSession(id: "s", containerId: "c", status: "running", exitCode: nil, logPath: "", agent: "claude", lastLine: "\u{1B}[1mEditing\u{1B}[0m stripe.ts")
        XCTAssertEqual(session.displayLastLine, "Editing stripe.ts")
    }

    func testStartPanelWording() {
        var form = StartRunForm()
        XCTAssertEqual(form.startButtonTitle, "Start Claude")
        form.projectPath = "/Users/me/dev/acme-web"
        XCTAssertEqual(form.startButtonTitle, "Start Claude in acme-web")
        form.agent = .codex
        XCTAssertEqual(form.startButtonTitle, "Start Codex in acme-web")
        form.agent = .ollama
        XCTAssertEqual(form.startButtonTitle, "Start a local model in acme-web")
        form.model = "llama3.2"
        XCTAssertEqual(form.startButtonTitle, "Start llama3.2 in acme-web")
        XCTAssertEqual(AgentChoice.allCases.map(\.tileSubtitle), ["Ollama, on this Mac", "Claude Code", "OpenAI CLI", "Grok Build"])
        XCTAssertEqual(AgentChoice.allCases.map(\.badgeLetter), ["O", "C", "X", "G"])
        XCTAssertEqual(
            [MenuBarState.idle, .running(agents: 2), .needsYou(pending: 1), .disconnected].map(\.pillText),
            ["Ready", "2 running", "1 pending", "Not running"]
        )
    }

    func testElapsedAndCountdown() {
        let start = ExeatDate.parse("2026-12-10T17:00:00Z")!
        XCTAssertEqual(Elapsed.clock(from: start, to: start.addingTimeInterval(42)), "0:42")
        XCTAssertEqual(Elapsed.clock(from: start, to: start.addingTimeInterval(725)), "12:05")
        XCTAssertEqual(Elapsed.clock(from: start, to: start.addingTimeInterval(3723)), "1:02:03")
        XCTAssertEqual(Elapsed.clock(from: start, to: start.addingTimeInterval(-5)), "0:00")
        XCTAssertEqual(Elapsed.spoken(from: start, to: start.addingTimeInterval(725)), "12 minutes")
        XCTAssertEqual(Elapsed.spoken(from: start, to: start.addingTimeInterval(3660)), "1 hour 1 minute")

        let expires = start.addingTimeInterval(600)
        XCTAssertEqual(ApprovalTiming.remaining(until: expires, now: start.addingTimeInterval(350)), "4:10 left")
        XCTAssertEqual(ApprovalTiming.remaining(until: expires, now: expires), "expired")
        XCTAssertEqual(ApprovalTiming.spoken(until: expires, now: start.addingTimeInterval(350)), "4 minutes 10 seconds left")
        XCTAssertFalse(ApprovalTiming.isUrgent(until: expires, now: start))
        XCTAssertTrue(ApprovalTiming.isUrgent(until: expires, now: expires.addingTimeInterval(-30)))
        XCTAssertEqual(ApprovalTiming.fractionLeft(created: start, expires: expires, now: start.addingTimeInterval(150)), 0.75, accuracy: 0.001)
        XCTAssertEqual(ApprovalTiming.fractionLeft(created: start, expires: expires, now: expires.addingTimeInterval(9)), 0)
    }

    func testCommandAndForm() {
        XCTAssertEqual(RunCommand.cli(project: "/Users/me/code/app", agent: .claude), "exeat run --project /Users/me/code/app claude")
        XCTAssertEqual(
            RunCommand.cli(project: "/Users/me/My Code/it's", agent: .codex),
            "exeat run --project '/Users/me/My Code/it'\\''s' codex"
        )
        XCTAssertEqual(
            RunCommand.cli(project: "/p", agent: .ollama, model: "llama3.1:8b"),
            "exeat run --ollama llama3.1:8b --project /p codex"
        )
        XCTAssertEqual(
            RunCommand.cli(project: "/p", agent: .ollama, model: "m", harness: .grok, server: "http://127.0.0.1:8080"),
            "exeat run --server http://127.0.0.1:8080 --ollama m --project /p grok"
        )
        XCTAssertEqual(RunCommand.cli(project: "/p", agent: .claude, model: "ignored"), "exeat run --project /p claude")
        XCTAssertTrue(RunCommand.isValidModel("qwen2.5-coder:7b"))
        XCTAssertFalse(RunCommand.isValidModel("--rm"))
        XCTAssertFalse(RunCommand.isValidModel("a b"))
        XCTAssertFalse(RunCommand.isValidModel(""))
        XCTAssertFalse(RunCommand.isValidModel("modèle"))

        XCTAssertEqual(
            RunCommand.cli(project: "/p", agent: .claude, task: "  Fix the failing tests  "),
            "exeat run --project /p claude -p 'Fix the failing tests'"
        )
        XCTAssertEqual(
            RunCommand.cli(project: "/p", agent: .codex, task: "don't touch $HOME"),
            "exeat run --project /p codex exec 'don'\\''t touch $HOME'"
        )
        XCTAssertEqual(
            RunCommand.cli(project: "/p", agent: .ollama, model: "llama3.1", task: "Summarise README"),
            "exeat run --ollama llama3.1 --project /p codex exec 'Summarise README'"
        )
        XCTAssertEqual(RunCommand.cli(project: "/p", agent: .claude, task: "   "), "exeat run --project /p claude")

        let setup = try! DaemonDecoding.setup(Data(ExeatFixtures.setupReady.utf8))
        var form = StartRunForm()
        XCTAssertEqual(form.problem(setup: setup), "Choose the project folder the agent may edit.")
        XCTAssertEqual(form.command, "exeat run --project /path/to/project claude -p TASK")
        form.projectPath = "/Users/me/code/weather-app"
        XCTAssertEqual(form.problem(setup: setup), "Say what the agent should do.", "a folder alone is not enough")
        form.task = "-rf"
        XCTAssertEqual(form.problem(setup: setup), "Start the task with a word, not '-'.")
        form.task = String(repeating: "x", count: RunCommand.maxTaskBytes + 1)
        XCTAssertEqual(form.problem(setup: setup), "The task is too long; keep it under 8 KB.")
        form.task = "Fix the failing tests\n"
        XCTAssertNil(form.problem(setup: setup))
        XCTAssertEqual(form.folderName, "weather-app")
        XCTAssertEqual(
            form.request,
            StartRunRequest(project: "/Users/me/code/weather-app", agent: "claude", model: nil, prompt: "Fix the failing tests")
        )
        XCTAssertEqual(form.command, "exeat run --project /Users/me/code/weather-app claude -p 'Fix the failing tests'")
        let json = String(decoding: try! JSONEncoder().encode(form.request), as: UTF8.self)
        XCTAssertTrue(json.contains("\"prompt\":\"Fix the failing tests\""), json)
        XCTAssertFalse(json.contains("\"model\""), "nil model is left out: \(json)")
        let started = try! DaemonDecoding.runResponse(Data(#"{"id":"sbx_1","status":"running","needs_task":true}"#.utf8))
        XCTAssertEqual(started.needsTask, true)
        form.agent = .ollama
        XCTAssertEqual(form.problem(setup: nil), "Pick a model.")
        form.model = " llama3.1 "
        XCTAssertNil(form.problem(setup: nil))
        XCTAssertEqual(form.request.ollamaModel, "llama3.1")
        XCTAssertNil(form.request.localServer)
        // Ollama is usable on this daemon even though the policy has no
        // agent named ollama: the harness is Codex, Claude, or Grok.
        XCTAssertNil(form.problem(setup: setup))
        XCTAssertEqual(AgentChoice(daemonName: "claude-code"), .claude)
        XCTAssertNil(AgentChoice(daemonName: "aider"))

        let mlx = try! DaemonDecoding.setup(Data(ExeatFixtures.setupMlxRunning.utf8))
        var local = StartRunForm(projectPath: "/p", agent: .ollama, model: "mlx-community/Llama-3.2-3B-Instruct-4bit", task: "hi", harness: .grok, source: .server, serverURL: "http://127.0.0.1:8080")
        XCTAssertNil(local.problem(setup: mlx))
        XCTAssertEqual(local.request.localServer, "http://127.0.0.1:8080")
        XCTAssertEqual(local.request.serverKind, "openai")
        XCTAssertEqual(local.request.agent, "grok")
        XCTAssertFalse(local.allowsHarness(.codex, setup: mlx))
        XCTAssertFalse(local.allowsHarness(.claude, setup: mlx))
        XCTAssertTrue(local.allowsHarness(.grok, setup: mlx))
        local.harness = .codex
        XCTAssertTrue(local.problem(setup: mlx)?.contains("/v1/responses") ?? false)
        XCTAssertTrue(local.problem(setup: mlx)?.contains("LM Studio") ?? false)
        local.harness = .claude
        XCTAssertTrue(local.problem(setup: mlx)?.contains("/v1/messages") ?? false)
        var studio = mlx
        studio.localServer?.capabilities = ServerCapabilities(messages: true, responses: true, chat: true)
        XCTAssertTrue(local.allowsHarness(.claude, setup: studio))
        XCTAssertTrue(local.allowsHarness(.codex, setup: studio))
        XCTAssertNil(local.problem(setup: studio))
        local.serverURL = "http://10.0.0.8:8080"
        local.harness = .grok
        XCTAssertTrue(local.problem(setup: mlx)?.contains("127.0.0.1") ?? false)

        let ready = try! DaemonDecoding.setup(Data(ExeatFixtures.setupReady.utf8))
        var defaults = StartRunForm()
        defaults.applyDefaults(setup: ready)
        XCTAssertEqual(defaults.agent, .ollama)
        XCTAssertEqual(defaults.model, "llama3.2:latest")
        XCTAssertEqual(defaults.harness, .codex)
    }

    func testToolSupportAndLocalIdentifiers() {
        XCTAssertNil(ToolSupport.warning(name: "llama3.2", capabilities: nil))
        XCTAssertNil(ToolSupport.warning(name: "mistral", capabilities: ["tools"]))
        XCTAssertNil(ToolSupport.warning(name: "mistral-nemo", capabilities: nil))
        XCTAssertNil(ToolSupport.warning(name: "qwen3:14b", capabilities: nil))
        let fromServer = ToolSupport.warning(name: "custom-model", capabilities: ["completion"])
        XCTAssertTrue(fromServer?.contains("does not list tool support") ?? false)
        for name in ["mistral", "mistral:7b", "library/codellama:13b", "phi", "gemma"] {
            XCTAssertTrue(ToolSupport.warning(name: name, capabilities: nil)?.contains("cannot call tools") ?? false, name)
        }
        let warned = try! DaemonDecoding.setup(Data(ExeatFixtures.setupToolWarning.utf8))
        var form = StartRunForm(projectPath: "/p", agent: .ollama, model: "mistral:latest", task: "hi")
        XCTAssertTrue(form.toolWarning(setup: warned)?.contains("cannot call tools") ?? false)
        form.model = "llama3.2:latest"
        XCTAssertNil(form.toolWarning(setup: warned))

        XCTAssertTrue(HuggingFaceRepo.isValid("mlx-community/Llama-3.2-3B-Instruct-4bit"))
        XCTAssertTrue(HuggingFaceRepo.isValid("Qwen/Qwen2.5-7B-Instruct"))
        for bad in ["", "llama3.2", "--model", "../etc/passwd", "owner/name/extra", "owner/", "owner/name;rm", "http://huggingface.co/a/b"] {
            XCTAssertFalse(HuggingFaceRepo.isValid(bad), bad)
        }

        XCTAssertEqual(PortText.decimal(50443), "50443")
        XCTAssertEqual(PortText.loopback(50443), "127.0.0.1:50443")
        XCTAssertFalse(PortText.loopback(50443).contains(","))
        let mlxStatus = MlxStatus(installed: true, running: true, port: 50443, model: "demo", ready: true)
        let report = SetupReport(
            ready: true,
            backend: BackendCheck(name: "apple", running: true, detail: ""),
            firewall: FirewallCheck(applies: false, state: "off", detail: ""),
            keys: [],
            agents: [],
            mlx: mlxStatus
        )
        XCTAssertEqual(SetupChecklist.mlxRow(report)?.detail, "Ready. demo on 127.0.0.1:50443.")

        let ollama = LocalServerURL.parse("http://127.0.0.1:11434")
        XCTAssertEqual(ollama?.port, 11434)
        XCTAssertEqual(ollama?.kind, "ollama")
        let mlx = LocalServerURL.parse("localhost:8080")
        XCTAssertEqual(mlx?.url, "http://127.0.0.1:8080")
        XCTAssertEqual(mlx?.kind, "openai")
        XCTAssertEqual(LocalServerURL.parse("http://127.0.0.1:1234")?.kind, "lmstudio")
        XCTAssertNil(LocalServerURL.parse("https://127.0.0.1:8080"))
        XCTAssertNil(LocalServerURL.parse("http://192.168.1.2:11434"))
        XCTAssertNil(LocalServerURL.parse("http://127.0.0.1:8080/v1"))
    }

    func testSetupChecklist() throws {
        let ready = try DaemonDecoding.setup(Data(ExeatFixtures.setupReady.utf8))
        let rows = SetupChecklist.rows(ready)
        XCTAssertEqual(rows.map(\.id), ["backend", "firewall", "ollama-installed", "ollama-running", "ollama-models", "claude", "keys"])
        XCTAssertTrue(rows.allSatisfy { $0.status == .ok && $0.fix == nil })
        XCTAssertEqual(rows.first { $0.id == "claude" }?.detail, "Claude: signed in with your subscription")
        XCTAssertEqual(rows.first { $0.id == "keys" }?.detail, "OpenAI key on this Mac, never in the sandbox")
        XCTAssertEqual(rows.first { $0.id == "ollama-models" }?.detail, "2 models available")
        XCTAssertFalse(rows.map(\.detail).joined().contains("sk-"))

        let problems = try DaemonDecoding.setup(Data(ExeatFixtures.setupProblems.utf8))
        let bad = SetupChecklist.rows(problems)
        XCTAssertEqual(bad[0].fix, .run(arguments: ["container", "system", "start"], label: "Start", display: "container system start"))
        XCTAssertEqual(bad[1].status, .problem)
        XCTAssertEqual(bad[1].fix, .copy(command: "sudo exeat setup-firewall"))
        let claude = bad.first { $0.id == "claude" }
        XCTAssertEqual(claude?.status, .problem)
        XCTAssertEqual(claude?.fix, .signIn(command: "exeat login claude", alternativePath: "~/.exeat/secrets.env"))
        XCTAssertTrue(claude?.detail.contains("never in the sandbox") ?? false)
        let ollama = bad.first { $0.id == "ollama-installed" }
        XCTAssertEqual(ollama?.status, .warning)
        XCTAssertEqual(ollama?.fix, .openURL(url: "https://ollama.com/download", label: "Download Ollama"))
        // Claude's sign-in row already says what to do: the keys row is a note.
        let keys = bad.first { $0.id == "keys" }
        XCTAssertEqual(keys?.status, .neutral)
        XCTAssertEqual(keys?.detail, "No API keys. Optional if you sign in with Claude; a local Ollama model needs none.")
        XCTAssertNil(keys?.fix)

        let docker = SetupReport(
            ready: false,
            backend: BackendCheck(name: "docker", running: false, detail: "", fix: "open -a Docker"),
            firewall: FirewallCheck(applies: false, state: "not_needed", detail: ""),
            keys: [KeyCheck(provider: "Anthropic", env: "ANTHROPIC_API_KEY", configured: true, inPolicy: true)],
            agents: []
        )
        let dockerRows = SetupChecklist.rows(docker)
        XCTAssertEqual(dockerRows.map(\.id), ["backend", "keys"], "no firewall row on Docker, no Claude row without auth info")
        XCTAssertEqual(dockerRows[0].fix, .openApp(name: "Docker", label: "Open Docker"))
        XCTAssertEqual(dockerRows[1].detail, "Anthropic key on this Mac, never in the sandbox")
    }
}

final class LaunchOptionsTests: XCTestCase {
    func testEnvironmentSwitches() {
        let none = LaunchOptions(environment: [:])
        XCTAssertEqual(none, LaunchOptions())
        XCTAssertEqual(none.socketPath(saved: "", home: "/Users/me"), "/Users/me/.exeat/exeat.sock")
        XCTAssertEqual(none.socketPath(saved: "/tmp/saved.sock", home: "/Users/me"), "/tmp/saved.sock")

        let live = LaunchOptions(environment: [
            "EXEAT_SOCKET": " /tmp/e2e/exeat.sock ",
            "EXEAT_DEBUG_WINDOW": "1",
        ])
        XCTAssertEqual(live.socketOverride, "/tmp/e2e/exeat.sock")
        XCTAssertTrue(live.debugWindow)
        XCTAssertNil(live.mockState)
        XCTAssertEqual(
            live.socketPath(saved: "/tmp/saved.sock", home: "/Users/me"),
            "/tmp/e2e/exeat.sock",
            "the override wins over the saved setting"
        )

        XCTAssertNil(LaunchOptions(environment: ["EXEAT_SOCKET": ""]).socketOverride)
        for on in ["1", "true", "YES", "On"] {
            XCTAssertTrue(LaunchOptions(environment: ["EXEAT_DEBUG_WINDOW": on]).debugWindow, on)
        }
        for off in ["0", "", "no", "debug"] {
            XCTAssertFalse(LaunchOptions(environment: ["EXEAT_DEBUG_WINDOW": off]).debugWindow, off)
        }
        XCTAssertEqual(LaunchOptions(environment: ["EXEAT_MOCK": "today"]).mockState, .today)
        XCTAssertEqual(LaunchOptions(environment: ["EXEAT_MOCK": "1"]).mockState, .needsApproval)
        XCTAssertNil(LaunchOptions(environment: ["EXEAT_MOCK": ""]).mockState)
        XCTAssertEqual(LaunchOptions.debugWindowTitle, "exeat (debug)")
    }
}
