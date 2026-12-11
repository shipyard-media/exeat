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

    // MARK: - Fixtures for the redesigned popover

    /// The clock every preview and snapshot is drawn at.
    public static let now = ExeatDate.parse("2026-12-10T17:30:00Z") ?? Date(timeIntervalSince1970: 1_797_010_200)

    public static let healthApple = """
    {"ok":true,"name":"exeat","session":"ses_4821","proxy":"http://192.168.66.1:35805","audit":"/Users/me/.exeat/audit.jsonl","policy":"/Users/me/.exeat/policies/claude.yaml","socket":"/Users/me/.exeat/exeat.sock","backend":"apple","warnings":[]}
    """

    /// Claude signed in with the subscription; an OpenAI key for Codex.
    public static let setupReady = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"pf blocks every route out of the sandbox bridge bridge100 except the proxy"},"keys":[{"provider":"Claude subscription","env":"CLAUDE_CODE_OAUTH_TOKEN","secret":"claude-subscription","hosts":["api.anthropic.com"],"configured":true,"in_policy":true,"kind":"claude-subscription"},{"provider":"Anthropic","env":"ANTHROPIC_API_KEY","secret":"anthropic","hosts":["api.anthropic.com"],"configured":false,"in_policy":true,"kind":"api-key"},{"provider":"OpenAI","env":"OPENAI_API_KEY","hosts":[],"configured":true,"in_policy":false,"kind":"api-key"}],"agents":[{"name":"claude","description":"Claude Code CLI","image":"exeat-claude:local","available":true,"auth":"subscription","auth_detail":"Claude: signed in with your subscription"},{"name":"codex","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/codex.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/codex.yaml"},{"name":"grok","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/grok.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/grok.yaml"},{"name":"ollama","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/ollama.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/ollama.yaml"}],"policy":"/Users/me/.exeat/policies/claude.yaml","ollama":{"installed":true,"install_path":"/Applications/Ollama.app","running":true,"version":"0.14.2","models":[{"name":"llama3.2:latest","size":2019393189,"parameter_size":"3.2B","family":"llama"},{"name":"qwen3-coder:30b","size":18556701140,"parameter_size":"30.5B","family":"qwen3moe"}],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"harnesses":[{"name":"codex","title":"Codex","image":"exeat-codex:local","image_present":true},{"name":"claude","title":"Claude Code","image":"exeat-claude:local","image_present":true},{"name":"grok","title":"Grok Build","image":"exeat-grok:local","image_present":false}]},"warnings":[]}
    """

    /// `GET /v1/ollama` with two models.
    public static let ollamaStatus = """
    {"installed":true,"install_path":"/Applications/Ollama.app","running":true,"version":"0.14.2","models":[{"name":"llama3.2:latest","size":2019393189,"parameter_size":"3.2B","family":"llama"},{"name":"qwen3-coder:30b","size":18556701140,"parameter_size":"30.5B","family":"qwen3moe"}],"endpoint":"http://127.0.0.1:11434","policy_allows":true}
    """

    /// Everything ready except that Claude is not signed in.
    public static let setupOllamaMissing = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"pf blocks every route out of the sandbox bridge bridge100 except the proxy"},"keys":[{"provider":"Claude subscription","env":"CLAUDE_CODE_OAUTH_TOKEN","secret":"claude-subscription","hosts":["api.anthropic.com"],"configured":true,"in_policy":true,"kind":"claude-subscription"},{"provider":"Anthropic","env":"ANTHROPIC_API_KEY","secret":"anthropic","hosts":["api.anthropic.com"],"configured":false,"in_policy":true,"kind":"api-key"},{"provider":"OpenAI","env":"OPENAI_API_KEY","hosts":[],"configured":true,"in_policy":false,"kind":"api-key"}],"agents":[{"name":"claude","description":"Claude Code CLI","image":"exeat-claude:local","available":true,"auth":"subscription","auth_detail":"Claude: signed in with your subscription"},{"name":"codex","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/codex.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/codex.yaml"},{"name":"grok","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/grok.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/grok.yaml"},{"name":"ollama","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/ollama.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/ollama.yaml"}],"policy":"/Users/me/.exeat/policies/claude.yaml","ollama":{"installed":false,"running":false,"models":[],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"error":"nothing answers on 127.0.0.1:11434","harnesses":[]},"warnings":[]}
    """

    public static let setupOllamaNoModels = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"pf blocks every route out of the sandbox bridge bridge100 except the proxy"},"keys":[{"provider":"Claude subscription","env":"CLAUDE_CODE_OAUTH_TOKEN","secret":"claude-subscription","hosts":["api.anthropic.com"],"configured":true,"in_policy":true,"kind":"claude-subscription"},{"provider":"Anthropic","env":"ANTHROPIC_API_KEY","secret":"anthropic","hosts":["api.anthropic.com"],"configured":false,"in_policy":true,"kind":"api-key"},{"provider":"OpenAI","env":"OPENAI_API_KEY","hosts":[],"configured":true,"in_policy":false,"kind":"api-key"}],"agents":[{"name":"claude","description":"Claude Code CLI","image":"exeat-claude:local","available":true,"auth":"subscription","auth_detail":"Claude: signed in with your subscription"},{"name":"codex","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/codex.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/codex.yaml"},{"name":"grok","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/grok.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/grok.yaml"},{"name":"ollama","description":"","image":"","available":false,"policy":"/Users/me/.exeat/policies/ollama.yaml","fix":"exeat daemon --policy /Users/me/.exeat/policies/ollama.yaml"}],"policy":"/Users/me/.exeat/policies/claude.yaml","ollama":{"installed":true,"install_path":"/opt/homebrew/bin/ollama","running":true,"version":"0.14.2","models":[],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"harnesses":[{"name":"codex","title":"Codex","image":"exeat-codex:local","image_present":true},{"name":"claude","title":"Claude Code","image":"exeat-claude:local","image_present":true},{"name":"grok","title":"Grok Build","image":"exeat-grok:local","image_present":false}]},"warnings":[]}
    """

    public static let setupSignedOut = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"pf blocks every route out of the sandbox bridge bridge100 except the proxy"},"keys":[{"provider":"Claude subscription","env":"CLAUDE_CODE_OAUTH_TOKEN","secret":"claude-subscription","hosts":["api.anthropic.com"],"configured":false,"in_policy":true,"kind":"claude-subscription"},{"provider":"Anthropic","env":"ANTHROPIC_API_KEY","secret":"anthropic","hosts":["api.anthropic.com"],"configured":false,"in_policy":true,"kind":"api-key"}],"agents":[{"name":"claude","description":"Claude Code CLI","image":"exeat-claude:local","available":true,"auth":"none","auth_detail":"Claude: not signed in. Run `exeat login claude`, or add an API key to ~/.exeat/secrets.env."},{"name":"codex","available":false},{"name":"ollama","available":false}],"policy":"/Users/me/.exeat/policies/claude.yaml","ollama":{"installed":true,"install_path":"/Applications/Ollama.app","running":false,"models":[],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"error":"nothing answers on 127.0.0.1:11434","harnesses":[]},"warnings":[]}
    """

    public static let setupProblems = """
    {"ready":false,"backend":{"name":"apple","running":false,"detail":"Apple container is not running","fix":"container system start"},"firewall":{"applies":true,"state":"stale","detail":"the sandbox bridge is now bridge101, but the firewall protects bridge100. Run `sudo exeat setup-firewall`.","fix":"sudo exeat setup-firewall"},"keys":[],"agents":[{"name":"claude","description":"Claude Code CLI","image":"exeat-claude:local","available":true,"auth":"none","auth_detail":"Claude: not signed in. Run `exeat login claude`, or add an API key to ~/.exeat/secrets.env."},{"name":"codex","available":false},{"name":"ollama","available":false}],"policy":"/Users/me/.exeat/policies/claude.yaml","ollama":{"installed":false,"running":false,"models":[],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"error":"nothing answers on 127.0.0.1:11434","harnesses":[]},"warnings":["the sandbox bridge is now bridge101, but the firewall protects bridge100."]}
    """

    public static let sessionsRunning = """
    {"sessions":[{"id":"sbx_7f3a","container_id":"exeat-sbx_7f3a","status":"running","log_path":"/Users/me/.exeat/sbx_7f3a.log","agent":"claude","started":"2026-12-10T17:12:03Z","project":"/Users/me/code/weather-app","backend":"apple","last_line":"Running swift test: 18 of 24 passed"},{"id":"sbx_91c0","container_id":"exeat-sbx_91c0","status":"running","log_path":"/Users/me/.exeat/sbx_91c0.log","agent":"codex","model":"qwen3-coder:30b","ollama":true,"started":"2026-12-10T17:24:40Z","project":"/Users/me/code/billing-api","backend":"apple","last_line":"Editing Sources/Billing/WebhookHandler.swift"}]}
    """

    /// Two runs today that overlapped by half an hour: 2h summed, 1h 30m of wall clock.
    public static let sessionsFinished = """
    {"sessions":[{"id":"sbx_2b10","container_id":"exeat-sbx_2b10","status":"exited","exit_code":0,"log_path":"/Users/me/.exeat/sbx_2b10.log","agent":"claude","started":"2026-12-10T14:00:00Z","project":"/Users/me/code/weather-app","backend":"apple"},{"id":"sbx_2c44","container_id":"exeat-sbx_2c44","status":"exited","exit_code":0,"log_path":"/Users/me/.exeat/sbx_2c44.log","agent":"codex","started":"2026-12-10T14:30:00Z","project":"/Users/me/code/billing-api","backend":"apple"}]}
    """

    public static let approvalsPush = """
    {"approvals":[{"id":"ap_7d21","session_id":"ses_4821","sandbox_id":"sbx_7f3a","label":"git push","detail":"POST /me/weather-app.git/git-receive-pack host=github.com","created":"2026-12-10T17:28:00Z","state":"pending","host":"github.com","expires":"2026-12-10T17:38:00Z","push":{"remote":"origin","remote_url":"https://github.com/me/weather-app.git","branch":"main","refs":["refs/heads/main"],"commit_count":3,"commits":[{"sha":"9f3c2a17be04c1d2a8e5f6071b2c3d4e5f607182","subject":"Retry forecast requests on a 503"},{"sha":"41ab9e0c7d6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b","subject":"Cache the last good forecast for an hour"},{"sha":"c07e11aa22bb33cc44dd55ee66ff778899001122","subject":"Test the retry limit"}],"files_changed":4,"files":["Sources/Forecast/Client.swift","Sources/Forecast/Cache.swift","Tests/ForecastTests/RetryTests.swift","README.md"],"new_branch":false,"delete":false,"forced":false}}]}
    """

    public static let decisionsLive = """
    {"decisions":[
    {"ts":"2026-12-10T17:12:03.000Z","session":"ses_4821","sandbox":"sbx_7f3a","decision":"start","reason":"started claude in weather-app","command":"claude","channel":"session"},
    {"ts":"2026-12-10T17:12:09.120Z","session":"ses_4821","sandbox":"sbx_7f3a","decision":"allow","host":"api.anthropic.com","method":"POST","path":"/v1/messages","reason":"credential injected","secret_injected":true,"credential":"claude-subscription","secret":"claude-subscription","channel":"proxy"},
    {"ts":"2026-12-10T17:14:30.400Z","session":"ses_4821","sandbox":"sbx_7f3a","decision":"allow","host":"registry.npmjs.org","method":"GET","path":"/undici","reason":"forwarded","channel":"proxy"},
    {"ts":"2026-12-10T17:19:51.000Z","session":"ses_4821","sandbox":"sbx_7f3a","decision":"deny","host":"pastebin.com","method":"CONNECT","reason":"pastebin.com is not on the allow list","channel":"proxy"},
    {"ts":"2026-12-10T17:21:02.000Z","session":"ses_4821","sandbox":"sbx_7f3a","decision":"deny","host":"telemetry.example.net","reason":"DNS lookup refused","channel":"dns"},
    {"ts":"2026-12-10T17:23:05.000Z","session":"ses_4821","sandbox":"sbx_7f3a","decision":"tamper","path":".git/hooks/post-checkout","reason":"removed .git/hooks/post-checkout, a hook the sandbox added","command":"claude","channel":"gitguard"},
    {"ts":"2026-12-10T17:24:40.000Z","session":"ses_4821","sandbox":"sbx_91c0","decision":"start","reason":"started codex with qwen3-coder:30b (local) in billing-api","command":"codex","channel":"session"},
    {"ts":"2026-12-10T17:26:12.000Z","session":"ses_4821","sandbox":"sbx_91c0","decision":"allow","host":"127.0.0.1","method":"POST","path":"/v1/chat/completions","reason":"forwarded","channel":"proxy"},
    {"ts":"2026-12-10T17:28:00.000Z","session":"ses_4821","sandbox":"sbx_7f3a","decision":"ask","host":"github.com","method":"POST","path":"/me/weather-app.git/git-receive-pack","reason":"policy asks before contacting github.com","approval_id":"ap_7d21","command":"git push","channel":"proxy"}
    ]}
    """

    public static let decisionsFinished = """
    {"decisions":[
    {"ts":"2026-12-10T14:00:00.000Z","session":"ses_4821","sandbox":"sbx_2b10","decision":"start","reason":"started claude in weather-app","command":"claude","channel":"session"},
    {"ts":"2026-12-10T14:30:00.000Z","session":"ses_4821","sandbox":"sbx_2c44","decision":"start","reason":"started codex in billing-api","command":"codex","channel":"session"},
    {"ts":"2026-12-10T14:40:00.000Z","session":"ses_4821","sandbox":"sbx_2b10","decision":"approve","host":"github.com","reason":"human approved","approval_id":"ap_1100","command":"git push","channel":"approval"},
    {"ts":"2026-12-10T15:00:00.000Z","session":"ses_4821","sandbox":"sbx_2b10","decision":"exit","reason":"claude exited with code 0","command":"claude","channel":"session"},
    {"ts":"2026-12-10T15:30:00.000Z","session":"ses_4821","sandbox":"sbx_2c44","decision":"exit","reason":"codex exited with code 0","command":"codex","channel":"session"}
    ]}
    """

    public static let statsLive = """
    {"since":"2026-12-10T08:00:00Z","totals":{"allowed":212,"blocked":9,"keys_injected":180,"pending_approvals":1,"pushes_approved":2,"pushes_denied":1,"approvals_approved":2,"approvals_denied":1,"sessions":2,"seconds_running":6120,"active_seconds":4500,"git_tamper":1},"by_session":{"sbx_7f3a":{"allowed":131,"blocked":7,"keys_injected":109,"pending_approvals":1,"sessions":1,"seconds_running":1077,"git_tamper":1},"sbx_91c0":{"allowed":18,"blocked":0,"keys_injected":16,"sessions":1,"seconds_running":320}}}
    """

    public static let statsFinished = """
    {"since":"2026-12-10T08:00:00Z","totals":{"allowed":486,"blocked":14,"keys_injected":401,"pending_approvals":0,"pushes_approved":3,"pushes_denied":1,"approvals_approved":3,"approvals_denied":1,"sessions":2,"seconds_running":7200,"active_seconds":5400},"by_session":{"sbx_2b10":{"sessions":1,"seconds_running":3600},"sbx_2c44":{"sessions":1,"seconds_running":3600}}}
    """

    public static let statsEmpty = """
    {"since":"2026-12-10T08:00:00Z","totals":{},"by_session":{}}
    """

    /// A custom server on 8080, with MLX installed and not running.
    public static let setupLocalServer = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"pf blocks every route out of the sandbox bridge bridge100 except the proxy"},"keys":[],"agents":[{"name":"codex","available":true},{"name":"claude","available":true,"auth":"none"},{"name":"grok","available":true}],"policy":"/Users/me/.exeat/policies/codex.yaml","ollama":{"installed":true,"running":true,"version":"0.14.2","models":[{"name":"llama3.2:latest","size":2019393189,"tools":true}],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"harnesses":[{"name":"codex","title":"Codex","image":"exeat-codex:local","image_present":true},{"name":"claude","title":"Claude Code","image":"exeat-claude:local","image_present":true},{"name":"grok","title":"Grok Build","image":"exeat-grok:local","image_present":true}]},"local_server":{"url":"http://127.0.0.1:8080","port":8080,"kind":"openai","explicit":true,"running":true,"claude_supported":false,"codex_provider":"chat","models":[{"name":"mlx-community/Llama-3.2-3B-Instruct-4bit"},{"name":"mistral","tools":false,"tool_warning":"mistral likely cannot call tools, so it cannot work as a coding agent."}]},"mlx":{"installed":true,"running":false,"invoke":"/opt/homebrew/bin/mlx_lm.server","curated":[{"id":"mlx-community/Llama-3.2-3B-Instruct-4bit","note":"Llama 3.2 3B Instruct, tool-capable"}],"keep":false,"log_tail":[]},"warnings":[]}
    """

    /// mlx-lm is not installed. The hint names the install commands.
    public static let setupMlxMissing = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"active"},"keys":[],"agents":[{"name":"codex","available":true}],"ollama":{"installed":true,"running":true,"models":[{"name":"llama3.2:latest","size":2019393189,"tools":true}],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"harnesses":[{"name":"codex","title":"Codex","image":"exeat-codex:local","image_present":true}]},"mlx":{"installed":false,"running":false,"install_hint":"mlx-lm is not installed. Install it with one of:\\n  pip install mlx-lm\\n  uv tool install mlx-lm\\nexeat will not install it for you.","curated":[{"id":"mlx-community/Llama-3.2-3B-Instruct-4bit","note":"Llama 3.2 3B"}],"keep":false,"log_tail":[]},"warnings":[]}
    """

    /// MLX is downloading a model. The progress line is what the server printed.
    public static let setupMlxRunning = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"active"},"keys":[],"agents":[{"name":"grok","available":true},{"name":"codex","available":true}],"ollama":{"installed":true,"running":false,"models":[],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"harnesses":[{"name":"grok","title":"Grok Build","image":"exeat-grok:local","image_present":true}]},"local_server":{"url":"http://127.0.0.1:8080","port":8080,"kind":"openai","explicit":true,"running":true,"claude_supported":false,"codex_provider":"responses","capabilities":{"messages":false,"responses":false,"chat":true},"models":[{"name":"mlx-community/Llama-3.2-3B-Instruct-4bit"}]},"mlx":{"installed":true,"running":true,"ready":true,"invoke":"python3 -m mlx_lm.server","port":8080,"model":"mlx-community/Llama-3.2-3B-Instruct-4bit","log_tail":[],"curated":[],"keep":false},"warnings":[]}
    """

    /// The selected local model is one that cannot call tools.
    public static let setupToolWarning = """
    {"ready":true,"backend":{"name":"apple","running":true,"detail":"Apple container is running"},"firewall":{"applies":true,"state":"active","detail":"active"},"keys":[],"agents":[{"name":"codex","available":true}],"ollama":{"installed":true,"running":true,"models":[{"name":"mistral:latest","size":4100000000,"tools":false,"tool_warning":"mistral:latest likely cannot call tools, so it cannot work as a coding agent."},{"name":"llama3.2:latest","size":2019393189,"tools":true}],"endpoint":"http://127.0.0.1:11434","policy_allows":true,"harnesses":[{"name":"codex","title":"Codex","image":"exeat-codex:local","image_present":true}]},"warnings":[]}
    """

    /// The screens the popover can be in, for previews and snapshots.
    public enum PreviewState: String, CaseIterable {
        case firstRun = "first-run"
        /// First run, Ollama not installed.
        case ollamaMissing = "ollama-missing"
        /// First run, Ollama running with no models.
        case ollamaNoModels = "ollama-no-models"
        /// A model that likely cannot call tools.
        case toolWarning = "tool-warning"
        /// A custom OpenAI-compatible server, with MLX installed.
        case localServer = "local-server"
        /// mlx-lm is not installed.
        case mlxMissing = "mlx-missing"
        /// MLX is downloading a model.
        case mlxRunning = "mlx-running"
        /// First run with Claude not signed in: "Sign in with Claude".
        case signedOut = "signed-out"
        case setupProblems = "setup-problems"
        case running
        case needsApproval = "needs-approval"
        case today
        case disconnected
    }

    private static func decode<T>(_ json: String, _ decode: (Data) throws -> T) -> T? {
        try? decode(Data(json.utf8))
    }

    public static func snapshot(_ state: PreviewState) -> AppSnapshot {
        let health = decode(healthApple, DaemonDecoding.health)
        let ready = decode(setupReady, DaemonDecoding.setup)
        switch state {
        case .firstRun:
            return AppSnapshot(
                connected: true, health: health, setup: ready,
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .ollamaMissing:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupOllamaMissing, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .ollamaNoModels:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupOllamaNoModels, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .toolWarning:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupToolWarning, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .localServer:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupLocalServer, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .mlxMissing:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupMlxMissing, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .mlxRunning:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupMlxRunning, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .signedOut:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupSignedOut, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .setupProblems:
            return AppSnapshot(
                connected: true, health: health,
                setup: decode(setupProblems, DaemonDecoding.setup),
                stats: decode(statsEmpty, DaemonDecoding.stats)
            )
        case .running:
            return AppSnapshot(
                connected: true, health: health, setup: ready,
                sessions: (decode(sessionsRunning, DaemonDecoding.sessions) ?? []),
                decisions: Array((decode(decisionsLive, DaemonDecoding.decisions) ?? []).dropLast()),
                stats: decode(statsLive, DaemonDecoding.stats).map { stats in
                    var stats = stats
                    stats.totals.pendingApprovals = 0
                    return stats
                }
            )
        case .needsApproval:
            return AppSnapshot(
                connected: true, health: health, setup: ready,
                sessions: (decode(sessionsRunning, DaemonDecoding.sessions) ?? []),
                approvals: (decode(approvalsPush, DaemonDecoding.approvals) ?? []),
                decisions: (decode(decisionsLive, DaemonDecoding.decisions) ?? []),
                stats: decode(statsLive, DaemonDecoding.stats)
            )
        case .today:
            return AppSnapshot(
                connected: true, health: health, setup: ready,
                sessions: (decode(sessionsFinished, DaemonDecoding.sessions) ?? []),
                decisions: (decode(decisionsFinished, DaemonDecoding.decisions) ?? []),
                stats: decode(statsFinished, DaemonDecoding.stats)
            )
        case .disconnected:
            return .disconnected
        }
    }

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
