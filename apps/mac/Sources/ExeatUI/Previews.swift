import ExeatClient
import SwiftUI

// One preview per screen, all drawn from ExeatFixtures at ExeatFixtures.now.

#Preview("First run") {
    PopoverPreview(.firstRun)
}

#Preview("First run, Ollama selected") {
    PopoverPreview(
        .firstRun,
        form: StartRunForm(projectPath: "/Users/me/code/notes", agent: .ollama, model: "llama3.1", task: "Summarise the open TODOs")
    )
}

#Preview("Start another, over running agents") {
    PopoverPreview(.running, startExpanded: true, form: StartRunForm(projectPath: "/Users/me/code/billing-api", agent: .codex))
}

#Preview("First run, filled in") {
    PopoverPreview(
        .firstRun,
        startExpanded: true,
        form: StartRunForm(
            projectPath: "/Users/me/code/weather-app",
            agent: .claude,
            task: "Fix the failing forecast tests"
        )
    )
}

#Preview("First run, Claude not signed in") {
    PopoverPreview(.signedOut, form: StartRunForm(projectPath: "/Users/me/code/weather-app", agent: .claude, task: "Fix the failing tests"))
}

#Preview("Setup problems") {
    PopoverPreview(.setupProblems)
}

#Preview("Running with feed") {
    PopoverPreview(.running)
}

#Preview("Needs approval") {
    PopoverPreview(.needsApproval)
}

#Preview("Today summary") {
    PopoverPreview(.today)
}

#Preview("Daemon not running") {
    PopoverPreview(.disconnected)
}

#Preview("Approval card") {
    let snapshot = ExeatFixtures.snapshot(.needsApproval)
    return ApprovalCardView(
        approval: snapshot.pending[0],
        agent: "claude",
        hasShortcuts: true,
        actions: .preview
    )
    .padding()
    .frame(width: Theme.popoverWidth)
    .environment(\.exeatFixedNow, ExeatFixtures.now)
}
