//! `GET /v1/stats`: counts of what exeat did, read from the audit log.

use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use chrono::{DateTime, Local, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    /// Requests the proxy let through.
    pub allowed: u64,
    /// Requests, lookups, and connections that were refused. Approval
    /// denials are counted in `pushes_denied` / `approvals_denied` instead.
    pub blocked: u64,
    /// Requests where a real key was swapped in on the host side.
    pub keys_injected: u64,
    pub pending_approvals: u64,
    pub pushes_approved: u64,
    pub pushes_denied: u64,
    pub approvals_approved: u64,
    /// Denied or expired asks.
    pub approvals_denied: u64,
    /// Sandboxes started.
    pub sessions: u64,
    /// Time sandboxes ran at or after `since`, in seconds. A sandbox still
    /// running counts up to now; one that started before `since` counts
    /// from `since`.
    pub seconds_running: u64,
    /// Times the git guard put back a hook, `.git/config`, or `.git`.
    pub git_tamper: u64,
    /// Sandboxes started without an agent (`exeat run --image … -- cmd`).
    /// Included in `sessions`.
    pub plain_sessions: u64,
    /// Wall-clock time at least one sandbox was running, at or after
    /// `since`: overlapping runs count once. Set on `totals` only;
    /// `seconds_running` is the plain sum.
    pub active_seconds: u64,
}

#[derive(Deserialize)]
struct Line<'a> {
    ts: &'a str,
    #[serde(default)]
    sandbox: Option<&'a str>,
    decision: &'a str,
    #[serde(default)]
    secret_injected: bool,
    #[serde(default)]
    command: Option<String>,
    channel: &'a str,
}

fn is_push(command: Option<&str>) -> bool {
    command
        .map(|c| c.to_ascii_lowercase().contains("push"))
        .unwrap_or(false)
}

impl Tally {
    fn add(&mut self, line: &Line) {
        match (line.channel, line.decision) {
            ("session", "start") => {
                self.sessions += 1;
                if line.command.as_deref().unwrap_or("").is_empty() {
                    self.plain_sessions += 1;
                }
            }
            ("gitguard", "tamper") => self.git_tamper += 1,
            ("gitguard", _) => {}
            ("session", _) | ("audit", _) => {}
            ("approval", "approve") => {
                self.approvals_approved += 1;
                if is_push(line.command.as_deref()) {
                    self.pushes_approved += 1;
                }
            }
            ("approval", "deny") => {
                self.approvals_denied += 1;
                if is_push(line.command.as_deref()) {
                    self.pushes_denied += 1;
                }
            }
            ("approval", _) => {}
            (_, "allow") => {
                self.allowed += 1;
                if line.secret_injected {
                    self.keys_injected += 1;
                }
            }
            (_, "deny") => self.blocked += 1,
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub since: String,
    pub totals: Tally,
    /// Keyed by sandbox id (`sbx_…`). Lines with no sandbox count only in
    /// the totals.
    pub by_session: BTreeMap<String, Tally>,
}

/// Count audit lines at or after `since`. Unparseable lines are skipped.
pub fn tally<'a>(lines: impl Iterator<Item = &'a str>, since: DateTime<Utc>) -> Stats {
    let mut stats = Stats {
        since: since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ..Stats::default()
    };
    for raw in lines {
        let Ok(line) = serde_json::from_str::<Line>(raw) else {
            continue;
        };
        let Ok(ts) = DateTime::parse_from_rfc3339(line.ts) else {
            continue;
        };
        if ts.with_timezone(&Utc) < since {
            continue;
        }
        stats.totals.add(&line);
        if let Some(sandbox) = line.sandbox.filter(|s| !s.is_empty()) {
            stats
                .by_session
                .entry(sandbox.to_string())
                .or_default()
                .add(&line);
        }
    }
    stats
}

#[derive(Deserialize)]
struct SessionLine<'a> {
    ts: &'a str,
    #[serde(default)]
    sandbox: Option<&'a str>,
    decision: &'a str,
    channel: &'a str,
}

/// Seconds of `[start, end]` that fall at or after `since`.
/// Total length of the union of `intervals`, in seconds. Overlapping and
/// nested intervals count once.
pub fn union_seconds(mut intervals: Vec<(DateTime<Utc>, DateTime<Utc>)>) -> u64 {
    intervals.retain(|(from, to)| to > from);
    intervals.sort();
    let mut total = 0i64;
    let mut current: Option<(DateTime<Utc>, DateTime<Utc>)> = None;
    for (from, to) in intervals {
        match current {
            Some((start, end)) if from <= end => current = Some((start, end.max(to))),
            Some((start, end)) => {
                total += (end - start).num_seconds();
                current = Some((from, to));
            }
            None => current = Some((from, to)),
        }
    }
    if let Some((start, end)) = current {
        total += (end - start).num_seconds();
    }
    total.max(0) as u64
}

fn overlap(start: DateTime<Utc>, end: DateTime<Utc>, since: DateTime<Utc>) -> u64 {
    let from = start.max(since);
    if end <= from {
        return 0;
    }
    (end - from).num_seconds().max(0) as u64
}

/// Add `seconds_running` from the `session` start and exit lines (all of
/// them, since a sandbox may have started before `since`), plus the
/// sandboxes running now, counted from their start to `now`. A start with
/// no exit that is not running now (the daemon stopped under it) is not
/// counted: its end is unknown.
pub fn add_running_time<'a>(
    stats: &mut Stats,
    lines: impl Iterator<Item = &'a str>,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
    running: &BTreeMap<String, DateTime<Utc>>,
) {
    let mut starts: BTreeMap<String, DateTime<Utc>> = BTreeMap::new();
    let mut intervals: Vec<(DateTime<Utc>, DateTime<Utc>)> = Vec::new();
    let mut span = |start: DateTime<Utc>, end: DateTime<Utc>| {
        let from = start.max(since);
        if end > from {
            intervals.push((from, end));
        }
        overlap(start, end, since)
    };
    let add = |stats: &mut Stats, sandbox: &str, seconds: u64| {
        if seconds == 0 {
            return;
        }
        stats.totals.seconds_running += seconds;
        stats
            .by_session
            .entry(sandbox.to_string())
            .or_default()
            .seconds_running += seconds;
    };
    for raw in lines {
        if !raw.contains("\"session\"") {
            continue;
        }
        let Ok(line) = serde_json::from_str::<SessionLine>(raw) else {
            continue;
        };
        let Some(sandbox) = line.sandbox.filter(|s| !s.is_empty()) else {
            continue;
        };
        if line.channel != "session" {
            continue;
        }
        let Ok(ts) = DateTime::parse_from_rfc3339(line.ts) else {
            continue;
        };
        let ts = ts.with_timezone(&Utc);
        match line.decision {
            "start" => {
                starts.insert(sandbox.to_string(), ts);
            }
            "exit" => {
                if let Some(start) = starts.remove(sandbox) {
                    add(stats, sandbox, span(start, ts));
                }
            }
            _ => {}
        }
    }
    for (sandbox, started) in running {
        let start = starts.remove(sandbox).unwrap_or(*started);
        add(stats, sandbox, span(start, now));
    }
    stats.totals.active_seconds = union_seconds(intervals);
}

/// `today` (local midnight, the default), or an RFC3339 time.
pub fn parse_since(value: Option<&str>, now: DateTime<Local>) -> Option<DateTime<Utc>> {
    match value.map(percent_decode) {
        None => Some(local_midnight(now)),
        Some(text) if text.is_empty() || text == "today" => Some(local_midnight(now)),
        Some(text) => DateTime::parse_from_rfc3339(&text)
            .ok()
            .map(|t| t.with_timezone(&Utc)),
    }
}

fn local_midnight(now: DateTime<Local>) -> DateTime<Utc> {
    let midnight = now.date_naive().and_hms_opt(0, 0, 0).expect("midnight");
    Local
        .from_local_datetime(&midnight)
        .earliest()
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(|| now.with_timezone(&Utc))
}

/// `%2B` → `+` and `%3A` → `:`, enough for an RFC3339 query value.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(value) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn stats_response(ctx: &Shared, request: &HttpRequest) -> HttpResponse {
    let since = crate::api::query_value(&request.target, "since");
    let Some(since) = parse_since(since, Local::now()) else {
        return json_response(
            400,
            &json!({"error": "since is `today` or an RFC3339 time"}).to_string(),
        );
    };
    let path = ctx.audit.path();
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(".1");
    let old = std::fs::read_to_string(rotated).unwrap_or_default();
    let current = std::fs::read_to_string(path).unwrap_or_default();
    let mut stats = tally(old.lines().chain(current.lines()), since);
    let running: BTreeMap<String, DateTime<Utc>> = ctx
        .sandboxes
        .lock()
        .expect("sandboxes")
        .values()
        .filter(|record| record.status == "running")
        .filter_map(|record| {
            let started = DateTime::parse_from_rfc3339(record.started.as_deref()?).ok()?;
            Some((record.id.clone(), started.with_timezone(&Utc)))
        })
        .collect();
    add_running_time(
        &mut stats,
        old.lines().chain(current.lines()),
        since,
        Utc::now(),
        &running,
    );
    for approval in ctx.broker.pending() {
        stats.totals.pending_approvals += 1;
        if let Some(sandbox) = approval.sandbox_id.as_deref() {
            stats
                .by_session
                .entry(sandbox.to_string())
                .or_default()
                .pending_approvals += 1;
        }
    }
    json_response(
        200,
        &serde_json::to_string(&stats).unwrap_or_else(|_| "{}".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_counted_by_kind_and_sandbox() {
        let lines = [
            r#"{"ts":"2026-12-09T23:00:00.000Z","session":"s","decision":"allow","reason":"old","channel":"proxy"}"#,
            r#"{"ts":"2026-12-10T08:00:00.000Z","session":"s","sandbox":"sbx_a","decision":"start","reason":"started claude","command":"claude","channel":"session"}"#,
            r#"{"ts":"2026-12-10T08:00:01.000Z","session":"s","sandbox":"sbx_a","decision":"allow","reason":"credential injected","secret_injected":true,"channel":"proxy"}"#,
            r#"{"ts":"2026-12-10T08:00:02.000Z","session":"s","sandbox":"sbx_a","decision":"allow","reason":"forwarded","channel":"proxy"}"#,
            r#"{"ts":"2026-12-10T08:00:03.000Z","session":"s","sandbox":"sbx_a","decision":"deny","reason":"not on the allow list","channel":"proxy"}"#,
            r#"{"ts":"2026-12-10T08:00:04.000Z","session":"s","decision":"deny","reason":"dns","channel":"dns"}"#,
            r#"{"ts":"2026-12-10T08:00:05.000Z","session":"s","sandbox":"sbx_a","decision":"ask","reason":"ask","command":"git push","channel":"approval"}"#,
            r#"{"ts":"2026-12-10T08:00:06.000Z","session":"s","sandbox":"sbx_a","decision":"approve","reason":"human approved","command":"git push","channel":"approval"}"#,
            r#"{"ts":"2026-12-10T08:00:07.000Z","session":"s","sandbox":"sbx_b","decision":"deny","reason":"approval expired","command":"git push","channel":"approval"}"#,
            r#"{"ts":"2026-12-10T08:00:08.000Z","session":"s","sandbox":"sbx_b","decision":"deny","reason":"human denied","command":"make deploy","channel":"approval"}"#,
            r#"{"ts":"2026-12-10T08:00:09.000Z","session":"s","sandbox":"sbx_a","decision":"exit","reason":"claude exited","channel":"session"}"#,
            "not json",
        ];
        let since = DateTime::parse_from_rfc3339("2026-12-10T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let stats = tally(lines.iter().copied(), since);
        let t = stats.totals;
        assert_eq!(t.allowed, 2);
        assert_eq!(t.keys_injected, 1);
        assert_eq!(t.blocked, 2);
        assert_eq!(t.sessions, 1);
        assert_eq!(t.pushes_approved, 1);
        assert_eq!(t.pushes_denied, 1);
        assert_eq!(t.approvals_approved, 1);
        assert_eq!(t.approvals_denied, 2);
        let a = stats.by_session["sbx_a"];
        assert_eq!((a.allowed, a.blocked, a.sessions), (2, 1, 1));
        let b = stats.by_session["sbx_b"];
        assert_eq!((b.pushes_denied, b.approvals_denied), (1, 2));
        assert_eq!(stats.since, "2026-12-10T00:00:00Z");
    }

    #[test]
    fn running_time_counts_only_what_falls_after_since() {
        let at = |text: &str| {
            DateTime::parse_from_rfc3339(text)
                .unwrap()
                .with_timezone(&Utc)
        };
        let lines = [
            // Started yesterday, exited at 00:30: 30 minutes today.
            r#"{"ts":"2026-12-09T23:00:00Z","session":"s","sandbox":"sbx_a","decision":"start","reason":"","channel":"session"}"#,
            r#"{"ts":"2026-12-10T00:30:00Z","session":"s","sandbox":"sbx_a","decision":"exit","reason":"","channel":"session"}"#,
            // 09:00 to 10:12: 72 minutes.
            r#"{"ts":"2026-12-10T09:00:00Z","session":"s","sandbox":"sbx_b","decision":"start","reason":"","channel":"session"}"#,
            r#"{"ts":"2026-12-10T09:30:00Z","session":"s","sandbox":"sbx_b","decision":"allow","reason":"","channel":"proxy"}"#,
            r#"{"ts":"2026-12-10T10:12:00Z","session":"s","sandbox":"sbx_b","decision":"exit","reason":"","channel":"session"}"#,
            // Still running since 11:00; now is 11:10: 10 minutes.
            r#"{"ts":"2026-12-10T11:00:00Z","session":"s","sandbox":"sbx_c","decision":"start","reason":"","channel":"session"}"#,
            // Started, never exited, not running: the daemon died. Not counted.
            r#"{"ts":"2026-12-10T08:00:00Z","session":"s","sandbox":"sbx_d","decision":"start","reason":"","channel":"session"}"#,
            "not json",
        ];
        let since = at("2026-12-10T00:00:00Z");
        let now = at("2026-12-10T11:10:00Z");
        let mut running = BTreeMap::new();
        running.insert("sbx_c".to_string(), at("2026-12-10T11:00:00Z"));
        // Running with no start line (an older daemon): from its record.
        running.insert("sbx_e".to_string(), at("2026-12-10T11:05:00Z"));
        let mut stats = tally(lines.iter().copied(), since);
        add_running_time(&mut stats, lines.iter().copied(), since, now, &running);
        assert_eq!(stats.by_session["sbx_a"].seconds_running, 30 * 60);
        assert_eq!(stats.by_session["sbx_b"].seconds_running, 72 * 60);
        assert_eq!(stats.by_session["sbx_c"].seconds_running, 10 * 60);
        assert_eq!(stats.by_session["sbx_e"].seconds_running, 5 * 60);
        assert_eq!(stats.by_session["sbx_d"].seconds_running, 0);
        assert_eq!(stats.totals.seconds_running, (30 + 72 + 10 + 5) * 60);
        assert_eq!(
            overlap(
                at("2026-12-09T20:00:00Z"),
                at("2026-12-09T21:00:00Z"),
                since
            ),
            0
        );
    }

    #[test]
    fn active_time_merges_overlapping_runs() {
        let t = |hm: &str| {
            DateTime::parse_from_rfc3339(&format!("2026-12-10T{hm}:00Z"))
                .unwrap()
                .with_timezone(&Utc)
        };
        // Disjoint: 1h + 30m.
        assert_eq!(
            union_seconds(vec![(t("09:00"), t("10:00")), (t("11:00"), t("11:30"))]),
            90 * 60
        );
        // Overlapping: 09:00-10:00 and 09:30-10:30 is 1h30m of wall clock.
        assert_eq!(
            union_seconds(vec![(t("09:30"), t("10:30")), (t("09:00"), t("10:00"))]),
            90 * 60
        );
        // Nested: the outer one.
        assert_eq!(
            union_seconds(vec![(t("09:00"), t("12:00")), (t("10:00"), t("10:15"))]),
            180 * 60
        );
        // Touching end to start: no gap, no double count.
        assert_eq!(
            union_seconds(vec![(t("09:00"), t("10:00")), (t("10:00"), t("10:30"))]),
            90 * 60
        );
        assert_eq!(union_seconds(vec![]), 0);
        assert_eq!(union_seconds(vec![(t("10:00"), t("09:00"))]), 0);

        let lines = [
            r#"{"ts":"2026-12-10T09:00:00Z","session":"s","sandbox":"sbx_a","decision":"start","reason":"","command":"claude","channel":"session"}"#,
            r#"{"ts":"2026-12-10T09:30:00Z","session":"s","sandbox":"sbx_b","decision":"start","reason":"","command":"codex","channel":"session"}"#,
            r#"{"ts":"2026-12-10T10:00:00Z","session":"s","sandbox":"sbx_a","decision":"exit","reason":"","channel":"session"}"#,
            r#"{"ts":"2026-12-10T10:30:00Z","session":"s","sandbox":"sbx_b","decision":"exit","reason":"","channel":"session"}"#,
            // A plain sandbox, still running from 11:00; now is 11:20.
            r#"{"ts":"2026-12-10T11:00:00Z","session":"s","sandbox":"sbx_c","decision":"start","reason":"","channel":"session"}"#,
        ];
        let since = t("00:00");
        let mut running = BTreeMap::new();
        running.insert("sbx_c".to_string(), t("11:00"));
        let mut stats = tally(lines.iter().copied(), since);
        add_running_time(
            &mut stats,
            lines.iter().copied(),
            since,
            t("11:20"),
            &running,
        );
        assert_eq!(stats.totals.sessions, 3);
        assert_eq!(stats.totals.plain_sessions, 1);
        assert_eq!(
            stats.totals.seconds_running,
            (60 + 60 + 20) * 60,
            "the plain sum"
        );
        assert_eq!(stats.totals.active_seconds, (90 + 20) * 60, "wall clock");
        assert_eq!(stats.by_session["sbx_b"].seconds_running, 60 * 60);
    }

    #[test]
    fn since_is_today_or_a_time() {
        let now = Local::now();
        let today = parse_since(None, now).unwrap();
        assert!(today <= now.with_timezone(&Utc));
        assert_eq!(parse_since(Some("today"), now), Some(today));
        assert_eq!(
            parse_since(Some("2026-12-10T08:00:00%2B01:00"), now),
            Some(
                DateTime::parse_from_rfc3339("2026-12-10T07:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc)
            )
        );
        assert_eq!(parse_since(Some("yesterday-ish"), now), None);
    }
}
