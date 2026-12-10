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
            ("session", "start") => self.sessions += 1,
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
