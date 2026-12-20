//! Timezone names forwarded into sandbox containers.
//!
//! A run may name `tz` (or `TZ`). Otherwise the daemon uses the host `TZ`
//! when it is a clean name, then the IANA zone from `/etc/localtime` or
//! `/etc/timezone`. A missing host zone is left unset rather than guessed.

use std::path::Path;

const MAX_TZ_LEN: usize = 128;

/// A timezone name safe to put in the sandbox environment.
///
/// Control characters, NUL, newlines, absolute paths, and `..` are refused
/// so a request cannot smuggle a second env line or a filesystem path.
pub fn validate_tz(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("timezone contains a control character".into());
    }
    let tz = raw.trim();
    if tz.is_empty() {
        return Err("timezone is empty".into());
    }
    if tz.len() > MAX_TZ_LEN {
        return Err("timezone is too long".into());
    }
    if tz.contains("..") || tz.contains('\\') || tz.starts_with('/') {
        return Err("timezone is not a valid name".into());
    }
    let body = tz.strip_prefix(':').unwrap_or(tz);
    if body.is_empty()
        || body.split('/').any(|part| part.is_empty())
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+' | '.'))
    {
        return Err(format!(
            "'{tz}' is not a timezone name such as America/Los_Angeles"
        ));
    }
    Ok(tz.to_string())
}

/// IANA name from a `/etc/localtime` symlink target, if it sits under
/// `zoneinfo/`.
pub fn timezone_from_localtime_target(target: &str) -> Option<String> {
    let normalized = target.replace('\\', "/");
    let (_, zone) = normalized.rsplit_once("zoneinfo/")?;
    validate_tz(zone).ok()
}

/// First line of `/etc/timezone`, when it is a clean name.
pub fn timezone_from_etc_timezone(contents: &str) -> Option<String> {
    let line = contents.lines().next().unwrap_or("").trim();
    validate_tz(line).ok()
}

/// Host local timezone: `TZ` if it is a clean name, else the system zone.
pub fn host_timezone() -> Option<String> {
    host_timezone_from(
        std::env::var("TZ").ok().as_deref(),
        read_localtime_target().as_deref(),
        std::fs::read_to_string("/etc/timezone").ok().as_deref(),
    )
}

fn read_localtime_target() -> Option<String> {
    std::fs::read_link("/etc/localtime")
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
}

/// Same resolution as [`host_timezone`], with the inputs supplied. Used by
/// tests so they do not have to rewrite the process environment.
pub fn host_timezone_from(
    tz_env: Option<&str>,
    localtime_target: Option<&str>,
    etc_timezone: Option<&str>,
) -> Option<String> {
    if let Some(tz) = tz_env {
        if let Ok(clean) = validate_tz(tz) {
            return Some(clean);
        }
    }
    if let Some(target) = localtime_target {
        if let Some(zone) = timezone_from_localtime_target(target) {
            return Some(zone);
        }
        // A relative target such as `America/Los_Angeles` is already a name.
        if Path::new(target).is_relative() {
            if let Ok(zone) = validate_tz(target) {
                return Some(zone);
            }
        }
    }
    etc_timezone.and_then(timezone_from_etc_timezone)
}

/// Request `tz` if present, otherwise the host zone. Invalid request values
/// are errors; a missing host zone is `Ok(None)`.
pub fn resolve_run_timezone(requested: &str) -> Result<Option<String>, String> {
    if requested.trim().is_empty() {
        return Ok(host_timezone());
    }
    Ok(Some(validate_tz(requested)?))
}

/// True when this sandbox is running Claude Code.
pub fn is_claude_run(agent: &str, command: &[String]) -> bool {
    if matches!(agent, "claude" | "claude-code") {
        return true;
    }
    command
        .first()
        .map(|cmd| cmd.rsplit('/').next().unwrap_or(cmd) == "claude")
        .unwrap_or(false)
}

/// Set `key` in a sandbox env list, replacing an earlier value.
pub fn set_env(env: &mut Vec<(String, String)>, key: &str, value: String) {
    if let Some(slot) = env.iter_mut().find(|(name, _)| name == key) {
        slot.1 = value;
    } else {
        env.push((key.to_string(), value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_iana_names_pass() {
        for name in [
            "UTC",
            "America/Los_Angeles",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+8",
            "Etc/GMT-5",
            ":America/New_York",
        ] {
            assert_eq!(validate_tz(name).unwrap(), name);
        }
        assert_eq!(validate_tz("  UTC  ").unwrap(), "UTC");
    }

    #[test]
    fn unsafe_timezone_names_are_rejected() {
        for bad in [
            "",
            "   ",
            "America/Los_Angeles\n",
            "America/Los_Angeles\rUTC",
            "UTC\0",
            "../etc/passwd",
            "America/../UTC",
            "/etc/localtime",
            "America\\Los_Angeles",
            "America/Los Angeles",
            "TZ=UTC",
        ] {
            assert!(validate_tz(bad).is_err(), "{bad:?}");
        }
        assert!(validate_tz(&"A".repeat(MAX_TZ_LEN + 1)).is_err());
    }

    #[test]
    fn host_zone_prefers_tz_then_localtime_then_etc_timezone() {
        assert_eq!(
            host_timezone_from(
                Some("America/Los_Angeles"),
                Some("/usr/share/zoneinfo/UTC"),
                Some("Europe/Paris\n"),
            )
            .as_deref(),
            Some("America/Los_Angeles")
        );
        assert_eq!(
            host_timezone_from(
                Some("not a zone\n"),
                Some("/var/db/timezone/zoneinfo/America/Los_Angeles"),
                Some("Europe/Paris\n"),
            )
            .as_deref(),
            Some("America/Los_Angeles")
        );
        assert_eq!(
            host_timezone_from(
                None,
                Some("../usr/share/zoneinfo/Etc/UTC"),
                Some("Europe/Paris\n")
            )
            .as_deref(),
            Some("Etc/UTC")
        );
        assert_eq!(
            host_timezone_from(None, None, Some("Europe/Paris\n")).as_deref(),
            Some("Europe/Paris")
        );
        assert_eq!(host_timezone_from(None, None, None), None);
        assert_eq!(
            host_timezone_from(Some("UTC\nINJECT=1"), Some("/no/such"), Some("also bad\n")),
            None
        );
    }

    #[test]
    fn request_timezone_wins_and_invalid_request_is_an_error() {
        assert_eq!(
            resolve_run_timezone("America/Los_Angeles")
                .unwrap()
                .as_deref(),
            Some("America/Los_Angeles")
        );
        assert!(resolve_run_timezone("America/Los_Angeles\n").is_err());
        assert!(resolve_run_timezone("../UTC").is_err());
        // Empty request falls back; the host may or may not have a zone.
        let fallback = resolve_run_timezone("").unwrap();
        if let Some(zone) = fallback {
            assert!(validate_tz(&zone).is_ok(), "{zone}");
        }
    }

    #[test]
    fn claude_runs_are_detected_by_agent_or_program() {
        assert!(is_claude_run("claude", &["claude".into()]));
        assert!(is_claude_run("claude-code", &[]));
        assert!(is_claude_run("", &["/usr/bin/claude".into()]));
        assert!(!is_claude_run("codex", &["codex".into()]));
        assert!(!is_claude_run("grok", &["grok".into()]));
    }
}
