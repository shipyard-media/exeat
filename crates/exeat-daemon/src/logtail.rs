//! The latest line a sandbox printed, for the session card.
//!
//! The log is written by the sandbox, so it is untrusted text: only the
//! last few KiB are read, terminal escapes and control characters are
//! removed, known secrets are redacted, and the line is capped.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Bytes read from the end of the log.
pub const TAIL_BYTES: u64 = 4096;
/// Longest line returned, in characters, including the ellipsis.
pub const MAX_CHARS: usize = 200;

/// The last non-empty line of the log at `path`, cleaned. None when the
/// log is missing, empty, or has only blank lines.
pub fn last_line(path: &Path, secrets: &[String]) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity(TAIL_BYTES as usize);
    file.take(TAIL_BYTES).read_to_end(&mut buf).ok()?;
    last_line_of(&buf, secrets)
}

/// Pure part of [`last_line`].
pub fn last_line_of(bytes: &[u8], secrets: &[String]) -> Option<String> {
    let text = strip_ansi(&String::from_utf8_lossy(bytes));
    let line = text
        .split('\n')
        // A progress bar rewrites its line with `\r`; what follows the
        // last one is what the terminal would show.
        .map(|line| {
            line.rsplit('\r')
                .find(|part| !part.trim().is_empty())
                .unwrap_or("")
        })
        .map(|line| line.trim())
        .rfind(|line| !line.is_empty())?;
    let line = exeat_core::redact(line, secrets);
    Some(cap(&line, MAX_CHARS))
}

fn cap(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max - 1).collect();
    out.push('…');
    out
}

/// Remove ANSI/VT escape sequences (CSI `ESC [ … final`, OSC `ESC ] …
/// BEL|ESC \`, and two-byte `ESC x`) and every other control character
/// except newline and carriage return. Tabs become spaces.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => match chars.next() {
                Some('[') => {
                    // Parameters and intermediates, then one final byte.
                    for next in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    while let Some(next) = chars.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            },
            // C1 CSI.
            '\u{9b}' => {
                for next in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&next) {
                        break;
                    }
                }
            }
            '\n' | '\r' => out.push(c),
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_controls_are_removed() {
        assert_eq!(
            strip_ansi("\u{1b}[1;32mPASS\u{1b}[0m tests\u{7}"),
            "PASS tests"
        );
        assert_eq!(
            strip_ansi("\u{1b}]0;title\u{7}ok \u{1b}]8;;http://x\u{1b}\\link\u{1b}]8;;\u{1b}\\"),
            "ok link"
        );
        assert_eq!(strip_ansi("a\tb\u{0}c\u{9b}2Kd"), "a bcd");
        assert_eq!(strip_ansi("\u{1b}(Bplain"), "Bplain");
    }

    #[test]
    fn the_last_visible_line_is_cleaned_and_capped() {
        let none: Vec<String> = Vec::new();
        assert_eq!(
            last_line_of(b"first\nRunning npm test (3/24)\n\n  \n", &none).as_deref(),
            Some("Running npm test (3/24)")
        );
        assert_eq!(
            last_line_of(
                b"Downloading  10%\rDownloading  55%\rDownloading 100%\r\n",
                &none
            )
            .as_deref(),
            Some("Downloading 100%")
        );
        assert_eq!(
            last_line_of(b"\x1b[33mwarn\x1b[0m: slow test\n", &none).as_deref(),
            Some("warn: slow test")
        );
        assert_eq!(last_line_of(b"\n\n", &none), None);
        assert_eq!(last_line_of(b"", &none), None);
        let long = "x".repeat(500);
        let capped = last_line_of(long.as_bytes(), &none).unwrap();
        assert_eq!(capped.chars().count(), MAX_CHARS);
        assert!(capped.ends_with('…'));
        let keys = vec!["sk-ant-placeholder-xyz".to_string()];
        assert_eq!(
            last_line_of(b"using key sk-ant-placeholder-xyz now\n", &keys).as_deref(),
            Some("using key [redacted] now")
        );
        // Invalid UTF-8 from a cut multi-byte character does not hide the line.
        assert_eq!(
            last_line_of(b"\x9f\x98\x80 done\n", &none).as_deref(),
            Some("\u{fffd}\u{fffd}\u{fffd} done")
        );
    }

    #[test]
    fn only_the_tail_of_a_large_log_is_read() {
        let dir = std::env::temp_dir().join(format!("exeat-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sbx.log");
        let mut text = "old line\n".repeat(10_000);
        text.push_str("Editing src/webhooks/stripe.ts\n");
        std::fs::write(&path, text).unwrap();
        assert_eq!(
            last_line(&path, &[]).as_deref(),
            Some("Editing src/webhooks/stripe.ts")
        );
        assert_eq!(last_line(&dir.join("missing.log"), &[]), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
