/// Replace exact occurrences of secret values with `[redacted]`.
///
/// Empty needles are ignored so a blank value cannot wipe the whole string.
/// Longer needles are applied first.
pub fn redact(input: &str, secrets: &[impl AsRef<str>]) -> String {
    let mut needles: Vec<&str> = secrets
        .iter()
        .map(|s| s.as_ref())
        .filter(|s| !s.is_empty())
        .collect();
    needles.sort_by_key(|s| std::cmp::Reverse(s.len()));
    needles.dedup();
    let mut out = input.to_string();
    for needle in needles {
        if out.contains(needle) {
            out = out.replace(needle, "[redacted]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_exact_secret_and_ignores_empty() {
        let got = redact("key=super-secret tail", &["", "super-secret"]);
        assert_eq!(got, "key=[redacted] tail");
        assert!(!got.contains("super-secret"));
    }

    #[test]
    fn longer_needle_wins() {
        assert_eq!(redact("abcdef", &["abc", "abcdef"]), "[redacted]");
    }
}
