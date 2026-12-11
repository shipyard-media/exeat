//! USD prices per 1,000,000 tokens for egress cost caps.
//!
//! Longest matching model-name prefix wins. Anything else uses
//! [`DEFAULT_INPUT_PER_MILLION`] / [`DEFAULT_OUTPUT_PER_MILLION`], which is
//! Opus-class on purpose so an unknown model cannot slip under a cost cap.
//! Edit this table when a provider publishes a new price.

/// Charged when no prefix matches. USD per 1,000,000 input tokens.
pub const DEFAULT_INPUT_PER_MILLION: f64 = 15.0;
/// Charged when no prefix matches. USD per 1,000,000 output tokens.
pub const DEFAULT_OUTPUT_PER_MILLION: f64 = 75.0;

/// `(model prefix, USD per 1M input tokens, USD per 1M output tokens)`.
const PRICES: &[(&str, f64, f64)] = &[
    // Anthropic. Dates and snapshots (`claude-opus-4-5-20251101`) share the prefix.
    ("claude-3-5-haiku", 0.80, 4.0),
    ("claude-3-haiku", 0.25, 1.25),
    ("claude-3-5-sonnet", 3.0, 15.0),
    ("claude-3-7-sonnet", 3.0, 15.0),
    ("claude-3-opus", 15.0, 75.0),
    ("claude-3-sonnet", 3.0, 15.0),
    ("claude-opus", 15.0, 75.0),
    ("claude-sonnet", 3.0, 15.0),
    ("claude-haiku", 1.0, 5.0),
    // OpenAI. More specific names are longer, so they win over `gpt-4o` / `o1`.
    ("gpt-4.1-nano", 0.10, 0.40),
    ("gpt-4.1-mini", 0.40, 1.60),
    ("gpt-4.1", 2.0, 8.0),
    ("gpt-4o-mini", 0.15, 0.60),
    ("gpt-4o", 2.50, 10.0),
    ("gpt-4-turbo", 10.0, 30.0),
    ("gpt-4", 30.0, 60.0),
    ("gpt-3.5-turbo", 0.50, 1.50),
    ("o1-pro", 150.0, 600.0),
    ("o1-mini", 1.10, 4.40),
    ("o1", 15.0, 60.0),
    ("o3-mini", 1.10, 4.40),
    ("o3", 10.0, 40.0),
    ("o4-mini", 1.10, 4.40),
    // xAI.
    ("grok-3-mini", 0.30, 0.50),
    ("grok-3", 3.0, 15.0),
    ("grok-2", 2.0, 10.0),
    ("grok-4", 3.0, 15.0),
];

/// USD per 1,000,000 input tokens and per 1,000,000 output tokens.
pub fn price_for(model: &str) -> (f64, f64) {
    let model = model.trim();
    let mut best: Option<(usize, f64, f64)> = None;
    for &(prefix, input, output) in PRICES {
        if model.starts_with(prefix) && best.map(|(len, _, _)| prefix.len() > len).unwrap_or(true) {
            best = Some((prefix.len(), input, output));
        }
    }
    best.map(|(_, input, output)| (input, output))
        .unwrap_or((DEFAULT_INPUT_PER_MILLION, DEFAULT_OUTPUT_PER_MILLION))
}

/// Cost in millionths of a USD (micro-dollars), rounded half away from zero.
pub fn cost_micros(model: &str, input_tokens: u64, output_tokens: u64) -> i64 {
    let (input_price, output_price) = price_for(model);
    let usd =
        (input_tokens as f64 * input_price + output_tokens as f64 * output_price) / 1_000_000.0;
    (usd * 1_000_000.0).round() as i64
}

/// `1234567` micros is `$1.234567`. Trailing zeros in the fraction are kept
/// off so `20000000` is `20` and `15000` is `0.015`.
pub fn format_usd(micros: i64) -> String {
    let sign = if micros < 0 { "-" } else { "" };
    let micros = micros.unsigned_abs();
    let whole = micros / 1_000_000;
    let frac = micros % 1_000_000;
    if frac == 0 {
        format!("{sign}{whole}")
    } else {
        let frac = format!("{frac:06}");
        let frac = frac.trim_end_matches('0');
        format!("{sign}{whole}.{frac}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_wins_and_unknown_models_are_expensive() {
        assert_eq!(price_for("gpt-4o-mini-2024-07-18"), (0.15, 0.60));
        assert_eq!(price_for("gpt-4o-2024-08-06"), (2.50, 10.0));
        assert_eq!(price_for("claude-opus-4-5-20251101"), (15.0, 75.0));
        assert_eq!(price_for("claude-3-5-haiku-latest"), (0.80, 4.0));
        assert_eq!(price_for("claude-3-haiku-20240307"), (0.25, 1.25));
        assert_eq!(price_for("grok-3-mini"), (0.30, 0.50));
        assert_eq!(price_for("grok-3"), (3.0, 15.0));
        assert_eq!(price_for("o1-mini"), (1.10, 4.40));
        assert_eq!(price_for("o1-2024-12-17"), (15.0, 60.0));
        assert_eq!(
            price_for("some-new-model"),
            (DEFAULT_INPUT_PER_MILLION, DEFAULT_OUTPUT_PER_MILLION)
        );
    }

    #[test]
    fn micros_round_and_format_without_binary_noise() {
        // 1M input tokens of gpt-4o-mini at $0.15 is $0.15.
        assert_eq!(cost_micros("gpt-4o-mini", 1_000_000, 0), 150_000);
        assert_eq!(format_usd(150_000), "0.15");
        assert_eq!(format_usd(20_000_000), "20");
        assert_eq!(format_usd(0), "0");
        // Unknown model: 2M input at $15 is $30.
        assert_eq!(cost_micros("mystery", 2_000_000, 0), 30_000_000);
    }
}
