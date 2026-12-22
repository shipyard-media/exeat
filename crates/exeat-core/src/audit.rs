use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub ts: String,
    /// Daemon session (`ses_…`). Stable for one `exeat daemon` process.
    pub session: String,
    /// Sandbox that was current when this happened (`sbx_…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// allow, deny, ask, approve, or cap (an egress daily cap)
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret_injected: bool,
    /// With `secret_injected`: the kind of credential (`api-key`,
    /// `grok-subscription`, `codex-access-token`). Never the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// With `secret_injected`: the policy secret id. Never the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// proxy, dns, command, approval, firewall, egress
    pub channel: String,
    /// `egress` on a frontier-model call. Absent on older lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Local caller from `x-exeat-client` (`unknown` when the header is missing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// `anthropic`, `brave`, `exa`, `gemini`, `github`, `groq`, `openai`, `openrouter`, `tavily`, or `xai`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    /// USD, as a JSON number. Stored as micro-dollars so the event stays `Eq`.
    #[serde(
        default,
        rename = "cost_usd",
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_cost",
        deserialize_with = "de_cost"
    )]
    pub cost_usd_micros: Option<i64>,
    /// Deny or cap code. Also `usage_missing` on an allow whose body had
    /// no `usage` object, so the token cap did not move. Absent on an allow
    /// that reported usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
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

fn ser_cost<S: Serializer>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        None => serializer.serialize_none(),
        Some(micros) => {
            let text = format_usd(*micros);
            let number: serde_json::Number = text
                .parse()
                .map_err(|_| serde::ser::Error::custom("cost"))?;
            number.serialize(serializer)
        }
    }
}

fn de_cost<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(number)) => {
            let usd = number
                .as_f64()
                .ok_or_else(|| serde::de::Error::custom("bad cost_usd"))?;
            Ok(Some((usd * 1_000_000.0).round() as i64))
        }
        _ => Err(serde::de::Error::custom("cost_usd must be a number")),
    }
}

impl AuditEvent {
    pub fn new(
        session: impl Into<String>,
        decision: impl Into<String>,
        reason: impl Into<String>,
        channel: impl Into<String>,
    ) -> Self {
        Self {
            ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            session: session.into(),
            sandbox: None,
            decision: decision.into(),
            host: None,
            path: None,
            method: None,
            reason: reason.into(),
            secret_injected: false,
            credential: None,
            secret: None,
            approval_id: None,
            command: None,
            channel: channel.into(),
            kind: None,
            client: None,
            provider: None,
            model: None,
            status: None,
            input_tokens: None,
            output_tokens: None,
            cost_usd_micros: None,
            code: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialized_event_has_no_header_or_secret_field() {
        let mut event = AuditEvent::new("ses", "allow", "allow api", "proxy");
        event.secret_injected = true;
        event.host = Some("api.demo.exeat.test".into());
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"secret_injected\":true"));
        assert!(!json.contains("authorization"));
        assert!(!json.contains("demo-real"));
    }

    #[test]
    fn egress_cost_serializes_as_cost_usd() {
        let mut event = AuditEvent::new("ses", "allow", "egress allow", "egress");
        event.kind = Some("egress".into());
        event.cost_usd_micros = Some(150_000);
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"cost_usd\":0.15"), "{json}");
        assert!(!json.contains("micros"));
        assert_eq!(format_usd(20_000_000), "20");
        assert_eq!(format_usd(0), "0");
        assert_eq!(format_usd(8), "0.000008");
        let back: AuditEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back.cost_usd_micros, Some(150_000));
        assert_eq!(back.kind.as_deref(), Some("egress"));
    }
}
