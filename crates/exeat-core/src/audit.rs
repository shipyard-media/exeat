use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub ts: String,
    /// Daemon session (`ses_…`). Stable for one `exeat daemon` process.
    pub session: String,
    /// Sandbox that was current when this happened (`sbx_…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// allow, deny, ask, approve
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
    /// `claude-subscription`). Never the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// With `secret_injected`: the policy secret id. Never the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// proxy, dns, command, approval, firewall
    pub channel: String,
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
}
