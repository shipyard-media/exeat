use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Approval {
    pub id: String,
    pub session_id: String,
    pub label: String,
    pub detail: String,
    pub created: String,
    pub state: ApprovalState,
    /// Host this approval is about, when the ask came from the proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug)]
pub enum InboxError {
    NotFound,
    AlreadyResolved,
}

impl std::fmt::Display for InboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InboxError::NotFound => write!(f, "approval not found"),
            InboxError::AlreadyResolved => write!(f, "approval already resolved"),
        }
    }
}

/// Pure approval inbox. The daemon adds blocking waits around it.
#[derive(Debug, Default)]
pub struct Inbox {
    items: BTreeMap<String, Approval>,
}

impl Inbox {
    pub fn submit(&mut self, approval: Approval) -> &Approval {
        let id = approval.id.clone();
        self.items.insert(id.clone(), approval);
        self.items.get(&id).expect("just inserted")
    }

    pub fn get(&self, id: &str) -> Option<&Approval> {
        self.items.get(id)
    }

    pub fn pending(&self) -> Vec<&Approval> {
        self.items
            .values()
            .filter(|item| item.state == ApprovalState::Pending)
            .collect()
    }

    pub fn resolve(
        &mut self,
        id: &str,
        approve: bool,
    ) -> std::result::Result<&Approval, InboxError> {
        let item = self.items.get_mut(id).ok_or(InboxError::NotFound)?;
        if item.state != ApprovalState::Pending {
            return Err(InboxError::AlreadyResolved);
        }
        item.state = if approve {
            ApprovalState::Approved
        } else {
            ApprovalState::Denied
        };
        Ok(self.items.get(id).expect("present"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_once() {
        let mut inbox = Inbox::default();
        inbox.submit(Approval {
            id: "ap_1".into(),
            session_id: "ses".into(),
            label: "git push".into(),
            detail: "POST /repo.git/git-receive-pack".into(),
            created: "2026-12-09T00:00:00Z".into(),
            state: ApprovalState::Pending,
            host: Some("github.com".into()),
        });
        assert_eq!(inbox.pending().len(), 1);
        inbox.resolve("ap_1", true).unwrap();
        assert!(inbox.pending().is_empty());
        assert!(matches!(
            inbox.resolve("ap_1", false),
            Err(InboxError::AlreadyResolved)
        ));
    }
}
