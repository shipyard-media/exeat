use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;

/// The most time one `exec` command may spend waiting on approvals, on top
/// of its own `timeout_secs`. Clients wait this much longer than the
/// command's time before they give up on the daemon.
pub const EXEC_WAIT_CAP: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Approval {
    pub id: String,
    /// Daemon session (`ses_…`).
    pub session_id: String,
    /// Sandbox the ask came from (`sbx_…`). Omitted when the caller cannot
    /// be tied to one sandbox. Never filled in by guessing.
    #[serde(
        rename = "sandbox",
        alias = "sandbox_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub sandbox_id: Option<String>,
    pub label: String,
    pub detail: String,
    pub created: String,
    pub state: ApprovalState,
    /// Host this approval is about, when the ask came from the proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// RFC3339 time after which the daemon marks this approval expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// What a `git push` would send, read from the sandbox's project when
    /// the push arrived. Absent for other asks or when it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push: Option<PushDetails>,
    /// What a new GitHub pull request would say, read from the request the
    /// agent sent. Absent for other asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<PullRequestDetails>,
    /// For an ask about a site the policy does not list: the site as a
    /// person knows it (`linkedin.com`). Approving with `always` adds it to
    /// the allowed sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// For one ask about files a page needs from other sites: those sites.
    /// Approving opens each of them as if each had been asked about alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<String>,
    /// With `sites`: the site of the page that needs them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    /// For an ask to install software in the sandbox's toolbox: what kind,
    /// which packages and why. Approving with `always` lets that kind of
    /// install go ahead without asking from then on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install: Option<InstallDetails>,
    /// For an ask to use a password or key of the person's: what the card
    /// shows. It is answered through `/v1/approvals/{id}/secret` when the
    /// value has to be typed, and never by "always" or an automatic yes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretDetails>,
}

impl Approval {
    /// Every site this ask would open.
    pub fn asked_sites(&self) -> impl Iterator<Item = &String> {
        self.site.iter().chain(&self.sites)
    }
}

/// Software the agent asked to install, for the approval card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct InstallDetails {
    /// `npm`, `pip`, `cargo`, `go`, `apt`, `rust` or `golang`.
    pub kind: String,
    /// The kind in plain words: "Node packages", "Rust".
    pub what: String,
    /// The packages, as the agent named them. Empty for a toolchain or for
    /// a project's own dependencies.
    pub packages: Vec<String>,
    /// The project folder whose dependencies are installed, relative to the
    /// project (`.` for its top), when the install is for a project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Why the agent wants it, in its own words.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
    /// It can be kept for every new sandbox: approving with `every` does
    /// that. False for a project's own dependencies, and for anyone but the
    /// owner.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub every: bool,
    /// How many places needed this same software, with this one. Absent the
    /// first time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub times: Option<u32>,
    /// About how many megabytes are downloaded, for software large enough to
    /// say so. From exeat's own list, never from the agent. Absent for the
    /// rest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_mb: Option<u32>,
}

/// A password or key the agent asked to use, for the approval card. Every
/// field but `name` and `why` is the daemon's own, checked against what the
/// value will really be used for. Never holds a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct SecretDetails {
    /// What the agent calls it: "Stripe secret key".
    pub name: String,
    /// `site` or `command`.
    pub kind: String,
    /// The one host that receives it, or the whole command that can read it.
    pub place: String,
    /// How it is handed over: `Authorization: Bearer`, `Authorization: Basic
    /// for sam`, `X-Api-Key`, or the command's variable `DB_PASSWORD`.
    pub how: String,
    /// Why, in the agent's own words.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
    /// The person has to type it. False when it is saved and only this use
    /// of it is new.
    pub type_it: bool,
    /// The saved one was refused, so it is asked for again.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
    /// Where the saved one may be used already.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub used_at: Vec<String>,
    /// It can be saved for next time. False where there is no Keychain.
    pub can_save: bool,
}

/// A pull request the agent asked to open, for the approval card. Text is
/// what the agent wrote; the body is cut to a preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct PullRequestDetails {
    /// `owner/repo`, resolved by the gate for GraphQL.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    pub title: String,
    /// The first part of the description.
    pub body: String,
    /// The branch with the changes.
    pub head: String,
    /// The branch it would merge into.
    pub base: String,
    pub draft: bool,
}

/// One commit in a push: full hash and first line of the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct PushCommit {
    pub sha: String,
    pub subject: String,
}

/// A push request, summarised for the human who approves it. Commit and
/// file lists are samples; the counts are the full numbers when known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct PushDetails {
    /// Remote name from the project's config (`origin`), or the URL host and
    /// path when no remote matches.
    pub remote: String,
    /// `https://github.com/owner/repo.git` as the agent addressed it.
    pub remote_url: String,
    /// Branch or tag short name of the first ref updated (`main`).
    pub branch: String,
    /// Every ref the push updates (`refs/heads/main`).
    pub refs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_count: Option<u32>,
    pub commits: Vec<PushCommit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_changed: Option<u32>,
    pub files: Vec<String>,
    /// The ref does not exist on the remote yet.
    pub new_branch: bool,
    /// The push deletes the ref.
    pub delete: bool,
    /// The old tip is not an ancestor of the new one, so history is rewritten.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forced: Option<bool>,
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

    pub fn expire(&mut self, id: &str) -> Option<&Approval> {
        let item = self.items.get_mut(id)?;
        if item.state == ApprovalState::Pending {
            item.state = ApprovalState::Expired;
        }
        self.items.get(id)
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
            sandbox_id: None,
            label: "git push".into(),
            detail: "POST /repo.git/git-receive-pack".into(),
            created: "2026-12-09T00:00:00Z".into(),
            state: ApprovalState::Pending,
            host: Some("github.com".into()),
            expires: None,
            push: None,
            pull_request: None,
            site: None,
            sites: Vec::new(),
            page: None,
            install: None,
            secret: None,
        });
        assert_eq!(inbox.pending().len(), 1);
        let json = serde_json::to_string(inbox.get("ap_1").unwrap()).unwrap();
        assert!(!json.contains("sandbox"), "{json}");
        inbox.resolve("ap_1", true).unwrap();
        assert!(inbox.pending().is_empty());
        assert!(matches!(
            inbox.resolve("ap_1", false),
            Err(InboxError::AlreadyResolved)
        ));
    }

    #[test]
    fn expire_leaves_the_pending_list() {
        let mut inbox = Inbox::default();
        inbox.submit(Approval {
            id: "ap_2".into(),
            session_id: "ses".into(),
            sandbox_id: Some("sbx_1".into()),
            label: "git push".into(),
            detail: "wait".into(),
            created: "2026-12-09T00:00:00Z".into(),
            state: ApprovalState::Pending,
            host: None,
            expires: Some("2026-12-09T00:10:00Z".into()),
            push: None,
            pull_request: None,
            site: None,
            sites: Vec::new(),
            page: None,
            install: None,
            secret: None,
        });
        let json = serde_json::to_string(inbox.get("ap_2").unwrap()).unwrap();
        assert!(json.contains("\"sandbox\":\"sbx_1\""), "{json}");
        assert!(!json.contains("sandbox_id"), "{json}");
        assert_eq!(inbox.expire("ap_2").unwrap().state, ApprovalState::Expired);
        assert!(inbox.pending().is_empty());
        assert!(matches!(
            inbox.resolve("ap_2", true),
            Err(InboxError::AlreadyResolved)
        ));
    }
}
