//! Core library for the sandbox.
//!
//! This crate is the stable boundary a future Mac app can link. It parses
//! policy, decides allow / deny / ask, plans credential injection, and defines
//! the audit and approval records. It does not open sockets, talk to a
//! container runtime, or hold real secret values except when a caller passes
//! them into [`rewrite_headers`] for one planned injection.
//!
//! A later `exeat-ffi` crate can wrap [`load_policy_str`], [`decide_network`],
//! and [`decide_command`] in a C ABI (JSON in, JSON out) without pulling the
//! daemon into the app process. See `docs/ARCHITECTURE.md`.

#![forbid(unsafe_code)]

pub mod approval;
pub mod audit;
pub mod b64;
pub mod brand;
pub mod decide;
pub mod egress;
pub mod error;
pub mod github;
pub mod guest;
pub mod policy;
pub mod policy_github;
pub mod policy_merge;
pub mod recipe;
pub mod redact;
pub mod site;

pub use approval::{
    Approval, ApprovalState, Inbox, InboxError, InstallDetails, PullRequestDetails, PushCommit,
    PushDetails, SecretDetails,
};
pub use audit::AuditEvent;
pub use brand::NAME;
pub use decide::{
    basic_credential, decide_command, decide_network, expected_presented, outgoing_credential,
    presented_forms, rewrite_headers, CommandRequest, Decision, NetworkRequest, PlannedInjection,
};
pub use error::{Error, Result};
pub use guest::{
    add_git_config, add_git_safe_directory, environment_contains_secret, guest_environment,
    guest_environment_excluding, GuestEndpoints,
};
pub use policy::{
    default_prompt_args, is_claude_consumer_oauth_env, is_claude_consumer_oauth_token,
    is_forbidden_consumer_oauth, is_forbidden_consumer_oauth_env, load_policy_str, select_auth,
    Action, AgentProfile, Policy, SecretRule, Session, CREDENTIAL_KINDS,
    FORBIDDEN_CONSUMER_OAUTH_ENV,
};
pub use policy_merge::{
    collect_policy_dir, load_policy_dir, load_policy_files,
    load_policy_files_leaving_out_conflicts, merge_policies, LeftOut,
};
pub use recipe::Recipe;
pub use redact::redact;

use std::fs;
use std::path::Path;

pub fn load_policy_file(path: &Path) -> Result<Policy> {
    let text = fs::read_to_string(path)
        .map_err(|e| Error::new(format!("read {}: {e}", path.display())))?;
    let mut policy = load_policy_str(&text)?;
    policy.source = Some(path.display().to_string());
    policy.filled_in = policy_github::fill_in_github(&mut policy)?;
    Ok(policy)
}
