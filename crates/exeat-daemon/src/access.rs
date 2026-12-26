//! What a person allowed from an app, over the policy (#81).
//!
//! Kept in `access.json` in the state directory (mode 0600), like the
//! allowed sites and the daily limits, so the policy file stays as the person
//! wrote it and an app never has to edit it:
//!
//! - their choice for sites the policy doesn't list: ask about each one, or
//!   open any ordinary website;
//! - more services and models for an egress client the policy already has,
//!   such as a web search whose key was just saved.
//!
//! It can only add what the policy leaves out. A client the policy doesn't
//! have isn't made, and a service whose host the policy denies isn't added.
//! Only the host API changes it, and only for the Mac's owner; a sandbox has
//! no route here. A file that can't be read is an empty one: nothing extra is
//! allowed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use exeat_core::policy::{client_rule, policy_client_name, SKIPPERD_CLIENT_ALIAS};
use exeat_core::{Action, Policy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::Shared;

pub const FILE_NAME: &str = "access.json";

/// The person's choice for sites the policy doesn't list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NewSites {
    /// Ask before opening each one.
    Ask,
    /// Open any ordinary website without asking.
    Open,
}

impl NewSites {
    pub fn action(self) -> Action {
        match self {
            NewSites::Ask => Action::Ask,
            NewSites::Open => Action::Allow,
        }
    }
}

/// Services and models added to one client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Added {
    pub providers: BTreeSet<String>,
    pub models: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct AccessFile {
    #[serde(skip_serializing_if = "Option::is_none")]
    new_sites: Option<NewSites>,
    clients: BTreeMap<String, Added>,
}

pub struct Access {
    path: PathBuf,
    file: Mutex<AccessFile>,
}

impl Access {
    pub fn load(state_dir: &Path) -> Self {
        let path = state_dir.join(FILE_NAME);
        let file = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            path,
            file: Mutex::new(file),
        }
    }

    pub fn new_sites(&self) -> Option<NewSites> {
        self.file.lock().expect("access").new_sites
    }

    fn added(&self, client: &str) -> Added {
        let file = self.file.lock().expect("access");
        file.clients.get(client).cloned().unwrap_or_default()
    }

    /// `policy` with what the person added to its clients. The checks of
    /// every egress call go by this one.
    pub fn over(&self, policy: &Policy) -> Policy {
        let mut policy = policy.clone();
        let clients = self.file.lock().expect("access").clients.clone();
        for (name, added) in clients {
            // An older policy may still know the client by its former name.
            let name = if policy.clients.contains_key(&name) {
                name
            } else {
                SKIPPERD_CLIENT_ALIAS.to_string()
            };
            let allowed: Vec<String> = added
                .providers
                .into_iter()
                .filter(|p| known_provider(p) && !denied(&policy, p))
                .collect();
            let Some(rule) = policy.clients.get_mut(&name) else {
                continue;
            };
            for provider in allowed {
                if !rule.providers.contains(&provider) {
                    rule.providers.push(provider);
                }
            }
            for model in added.models.into_iter().filter(|m| valid_model(m)) {
                if !rule.models.contains(&model) {
                    rule.models.push(model);
                }
            }
        }
        policy
    }

    /// Changes the file, or leaves both it and what is enforced as they were.
    fn change(&self, edit: impl FnOnce(&mut AccessFile)) -> Result<(), String> {
        let mut file = self.file.lock().expect("access");
        let mut next = file.clone();
        edit(&mut next);
        if next != *file {
            crate::egress::save_json(&self.path, &next)
                .map_err(|err| format!("the choice could not be saved ({err})"))?;
            *file = next;
        }
        Ok(())
    }
}

/// A service a client rule may list.
fn known_provider(name: &str) -> bool {
    matches!(name, "github" | "google" | "mcp")
        || exeat_core::egress::KNOWN_PROVIDERS.contains(&name)
}

fn valid_model(glob: &str) -> bool {
    !glob.is_empty() && glob.len() <= 128 && !glob.chars().any(|c| c.is_control() || c == ' ')
}

/// Whether the policy denies the service's host outright. That is the
/// person's word on the service, so nothing is added over it.
fn denied(policy: &Policy, provider: &str) -> bool {
    let host = match provider {
        "github" => Some("api.github.com"),
        other => exeat_core::egress::upstream_host(other),
    };
    host.and_then(|host| exeat_core::decide::best_host_rule(policy, host))
        .is_some_and(|rule| rule.action == Action::Deny && rule.routes.is_empty())
}

/// The providers each client may use, for `GET /v1/health`.
pub fn client_providers(ctx: &Shared) -> BTreeMap<String, Vec<String>> {
    ctx.access
        .over(&ctx.policy)
        .clients
        .into_iter()
        .map(|(name, rule)| (policy_client_name(&name).to_string(), rule.providers))
        .collect()
}

fn error(status: u16, message: &str) -> HttpResponse {
    json_response(status, &json!({ "error": message }).to_string())
}

fn said(action: Action) -> &'static str {
    match action {
        Action::Ask => "ask",
        Action::Deny => "block",
        Action::Allow => "open",
    }
}

/// `new_sites.now` is what holds, `chosen` the person's choice in an app and
/// `policy` what the policy file says; both can be null.
fn status(ctx: &Shared) -> Value {
    let chosen = ctx.access.new_sites();
    let now = chosen.map_or_else(|| ctx.policy.new_sites(), NewSites::action);
    let policy = ctx.access.over(&ctx.policy);
    let mut clients = serde_json::Map::new();
    for (name, rule) in &policy.clients {
        let known = policy_client_name(name);
        let blocked: Vec<&str> = exeat_core::egress::KNOWN_PROVIDERS
            .iter()
            .copied()
            .chain(["github"])
            .filter(|p| !rule.providers.iter().any(|have| have == p) && denied(&ctx.policy, p))
            .collect();
        clients.insert(
            known.to_string(),
            json!({
                "providers": rule.providers,
                "models": rule.models,
                "added": ctx.access.added(known),
                "blocked": blocked,
            }),
        );
    }
    json!({
        "new_sites": {
            "now": said(now),
            "chosen": chosen.map(|c| said(c.action())),
            "policy": ctx.policy.unlisted_sites.map(said),
        },
        "clients": clients,
    })
}

/// `GET /v1/access`.
pub fn get_response(ctx: &Shared) -> HttpResponse {
    json_response(200, &status(ctx).to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSitesBody {
    choice: Option<NewSites>,
}

/// `PUT /v1/access/new-sites` `{"choice": "ask"}`, `{"choice": "open"}`, or
/// `{"choice": null}` to go by the policy again.
pub fn set_new_sites_response(ctx: &Shared, request: &HttpRequest) -> HttpResponse {
    let Ok(body) = serde_json::from_slice::<NewSitesBody>(&request.body) else {
        return error(400, "`choice` is \"ask\", \"open\" or null");
    };
    if let Err(err) = ctx.access.change(|file| file.new_sites = body.choice) {
        return error(500, &err);
    }
    ctx.audit_site(
        "*",
        match body.choice {
            Some(NewSites::Ask) => "the person chose to be asked about new sites",
            Some(NewSites::Open) => "the person chose to open any site",
            None => "new sites go by the policy again",
        },
    );
    get_response(ctx)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddBody {
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default)]
    models: Vec<String>,
}

/// `POST /v1/access/clients/{client}` `{"providers": ["tavily"], "models":
/// ["claude-*"]}`: allows the client these too, from the next call on. The
/// answer is `GET /v1/access` with `refused`, the services the policy denies.
pub fn add_response(ctx: &Shared, request: &HttpRequest, path: &str) -> HttpResponse {
    let name = policy_client_name(path.trim_start_matches("/v1/access/clients/"));
    if client_rule(&ctx.policy, name).is_none() {
        return error(404, "the policy has no such client");
    }
    let Ok(body) = serde_json::from_slice::<AddBody>(&request.body) else {
        return error(400, "`providers` and `models` are lists of names");
    };
    if let Some(bad) = body.providers.iter().find(|p| !known_provider(p)) {
        return error(400, &format!("there's no service '{bad}'"));
    }
    if body.models.len() > 64 || body.models.iter().any(|m| !valid_model(m)) {
        return error(400, "a model name is not valid");
    }
    let (refused, wanted): (Vec<String>, Vec<String>) = body
        .providers
        .into_iter()
        .partition(|p| denied(&ctx.policy, p));
    let base = client_rule(&ctx.policy, name).expect("checked above");
    let result = ctx.access.change(|file| {
        // What the policy already says isn't repeated.
        let added = Added {
            providers: wanted
                .iter()
                .filter(|p| !base.providers.contains(p))
                .cloned()
                .collect(),
            models: body
                .models
                .iter()
                .filter(|m| !base.models.contains(m))
                .cloned()
                .collect(),
        };
        if added == Added::default() {
            return;
        }
        let entry = file.clients.entry(name.to_string()).or_default();
        entry.providers.extend(added.providers);
        entry.models.extend(added.models);
    });
    if let Err(err) = result {
        return error(500, &err);
    }
    let mut answer = status(ctx);
    answer["refused"] = json!(refused);
    json_response(200, &answer.to_string())
}

/// `DELETE /v1/access/clients/{client}`: takes back everything added to it.
pub fn clear_response(ctx: &Shared, path: &str) -> HttpResponse {
    let name = policy_client_name(path.trim_start_matches("/v1/access/clients/"));
    match ctx.access.change(|file| {
        file.clients.remove(name);
    }) {
        Ok(()) => get_response(ctx),
        Err(err) => error(500, &err),
    }
}
