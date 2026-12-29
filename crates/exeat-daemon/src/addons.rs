//! Coding-agent add-ons on this Mac: recipes under `<state>/addons`, the
//! policy each one gets under `<state>/policies`, and their images.
//!
//! A recipe ([`exeat_core::recipe`]) only says how to install and start an
//! agent and how to point it at a model. The policy is written by exeat
//! from its own rules ([`Recipe::policy_yaml`]), so adding a recipe never
//! loosens a sandbox.
//!
//! `GET /v1/addons` lists exeat's own agents (Grok Build, Claude Code,
//! Codex, Antigravity), each added by building its image, then the
//! built-in recipes and the installed ones. Adding, updating and removing
//! take an agent's name the same way as an add-on's.
//! `POST /v1/addons` adds one (`{"name": "opencode"}` for a built-in, or
//! `{"recipe": "<yaml>", "unchecked": true}` for anything else) and builds
//! its image in the background. `POST /v1/addons/{name}/update` rebuilds
//! the image from fresh packages. `DELETE /v1/addons/{name}` removes it.

use crate::backend::Backend;
use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::setup::ImageCheck;
use crate::state::Shared;
use exeat_core::recipe::{self, Recipe};
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

/// The first line of every policy exeat writes for an add-on. A policy file
/// without it is someone's own, and exeat never overwrites or removes it.
const POLICY_MARK: &str = "# Written by exeat for the ";

fn addons_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("addons")
}

fn recipe_path(state_dir: &Path, name: &str) -> PathBuf {
    addons_dir(state_dir).join(format!("{name}.yaml"))
}

pub fn policy_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("policies").join(format!("{name}.yaml"))
}

/// An installed add-on: its recipe, and whether that recipe is one exeat
/// ships unchanged.
#[derive(Debug, Clone)]
pub struct Installed {
    pub recipe: Recipe,
    pub checked: bool,
}

/// The installed recipe for `name`, if there is one that still parses.
pub fn installed(state_dir: &Path, name: &str) -> Option<Installed> {
    if !recipe::valid_name(name) {
        return None;
    }
    let text = fs::read_to_string(recipe_path(state_dir, name)).ok()?;
    let recipe = recipe::parse(&text).ok()?;
    (recipe.name == name).then(|| Installed {
        checked: recipe::is_builtin_text(&text),
        recipe,
    })
}

/// Every installed add-on, by name.
pub fn installed_all(state_dir: &Path) -> Vec<Installed> {
    let Ok(entries) = fs::read_dir(addons_dir(state_dir)) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            (path.extension()? == "yaml").then(|| path.file_stem()?.to_str().map(str::to_string))?
        })
        .collect();
    names.sort();
    names
        .iter()
        .filter_map(|name| installed(state_dir, name))
        .collect()
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BuildState {
    Building,
    Ready,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildStatus {
    pub state: BuildState,
    /// The last lines of the build's output when it failed. Keys never
    /// reach a build, so there is nothing to redact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn builds() -> &'static Mutex<HashMap<String, BuildStatus>> {
    static BUILDS: OnceLock<Mutex<HashMap<String, BuildStatus>>> = OnceLock::new();
    BUILDS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Write the recipe and its policy. A recipe that is not byte for byte a
/// built-in one is refused unless `unchecked` says the person accepted
/// that it has not been checked.
pub fn install(state_dir: &Path, text: &str, unchecked: bool) -> Result<Installed, String> {
    let recipe = recipe::parse(text).map_err(|e| e.to_string())?;
    let checked = recipe::is_builtin_text(text);
    if !checked && !unchecked {
        return Err(format!(
            "'{}' is not one of exeat's checked recipes. Add it as unchecked to use it anyway.",
            recipe.name
        ));
    }
    let policy = policy_path(state_dir, &recipe.name);
    if let Ok(existing) = fs::read_to_string(&policy) {
        if !existing.starts_with(POLICY_MARK) {
            return Err(format!(
                "{} is not a policy exeat wrote for an add-on; rename the add-on or move that file",
                policy.display()
            ));
        }
    }
    let written = recipe.policy_yaml();
    debug_assert!(written.starts_with(POLICY_MARK));
    exeat_core::load_policy_str(&written).map_err(|e| format!("the add-on's policy: {e}"))?;
    let dir = addons_dir(state_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    fs::create_dir_all(state_dir.join("policies")).map_err(|e| e.to_string())?;
    write_private(&recipe_path(state_dir, &recipe.name), text)?;
    write_private(&policy, &written)?;
    Ok(Installed { recipe, checked })
}

/// Remove an add-on's recipe and the policy exeat wrote for it.
pub fn remove(state_dir: &Path, name: &str) -> Result<bool, String> {
    if !recipe::valid_name(name) {
        return Err(format!("'{name}' is not an add-on name"));
    }
    let path = recipe_path(state_dir, name);
    let had = path.exists();
    if had {
        fs::remove_file(&path).map_err(|e| format!("remove {}: {e}", path.display()))?;
    }
    let policy = policy_path(state_dir, name);
    if fs::read_to_string(&policy)
        .map(|text| text.starts_with(POLICY_MARK))
        .unwrap_or(false)
    {
        fs::remove_file(&policy).map_err(|e| format!("remove {}: {e}", policy.display()))?;
    }
    builds().lock().expect("builds").remove(name);
    Ok(had)
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// The program that builds images for this engine: `docker`, `podman`, or
/// Apple's `container`.
pub fn engine_program(engine: &str) -> PathBuf {
    if engine == "container" || engine == "apple" {
        crate::backend::apple::container_bin()
    } else {
        PathBuf::from(engine)
    }
}

/// Build the add-on's image. The context directory holds only the
/// Dockerfile and the entrypoint, so a build step reaches no host file.
/// `fresh` pulls the base image again and skips the cache, which is how an
/// add-on picks up a new release of its agent.
pub fn build_image(program: &Path, recipe: &Recipe, fresh: bool) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!(
        "{}-addon-{}-{}",
        exeat_core::NAME,
        recipe.name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let result = (|| {
        fs::write(dir.join("Dockerfile"), recipe.dockerfile()).map_err(|e| e.to_string())?;
        fs::write(dir.join("entrypoint.sh"), recipe::ENTRYPOINT_SH).map_err(|e| e.to_string())?;
        let mut command = Command::new(program);
        command.arg("build").arg("-t").arg(recipe.image());
        if fresh {
            command.arg("--pull").arg("--no-cache");
        }
        command.arg("-f").arg(dir.join("Dockerfile")).arg(&dir);
        command.env("PATH", std::env::var("PATH").unwrap_or_default());
        let output = command
            .output()
            .map_err(|e| format!("run {}: {e}", program.display()))?;
        if output.status.success() {
            Ok(())
        } else {
            let text = String::from_utf8_lossy(&output.stderr);
            let tail: Vec<&str> = text.lines().rev().take(12).collect();
            Err(tail.into_iter().rev().collect::<Vec<_>>().join("\n"))
        }
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

fn start_build(state_dir: &Path, engine: &str, recipe: Recipe, fresh: bool) {
    if !claim(&recipe.name) {
        return;
    }
    let state_dir = state_dir.to_path_buf();
    let engine = engine.to_string();
    std::thread::spawn(move || build(&state_dir, &engine, &recipe, fresh));
}

/// Rebuilds an add-on from fresh packages and waits for it. `false` when it couldn't be
/// built, or when a build of it is already running.
pub fn update_now(state_dir: &Path, engine: &str, recipe: &Recipe) -> bool {
    claim(&recipe.name) && build(state_dir, engine, recipe, true)
}

/// Marks the add-on as building, unless it already is.
fn claim(name: &str) -> bool {
    let mut map = builds().lock().expect("builds");
    if map
        .get(name)
        .is_some_and(|s| s.state == BuildState::Building)
    {
        return false;
    }
    map.insert(
        name.to_string(),
        BuildStatus {
            state: BuildState::Building,
            error: None,
        },
    );
    true
}

fn build(state_dir: &Path, engine: &str, recipe: &Recipe, fresh: bool) -> bool {
    let status = match build_image(&engine_program(engine), recipe, fresh) {
        Ok(()) => {
            let check: Vec<&str> = recipe.install.check.iter().map(String::as_str).collect();
            crate::toolupdates::built(
                state_dir,
                engine,
                &recipe.name,
                &recipe.image(),
                &check,
                None,
            );
            BuildStatus {
                state: BuildState::Ready,
                error: None,
            }
        }
        Err(error) => BuildStatus {
            state: BuildState::Failed,
            error: Some(error),
        },
    };
    let ok = status.state == BuildState::Ready;
    builds()
        .lock()
        .expect("builds")
        .insert(recipe.name.clone(), status);
    ok
}

/// One row of `GET /v1/addons`.
#[derive(Debug, Clone, Serialize)]
pub struct AddonStatus {
    #[serde(flatten)]
    pub summary: recipe::RecipeSummary,
    pub installed: bool,
    /// This daemon's loaded policy defines the agent, so it can run now.
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_present: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildStatus>,
    /// Providers whose key is configured on this Mac.
    pub signed_in: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// The version in its image and when that was built, once exeat knows.
    #[serde(flatten)]
    pub kept: crate::toolupdates::Kept,
}

pub fn statuses(ctx: &Shared, backend: Option<&Arc<dyn Backend>>) -> Vec<AddonStatus> {
    let installed = installed_all(&ctx.state_dir);
    let mut rows: Vec<AddonStatus> = Vec::new();
    let build_map = builds().lock().expect("builds").clone();
    let has_key = |id: &str| {
        recipe::provider(id).is_some_and(|p| {
            crate::signin::env_saved(ctx, p.env) && crate::credhealth::env_usable(ctx, p.env)
        })
    };
    let row = |recipe: &Recipe, checked: bool, is_installed: bool| {
        let image_present = backend
            .filter(|_| is_installed)
            .map(|b| crate::setup::image_present_pub(b.as_ref(), &recipe.image()));
        AddonStatus {
            summary: recipe.summary(checked),
            installed: is_installed,
            active: is_installed
                && ctx
                    .policy
                    .agent(&recipe.name)
                    .is_some_and(|a| a.image == recipe.image()),
            image_present,
            build: build_map.get(&recipe.name).cloned(),
            signed_in: recipe
                .models
                .providers
                .iter()
                .filter(|id| has_key(id))
                .cloned()
                .collect(),
            policy: is_installed.then(|| {
                policy_path(&ctx.state_dir, &recipe.name)
                    .display()
                    .to_string()
            }),
            kept: backend
                .filter(|_| is_installed)
                .map(|b| crate::toolupdates::kept(&ctx.state_dir, b.name(), &recipe.name))
                .unwrap_or_default(),
        }
    };
    for item in &installed {
        rows.push(row(&item.recipe, item.checked, true));
    }
    for (name, _) in recipe::BUILTIN_RECIPES {
        if installed.iter().any(|i| i.recipe.name == *name) {
            continue;
        }
        if let Some(recipe) = recipe::builtin(name) {
            rows.push(row(&recipe, true, false));
        }
    }
    rows.sort_by(|a, b| {
        a.summary
            .title
            .to_lowercase()
            .cmp(&b.summary.title.to_lowercase())
    });
    rows
}

/// One of exeat's own agents in `GET /v1/addons`.
#[derive(Debug, Clone, Serialize)]
pub struct AgentStatus {
    pub name: String,
    pub title: String,
    pub description: String,
    pub image: String,
    /// Its image is on this Mac, so it is added. Left out when the engine
    /// didn't say in time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed: Option<bool>,
    /// The image was built from an older recipe than this exeat ships, so
    /// parts of it may be missing. Updating the agent rebuilds it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub outdated: bool,
    /// This daemon's loaded policy defines the agent, so it can run now.
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildStatus>,
    /// A key or sign-in for it is on this Mac and is not known to be
    /// expired or rejected. Only names are read.
    pub signed_in: bool,
    /// For `claude`, `agy`, and `codex`: the CLI's own auth file exists and
    /// is non-empty. Metadata only; token bytes are never read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_signed_in: Option<bool>,
    /// An account sign-in for it can be started on this Mac. Grok Build's
    /// needs Grok Build installed on the Mac itself.
    pub can_sign_in: bool,
    /// Why a stored credential needs a new sign-in. Left out when signed in
    /// or when nothing is stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Claude Code, the agent a run uses when nobody picked one.
    pub default: bool,
    /// The models the person's plan offers with it, as the tool itself last
    /// said (`plan_models`). Left out until it has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models: Option<Vec<crate::plan_models::PlanModel>>,
    /// The version in its image and when that was built, once exeat knows.
    #[serde(flatten)]
    pub kept: crate::toolupdates::Kept,
    /// What the engine printed about its image.
    #[serde(skip)]
    pub inspected: Option<String>,
}

/// The coding agent a run uses when nobody picked one (planloop's `DEFAULT_EXEAT_AGENT`).
pub const DEFAULT_AGENT: &str = "claude";

pub fn agent_statuses(ctx: &Shared, backend: Option<&Arc<dyn Backend>>) -> Vec<AgentStatus> {
    let agents = crate::toolimages::AGENTS;
    let images: Vec<String> = agents.iter().map(|a| a.image.to_string()).collect();
    let checks = match backend {
        Some(b) => crate::setup::check_images(b.as_ref(), &images),
        None => agents.iter().map(|_| ImageCheck::Unknown).collect(),
    };
    agents
        .iter()
        .zip(checks)
        .map(|(agent, check)| AgentStatus {
            name: agent.name.to_string(),
            title: agent.title.to_string(),
            description: agent.description.to_string(),
            image: agent.image.to_string(),
            installed: match &check {
                ImageCheck::Present(_) => Some(true),
                ImageCheck::Absent => Some(false),
                ImageCheck::Unknown => None,
            },
            outdated: match (backend, &check) {
                (Some(b), ImageCheck::Present(text)) => {
                    agent.outdated(&ctx.state_dir, b.name(), text)
                }
                _ => false,
            },
            active: ctx.policy.agent(agent.name).is_some(),
            build: crate::toolimages::build_status(agent.name),
            signed_in: crate::signin::signed_in(ctx, agent.name),
            subscription_signed_in: crate::signin::subscription_signed_in(ctx, agent.name),
            can_sign_in: crate::signin::can_sign_in(ctx, agent.name),
            detail: agent_detail(ctx, agent.name),
            default: agent.name == DEFAULT_AGENT,
            models: None,
            kept: match (backend, &check) {
                (Some(b), ImageCheck::Present(_)) => {
                    crate::toolupdates::kept(&ctx.state_dir, b.name(), agent.name)
                }
                _ => Default::default(),
            },
            inspected: match check {
                ImageCheck::Present(text) => Some(text),
                _ => None,
            },
        })
        .collect()
}

fn agent_detail(ctx: &Shared, agent: &str) -> Option<String> {
    if crate::signin::signed_in(ctx, agent) {
        return None;
    }
    let (_, methods) = crate::signin::methods(&ctx.state_dir, agent)?;
    for method in methods {
        if method.kind == "account" {
            if let Some(secret) = ctx
                .policy
                .secrets
                .iter()
                .find(|secret| secret.credential_kind() == "grok-subscription")
            {
                if let Some(reason) = crate::credhealth::unusable_reason(ctx, &secret.id) {
                    return Some(reason);
                }
            }
            continue;
        }
        if !crate::signin::env_saved(ctx, method.env) {
            continue;
        }
        for secret in &ctx.policy.secrets {
            if secret.env == method.env || secret.also_env.iter().any(|name| name == method.env) {
                if let Some(reason) = crate::credhealth::unusable_reason(ctx, &secret.id) {
                    return Some(reason);
                }
            }
        }
    }
    None
}

/// `{"agents": [...], "addons": [...]}`: exeat's own agents, Grok Build
/// first, then the add-on recipes.
///
/// A family member gets it from their own side: `person` says whose it is, and
/// an agent's account sign-in is theirs, never the owner's.
pub fn list_response(
    ctx: &Arc<Shared>,
    backend: Option<&Arc<dyn Backend>>,
    person: Option<String>,
) -> HttpResponse {
    let mut agents = agent_statuses(ctx, backend);
    if let Some(me) = &person {
        for agent in &mut agents {
            agent.signed_in = crate::signin::key_signed_in(ctx, &agent.name);
            agent.subscription_signed_in = crate::people::has_plan(&agent.name)
                .then(|| crate::people::plan_signed_in(ctx, me, &agent.name));
            agent.detail = None;
        }
    }
    if let Some(backend) = backend {
        for agent in agents.iter_mut().filter(|agent| agent.active) {
            if let Some(image) = &agent.inspected {
                agent.models =
                    crate::plan_models::of(ctx, backend, person.as_deref(), &agent.name, image);
            }
        }
    }
    let mut body = json!({
        "agents": agents,
        "addons": statuses(ctx, backend),
        "automatic_updates": crate::toolupdates::automatic(&ctx.state_dir),
    });
    if let Some(me) = person {
        body["person"] = json!(me);
    }
    json_response(200, &body.to_string())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AddBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    recipe: String,
    #[serde(default)]
    unchecked: bool,
    /// Write the recipe and policy but leave the image for later.
    #[serde(default)]
    no_build: bool,
}

pub fn add_response(
    ctx: &Shared,
    request: &HttpRequest,
    backend: Option<&Arc<dyn Backend>>,
) -> HttpResponse {
    let body: AddBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return json_response(400, &json!({"error": err.to_string()}).to_string()),
    };
    if body.recipe.is_empty() {
        if let Some(agent) = crate::toolimages::agent(&body.name) {
            let Some(backend) = backend else {
                return json_response(503, &json!({"error": "no container backend"}).to_string());
            };
            // A family member may ask for a plan's tool. One that is here is
            // everybody's, so asking again never downloads it again.
            let here = crate::people::of_request(request).is_some()
                && agent_statuses(ctx, Some(backend))
                    .iter()
                    .any(|a| a.name == agent.name && a.installed == Some(true));
            if here {
                return json_response(
                    200,
                    &json!({"agent": agent.name, "building": false}).to_string(),
                );
            }
            crate::toolimages::start_build(&ctx.state_dir, backend.name(), agent, false);
            return json_response(
                202,
                &json!({"agent": agent.name, "building": true}).to_string(),
            );
        }
    }
    let text =
        match (body.name.is_empty(), body.recipe.is_empty()) {
            (false, true) => match recipe::BUILTIN_RECIPES
                .iter()
                .find(|(n, _)| *n == body.name)
            {
                Some((_, text)) => text.to_string(),
                None => {
                    return json_response(
                        404,
                        &json!({"error": format!("exeat has no recipe named '{}'", body.name)})
                            .to_string(),
                    )
                }
            },
            (true, false) => body.recipe.clone(),
            _ => return json_response(
                400,
                &json!({"error": "send name (a built-in recipe) or recipe (its text), not both"})
                    .to_string(),
            ),
        };
    if ctx
        .secrets
        .needles()
        .iter()
        .any(|secret| !secret.is_empty() && text.contains(secret.as_str()))
    {
        return json_response(
            400,
            &json!({"error": "the recipe contains one of your real keys; keys stay in exeat's secrets"})
                .to_string(),
        );
    }
    let item = match install(&ctx.state_dir, &text, body.unchecked) {
        Ok(item) => item,
        Err(err) => return json_response(400, &json!({"error": err}).to_string()),
    };
    let mut building = false;
    if !body.no_build {
        if let Some(backend) = backend {
            start_build(&ctx.state_dir, backend.name(), item.recipe.clone(), false);
            building = true;
        }
    }
    json_response(
        if building { 202 } else { 200 },
        &json!({
            "addon": item.recipe.summary(item.checked),
            "building": building,
            "policy": policy_path(&ctx.state_dir, &item.recipe.name).display().to_string(),
        })
        .to_string(),
    )
}

pub fn update_response(
    ctx: &Shared,
    name: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> HttpResponse {
    if let Some(agent) = crate::toolimages::agent(name) {
        let Some(backend) = backend else {
            return json_response(503, &json!({"error": "no container backend"}).to_string());
        };
        crate::toolimages::start_build(&ctx.state_dir, backend.name(), agent, true);
        return json_response(202, &json!({"building": true}).to_string());
    }
    let Some(item) = installed(&ctx.state_dir, name) else {
        return json_response(
            404,
            &json!({"error": format!("no add-on named '{name}'")}).to_string(),
        );
    };
    let Some(backend) = backend else {
        return json_response(503, &json!({"error": "no container backend"}).to_string());
    };
    start_build(&ctx.state_dir, backend.name(), item.recipe, true);
    json_response(202, &json!({"building": true}).to_string())
}

pub fn remove_response(
    ctx: &Shared,
    name: &str,
    backend: Option<&Arc<dyn Backend>>,
) -> HttpResponse {
    let running = |agent: &str| {
        ctx.sandboxes
            .lock()
            .expect("sandboxes")
            .values()
            .any(|s| s.status == "running" && s.agent.as_deref() == Some(agent))
    };
    if let Some(agent) = crate::toolimages::agent(name) {
        // One that only waits for a message does nothing yet, for nobody.
        if crate::waiting::stop_all_of(ctx, agent.name) {
            for _ in 0..50 {
                if !running(agent.name) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        if running(agent.name) {
            return json_response(
                409,
                &json!({"error": format!("{} is running; stop it first", agent.title)}).to_string(),
            );
        }
        let Some(backend) = backend else {
            return json_response(503, &json!({"error": "no container backend"}).to_string());
        };
        // Its key or sign-in stays, so adding it again needs no new sign-in.
        return match crate::toolimages::remove_image(&ctx.state_dir, backend.name(), agent) {
            Ok(()) => json_response(200, &json!({"removed": agent.name}).to_string()),
            Err(err) => json_response(400, &json!({"error": err}).to_string()),
        };
    }
    if installed(&ctx.state_dir, name).is_some() && running(name) {
        return json_response(
            409,
            &json!({"error": format!("{name} is running; stop it first")}).to_string(),
        );
    }
    match remove(&ctx.state_dir, name) {
        Ok(true) => json_response(200, &json!({"removed": name}).to_string()),
        Ok(false) => json_response(
            404,
            &json!({"error": format!("no add-on named '{name}'")}).to_string(),
        ),
        Err(err) => json_response(400, &json!({"error": err}).to_string()),
    }
}

/// `/v1/addons/<name>` or `/v1/addons/<name>/update` to the name.
pub fn name_in_path<'a>(path: &'a str, suffix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix("/v1/addons/")?;
    let name = rest.strip_suffix(suffix)?;
    recipe::valid_name(name).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("exeat-addons-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_builtin_installs_checked_and_writes_its_policy() {
        let state = temp_state("builtin");
        let (_, text) = recipe::BUILTIN_RECIPES[0];
        let item = install(&state, text, false).unwrap();
        assert!(item.checked);
        let policy = exeat_core::load_policy_file(&policy_path(&state, &item.recipe.name)).unwrap();
        assert!(policy.agent(&item.recipe.name).is_some());
        let again = installed(&state, &item.recipe.name).unwrap();
        assert!(again.checked);
        assert!(crate::setup::policy_for_agent(&state, &item.recipe.name).is_some());
        assert!(remove(&state, &item.recipe.name).unwrap());
        assert!(!policy_path(&state, &item.recipe.name).exists());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn a_changed_recipe_needs_unchecked_and_stays_unchecked() {
        let state = temp_state("custom");
        let (_, text) = recipe::BUILTIN_RECIPES[0];
        let changed = text.replace("title: OpenCode", "title: OpenCode (mine)");
        assert!(install(&state, &changed, false).is_err());
        let item = install(&state, &changed, true).unwrap();
        assert!(!item.checked);
        assert!(!installed(&state, "opencode").unwrap().checked);
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn someone_elses_policy_file_is_never_replaced_or_removed() {
        let state = temp_state("theirs");
        fs::create_dir_all(state.join("policies")).unwrap();
        let theirs = "version: 1\nhosts: []\n";
        fs::write(policy_path(&state, "opencode"), theirs).unwrap();
        let (_, text) = recipe::BUILTIN_RECIPES[0];
        assert!(install(&state, text, false).is_err());
        fs::create_dir_all(addons_dir(&state)).unwrap();
        fs::write(recipe_path(&state, "opencode"), text).unwrap();
        remove(&state, "opencode").unwrap();
        assert_eq!(
            fs::read_to_string(policy_path(&state, "opencode")).unwrap(),
            theirs
        );
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn paths_name_one_addon() {
        assert_eq!(name_in_path("/v1/addons/opencode", ""), Some("opencode"));
        assert_eq!(
            name_in_path("/v1/addons/opencode/update", "/update"),
            Some("opencode")
        );
        assert_eq!(name_in_path("/v1/addons/../secrets", ""), None);
        assert_eq!(name_in_path("/v1/addons/a/b", ""), None);
    }
}
