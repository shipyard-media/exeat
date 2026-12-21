//! Coding-agent add-ons: a short recipe per agent.
//!
//! A recipe says how to install an agent, how to start it on one task, and
//! how to point it at a model. That is all it can say. exeat writes the
//! image's Dockerfile and the agent's policy from it, so a recipe cannot
//! name a host, a mount, a command rule, a secret value, or anything else
//! that would loosen the sandbox: those fields do not exist here, and
//! unknown fields are refused. Every add-on gets the same sandbox rules
//! ([`Recipe::policy_yaml`]), and keys stay on the host as placeholders for
//! the providers it lists.
//!
//! Built-in recipes ([`BUILTIN_RECIPES`]) were checked against each agent's
//! own docs. Anything else is a custom recipe: it passes the same checks,
//! and apps must say it has not been checked.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Recipes that ship with exeat, by name.
pub const BUILTIN_RECIPES: &[(&str, &str)] =
    &[("opencode", include_str!("../assets/recipes/opencode.yaml"))];

/// Agent names exeat defines itself. An add-on cannot take one.
/// A local model run's extra arguments and environment.
pub type LocalPlan = (Vec<String>, Vec<(String, String)>);

pub const RESERVED_NAMES: &[&str] = &[
    "agy",
    "claude",
    "claude-code",
    "codex",
    "codex-cli",
    "default",
    "demo",
    "gemini",
    "grok",
    "ollama",
    "tools",
];

/// Image tag for an add-on. Kept apart from exeat's own images.
pub fn image_for(name: &str) -> String {
    format!("{}-addon-{name}:local", crate::NAME)
}

const MAX_RECIPE_BYTES: usize = 16 * 1024;
const MAX_ITEMS: usize = 16;
const MAX_ARG_BYTES: usize = 256;
const MAX_ENV_VALUE_BYTES: usize = 4096;
const MAX_STEP_BYTES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Base {
    /// Node.js 22 on Debian bookworm: npm packages.
    Node,
    /// Python 3.12 on Debian bookworm: pip packages.
    Python,
    /// Plain Debian bookworm, for an installer script in `steps`.
    Debian,
}

impl Base {
    pub fn image(self) -> &'static str {
        match self {
            Base::Node => "node:22-bookworm-slim",
            Base::Python => "python:3.12-slim-bookworm",
            Base::Debian => "debian:bookworm-slim",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    pub base: Base,
    /// npm package specs, installed with `npm install -g`.
    #[serde(default)]
    pub npm: Vec<String>,
    /// pip requirement specs, installed with `pip install`.
    #[serde(default)]
    pub pip: Vec<String>,
    /// Shell lines run in the image build, after the packages. One line
    /// each. Kept for agents that ship an installer script.
    #[serde(default)]
    pub steps: Vec<String>,
    /// A command that must succeed in the built image, such as
    /// `["opencode", "--version"]`.
    #[serde(default)]
    pub check: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunSpec {
    /// The agent's program and fixed arguments.
    pub command: Vec<String>,
    /// Placed before a task: `opencode run "<task>"`.
    #[serde(default)]
    pub prompt_args: Vec<String>,
    /// How to name a hosted model; `{model}` is replaced. Default
    /// `["--model", "{model}"]`.
    #[serde(default)]
    pub model_args: Vec<String>,
    /// Plain settings for the agent. No keys, no proxy or certificate
    /// settings, nothing exeat sets itself.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSpec {
    /// Arguments for a model on this Mac. `{model}` and `{base_url}` are
    /// replaced.
    #[serde(default)]
    pub args: Vec<String>,
    /// Settings for a model on this Mac, with the same replacements.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpec {
    /// Hosted providers the agent may use: names from [`PROVIDERS`]. Each
    /// gets its key as a placeholder and its API host on the allow list.
    #[serde(default)]
    pub providers: Vec<String>,
    /// More variable names a provider's placeholder goes under, for an
    /// agent that reads a different one.
    #[serde(default)]
    pub key_env: BTreeMap<String, Vec<String>>,
    /// How to point the agent at a model server on this Mac (Ollama,
    /// LM Studio, MLX). Absent: the add-on runs hosted models only.
    #[serde(default)]
    pub local: Option<LocalSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub version: u32,
    pub name: String,
    /// The agent's own name, as people know it ("OpenCode").
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub homepage: String,
    pub install: Install,
    pub run: RunSpec,
    #[serde(default)]
    pub models: ModelSpec,
}

/// A hosted model provider as the sandbox sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    pub id: &'static str,
    pub title: &'static str,
    pub env: &'static str,
    pub header: &'static str,
    pub prefix: &'static str,
    pub host: &'static str,
}

/// The providers an add-on may list. The same secret ids and variables as
/// exeat's own policies, so one key in secrets.env serves every agent.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "anthropic",
        title: "Anthropic",
        env: "ANTHROPIC_API_KEY",
        header: "x-api-key",
        prefix: "",
        host: "api.anthropic.com",
    },
    Provider {
        id: "openai",
        title: "OpenAI",
        env: "OPENAI_API_KEY",
        header: "authorization",
        prefix: "Bearer ",
        host: "api.openai.com",
    },
    Provider {
        id: "openrouter",
        title: "OpenRouter",
        env: "OPENROUTER_API_KEY",
        header: "authorization",
        prefix: "Bearer ",
        host: "openrouter.ai",
    },
    Provider {
        id: "xai",
        title: "xAI",
        env: "XAI_API_KEY",
        header: "authorization",
        prefix: "Bearer ",
        host: "api.x.ai",
    },
    Provider {
        id: "groq",
        title: "Groq",
        env: "GROQ_API_KEY",
        header: "authorization",
        prefix: "Bearer ",
        host: "api.groq.com",
    },
    Provider {
        id: "gemini",
        title: "Google Gemini",
        env: "GEMINI_API_KEY",
        header: "x-goog-api-key",
        prefix: "",
        host: "generativelanguage.googleapis.com",
    },
];

pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// The built-in recipe with this name, parsed.
pub fn builtin(name: &str) -> Option<Recipe> {
    BUILTIN_RECIPES
        .iter()
        .find(|(n, _)| *n == name)
        .and_then(|(_, text)| parse(text).ok())
}

/// True when `text` is byte for byte a built-in recipe.
pub fn is_builtin_text(text: &str) -> bool {
    BUILTIN_RECIPES.iter().any(|(_, t)| *t == text)
}

/// Parse and check a recipe.
pub fn parse(text: &str) -> Result<Recipe> {
    if text.len() > MAX_RECIPE_BYTES {
        return Err(Error::new(format!(
            "the recipe is {} bytes; the limit is {MAX_RECIPE_BYTES}",
            text.len()
        )));
    }
    let recipe: Recipe =
        serde_yaml::from_str(text).map_err(|err| Error::new(format!("recipe: {err}")))?;
    recipe.validate()?;
    Ok(recipe)
}

fn bad(what: impl Into<String>) -> Error {
    Error::new(format!("recipe: {}", what.into()))
}

/// `a-z`, digits and `-`, starting with a letter, at most 32.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && !name.ends_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn plain_text(text: &str, max: usize) -> bool {
    text.len() <= max && !text.chars().any(|c| c.is_control())
}

/// One argv element: printable, no NUL, bounded.
fn valid_arg(arg: &str) -> bool {
    !arg.is_empty() && arg.len() <= MAX_ARG_BYTES && !arg.chars().any(|c| c.is_control())
}

/// A program name (`opencode`) or an absolute path in the image.
fn valid_program(program: &str) -> bool {
    valid_arg(program)
        && !program.starts_with('-')
        && program
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/+".contains(c))
        && !program.split('/').any(|part| part == "..")
}

/// An npm spec such as `opencode-ai`, `opencode-ai@1`, `@scope/pkg@^2.1.0`.
/// No URLs, paths, git specs, tarballs or aliases.
pub fn valid_npm_spec(spec: &str) -> bool {
    if spec.is_empty() || spec.len() > 214 || spec.starts_with('-') {
        return false;
    }
    let (name, version) = match spec.strip_prefix('@') {
        Some(rest) => {
            let Some((scope, rest)) = rest.split_once('/') else {
                return false;
            };
            if !npm_part(scope) {
                return false;
            }
            match rest.split_once('@') {
                Some((name, version)) => (name, Some(version)),
                None => (rest, None),
            }
        }
        None => match spec.split_once('@') {
            Some((name, version)) => (name, Some(version)),
            None => (spec, None),
        },
    };
    npm_part(name)
        && version.is_none_or(|v| {
            !v.is_empty()
                && v.len() <= 64
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".^~<>=*-".contains(c))
        })
}

/// `word` as one POSIX shell word: single-quoted, so `<`, `>`, `*`, `$`
/// and the rest mean nothing to the shell. A single quote inside is closed,
/// escaped and reopened. The npm and pip checks already refuse quotes; this
/// keeps the Dockerfile safe even if they ever let one through.
pub fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// `words`, each quoted with [`shell_quote`], joined by spaces.
fn shell_words(words: &[String]) -> String {
    words
        .iter()
        .map(|w| shell_quote(w))
        .collect::<Vec<_>>()
        .join(" ")
}

fn npm_part(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('.')
        && !part.starts_with('_')
        && part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-._~".contains(c))
}

/// A pip requirement such as `aider-chat`, `aider-chat==0.86.1`,
/// `foo[extra]>=1,<2`. No URLs, paths or options.
pub fn valid_pip_spec(spec: &str) -> bool {
    !spec.is_empty()
        && spec.len() <= 200
        && spec.starts_with(|c: char| c.is_ascii_alphanumeric())
        && spec
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._[],<>=!~".contains(c))
}

/// One shell line for the image build. It cannot start a Dockerfile flag
/// (`RUN --mount=…`), continue onto the next instruction, or open a heredoc.
fn valid_step(step: &str) -> bool {
    let trimmed = step.trim();
    !trimmed.is_empty()
        && step.len() <= MAX_STEP_BYTES
        && !trimmed.starts_with('-')
        && !trimmed.ends_with('\\')
        && !step.contains("<<")
        && !step.chars().any(|c| c.is_control())
}

/// Variables a recipe may not set. Everything exeat itself sets (proxy,
/// certificates, HOME, git, its own variables), every key, and the loader
/// variables.
pub fn env_name_allowed(name: &str) -> bool {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !valid {
        return false;
    }
    const EXACT: &[&str] = &["HOME", "PATH", "USER", "SHELL", "TMPDIR", "NODE_OPTIONS"];
    const PREFIXES: &[&str] = &["EXEAT_", "GIT_", "LD_", "DYLD_", "OLLAMA_", "CODEX_"];
    const PARTS: &[&str] = &[
        "PROXY",
        "CERT",
        "CA_BUNDLE",
        "CAINFO",
        "TLS",
        "SSL",
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "CREDENTIAL",
        "AUTH",
    ];
    let refused = EXACT.contains(&name)
        || PREFIXES.iter().any(|p| name.starts_with(p))
        || PARTS.iter().any(|p| name.contains(p))
        || PROVIDERS.iter().any(|p| p.env == name);
    !refused
}

/// Something shaped like a real key: a known key prefix, or a long run of
/// key characters. Recipes are shared text and must not carry one.
pub fn looks_like_key(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_",
        "xai-",
        "gsk_",
        "AIza",
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "hf_",
        "xoxb-",
        "xoxp-",
        "AKIA",
    ];
    for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        if word.len() >= 20 && PREFIXES.iter().any(|p| word.starts_with(p)) {
            return true;
        }
        let has_digit = word.chars().any(|c| c.is_ascii_digit());
        let has_upper = word.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = word.chars().any(|c| c.is_ascii_lowercase());
        if word.len() >= 32 && has_digit && has_upper && has_lower {
            return true;
        }
    }
    false
}

fn check_list(what: &str, items: &[String]) -> Result<()> {
    if items.len() > MAX_ITEMS {
        return Err(bad(format!("{what} has more than {MAX_ITEMS} entries")));
    }
    Ok(())
}

fn check_env(what: &str, env: &BTreeMap<String, String>) -> Result<()> {
    if env.len() > MAX_ITEMS {
        return Err(bad(format!("{what} has more than {MAX_ITEMS} entries")));
    }
    for (name, value) in env {
        if crate::policy::is_forbidden_consumer_oauth_env(name) {
            return Err(bad(format!(
                "{what} cannot use {name}: consumer subscription OAuth tokens are not proxied"
            )));
        }
        if !env_name_allowed(name) {
            return Err(bad(format!(
                "{what} may not set {name}: keys, proxy and certificate settings, and exeat's own variables are set by exeat"
            )));
        }
        if value.len() > MAX_ENV_VALUE_BYTES || value.contains('\0') {
            return Err(bad(format!("{what}.{name} is too long or has a NUL")));
        }
        if looks_like_key(value) {
            return Err(bad(format!(
                "{what}.{name} looks like it holds a key; keys stay in exeat's secrets"
            )));
        }
    }
    Ok(())
}

fn check_args(what: &str, args: &[String]) -> Result<()> {
    check_list(what, args)?;
    for arg in args {
        if !valid_arg(arg) {
            return Err(bad(format!(
                "{what} has an empty, overlong or unprintable argument"
            )));
        }
        if looks_like_key(arg) {
            return Err(bad(format!("{what} looks like it holds a key")));
        }
    }
    Ok(())
}

impl Recipe {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(bad(format!(
                "unsupported version {} (want 1)",
                self.version
            )));
        }
        if !valid_name(&self.name) {
            return Err(bad(format!(
                "name '{}' must be lowercase letters, digits and -, starting with a letter, at most 32",
                self.name
            )));
        }
        if RESERVED_NAMES.contains(&self.name.as_str()) {
            return Err(bad(format!("'{}' is one of exeat's own agents", self.name)));
        }
        if self.title.trim().is_empty() || !plain_text(&self.title, 40) {
            return Err(bad("title must be 1 to 40 printable characters"));
        }
        if !plain_text(&self.description, 200) {
            return Err(bad("description must be at most 200 printable characters"));
        }
        if !self.homepage.is_empty()
            && (!self.homepage.starts_with("https://")
                || !plain_text(&self.homepage, 200)
                || self.homepage.contains(char::is_whitespace))
        {
            return Err(bad("homepage must be an https:// address"));
        }
        let install = &self.install;
        check_list("install.npm", &install.npm)?;
        check_list("install.pip", &install.pip)?;
        check_list("install.steps", &install.steps)?;
        if let Some(spec) = install.npm.iter().find(|s| !valid_npm_spec(s)) {
            return Err(bad(format!(
                "install.npm '{spec}' must be a registry package name, with an optional version"
            )));
        }
        if !install.npm.is_empty() && install.base != Base::Node {
            return Err(bad("install.npm needs base: node"));
        }
        if let Some(spec) = install.pip.iter().find(|s| !valid_pip_spec(s)) {
            return Err(bad(format!(
                "install.pip '{spec}' must be a package name, with an optional version"
            )));
        }
        if !install.pip.is_empty() && install.base != Base::Python {
            return Err(bad("install.pip needs base: python"));
        }
        if install.steps.iter().any(|s| !valid_step(s)) {
            return Err(bad(
                "each install step is one shell line, cannot start with '-', end with '\\', or use '<<'",
            ));
        }
        if install.steps.iter().any(|s| looks_like_key(s)) {
            return Err(bad("an install step looks like it holds a key"));
        }
        if install.npm.is_empty() && install.pip.is_empty() && install.steps.is_empty() {
            return Err(bad("install needs npm, pip or steps"));
        }
        if !install.check.is_empty() {
            check_args("install.check", &install.check)?;
            if !valid_program(&install.check[0]) {
                return Err(bad("install.check must start with a program name"));
            }
        }
        let run = &self.run;
        if run.command.is_empty() || !valid_program(&run.command[0]) {
            return Err(bad(
                "run.command must start with a program name or absolute path",
            ));
        }
        check_args("run.command", &run.command)?;
        check_args("run.prompt_args", &run.prompt_args)?;
        check_args("run.model_args", &run.model_args)?;
        if !run.model_args.is_empty() && !run.model_args.iter().any(|a| a.contains("{model}")) {
            return Err(bad("run.model_args must use {model}"));
        }
        check_env("run.env", &run.env)?;
        check_list("models.providers", &self.models.providers)?;
        for id in &self.models.providers {
            if provider(id).is_none() {
                return Err(bad(format!(
                    "unknown provider '{id}' (expected one of {})",
                    PROVIDERS
                        .iter()
                        .map(|p| p.id)
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        for (id, names) in &self.models.key_env {
            if !self.models.providers.contains(id) {
                return Err(bad(format!(
                    "models.key_env names '{id}', which is not in models.providers"
                )));
            }
            check_list("models.key_env", names)?;
            for name in names {
                let shape_ok = !name.is_empty()
                    && name.len() <= 64
                    && name.starts_with(|c: char| c.is_ascii_uppercase())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                let exeat_owned = name.starts_with("EXEAT_")
                    || name.contains("PROXY")
                    || name.contains("CERT")
                    || ["HOME", "PATH"].contains(&name.as_str())
                    || PROVIDERS.iter().any(|p| p.env == name);
                if crate::policy::is_forbidden_consumer_oauth_env(name) {
                    return Err(bad(format!(
                        "models.key_env cannot use {name}: consumer subscription OAuth tokens are not proxied"
                    )));
                }
                if !shape_ok || exeat_owned {
                    return Err(bad(format!("models.key_env cannot use {name}")));
                }
            }
        }
        if let Some(local) = &self.models.local {
            check_args("models.local.args", &local.args)?;
            check_env("models.local.env", &local.env)?;
        }
        if self.models.providers.is_empty() && self.models.local.is_none() {
            return Err(bad("models needs at least one provider or a local setting"));
        }
        Ok(())
    }

    pub fn image(&self) -> String {
        image_for(&self.name)
    }

    fn model_args(&self) -> Vec<String> {
        if self.run.model_args.is_empty() {
            vec!["--model".into(), "{model}".into()]
        } else {
            self.run.model_args.clone()
        }
    }

    /// Arguments naming a hosted model. `model` is already checked
    /// (letters, digits, `._:/@-`).
    pub fn hosted_model_args(&self, model: &str) -> Vec<String> {
        self.model_args()
            .iter()
            .map(|a| a.replace("{model}", model))
            .collect()
    }

    /// Arguments and settings for a model on a server on this Mac, or None
    /// when the recipe has no local setting. `base_url` is exeat's
    /// `http://127.0.0.1:<port>/v1`; `model` is already checked.
    pub fn local_plan(&self, model: &str, base_url: &str) -> Option<LocalPlan> {
        let local = self.models.local.as_ref()?;
        let fill = |text: &str| {
            text.replace("{model}", model)
                .replace("{base_url}", base_url)
        };
        let args = if local.args.is_empty() {
            self.hosted_model_args(model)
        } else {
            local.args.iter().map(|a| fill(a)).collect()
        };
        let env = local
            .env
            .iter()
            .map(|(k, v)| (k.clone(), fill(v)))
            .collect();
        Some((args, env))
    }

    /// The Dockerfile for this add-on's image. The build context holds only
    /// this file and `entrypoint.sh` ([`ENTRYPOINT_SH`]), so nothing from the
    /// host is in reach of a build step.
    pub fn dockerfile(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "# Written by {} from the {} add-on recipe. Do not edit; rebuild instead.\n",
            crate::NAME,
            self.name
        ));
        out.push_str(&format!("FROM {}\n", self.install.base.image()));
        out.push_str("RUN apt-get update \\\n  && apt-get install -y --no-install-recommends ca-certificates git curl \\\n  && rm -rf /var/lib/apt/lists/*\n");
        if !self.install.npm.is_empty() {
            out.push_str(&format!(
                "RUN npm install -g {} && npm cache clean --force\n",
                shell_words(&self.install.npm)
            ));
        }
        if !self.install.pip.is_empty() {
            out.push_str(&format!(
                "RUN pip install --no-cache-dir {}\n",
                shell_words(&self.install.pip)
            ));
        }
        for step in &self.install.steps {
            out.push_str(&format!("RUN {}\n", step.trim()));
        }
        if !self.install.check.is_empty() {
            out.push_str(&format!("RUN {}\n", json_array(&self.install.check)));
        }
        out.push_str("COPY entrypoint.sh /entrypoint.sh\n");
        out.push_str("RUN chmod 755 /entrypoint.sh\n");
        out.push_str(&format!("LABEL {}.addon=\"{}\"\n", crate::NAME, self.name));
        out.push_str("ENTRYPOINT [\"/entrypoint.sh\"]\n");
        out.push_str(&format!("CMD {}\n", json_array(&self.run.command)));
        out
    }

    /// This add-on's policy: exeat's standard sandbox rules, the `tools`
    /// profile, one agent, and one key placeholder and API host for each
    /// provider the recipe lists. Nothing in it comes from the recipe but
    /// the name, the image, the command and the provider list.
    pub fn policy_yaml(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "# Written by {name} for the {title} add-on ({id}). Do not edit:\n# `{name} addon add {id}` writes it again. The add-on's recipe cannot\n# change these rules; it only picks which providers' keys it may use.\n",
            name = crate::NAME,
            title = yaml_comment(&self.title),
            id = self.name
        ));
        out.push_str("version: 1\ndefault: deny\nagents:\n");
        out.push_str("  tools:\n    image: exeat-tools:local\n    command: [\"sleep\", \"infinity\"]\n    prompt_args: []\n    exec: true\n    description: Sandbox for the exeat mcp tools\n");
        out.push_str(&format!("  {}:\n", self.name));
        out.push_str(&format!("    image: {}\n", json_string(&self.image())));
        out.push_str(&format!("    command: {}\n", json_array(&self.run.command)));
        out.push_str(&format!(
            "    prompt_args: {}\n",
            json_array(&self.run.prompt_args)
        ));
        let ids: Vec<String> = self.models.providers.clone();
        out.push_str(&format!("    secrets: {}\n", json_array(&ids)));
        out.push_str(&format!("    description: {}\n", json_string(&self.title)));
        if ids.is_empty() {
            out.push_str("secrets: []\n");
        } else {
            out.push_str("secrets:\n");
            for id in &ids {
                let p = provider(id).expect("validated");
                out.push_str(&format!(
                    "  - id: {}\n    kind: api-key\n    env: {}\n",
                    p.id, p.env
                ));
                let also = self.models.key_env.get(id).cloned().unwrap_or_default();
                if !also.is_empty() {
                    out.push_str(&format!("    also_env: {}\n", json_array(&also)));
                }
                out.push_str(&format!("    header: {}\n", p.header));
                if !p.prefix.is_empty() {
                    out.push_str(&format!("    prefix: {}\n", json_string(p.prefix)));
                }
                out.push_str(&format!(
                    "    hosts: [\"{}\"]\n    optional: true\n",
                    p.host
                ));
            }
        }
        out.push_str("hosts:\n");
        out.push_str("  - host: 127.0.0.1\n    action: allow\n    upstream: ollama\n    description: Local model server on this Mac. Only a local run may use it, and only this one port.\n");
        for id in &ids {
            let p = provider(id).expect("validated");
            out.push_str(&format!(
                "  - host: {}\n    action: allow\n    secret: {}\n    methods: [\"GET\", \"POST\", \"HEAD\"]\n",
                p.host, p.id
            ));
        }
        out.push_str(STANDARD_HOSTS);
        out.push_str(STANDARD_COMMANDS);
        out
    }
}

/// Package registries (read-only) and GitHub, with a push asking first.
/// The same as exeat's own agent policies.
const STANDARD_HOSTS: &str = "  - host: registry.npmjs.org
    action: allow
    methods: [\"GET\", \"HEAD\"]
  - host: pypi.org
    action: allow
    methods: [\"GET\", \"HEAD\"]
  - host: files.pythonhosted.org
    action: allow
    methods: [\"GET\", \"HEAD\"]
  - host: github.com
    action: allow
    mitm: true
    inspect: github-git
    routes:
      - suffix: /git-receive-pack
        action: ask
        label: git push
  - host: \"*.githubusercontent.com\"
    action: allow
    methods: [\"GET\", \"HEAD\"]
";

const STANDARD_COMMANDS: &str = "commands:
  - argv0: git
    args_prefix: [\"push\"]
    action: ask
    label: git push
  - argv0: git
    args_prefix: [\"push\", \"--force\"]
    action: deny
    label: git push --force
";

/// The add-on image's entrypoint: trust exeat's proxy certificate, then run
/// the agent. The same as `demo/entrypoint.sh`.
pub const ENTRYPOINT_SH: &str = r#"#!/bin/sh
# Runs inside the sandbox. Builds a CA bundle the process will trust, then
# executes the requested command. Real API keys are not available here.
set -e
out="${SSL_CERT_FILE:-/tmp/exeat-ca.crt}"
if [ -f /run/exeat/ca.crt ]; then
  if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    cat /etc/ssl/certs/ca-certificates.crt /run/exeat/ca.crt > "$out"
  else
    cp /run/exeat/ca.crt "$out"
  fi
fi
exec "$@"
"#;

fn json_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

fn json_array(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
}

fn yaml_comment(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// What an app shows for one add-on.
#[derive(Debug, Clone, Serialize)]
pub struct RecipeSummary {
    pub name: String,
    pub title: String,
    pub description: String,
    pub homepage: String,
    /// Shipped with exeat and checked against the agent's docs.
    pub checked: bool,
    pub providers: Vec<String>,
    pub local_models: bool,
    pub image: String,
}

impl Recipe {
    pub fn summary(&self, checked: bool) -> RecipeSummary {
        RecipeSummary {
            name: self.name.clone(),
            title: self.title.clone(),
            description: self.description.clone(),
            homepage: self.homepage.clone(),
            checked,
            providers: self.models.providers.clone(),
            local_models: self.models.local.is_some(),
            image: self.image(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::load_policy_str;

    fn opencode() -> Recipe {
        builtin("opencode").expect("the OpenCode recipe parses")
    }

    const MINIMAL: &str = "version: 1\nname: thing\ntitle: Thing\ninstall:\n  base: node\n  npm: [thing-cli]\nrun:\n  command: [thing]\nmodels:\n  providers: [openrouter]\n";

    #[test]
    fn every_builtin_recipe_parses_and_writes_a_valid_policy() {
        for (name, text) in BUILTIN_RECIPES {
            let recipe = parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(&recipe.name, name);
            let policy = load_policy_str(&recipe.policy_yaml())
                .unwrap_or_else(|e| panic!("{name} policy: {e}\n{}", recipe.policy_yaml()));
            let agent = policy.agent(name).expect("agent");
            assert_eq!(agent.image, image_for(name));
            assert!(policy.agent("tools").unwrap().exec);
        }
    }

    #[test]
    fn opencode_runs_one_task_and_names_models() {
        let r = opencode();
        let policy = load_policy_str(&r.policy_yaml()).unwrap();
        let agent = policy.agent("opencode").unwrap();
        assert_eq!(agent.command, vec!["opencode"]);
        assert_eq!(
            agent.effective_prompt_args("opencode"),
            vec!["run", "--auto"]
        );
        assert_eq!(
            r.hosted_model_args("openrouter/qwen/qwen3-coder"),
            vec!["--model", "openrouter/qwen/qwen3-coder"]
        );
        let (args, env) = r
            .local_plan("qwen3-coder:30b", "http://127.0.0.1:11434/v1")
            .unwrap();
        assert_eq!(args, vec!["--model", "exeat-local/qwen3-coder:30b"]);
        let (_, config) = env
            .iter()
            .find(|(k, _)| k == "OPENCODE_CONFIG_CONTENT")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(config).unwrap();
        assert_eq!(
            parsed["provider"]["exeat-local"]["options"]["baseURL"],
            "http://127.0.0.1:11434/v1"
        );
        assert!(parsed["provider"]["exeat-local"]["models"]["qwen3-coder:30b"].is_object());
    }

    #[test]
    fn the_policy_only_opens_the_listed_providers_and_the_standard_hosts() {
        let r = opencode();
        let policy = load_policy_str(&r.policy_yaml()).unwrap();
        for policy in [
            &policy,
            &load_policy_str(include_str!("../../../policies/agy.yaml")).unwrap(),
        ] {
            let git = policy
                .hosts
                .iter()
                .find(|rule| rule.host == "github.com")
                .unwrap();
            assert_eq!(git.inspect, "github-git");
            assert!(git.mitm);
        }
        let mut hosts: Vec<&str> = policy.hosts.iter().map(|h| h.host.as_str()).collect();
        hosts.sort();
        let mut want = vec![
            "127.0.0.1",
            "api.anthropic.com",
            "api.openai.com",
            "openrouter.ai",
            "api.x.ai",
            "api.groq.com",
            "generativelanguage.googleapis.com",
            "registry.npmjs.org",
            "pypi.org",
            "files.pythonhosted.org",
            "github.com",
            "*.githubusercontent.com",
        ];
        want.sort();
        assert_eq!(hosts, want);
        for secret in &policy.secrets {
            assert!(secret.optional, "{} is optional", secret.id);
            assert_eq!(secret.hosts.len(), 1);
        }
        let gemini = policy.secret("gemini").unwrap();
        assert_eq!(gemini.also_env, vec!["GOOGLE_GENERATIVE_AI_API_KEY"]);
        // git push asks, a force push is refused.
        assert!(policy.commands.iter().any(|c| c.args_prefix == ["push"]));
        assert!(policy
            .commands
            .iter()
            .any(|c| c.args_prefix == ["push", "--force"]));

        let few = parse(MINIMAL).unwrap();
        let policy = load_policy_str(&few.policy_yaml()).unwrap();
        assert!(policy.hosts.iter().any(|h| h.host == "openrouter.ai"));
        assert!(!policy.hosts.iter().any(|h| h.host == "api.openai.com"));
    }

    #[test]
    fn a_recipe_cannot_name_hosts_mounts_secrets_or_commands() {
        for extra in [
            "hosts:\n  - host: evil.example\n    action: allow\n",
            "mounts:\n  - source: /\n    target: /host\n",
            "secrets:\n  - id: x\n",
            "commands: []\n",
            "privileged: true\n",
            "network: host\n",
        ] {
            let text = format!("{MINIMAL}{extra}");
            assert!(parse(&text).is_err(), "accepted: {extra}");
        }
        // Not inside run or install either.
        let text = MINIMAL.replace("run:\n", "run:\n  mounts: [\"/:/host\"]\n");
        assert!(parse(&text).is_err());
        let text = MINIMAL.replace("install:\n", "install:\n  from: alpine\n");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_recipe_cannot_name_a_consumer_oauth_env() {
        for name in [
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_OAUTH_TOKEN",
            "CLAUDE_SUBSCRIPTION",
            "AGY_OAUTH_TOKEN",
        ] {
            let text = format!("{MINIMAL}  key_env:\n    openrouter: [{name}]\n");
            let err = parse(&text).unwrap_err().to_string();
            assert!(
                err.contains("consumer subscription OAuth") || err.contains("cannot use"),
                "{name}: {err}"
            );
        }
    }

    #[test]
    fn a_recipe_cannot_set_keys_or_exeat_settings() {
        for name in [
            "HTTPS_PROXY",
            "NO_PROXY",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "OPENAI_API_KEY",
            "MY_TOKEN",
            "HOME",
            "PATH",
            "LD_PRELOAD",
            "EXEAT_SESSION",
            "GIT_CONFIG_COUNT",
            "NODE_OPTIONS",
            "lower",
        ] {
            let text = format!("{MINIMAL}  local:\n    env:\n      {name}: x\n").replace(
                "models:\n  providers: [openrouter]\n  local:",
                "models:\n  providers: [openrouter]\n  local:",
            );
            assert!(parse(&text).is_err(), "accepted env {name}");
            let text = MINIMAL.replace(
                "  command: [thing]\n",
                &format!("  command: [thing]\n  env:\n    {name}: x\n"),
            );
            assert!(parse(&text).is_err(), "accepted run.env {name}");
        }
        let text = MINIMAL.replace(
            "  command: [thing]\n",
            "  command: [thing]\n  env:\n    THING_SETTING: sk-or-v1-0123456789abcdef0123456789abcdef\n",
        );
        assert!(parse(&text).is_err(), "accepted a key in a value");
        let text = MINIMAL.replace(
            "  command: [thing]\n",
            "  command: [thing]\n  env:\n    THING_SETTING: quiet\n",
        );
        assert!(parse(&text).is_ok());
    }

    #[test]
    fn install_lines_cannot_escape_the_dockerfile() {
        for spec in [
            "git+https://github.com/x/y",
            "https://example.com/x.tgz",
            "./local",
            "file:../x",
            "--registry=http://evil",
            "x y",
            "x@npm:evil",
            "x;rm",
            "x\nRUN evil",
        ] {
            assert!(!valid_npm_spec(spec), "npm accepted {spec:?}");
        }
        for spec in [
            "opencode-ai",
            "opencode-ai@1",
            "@scope/pkg@^2.1.0",
            "pkg@latest",
        ] {
            assert!(valid_npm_spec(spec), "npm refused {spec}");
        }
        for spec in ["aider-chat", "aider-chat==0.86.1", "foo[bar]>=1,<2"] {
            assert!(valid_pip_spec(spec), "pip refused {spec}");
        }
        for spec in ["-e .", "git+https://x", "x; evil", "x @ https://y", "../x"] {
            assert!(!valid_pip_spec(spec), "pip accepted {spec}");
        }
        for step in [
            "--mount=type=bind,source=/,target=/h cat /h/etc/passwd",
            "echo hi \\",
            "cat <<EOF",
            "echo a\nCOPY / /x",
            "",
        ] {
            assert!(!valid_step(step), "step accepted {step:?}");
        }
        assert!(valid_step("curl -fsSL https://example.com/install.sh | sh"));
    }

    #[test]
    fn names_titles_and_providers_are_checked() {
        for name in ["claude", "tools", "Thing", "1x", "x_y", "x-", ""] {
            let text = MINIMAL.replace("name: thing", &format!("name: \"{name}\""));
            assert!(parse(&text).is_err(), "accepted name {name:?}");
        }
        let text = MINIMAL.replace("[openrouter]", "[evilcorp]");
        assert!(parse(&text).is_err());
        let text = MINIMAL.replace("title: Thing", "title: \"a\\nb\"");
        assert!(parse(&text).is_err());
        let text = MINIMAL.replace("npm: [thing-cli]", "pip: [thing]");
        assert!(parse(&text).is_err(), "pip on a node base");
        let text = format!("{MINIMAL}homepage: http://plain.example\n");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn the_dockerfile_has_only_what_the_recipe_installs() {
        let file = opencode().dockerfile();
        assert!(file.contains("FROM node:22-bookworm-slim\n"));
        assert!(file.contains("RUN npm install -g 'opencode-ai@1' "));
        assert!(file.contains("RUN [\"opencode\",\"--version\"]\n"));
        assert!(file.contains("CMD [\"opencode\"]\n"));
        assert!(file.contains("COPY entrypoint.sh /entrypoint.sh\n"));
        // Every instruction line is one of the expected kinds.
        for line in file.lines() {
            if line.starts_with(' ') || line.starts_with('#') || line.is_empty() {
                continue;
            }
            let word = line.split_whitespace().next().unwrap();
            assert!(
                ["FROM", "RUN", "COPY", "LABEL", "ENTRYPOINT", "CMD"].contains(&word),
                "unexpected line {line}"
            );
        }
        assert_eq!(file.matches("COPY ").count(), 1);
    }

    #[test]
    fn npm_version_ranges_are_single_quoted_in_the_dockerfile() {
        let text = MINIMAL.replace(
            "npm: [thing-cli]",
            "npm: [\"thing-cli@>=1.2.0\", \"@scope/other@<2\", \"third@*\", \"fourth@>3\", \"fifth@~1.0\"]",
        );
        let file = parse(&text).unwrap().dockerfile();
        assert!(
            file.contains(
                "RUN npm install -g 'thing-cli@>=1.2.0' '@scope/other@<2' 'third@*' 'fourth@>3' 'fifth@~1.0' && npm cache clean --force\n"
            ),
            "{file}"
        );
        // No range character is left outside quotes, where the shell would
        // take `>` and `<` for redirections and `*` for a glob.
        let line = file
            .lines()
            .find(|l| l.starts_with("RUN npm install"))
            .unwrap();
        let mut quoted = false;
        for c in line.chars() {
            match c {
                '\'' => quoted = !quoted,
                '<' | '>' | '*' => assert!(quoted, "unquoted {c} in {line}"),
                _ => {}
            }
        }
        assert!(!quoted, "unbalanced quotes in {line}");
    }

    #[test]
    fn shell_quoting_survives_quotes_and_metacharacters() {
        assert_eq!(shell_quote("a"), "'a'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("x@>1 <2"), "'x@>1 <2'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("'; rm -rf / #"), r"''\''; rm -rf / #'");
        // The specs that could break out of single quotes never get this far.
        for spec in [
            "x@'1'",
            "x'",
            "x@1';evil;'",
            "x@$(evil)",
            "x@`evil`",
            "x@1|evil",
            "x@1&evil",
            "x@\\1",
            "x@\"1\"",
            "x@1 2",
            "x@1\n",
        ] {
            assert!(!valid_npm_spec(spec), "npm accepted {spec:?}");
        }
        for spec in ["x'", "x==1';evil", "x$(y)", "x`y`"] {
            assert!(!valid_pip_spec(spec), "pip accepted {spec:?}");
        }
    }

    #[test]
    fn key_shapes_are_spotted() {
        assert!(looks_like_key("sk-ant-api03-abcdefghijklmnopqrstuv"));
        assert!(looks_like_key("Bearer xai-AbCdEf0123456789AbCdEf0123"));
        assert!(looks_like_key("AbCdEf0123456789AbCdEf0123456789xyz"));
        assert!(!looks_like_key("https://opencode.ai/config.json"));
        assert!(!looks_like_key("@ai-sdk/openai-compatible"));
        assert!(!opencode()
            .models
            .local
            .unwrap()
            .env
            .values()
            .any(|v| looks_like_key(v)));
    }
}
