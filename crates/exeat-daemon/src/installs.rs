//! Software the agent installs into a sandbox, after the person allows it.
//!
//! The sandbox's root file system is read-only and its user has no
//! privileges, so installs go into `/toolbox`: a folder in the state
//! directory, mounted into a sandbox that runs commands for `exeat mcp`.
//! Each project folder has a toolbox of its own, kept from run to run; a
//! sandbox without a project gets one that goes away with the run. So what
//! one project installed, or planted, is never on another project's `PATH`.
//! A new toolbox starts with the software the person keeps for every sandbox
//! ([`crate::kept`]), which comes from none of them.
//! Its environment points npm, pip, cargo, rustup and Go there, and system
//! packages are unpacked under `/toolbox/root`.
//!
//! An install is one call (`POST /v1/sessions/{id}/install`) that names a
//! kind of software and its packages. exeat asks the person with an approval
//! that says what and why, then runs `exeat-install` in the sandbox with the
//! download sites that kind needs opened for that one command. Any other
//! site the install reaches is asked about as usual. "Always Allow" lets that
//! kind of install go ahead without asking from then on; the kinds are kept
//! in `allowed-installs.json` (mode 0600), listed and removed through the
//! host API only.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::httpx::HttpResponse;
use crate::state::Shared;

pub const FILE_NAME: &str = "allowed-installs.json";
/// Where installs land in the sandbox.
pub const TOOLBOX: &str = "/toolbox";
/// The folder in the state directory that holds each project's toolbox.
pub const TOOLBOXES_DIR: &str = "toolboxes";
/// A run's own toolbox, in its run folder, when it has no project.
pub const RUN_TOOLBOX_DIR: &str = "toolbox";

/// Software so large that its card says how much is downloaded, with what it
/// brings along, in megabytes: `(kind, package, size)`. Measured, not guessed.
const LARGE: &[(&str, &str, u32)] = &[("apt", "blender", 120)];

fn download_mb(kind: &str, packages: &[String]) -> Option<u32> {
    let total = LARGE
        .iter()
        .filter(|(of, name, _)| *of == kind && packages.iter().any(|p| p == name))
        .map(|(_, _, size)| size)
        .sum();
    (total > 0).then_some(total)
}
/// What runs in the sandbox for an install. It is passed to `sh -c`, so the
/// image needs nothing of exeat's own.
pub const SCRIPT: &str = include_str!("../assets/tools/exeat-install");
/// The most packages one install names.
pub const MAX_PACKAGES: usize = 30;

/// One kind of software the agent can ask for.
#[derive(Debug, Clone, Copy)]
pub struct Kind {
    /// The name in the API and in `allowed-installs.json`.
    pub name: &'static str,
    /// The kind in plain words, for the card: "Node packages".
    pub what: &'static str,
    /// The download sites the install opens, for that command only.
    pub sites: &'static [&'static str],
    pub packages: Packages,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packages {
    /// Named packages, or none for the project's own dependencies.
    OrProject,
    /// At least one package.
    Required,
    /// At most one: a version of the toolchain.
    Version,
}

pub const KINDS: &[Kind] = &[
    Kind {
        name: "npm",
        what: "Node packages",
        sites: &["npmjs.org", "yarnpkg.com"],
        packages: Packages::OrProject,
    },
    Kind {
        name: "pip",
        what: "Python packages",
        sites: &["pypi.org", "pythonhosted.org"],
        packages: Packages::OrProject,
    },
    Kind {
        name: "cargo",
        what: "Rust crates",
        sites: &["crates.io"],
        packages: Packages::OrProject,
    },
    Kind {
        name: "go",
        what: "Go packages",
        sites: &["golang.org"],
        packages: Packages::OrProject,
    },
    Kind {
        name: "apt",
        what: "System packages",
        sites: &["debian.org"],
        packages: Packages::Required,
    },
    Kind {
        name: "rust",
        what: "Rust",
        sites: &["rust-lang.org", "debian.org"],
        packages: Packages::Version,
    },
    Kind {
        name: "golang",
        what: "Go",
        sites: &["golang.org"],
        packages: Packages::Version,
    },
];

pub fn kind(name: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|kind| kind.name == name)
}

/// The toolbox's environment for a sandbox: where each tool installs, and
/// the paths that find what was installed. System folders come before the
/// toolbox on `PATH`, so nothing installed can stand in for a system
/// command; the Python environment comes first, so `python3` and `pip` are
/// the ones that see its packages, and so does a Rust other than the image's
/// own, which the person allowed.
pub fn environment() -> Vec<(String, String)> {
    let t = TOOLBOX;
    let triples = ["x86_64-linux-gnu", "aarch64-linux-gnu"];
    let joined = |parts: Vec<String>| parts.join(":");
    let libs = joined(
        triples
            .iter()
            .flat_map(|triple| {
                [
                    format!("{t}/root/usr/lib/{triple}"),
                    format!("{t}/root/lib/{triple}"),
                ]
            })
            .chain([format!("{t}/root/usr/lib")])
            .collect(),
    );
    // For C only: a C++ compiler needs its own headers before these, so
    // `exeat-install` wraps the compilers it unpacks instead.
    let includes = joined(
        std::iter::once(format!("{t}/root/usr/include"))
            .chain(
                triples
                    .iter()
                    .map(|triple| format!("{t}/root/usr/include/{triple}")),
            )
            .collect(),
    );
    let perl = joined(vec![
        format!("{t}/root/usr/share/perl5"),
        format!("{t}/root/usr/share/perl/5.36"),
        format!("{t}/root/usr/lib/x86_64-linux-gnu/perl/5.36"),
        format!("{t}/root/usr/lib/aarch64-linux-gnu/perl/5.36"),
        format!("{t}/root/usr/lib/x86_64-linux-gnu/perl5/5.36"),
        format!("{t}/root/usr/lib/aarch64-linux-gnu/perl5/5.36"),
    ]);
    let pkgconfig = joined(
        triples
            .iter()
            .map(|triple| format!("{t}/root/usr/lib/{triple}/pkgconfig"))
            .chain([format!("{t}/root/usr/share/pkgconfig")])
            .collect(),
    );
    [
        (
            "PATH",
            format!(
                "{t}/python/bin:{t}/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:{t}/bin:{t}/npm/bin:{t}/cargo/bin:{t}/go/bin:{t}/gopath/bin:{t}/root/usr/bin:{t}/root/bin:{t}/root/usr/sbin:{t}/root/sbin:{t}/root/usr/games"
            ),
        ),
        ("NPM_CONFIG_PREFIX", format!("{t}/npm")),
        ("NPM_CONFIG_CACHE", format!("{t}/cache/npm")),
        ("NPM_CONFIG_UPDATE_NOTIFIER", "false".into()),
        ("COREPACK_HOME", format!("{t}/corepack")),
        ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0".into()),
        ("PIP_CACHE_DIR", format!("{t}/cache/pip")),
        ("PIP_DISABLE_PIP_VERSION_CHECK", "1".into()),
        ("CARGO_HOME", format!("{t}/cargo")),
        ("RUSTUP_HOME", format!("{t}/rustup")),
        ("GOPATH", format!("{t}/gopath")),
        ("GOCACHE", format!("{t}/cache/go-build")),
        // Go would otherwise download a newer toolchain on its own when a
        // project asks for one, outside an install the person allowed.
        ("GOTOOLCHAIN", "local".into()),
        ("LD_LIBRARY_PATH", libs.clone()),
        ("LIBRARY_PATH", libs),
        ("C_INCLUDE_PATH", includes),
        // Debian 12's Perl; tools such as exiftool are Perl modules.
        ("PERL5LIB", perl),
        // Two that people ask for and that look for their own files at
        // fixed paths. The sandbox has the host's processor type.
        (
            "TESSDATA_PREFIX",
            format!("{t}/root/usr/share/tesseract-ocr/5/tessdata"),
        ),
        (
            "MAGICK_CONFIGURE_PATH",
            format!("{t}/root/etc/ImageMagick-6:{t}/root/usr/share/ImageMagick-6"),
        ),
        (
            "MAGICK_CODER_MODULE_PATH",
            format!(
                "{t}/root/usr/lib/{}-linux-gnu/ImageMagick-6.9.11/modules-Q16/coders",
                std::env::consts::ARCH
            ),
        ),
        ("PKG_CONFIG_PATH", pkgconfig),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect()
}

/// The toolbox folder for one project: `toolboxes/<id>` in the state
/// directory, where `<id>` is the start of the SHA-256 of the project's
/// canonical path. The same project always gets the same folder; two
/// projects never share one.
pub fn project_toolbox_dir(state_dir: &Path, project: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let canonical = project
        .canonicalize()
        .unwrap_or_else(|_| project.to_path_buf());
    let hash = ring::digest::digest(&ring::digest::SHA256, canonical.as_os_str().as_bytes());
    let id: String = hash.as_ref()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    state_dir.join(TOOLBOXES_DIR).join(id)
}

/// The toolbox for a sandbox, made on first use: the project's own (see
/// [`project_toolbox_dir`]), or with no project one inside the run's
/// folder `run_dir`, removed with it. The toolbox is world-writable so the
/// sandbox's unprivileged user can write to it where the container runtime
/// keeps host owners (Docker on Linux); the folders around it are 0700, so
/// no other host user reaches it.
pub fn prepare_toolbox(
    state_dir: &Path,
    project: Option<&Path>,
    run_dir: &Path,
    kept: &crate::kept::Kept,
) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let dir = match project {
        Some(project) => {
            let parent = state_dir.join(TOOLBOXES_DIR);
            fs::create_dir_all(&parent)?;
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
            project_toolbox_dir(state_dir, project)
        }
        None => run_dir.join(RUN_TOOLBOX_DIR),
    };
    // A new one starts with what the person keeps for every sandbox.
    // `start_toolbox` checks again under its lock, so two first launches of
    // the same project cannot wipe each other's copy. Without it the toolbox
    // works all the same, and asks.
    if let Err(err) = kept.start_toolbox(&dir) {
        eprintln!("{}: {err}", exeat_core::NAME);
    }
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777))?;
    Ok(dir)
}

/// What the agent asked to install, as the API takes it.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    pub kind: String,
    #[serde(default)]
    pub packages: Vec<String>,
    /// For a project's own dependencies, or packages added to a project:
    /// its folder in the sandbox (`/work` or below). Default `/work`.
    #[serde(default)]
    pub project: Option<String>,
    /// npm only: install the packages as commands (`npm install -g`).
    #[serde(default)]
    pub global: bool,
    /// Why, in the agent's words, for the card.
    #[serde(default)]
    pub why: String,
    /// How long to wait for the person's answer, when that is longer than
    /// the policy's `approval_timeout_secs`. At most a day.
    #[serde(default)]
    pub wait_secs: Option<u64>,
}

/// A checked install: what the card shows and what runs.
#[derive(Debug, Clone)]
pub struct Plan {
    pub kind: &'static Kind,
    pub details: exeat_core::InstallDetails,
    /// The card's title: "install Node packages vite, three".
    pub label: String,
    /// What will run, in the words of the tools themselves.
    pub detail: String,
    pub argv: Vec<String>,
}

/// A package as the agent gave it, for `kind`: a registry name with an
/// optional version (`vite`, `@types/node@20`, `requests==2.32`,
/// `ripgrep@14`, `golang.org/x/tools/gopls@latest`, `libssl-dev`, or a
/// toolchain version such as `stable`). Never anything a tool would read as
/// an option, a URL, a local path, an archive or a git repository:
///
/// - for every kind, no spaces, no `:`, no `\`, no `..` or `//`, and
///   nothing that starts with `-`, `.`, `/` or `~`;
/// - npm: `pkg[@version]` or `@scope/pkg[@version]`, never `owner/repo`
///   (GitHub shorthand) or a version with a `/`;
/// - go: a module path that starts with a dotted domain, such as
///   `golang.org/x/tools/gopls`, with an optional `@version`;
/// - pip, cargo, apt and the toolchains: no `/` at all.
pub fn valid_package(kind: &str, name: &str) -> bool {
    let charset = name.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '.' | '_'
                    | '-'
                    | '@'
                    | '/'
                    | '+'
                    | '='
                    | '<'
                    | '>'
                    | '!'
                    | '~'
                    | ','
                    | '['
                    | ']'
                    | '^'
                    | '*'
            )
    });
    let lower = name.to_ascii_lowercase();
    // `npm install x.tgz`, `pip install x.whl` and `apt-get install x.deb`
    // read a file, not the registry.
    let archive = [".tgz", ".tar", ".tar.gz", ".zip", ".whl", ".deb", ".crate"]
        .iter()
        .any(|suffix| lower.ends_with(suffix));
    let plain = !name.is_empty()
        && name.len() <= 200
        && charset
        && !archive
        && !name.starts_with(['-', '.', '/', '~'])
        && !name.contains("..")
        && !name.contains("//");
    if !plain {
        return false;
    }
    match kind {
        "npm" => valid_npm_package(name),
        "go" => valid_go_package(name),
        _ => !name.contains('/'),
    }
}

/// `pkg[@version]` or `@scope/pkg[@version]`; see [`valid_package`].
fn valid_npm_package(name: &str) -> bool {
    let part = |part: &str| {
        !part.is_empty() && !part.starts_with(['.', '_']) && !part.contains(['/', '@'])
    };
    let (name, version) = match name.strip_prefix('@') {
        Some(rest) => {
            let Some((scope, rest)) = rest.split_once('/') else {
                return false;
            };
            if !part(scope) {
                return false;
            }
            match rest.split_once('@') {
                Some((pkg, version)) => (pkg, Some(version)),
                None => (rest, None),
            }
        }
        None => match name.split_once('@') {
            Some((pkg, version)) => (pkg, Some(version)),
            None => (name, None),
        },
    };
    part(name) && version.is_none_or(|v| !v.is_empty() && !v.contains(['/', '@']))
}

/// A Go module or package path with an optional `@version`; see
/// [`valid_package`].
fn valid_go_package(name: &str) -> bool {
    let (path, version) = match name.split_once('@') {
        Some((path, version)) => (path, Some(version)),
        None => (name, None),
    };
    let mut elements = path.split('/');
    let domain = elements.next().unwrap_or_default();
    let dotted = domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    dotted
        && path
            .split('/')
            .all(|element| !element.is_empty() && !element.starts_with('.'))
        && version
            .is_none_or(|v| !v.is_empty() && !v.contains(['/', '@']) && !v.starts_with(['-', '.']))
}

fn project_folder(raw: Option<&str>) -> Result<String, String> {
    let raw = raw
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .unwrap_or("/work");
    let inside = raw == "/work" || raw.starts_with("/work/");
    let climbs = raw.split('/').any(|part| part == "..");
    if !inside || climbs || raw.contains('\0') || raw.len() > 1024 {
        return Err(format!("{raw} is not a folder in the project"));
    }
    Ok(raw.trim_end_matches('/').to_string())
}

/// Checks a request and builds what runs.
pub fn plan(request: &InstallRequest) -> Result<Plan, String> {
    let kind = kind(request.kind.trim()).ok_or_else(|| {
        format!(
            "'{}' is not a kind of software exeat installs; use one of {}",
            request.kind,
            KINDS.iter().map(|k| k.name).collect::<Vec<_>>().join(", ")
        )
    })?;
    let packages: Vec<String> = request
        .packages
        .iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if packages.len() > MAX_PACKAGES {
        return Err(format!("at most {MAX_PACKAGES} packages at once"));
    }
    if let Some(bad) = packages.iter().find(|p| !valid_package(kind.name, p)) {
        return Err(format!(
            "'{bad}' is not a package name exeat installs: give a name from the registry, with a version if needed"
        ));
    }
    match kind.packages {
        Packages::Required if packages.is_empty() => {
            return Err(format!("name the {} to install", kind.what.to_lowercase()));
        }
        Packages::Version if packages.len() > 1 => {
            return Err(format!(
                "{} takes at most one version, such as stable",
                kind.what
            ));
        }
        _ => {}
    }
    if request.global && kind.name != "npm" {
        return Err("global is for npm packages only".into());
    }
    let project = project_folder(request.project.as_deref())?;
    let for_project = kind.packages == Packages::OrProject
        && (packages.is_empty() || (kind.name == "npm" && !request.global));
    let shown = project.strip_prefix("/work").unwrap_or(&project);
    let shown = shown.trim_start_matches('/');
    let shown_project = if shown.is_empty() { "." } else { shown };
    let list = packages.join(", ");
    let label = match (kind.packages, packages.is_empty()) {
        (Packages::Version, true) => format!("install {}", kind.what),
        (Packages::Version, false) => format!("install {} {list}", kind.what),
        (_, true) => format!("install the project's {}", kind.what),
        (_, false) => format!("install {} {list}", kind.what),
    };
    let label = squash(&label, 160);
    let args = packages.join(" ");
    let in_folder = |command: &str| {
        if shown_project == "." {
            command.to_string()
        } else {
            format!("cd {shown_project} && {command}")
        }
    };
    let detail = match kind.name {
        "npm" if packages.is_empty() => in_folder("npm install (or pnpm or yarn, by its lockfile)"),
        "npm" if request.global => format!("npm install -g {args}"),
        "npm" => in_folder(&format!("npm install {args}")),
        "pip" if packages.is_empty() => in_folder("pip install -r requirements.txt"),
        "pip" => format!("pip install {args}"),
        "cargo" if packages.is_empty() => in_folder("cargo fetch"),
        "cargo" => format!("cargo install {args}"),
        "go" if packages.is_empty() => in_folder("go mod download"),
        "go" => format!("go install {args}"),
        "apt" => format!("apt-get install {args} (unpacked into {TOOLBOX})"),
        "rust" => format!(
            "rustup, toolchain {}, and a C compiler (gcc) to link with",
            packages.first().map(String::as_str).unwrap_or("stable")
        ),
        "golang" => format!(
            "Go {} from proxy.golang.org",
            packages.first().map(String::as_str).unwrap_or("(latest)")
        ),
        _ => label.clone(),
    };
    let mut argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        SCRIPT.to_string(),
        "exeat-install".to_string(),
        kind.name.to_string(),
        project.clone(),
        if request.global { "1" } else { "0" }.to_string(),
    ];
    argv.extend(packages.iter().cloned());
    Ok(Plan {
        kind,
        details: exeat_core::InstallDetails {
            download_mb: download_mb(kind.name, &packages),
            kind: kind.name.to_string(),
            what: kind.what.to_string(),
            packages,
            project: for_project.then(|| shown_project.to_string()),
            why: squash(request.why.trim(), 300),
            every: false,
            times: None,
        },
        label,
        detail,
        argv,
    })
}

fn squash(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= max {
        line
    } else {
        format!("{}…", line.chars().take(max).collect::<String>())
    }
}

#[derive(Default, Serialize, Deserialize)]
struct InstallFile {
    #[serde(default)]
    kinds: Vec<String>,
}

/// The kinds of install the person chose "Always Allow" for.
pub struct Installs {
    path: PathBuf,
    allowed: Mutex<BTreeSet<String>>,
}

impl Installs {
    /// Reads `allowed-installs.json` from `state_dir`. A missing or
    /// unreadable file is an empty list; unknown kinds are dropped.
    pub fn load(state_dir: &Path) -> Self {
        let path = state_dir.join(FILE_NAME);
        let allowed = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<InstallFile>(&bytes).ok())
            .map(|file| {
                file.kinds
                    .into_iter()
                    .filter(|name| kind(name).is_some())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            path,
            allowed: Mutex::new(allowed),
        }
    }

    pub fn allowed(&self) -> BTreeSet<String> {
        self.allowed.lock().expect("installs").clone()
    }

    pub fn is_allowed(&self, name: &str) -> bool {
        self.allowed.lock().expect("installs").contains(name)
    }

    pub fn allow(&self, name: &str) -> Result<(), String> {
        if kind(name).is_none() {
            return Err(format!("'{name}' is not a kind of install"));
        }
        let mut allowed = self.allowed.lock().expect("installs");
        if allowed.insert(name.to_string()) {
            self.save(&allowed)?;
        }
        Ok(())
    }

    /// False when it was not on the list.
    pub fn remove(&self, name: &str) -> Result<bool, String> {
        let mut allowed = self.allowed.lock().expect("installs");
        if !allowed.remove(name.trim()) {
            return Ok(false);
        }
        self.save(&allowed)?;
        Ok(true)
    }

    fn save(&self, allowed: &BTreeSet<String>) -> Result<(), String> {
        let body = serde_json::to_string_pretty(&InstallFile {
            kinds: allowed.iter().cloned().collect(),
        })
        .map_err(|err| err.to_string())?;
        let tmp = self.path.with_extension("json.tmp");
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write = || -> std::io::Result<()> {
            let mut file = options.open(&tmp)?;
            file.write_all(body.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::rename(&tmp, &self.path)
        };
        write().map_err(|err| format!("write {}: {err}", self.path.display()))
    }
}

fn kind_json(kind: &Kind) -> serde_json::Value {
    json!({"kind": kind.name, "what": kind.what})
}

/// `GET /v1/installs`: `{"allowed": [{"kind": "npm", "what": "Node packages"}],
/// "kinds": [...every kind...], "kept": [...]}`; `kept` is
/// [`crate::kept::Kept::view`].
pub fn list_response(ctx: &Shared) -> HttpResponse {
    let allowed = ctx.installs.allowed();
    let allowed: Vec<_> = KINDS
        .iter()
        .filter(|kind| allowed.contains(kind.name))
        .map(kind_json)
        .collect();
    let kinds: Vec<_> = KINDS.iter().map(kind_json).collect();
    crate::httpx::json_response(
        200,
        &json!({"allowed": allowed, "kinds": kinds, "kept": ctx.kept.view()}).to_string(),
    )
}

/// `DELETE /v1/installs/{kind}`: asks again before that kind of install.
/// `DELETE /v1/installs/keep-…`: new sandboxes no longer start with that
/// software. The ones there are keep their copy.
pub fn remove_response(
    ctx: &std::sync::Arc<Shared>,
    path: &str,
    backend: Option<&std::sync::Arc<dyn crate::backend::Backend>>,
) -> HttpResponse {
    let name = path.trim_start_matches("/v1/installs/").trim_matches('/');
    let keeps = name.starts_with("keep-");
    let removed = if keeps {
        ctx.kept.remove(name)
    } else {
        ctx.installs.remove(name)
    };
    match removed {
        Ok(true) => {
            let mut event = exeat_core::AuditEvent::new(
                &ctx.session.id,
                "install",
                if keeps {
                    "new sandboxes no longer start with this software".to_string()
                } else {
                    format!("{name} installs ask again")
                },
                "approval",
            );
            event.command = Some(name.to_string());
            ctx.publish_audit(&event);
            let runs_commands = ctx
                .policy
                .agents
                .iter()
                .find(|(_, agent)| agent.exec)
                .map(|(name, _)| name.clone());
            if let (true, Some(backend), Some(agent)) = (keeps, backend, runs_commands) {
                crate::kept::catch_up(ctx, backend, &agent);
            }
            list_response(ctx)
        }
        Ok(false) => crate::httpx::json_response(
            404,
            &json!({"error": if keeps {
                "that software isn't on the list".to_string()
            } else {
                format!("{name} installs are not always allowed")
            }})
            .to_string(),
        ),
        Err(err) => crate::httpx::json_response(500, &json!({"error": err}).to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-installs-{name}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn request(kind: &str, packages: &[&str]) -> InstallRequest {
        InstallRequest {
            kind: kind.into(),
            packages: packages.iter().map(|p| p.to_string()).collect(),
            ..Default::default()
        }
    }

    const ALL_KINDS: [&str; 7] = ["npm", "pip", "cargo", "go", "apt", "rust", "golang"];

    #[test]
    fn package_names_are_names_not_options_or_urls() {
        for (kind, good) in [
            ("npm", "vite"),
            ("npm", "vite@5"),
            ("npm", "@types/node"),
            ("npm", "@types/node@20"),
            ("npm", "three@^0.170.0"),
            ("npm", "typescript@>=5.4"),
            ("npm", "left-pad@*"),
            ("npm", "pkg@latest"),
            ("npm", "lodash.merge@~4.6"),
            ("pip", "requests"),
            ("pip", "requests==2.32.3"),
            ("pip", "uvicorn[standard]>=0.30"),
            ("pip", "foo[bar]>=1,<2"),
            ("pip", "zope.interface"),
            ("cargo", "ripgrep"),
            ("cargo", "ripgrep@14.1.0"),
            ("go", "golang.org/x/tools/gopls@latest"),
            ("go", "github.com/user/repo/cmd/tool@v1.2.3"),
            ("go", "example.com/mod"),
            ("apt", "libssl-dev"),
            ("apt", "g++"),
            ("apt", "python3.11"),
            ("apt", "libfoo=1.2-3"),
            ("rust", "stable"),
            ("rust", "1.80.0"),
            ("rust", "nightly-2024-01-01"),
            ("golang", "1.22.3"),
        ] {
            assert!(valid_package(kind, good), "{kind} refused {good}");
        }
    }

    #[test]
    fn options_urls_paths_and_shell_are_refused_for_every_kind() {
        for bad in [
            "",
            "--registry=http://evil",
            "-g",
            "git+https://github.com/x/y",
            "github:x/y",
            "https://example.com/x.tgz",
            "a b",
            "x;rm -rf /",
            "$(id)",
            "`id`",
            "a\nb",
            "a\tb",
            "file:../x",
            "./foo",
            "../bar",
            ".",
            "..",
            ".hidden",
            "/tmp/baz",
            "/",
            "~/x",
            "~user/x",
            "x/../y",
            "x\\y",
            "\\\\server\\share",
            "x//y",
            "pkg.tgz",
            "pkg-1.0.tar.gz",
            "pkg.tar",
            "pkg.zip",
            "pkg-1.0-py3-none-any.whl",
            "pkg_1.0_amd64.deb",
            "PKG.TGZ",
            "x'y",
            "x\"y",
            "x|y",
            "x&y",
            "x$y",
            "x(y)",
            "x#y",
        ] {
            for kind in ALL_KINDS {
                assert!(!valid_package(kind, bad), "{kind} accepted {bad:?}");
            }
        }
        let long = "a".repeat(201);
        for kind in ALL_KINDS {
            assert!(!valid_package(kind, &long), "{kind} accepted 201 chars");
        }
    }

    #[test]
    fn each_kind_takes_only_its_own_shape_of_name() {
        // npm: no GitHub shorthand, no path in the version, a whole scope.
        for bad in [
            "user/repo",
            "user/repo@1",
            "pkg@user/repo",
            "pkg@1/2",
            "@scope",
            "@scope/",
            "@/pkg",
            "@scope/pkg/extra",
            "@scope/pkg@",
            "pkg@",
            "pkg@1@2",
            "@scope@1/pkg",
            "_private",
            "@scope/_pkg",
            "@scope/.pkg",
        ] {
            assert!(!valid_package("npm", bad), "npm accepted {bad}");
        }
        // pip, cargo, apt and the toolchains: no `/` at all.
        for kind in ["pip", "cargo", "apt", "rust", "golang"] {
            for bad in ["user/repo", "golang.org/x/tools", "@types/node", "a/b==1"] {
                assert!(!valid_package(kind, bad), "{kind} accepted {bad}");
            }
        }
        // go: a dotted domain first, nothing hidden or empty after it.
        for bad in [
            "gopls",
            "user/repo",
            "localhost/x",
            "golang.org/x/.hidden",
            "golang.org/x/tools/",
            "golang.org/x/tools@",
            "golang.org/x/tools@v1/x",
            "golang.org/x/tools@-v1",
            "golang.org/x/tools@v1@v2",
            "golang..org/x",
            ".golang.org/x",
            "go_lang.org/x",
            "@golang.org/x",
            "golang.org/x/tools/gopls@.latest",
        ] {
            assert!(!valid_package("go", bad), "go accepted {bad}");
        }
        assert!(!valid_package("nope", "user/repo"), "unknown kinds: no /");
    }

    #[test]
    fn a_plan_checks_packages_for_its_own_kind() {
        assert!(plan(&request("npm", &["@types/node@20"])).is_ok());
        assert!(plan(&request("npm", &["user/repo"])).is_err());
        assert!(plan(&request("go", &["golang.org/x/tools/gopls@latest"])).is_ok());
        assert!(plan(&request("pip", &["golang.org/x/tools"])).is_err());
        assert!(plan(&request("pip", &["./local"])).is_err());
        assert!(plan(&request("cargo", &["/tmp/crate"])).is_err());
        assert!(plan(&request("apt", &["../x.deb"])).is_err());
    }

    #[test]
    fn every_kinds_download_sites_can_be_opened() {
        for kind in KINDS {
            for site in kind.sites {
                assert_eq!(
                    exeat_core::site::normalize_site(site).as_deref(),
                    Some(*site),
                    "{} lists {site}, which an install grant could not open",
                    kind.name
                );
            }
        }
    }

    #[test]
    fn each_project_gets_its_own_toolbox_and_keeps_it() {
        let root = std::env::temp_dir().join(format!(
            "exeat-toolbox-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let state = root.join("state");
        let a = root.join("a");
        let b = root.join("b");
        let run = root.join("run-1");
        let other_run = root.join("run-2");
        for dir in [&state, &a, &b, &run, &other_run] {
            fs::create_dir_all(dir).unwrap();
        }
        let kept = crate::kept::Kept::load(&state);
        let in_a = prepare_toolbox(&state, Some(&a), &run, &kept).unwrap();
        let in_b = prepare_toolbox(&state, Some(&b), &run, &kept).unwrap();
        assert_ne!(in_a, in_b, "two projects never share a toolbox");
        assert!(in_a.starts_with(state.join(TOOLBOXES_DIR)));
        assert!(in_b.starts_with(state.join(TOOLBOXES_DIR)));
        // The same project, by another spelling of its path, gets its own
        // toolbox back, with what was installed in it.
        fs::write(in_a.join("installed"), "x").unwrap();
        let again = prepare_toolbox(&state, Some(&root.join("b/../a")), &other_run, &kept).unwrap();
        assert_eq!(again, in_a);
        assert!(again.join("installed").exists());
        assert!(!in_b.join("installed").exists());
        // The folder name is a hash, not the project's path.
        let name = in_a.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 32);
        assert!(name.chars().all(|c| c.is_ascii_hexdigit()));
        // No project: a toolbox of the run's own, in its run folder.
        let lone = prepare_toolbox(&state, None, &run, &kept).unwrap();
        let other_lone = prepare_toolbox(&state, None, &other_run, &kept).unwrap();
        assert_eq!(lone, run.join(RUN_TOOLBOX_DIR));
        assert_ne!(lone, other_lone);
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&in_a), 0o777);
            assert_eq!(mode(&lone), 0o777);
            assert_eq!(mode(&state.join(TOOLBOXES_DIR)), 0o700);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn two_first_launches_keep_the_toolbox_they_share() {
        let root = std::env::temp_dir().join(format!(
            "exeat-toolbox-race-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let state = root.join("state");
        let project = root.join("project");
        let run = root.join("run");
        for dir in [&state, &project, &run] {
            fs::create_dir_all(dir).unwrap();
        }
        let kept = std::sync::Arc::new(crate::kept::Kept::load(&state));
        let base = state.join(crate::kept::DIR).join("base");
        fs::create_dir_all(base.join("bin")).unwrap();
        fs::write(base.join("bin/tool"), "kept").unwrap();
        std::os::unix::fs::symlink("tool", base.join("bin/link")).unwrap();
        let mut joins = Vec::new();
        for _ in 0..8 {
            let state = state.clone();
            let project = project.clone();
            let run = run.clone();
            let kept = kept.clone();
            joins.push(std::thread::spawn(move || {
                prepare_toolbox(&state, Some(&project), &run, &kept)
            }));
        }
        let mut dirs = Vec::new();
        for join in joins {
            dirs.push(join.join().unwrap().unwrap());
        }
        assert!(dirs.iter().all(|dir| dir == &dirs[0]));
        let toolbox = &dirs[0];
        assert_eq!(
            fs::read_to_string(toolbox.join("bin/tool")).unwrap(),
            "kept"
        );
        assert!(fs::symlink_metadata(toolbox.join("bin/link"))
            .unwrap()
            .is_symlink());
        fs::write(toolbox.join("bin/tool"), "planted").unwrap();
        let again = prepare_toolbox(&state, Some(&project), &run, &kept).unwrap();
        assert_eq!(again, *toolbox);
        assert_eq!(
            fs::read_to_string(toolbox.join("bin/tool")).unwrap(),
            "planted"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plans_say_what_runs_and_pass_packages_as_arguments() {
        let plan = plan(&InstallRequest {
            kind: "npm".into(),
            packages: vec!["vite".into(), "three".into()],
            global: true,
            why: "build the page".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(plan.label, "install Node packages vite, three");
        assert_eq!(plan.detail, "npm install -g vite three");
        assert_eq!(&plan.argv[..2], &["sh", "-c"]);
        assert_eq!(plan.argv[2], SCRIPT);
        assert_eq!(
            &plan.argv[3..],
            &["exeat-install", "npm", "/work", "1", "vite", "three"]
        );
        assert_eq!(plan.details.project, None);
        assert_eq!(plan.details.why, "build the page");

        let project = super::plan(&InstallRequest {
            kind: "npm".into(),
            project: Some("/work/Ultra-Water".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(project.label, "install the project's Node packages");
        assert_eq!(
            project.detail,
            "cd Ultra-Water && npm install (or pnpm or yarn, by its lockfile)"
        );
        assert_eq!(project.details.project.as_deref(), Some("Ultra-Water"));
        assert_eq!(project.argv[5], "/work/Ultra-Water");

        let rust = super::plan(&request("rust", &[])).unwrap();
        assert_eq!(rust.label, "install Rust");
        assert!(rust.detail.contains("stable"));
        let go = super::plan(&request("golang", &["1.23.4"])).unwrap();
        assert_eq!(go.label, "install Go 1.23.4");
    }

    #[test]
    fn bad_requests_are_refused_with_a_reason() {
        assert!(plan(&request("brew", &["x"]))
            .unwrap_err()
            .contains("npm, pip"));
        assert!(plan(&request("apt", &[]))
            .unwrap_err()
            .contains("system packages"));
        assert!(plan(&request("rust", &["stable", "nightly"])).is_err());
        assert!(plan(&request("npm", &["--registry=x"])).is_err());
        let many: Vec<String> = (0..31).map(|i| format!("p{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(plan(&request("pip", &many)).is_err());
        for project in ["/etc", "/work/../etc", "/workshop", "relative"] {
            let err = plan(&InstallRequest {
                kind: "npm".into(),
                project: Some(project.into()),
                ..Default::default()
            })
            .unwrap_err();
            assert!(err.contains("not a folder in the project"), "{project}");
        }
        assert!(plan(&InstallRequest {
            kind: "pip".into(),
            packages: vec!["x".into()],
            global: true,
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn always_allowed_kinds_are_kept_in_their_own_file() {
        let dir = temp_dir("keep");
        let installs = Installs::load(&dir);
        assert!(installs.allowed().is_empty());
        installs.allow("npm").unwrap();
        assert!(installs.allow("brew").is_err());
        let again = Installs::load(&dir);
        assert!(again.is_allowed("npm"));
        assert!(!again.is_allowed("pip"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(again.remove("npm").unwrap());
        assert!(!again.remove("npm").unwrap());
        assert!(Installs::load(&dir).allowed().is_empty());
        fs::write(dir.join(FILE_NAME), r#"{"kinds":["npm","brew"]}"#).unwrap();
        assert_eq!(
            Installs::load(&dir)
                .allowed()
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["npm"]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_environment_points_every_tool_at_the_toolbox_after_the_system() {
        let env: std::collections::BTreeMap<_, _> = environment().into_iter().collect();
        let path = &env["PATH"];
        assert!(path.starts_with("/toolbox/python/bin:/toolbox/rust/bin:/usr/local/sbin"));
        let system = path.find("/usr/bin").unwrap();
        assert!(path.find("/toolbox/npm/bin").unwrap() > system);
        assert!(path.find("/toolbox/root/usr/bin").unwrap() > system);
        assert_eq!(env["NPM_CONFIG_PREFIX"], "/toolbox/npm");
        assert_eq!(env["CARGO_HOME"], "/toolbox/cargo");
        assert_eq!(env["GOTOOLCHAIN"], "local");
        assert!(env["LD_LIBRARY_PATH"].contains("/toolbox/root/usr/lib/aarch64-linux-gnu"));
        // With CPATH, C++ finds the C headers before its own and can't build.
        assert!(!env.contains_key("CPATH"));
        assert!(env["C_INCLUDE_PATH"].starts_with("/toolbox/root/usr/include:"));
    }

    #[test]
    fn the_install_script_parses() {
        let out = std::process::Command::new("sh")
            .args(["-n", "-c", SCRIPT])
            .output()
            .expect("sh");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// One function of the install script, to run by itself.
    #[cfg(target_os = "linux")]
    fn script_function(name: &str) -> &'static str {
        let start = SCRIPT.find(&format!("\n{name}() {{\n")).expect(name) + 1;
        let end = start + SCRIPT[start..].find("\n}\n").expect(name) + 3;
        &SCRIPT[start..end]
    }

    /// exeat#54: `dpkg-deb -x` and plain tar write a link with ".." in it as
    /// a file without permissions first, which a folder shared from macOS
    /// refuses to open. The linker's package, which gcc needs, has two.
    #[test]
    fn system_packages_unpack_without_tars_placeholder_files() {
        assert!(!SCRIPT.contains("\n        dpkg-deb -x"));
        assert!(SCRIPT.contains("tar -x -P --no-same-owner"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_system_package_with_links_unpacks_and_gets_its_command_names() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        if std::process::Command::new("dpkg-deb")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = temp_dir("deb");
        let pkg = dir.join("pkg");
        for sub in ["DEBIAN", "usr/bin", "usr/lib/gold-ld"] {
            fs::create_dir_all(pkg.join(sub)).unwrap();
        }
        fs::write(
            pkg.join("DEBIAN/control"),
            "Package: x\nVersion: 1\nArchitecture: all\nMaintainer: x <x@x>\nDescription: x\n",
        )
        .unwrap();
        let postinst = pkg.join("DEBIAN/postinst");
        fs::write(
            &postinst,
            "#!/bin/sh\nset -e\nfor p in exeat-pic; do\n  update-alternatives --install /usr/bin/$p \\\n    $p /usr/bin/$p-im6 10 --slave /usr/share/man/$p $p.gz /usr/share/man/$p-im6\ndone\n",
        )
        .unwrap();
        fs::set_permissions(&postinst, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(pkg.join("usr/bin/exeat-pic-im6"), "x").unwrap();
        fs::write(pkg.join("usr/bin/ld.gold"), "x").unwrap();
        symlink("../../bin/ld.gold", pkg.join("usr/lib/gold-ld/ld")).unwrap();
        let deb = dir.join("x.deb");
        let toolbox = dir.join("toolbox");
        fs::create_dir_all(toolbox.join("root")).unwrap();
        fs::create_dir_all(toolbox.join("apt")).unwrap();
        // The stand-in for update-alternatives names /toolbox itself.
        let script = format!(
            "set -eu\nT={t}\nA=$T/apt\n{}{}\ndpkg-deb -b {pkg} {deb} >/dev/null\nunpack {deb}\nlink_alternatives {deb}\n",
            script_function("unpack"),
            script_function("link_alternatives")
                .replace("R=/toolbox/root", &format!("R={}/root", toolbox.display())),
            t = toolbox.display(),
            pkg = pkg.display(),
            deb = deb.display(),
        );
        let out = std::process::Command::new("sh")
            .args(["-c", &script])
            .output()
            .expect("sh");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let root = toolbox.join("root");
        assert_eq!(
            fs::read_link(root.join("usr/lib/gold-ld/ld")).unwrap(),
            PathBuf::from("../../bin/ld.gold")
        );
        assert_eq!(
            fs::read_link(root.join("usr/bin/exeat-pic")).unwrap(),
            root.join("usr/bin/exeat-pic-im6")
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn every_kind_has_sites_that_are_sites() {
        for kind in KINDS {
            assert!(!kind.sites.is_empty(), "{}", kind.name);
            for site in kind.sites {
                assert_eq!(
                    exeat_core::site::normalize_site(site).as_deref(),
                    Some(*site),
                    "{site}"
                );
            }
            assert!(
                SCRIPT.contains(&format!("\n{})", kind.name)),
                "{}",
                kind.name
            );
        }
    }
}
