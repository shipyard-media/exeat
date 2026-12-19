//! Software the agent installs into a sandbox, after the person allows it.
//!
//! The sandbox's root file system is read-only and its user has no
//! privileges, so installs go into `/toolbox`: a folder in the state
//! directory, mounted into every sandbox that runs commands for `exeat mcp`
//! and kept from run to run. Its environment points npm, pip, cargo, rustup
//! and Go there, and system packages are unpacked under `/toolbox/root`.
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
/// The toolbox's folder in the state directory.
pub const TOOLBOX_DIR: &str = "toolbox";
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
/// the ones that see its packages.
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
    let includes = joined(
        std::iter::once(format!("{t}/root/usr/include"))
            .chain(
                triples
                    .iter()
                    .map(|triple| format!("{t}/root/usr/include/{triple}")),
            )
            .collect(),
    );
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
                "{t}/python/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:{t}/bin:{t}/npm/bin:{t}/cargo/bin:{t}/go/bin:{t}/gopath/bin:{t}/root/usr/bin:{t}/root/bin"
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
        ("CPATH", includes),
        ("PKG_CONFIG_PATH", pkgconfig),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect()
}

/// The toolbox folder in the state directory, made on first use. It is
/// world-writable so the sandbox's unprivileged user can write to it where
/// the container runtime keeps host owners (Docker on Linux); the state
/// directory around it is 0700, so no other host user reaches it.
pub fn prepare_toolbox(state_dir: &Path) -> std::io::Result<PathBuf> {
    let dir = state_dir.join(TOOLBOX_DIR);
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777))?;
    }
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

/// A package name as the agent gave it: a name with an optional version
/// (`vite`, `@types/node@20`, `requests==2.32`, `ripgrep@14`,
/// `golang.org/x/tools/gopls@latest`, `libssl-dev`). No spaces, no leading
/// dash (it would be read as an option) and no `:` (no URLs or other
/// sources than the registry).
pub fn valid_package(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('-')
        && name.chars().all(|c| {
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
        })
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
    if let Some(bad) = packages.iter().find(|p| !valid_package(p)) {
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
            kind: kind.name.to_string(),
            what: kind.what.to_string(),
            packages,
            project: for_project.then(|| shown_project.to_string()),
            why: squash(request.why.trim(), 300),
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
/// "kinds": [...every kind...]}`.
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
        &json!({"allowed": allowed, "kinds": kinds}).to_string(),
    )
}

/// `DELETE /v1/installs/{kind}`: asks again before that kind of install.
pub fn remove_response(ctx: &Shared, path: &str) -> HttpResponse {
    let name = path.trim_start_matches("/v1/installs/").trim_matches('/');
    match ctx.installs.remove(name) {
        Ok(true) => {
            let mut event = exeat_core::AuditEvent::new(
                &ctx.session.id,
                "install",
                format!("{name} installs ask again"),
                "approval",
            );
            event.command = Some(name.to_string());
            ctx.publish_audit(&event);
            list_response(ctx)
        }
        Ok(false) => crate::httpx::json_response(
            404,
            &json!({"error": format!("{name} installs are not always allowed")}).to_string(),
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

    #[test]
    fn package_names_are_names_not_options_or_urls() {
        for good in [
            "vite",
            "@types/node@20",
            "three@^0.170.0",
            "requests==2.32.3",
            "uvicorn[standard]>=0.30",
            "ripgrep@14.1.0",
            "golang.org/x/tools/gopls@latest",
            "libssl-dev",
            "g++",
        ] {
            assert!(valid_package(good), "{good}");
        }
        for bad in [
            "",
            "--registry=http://evil",
            "-g",
            "git+https://github.com/x/y",
            "github:x/y",
            "a b",
            "x;rm -rf /",
            "$(id)",
            "`id`",
            "a\nb",
            "file:../x",
        ] {
            assert!(!valid_package(bad), "{bad}");
        }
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
        assert!(path.starts_with("/toolbox/python/bin:/usr/local/sbin"));
        let system = path.find("/usr/bin").unwrap();
        assert!(path.find("/toolbox/npm/bin").unwrap() > system);
        assert!(path.find("/toolbox/root/usr/bin").unwrap() > system);
        assert_eq!(env["NPM_CONFIG_PREFIX"], "/toolbox/npm");
        assert_eq!(env["CARGO_HOME"], "/toolbox/cargo");
        assert_eq!(env["GOTOOLCHAIN"], "local");
        assert!(env["LD_LIBRARY_PATH"].contains("/toolbox/root/usr/lib/aarch64-linux-gnu"));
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
