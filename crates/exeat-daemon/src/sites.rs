//! Sites the person allowed for hosts the policy does not list
//! (`unlisted_sites: ask`).
//!
//! "Always Allow" adds a site to `allowed-sites.json` in the state directory
//! (mode 0600). The shipped policy file is never rewritten. The file is read
//! once at start; the host API lists it and removes from it. Only the host
//! API can change it: the sandbox's control port has no route here.
//!
//! "Allow Once" and "Don't Allow" are remembered for the rest of that one
//! sandbox's run, so the person is not asked again for every request a page
//! makes to the same site. They are forgotten when the run ends.
//!
//! An install the person allowed opens its registry sites for one sandbox
//! while it runs, through an [`InstallGrant`]. Grants are counted apart
//! from the run's answers, never written into them, and go away when the
//! grant is dropped, so an install can neither leave a site open nor undo
//! an answer the person gave. Installs in one sandbox take turns.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

use exeat_core::site::normalize_site;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::httpx::HttpResponse;
use crate::state::Shared;

pub const FILE_NAME: &str = "allowed-sites.json";

#[derive(Default, Serialize, Deserialize)]
struct SiteFile {
    #[serde(default)]
    sites: Vec<String>,
}

pub struct Sites {
    path: PathBuf,
    allowed: Mutex<BTreeSet<String>>,
    /// `sbx_…|site` to the person's answer for that run.
    answers: Mutex<BTreeMap<String, bool>>,
    /// `sbx_…|site` to how many live [`SiteGrant`]s open it.
    install_grants: Mutex<BTreeMap<String, usize>>,
    /// Sandboxes with an install running, and the wait for one to end.
    installing: Mutex<BTreeSet<String>>,
    install_done: Condvar,
    /// A browser's own sandbox to the one it works for: an answer given for
    /// one of them holds in both, so nobody is asked twice about a site.
    beside: Mutex<BTreeMap<String, String>>,
    /// Sites open for one browser while the person has its page.
    for_person: Mutex<BTreeMap<String, BTreeSet<String>>>,
}

/// Sites opened for one sandbox while it holds this. Dropping it closes
/// them again, unless another grant still holds the same site open.
#[must_use = "the sites close again as soon as the grant is dropped"]
pub struct SiteGrant<'a> {
    sites: &'a Sites,
    keys: Vec<String>,
}

impl Drop for SiteGrant<'_> {
    fn drop(&mut self) {
        let mut grants = self
            .sites
            .install_grants
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for key in &self.keys {
            if let Some(count) = grants.get_mut(key) {
                *count -= 1;
                if *count == 0 {
                    grants.remove(key);
                }
            }
        }
    }
}

/// One sandbox's turn to install. Another install in the same sandbox
/// waits until this is dropped.
#[must_use = "the next install starts as soon as the turn is dropped"]
pub struct InstallTurn<'a> {
    sites: &'a Sites,
    sandbox: String,
}

impl Drop for InstallTurn<'_> {
    fn drop(&mut self) {
        self.sites
            .installing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.sandbox);
        self.sites.install_done.notify_all();
    }
}

/// An install's turn in its sandbox and the sites it opens. The sites
/// close before the next install's turn starts.
#[must_use = "the install's sites close as soon as the grant is dropped"]
pub struct InstallGrant<'a> {
    // Fields drop in order: the sites close, then the turn passes on.
    _sites: SiteGrant<'a>,
    _turn: InstallTurn<'a>,
}

impl Sites {
    /// Reads `allowed-sites.json` from `state_dir`. A missing or unreadable
    /// file is an empty list; names that are not a site are dropped.
    pub fn load(state_dir: &Path) -> Self {
        let path = state_dir.join(FILE_NAME);
        let allowed = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<SiteFile>(&bytes).ok())
            .map(|file| {
                file.sites
                    .iter()
                    .filter_map(|site| normalize_site(site))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            path,
            allowed: Mutex::new(allowed),
            answers: Mutex::new(BTreeMap::new()),
            install_grants: Mutex::new(BTreeMap::new()),
            installing: Mutex::new(BTreeSet::new()),
            install_done: Condvar::new(),
            beside: Mutex::new(BTreeMap::new()),
            for_person: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn allowed(&self) -> BTreeSet<String> {
        self.allowed.lock().expect("sites").clone()
    }

    /// Adds a site for good. The caller already checked it with
    /// [`normalize_site`]; anything else is refused.
    pub fn allow(&self, site: &str) -> Result<(), String> {
        let site = normalize_site(site).ok_or_else(|| format!("'{site}' is not a site"))?;
        let mut allowed = self.allowed.lock().expect("sites");
        if allowed.insert(site) {
            self.save(&allowed)?;
        }
        Ok(())
    }

    /// Removes a site. False when it was not on the list.
    pub fn remove(&self, site: &str) -> Result<bool, String> {
        let site = site.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut allowed = self.allowed.lock().expect("sites");
        if !allowed.remove(&site) {
            return Ok(false);
        }
        self.save(&allowed)?;
        drop(allowed);
        // A run that was allowed this site once keeps that answer, but one
        // that only had it from the list asks again.
        Ok(true)
    }

    /// From now on `browser` shares the answers given for `sandbox`.
    pub fn share(&self, browser: &str, sandbox: &str) {
        self.beside
            .lock()
            .expect("shared answers")
            .insert(browser.to_string(), sandbox.to_string());
    }

    fn answers_of(&self, sandbox: &str) -> String {
        self.beside
            .lock()
            .expect("shared answers")
            .get(sandbox)
            .cloned()
            .unwrap_or_else(|| sandbox.to_string())
    }

    /// Opens `sites` for one browser until [`Self::close_for_person`].
    pub fn open_for_person(&self, browser: &str, sites: &[&str]) {
        self.for_person.lock().expect("sites for a person").insert(
            browser.to_string(),
            sites
                .iter()
                .filter_map(|site| normalize_site(site))
                .collect(),
        );
    }

    pub fn close_for_person(&self, browser: &str) {
        self.for_person
            .lock()
            .expect("sites for a person")
            .remove(browser);
    }

    /// The sites open for `browser` because the person has its page.
    pub fn person_sites(&self, browser: &str) -> BTreeSet<String> {
        self.for_person
            .lock()
            .expect("sites for a person")
            .get(browser)
            .cloned()
            .unwrap_or_default()
    }

    pub fn answer(&self, sandbox: &str, site: &str) -> Option<bool> {
        let sandbox = self.answers_of(sandbox);
        self.answers
            .lock()
            .expect("site answers")
            .get(&key(&sandbox, site))
            .copied()
    }

    pub fn remember(&self, sandbox: &str, site: &str, allowed: bool) {
        let sandbox = self.answers_of(sandbox);
        self.answers
            .lock()
            .expect("site answers")
            .insert(key(&sandbox, site), allowed);
    }

    /// Waits for any other install in `sandbox` to finish, then opens
    /// `sites` for that one sandbox until the grant is dropped. The run's
    /// answers are left as they are.
    pub fn open_for_install(&self, sandbox: &str, sites: &[&str]) -> InstallGrant<'_> {
        let turn = self.install_turn(sandbox);
        InstallGrant {
            _sites: self.grant(sandbox, sites),
            _turn: turn,
        }
    }

    /// Waits until no other install runs in `sandbox`, then takes the turn.
    pub fn install_turn(&self, sandbox: &str) -> InstallTurn<'_> {
        let mut installing = self.installing.lock().expect("installs running");
        while installing.contains(sandbox) {
            installing = self
                .install_done
                .wait(installing)
                .expect("installs running");
        }
        installing.insert(sandbox.to_string());
        InstallTurn {
            sites: self,
            sandbox: sandbox.to_string(),
        }
    }

    /// Opens `sites` for `sandbox` until the grant is dropped. Grants
    /// overlap: a site stays open while any grant for it is held.
    pub fn grant(&self, sandbox: &str, sites: &[&str]) -> SiteGrant<'_> {
        let keys: Vec<String> = sites
            .iter()
            .filter_map(|site| normalize_site(site))
            .map(|site| key(sandbox, &site))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut grants = self.install_grants.lock().expect("install grants");
        for key in &keys {
            *grants.entry(key.clone()).or_insert(0) += 1;
        }
        SiteGrant { sites: self, keys }
    }

    /// The sites an install has open for `sandbox` right now.
    pub fn install_sites(&self, sandbox: &str) -> BTreeSet<String> {
        let prefix = format!("{sandbox}|");
        self.install_grants
            .lock()
            .expect("install grants")
            .keys()
            .filter_map(|key| key.strip_prefix(&prefix))
            .map(str::to_string)
            .collect()
    }

    /// Drops every answer given for one run.
    pub fn forget_run(&self, sandbox: &str) {
        self.close_for_person(sandbox);
        self.beside.lock().expect("shared answers").remove(sandbox);
        let prefix = format!("{sandbox}|");
        self.answers
            .lock()
            .expect("site answers")
            .retain(|key, _| !key.starts_with(&prefix));
    }

    fn save(&self, allowed: &BTreeSet<String>) -> Result<(), String> {
        let body = serde_json::to_string_pretty(&SiteFile {
            sites: allowed.iter().cloned().collect(),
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

fn key(sandbox: &str, site: &str) -> String {
    format!("{sandbox}|{site}")
}

/// `GET /v1/sites`: `{"sites": ["linkedin.com", …]}`.
pub fn list_response(ctx: &Shared) -> HttpResponse {
    crate::httpx::json_response(
        200,
        &json!({"sites": ctx.sites.allowed().into_iter().collect::<Vec<_>>()}).to_string(),
    )
}

/// `DELETE /v1/sites/{site}`: takes a site off the list.
pub fn remove_response(ctx: &Shared, path: &str) -> HttpResponse {
    let site = path.trim_start_matches("/v1/sites/").trim_matches('/');
    match ctx.sites.remove(site) {
        Ok(true) => {
            ctx.audit_site(site, "site removed from the allowed list");
            list_response(ctx)
        }
        Ok(false) => crate::httpx::json_response(
            404,
            &json!({"error": format!("{site} is not an allowed site")}).to_string(),
        ),
        Err(err) => crate::httpx::json_response(500, &json!({"error": err}).to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-sites-{name}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn always_allow_is_kept_in_its_own_file() {
        let dir = temp_dir("keep");
        let sites = Sites::load(&dir);
        assert!(sites.allowed().is_empty());
        sites.allow("linkedin.com").unwrap();
        assert!(sites.allow("www.linkedin.com").is_err());
        assert!(sites.allow("co.uk").is_err());
        let again = Sites::load(&dir);
        assert_eq!(
            again.allowed().into_iter().collect::<Vec<_>>(),
            vec!["linkedin.com"]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(again.remove("linkedin.com").unwrap());
        assert!(!again.remove("linkedin.com").unwrap());
        assert!(Sites::load(&dir).allowed().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_bad_file_is_an_empty_list_and_bad_names_are_dropped() {
        let dir = temp_dir("bad");
        fs::write(dir.join(FILE_NAME), "not json").unwrap();
        assert!(Sites::load(&dir).allowed().is_empty());
        fs::write(
            dir.join(FILE_NAME),
            r#"{"sites":["example.com","www.example.com","10.0.0.1","co.uk"]}"#,
        )
        .unwrap();
        assert_eq!(
            Sites::load(&dir).allowed().into_iter().collect::<Vec<_>>(),
            vec!["example.com"]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run_answers_last_for_one_run() {
        let dir = temp_dir("run");
        let sites = Sites::load(&dir);
        sites.remember("sbx_a", "linkedin.com", true);
        sites.remember("sbx_a", "example.com", false);
        sites.remember("sbx_b", "linkedin.com", false);
        assert_eq!(sites.answer("sbx_a", "linkedin.com"), Some(true));
        assert_eq!(sites.answer("sbx_a", "example.com"), Some(false));
        assert_eq!(sites.answer("sbx_b", "linkedin.com"), Some(false));
        // A browser beside it shares its answers, both ways, and takes none
        // along when it ends.
        sites.share("sbx_browser", "sbx_a");
        assert_eq!(sites.answer("sbx_browser", "linkedin.com"), Some(true));
        sites.remember("sbx_browser", "shop.com", true);
        assert_eq!(sites.answer("sbx_a", "shop.com"), Some(true));
        sites.open_for_person("sbx_browser", &["cloudflare.com"]);
        assert!(sites.person_sites("sbx_browser").contains("cloudflare.com"));
        assert!(sites.person_sites("sbx_a").is_empty());
        sites.forget_run("sbx_browser");
        assert!(sites.person_sites("sbx_browser").is_empty());
        assert_eq!(sites.answer("sbx_browser", "linkedin.com"), None);
        assert_eq!(sites.answer("sbx_a", "shop.com"), Some(true));
        sites.forget_run("sbx_a");
        assert_eq!(sites.answer("sbx_a", "linkedin.com"), None);
        assert_eq!(sites.answer("sbx_b", "linkedin.com"), Some(false));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn an_install_grant_opens_sites_for_one_sandbox_and_never_touches_answers() {
        let dir = temp_dir("grant");
        let sites = Sites::load(&dir);
        sites.remember("sbx_a", "example.com", false);
        let grant = sites.open_for_install("sbx_a", &["example.com", "npmjs.org"]);
        assert_eq!(
            sites.install_sites("sbx_a").into_iter().collect::<Vec<_>>(),
            ["example.com", "npmjs.org"]
        );
        assert!(sites.install_sites("sbx_b").is_empty(), "one sandbox only");
        assert!(
            sites.install_sites("sbx").is_empty(),
            "a sandbox id that is a prefix of another gets nothing"
        );
        // The person's answers are not rewritten, in this run or another.
        assert_eq!(sites.answer("sbx_a", "example.com"), Some(false));
        assert_eq!(sites.answer("sbx_a", "npmjs.org"), None);
        assert_eq!(sites.answer("sbx_b", "npmjs.org"), None);
        drop(grant);
        assert!(sites.install_sites("sbx_a").is_empty(), "closed on drop");
        assert_eq!(sites.answer("sbx_a", "example.com"), Some(false));
        assert_eq!(sites.answer("sbx_a", "npmjs.org"), None);
        // Names that are not a site are not opened.
        let grant = sites.grant("sbx_a", &["10.0.0.1", "co.uk", ""]);
        assert!(sites.install_sites("sbx_a").is_empty());
        drop(grant);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn overlapping_grants_are_counted_and_none_leaks_a_permanent_answer() {
        let dir = temp_dir("overlap");
        let sites = Sites::load(&dir);
        let first = sites.grant("sbx_a", &["npmjs.org", "yarnpkg.com"]);
        let second = sites.grant("sbx_a", &["npmjs.org", "npmjs.org"]);
        drop(first);
        // The second grant still holds npmjs.org; yarnpkg.com is closed.
        assert_eq!(
            sites.install_sites("sbx_a").into_iter().collect::<Vec<_>>(),
            ["npmjs.org"]
        );
        let nested = sites.grant("sbx_a", &["npmjs.org"]);
        drop(second);
        assert!(sites.install_sites("sbx_a").contains("npmjs.org"));
        drop(nested);
        assert!(sites.install_sites("sbx_a").is_empty());
        assert!(sites.install_grants.lock().unwrap().is_empty());
        assert_eq!(sites.answer("sbx_a", "npmjs.org"), None);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn installs_in_one_sandbox_take_turns_and_other_sandboxes_do_not_wait() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        let dir = temp_dir("turns");
        let sites = Arc::new(Sites::load(&dir));
        let first = sites.open_for_install("sbx_a", &["npmjs.org"]);
        // Another sandbox goes ahead at once.
        drop(sites.open_for_install("sbx_b", &["pypi.org"]));
        let started = Arc::new(AtomicBool::new(false));
        let second = {
            let sites = sites.clone();
            let started = started.clone();
            std::thread::spawn(move || {
                let grant = sites.open_for_install("sbx_a", &["pypi.org"]);
                started.store(true, Ordering::SeqCst);
                let open = sites.install_sites("sbx_a");
                drop(grant);
                open
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(!started.load(Ordering::SeqCst), "the second install waits");
        drop(first);
        let open = second.join().unwrap();
        assert_eq!(
            open.into_iter().collect::<Vec<_>>(),
            ["pypi.org"],
            "the first install's sites closed before the second began"
        );
        assert!(sites.install_sites("sbx_a").is_empty());
        assert_eq!(sites.answer("sbx_a", "npmjs.org"), None);
        assert_eq!(sites.answer("sbx_a", "pypi.org"), None);
        let _ = fs::remove_dir_all(dir);
    }
}
