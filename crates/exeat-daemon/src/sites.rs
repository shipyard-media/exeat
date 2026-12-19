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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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

    pub fn answer(&self, sandbox: &str, site: &str) -> Option<bool> {
        self.answers
            .lock()
            .expect("site answers")
            .get(&key(sandbox, site))
            .copied()
    }

    pub fn remember(&self, sandbox: &str, site: &str, allowed: bool) {
        self.answers
            .lock()
            .expect("site answers")
            .insert(key(sandbox, site), allowed);
    }

    /// Opens sites for one run while an install the person allowed runs,
    /// and returns what each was before, for [`Sites::restore`].
    pub fn open_for_install(&self, sandbox: &str, sites: &[&str]) -> Vec<(String, Option<bool>)> {
        let mut answers = self.answers.lock().expect("site answers");
        sites
            .iter()
            .map(|site| {
                let before = answers.insert(key(sandbox, site), true);
                (site.to_string(), before)
            })
            .collect()
    }

    /// Puts back the answers [`Sites::open_for_install`] replaced.
    pub fn restore(&self, sandbox: &str, before: Vec<(String, Option<bool>)>) {
        let mut answers = self.answers.lock().expect("site answers");
        for (site, answer) in before {
            match answer {
                Some(answer) => answers.insert(key(sandbox, &site), answer),
                None => answers.remove(&key(sandbox, &site)),
            };
        }
    }

    /// Drops every answer given for one run.
    pub fn forget_run(&self, sandbox: &str) {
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
        let before = sites.open_for_install("sbx_a", &["example.com", "npmjs.org"]);
        assert_eq!(sites.answer("sbx_a", "example.com"), Some(true));
        assert_eq!(sites.answer("sbx_a", "npmjs.org"), Some(true));
        assert_eq!(sites.answer("sbx_b", "npmjs.org"), None);
        sites.restore("sbx_a", before);
        assert_eq!(sites.answer("sbx_a", "example.com"), Some(false));
        assert_eq!(sites.answer("sbx_a", "npmjs.org"), None);
        sites.forget_run("sbx_a");
        assert_eq!(sites.answer("sbx_a", "linkedin.com"), None);
        assert_eq!(sites.answer("sbx_b", "linkedin.com"), Some(false));
        let _ = fs::remove_dir_all(dir);
    }
}
