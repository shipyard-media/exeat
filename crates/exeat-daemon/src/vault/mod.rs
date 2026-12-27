//! Passwords and keys a person hands over for one place each: a site, or a
//! command. The agent asks by name and never gets the value. See
//! `docs/VAULT.md`.

pub mod api;
pub mod keep;
pub mod seal;

use keep::Keep;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Ids of the saved secrets, with what a list needs when the Keychain can't
/// be read. It allows nothing: where a secret may go is in its own item.
pub const FILE_NAME: &str = "vault.json";
/// Shorter values are refused. Taking a value out of what a program prints
/// tells a program that tries every value which one it is.
pub const MIN_VALUE: usize = 8;
pub const MAX_VALUE: usize = 8 * 1024;
const MAX_NAME: usize = 60;
const MAX_COMMAND: usize = 2000;
/// How long a one-time secret works at its site, if the run goes on.
const ONCE_LIFE: Duration = Duration::from_secs(3600);
const RETRY: Duration = Duration::from_secs(5);

/// One site a value may be sent to, and exactly how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteUse {
    /// The exact host, lower case.
    pub host: String,
    /// The one header that may carry it, lower case.
    pub header: String,
    /// The word before the value (`Bearer`, `Token`), `Basic`, or empty.
    #[serde(default)]
    pub scheme: String,
    /// With `Basic`: the user name it goes with.
    #[serde(default)]
    pub user: String,
}

impl SiteUse {
    /// The header's value for `secret`, or for its placeholder.
    fn presented(&self, secret: &str) -> String {
        match self.scheme.as_str() {
            "" => secret.to_string(),
            "Basic" => exeat_core::basic_credential(&self.user, secret),
            scheme => format!("{scheme} {secret}"),
        }
    }

    /// For the card: `Authorization: Bearer`, `X-Api-Key`.
    pub fn how(&self) -> String {
        let header = self
            .header
            .split('-')
            .map(|part| {
                let mut chars = part.chars();
                chars
                    .next()
                    .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>()
            .join("-");
        match self.scheme.as_str() {
            "" => header,
            "Basic" => format!("{header}: Basic for {}", self.user),
            scheme => format!("{header}: {scheme}"),
        }
    }
}

/// One use the agent asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Use {
    Site(SiteUse),
    /// One run of one command, with the value in one variable.
    Command {
        command: String,
        env: String,
    },
}

impl Use {
    pub fn kind(&self) -> &'static str {
        match self {
            Use::Site(_) => "site",
            Use::Command { .. } => "command",
        }
    }
    pub fn place(&self) -> &str {
        match self {
            Use::Site(site) => &site.host,
            Use::Command { command, .. } => command,
        }
    }
    pub fn how(&self) -> String {
        match self {
            Use::Site(site) => site.how(),
            Use::Command { env, .. } => env.clone(),
        }
    }
}

/// A saved secret, as its Keychain item holds it.
#[derive(Clone, Serialize, Deserialize)]
struct Item {
    id: String,
    /// The family member it belongs to. None is the Mac's owner.
    #[serde(default)]
    person: Option<String>,
    name: String,
    placeholder: String,
    #[serde(default)]
    sites: Vec<SiteUse>,
    /// A command has had it, so what later sandboxes print is checked too.
    #[serde(default)]
    in_commands: bool,
    created: String,
    value: String,
}

impl Drop for Item {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.value);
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Listed {
    #[serde(default)]
    person: Option<String>,
    name: String,
    #[serde(default)]
    created: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_place: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    #[serde(default)]
    secrets: BTreeMap<String, Listed>,
}

/// A value for one site for the rest of one run.
struct Once {
    sandbox: String,
    name: String,
    placeholder: String,
    site: SiteUse,
    value: Zeroizing<String>,
    until: Instant,
}

/// An ask that is up: what a yes to it means.
#[derive(Clone)]
pub struct Ask {
    pub person: Option<String>,
    pub sandbox: String,
    pub name: String,
    pub use_: Use,
    pub type_it: bool,
}

/// What an answered ask gives the caller that waits for it.
pub enum Given {
    Placeholder { placeholder: String, saved: bool },
    Value(Zeroizing<String>),
}

/// What the person typed.
pub struct Typed {
    pub value: Zeroizing<String>,
    pub save: bool,
}

/// What a request with a vault placeholder may do.
pub enum Swap {
    /// No vault placeholder in it.
    None,
    Refused(String),
    /// The headers to send, and what to take out of the answer.
    Send {
        headers: Vec<(String, String)>,
        names: Vec<String>,
        needles: Vec<String>,
    },
}

#[derive(Default)]
struct State {
    items: BTreeMap<String, Item>,
    index: Index,
    once: Vec<Once>,
    asks: BTreeMap<String, Ask>,
    given: BTreeMap<String, Given>,
    /// What each sandbox's commands were given, in every form looked for.
    seen: BTreeMap<String, Vec<String>>,
    keys: seal::Keys,
    tried: Option<Instant>,
    trouble: Option<String>,
}

pub struct Vault {
    path: PathBuf,
    keep: Box<dyn Keep>,
    state: Mutex<State>,
}

/// The start of every vault placeholder. It names nothing and opens nothing
/// by itself.
pub fn placeholder_prefix() -> String {
    format!("{}vault-", exeat_core::brand::placeholder_prefix())
}

impl Vault {
    pub fn open(state_dir: &Path) -> Self {
        let path = state_dir.join(FILE_NAME);
        let index = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let vault = Self {
            path,
            keep: keep::default_keep(state_dir),
            state: Mutex::new(State {
                index,
                ..State::default()
            }),
        };
        drop(vault.loaded());
        vault
    }

    /// The state, after another try at items the Keychain didn't give yet.
    fn loaded(&self) -> std::sync::MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let missing: Vec<String> = state
            .index
            .secrets
            .keys()
            .filter(|id| !state.items.contains_key(*id))
            .cloned()
            .collect();
        if missing.is_empty() || state.tried.is_some_and(|at| at.elapsed() < RETRY) {
            return state;
        }
        state.tried = Some(Instant::now());
        state.trouble = None;
        let mut gone = false;
        for id in missing {
            match self.keep.read(&id) {
                Ok(Some(blob)) => match serde_json::from_slice::<Item>(&blob) {
                    Ok(item) if item.id == id => {
                        state.items.insert(id, item);
                    }
                    _ => state.trouble = Some("a saved item can't be read".into()),
                },
                // Removed in Keychain Access.
                Ok(None) => {
                    state.index.secrets.remove(&id);
                    gone = true;
                }
                Err(err) => state.trouble = Some(err),
            }
        }
        if gone {
            self.save_index(&state);
        }
        state
    }

    fn save_index(&self, state: &State) {
        let write = || -> std::io::Result<()> {
            let tmp = self.path.with_extension("json.tmp");
            let mut file = crate::auditlog::create_private(&tmp, true)?;
            std::io::Write::write_all(&mut file, &serde_json::to_vec_pretty(&state.index)?)?;
            file.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        };
        if let Err(err) = write() {
            eprintln!("{}: write {}: {err}", exeat_core::NAME, self.path.display());
        }
    }

    fn store(&self, state: &mut State, item: Item) -> Result<(), String> {
        let blob = Zeroizing::new(serde_json::to_vec(&item).map_err(|err| err.to_string())?);
        self.keep.write(&item.id, &blob)?;
        let listed = state.index.secrets.entry(item.id.clone()).or_default();
        listed.person = item.person.clone();
        listed.name = item.name.clone();
        listed.created = item.created.clone();
        self.save_index(state);
        state.items.insert(item.id.clone(), item);
        Ok(())
    }

    pub fn can_save(&self) -> bool {
        self.keep.can_save()
    }

    /// Every form of every saved value, for the audit log to keep out.
    pub fn needles(&self) -> Vec<String> {
        self.loaded()
            .items
            .values()
            .flat_map(|item| shapes(&item.value))
            .collect()
    }

    /// The placeholder for a use that needs no new answer: a secret saved
    /// for this site, or typed for it once earlier in this run.
    pub fn ready(
        &self,
        person: Option<&str>,
        sandbox: &str,
        name: &str,
        site: &SiteUse,
    ) -> Option<Given> {
        let mut state = self.loaded();
        state.once.retain(|once| once.until > Instant::now());
        let once = state
            .once
            .iter()
            .rev()
            .find(|o| o.sandbox == sandbox && same_name(&o.name, name) && o.site == *site);
        if let Some(once) = once {
            return Some(Given::Placeholder {
                placeholder: once.placeholder.clone(),
                saved: false,
            });
        }
        find(&state, person, name)
            .filter(|item| item.sites.contains(site))
            .map(|item| Given::Placeholder {
                placeholder: item.placeholder.clone(),
                saved: true,
            })
    }

    /// Where the saved secret of this name goes already. None when there is
    /// none, or it can't be read right now.
    pub fn used_at(&self, person: Option<&str>, name: &str) -> Option<Vec<String>> {
        find(&self.loaded(), person, name).map(places)
    }

    /// Notes what a yes to approval `id` means.
    pub fn put_ask(&self, id: &str, ask: Ask) {
        self.loaded().asks.insert(id.to_string(), ask);
    }

    /// Ends an ask, with what it gave if it was answered.
    pub fn take_ask(&self, id: &str) -> Option<Given> {
        let mut state = self.loaded();
        state.asks.remove(id);
        state.given.remove(id)
    }

    /// The person said yes to approval `id`, typing the value or not. The
    /// allowance is saved before the waiting caller hears of it.
    pub fn settle(&self, id: &str, typed: Option<Typed>) -> Result<bool, String> {
        let mut state = self.loaded();
        let ask = state
            .asks
            .get(id)
            .cloned()
            .ok_or("this was already answered")?;
        let old = find(&state, ask.person.as_deref(), &ask.name).cloned();
        let (mut item, save) = match typed {
            Some(typed) => {
                check_value(&typed.value, &ask.use_)?;
                let mut item = match old {
                    Some(item) => item,
                    None => Item {
                        id: token(8)?,
                        person: ask.person.clone(),
                        name: ask.name.clone(),
                        placeholder: format!("{}{}", placeholder_prefix(), token(16)?),
                        sites: Vec::new(),
                        in_commands: false,
                        created: now(),
                        value: String::new(),
                    },
                };
                zeroize::Zeroize::zeroize(&mut item.value);
                item.value.push_str(&typed.value);
                (item, typed.save)
            }
            None if ask.type_it => return Err("it has to be typed first".into()),
            None => (old.ok_or("it isn't saved any more")?, true),
        };
        let given = match &ask.use_ {
            Use::Site(site) if save => {
                if !item.sites.contains(site) {
                    item.sites.push(site.clone());
                }
                Given::Placeholder {
                    placeholder: item.placeholder.clone(),
                    saved: true,
                }
            }
            Use::Site(site) => {
                let placeholder = format!("{}{}", placeholder_prefix(), token(16)?);
                state.once.push(Once {
                    sandbox: ask.sandbox.clone(),
                    name: ask.name.clone(),
                    placeholder: placeholder.clone(),
                    site: site.clone(),
                    value: Zeroizing::new(item.value.clone()),
                    until: Instant::now() + ONCE_LIFE,
                });
                Given::Placeholder {
                    placeholder,
                    saved: false,
                }
            }
            Use::Command { .. } => {
                item.in_commands = true;
                let forms = shapes(&item.value);
                state
                    .seen
                    .entry(ask.sandbox.clone())
                    .or_default()
                    .extend(forms);
                Given::Value(Zeroizing::new(item.value.clone()))
            }
        };
        if save {
            // A name whose item can't be read gets a new one in its place.
            let stale: Vec<String> = state
                .index
                .secrets
                .iter()
                .filter(|(other, listed)| {
                    **other != item.id
                        && !state.items.contains_key(*other)
                        && listed.person == item.person
                        && same_name(&listed.name, &item.name)
                })
                .map(|(other, _)| other.clone())
                .collect();
            self.store(&mut state, item)
                .map_err(|err| format!("it couldn't be saved: {err}"))?;
            for other in stale {
                let _ = self.keep.remove(&other);
                state.index.secrets.remove(&other);
            }
            self.save_index(&state);
        }
        state.given.insert(id.to_string(), given);
        Ok(save)
    }

    /// Whether anything of this person's goes to `host`, so its connection
    /// has to be read rather than passed through.
    pub fn serves(&self, person: Option<&str>, sandbox: &str, host: &str) -> bool {
        let state = self.loaded();
        state
            .once
            .iter()
            .any(|o| o.sandbox == sandbox && o.site.host == host && o.until > Instant::now())
            || state
                .items
                .values()
                .any(|i| i.person.as_deref() == person && i.sites.iter().any(|s| s.host == host))
    }

    /// Looks for vault placeholders in a request's headers (names in lower
    /// case) and puts the values in where each is allowed. One that isn't
    /// refuses the whole request.
    pub fn swap(
        &self,
        person: Option<&str>,
        sandbox: Option<&str>,
        host: &str,
        https: bool,
        headers: &[(String, String)],
    ) -> Swap {
        let prefix = placeholder_prefix();
        let carries = |value: &str| {
            value.contains(&prefix)
                || value
                    .get(..6)
                    .filter(|word| word.eq_ignore_ascii_case("basic "))
                    .and_then(|_| exeat_core::b64::decode(value[6..].trim()))
                    .is_some_and(|plain| String::from_utf8_lossy(&plain).contains(&prefix))
        };
        if !headers.iter().any(|(_, value)| carries(value)) {
            return Swap::None;
        }
        let Some(sandbox) = sandbox else {
            return Swap::Refused("this secret isn't for this connection".into());
        };
        let mut state = self.loaded();
        let mut out = headers.to_vec();
        let (mut names, mut needles, mut used) = (Vec::new(), Vec::new(), Vec::new());
        for (header, value) in out.iter_mut().filter(|(_, value)| carries(value)) {
            let fits = |site: &SiteUse, placeholder: &str| {
                https
                    && site.host == host
                    && site.header == *header
                    && site.presented(placeholder) == *value
            };
            let once = state.once.iter().find(|o| {
                o.sandbox == sandbox && o.until > Instant::now() && fits(&o.site, &o.placeholder)
            });
            let saved = || {
                state.items.values().find_map(|item| {
                    let site = item.sites.iter().find(|s| fits(s, &item.placeholder))?;
                    (item.person.as_deref() == person).then_some((item, site))
                })
            };
            let (name, real, site) = if let Some(once) = once {
                (once.name.clone(), once.value.clone(), once.site.clone())
            } else if let Some((item, site)) = saved() {
                used.push(item.id.clone());
                let real = Zeroizing::new(item.value.clone());
                (item.name.clone(), real, site.clone())
            } else {
                return Swap::Refused(format!(
                    "The secret in the {header} header may not be sent to {host} that way. It works only at the site, and in the header, that the person allowed. Ask for this use with the secret tool."
                ));
            };
            *value = site.presented(&real);
            needles.extend(shapes(&real));
            needles.push(value.clone());
            names.push(name);
        }
        let stamp = now();
        let mut changed = false;
        for id in used {
            if let Some(listed) = state.index.secrets.get_mut(&id) {
                // To the minute, so a busy script doesn't rewrite the file.
                let same_minute = listed.last_used.as_ref().map(|t| &t[..16.min(t.len())])
                    == Some(&stamp[..16.min(stamp.len())]);
                if !same_minute || listed.last_place.as_deref() != Some(host) {
                    listed.last_used = Some(stamp.clone());
                    listed.last_place = Some(host.to_string());
                    changed = true;
                }
            }
        }
        if changed {
            self.save_index(&state);
        }
        Swap::Send {
            headers: out,
            names,
            needles,
        }
    }

    /// A command of this person's ran with the saved secret of this name.
    pub fn ran_with(&self, person: Option<&str>, name: &str) {
        let mut state = self.loaded();
        let Some(id) = find(&state, person, name).map(|item| item.id.clone()) else {
            return;
        };
        if let Some(listed) = state.index.secrets.get_mut(&id) {
            listed.last_used = Some(now());
            listed.last_place = Some("a command".into());
        }
        self.save_index(&state);
    }

    /// What to take out of anything `sandbox` prints: values its commands
    /// were given, and saved ones that this person's commands had before,
    /// which a file in the project may hold.
    pub fn sandbox_needles(&self, person: Option<&str>, sandbox: &str) -> Vec<String> {
        let state = self.loaded();
        let mut out = state.seen.get(sandbox).cloned().unwrap_or_default();
        for item in state.items.values() {
            if item.in_commands && item.person.as_deref() == person {
                out.extend(shapes(&item.value));
            }
        }
        out
    }

    /// A run ended: what was for that run is gone.
    pub fn forget_run(&self, sandbox: &str) {
        let mut state = self.loaded();
        state.once.retain(|once| once.sandbox != sandbox);
        state.seen.remove(sandbox);
    }

    /// Names and places, for the agent.
    pub fn names(&self, person: Option<&str>) -> Vec<(String, Vec<String>)> {
        self.loaded()
            .items
            .values()
            .filter(|item| item.person.as_deref() == person)
            .map(|item| (item.name.clone(), places(item)))
            .collect()
    }

    /// The person's own list, for Settings.
    pub fn list(&self, person: Option<&str>) -> serde_json::Value {
        let state = self.loaded();
        let mut rows: Vec<serde_json::Value> = state
            .index
            .secrets
            .iter()
            .filter(|(_, listed)| listed.person.as_deref() == person)
            .map(|(id, listed)| {
                let item = state.items.get(id);
                serde_json::json!({
                    "id": id,
                    "name": listed.name,
                    "places": item.map(places).unwrap_or_default(),
                    "commands": item.is_some_and(|item| item.in_commands),
                    "created": listed.created,
                    "last_used": listed.last_used,
                    "last_place": listed.last_place,
                    "readable": item.is_some(),
                })
            })
            .collect();
        rows.sort_by_key(|row| row["name"].as_str().unwrap_or("").to_lowercase());
        serde_json::json!({
            "can_save": self.keep.can_save(),
            "secrets": rows,
        })
    }

    pub fn name_of(&self, person: Option<&str>, id: &str) -> Option<String> {
        self.loaded()
            .index
            .secrets
            .get(id)
            .filter(|listed| listed.person.as_deref() == person)
            .map(|listed| listed.name.clone())
    }

    /// A new value for a saved secret. Where it may go stays as it was.
    pub fn replace(
        &self,
        person: Option<&str>,
        id: &str,
        value: &Zeroizing<String>,
    ) -> Result<(), String> {
        let mut state = self.loaded();
        let mut item = state
            .items
            .get(id)
            .filter(|item| item.person.as_deref() == person)
            .cloned()
            .ok_or("it can't be read right now, so delete it and let it be asked for again")?;
        check_length(value)?;
        for site in &item.sites {
            check_value(value, &Use::Site(site.clone()))?;
        }
        zeroize::Zeroize::zeroize(&mut item.value);
        item.value.push_str(value);
        self.store(&mut state, item)
            .map_err(|err| format!("it couldn't be saved: {err}"))
    }

    /// False when this person has no such secret.
    pub fn delete(&self, person: Option<&str>, id: &str) -> Result<bool, String> {
        let mut state = self.loaded();
        if state
            .index
            .secrets
            .get(id)
            .is_none_or(|listed| listed.person.as_deref() != person)
        {
            return Ok(false);
        }
        self.keep.remove(id)?;
        state.items.remove(id);
        state.index.secrets.remove(id);
        self.save_index(&state);
        Ok(true)
    }

    /// Someone left the family.
    pub fn forget_person(&self, person: &str) -> Result<(), String> {
        let ids: Vec<String> = {
            let state = self.loaded();
            let theirs = |(id, listed): (&String, &Listed)| {
                (listed.person.as_deref() == Some(person)).then(|| id.clone())
            };
            state.index.secrets.iter().filter_map(theirs).collect()
        };
        ids.iter()
            .try_for_each(|id| self.delete(Some(person), id).map(|_| ()))
    }

    pub fn offer_key(&self) -> Result<(String, Vec<u8>), String> {
        self.loaded().keys.offer()
    }

    pub fn unseal(
        &self,
        sealed: &seal::Sealed,
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.loaded().keys.open(sealed, context)
    }
}

fn find<'a>(state: &'a State, person: Option<&str>, name: &str) -> Option<&'a Item> {
    state
        .items
        .values()
        .find(|item| item.person.as_deref() == person && same_name(&item.name, name))
}

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn places(item: &Item) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for site in &item.sites {
        if !out.contains(&site.host) {
            out.push(site.host.clone());
        }
    }
    out
}

fn token(bytes: usize) -> Result<String, String> {
    exeat_core::policy::random_token(bytes).map_err(|err| err.to_string())
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// A name for the card, in the agent's words: letters, digits and a little
/// punctuation, on one line. A name that mentions another site than the one
/// that would receive the value is refused, so a card can't call itself
/// something it isn't.
pub fn check_name(raw: &str, use_: &Use) -> Result<String, String> {
    let name = raw.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>();
    let name = name.join(" ");
    let fine = |c: char| c.is_alphanumeric() || " -_.'()&/+#@".contains(c);
    if name.is_empty() || name.chars().count() > MAX_NAME || !name.chars().all(fine) {
        return Err(format!(
            "name must be a short plain name of up to {MAX_NAME} letters and digits, such as \"Stripe secret key\""
        ));
    }
    if let Use::Site(site) = use_ {
        let words = name.split(|c: char| !(c.is_alphanumeric() || c == '.' || c == '-'));
        for word in words {
            let Some(named) = exeat_core::site::site_of(word.trim_matches('.')) else {
                continue;
            };
            if !exeat_core::site::site_matches(&named, &site.host) {
                return Err(format!(
                    "the name mentions {named}, but the secret would go to {}",
                    site.host
                ));
            }
        }
    }
    Ok(name)
}

/// The host in what the agent gave: `api.example.com` or an https address.
pub fn check_host(raw: &str) -> Result<String, String> {
    let bad = || {
        format!(
            "'{}' is not a site: give one host, such as api.example.com",
            raw.chars().take(100).collect::<String>()
        )
    };
    let host = match raw.trim().split_once("://") {
        Some(("https", rest)) => rest.split(['/', '?', '#']).next().unwrap_or(""),
        Some(_) => return Err("a secret is only sent over https".into()),
        None => raw.trim(),
    };
    let host = host.strip_suffix(":443").unwrap_or(host);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.contains('_') || exeat_core::site::site_of(&host).is_none() {
        return Err(bad());
    }
    Ok(host)
}

/// The header and what goes before the value. With neither given:
/// `Authorization: Bearer`.
pub fn check_site_use(
    host: String,
    header: Option<&str>,
    scheme: Option<&str>,
    user: Option<&str>,
) -> Result<SiteUse, String> {
    const NEVER: &[&str] = &[
        "host",
        "cookie",
        "connection",
        "content-length",
        "content-type",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
        "expect",
        "forwarded",
        "referer",
        "user-agent",
        "origin",
    ];
    let header = header
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .unwrap_or("authorization")
        .to_ascii_lowercase();
    let token = |s: &str| {
        !s.is_empty() && s.len() <= 60 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if !token(&header)
        || NEVER.contains(&header.as_str())
        || header.starts_with("proxy-")
        || crate::httpx::proxy_only(&header)
    {
        return Err(format!(
            "a secret can't go in the {} header",
            header.chars().take(60).collect::<String>()
        ));
    }
    let user = user.map(str::trim).unwrap_or("");
    let scheme = match scheme.map(str::trim) {
        None if !user.is_empty() => "Basic".to_string(),
        None if header == "authorization" => "Bearer".to_string(),
        None | Some("") => String::new(),
        Some(word) if word.eq_ignore_ascii_case("none") => String::new(),
        Some(word) if word.eq_ignore_ascii_case("basic") => "Basic".to_string(),
        Some(word) if word.eq_ignore_ascii_case("bearer") => "Bearer".to_string(),
        Some(word) if token(word) && word.len() <= 20 => word.to_string(),
        Some(_) => return Err("scheme must be one word, such as Bearer, or none".into()),
    };
    if scheme == "Basic" {
        let fine = |c: char| c.is_ascii_graphic() && c != ':';
        if user.is_empty() || user.len() > 100 || !user.chars().all(fine) {
            return Err("Basic needs `user`, the user name that goes with the secret".into());
        }
    } else if !user.is_empty() {
        return Err("`user` is only for Basic".into());
    }
    Ok(SiteUse {
        host,
        header,
        scheme,
        user: user.to_string(),
    })
}

/// The command as the card will show it, whole. Characters that show as
/// nothing, or turn the text around, are refused.
pub fn check_command(command: &str, env: &str) -> Result<Use, String> {
    let command = command.trim();
    if command.is_empty() || command.len() > MAX_COMMAND {
        return Err(format!(
            "a command with a secret must be 1 to {MAX_COMMAND} characters, so the person can read it"
        ));
    }
    let hidden = |c: char| {
        (c.is_control() && c != '\n')
            || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202f}' | '\u{205f}'..='\u{206f}' | '\u{2800}' | '\u{3000}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
            || (c.is_whitespace() && c != ' ' && c != '\n')
    };
    if command.chars().any(hidden) {
        return Err(
            "a command with a secret can't have tabs or characters that don't show, so the person sees all of it"
                .into(),
        );
    }
    let mut letters = env.bytes();
    let fine = letters.next().is_some_and(|b| b.is_ascii_uppercase())
        && letters.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && env.len() <= 60;
    let taken = [
        "PATH",
        "HOME",
        "SHELL",
        "IFS",
        "ENV",
        "PWD",
        "USER",
        "NODE_OPTIONS",
    ];
    if !fine
        || taken.contains(&env)
        || ["LD_", "DYLD_", "BASH", "GIT_", "PYTHON"]
            .iter()
            .any(|p| env.starts_with(p))
        || env.starts_with(&exeat_core::brand::env_prefix())
        || env.ends_with("_PROXY")
    {
        return Err(format!(
            "'{}' can't be the variable: use a name such as API_KEY",
            env.chars().take(60).collect::<String>()
        ));
    }
    Ok(Use::Command {
        command: command.to_string(),
        env: env.to_string(),
    })
}

fn check_length(value: &str) -> Result<(), String> {
    if value.chars().count() < MIN_VALUE {
        return Err(format!(
            "it has fewer than {MIN_VALUE} characters, which is too short to keep hidden"
        ));
    }
    if value.len() > MAX_VALUE {
        return Err("it is too long".into());
    }
    Ok(())
}

fn check_value(value: &str, use_: &Use) -> Result<(), String> {
    check_length(value)?;
    if value.contains(&placeholder_prefix()) {
        return Err("that is a stand-in, not the real one".into());
    }
    let bad = |c: char| match use_ {
        Use::Site(_) => c.is_control(),
        Use::Command { .. } => c == '\0',
    };
    if value.chars().any(bad) {
        return Err("it has characters that can't be used here".into());
    }
    Ok(())
}

/// A value as programs commonly write it: itself, inside JSON, in an
/// address, in hex, and in base64 at each of the three places it can start.
pub fn shapes(value: &str) -> Vec<String> {
    let bytes = value.as_bytes();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let percent = |upper: bool| -> String {
        bytes
            .iter()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (*b as char).to_string()
                }
                b if upper => format!("%{b:02X}"),
                b => format!("%{b:02x}"),
            })
            .collect()
    };
    let json = serde_json::to_string(value).unwrap_or_default();
    let mut out = vec![
        value.to_string(),
        json.trim_matches('"').to_string(),
        percent(true),
        percent(false),
        hex.to_uppercase(),
        hex,
    ];
    if json.len() > 2 {
        // `trim_matches` would also take a quote the value ends in.
        out[1] = json[1..json.len() - 1].to_string();
    }
    for skip in 0..3usize {
        let mut padded = vec![0u8; skip];
        padded.extend_from_slice(bytes);
        let coded = exeat_core::b64::encode(&padded);
        // Only the characters that the value alone decides: whatever stands
        // before and after it changes the ones at the ends.
        let start = (skip * 8).div_ceil(6);
        let end = (skip + bytes.len()) * 8 / 6;
        let middle = &coded[start..end];
        if middle.len() >= 8 {
            out.push(middle.to_string());
            out.push(middle.replace('+', "-").replace('/', "_"));
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(host: &str) -> SiteUse {
        check_site_use(host.into(), None, None, None).unwrap()
    }

    #[test]
    fn names_say_what_they_are() {
        let to = |host: &str| Use::Site(site(host));
        let ok = |name: &str, host: &str| check_name(name, &to(host));
        assert_eq!(
            ok("  Stripe   secret key ", "api.stripe.com").unwrap(),
            "Stripe secret key"
        );
        assert!(ok("Booking.com password", "api.booking.com").is_ok());
        assert!(ok("Contraseña de la API", "api.example.com").is_ok());
        for bad in [
            "",
            "two\nlines",
            "flip \u{202e}ped",
            "bank.com password",
            "https://apple.com",
            "x\u{200b}y",
        ] {
            assert!(ok(bad, "evil.example").is_err(), "{bad:?}");
        }
        assert!(ok(&"a".repeat(61), "api.example.com").is_err());
    }

    #[test]
    fn a_site_is_one_https_host() {
        assert_eq!(check_host("API.Example.com").unwrap(), "api.example.com");
        assert_eq!(
            check_host("https://api.example.com/v1?x=1").unwrap(),
            "api.example.com"
        );
        for bad in [
            "http://api.example.com",
            "10.0.0.1",
            "localhost",
            "*.example.com",
            "a.example.com:8443",
            "https://good.com@evil.com",
            "exämple.com",
            "co.uk",
            "",
        ] {
            assert!(check_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn headers_are_exact_and_never_ones_the_connection_needs() {
        let of = |h, s, u| check_site_use("a.example.com".into(), h, s, u);
        assert_eq!(of(None, None, None).unwrap().how(), "Authorization: Bearer");
        assert_eq!(
            of(Some("x-api-key"), None, None).unwrap().how(),
            "X-Api-Key"
        );
        let basic = of(None, None, Some("sam")).unwrap();
        assert_eq!(basic.how(), "Authorization: Basic for sam");
        assert_eq!(
            basic.presented("pw"),
            exeat_core::basic_credential("sam", "pw")
        );
        for bad in ["host", "cookie", "proxy-authorization", "a b", "x:y"] {
            assert!(of(Some(bad), None, None).is_err(), "{bad}");
        }
        assert!(of(None, Some("two words"), None).is_err());
        assert!(of(None, Some("basic"), None).is_err());
        assert!(of(None, Some("bearer"), Some("sam")).is_err());
    }

    #[test]
    fn a_command_shows_whole_or_not_at_all() {
        assert!(check_command("npm publish\nls", "NPM_TOKEN").is_ok());
        for (command, env) in [
            ("", "A_KEY"),
            ("x\u{202e}y", "A_KEY"),
            ("x\u{200b}y", "A_KEY"),
            ("x\ty", "A_KEY"),
            ("x\u{a0}y", "A_KEY"),
            ("ls", "PATH"),
            ("ls", "LD_PRELOAD"),
            ("ls", "HTTPS_PROXY"),
            ("ls", "a_key"),
            ("ls", "A=B"),
            ("ls", ""),
        ] {
            assert!(check_command(command, env).is_err(), "{command:?} {env}");
        }
        assert!(check_command(&"x".repeat(MAX_COMMAND + 1), "A_KEY").is_err());
    }

    #[test]
    fn common_forms_of_a_value_are_found_wherever_it_stands() {
        let value = "made up/value+\"é";
        let needles = shapes(value);
        let gone = |text: &str| {
            let text = exeat_core::redact(text, &needles);
            text.contains("[redacted]")
        };
        assert!(gone(&format!("x {value} y")));
        assert!(gone(&serde_json::json!({ "v": value }).to_string()));
        assert!(gone("q=made%20up%2Fvalue%2B%22%C3%A9&z"));
        for before in ["", "a", "ab", "abc", "user:"] {
            for after in ["", "z", "zz"] {
                let coded = exeat_core::b64::encode(format!("{before}{value}{after}").as_bytes());
                assert!(gone(&coded), "{before} {after}");
                assert!(gone(&coded.replace('+', "-").replace('/', "_")));
            }
        }
    }
}
