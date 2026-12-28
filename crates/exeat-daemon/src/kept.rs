//! Software every new sandbox starts with (#85).
//!
//! The person says so on an install's card ("Install for Every Chat"). The rule that what one
//! project installed, or planted, is never on another project's `PATH` stays: nothing is ever
//! copied out of a project's toolbox. The software is installed once more, by the same names from
//! the same registries, in a sandbox of its own that has no project, no agent and no person's
//! folder, into `kept-toolbox/base` in the state directory. No project's sandbox ever mounts that
//! folder. A project's toolbox starts as a **copy** of it (on macOS the copy shares the disk space
//! until something changes), so a project can change its own copy and nobody else's.
//!
//! The chat that asked gets it from there too, so it is downloaded once ([`ready`], then
//! [`Kept::stage`]). A toolbox in use belongs to its sandbox, which may have put links anywhere in
//! it, so the daemon never writes along its paths: it moves a whole copy in under a new name, and a
//! command inside the sandbox puts the pieces in their places.
//!
//! `kept-installs.json` (0600) has the list, and how many places asked for the same software, so
//! an app can suggest it after a few times.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::Backend;
use crate::installs::{self, InstallRequest, Plan};
use crate::state::Shared;

pub const FILE_NAME: &str = "kept-installs.json";
/// Holds `base`, what new toolboxes start from, and `next` while it is made.
pub const DIR: &str = "kept-toolbox";
const BASE: &str = "base";
const NEXT: &str = "next";
/// What `base` holds.
const MANIFEST: &str = "base.json";
/// Downloads kept for the next install. Not worth a copy in every toolbox.
const NOT_COPIED: &str = "cache";
/// A copy of `base` on its way into a toolbox in use is called this and a random name.
const STAGED: &str = ".kept-";
/// Run in the sandbox: moves everything from the first folder to the same place in the second.
/// What is there already stays, because the project may have its own version.
const MERGE: &str = r#"import os, shutil, sys
def put(a, b):
    for name in os.listdir(a):
        x, y = os.path.join(a, name), os.path.join(b, name)
        if os.path.isdir(x) and not os.path.islink(x) and os.path.isdir(y):
            put(x, y)
        elif not os.path.lexists(y):
            shutil.move(x, y)
put(sys.argv[1], sys.argv[2])
shutil.rmtree(sys.argv[1], ignore_errors=True)
"#;
/// Places remembered for one piece of software, and pieces remembered.
const MOST_PLACES: usize = 50;
const MOST_ASKED: usize = 500;

/// Software by the names it is installed by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub kind: String,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub global: bool,
}

impl Item {
    /// The software a request names, or None when it is for one project only: its own
    /// dependencies, or packages added to it.
    pub fn of(plan: &Plan, request: &InstallRequest) -> Option<Item> {
        if plan.details.project.is_some() {
            return None;
        }
        let mut packages = plan.details.packages.clone();
        packages.sort();
        packages.dedup();
        Some(Item {
            kind: plan.kind.name.to_string(),
            packages,
            global: request.global,
        })
    }

    pub fn id(&self) -> String {
        let text = format!(
            "{}\n{}\n{}",
            self.kind,
            self.global,
            self.packages.join("\n")
        );
        let hash = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
        let hex: String = hash.as_ref()[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("keep-{hex}")
    }

    /// "Rust", "ripgrep, fd".
    fn name(&self) -> String {
        let what = installs::kind(&self.kind).map_or(self.kind.as_str(), |k| k.what);
        match (self.packages.is_empty(), self.kind.as_str()) {
            (true, _) => what.to_string(),
            (false, "rust" | "golang") => format!("{what} {}", self.packages.join(", ")),
            _ => self.packages.join(", "),
        }
    }

    fn plan(&self) -> Result<Plan, String> {
        installs::plan(&InstallRequest {
            kind: self.kind.clone(),
            packages: self.packages.clone(),
            global: self.global,
            ..Default::default()
        })
    }
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    items: Vec<Item>,
    /// By [`Item::id`], the places that asked for it: a project toolbox's id or a run's.
    #[serde(default)]
    asked: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Installing,
    Failed,
}

pub struct Kept {
    path: PathBuf,
    dir: PathBuf,
    file: Mutex<File>,
    state: Mutex<BTreeMap<String, State>>,
    /// Installs the person chose this for, by approval id, until each has run.
    promised: Mutex<BTreeSet<String>>,
    /// Which software was put into which toolbox in use. Asked for there again, it is
    /// installed the usual way: something about the copy didn't work.
    filled: Mutex<BTreeSet<(String, String)>>,
    /// Approvals whose answer is still being recorded, so the install waits
    /// until `promise` has been written after `resolve`. Counted: when two
    /// devices answer the same card, the one that comes second must not end
    /// the wait for the first.
    answering: Mutex<BTreeMap<String, usize>>,
    answered: Condvar,
    /// Held while `base` is made, and only then.
    building: Mutex<()>,
    /// Held while `base` is swapped or copied.
    swap: Mutex<()>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Kept {
    pub fn load(state_dir: &Path) -> Self {
        let path = state_dir.join(FILE_NAME);
        let mut file: File = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        // The file is checked like a request: a name in it goes to a command line.
        file.items.retain(|item| item.plan().is_ok());
        Self {
            path,
            dir: state_dir.join(DIR),
            file: Mutex::new(file),
            state: Mutex::default(),
            promised: Mutex::default(),
            filled: Mutex::default(),
            answering: Mutex::default(),
            answered: Condvar::new(),
            building: Mutex::default(),
            swap: Mutex::default(),
        }
    }

    pub fn has(&self, item: &Item) -> bool {
        lock(&self.file).items.contains(item)
    }

    /// How many places have needed this, with `place`.
    pub fn times(&self, item: &Item, place: &str) -> u32 {
        let file = lock(&self.file);
        let before = file.asked.get(&item.id());
        let others = before.map_or(0, |p| p.iter().filter(|p| *p != place).count());
        others as u32 + 1
    }

    /// Counts that `place` needed this. Not after a "Don't Allow": the person doesn't want it.
    pub fn count(&self, item: &Item, place: &str) {
        let mut file = lock(&self.file);
        let id = item.id();
        if !file.asked.contains_key(&id) && file.asked.len() >= MOST_ASKED {
            return;
        }
        let places = file.asked.entry(id).or_default();
        if places.len() < MOST_PLACES && places.insert(place.to_string()) {
            if let Err(err) = self.save(&file) {
                eprintln!("exeat: {err}");
            }
        }
    }

    /// Marks that this approval's answer is being recorded. Call before
    /// `resolve`, so the install that wakes cannot take the promise too soon.
    pub fn begin_answer(&self, approval: &str) {
        *lock(&self.answering)
            .entry(approval.to_string())
            .or_default() += 1;
    }

    pub fn promise(&self, approval: &str) {
        lock(&self.promised).insert(approval.to_string());
    }

    /// Marks that this approval's answer is fully recorded.
    pub fn finish_answer(&self, approval: &str) {
        {
            let mut answering = lock(&self.answering);
            if let Some(count) = answering.get_mut(approval) {
                *count -= 1;
                if *count == 0 {
                    answering.remove(approval);
                }
            }
        }
        self.answered.notify_all();
    }

    pub fn take_promise(&self, approval: &str) -> bool {
        {
            let mut answering = lock(&self.answering);
            while answering.contains_key(approval) {
                answering = self
                    .answered
                    .wait(answering)
                    .unwrap_or_else(|p| p.into_inner());
            }
        }
        lock(&self.promised).remove(approval)
    }

    pub fn add(&self, item: Item) -> Result<(), String> {
        let mut file = lock(&self.file);
        if !file.items.contains(&item) {
            file.items.push(item);
            self.save(&file)?;
        }
        Ok(())
    }

    /// False when there is no such software on the list.
    pub fn remove(&self, id: &str) -> Result<bool, String> {
        let mut file = lock(&self.file);
        let before = file.items.len();
        file.items.retain(|i| i.id() != id);
        // Counted from the start again, or the next ask would suggest it at once.
        file.asked.remove(id);
        if file.items.len() == before {
            return Ok(false);
        }
        self.save(&file)?;
        // Same order as `view` and `behind`: `file`, then `state`.
        lock(&self.state).remove(id);
        Ok(true)
    }

    fn save(&self, file: &File) -> Result<(), String> {
        let body = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
        write_private(&self.path, &body)
            .map_err(|err| format!("write {}: {err}", self.path.display()))
    }

    fn made(&self) -> BTreeSet<String> {
        fs::read(self.dir.join(MANIFEST))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// `[{id, kind, what, name, packages, state}]`, `state` one of `ready`, `installing`,
    /// `failed` and `waiting` (for the next chat that installs or runs something).
    pub fn view(&self) -> serde_json::Value {
        let made = self.made();
        // `file` before `state`, as in `remove`.
        let file = lock(&self.file);
        let state = lock(&self.state);
        file.items
            .iter()
            .map(|i| {
                let id = i.id();
                let now = match state.get(&id) {
                    Some(s) => json!(s),
                    None if made.contains(&id) => json!("ready"),
                    None => json!("waiting"),
                };
                json!({"id": id, "kind": i.kind, "what": installs::kind(&i.kind).map(|k| k.what),
                       "name": i.name(), "packages": i.packages, "state": now})
            })
            .collect()
    }

    /// Fills a new toolbox with a copy of the kept software. An error leaves
    /// the destination as it was: a live toolbox is never removed.
    pub fn start_toolbox(&self, to: &Path) -> Result<(), String> {
        let _held = lock(&self.swap);
        // Another launch may have filled it while this one waited.
        if to.exists() {
            return Ok(());
        }
        let base = self.dir.join(BASE);
        if !base.is_dir() {
            return Ok(());
        }
        let parent = to.parent().ok_or_else(|| {
            format!(
                "copy the kept software: {} has no folder around it",
                to.display()
            )
        })?;
        let name = to.file_name().and_then(|n| n.to_str()).unwrap_or("toolbox");
        let token = exeat_core::policy::random_token(6).unwrap_or_else(|_| "tmp".into());
        let tmp = parent.join(format!(".{name}.{token}"));
        let copied = (|| {
            if tmp.exists() {
                fs::remove_dir_all(&tmp)?;
            }
            copy_tree(&base, &tmp, true)?;
            match fs::rename(&tmp, to) {
                Ok(()) => Ok(()),
                Err(_) if to.exists() => {
                    // The destination appeared; keep it and drop only the copy.
                    let _ = fs::remove_dir_all(&tmp);
                    Ok(())
                }
                Err(err) => Err(err),
            }
        })();
        copied.map_err(|err| {
            let _ = fs::remove_dir_all(&tmp);
            format!("copy the kept software: {err}")
        })
    }

    /// Whether this toolbox can still get this software from `base`: true once.
    pub fn first_fill(&self, item: &Item, place: &str) -> bool {
        lock(&self.filled).insert((item.id(), place.to_string()))
    }

    /// Puts a whole copy of `base` into a toolbox in use, under a name nothing in it has, and
    /// gives where it is and the command that sorts it in from inside the sandbox.
    pub fn stage(&self, toolbox: &Path) -> Result<(PathBuf, Vec<String>), String> {
        let failed = |err: std::io::Error| format!("copy the kept software: {err}");
        let _held = lock(&self.swap);
        let base = self.dir.join(BASE);
        let (Some(parent), true) = (toolbox.parent(), base.is_dir()) else {
            return Err("there is no kept software to copy".into());
        };
        let name = format!(
            "{STAGED}{}",
            exeat_core::policy::random_token(6).unwrap_or_else(|_| "tmp".into())
        );
        // Made beside the toolbox, where the sandbox can't reach, and moved in whole.
        let (tmp, staged) = (parent.join(&name), toolbox.join(&name));
        copy_tree(&base, &tmp, true)
            .and_then(|()| fs::rename(&tmp, &staged))
            .map_err(|err| {
                let _ = fs::remove_dir_all(&tmp);
                failed(err)
            })?;
        let into = installs::TOOLBOX;
        let argv = [
            "python3",
            "-I",
            "-c",
            MERGE,
            &format!("{into}/{name}"),
            into,
        ];
        Ok((staged, argv.map(String::from).to_vec()))
    }

    /// Whether `base` lacks something on the list, or has something that left it.
    fn behind(&self) -> bool {
        let made = self.made();
        // `file` before `state`, as in `remove`.
        let file = lock(&self.file);
        let state = lock(&self.state);
        let wanted: BTreeSet<String> = file.items.iter().map(Item::id).collect();
        wanted
            .iter()
            .any(|id| !made.contains(id) && !state.contains_key(id))
            || made.iter().any(|id| !wanted.contains(id))
    }
}

fn write_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(body)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

/// Copies a folder, links as links. The sandbox's user isn't the host's where the container
/// runtime keeps owners, so everything in the copy may be written by it, as in a toolbox it
/// filled itself; the folders around toolboxes are closed to other users.
fn copy_tree(from: &Path, to: &Path, top: bool) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    fs::set_permissions(to, fs::Permissions::from_mode(0o777))?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        if top && entry.file_name() == NOT_COPIED {
            continue;
        }
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(entry.path())?, &target)?;
        } else if kind.is_dir() {
            copy_tree(&entry.path(), &target, false)?;
        } else if kind.is_file() {
            // On macOS this clones the file.
            fs::copy(entry.path(), &target)?;
            let mode = entry.metadata()?.permissions().mode() & 0o777 | 0o666;
            fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// Brings `base` up to the list, in the background. `agent` is a profile that runs commands
/// (`exec: true`), whose image and tools the installs use.
pub fn catch_up(ctx: &Arc<Shared>, backend: &Arc<dyn Backend>, agent: &str) {
    if !ctx.kept.behind() {
        return;
    }
    let (ctx, backend, agent) = (ctx.clone(), backend.clone(), agent.to_string());
    std::thread::spawn(move || {
        // One at a time; whoever waited looks again at what is left to do.
        let _building = lock(&ctx.kept.building);
        bring_up(&ctx, &backend, &agent);
    });
}

fn bring_up(ctx: &Arc<Shared>, backend: &Arc<dyn Backend>, agent: &str) {
    while ctx.kept.behind() {
        if let Err(err) = make(ctx, backend, agent) {
            ctx.warn(format!(
                "could not prepare the software for every chat: {err}"
            ));
            break;
        }
    }
}

/// Makes `base` hold this software now, for a chat that waits for it, and says whether it does.
/// `again` tries once more what failed before.
pub fn ready(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    agent: &str,
    item: &Item,
    again: bool,
) -> bool {
    let kept = &ctx.kept;
    let id = item.id();
    // Another chat may be getting the same thing; then this one waits for it.
    let _building = lock(&kept.building);
    if again {
        lock(&kept.state).remove(&id);
    }
    bring_up(ctx, backend, agent);
    kept.made().contains(&id)
}

fn make(ctx: &Arc<Shared>, backend: &Arc<dyn Backend>, agent: &str) -> Result<(), String> {
    let kept = &ctx.kept;
    let items = lock(&kept.file).items.clone();
    let wanted: BTreeSet<String> = items.iter().map(Item::id).collect();
    let mut made = kept.made();
    let io = |what: &'static str| move |err: std::io::Error| format!("{what}: {err}");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&kept.dir)
        .map_err(io("make its folder"))?;
    let (base, next) = (kept.dir.join(BASE), kept.dir.join(NEXT));
    if next.exists() {
        fs::remove_dir_all(&next).map_err(io("clear an unfinished one"))?;
    }
    // Taking something out means starting over: nothing says which files were whose.
    if made.iter().any(|id| !wanted.contains(id)) {
        made.clear();
    }
    if made.is_empty() || !base.is_dir() {
        made.clear();
        fs::create_dir(&next).map_err(io("make a new one"))?;
        fs::set_permissions(&next, fs::Permissions::from_mode(0o777)).map_err(io("open it"))?;
    } else {
        copy_tree(&base, &next, true).map_err(io("copy the last one"))?;
    }
    let todo: Vec<Item> = items
        .into_iter()
        .filter(|i| !made.contains(&i.id()))
        .collect();
    if !todo.is_empty() {
        for item in &todo {
            lock(&kept.state).insert(item.id(), State::Installing);
        }
        let done = crate::api::install_apart(ctx, backend, agent, &next, &todo_plans(&todo));
        let mut state = lock(&kept.state);
        let results = match done {
            Ok(results) => results,
            Err(err) => {
                for item in &todo {
                    state.insert(item.id(), State::Failed);
                }
                return Err(err);
            }
        };
        for (item, ok) in todo.iter().zip(results) {
            if ok {
                state.remove(&item.id());
                made.insert(item.id());
            } else {
                state.insert(item.id(), State::Failed);
            }
        }
    }
    let manifest = serde_json::to_vec(&made).map_err(|e| e.to_string())?;
    let old = kept.dir.join("old");
    {
        let _held = lock(&kept.swap);
        let _ = fs::remove_dir_all(&old);
        if base.exists() {
            fs::rename(&base, &old).map_err(io("put the last one aside"))?;
        }
        if !made.is_empty() {
            fs::rename(&next, &base).map_err(io("put the new one in place"))?;
        }
        write_private(&kept.dir.join(MANIFEST), &manifest).map_err(io("write what it holds"))?;
    }
    let _ = fs::remove_dir_all(&old);
    let _ = fs::remove_dir_all(&next);
    Ok(())
}

fn todo_plans(todo: &[Item]) -> Vec<Result<Plan, String>> {
    todo.iter().map(Item::plan).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-kept-{name}-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn item(kind: &str, packages: &[&str], global: bool) -> Option<Item> {
        let request = InstallRequest {
            kind: kind.into(),
            packages: packages.iter().map(|p| p.to_string()).collect(),
            global,
            ..Default::default()
        };
        Item::of(&installs::plan(&request).unwrap(), &request)
    }

    #[test]
    fn only_software_that_stands_alone_can_be_kept() {
        assert!(item("rust", &[], false).is_some());
        assert!(item("npm", &["prettier"], true).is_some());
        assert!(item("pip", &["requests"], false).is_some());
        assert_eq!(item("npm", &["vite"], false), None, "a project's own");
        assert_eq!(item("npm", &[], false), None);
        assert_eq!(item("pip", &[], false), None);
        let (a, b) = (
            item("apt", &["jq", "ffmpeg"], false).unwrap(),
            item("apt", &["ffmpeg", "jq"], false).unwrap(),
        );
        assert_eq!(a.id(), b.id());
        assert_ne!(a.id(), item("apt", &["jq"], false).unwrap().id());
        assert_eq!(a.name(), "ffmpeg, jq");
        assert_eq!(item("rust", &[], false).unwrap().name(), "Rust");
    }

    #[test]
    fn it_counts_places_and_remembers_the_list() {
        let dir = temp("count");
        let rust = item("rust", &[], false).unwrap();
        let kept = Kept::load(&dir);
        assert_eq!(kept.times(&rust, "a"), 1);
        kept.count(&rust, "a");
        kept.count(&rust, "a");
        assert_eq!(kept.times(&rust, "a"), 1, "the same place again");
        kept.count(&rust, "b");
        assert_eq!(kept.times(&rust, "c"), 3);
        kept.add(rust.clone()).unwrap();
        let again = Kept::load(&dir);
        assert!(again.has(&rust));
        assert_eq!(again.times(&rust, "c"), 3);
        assert_eq!(again.view()[0]["state"], "waiting");
        assert_eq!(again.view()[0]["name"], "Rust");
        assert!(again.remove(&rust.id()).unwrap());
        assert!(!again.remove(&rust.id()).unwrap());
        assert_eq!(again.times(&rust, "c"), 1);
        // A name somebody put in the file by hand is checked like any other.
        fs::write(
            dir.join(FILE_NAME),
            r#"{"items":[{"kind":"npm","packages":["--registry=http://x"],"global":true}]}"#,
        )
        .unwrap();
        assert_eq!(Kept::load(&dir).view(), json!([]));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_toolbox_is_a_copy_that_leaves_the_original_alone() {
        let dir = temp("copy");
        let kept = Kept::load(&dir);
        let box1 = dir.join("one");
        kept.start_toolbox(&box1).unwrap();
        assert!(!box1.exists(), "nothing kept yet");
        let base = dir.join(DIR).join(BASE);
        fs::create_dir_all(base.join("cargo/bin")).unwrap();
        fs::create_dir_all(base.join("cache/npm")).unwrap();
        fs::write(base.join("cargo/bin/rustup"), "real").unwrap();
        fs::set_permissions(
            base.join("cargo/bin/rustup"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("rustup", base.join("cargo/bin/cargo")).unwrap();
        std::os::unix::fs::symlink("/etc", base.join("etc")).unwrap();
        kept.start_toolbox(&box1).unwrap();
        assert!(!box1.join("cache").exists());
        assert!(fs::symlink_metadata(box1.join("etc")).unwrap().is_symlink());
        assert_eq!(
            fs::read_link(box1.join("cargo/bin/cargo")).unwrap(),
            Path::new("rustup")
        );
        let copy = box1.join("cargo/bin/rustup");
        assert_eq!(
            fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
            0o777
        );
        fs::write(&copy, "planted").unwrap();
        assert_eq!(
            fs::read_to_string(base.join("cargo/bin/rustup")).unwrap(),
            "real"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The toolbox is the sandbox's own, so nothing outside it changes, whatever it put there.
    #[test]
    fn a_toolbox_in_use_gets_what_it_lacks_and_keeps_its_own() {
        let dir = temp("stage");
        let kept = Kept::load(&dir);
        let own = dir.join("toolboxes/one");
        fs::create_dir_all(own.join("root/usr")).unwrap();
        assert!(kept.stage(&own).is_err(), "nothing kept yet");
        let base = dir.join(DIR).join(BASE);
        fs::create_dir_all(base.join("root/usr/bin")).unwrap();
        fs::create_dir_all(base.join("npm/bin")).unwrap();
        fs::create_dir_all(base.join("cache")).unwrap();
        fs::write(base.join("root/usr/bin/blender"), "real").unwrap();
        fs::write(base.join("root/usr/version"), "kept").unwrap();
        fs::write(base.join("npm/bin/tool"), "kept").unwrap();
        std::os::unix::fs::symlink("blender", base.join("root/usr/bin/b")).unwrap();
        // The project's own version, and a link that leads out of the toolbox.
        fs::write(own.join("root/usr/version"), "own").unwrap();
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, own.join("npm")).unwrap();

        let (staged, argv) = kept.stage(&own).unwrap();
        assert!(!outside.join("bin").exists(), "the daemon follows no link");
        assert!(!own.join("root/usr/bin").exists());
        assert!(staged.join("root/usr/bin/blender").is_file());
        assert!(!staged.join("cache").exists());
        let name = staged.strip_prefix(&own).unwrap().to_str().unwrap();
        assert_eq!(argv[4..], [format!("/toolbox/{name}"), "/toolbox".into()]);
        // The same command, with the folder where it is here.
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..4])
            .args([&staged, &own])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let read = |path: &str| fs::read_to_string(own.join(path)).unwrap();
        assert_eq!(read("root/usr/bin/blender"), "real");
        assert_eq!(read("root/usr/bin/b"), "real");
        assert_eq!(read("root/usr/version"), "own");
        assert!(!staged.exists(), "nothing is left lying around");
        assert!(base.join("root/usr/bin/blender").is_file());

        let blender = item("apt", &["python3-numpy", "blender"], false).unwrap();
        assert!(kept.first_fill(&blender, "one"));
        assert!(!kept.first_fill(&blender, "one"));
        assert!(kept.first_fill(&blender, "two"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn removing_while_listing_does_not_deadlock() {
        let dir = temp("locks");
        let kept = Arc::new(Kept::load(&dir));
        let rust = item("rust", &[], false).unwrap();
        let (done, wait) = std::sync::mpsc::channel();
        let listing = kept.clone();
        let removing = kept.clone();
        let listed = rust.clone();
        let listed_done = done.clone();
        std::thread::spawn(move || {
            for _ in 0..2000 {
                listing.add(listed.clone()).unwrap();
                let _ = listing.view();
                let _ = listing.behind();
            }
            let _ = listed_done.send(());
        });
        let id = rust.id();
        std::thread::spawn(move || {
            for _ in 0..2000 {
                let _ = removing.remove(&id);
                let _ = removing.view();
                let _ = removing.behind();
            }
            let _ = done.send(());
        });
        for _ in 0..2 {
            wait.recv_timeout(std::time::Duration::from_secs(10))
                .expect("remove and view deadlocked");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_starts_of_the_same_toolbox_leave_it_whole() {
        let dir = temp("race");
        let kept = Arc::new(Kept::load(&dir));
        let base = dir.join(DIR).join(BASE);
        fs::create_dir_all(base.join("bin")).unwrap();
        fs::write(base.join("bin/tool"), "kept").unwrap();
        std::os::unix::fs::symlink("tool", base.join("bin/link")).unwrap();
        let dest = dir.join("toolbox");
        let mut joins = Vec::new();
        for _ in 0..8 {
            let kept = kept.clone();
            let dest = dest.clone();
            joins.push(std::thread::spawn(move || kept.start_toolbox(&dest)));
        }
        for join in joins {
            join.join().unwrap().unwrap();
        }
        assert_eq!(fs::read_to_string(dest.join("bin/tool")).unwrap(), "kept");
        assert!(fs::symlink_metadata(dest.join("bin/link"))
            .unwrap()
            .is_symlink());
        // A later start leaves the live copy alone.
        fs::write(dest.join("bin/tool"), "planted").unwrap();
        kept.start_toolbox(&dest).unwrap();
        assert_eq!(
            fs::read_to_string(dest.join("bin/tool")).unwrap(),
            "planted"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_promise_is_taken_only_after_the_answer_is_finished() {
        let dir = temp("promise");
        let kept = Arc::new(Kept::load(&dir));
        kept.begin_answer("ap_1");
        let waiting = kept.clone();
        let taken = std::thread::spawn(move || waiting.take_promise("ap_1"));
        std::thread::sleep(std::time::Duration::from_millis(30));
        kept.promise("ap_1");
        kept.finish_answer("ap_1");
        assert!(taken.join().unwrap());
        assert!(!kept.take_promise("ap_1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_second_answer_does_not_end_the_wait_for_the_first() {
        let dir = temp("two-answers");
        let kept = Arc::new(Kept::load(&dir));
        kept.begin_answer("ap_1");
        // The other device's tap, refused because the card is answered already.
        kept.begin_answer("ap_1");
        kept.finish_answer("ap_1");
        let waiting = kept.clone();
        let taken = std::thread::spawn(move || waiting.take_promise("ap_1"));
        std::thread::sleep(std::time::Duration::from_millis(30));
        kept.promise("ap_1");
        kept.finish_answer("ap_1");
        assert!(taken.join().unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }
}
