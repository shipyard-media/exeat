//! How much of the computer the workspace gets.
//!
//! A sandbox that runs commands for `exeat mcp` used to have what the
//! container engine gives any container: 1 GB of memory on a Mac, and no
//! disk of its own, so a build ran out of one and crawled through a shared
//! folder for the other. Here is what it gets instead.
//!
//! **Memory.** A coding job starts with a quarter of the Mac's, between 2
//! and 8 GB, and less while macOS says it is short. A running sandbox can't
//! grow, so when a command is stopped for lack of memory, `exeat mcp` starts
//! a new one with twice as much, up to half of the Mac's and never more than
//! 16 GB. The engine takes memory from the Mac only as the sandbox uses it,
//! and gives all of it back when the sandbox stops.
//!
//! The coding agent of a job gets the same as the commands do (#103): it
//! runs the project's tests while it works.
//!
//! **Disk.** On Apple's engine, a project gets a disk of its own at
//! [`DISK`], for what builds and downloads leave behind. It is only a cache:
//! work is in the project folder and software in the toolbox. The disk is
//! kept from run to run, so the next build starts where the last one ended.
//! Only the newest few are kept, and one whose project is gone goes too.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::backend::{Backend, Mount, SandboxSpec};
use crate::state::Shared;

const GB: u64 = 1024;
/// The most a sandbox ever gets, in megabytes.
const MOST: u64 = 16 * GB;

/// Whether the computer has memory to spare, as macOS puts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Spare {
    #[default]
    Plenty,
    Short,
    None,
}

/// The computer the sandboxes run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Computer {
    pub memory_mb: u64,
    pub cores: u32,
    pub spare: Spare,
}

/// What a sandbox gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    pub memory_mb: u64,
    pub cpus: u32,
    /// How many things a build does at once: each compiler takes about a
    /// gigabyte.
    pub at_once: u32,
}

impl Computer {
    /// This computer, or None when it doesn't say.
    pub fn this() -> Option<Self> {
        if cfg!(target_os = "macos") {
            let said = Command::new("/usr/sbin/sysctl")
                .args([
                    "-n",
                    "hw.memsize",
                    "hw.logicalcpu",
                    "kern.memorystatus_vm_pressure_level",
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()?;
            Self::from_sysctl(&String::from_utf8_lossy(&said.stdout))
        } else {
            let said = fs::read_to_string("/proc/meminfo").ok()?;
            let kb = |name: &str| -> Option<u64> {
                let line = said.lines().find(|l| l.starts_with(name))?;
                line.split_whitespace().nth(1)?.parse().ok()
            };
            let (all, free) = (kb("MemTotal:")?, kb("MemAvailable:").unwrap_or(0));
            Some(Self {
                memory_mb: all / 1024,
                cores: std::thread::available_parallelism().map_or(2, |n| n.get() as u32),
                spare: match free * 100 / all.max(1) {
                    0..=4 => Spare::None,
                    5..=14 => Spare::Short,
                    _ => Spare::Plenty,
                },
            })
        }
    }

    fn from_sysctl(said: &str) -> Option<Self> {
        let mut lines = said.lines().map(|l| l.trim().parse::<u64>().ok());
        let bytes = lines.next()??;
        let cores = lines.next().flatten().unwrap_or(4);
        Some(Self {
            memory_mb: bytes / (1024 * 1024),
            cores: cores as u32,
            // 1 is normal, 2 a warning, 4 critical.
            spare: match lines.next().flatten() {
                Some(2) => Spare::Short,
                Some(n) if n > 2 => Spare::None,
                _ => Spare::Plenty,
            },
        })
    }

    /// The most a sandbox may have now.
    fn most(&self) -> u64 {
        let share = match self.spare {
            Spare::Plenty => self.memory_mb / 2,
            Spare::Short => self.memory_mb * 3 / 8,
            Spare::None => self.memory_mb / 4,
        };
        share.clamp(2 * GB, MOST)
    }

    /// What a new sandbox gets. `job`: a coding job's. `more_than`: one with
    /// this many megabytes was too small. It is the same size again when
    /// there is no more to give, and then does one thing at a time.
    pub fn room(&self, job: bool, more_than: Option<u64>) -> Room {
        let first = if job {
            let share = match self.spare {
                Spare::Plenty => self.memory_mb / 4,
                Spare::Short => self.memory_mb * 3 / 16,
                Spare::None => self.memory_mb / 8,
            };
            share.clamp(2 * GB, 8 * GB)
        } else if self.memory_mb >= 16 * GB && self.spare == Spare::Plenty {
            2 * GB
        } else {
            GB
        };
        let cpus = if job || more_than.is_some() {
            self.cores.saturating_sub(2).clamp(2, 8)
        } else {
            self.cores.clamp(1, 4)
        };
        let (memory_mb, stuck) = match more_than {
            None => (first, false),
            Some(had) => {
                let next = (had * 2).max(first).min(self.most()).max(had);
                (next, next <= had)
            }
        };
        let at_once = if stuck {
            1
        } else {
            u32::try_from(memory_mb / GB).unwrap_or(cpus).clamp(1, cpus)
        };
        Room {
            memory_mb,
            cpus,
            at_once,
        }
    }
}

/// Puts these in the environment, in place of any with the same names.
pub fn set(env: &mut Vec<(String, String)>, new: Vec<(String, String)>) {
    env.retain(|(key, _)| !new.iter().any(|(k, _)| k == key));
    env.extend(new);
}

/// The environment that goes with it.
pub fn environment(room: &Room) -> Vec<(String, String)> {
    vec![("CARGO_BUILD_JOBS".into(), room.at_once.to_string())]
}

/// Reads how often the system stopped something for lack of memory: in the
/// sandbox's own group where that is told apart, else in its whole machine.
pub const OOM_COUNT: &str =
    "cat /sys/fs/cgroup/memory.events /proc/vmstat 2>/dev/null | sed -n 's/^oom_kill //p' | head -n 1";
/// The same where sandboxes share a machine: nothing when only that knows.
pub const OOM_COUNT_OF_GROUP: &str =
    "sed -n 's/^oom_kill //p' /sys/fs/cgroup/memory.events 2>/dev/null";

/// Whether something in the sandbox was stopped for lack of memory since the
/// last time this looked.
pub fn ran_out(
    ctx: &Shared,
    backend: &Arc<dyn Backend>,
    record: &crate::state::SandboxRecord,
    out: &crate::backend::ExecOutput,
    took: Duration,
) -> bool {
    if record.memory_mb.is_none()
        || !may_be_out_of_memory(out.code, &[&out.stdout, &out.stderr], took)
    {
        return false;
    }
    let said = backend.exec(
        &record.container_id,
        &crate::backend::ExecRequest {
            argv: ["sh", "-c", backend.oom_count()].map(String::from).to_vec(),
            stdin: Vec::new(),
            env: Vec::new(),
            timeout: Duration::from_secs(5),
            max_output: 64,
            wait_allowance: Duration::ZERO,
            waiting: None,
        },
    );
    let count = said
        .ok()
        .and_then(|said| String::from_utf8_lossy(&said.stdout).trim().parse().ok())
        .unwrap_or(0);
    let before = ctx
        .ran_out
        .lock()
        .expect("ran out")
        .insert(record.id.clone(), count)
        .unwrap_or(0);
    count > before
}

/// How often [`watch`] looks.
const LOOK_EVERY: Duration = Duration::from_secs(15);

/// Says so on the record when something in a coding agent's sandbox was
/// stopped for lack of memory. The agent goes on as if a test had failed, so
/// whoever started it has to give it a larger one (`more_than`).
pub fn watch(ctx: Arc<Shared>, backend: Arc<dyn Backend>, id: String, every: Option<Duration>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(every.unwrap_or(LOOK_EVERY));
        let record = match ctx.sandboxes.lock().expect("sandboxes").get(&id) {
            Some(r) if r.status == "running" && !r.stop_requested => r.clone(),
            _ => return,
        };
        let nothing = crate::backend::ExecOutput::default();
        if ran_out(&ctx, &backend, &record, &nothing, LOOK_EVERY) {
            if let Some(r) = ctx.sandboxes.lock().expect("sandboxes").get_mut(&id) {
                r.ran_out = true;
            }
            return;
        }
    });
}

/// Whether a command that ended like this is worth asking about. One that
/// took a while is, because a build says little about why a part of it died.
pub fn may_be_out_of_memory(code: Option<i32>, output: &[&[u8]], took: Duration) -> bool {
    const SIGNS: &[&str] = &[
        "Killed",
        "SIGKILL",
        "signal 9",
        "signal: 9",
        "out of memory",
        "Out of memory",
        "Cannot allocate memory",
        "MemoryError",
    ];
    took >= Duration::from_secs(5)
        || code == Some(137)
        || output.iter().any(|text| {
            let text = String::from_utf8_lossy(text);
            SIGNS.iter().any(|sign| text.contains(sign))
        })
}

// ---------- the disk ----------

/// Where the disk is in the sandbox.
pub const DISK: &str = "/build";
/// Its size as the engine sees it. It takes from the Mac only what is
/// written to it.
pub const DISK_SIZE: &str = "64G";
/// The folder in the state directory with a note for each disk.
const NOTES_DIR: &str = "build-disks";
/// How many are kept.
const KEPT: usize = 3;
/// Without this much left on the Mac, in megabytes, there is no disk.
const LEFT_FREE_MB: u64 = 20 * GB;
/// How long a new sandbox waits for the one before it to let go.
const HANDOVER: Duration = Duration::from_secs(15);

/// The disks in use, by name, with the sandbox that has each. One can be in
/// one sandbox at a time.
#[derive(Debug, Default)]
pub struct Disks(Mutex<BTreeMap<String, String>>);

impl Disks {
    /// Whether no sandbox has one.
    pub fn is_free(&self) -> bool {
        self.0.lock().expect("build disks").is_empty()
    }
}

/// A disk that a sandbox has, until this is dropped.
pub struct Held {
    ctx: Arc<Shared>,
    pub name: String,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.ctx
            .build_disks
            .0
            .lock()
            .expect("build disks")
            .remove(&self.name);
    }
}

fn claim(ctx: &Arc<Shared>, name: &str, sandbox: &str) -> Option<Held> {
    let started = Instant::now();
    loop {
        let holder = {
            let mut held = ctx.build_disks.0.lock().expect("build disks");
            match held.get(name) {
                None => {
                    held.insert(name.to_string(), sandbox.to_string());
                    return Some(Held {
                        ctx: Arc::clone(ctx),
                        name: name.to_string(),
                    });
                }
                Some(holder) => holder.clone(),
            }
        };
        let going = match ctx.sandboxes.lock().expect("sandboxes").get(&holder) {
            // A coding agent's is over once its step is, so that is worth a short wait too.
            Some(record) => {
                record.stop_requested
                    || record.status != "running"
                    || !record
                        .agent
                        .as_deref()
                        .and_then(|agent| ctx.policy.agent(agent))
                        .is_some_and(|profile| profile.exec)
            }
            None => false,
        };
        if !going || started.elapsed() > HANDOVER {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The environment that sends what builds and downloads leave to the disk.
/// What `cargo install` makes still goes to the toolbox, where it is found.
pub fn disk_environment() -> Vec<(String, String)> {
    [
        ("TMPDIR", format!("{DISK}/tmp")),
        ("CARGO_HOME", format!("{DISK}/cargo")),
        (
            "CARGO_INSTALL_ROOT",
            format!("{}/cargo", crate::installs::TOOLBOX),
        ),
        ("CARGO_TARGET_DIR", format!("{DISK}/target")),
        ("NPM_CONFIG_CACHE", format!("{DISK}/npm")),
        ("PIP_CACHE_DIR", format!("{DISK}/pip")),
        ("GOCACHE", format!("{DISK}/go-build")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// Starts the sandbox with the disk. If it can't start with it, it starts
/// without, and the disk is made again next time.
pub fn run(
    ctx: &Shared,
    backend: &Arc<dyn Backend>,
    spec: &SandboxSpec,
    disk: Option<Held>,
) -> (anyhow::Result<String>, Option<Held>) {
    if let Some(held) = disk {
        let mut with = spec.clone();
        set(&mut with.env, disk_environment());
        with.command = on_disk(with.command);
        with.mounts.push(Mount {
            source: PathBuf::from(&held.name),
            target: DISK.into(),
            readonly: false,
        });
        match backend.run(&with) {
            Ok(id) => return (Ok(id), Some(held)),
            Err(err) => {
                eprintln!(
                    "{}: starting without a disk for builds: {err:#}",
                    exeat_core::NAME
                );
                let _ = fs::remove_file(ctx.state_dir.join(NOTES_DIR).join(&held.name));
                // What is left of a container that didn't come up.
                let _ = backend.remove(&spec.name);
                let _ = backend.remove_disk(&held.name);
            }
        }
    }
    (backend.run(spec), None)
}

/// Puts an empty folder for temporary files on the disk, then runs the
/// command. What an earlier sandbox left in it goes.
pub fn on_disk(command: Vec<String>) -> Vec<String> {
    let mut all = vec![
        "sh".to_string(),
        "-c".into(),
        format!("rm -rf {DISK}/tmp 2>/dev/null; mkdir -p {DISK}/tmp; exec \"$@\""),
        "exeat-disk".into(),
    ];
    all.extend(command);
    all
}

fn disk_name(project: &Path) -> Option<String> {
    let id = crate::installs::project_toolbox_dir(Path::new(""), project)
        .file_name()?
        .to_str()?
        .to_string();
    Some(format!("{}-build-{id}", exeat_core::NAME))
}

fn free_mb(dir: &Path) -> Option<u64> {
    let said = Command::new("df")
        .arg("-Pk")
        .arg(dir)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&said.stdout).into_owned();
    let kb: u64 = text
        .lines()
        .nth(1)?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()?;
    Some(kb / 1024)
}

/// The project's disk, made on first use, for `sandbox`. None when the
/// engine has none, another sandbox has it, or the Mac is nearly full: then
/// everything goes where it went before there was one.
pub fn disk(
    ctx: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
    project: &Path,
    sandbox: &str,
    image: &str,
    network: &str,
) -> Option<Held> {
    if !backend.has_disks() {
        return None;
    }
    let name = disk_name(project)?;
    let held = claim(ctx, &name, sandbox)?;
    let notes = ctx.state_dir.join(NOTES_DIR);
    fs::create_dir_all(&notes).ok()?;
    let note = notes.join(&name);
    tidy(ctx, backend, &notes, &name);
    if free_mb(&ctx.state_dir).is_some_and(|free| free < LEFT_FREE_MB) {
        eprintln!(
            "{}: the disk is nearly full, so builds get none of their own",
            exeat_core::NAME
        );
        return None;
    }
    if !note.exists() || !backend.disk_exists(&name) {
        let _ = fs::remove_file(&note);
        if let Err(err) = backend.make_disk(&name, DISK_SIZE, image, network) {
            eprintln!("{}: no disk for builds: {err:#}", exeat_core::NAME);
            let _ = backend.remove_disk(&name);
            return None;
        }
    }
    // Writing it says when it was last used.
    fs::write(&note, project.as_os_str().as_encoded_bytes()).ok()?;
    Some(held)
}

/// Removes the disks of projects that are gone, and all but the newest few.
/// `keep` is about to be used. Only disks that a note here names are
/// touched.
fn tidy(ctx: &Shared, backend: &Arc<dyn Backend>, notes: &Path, keep: &str) {
    use std::os::unix::ffi::OsStringExt;
    let mut all: Vec<(std::time::SystemTime, String, PathBuf)> = fs::read_dir(notes)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            let used = entry.metadata().ok()?.modified().ok()?;
            let project = std::ffi::OsString::from_vec(fs::read(entry.path()).ok()?);
            Some((used, name, PathBuf::from(project)))
        })
        .filter(|(_, name, _)| name != keep)
        .collect();
    all.sort_by_key(|(used, _, _)| std::cmp::Reverse(*used));
    let mut left = 0;
    for (_, name, project) in all {
        if left + 1 < KEPT && project.is_dir() {
            left += 1;
            continue;
        }
        let in_use = ctx
            .build_disks
            .0
            .lock()
            .expect("build disks")
            .contains_key(&name);
        if !in_use && backend.remove_disk(&name).is_ok() {
            let _ = fs::remove_file(notes.join(&name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(gb: u64, spare: Spare) -> Computer {
        Computer {
            memory_mb: gb * GB,
            cores: 10,
            spare,
        }
    }

    #[test]
    fn a_job_gets_a_share_that_leaves_the_mac_room() {
        let start = |gb, spare| mac(gb, spare).room(true, None).memory_mb / GB;
        for (gb, plenty, short, none) in [(8, 2, 2, 2), (16, 4, 3, 2), (24, 6, 4, 3), (64, 8, 8, 8)]
        {
            assert_eq!(start(gb, Spare::Plenty), plenty, "{gb}");
            assert_eq!(start(gb, Spare::Short), short, "{gb}");
            assert_eq!(start(gb, Spare::None), none, "{gb}");
        }
        // A chat that only looks at a file needs little.
        assert_eq!(mac(16, Spare::Plenty).room(false, None).memory_mb, 2 * GB);
        assert_eq!(mac(8, Spare::Plenty).room(false, None).memory_mb, GB);
        assert_eq!(mac(16, Spare::Short).room(false, None).memory_mb, GB);
        assert_eq!(mac(16, Spare::Plenty).room(true, None).at_once, 4);
        assert_eq!(mac(16, Spare::Plenty).room(true, None).cpus, 8);
    }

    #[test]
    fn one_that_ran_out_gets_twice_as_much_up_to_the_most() {
        let m = mac(16, Spare::Plenty);
        let next = |had| m.room(true, Some(had)).memory_mb;
        assert_eq!(next(4 * GB), 8 * GB);
        // No more to give: the same again, one thing at a time.
        let last = m.room(true, Some(8 * GB));
        assert_eq!((last.memory_mb, last.at_once), (8 * GB, 1));
        assert_eq!(
            mac(16, Spare::Short).room(true, Some(4 * GB)).memory_mb,
            6 * GB
        );
        // One that has more than the Mac would give now never gets less.
        assert_eq!(
            mac(16, Spare::None).room(true, Some(6 * GB)).memory_mb,
            6 * GB
        );
        assert_eq!(
            mac(128, Spare::Plenty).room(true, Some(12 * GB)).memory_mb,
            MOST
        );
        // A chat's goes straight to what a job would start with, or above.
        assert_eq!(m.room(false, Some(GB)).memory_mb, 2 * GB);
    }

    #[test]
    fn it_reads_what_macos_says() {
        assert_eq!(
            Computer::from_sysctl("17179869184\n10\n2\n"),
            Some(mac(16, Spare::Short))
        );
        // Older ones don't know the last.
        assert_eq!(
            Computer::from_sysctl("17179869184\n10\n").unwrap().spare,
            Spare::Plenty
        );
        assert_eq!(Computer::from_sysctl(""), None);
    }

    #[test]
    fn only_a_command_that_may_have_run_out_is_asked_about() {
        let quick = Duration::from_millis(20);
        let may = |code, text: &str, took| may_be_out_of_memory(code, &[text.as_bytes()], took);
        assert!(!may(Some(1), "no such file", quick));
        assert!(!may(Some(0), "", quick));
        assert!(may(Some(137), "", quick));
        assert!(may(Some(101), "(signal: 9, SIGKILL: kill)", quick));
        assert!(may(Some(0), "", Duration::from_secs(60)));
    }
}
