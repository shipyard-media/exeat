//! What a `git push` from the sandbox would send, for the approval card.
//!
//! The project folder is mounted writable into the sandbox, so everything
//! under its `.git` is controlled by the agent. Running git inside it would
//! read the agent's config (`core.fsmonitor`, `core.sshCommand`, promisor
//! remotes) and could run a command on the host. Git here runs against a
//! scratch bare repository the daemon owns, with the project's object
//! directory added as an alternate. Only objects are read; the project's
//! config, hooks, and attributes are never loaded. The remote name comes from
//! parsing the project's config text, not from git.

use exeat_core::{PushCommit, PushDetails};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Commit subjects shown on the card.
pub const COMMIT_SAMPLE: usize = 20;
/// File paths shown on the card.
pub const FILE_SAMPLE: usize = 10;
/// Commits walked to list files. Above this the file count is left out.
const FILE_WALK: usize = 500;
const GIT_TIMEOUT: Duration = Duration::from_secs(4);
#[cfg(test)]
const ZERO_SHA1: &str = "0000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCommand {
    pub old: String,
    pub new: String,
    pub refname: String,
}

fn is_sha(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_zero(sha: &str) -> bool {
    sha.bytes().all(|b| b == b'0')
}

/// The ref updates at the start of a `git-receive-pack` request body: pkt-lines
/// of `<old> <new> <ref>` up to the first flush. The first line carries the
/// capabilities after a NUL. Never return a partially parsed command list.
pub fn parse_push_commands(mut body: &[u8]) -> Option<Vec<PushCommand>> {
    let mut commands = Vec::new();
    loop {
        let header = body.get(..4)?;
        if !header.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let len = usize::from_str_radix(std::str::from_utf8(header).ok()?, 16).ok()?;
        if len == 0 {
            return (!commands.is_empty()).then_some(commands);
        }
        if commands.len() >= 64 {
            return None;
        }
        let payload = std::str::from_utf8(body.get(4..len)?).ok()?;
        body = &body[len..];
        let line = match payload.split_once('\0') {
            Some((cmd, caps))
                if commands.is_empty()
                    && !caps.contains(['\0', '\r'])
                    && !caps.trim_end_matches('\n').contains('\n') =>
            {
                cmd
            }
            Some(_) => return None,
            None => payload,
        };
        let mut parts = line.strip_suffix('\n').unwrap_or(line).split(' ');
        let (old, new, refname) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some()
            || !is_sha(old)
            || !is_sha(new)
            || old.len() != new.len()
            || !refname.starts_with("refs/")
            || refname.chars().any(char::is_control)
        {
            return None;
        }
        commands.push(PushCommand {
            old: old.to_ascii_lowercase(),
            new: new.to_ascii_lowercase(),
            refname: refname.to_string(),
        });
    }
}

/// `refs/heads/main` → `main`, `refs/tags/v1` → `v1`.
pub fn short_ref(refname: &str) -> String {
    refname
        .strip_prefix("refs/heads/")
        .or_else(|| refname.strip_prefix("refs/tags/"))
        .unwrap_or(refname)
        .to_string()
}

/// `https://user@github.com/o/r.git`, `git@github.com:o/r.git`, and
/// `ssh://git@github.com/o/r` all become `github.com/o/r`.
pub fn normalize_url(url: &str) -> String {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((_, rest)) => rest.to_string(),
        None => match url.split_once(':') {
            // scp-like `host:path`
            Some((host, path)) if !host.contains('/') => format!("{host}/{path}"),
            _ => url.to_string(),
        },
    };
    let rest = match rest.split_once('/') {
        Some((authority, path)) => {
            let host = authority.rsplit('@').next().unwrap_or(authority);
            let host = host.split(':').next().unwrap_or(host);
            format!("{}/{}", host.to_ascii_lowercase(), path)
        }
        None => rest
            .rsplit('@')
            .next()
            .unwrap_or(&rest)
            .to_ascii_lowercase(),
    };
    rest.trim_end_matches('/')
        .trim_end_matches(".git")
        .trim_end_matches('/')
        .to_string()
}

/// `(remote name, url)` pairs from git config text. Only `[remote "x"]`
/// sections and their `url` keys are read.
pub fn remotes_in_config(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            current = line
                .strip_prefix("[remote \"")
                .and_then(|rest| rest.strip_suffix("\"]"))
                .map(str::to_string);
            continue;
        }
        let Some(name) = &current else { continue };
        if let Some((key, value)) = line.split_once('=') {
            if key.trim().eq_ignore_ascii_case("url") {
                out.push((name.clone(), value.trim().trim_matches('"').to_string()));
            }
        }
    }
    out
}

/// The remote whose URL points at `host` + `repo_path`.
pub fn match_remote(config: &str, host: &str, repo_path: &str) -> Option<String> {
    let wanted = normalize_url(&format!("https://{host}{repo_path}"));
    remotes_in_config(config)
        .into_iter()
        .find(|(_, url)| normalize_url(url) == wanted)
        .map(|(name, _)| name)
}

/// Where the project's git data lives: `.git/` or the target of a `.git`
/// file, and the common dir for a linked worktree.
pub fn git_dirs(project: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot = project.join(".git");
    let gitdir = if dot.is_dir() {
        dot
    } else {
        let text = read_capped(&dot, 4096)?;
        let target = text.trim().strip_prefix("gitdir:")?.trim();
        let target = PathBuf::from(target);
        if target.is_absolute() {
            target
        } else {
            project.join(target)
        }
    };
    let common = match read_capped(&gitdir.join("commondir"), 4096) {
        Some(text) => {
            let rel = PathBuf::from(text.trim());
            if rel.is_absolute() {
                rel
            } else {
                gitdir.join(rel)
            }
        }
        None => gitdir.clone(),
    };
    common.join("objects").is_dir().then_some((gitdir, common))
}

fn read_capped(path: &Path, cap: u64) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(cap).read_to_string(&mut text).ok()?;
    Some(text)
}

/// Tips of `refs/remotes/<remote>/…`, loose and packed. They bound the
/// commit walk for a new branch.
pub fn remote_tips(common: &Path, remote: &str) -> Vec<String> {
    let mut tips = Vec::new();
    let prefix = format!("refs/remotes/{remote}/");
    if let Some(packed) = read_capped(&common.join("packed-refs"), 8 * 1024 * 1024) {
        for line in packed.lines() {
            if let Some((sha, name)) = line.split_once(' ') {
                if is_sha(sha) && name.starts_with(&prefix) {
                    tips.push(sha.to_ascii_lowercase());
                }
            }
        }
    }
    let mut stack = vec![common.join("refs/remotes").join(remote)];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() {
                if let Some(text) = read_capped(&path, 128) {
                    let sha = text.trim();
                    if is_sha(sha) {
                        tips.push(sha.to_ascii_lowercase());
                    }
                }
            }
        }
        if tips.len() > 500 {
            break;
        }
    }
    tips.sort();
    tips.dedup();
    tips.truncate(500);
    tips
}

/// A bare repository the daemon owns. Its config is the only repo config
/// git reads while looking at a push.
pub fn ensure_scratch(state_dir: &Path) -> Option<PathBuf> {
    let scratch = state_dir.join("pushview.git");
    if scratch.join("HEAD").exists() {
        return Some(scratch);
    }
    let status = hardened(Command::new("git"), &scratch, None)
        .args(["init", "--bare", "-q"])
        .arg(&scratch)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    (status.success() && scratch.join("HEAD").exists()).then_some(scratch)
}

/// No system or global config, no transports, no lazy fetch, no prompts.
fn hardened(mut command: Command, scratch: &Path, objects: Option<&Path>) -> Command {
    command
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env("HOME", scratch)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_PAGER", "cat")
        .stdin(Stdio::null());
    if let Some(objects) = objects {
        command
            .env("GIT_DIR", scratch)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", quote_alternate(objects));
    }
    command
}

/// Git reads a path with `:` or a leading `"` as C-quoted.
pub fn quote_alternate(path: &Path) -> String {
    let text = path.display().to_string();
    if text.contains(':') || text.starts_with('"') {
        let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        text
    }
}

struct View<'a> {
    scratch: &'a Path,
    objects: PathBuf,
}

impl View<'_> {
    /// `(exit code, stdout)`, or None on a timeout or spawn failure.
    fn git(&self, args: &[String]) -> Option<(i32, String)> {
        let mut child = hardened(Command::new("git"), self.scratch, Some(&self.objects))
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stdout).take(4 * 1024 * 1024).read_to_end(&mut buf);
            buf
        });
        let deadline = Instant::now() + GIT_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(15))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        };
        let out = reader.join().ok()?;
        Some((
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out).into_owned(),
        ))
    }

    fn walk(&self, head: &[&str], new: &str, excludes: &[String]) -> Vec<String> {
        let mut args: Vec<String> = head.iter().map(|s| s.to_string()).collect();
        args.push("--ignore-missing".into());
        args.push(new.into());
        if !excludes.is_empty() {
            args.push("--not".into());
            args.extend(excludes.iter().cloned());
        }
        args
    }
}

/// Everything the card shows for one push. `repo_path` is the URL path
/// without `/git-receive-pack` (`/owner/repo.git`).
pub fn details(
    project: &Path,
    scratch: &Path,
    host: &str,
    repo_path: &str,
    body: &[u8],
) -> Option<PushDetails> {
    let commands = parse_push_commands(body)?;
    let first = commands.first()?;
    let remote_url = format!("https://{host}{repo_path}");
    let mut out = PushDetails {
        remote: normalize_url(&remote_url),
        remote_url,
        branch: short_ref(&first.refname),
        refs: commands.iter().map(|c| c.refname.clone()).collect(),
        new_branch: is_zero(&first.old),
        delete: commands.iter().any(|cmd| is_zero(&cmd.new)),
        forced: commands
            .iter()
            .all(|cmd| is_zero(&cmd.old))
            .then_some(false),
        ..PushDetails::default()
    };
    let Some((_, common)) = git_dirs(project) else {
        return Some(out);
    };
    let config = read_capped(&common.join("config"), 256 * 1024).unwrap_or_default();
    if let Some(name) = match_remote(&config, host, repo_path) {
        out.remote = name;
    }
    if out.delete {
        out.commit_count = Some(0);
        out.files_changed = Some(0);
        return Some(out);
    }
    let view = View {
        scratch,
        objects: common.join("objects"),
    };
    // The card samples commits from the first ref, but its safety verdict
    // covers every update. An existing tag cannot be fast-forwarded.
    out.forced = Some(false);
    for cmd in commands.iter().filter(|cmd| !is_zero(&cmd.old)) {
        let forced = if cmd.refname.starts_with("refs/heads/") {
            match view.git(&[
                "merge-base".into(),
                "--is-ancestor".into(),
                cmd.old.clone(),
                cmd.new.clone(),
            ]) {
                Some((0, _)) => Some(false),
                Some((1, _)) => Some(true),
                _ => None,
            }
        } else {
            None
        };
        if forced != Some(false) {
            out.forced = forced;
            break;
        }
    }
    let new = first.new.as_str();
    match view.git(&["cat-file".into(), "-e".into(), format!("{new}^{{commit}}")]) {
        Some((0, _)) => {}
        _ => return Some(out),
    }
    let excludes = if out.new_branch {
        let remote = if out.remote.contains('/') {
            String::new()
        } else {
            out.remote.clone()
        };
        if remote.is_empty() {
            Vec::new()
        } else {
            remote_tips(&common, &remote)
        }
    } else {
        vec![first.old.clone()]
    };
    if let Some((0, text)) = view.git(&view.walk(&["rev-list", "--count"], new, &excludes)) {
        out.commit_count = text.trim().parse().ok();
    }
    let max = format!("--max-count={COMMIT_SAMPLE}");
    if let Some((0, text)) = view.git(&view.walk(
        &["log", "--no-decorate", "--format=%H%x1f%s", &max],
        new,
        &excludes,
    )) {
        for line in text.lines() {
            if let Some((sha, subject)) = line.split_once('\u{1f}') {
                out.commits.push(PushCommit {
                    sha: sha.to_string(),
                    subject: subject.chars().take(200).collect(),
                });
            }
        }
    }
    let walk = format!("--max-count={FILE_WALK}");
    if let Some((0, text)) = view.git(&view.walk(
        &[
            "log",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--name-only",
            "--format=",
            &walk,
        ],
        new,
        &excludes,
    )) {
        let mut seen = std::collections::BTreeSet::new();
        let mut total = 0u32;
        for line in text.lines().filter(|line| !line.is_empty()) {
            if seen.insert(line.to_string()) {
                total += 1;
                if out.files.len() < FILE_SAMPLE {
                    out.files.push(line.to_string());
                }
            }
        }
        if out.commit_count.map(|n| n as usize <= FILE_WALK) == Some(true) {
            out.files_changed = Some(total);
        }
    }
    Some(out)
}

/// Details for a push the proxy is about to ask about, from the project of
/// the sandbox that is running now.
pub fn for_request(
    ctx: &crate::state::Shared,
    host: &str,
    path: &str,
    body: &[u8],
) -> Option<PushDetails> {
    let repo_path = path.strip_suffix("/git-receive-pack")?;
    let project = crate::source::current().and_then(|id| {
        ctx.sandboxes
            .lock()
            .expect("sandboxes")
            .get(&id)
            .and_then(|record| record.project.clone())
    });
    match project {
        Some(project) => {
            let scratch = ensure_scratch(&ctx.state_dir)?;
            details(Path::new(&project), &scratch, host, repo_path, body)
        }
        // No project folder: the refs are still known from the request.
        None => details(
            Path::new("/nonexistent/exeat-no-project"),
            Path::new("/nonexistent"),
            host,
            repo_path,
            body,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(text: &str) -> Vec<u8> {
        let mut out = format!("{:04x}", text.len() + 4).into_bytes();
        out.extend_from_slice(text.as_bytes());
        out
    }

    #[test]
    fn push_commands_are_read_up_to_the_flush() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let mut body = pkt(&format!(
            "{ZERO_SHA1} {a} refs/heads/feature\0 report-status side-band-64k\n"
        ));
        body.extend(pkt(&format!("{a} {b} refs/heads/main\n")));
        body.extend(b"0000PACK....");
        body.extend(pkt(&format!("{a} {b} refs/heads/after-flush\n")));
        let commands = parse_push_commands(&body).unwrap();
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0].refname, "refs/heads/feature");
        assert!(is_zero(&commands[0].old));
        assert_eq!(commands[1].new, b);
        assert!(parse_push_commands(b"zzzz").is_none());
        assert!(parse_push_commands(b"").is_none());
        assert!(parse_push_commands(&pkt("shallow abc\n")).is_none());
    }

    #[test]
    fn urls_normalize_across_forms() {
        for url in [
            "https://github.com/Owner/repo.git",
            "https://token@github.com/Owner/repo",
            "git@github.com:Owner/repo.git",
            "ssh://git@github.com:22/Owner/repo.git/",
        ] {
            assert_eq!(normalize_url(url), "github.com/Owner/repo", "{url}");
        }
        let config = "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:o/r.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[remote \"fork\"]\n\turl = https://github.com/me/r.git\n";
        assert_eq!(
            match_remote(config, "github.com", "/o/r.git").as_deref(),
            Some("origin")
        );
        assert_eq!(
            match_remote(config, "github.com", "/me/r.git").as_deref(),
            Some("fork")
        );
        assert_eq!(match_remote(config, "gitlab.com", "/o/r.git"), None);
        assert_eq!(short_ref("refs/heads/feat/x"), "feat/x");
        assert_eq!(short_ref("refs/tags/v1"), "v1");
        assert_eq!(
            quote_alternate(Path::new("/a:b/objects")),
            "\"/a:b/objects\""
        );
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.email=t@example.com", "-c", "user.name=t"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn details_count_commits_and_files_without_reading_repo_config() {
        let root = std::env::temp_dir().join(format!(
            "exeat-pushinfo-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        git(&project, &["init", "-q", "-b", "main"]);
        git(
            &project,
            &["remote", "add", "origin", "https://github.com/o/r.git"],
        );
        std::fs::write(project.join("a.txt"), "a").unwrap();
        git(&project, &["add", "."]);
        git(&project, &["commit", "-qm", "first"]);
        let base = git(&project, &["rev-parse", "HEAD"]);
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src/lib.rs"), "x").unwrap();
        git(&project, &["add", "."]);
        git(&project, &["commit", "-qm", "Add the library"]);
        std::fs::write(project.join("README.md"), "r").unwrap();
        git(&project, &["add", "."]);
        git(&project, &["commit", "-qm", "Write a README"]);
        let head = git(&project, &["rev-parse", "HEAD"]);
        // A hostile config: if git read it, fsmonitor would create this file.
        let marker = root.join("pwned");
        let mut config = std::fs::read_to_string(project.join(".git/config")).unwrap();
        config.push_str(&format!(
            "[core]\n\tfsmonitor = \"touch {}\"\n",
            marker.display()
        ));
        std::fs::write(project.join(".git/config"), config).unwrap();

        let scratch = ensure_scratch(&root).unwrap();
        let body = pkt(&format!("{base} {head} refs/heads/main\0 report-status\n"));
        let mut body = body;
        body.extend(b"0000");
        let found = details(&project, &scratch, "github.com", "/o/r.git", &body).unwrap();
        assert_eq!(found.remote, "origin");
        assert_eq!(found.branch, "main");
        assert_eq!(found.commit_count, Some(2));
        assert_eq!(found.commits.len(), 2);
        assert_eq!(found.commits[0].subject, "Write a README");
        assert_eq!(found.commits[0].sha, head);
        assert_eq!(found.files_changed, Some(2));
        assert!(found.files.contains(&"src/lib.rs".to_string()));
        assert_eq!(found.forced, Some(false));
        assert!(!found.new_branch);

        // A new branch with no remote-tracking refs pushes the whole history.
        let mut body = pkt(&format!("{ZERO_SHA1} {head} refs/heads/topic\0 x\n"));
        body.extend(b"0000");
        let found = details(&project, &scratch, "github.com", "/o/r.git", &body).unwrap();
        assert!(found.new_branch);
        assert_eq!(found.branch, "topic");
        assert_eq!(found.commit_count, Some(3));
        assert_eq!(found.forced, Some(false));

        // Rewritten history is flagged.
        let mut body = pkt(&format!("{head} {base} refs/heads/main\0 x\n"));
        body.extend(b"0000");
        let found = details(&project, &scratch, "github.com", "/o/r.git", &body).unwrap();
        assert_eq!(found.forced, Some(true));
        assert_eq!(found.commit_count, Some(0));

        for (old, new, forced, delete) in [
            (&base, &head, Some(false), false),
            (&head, &base, Some(true), false),
            (&"e".repeat(40), &head, None, false),
            (&head, &ZERO_SHA1.to_string(), None, true),
        ] {
            let mut multi = pkt(&format!(
                "{ZERO_SHA1} {head} refs/heads/topic\0 report-status\n"
            ));
            multi.extend(pkt(&format!("{old} {new} refs/heads/other\n")));
            assert!(parse_push_commands(&multi).is_none());
            multi.extend(b"0000");
            let found = details(&project, &scratch, "github.com", "/o/r.git", &multi).unwrap();
            assert_eq!((found.forced, found.delete), (forced, delete));
        }

        // An unknown remote and a missing project still name the ref.
        let found = details(
            &root.join("missing"),
            &scratch,
            "gitlab.com",
            "/x/y.git",
            &body,
        )
        .unwrap();
        assert_eq!(found.remote, "gitlab.com/x/y");
        assert_eq!(found.commit_count, None);
        assert!(!marker.exists(), "the project's git config was executed");
        let _ = std::fs::remove_dir_all(&root);
    }
}
