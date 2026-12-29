//! Deterministic merge of already-validated policies.
//!
//! Identical definitions are kept once. A name, host, secret, command, or
//! client that two files define differently is an error. Scalar settings
//! (`default`, `approval_timeout_secs`) must agree. For `unlisted_sites`, a
//! file that doesn't say follows the ones that do, and `deny` in any file
//! holds for all of them.

use crate::error::{Error, Result};
use crate::policy::{
    load_policy_str, Action, AgentProfile, ClientRule, CommandRule, HostRule, Policy, SecretRule,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Load each path and merge the policies in that order.
pub fn load_policy_files(paths: &[PathBuf]) -> Result<Policy> {
    if paths.is_empty() {
        return Err(Error::new("no policy files to load"));
    }
    let mut loaded = Vec::with_capacity(paths.len());
    for path in paths {
        loaded.push(crate::load_policy_file(path)?);
    }
    merge_policies(loaded)
}

/// A policy left out of a merge because it can't be merged, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    pub path: PathBuf,
    pub why: String,
}

/// Like [`load_policy_files`], but only the first file (the main policy) must load. Each
/// further one is merged on its own: one that is invalid or conflicts with what is already
/// merged is left out, and the rest still load (#59). So one add-on agent's policy never
/// stops the daemon.
pub fn load_policy_files_leaving_out_conflicts(
    paths: &[PathBuf],
) -> Result<(Policy, Vec<LeftOut>)> {
    let Some((main, rest)) = paths.split_first() else {
        return Err(Error::new("no policy files to load"));
    };
    let mut merged = crate::load_policy_file(main)?;
    let mut sources: Vec<String> = merged.source.iter().cloned().collect();
    let mut left_out = Vec::new();
    for path in rest {
        let attempt = crate::load_policy_file(path).and_then(|next| {
            let source = next.source.clone();
            let mut candidate = merged.clone();
            merge_into(&mut candidate, next)?;
            candidate.normalize_and_validate()?;
            Ok((candidate, source))
        });
        match attempt {
            Ok((candidate, source)) => {
                merged = candidate;
                sources.extend(source);
            }
            Err(err) => left_out.push(LeftOut {
                path: path.clone(),
                why: err.to_string(),
            }),
        }
    }
    if !sources.is_empty() {
        merged.source = Some(sources.join(", "));
    }
    merged.normalize_and_validate()?;
    Ok((merged, left_out))
}

/// Regular `.yaml` / `.yml` files in `dir`, sorted by file name.
///
/// Dotfiles are skipped. A symlink whose name looks like a policy file is
/// an error: the walk never follows it. Directory read errors fail closed.
pub fn collect_policy_dir(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|e| Error::new(format!("read {}: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::new(format!("read {}: {e}", dir.display())))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if !is_policy_name(name) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| Error::new(format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(Error::new(format!(
                "{} is a symlink; policy files must be regular files",
                path.display()
            )));
        }
        if meta.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    if paths.is_empty() {
        return Err(Error::new(format!(
            "no .yaml or .yml policy files in {}",
            dir.display()
        )));
    }
    Ok(paths)
}

fn is_policy_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

/// Load every policy file in `dir` and merge them.
pub fn load_policy_dir(dir: &Path) -> Result<Policy> {
    load_policy_files(&collect_policy_dir(dir)?)
}

/// Merge already-loaded policies. One policy is returned unchanged.
pub fn merge_policies(policies: Vec<Policy>) -> Result<Policy> {
    let mut iter = policies.into_iter();
    let Some(mut merged) = iter.next() else {
        return Err(Error::new("no policies to merge"));
    };
    let mut sources: Vec<String> = merged.source.iter().cloned().collect();
    for next in iter {
        if let Some(source) = next.source.clone() {
            sources.push(source);
        }
        merge_into(&mut merged, next)?;
    }
    if !sources.is_empty() {
        merged.source = Some(sources.join(", "));
    }
    merged.normalize_and_validate()?;
    Ok(merged)
}

fn merge_into(into: &mut Policy, from: Policy) -> Result<()> {
    let left = source_label(into);
    let right = source_label(&from);
    if into.version != from.version {
        return Err(conflict("version", &left, &right));
    }
    if into.fallback != from.fallback {
        return Err(conflict("default", &left, &right));
    }
    into.unlisted_sites = match (into.unlisted_sites, from.unlisted_sites) {
        (Some(Action::Deny), _) | (_, Some(Action::Deny)) => Some(Action::Deny),
        (said, other) => said.or(other),
    };
    if into.approval_timeout_secs != from.approval_timeout_secs {
        return Err(conflict("approval_timeout_secs", &left, &right));
    }
    merge_agents(&mut into.agents, from.agents, &left, &right)?;
    merge_secrets(&mut into.secrets, from.secrets, &left, &right)?;
    merge_hosts(&mut into.hosts, from.hosts, &left, &right)?;
    merge_commands(&mut into.commands, from.commands, &left, &right)?;
    merge_clients(&mut into.clients, from.clients, &left, &right)?;
    for note in from.filled_in {
        if !into.filled_in.contains(&note) {
            into.filled_in.push(note);
        }
    }
    Ok(())
}

fn source_label(policy: &Policy) -> String {
    policy
        .source
        .clone()
        .unwrap_or_else(|| "policy".to_string())
}

fn conflict(what: &str, left: &str, right: &str) -> Error {
    Error::new(format!("conflicting {what} between {left} and {right}"))
}

fn merge_agents(
    into: &mut BTreeMap<String, AgentProfile>,
    from: BTreeMap<String, AgentProfile>,
    left: &str,
    right: &str,
) -> Result<()> {
    for (name, profile) in from {
        match into.get(&name) {
            Some(existing) if existing == &profile => {}
            Some(_) => {
                return Err(Error::new(format!(
                    "conflicting agent '{name}' between {left} and {right}"
                )));
            }
            None => {
                into.insert(name, profile);
            }
        }
    }
    Ok(())
}

fn merge_secrets(
    into: &mut Vec<SecretRule>,
    from: Vec<SecretRule>,
    left: &str,
    right: &str,
) -> Result<()> {
    for secret in from {
        match into.iter().find(|existing| existing.id == secret.id) {
            Some(existing) if existing == &secret => {}
            Some(_) => {
                return Err(Error::new(format!(
                    "conflicting secret '{}' between {left} and {right}",
                    secret.id
                )));
            }
            None => into.push(secret),
        }
    }
    Ok(())
}

fn merge_hosts(
    into: &mut Vec<HostRule>,
    from: Vec<HostRule>,
    left: &str,
    right: &str,
) -> Result<()> {
    for host in from {
        match into.iter().find(|existing| existing.host == host.host) {
            Some(existing) if existing == &host => {}
            Some(_) => {
                return Err(Error::new(format!(
                    "conflicting host '{}' between {left} and {right}",
                    host.host
                )));
            }
            None => into.push(host),
        }
    }
    Ok(())
}

fn command_key(command: &CommandRule) -> String {
    format!("{}:{:?}", command.argv0, command.args_prefix)
}

fn merge_commands(
    into: &mut Vec<CommandRule>,
    from: Vec<CommandRule>,
    left: &str,
    right: &str,
) -> Result<()> {
    for command in from {
        let key = command_key(&command);
        match into.iter().find(|existing| command_key(existing) == key) {
            Some(existing) if existing == &command => {}
            Some(_) => {
                return Err(Error::new(format!(
                    "conflicting command '{}' between {left} and {right}",
                    command.argv0
                )));
            }
            None => into.push(command),
        }
    }
    Ok(())
}

fn merge_clients(
    into: &mut BTreeMap<String, ClientRule>,
    from: BTreeMap<String, ClientRule>,
    left: &str,
    right: &str,
) -> Result<()> {
    for (name, client) in from {
        match into.get(&name) {
            Some(existing) if existing == &client => {}
            Some(_) => {
                return Err(Error::new(format!(
                    "conflicting client '{name}' between {left} and {right}"
                )));
            }
            None => {
                into.insert(name, client);
            }
        }
    }
    Ok(())
}

/// Used by tests that merge YAML strings without writing files.
pub fn merge_policy_strs(texts: &[&str]) -> Result<Policy> {
    let mut loaded = Vec::with_capacity(texts.len());
    for (i, text) in texts.iter().enumerate() {
        let mut policy = load_policy_str(text)?;
        policy.source = Some(format!("policy-{i}"));
        loaded.push(policy);
    }
    merge_policies(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn write(dir: &Path, name: &str, text: &str) {
        let mut file = fs::File::create(dir.join(name)).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exeat-pdir-{tag}-{}-{}",
            std::process::id(),
            crate::policy::random_token(3).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A file from before the GitHub connection and a current one beside it: both load, and
    /// github.com has its sign-in (#99).
    #[test]
    fn a_file_from_before_github_loads_beside_a_current_one() {
        let dir = temp_dir("before-github");
        let old = "version: 1\ndefault: deny\nhosts:\n  - host: github.com\n    action: allow\n    mitm: true\n    routes:\n      - suffix: /git-receive-pack\n        action: ask\n        label: git push\n";
        write(&dir, "claude.yaml", old);
        write(
            &dir,
            "codex.yaml",
            include_str!("../../../policies/codex.yaml"),
        );
        let paths = [dir.join("claude.yaml"), dir.join("codex.yaml")];
        let (merged, left_out) = load_policy_files_leaving_out_conflicts(&paths).unwrap();
        assert_eq!(left_out, []);
        assert!(merged.secret("github").is_some());
        assert_eq!(merged.filled_in.len(), 4, "{:?}", merged.filled_in);
        assert_eq!(fs::read_to_string(&paths[0]).unwrap(), old, "not rewritten");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn identical_agents_and_secrets_dedupe() {
        let a = r#"
version: 1
default: deny
unlisted_sites: ask
agents:
  tools:
    image: exeat-tools:local
    command: ["sleep", "infinity"]
    exec: true
  claude:
    image: exeat-claude:local
    command: ["claude"]
secrets:
  - id: anthropic
    env: ANTHROPIC_API_KEY
    header: x-api-key
    hosts: [api.anthropic.com]
    optional: true
hosts:
  - host: api.anthropic.com
    action: allow
    secret: anthropic
"#;
        let b = r#"
version: 1
default: deny
unlisted_sites: ask
agents:
  tools:
    image: exeat-tools:local
    command: ["sleep", "infinity"]
    exec: true
  agy:
    image: exeat-agy:local
    command: ["agy"]
secrets:
  - id: gemini
    env: GEMINI_API_KEY
    header: x-goog-api-key
    hosts: [generativelanguage.googleapis.com]
    optional: true
hosts:
  - host: generativelanguage.googleapis.com
    action: allow
    secret: gemini
"#;
        let merged = merge_policy_strs(&[a, b]).unwrap();
        assert!(merged.agent("claude").is_some());
        assert!(merged.agent("agy").is_some());
        assert!(merged.agent("tools").is_some());
        assert_eq!(merged.secrets.len(), 2);
        assert_eq!(merged.hosts.len(), 2);
    }

    #[test]
    fn conflicting_agent_is_an_error() {
        let a = "version: 1\nagents:\n  claude:\n    image: a\n    command: [claude]\n";
        let b = "version: 1\nagents:\n  claude:\n    image: b\n    command: [claude]\n";
        let err = merge_policy_strs(&[a, b]).unwrap_err().to_string();
        assert!(err.contains("conflicting agent 'claude'"), "{err}");
    }

    /// #59: one add-on policy that conflicts is left out; the main one and the rest load.
    #[test]
    fn a_conflicting_add_on_policy_is_left_out_and_the_rest_load() {
        let dir = temp_dir("leave-out");
        write(
            &dir,
            "main.yaml",
            "version: 1\nhosts:\n  - host: github.com\n    action: allow\n",
        );
        write(
            &dir,
            "claude.yaml",
            "version: 1\nhosts:\n  - host: github.com\n    action: allow\n  - host: api.anthropic.com\n    action: allow\n",
        );
        write(
            &dir,
            "agy.yaml",
            "version: 1\nhosts:\n  - host: github.com\n    action: allow\n    mitm: true\n    inspect: github-git\n  - host: example.com\n    action: allow\n",
        );
        write(&dir, "broken.yaml", "version: [\n");
        let paths: Vec<PathBuf> = ["main.yaml", "agy.yaml", "claude.yaml", "broken.yaml"]
            .iter()
            .map(|n| dir.join(n))
            .collect();
        let (policy, left_out) = load_policy_files_leaving_out_conflicts(&paths).unwrap();
        let hosts: Vec<&str> = policy.hosts.iter().map(|h| h.host.as_str()).collect();
        assert!(hosts.contains(&"api.anthropic.com"), "{hosts:?}");
        assert!(
            !hosts.contains(&"example.com"),
            "nothing of the left-out file: {hosts:?}"
        );
        let names: Vec<String> = left_out
            .iter()
            .map(|l| l.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["agy.yaml", "broken.yaml"]);
        assert!(
            left_out[0].why.contains("conflicting host 'github.com'"),
            "{}",
            left_out[0].why
        );
        // The main policy itself must still load.
        let bad_main = [dir.join("broken.yaml"), dir.join("main.yaml")];
        assert!(load_policy_files_leaving_out_conflicts(&bad_main).is_err());
        // The strict loader still refuses the conflict.
        assert!(load_policy_files(&paths[..3]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn conflicting_host_is_an_error() {
        let a = "version: 1\nhosts:\n  - host: github.com\n    action: allow\n";
        let b = "version: 1\nhosts:\n  - host: github.com\n    action: deny\n";
        let err = merge_policy_strs(&[a, b]).unwrap_err().to_string();
        assert!(err.contains("conflicting host 'github.com'"), "{err}");
    }

    #[test]
    fn policy_dir_loads_yaml_in_sorted_order() {
        let dir = temp_dir("sort");
        write(
            &dir,
            "b.yaml",
            "version: 1\ndefault: deny\nagents:\n  agy:\n    image: i\n    command: [agy]\n",
        );
        write(
            &dir,
            "a.yml",
            "version: 1\ndefault: deny\nagents:\n  claude:\n    image: i\n    command: [claude]\n",
        );
        write(&dir, "skip.txt", "not a policy\n");
        let merged = load_policy_dir(&dir).unwrap();
        assert!(merged.agent("claude").is_some());
        assert!(merged.agent("agy").is_some());
        let source = merged.source.unwrap();
        let a = source.find("a.yml").unwrap();
        let b = source.find("b.yaml").unwrap();
        assert!(a < b, "{source}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_policy_dir_skips_dotfiles_rejects_symlinks_and_sorts() {
        let dir = temp_dir("collect");
        write(&dir, "b.yaml", "version: 1\n");
        write(&dir, "a.yml", "version: 1\n");
        write(&dir, "._claude.yaml", "version: 1\n");
        write(&dir, ".hidden.yaml", "version: 1\n");
        write(&dir, "skip.txt", "nope\n");
        let paths = collect_policy_dir(&dir).unwrap();
        let names: Vec<_> = paths
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["a.yml", "b.yaml"]);

        let outside = dir.join("outside.yaml");
        fs::write(&outside, "version: 1\n").unwrap();
        symlink(&outside, dir.join("link.yaml")).unwrap();
        let err = collect_policy_dir(&dir).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_policy_dir_propagates_read_errors() {
        let missing = std::env::temp_dir().join(format!(
            "exeat-pdir-missing-{}-{}",
            std::process::id(),
            crate::policy::random_token(3).unwrap()
        ));
        let err = collect_policy_dir(&missing).unwrap_err().to_string();
        assert!(err.contains("read"), "{err}");
    }

    #[test]
    fn a_file_silent_on_new_sites_asks_and_deny_in_any_file_holds() {
        let silent = "version: 1\n";
        let ask = "version: 1\nunlisted_sites: ask\n";
        let deny = "version: 1\nunlisted_sites: deny\n";
        let of = |files: &[&str]| merge_policy_strs(files).unwrap().new_sites();
        assert_eq!(of(&[silent]), Action::Ask);
        assert_eq!(of(&[silent, ask]), Action::Ask);
        assert_eq!(of(&[silent, deny]), Action::Deny);
        assert_eq!(of(&[deny, ask, silent]), Action::Deny);
        assert_eq!(of(&[ask, deny]), Action::Deny);
        assert_eq!(merge_policy_strs(&[silent]).unwrap().unlisted_sites, None);
    }

    #[test]
    fn shipped_agent_policies_merge() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = root.join("policies");
        let paths: Vec<PathBuf> = [
            "agy.yaml",
            "claude.yaml",
            "codex.yaml",
            "default.yaml",
            "grok.yaml",
            "ollama.yaml",
        ]
        .into_iter()
        .map(|name| dir.join(name))
        .collect();
        let merged = load_policy_files(&paths).unwrap();
        for name in ["claude", "agy", "codex", "grok", "ollama", "tools"] {
            assert!(merged.agent(name).is_some(), "missing {name}");
        }
        assert_eq!(merged.fallback, crate::policy::Action::Deny);
        assert_eq!(merged.unlisted_sites, Some(crate::policy::Action::Ask));
    }
}
