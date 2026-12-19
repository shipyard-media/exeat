//! What a request to GitHub would do, read from the decrypted request.
//!
//! The daemon runs this on hosts whose rule names an inspector
//! (`inspect: github-git` on github.com, `inspect: github-api` on
//! api.github.com). It never makes a decision looser than the policy: a
//! read stays whatever the policy says, a push stays the policy's ask, and
//! everything that changes GitHub without a card is refused here.
//!
//! The rule of thumb: the agent may read, fetch, push a branch and open a
//! pull request or comment after the person says yes. Merging, deleting,
//! force pushing, approving reviews and changing settings stay with the
//! person, in Kip or on GitHub.

use crate::approval::PullRequestDetails;
use serde_json::Value;

/// Longest description kept for the approval card.
pub const BODY_PREVIEW: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GithubCall {
    /// Reads and fetches. The policy's own decision stands.
    Read,
    /// `git push` over HTTPS. The policy's route asks.
    Push,
    /// A new pull request. Becomes an ask with these details.
    OpenPullRequest(PullRequestDetails),
    /// A comment on an issue or pull request. Becomes an ask.
    Comment { label: String },
    /// Refused, with a reason in plain words.
    Refused(String),
}

const MERGE_IS_YOURS: &str = "Merging a pull request is yours to do, with Merge in Kip.";

pub fn classify(inspect: &str, method: &str, path: &str, body: &[u8]) -> GithubCall {
    let method = method.to_ascii_uppercase();
    let path = path.split('?').next().unwrap_or(path);
    match inspect {
        "github-git" => classify_git(&method, path),
        "github-api" => classify_api(&method, path, body),
        _ => GithubCall::Read,
    }
}

fn classify_git(method: &str, path: &str) -> GithubCall {
    match method {
        "GET" | "HEAD" => GithubCall::Read,
        "POST" if path.ends_with("/git-upload-pack") => GithubCall::Read,
        "POST" if path.ends_with("/git-receive-pack") => GithubCall::Push,
        _ => GithubCall::Refused(format!(
            "Only fetching and pushing are allowed on github.com from here ({method} {path})."
        )),
    }
}

fn segments(path: &str) -> Vec<&str> {
    path.trim_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect()
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn classify_api(method: &str, path: &str, body: &[u8]) -> GithubCall {
    if method == "GET" || method == "HEAD" {
        return GithubCall::Read;
    }
    let parts = segments(path);
    if method == "POST" && parts == ["graphql"] {
        return classify_graphql(body);
    }
    if parts.len() >= 3 && parts[0] == "repos" {
        let repo = format!("{}/{}", parts[1], parts[2]);
        let rest = &parts[3..];
        match (method, rest) {
            ("POST", ["pulls"]) => {
                return match serde_json::from_slice::<Value>(body) {
                    Ok(value) => {
                        let mut details = details_from(&value);
                        details.repo = repo;
                        GithubCall::OpenPullRequest(details)
                    }
                    Err(_) => GithubCall::Refused(
                        "The new pull request couldn't be read, so it wasn't sent.".into(),
                    ),
                };
            }
            ("POST", ["issues", n, "comments"]) | ("POST", ["pulls", n, "comments"])
                if is_number(n) =>
            {
                return GithubCall::Comment {
                    label: format!("comment on #{n} in {repo}"),
                };
            }
            ("POST", ["pulls", n, "comments", c, "replies"]) if is_number(n) && is_number(c) => {
                return GithubCall::Comment {
                    label: format!("reply on #{n} in {repo}"),
                };
            }
            ("POST", ["pulls", n, "reviews"]) if is_number(n) => {
                let event = serde_json::from_slice::<Value>(body)
                    .ok()
                    .and_then(|v| v.get("event").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_default();
                return if event.is_empty() || event.eq_ignore_ascii_case("COMMENT") {
                    GithubCall::Comment {
                        label: format!("review comments on #{n} in {repo}"),
                    }
                } else {
                    GithubCall::Refused(
                        "Approving or requesting changes on a pull request is yours to do on GitHub."
                            .into(),
                    )
                };
            }
            ("PUT", ["pulls", n, "merge"]) if is_number(n) => {
                return GithubCall::Refused(MERGE_IS_YOURS.into());
            }
            _ => {}
        }
    }
    GithubCall::Refused(format!(
        "That GitHub change isn't one the agent can make from here ({method} {path})."
    ))
}

/// Pull request fields from a REST body or a GraphQL `CreatePullRequestInput`.
fn details_from(value: &Value) -> PullRequestDetails {
    let text = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| value.get(*key).and_then(Value::as_str))
            .unwrap_or("")
            .to_string()
    };
    let mut body = text(&["body"]);
    if body.chars().count() > BODY_PREVIEW {
        body = body.chars().take(BODY_PREVIEW).collect::<String>() + "…";
    }
    PullRequestDetails {
        repo: String::new(),
        title: text(&["title"]),
        body,
        head: text(&["head", "headRefName"]),
        base: text(&["base", "baseRefName"]),
        draft: value.get("draft").and_then(Value::as_bool).unwrap_or(false),
    }
}

/// `owner/repo` (lowercase) a request is about, when its path names one.
pub fn repo_from_path(inspect: &str, path: &str) -> Option<String> {
    let path = path.split('?').next().unwrap_or(path);
    let parts = segments(path);
    let (owner, repo) = match inspect {
        "github-api" if parts.len() >= 3 && parts[0] == "repos" => (parts[1], parts[2]),
        "github-git" if parts.len() >= 3 => {
            let tail = &parts[2..];
            let git = matches!(
                tail,
                ["info", "refs"] | ["git-upload-pack"] | ["git-receive-pack"]
            );
            if !git {
                return None;
            }
            (parts[0], parts[1])
        }
        _ => return None,
    };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(format!("{owner}/{repo}").to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Name(String),
    Punct(char),
    Spread,
}

/// GraphQL tokens without strings, comments or commas. Strings become a
/// single `Name("\"")` so a brace inside one is never counted.
fn tokenize(text: &str) -> Option<Vec<Token>> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == ',' || c == '\u{feff}' {
            i += 1;
        } else if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '"' {
            let block = chars.get(i + 1) == Some(&'"') && chars.get(i + 2) == Some(&'"');
            if block {
                i += 3;
                loop {
                    if i + 2 >= chars.len() + 2 && i >= chars.len() {
                        return None;
                    }
                    if chars.get(i) == Some(&'\\')
                        && chars.get(i + 1) == Some(&'"')
                        && chars.get(i + 2) == Some(&'"')
                        && chars.get(i + 3) == Some(&'"')
                    {
                        i += 4;
                        continue;
                    }
                    if chars.get(i) == Some(&'"')
                        && chars.get(i + 1) == Some(&'"')
                        && chars.get(i + 2) == Some(&'"')
                    {
                        i += 3;
                        break;
                    }
                    if i >= chars.len() {
                        return None;
                    }
                    i += 1;
                }
            } else {
                i += 1;
                loop {
                    match chars.get(i) {
                        None | Some('\n') => return None,
                        Some('\\') => i += 2,
                        Some('"') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
            }
            out.push(Token::Name("\"".into()));
        } else if c == '.' {
            if chars.get(i + 1) == Some(&'.') && chars.get(i + 2) == Some(&'.') {
                out.push(Token::Spread);
                i += 3;
            } else {
                return None;
            }
        } else if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '+' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric()
                    || chars[i] == '_'
                    || chars[i] == '.'
                    || chars[i] == '-'
                    || chars[i] == '+')
            {
                i += 1;
            }
            out.push(Token::Name(chars[start..i].iter().collect()));
        } else if "{}()[]:$!=@&|".contains(c) {
            out.push(Token::Punct(c));
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

#[derive(Debug, Default)]
struct Operation {
    kind: String,
    name: String,
    /// Top-level fields of the selection set (aliases resolved).
    fields: Vec<String>,
    /// A fragment spread or inline fragment at the top level.
    spreads: bool,
}

/// Operations in a document. Fragment definitions are skipped.
fn operations(tokens: &[Token]) -> Option<Vec<Operation>> {
    let mut ops = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let mut op = Operation::default();
        match &tokens[i] {
            Token::Punct('{') => op.kind = "query".into(),
            Token::Name(word)
                if word == "query" || word == "mutation" || word == "subscription" =>
            {
                op.kind = word.clone();
                i += 1;
                if let Some(Token::Name(name)) = tokens.get(i) {
                    op.name = name.clone();
                }
                // Skip variables and directives up to the selection set.
                let mut parens = 0usize;
                while i < tokens.len() {
                    match tokens[i] {
                        Token::Punct('(') => parens += 1,
                        Token::Punct(')') => parens = parens.checked_sub(1)?,
                        Token::Punct('{') if parens == 0 => break,
                        _ => {}
                    }
                    i += 1;
                }
            }
            Token::Name(word) if word == "fragment" => {
                op.kind = "fragment".into();
                while i < tokens.len() && tokens[i] != Token::Punct('{') {
                    i += 1;
                }
            }
            _ => return None,
        }
        // tokens[i] is the opening brace of the selection set.
        if tokens.get(i) != Some(&Token::Punct('{')) {
            return None;
        }
        let mut depth = 0usize;
        let mut parens = 0usize;
        while i < tokens.len() {
            match &tokens[i] {
                Token::Punct('(') => parens += 1,
                Token::Punct(')') => parens = parens.checked_sub(1)?,
                Token::Punct('{') if parens == 0 => depth += 1,
                Token::Punct('}') if parens == 0 => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                Token::Spread if depth == 1 && parens == 0 => op.spreads = true,
                Token::Name(name) if depth == 1 && parens == 0 && name != "\"" => {
                    let previous_is_at = i > 0 && tokens[i - 1] == Token::Punct('@');
                    let previous_is_spread = i > 0 && tokens[i - 1] == Token::Spread;
                    let alias = tokens.get(i + 1) == Some(&Token::Punct(':'));
                    if !previous_is_at && !previous_is_spread && !alias {
                        op.fields.push(name.clone());
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if depth != 0 {
            return None;
        }
        if op.kind != "fragment" {
            ops.push(op);
        }
    }
    Some(ops)
}

/// Queries pass as reads. A mutation may only be one `createPullRequest`
/// (an ask with its details) or one `addComment` (an ask). Anything else
/// that changes GitHub is refused.
pub fn classify_graphql(body: &[u8]) -> GithubCall {
    let unreadable = || GithubCall::Refused("That GitHub request couldn't be read.".into());
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return unreadable();
    };
    let Some(query) = value.get("query").and_then(Value::as_str) else {
        return unreadable();
    };
    let Some(ops) = tokenize(query).and_then(|tokens| operations(&tokens)) else {
        return unreadable();
    };
    if ops.is_empty() {
        return unreadable();
    }
    if ops.iter().all(|op| op.kind == "query") {
        return GithubCall::Read;
    }
    if ops.iter().any(|op| op.kind == "subscription") || ops.len() != 1 {
        return GithubCall::Refused(
            "A GitHub change has to come as one request on its own.".into(),
        );
    }
    let op = &ops[0];
    let fields: Vec<&str> = op
        .fields
        .iter()
        .map(String::as_str)
        .filter(|name| *name != "__typename")
        .collect();
    if op.spreads {
        return GithubCall::Refused("That GitHub change couldn't be checked.".into());
    }
    let variables = value.get("variables").cloned().unwrap_or(Value::Null);
    match fields.as_slice() {
        ["createPullRequest"] => {
            let input = find_object_with(&variables, "title").unwrap_or(&Value::Null);
            let details = details_from(input);
            if details.title.is_empty() {
                // Title inline in the query text: not shown, so not sent.
                return GithubCall::Refused(
                    "The new pull request couldn't be read, so it wasn't sent.".into(),
                );
            }
            GithubCall::OpenPullRequest(details)
        }
        ["addComment"] => GithubCall::Comment {
            label: "comment on GitHub".into(),
        },
        ["mergePullRequest"] | ["enablePullRequestAutoMerge"] => {
            GithubCall::Refused(MERGE_IS_YOURS.into())
        }
        _ => GithubCall::Refused(format!(
            "That GitHub change ({}) isn't one the agent can make from here.",
            fields.join(", ")
        )),
    }
}

fn find_object_with<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            if map.contains_key(key) {
                return Some(value);
            }
            map.values().find_map(|inner| find_object_with(inner, key))
        }
        Value::Array(items) => items.iter().find_map(|inner| find_object_with(inner, key)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn gql(query: &str, variables: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"query": query, "variables": variables})).unwrap()
    }

    #[test]
    fn git_fetch_reads_push_pushes_and_other_posts_are_refused() {
        assert_eq!(
            classify(
                "github-git",
                "GET",
                "/o/r.git/info/refs?service=git-receive-pack",
                b""
            ),
            GithubCall::Read
        );
        assert_eq!(
            classify("github-git", "POST", "/o/r.git/git-upload-pack", b""),
            GithubCall::Read
        );
        assert_eq!(
            classify("github-git", "POST", "/o/r.git/git-receive-pack", b""),
            GithubCall::Push
        );
        assert!(matches!(
            classify("github-git", "POST", "/session", b""),
            GithubCall::Refused(_)
        ));
    }

    #[test]
    fn rest_pull_request_is_an_ask_with_its_details() {
        let body = br#"{"title":"Fix login","head":"kip/fix-login","base":"main","body":"Why","draft":true}"#;
        match classify(
            "github-api",
            "POST",
            "/repos/Shipyard-Media/kip/pulls",
            body,
        ) {
            GithubCall::OpenPullRequest(d) => {
                assert_eq!(d.repo, "Shipyard-Media/kip");
                assert_eq!(d.title, "Fix login");
                assert_eq!(d.head, "kip/fix-login");
                assert_eq!(d.base, "main");
                assert!(d.draft);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn merge_delete_and_settings_are_refused() {
        for (method, path) in [
            ("PUT", "/repos/o/r/pulls/3/merge"),
            ("DELETE", "/repos/o/r"),
            ("DELETE", "/repos/o/r/git/refs/heads/main"),
            ("PATCH", "/repos/o/r"),
            ("POST", "/repos/o/r/git/refs"),
            ("PUT", "/repos/o/r/contents/README.md"),
            ("POST", "/user/repos"),
            ("PUT", "/repos/o/r/actions/secrets/X"),
        ] {
            assert!(
                matches!(
                    classify("github-api", method, path, b"{}"),
                    GithubCall::Refused(_)
                ),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn comments_ask_and_approving_reviews_is_refused() {
        assert!(matches!(
            classify("github-api", "POST", "/repos/o/r/issues/4/comments", b"{}"),
            GithubCall::Comment { .. }
        ));
        assert!(matches!(
            classify(
                "github-api",
                "POST",
                "/repos/o/r/pulls/4/reviews",
                br#"{"event":"COMMENT"}"#
            ),
            GithubCall::Comment { .. }
        ));
        assert!(matches!(
            classify(
                "github-api",
                "POST",
                "/repos/o/r/pulls/4/reviews",
                br#"{"event":"APPROVE"}"#
            ),
            GithubCall::Refused(_)
        ));
    }

    #[test]
    fn graphql_queries_read_and_gh_pr_create_asks() {
        let query = "query RepositoryInfo($owner: String!, $name: String!) {\n  repository(owner: $owner, name: $name) { id defaultBranchRef { name } }\n}";
        assert_eq!(classify_graphql(&gql(query, json!({}))), GithubCall::Read);
        assert_eq!(
            classify_graphql(&gql("{ viewer { login } }", json!({}))),
            GithubCall::Read
        );
        // The shape gh sends for `gh pr create`.
        let create = "\n\t\tmutation PullRequestCreate($input: CreatePullRequestInput!) {\n\t\t\tcreatePullRequest(input: $input) {\n\t\t\t\tpullRequest {\n\t\t\t\t\tid\n\t\t\t\t\turl\n\t\t\t\t}\n\t\t\t}\n\t}";
        let vars = json!({"input": {"repositoryId": "R_1", "baseRefName": "main", "headRefName": "kip/x", "title": "Add a thing", "body": "Because", "draft": false}});
        match classify_graphql(&gql(create, vars)) {
            GithubCall::OpenPullRequest(d) => {
                assert_eq!(d.title, "Add a thing");
                assert_eq!(d.base, "main");
                assert_eq!(d.head, "kip/x");
                assert_eq!(d.repo, "");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn graphql_mutations_that_hide_or_bundle_changes_are_refused() {
        let cases = [
            // Another mutation.
            "mutation { deleteRef(input: {refId: \"x\"}) { clientMutationId } }",
            // An alias does not rename the field that runs.
            "mutation { pr: mergePullRequest(input: $i) { clientMutationId } }",
            // Two fields in one mutation.
            "mutation($i: CreatePullRequestInput!) { createPullRequest(input: $i) { clientMutationId } deleteRef(input: {refId: \"x\"}) { clientMutationId } }",
            // A fragment on Mutation.
            "mutation { ...M } fragment M on Mutation { deleteRef(input: {refId: \"x\"}) { clientMutationId } }",
            // Two operations.
            "query A { viewer { login } } mutation B($i: CreatePullRequestInput!) { createPullRequest(input: $i) { clientMutationId } }",
            // Braces inside a string must not end the selection early.
            "mutation($i: CreatePullRequestInput!) { createPullRequest(input: $i) { clientMutationId } } # }",
        ];
        let vars = json!({"i": {"title": "t", "baseRefName": "main", "headRefName": "x"}});
        for (n, query) in cases.iter().enumerate() {
            let result = classify_graphql(&gql(query, vars.clone()));
            if n == 5 {
                // The comment is skipped; this one is a plain create.
                assert!(matches!(result, GithubCall::OpenPullRequest(_)), "{query}");
            } else {
                assert!(
                    matches!(result, GithubCall::Refused(_)),
                    "{query}: {result:?}"
                );
            }
        }
        let tricky = "mutation($i: CreatePullRequestInput!) { createPullRequest(input: {title: \"} deleteRef {\", baseRefName: \"main\"}) { clientMutationId } }";
        assert!(matches!(
            classify_graphql(&gql(tricky, json!({}))),
            GithubCall::Refused(_)
        ));
    }

    #[test]
    fn repo_names_come_from_git_and_rest_paths() {
        assert_eq!(
            repo_from_path("github-git", "/Shipyard-Media/Kip.git/info/refs"),
            Some("shipyard-media/kip".into())
        );
        assert_eq!(
            repo_from_path("github-git", "/o/r/git-receive-pack"),
            Some("o/r".into())
        );
        assert_eq!(repo_from_path("github-git", "/o/r/blob/main/x"), None);
        assert_eq!(
            repo_from_path("github-api", "/repos/o/r/pulls/1"),
            Some("o/r".into())
        );
        assert_eq!(repo_from_path("github-api", "/user"), None);
    }
}
