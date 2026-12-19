use anyhow::{anyhow, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn ensure_seed_repo(root: &Path) -> Result<PathBuf> {
    fs::create_dir_all(root)?;
    let bare = root.join("repo.git");
    if !bare.join("HEAD").exists() {
        git(
            root,
            &["init", "--bare", "-b", "main", bare.to_str().unwrap()],
        )?;
        git(
            root,
            &[
                "--git-dir",
                bare.to_str().unwrap(),
                "config",
                "http.receivepack",
                "true",
            ],
        )?;
        let seed = root.join("seed");
        git(root, &["init", "-b", "main", seed.to_str().unwrap()])?;
        fs::write(seed.join("README"), "seed\n")?;
        git_in(&seed, &["config", "user.email", "seed@example.com"])?;
        git_in(&seed, &["config", "user.name", "seed"])?;
        git_in(&seed, &["add", "README"])?;
        git_in(&seed, &["commit", "-m", "seed"])?;
        git_in(&seed, &["remote", "add", "origin", bare.to_str().unwrap()])?;
        git_in(&seed, &["push", "origin", "HEAD:main"])?;
    }
    Ok(root.to_path_buf())
}

/// Git 2.43 treats a non-200 `git-receive-pack` response as a dropped sideband
/// and prints "the remote end hung up unexpectedly". A 200 report-status body
/// is what it prints: `remote unpack failed: <reason>` and
/// `remote rejected … (<reason>)`.
pub fn receive_pack_denied(reason: &str, body: &[u8]) -> crate::httpx::HttpResponse {
    let mut inner = pkt_line(&format!("unpack {reason}\n"));
    let refs = push_refs(body);
    if refs.is_empty() {
        inner.extend(pkt_line(&format!("ng refs/heads/main {reason}\n")));
    } else {
        for name in refs {
            inner.extend(pkt_line(&format!("ng {name} {reason}\n")));
        }
    }
    inner.extend(b"0000");
    let mut wrapped = Vec::with_capacity(inner.len() + 1);
    wrapped.push(1);
    wrapped.extend(inner);
    let mut payload = pkt_line_bytes(&wrapped);
    payload.extend(b"0000");
    crate::httpx::HttpResponse {
        status: 200,
        reason: "OK".into(),
        headers: vec![(
            "content-type".into(),
            "application/x-git-receive-pack-result".into(),
        )],
        body: payload,
    }
}

fn pkt_line(text: &str) -> Vec<u8> {
    pkt_line_bytes(text.as_bytes())
}

fn pkt_line_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
    out.extend_from_slice(payload);
    out
}

fn push_refs(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut refs = Vec::new();
    for token in text.split_whitespace() {
        let name = token.split('\0').next().unwrap_or(token);
        if name.starts_with("refs/") && !refs.iter().any(|existing| existing == name) {
            refs.push(name.to_string());
        }
    }
    refs
}

pub fn handle(
    root: &Path,
    method: &str,
    path: &str,
    query: &str,
    content_type: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let mut child = Command::new("git")
        .arg("http-backend")
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env("GIT_PROJECT_ROOT", root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("REQUEST_METHOD", method)
        .env("PATH_INFO", path)
        .env("QUERY_STRING", query)
        .env("CONTENT_TYPE", content_type)
        .env("CONTENT_LENGTH", body.len().to_string())
        .env("GATEWAY_INTERFACE", "CGI/1.1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn git http-backend")?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| anyhow!("git stdin"))?
        .write_all(body)?;
    drop(child.stdin.take());
    let output = child.wait_with_output().context("wait git http-backend")?;
    if !output.status.success() && output.stdout.is_empty() {
        return Err(anyhow!(
            "git http-backend failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(cgi_to_http(&output.stdout))
}

fn cgi_to_http(raw: &[u8]) -> Vec<u8> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| (pos, 4))
        .or_else(|| {
            raw.windows(2)
                .position(|window| window == b"\n\n")
                .map(|pos| (pos, 2))
        });
    let Some((idx, sep)) = split else {
        return format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            raw.len()
        )
        .into_bytes()
        .into_iter()
        .chain(raw.iter().copied())
        .collect();
    };
    // CGI heads already use CRLF. Replacing every LF would turn those into
    // CRCRLF and make the response unparseable.
    let head = String::from_utf8_lossy(&raw[..idx])
        .replace("\r\n", "\n")
        .replace('\n', "\r\n");
    let body = &raw[idx + sep..];
    let mut status = "200 OK".to_string();
    let mut headers = Vec::new();
    for line in head.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Status:") {
            status = rest.trim().to_string();
            if !status.contains(' ') {
                status.push_str(" OK");
            }
            continue;
        }
        headers.push(line.to_string());
    }
    let mut out = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for header in &headers {
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !headers
        .iter()
        .any(|header| header.to_ascii_lowercase().starts_with("content-length"))
    {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

fn git(cwd: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new("git")
        .arg("-c")
        .arg("safe.directory=*")
        .args(args)
        .current_dir(cwd)
        .status()
        .context("run git")?;
    if status.success() {
        Ok(())
    } else {
        Err(anyhow!("git {} failed", args.join(" ")))
    }
}

fn git_in(dir: &Path, args: &[&str]) -> Result<()> {
    git(dir, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgi_upload_pack_advertisement_is_a_parseable_http_response() {
        let dir = std::env::temp_dir().join(format!(
            "exeat-git-cgi-{}-{}",
            std::process::id(),
            exeat_core::policy::random_token(4).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_seed_repo(&dir).unwrap();
        let raw = handle(
            &dir,
            "GET",
            "/repo.git/info/refs",
            "service=git-upload-pack",
            "",
            b"",
        )
        .unwrap();
        let parsed = crate::httpx::parse_response_head(&raw);
        assert!(
            parsed.is_some(),
            "unparseable git response: {}",
            String::from_utf8_lossy(&raw[..raw.len().min(300)])
        );
        let redacted = crate::httpx::redact_http_response(&raw, &[]);
        assert!(
            redacted.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&redacted[..redacted.len().min(200)])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_denied_push_is_a_report_status_git_will_print() {
        let body = b"0000aaaa bbbb refs/heads/feature\0 report-status";
        let response = receive_pack_denied("exeat: push denied by human", body);
        assert_eq!(response.status, 200);
        let text = String::from_utf8_lossy(&response.body);
        assert!(text.contains("exeat: push denied by human"));
        assert!(text.contains("refs/heads/feature"));
        assert!(text.contains("unpack "));
    }
}
