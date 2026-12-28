//! The vault on the host API. No route returns a value.

use super::{seal, Ask, Given, Typed, Use, Vault};
use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::{SandboxRecord, Shared};
use exeat_core::{ApprovalState, AuditEvent, SecretDetails};
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;
use zeroize::Zeroizing;

fn error(status: u16, message: impl Into<String>) -> HttpResponse {
    json_response(status, &json!({ "error": message.into() }).to_string())
}

fn audit(ctx: &Shared, decision: &str, reason: String, sandbox: Option<&str>, host: Option<&str>) {
    let mut event = AuditEvent::new(&ctx.session.id, decision, reason, "vault");
    event.sandbox = sandbox.map(str::to_string);
    event.host = host.map(str::to_string);
    ctx.publish_audit(&event);
}

/// Whether the settings let this run send a secret to `host`: a site they
/// don't list, or one they allow with no sign-in of exeat's own on it. What
/// they refuse stays refused; a card can't open it.
pub fn site_open(ctx: &Shared, sandbox: &str, host: &str) -> Result<(), String> {
    let policy = crate::localserver::policy_of_sandbox(ctx, sandbox);
    if let Some(rule) = exeat_core::decide::best_host_rule(&policy, host) {
        if rule.secret.is_some()
            || !rule.secrets.is_empty()
            || !rule.inspect.is_empty()
            || rule.upstream.is_some()
        {
            return Err(format!(
                "{host} has a sign-in of its own in the person's settings, so no other secret is sent there"
            ));
        }
    }
    let headers = Vec::new();
    match exeat_core::decide_network(
        &policy,
        &ctx.session,
        &exeat_core::NetworkRequest {
            destination_host: host,
            destination_port: 443,
            method: "CONNECT",
            path: "",
            host_header: None,
            headers: &headers,
        },
    ) {
        exeat_core::Decision::Allow { .. } => Ok(()),
        exeat_core::Decision::Ask { site: Some(_), .. } => Ok(()),
        _ => Err(format!("{host} can't be opened from here")),
    }
}

fn running(ctx: &Shared, id: &str) -> Result<SandboxRecord, HttpResponse> {
    match ctx.sandboxes.lock().expect("sandboxes").get(id) {
        None => Err(error(404, "no such session")),
        Some(record) if record.status != "running" || record.stop_requested => {
            Err(error(409, format!("session {id} is not running")))
        }
        Some(record) if record.browser => Err(error(403, crate::api::NO_KEYS_FOR_A_BROWSER)),
        Some(record) => Ok(record.clone()),
    }
}

/// One secret for one use, as the agent asked for it.
struct Wanted {
    name: String,
    use_: Use,
    why: String,
    /// The one it has was refused.
    again: bool,
    wait: Duration,
}

/// Puts the ask in front of the person and waits. The answer is one of the
/// refusals `install` gives too: 403 with `denied`, 408, or 409.
fn ask(ctx: &Shared, record: &SandboxRecord, wanted: Wanted) -> Result<Given, HttpResponse> {
    let Wanted {
        name,
        use_,
        why,
        again,
        wait,
    } = wanted;
    if !ctx.events.watching() {
        return Err(error(
            409,
            format!("nobody is there to allow it: \"{name}\" needs the person's OK"),
        ));
    }
    let person = record.person.as_deref();
    let saved = ctx.vault.used_at(person, &name);
    let type_it = again || saved.is_none();
    let id = format!(
        "ap_{}",
        exeat_core::policy::random_token(6).unwrap_or_else(|_| "x".repeat(12))
    );
    let window = wait.max(ctx.approval_timeout);
    let label = match &use_ {
        Use::Site(site) => format!("use \"{name}\" at {}", site.host),
        Use::Command { .. } => format!("use \"{name}\" in a command"),
    };
    let approval = exeat_core::Approval {
        id: id.clone(),
        session_id: ctx.session.id.clone(),
        sandbox_id: Some(record.id.clone()),
        label: label.clone(),
        detail: use_.place().to_string(),
        created: chrono::Utc::now().to_rfc3339(),
        state: ApprovalState::Pending,
        host: None,
        expires: Some((chrono::Utc::now() + window).to_rfc3339()),
        push: None,
        pull_request: None,
        site: None,
        sites: Vec::new(),
        page: None,
        install: None,
        secret: Some(SecretDetails {
            name: name.clone(),
            kind: use_.kind().into(),
            place: use_.place().into(),
            how: use_.how(),
            why: one_line(&why, 200),
            type_it,
            again: again && saved.is_some(),
            used_at: saved.unwrap_or_default(),
            can_save: ctx.vault.can_save(),
        }),
    };
    ctx.vault.put_ask(
        &id,
        Ask {
            person: record.person.clone(),
            sandbox: record.id.clone(),
            name: name.clone(),
            use_,
            type_it,
        },
    );
    ctx.broker.submit(approval.clone());
    ctx.audit_approval(&approval, "ask", "the agent asked to use a secret");
    ctx.publish_approval(&approval);
    let answer = ctx
        .broker
        .wait_while(&id, window, || running(ctx, &record.id).is_ok());
    let given = ctx.vault.take_ask(&id);
    match answer {
        Ok(ApprovalState::Approved) => {
            given.ok_or_else(|| error(500, format!("\"{name}\" wasn't kept; ask for it again")))
        }
        Ok(ApprovalState::Denied) => Err(json_response(
            403,
            &json!({
                "error": format!("the person chose not to allow this: {label}"),
                "denied": true,
            })
            .to_string(),
        )),
        _ => {
            if let Some(expired) = ctx.broker.get(&id) {
                if expired.state == ApprovalState::Expired {
                    ctx.audit_approval(&expired, "deny", "approval expired");
                }
                ctx.publish_approval(&expired);
            }
            Err(error(408, format!("nobody answered in time: {label}")))
        }
    }
}

/// The agent's words on one line, without characters that hide or turn text.
fn one_line(text: &str, most: usize) -> String {
    let plain: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| {
            !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{61c}')
        })
        .collect();
    let line = plain.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > most {
        format!("{}…", line.chars().take(most).collect::<String>())
    } else {
        line
    }
}

fn wait_of(secs: Option<u64>) -> Duration {
    Duration::from_secs(secs.unwrap_or(0).min(24 * 3600))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteBody {
    name: String,
    site: String,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    why: String,
    /// The site refused the one it has.
    #[serde(default)]
    again: bool,
    #[serde(default)]
    wait_secs: Option<u64>,
}

/// `POST /v1/sessions/{id}/secret`: a stand-in for a secret at one site.
/// Answers at once when the person already allowed it there.
pub fn site_response(ctx: &Shared, request: &HttpRequest, id: &str) -> HttpResponse {
    let body: SiteBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, err.to_string()),
    };
    let checked = super::check_host(&body.site)
        .and_then(|host| {
            super::check_site_use(
                host,
                body.header.as_deref(),
                body.scheme.as_deref(),
                body.user.as_deref(),
            )
        })
        .and_then(|site| {
            let use_ = Use::Site(site.clone());
            Ok((super::check_name(&body.name, &use_)?, site))
        });
    let (name, site) = match checked {
        Ok(checked) => checked,
        Err(err) => return error(400, err),
    };
    let record = match running(ctx, id) {
        Ok(record) => record,
        Err(response) => return response,
    };
    if let Err(err) = site_open(ctx, id, &site.host) {
        return error(409, err);
    }
    let person = record.person.as_deref();
    let ready = (!body.again)
        .then(|| ctx.vault.ready(person, id, &name, &site))
        .flatten();
    let given = match ready {
        Some(given) => given,
        None => {
            let wanted = Wanted {
                name: name.clone(),
                use_: Use::Site(site.clone()),
                why: body.why,
                again: body.again,
                wait: wait_of(body.wait_secs),
            };
            match ask(ctx, &record, wanted) {
                Ok(given) => given,
                Err(response) => return response,
            }
        }
    };
    let Given::Placeholder { placeholder, saved } = given else {
        return error(500, "the wrong kind of answer");
    };
    // For Basic the client builds the header, so it is told the two parts.
    let header_value = (site.scheme != "Basic").then(|| site.presented(&placeholder));
    json_response(
        200,
        &json!({
            "name": name,
            "site": site.host,
            "header": site.header,
            "header_value": header_value,
            "user": (!site.user.is_empty()).then_some(&site.user),
            "placeholder": placeholder,
            "saved": saved,
        })
        .to_string(),
    )
}

/// `GET /v1/sessions/{id}/secrets`: names and sites, for the agent.
pub fn names_response(ctx: &Shared, id: &str) -> HttpResponse {
    let record = match running(ctx, id) {
        Ok(record) => record,
        Err(response) => return response,
    };
    let list: Vec<_> = ctx
        .vault
        .names(record.person.as_deref())
        .into_iter()
        .map(|(name, sites)| json!({"name": name, "sites": sites}))
        .collect();
    json_response(200, &json!({ "secrets": list }).to_string())
}

/// A secret for one command, in `exec`'s body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSecret {
    pub name: String,
    pub env: String,
}

const MOST_IN_A_COMMAND: usize = 4;

/// Asks for each secret a command needs, one card each, and gives the
/// variables to run it with. Nothing is given unless all were allowed.
pub fn for_command(
    ctx: &Shared,
    record: &SandboxRecord,
    argv: &[String],
    secrets: &[CommandSecret],
    why: &str,
    wait_secs: Option<u64>,
) -> Result<Vec<(String, Zeroizing<String>)>, HttpResponse> {
    let [shell, flag, command] = argv else {
        return Err(error(
            400,
            "a command with a secret must be sh -c <command>",
        ));
    };
    if shell != "sh" || flag != "-c" {
        return Err(error(
            400,
            "a command with a secret must be sh -c <command>",
        ));
    }
    if secrets.len() > MOST_IN_A_COMMAND {
        return Err(error(
            400,
            format!("at most {MOST_IN_A_COMMAND} secrets in one command"),
        ));
    }
    let mut wanted = Vec::new();
    for secret in secrets {
        let use_ = super::check_command(command, &secret.env).map_err(|err| error(400, err))?;
        let name = super::check_name(&secret.name, &use_).map_err(|err| error(400, err))?;
        if wanted
            .iter()
            .any(|(_, other): &(String, Use)| *other == use_)
        {
            return Err(error(400, format!("{} is named twice", secret.env)));
        }
        wanted.push((name, use_));
    }
    let mut out = Vec::new();
    for (name, use_) in wanted {
        let env = use_.how();
        let given = ask(
            ctx,
            record,
            Wanted {
                name: name.clone(),
                use_,
                why: why.to_string(),
                again: false,
                wait: wait_of(wait_secs),
            },
        )?;
        let Given::Value(value) = given else {
            return Err(error(500, "the wrong kind of answer"));
        };
        ctx.vault.ran_with(record.person.as_deref(), &name);
        out.push((env, value));
    }
    Ok(out)
}

/// `GET /v1/vault`: the person's own saved secrets, by name.
pub fn list_response(ctx: &Shared, person: Option<&str>) -> HttpResponse {
    json_response(200, &ctx.vault.list(person).to_string())
}

/// `POST /v1/vault/key`: a public key to seal one value to.
pub fn key_response(ctx: &Shared) -> HttpResponse {
    match ctx.vault.offer_key() {
        Ok((id, public)) => json_response(
            200,
            &json!({"key": id, "public": exeat_core::b64::encode(&public)}).to_string(),
        ),
        Err(err) => error(500, err),
    }
}

/// What the app seals.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inside {
    value: String,
    #[serde(default)]
    save: bool,
}

impl Drop for Inside {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.value);
    }
}

fn typed(vault: &Vault, body: &[u8], context: &[&str]) -> Result<Typed, HttpResponse> {
    let sealed: seal::Sealed = serde_json::from_slice(body)
        .map_err(|_| error(400, "key, sender and sealed are needed"))?;
    let plain = vault
        .unseal(&sealed, &seal::context(context))
        .map_err(|err| error(400, err))?;
    // Never the parser's own words: they can quote what they read.
    let inside: Inside =
        serde_json::from_slice(&plain).map_err(|_| error(400, "that couldn't be read"))?;
    Ok(Typed {
        value: Zeroizing::new(inside.value.clone()),
        save: inside.save,
    })
}

/// Text a person sealed for somewhere other than an ask, with what their app showed.
pub(crate) fn opened(
    vault: &Vault,
    sealed: &seal::Sealed,
    context: &[&str],
) -> Result<Zeroizing<String>, HttpResponse> {
    let plain = vault
        .unseal(sealed, &seal::context(context))
        .map_err(|err| error(400, err))?;
    let inside: Inside =
        serde_json::from_slice(&plain).map_err(|_| error(400, "that couldn't be read"))?;
    Ok(Zeroizing::new(inside.value.clone()))
}

/// `POST /v1/approvals/{id}/secret`: yes, with the value the person typed.
pub fn answer_response(ctx: &Shared, request: &HttpRequest, id: &str) -> HttpResponse {
    let me = crate::people::of_request(request);
    let approval = ctx
        .broker
        .get(id)
        .filter(|a| crate::api::approval_person(ctx, a) == me);
    let Some(approval) = approval else {
        return error(404, "approval not found");
    };
    let Some(shown) = &approval.secret else {
        return error(409, "this doesn't ask for a password or key");
    };
    if approval.state != ApprovalState::Pending {
        return error(409, "approval already resolved");
    }
    let context = [
        "ask",
        id,
        &shown.name,
        &shown.kind,
        &shown.place,
        &shown.how,
    ];
    let typed = match typed(&ctx.vault, &request.body, &context) {
        Ok(typed) => typed,
        Err(response) => return response,
    };
    // Before anything is kept or used, so no line about it can hold it.
    ctx.audit.add_needles(super::shapes(&typed.value));
    match settle(ctx, &approval, Some(typed)) {
        Ok(approval) => json_response(
            200,
            &serde_json::to_string(&approval).unwrap_or_else(|_| "{}".into()),
        ),
        Err(response) => response,
    }
}

/// Keeps what a yes means, then answers the approval.
pub fn settle(
    ctx: &Shared,
    approval: &exeat_core::Approval,
    typed: Option<Typed>,
) -> Result<exeat_core::Approval, HttpResponse> {
    let was_typed = typed.is_some();
    let saved = ctx
        .vault
        .settle(&approval.id, typed)
        .map_err(|err| error(409, err))?;
    let answered = match ctx.broker.resolve(&approval.id, true) {
        Ok(answered) => answered,
        Err(err) => {
            ctx.vault.take_ask(&approval.id);
            return Err(error(409, err));
        }
    };
    ctx.audit_approval(
        &answered,
        "approve",
        match (was_typed, saved) {
            (true, true) => "human approved; typed and saved in Keychain",
            (true, false) => "human approved; typed for this once",
            _ => "human approved; the saved one",
        },
    );
    ctx.publish_approval(&answered);
    Ok(answered)
}

/// `/v1/vault/{id}`
pub fn id_in(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/vault/").filter(|id| {
        *id != "key"
            && !id.is_empty()
            && id.len() <= 40
            && id.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// `PUT /v1/vault/{id}`: a new value, sealed as an answer is.
pub fn replace_response(ctx: &Shared, request: &HttpRequest, id: &str) -> HttpResponse {
    let me = crate::people::of_request(request);
    let Some(name) = ctx.vault.name_of(me.as_deref(), id) else {
        return error(404, "no such saved secret");
    };
    let typed = match typed(&ctx.vault, &request.body, &["replace", id, &name]) {
        Ok(typed) => typed,
        Err(response) => return response,
    };
    ctx.audit.add_needles(super::shapes(&typed.value));
    match ctx.vault.replace(me.as_deref(), id, &typed.value) {
        Ok(()) => {
            audit(
                ctx,
                "allow",
                format!("\"{name}\" replaced by the person"),
                None,
                None,
            );
            list_response(ctx, me.as_deref())
        }
        Err(err) => error(409, err),
    }
}

/// `DELETE /v1/vault/{id}`
pub fn delete_response(ctx: &Shared, request: &HttpRequest, id: &str) -> HttpResponse {
    let me = crate::people::of_request(request);
    let name = ctx.vault.name_of(me.as_deref(), id).unwrap_or_default();
    match ctx.vault.delete(me.as_deref(), id) {
        Ok(true) => {
            audit(
                ctx,
                "allow",
                format!("\"{name}\" deleted by the person"),
                None,
                None,
            );
            list_response(ctx, me.as_deref())
        }
        Ok(false) => error(404, "no such saved secret"),
        Err(err) => error(500, format!("it couldn't be deleted: {err}")),
    }
}
