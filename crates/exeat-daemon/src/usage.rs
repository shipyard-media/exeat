//! Today's model egress and the daily token limit, for an app's settings.
//!
//! `GET /v1/usage` reads today's use and the limit for each egress client.
//! `PUT /v1/usage/limit` sets the limit for every day, or goes back to the policy's.
//! `POST /v1/usage/raise` adds tokens for today only.
//!
//! A change takes effect on the next egress request, with no restart. It is kept in
//! `egress-limits.json` beside `egress-usage.json`, so the policy file stays as the person
//! wrote it and still gives the limit until someone changes it. Host surface only.

use crate::httpx::{json_response, HttpRequest, HttpResponse};
use crate::state::Shared;
use exeat_core::egress::{
    micros_to_usd, next_local_midnight, ClientUsage, LimitsFile, UsageFile, MAX_DAILY_TOKENS,
    MIN_DAILY_TOKENS,
};
use exeat_core::policy::{client_rule, policy_client_name, PLANLOOPD_CLIENT};
use serde::Deserialize;
use serde_json::{json, Value};

fn error(status: u16, message: &str) -> HttpResponse {
    json_response(status, &json!({ "error": message }).to_string())
}

/// `GET /v1/usage`.
/// The key a family member's own share of a client's use is kept under, beside
/// the client's total: `planloopd@p_…`. The limit counts the total, so the
/// whole family shares one daily limit.
pub fn person_key(client: &str, person: &str) -> String {
    format!("{client}@{person}")
}

/// `person` is who asks (`X-Exeat-Person`), None for the owner.
pub fn usage_response(ctx: &Shared, person: Option<String>) -> HttpResponse {
    let now = chrono::Utc::now();
    let day = UsageFile::local_day(now);
    let runtime = ctx.egress.lock().expect("egress");
    let mut clients = serde_json::Map::new();
    for (name, rule) in &ctx.policy.clients {
        let name = policy_client_name(name);
        if clients.contains_key(name) {
            continue;
        }
        let used = runtime.usage.client(&day, name);
        let limit = runtime.limits.token_limit(rule, name, &day);
        clients.insert(name.to_string(), client_json(&used, &limit));
    }
    // Each family member's share of today's use, by client. The owner's is
    // the total less everyone else's.
    let mut people = serde_json::Map::new();
    if let Some(today) = runtime.usage.days.get(&day) {
        for (key, used) in today {
            let Some((client, person)) = key.split_once('@') else {
                continue;
            };
            if !crate::people::valid(person) {
                continue;
            }
            let entry = people
                .entry(person.to_string())
                .or_insert_with(|| json!({}));
            entry[client] = json!({
                "input_tokens": used.input_tokens,
                "output_tokens": used.output_tokens,
                "tokens": used.input_tokens + used.output_tokens,
            });
        }
    }
    let resets = next_local_midnight(now).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    json_response(
        200,
        &json!({
            "person": person,
            "people": people,
            "day": day,
            "resets_at": resets,
            "min_tokens": MIN_DAILY_TOKENS,
            "max_tokens": MAX_DAILY_TOKENS,
            "clients": clients,
        })
        .to_string(),
    )
}

fn client_json(used: &ClientUsage, limit: &exeat_core::egress::TokenLimit) -> Value {
    let models: serde_json::Map<String, Value> = used
        .models
        .iter()
        .map(|(model, m)| {
            let mut line = json!({
                "input_tokens": m.input_tokens,
                "output_tokens": m.output_tokens,
                "cached_input_tokens": m.cached_input_tokens,
                "cache_write_tokens": m.cache_write_tokens,
            });
            if m.cost_micros > 0 {
                line["reported_cost_usd"] = json!(micros_to_usd(m.cost_micros));
            }
            (model.clone(), line)
        })
        .collect();
    let mut v = json!({
        "input_tokens": used.input_tokens,
        "output_tokens": used.output_tokens,
        "tokens": used.tokens(),
        "limit": limit.limit,
        "daily_limit": limit.daily,
        "policy_limit": limit.policy,
        "raised_today": limit.extra_today,
        "models": models,
    });
    if used.cost_micros > 0 {
        v["reported_cost_usd"] = json!(micros_to_usd(used.cost_micros));
    }
    v
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitBody {
    #[serde(default)]
    client: Option<String>,
    /// `null` goes back to the policy's limit.
    daily_tokens: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RaiseBody {
    #[serde(default)]
    client: Option<String>,
    tokens: u64,
}

/// The client a body names, `planloopd` when it names none, if the policy has it.
fn known_client<'a>(ctx: &'a Shared, named: Option<&'a str>) -> Result<&'a str, HttpResponse> {
    let name = policy_client_name(named.unwrap_or(PLANLOOPD_CLIENT));
    if client_rule(&ctx.policy, name).is_none() {
        return Err(error(
            404,
            &format!("the policy has no egress client {name}"),
        ));
    }
    Ok(name)
}

/// `PUT /v1/usage/limit` `{"daily_tokens": 2000000}` or `{"daily_tokens": null}`.
pub fn set_limit_response(ctx: &Shared, request: &HttpRequest) -> HttpResponse {
    let body: LimitBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, &err.to_string()),
    };
    let client = match known_client(ctx, body.client.as_deref()) {
        Ok(client) => client,
        Err(response) => return response,
    };
    change(ctx, |limits, _day| {
        limits.set_daily(client, body.daily_tokens)
    })
}

/// `POST /v1/usage/raise` `{"tokens": 1000000}`: more tokens for today only.
pub fn raise_response(ctx: &Shared, request: &HttpRequest) -> HttpResponse {
    let body: RaiseBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(err) => return error(400, &err.to_string()),
    };
    let client = match known_client(ctx, body.client.as_deref()) {
        Ok(client) => client,
        Err(response) => return response,
    };
    change(ctx, |limits, day| {
        limits.raise(client, day, body.tokens).map(|_| ())
    })
}

/// Applies `edit`, saves the file, and answers with `GET /v1/usage`. A failed save keeps the
/// limits as they were, so the daemon never enforces something it could not keep.
fn change(
    ctx: &Shared,
    edit: impl FnOnce(&mut LimitsFile, &str) -> Result<(), String>,
) -> HttpResponse {
    let day = UsageFile::local_day(chrono::Utc::now());
    {
        let mut runtime = ctx.egress.lock().expect("egress");
        let mut next = runtime.limits.clone();
        if let Err(err) = edit(&mut next, &day) {
            return error(400, &err);
        }
        if let Err(err) = crate::egress::save_json(&runtime.limits_path, &next) {
            return error(500, &format!("the limit could not be saved ({err})"));
        }
        runtime.limits = next;
    }
    usage_response(ctx, None)
}
