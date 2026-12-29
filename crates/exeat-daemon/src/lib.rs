//! Daemon runtime. Wraps [`exeat_core`] with the proxy, the approval wait,
//! the audit log, and container backends. A future Mac app talks to the
//! running daemon over a Unix socket; it does not link this crate into the
//! UI process.

#![forbid(unsafe_code)]
// The proxy's request path takes the decision, the host, and the audit fields
// as separate arguments. Folding them into a struct is a behavior-neutral
// refactor left out of the V1 cut.
#![allow(
    clippy::too_many_arguments,
    clippy::new_without_default,
    clippy::type_complexity
)]

pub mod access;
pub mod addons;
pub mod api;
pub mod auditlog;
pub mod backend;
pub mod broker;
pub mod browser;
pub mod ca;
pub mod containment;
pub mod credhealth;
pub mod dns;
pub mod egress;
pub mod firewall;
pub mod git;
pub mod gitguard;
pub mod github;
pub mod github_egress;
pub mod github_gate;
pub mod google;
pub mod google_egress;
pub mod grok_session;
pub mod harness;
pub mod httpx;
pub mod installs;
pub mod kept;
pub mod localserver;
pub mod logtail;
pub mod mcp_oauth;
pub mod mcp_remote;
pub mod mlx;
pub mod mock;
pub mod netmode;
pub mod ollama;
pub mod people;
pub mod pf;
pub mod plan_models;
pub mod proxy;
pub mod pushinfo;
pub mod relay;
pub mod room;
pub mod secrets;
pub mod serve;
pub mod setup;
pub mod signin;
pub mod sites;
pub mod source;
pub mod state;
pub mod stats;
pub mod subscription;
pub mod subscription_login;
pub mod timezone;
pub mod toolimages;
pub mod toolupdates;
pub mod usage;
pub mod vault;
pub mod waiting;

pub use backend::select::{
    apple_facts, choose, current_facts, engine_report, install_hint, standing_refusal, Choice,
    ChosenBackend, EngineReport, EngineState, Facts, APPLE_RELEASES,
};
pub use pf::{anchor_active, install as install_pf, uninstall as uninstall_pf, ANCHOR};
pub use serve::{serve, BackendChoice, ServeConfig};
