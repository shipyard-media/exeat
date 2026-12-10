//! Daemon runtime. Wraps [`exeat_core`] with the proxy, the approval wait,
//! the audit log, and container backends. A future Mac app talks to the
//! running daemon over a Unix socket; it does not link this crate into the
//! UI process.

#![forbid(unsafe_code)]

pub mod api;
pub mod auditlog;
pub mod backend;
pub mod broker;
pub mod ca;
pub mod containment;
pub mod netmode;
pub mod dns;
pub mod firewall;
pub mod git;
pub mod harness;
pub mod httpx;
pub mod mock;
pub mod proxy;
pub mod secrets;
pub mod serve;
pub mod state;

pub use serve::{serve, BackendChoice, ServeConfig};
