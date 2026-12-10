pub mod apple;
pub mod docker;
pub mod select;

use anyhow::Result;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct NetworkInfo {
    pub name: String,
    pub subnet: String,
    pub gateway: String,
}

#[derive(Debug, Clone)]
pub struct Mount {
    pub source: PathBuf,
    pub target: String,
    pub readonly: bool,
}

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub name: String,
    pub image: String,
    pub network: String,
    pub dns: Option<String>,
    pub env: Vec<(String, String)>,
    pub mounts: Vec<Mount>,
    pub command: Vec<String>,
    pub forbidden_substrings: Vec<String>,
}

pub trait Backend: Send + Sync {
    fn name(&self) -> &str;
    fn tested(&self) -> bool;
    fn ensure_network(&self, name: &str) -> Result<NetworkInfo>;
    fn remove_network(&self, name: &str) -> Result<()>;
    fn run(&self, spec: &SandboxSpec) -> Result<String>;
    fn logs_to_file(
        &self,
        container_id: &str,
        log_path: &std::path::Path,
    ) -> Result<std::process::Child>;
    fn wait(&self, container_id: &str) -> Result<i32>;
    fn remove(&self, container_id: &str) -> Result<()>;
}
