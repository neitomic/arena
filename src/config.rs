use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::ApiError;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub paths: Paths,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub tcp: Tcp,
    #[serde(default)]
    pub tls: TlsFiles,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Limits {
    #[serde(default = "default_max_sandboxes")]
    pub max_sandboxes: usize,
    #[serde(default = "default_max_total_mem")]
    pub max_total_mem_mib: u64,
    #[serde(default = "default_ttl")]
    pub default_ttl_s: u64,
    #[serde(default = "default_max_ttl")]
    pub max_ttl_s: u64,
    #[serde(default = "default_ready_timeout")]
    pub agent_ready_timeout_ms: u64,
    #[serde(default = "default_chunk")]
    pub max_write_bytes: u64,
    #[serde(default = "default_chunk")]
    pub max_read_bytes: u64,
    #[serde(default = "default_quota")]
    pub rootfs_quota_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Paths {
    #[serde(default = "default_state")]
    pub state_dir: PathBuf,
    #[serde(default = "default_sock")]
    pub api_sock: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Auth {
    #[serde(default = "default_gids")]
    pub allowed_gids: Vec<String>,
}

fn default_max_sandboxes() -> usize {
    20
}
fn default_max_total_mem() -> u64 {
    81_920
}
fn default_ttl() -> u64 {
    1_800
}
fn default_max_ttl() -> u64 {
    7_200
}
fn default_ready_timeout() -> u64 {
    2_000
}
fn default_chunk() -> u64 {
    64 * 1024 * 1024
}
fn default_quota() -> u64 {
    12_884_901_888
}
fn default_state() -> PathBuf {
    PathBuf::from("/var/lib/arena")
}
fn default_sock() -> PathBuf {
    PathBuf::from("/run/arena/api.sock")
}
fn default_gids() -> Vec<String> {
    vec!["arena-agents".to_string()]
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Tcp {
    #[serde(default)]
    pub listen: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TlsFiles {
    #[serde(default)]
    pub cert: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<PathBuf>,
    #[serde(default)]
    pub client_ca: Option<PathBuf>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sandboxes: default_max_sandboxes(),
            max_total_mem_mib: default_max_total_mem(),
            default_ttl_s: default_ttl(),
            max_ttl_s: default_max_ttl(),
            agent_ready_timeout_ms: default_ready_timeout(),
            max_write_bytes: default_chunk(),
            max_read_bytes: default_chunk(),
            rootfs_quota_bytes: default_quota(),
        }
    }
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            state_dir: default_state(),
            api_sock: default_sock(),
        }
    }
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            allowed_gids: default_gids(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            paths: Paths::default(),
            auth: Auth::default(),
            tcp: Tcp::default(),
            tls: TlsFiles::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ApiError> {
        let text = fs::read_to_string(path)
            .map_err(|err| ApiError::bad_request(format!("reading {}: {err}", path.display())))?;
        toml::from_str(&text).map_err(|err| ApiError::bad_request(format!("config: {err}")))
    }
}

#[derive(Debug, Clone)]
pub struct VersionPins {
    pub firecracker: String,
    pub kernel_build: String,
}

impl VersionPins {
    pub fn parse(text: &str) -> Self {
        let mut firecracker = String::new();
        let mut kernel_build = "fc-6.1-docker1".to_string();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "firecracker" => firecracker = value.trim().to_string(),
                "kernel_build" => kernel_build = value.trim().to_string(),
                _ => {}
            }
        }
        Self {
            firecracker,
            kernel_build,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_design() {
        let cfg = Config::default();
        assert_eq!(cfg.limits.max_sandboxes, 20);
        assert_eq!(cfg.limits.max_total_mem_mib, 81_920);
        assert_eq!(cfg.limits.default_ttl_s, 1_800);
        assert_eq!(cfg.limits.max_ttl_s, 7_200);
        assert_eq!(cfg.limits.rootfs_quota_bytes, 12_884_901_888);
        assert_eq!(cfg.auth.allowed_gids, vec!["arena-agents".to_string()]);
        assert!(cfg.tcp.listen.is_none());
        assert!(cfg.tls.cert.is_none());
    }

    #[test]
    fn version_file_ignores_comments() {
        let pins = VersionPins::parse("# pin\nfirecracker=v1.12.1\nkernel_build=fc-6.1-docker1\n");
        assert_eq!(pins.firecracker, "v1.12.1");
        assert_eq!(pins.kernel_build, "fc-6.1-docker1");
    }
}
