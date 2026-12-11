use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Datelike, Duration, SecondsFormat, Utc};
use serde::Deserialize;

use crate::error::ApiError;

pub const NEVER_EXPIRES: &str = "never";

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
    #[serde(default)]
    pub allow_no_ttl: bool,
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
    #[serde(default)]
    pub registry_allowlist: Option<PathBuf>,
}

impl Paths {
    pub fn registry_allowlist_path(&self) -> PathBuf {
        self.registry_allowlist
            .clone()
            .unwrap_or_else(|| self.state_dir.join("registry/allowlist"))
    }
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
            allow_no_ttl: false,
            agent_ready_timeout_ms: default_ready_timeout(),
            max_write_bytes: default_chunk(),
            max_read_bytes: default_chunk(),
            rootfs_quota_bytes: default_quota(),
        }
    }
}

impl Limits {
    pub fn validate_ttl(&self, ttl_s: u64) -> Result<u64, ApiError> {
        if ttl_s == 0 {
            if !self.allow_no_ttl {
                return Err(ApiError::bad_request(
                    "no-ttl sandboxes are disabled on this host (set limits.allow_no_ttl = true)",
                ));
            }
            return Ok(0);
        }
        if self.max_ttl_s > 0 && ttl_s > self.max_ttl_s {
            let hint = if self.allow_no_ttl {
                " (or 0 for no expiry)"
            } else {
                ""
            };
            return Err(ApiError::bad_request(format!(
                "ttl_s must be 1..={}{hint}",
                self.max_ttl_s
            )));
        }
        compute_expires_at(Utc::now(), ttl_s)?;
        Ok(ttl_s)
    }
}

pub fn compute_expires_at(now: DateTime<Utc>, ttl_s: u64) -> Result<String, ApiError> {
    if ttl_s == 0 {
        return Ok(NEVER_EXPIRES.to_string());
    }
    let expires = i64::try_from(ttl_s)
        .ok()
        .and_then(Duration::try_seconds)
        .and_then(|delta| now.checked_add_signed(delta))
        .filter(|when| when.year() <= 9999)
        .ok_or_else(|| ApiError::bad_request("ttl_s is too large"))?;
    Ok(expires.to_rfc3339_opts(SecondsFormat::Secs, true))
}

pub fn is_expired(expires_at: &str) -> bool {
    if expires_at.is_empty() || expires_at == NEVER_EXPIRES {
        return false;
    }
    let Ok(when) = DateTime::parse_from_rfc3339(expires_at) else {
        return false;
    };
    Utc::now() > when
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            state_dir: default_state(),
            api_sock: default_sock(),
            registry_allowlist: None,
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

/// Named destinations from an ssh-style client config. This is not the arenad config.
#[derive(Debug, Clone, Default)]
pub struct ClientConfig {
    blocks: Vec<HostBlock>,
}

#[derive(Debug, Clone, Default)]
struct HostBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    socket: Option<PathBuf>,
    ca: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    tls_name: Option<String>,
}

/// Flag values. `--host` selects a `Host` block, or is a literal `host:port`.
/// The other flags replace the same setting from the selected block.
#[derive(Debug, Clone, Default)]
pub struct ClientFlags {
    pub host: Option<String>,
    pub sock: Option<PathBuf>,
    pub name: Option<String>,
    pub ca: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEndpoint {
    Unix(PathBuf),
    Tls {
        addr: String,
        name: String,
        ca: PathBuf,
        cert: PathBuf,
        key: PathBuf,
    },
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|err| format!("reading {}: {err}", path.display()))?;
        let base = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Self::parse_at(&text, base, home.as_deref())
    }

    fn parse_at(text: &str, base: &Path, home: Option<&Path>) -> Result<Self, String> {
        let mut blocks = Vec::new();
        let mut current: Option<HostBlock> = None;
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx + 1;
            let Some(line) = meaningful(raw) else {
                continue;
            };
            let (key, value) =
                split_keyword(line).map_err(|err| format!("config line {line_no}: {err}"))?;
            if key.eq_ignore_ascii_case("host") {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                let patterns =
                    tokenize(value).map_err(|err| format!("config line {line_no}: {err}"))?;
                if patterns.is_empty() {
                    return Err(format!("config line {line_no}: Host needs a pattern"));
                }
                current = Some(HostBlock {
                    patterns,
                    ..HostBlock::default()
                });
                continue;
            }
            let Some(block) = current.as_mut() else {
                return Err(format!("config line {line_no}: {key} is before Host"));
            };
            apply_keyword(block, key, value, base, home, line_no)?;
        }
        if let Some(block) = current {
            blocks.push(block);
        }
        Ok(Self { blocks })
    }

    /// Exact host names. Patterns that contain `*` or `?` stay matchers only.
    pub fn contexts(&self) -> Vec<String> {
        let mut names = Vec::new();
        for block in &self.blocks {
            for pattern in &block.patterns {
                if pattern.contains('*') || pattern.contains('?') || names.contains(pattern) {
                    continue;
                }
                names.push(pattern.clone());
            }
        }
        names
    }

    pub fn endpoint(&self, flags: &ClientFlags) -> Result<ClientEndpoint, String> {
        if flags.sock.is_some() && flags.host.is_some() {
            return Err("pass either --sock or --host".into());
        }
        let Some(target) = flags.host.clone() else {
            if flags.name.is_some()
                || flags.ca.is_some()
                || flags.cert.is_some()
                || flags.key.is_some()
            {
                return Err(
                    "--tls-ca, --tls-cert, --tls-key, and --tls-name require --host".into(),
                );
            }
            return Ok(ClientEndpoint::Unix(
                flags
                    .sock
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("/run/arena/api.sock")),
            ));
        };

        let matched: Vec<&HostBlock> = self
            .blocks
            .iter()
            .filter(|block| block.matches(&target))
            .collect();
        if matched.is_empty() && !looks_like_endpoint(&target) {
            return Err(format!("unknown host {target}"));
        }
        let hostname = first(&matched, |block| block.hostname.clone());
        let port = first(&matched, |block| block.port);
        let socket = flags
            .sock
            .clone()
            .or_else(|| first(&matched, |block| block.socket.clone()));
        if socket.is_some() && hostname.is_some() {
            return Err("pass either --sock or --host".into());
        }
        if let Some(socket) = socket {
            if flags.name.is_some()
                || flags.ca.is_some()
                || flags.cert.is_some()
                || flags.key.is_some()
            {
                return Err(
                    "--tls-ca, --tls-cert, --tls-key, and --tls-name require --host".into(),
                );
            }
            return Ok(ClientEndpoint::Unix(socket));
        }
        let ca =
            flag_path(flags.ca.as_deref())?.or_else(|| first(&matched, |block| block.ca.clone()));
        let cert = flag_path(flags.cert.as_deref())?
            .or_else(|| first(&matched, |block| block.cert.clone()));
        let key =
            flag_path(flags.key.as_deref())?.or_else(|| first(&matched, |block| block.key.clone()));
        let configured_name = first(&matched, |block| block.tls_name.clone());
        let addr = if let Some(hostname) = hostname {
            join_host_port(&hostname, port)?
        } else if looks_like_endpoint(&target) {
            target
        } else {
            return Err(format!("host {target} has no HostName"));
        };
        let name = match flags.name.clone().or(configured_name) {
            Some(name) => name,
            None => server_name_from_host(&addr)?,
        };
        let ca = ca.ok_or("--host requires --tls-ca")?;
        let cert = cert.ok_or("--host requires --tls-cert")?;
        let key = key.ok_or("--host requires --tls-key")?;
        Ok(ClientEndpoint::Tls {
            addr,
            name,
            ca,
            cert,
            key,
        })
    }
}

impl HostBlock {
    fn matches(&self, target: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| glob_match(pattern, target))
    }
}

fn apply_keyword(
    block: &mut HostBlock,
    key: &str,
    value: &str,
    base: &Path,
    home: Option<&Path>,
    line_no: usize,
) -> Result<(), String> {
    let value = unquote(value).map_err(|err| format!("config line {line_no}: {err}"))?;
    let fail = |err| format!("config line {line_no}: {err}");
    let path = |raw| expand_path(raw, Some(base), home).map_err(fail);
    match key.to_ascii_lowercase().as_str() {
        "hostname" => {
            set_once(&mut block.hostname, value.to_string(), key, line_no)?;
        }
        "port" => {
            let port = value
                .parse::<u16>()
                .map_err(|_| format!("config line {line_no}: Port {value} is not a number"))?;
            if port == 0 {
                return Err(format!("config line {line_no}: Port must be 1..=65535"));
            }
            set_once(&mut block.port, port, key, line_no)?;
        }
        "socket" => set_once(&mut block.socket, path(value)?, key, line_no)?,
        "tlsca" => set_once(&mut block.ca, path(value)?, key, line_no)?,
        "tlscert" => set_once(&mut block.cert, path(value)?, key, line_no)?,
        "tlskey" => set_once(&mut block.key, path(value)?, key, line_no)?,
        "tlsname" => set_once(&mut block.tls_name, value.to_string(), key, line_no)?,
        _ => return Err(format!("config line {line_no}: unknown keyword {key}")),
    }
    Ok(())
}

fn set_once<T>(slot: &mut Option<T>, value: T, key: &str, line_no: usize) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!(
            "config line {line_no}: {key} is set twice in this Host"
        ));
    }
    *slot = Some(value);
    Ok(())
}

fn first<T>(blocks: &[&HostBlock], get: impl Fn(&HostBlock) -> Option<T>) -> Option<T> {
    blocks.iter().find_map(|block| get(block))
}

fn meaningful(raw: &str) -> Option<&str> {
    let line = strip_comment(raw).trim();
    if line.is_empty() { None } else { Some(line) }
}

fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_keyword(line: &str) -> Result<(&str, &str), String> {
    let bytes = line.as_bytes();
    let split_at = bytes
        .iter()
        .position(|byte| byte.is_ascii_whitespace() || *byte == b'=')
        .ok_or("expected a keyword and a value")?;
    let key = &line[..split_at];
    let mut rest = line[split_at..].trim();
    if let Some(after) = rest.strip_prefix('=') {
        rest = after.trim();
    }
    if key.is_empty() || rest.is_empty() {
        return Err("expected a keyword and a value".into());
    }
    Ok((key, rest))
}

fn tokenize(input: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut quoted = false;
    for ch in input.chars() {
        match ch {
            '"' => quoted = !quoted,
            ch if ch.is_whitespace() && !quoted => {
                if !buf.is_empty() {
                    out.push(std::mem::take(&mut buf));
                }
            }
            ch => buf.push(ch),
        }
    }
    if quoted {
        return Err("unterminated quote".into());
    }
    if !buf.is_empty() {
        out.push(buf);
    }
    Ok(out)
}

fn unquote(value: &str) -> Result<&str, String> {
    let Some(inner) = value.strip_prefix('"') else {
        return Ok(value);
    };
    inner
        .strip_suffix('"')
        .filter(|inner| !inner.contains('"'))
        .ok_or_else(|| "unterminated quote".to_string())
}

fn expand_path(raw: &str, base: Option<&Path>, home: Option<&Path>) -> Result<PathBuf, String> {
    let raw = unquote(raw)?;
    if raw == "~" || raw.starts_with("~/") {
        let home = home.ok_or("~/ in the config requires HOME")?;
        let rest = raw.strip_prefix('~').unwrap_or("").trim_start_matches('/');
        return Ok(if rest.is_empty() {
            home.to_path_buf()
        } else {
            home.join(rest)
        });
    }
    if raw.starts_with('~') {
        return Err(format!("only ~/ is expanded, not {raw}"));
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return Ok(path);
    }
    Ok(base.map(|base| base.join(path.clone())).unwrap_or(path))
}

fn flag_path(raw: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let home = std::env::var_os("HOME").map(PathBuf::from);
    expand_path(raw, None, home.as_deref()).map(Some)
}

fn looks_like_endpoint(target: &str) -> bool {
    if target.starts_with('[') {
        return target.contains("]:");
    }
    let Some((host, port)) = target.rsplit_once(':') else {
        return false;
    };
    !host.is_empty() && !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
}

fn join_host_port(hostname: &str, port: Option<u16>) -> Result<String, String> {
    if hostname.starts_with('[') {
        if hostname.contains("]:") {
            if port.is_some() {
                return Err("HostName already includes a port".into());
            }
            return Ok(hostname.to_string());
        }
        return Ok(format!("{hostname}:{}", port.unwrap_or(7443)));
    }
    let colon = hostname.matches(':').count();
    if colon == 1 {
        if port.is_some() {
            return Err("HostName already includes a port".into());
        }
        return Ok(hostname.to_string());
    }
    if colon > 1 {
        return Ok(format!("[{hostname}]:{}", port.unwrap_or(7443)));
    }
    Ok(format!("{hostname}:{}", port.unwrap_or(7443)))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    fn rec(pattern: &[u8], text: &[u8]) -> bool {
        match pattern.first().copied() {
            None => text.is_empty(),
            Some(b'*') => {
                rec(&pattern[1..], text) || (!text.is_empty() && rec(pattern, &text[1..]))
            }
            Some(b'?') => !text.is_empty() && rec(&pattern[1..], &text[1..]),
            Some(byte) => text.first().copied() == Some(byte) && rec(&pattern[1..], &text[1..]),
        }
    }
    rec(pattern.as_bytes(), text.as_bytes())
}

/// Saved current host, or the only concrete host when nothing is saved.
pub fn default_host(contexts: &[String], saved: Option<&str>) -> Option<String> {
    match saved.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => Some(name.to_string()),
        None if contexts.len() == 1 => Some(contexts[0].clone()),
        None => None,
    }
}

pub fn arena_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".arena"))
}

pub fn read_context_name(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let name = text.lines().next()?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

pub fn set_context(dir: &Path, name: &str) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| format!("creating {}: {err}", dir.display()))?;
    let current = dir.join("current");
    let previous = dir.join("previous");
    if let Some(old) = read_context_name(&current) {
        if old != name {
            fs::write(&previous, format!("{old}\n"))
                .map_err(|err| format!("writing {}: {err}", previous.display()))?;
        }
    }
    fs::write(&current, format!("{name}\n"))
        .map_err(|err| format!("writing {}: {err}", current.display()))
}

/// If the next argument is not a command, it is a host name from the config.
pub fn take_destination(args: &[String], commands: &[&str]) -> (Option<String>, Vec<String>) {
    match args.first() {
        Some(name) if !commands.contains(&name.as_str()) => {
            (Some(name.clone()), args[1..].to_vec())
        }
        _ => (None, args.to_vec()),
    }
}

/// `--config`, otherwise `$ARENA_CONFIG`, otherwise `~/.arena/config`.
pub fn locate_client_config(explicit: Option<&Path>) -> Result<Option<PathBuf>, String> {
    if let Some(path) = explicit {
        return require_config_file(path);
    }
    if let Ok(raw) = std::env::var("ARENA_CONFIG") {
        if !raw.is_empty() {
            return require_config_file(Path::new(&raw));
        }
    }
    let Some(home) = std::env::var_os("HOME") else {
        return Ok(None);
    };
    let path = PathBuf::from(home).join(".arena/config");
    if path.is_file() {
        Ok(Some(path))
    } else {
        Ok(None)
    }
}

fn require_config_file(path: &Path) -> Result<Option<PathBuf>, String> {
    if path.is_file() {
        Ok(Some(path.to_path_buf()))
    } else {
        Err(format!("config file {} does not exist", path.display()))
    }
}

fn server_name_from_host(host: &str) -> Result<String, String> {
    if let Some(rest) = host.strip_prefix('[') {
        let (name, port) = rest.split_once("]:").ok_or("--host expects [ipv6]:port")?;
        if name.is_empty() || port.is_empty() {
            return Err("--host expects [ipv6]:port".into());
        }
        return Ok(name.to_string());
    }
    let (name, port) = host.rsplit_once(':').ok_or("--host expects host:port")?;
    if name.is_empty() || port.is_empty() {
        return Err("--host expects host:port".into());
    }
    Ok(name.to_string())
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
        assert!(!cfg.limits.allow_no_ttl);
        assert_eq!(cfg.limits.rootfs_quota_bytes, 12_884_901_888);
        assert_eq!(cfg.auth.allowed_gids, vec!["arena-agents".to_string()]);
        assert!(cfg.tcp.listen.is_none());
        assert!(cfg.tls.cert.is_none());
    }

    #[test]
    fn ttl_validation_and_expiry_helpers() {
        let mut limits = Limits::default();
        assert_eq!(limits.validate_ttl(600).unwrap(), 600);
        assert_eq!(limits.validate_ttl(7_200).unwrap(), 7_200);
        let err = limits.validate_ttl(0).unwrap_err();
        assert_eq!(err.code, "bad_request");
        assert!(err.message.contains("allow_no_ttl"));
        let err = limits.validate_ttl(7_201).unwrap_err();
        assert_eq!(err.message, "ttl_s must be 1..=7200");

        limits.allow_no_ttl = true;
        assert_eq!(limits.validate_ttl(0).unwrap(), 0);
        let err = limits.validate_ttl(7_201).unwrap_err();
        assert_eq!(err.message, "ttl_s must be 1..=7200 (or 0 for no expiry)");

        limits.max_ttl_s = 0;
        assert_eq!(limits.validate_ttl(30 * 86_400).unwrap(), 30 * 86_400);
        assert!(limits.validate_ttl(u64::MAX).is_err());

        let base = DateTime::parse_from_rfc3339("2026-12-11T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(compute_expires_at(base, 0).unwrap(), NEVER_EXPIRES);
        assert_eq!(
            compute_expires_at(base, 86_400).unwrap(),
            "2026-12-12T00:00:00Z"
        );
        assert!(compute_expires_at(base, 10_000 * 365 * 86_400).is_err());

        assert!(!is_expired(""));
        assert!(!is_expired(NEVER_EXPIRES));
        assert!(!is_expired("2099-01-01T00:00:00Z"));
        assert!(is_expired("2000-01-01T00:00:00Z"));

        let parsed: Config = toml::from_str(
            "[limits]\nallow_no_ttl = true\nmax_ttl_s = 604800\ndefault_ttl_s = 0\n",
        )
        .unwrap();
        assert!(parsed.limits.allow_no_ttl);
        assert_eq!(parsed.limits.max_ttl_s, 604_800);
        assert_eq!(parsed.limits.default_ttl_s, 0);
    }

    #[test]
    fn version_file_ignores_comments() {
        let pins = VersionPins::parse("# pin\nfirecracker=v1.12.1\nkernel_build=fc-6.1-docker1\n");
        assert_eq!(pins.firecracker, "v1.12.1");
        assert_eq!(pins.kernel_build, "fc-6.1-docker1");
    }

    fn sample() -> ClientConfig {
        ClientConfig::parse_at(
            "\
# laptop to the sandbox host
Host pc lab
    HostName 198.51.100.10
    Port 7443 # forwarded

Host dev*
    HostName=10.1.0.5
    TlsCa ~/certs/ca.crt

Host v6
    HostName 2001:db8::1
    TlsName \"v6.example\"

Host local
    Socket sock

Host *
    TlsCa ca.crt
    TlsCert \"/abs/client.crt\"
    TlsKey client.key

Host pc
    Port 1
",
            Path::new("/cfg"),
            Some(Path::new("/home/me")),
        )
        .unwrap()
    }

    #[test]
    fn named_host_uses_the_first_matching_value() {
        let cfg = sample();
        match cfg
            .endpoint(&ClientFlags {
                host: Some("pc".into()),
                ..ClientFlags::default()
            })
            .unwrap()
        {
            ClientEndpoint::Tls {
                addr,
                name,
                ca,
                cert,
                key,
            } => {
                assert_eq!(addr, "198.51.100.10:7443");
                assert_eq!(name, "198.51.100.10");
                assert_eq!(ca, PathBuf::from("/cfg/ca.crt"));
                assert_eq!(cert, PathBuf::from("/abs/client.crt"));
                assert_eq!(key, PathBuf::from("/cfg/client.key"));
            }
            ClientEndpoint::Unix(path) => panic!("{}", path.display()),
        }
        match cfg
            .endpoint(&ClientFlags {
                host: Some("devbox".into()),
                ..ClientFlags::default()
            })
            .unwrap()
        {
            ClientEndpoint::Tls { addr, ca, .. } => {
                assert_eq!(addr, "10.1.0.5:7443");
                assert_eq!(ca, PathBuf::from("/home/me/certs/ca.crt"));
            }
            ClientEndpoint::Unix(path) => panic!("{}", path.display()),
        }
        match cfg
            .endpoint(&ClientFlags {
                host: Some("v6".into()),
                ..ClientFlags::default()
            })
            .unwrap()
        {
            ClientEndpoint::Tls { addr, name, .. } => {
                assert_eq!(addr, "[2001:db8::1]:7443");
                assert_eq!(name, "v6.example");
            }
            ClientEndpoint::Unix(path) => panic!("{}", path.display()),
        }
        assert_eq!(
            cfg.endpoint(&ClientFlags {
                host: Some("local".into()),
                ..ClientFlags::default()
            })
            .unwrap(),
            ClientEndpoint::Unix(PathBuf::from("/cfg/sock"))
        );
    }

    #[test]
    fn literal_address_and_flags_override_the_block() {
        let cfg = sample();
        match cfg
            .endpoint(&ClientFlags {
                host: Some("198.51.100.9:7443".into()),
                ca: Some("/override.crt".into()),
                ..ClientFlags::default()
            })
            .unwrap()
        {
            ClientEndpoint::Tls { addr, ca, cert, .. } => {
                assert_eq!(addr, "198.51.100.9:7443");
                assert_eq!(ca, PathBuf::from("/override.crt"));
                assert_eq!(cert, PathBuf::from("/abs/client.crt"));
            }
            ClientEndpoint::Unix(path) => panic!("{}", path.display()),
        }
    }

    #[test]
    fn missing_host_uses_the_unix_socket_and_unknown_names_fail() {
        let cfg = ClientConfig::default();
        assert_eq!(
            cfg.endpoint(&ClientFlags::default()).unwrap(),
            ClientEndpoint::Unix(PathBuf::from("/run/arena/api.sock"))
        );
        let err = cfg
            .endpoint(&ClientFlags {
                host: Some("198.51.100.10:7443".into()),
                ..ClientFlags::default()
            })
            .unwrap_err();
        assert_eq!(err, "--host requires --tls-ca");
        let named = ClientConfig::parse_at(
            "Host pc\n    HostName 10.0.0.1\n    TlsCa a\n    TlsCert b\n    TlsKey c\n",
            Path::new("."),
            None,
        )
        .unwrap();
        assert_eq!(
            named
                .endpoint(&ClientFlags {
                    host: Some("nope".into()),
                    ..ClientFlags::default()
                })
                .unwrap_err(),
            "unknown host nope"
        );
        assert_eq!(
            sample()
                .endpoint(&ClientFlags {
                    host: Some("nope".into()),
                    ..ClientFlags::default()
                })
                .unwrap_err(),
            "host nope has no HostName"
        );
        let err = ClientConfig::parse_at("Port 1\n", Path::new("."), None).unwrap_err();
        assert_eq!(err, "config line 1: Port is before Host");
        let err =
            ClientConfig::parse_at("Host pc\n    User me\n", Path::new("."), None).unwrap_err();
        assert_eq!(err, "config line 2: unknown keyword User");
    }

    #[test]
    fn destination_before_the_command_is_a_host_name() {
        let commands = ["create", "destroy"];
        let (host, rest) = take_destination(
            &[
                "pc".into(),
                "create".into(),
                "--template".into(),
                "base".into(),
            ],
            &commands,
        );
        assert_eq!(host.as_deref(), Some("pc"));
        assert_eq!(rest, vec!["create", "--template", "base"]);
        let (host, rest) = take_destination(&["create".into()], &commands);
        assert_eq!(host, None);
        assert_eq!(rest, vec!["create"]);
    }

    #[test]
    fn current_host_is_the_saved_name_or_the_only_one() {
        let cfg = sample();
        let names = cfg.contexts();
        assert_eq!(names, vec!["pc", "lab", "v6", "local"]);
        assert_eq!(default_host(&names, None), None);
        assert_eq!(default_host(&["pc".into()], None).as_deref(), Some("pc"));
        assert_eq!(default_host(&names, Some("lab")).as_deref(), Some("lab"));
        let dir = std::env::temp_dir().join(format!("arena-cfg-ctx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        set_context(&dir, "pc").unwrap();
        set_context(&dir, "lab").unwrap();
        assert_eq!(
            read_context_name(&dir.join("current")).as_deref(),
            Some("lab")
        );
        assert_eq!(
            read_context_name(&dir.join("previous")).as_deref(),
            Some("pc")
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
