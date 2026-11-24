use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use nix::unistd::{Gid, Uid, chown};
use serde::{Deserialize, Serialize};
use serde_json::json;
use ulid::Ulid;

use crate::VM_GID;
use crate::VM_UID;
use crate::config::{Config, Limits};
use crate::error::ApiError;
use crate::hostfs;
use crate::hypervisor;
use crate::jail::{self, JailSpec};
use crate::metrics::Metrics;
use crate::netns::{self, Slot};
use crate::protocol::GuestRequest;
use crate::quota::{self, QuotaState};
use crate::template::{self, Published};

pub const COMPILED_PINS: &str = include_str!("../deploy/VERSION");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Meta {
    pub sandbox_id: String,
    pub template: String,
    pub template_version: String,
    pub spec_sha256: String,
    pub slot: u16,
    pub mem_mib: u32,
    pub vcpu: u32,
    pub created_at: String,
    pub expires_at: String,
    pub pid: u32,
    pub forwards: Vec<ForwardMeta>,
    /// User-chosen name. Empty when create was called without `--name`.
    #[serde(default)]
    pub name: String,
    /// Directories copied out before destroy and back in on the next boot.
    #[serde(default)]
    pub persists: Vec<crate::volume::Persist>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ForwardMeta {
    pub guest_port: u16,
    pub host_port: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateBody {
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub template_version: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub mem_mib: Option<u32>,
    #[serde(default)]
    pub vcpu: Option<u32>,
    #[serde(default)]
    pub ttl_s: Option<u64>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub persists: Vec<crate::volume::Persist>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Created {
    pub sandbox_id: String,
    pub template: String,
    pub template_version: String,
    pub mem_mib: u32,
    pub vcpu: u32,
    pub restore_ms: u64,
    pub ready_ms: u64,
    pub expires_at: String,
    pub name: String,
    pub persists: Vec<crate::volume::Persist>,
}

pub struct Sandbox {
    pub meta: Meta,
    pub busy: bool,
}

pub struct Destroyed {
    pub existed: bool,
    pub persist_error: Option<String>,
}

pub struct App {
    pub config: Config,
    pub sandboxes: Mutex<BTreeMap<String, Sandbox>>,
    pub metrics: Metrics,
    pub degraded: bool,
    pub firecracker_pin: String,
    /// Numeric gids allowed to call the API socket. Resolved from
    /// `config.auth.allowed_gids` at startup. uid 0 is always allowed.
    pub allowed_gids: Vec<u32>,
}

impl App {
    pub fn new(config: Config, degraded: bool) -> Self {
        let pins = crate::config::VersionPins::parse(COMPILED_PINS);
        let allowed_gids = crate::auth::lookup_gids(&config.auth.allowed_gids);
        Self {
            config,
            sandboxes: Mutex::new(BTreeMap::new()),
            metrics: Metrics::new(),
            degraded,
            firecracker_pin: pins.firecracker,
            allowed_gids,
        }
    }
}

pub fn vsock_sock(state_dir: &Path, id: &str) -> PathBuf {
    state_dir
        .join("jails/firecracker")
        .join(id)
        .join("root/vsock.sock")
}

pub fn validate_create(
    catalog: &BTreeMap<String, Vec<Published>>,
    limits: &Limits,
    live_mem: &[u32],
    firecracker_pin: &str,
    body: &CreateBody,
) -> Result<(Published, u32, u32, u64), ApiError> {
    if body.template.is_empty() {
        return Err(ApiError::bad_request("missing template name"));
    }
    let published = template::resolve(catalog, &body.template, body.template_version.as_deref())?;
    if published.manifest.firecracker_version != firecracker_pin {
        return Err(ApiError::firecracker_version_mismatch(format!(
            "manifest {} != pin {firecracker_pin}",
            published.manifest.firecracker_version
        )));
    }
    let mem = body.mem_mib.unwrap_or(published.manifest.mem_mib);
    let vcpu = body.vcpu.unwrap_or(published.manifest.vcpu);
    if mem != published.manifest.mem_mib || vcpu != published.manifest.vcpu {
        return Err(ApiError::machine_config_mismatch(format!(
            "template is {} vCPU and {} MiB",
            published.manifest.vcpu, published.manifest.mem_mib
        )));
    }
    let ttl = body.ttl_s.unwrap_or(limits.default_ttl_s);
    if ttl == 0 || ttl > limits.max_ttl_s {
        return Err(ApiError::bad_request(format!(
            "ttl_s must be 1..={}",
            limits.max_ttl_s
        )));
    }
    if live_mem.len() >= limits.max_sandboxes {
        return Err(ApiError::sandbox_limit("max_sandboxes reached"));
    }
    let total = live_mem.iter().map(|m| *m as u64).sum::<u64>() + mem as u64;
    if total > limits.max_total_mem_mib {
        return Err(ApiError::sandbox_limit("max_total_mem_mib reached"));
    }
    Ok((published.clone_published(), mem, vcpu, ttl))
}

impl Published {
    fn clone_published(&self) -> Self {
        Self {
            manifest: self.manifest.clone(),
            dir: self.dir.clone(),
        }
    }
}

#[derive(Debug)]
struct ImageLaunch {
    name: String,
    tag: String,
    parent: String,
    context_sha256: String,
    dir: PathBuf,
}

fn resolve_image_launch(
    state_dir: &Path,
    body: &CreateBody,
) -> Result<Option<ImageLaunch>, ApiError> {
    let Some(raw) = body.image.as_deref() else {
        return Ok(None);
    };
    if !body.template.is_empty() || body.template_version.is_some() {
        return Err(ApiError::bad_request("pass image or template, not both"));
    }
    let reference = crate::image::parse_ref(raw)?;
    let catalog = crate::image::load_catalog(&state_dir.join("images"))?;
    let image = crate::image::resolve(&catalog, &reference)?;
    Ok(Some(ImageLaunch {
        name: image.manifest.name.clone(),
        tag: image.manifest.tag.clone(),
        parent: image.manifest.parent.clone(),
        context_sha256: image.manifest.context_sha256.clone(),
        dir: image.dir.clone(),
    }))
}

pub fn create(app: &Arc<App>, mut body: CreateBody) -> Result<Created, ApiError> {
    let image = resolve_image_launch(&app.config.paths.state_dir, &body)?;
    if let Some(image) = &image {
        let (name, version) = template::parse_name_version(&image.parent)
            .map_err(|err| ApiError::bad_request(format!("image parent: {err}")))?;
        body.template = name;
        body.template_version = Some(version.to_string());
    }
    let catalog = template::load_catalog(&app.config.paths.state_dir.join("templates"))?;
    let live: Vec<u32> = app
        .sandboxes
        .lock()
        .expect("sandboxes")
        .values()
        .map(|s| s.meta.mem_mib)
        .collect();
    let (published, mem, vcpu, ttl) = validate_create(
        &catalog,
        &app.config.limits,
        &live,
        &app.firecracker_pin,
        &body,
    )?;
    let name = match body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) => {
            crate::present::validate_name(name).map_err(ApiError::bad_request)?;
            let taken = app
                .sandboxes
                .lock()
                .expect("sandboxes")
                .values()
                .any(|sandbox| sandbox.meta.name == name);
            if taken {
                return Err(ApiError::bad_request(format!("name {name} is in use")));
            }
            name.to_string()
        }
        None => String::new(),
    };
    let persists = normalize_persists(&body.persists)?;
    ensure_volumes_free(app, &persists)?;
    let slot = allocate_slot(&app.sandboxes.lock().expect("sandboxes"))?;
    let id = format!("sb-{}", Ulid::new());
    let started = Instant::now();
    let sandbox_dir = app.config.paths.state_dir.join("sandboxes").join(&id);
    let jail_root = app
        .config
        .paths
        .state_dir
        .join("jails/firecracker")
        .join(&id)
        .join("root");
    if let Err(err) = launch(
        app,
        &published,
        &id,
        slot.clone(),
        mem,
        vcpu,
        &sandbox_dir,
        &jail_root,
    ) {
        let _ = teardown(app, &id, slot, &sandbox_dir, &jail_root, None);
        return Err(err);
    }
    let pid = read_jail_pid(&jail_root);
    if let Some(image) = &image {
        let files = match crate::image::read_context(&image.dir) {
            Ok(files) => files,
            Err(err) => {
                let _ = teardown(app, &id, slot, &sandbox_dir, &jail_root, Some(pid));
                return Err(err);
            }
        };
        if let Err(err) = install_context(&jail_root.join("vsock.sock"), &files) {
            let _ = teardown(app, &id, slot, &sandbox_dir, &jail_root, Some(pid));
            return Err(err);
        }
    }
    if let Err(err) = restore_persists(
        &app.config.paths.state_dir,
        &jail_root.join("vsock.sock"),
        &persists,
    ) {
        let _ = teardown(app, &id, slot, &sandbox_dir, &jail_root, Some(pid));
        return Err(err);
    }
    let ready_ms = started.elapsed().as_millis() as u64;
    let now = Utc::now();
    let expires = now + chrono::Duration::seconds(ttl as i64);
    let (template_name, template_version, spec_sha256) = match &image {
        Some(image) => (
            image.name.clone(),
            image.tag.clone(),
            image.context_sha256.clone(),
        ),
        None => (
            published.manifest.name.clone(),
            published.manifest.version.clone(),
            published.manifest.spec_sha256.clone(),
        ),
    };
    let meta = Meta {
        sandbox_id: id.clone(),
        template: template_name,
        template_version,
        spec_sha256,
        slot: slot.index,
        mem_mib: mem,
        vcpu,
        created_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
        expires_at: expires.to_rfc3339_opts(SecondsFormat::Secs, true),
        pid: 0,
        forwards: Vec::new(),
        name: name.clone(),
        persists: persists.clone(),
    };
    let mut meta = meta;
    meta.pid = pid;
    if let Err(err) = fs::write(
        sandbox_dir.join("meta.json"),
        serde_json::to_vec_pretty(&meta).expect("meta"),
    ) {
        let _ = teardown(app, &id, slot, &sandbox_dir, &jail_root, Some(pid));
        return Err(ApiError::bad_request(err.to_string()));
    }
    let _ =
        std::os::unix::fs::symlink(jail_root.join("vsock.sock"), sandbox_dir.join("vsock.sock"));
    app.sandboxes.lock().expect("sandboxes").insert(
        id.clone(),
        Sandbox {
            meta: meta.clone(),
            busy: false,
        },
    );
    app.metrics
        .set_sandboxes(app.sandboxes.lock().expect("sandboxes").len() as u64);
    app.metrics.observe_create(ready_ms as f64 / 1000.0);
    app.metrics.observe_ready(ready_ms as f64 / 1000.0);
    println!(
        "{}",
        json!({
            "sandbox_id": id,
            "template": meta.template,
            "template_version": meta.template_version,
            "restore_ms": ready_ms,
            "ready_ms": ready_ms,
        })
    );
    Ok(Created {
        sandbox_id: id,
        template: meta.template,
        template_version: meta.template_version,
        mem_mib: mem,
        vcpu,
        restore_ms: ready_ms,
        ready_ms,
        expires_at: meta.expires_at,
        name,
        persists,
    })
}

fn allocate_slot(live: &BTreeMap<String, Sandbox>) -> Result<Slot, ApiError> {
    let used: Vec<u16> = live.values().map(|s| s.meta.slot).collect();
    for index in 0..20 {
        if !used.contains(&index) {
            return Ok(netns::slot(index));
        }
    }
    Err(ApiError::sandbox_limit("no free network slot"))
}

fn launch(
    app: &App,
    published: &Published,
    id: &str,
    slot: Slot,
    mem: u32,
    vcpu: u32,
    sandbox_dir: &Path,
    jail_root: &Path,
) -> Result<(), ApiError> {
    fs::create_dir_all(sandbox_dir).map_err(|err| ApiError::bad_request(err.to_string()))?;
    let rootfs = sandbox_dir.join("rootfs.ext4");
    hostfs::reflink(&published.dir.join("rootfs.ext4"), &rootfs)
        .map_err(|err| ApiError::reflink_unsupported(err.to_string()))?;
    netns::create(id, &slot).map_err(|err| ApiError::bad_request(format!("netns: {err}")))?;
    fs::create_dir_all(jail_root).map_err(|err| ApiError::bad_request(err.to_string()))?;
    hardlink_readonly(&published.dir.join("mem"), &jail_root.join("mem"))?;
    hardlink_readonly(&published.dir.join("vmlinux"), &jail_root.join("vmlinux"))?;
    hardlink_readonly(&published.dir.join("snapshot"), &jail_root.join("snapshot"))?;
    fs::hard_link(&rootfs, jail_root.join("rootfs.ext4"))
        .map_err(|err| ApiError::bad_request(format!("rootfs link: {err}")))?;
    fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o600))
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    chown(
        &rootfs,
        Some(Uid::from_raw(VM_UID)),
        Some(Gid::from_raw(VM_GID)),
    )
    .map_err(|err| ApiError::bad_request(format!("chown rootfs: {err}")))?;
    let console = sandbox_dir.join("console.log");
    let _ = OpenOptions::new()
        .create(true)
        .write(true)
        .mode(0o600)
        .open(&console);
    let spec = JailSpec {
        sandbox_id: id.to_string(),
        exec_file: "/usr/local/bin/firecracker".into(),
        chroot_base: app
            .config
            .paths
            .state_dir
            .join("jails")
            .to_string_lossy()
            .into(),
        netns: format!("/run/netns/{id}"),
        vcpu,
        mem_mib: mem,
        disable_swap: jail::swap_file_exists(),
    };
    jail::spawn(&spec, &console).map_err(|err| ApiError::bad_request(format!("jailer: {err}")))?;
    let api = jail_root.join("api.sock");
    wait_for(
        &api,
        Duration::from_millis(app.config.limits.agent_ready_timeout_ms),
    )?;
    hypervisor::load_snapshot(&api).map_err(|err| ApiError::agent_timeout_msg(err.to_string()))?;
    let vsock = jail_root.join("vsock.sock");
    wait_for(
        &vsock,
        Duration::from_millis(app.config.limits.agent_ready_timeout_ms),
    )?;
    let deadline = Instant::now() + Duration::from_millis(app.config.limits.agent_ready_timeout_ms);
    loop {
        match health_once(&vsock) {
            Ok(true) => return configure_guest_link(&vsock),
            Ok(false) | Err(_) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            _ => {
                return Err(ApiError::agent_timeout());
            }
        }
    }
}

fn hardlink_readonly(src: &Path, dst: &Path) -> Result<(), ApiError> {
    fs::hard_link(src, dst).map_err(|err| ApiError::bad_request(format!("hardlink: {err}")))?;
    fs::set_permissions(src, fs::Permissions::from_mode(0o444))
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    Ok(())
}

fn wait_for(path: &Path, limit: Duration) -> Result<(), ApiError> {
    let start = Instant::now();
    while start.elapsed() < limit {
        if path.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(ApiError::agent_timeout())
}

fn health_once(vsock: &Path) -> io::Result<bool> {
    let mut stream = connect_guest(vsock)?;
    writeln!(stream, "{}", serde_json::json!({"id":"1","op":"health"}))?;
    let line = read_line(&mut stream)?;
    let value: serde_json::Value = serde_json::from_str(&line)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(value.get("docker").and_then(|v| v.as_bool()) == Some(true))
}

pub fn connect_guest(vsock: &Path) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(vsock)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"CONNECT 52\n")?;
    stream.flush()?;
    let line = read_line(&mut stream)?;
    if line.starts_with("OK ") {
        Ok(stream)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("vsock handshake: {line}"),
        ))
    }
}

fn read_line(reader: &mut impl Read) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte)?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn read_jail_pid(jail_root: &Path) -> u32 {
    // jailer writes firecracker.pid next to the chroot, not inside it.
    let mut paths = Vec::new();
    if let Some(parent) = jail_root.parent() {
        paths.push(parent.join("firecracker.pid"));
    }
    paths.push(jail_root.join("firecracker.pid"));
    for path in paths {
        if let Some(pid) = fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse().ok())
        {
            return pid;
        }
    }
    0
}

fn normalize_persists(
    specs: &[crate::volume::Persist],
) -> Result<Vec<crate::volume::Persist>, ApiError> {
    let mut out = Vec::new();
    let mut names = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for spec in specs {
        crate::present::validate_name(&spec.name).map_err(ApiError::bad_request)?;
        crate::volume::validate_guest_dir(&spec.guest_path).map_err(ApiError::bad_request)?;
        if !names.insert(spec.name.clone()) {
            return Err(ApiError::bad_request(format!(
                "volume {} is listed twice",
                spec.name
            )));
        }
        if !paths.insert(spec.guest_path.clone()) {
            return Err(ApiError::bad_request(format!(
                "persist dir {} is listed twice",
                spec.guest_path
            )));
        }
        out.push(spec.clone());
    }
    Ok(out)
}

fn ensure_volumes_free(app: &App, specs: &[crate::volume::Persist]) -> Result<(), ApiError> {
    let live = app.sandboxes.lock().expect("sandboxes");
    for spec in specs {
        let taken = live.values().any(|sandbox| {
            sandbox
                .meta
                .persists
                .iter()
                .any(|have| have.name == spec.name)
        });
        if taken {
            return Err(ApiError::bad_request(format!(
                "volume {} is in use",
                spec.name
            )));
        }
    }
    Ok(())
}

fn restore_persists(
    state_dir: &Path,
    vsock: &Path,
    specs: &[crate::volume::Persist],
) -> Result<(), ApiError> {
    for spec in specs {
        let stored = crate::volume::dir(state_dir, &spec.name);
        if !stored.is_dir() {
            continue;
        }
        let archive = std::env::temp_dir().join(format!("arena-volume-{}.tar", spec.name));
        crate::volume::pack(&stored, &archive)
            .map_err(|err| ApiError::bad_request(format!("pack volume {}: {err}", spec.name)))?;
        let len = fs::metadata(&archive)
            .map(|meta| meta.len())
            .map_err(|err| ApiError::bad_request(err.to_string()))?;
        if len > crate::volume::MAX_BYTES {
            let _ = fs::remove_file(&archive);
            return Err(ApiError::bad_request(format!(
                "volume {} is larger than {} bytes",
                spec.name,
                crate::volume::MAX_BYTES
            )));
        }
        let bytes = fs::read(&archive).map_err(|err| ApiError::bad_request(err.to_string()))?;
        let _ = fs::remove_file(&archive);
        if bytes.len() as u64 > crate::volume::MAX_BYTES {
            return Err(ApiError::bad_request(format!(
                "volume {} is larger than {} bytes",
                spec.name,
                crate::volume::MAX_BYTES
            )));
        }
        let guest_tar = crate::volume::archive_in_guest(&spec.name, &spec.guest_path);
        write_guest_bytes(vsock, &guest_tar, &bytes)?;
        guest_exec(
            vsock,
            "vol-restore",
            vec![
                "/bin/bash".into(),
                "-c".into(),
                "set -eu; path=$1; archive=$2; rm -rf \"$path\"; mkdir -p \"$path\"; tar -C \"$path\" -xf \"$archive\"; rm -f \"$archive\"".into(),
                "restore".into(),
                spec.guest_path.clone(),
                guest_tar,
            ],
            180,
        )?;
    }
    Ok(())
}

fn save_persists(
    state_dir: &Path,
    vsock: &Path,
    specs: &[crate::volume::Persist],
) -> Result<(), ApiError> {
    for spec in specs {
        let guest_tar = crate::volume::archive_in_guest(&spec.name, &spec.guest_path);
        guest_exec(
            vsock,
            "vol-save",
            vec![
                "/bin/bash".into(),
                "-c".into(),
                "set -eu; path=$1; archive=$2; mkdir -p \"$(dirname \"$archive\")\"; mkdir -p \"$path\"; tar -C \"$path\" -cf \"$archive\" .".into(),
                "save".into(),
                spec.guest_path.clone(),
                guest_tar.clone(),
            ],
            180,
        )?;
        let bytes = read_guest_bytes(vsock, &guest_tar, crate::volume::MAX_BYTES)?;
        let _ = guest_exec(
            vsock,
            "vol-rm",
            vec!["/bin/rm".into(), "-f".into(), guest_tar],
            30,
        );
        let archive = std::env::temp_dir().join(format!(
            "arena-volume-{}-{}.tar",
            spec.name,
            std::process::id()
        ));
        fs::write(&archive, &bytes).map_err(|err| ApiError::bad_request(err.to_string()))?;
        let dest = crate::volume::dir(state_dir, &spec.name);
        let replaced = crate::volume::replace(&archive, &dest);
        let _ = fs::remove_file(&archive);
        replaced
            .map_err(|err| ApiError::bad_request(format!("save volume {}: {err}", spec.name)))?;
    }
    Ok(())
}

fn guest_exec(vsock: &Path, id: &str, cmd: Vec<String>, timeout_s: u64) -> Result<(), ApiError> {
    let request = GuestRequest::Exec {
        id: id.into(),
        cmd,
        cwd: "/".into(),
        env: BTreeMap::new(),
        timeout_s,
    };
    let mut guest = guest_call(vsock, &request).map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_read_timeout(Some(Duration::from_secs(timeout_s.saturating_add(5))));
    loop {
        let line = read_line(&mut guest).map_err(|_| ApiError::agent_timeout())?;
        if line.is_empty() {
            return Err(ApiError::agent_timeout());
        }
        let value: serde_json::Value =
            serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
        match value.get("type").and_then(|kind| kind.as_str()) {
            Some("exit") => {
                let code = value.get("code").and_then(|v| v.as_i64()).unwrap_or(1);
                if code != 0 {
                    return Err(ApiError::bad_request(format!("{id} exited {code}")));
                }
                return Ok(());
            }
            Some("error") => {
                return Err(ApiError::bad_request(
                    value["message"].as_str().unwrap_or("guest command failed"),
                ));
            }
            _ => {}
        }
    }
}

fn write_guest_bytes(vsock: &Path, path: &str, bytes: &[u8]) -> Result<(), ApiError> {
    let mut offset = 0usize;
    loop {
        let end = (offset + crate::MAX_CHUNK as usize).min(bytes.len());
        let chunk = &bytes[offset..end];
        let request = GuestRequest::WriteFile {
            id: format!("vol-w-{offset}"),
            path: path.to_string(),
            size: chunk.len() as u64,
            mode: 0o600,
            offset: offset as u64,
            sha256: crate::protocol::sha256_hex(chunk),
        };
        let mut guest = guest_call(vsock, &request).map_err(|_| ApiError::agent_timeout())?;
        let _ = guest.set_write_timeout(Some(Duration::from_secs(120)));
        let _ = guest.set_read_timeout(Some(Duration::from_secs(120)));
        guest
            .write_all(chunk)
            .map_err(|_| ApiError::agent_timeout())?;
        guest.flush().map_err(|_| ApiError::agent_timeout())?;
        let line = read_line(&mut guest).map_err(|_| ApiError::agent_timeout())?;
        let value: serde_json::Value =
            serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
        if value.get("type").and_then(|kind| kind.as_str()) == Some("error") {
            return Err(ApiError::bad_request(
                value["message"].as_str().unwrap_or("guest write failed"),
            ));
        }
        offset = end;
        if offset >= bytes.len() {
            return Ok(());
        }
    }
}

fn read_guest_bytes(vsock: &Path, path: &str, cap: u64) -> Result<Vec<u8>, ApiError> {
    let mut out = Vec::new();
    let mut offset = 0u64;
    loop {
        let request = GuestRequest::ReadFile {
            id: format!("vol-r-{offset}"),
            path: path.to_string(),
            offset,
            max: crate::MAX_CHUNK,
        };
        let mut guest = guest_call(vsock, &request).map_err(|_| ApiError::agent_timeout())?;
        let _ = guest.set_read_timeout(Some(Duration::from_secs(120)));
        let line = read_line(&mut guest).map_err(|_| ApiError::agent_timeout())?;
        let value: serde_json::Value =
            serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
        if value.get("type").and_then(|kind| kind.as_str()) == Some("error") {
            return Err(ApiError::bad_request(
                value["message"].as_str().unwrap_or("guest read failed"),
            ));
        }
        let size = value.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        let sha = value
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut chunk = vec![0; size as usize];
        if size > 0 {
            guest
                .read_exact(&mut chunk)
                .map_err(|_| ApiError::agent_timeout())?;
        }
        if crate::protocol::sha256_hex(&chunk) != sha {
            return Err(ApiError::checksum_mismatch());
        }
        if out.len() as u64 + size > cap {
            return Err(ApiError::bad_request(format!(
                "persistent directory is larger than {cap} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
        offset += size;
        if value.get("eof").and_then(|v| v.as_bool()).unwrap_or(true) {
            return Ok(out);
        }
    }
}

pub fn destroy(app: &App, id: &str) -> Result<Destroyed, ApiError> {
    let sandbox = {
        let map = app.sandboxes.lock().expect("sandboxes");
        match map.get(id) {
            Some(sandbox) => Sandbox {
                meta: sandbox.meta.clone(),
                busy: sandbox.busy,
            },
            None => {
                return Ok(Destroyed {
                    existed: false,
                    persist_error: None,
                });
            }
        }
    };
    let persist_error = save_persists(
        &app.config.paths.state_dir,
        &vsock_sock(&app.config.paths.state_dir, id),
        &sandbox.meta.persists,
    )
    .err()
    .map(|err| err.message);
    let removed = app.sandboxes.lock().expect("sandboxes").remove(id);
    if removed.is_none() {
        return Ok(Destroyed {
            existed: false,
            persist_error,
        });
    }
    let slot = netns::slot(sandbox.meta.slot);
    let sandbox_dir = app.config.paths.state_dir.join("sandboxes").join(id);
    let jail_root = app
        .config
        .paths
        .state_dir
        .join("jails/firecracker")
        .join(id)
        .join("root");
    teardown(
        app,
        id,
        slot,
        &sandbox_dir,
        &jail_root,
        Some(sandbox.meta.pid),
    )?;
    app.metrics.remove_rootfs(id);
    app.metrics
        .set_sandboxes(app.sandboxes.lock().expect("sandboxes").len() as u64);
    Ok(Destroyed {
        existed: true,
        persist_error,
    })
}

fn teardown(
    _app: &App,
    id: &str,
    slot: Slot,
    sandbox_dir: &Path,
    jail_root: &Path,
    pid: Option<u32>,
) -> Result<(), ApiError> {
    let cgroup = PathBuf::from(format!(
        "/sys/fs/cgroup/system.slice/arenad.service/{id}/cgroup.kill"
    ));
    if cgroup.is_file() {
        let _ = fs::write(&cgroup, "1\n");
    } else if let Some(pid) = pid {
        if pid > 0 {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
    if let Some(pid) = pid {
        if pid > 0 {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(5) {
                if nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
    let _ = netns::destroy(id, &slot);
    let _ = fs::remove_dir_all(jail_root.parent().unwrap_or(jail_root));
    let _ = fs::remove_dir_all(sandbox_dir);
    Ok(())
}

fn configure_guest_link(vsock: &Path) -> Result<(), ApiError> {
    let request = GuestRequest::Exec {
        id: "link-up".into(),
        cmd: vec!["/bin/sh".into(), "-c".into(), netns::guest_link_script()],
        cwd: "/".into(),
        env: BTreeMap::new(),
        timeout_s: 30,
    };
    let mut guest = guest_call(vsock, &request).map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_read_timeout(Some(Duration::from_secs(30)));
    loop {
        let line = read_line(&mut guest).map_err(|_| ApiError::agent_timeout())?;
        if line.is_empty() {
            return Err(ApiError::agent_timeout());
        }
        let value: serde_json::Value =
            serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
        match value.get("type").and_then(|kind| kind.as_str()) {
            Some("exit") => {
                let code = value.get("code").and_then(|v| v.as_i64()).unwrap_or(1);
                if code != 0 {
                    return Err(ApiError::bad_request(format!("guest link exited {code}")));
                }
                return Ok(());
            }
            Some("error") => {
                return Err(ApiError::bad_request(
                    value["message"].as_str().unwrap_or("guest link failed"),
                ));
            }
            _ => {}
        }
    }
}

fn guest_mkdir(vsock: &Path, dir: &str) -> Result<(), ApiError> {
    let request = GuestRequest::Exec {
        id: "img-mkdir".into(),
        cmd: vec!["/bin/mkdir".into(), "-p".into(), dir.to_string()],
        cwd: "/".into(),
        env: BTreeMap::new(),
        timeout_s: 30,
    };
    let mut guest = guest_call(vsock, &request).map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_read_timeout(Some(Duration::from_secs(30)));
    loop {
        let line = read_line(&mut guest).map_err(|_| ApiError::agent_timeout())?;
        if line.is_empty() {
            return Err(ApiError::agent_timeout());
        }
        let value: serde_json::Value =
            serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
        match value.get("type").and_then(|kind| kind.as_str()) {
            Some("exit") => {
                let code = value.get("code").and_then(|v| v.as_i64()).unwrap_or(1);
                if code != 0 {
                    return Err(ApiError::bad_request(format!("mkdir {dir} exited {code}")));
                }
                return Ok(());
            }
            Some("error") => {
                return Err(ApiError::bad_request(
                    value["message"].as_str().unwrap_or("mkdir failed"),
                ));
            }
            _ => {}
        }
    }
}

fn install_context(vsock: &Path, files: &[crate::image::ContextFile]) -> Result<(), ApiError> {
    let mut made = BTreeSet::new();
    for (index, file) in files.iter().enumerate() {
        let path = crate::image::guest_path(&file.path);
        if let Some((dir, _)) = path.rsplit_once('/') {
            if !dir.is_empty() && made.insert(dir.to_string()) {
                guest_mkdir(vsock, dir)?;
            }
        }
        let request = GuestRequest::WriteFile {
            id: format!("img-{index}"),
            path,
            size: file.bytes.len() as u64,
            mode: file.mode,
            offset: 0,
            sha256: crate::protocol::sha256_hex(&file.bytes),
        };
        let mut guest = guest_call(vsock, &request).map_err(|_| ApiError::agent_timeout())?;
        let _ = guest.set_write_timeout(Some(Duration::from_secs(60)));
        let _ = guest.set_read_timeout(Some(Duration::from_secs(60)));
        guest
            .write_all(&file.bytes)
            .map_err(|_| ApiError::agent_timeout())?;
        guest.flush().map_err(|_| ApiError::agent_timeout())?;
        let line = read_line(&mut guest).map_err(|_| ApiError::agent_timeout())?;
        let value: serde_json::Value =
            serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
        if value.get("type").and_then(|kind| kind.as_str()) == Some("error") {
            return Err(ApiError::bad_request(
                value["message"].as_str().unwrap_or("guest write failed"),
            ));
        }
    }
    Ok(())
}

pub fn guest_call(vsock: &Path, request: &GuestRequest) -> io::Result<UnixStream> {
    let mut stream = connect_guest(vsock)?;
    writeln!(stream, "{}", serde_json::to_string(request)?)?;
    stream.flush()?;
    Ok(stream)
}

pub fn rootfs_quota(app: &App, id: &str) -> QuotaState {
    let path = app
        .config
        .paths
        .state_dir
        .join("sandboxes")
        .join(id)
        .join("rootfs.ext4");
    let Ok(meta) = fs::metadata(path) else {
        return QuotaState::Ok;
    };
    let state = quota::quota_state(
        quota::allocated_bytes(&meta),
        app.config.limits.rootfs_quota_bytes,
    );
    if let Ok(sandbox) = app.sandboxes.lock() {
        if let Some(sb) = sandbox.get(id) {
            app.metrics.set_rootfs(id, quota::allocated_bytes(&meta));
            if state == QuotaState::Warn {
                println!(
                    "{}",
                    json!({
                        "sandbox_id": id,
                        "template": sb.meta.template,
                        "template_version": sb.meta.template_version,
                        "error.code": "disk_quota_warn",
                    })
                );
            }
        }
    }
    state
}

pub fn expired(expires_at: &str) -> bool {
    let Ok(when) = chrono::DateTime::parse_from_rfc3339(expires_at) else {
        return false;
    };
    Utc::now() > when
}

pub fn check_caches() -> Result<(), String> {
    for port in [5000u16, 3128, 3141, 4873, 3000, 3080] {
        probe_tcp(port)?;
    }
    probe_dns()
}

fn probe_tcp(port: u16) -> Result<(), String> {
    let addr = format!("172.16.0.1:{port}");
    std::net::TcpStream::connect_timeout(&addr.parse().expect("addr"), Duration::from_millis(200))
        .map(|_| ())
        .map_err(|_| format!("{addr} is not accepting connections"))
}

fn probe_dns() -> Result<(), String> {
    if probe_tcp(53).is_ok() {
        return Ok(());
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|err| err.to_string())?;
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|err| err.to_string())?;
    sock.connect("172.16.0.1:53")
        .map_err(|_| "172.16.0.1:53 is not accepting connections".to_string())?;
    sock.send(&dns_query_example())
        .map_err(|err| format!("udp 53: {err}"))?;
    let mut buf = [0u8; 512];
    sock.recv(&mut buf)
        .map(|_| ())
        .map_err(|_| "172.16.0.1:53 is not accepting connections".to_string())
}

fn dns_query_example() -> Vec<u8> {
    let mut query = vec![
        0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7,
    ];
    query.extend(b"example");
    query.push(3);
    query.extend(b"com");
    query.extend([0, 0, 1, 0, 1]);
    query
}

pub fn startup_checks(config: &Config, degraded: bool) -> Result<(), ApiError> {
    hostfs::kvm_usable().map_err(ApiError::kvm_unavailable)?;
    if cfg!(target_arch = "x86_64") {
        hostfs::clocksource_is_tsc().map_err(ApiError::kvm_unavailable)?;
    }
    hostfs::host_kernel_supported().map_err(ApiError::kvm_unavailable)?;
    hostfs::require_reflink_fs(&config.paths.state_dir)?;
    hostfs::probe_reflink(&config.paths.state_dir)?;
    if !degraded {
        check_caches().map_err(ApiError::cache_unavailable)?;
    }
    let _ = Command::new("true").status();
    Ok(())
}

impl ApiError {
    fn agent_timeout_msg(message: impl Into<String>) -> Self {
        ApiError::new(504, "agent_timeout", message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{self, GuestEvent};
    use crate::template::{DockerSpec, GuestSpec, Manifest, ProxySpec, RootfsSpec, TemplateSpec};

    fn published(version: &str, fc: &str) -> Published {
        Published {
            dir: PathBuf::from("/tmp/none"),
            manifest: Manifest {
                schema: 1,
                name: "compose".into(),
                version: version.into(),
                parent: Some("base@1.0.0".into()),
                spec_sha256: "abc".into(),
                artifact_sha256: "def".into(),
                firecracker_version: fc.into(),
                kernel_build: "fc-6.1-docker1".into(),
                kernel_sha256: "k".into(),
                agent_version: "0.1.0".into(),
                built_at: "2026-11-22T00:00:00Z".into(),
                mem_mib: 4096,
                vcpu: 2,
                rootfs_bytes: 17_179_869_184,
                images: vec!["postgres:16".into()],
            },
        }
    }

    #[test]
    fn rejects_machine_config_and_prerelease_default() {
        let mut catalog = BTreeMap::new();
        catalog.insert(
            "compose".into(),
            vec![
                published("1.0.0", "v1.12.1"),
                published("1.1.0-rc.1", "v1.12.1"),
            ],
        );
        let limits = Limits::default();
        let err = validate_create(
            &catalog,
            &limits,
            &[],
            "v1.12.1",
            &CreateBody {
                template: "compose".into(),
                template_version: None,
                image: None,
                mem_mib: Some(128),
                vcpu: None,
                ttl_s: None,
                name: None,
                persists: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, "machine_config_mismatch");
        let err = validate_create(
            &catalog,
            &limits,
            &[],
            "other",
            &CreateBody {
                template: "compose".into(),
                template_version: None,
                image: None,
                mem_mib: None,
                vcpu: None,
                ttl_s: None,
                name: None,
                persists: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, "firecracker_version_mismatch");
        let _ = TemplateSpec {
            schema: 1,
            name: "x".into(),
            version: "1.0.0".into(),
            base: None,
            guest: GuestSpec {
                kernel_build: "k".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                mem_mib: 4096,
                vcpu: 2,
            },
            rootfs: RootfsSpec {
                distro: "ubuntu".into(),
                suite: "noble".into(),
                packages: vec![],
            },
            docker: DockerSpec::default(),
            proxy: ProxySpec {
                apt: "a".into(),
                pip: "p".into(),
                npm: "n".into(),
                goproxy: "g".into(),
                cargo: "c".into(),
                registry_mirror: "r".into(),
                dns: "d".into(),
            },
        };
    }

    #[test]
    fn connect_line_constant() {
        let event = GuestEvent::Health {
            id: "1".into(),
            agent: "0.1.0".into(),
            docker: true,
        };
        assert!(event.to_line().contains("\"docker\":true"));
        let _ = protocol::sha256_hex(b"x");
    }

    #[test]
    fn image_create_records_the_tag_and_boots_the_parent() {
        let state = std::env::temp_dir().join(format!(
            "arena-boot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&state);
        let parent = state.join("templates/python/1.0.0");
        fs::create_dir_all(&parent).unwrap();
        for name in ["vmlinux", "rootfs.ext4", "snapshot", "mem"] {
            fs::write(parent.join(name), b"x").unwrap();
        }
        fs::write(
            parent.join("manifest.json"),
            r#"{
                "schema": 1,
                "name": "python",
                "version": "1.0.0",
                "parent": null,
                "spec_sha256": "s",
                "artifact_sha256": "a",
                "firecracker_version": "v1.12.1",
                "kernel_build": "fc-6.1-docker1",
                "kernel_sha256": "k",
                "agent_version": "0.1.0",
                "built_at": "2026-11-22T00:00:00Z",
                "mem_mib": 4096,
                "vcpu": 2,
                "rootfs_bytes": 1,
                "images": []
            }"#,
        )
        .unwrap();
        let reference = crate::image::parse_ref("myapp:feature-auth").unwrap();
        crate::image::publish(
            &state,
            &reference,
            "python@1.0.0",
            &[crate::image::ContextFile {
                path: "src/main.py".into(),
                mode: 0o644,
                bytes: b"print(1)\n".to_vec(),
            }],
        )
        .unwrap();
        let body = CreateBody {
            template: String::new(),
            template_version: None,
            image: Some("myapp:feature-auth".into()),
            mem_mib: None,
            vcpu: None,
            ttl_s: None,
            name: None,
            persists: Vec::new(),
        };
        let image = resolve_image_launch(&state, &body).unwrap().unwrap();
        assert_eq!(image.name, "myapp");
        assert_eq!(image.tag, "feature-auth");
        assert_eq!(image.parent, "python@1.0.0");
        let (name, version) = template::parse_name_version(&image.parent).unwrap();
        assert_eq!(name, "python");
        assert_eq!(version.to_string(), "1.0.0");
        let files = crate::image::read_context(&image.dir).unwrap();
        assert_eq!(
            crate::image::guest_path(&files[0].path),
            "/work/src/main.py"
        );
        let both = CreateBody {
            template: "python".into(),
            template_version: None,
            image: Some("myapp".into()),
            mem_mib: None,
            vcpu: None,
            ttl_s: None,
            name: None,
            persists: Vec::new(),
        };
        assert_eq!(
            resolve_image_launch(&state, &both).unwrap_err().code,
            "bad_request"
        );
        let missing = CreateBody {
            template: String::new(),
            template_version: None,
            image: Some("other".into()),
            mem_mib: None,
            vcpu: None,
            ttl_s: None,
            name: None,
            persists: Vec::new(),
        };
        assert_eq!(
            resolve_image_launch(&state, &missing).unwrap_err().code,
            "unknown_template"
        );
        let _ = fs::remove_dir_all(&state);
    }
}
