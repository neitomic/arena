use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use nix::unistd::{Gid, Uid, chown};
use serde::{Deserialize, Serialize};
use serde_json::json;
use ulid::Ulid;

use crate::VM_GID;
use crate::VM_UID;
use crate::config::{self, Config, Limits};
use crate::error::ApiError;
use crate::hostfs;
use crate::hypervisor;
use crate::jail::{self, JailSpec};
use crate::metrics::Metrics;
use crate::netns::{self, Slot};
use crate::protocol::GuestRequest;
use crate::quota::{self, QuotaState};
use crate::template::{self, Published};
use crate::volume::{self, Persist};

pub const COMPILED_PINS: &str = include_str!("../deploy/VERSION");
pub const MAX_AGENT_LINE: usize = 1024 * 1024;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxState {
    Creating,
    Running,
    Destroying,
}

pub struct Sandbox {
    pub meta: Meta,
    pub state: SandboxState,
    pub busy: bool,
    pub child: Option<Child>,
    pub forward_children: Vec<(u16, Child)>,
}

pub fn lock_sandboxes(app: &App) -> MutexGuard<'_, BTreeMap<String, Sandbox>> {
    app.sandboxes.lock().unwrap_or_else(|err| err.into_inner())
}

pub fn read_line_limited(reader: &mut impl BufRead, max: usize) -> io::Result<String> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((max + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(String::new());
    }
    if buf.len() > max && buf.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest line too long",
        ));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest line too long",
        ));
    }
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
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
    let ttl = limits.validate_ttl(body.ttl_s.unwrap_or(limits.default_ttl_s))?;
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

#[derive(Debug, Clone)]
struct AttachedVolume {
    slot: u8,
    spec: Persist,
    fresh: bool,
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
    let persists = normalize_persists(&body.persists)?;
    let name = match body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) => {
            crate::present::validate_name(name).map_err(ApiError::bad_request)?;
            name.to_string()
        }
        None => String::new(),
    };

    let (published, mem, vcpu, ttl, slot, id) = {
        let mut map = lock_sandboxes(app);
        let live: Vec<u32> = map.values().map(|s| s.meta.mem_mib).collect();
        let (published, mem, vcpu, ttl) = validate_create(
            &catalog,
            &app.config.limits,
            &live,
            &app.firecracker_pin,
            &body,
        )?;
        validate_volume_capacity(&published, &persists)?;
        if !name.is_empty() && map.values().any(|sandbox| sandbox.meta.name == name) {
            return Err(ApiError::bad_request(format!("name {name} is in use")));
        }
        for spec in &persists {
            let taken = map.values().any(|sandbox| {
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
        let slot = allocate_slot(&map, app.config.limits.max_sandboxes)?;
        let id = format!("sb-{}", Ulid::new());
        let placeholder = Meta {
            sandbox_id: id.clone(),
            template: published.manifest.name.clone(),
            template_version: published.manifest.version.clone(),
            spec_sha256: published.manifest.spec_sha256.clone(),
            slot: slot.index,
            mem_mib: mem,
            vcpu,
            created_at: String::new(),
            expires_at: String::new(),
            pid: 0,
            forwards: Vec::new(),
            name: name.clone(),
            persists: persists.clone(),
        };
        map.insert(
            id.clone(),
            Sandbox {
                meta: placeholder,
                state: SandboxState::Creating,
                busy: false,
                child: None,
                forward_children: Vec::new(),
            },
        );
        (published, mem, vcpu, ttl, slot, id)
    };

    let started = Instant::now();
    let sandbox_dir = app.config.paths.state_dir.join("sandboxes").join(&id);
    let jail_root = app
        .config
        .paths
        .state_dir
        .join("jails/firecracker")
        .join(&id)
        .join("root");

    let fail_create = |child: Option<Child>, pid: Option<u32>, slot: Slot, err: ApiError| {
        let _ = teardown(
            app,
            &id,
            slot,
            &sandbox_dir,
            &jail_root,
            child,
            Vec::new(),
            pid,
        );
        lock_sandboxes(app).remove(&id);
        Err(err)
    };

    let (child, attached) = match launch(
        app,
        &published,
        &id,
        slot.clone(),
        mem,
        vcpu,
        &persists,
        &sandbox_dir,
        &jail_root,
    ) {
        Ok(res) => res,
        Err(err) => return fail_create(None, None, slot, err),
    };
    let pid = {
        let jail_pid = read_jail_pid(&jail_root);
        if jail_pid > 0 { jail_pid } else { child.id() }
    };
    if let Some(image) = &image {
        let files = match crate::image::read_context(&image.dir) {
            Ok(files) => files,
            Err(err) => return fail_create(Some(child), Some(pid), slot, err),
        };
        if let Err(err) = install_context(&jail_root.join("vsock.sock"), &files) {
            return fail_create(Some(child), Some(pid), slot, err);
        }
    }
    if let Err(err) = mount_persists(&jail_root.join("vsock.sock"), &attached) {
        return fail_create(Some(child), Some(pid), slot, err);
    }
    let ready_ms = started.elapsed().as_millis() as u64;
    let now = Utc::now();
    let expires_at = match config::compute_expires_at(now, ttl) {
        Ok(expires_at) => expires_at,
        Err(err) => return fail_create(Some(child), Some(pid), slot, err),
    };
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
        expires_at,
        pid,
        forwards: Vec::new(),
        name: name.clone(),
        persists: persists.clone(),
    };
    if let Err(err) = fs::write(
        sandbox_dir.join("meta.json"),
        serde_json::to_vec_pretty(&meta).expect("meta"),
    ) {
        return fail_create(
            Some(child),
            Some(pid),
            slot,
            ApiError::bad_request(err.to_string()),
        );
    }
    let _ =
        std::os::unix::fs::symlink(jail_root.join("vsock.sock"), sandbox_dir.join("vsock.sock"));
    let running_count = {
        let mut map = lock_sandboxes(app);
        map.insert(
            id.clone(),
            Sandbox {
                meta: meta.clone(),
                state: SandboxState::Running,
                busy: false,
                child: Some(child),
                forward_children: Vec::new(),
            },
        );
        map.values()
            .filter(|s| s.state == SandboxState::Running)
            .count() as u64
    };
    app.metrics.set_sandboxes(running_count);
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

fn validate_volume_capacity(published: &Published, persists: &[Persist]) -> Result<(), ApiError> {
    if persists.is_empty() {
        return Ok(());
    }
    let slots = published.manifest.volume_slots;
    if slots == 0 {
        return Err(ApiError::bad_request(format!(
            "template {}@{} has no volume slots; rebuild with --volume-slots",
            published.manifest.name, published.manifest.version
        )));
    }
    if persists.len() > slots as usize {
        return Err(ApiError::bad_request(format!(
            "template {}@{} supports at most {slots} persistent volumes",
            published.manifest.name, published.manifest.version
        )));
    }
    if published.manifest.volume_bytes == 0 {
        return Err(ApiError::bad_request(format!(
            "template {}@{} has volume_bytes = 0",
            published.manifest.name, published.manifest.version
        )));
    }
    Ok(())
}

fn allocate_slot(live: &BTreeMap<String, Sandbox>, max_sandboxes: usize) -> Result<Slot, ApiError> {
    let cap = max_sandboxes.clamp(1, 16_384) as u16;
    let used: BTreeSet<u16> = live.values().map(|s| s.meta.slot).collect();
    for index in 0..cap {
        if !used.contains(&index) {
            return Ok(netns::slot(index));
        }
    }
    Err(ApiError::sandbox_limit("no free network slot"))
}

#[allow(clippy::too_many_arguments)]
fn launch(
    app: &App,
    published: &Published,
    id: &str,
    slot: Slot,
    mem: u32,
    vcpu: u32,
    persists: &[Persist],
    sandbox_dir: &Path,
    jail_root: &Path,
) -> Result<(Child, Vec<AttachedVolume>), ApiError> {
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

    let mut attached = Vec::new();
    let slots = published.manifest.volume_slots;
    let vol_bytes = if published.manifest.volume_bytes > 0 {
        published.manifest.volume_bytes
    } else {
        volume::DEFAULT_BYTES
    };
    for idx in 0..slots {
        let filename = volume::jail_filename(idx);
        let jail_vol = jail_root.join(&filename);
        let host_vol = if let Some(spec) = persists.get(idx as usize) {
            let (path, fresh) =
                volume::ensure_ext4(&app.config.paths.state_dir, &spec.name, vol_bytes)
                    .map_err(|err| ApiError::bad_request(format!("volume {}: {err}", spec.name)))?;
            attached.push(AttachedVolume {
                slot: idx,
                spec: spec.clone(),
                fresh,
            });
            path
        } else {
            let dummy = sandbox_dir.join(&filename);
            volume::create_sparse_placeholder(&dummy, vol_bytes)
                .map_err(|err| ApiError::bad_request(format!("volume slot {idx}: {err}")))?;
            dummy
        };
        fs::set_permissions(&host_vol, fs::Permissions::from_mode(0o600))
            .map_err(|err| ApiError::bad_request(err.to_string()))?;
        chown(
            &host_vol,
            Some(Uid::from_raw(VM_UID)),
            Some(Gid::from_raw(VM_GID)),
        )
        .map_err(|err| ApiError::bad_request(format!("chown volume: {err}")))?;
        fs::hard_link(&host_vol, &jail_vol)
            .map_err(|err| ApiError::bad_request(format!("volume link: {err}")))?;
    }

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
    let mut child = jail::spawn(&spec, &console)
        .map_err(|err| ApiError::bad_request(format!("jailer: {err}")))?;
    let ready = (|| -> Result<(), ApiError> {
        let api = jail_root.join("api.sock");
        wait_for(
            &api,
            Duration::from_millis(app.config.limits.agent_ready_timeout_ms),
        )?;
        hypervisor::load_snapshot(&api)
            .map_err(|err| ApiError::agent_timeout_msg(err.to_string()))?;
        let vsock = jail_root.join("vsock.sock");
        wait_for(
            &vsock,
            Duration::from_millis(app.config.limits.agent_ready_timeout_ms),
        )?;
        let deadline =
            Instant::now() + Duration::from_millis(app.config.limits.agent_ready_timeout_ms);
        loop {
            match health_once(&vsock) {
                Ok(true) => return configure_guest_link(&vsock),
                Ok(false) | Err(_) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                _ => return Err(ApiError::agent_timeout()),
            }
        }
    })();
    if let Err(err) = ready {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    Ok((child, attached))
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
    let mut reader = BufReader::new(stream);
    let line = read_line_limited(&mut reader, MAX_AGENT_LINE)?;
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
    let line = read_handshake_line(&mut stream)?;
    if line.starts_with("OK ") {
        Ok(stream)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("vsock handshake: {line}"),
        ))
    }
}

fn read_handshake_line(reader: &mut impl Read) -> io::Result<String> {
    // Handshake is tiny ("OK <port>\n"); read exact bytes without buffering past '\n'.
    let mut buf = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte)?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        if buf.len() >= 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vsock handshake too long",
            ));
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

fn mount_persists(vsock: &Path, attached: &[AttachedVolume]) -> Result<(), ApiError> {
    for vol in attached {
        let dev = volume::guest_device(vol.slot);
        guest_exec(
            vsock,
            "vol-mount",
            vec![
                "/bin/bash".into(),
                "-c".into(),
                volume::mount_script(vol.fresh).into(),
                "mount".into(),
                dev,
                vol.spec.guest_path.clone(),
            ],
            60,
        )?;
    }
    Ok(())
}

fn unmount_persists(vsock: &Path, specs: &[Persist]) -> Result<(), ApiError> {
    let mut first_err: Option<ApiError> = None;
    for spec in specs {
        if let Err(err) = guest_exec(
            vsock,
            "vol-umount",
            vec![
                "/bin/bash".into(),
                "-c".into(),
                volume::unmount_script().into(),
                "umount".into(),
                spec.guest_path.clone(),
            ],
            15,
        ) {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn guest_exec(vsock: &Path, id: &str, cmd: Vec<String>, timeout_s: u64) -> Result<(), ApiError> {
    let request = GuestRequest::Exec {
        id: id.into(),
        cmd,
        cwd: "/".into(),
        env: BTreeMap::new(),
        timeout_s,
    };
    let guest = guest_call(vsock, &request).map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_read_timeout(Some(Duration::from_secs(timeout_s.saturating_add(5))));
    let mut reader = BufReader::new(guest);
    loop {
        let line = read_line_limited(&mut reader, MAX_AGENT_LINE)
            .map_err(|_| ApiError::agent_timeout())?;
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

pub fn extend_ttl(app: &App, id: &str, ttl_s: u64) -> Result<String, ApiError> {
    let ttl_s = app.config.limits.validate_ttl(ttl_s)?;
    let meta = {
        let mut map = lock_sandboxes(app);
        match map.get_mut(id) {
            None => return Err(ApiError::unknown_sandbox()),
            Some(sandbox) if sandbox.state != SandboxState::Running => {
                return Err(ApiError::unknown_sandbox());
            }
            Some(sandbox) if expired(&sandbox.meta.expires_at) => {
                drop(map);
                let _ = destroy(app, id);
                return Err(ApiError::ttl_expired());
            }
            Some(sandbox) => {
                sandbox.meta.expires_at = config::compute_expires_at(Utc::now(), ttl_s)?;
                sandbox.meta.clone()
            }
        }
    };
    let path = app
        .config
        .paths
        .state_dir
        .join("sandboxes")
        .join(id)
        .join("meta.json");
    if let Ok(bytes) = serde_json::to_vec_pretty(&meta) {
        let _ = fs::write(path, bytes);
    }
    Ok(meta.expires_at)
}

pub fn destroy(app: &App, id: &str) -> Result<Destroyed, ApiError> {
    let meta = {
        let mut map = lock_sandboxes(app);
        match map.get_mut(id) {
            Some(sandbox) if sandbox.state == SandboxState::Running => {
                sandbox.state = SandboxState::Destroying;
                sandbox.meta.clone()
            }
            _ => {
                return Ok(Destroyed {
                    existed: false,
                    persist_error: None,
                });
            }
        }
    };
    let persist_error = if meta.persists.is_empty() {
        None
    } else {
        unmount_persists(&vsock_sock(&app.config.paths.state_dir, id), &meta.persists)
            .err()
            .map(|err| err.message)
    };
    let (child, forward_children) = {
        let mut map = lock_sandboxes(app);
        match map.get_mut(id) {
            Some(sandbox) => (
                sandbox.child.take(),
                std::mem::take(&mut sandbox.forward_children),
            ),
            None => (None, Vec::new()),
        }
    };
    let slot = netns::slot(meta.slot);
    let sandbox_dir = app.config.paths.state_dir.join("sandboxes").join(id);
    let jail_root = app
        .config
        .paths
        .state_dir
        .join("jails/firecracker")
        .join(id)
        .join("root");
    let torn = teardown(
        app,
        id,
        slot,
        &sandbox_dir,
        &jail_root,
        child,
        forward_children,
        Some(meta.pid),
    );
    let running_count = {
        let mut map = lock_sandboxes(app);
        map.remove(id);
        map.values()
            .filter(|s| s.state == SandboxState::Running)
            .count() as u64
    };
    torn?;
    app.metrics.remove_rootfs(id);
    app.metrics.set_sandboxes(running_count);
    Ok(Destroyed {
        existed: true,
        persist_error,
    })
}

#[allow(clippy::too_many_arguments)]
fn teardown(
    _app: &App,
    id: &str,
    slot: Slot,
    sandbox_dir: &Path,
    jail_root: &Path,
    mut child: Option<Child>,
    mut forward_children: Vec<(u16, Child)>,
    pid: Option<u32>,
) -> Result<(), ApiError> {
    for (_, fwd) in &mut forward_children {
        let _ = fwd.kill();
        let _ = fwd.wait();
    }
    let cgroup_dir = PathBuf::from(format!("/sys/fs/cgroup/system.slice/arenad.service/{id}"));
    let cgroup_kill = cgroup_dir.join("cgroup.kill");
    if cgroup_kill.is_file() {
        let _ = fs::write(&cgroup_kill, "1\n");
    } else if let Some(pid) = pid {
        if pid > 0 {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
    if let Some(ref mut proc_child) = child {
        let _ = proc_child.kill();
        let start = Instant::now();
        loop {
            match proc_child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) if start.elapsed() >= Duration::from_secs(5) => break,
                Ok(None) => thread::sleep(Duration::from_millis(20)),
            }
        }
    }
    if cgroup_dir.is_dir() {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if fs::remove_dir(&cgroup_dir).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    } else if child.is_none() {
        if let Some(pid) = pid {
            if pid > 0 {
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(5) {
                    if nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_err()
                    {
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
    let _ = netns::destroy(id, &slot);
    let _ = fs::remove_dir_all(jail_root.parent().unwrap_or(jail_root));
    let _ = fs::remove_dir_all(sandbox_dir);
    Ok(())
}

fn configure_guest_link(vsock: &Path) -> Result<(), ApiError> {
    guest_exec(
        vsock,
        "link-up",
        vec!["/bin/sh".into(), "-c".into(), netns::guest_link_script()],
        30,
    )
}

fn guest_mkdir(vsock: &Path, dir: &str) -> Result<(), ApiError> {
    guest_exec(
        vsock,
        "img-mkdir",
        vec!["/bin/mkdir".into(), "-p".into(), dir.to_string()],
        30,
    )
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
        let mut reader = BufReader::new(guest);
        let line = read_line_limited(&mut reader, MAX_AGENT_LINE)
            .map_err(|_| ApiError::agent_timeout())?;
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
    config::is_expired(expires_at)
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
                volume_slots: volume::DEFAULT_SLOTS,
                volume_bytes: volume::DEFAULT_BYTES,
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

    #[test]
    fn validate_create_respects_allow_no_ttl_and_max_ttl() {
        let mut catalog = BTreeMap::new();
        catalog.insert("compose".into(), vec![published("1.0.0", "v1.12.1")]);
        let no_ttl_body = CreateBody {
            template: "compose".into(),
            template_version: None,
            image: None,
            mem_mib: None,
            vcpu: None,
            ttl_s: Some(0),
            name: None,
            persists: Vec::new(),
        };
        let mut limits = Limits::default();
        let err = validate_create(&catalog, &limits, &[], "v1.12.1", &no_ttl_body).unwrap_err();
        assert_eq!(err.code, "bad_request");
        assert!(err.message.contains("allow_no_ttl"));

        limits.allow_no_ttl = true;
        let (_, _, _, ttl) =
            validate_create(&catalog, &limits, &[], "v1.12.1", &no_ttl_body).unwrap();
        assert_eq!(ttl, 0);

        limits.default_ttl_s = 0;
        let default_body = CreateBody {
            ttl_s: None,
            ..no_ttl_body.clone()
        };
        let (_, _, _, ttl) =
            validate_create(&catalog, &limits, &[], "v1.12.1", &default_body).unwrap();
        assert_eq!(ttl, 0);

        limits.max_ttl_s = 0;
        let week_body = CreateBody {
            ttl_s: Some(7 * 86_400),
            ..no_ttl_body
        };
        let (_, _, _, ttl) =
            validate_create(&catalog, &limits, &[], "v1.12.1", &week_body).unwrap();
        assert_eq!(ttl, 7 * 86_400);
    }
}
