use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::AGENT_VERSION;
use crate::config::VersionPins;
use crate::error::ApiError;
use crate::hostfs;
use crate::quota;
use crate::regallow;
use crate::runtime::COMPILED_PINS;
use crate::template::{self, Manifest, TemplateSpec, hub_repository};

pub const GUEST_MAC: &str = "06:fc:00:00:00:02";
pub const GUEST_ADDRESS: &str = "10.0.0.2/24";
pub const GUEST_GATEWAY: &str = "10.0.0.1";
pub const BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=1 pci=off clocksource=kvm-clock systemd.unified_cgroup_hierarchy=1 root=/dev/vda rw";
pub const ROOTFS_LOGICAL_BYTES: u64 = 17_179_869_184;

pub fn guest_files(spec: &TemplateSpec) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        "etc/docker/daemon.json".into(),
        daemon_json(&spec.proxy.registry_mirror, &spec.proxy.dns),
    );
    files.insert(
        "etc/resolv.conf".into(),
        format!("nameserver {}\n", spec.proxy.dns),
    );
    files.insert(
        "etc/systemd/network/10-eth0.network".into(),
        eth0_network(&spec.proxy.dns),
    );
    files.insert(
        "etc/apt/apt.conf.d/01arena-proxy".into(),
        format!("Acquire::http::Proxy \"{}\";\n", spec.proxy.apt),
    );
    files.insert(
        "etc/pip.conf".into(),
        format!(
            "[global]\nindex-url = {}\ntrusted-host = {}\n",
            spec.proxy.pip, spec.proxy.dns
        ),
    );
    files.insert("etc/npmrc".into(), format!("registry={}\n", spec.proxy.npm));
    files.insert(
        "etc/environment".into(),
        format!("GOPROXY={}\nGOSUMDB=sum.golang.org\n", spec.proxy.goproxy),
    );
    let cargo = cargo_config(&spec.proxy.cargo);
    files.insert(".cargo/config.toml".into(), cargo.clone());
    files.insert("root/.cargo/config.toml".into(), cargo);
    files.insert(
        "etc/systemd/system/arena-agent.service".into(),
        agent_unit(),
    );
    files.insert(
        "etc/systemd/system/docker.service.d/http-proxy.conf".into(),
        docker_proxy_dropin(&spec.proxy.apt),
    );
    files
}

fn docker_proxy_dropin(proxy: &str) -> String {
    format!(
        "[Service]\nEnvironment=\"HTTP_PROXY={proxy}\"\nEnvironment=\"HTTPS_PROXY={proxy}\"\nEnvironment=\"NO_PROXY=localhost,127.0.0.1,10.0.0.1,10.0.0.2,172.17.0.0/16\"\n"
    )
}

pub fn render_tree(spec: &TemplateSpec, dest: &Path) -> io::Result<()> {
    for (rel, body) in guest_files(spec) {
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, body)?;
    }
    Ok(())
}

fn daemon_json(mirror: &str, dns: &str) -> String {
    format!(
        r#"{{
  "registry-mirrors": ["{mirror}"],
  "insecure-registries": ["{mirror}"],
  "iptables": true,
  "ip6tables": false,
  "live-restore": false,
  "storage-driver": "overlay2",
  "exec-opts": ["native.cgroupdriver=systemd"],
  "log-driver": "json-file",
  "log-opts": {{ "max-size": "10m", "max-file": "3" }},
  "default-address-pools": [{{ "base": "172.17.0.0/16", "size": 24 }}],
  "dns": ["{dns}"]
}}
"#
    )
}

fn eth0_network(dns: &str) -> String {
    format!(
        "[Match]\nName=eth0\nMACAddress={GUEST_MAC}\n\n[Network]\nAddress={GUEST_ADDRESS}\nGateway={GUEST_GATEWAY}\nDNS={dns}\nDHCP=no\n"
    )
}

fn cargo_config(index: &str) -> String {
    format!(
        "[source.crates-io]\nreplace-with = \"crates-io-mirror\"\n\n[registries.crates-io-mirror]\nindex = \"{index}\"\n"
    )
}

fn agent_unit() -> String {
    "\
[Unit]
Description=Sandbox guest agent
After=docker.service
Requires=docker.service

[Service]
ExecStart=/usr/local/bin/arena-agent
Restart=on-failure
RestartSec=0.2

[Install]
WantedBy=multi-user.target
"
    .into()
}

#[derive(Debug, Clone)]
pub struct PublishRequest {
    pub spec_path: PathBuf,
    pub state_dir: PathBuf,
    pub kernel: PathBuf,
    pub agent: PathBuf,
    pub rootfs: PathBuf,
    pub snapshot: PathBuf,
    pub mem: PathBuf,
    pub volume_slots: u8,
    pub volume_bytes: u64,
}

pub fn publish(req: &PublishRequest) -> Result<Manifest, ApiError> {
    let text = fs::read_to_string(&req.spec_path)
        .map_err(|err| ApiError::bad_request(format!("spec: {err}")))?;
    let spec = template::parse_spec(&text)?;
    let pins = VersionPins::parse(COMPILED_PINS);
    if spec.guest.kernel_build != pins.kernel_build {
        return Err(ApiError::bad_request(format!(
            "kernel_build {} != pin {}",
            spec.guest.kernel_build, pins.kernel_build
        )));
    }
    if spec.guest.agent_version != AGENT_VERSION {
        return Err(ApiError::bad_request(format!(
            "agent_version {} != {AGENT_VERSION}",
            spec.guest.agent_version
        )));
    }
    let parent_hash = parent_spec_hash(&req.state_dir, spec.base.as_deref())?;
    let merged = match spec.base.as_deref() {
        Some(pin) => {
            let (name, version) =
                template::parse_name_version(pin).map_err(|err| ApiError::bad_request(err))?;
            let parent = load_parent_spec(&req.state_dir, &name, &version.to_string())?;
            template::merge_specs(&parent, &spec)
        }
        None => spec.clone(),
    };
    for path in [
        &req.kernel,
        &req.agent,
        &req.rootfs,
        &req.snapshot,
        &req.mem,
    ] {
        if !path.is_file() {
            return Err(ApiError::bad_request(format!("missing {}", path.display())));
        }
    }
    let rootfs_meta =
        fs::metadata(&req.rootfs).map_err(|err| ApiError::bad_request(format!("rootfs: {err}")))?;
    let quota_bytes = 12_884_901_888u64;
    if quota::allocated_bytes(&rootfs_meta) > quota_bytes {
        return Err(ApiError::disk_quota());
    }
    let kernel_sha =
        file_sha256(&req.kernel).map_err(|err| ApiError::bad_request(err.to_string()))?;
    let agent_sha =
        file_sha256(&req.agent).map_err(|err| ApiError::bad_request(err.to_string()))?;
    let artifact = hash_files([&req.rootfs, &req.snapshot, &req.mem])
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    if req.volume_slots > crate::volume::MAX_SLOTS {
        return Err(ApiError::bad_request(format!(
            "volume_slots {} exceeds max {}",
            req.volume_slots,
            crate::volume::MAX_SLOTS
        )));
    }
    let volume_bytes = if req.volume_slots == 0 {
        0
    } else if req.volume_bytes == 0 {
        crate::volume::DEFAULT_BYTES
    } else {
        req.volume_bytes
    };
    let manifest = Manifest {
        schema: 1,
        name: spec.name.clone(),
        version: spec.version.clone(),
        parent: spec.base.clone(),
        spec_sha256: template::spec_sha256(&spec, parent_hash.as_deref(), &kernel_sha, &agent_sha),
        artifact_sha256: artifact,
        firecracker_version: pins.firecracker,
        kernel_build: spec.guest.kernel_build.clone(),
        kernel_sha256: kernel_sha,
        agent_version: AGENT_VERSION.into(),
        built_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        mem_mib: spec.guest.mem_mib,
        vcpu: spec.guest.vcpu,
        rootfs_bytes: rootfs_meta.len(),
        images: merged.docker.images.clone(),
        volume_slots: req.volume_slots,
        volume_bytes,
    };
    let dest = req
        .state_dir
        .join("templates")
        .join(&manifest.name)
        .join(&manifest.version);
    if dest.exists() {
        return Err(ApiError::bad_request(format!(
            "template {}@{} is already published",
            manifest.name, manifest.version
        )));
    }
    let staging = req
        .state_dir
        .join("staging")
        .join(format!("{}-{}", manifest.name, manifest.version));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|err| ApiError::bad_request(err.to_string()))?;
    copy_file(&req.kernel, &staging.join("vmlinux"))?;
    copy_file(&req.rootfs, &staging.join("rootfs.ext4"))?;
    copy_file(&req.snapshot, &staging.join("snapshot"))?;
    copy_file(&req.mem, &staging.join("mem"))?;
    fs::copy(&req.spec_path, staging.join("template.toml"))
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    fs::write(
        staging.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("manifest"),
    )
    .map_err(|err| ApiError::bad_request(err.to_string()))?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|err| ApiError::bad_request(err.to_string()))?;
    }
    hostfs::rename_noreplace(&staging, &dest)
        .map_err(|err| ApiError::bad_request(format!("publish {}: {err}", dest.display())))?;
    let allowlist = req.state_dir.join("registry/allowlist");
    append_allowlist(&allowlist, &merged.docker.images)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    Ok(manifest)
}

fn parent_spec_hash(state: &Path, base: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(pin) = base else {
        return Ok(None);
    };
    let (name, version) =
        template::parse_name_version(pin).map_err(|err| ApiError::bad_request(err))?;
    let path = state
        .join("templates")
        .join(name)
        .join(version.to_string())
        .join("manifest.json");
    let text = fs::read_to_string(&path)
        .map_err(|_| ApiError::unknown_template(format!("parent {pin} is not published")))?;
    let manifest: Manifest = serde_json::from_str(&text)
        .map_err(|err| ApiError::bad_request(format!("parent manifest: {err}")))?;
    Ok(Some(manifest.spec_sha256))
}

fn load_parent_spec(state: &Path, name: &str, version: &str) -> Result<TemplateSpec, ApiError> {
    let path = state
        .join("templates")
        .join(name)
        .join(version)
        .join("template.toml");
    let text = fs::read_to_string(&path).map_err(|_| {
        ApiError::unknown_template(format!("parent spec {name}@{version} is missing"))
    })?;
    template::parse_spec(&text)
}

pub fn append_allowlist(path: &Path, images: &[String]) -> io::Result<()> {
    let mut existing = regallow::load_allowlist(path);
    let mut changed = false;
    for image in images {
        let repo = hub_repository(image);
        if !regallow::valid_repo_name(&repo) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid repository name: {repo}"),
            ));
        }
        if existing.insert(repo) {
            changed = true;
        }
    }
    if changed || !path.exists() {
        write_allowlist(path, &existing)?;
    }
    Ok(())
}

pub fn remove_allowlist(path: &Path, image: &str) -> io::Result<bool> {
    let repo = hub_repository(image);
    if !regallow::valid_repo_name(&repo) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid repository name: {repo}"),
        ));
    }
    let mut existing = regallow::load_allowlist(path);
    let removed = existing.remove(&repo);
    if removed {
        write_allowlist(path, &existing)?;
    }
    Ok(removed)
}

fn write_allowlist(path: &Path, repos: &BTreeSet<String>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut body = String::new();
    for repo in repos {
        body.push_str(repo);
        body.push('\n');
    }
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::write(&tmp, body)?;
    fs::rename(&tmp, path)
}

fn copy_file(from: &Path, to: &Path) -> Result<(), ApiError> {
    copy_sparse(from, to).map_err(|err| {
        ApiError::bad_request(format!(
            "copy {} -> {}: {err}",
            from.display(),
            to.display()
        ))
    })
}

// SEEK_DATA / SEEK_HOLE. A plain `fs::copy` across ext4 and xfs writes the
// holes out as zeroes, so a 16 GiB rootfs with about 1 GiB allocated becomes
// a 16 GiB file and every sandbox trips the 12 GiB allocated-byte quota.
const SEEK_DATA: i32 = 3;
const SEEK_HOLE: i32 = 4;

fn copy_sparse(from: &Path, to: &Path) -> io::Result<()> {
    let mut src = File::open(from)?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(to)?;
    let len = src.metadata()?.len();
    dst.set_len(len)?;
    let mut offset = 0u64;
    while offset < len {
        let data = unsafe { libc::lseek(src.as_raw_fd(), offset as i64, SEEK_DATA) };
        if data < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENXIO) => break,
                Some(libc::EINVAL) | Some(libc::ENOSYS) => {
                    src.seek(SeekFrom::Start(0))?;
                    dst.seek(SeekFrom::Start(0))?;
                    io::copy(&mut src, &mut dst)?;
                    return Ok(());
                }
                _ => return Err(err),
            }
        }
        let data = data as u64;
        let hole = unsafe { libc::lseek(src.as_raw_fd(), data as i64, SEEK_HOLE) };
        let end = if hole < 0 {
            len
        } else {
            (hole as u64).min(len)
        };
        src.seek(SeekFrom::Start(data))?;
        dst.seek(SeekFrom::Start(data))?;
        let mut left = end - data;
        let mut buf = vec![0u8; 1024 * 1024];
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = src.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sparse copy ended early",
                ));
            }
            dst.write_all(&buf[..n])?;
            left -= n as u64;
        }
        offset = end;
    }
    Ok(())
}

pub fn file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hash_files(paths: [&Path; 3]) -> io::Result<String> {
    let mut hasher = Sha256::new();
    for path in paths {
        let mut file = File::open(path)?;
        let mut buf = [0u8; 65536];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        hasher.update([0xff]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn dispatch(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("render") => {
            let spec = flag(args, "--spec")?;
            let dest = flag(args, "--dest")?;
            let text = fs::read_to_string(&spec).map_err(|err| err.to_string())?;
            let parsed = template::parse_spec(&text).map_err(|err| err.to_string())?;
            render_tree(&parsed, Path::new(&dest)).map_err(|err| err.to_string())?;
            if Path::new(&dest).join("etc/cargo/config.toml").exists() {
                return Err("refusing to leave /etc/cargo/config.toml".into());
            }
            Ok(())
        }
        Some("publish") => {
            let volume_slots = match opt_flag(args, "--volume-slots") {
                Some(raw) => raw
                    .parse::<u8>()
                    .map_err(|_| format!("bad --volume-slots {raw}"))?,
                None => 0,
            };
            let volume_bytes = match opt_flag(args, "--volume-bytes") {
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| format!("bad --volume-bytes {raw}"))?,
                None => 0,
            };
            let req = PublishRequest {
                spec_path: PathBuf::from(flag(args, "--spec")?),
                state_dir: PathBuf::from(flag(args, "--state-dir")?),
                kernel: PathBuf::from(flag(args, "--kernel")?),
                agent: PathBuf::from(flag(args, "--agent")?),
                rootfs: PathBuf::from(flag(args, "--rootfs")?),
                snapshot: PathBuf::from(flag(args, "--snapshot")?),
                mem: PathBuf::from(flag(args, "--mem")?),
                volume_slots,
                volume_bytes,
            };
            let manifest = publish(&req).map_err(|err| err.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&manifest).map_err(|err| err.to_string())?
            );
            Ok(())
        }
        Some("volume-drives") => {
            let slots = match opt_flag(args, "--slots") {
                Some(raw) => raw
                    .parse::<u8>()
                    .map_err(|_| format!("bad --slots {raw}"))?,
                None => crate::volume::DEFAULT_SLOTS,
            };
            if slots > crate::volume::MAX_SLOTS {
                return Err(format!(
                    "--slots {slots} exceeds max {}",
                    crate::volume::MAX_SLOTS
                ));
            }
            let bytes = match opt_flag(args, "--bytes") {
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| format!("bad --bytes {raw}"))?,
                None => crate::volume::DEFAULT_BYTES,
            };
            if let Some(dir) = opt_flag(args, "--dir") {
                let dir = Path::new(&dir);
                for slot in 0..slots {
                    let path = dir.join(crate::volume::jail_filename(slot));
                    if !path.exists() {
                        crate::volume::create_sparse_placeholder(&path, bytes)
                            .map_err(|err| format!("{}: {err}", path.display()))?;
                    }
                }
            }
            let drives = crate::hypervisor::volume_drives(slots);
            println!(
                "{}",
                serde_json::to_string_pretty(&drives).map_err(|err| err.to_string())?
            );
            Ok(())
        }
        _ => Err("usage: template-build render|publish|volume-drives ...".into()),
    }
}

fn opt_flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

fn flag(args: &[String], name: &str) -> Result<String, String> {
    opt_flag(args, name).ok_or_else(|| format!("missing {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn sparse_copy_keeps_holes() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-sparse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("src");
        let dst_path = dir.join("dst");
        let mut src = File::create(&src_path).unwrap();
        let len = 8 * 1024 * 1024u64;
        src.set_len(len).unwrap();
        src.seek(SeekFrom::Start(len - 1)).unwrap();
        src.write_all(&[7]).unwrap();
        drop(src);
        copy_sparse(&src_path, &dst_path).unwrap();
        let meta = fs::metadata(&dst_path).unwrap();
        assert_eq!(meta.len(), len);
        assert!(
            meta.blocks() * 512 < 1024 * 1024,
            "alloc {}",
            meta.blocks() * 512
        );
        let mut dst = File::open(&dst_path).unwrap();
        dst.seek(SeekFrom::Start(len - 1)).unwrap();
        let mut byte = [0u8; 1];
        dst.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], 7);
        let _ = fs::remove_dir_all(&dir);
    }

    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    #[test]
    fn baked_guest_files_match_the_tree_and_skip_etc_cargo() {
        let spec = template::parse_spec(include_str!("../images/base/template.toml")).unwrap();
        let files = guest_files(&spec);
        assert_eq!(
            files["etc/docker/daemon.json"],
            include_str!("../guest/rootfs/daemon.json")
        );
        assert_eq!(
            files["etc/systemd/network/10-eth0.network"],
            include_str!("../guest/rootfs/eth0.network")
        );
        assert_eq!(
            files["etc/systemd/system/docker.service.d/http-proxy.conf"],
            include_str!("../guest/rootfs/docker-http-proxy.conf")
        );
        assert_eq!(
            files[".cargo/config.toml"],
            include_str!("../guest/rootfs/cargo-config.toml")
        );
        assert_eq!(
            files[".cargo/config.toml"],
            files["root/.cargo/config.toml"]
        );
        assert!(!files.contains_key("etc/cargo/config.toml"));
        assert!(files["etc/docker/daemon.json"].contains("http://10.0.0.1:5000"));
        assert!(files["etc/apt/apt.conf.d/01arena-proxy"].contains("Acquire::http::Proxy"));
        assert!(
            !files["etc/apt/apt.conf.d/01arena-proxy"]
                .to_ascii_lowercase()
                .contains("https")
        );
        assert!(files["etc/environment"].contains("GOSUMDB=sum.golang.org"));
        assert!(!files["etc/environment"].contains(",direct"));
        assert_eq!(include_str!("../guest/kernel/cmdline").trim(), BOOT_ARGS);
        let fragment = include_str!("../guest/kernel/docker.fragment");
        assert!(fragment.contains("CONFIG_BPF=y"));
        assert!(fragment.contains("CONFIG_CGROUP_BPF=y"));
        assert!(fragment.contains("CONFIG_OVERLAY_FS=y"));
        assert!(fragment.contains("CONFIG_KVM_GUEST=y"));
        assert!(fragment.contains("# CONFIG_KVM is not set"));
        assert!(!fragment.lines().any(|line| line.contains("=m")));
        assert_eq!(
            include_str!("../deploy/nft/host.nft"),
            crate::netns::HOST_NFT
        );
    }

    #[test]
    fn publish_is_immutable_and_unions_the_parent() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-publish-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let blob = dir.join("blob");
        fs::write(&blob, b"artifact").unwrap();
        let base_spec = dir.join("base.toml");
        fs::write(&base_spec, include_str!("../images/base/template.toml")).unwrap();
        let published = publish(&PublishRequest {
            spec_path: base_spec,
            state_dir: dir.clone(),
            kernel: blob.clone(),
            agent: blob.clone(),
            rootfs: blob.clone(),
            snapshot: blob.clone(),
            mem: blob.clone(),
            volume_slots: crate::volume::DEFAULT_SLOTS,
            volume_bytes: 0,
        })
        .unwrap();
        assert_eq!(published.name, "base");
        assert_eq!(published.firecracker_version, "v1.12.1");
        assert_eq!(published.volume_slots, crate::volume::DEFAULT_SLOTS);
        assert_eq!(published.volume_bytes, crate::volume::DEFAULT_BYTES);
        let again = publish(&PublishRequest {
            spec_path: dir.join("templates/base/1.0.0/template.toml"),
            state_dir: dir.clone(),
            kernel: blob.clone(),
            agent: blob.clone(),
            rootfs: blob.clone(),
            snapshot: blob.clone(),
            mem: blob.clone(),
            volume_slots: 0,
            volume_bytes: 0,
        });
        assert!(again.is_err());
        let node_spec = dir.join("node.toml");
        fs::write(&node_spec, include_str!("../images/node/template.toml")).unwrap();
        let node = publish(&PublishRequest {
            spec_path: node_spec,
            state_dir: dir.clone(),
            kernel: blob.clone(),
            agent: blob.clone(),
            rootfs: blob.clone(),
            snapshot: blob.clone(),
            mem: blob,
            volume_slots: 0,
            volume_bytes: 0,
        })
        .unwrap();
        assert!(node.images.iter().any(|image| image == "node:22"));
        assert!(node.parent.as_deref().unwrap().starts_with("base@"));
        let allow = fs::read_to_string(dir.join("registry/allowlist")).unwrap();
        assert!(allow.contains("library/node"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn devpi_ensure_init_rejects_bad_passwords_and_does_not_pass_hash_flags() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-devpi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/devpi-ensure-init");
        let fake = dir.join("devpi-init");
        fs::write(
            &fake,
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$RECORD/argv\"\nprintf '%s' \"$DEVPISERVER_ROOT_PASSWD\" > \"$RECORD/pass\"\nmkdir -p \"$2\"\ntouch \"$2/.sqlite\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();

        let empty = dir.join("empty");
        fs::write(&empty, b"\n").unwrap();
        let status = Command::new("python3")
            .arg(&script)
            .env("ARENA_DEVPI_PASSWD", &empty)
            .env("ARENA_DEVPI_SERVERDIR", dir.join("server-empty"))
            .env("ARENA_DEVPI_INIT", &fake)
            .env("RECORD", &dir)
            .status()
            .unwrap();
        assert!(!status.success());
        assert!(!dir.join("argv").exists());

        let nul = dir.join("nul");
        fs::write(&nul, b"abc\0def\n").unwrap();
        let status = Command::new("python3")
            .arg(&script)
            .env("ARENA_DEVPI_PASSWD", &nul)
            .env("ARENA_DEVPI_SERVERDIR", dir.join("server-nul"))
            .env("ARENA_DEVPI_INIT", &fake)
            .status()
            .unwrap();
        assert!(!status.success());

        let space = dir.join("space");
        fs::write(&space, b"not a password\n").unwrap();
        let status = Command::new("python3")
            .arg(&script)
            .env("ARENA_DEVPI_PASSWD", &space)
            .env("ARENA_DEVPI_SERVERDIR", dir.join("server-space"))
            .env("ARENA_DEVPI_INIT", &fake)
            .status()
            .unwrap();
        assert!(!status.success());

        let record = dir.join("record");
        fs::create_dir_all(&record).unwrap();
        let good = dir.join("good");
        fs::write(&good, b"s3cret-token\n").unwrap();
        let server = dir.join("server-good");
        let status = Command::new("python3")
            .arg(&script)
            .env("ARENA_DEVPI_PASSWD", &good)
            .env("ARENA_DEVPI_SERVERDIR", &server)
            .env("ARENA_DEVPI_INIT", &fake)
            .env("RECORD", &record)
            .status()
            .unwrap();
        assert!(status.success());
        let argv = fs::read_to_string(record.join("argv")).unwrap();
        assert!(argv.contains("--serverdir"));
        assert!(!argv.contains("--root-passwd"));
        assert!(!argv.contains("--restrict-modify"));
        assert_eq!(
            fs::read_to_string(record.join("pass")).unwrap(),
            "s3cret-token"
        );
        assert!(server.join(".sqlite").is_file());

        let status = Command::new("python3")
            .arg(&script)
            .env("ARENA_DEVPI_PASSWD", &good)
            .env("ARENA_DEVPI_SERVERDIR", &server)
            .env("ARENA_DEVPI_INIT", dir.join("missing-init"))
            .status()
            .unwrap();
        assert!(status.success(), "existing .sqlite skips devpi-init");
        let _ = fs::remove_dir_all(&dir);
    }
}
