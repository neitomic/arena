use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use semver::Version;

#[derive(Debug, Clone)]
pub struct RepoEntry {
    pub path: PathBuf,
    pub manifests_mtime: SystemTime,
    pub bytes: u64,
}

/// Delete whole repository directories, oldest manifest mtime first, until
/// `used` is at or under `cap`. Never deletes individual blobs.
pub fn evict_repos(repos: &[RepoEntry], mut used: u64, cap: u64) -> Vec<PathBuf> {
    let mut ordered = repos.to_vec();
    ordered.sort_by_key(|repo| repo.manifests_mtime);
    let mut doomed = Vec::new();
    for repo in ordered {
        if used <= cap {
            break;
        }
        used = used.saturating_sub(repo.bytes);
        doomed.push(repo.path);
    }
    doomed
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: PathBuf,
    pub mtime: SystemTime,
    pub bytes: u64,
    pub eligible: bool,
}

pub fn trim_files(files: &[FileEntry], mut used: u64, cap: u64) -> Vec<PathBuf> {
    let mut ordered: Vec<&FileEntry> = files.iter().filter(|f| f.eligible).collect();
    ordered.sort_by_key(|f| f.mtime);
    let mut doomed = Vec::new();
    for file in ordered {
        if used <= cap {
            break;
        }
        used = used.saturating_sub(file.bytes);
        doomed.push(file.path.clone());
    }
    doomed
}

pub fn keep_versions(versions: &[Version], live: &[Version]) -> Vec<Version> {
    let mut ordered = versions.to_vec();
    ordered.sort();
    ordered.reverse();
    let mut keep: Vec<Version> = ordered.into_iter().take(3).collect();
    for version in live {
        if !keep.contains(version) {
            keep.push(version.clone());
        }
    }
    keep
}

#[derive(Debug, Clone)]
pub struct GcOptions {
    pub state_dir: PathBuf,
    pub registry_cap: u64,
    pub lang_cap: u64,
    pub devpi_cap: u64,
    pub manage_systemd: bool,
    pub readonly_flag: PathBuf,
    pub inflight_path: PathBuf,
    pub ensure_init: Option<PathBuf>,
    pub devpi_init: Option<PathBuf>,
    pub passwd_file: Option<PathBuf>,
    pub cgroup_root: PathBuf,
    pub sandbox_max_age: Duration,
    pub now: SystemTime,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/arena"),
            registry_cap: 50 * 1024 * 1024 * 1024,
            lang_cap: 10 * 1024 * 1024 * 1024,
            devpi_cap: 10 * 1024 * 1024 * 1024,
            manage_systemd: true,
            readonly_flag: PathBuf::from("/run/arena/registry.readonly"),
            inflight_path: PathBuf::from("/run/arena/registry.inflight"),
            ensure_init: Some(PathBuf::from("/usr/local/bin/devpi-ensure-init")),
            devpi_init: None,
            passwd_file: Some(PathBuf::from("/var/lib/arena/devpi/root.passwd")),
            cgroup_root: PathBuf::from("/sys/fs/cgroup/system.slice/arenad.service"),
            sandbox_max_age: Duration::from_secs(24 * 60 * 60),
            now: SystemTime::now(),
        }
    }
}

pub fn dir_bytes(path: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(ent.path());
            } else if ft.is_file() {
                total += ent.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    total
}

pub fn collect_repos(repositories: &Path) -> Vec<RepoEntry> {
    let blobs = repositories
        .parent()
        .map(|v2| v2.join("blobs"))
        .unwrap_or_else(|| repositories.join("blobs"));
    let mut out = Vec::new();
    find_repos(repositories, &blobs, &mut out);
    out
}

fn find_repos(dir: &Path, blobs: &Path, out: &mut Vec<RepoEntry>) {
    if !dir.is_dir() {
        return;
    }
    if dir.join("_manifests").is_dir() {
        let mtime = fs::metadata(dir.join("_manifests"))
            .and_then(|meta| meta.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        out.push(RepoEntry {
            path: dir.to_path_buf(),
            manifests_mtime: mtime,
            bytes: dir_bytes(dir) + repo_referenced_blob_bytes(dir, blobs),
        });
        return;
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            if ent.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                find_repos(&ent.path(), blobs, out);
            }
        }
    }
}

fn repo_referenced_blob_bytes(repo_dir: &Path, blobs_root: &Path) -> u64 {
    if !blobs_root.is_dir() {
        return 0;
    }
    let mut digests = std::collections::BTreeSet::new();
    for sub in ["_layers/sha256", "_manifests/revisions/sha256"] {
        let dir = repo_dir.join(sub);
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.len() >= 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                digests.insert(name);
            }
        }
    }
    let mut total = 0u64;
    for digest in digests {
        let data = blobs_root
            .join("sha256")
            .join(&digest[..2])
            .join(&digest)
            .join("data");
        if let Ok(meta) = fs::metadata(&data) {
            total += meta.len();
        }
    }
    total
}

#[derive(Clone, Copy)]
pub enum LangKind {
    Crates,
    Athens,
    Verdaccio,
}

pub fn language_files(root: &Path, kind: LangKind) -> Vec<FileEntry> {
    let mut files = Vec::new();
    walk_files(root, &mut files);
    files
        .into_iter()
        .map(|(path, mtime, bytes)| {
            let eligible = match kind {
                LangKind::Crates | LangKind::Athens => true,
                LangKind::Verdaccio => path.extension().and_then(|ext| ext.to_str()) == Some("tgz"),
            };
            FileEntry {
                path,
                mtime,
                bytes,
                eligible,
            }
        })
        .collect()
}

fn walk_files(root: &Path, out: &mut Vec<(PathBuf, SystemTime, u64)>) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for ent in rd.flatten() {
        let Ok(ft) = ent.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_files(&ent.path(), out);
        } else if ft.is_file() {
            let meta = ent.metadata().ok();
            let bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let mtime = meta
                .and_then(|m| m.modified().ok())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((ent.path(), mtime, bytes));
        }
    }
}

pub fn template_dirs_to_remove(templates: &Path, live: &[String]) -> io::Result<Vec<PathBuf>> {
    let mut live_by_name: std::collections::BTreeMap<String, Vec<Version>> = Default::default();
    for item in live {
        if let Some((name, version)) = item.split_once('@') {
            if let Ok(version) = Version::parse(version) {
                live_by_name
                    .entry(name.to_string())
                    .or_default()
                    .push(version);
            }
        }
    }
    let mut doomed = Vec::new();
    if !templates.is_dir() {
        return Ok(doomed);
    }
    for name_ent in fs::read_dir(templates)? {
        let name_ent = name_ent?;
        if !name_ent.path().is_dir() {
            continue;
        }
        let name = name_ent.file_name().to_string_lossy().to_string();
        let mut versions = Vec::new();
        for ver_ent in fs::read_dir(name_ent.path())? {
            let ver_ent = ver_ent?;
            if !ver_ent.path().is_dir() {
                continue;
            }
            if let Ok(version) = Version::parse(&ver_ent.file_name().to_string_lossy()) {
                versions.push((version, ver_ent.path()));
            }
        }
        let live = live_by_name.get(&name).cloned().unwrap_or_default();
        let only: Vec<Version> = versions.iter().map(|(v, _)| v.clone()).collect();
        let keep = keep_versions(&only, &live);
        for (version, path) in versions {
            if !keep.contains(&version) {
                doomed.push(path);
            }
        }
    }
    Ok(doomed)
}

pub fn cmdline_matches_sandbox(cmdline: &[u8], sandbox_id: &str) -> bool {
    let parts: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    let Some(argv0) = parts.first() else {
        return false;
    };
    let bin = Path::new(argv0)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if bin != "firecracker" && bin != "jailer" {
        return false;
    }
    if let Some(pos) = parts.iter().position(|arg| arg == "--id") {
        return parts.get(pos + 1).map(String::as_str) == Some(sandbox_id);
    }
    true
}

fn cgroup_has_procs(cgroup_root: &Path, sandbox_id: &str) -> bool {
    let procs = cgroup_root.join(sandbox_id).join("cgroup.procs");
    fs::read_to_string(procs)
        .map(|text| text.split_whitespace().next().is_some())
        .unwrap_or(false)
}

fn pid_is_live_sandbox(sandbox_dir: &Path, sandbox_id: &str) -> bool {
    let Ok(text) = fs::read_to_string(sandbox_dir.join("meta.json")) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let Some(pid) = value.get("pid").and_then(|v| v.as_u64()).filter(|p| *p > 0) else {
        return false;
    };
    let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    cmdline_matches_sandbox(&cmdline, sandbox_id)
}

fn sandbox_is_live(sandbox_dir: &Path, sandbox_id: &str, cgroup_root: &Path) -> bool {
    cgroup_has_procs(cgroup_root, sandbox_id) || pid_is_live_sandbox(sandbox_dir, sandbox_id)
}

pub fn stale_sandbox_dirs(
    sandboxes: &Path,
    cgroup_root: &Path,
    max_age: Duration,
    now: SystemTime,
) -> io::Result<Vec<PathBuf>> {
    let mut doomed = Vec::new();
    if !sandboxes.is_dir() {
        return Ok(doomed);
    }
    for ent in fs::read_dir(sandboxes)? {
        let ent = ent?;
        let name = ent.file_name();
        let id = name.to_string_lossy();
        if !id.starts_with("sb-") {
            continue;
        }
        let path = ent.path();
        if sandbox_is_live(&path, &id, cgroup_root) {
            continue;
        }
        let modified = ent.metadata()?.modified().unwrap_or(now);
        if now.duration_since(modified).unwrap_or_default() > max_age {
            doomed.push(path);
        }
    }
    Ok(doomed)
}

pub fn live_template_refs(sandboxes: &Path) -> Vec<String> {
    let mut refs = Vec::new();
    let Ok(rd) = fs::read_dir(sandboxes) else {
        return refs;
    };
    for ent in rd.flatten() {
        let text = fs::read_to_string(ent.path().join("meta.json")).unwrap_or_default();
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let name = value.get("template").and_then(|v| v.as_str()).unwrap_or("");
        let version = value
            .get("template_version")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !name.is_empty() && !version.is_empty() {
            refs.push(format!("{name}@{version}"));
        }
    }
    refs
}

pub fn wait_inflight(path: &Path, limit: Duration) {
    let start = std::time::Instant::now();
    while start.elapsed() < limit {
        let n = fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if n == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

struct RegistryGuard {
    readonly_flag: PathBuf,
    restart_systemd: bool,
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        if self.restart_systemd {
            let _ = Command::new("systemctl")
                .args(["start", "arenad-registry"])
                .status();
        }
        let _ = fs::remove_file(&self.readonly_flag);
    }
}

struct ServiceRestartGuard {
    unit: &'static str,
    active: bool,
}

impl Drop for ServiceRestartGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("systemctl")
                .args(["start", self.unit])
                .status();
        }
    }
}

pub fn execute(opts: &GcOptions) -> Result<Vec<PathBuf>, String> {
    let mut removed = Vec::new();
    {
        if let Some(parent) = opts.readonly_flag.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        fs::write(&opts.readonly_flag, "1\n").map_err(|err| err.to_string())?;
        let mut guard = RegistryGuard {
            readonly_flag: opts.readonly_flag.clone(),
            restart_systemd: false,
        };
        wait_inflight(
            &opts.inflight_path,
            Duration::from_secs(if opts.manage_systemd { 30 } else { 0 }),
        );
        if opts.manage_systemd {
            let _ = Command::new("systemctl")
                .args(["stop", "arenad-registry"])
                .status();
            guard.restart_systemd = true;
        }
        let v2_root = opts.state_dir.join("registry/data/docker/registry/v2");
        let repo_root = v2_root.join("repositories");
        if repo_root.is_dir() {
            let repos = collect_repos(&repo_root);
            let used = dir_bytes(&v2_root);
            for path in evict_repos(&repos, used, opts.registry_cap) {
                fs::remove_dir_all(&path).map_err(|err| err.to_string())?;
                removed.push(path);
            }
        }
        if opts.manage_systemd {
            let config = opts.state_dir.join("registry/config.yml");
            if Path::new("/usr/local/bin/registry").is_file() && config.is_file() {
                let _ = Command::new("/usr/local/bin/registry")
                    .args([
                        "garbage-collect",
                        "--delete-untagged",
                        &config.to_string_lossy(),
                    ])
                    .status();
            }
        }
        drop(guard);
    }
    trim_language(
        &opts.state_dir.join("crates"),
        LangKind::Crates,
        opts.lang_cap,
        &mut removed,
    )?;
    trim_language(
        &opts.state_dir.join("athens/modules"),
        LangKind::Athens,
        opts.lang_cap,
        &mut removed,
    )?;
    trim_language(
        &opts.state_dir.join("verdaccio/storage"),
        LangKind::Verdaccio,
        opts.lang_cap,
        &mut removed,
    )?;
    if let (Some(init), Some(passwd)) = (&opts.ensure_init, &opts.passwd_file) {
        if init.is_file() {
            rebuild_devpi(
                &opts.state_dir.join("devpi/server"),
                init,
                opts.devpi_init.as_deref(),
                passwd,
                opts.devpi_cap,
                opts.manage_systemd,
            )?;
        }
    }
    let sandboxes = opts.state_dir.join("sandboxes");
    let mut live = live_template_refs(&sandboxes);
    live.extend(crate::image::parent_pins(&opts.state_dir.join("images")));
    for path in template_dirs_to_remove(&opts.state_dir.join("templates"), &live)
        .map_err(|err| err.to_string())?
    {
        fs::remove_dir_all(&path).map_err(|err| err.to_string())?;
        removed.push(path);
    }
    for path in stale_sandbox_dirs(
        &sandboxes,
        &opts.cgroup_root,
        opts.sandbox_max_age,
        opts.now,
    )
    .map_err(|err| err.to_string())?
    {
        fs::remove_dir_all(&path).map_err(|err| err.to_string())?;
        removed.push(path);
    }
    Ok(removed)
}

fn trim_language(
    root: &Path,
    kind: LangKind,
    cap: u64,
    removed: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if !root.is_dir() {
        return Ok(());
    }
    let used = dir_bytes(root);
    let files = language_files(root, kind);
    for path in trim_files(&files, used, cap) {
        fs::remove_file(&path).map_err(|err| err.to_string())?;
        removed.push(path);
    }
    if dir_bytes(root) > cap {
        eprintln!(
            "arena-gc: {} still over cap after eligible files were removed",
            root.display()
        );
    }
    Ok(())
}

pub fn rebuild_devpi(
    serverdir: &Path,
    ensure_init: &Path,
    devpi_init: Option<&Path>,
    passwd_file: &Path,
    cap: u64,
    manage_systemd: bool,
) -> Result<bool, String> {
    if !serverdir.exists() || dir_bytes(serverdir) <= cap {
        return Ok(false);
    }
    let _restart = if manage_systemd {
        let _ = Command::new("systemctl")
            .args(["stop", "arenad-devpi"])
            .status();
        ServiceRestartGuard {
            unit: "arenad-devpi",
            active: true,
        }
    } else {
        ServiceRestartGuard {
            unit: "arenad-devpi",
            active: false,
        }
    };
    let stamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let backup = serverdir.with_file_name(format!("server.old-{stamp}"));
    fs::rename(serverdir, &backup).map_err(|err| err.to_string())?;
    let mut cmd = Command::new("python3");
    cmd.arg(ensure_init)
        .env("ARENA_DEVPI_PASSWD", passwd_file)
        .env("ARENA_DEVPI_SERVERDIR", serverdir);
    if let Some(init) = devpi_init {
        cmd.env("ARENA_DEVPI_INIT", init);
    }
    let status = cmd.status().map_err(|err| err.to_string())?;
    if !status.success() {
        return Err(format!(
            "devpi-ensure-init failed; kept {}",
            backup.display()
        ));
    }
    fs::remove_dir_all(&backup).map_err(|err| err.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn evicts_oldest_repositories_first() {
        let t0 = SystemTime::UNIX_EPOCH;
        let repos = vec![
            RepoEntry {
                path: PathBuf::from("new"),
                manifests_mtime: t0 + Duration::from_secs(30),
                bytes: 30,
            },
            RepoEntry {
                path: PathBuf::from("old"),
                manifests_mtime: t0 + Duration::from_secs(10),
                bytes: 40,
            },
        ];
        let doomed = evict_repos(&repos, 70, 50);
        assert_eq!(doomed, vec![PathBuf::from("old")]);
    }

    #[test]
    fn trim_skips_ineligible_database_files() {
        let t0 = SystemTime::UNIX_EPOCH;
        let files = vec![
            FileEntry {
                path: PathBuf::from("a.tgz"),
                mtime: t0,
                bytes: 8,
                eligible: true,
            },
            FileEntry {
                path: PathBuf::from(".sqlite"),
                mtime: t0,
                bytes: 100,
                eligible: false,
            },
        ];
        let doomed = trim_files(&files, 108, 10);
        assert_eq!(doomed, vec![PathBuf::from("a.tgz")]);
    }

    #[test]
    fn keeps_three_newest_and_a_live_older_one() {
        let versions = ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]
            .into_iter()
            .map(|v| Version::parse(v).unwrap())
            .collect::<Vec<_>>();
        let live = vec![Version::parse("1.0.0").unwrap()];
        let keep = keep_versions(&versions, &live);
        let rendered: Vec<_> = keep.iter().map(|v| v.to_string()).collect();
        assert!(rendered.contains(&"1.3.0".to_string()));
        assert!(rendered.contains(&"1.2.0".to_string()));
        assert!(rendered.contains(&"1.1.0".to_string()));
        assert!(rendered.contains(&"1.0.0".to_string()));
        assert_eq!(keep.len(), 4);
    }

    #[test]
    fn execute_evicts_repos_tarballs_and_old_templates() {
        let dir = std::env::temp_dir().join(format!(
            "arena-gc-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let old = dir.join("registry/data/docker/registry/v2/repositories/library/old");
        let new = dir.join("registry/data/docker/registry/v2/repositories/library/new");
        fs::create_dir_all(old.join("_manifests")).unwrap();
        fs::create_dir_all(new.join("_manifests")).unwrap();
        fs::write(old.join("blob"), vec![1u8; 80]).unwrap();
        fs::write(new.join("blob"), vec![2u8; 40]).unwrap();
        let old_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let new_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(50);
        file_mtime(&old.join("_manifests"), old_mtime);
        file_mtime(&new.join("_manifests"), new_mtime);
        let storage = dir.join("verdaccio/storage/pkg");
        fs::create_dir_all(&storage).unwrap();
        fs::write(storage.join("old.tgz"), vec![3u8; 30]).unwrap();
        fs::write(storage.join(".verdaccio-db.json"), b"{}").unwrap();
        fs::create_dir_all(dir.join("templates/base/1.0.0")).unwrap();
        fs::create_dir_all(dir.join("templates/base/1.1.0")).unwrap();
        fs::create_dir_all(dir.join("templates/base/1.2.0")).unwrap();
        fs::create_dir_all(dir.join("templates/base/1.3.0")).unwrap();
        fs::create_dir_all(dir.join("templates/base/1.4.0")).unwrap();
        fs::create_dir_all(dir.join("sandboxes/sb-live")).unwrap();
        fs::write(
            dir.join("sandboxes/sb-live/meta.json"),
            r#"{"template":"base","template_version":"1.0.0"}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.join("sandboxes/sb-stale")).unwrap();
        let opts = GcOptions {
            state_dir: dir.clone(),
            registry_cap: 50,
            lang_cap: 10,
            devpi_cap: 10,
            manage_systemd: false,
            readonly_flag: dir.join("registry.readonly"),
            inflight_path: dir.join("missing-inflight"),
            ensure_init: None,
            devpi_init: None,
            passwd_file: None,
            cgroup_root: dir.join("cgroup"),
            sandbox_max_age: Duration::from_secs(1),
            now: SystemTime::now() + Duration::from_secs(48 * 3600),
        };
        let removed = execute(&opts).unwrap();
        assert!(removed.iter().any(|p| p.ends_with("old")));
        assert!(new.join("blob").is_file());
        assert!(!storage.join("old.tgz").is_file());
        assert!(storage.join(".verdaccio-db.json").is_file());
        assert!(dir.join("templates/base/1.0.0").is_dir());
        assert!(dir.join("templates/base/1.4.0").is_dir());
        assert!(!dir.join("templates/base/1.1.0").is_dir());
        assert!(!dir.join("sandboxes/sb-stale").exists());
        assert!(!dir.join("sandboxes/sb-live").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_keeps_a_template_pinned_by_an_image() {
        let dir = std::env::temp_dir().join(format!(
            "arena-gc-img-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        for version in ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"] {
            fs::create_dir_all(dir.join(format!("templates/python/{version}"))).unwrap();
        }
        let image = dir.join("images/myapp/feature-auth");
        fs::create_dir_all(&image).unwrap();
        fs::write(
            image.join("manifest.json"),
            r#"{
                "schema": 1,
                "name": "myapp",
                "tag": "feature-auth",
                "parent": "python@1.0.0",
                "context_sha256": "abc",
                "built_at": "2026-11-22T00:00:00Z",
                "mem_mib": 4096,
                "vcpu": 2,
                "firecracker_version": "v1.12.1",
                "kernel_build": "fc-6.1-docker1"
            }"#,
        )
        .unwrap();
        let opts = GcOptions {
            state_dir: dir.clone(),
            registry_cap: 50 * 1024 * 1024 * 1024,
            lang_cap: 10 * 1024 * 1024 * 1024,
            devpi_cap: 10 * 1024 * 1024 * 1024,
            manage_systemd: false,
            readonly_flag: dir.join("registry.readonly"),
            inflight_path: dir.join("missing-inflight"),
            ensure_init: None,
            devpi_init: None,
            passwd_file: None,
            cgroup_root: dir.join("cgroup"),
            sandbox_max_age: Duration::from_secs(3600),
            now: SystemTime::now(),
        };
        execute(&opts).unwrap();
        assert!(dir.join("templates/python/1.0.0").is_dir());
        assert!(!dir.join("templates/python/1.1.0").is_dir());
        assert!(dir.join("templates/python/1.2.0").is_dir());
        assert!(dir.join("templates/python/1.4.0").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_sandbox_dirs_skips_live_sandboxes_and_checks_cmdline() {
        let dir = std::env::temp_dir().join(format!(
            "arena-gc-live-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let sandboxes = dir.join("sandboxes");
        let cgroups = dir.join("cgroup");
        fs::create_dir_all(sandboxes.join("sb-active")).unwrap();
        fs::create_dir_all(sandboxes.join("sb-dead-cg")).unwrap();
        fs::create_dir_all(sandboxes.join("sb-orphan")).unwrap();
        fs::create_dir_all(cgroups.join("sb-active")).unwrap();
        fs::write(cgroups.join("sb-active/cgroup.procs"), "4242\n").unwrap();
        fs::create_dir_all(cgroups.join("sb-dead-cg")).unwrap();
        fs::write(cgroups.join("sb-dead-cg/cgroup.procs"), "\n").unwrap();

        let future = SystemTime::now() + Duration::from_secs(48 * 3600);
        let doomed =
            stale_sandbox_dirs(&sandboxes, &cgroups, Duration::from_secs(1), future).unwrap();
        assert!(!doomed.iter().any(|p| p.ends_with("sb-active")));
        assert!(doomed.iter().any(|p| p.ends_with("sb-dead-cg")));
        assert!(doomed.iter().any(|p| p.ends_with("sb-orphan")));

        assert!(cmdline_matches_sandbox(
            b"./firecracker\0--id\0sb-1\0--api-sock\0/api.sock\0",
            "sb-1"
        ));
        assert!(cmdline_matches_sandbox(
            b"/usr/local/bin/jailer\0--id\0sb-1\0--exec-file\0/usr/local/bin/firecracker\0",
            "sb-1"
        ));
        assert!(!cmdline_matches_sandbox(
            b"./firecracker\0--id\0sb-2\0",
            "sb-1"
        ));
        assert!(!cmdline_matches_sandbox(b"/usr/sbin/sshd\0-D\0", "sb-1"));
        assert!(!cmdline_matches_sandbox(b"", "sb-1"));
        let _ = fs::remove_dir_all(&dir);
    }

    fn file_mtime(path: &Path, when: SystemTime) {
        let dur = when.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        let times = [
            libc::timespec {
                tv_sec: dur.as_secs() as libc::time_t,
                tv_nsec: dur.subsec_nanos() as libc::c_long,
            },
            libc::timespec {
                tv_sec: dur.as_secs() as libc::time_t,
                tv_nsec: dur.subsec_nanos() as libc::c_long,
            },
        ];
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        unsafe {
            libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0);
        }
    }
}
