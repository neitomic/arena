//! Named persistent volumes backed by sparse ext4 `virtio-blk` disk images.
//!
//! Each template snapshot reserves `volume_slots` secondary `virtio-blk` drives
//! (`/vol0.ext4`..`/vol{N-1}.ext4` → `/dev/vdb`..). At sandbox create time,
//! requested volumes are hardlinked from `{state_dir}/volumes/{name}.ext4` into
//! the jail, while unused slots get zero-block sparse placeholders. The host
//! never mounts or extracts guest filesystem contents; the guest mounts the
//! block device directly after flushing stale snapshot page cache.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::present;

/// Default number of secondary `virtio-blk` volume slots baked into a template.
pub const DEFAULT_SLOTS: u8 = 4;
/// Upper bound on secondary volume slots per template (`/dev/vdb`..`/dev/vdi`).
pub const MAX_SLOTS: u8 = 8;
/// Default logical size of a sparse ext4 volume image (4 GiB).
pub const DEFAULT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Persist {
    pub name: String,
    pub guest_path: String,
}

pub fn parse(raw: &str) -> Result<Persist, String> {
    let (name, path) = raw
        .split_once(':')
        .ok_or_else(|| "persist must be NAME:DIR".to_string())?;
    present::validate_name(name)?;
    validate_guest_dir(path)?;
    Ok(Persist {
        name: name.to_string(),
        guest_path: path.to_string(),
    })
}

pub fn validate_guest_dir(path: &str) -> Result<(), String> {
    if path.len() > 200 || !path.starts_with('/') || path.contains('\0') {
        return Err(format!("persist dir {path:?} must be an absolute path"));
    }
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return Err("persist dir cannot be /".into());
    }
    let ok = parts.iter().all(|part| {
        (1..=64).contains(&part.len())
            && part
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '-')
            && *part != "."
            && *part != ".."
    });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "persist dir {path:?} may only use [A-Za-z0-9_.-] path parts"
        ))
    }
}

/// Host path of a named persistent ext4 volume image.
pub fn image_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("volumes").join(format!("{name}.ext4"))
}

/// Filename inside the Firecracker jail root for slot `slot`.
pub fn jail_filename(slot: u8) -> String {
    format!("vol{slot}.ext4")
}

/// Firecracker `drive_id` for slot `slot`.
pub fn drive_id(slot: u8) -> String {
    format!("vol{slot}")
}

/// Guest virtio block device node for slot `slot` (`0` → `/dev/vdb`, `1` → `/dev/vdc`, ...).
pub fn guest_device(slot: u8) -> String {
    debug_assert!(slot < MAX_SLOTS);
    format!("/dev/vd{}", (b'b' + slot) as char)
}

/// Create an unformatted, zero-block sparse placeholder file of `bytes` logical length.
pub fn create_sparse_placeholder(path: &Path, bytes: u64) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_len(bytes)?;
    Ok(())
}

/// Return `(path, fresh)` for a named ext4 volume image.
///
/// If the image already exists, verifies its logical size matches `bytes` and
/// returns `fresh = false`. Otherwise creates a sparse file of `bytes` length,
/// formats it with `mkfs.ext4`, atomically installs it at `{state_dir}/volumes/{name}.ext4`,
/// and returns `fresh = true`.
pub fn ensure_ext4(state_dir: &Path, name: &str, bytes: u64) -> io::Result<(PathBuf, bool)> {
    let dir = state_dir.join("volumes");
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let dest = image_path(state_dir, name);
    if dest.exists() {
        let meta = fs::metadata(&dest)?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("volume {} is not a regular file", dest.display()),
            ));
        }
        if meta.len() != bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "volume {name} is {} bytes, template expects {bytes} bytes",
                    meta.len()
                ),
            ));
        }
        return Ok((dest, false));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".tmp-{name}-{}-{nanos}.ext4", std::process::id()));
    create_sparse_placeholder(&tmp, bytes)?;
    if let Err(err) = format_ext4(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(target_os = "linux")]
    let installed = crate::hostfs::rename_noreplace(&tmp, &dest);
    #[cfg(not(target_os = "linux"))]
    let installed = fs::rename(&tmp, &dest);
    if let Err(err) = installed {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok((dest, true))
}

fn format_ext4(path: &Path) -> io::Result<()> {
    let bin = find_mkfs_ext4();
    let out = Command::new(bin)
        .args([
            "-F",
            "-q",
            "-m",
            "0",
            "-E",
            "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
        ])
        .arg(path)
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "mkfs.ext4 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn find_mkfs_ext4() -> &'static str {
    for candidate in ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "mkfs.ext4"
}

/// Guest script to flush snapshot block cache and mount `$1` (device) on `$2` (guest path).
///
/// When `seed_from_guest` is true (first boot of a freshly formatted volume), any
/// pre-existing files at `$2` are copied into the volume before mounting it over `$2`.
pub fn mount_script(seed_from_guest: bool) -> &'static str {
    if seed_from_guest {
        r#"set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
dev=$1
path=$2
blockdev --flushbufs "$dev"
mkdir -p "$path"
tmp=$(mktemp -d /run/arena-vol-seed.XXXXXX)
trap 'umount "$tmp" 2>/dev/null || true; rmdir "$tmp" 2>/dev/null || true' EXIT
mount -t ext4 -o noatime "$dev" "$tmp"
if [ -n "$(ls -A "$path" 2>/dev/null)" ]; then
  cp -a "$path/." "$tmp/"
fi
umount "$tmp"
rmdir "$tmp"
trap - EXIT
mount -t ext4 -o noatime "$dev" "$path"
"#
    } else {
        r#"set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
dev=$1
path=$2
blockdev --flushbufs "$dev"
mkdir -p "$path"
mount -t ext4 -o noatime "$dev" "$path"
"#
    }
}

/// Guest script to flush and unmount `$1` before the microVM is stopped.
pub fn unmount_script() -> &'static str {
    r#"set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
path=$1
sync
if mountpoint -q "$path" 2>/dev/null; then
  umount "$path" 2>/dev/null || umount -l "$path"
fi
sync
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_a_named_absolute_dir() {
        let spec = parse("work:/work").unwrap();
        assert_eq!(spec.name, "work");
        assert_eq!(spec.guest_path, "/work");
        assert_eq!(
            parse("data:/var/lib/docker").unwrap().guest_path,
            "/var/lib/docker"
        );
        assert!(parse("work").is_err());
        assert!(parse("work:work").is_err());
        assert!(parse("work:/").is_err());
        assert!(parse("work:/tmp/../etc").is_err());
        assert!(parse("sb-nope:/work").is_err());
    }

    #[test]
    fn slot_naming_and_scripts_match_virtio_blk_layout() {
        assert_eq!(jail_filename(0), "vol0.ext4");
        assert_eq!(drive_id(3), "vol3");
        assert_eq!(guest_device(0), "/dev/vdb");
        assert_eq!(guest_device(3), "/dev/vde");
        assert_eq!(
            image_path(Path::new("/var/lib/arena"), "work"),
            PathBuf::from("/var/lib/arena/volumes/work.ext4")
        );
        assert!(mount_script(true).contains("blockdev --flushbufs"));
        assert!(mount_script(true).contains("cp -a"));
        assert!(mount_script(false).contains("blockdev --flushbufs"));
        assert!(!mount_script(false).contains("cp -a"));
        assert!(unmount_script().contains("umount"));
    }

    #[test]
    fn sparse_placeholder_sets_logical_size_with_mode_0600() {
        let root = std::env::temp_dir().join(format!(
            "arena-vol-ph-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let path = root.join("vol0.ext4");
        create_sparse_placeholder(&path, 16 * 1024 * 1024).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), 16 * 1024 * 1024);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(create_sparse_placeholder(&path, 16 * 1024 * 1024).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
