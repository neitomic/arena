//! A named directory that outlives the sandbox disk.
//!
//! Firecracker 1.12 restores a fixed root disk and rejects extra drives, so
//! the directory is packed on the host and copied into the guest after boot.
//! Destroy packs it back out before the root disk is deleted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::present;

pub const MAX_BYTES: u64 = 1024 * 1024 * 1024;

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

pub fn dir(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("volumes").join(name)
}

pub fn archive_in_guest(name: &str, guest_path: &str) -> String {
    // The agent only accepts writes under /work, /tmp, /run/secrets, and /root.
    // Keep the archive outside the directory being saved.
    if guest_path == "/root" || guest_path.starts_with("/root/") {
        format!("/tmp/arena-volume-{name}.tar")
    } else {
        format!("/root/arena-volume-{name}.tar")
    }
}

pub fn pack(src: &Path, archive: &Path) -> io::Result<()> {
    if let Some(parent) = archive.parent() {
        fs::create_dir_all(parent)?;
    }
    let status = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .arg("-C")
        .arg(src)
        .arg("-cf")
        .arg(archive)
        .arg(".")
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("tar pack exited {status}")))
    }
}

/// Replace `dest` with the contents of `archive`. The previous tree is
/// removed only after the new tree is in place.
pub fn replace(archive: &Path, dest: &Path) -> io::Result<()> {
    let parent = dest
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| io::Error::other("volume has no parent"))?;
    fs::create_dir_all(parent)?;
    let name = dest
        .file_name()
        .ok_or_else(|| io::Error::other("volume has no name"))?;
    let staging = parent.join(format!(".staging-{}", name.to_string_lossy()));
    let bak = parent.join(format!(".bak-{}", name.to_string_lossy()));
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&bak);
    fs::create_dir_all(&staging)?;
    let status = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .arg("-C")
        .arg(&staging)
        .arg("-xf")
        .arg(archive)
        .status()?;
    if !status.success() {
        let _ = fs::remove_dir_all(&staging);
        return Err(io::Error::other(format!("tar extract exited {status}")));
    }
    if dest.exists() {
        fs::rename(dest, &bak)?;
    }
    if let Err(err) = fs::rename(&staging, dest) {
        let _ = fs::rename(&bak, dest);
        return Err(err);
    }
    let _ = fs::remove_dir_all(&bak);
    Ok(())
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
        assert_eq!(
            archive_in_guest("work", "/work"),
            "/root/arena-volume-work.tar"
        );
        assert_eq!(
            archive_in_guest("root", "/root"),
            "/tmp/arena-volume-root.tar"
        );
    }

    #[test]
    fn pack_and_replace_roundtrip() {
        let root = std::env::temp_dir().join(format!(
            "arena-volume-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested/hello"), b"kept").unwrap();
        let archive = root.join("tree.tar");
        pack(&src, &archive).unwrap();
        let dest = root.join("volumes/work");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("old"), b"gone").unwrap();
        replace(&archive, &dest).unwrap();
        assert_eq!(fs::read(dest.join("nested/hello")).unwrap(), b"kept");
        assert!(!dest.join("old").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
