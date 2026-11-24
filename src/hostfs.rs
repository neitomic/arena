use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

use crate::error::ApiError;

const XFS_MAGIC: i64 = 0x5846_5342;
const BTRFS_MAGIC: i64 = 0x9123_683E;
const FICLONE: libc::c_ulong = 0x4004_9409;
const RENAME_NOREPLACE: libc::c_uint = 1;

pub fn require_reflink_fs(path: &Path) -> Result<(), ApiError> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ApiError::reflink_unsupported("state path contains a NUL"))?;
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c.as_ptr(), &mut buf) };
    if rc != 0 {
        return Err(ApiError::reflink_unsupported(format!(
            "statfs {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    let magic = buf.f_type as i64;
    if magic == XFS_MAGIC || magic == BTRFS_MAGIC {
        Ok(())
    } else {
        Err(ApiError::reflink_unsupported(format!(
            "state dir filesystem magic {magic:#x} is not xfs or btrfs"
        )))
    }
}

pub fn probe_reflink(dir: &Path) -> Result<(), ApiError> {
    let src = dir.join(".reflink-probe-src");
    let dst = dir.join(".reflink-probe-dst");
    fs::write(&src, b"x").map_err(|err| ApiError::reflink_unsupported(err.to_string()))?;
    let result = reflink(&src, &dst);
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    result.map_err(|err| ApiError::reflink_unsupported(err.to_string()))
}

pub fn reflink(src: &Path, dst: &Path) -> io::Result<()> {
    let input = File::open(src)?;
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    let rc = unsafe { libc::ioctl(output.as_raw_fd(), FICLONE, input.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        let _ = fs::remove_file(dst);
        Err(err)
    }
}

pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let from_c = std::ffi::CString::new(from.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in source"))?;
    let to_c = std::ffi::CString::new(to.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in dest"))?;
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn kvm_usable() -> Result<(), String> {
    let dev = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|err| format!("/dev/kvm: {err}"))?;
    // KVM_GET_API_VERSION is _IO(0xAE, 0x00) = 0xAE00.
    let rc = unsafe { libc::ioctl(dev.as_raw_fd(), 0xAE00) };
    if rc < 0 {
        Err(format!(
            "KVM_GET_API_VERSION: {}",
            io::Error::last_os_error()
        ))
    } else if rc == 12 {
        Ok(())
    } else {
        Err(format!("unexpected KVM API version {rc}"))
    }
}

pub fn clocksource_is_tsc() -> Result<(), String> {
    let text =
        fs::read_to_string("/sys/devices/system/clocksource/clocksource0/current_clocksource")
            .map_err(|err| format!("clocksource: {err}"))?;
    if text.trim() == "tsc" {
        Ok(())
    } else {
        Err(format!("host clocksource is {}, want tsc", text.trim()))
    }
}

pub fn host_kernel_supported() -> Result<(), String> {
    let uname = nix::sys::utsname::uname().map_err(|err| err.to_string())?;
    let release = uname.release().to_string_lossy();
    let mut parts = release.split(['.', '-']);
    let major: u32 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let minor: u32 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    // 6.1 and 6.18 are the Firecracker-supported lines. A newer minor is not.
    if major == 6 && (minor == 1 || minor == 18) {
        Ok(())
    } else {
        Err(format!("host kernel {release} is not 6.1 or 6.18"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_constant_matches_linux_iow() {
        assert_eq!(FICLONE, 0x4004_9409);
    }
}
