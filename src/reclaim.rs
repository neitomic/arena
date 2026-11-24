use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use std::process::Command;

use crate::config::Config;

pub fn reclaim(config: &Config, move_self: bool) -> io::Result<()> {
    if move_self {
        let _ = move_to_supervisor();
    }
    kill_sandbox_cgroups()?;
    kill_forward_helpers()?;
    delete_netns()?;
    let jails = config.paths.state_dir.join("jails/firecracker");
    if jails.is_dir() {
        fs::remove_dir_all(&jails)?;
        fs::create_dir_all(&jails)?;
    }
    let sandboxes = config.paths.state_dir.join("sandboxes");
    if sandboxes.is_dir() {
        fs::remove_dir_all(&sandboxes)?;
        fs::create_dir_all(&sandboxes)?;
    }
    Ok(())
}

pub fn move_to_supervisor() -> io::Result<()> {
    let current = fs::read_to_string("/proc/self/cgroup")?;
    let path = current
        .lines()
        .find_map(|line| line.split_once("::").map(|(_, p)| p.trim()))
        .filter(|p| p.contains("arenad.service"))
        .ok_or_else(|| io::Error::other("not running in arenad.service"))?;
    let service = PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/'));
    let supervisor = service.join("supervisor");
    fs::create_dir_all(&supervisor)?;
    let procs = fs::read_to_string(service.join("cgroup.procs"))?;
    for pid in procs.split_whitespace() {
        let _ = fs::write(supervisor.join("cgroup.procs"), pid);
    }
    fs::write(service.join("cgroup.subtree_control"), "+cpu +memory")?;
    Ok(())
}

fn kill_sandbox_cgroups() -> io::Result<()> {
    let service = Path::new("/sys/fs/cgroup/system.slice/arenad.service");
    if !service.is_dir() {
        return Ok(());
    }
    for ent in fs::read_dir(service)? {
        let ent = ent?;
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if name == "supervisor" || name.starts_with("cgroup.") {
            continue;
        }
        if !ent.path().is_dir() {
            continue;
        }
        let _ = fs::write(ent.path().join("cgroup.kill"), "1\n");
        for _ in 0..50 {
            let procs = fs::read_to_string(ent.path().join("cgroup.procs")).unwrap_or_default();
            if procs.trim().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = fs::remove_dir(ent.path());
    }
    Ok(())
}

fn kill_forward_helpers() -> io::Result<()> {
    let proc = Path::new("/proc");
    if !proc.is_dir() {
        return Ok(());
    }
    for ent in fs::read_dir(proc)? {
        let ent = ent?;
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let cmdline = fs::read(ent.path().join("cmdline")).unwrap_or_default();
        if cmdline_matches_forward(&cmdline) {
            if let Ok(pid) = name.parse::<i32>() {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
        }
    }
    Ok(())
}

fn delete_netns() -> io::Result<()> {
    let dir = Path::new("/run/netns");
    if !dir.is_dir() {
        return Ok(());
    }
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("sb-") {
            continue;
        }
        let _ = Command::new("ip")
            .args(["netns", "del", name.as_ref()])
            .status();
    }
    Ok(())
}

pub fn cmdline_matches_forward(cmdline: &[u8]) -> bool {
    let mut parts = cmdline
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part));
    let Some(argv0) = parts.next() else {
        return false;
    };
    let is_arenad = argv0 == "arenad" || argv0.ends_with("/arenad");
    is_arenad && parts.next().as_deref() == Some("fwd")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_cmdline() {
        let raw = b"arenad\0fwd\0--netns\0/run/netns/sb-1\0";
        assert!(cmdline_matches_forward(raw));
        assert!(cmdline_matches_forward(b"/usr/local/bin/arenad\0fwd\0"));
        assert!(!cmdline_matches_forward(b"arenad\0reclaim\0"));
        assert!(!cmdline_matches_forward(b"grep\0arenad\0fwd\0"));
    }
}
