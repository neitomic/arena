use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::VM_GID;
use crate::VM_UID;

#[derive(Debug, Clone)]
pub struct JailSpec {
    pub sandbox_id: String,
    pub exec_file: String,
    pub chroot_base: String,
    pub netns: String,
    pub vcpu: u32,
    pub mem_mib: u32,
    pub disable_swap: bool,
}

pub fn argv(spec: &JailSpec) -> Vec<String> {
    let cpu = format!("cpu.max={} 100000", spec.vcpu.saturating_mul(100_000));
    let mem_bytes = (spec.mem_mib as u64) * 1024 * 1024 + 512 * 1024 * 1024;
    let mut args = vec![
        "jailer".to_string(),
        "--id".into(),
        spec.sandbox_id.clone(),
        "--exec-file".into(),
        spec.exec_file.clone(),
        "--uid".into(),
        VM_UID.to_string(),
        "--gid".into(),
        VM_GID.to_string(),
        "--cgroup-version".into(),
        "2".into(),
        "--parent-cgroup".into(),
        "system.slice/arenad.service".into(),
        "--cgroup".into(),
        cpu,
        "--cgroup".into(),
        format!("memory.max={mem_bytes}"),
    ];
    if spec.disable_swap {
        args.push("--cgroup".into());
        args.push("memory.swap.max=0".into());
    }
    args.extend([
        "--chroot-base-dir".into(),
        spec.chroot_base.clone(),
        "--netns".into(),
        spec.netns.clone(),
        "--new-pid-ns".into(),
        "--resource-limit".into(),
        "no-file=4096".into(),
        "--".into(),
        "--api-sock".into(),
        "/api.sock".into(),
    ]);
    args
}

pub fn swap_file_exists() -> bool {
    Path::new("/sys/fs/cgroup/system.slice/arenad.service/memory.swap.max").is_file()
}

pub fn spawn(spec: &JailSpec, console_log: &Path) -> std::io::Result<std::process::Child> {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(console_log)?;
    let err = log.try_clone()?;
    let args = argv(spec);
    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err));
    // The binary name is jailer; PATH supplies it. Callers that pass an
    // absolute exec-file still invoke `jailer` from PATH, matching the unit.
    let _ = OsStr::new("jailer");
    cmd.spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_max_is_one_argument() {
        let spec = JailSpec {
            sandbox_id: "sb-01JTEST".into(),
            exec_file: "/usr/local/bin/firecracker".into(),
            chroot_base: "/var/lib/arena/jails".into(),
            netns: "/run/netns/sb-01JTEST".into(),
            vcpu: 2,
            mem_mib: 4096,
            disable_swap: true,
        };
        let args = argv(&spec);
        let cpu = args.iter().find(|a| a.starts_with("cpu.max=")).unwrap();
        assert_eq!(cpu, "cpu.max=200000 100000");
        assert!(args.iter().any(|a| a == "memory.swap.max=0"));
        assert!(!args.iter().any(|a| a == "--no-seccomp"));
        assert!(args.windows(2).any(|w| w == ["--api-sock", "/api.sock"]));
    }

    #[test]
    fn missing_swap_file_omits_the_cgroup() {
        let spec = JailSpec {
            sandbox_id: "sb-x".into(),
            exec_file: "/usr/local/bin/firecracker".into(),
            chroot_base: "/jails".into(),
            netns: "/run/netns/sb-x".into(),
            vcpu: 1,
            mem_mib: 512,
            disable_swap: false,
        };
        let args = argv(&spec);
        assert!(!args.iter().any(|a| a.contains("memory.swap")));
        assert!(args.iter().any(|a| a == "memory.max=1073741824"));
    }
}
