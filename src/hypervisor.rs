use std::path::Path;

use serde::Serialize;
use serde_json::json;

use crate::http_codec::{self, Incoming};

/// Body for `PUT /snapshot/load` on Firecracker v1.12.1.
///
/// That release rejects `drive_overrides`, `vsock_override`, `clock_realtime`,
/// and `track_dirty_pages`. The snapshot itself has to name the jail paths:
/// root block `/rootfs.ext4`, vsock socket `/vsock.sock`. Memory is loaded
/// from `/mem`, and the TAP name is overridden per sandbox.
#[derive(Debug, Serialize)]
pub struct LoadRequest {
    pub snapshot_path: String,
    pub mem_backend: MemBackend,
    pub network_overrides: Vec<NetOverride>,
    pub resume_vm: bool,
}

#[derive(Debug, Serialize)]
pub struct MemBackend {
    pub backend_path: String,
    pub backend_type: String,
}

#[derive(Debug, Serialize)]
pub struct NetOverride {
    pub iface_id: String,
    pub host_dev_name: String,
}

#[derive(Debug, Serialize)]
pub struct DriveConfig {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
}

/// Secondary `virtio-blk` drive definitions baked into a template snapshot so
/// persistent ext4 volumes can be hardlinked at `/vol{i}.ext4` before restore.
pub fn volume_drives(slots: u8) -> Vec<DriveConfig> {
    (0..slots)
        .map(|slot| DriveConfig {
            drive_id: crate::volume::drive_id(slot),
            path_on_host: format!("/{}", crate::volume::jail_filename(slot)),
            is_root_device: false,
            is_read_only: false,
        })
        .collect()
}

pub fn load_request() -> LoadRequest {
    LoadRequest {
        snapshot_path: "/snapshot".into(),
        mem_backend: MemBackend {
            backend_path: "/mem".into(),
            backend_type: "File".into(),
        },
        network_overrides: vec![NetOverride {
            iface_id: "eth0".into(),
            host_dev_name: "tap0".into(),
        }],
        resume_vm: true,
    }
}

pub fn load_snapshot(api_sock: &Path) -> std::io::Result<()> {
    let body = serde_json::to_vec(&load_request())
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let response = http_codec::put_json(api_sock, "/snapshot/load", &body)?;
    if success(&response) {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&response.body);
    if text.contains("resume_vm") {
        let mut fallback = load_request();
        fallback.resume_vm = false;
        let body = serde_json::to_vec(&fallback)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        let response = http_codec::put_json(api_sock, "/snapshot/load", &body)?;
        if !success(&response) {
            return Err(std::io::Error::other(format!(
                "snapshot load {}: {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            )));
        }
        let patch = serde_json::to_vec(&json!({"state": "Resumed"}))
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        let response = http_codec::patch_json(api_sock, "/vm", &patch)?;
        if success(&response) {
            return Ok(());
        }
        return Err(std::io::Error::other(format!(
            "resume {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body)
        )));
    }
    Err(std::io::Error::other(format!(
        "snapshot load {}: {text}",
        response.status
    )))
}

pub fn pause(api_sock: &Path) -> std::io::Result<()> {
    let body = serde_json::to_vec(&json!({"state": "Paused"}))
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let response = http_codec::patch_json(api_sock, "/vm", &body)?;
    if success(&response) {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "pause {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body)
        )))
    }
}

fn success(response: &Incoming) -> bool {
    (200..300).contains(&response.status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_load_body_matches_the_contract() {
        let value = serde_json::to_value(load_request()).unwrap();
        assert_eq!(value["snapshot_path"], "/snapshot");
        assert_eq!(value["mem_backend"]["backend_type"], "File");
        assert_eq!(value["mem_backend"]["backend_path"], "/mem");
        assert_eq!(value["network_overrides"][0]["iface_id"], "eth0");
        assert_eq!(value["network_overrides"][0]["host_dev_name"], "tap0");
        assert_eq!(value["resume_vm"], true);
        assert!(value.get("drive_overrides").is_none());
        assert!(value.get("vsock_override").is_none());
        assert!(value.get("clock_realtime").is_none());
        assert!(value.get("track_dirty_pages").is_none());
    }

    #[test]
    fn volume_drive_definitions_use_jail_paths() {
        let drives = volume_drives(2);
        assert_eq!(drives.len(), 2);
        let first = serde_json::to_value(&drives[0]).unwrap();
        assert_eq!(first["drive_id"], "vol0");
        assert_eq!(first["path_on_host"], "/vol0.ext4");
        assert_eq!(first["is_root_device"], false);
        assert_eq!(first["is_read_only"], false);
        let second = serde_json::to_value(&drives[1]).unwrap();
        assert_eq!(second["drive_id"], "vol1");
        assert_eq!(second["path_on_host"], "/vol1.ext4");
    }
}
