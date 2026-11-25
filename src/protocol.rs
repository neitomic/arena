use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Component, Path};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::MAX_CHUNK;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op")]
pub enum GuestRequest {
    #[serde(rename = "health")]
    Health { id: String },
    #[serde(rename = "exec")]
    Exec {
        id: String,
        cmd: Vec<String>,
        #[serde(default = "default_cwd")]
        cwd: String,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default = "default_timeout")]
        timeout_s: u64,
    },
    #[serde(rename = "write_file")]
    WriteFile {
        id: String,
        path: String,
        size: u64,
        #[serde(default = "default_mode")]
        mode: u32,
        #[serde(default)]
        offset: u64,
        sha256: String,
    },
    #[serde(rename = "read_file")]
    ReadFile {
        id: String,
        path: String,
        #[serde(default)]
        offset: u64,
        #[serde(default = "default_max")]
        max: u64,
    },
    #[serde(rename = "dial")]
    Dial { id: String, port: u16 },
}

fn default_cwd() -> String {
    "/work".to_string()
}
fn default_timeout() -> u64 {
    60
}
fn default_mode() -> u32 {
    0o644
}
fn default_max() -> u64 {
    MAX_CHUNK
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestEvent {
    Health {
        id: String,
        agent: String,
        docker: bool,
    },
    Stdout {
        id: String,
        data_b64: String,
    },
    Stderr {
        id: String,
        data_b64: String,
    },
    Exit {
        id: String,
        code: i32,
    },
    OkWrote {
        id: String,
        wrote: u64,
    },
    FileHeader {
        id: String,
        size: u64,
        offset: u64,
        eof: bool,
        sha256: String,
    },
    Connected {
        id: String,
    },
    Error {
        id: String,
        message: String,
    },
}

impl GuestEvent {
    pub fn to_line(&self) -> String {
        let value = match self {
            Self::Health { id, agent, docker } => {
                json!({"id": id, "type": "health", "agent": agent, "docker": docker})
            }
            Self::Stdout { id, data_b64 } => {
                json!({"id": id, "type": "stdout", "data": data_b64})
            }
            Self::Stderr { id, data_b64 } => {
                json!({"id": id, "type": "stderr", "data": data_b64})
            }
            Self::Exit { id, code } => json!({"id": id, "type": "exit", "code": code}),
            Self::OkWrote { id, wrote } => json!({"id": id, "type": "ok", "wrote": wrote}),
            Self::FileHeader {
                id,
                size,
                offset,
                eof,
                sha256,
            } => json!({
                "id": id,
                "type": "file",
                "size": size,
                "offset": offset,
                "eof": eof,
                "sha256": sha256
            }),
            Self::Connected { id } => json!({"id": id, "type": "connected"}),
            Self::Error { id, message } => json!({"id": id, "type": "error", "message": message}),
        };
        value.to_string()
    }
}

pub fn read_request_line(reader: &mut impl BufRead) -> io::Result<GuestRequest> {
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty request",
        ));
    }
    serde_json::from_str(line.trim_end())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub fn write_event(writer: &mut impl Write, event: &GuestEvent) -> io::Result<()> {
    writeln!(writer, "{}", event.to_line())?;
    writer.flush()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD.decode(text)
}

/// HTTP exec `data` is UTF-8. Invalid bytes become U+FFFD.
pub fn b64_to_utf8_lossy(text: &str) -> Result<String, base64::DecodeError> {
    let bytes = b64_decode(text)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn http_stream_line(stream: &str, data: &str) -> String {
    json!({"stream": stream, "data": data}).to_string()
}

pub fn http_exit_line(code: i32, duration_ms: u64) -> String {
    json!({"exit_code": code, "duration_ms": duration_ms}).to_string()
}

pub fn disk_quota_line() -> String {
    json!({
        "error": {
            "code": "disk_quota",
            "message": "rootfs allocated bytes exceeded rootfs_quota_bytes"
        }
    })
    .to_string()
}

const WRITE_ROOTS: &[&str] = &["/work", "/tmp", "/run/secrets", "/root"];

pub fn lexical_write_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.contains('\0') || !path.starts_with('/') {
        return Err("path must be absolute".into());
    }
    let p = Path::new(path);
    for c in p.components() {
        if matches!(c, Component::ParentDir) {
            return Err("path must not contain ..".into());
        }
    }
    let ok = WRITE_ROOTS.iter().any(|root| path_under(path, root));
    if ok {
        Ok(())
    } else {
        Err("path is outside /work, /tmp, /run/secrets, and /root".into())
    }
}

fn path_under(path: &str, root: &str) -> bool {
    path == root || path.starts_with(&format!("{root}/"))
}

pub fn capped_read_max(requested: u64, limit: u64) -> Result<u64, ()> {
    if requested > limit {
        Err(())
    } else {
        Ok(requested)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn health_roundtrip() {
        let raw = r#"{"id":"1","op":"health"}"#;
        let mut cur = Cursor::new(format!("{raw}\n"));
        let req = read_request_line(&mut cur).unwrap();
        assert!(matches!(req, GuestRequest::Health { .. }));
    }

    #[test]
    fn invalid_utf8_becomes_replacement() {
        let b64 = b64_encode(&[0xff, 0xfe, b'A']);
        let text = b64_to_utf8_lossy(&b64).unwrap();
        assert!(text.contains('\u{FFFD}'));
        assert!(text.ends_with('A'));
    }

    #[test]
    fn write_paths() {
        assert!(lexical_write_path("/work/src.tar").is_ok());
        assert!(lexical_write_path("/root/.cargo/config.toml").is_ok());
        assert!(lexical_write_path("/workplace").is_err());
        assert!(lexical_write_path("/etc/docker/daemon.json").is_err());
        assert!(lexical_write_path("/work/../etc/passwd").is_err());
        assert!(lexical_write_path("relative").is_err());
    }

    #[test]
    fn chunk_cap() {
        assert!(capped_read_max(MAX_CHUNK, MAX_CHUNK).is_ok());
        assert!(capped_read_max(MAX_CHUNK + 1, MAX_CHUNK).is_err());
    }
}
