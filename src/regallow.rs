use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::http_codec::{self, Request};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Ping,
    Allow { repo: String },
    Deny { status: u16, repo: String },
}

pub fn load_allowlist(path: &Path) -> BTreeSet<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

pub fn decide(method: &str, path: &str, allow: &BTreeSet<String>, readonly: bool) -> Decision {
    if readonly {
        return Decision::Deny {
            status: 503,
            repo: repository(path).unwrap_or_default(),
        };
    }
    let method = method.to_ascii_uppercase();
    if method != "GET" && method != "HEAD" {
        return Decision::Deny {
            status: 403,
            repo: repository(path).unwrap_or_default(),
        };
    }
    if path == "/v2/" || path == "/v2" {
        return Decision::Ping;
    }
    if path.starts_with("/v2/_catalog") || path.contains("/blobs/uploads") {
        return Decision::Deny {
            status: 403,
            repo: repository(path).unwrap_or_default(),
        };
    }
    let Some(repo) = repository(path) else {
        return Decision::Deny {
            status: 403,
            repo: String::new(),
        };
    };
    if allow.contains(&repo) {
        Decision::Allow { repo }
    } else {
        Decision::Deny { status: 403, repo }
    }
}

/// `/v2/<name>/manifests/<ref>`, `/v2/<name>/blobs/<digest>`, and `/v2/<name>/tags/list`.
pub fn repository(path: &str) -> Option<String> {
    if path.contains("..")
        || path.contains("//")
        || path.contains('%')
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let rest = path.strip_prefix("/v2/")?;
    if let Some(name) = rest.strip_suffix("/tags/list") {
        if valid_repo_name(name) {
            return Some(name.to_string());
        }
        return None;
    }
    for marker in ["/manifests/", "/blobs/"] {
        if let Some(idx) = rest.rfind(marker) {
            let name = &rest[..idx];
            let tail = &rest[idx + marker.len()..];
            if valid_repo_name(name) && valid_reference(tail) {
                return Some(name.to_string());
            }
        }
    }
    None
}

pub fn valid_repo_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    name.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    })
}

fn valid_reference(tail: &str) -> bool {
    !tail.is_empty()
        && tail.len() <= 255
        && !tail.contains('/')
        && tail != "."
        && tail != ".."
        && tail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

#[derive(Clone)]
pub struct ProxyConfig {
    pub upstream: SocketAddr,
    pub allowlist: PathBuf,
    pub readonly_flag: PathBuf,
    pub counters: PathBuf,
    pub inflight_path: PathBuf,
}

pub fn serve(listener: TcpListener, cfg: ProxyConfig, stop: Arc<AtomicBool>) -> io::Result<()> {
    let shared = Arc::new(Shared {
        allow: AtomicU64::new(0),
        deny: AtomicU64::new(0),
        inflight: AtomicUsize::new(0),
        cfg,
    });
    listener.set_nonblocking(true)?;
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let shared = Arc::clone(&shared);
                thread::spawn(move || {
                    let _ = handle_client(stream, peer, &shared);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

struct Shared {
    allow: AtomicU64,
    deny: AtomicU64,
    inflight: AtomicUsize,
    cfg: ProxyConfig,
}

fn handle_client(mut client: TcpStream, peer: SocketAddr, shared: &Shared) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(30)));
    shared.inflight.fetch_add(1, Ordering::SeqCst);
    write_inflight(shared);
    let result = (|| {
        let mut reader = io::BufReader::new(client.try_clone()?);
        let req = http_codec::read_request_limited(&mut reader, 0)?;
        let allow = load_allowlist(&shared.cfg.allowlist);
        let readonly = shared.cfg.readonly_flag.is_file();
        let decision = decide(&req.method, &req.path, &allow, readonly);
        println!(
            "{}",
            serde_json::json!({
                "peer": peer.to_string(),
                "method": req.method,
                "path": req.path,
                "decision": format!("{decision:?}"),
            })
        );
        match decision {
            Decision::Deny { status, .. } => {
                shared.deny.fetch_add(1, Ordering::SeqCst);
                write_counters(shared);
                let body = if status == 503 {
                    "registry is read-only\n"
                } else {
                    "forbidden\n"
                };
                let reason = if status == 503 {
                    "Service Unavailable"
                } else {
                    "Forbidden"
                };
                write!(
                    client,
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
                client.flush()?;
                Ok(())
            }
            Decision::Ping | Decision::Allow { .. } => {
                shared.allow.fetch_add(1, Ordering::SeqCst);
                write_counters(shared);
                let mut upstream =
                    TcpStream::connect_timeout(&shared.cfg.upstream, Duration::from_secs(2))?;
                let _ = upstream.set_read_timeout(Some(Duration::from_secs(300)));
                let _ = upstream.set_write_timeout(Some(Duration::from_secs(30)));
                write_upstream(&mut upstream, &req)?;
                io::copy(&mut upstream, &mut client)?;
                Ok(())
            }
        }
    })();
    shared.inflight.fetch_sub(1, Ordering::SeqCst);
    write_inflight(shared);
    result
}

fn write_upstream(stream: &mut TcpStream, req: &Request) -> io::Result<()> {
    if req.path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad path"));
    }
    let target = if req.query.is_empty() {
        req.path.clone()
    } else {
        let query = req
            .query
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    http_codec::percent_encode(k),
                    http_codec::percent_encode(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        format!("{}?{query}", req.path)
    };
    write!(stream, "{} {target} HTTP/1.1\r\n", req.method)?;
    let mut saw_host = false;
    for (key, value) in strip_authorization(&req.headers) {
        if key.contains(['\r', '\n', '\0']) || value.contains(['\r', '\n', '\0']) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad header"));
        }
        if key.eq_ignore_ascii_case("connection") || key.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if key.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        write!(stream, "{key}: {value}\r\n")?;
    }
    if !saw_host {
        write!(stream, "Host: 127.0.0.1\r\n")?;
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        req.body.len()
    )?;
    stream.write_all(&req.body)?;
    stream.flush()
}

fn write_atomic(path: &Path, body: &str) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    if fs::write(&tmp, body).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

fn write_counters(shared: &Shared) {
    let body = format!(
        "allow={}\ndeny={}\n",
        shared.allow.load(Ordering::SeqCst),
        shared.deny.load(Ordering::SeqCst)
    );
    write_atomic(&shared.cfg.counters, &body);
}

fn write_inflight(shared: &Shared) {
    write_atomic(
        &shared.cfg.inflight_path,
        &shared.inflight.load(Ordering::SeqCst).to_string(),
    );
}

pub fn strip_authorization(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn allow() -> BTreeSet<String> {
        ["library/postgres".to_string()].into_iter().collect()
    }

    #[test]
    fn deny_by_default_and_methods() {
        let allow = allow();
        assert!(matches!(
            decide("GET", "/v2/", &allow, false),
            Decision::Ping
        ));
        assert!(matches!(
            decide("GET", "/v2/library/postgres/manifests/16", &allow, false),
            Decision::Allow { .. }
        ));
        assert!(matches!(
            decide("GET", "/v2/library/redis/blobs/sha256:abc", &allow, false),
            Decision::Deny { status: 403, .. }
        ));
        assert!(matches!(
            decide("PUT", "/v2/library/postgres/manifests/16", &allow, false),
            Decision::Deny { status: 403, .. }
        ));
        assert!(matches!(
            decide("GET", "/v2/_catalog", &allow, false),
            Decision::Deny { status: 403, .. }
        ));
        assert!(matches!(
            decide("GET", "/v2/library/postgres/blobs/uploads/", &allow, false),
            Decision::Deny { status: 403, .. }
        ));
        assert!(matches!(
            decide("GET", "/v2/library/postgres/manifests/16", &allow, true),
            Decision::Deny { status: 503, .. }
        ));
        assert!(matches!(
            decide(
                "GET",
                "/v2/library/postgres/manifests/../../../_catalog",
                &allow,
                false
            ),
            Decision::Deny { status: 403, .. }
        ));
        assert!(matches!(
            decide(
                "GET",
                "/v2/library/postgres/manifests/../../library/redis/blobs/sha256:abc",
                &allow,
                false
            ),
            Decision::Deny { status: 403, .. }
        ));
        assert!(matches!(
            decide(
                "GET",
                "/v2/library/postgres/manifests/%2e%2e/evil",
                &allow,
                false
            ),
            Decision::Deny { status: 403, .. }
        ));
    }

    #[test]
    fn strips_authorization() {
        let headers = vec![
            ("Host".into(), "x".into()),
            ("Authorization".into(), "Bearer secret".into()),
        ];
        let stripped = strip_authorization(&headers);
        assert_eq!(stripped.len(), 1);
        assert_eq!(stripped[0].0, "Host");
    }

    #[test]
    fn proxy_strips_authorization_and_honors_readonly() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-reg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("allow"), "library/postgres\n").unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let seen2 = Arc::clone(&seen);
        thread::spawn(move || {
            if let Ok((mut sock, _)) = upstream.accept() {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match sock.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                *seen2.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();
                let body = b"ok";
                let _ = write!(
                    sock,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(body);
            }
        });
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let cfg = ProxyConfig {
            upstream: upstream_addr,
            allowlist: dir.join("allow"),
            readonly_flag: dir.join("readonly"),
            counters: dir.join("counters"),
            inflight_path: dir.join("inflight"),
        };
        let handle = thread::spawn(move || serve(proxy, cfg, stop2));
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            client,
            "GET /v2/library/postgres/manifests/16 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200"));
        let forwarded = seen.lock().unwrap().clone();
        assert!(
            forwarded.contains("GET /v2/library/postgres/manifests/16"),
            "forwarded={forwarded:?}"
        );
        assert!(
            !forwarded.to_ascii_lowercase().contains("authorization"),
            "forwarded={forwarded:?}"
        );
        fs::write(dir.join("readonly"), "1\n").unwrap();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            client,
            "GET /v2/library/postgres/manifests/16 HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 503"));
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
