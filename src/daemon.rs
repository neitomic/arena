use std::fs;
use std::io::{self, Read};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use nix::unistd::{Gid, chown};

use crate::api;
use crate::auth;
use crate::config::Config;
use crate::error::ApiError;
use crate::metrics;
use crate::quota::QuotaState;
use crate::reclaim;
use crate::runtime::{self, App, SandboxState};
use crate::tls::{self, PreparedTcp};

pub static STOP: AtomicBool = AtomicBool::new(false);
const MAX_CONNS: usize = 128;

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn try_acquire_conn(active: &Arc<AtomicUsize>) -> Option<ConnGuard> {
    let prev = active.fetch_add(1, Ordering::SeqCst);
    if prev >= MAX_CONNS {
        active.fetch_sub(1, Ordering::SeqCst);
        None
    } else {
        Some(ConnGuard(Arc::clone(active)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Serve {
        config: Option<PathBuf>,
        degraded: bool,
    },
    Reclaim {
        config: Option<PathBuf>,
    },
    Fwd {
        netns: PathBuf,
        guest_port: u16,
    },
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    match args.first().map(String::as_str) {
        Some("fwd") => parse_fwd(&args[1..]),
        Some("reclaim") => Ok(Command::Reclaim {
            config: flag_path(&args[1..], "--config")?,
        }),
        _ => {
            let mut config = None;
            let mut degraded = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--allow-degraded" => degraded = true,
                    "--config" => {
                        i += 1;
                        config = Some(
                            args.get(i)
                                .cloned()
                                .map(PathBuf::from)
                                .ok_or_else(|| "--config needs a path".to_string())?,
                        );
                    }
                    other => return Err(format!("unknown argument {other}")),
                }
                i += 1;
            }
            Ok(Command::Serve { config, degraded })
        }
    }
}

fn flag_path(args: &[String], flag: &str) -> Result<Option<PathBuf>, String> {
    let mut i = 0;
    let mut found = None;
    while i < args.len() {
        if args[i] == flag {
            i += 1;
            found = Some(
                args.get(i)
                    .cloned()
                    .map(PathBuf::from)
                    .ok_or_else(|| format!("{flag} needs a path"))?,
            );
        } else {
            return Err(format!("unknown argument {}", args[i]));
        }
        i += 1;
    }
    Ok(found)
}

fn parse_fwd(args: &[String]) -> Result<Command, String> {
    let mut netns = None;
    let mut port = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--netns" => {
                i += 1;
                netns = Some(
                    args.get(i)
                        .cloned()
                        .map(PathBuf::from)
                        .ok_or_else(|| "--netns needs a path".to_string())?,
                );
            }
            "--guest-port" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| "--guest-port needs a number")?;
                port = Some(
                    raw.parse::<u16>()
                        .map_err(|_| format!("bad --guest-port {raw}"))?,
                );
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    Ok(Command::Fwd {
        netns: netns.ok_or_else(|| "fwd requires --netns".to_string())?,
        guest_port: port.ok_or_else(|| "fwd requires --guest-port".to_string())?,
    })
}

pub fn load_config(path: Option<&PathBuf>) -> Result<Config, ApiError> {
    match path {
        Some(path) => Config::load(path),
        None => {
            let default = PathBuf::from("/etc/arena/arena.toml");
            if default.is_file() {
                Config::load(&default)
            } else {
                Ok(Config::default())
            }
        }
    }
}

pub fn run(config: Config, degraded: bool) -> Result<(), ApiError> {
    runtime::startup_checks(&config, degraded)?;
    reclaim::reclaim(&config, true)
        .map_err(|err| ApiError::bad_request(format!("reclaim: {err}")))?;
    let tcp = match tls::prepare(&config)? {
        Some(prepared) => {
            let listener = TcpListener::bind(&prepared.listen)
                .map_err(|err| ApiError::bad_request(format!("bind {}: {err}", prepared.listen)))?;
            eprintln!("arenad tls listening on {}", prepared.listen);
            Some((listener, prepared))
        }
        None => None,
    };
    let app = Arc::new(App::new(config.clone(), degraded));
    STOP.store(false, Ordering::SeqCst);
    install_signals();
    let listener = bind_api(&config)?;
    listener
        .set_nonblocking(true)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    let reap_app = Arc::clone(&app);
    let reaper = thread::spawn(move || background_loops(reap_app));
    let metrics_app = Arc::clone(&app);
    let metrics = thread::spawn(move || metrics_loop(metrics_app));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let tls_thread = tcp.map(|(listener, prepared)| {
        let app = Arc::clone(&app);
        let active = Arc::clone(&active_conns);
        thread::spawn(move || accept_tls(app, listener, prepared, active))
    });
    eprintln!("arenad listening on {}", config.paths.api_sock.display());
    while !STOP.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(guard) = try_acquire_conn(&active_conns) else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
                let app = Arc::clone(&app);
                thread::spawn(move || {
                    let _guard = guard;
                    let _ = api::serve_one(&app, stream);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(ApiError::bad_request(format!("accept: {err}"))),
        }
    }
    STOP.store(true, Ordering::SeqCst);
    if let Some(handle) = tls_thread {
        let _ = handle.join();
    }
    let _ = reaper.join();
    let _ = metrics.join();
    drain_sandboxes(&app);
    reclaim::reclaim(&config, false)
        .map_err(|err| ApiError::bad_request(format!("reclaim: {err}")))?;
    Ok(())
}

fn drain_sandboxes(app: &App) {
    let ids: Vec<String> = runtime::lock_sandboxes(app)
        .iter()
        .filter(|(_, sb)| sb.state == SandboxState::Running)
        .map(|(id, _)| id.clone())
        .collect();
    if ids.is_empty() {
        return;
    }
    thread::scope(|scope| {
        for id in &ids {
            scope.spawn(move || {
                let _ = runtime::destroy(app, id);
            });
        }
    });
}

fn accept_tls(
    app: Arc<App>,
    listener: TcpListener,
    prepared: PreparedTcp,
    active_conns: Arc<AtomicUsize>,
) {
    let _ = listener.set_nonblocking(true);
    while !STOP.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((tcp, peer)) => {
                let Some(guard) = try_acquire_conn(&active_conns) else {
                    drop(tcp);
                    continue;
                };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(60)));
                let app = Arc::clone(&app);
                let prepared = prepared.clone();
                thread::spawn(move || {
                    let _guard = guard;
                    if let Err(err) = serve_tls_conn(&app, tcp, &prepared) {
                        eprintln!("arenad tls {peer}: {err}");
                    }
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                eprintln!("arenad tls accept: {err}");
                return;
            }
        }
    }
}

fn serve_tls_conn(
    app: &Arc<App>,
    tcp: std::net::TcpStream,
    prepared: &PreparedTcp,
) -> io::Result<()> {
    let mut stream = tls::accept(prepared, tcp)?;
    api::serve_tls(app, &mut stream)
}

fn install_signals() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_stop as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGINT, handle_stop as *const () as libc::sighandler_t);
    }
}

fn handle_stop(_: i32) {
    STOP.store(true, Ordering::SeqCst);
}

fn bind_api(config: &Config) -> Result<UnixListener, ApiError> {
    if let Some(parent) = config.paths.api_sock.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| ApiError::bad_request(format!("api socket dir: {err}")))?;
    }
    let _ = fs::remove_file(&config.paths.api_sock);
    let listener = UnixListener::bind(&config.paths.api_sock)
        .map_err(|err| ApiError::bad_request(format!("bind api: {err}")))?;
    fs::set_permissions(&config.paths.api_sock, fs::Permissions::from_mode(0o660))
        .map_err(|err| ApiError::bad_request(format!("chmod api: {err}")))?;
    if let Some(name) = config.auth.allowed_gids.first() {
        if let Some(gid) = auth::lookup_gid(name) {
            let _ = chown(&config.paths.api_sock, None, Some(Gid::from_raw(gid)));
        }
    }
    Ok(listener)
}

fn background_loops(app: Arc<App>) {
    let mut tick = 0u32;
    while !STOP.load(Ordering::SeqCst) {
        if tick % 50 == 0 {
            reap_expired(&app);
        }
        if tick % 300 == 0 {
            enforce_quotas(&app);
        }
        tick = tick.wrapping_add(1);
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn reap_expired(app: &App) {
    let ids: Vec<String> = runtime::lock_sandboxes(app)
        .iter()
        .filter(|(_, sandbox)| {
            sandbox.state == SandboxState::Running && runtime::expired(&sandbox.meta.expires_at)
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        let _ = runtime::destroy(app, &id);
    }
}

pub fn enforce_quotas(app: &App) {
    let ids: Vec<String> = runtime::lock_sandboxes(app)
        .iter()
        .filter(|(_, sandbox)| sandbox.state == SandboxState::Running)
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        if runtime::rootfs_quota(app, &id) == QuotaState::Exceeded {
            let _ = runtime::destroy(app, &id);
        }
    }
}

fn metrics_loop(app: Arc<App>) {
    let listener = match std::net::TcpListener::bind("127.0.0.1:9099") {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("metrics listener: {err}");
            return;
        }
    };
    let _ = listener.set_nonblocking(true);
    while !STOP.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut sock, _)) => {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf);
                let counters =
                    std::fs::read_to_string("/run/arena/registry.counters").unwrap_or_default();
                let (allow, deny) = metrics::read_registry_counters(&counters);
                let body = app.metrics.render_with(allow, deny);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn parses_serve_reclaim_and_fwd() {
        assert_eq!(
            parse_args(&s(&["--allow-degraded", "--config", "/tmp/c.toml"])).unwrap(),
            Command::Serve {
                config: Some(PathBuf::from("/tmp/c.toml")),
                degraded: true,
            }
        );
        assert_eq!(
            parse_args(&s(&["reclaim", "--config", "/etc/arena/arena.toml"])).unwrap(),
            Command::Reclaim {
                config: Some(PathBuf::from("/etc/arena/arena.toml")),
            }
        );
        assert_eq!(
            parse_args(&s(&[
                "fwd",
                "--netns",
                "/run/netns/sb-1",
                "--guest-port",
                "8080"
            ]))
            .unwrap(),
            Command::Fwd {
                netns: PathBuf::from("/run/netns/sb-1"),
                guest_port: 8080,
            }
        );
        assert!(parse_args(&s(&["fwd"])).is_err());
        assert!(parse_args(&s(&["--nope"])).is_err());
    }

    #[test]
    fn reap_expired_keeps_no_ttl_sandboxes_and_removes_expired_ones() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-reap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut config = Config::default();
        config.paths.state_dir = dir.clone();
        let app = App::new(config, true);
        let mk = |id: &str, expires_at: &str| runtime::Meta {
            sandbox_id: id.into(),
            template: "base".into(),
            template_version: "1.0.0".into(),
            spec_sha256: "abc".into(),
            slot: 0,
            mem_mib: 1024,
            vcpu: 1,
            created_at: "2026-01-01T00:00:00Z".into(),
            expires_at: expires_at.into(),
            pid: 0,
            forwards: Vec::new(),
            name: String::new(),
            persists: Vec::new(),
        };
        api::insert_sandbox(&app, mk("sb-never", crate::config::NEVER_EXPIRES));
        api::insert_sandbox(&app, mk("sb-expired", "2000-01-01T00:00:00Z"));
        reap_expired(&app);
        let map = runtime::lock_sandboxes(&app);
        assert!(map.contains_key("sb-never"));
        assert!(!map.contains_key("sb-expired"));
        drop(map);
        let _ = fs::remove_dir_all(&dir);
    }
}
