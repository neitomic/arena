use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::FromRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::AGENT_VERSION;
use crate::MAX_CHUNK;
use crate::protocol::{
    self, GuestEvent, GuestRequest, lexical_write_path, sha256_hex, write_event,
};
use crate::tunnel::TunnelStream;

const FLUSH_AT: usize = 16 * 1024;
const MAX_REQUEST_LINE: usize = 1024 * 1024;

pub fn docker_info_ok() -> bool {
    let mut child = match Command::new("docker")
        .arg("info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return false,
    };
    wait_child(&mut child, Duration::from_secs(1)).unwrap_or(false)
}

pub fn handle_conn<S, F>(mut stream: S, docker_ok: F) -> io::Result<()>
where
    S: TunnelStream,
    F: Fn() -> bool,
{
    let line = read_line_raw(&mut stream)?;
    let request: GuestRequest = serde_json::from_str(line.trim_end())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    match request {
        GuestRequest::Health { id } => {
            let event = GuestEvent::Health {
                id,
                agent: AGENT_VERSION.into(),
                docker: docker_ok(),
            };
            write_event(&mut stream, &event)
        }
        GuestRequest::Exec {
            id,
            cmd,
            cwd,
            mut env,
            timeout_s,
        } => {
            if !env.contains_key("GOPROXY") {
                env.insert("GOPROXY".into(), "http://10.0.0.1:3000".into());
            }
            run_exec(&mut stream, &id, &cmd, &cwd, &env, timeout_s)
        }
        GuestRequest::WriteFile {
            id,
            path,
            size,
            mode,
            offset,
            sha256,
        } => {
            if size > MAX_CHUNK {
                return write_event(
                    &mut stream,
                    &GuestEvent::Error {
                        id,
                        message: "chunk exceeds 64 MiB".into(),
                    },
                );
            }
            let mut body = vec![0; size as usize];
            if size > 0 {
                stream.read_exact(&mut body)?;
            }
            write_file(&mut stream, &id, &path, mode, offset, &sha256, &body)
        }
        GuestRequest::ReadFile {
            id,
            path,
            offset,
            max,
        } => read_file(&mut stream, &id, &path, offset, max),
        GuestRequest::Dial { id, port } => run_dial(&mut stream, &id, port),
    }
}

fn run_dial<S: TunnelStream>(stream: &mut S, id: &str, port: u16) -> io::Result<()> {
    if port == 0 {
        return write_event(
            stream,
            &GuestEvent::Error {
                id: id.into(),
                message: "port is 0".into(),
            },
        );
    }
    let targets = [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from(([10, 0, 0, 2], port)),
    ];
    let mut last_err = None;
    let mut tcp = None;
    for addr in targets {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            Ok(conn) => {
                tcp = Some(conn);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let Some(mut tcp) = tcp else {
        let detail = last_err
            .map(|err| err.to_string())
            .unwrap_or_else(|| "connection refused".into());
        return write_event(
            stream,
            &GuestEvent::Error {
                id: id.into(),
                message: format!(
                    "guest port {port} unreachable on 127.0.0.1 and 10.0.0.2: {detail}"
                ),
            },
        );
    };
    write_event(stream, &GuestEvent::Connected { id: id.into() })?;
    crate::tunnel::pump(stream, &mut tcp, &[], &[])
}

fn read_line_raw<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty request",
                ));
            }
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() >= MAX_REQUEST_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request line too long",
            ));
        }
        buf.push(byte[0]);
    }
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn write_file<W: Write>(
    writer: &mut W,
    id: &str,
    path: &str,
    mode: u32,
    offset: u64,
    sha256: &str,
    body: &[u8],
) -> io::Result<()> {
    if lexical_write_path(path).is_err() {
        return write_event(
            writer,
            &GuestEvent::Error {
                id: id.into(),
                message: "path is not writable".into(),
            },
        );
    }
    if sha256_hex(body) != sha256 {
        return write_event(
            writer,
            &GuestEvent::Error {
                id: id.into(),
                message: "checksum mismatch".into(),
            },
        );
    }
    let dest = match safe_dest(path) {
        Ok(dest) => dest,
        Err(message) => {
            return write_event(
                writer,
                &GuestEvent::Error {
                    id: id.into(),
                    message,
                },
            );
        }
    };
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).custom_flags(libc::O_NOFOLLOW);
    if offset == 0 {
        opts.truncate(true);
    }
    let mut file = opts.open(&dest)?;
    if offset > 0 {
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(offset))?;
    }
    file.write_all(body)?;
    let mode = mode & 0o777;
    let mut perms = file.metadata()?.permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(mode);
    file.set_permissions(perms)?;
    write_event(
        writer,
        &GuestEvent::OkWrote {
            id: id.into(),
            wrote: body.len() as u64,
        },
    )
}

fn safe_dest(path: &str) -> Result<PathBuf, String> {
    lexical_write_path(path)?;
    let full = Path::new(path);
    if full.exists() {
        let canon = full.canonicalize().map_err(|err| err.to_string())?;
        lexical_write_path(&canon.to_string_lossy())?;
        return Ok(canon);
    }
    // Walk up to an existing ancestor and create the missing directories.
    // A missing write root such as `/work` stops at `/`, which is rejected,
    // so the root itself is never created.
    let mut current = full.to_path_buf();
    let mut pending = Vec::new();
    let ancestor = loop {
        let name = current
            .file_name()
            .ok_or_else(|| "missing file name".to_string())?
            .to_os_string();
        let parent = current
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| "parent does not exist".to_string())?;
        pending.push(name);
        if parent.exists() {
            break parent.to_path_buf();
        }
        current = parent.to_path_buf();
    };
    let mut dir = ancestor
        .canonicalize()
        .map_err(|_| "parent does not exist".to_string())?;
    lexical_write_path(&dir.to_string_lossy())?;
    let mut parts: Vec<_> = pending.into_iter().rev().collect();
    let file_name = parts.pop().ok_or_else(|| "missing file name".to_string())?;
    for part in parts {
        dir.push(&part);
        if !dir.is_dir() {
            fs::create_dir(&dir).map_err(|err| err.to_string())?;
        }
        dir = dir.canonicalize().map_err(|err| err.to_string())?;
        lexical_write_path(&dir.to_string_lossy())?;
    }
    Ok(dir.join(file_name))
}

fn read_file<W: Write>(
    writer: &mut W,
    id: &str,
    path: &str,
    offset: u64,
    max: u64,
) -> io::Result<()> {
    if max > MAX_CHUNK || path.contains('\0') || !path.starts_with('/') {
        return write_event(
            writer,
            &GuestEvent::Error {
                id: id.into(),
                message: "bad read".into(),
            },
        );
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) => {
            return write_event(
                writer,
                &GuestEvent::Error {
                    id: id.into(),
                    message: err.to_string(),
                },
            );
        }
    };
    use std::io::{Seek, SeekFrom};
    let len = file.seek(SeekFrom::End(0))?;
    if offset >= len {
        write_event(
            writer,
            &GuestEvent::FileHeader {
                id: id.into(),
                size: 0,
                offset,
                eof: true,
                sha256: sha256_hex(&[]),
            },
        )?;
        return Ok(());
    }
    file.seek(SeekFrom::Start(offset))?;
    let want = max.min(len - offset) as usize;
    let mut buf = vec![0; want];
    file.read_exact(&mut buf)?;
    let eof = offset + buf.len() as u64 == len;
    write_event(
        writer,
        &GuestEvent::FileHeader {
            id: id.into(),
            size: buf.len() as u64,
            offset,
            eof,
            sha256: sha256_hex(&buf),
        },
    )?;
    writer.write_all(&buf)?;
    writer.flush()
}

fn run_exec<W: Write>(
    writer: &mut W,
    id: &str,
    cmd: &[String],
    cwd: &str,
    env: &BTreeMap<String, String>,
    timeout_s: u64,
) -> io::Result<()> {
    if cmd.is_empty() {
        return write_event(
            writer,
            &GuestEvent::Error {
                id: id.into(),
                message: "empty command".into(),
            },
        );
    }
    let mut command = Command::new(&cmd[0]);
    command
        .args(&cmd[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            return write_event(
                writer,
                &GuestEvent::Error {
                    id: id.into(),
                    message: format!("spawn {}: {err}", cmd[0]),
                },
            );
        }
    };
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
    spawn_reader(stdout, true, tx.clone());
    spawn_reader(stderr, false, tx);
    let deadline = Instant::now() + Duration::from_secs(timeout_s.max(1));
    let mut pending_out = Vec::new();
    let mut pending_err = Vec::new();
    let code = loop {
        let timed_out = Instant::now() >= deadline;
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((is_out, bytes)) => {
                let buf = if is_out {
                    &mut pending_out
                } else {
                    &mut pending_err
                };
                buf.extend_from_slice(&bytes);
                if buf.len() >= FLUSH_AT {
                    flush_stream(writer, id, is_out, buf)?;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                flush_stream(writer, id, true, &mut pending_out)?;
                flush_stream(writer, id, false, &mut pending_err)?;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                flush_stream(writer, id, true, &mut pending_out)?;
                flush_stream(writer, id, false, &mut pending_err)?;
                match child.try_wait()? {
                    Some(status) => break status.code().unwrap_or(1),
                    None if timed_out => {
                        kill_group(child.id());
                        let _ = child.wait();
                        break 124;
                    }
                    None => {
                        thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                }
            }
        }
        if timed_out {
            flush_stream(writer, id, true, &mut pending_out)?;
            flush_stream(writer, id, false, &mut pending_err)?;
            kill_group(child.id());
            let _ = child.wait();
            break 124;
        }
        if let Some(status) = child.try_wait()? {
            // Wait briefly for reader threads to finish draining pipe buffers.
            let drain_until = (Instant::now() + Duration::from_millis(500)).min(deadline);
            loop {
                let wait = drain_until.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    break;
                }
                match rx.recv_timeout(wait) {
                    Ok((is_out, bytes)) => {
                        let buf = if is_out {
                            &mut pending_out
                        } else {
                            &mut pending_err
                        };
                        buf.extend_from_slice(&bytes);
                        if buf.len() >= FLUSH_AT {
                            flush_stream(writer, id, is_out, buf)?;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected)
                    | Err(mpsc::RecvTimeoutError::Timeout) => break,
                }
            }
            flush_stream(writer, id, true, &mut pending_out)?;
            flush_stream(writer, id, false, &mut pending_err)?;
            break status.code().unwrap_or(1);
        }
    };
    write_event(
        writer,
        &GuestEvent::Exit {
            id: id.into(),
            code,
        },
    )
}

fn spawn_reader<R>(mut reader: R, is_out: bool, tx: mpsc::Sender<(bool, Vec<u8>)>)
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buf = [0; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send((is_out, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });
}

fn flush_stream<W: Write>(
    writer: &mut W,
    id: &str,
    is_out: bool,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let event = if is_out {
        GuestEvent::Stdout {
            id: id.into(),
            data_b64: protocol::b64_encode(buf),
        }
    } else {
        GuestEvent::Stderr {
            id: id.into(),
            data_b64: protocol::b64_encode(buf),
        }
    };
    buf.clear();
    write_event(writer, &event)
}

fn kill_group(pid: u32) {
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(-(pid as i32)),
        nix::sys::signal::Signal::SIGKILL,
    );
}

fn wait_child(child: &mut std::process::Child, limit: Duration) -> io::Result<bool> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if start.elapsed() > limit {
            kill_group(child.id());
            let _ = child.wait();
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(20));
    }
}

const AF_VSOCK: i32 = 40;
const VMADDR_CID_ANY: u32 = u32::MAX;

#[repr(C)]
struct SockaddrVm {
    svm_family: u16,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_zero: [u8; 4],
}

/// Listen on vsock port 52. Firecracker splices the host `CONNECT` handshake
/// before these bytes, so the agent reads the JSON line directly.
pub fn listen_vsock() -> io::Result<()> {
    ensure_guest_dirs()?;
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let addr = SockaddrVm {
        svm_family: AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: 52,
        svm_cid: VMADDR_CID_ANY,
        svm_zero: [0; 4],
    };
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const SockaddrVm as *const libc::sockaddr,
            std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if unsafe { libc::listen(fd, 128) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    loop {
        let client = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if client < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let stream = unsafe { UnixStream::from_raw_fd(client) };
        thread::spawn(move || {
            let _ = handle_conn(stream, docker_info_ok);
        });
    }
}

pub fn ensure_guest_dirs() -> io::Result<()> {
    fs::create_dir_all("/work")?;
    fs::create_dir_all("/run/secrets")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions("/run/secrets", fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    fn roundtrip(request: &str, body: &[u8]) -> String {
        let (host, guest) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            let _ = handle_conn(guest, || false);
        });
        let mut host = host;
        host.write_all(request.as_bytes()).unwrap();
        host.write_all(body).unwrap();
        let mut out = String::new();
        let _ = host.read_to_string(&mut out);
        out
    }

    #[test]
    fn vsock_address_is_sixteen_bytes() {
        assert_eq!(std::mem::size_of::<SockaddrVm>(), 16);
    }

    #[test]
    fn health_reports_agent_version() {
        let out = roundtrip("{\"id\":\"1\",\"op\":\"health\"}\n", b"");
        assert!(out.contains("\"agent\":\"0.1.0\""));
        assert!(out.contains("\"docker\":false"));
    }

    #[test]
    fn exec_echo() {
        let req = "{\"id\":\"2\",\"op\":\"exec\",\"cmd\":[\"/bin/echo\",\"hi\"],\"cwd\":\"/\",\"timeout_s\":5}\n";
        let out = roundtrip(req, b"");
        assert!(out.contains("\"type\":\"stdout\""));
        assert!(out.contains("\"type\":\"exit\""));
        let text = out
            .lines()
            .find_map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).ok()?;
                if v["type"] == "stdout" {
                    protocol::b64_to_utf8_lossy(v["data"].as_str()?).ok()
                } else {
                    None
                }
            })
            .unwrap();
        assert!(text.contains("hi"));
    }

    #[test]
    fn write_creates_nested_dirs_under_an_existing_root() {
        let root = PathBuf::from(format!(
            "/tmp/arena-safe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let guest = format!("{}/src/main.py", root.display());
        let sha = sha256_hex(b"print(1)\n");
        let req = format!(
            "{{\"id\":\"w\",\"op\":\"write_file\",\"path\":\"{guest}\",\"size\":9,\"mode\":420,\"offset\":0,\"sha256\":\"{sha}\"}}\n"
        );
        let out = roundtrip(&req, b"print(1)\n");
        assert!(out.contains("\"wrote\":9"), "{out}");
        assert_eq!(fs::read(root.join("src/main.py")).unwrap(), b"print(1)\n");
        if !Path::new("/work").exists() {
            let err = safe_dest("/work/src/main.py").unwrap_err();
            assert!(err.contains("outside") || err.contains("parent"), "{err}");
            assert!(!Path::new("/work").exists());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dial_connects_to_loopback_and_relays() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            conn.write_all(b"pong").unwrap();
        });
        let (mut host, guest) = UnixStream::pair().unwrap();
        let agent = thread::spawn(move || {
            let _ = handle_conn(guest, || true);
        });
        host.write_all(format!("{{\"id\":\"d\",\"op\":\"dial\",\"port\":{port}}}\n").as_bytes())
            .unwrap();
        let line = read_line_raw(&mut host).unwrap();
        assert!(line.contains("\"type\":\"connected\""), "{line}");
        host.write_all(b"ping").unwrap();
        host.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp = Vec::new();
        host.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, b"pong");
        echo.join().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn dial_reports_error_when_port_is_closed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let out = roundtrip(
            &format!("{{\"id\":\"d\",\"op\":\"dial\",\"port\":{port}}}\n"),
            b"",
        );
        assert!(out.contains("\"type\":\"error\""), "{out}");
        assert!(out.contains("127.0.0.1"), "{out}");
    }
}
