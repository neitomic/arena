use std::fs::File;
use std::io::{self, BufRead, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::FromRawFd;
use std::os::unix::io::IntoRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use nix::sched::CloneFlags;

pub fn publish(sandbox_id: &str, guest_port: u16) -> io::Result<u16> {
    if !(1..65535).contains(&guest_port) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "port"));
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let fd = listener.into_raw_fd();
    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe);
    child
        .args([
            "fwd",
            "--netns",
            &format!("/run/netns/{sandbox_id}"),
            "--guest-port",
            &guest_port.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    unsafe {
        child.pre_exec(move || {
            if fd != 3 && libc::dup2(fd, 3) < 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = libc::fcntl(3, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    let mut child = child.spawn()?;
    let mut stdout = child.stdout.take().expect("stdout");
    let mut line = String::new();
    io::BufReader::new(&mut stdout).read_line(&mut line)?;
    if line.trim() == "ok" {
        // The helper keeps running. Leak the child so the proxy outlives this call.
        std::mem::forget(child);
        Ok(port)
    } else {
        let _ = child.kill();
        let _ = child.wait();
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "guest port closed",
        ))
    }
}

pub fn run_helper(netns: &Path, guest_port: u16) -> io::Result<()> {
    let listener = unsafe { TcpListener::from_raw_fd(3) };
    let file = File::open(netns)?;
    nix::sched::setns(file, CloneFlags::CLONE_NEWNET)
        .map_err(|err| io::Error::other(err.to_string()))?;
    let probe = format!("10.0.0.2:{guest_port}");
    match TcpStream::connect_timeout(
        &probe.parse().expect("addr"),
        Duration::from_secs(1),
    ) {
        Ok(stream) => drop(stream),
        Err(_) => {
            println!("closed");
            return Ok(());
        }
    }
    println!("ok");
    let _ = io::stdout().flush();
    for conn in listener.incoming() {
        let Ok(client) = conn else { break };
        let guest = match TcpStream::connect(probe.as_str()) {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        thread::spawn(move || tunnel(client, guest));
    }
    Ok(())
}

fn tunnel(mut client: TcpStream, mut guest: TcpStream) {
    let mut client_r = client.try_clone().expect("clone");
    let mut guest_w = guest.try_clone().expect("clone");
    let worker = thread::spawn(move || {
        let _ = io::copy(&mut client_r, &mut guest_w);
        let _ = guest_w.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut guest, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = worker.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpStream;

    #[test]
    fn tunnel_copies_bytes_both_ways() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0; 4];
            sock.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"pong").unwrap();
        });
        let left_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let left_addr = left_l.local_addr().unwrap();
        let right = TcpStream::connect(addr).unwrap();
        let joiner = thread::spawn(move || {
            let (left, _) = left_l.accept().unwrap();
            tunnel(left, right);
        });
        let mut client = TcpStream::connect(left_addr).unwrap();
        client.write_all(b"ping").unwrap();
        let mut buf = [0; 4];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
        drop(client);
        joiner.join().unwrap();
        server.join().unwrap();
    }
}
