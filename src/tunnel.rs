//! Bidirectional byte-stream pump for tunneling TCP over Unix sockets and mTLS.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use crate::tls;

const BUF_CAP: usize = 64 * 1024;

pub trait TunnelStream: Read + Write {
    fn raw_fd(&self) -> RawFd;
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()>;
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()>;
    fn wants_write(&self) -> bool {
        false
    }
    fn shutdown_write(&mut self);
}

impl TunnelStream for TcpStream {
    fn raw_fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        TcpStream::set_nonblocking(self, nonblocking)
    }
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(read)?;
        self.set_write_timeout(write)
    }
    fn shutdown_write(&mut self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl TunnelStream for UnixStream {
    fn raw_fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        UnixStream::set_nonblocking(self, nonblocking)
    }
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(read)?;
        self.set_write_timeout(write)
    }
    fn shutdown_write(&mut self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl TunnelStream for tls::ServerStream {
    fn raw_fd(&self) -> RawFd {
        tls::ServerStream::raw_fd(self)
    }
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        tls::ServerStream::set_nonblocking(self, nonblocking)
    }
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        tls::ServerStream::set_timeouts(self, read, write)
    }
    fn wants_write(&self) -> bool {
        tls::ServerStream::wants_write(self)
    }
    fn shutdown_write(&mut self) {
        self.send_close_notify();
    }
}

impl TunnelStream for tls::ClientStream {
    fn raw_fd(&self) -> RawFd {
        tls::ClientStream::raw_fd(self)
    }
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        tls::ClientStream::set_nonblocking(self, nonblocking)
    }
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        tls::ClientStream::set_timeouts(self, read, write)
    }
    fn wants_write(&self) -> bool {
        tls::ClientStream::wants_write(self)
    }
    fn shutdown_write(&mut self) {
        self.send_close_notify();
    }
}

impl<T: TunnelStream + ?Sized> TunnelStream for Box<T> {
    fn raw_fd(&self) -> RawFd {
        (**self).raw_fd()
    }
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        (**self).set_nonblocking(nonblocking)
    }
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        (**self).set_timeouts(read, write)
    }
    fn wants_write(&self) -> bool {
        (**self).wants_write()
    }
    fn shutdown_write(&mut self) {
        (**self).shutdown_write()
    }
}

/// Pump bytes bidirectionally between `a` and `b` until both sides reach EOF or error.
/// Any already-buffered bytes read before switching into tunnel mode can be passed via
/// `initial_a_to_b` and `initial_b_to_a`.
pub fn pump<A: TunnelStream, B: TunnelStream>(
    a: &mut A,
    b: &mut B,
    initial_a_to_b: &[u8],
    initial_b_to_a: &[u8],
) -> io::Result<()> {
    let _ = a.set_timeouts(None, None);
    let _ = b.set_timeouts(None, None);
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;

    let mut a2b = initial_a_to_b.to_vec();
    let mut b2a = initial_b_to_a.to_vec();
    let mut a_eof = false;
    let mut b_eof = false;
    let mut a_shut = false;
    let mut b_shut = false;
    let mut a_write_dead = false;
    let mut b_write_dead = false;
    let mut tmp = [0u8; 16 * 1024];

    loop {
        let mut progress = false;

        if !a_eof && a2b.len() < BUF_CAP {
            let room = (BUF_CAP - a2b.len()).min(tmp.len());
            match a.read(&mut tmp[..room]) {
                Ok(0) => {
                    a_eof = true;
                    progress = true;
                }
                Ok(n) => {
                    a2b.extend_from_slice(&tmp[..n]);
                    progress = true;
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    a_eof = true;
                    progress = true;
                }
            }
        }

        if !b_eof && b2a.len() < BUF_CAP {
            let room = (BUF_CAP - b2a.len()).min(tmp.len());
            match b.read(&mut tmp[..room]) {
                Ok(0) => {
                    b_eof = true;
                    progress = true;
                }
                Ok(n) => {
                    b2a.extend_from_slice(&tmp[..n]);
                    progress = true;
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    b_eof = true;
                    progress = true;
                }
            }
        }

        if !a2b.is_empty() && !b_shut {
            match b.write(&a2b) {
                Ok(0) => {
                    b_shut = true;
                    b_write_dead = true;
                    a2b.clear();
                }
                Ok(n) => {
                    a2b.drain(..n);
                    progress = true;
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    b_shut = true;
                    b_write_dead = true;
                    a2b.clear();
                }
            }
        }
        if a_eof && a2b.is_empty() && !b_shut {
            b.shutdown_write();
            b_shut = true;
            progress = true;
        }
        if b.wants_write() && !b_write_dead {
            match b.flush() {
                Ok(()) => {}
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    b_shut = true;
                    b_write_dead = true;
                }
            }
        }

        if !b2a.is_empty() && !a_shut {
            match a.write(&b2a) {
                Ok(0) => {
                    a_shut = true;
                    a_write_dead = true;
                    b2a.clear();
                }
                Ok(n) => {
                    b2a.drain(..n);
                    progress = true;
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    a_shut = true;
                    a_write_dead = true;
                    b2a.clear();
                }
            }
        }
        if b_eof && b2a.is_empty() && !a_shut {
            a.shutdown_write();
            a_shut = true;
            progress = true;
        }
        if a.wants_write() && !a_write_dead {
            match a.flush() {
                Ok(()) => {}
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    a_shut = true;
                    a_write_dead = true;
                }
            }
        }

        let a_done = a_shut && (a_write_dead || !a.wants_write());
        let b_done = b_shut && (b_write_dead || !b.wants_write());
        if a_done && b_done {
            return Ok(());
        }
        if progress {
            continue;
        }

        let mut a_ev: i16 = 0;
        if !a_eof && a2b.len() < BUF_CAP {
            a_ev |= libc::POLLIN;
        }
        if (!b2a.is_empty() && !a_shut) || (a.wants_write() && !a_write_dead) {
            a_ev |= libc::POLLOUT;
        }
        let mut b_ev: i16 = 0;
        if !b_eof && b2a.len() < BUF_CAP {
            b_ev |= libc::POLLIN;
        }
        if (!a2b.is_empty() && !b_shut) || (b.wants_write() && !b_write_dead) {
            b_ev |= libc::POLLOUT;
        }
        if a_ev == 0 && b_ev == 0 {
            return Ok(());
        }
        let mut fds = [
            libc::pollfd {
                fd: a.raw_fd(),
                events: a_ev,
                revents: 0,
            },
            libc::pollfd {
                fd: b.raw_fd(),
                events: b_ev,
                revents: 0,
            },
        ];
        unsafe {
            libc::poll(fds.as_mut_ptr(), 2, 50);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn pump_relays_both_ways_over_mtls() {
        let issued = tls::issue_for_test(&["127.0.0.1".into()]).unwrap();
        let server_cfg = tls::server_for_test(&issued).unwrap();
        let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();

        let (mut backend_peer, mut backend_side) = UnixStream::pair().unwrap();
        let server_thread = thread::spawn(move || {
            let (tcp, _) = tls_listener.accept().unwrap();
            let mut tls_srv = tls::accept(&server_cfg, tcp).unwrap();
            pump(&mut tls_srv, &mut backend_side, b"pre:", b"").unwrap();
        });

        let backend_thread = thread::spawn(move || {
            let mut buf = [0u8; 9];
            backend_peer.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"pre:hello");
            backend_peer.write_all(b"world!").unwrap();
            backend_peer.shutdown(Shutdown::Write).unwrap();
        });

        let mut client =
            tls::connect_for_test(&tls_addr.to_string(), "127.0.0.1", &issued).unwrap();
        client.write_all(b"hello").unwrap();
        client.flush().unwrap();
        client.send_close_notify();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, b"world!");

        backend_thread.join().unwrap();
        server_thread.join().unwrap();
    }
}
