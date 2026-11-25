use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

use crate::config::Config;
use crate::error::ApiError;

macro_rules! finish_handshake {
    ($conn:expr, $tcp:expr) => {{
        let mut tcp = $tcp;
        let read_timeout = tcp.read_timeout()?;
        let write_timeout = tcp.write_timeout()?;
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        tcp.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
        let mut conn = $conn;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        tcp.set_read_timeout(read_timeout)?;
        tcp.set_write_timeout(write_timeout)?;
        StreamOwned::new(conn, tcp)
    }};
}

/// TCP listener material. The handshake requires a client certificate
/// signed by `tls.client_ca`, which is what stands in for the Unix socket's
/// peer credentials.
#[derive(Clone)]
pub struct PreparedTcp {
    pub listen: String,
    config: Arc<ServerConfig>,
}

impl std::fmt::Debug for PreparedTcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedTcp")
            .field("listen", &self.listen)
            .finish_non_exhaustive()
    }
}

pub struct ServerStream {
    inner: StreamOwned<ServerConnection, TcpStream>,
}

pub struct ClientStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
}

struct Issued {
    ca_cert_pem: String,
    ca_key_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
}

pub fn prepare(config: &Config) -> Result<Option<PreparedTcp>, ApiError> {
    let Some(listen) = config
        .tcp
        .listen
        .as_deref()
        .map(str::trim)
        .filter(|addr| !addr.is_empty())
    else {
        return Ok(None);
    };
    let cert = required(config.tls.cert.as_ref(), "tls.cert")?;
    let key = required(config.tls.key.as_ref(), "tls.key")?;
    let client_ca = required(config.tls.client_ca.as_ref(), "tls.client_ca")?;
    let server = server_config(cert, key, client_ca)?;
    Ok(Some(PreparedTcp {
        listen: listen.to_string(),
        config: server,
    }))
}

pub fn accept(prepared: &PreparedTcp, tcp: TcpStream) -> io::Result<ServerStream> {
    let conn = ServerConnection::new(Arc::clone(&prepared.config))
        .map_err(|err| io::Error::other(err.to_string()))?;
    Ok(ServerStream {
        inner: finish_handshake!(conn, tcp),
    })
}

pub fn connect_client(
    addr: &str,
    name: &str,
    ca: &Path,
    cert: &Path,
    key: &Path,
) -> io::Result<ClientStream> {
    let ca_pem = fs::read_to_string(ca)?;
    let cert_pem = fs::read_to_string(cert)?;
    let key_pem = fs::read_to_string(key)?;
    let config = client_config_pem(&ca_pem, &cert_pem, &key_pem)
        .map_err(|err| io::Error::other(err.to_string()))?;
    connect_with(addr, name, config)
}

pub fn init(dir: &Path, sans: &[String]) -> Result<String, String> {
    if sans.is_empty() {
        return Err("tls init needs at least one --san".into());
    }
    fs::create_dir_all(dir).map_err(|err| err.to_string())?;
    let issued = issue(sans)?;
    write_new(&dir.join("ca.crt"), &issued.ca_cert_pem, 0o644)?;
    write_new(&dir.join("ca.key"), &issued.ca_key_pem, 0o600)?;
    write_new(&dir.join("server.crt"), &issued.server_cert_pem, 0o644)?;
    write_new(&dir.join("server.key"), &issued.server_key_pem, 0o600)?;
    write_new(&dir.join("client.crt"), &issued.client_cert_pem, 0o644)?;
    write_new(&dir.join("client.key"), &issued.client_key_pem, 0o600)?;
    let host = &sans[0];
    let dir = dir.display();
    Ok(format!(
        "\
wrote {dir}/ca.crt
wrote {dir}/ca.key
wrote {dir}/server.crt
wrote {dir}/server.key
wrote {dir}/client.crt
wrote {dir}/client.key

Keep ca.key where you issue certificates. Copy server.crt, server.key, and ca.crt to the host.

[tcp]
listen = \"0.0.0.0:7443\"

[tls]
cert = \"{dir}/server.crt\"
key = \"{dir}/server.key\"
client_ca = \"{dir}/ca.crt\"

arena --host {host}:7443 --tls-ca {dir}/ca.crt --tls-cert {dir}/client.crt --tls-key {dir}/client.key"
    ))
}

fn required<'a>(path: Option<&'a PathBuf>, name: &str) -> Result<&'a Path, ApiError> {
    path.map(PathBuf::as_path)
        .ok_or_else(|| ApiError::bad_request(format!("tcp.listen requires {name}")))
}

fn server_config(cert: &Path, key: &Path, client_ca: &Path) -> Result<Arc<ServerConfig>, ApiError> {
    let cert_pem = read_pem(cert)?;
    let key_pem = read_pem(key)?;
    let ca_pem = read_pem(client_ca)?;
    server_config_pem(&cert_pem, &key_pem, &ca_pem)
}

fn server_config_pem(
    cert_pem: &str,
    key_pem: &str,
    client_ca_pem: &str,
) -> Result<Arc<ServerConfig>, ApiError> {
    install_provider();
    let mut roots = RootCertStore::empty();
    for ca in certs_from_pem(client_ca_pem)? {
        roots
            .add(ca)
            .map_err(|err| ApiError::bad_request(format!("tls.client_ca: {err}")))?;
    }
    if roots.is_empty() {
        return Err(ApiError::bad_request("tls.client_ca has no certificates"));
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|err| ApiError::bad_request(format!("client verifier: {err}")))?;
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs_from_pem(cert_pem)?, key_from_pem(key_pem)?)
        .map_err(|err| ApiError::bad_request(format!("tls server identity: {err}")))?;
    Ok(Arc::new(config))
}

fn client_config_pem(
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<ClientConfig>, ApiError> {
    install_provider();
    let mut roots = RootCertStore::empty();
    for ca in certs_from_pem(ca_pem)? {
        roots
            .add(ca)
            .map_err(|err| ApiError::bad_request(format!("tls ca: {err}")))?;
    }
    if roots.is_empty() {
        return Err(ApiError::bad_request("tls ca has no certificates"));
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs_from_pem(cert_pem)?, key_from_pem(key_pem)?)
        .map_err(|err| ApiError::bad_request(format!("tls client identity: {err}")))?;
    Ok(Arc::new(config))
}

fn connect_with(addr: &str, name: &str, config: Arc<ClientConfig>) -> io::Result<ClientStream> {
    let tcp = TcpStream::connect(addr)?;
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, format!("tls name: {err}")))?;
    let conn = ClientConnection::new(config, server_name)
        .map_err(|err| io::Error::other(err.to_string()))?;
    Ok(ClientStream {
        inner: finish_handshake!(conn, tcp),
    })
}

fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn read_pem(path: &Path) -> Result<String, ApiError> {
    fs::read_to_string(path)
        .map_err(|err| ApiError::bad_request(format!("reading {}: {err}", path.display())))
}

fn certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, ApiError> {
    let mut reader = BufReader::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| ApiError::bad_request(format!("certificate pem: {err}")))?;
    if certs.is_empty() {
        return Err(ApiError::bad_request("certificate pem is empty"));
    }
    Ok(certs)
}

fn key_from_pem(pem: &str) -> Result<PrivateKeyDer<'static>, ApiError> {
    let mut reader = BufReader::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|err| ApiError::bad_request(format!("private key pem: {err}")))?
        .ok_or_else(|| ApiError::bad_request("private key pem is empty"))
}

fn issue(sans: &[String]) -> Result<Issued, String> {
    let ca_key = rcgen::KeyPair::generate().map_err(|err| err.to_string())?;
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "arena-ca");
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|err| err.to_string())?;

    let (server_cert, server_key) = end_entity(
        sans,
        "arenad",
        &[rcgen::ExtendedKeyUsagePurpose::ServerAuth],
        &ca_cert,
        &ca_key,
    )?;
    let (client_cert, client_key) = end_entity(
        &["arena-client".into()],
        "arena-client",
        &[rcgen::ExtendedKeyUsagePurpose::ClientAuth],
        &ca_cert,
        &ca_key,
    )?;
    Ok(Issued {
        ca_cert_pem: ca_cert.pem(),
        ca_key_pem: ca_key.serialize_pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
    })
}

fn end_entity(
    sans: &[String],
    common_name: &str,
    eku: &[rcgen::ExtendedKeyUsagePurpose],
    ca_cert: &rcgen::Certificate,
    ca_key: &rcgen::KeyPair,
) -> Result<(rcgen::Certificate, rcgen::KeyPair), String> {
    let mut params = rcgen::CertificateParams::default();
    for san in sans {
        if let Ok(ip) = san.parse::<IpAddr>() {
            params.subject_alt_names.push(rcgen::SanType::IpAddress(ip));
        } else {
            let dns = san
                .as_str()
                .try_into()
                .map_err(|_| format!("bad dns name {san}"))?;
            params.subject_alt_names.push(rcgen::SanType::DnsName(dns));
        }
    }
    if params.subject_alt_names.is_empty() {
        return Err("certificate needs a subject alternative name".into());
    }
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = eku.to_vec();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let key = rcgen::KeyPair::generate().map_err(|err| err.to_string())?;
    let cert = params
        .signed_by(&key, ca_cert, ca_key)
        .map_err(|err| err.to_string())?;
    Ok((cert, key))
}

fn write_new(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|err| format!("writing {}: {err}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|err| format!("writing {}: {err}", path.display()))?;
    Ok(())
}

macro_rules! io_wrap {
    ($ty:ty) => {
        impl $ty {
            pub fn raw_fd(&self) -> std::os::unix::io::RawFd {
                std::os::unix::io::AsRawFd::as_raw_fd(&self.inner.sock)
            }

            pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
                self.inner.sock.set_nonblocking(nonblocking)
            }

            pub fn set_timeouts(
                &self,
                read: Option<std::time::Duration>,
                write: Option<std::time::Duration>,
            ) -> io::Result<()> {
                self.inner.sock.set_read_timeout(read)?;
                self.inner.sock.set_write_timeout(write)
            }

            pub fn wants_write(&self) -> bool {
                self.inner.conn.wants_write()
            }

            pub fn send_close_notify(&mut self) {
                self.inner.conn.send_close_notify();
                let _ = self.inner.flush();
                let _ = self.inner.sock.shutdown(std::net::Shutdown::Write);
            }
        }

        impl Read for $ty {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read(buf)
            }
        }

        impl Write for $ty {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.inner.write(buf)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.inner.flush()
            }
        }
    };
}

io_wrap!(ServerStream);
io_wrap!(ClientStream);

#[cfg(test)]
#[derive(Clone)]
pub struct TestPems {
    pub ca_cert_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

#[cfg(test)]
pub fn issue_for_test(sans: &[String]) -> Result<TestPems, String> {
    let issued = issue(sans)?;
    Ok(TestPems {
        ca_cert_pem: issued.ca_cert_pem,
        server_cert_pem: issued.server_cert_pem,
        server_key_pem: issued.server_key_pem,
        client_cert_pem: issued.client_cert_pem,
        client_key_pem: issued.client_key_pem,
    })
}

#[cfg(test)]
pub fn server_for_test(issued: &TestPems) -> Result<PreparedTcp, ApiError> {
    let config = server_config_pem(
        &issued.server_cert_pem,
        &issued.server_key_pem,
        &issued.ca_cert_pem,
    )?;
    Ok(PreparedTcp {
        listen: "127.0.0.1:0".into(),
        config,
    })
}

#[cfg(test)]
pub fn connect_for_test(addr: &str, name: &str, issued: &TestPems) -> io::Result<ClientStream> {
    let config = client_config_pem(
        &issued.ca_cert_pem,
        &issued.client_cert_pem,
        &issued.client_key_pem,
    )
    .map_err(|err| io::Error::other(err.to_string()))?;
    connect_with(addr, name, config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn listen_without_identity_is_refused() {
        let mut config = Config::default();
        config.tcp.listen = Some("127.0.0.1:7443".into());
        let err = prepare(&config).unwrap_err();
        assert_eq!(err.code, "bad_request");
        assert!(err.message.contains("tls.cert"), "{}", err.message);
    }

    #[test]
    fn mtls_accepts_our_client_and_rejects_a_stranger() {
        let good = issue(&["127.0.0.1".into()]).unwrap();
        let other = issue(&["127.0.0.1".into()]).unwrap();
        let server = server_config_pem(
            &good.server_cert_pem,
            &good.server_key_pem,
            &good.ca_cert_pem,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_thread = Arc::clone(&accepted);
        let server_thread = thread::spawn(move || {
            listener.set_nonblocking(false).unwrap();
            for _ in 0..2 {
                let (tcp, _) = listener.accept().unwrap();
                let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let prepared = PreparedTcp {
                    listen: addr.to_string(),
                    config: Arc::clone(&server),
                };
                let mut stream = match accept(&prepared, tcp) {
                    Ok(stream) => stream,
                    Err(_) => continue,
                };
                let mut buf = [0u8; 4];
                if stream.read_exact(&mut buf).is_ok() && &buf == b"ping" {
                    accepted_thread.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = stream.write_all(b"pong");
                    let _ = stream.flush();
                }
            }
        });

        let ok = client_config_pem(
            &good.ca_cert_pem,
            &good.client_cert_pem,
            &good.client_key_pem,
        )
        .unwrap();
        let mut client = connect_with(&addr.to_string(), "127.0.0.1", ok).unwrap();
        client.write_all(b"ping").unwrap();
        client.flush().unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
        drop(client);

        let stranger = client_config_pem(
            &good.ca_cert_pem,
            &other.client_cert_pem,
            &other.client_key_pem,
        )
        .unwrap();
        let mut buf = [0u8; 4];
        let rejected = match connect_with(&addr.to_string(), "127.0.0.1", stranger) {
            Err(_) => true,
            Ok(mut stream) => {
                stream.write_all(b"ping").is_err()
                    || stream.flush().is_err()
                    || stream.read(&mut buf).is_err()
            }
        };
        assert!(rejected, "a certificate from another ca was accepted");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
        let _ = server_thread.join();
    }
}
