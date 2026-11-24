use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::exit;

use arena::MAX_CHUNK;
#[cfg(target_os = "linux")]
use arena::build;
use arena::http_codec::{self, Incoming};
use arena::protocol;
use arena::tls;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (endpoint, args) = match parse_global(&args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("arena: {err}");
            exit(2);
        }
    };
    let Some(cmd) = args.first().cloned() else {
        usage();
        exit(2);
    };
    let rest = &args[1..];
    let code = match cmd.as_str() {
        "create" => create(&endpoint, rest),
        "image" => image_cmd(&endpoint, rest),
        "exec" => exec(&endpoint, rest),
        "write" => write_cmd(&endpoint, rest),
        "read" => read_cmd(&endpoint, rest),
        "forward" => forward(&endpoint, rest),
        "destroy" => destroy(&endpoint, rest),
        "registry" => registry(rest),
        "tls" => tls_cmd(rest),
        _ => {
            usage();
            2
        }
    };
    exit(code);
}

enum Endpoint {
    Unix(PathBuf),
    Tls {
        addr: String,
        name: String,
        ca: PathBuf,
        cert: PathBuf,
        key: PathBuf,
    },
}

fn parse_global(args: &[String]) -> Result<(Endpoint, Vec<String>), String> {
    let mut sock = None;
    let mut host = None;
    let mut name = None;
    let mut ca = None;
    let mut cert = None;
    let mut key = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !arg.starts_with("--") {
            break;
        }
        let Some(value) = args.get(i + 1) else {
            return Err(format!("{arg} needs a value"));
        };
        match arg {
            "--sock" => sock = Some(PathBuf::from(value)),
            "--host" => host = Some(value.clone()),
            "--tls-name" => name = Some(value.clone()),
            "--tls-ca" => ca = Some(PathBuf::from(value)),
            "--tls-cert" => cert = Some(PathBuf::from(value)),
            "--tls-key" => key = Some(PathBuf::from(value)),
            other => return Err(format!("unknown argument {other}")),
        }
        i += 2;
    }
    let rest = args[i..].to_vec();
    if sock.is_some() && host.is_some() {
        return Err("pass either --sock or --host".into());
    }
    if let Some(host) = host {
        let name = name.unwrap_or(server_name_from_host(&host)?);
        let ca = ca.ok_or("--host requires --tls-ca")?;
        let cert = cert.ok_or("--host requires --tls-cert")?;
        let key = key.ok_or("--host requires --tls-key")?;
        return Ok((
            Endpoint::Tls {
                addr: host,
                name,
                ca,
                cert,
                key,
            },
            rest,
        ));
    }
    if name.is_some() || ca.is_some() || cert.is_some() || key.is_some() {
        return Err("--tls-ca, --tls-cert, --tls-key, and --tls-name require --host".into());
    }
    Ok((
        Endpoint::Unix(sock.unwrap_or_else(|| PathBuf::from("/run/arena/api.sock"))),
        rest,
    ))
}

fn server_name_from_host(host: &str) -> Result<String, String> {
    if let Some(rest) = host.strip_prefix('[') {
        let (name, port) = rest.split_once("]:").ok_or("--host expects [ipv6]:port")?;
        if name.is_empty() || port.is_empty() {
            return Err("--host expects [ipv6]:port".into());
        }
        return Ok(name.to_string());
    }
    let (name, port) = host.rsplit_once(':').ok_or("--host expects host:port")?;
    if name.is_empty() || port.is_empty() {
        return Err("--host expects host:port".into());
    }
    Ok(name.to_string())
}

fn usage() {
    eprintln!(
        "\
usage:
  arena [--sock PATH] create --template NAME [--version V] [--mem MIB] [--vcpu N] [--ttl SEC]
  arena [--sock PATH] create --image NAME[:TAG] [--mem MIB] [--vcpu N] [--ttl SEC]
  arena [--sock PATH] image build NAME[:TAG] --from TEMPLATE@VERSION [--context DIR]
  arena --host HOST:PORT --tls-ca CA --tls-cert CERT --tls-key KEY [--tls-name NAME] create ...
  arena [--sock PATH] exec ID [--cwd PATH] [--timeout SEC] -- CMD...
  arena [--sock PATH] write ID GUEST_PATH LOCAL_FILE
  arena [--sock PATH] read ID GUEST_PATH
  arena [--sock PATH] forward ID GUEST_PORT
  arena [--sock PATH] destroy ID
  arena registry allow REPO [--state-dir DIR]
  arena tls init --dir DIR --san HOST [--san HOST]"
    );
}

fn tls_cmd(args: &[String]) -> i32 {
    if args.first().map(String::as_str) != Some("init") {
        usage();
        return 2;
    }
    let mut dir = None;
    let mut sans = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = match args.get(i) {
                    Some(value) => Some(value.clone()),
                    None => {
                        eprintln!("arena: --dir needs a value");
                        return 2;
                    }
                };
            }
            "--san" => {
                i += 1;
                match args.get(i) {
                    Some(value) => sans.push(value.clone()),
                    None => {
                        eprintln!("arena: --san needs a value");
                        return 2;
                    }
                };
            }
            other => {
                eprintln!("arena: unknown argument {other}");
                return 2;
            }
        }
        i += 1;
    }
    let Some(dir) = dir else {
        eprintln!("arena: tls init requires --dir");
        return 2;
    };
    if sans.is_empty() {
        eprintln!("arena: tls init requires --san");
        return 2;
    }
    match tls::init(Path::new(&dir), &sans) {
        Ok(note) => {
            println!("{note}");
            0
        }
        Err(err) => {
            eprintln!("arena: {err}");
            1
        }
    }
}

fn image_cmd(endpoint: &Endpoint, args: &[String]) -> i32 {
    if args.first().map(String::as_str) != Some("build") {
        usage();
        return 2;
    }
    image_build(endpoint, &args[1..])
}

fn image_build(endpoint: &Endpoint, args: &[String]) -> i32 {
    let Some(name) = args.first() else {
        eprintln!("arena: image build requires NAME[:TAG]");
        return 2;
    };
    let reference = match arena::image::parse_ref(name) {
        Ok(reference) => reference,
        Err(err) => {
            eprintln!("arena: {err}");
            return 2;
        }
    };
    let Some(parent) = flag(args, "--from") else {
        eprintln!("arena: image build requires --from TEMPLATE@VERSION");
        return 2;
    };
    if !parent.contains('@') || parent.starts_with('@') || parent.ends_with('@') {
        eprintln!("arena: --from must be TEMPLATE@VERSION");
        return 2;
    }
    let context = flag(args, "--context").unwrap_or_else(|| ".".into());
    let archive = match arena::image::pack_dir(Path::new(&context)) {
        Ok(archive) => archive,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    let body = arena::image::encode_request(&reference, &parent, &archive);
    let resp = exchange(endpoint, "POST", "/v1/images", &[], &body);
    finish_json(resp)
}

fn create(endpoint: &Endpoint, args: &[String]) -> i32 {
    let template = flag(args, "--template");
    let image = flag(args, "--image");
    let mut body = serde_json::Map::new();
    match (template, image) {
        (Some(_), Some(_)) => {
            eprintln!("arena: create accepts --template or --image, not both");
            return 2;
        }
        (None, None) => {
            eprintln!("arena: create requires --template or --image");
            return 2;
        }
        (Some(template), None) => {
            body.insert("template".into(), serde_json::Value::String(template));
            if let Some(version) = flag(args, "--version") {
                body.insert(
                    "template_version".into(),
                    serde_json::Value::String(version),
                );
            }
        }
        (None, Some(image)) => {
            if flag(args, "--version").is_some() {
                eprintln!("arena: --version is for --template");
                return 2;
            }
            body.insert("image".into(), serde_json::Value::String(image));
        }
    }
    if let Some(mem) = flag(args, "--mem") {
        body.insert(
            "mem_mib".into(),
            serde_json::json!(mem.parse::<u32>().unwrap_or(0)),
        );
    }
    if let Some(vcpu) = flag(args, "--vcpu") {
        body.insert(
            "vcpu".into(),
            serde_json::json!(vcpu.parse::<u32>().unwrap_or(0)),
        );
    }
    if let Some(ttl) = flag(args, "--ttl") {
        body.insert(
            "ttl_s".into(),
            serde_json::json!(ttl.parse::<u64>().unwrap_or(0)),
        );
    }
    let bytes = serde_json::Value::Object(body).to_string();
    let resp = exchange(endpoint, "POST", "/v1/sandboxes", &[], bytes.as_bytes());
    finish_json(resp)
}

fn exec(endpoint: &Endpoint, args: &[String]) -> i32 {
    let Some(id) = args.first() else {
        eprintln!("arena: exec requires a sandbox id");
        return 2;
    };
    let (flags, cmd) = split_command(&args[1..]);
    if cmd.is_empty() {
        eprintln!("arena: exec requires a command after --");
        return 2;
    }
    let cwd = flag(flags, "--cwd").unwrap_or_else(|| "/work".into());
    let timeout = flag(flags, "--timeout")
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(60u64);
    let body = serde_json::json!({
        "cmd": cmd,
        "cwd": cwd,
        "timeout_s": timeout,
    })
    .to_string();
    let resp = exchange(
        endpoint,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        &[],
        body.as_bytes(),
    );
    if resp.status != 200 {
        eprintln!("{}", String::from_utf8_lossy(&resp.body));
        return 1;
    }
    let text = String::from_utf8_lossy(&resp.body);
    let mut code = 0;
    for line in text.lines() {
        println!("{line}");
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value["error"]["code"] == "disk_quota" {
            code = 1;
        }
        if let Some(exit_code) = value.get("exit_code").and_then(|v| v.as_i64()) {
            code = exit_code as i32;
        }
    }
    code
}

fn write_cmd(endpoint: &Endpoint, args: &[String]) -> i32 {
    let Some(id) = args.first() else {
        return 2;
    };
    let Some(guest_path) = args.get(1) else {
        return 2;
    };
    let Some(local) = args.get(2) else {
        return 2;
    };
    let mut file = match fs::File::open(local) {
        Ok(file) => file,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    let mut offset = 0u64;
    loop {
        let mut buf = vec![0; MAX_CHUNK as usize];
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                eprintln!("arena: {err}");
                return 1;
            }
        };
        buf.truncate(n);
        let sha = protocol::sha256_hex(&buf);
        let target = format!(
            "/v1/sandboxes/{id}/files?path={}",
            percent_encode(guest_path)
        );
        let headers = [
            ("X-File-Sha256".to_string(), sha),
            ("X-File-Mode".to_string(), "0644".into()),
            ("X-File-Offset".to_string(), offset.to_string()),
        ];
        let resp = exchange(endpoint, "PUT", &target, &headers, &buf);
        if resp.status != 200 {
            eprintln!("{}", String::from_utf8_lossy(&resp.body));
            return 1;
        }
        offset += n as u64;
        if (n as u64) < MAX_CHUNK {
            break;
        }
    }
    println!("{{\"path\":\"{guest_path}\",\"wrote\":{offset}}}");
    0
}

fn read_cmd(endpoint: &Endpoint, args: &[String]) -> i32 {
    let Some(id) = args.first() else {
        return 2;
    };
    let Some(guest_path) = args.get(1) else {
        return 2;
    };
    let mut offset = 0u64;
    let stdout = io::stdout();
    let mut out = stdout.lock();
    loop {
        let target = format!(
            "/v1/sandboxes/{id}/files?path={}&offset={offset}",
            percent_encode(guest_path)
        );
        let resp = exchange(endpoint, "GET", &target, &[], b"");
        if resp.status != 200 {
            eprintln!("{}", String::from_utf8_lossy(&resp.body));
            return 1;
        }
        if out.write_all(&resp.body).is_err() {
            return 1;
        }
        let size = resp
            .header("x-file-size")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(resp.body.len() as u64);
        let eof = resp.header("x-file-eof") == Some("true");
        offset += size;
        if eof {
            break;
        }
    }
    0
}

fn forward(endpoint: &Endpoint, args: &[String]) -> i32 {
    let Some(id) = args.first() else {
        return 2;
    };
    let Some(port) = args.get(1).and_then(|raw| raw.parse::<u16>().ok()) else {
        eprintln!("arena: forward requires a guest port");
        return 2;
    };
    let body = serde_json::json!({"guest_port": port}).to_string();
    let resp = exchange(
        endpoint,
        "POST",
        &format!("/v1/sandboxes/{id}/forward"),
        &[],
        body.as_bytes(),
    );
    finish_json(resp)
}

fn destroy(endpoint: &Endpoint, args: &[String]) -> i32 {
    let Some(id) = args.first() else {
        return 2;
    };
    let resp = exchange(endpoint, "DELETE", &format!("/v1/sandboxes/{id}"), &[], b"");
    finish_json(resp)
}

fn registry(args: &[String]) -> i32 {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        eprintln!("arena: registry allow edits the host allowlist; run it on the host");
        return 1;
    }
    #[cfg(target_os = "linux")]
    {
        if args.first().map(String::as_str) != Some("allow") {
            usage();
            return 2;
        }
        let Some(repo) = args.get(1) else {
            eprintln!("arena: registry allow requires a repository");
            return 2;
        };
        let state = flag(args, "--state-dir").unwrap_or_else(|| "/var/lib/arena".into());
        let path = PathBuf::from(state).join("registry/allowlist");
        if let Err(err) = build::append_allowlist(&path, &[repo.clone()]) {
            eprintln!("arena: {err}");
            return 1;
        }
        println!("{repo}");
        0
    }
}

fn finish_json(resp: Incoming) -> i32 {
    let text = String::from_utf8_lossy(&resp.body);
    if (200..300).contains(&resp.status) {
        println!("{text}");
        0
    } else {
        eprintln!("{text}");
        1
    }
}

enum Conn {
    Unix(UnixStream),
    Tls(tls::ClientStream),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Unix(stream) => stream.read(buf),
            Conn::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Unix(stream) => stream.write(buf),
            Conn::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Unix(stream) => stream.flush(),
            Conn::Tls(stream) => stream.flush(),
        }
    }
}

fn connect(endpoint: &Endpoint) -> io::Result<Conn> {
    match endpoint {
        Endpoint::Unix(path) => Ok(Conn::Unix(UnixStream::connect(path)?)),
        Endpoint::Tls {
            addr,
            name,
            ca,
            cert,
            key,
        } => Ok(Conn::Tls(tls::connect_client(addr, name, ca, cert, key)?)),
    }
}

fn exchange(
    endpoint: &Endpoint,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Incoming {
    let mut stream = match connect(endpoint) {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("arena: {}: {err}", endpoint_label(endpoint));
            exit(1);
        }
    };
    let _ = write!(stream, "{method} {target} HTTP/1.1\r\nHost: arenad\r\n");
    for (key, value) in headers {
        let _ = write!(stream, "{key}: {value}\r\n");
    }
    let _ = write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(body);
    let _ = stream.flush();
    match http_codec::read_response(&mut BufReader::new(stream)) {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: response: {err}");
            exit(1);
        }
    }
}

fn endpoint_label(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::Unix(path) => path.display().to_string(),
        Endpoint::Tls { addr, .. } => addr.clone(),
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

fn split_command(args: &[String]) -> (&[String], Vec<String>) {
    if let Some(idx) = args.iter().position(|arg| arg == "--") {
        (&args[..idx], args[idx + 1..].to_vec())
    } else {
        let mut flags_end = 0;
        while flags_end < args.len() && args[flags_end].starts_with("--") {
            flags_end += 2;
        }
        flags_end = flags_end.min(args.len());
        (&args[..flags_end], args[flags_end..].to_vec())
    }
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}
