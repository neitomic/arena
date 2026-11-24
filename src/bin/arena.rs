use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::exit;

use arena::build;
use arena::http_codec::{self, Incoming};
use arena::protocol;
use arena::MAX_CHUNK;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut sock = PathBuf::from("/run/arena/api.sock");
    if args.first().map(String::as_str) == Some("--sock") {
        sock = match args.get(1) {
            Some(path) => PathBuf::from(path),
            None => {
                eprintln!("arena: --sock needs a path");
                exit(2);
            }
        };
        args.drain(0..2);
    }
    let Some(cmd) = args.first().cloned() else {
        usage();
        exit(2);
    };
    let rest = &args[1..];
    let code = match cmd.as_str() {
        "create" => create(&sock, rest),
        "exec" => exec(&sock, rest),
        "write" => write_cmd(&sock, rest),
        "read" => read_cmd(&sock, rest),
        "forward" => forward(&sock, rest),
        "destroy" => destroy(&sock, rest),
        "registry" => registry(rest),
        _ => {
            usage();
            2
        }
    };
    exit(code);
}

fn usage() {
    eprintln!(
        "\
usage:
  arena [--sock PATH] create --template NAME [--version V] [--mem MIB] [--vcpu N] [--ttl SEC]
  arena [--sock PATH] exec ID [--cwd PATH] [--timeout SEC] -- CMD...
  arena [--sock PATH] write ID GUEST_PATH LOCAL_FILE
  arena [--sock PATH] read ID GUEST_PATH
  arena [--sock PATH] forward ID GUEST_PORT
  arena [--sock PATH] destroy ID
  arena registry allow REPO [--state-dir DIR]"
    );
}

fn create(sock: &Path, args: &[String]) -> i32 {
    let template = match flag(args, "--template") {
        Some(name) => name,
        None => {
            eprintln!("arena: create requires --template");
            return 2;
        }
    };
    let mut body = serde_json::json!({ "template": template });
    if let Some(version) = flag(args, "--version") {
        body["template_version"] = serde_json::Value::String(version);
    }
    if let Some(mem) = flag(args, "--mem") {
        body["mem_mib"] = serde_json::json!(mem.parse::<u32>().unwrap_or(0));
    }
    if let Some(vcpu) = flag(args, "--vcpu") {
        body["vcpu"] = serde_json::json!(vcpu.parse::<u32>().unwrap_or(0));
    }
    if let Some(ttl) = flag(args, "--ttl") {
        body["ttl_s"] = serde_json::json!(ttl.parse::<u64>().unwrap_or(0));
    }
    let bytes = body.to_string();
    let resp = exchange(sock, "POST", "/v1/sandboxes", &[], bytes.as_bytes());
    finish_json(resp)
}

fn exec(sock: &Path, args: &[String]) -> i32 {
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
        sock,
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

fn write_cmd(sock: &Path, args: &[String]) -> i32 {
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
        let resp = exchange(sock, "PUT", &target, &headers, &buf);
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

fn read_cmd(sock: &Path, args: &[String]) -> i32 {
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
        let resp = exchange(sock, "GET", &target, &[], b"");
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

fn forward(sock: &Path, args: &[String]) -> i32 {
    let Some(id) = args.first() else {
        return 2;
    };
    let Some(port) = args.get(1).and_then(|raw| raw.parse::<u16>().ok()) else {
        eprintln!("arena: forward requires a guest port");
        return 2;
    };
    let body = serde_json::json!({"guest_port": port}).to_string();
    let resp = exchange(
        sock,
        "POST",
        &format!("/v1/sandboxes/{id}/forward"),
        &[],
        body.as_bytes(),
    );
    finish_json(resp)
}

fn destroy(sock: &Path, args: &[String]) -> i32 {
    let Some(id) = args.first() else {
        return 2;
    };
    let resp = exchange(sock, "DELETE", &format!("/v1/sandboxes/{id}"), &[], b"");
    finish_json(resp)
}

fn registry(args: &[String]) -> i32 {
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

fn exchange(
    sock: &Path,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Incoming {
    let mut stream = match UnixStream::connect(sock) {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("arena: {sock:?}: {err}");
            exit(1);
        }
    };
    let _ = write!(stream, "{method} {target} HTTP/1.1\r\nHost: arenad\r\n");
    for (key, value) in headers {
        let _ = write!(stream, "{key}: {value}\r\n");
    }
    let _ = write!(stream, "Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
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
