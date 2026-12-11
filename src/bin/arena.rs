use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::io::RawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::thread;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use arena::MAX_CHUNK;
#[cfg(target_os = "linux")]
use arena::build;
use arena::config::{self, ClientConfig, ClientEndpoint, ClientFlags};
use arena::http_codec::{self, Incoming};
use arena::present::{self, Row};
use arena::protocol;
use arena::tls;
use arena::tunnel::{self, TunnelStream};

struct Ui {
    json: bool,
}

type Endpoint = ClientEndpoint;

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (json, args) = pull_json(&raw);
    if matches!(
        args.first().map(String::as_str),
        Some("-h" | "--help" | "help")
    ) {
        print_usage(&mut io::stdout());
        exit(0);
    }
    let ui = Ui { json };
    let (endpoint, config_path, args) = match parse_global(&args) {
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
    if cmd == "help"
        || cmd == "-h"
        || cmd == "--help"
        || matches!(rest.first().map(String::as_str), Some("-h" | "--help"))
    {
        print_usage(&mut io::stdout());
        exit(0);
    }
    let code = match cmd.as_str() {
        "create" => create(&endpoint, &ui, rest),
        "templates" => templates_list(&endpoint, &ui),
        "template" => template_cmd(&endpoint, &ui, rest),
        "images" => images_list(&endpoint, &ui),
        "image" => image_cmd(&endpoint, &ui, rest),
        "exec" => exec(&endpoint, &ui, rest),
        "write" => write_cmd(&endpoint, &ui, rest),
        "read" => read_cmd(&endpoint, &ui, rest),
        "forward" => forward(&endpoint, &ui, rest),
        "extend" => extend_cmd(&endpoint, &ui, rest),
        "destroy" => destroy(&endpoint, &ui, rest),
        "ps" | "list" => ps(&endpoint, &ui),
        "shell" => shell(&endpoint, &ui, rest),
        "ctx" => ctx(&ui, config_path.as_deref(), rest),
        "skill" => skill_cmd(rest),
        "registry" => registry(&endpoint, &ui, rest),
        "tls" => tls_cmd(rest),
        _ => {
            usage();
            2
        }
    };
    exit(code);
}

fn pull_json(args: &[String]) -> (bool, Vec<String>) {
    let mut json = false;
    let mut out = Vec::new();
    let mut passthrough = false;
    for arg in args {
        if !passthrough && arg == "--" {
            passthrough = true;
            out.push(arg.clone());
            continue;
        }
        if !passthrough && arg == "--json" {
            json = true;
            continue;
        }
        out.push(arg.clone());
    }
    (json, out)
}

fn parse_global(args: &[String]) -> Result<(Endpoint, Option<PathBuf>, Vec<String>), String> {
    let mut flags = ClientFlags::default();
    let mut config = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok((
                Endpoint::Unix(PathBuf::from("/run/arena/api.sock")),
                config,
                vec!["help".into()],
            ));
        }
        if !arg.starts_with("--") {
            break;
        }
        let Some(value) = args.get(i + 1) else {
            return Err(format!("{arg} needs a value"));
        };
        match arg {
            "--config" => config = Some(PathBuf::from(value)),
            "--sock" => flags.sock = Some(PathBuf::from(value)),
            "--host" => flags.host = Some(value.clone()),
            "--tls-name" => flags.name = Some(value.clone()),
            "--tls-ca" => flags.ca = Some(value.clone()),
            "--tls-cert" => flags.cert = Some(value.clone()),
            "--tls-key" => flags.key = Some(value.clone()),
            other => return Err(format!("unknown argument {other}")),
        }
        i += 2;
    }
    let rest = args[i..].to_vec();
    let (destination, rest) = config::take_destination(&rest, COMMANDS);
    if let Some(destination) = destination {
        if flags.host.is_some() {
            return Err("pass the host name once, either before the command or with --host".into());
        }
        flags.host = Some(destination);
    }
    let local_registry = rest.first().map(String::as_str) == Some("registry")
        && rest.iter().any(|arg| arg == "--state-dir");
    if local_registry
        || matches!(
            rest.first().map(String::as_str),
            Some("ctx" | "skill" | "tls" | "help" | "-h" | "--help")
        )
        || matches!(rest.get(1).map(String::as_str), Some("-h" | "--help"))
    {
        return Ok((
            Endpoint::Unix(PathBuf::from("/run/arena/api.sock")),
            config,
            rest,
        ));
    }
    let loaded = match config::locate_client_config(config.as_deref())? {
        Some(path) => ClientConfig::load(&path)?,
        None => ClientConfig::default(),
    };
    if flags.host.is_none() && flags.sock.is_none() {
        let saved =
            config::arena_dir().and_then(|dir| config::read_context_name(&dir.join("current")));
        if let Some(name) = config::default_host(&loaded.contexts(), saved.as_deref()) {
            flags.host = Some(name);
        }
    }
    Ok((loaded.endpoint(&flags)?, config, rest))
}

const COMMANDS: &[&str] = &[
    "create",
    "ps",
    "list",
    "templates",
    "template",
    "images",
    "image",
    "shell",
    "exec",
    "write",
    "read",
    "forward",
    "extend",
    "destroy",
    "ctx",
    "skill",
    "registry",
    "tls",
    "help",
];

fn usage() {
    print_usage(&mut io::stderr());
}

fn print_usage(out: &mut impl Write) {
    let _ = writeln!(
        out,
        "\
usage:
  arena [FLAGS] [HOST] create --template NAME [--version V] [--name NAME] [--ttl DUR|--no-ttl] [--persist NAME:DIR]
  arena [FLAGS] [HOST] create --image NAME[:TAG] [--name NAME] [--ttl DUR|--no-ttl] [--persist NAME:DIR]
  arena [FLAGS] [HOST] ps
  arena [FLAGS] [HOST] templates
  arena [FLAGS] [HOST] images
  arena [FLAGS] [HOST] shell [NAME]
  arena [FLAGS] [HOST] exec NAME [--cwd PATH] [--timeout SEC] -- CMD...
  arena [FLAGS] [HOST] write NAME GUEST_PATH LOCAL_FILE
  arena [FLAGS] [HOST] read NAME GUEST_PATH
  arena [FLAGS] [HOST] forward NAME [LOCAL_PORT:]GUEST_PORT [--bind ADDR]
  arena [FLAGS] [HOST] extend NAME [--ttl] DUR | --no-ttl
  arena [FLAGS] [HOST] destroy NAME
  arena [FLAGS] [HOST] image ls|list
  arena [FLAGS] [HOST] image build NAME[:TAG] --from TEMPLATE@VERSION [--context DIR]
  arena [FLAGS] [HOST] registry list|ls
  arena [FLAGS] [HOST] registry allow REPO [REPO...] [--state-dir DIR]
  arena [FLAGS] [HOST] registry remove|rm REPO [REPO...] [--state-dir DIR]
  arena ctx [NAME]
  arena skill install [--target all|agents|antigravity|claude|codex|grok] [--dir DIR]
  arena skill uninstall [--target all|agents|antigravity|claude|codex|grok] [--dir DIR]
  arena skill show
  arena tls init --dir DIR --san HOST [--san HOST]
  arena --help | help

NAME is a sandbox name, the long id, or a unique prefix of either.
Output is text. --json prints the API JSON instead.
arena ctx NAME sets the default host, like kubectx. arena ctx - switches back.
shell is a terminal, so clear, top, and htop can use it. Ctrl-C goes to the guest.
forward binds on this machine and tunnels to the guest (127.0.0.1 and eth0) over mTLS.
--persist NAME:DIR attaches a persistent ext4 volume image at DIR. Repeat the flag for another directory.
DUR is seconds or a duration (e.g. 600, 30m, 24h, 7d, 1h30m), or 0/never (same as --no-ttl; requires host limits.allow_no_ttl = true).
With no HOST, arena uses that default, or the only host in ~/.arena/config.
  --config FILE   --host NAME|HOST:PORT   --sock PATH
  --tls-ca CA --tls-cert CERT --tls-key KEY [--tls-name NAME]
Host blocks use the same shape as ssh config. The first matching value wins."
    );
}

fn skill_cmd(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        usage();
        return 2;
    };
    let rest = &args[1..];
    match sub {
        "show" => {
            if !rest.is_empty() {
                eprintln!("arena: skill show takes no arguments");
                return 2;
            }
            print!("{}", arena::skill::SKILL_MD);
            0
        }
        "install" | "uninstall" => {
            let mut targets = Vec::new();
            let mut dirs = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--target" => {
                        i += 1;
                        let Some(raw) = rest.get(i) else {
                            eprintln!("arena: --target needs a value");
                            return 2;
                        };
                        match arena::skill::Target::parse(raw) {
                            Ok(parsed) => {
                                for target in parsed {
                                    if !targets.contains(&target) {
                                        targets.push(target);
                                    }
                                }
                            }
                            Err(err) => {
                                eprintln!("arena: {err}");
                                return 2;
                            }
                        }
                    }
                    "--dir" => {
                        i += 1;
                        let Some(raw) = rest.get(i) else {
                            eprintln!("arena: --dir needs a value");
                            return 2;
                        };
                        dirs.push(PathBuf::from(raw));
                    }
                    other => {
                        eprintln!("arena: unknown argument {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            let mut skill_dirs: Vec<PathBuf> = dirs
                .into_iter()
                .map(|dir| dir.join(arena::skill::SKILL_NAME))
                .collect();
            if targets.is_empty() && skill_dirs.is_empty() {
                let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
                    eprintln!("arena: HOME is not set; pass --dir DIR");
                    return 1;
                };
                for target in arena::skill::detect_targets(&home) {
                    skill_dirs.push(target.skill_dir(&home));
                }
            } else if !targets.is_empty() {
                let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
                    eprintln!("arena: HOME is not set; pass --dir DIR");
                    return 1;
                };
                for target in targets {
                    skill_dirs.push(target.skill_dir(&home));
                }
            }
            for dir in skill_dirs {
                if sub == "install" {
                    match arena::skill::install_to(&dir) {
                        Ok(path) => println!("installed {}", path.display()),
                        Err(err) => {
                            eprintln!("arena: installing {}: {err}", dir.display());
                            return 1;
                        }
                    }
                } else {
                    match arena::skill::uninstall_from(&dir) {
                        Ok(true) => println!("removed {}", dir.display()),
                        Ok(false) => println!("not installed: {}", dir.display()),
                        Err(err) => {
                            eprintln!("arena: removing {}: {err}", dir.display());
                            return 1;
                        }
                    }
                }
            }
            0
        }
        _ => {
            usage();
            2
        }
    }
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

fn template_cmd(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        None | Some("ls" | "list") => templates_list(endpoint, ui),
        _ => {
            usage();
            2
        }
    }
}

fn templates_list(endpoint: &Endpoint, ui: &Ui) -> i32 {
    let resp = match exchange(endpoint, "GET", "/v1/templates", &[], b"") {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return 1;
    }
    let raw = String::from_utf8_lossy(&resp.body);
    if ui.json {
        println!("{raw}");
        return 0;
    }
    match present::parse_templates(&raw) {
        Ok(rows) => {
            print!("{}", present::format_templates(&rows));
            0
        }
        Err(err) => {
            eprintln!("arena: {err}");
            1
        }
    }
}

fn images_list(endpoint: &Endpoint, ui: &Ui) -> i32 {
    let resp = match exchange(endpoint, "GET", "/v1/images", &[], b"") {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return 1;
    }
    let raw = String::from_utf8_lossy(&resp.body);
    if ui.json {
        println!("{raw}");
        return 0;
    }
    match present::parse_images(&raw) {
        Ok(rows) => {
            print!("{}", present::format_images(&rows));
            0
        }
        Err(err) => {
            eprintln!("arena: {err}");
            1
        }
    }
}

fn image_cmd(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("build") => image_build(endpoint, ui, &args[1..]),
        None | Some("ls" | "list") => images_list(endpoint, ui),
        _ => {
            usage();
            2
        }
    }
}

fn image_build(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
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
    let resp = match exchange(endpoint, "POST", "/v1/images", &[], &body) {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return 1;
    }
    if ui.json {
        println!("{}", String::from_utf8_lossy(&resp.body));
        return 0;
    }
    let value: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    let name = value["name"].as_str().unwrap_or(&reference.name);
    let tag = value["tag"].as_str().unwrap_or(&reference.tag);
    let parent = value["parent"].as_str().unwrap_or(&parent);
    println!("{name}:{tag}  parent {parent}");
    0
}

fn next_flag_value<'a>(args: &'a [String], i: &mut usize, name: &str) -> Result<&'a str, String> {
    *i += 1;
    match args.get(*i) {
        Some(value) if !value.starts_with("--") => Ok(value.as_str()),
        _ => Err(format!("{name} needs a value")),
    }
}

fn create(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let mut template: Option<String> = None;
    let mut version: Option<String> = None;
    let mut image: Option<String> = None;
    let mut mem: Option<String> = None;
    let mut vcpu: Option<String> = None;
    let mut ttl_raw: Option<String> = None;
    let mut no_ttl = false;
    let mut name: Option<String> = None;
    let mut persist_raws: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let flag_name = args[i].as_str();
        let next = |i: &mut usize| match next_flag_value(args, i, flag_name) {
            Ok(value) => Ok(value.to_string()),
            Err(err) => {
                eprintln!("arena: {err}");
                Err(2)
            }
        };
        match flag_name {
            "--template" => match next(&mut i) {
                Ok(v) => template = Some(v),
                Err(code) => return code,
            },
            "--version" => match next(&mut i) {
                Ok(v) => version = Some(v),
                Err(code) => return code,
            },
            "--image" => match next(&mut i) {
                Ok(v) => image = Some(v),
                Err(code) => return code,
            },
            "--mem" => match next(&mut i) {
                Ok(v) => mem = Some(v),
                Err(code) => return code,
            },
            "--vcpu" => match next(&mut i) {
                Ok(v) => vcpu = Some(v),
                Err(code) => return code,
            },
            "--ttl" => match next(&mut i) {
                Ok(v) => ttl_raw = Some(v),
                Err(code) => return code,
            },
            "--no-ttl" => {
                no_ttl = true;
            }
            "--name" => match next(&mut i) {
                Ok(v) => name = Some(v),
                Err(code) => return code,
            },
            "--persist" => match next(&mut i) {
                Ok(v) => persist_raws.push(v),
                Err(code) => return code,
            },
            other => {
                eprintln!("arena: unknown argument {other}");
                return 2;
            }
        }
        i += 1;
    }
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
            if let Some(version) = version {
                body.insert(
                    "template_version".into(),
                    serde_json::Value::String(version),
                );
            }
        }
        (None, Some(image)) => {
            if version.is_some() {
                eprintln!("arena: --version is for --template");
                return 2;
            }
            body.insert("image".into(), serde_json::Value::String(image));
        }
    }
    if let Some(mem) = mem {
        let Ok(val) = mem.parse::<u32>() else {
            eprintln!("arena: bad --mem {mem:?}");
            return 2;
        };
        body.insert("mem_mib".into(), serde_json::json!(val));
    }
    if let Some(vcpu) = vcpu {
        let Ok(val) = vcpu.parse::<u32>() else {
            eprintln!("arena: bad --vcpu {vcpu:?}");
            return 2;
        };
        body.insert("vcpu".into(), serde_json::json!(val));
    }
    if no_ttl && ttl_raw.is_some() {
        eprintln!("arena: pass --no-ttl or --ttl, not both");
        return 2;
    }
    if no_ttl {
        body.insert("ttl_s".into(), serde_json::json!(0));
    } else if let Some(ttl) = ttl_raw {
        match present::parse_ttl(&ttl) {
            Ok(val) => {
                body.insert("ttl_s".into(), serde_json::json!(val));
            }
            Err(err) => {
                eprintln!("arena: bad --ttl {ttl:?}: {err}");
                return 2;
            }
        }
    }
    if let Some(name) = name {
        if let Err(err) = present::validate_name(&name) {
            eprintln!("arena: {err}");
            return 2;
        }
        body.insert("name".into(), serde_json::Value::String(name));
    }
    let mut persists = Vec::new();
    for raw in persist_raws {
        match arena::volume::parse(&raw) {
            Ok(spec) => persists.push(spec),
            Err(err) => {
                eprintln!("arena: {err}");
                return 2;
            }
        }
    }
    if !persists.is_empty() {
        body.insert(
            "persists".into(),
            serde_json::to_value(&persists).expect("persists"),
        );
    }
    let bytes = serde_json::Value::Object(body).to_string();
    let resp = match exchange(endpoint, "POST", "/v1/sandboxes", &[], bytes.as_bytes()) {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return 1;
    }
    if ui.json {
        println!("{}", String::from_utf8_lossy(&resp.body));
        return 0;
    }
    let value: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    println!(
        "{}",
        present::format_created(
            value["sandbox_id"].as_str().unwrap_or(""),
            value["name"].as_str().unwrap_or(""),
            value["template"].as_str().unwrap_or(""),
            value["template_version"].as_str().unwrap_or(""),
        )
    );
    0
}

fn ps(endpoint: &Endpoint, ui: &Ui) -> i32 {
    let Ok((raw, rows)) = fetch_list(endpoint, ui) else {
        return 1;
    };
    if ui.json {
        println!("{raw}");
    } else {
        print!("{}", present::format_ps(&rows));
    }
    0
}

fn exec(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let Some(token) = args.first() else {
        eprintln!("arena: exec requires a sandbox");
        return 2;
    };
    let Ok(id) = resolve_id(endpoint, ui, token) else {
        return 1;
    };
    let (flags, cmd) = split_command(&args[1..]);
    if cmd.is_empty() {
        eprintln!("arena: exec requires a command after --");
        return 2;
    }
    let cwd = flag(flags, "--cwd").unwrap_or_else(|| "/work".into());
    let timeout = match flag(flags, "--timeout") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(val) => val,
            Err(_) => {
                eprintln!("arena: bad --timeout {raw:?}");
                return 2;
            }
        },
        None => 60u64,
    };
    let body = serde_json::json!({
        "cmd": cmd,
        "cwd": cwd,
        "timeout_s": timeout,
    })
    .to_string();
    let mut reader = match send_request(
        endpoint,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        &[],
        body.as_bytes(),
    ) {
        Ok(reader) => reader,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    let head = match http_codec::read_response_head(&mut reader) {
        Ok(head) => head,
        Err(err) => {
            eprintln!("arena: response: {err}");
            return 1;
        }
    };
    if !ok_status(head.status) {
        let body = read_rest_body(&mut reader, &head).unwrap_or_default();
        show_failure(ui, &body);
        return 1;
    }
    let mut code = 0;
    let mut pending = String::new();
    let mut handle_line = |line: &str| {
        if ui.json {
            println!("{line}");
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            return;
        };
        if value["error"]["code"] == "disk_quota" {
            code = 1;
            if !ui.json {
                eprintln!(
                    "arena: {}",
                    value["error"]["message"].as_str().unwrap_or("disk quota")
                );
            }
        }
        if let Some(data) = value.get("data").and_then(|v| v.as_str()) {
            if !ui.json {
                let stream = value["stream"].as_str().unwrap_or("stdout");
                if stream == "stderr" {
                    eprint!("{data}");
                    let _ = io::stderr().flush();
                } else {
                    print!("{data}");
                    let _ = io::stdout().flush();
                }
            }
        }
        if let Some(exit_code) = value.get("exit_code").and_then(|v| v.as_i64()) {
            code = exit_code as i32;
        }
    };
    if head.is_chunked() {
        loop {
            match http_codec::read_next_chunk(&mut reader) {
                Ok(Some(chunk)) => {
                    pending.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(pos) = pending.find('\n') {
                        let line = pending[..pos].trim_end_matches('\r').to_string();
                        pending.drain(..=pos);
                        if !line.is_empty() {
                            handle_line(&line);
                        }
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    eprintln!("arena: response: {err}");
                    return 1;
                }
            }
        }
        let rest = pending.trim();
        if !rest.is_empty() {
            handle_line(rest);
        }
    } else {
        let body = match read_rest_body(&mut reader, &head) {
            Ok(body) => body,
            Err(err) => {
                eprintln!("arena: response: {err}");
                return 1;
            }
        };
        for line in String::from_utf8_lossy(&body).lines() {
            handle_line(line);
        }
    }
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    code
}

fn read_full_chunk(file: &mut fs::File, cap: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut tmp = vec![0u8; 64 * 1024];
    while buf.len() < cap {
        let want = (cap - buf.len()).min(tmp.len());
        let n = file.read(&mut tmp[..want])?;
        if n == 0 {
            return Ok((buf, true));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok((buf, false))
}

fn write_cmd(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let Some(token) = args.first() else {
        eprintln!("arena: write requires a sandbox");
        return 2;
    };
    let Ok(id) = resolve_id(endpoint, ui, token) else {
        return 1;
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
        let (buf, eof) = match read_full_chunk(&mut file, MAX_CHUNK as usize) {
            Ok(res) => res,
            Err(err) => {
                eprintln!("arena: {err}");
                return 1;
            }
        };
        if buf.is_empty() && offset > 0 {
            break;
        }
        let sha = protocol::sha256_hex(&buf);
        let target = format!(
            "/v1/sandboxes/{id}/files?path={}",
            http_codec::percent_encode(guest_path)
        );
        let headers = [
            ("X-File-Sha256".to_string(), sha),
            ("X-File-Mode".to_string(), "0644".into()),
            ("X-File-Offset".to_string(), offset.to_string()),
        ];
        let resp = match exchange(endpoint, "PUT", &target, &headers, &buf) {
            Ok(resp) => resp,
            Err(err) => {
                eprintln!("arena: {err}");
                return 1;
            }
        };
        if !ok_status(resp.status) {
            show_failure(ui, &resp.body);
            return 1;
        }
        offset += buf.len() as u64;
        if eof {
            break;
        }
    }
    if ui.json {
        println!(
            "{}",
            serde_json::json!({"path": guest_path, "wrote": offset})
        );
    } else {
        println!("wrote {offset} bytes to {guest_path}");
    }
    0
}

fn read_cmd(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let Some(token) = args.first() else {
        eprintln!("arena: read requires a sandbox");
        return 2;
    };
    let Ok(id) = resolve_id(endpoint, ui, token) else {
        return 1;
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
            http_codec::percent_encode(guest_path)
        );
        let resp = match exchange(endpoint, "GET", &target, &[], b"") {
            Ok(resp) => resp,
            Err(err) => {
                eprintln!("arena: {err}");
                return 1;
            }
        };
        if !ok_status(resp.status) {
            show_failure(ui, &resp.body);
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

enum TunnelErr {
    Transport(String),
    Api(Vec<u8>),
}

fn open_tunnel(
    endpoint: &Endpoint,
    id: &str,
    guest_port: u16,
) -> Result<(Conn, Vec<u8>), TunnelErr> {
    let mut reader = send_request(
        endpoint,
        "POST",
        &format!("/v1/sandboxes/{id}/tunnel?port={guest_port}"),
        &[],
        b"",
    )
    .map_err(TunnelErr::Transport)?;
    let head = http_codec::read_response_head(&mut reader)
        .map_err(|err| TunnelErr::Transport(format!("response: {err}")))?;
    if !ok_status(head.status) {
        let body = read_rest_body(&mut reader, &head).unwrap_or_default();
        return Err(TunnelErr::Api(body));
    }
    let buffered = reader.buffer().to_vec();
    let conn = reader.into_inner();
    Ok((conn, buffered))
}

fn forward(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let Some(token) = args.first() else {
        eprintln!("arena: forward requires a sandbox");
        return 2;
    };
    let Some(port_spec) = args.get(1) else {
        eprintln!("arena: forward requires [LOCAL_PORT:]GUEST_PORT");
        return 2;
    };
    let (local_port, guest_port) = match present::parse_port_spec(port_spec) {
        Ok(ports) => ports,
        Err(err) => {
            eprintln!("arena: {err}");
            return 2;
        }
    };
    let mut bind = "127.0.0.1".to_string();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("arena: --bind needs an address");
                    return 2;
                };
                bind = val.clone();
            }
            other => {
                eprintln!("arena: unknown argument {other}");
                return 2;
            }
        }
        i += 1;
    }
    let Ok(row) = resolve_row(endpoint, ui, token) else {
        return 1;
    };
    // Probe the guest port before binding locally so closed ports fail immediately.
    match open_tunnel(endpoint, &row.sandbox_id, guest_port) {
        Ok((probe, _)) => drop(probe),
        Err(TunnelErr::Api(body)) => {
            show_failure(ui, &body);
            return 1;
        }
        Err(TunnelErr::Transport(msg)) => {
            eprintln!("arena: {msg}");
            return 1;
        }
    }
    let listener = match TcpListener::bind(format!("{bind}:{local_port}")) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("arena: bind {bind}:{local_port}: {err}");
            return 1;
        }
    };
    let actual_local = listener
        .local_addr()
        .map(|addr| addr.port())
        .unwrap_or(local_port);
    let label = if row.name.is_empty() {
        present::short_id(&row.sandbox_id).to_string()
    } else {
        row.name.clone()
    };
    if ui.json {
        println!(
            "{}",
            serde_json::json!({
                "local_bind": bind,
                "local_port": actual_local,
                "guest_port": guest_port,
                "sandbox_id": row.sandbox_id,
            })
        );
    } else {
        println!("forwarding {bind}:{actual_local} -> {label}:{guest_port} (Ctrl-C to stop)");
    }
    let _ = io::stdout().flush();

    for incoming in listener.incoming() {
        let Ok(mut local_tcp) = incoming else {
            break;
        };
        let endpoint = endpoint.clone();
        let id = row.sandbox_id.clone();
        thread::spawn(move || match open_tunnel(&endpoint, &id, guest_port) {
            Ok((mut remote, buffered)) => {
                let _ = tunnel::pump(&mut local_tcp, &mut remote, &[], &buffered);
            }
            Err(TunnelErr::Api(body)) => {
                let text = String::from_utf8_lossy(&body);
                let msg = serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
                    .unwrap_or_else(|| text.trim().to_string());
                eprintln!("arena: tunnel {guest_port}: {msg}");
            }
            Err(TunnelErr::Transport(msg)) => {
                eprintln!("arena: tunnel {guest_port}: {msg}");
            }
        });
    }
    0
}

fn extend_cmd(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let Some(token) = args.first() else {
        eprintln!("arena: extend requires a sandbox");
        return 2;
    };
    let ttl_s = match present::parse_extend_ttl(&args[1..]) {
        Ok(ttl_s) => ttl_s,
        Err(err) => {
            eprintln!("arena: {err}");
            return 2;
        }
    };
    let Ok(row) = resolve_row(endpoint, ui, token) else {
        return 1;
    };
    let body = serde_json::json!({"ttl_s": ttl_s}).to_string();
    let resp = match exchange(
        endpoint,
        "POST",
        &format!("/v1/sandboxes/{}/extend", row.sandbox_id),
        &[],
        body.as_bytes(),
    ) {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return 1;
    }
    if ui.json {
        println!("{}", String::from_utf8_lossy(&resp.body));
        return 0;
    }
    let value: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    let label = if row.name.is_empty() {
        present::short_id(&row.sandbox_id).to_string()
    } else {
        row.name.clone()
    };
    let expires = present::display_expires(value["expires_at"].as_str());
    println!("{label}  expires {expires}");
    0
}

fn destroy(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let Some(token) = args.first() else {
        eprintln!("arena: destroy requires a sandbox");
        return 2;
    };
    let Ok(row) = resolve_row(endpoint, ui, token) else {
        return 1;
    };
    let resp = match exchange(
        endpoint,
        "DELETE",
        &format!("/v1/sandboxes/{}", row.sandbox_id),
        &[],
        b"",
    ) {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return 1;
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return 1;
    }
    if ui.json {
        println!("{}", String::from_utf8_lossy(&resp.body));
        return 0;
    }
    let value: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    let label = if row.name.is_empty() {
        present::short_id(&row.sandbox_id).to_string()
    } else {
        row.name.clone()
    };
    if value["existed"].as_bool() == Some(false) {
        println!("{label} is not running");
    } else {
        println!("destroyed {label}");
    }
    if let Some(err) = value["persist_error"]
        .as_str()
        .filter(|err| !err.is_empty())
    {
        eprintln!("arena: persistent directory was not saved: {err}");
    }
    0
}

fn shell(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    if args.len() > 1 {
        eprintln!("arena: shell takes one sandbox");
        return 2;
    }
    let Ok((raw, rows)) = fetch_list(endpoint, ui) else {
        return 1;
    };
    let _ = raw;
    let row = if let Some(token) = args.first() {
        match present::resolve(&rows, token) {
            Ok(row) => row.clone(),
            Err(err) => {
                eprintln!("arena: {err}");
                return 1;
            }
        }
    } else if rows.len() == 1 {
        rows[0].clone()
    } else if rows.is_empty() {
        eprintln!("arena: no sandboxes");
        return 1;
    } else {
        eprintln!("arena: name the sandbox");
        return 1;
    };
    let label = if row.name.is_empty() {
        present::short_id(&row.sandbox_id).to_string()
    } else {
        row.name.clone()
    };
    let id = row.sandbox_id;
    let term = present::shell_term(&std::env::var("TERM").unwrap_or_default()).to_string();
    let (rows, cols) = window_size();
    let raw = RawTerm::enable();
    let code = shell_session(endpoint, ui, &id, &label, &term, rows, cols);
    drop(raw);
    if code == 0 {
        eprintln!();
    }
    code
}

fn shell_session(
    endpoint: &Endpoint,
    ui: &Ui,
    id: &str,
    label: &str,
    term: &str,
    rows: u16,
    cols: u16,
) -> i32 {
    let started = guest_capture(
        endpoint,
        ui,
        id,
        vec![
            "/bin/bash".into(),
            "-c".into(),
            present::shell_start_script().into(),
            "shell".into(),
            label.into(),
            term.into(),
            rows.to_string(),
            cols.to_string(),
        ],
        20,
    );
    let (code, _) = match started {
        Ok(captured) => captured,
        Err(code) => return code,
    };
    if code != 0 {
        return code;
    }
    let mut size = (rows, cols);
    let mut off = 0u64;
    loop {
        match read_stdin(0) {
            StdinRead::Eof => {
                let _ = send_bytes(endpoint, ui, id, b"exit\n");
                return 0;
            }
            StdinRead::Bytes(bytes)
                if !bytes.is_empty() && send_bytes(endpoint, ui, id, &bytes) != 0 =>
            {
                return 1;
            }
            _ => {}
        }
        let (alive, grew) = match poll_shell(endpoint, ui, id, &mut off) {
            Ok(state) => state,
            Err(code) => return code,
        };
        if !alive {
            return 0;
        }
        let now = window_size();
        if now != size {
            let _ = guest_capture(
                endpoint,
                ui,
                id,
                vec![
                    "/bin/bash".into(),
                    "-c".into(),
                    present::shell_resize_script().into(),
                    "shell".into(),
                    now.0.to_string(),
                    now.1.to_string(),
                ],
                10,
            );
            size = now;
        }
        if grew {
            continue;
        }
        match read_stdin(80) {
            StdinRead::Eof => {
                let _ = send_bytes(endpoint, ui, id, b"exit\n");
                return 0;
            }
            StdinRead::Bytes(bytes)
                if !bytes.is_empty() && send_bytes(endpoint, ui, id, &bytes) != 0 =>
            {
                return 1;
            }
            _ => {}
        }
    }
}

fn send_bytes(endpoint: &Endpoint, ui: &Ui, id: &str, bytes: &[u8]) -> i32 {
    if bytes.is_empty() {
        return 0;
    }
    let sent = guest_capture(
        endpoint,
        ui,
        id,
        vec![
            "/bin/bash".into(),
            "-c".into(),
            present::shell_send_script().into(),
            "shell".into(),
            STANDARD.encode(bytes),
        ],
        30,
    );
    match sent {
        Ok((0, _)) => 0,
        Ok(_) => {
            eprintln!("arena: shell closed");
            1
        }
        Err(code) => code,
    }
}

fn poll_shell(endpoint: &Endpoint, ui: &Ui, id: &str, off: &mut u64) -> Result<(bool, bool), i32> {
    let (code, text) = guest_capture(
        endpoint,
        ui,
        id,
        vec![
            "/bin/bash".into(),
            "-c".into(),
            present::shell_poll_script().into(),
            "shell".into(),
            off.to_string(),
        ],
        20,
    )?;
    if code != 0 {
        return Err(code);
    }
    let Some((alive, size, rest)) = present::split_shell_poll(&text) else {
        eprintln!("arena: bad shell poll");
        return Err(1);
    };
    // `size` is the guest file length. The decoded text can differ when a
    // chunk was not valid UTF-8, so the cursor follows the file, not `rest`.
    let grew = size > *off || !rest.is_empty();
    if !rest.is_empty() {
        let mut out = io::stdout().lock();
        if out.write_all(rest.as_bytes()).is_err() {
            return Err(1);
        }
        let _ = out.flush();
    }
    if size >= *off {
        *off = size;
    }
    Ok((alive, grew))
}

enum StdinRead {
    Bytes(Vec<u8>),
    Eof,
    Timeout,
}

fn read_stdin(timeout_ms: i32) -> StdinRead {
    let mut pollfd = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    if ready <= 0 {
        return StdinRead::Timeout;
    }
    let mut buf = [0u8; 4096];
    let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
    if n == 0 {
        StdinRead::Eof
    } else if n < 0 {
        StdinRead::Timeout
    } else {
        StdinRead::Bytes(buf[..n as usize].to_vec())
    }
}

fn window_size() -> (u16, u16) {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let fd = if unsafe { libc::isatty(1) } == 1 {
        1
    } else {
        0
    };
    unsafe {
        libc::ioctl(fd, libc::TIOCGWINSZ, &mut size);
    }
    let rows = if size.ws_row == 0 { 24 } else { size.ws_row };
    let cols = if size.ws_col == 0 { 80 } else { size.ws_col };
    (rows, cols)
}

struct RawTerm(libc::termios);

impl RawTerm {
    fn enable() -> Option<Self> {
        if unsafe { libc::isatty(0) } != 1 {
            return None;
        }
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(0, &mut saved) } != 0 {
            return None;
        }
        let mut raw = saved;
        unsafe { libc::cfmakeraw(&mut raw) };
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } != 0 {
            return None;
        }
        Some(Self(saved))
    }
}

impl Drop for RawTerm {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}

fn guest_capture(
    endpoint: &Endpoint,
    ui: &Ui,
    id: &str,
    cmd: Vec<String>,
    timeout_s: u64,
) -> Result<(i32, String), i32> {
    let body = serde_json::json!({
        "cmd": cmd,
        "cwd": "/",
        "timeout_s": timeout_s,
    })
    .to_string();
    let resp = match exchange(
        endpoint,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        &[],
        body.as_bytes(),
    ) {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return Err(1);
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return Err(1);
    }
    let text = String::from_utf8_lossy(&resp.body);
    let mut stdout = String::new();
    let mut code = 0;
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value["error"]["code"] == "disk_quota" {
            if !ui.json {
                eprintln!(
                    "arena: {}",
                    value["error"]["message"].as_str().unwrap_or("disk quota")
                );
            }
            return Err(1);
        }
        if let Some(data) = value.get("data").and_then(|item| item.as_str()) {
            if value["stream"].as_str() == Some("stderr") {
                eprint!("{data}");
            } else if value.get("stream").is_some() {
                stdout.push_str(data);
            }
        }
        if let Some(exit_code) = value.get("exit_code").and_then(|item| item.as_i64()) {
            code = exit_code as i32;
        }
    }
    let _ = io::stderr().flush();
    Ok((code, stdout))
}

fn ctx(ui: &Ui, explicit_config: Option<&Path>, args: &[String]) -> i32 {
    let path = match config::locate_client_config(explicit_config) {
        Ok(Some(path)) => path,
        Ok(None) => {
            eprintln!("arena: no config file; expected ~/.arena/config");
            return 1;
        }
        Err(err) => {
            eprintln!("arena: {err}");
            return 2;
        }
    };
    let loaded = match ClientConfig::load(&path) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("arena: {err}");
            return 2;
        }
    };
    let names = loaded.contexts();
    let dir = match config::arena_dir() {
        Some(dir) => dir,
        None => {
            eprintln!("arena: HOME is not set");
            return 1;
        }
    };
    let saved = config::read_context_name(&dir.join("current"));
    if args.is_empty() {
        let current = config::default_host(&names, saved.as_deref());
        if ui.json {
            let rows: Vec<serde_json::Value> = names
                .iter()
                .map(|name| {
                    serde_json::json!({
                        "name": name,
                        "current": current.as_deref() == Some(name.as_str()),
                    })
                })
                .collect();
            println!("{}", serde_json::Value::Array(rows));
            return 0;
        }
        if names.is_empty() {
            println!("no hosts");
            return 0;
        }
        for name in &names {
            if current.as_deref() == Some(name.as_str()) {
                println!("* {name}");
            } else {
                println!("  {name}");
            }
        }
        return 0;
    }
    if args.len() != 1 {
        eprintln!("arena: ctx takes one host name");
        return 2;
    }
    let name = if args[0] == "-" {
        match config::read_context_name(&dir.join("previous")) {
            Some(name) => name,
            None => {
                eprintln!("arena: no previous host");
                return 1;
            }
        }
    } else {
        args[0].clone()
    };
    if !names.iter().any(|item| item == &name) {
        eprintln!("arena: unknown host {name}");
        return 1;
    }
    if let Err(err) = config::set_context(&dir, &name) {
        eprintln!("arena: {err}");
        return 1;
    }
    if !ui.json {
        println!("{name}");
    } else {
        println!("{}", serde_json::json!({"name": name, "current": true}));
    }
    0
}

fn registry(endpoint: &Endpoint, ui: &Ui, args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        usage();
        return 2;
    };
    let rest = &args[1..];
    if let Some(state_dir) = flag(rest, "--state-dir") {
        return registry_local(sub, rest, &state_dir, ui);
    }
    match sub {
        "list" | "ls" => {
            let resp = match exchange(endpoint, "GET", "/v1/registry/allowlist", &[], b"") {
                Ok(resp) => resp,
                Err(err) => {
                    eprintln!("arena: {err}");
                    return 1;
                }
            };
            if !ok_status(resp.status) {
                show_failure(ui, &resp.body);
                return 1;
            }
            if ui.json {
                println!("{}", String::from_utf8_lossy(&resp.body));
                return 0;
            }
            let value: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
            let list = value["allowlist"].as_array();
            match list {
                Some(items) if !items.is_empty() => {
                    for item in items {
                        if let Some(repo) = item.as_str() {
                            println!("{repo}");
                        }
                    }
                }
                _ => println!("(empty)"),
            }
            0
        }
        "allow" => {
            let repos = positional_args(rest);
            if repos.is_empty() {
                eprintln!("arena: registry allow requires at least one repository");
                return 2;
            }
            let mut last_body = Vec::new();
            for repo in &repos {
                let body = serde_json::json!({"repo": repo}).to_string();
                let resp = match exchange(
                    endpoint,
                    "POST",
                    "/v1/registry/allowlist",
                    &[],
                    body.as_bytes(),
                ) {
                    Ok(resp) => resp,
                    Err(err) => {
                        eprintln!("arena: {err}");
                        return 1;
                    }
                };
                if !ok_status(resp.status) {
                    show_failure(ui, &resp.body);
                    return 1;
                }
                if !ui.json {
                    let value: serde_json::Value =
                        serde_json::from_slice(&resp.body).unwrap_or_default();
                    println!("{}", value["repo"].as_str().unwrap_or(repo));
                }
                last_body = resp.body;
            }
            if ui.json {
                println!("{}", String::from_utf8_lossy(&last_body));
            }
            0
        }
        "remove" | "rm" => {
            let repos = positional_args(rest);
            if repos.is_empty() {
                eprintln!("arena: registry remove requires at least one repository");
                return 2;
            }
            let mut last_body = Vec::new();
            for repo in &repos {
                let target = format!(
                    "/v1/registry/allowlist?repo={}",
                    http_codec::percent_encode(repo)
                );
                let resp = match exchange(endpoint, "DELETE", &target, &[], b"") {
                    Ok(resp) => resp,
                    Err(err) => {
                        eprintln!("arena: {err}");
                        return 1;
                    }
                };
                if !ok_status(resp.status) {
                    show_failure(ui, &resp.body);
                    return 1;
                }
                if !ui.json {
                    let value: serde_json::Value =
                        serde_json::from_slice(&resp.body).unwrap_or_default();
                    let name = value["repo"].as_str().unwrap_or(repo);
                    if value["removed"].as_bool() == Some(true) {
                        println!("removed {name}");
                    } else {
                        println!("not in allowlist: {name}");
                    }
                }
                last_body = resp.body;
            }
            if ui.json {
                println!("{}", String::from_utf8_lossy(&last_body));
            }
            0
        }
        _ => {
            usage();
            2
        }
    }
}

fn positional_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") {
            i += 2;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

fn registry_local(sub: &str, rest: &[String], state_dir: &str, ui: &Ui) -> i32 {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sub, rest, state_dir, ui);
        eprintln!(
            "arena: --state-dir edits the host allowlist file directly; omit it to call arenad remotely"
        );
        1
    }
    #[cfg(target_os = "linux")]
    {
        let path = PathBuf::from(state_dir).join("registry/allowlist");
        match sub {
            "list" | "ls" => {
                let list: Vec<String> =
                    arena::regallow::load_allowlist(&path).into_iter().collect();
                if ui.json {
                    println!("{}", serde_json::json!({"allowlist": list}));
                } else if list.is_empty() {
                    println!("(empty)");
                } else {
                    for repo in list {
                        println!("{repo}");
                    }
                }
                0
            }
            "allow" => {
                let repos = positional_args(rest);
                if repos.is_empty() {
                    eprintln!("arena: registry allow requires a repository");
                    return 2;
                }
                if let Err(err) = build::append_allowlist(&path, &repos) {
                    eprintln!("arena: {err}");
                    return 1;
                }
                for repo in repos {
                    println!("{repo}");
                }
                0
            }
            "remove" | "rm" => {
                let repos = positional_args(rest);
                if repos.is_empty() {
                    eprintln!("arena: registry remove requires a repository");
                    return 2;
                }
                for repo in repos {
                    match build::remove_allowlist(&path, &repo) {
                        Ok(true) => println!("removed {repo}"),
                        Ok(false) => println!("not in allowlist: {repo}"),
                        Err(err) => {
                            eprintln!("arena: {err}");
                            return 1;
                        }
                    }
                }
                0
            }
            _ => {
                usage();
                2
            }
        }
    }
}

fn ok_status(status: u16) -> bool {
    (200..300).contains(&status)
}

fn show_failure(ui: &Ui, body: &[u8]) {
    let text = String::from_utf8_lossy(body);
    if ui.json {
        eprintln!("{text}");
        return;
    }
    let msg = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|value| value["error"]["message"].as_str().map(str::to_string))
        .unwrap_or_else(|| text.trim().to_string());
    if msg.is_empty() {
        eprintln!("arena: request failed");
    } else {
        eprintln!("arena: {msg}");
    }
}

fn fetch_list(endpoint: &Endpoint, ui: &Ui) -> Result<(String, Vec<Row>), i32> {
    let resp = match exchange(endpoint, "GET", "/v1/sandboxes", &[], b"") {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("arena: {err}");
            return Err(1);
        }
    };
    if !ok_status(resp.status) {
        show_failure(ui, &resp.body);
        return Err(1);
    }
    let raw = String::from_utf8_lossy(&resp.body).into_owned();
    match present::parse_list(&raw) {
        Ok(rows) => Ok((raw, rows)),
        Err(err) => {
            eprintln!("arena: {err}");
            Err(1)
        }
    }
}

fn resolve_row(endpoint: &Endpoint, ui: &Ui, token: &str) -> Result<Row, i32> {
    let (_raw, rows) = fetch_list(endpoint, ui)?;
    match present::resolve(&rows, token) {
        Ok(row) => Ok(row.clone()),
        Err(err) => {
            eprintln!("arena: {err}");
            Err(1)
        }
    }
}

fn resolve_id(endpoint: &Endpoint, ui: &Ui, token: &str) -> Result<String, i32> {
    resolve_row(endpoint, ui, token).map(|row| row.sandbox_id)
}

enum Conn {
    Unix(UnixStream),
    Tls(Box<tls::ClientStream>),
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

impl TunnelStream for Conn {
    fn raw_fd(&self) -> RawFd {
        match self {
            Conn::Unix(stream) => TunnelStream::raw_fd(stream),
            Conn::Tls(stream) => TunnelStream::raw_fd(stream),
        }
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Conn::Unix(stream) => TunnelStream::set_nonblocking(stream, nonblocking),
            Conn::Tls(stream) => TunnelStream::set_nonblocking(stream, nonblocking),
        }
    }

    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        match self {
            Conn::Unix(stream) => TunnelStream::set_timeouts(stream, read, write),
            Conn::Tls(stream) => TunnelStream::set_timeouts(stream, read, write),
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            Conn::Unix(stream) => TunnelStream::wants_write(stream),
            Conn::Tls(stream) => TunnelStream::wants_write(stream),
        }
    }

    fn shutdown_write(&mut self) {
        match self {
            Conn::Unix(stream) => TunnelStream::shutdown_write(stream),
            Conn::Tls(stream) => TunnelStream::shutdown_write(stream),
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
        } => Ok(Conn::Tls(Box::new(tls::connect_client(
            addr, name, ca, cert, key,
        )?))),
    }
}

fn send_request(
    endpoint: &Endpoint,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<BufReader<Conn>, String> {
    let mut stream =
        connect(endpoint).map_err(|err| format!("{}: {err}", endpoint_label(endpoint)))?;
    write!(stream, "{method} {target} HTTP/1.1\r\nHost: arenad\r\n")
        .map_err(|err| format!("request: {err}"))?;
    for (key, value) in headers {
        write!(stream, "{key}: {value}\r\n").map_err(|err| format!("request: {err}"))?;
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .map_err(|err| format!("request: {err}"))?;
    stream
        .write_all(body)
        .map_err(|err| format!("request: {err}"))?;
    stream.flush().map_err(|err| format!("request: {err}"))?;
    Ok(BufReader::new(stream))
}

fn read_rest_body(
    reader: &mut BufReader<Conn>,
    head: &http_codec::ResponseHead,
) -> io::Result<Vec<u8>> {
    if head.status == 204 || head.status == 304 {
        return Ok(Vec::new());
    }
    if head.is_chunked() {
        let mut out = Vec::new();
        while let Some(chunk) = http_codec::read_next_chunk(reader)? {
            out.extend_from_slice(&chunk);
        }
        return Ok(out);
    }
    if let Some(len) = head
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        let mut body = Vec::new();
        if len > 0 {
            let n = reader.take(len as u64).read_to_end(&mut body)?;
            if n != len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated response body",
                ));
            }
        }
        return Ok(body);
    }
    let mut body = Vec::new();
    reader.read_to_end(&mut body)?;
    Ok(body)
}

fn exchange(
    endpoint: &Endpoint,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Incoming, String> {
    let mut reader = send_request(endpoint, method, target, headers, body)?;
    http_codec::read_response(&mut reader).map_err(|err| format!("response: {err}"))
}

fn endpoint_label(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::Unix(path) => path.display().to_string(),
        Endpoint::Tls { addr, .. } => addr.clone(),
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    flags(args, name).into_iter().next()
}

fn flags(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            let Some(value) = args.get(index + 1) else {
                break;
            };
            if value.starts_with("--") {
                break;
            }
            out.push(value.clone());
            index += 2;
        } else {
            index += 1;
        }
    }
    out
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
