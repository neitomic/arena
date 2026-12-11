use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path};
use std::process::Child;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::MAX_CHUNK;
use crate::auth::{self, Cred};
use crate::build;
use crate::error::ApiError;
use crate::forward;
use crate::http_codec::{self, Chunked, Request, Response};
use crate::image;
use crate::protocol::{self, GuestRequest};
use crate::quota::QuotaState;
use crate::regallow;
use crate::runtime::{self, App, Meta, Sandbox, SandboxState};
use crate::template;
use crate::tunnel::TunnelStream;

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    Create,
    List,
    ListTemplates,
    ListImages,
    PublishImage,
    ListAllowlist,
    AllowRepo,
    RemoveRepo,
    Exec { id: String },
    PutFile { id: String },
    GetFile { id: String },
    Forward { id: String },
    Unforward { id: String, guest_port: u16 },
    Tunnel { id: String },
    Extend { id: String },
    Delete { id: String },
}

pub fn route(method: &str, path: &str) -> Option<Route> {
    let method = method.to_ascii_uppercase();
    match (method.as_str(), path) {
        ("POST", "/v1/sandboxes") => return Some(Route::Create),
        ("GET", "/v1/sandboxes") => return Some(Route::List),
        ("GET", "/v1/templates") => return Some(Route::ListTemplates),
        ("GET", "/v1/images") => return Some(Route::ListImages),
        ("POST", "/v1/images") => return Some(Route::PublishImage),
        ("GET", "/v1/registry/allowlist") => return Some(Route::ListAllowlist),
        ("POST", "/v1/registry/allowlist") => return Some(Route::AllowRepo),
        ("DELETE", "/v1/registry/allowlist") => return Some(Route::RemoveRepo),
        _ => {}
    }
    let rest = path.strip_prefix("/v1/sandboxes/")?;
    let (id, action) = match rest.split_once('/') {
        Some((id, action)) => (id, Some(action)),
        None => (rest, None),
    };
    if !valid_id(id) {
        return None;
    }
    match (method.as_str(), action) {
        ("POST", Some("exec")) => Some(Route::Exec { id: id.to_string() }),
        ("PUT", Some("files")) => Some(Route::PutFile { id: id.to_string() }),
        ("GET", Some("files")) => Some(Route::GetFile { id: id.to_string() }),
        ("POST", Some("forward")) => Some(Route::Forward { id: id.to_string() }),
        ("DELETE", Some(rest)) if rest.starts_with("forward/") => {
            let port_str = rest.strip_prefix("forward/")?;
            let guest_port = port_str.parse::<u16>().ok().filter(|p| *p != 0)?;
            Some(Route::Unforward {
                id: id.to_string(),
                guest_port,
            })
        }
        ("POST", Some("tunnel")) => Some(Route::Tunnel { id: id.to_string() }),
        ("POST", Some("extend")) => Some(Route::Extend { id: id.to_string() }),
        ("DELETE", None) => Some(Route::Delete { id: id.to_string() }),
        _ => None,
    }
}

fn valid_id(id: &str) -> bool {
    id.starts_with("sb-")
        && id.len() > 3
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub enum ExecPiece {
    Line(String),
    Exit(i32),
}

pub fn translate_guest_event(line: &str) -> Result<ExecPiece, String> {
    let value: Value = serde_json::from_str(line).map_err(|err| err.to_string())?;
    match value.get("type").and_then(|t| t.as_str()) {
        Some("stdout") | Some("stderr") => {
            let stream = value["type"].as_str().unwrap_or("stdout");
            let data = value["data"].as_str().unwrap_or("");
            let text = protocol::b64_to_utf8_lossy(data).map_err(|err| err.to_string())?;
            Ok(ExecPiece::Line(protocol::http_stream_line(stream, &text)))
        }
        Some("exit") => Ok(ExecPiece::Exit(value["code"].as_i64().unwrap_or(1) as i32)),
        Some("error") => Err(value["message"]
            .as_str()
            .unwrap_or("guest error")
            .to_string()),
        other => Err(format!("unexpected guest event {other:?}")),
    }
}

enum AuthMode {
    /// Local socket. `None` means peer credentials could not be read.
    Unix(Option<Cred>),
    /// TCP. The handshake already required a certificate signed by `tls.client_ca`.
    Mtls,
}

pub fn serve_one(app: &Arc<App>, mut stream: UnixStream) -> io::Result<()> {
    let cred = auth::peer_cred(&stream).ok();
    serve_io(app, &mut stream, AuthMode::Unix(cred))
}

pub fn serve_tls<S: TunnelStream>(app: &Arc<App>, stream: &mut S) -> io::Result<()> {
    serve_io(app, stream, AuthMode::Mtls)
}

fn serve_io<S: TunnelStream>(app: &Arc<App>, stream: &mut S, mode: AuthMode) -> io::Result<()> {
    let mut reader = BufReader::new(&mut *stream);
    let req = match http_codec::read_request_limited(&mut reader, MAX_CHUNK as usize) {
        Ok(req) => req,
        Err(err)
            if err.kind() == io::ErrorKind::InvalidInput && err.to_string() == "file_too_large" =>
        {
            drop(reader);
            return write_error(stream, &ApiError::file_too_large());
        }
        Err(err) => {
            drop(reader);
            return write_error(stream, &ApiError::bad_request(err.to_string()));
        }
    };
    let trailing = reader.buffer().to_vec();
    drop(reader);
    if let Err(err) = authorize(app, mode) {
        return write_error(stream, &err);
    }
    match dispatch(app, &req, stream, &trailing) {
        Ok(()) => Ok(()),
        Err(err) => write_error(stream, &err),
    }
}

fn authorize(app: &App, mode: AuthMode) -> Result<(), ApiError> {
    match mode {
        AuthMode::Mtls => Ok(()),
        AuthMode::Unix(Some(cred)) => auth::authorize_pid(cred, &app.allowed_gids),
        AuthMode::Unix(None) => Err(ApiError::forbidden()),
    }
}

fn dispatch<S: TunnelStream>(
    app: &Arc<App>,
    req: &Request,
    stream: &mut S,
    trailing: &[u8],
) -> Result<(), ApiError> {
    let Some(route) = route(&req.method, &req.path) else {
        return Err(ApiError::bad_request("unknown route"));
    };
    match route {
        Route::Create => create(app, req, stream),
        Route::List => list(app, stream),
        Route::ListTemplates => list_templates(app, stream),
        Route::ListImages => list_images(app, stream),
        Route::PublishImage => publish_image(app, req, stream),
        Route::ListAllowlist => list_allowlist(app, stream),
        Route::AllowRepo => allow_repo(app, req, stream),
        Route::RemoveRepo => remove_repo(app, req, stream),
        Route::Exec { id } => exec(app, &id, req, stream),
        Route::PutFile { id } => put_file(app, &id, req, stream),
        Route::GetFile { id } => get_file(app, &id, req, stream),
        Route::Forward { id } => forward_port(app, &id, req, stream),
        Route::Unforward { id, guest_port } => unforward_port(app, &id, guest_port, stream),
        Route::Tunnel { id } => tunnel(app, &id, req, stream, trailing),
        Route::Extend { id } => extend(app, &id, req, stream),
        Route::Delete { id } => delete(app, &id, stream),
    }
}

fn list_templates(app: &App, stream: &mut impl Write) -> Result<(), ApiError> {
    let catalog = template::load_catalog(&app.config.paths.state_dir.join("templates"))?;
    let rows: Vec<template::Manifest> = catalog
        .into_values()
        .flatten()
        .map(|published| published.manifest)
        .collect();
    let body = serde_json::to_string(&rows).expect("templates list");
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn list_images(app: &App, stream: &mut impl Write) -> Result<(), ApiError> {
    let catalog = image::load_catalog(&app.config.paths.state_dir.join("images"))?;
    let rows: Vec<image::ImageManifest> = catalog
        .into_values()
        .flatten()
        .map(|published| published.manifest)
        .collect();
    let body = serde_json::to_string(&rows).expect("images list");
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn list_allowlist(app: &App, stream: &mut impl Write) -> Result<(), ApiError> {
    let path = app.config.paths.registry_allowlist_path();
    let repos: Vec<String> = regallow::load_allowlist(&path).into_iter().collect();
    let body = json!({ "allowlist": repos }).to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

#[derive(Debug, Deserialize)]
struct RepoBody {
    repo: String,
}

fn allow_repo(app: &App, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let body: RepoBody = serde_json::from_slice(&req.body)
        .map_err(|err| ApiError::bad_request(format!("json: {err}")))?;
    let normalized = template::hub_repository(body.repo.trim());
    if !regallow::valid_repo_name(&normalized) {
        return Err(ApiError::bad_request(format!(
            "invalid repository name: {}",
            body.repo
        )));
    }
    let path = app.config.paths.registry_allowlist_path();
    build::append_allowlist(&path, std::slice::from_ref(&normalized))
        .map_err(|err| ApiError::bad_request(format!("allowlist: {err}")))?;
    let repos: Vec<String> = regallow::load_allowlist(&path).into_iter().collect();
    let body = json!({ "repo": normalized, "allowlist": repos }).to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn remove_repo(app: &App, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let raw = match req.query_value("repo") {
        Some(repo) => repo.to_string(),
        None => {
            let body: RepoBody = serde_json::from_slice(&req.body)
                .map_err(|err| ApiError::bad_request(format!("missing repo ({err})")))?;
            body.repo
        }
    };
    let normalized = template::hub_repository(raw.trim());
    if !regallow::valid_repo_name(&normalized) {
        return Err(ApiError::bad_request(format!(
            "invalid repository name: {raw}"
        )));
    }
    let path = app.config.paths.registry_allowlist_path();
    let removed = build::remove_allowlist(&path, &normalized)
        .map_err(|err| ApiError::bad_request(format!("allowlist: {err}")))?;
    let repos: Vec<String> = regallow::load_allowlist(&path).into_iter().collect();
    let body = json!({ "repo": normalized, "removed": removed, "allowlist": repos }).to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn list(app: &App, stream: &mut impl Write) -> Result<(), ApiError> {
    let body = {
        let map = runtime::lock_sandboxes(app);
        let rows: Vec<&Meta> = map
            .values()
            .filter(|sandbox| sandbox.state == SandboxState::Running)
            .map(|sandbox| &sandbox.meta)
            .collect();
        serde_json::to_string(&rows).expect("sandbox list")
    };
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn publish_image(app: &Arc<App>, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let (reference, parent, files) = crate::image::decode_request(&req.body)?;
    let manifest = crate::image::publish(&app.config.paths.state_dir, &reference, &parent, &files)?;
    let body = serde_json::to_string(&manifest).expect("image manifest");
    Response::json(201, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn create(app: &Arc<App>, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let body: runtime::CreateBody = serde_json::from_slice(&req.body)
        .map_err(|err| ApiError::bad_request(format!("json: {err}")))?;
    match runtime::create(app, body) {
        Ok(created) => {
            let body = serde_json::to_string(&created).expect("created");
            Response::json(201, body)
                .write_to(stream)
                .map_err(|err| ApiError::bad_request(err.to_string()))
        }
        Err(err) => Err(err),
    }
}

#[derive(Debug, Deserialize)]
struct ExecBody {
    cmd: Vec<String>,
    #[serde(default = "default_cwd")]
    cwd: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    timeout_s: u64,
}

fn default_cwd() -> String {
    "/work".into()
}

fn exec(app: &Arc<App>, id: &str, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let meta = require_live(app, id)?;
    let body: ExecBody = serde_json::from_slice(&req.body)
        .map_err(|err| ApiError::bad_request(format!("json: {err}")))?;
    if body.cmd.is_empty() {
        return Err(ApiError::bad_request("cmd is empty"));
    }
    let timeout_s = if body.timeout_s == 0 {
        60
    } else {
        body.timeout_s
    };
    if quota_now(app, id) == QuotaState::Exceeded {
        let _ = runtime::destroy(app, id);
        return Err(ApiError::disk_quota());
    }
    try_busy(app, id)?;
    let _guard = BusyGuard {
        app,
        id: id.to_string(),
    };
    let request = GuestRequest::Exec {
        id: "1".into(),
        cmd: body.cmd,
        cwd: body.cwd,
        env: body.env,
        timeout_s,
    };
    let guest = runtime::guest_call(
        &runtime::vsock_sock(&app.config.paths.state_dir, id),
        &request,
    )
    .map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_read_timeout(Some(Duration::from_secs(timeout_s.saturating_add(5))));
    let mut reader = BufReader::new(guest);
    let started = Instant::now();
    let mut chunked = Chunked::start(&mut *stream, "application/x-ndjson")
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    loop {
        let line = match runtime::read_line_limited(&mut reader, runtime::MAX_AGENT_LINE) {
            Ok(line) if !line.is_empty() => line,
            _ => {
                let exit = protocol::http_exit_line(124, started.elapsed().as_millis() as u64);
                let _ = chunked.write_chunk(format!("{exit}\n").as_bytes());
                let _ = chunked.finish();
                log_meta(
                    &meta,
                    json!({"exit_code": 124, "duration_ms": started.elapsed().as_millis() as u64, "error.code": "agent_timeout"}),
                );
                return Ok(());
            }
        };
        match translate_guest_event(&line) {
            Ok(ExecPiece::Line(text)) => {
                if chunked.write_chunk(format!("{text}\n").as_bytes()).is_err() {
                    return Ok(());
                }
            }
            Ok(ExecPiece::Exit(code)) => {
                if quota_now(app, id) == QuotaState::Exceeded {
                    let _ = chunked
                        .write_chunk(format!("{}\n", protocol::disk_quota_line()).as_bytes());
                    log_meta(
                        &meta,
                        json!({"error.code": "disk_quota", "duration_ms": started.elapsed().as_millis() as u64}),
                    );
                    let _ = runtime::destroy(app, id);
                    let _ = chunked.finish();
                    return Ok(());
                }
                let duration_ms = started.elapsed().as_millis() as u64;
                let exit = protocol::http_exit_line(code, duration_ms);
                let _ = chunked.write_chunk(format!("{exit}\n").as_bytes());
                let _ = chunked.finish();
                log_meta(
                    &meta,
                    json!({"exit_code": code, "duration_ms": duration_ms}),
                );
                return Ok(());
            }
            Err(message) => {
                let text = protocol::http_stream_line("stderr", &message);
                let _ = chunked.write_chunk(format!("{text}\n").as_bytes());
                let duration_ms = started.elapsed().as_millis() as u64;
                let exit = protocol::http_exit_line(1, duration_ms);
                let _ = chunked.write_chunk(format!("{exit}\n").as_bytes());
                let _ = chunked.finish();
                log_meta(
                    &meta,
                    json!({"exit_code": 1, "duration_ms": duration_ms, "error.code": "bad_request"}),
                );
                return Ok(());
            }
        }
    }
}

fn put_file(app: &App, id: &str, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let meta = require_live(app, id)?;
    let path = req
        .query_value("path")
        .ok_or_else(|| ApiError::bad_request("missing path"))?
        .to_string();
    protocol::lexical_write_path(&path).map_err(ApiError::bad_request)?;
    if req.body.len() as u64 > app.config.limits.max_write_bytes {
        return Err(ApiError::file_too_large());
    }
    let expect = req
        .header("x-file-sha256")
        .ok_or_else(|| ApiError::bad_request("missing X-File-Sha256"))?;
    if protocol::sha256_hex(&req.body) != expect {
        return Err(ApiError::checksum_mismatch());
    }
    if quota_now(app, id) == QuotaState::Exceeded {
        let _ = runtime::destroy(app, id);
        return Err(ApiError::disk_quota());
    }
    let mode = parse_mode(req.header("x-file-mode").unwrap_or("0644"))?;
    let offset = req
        .header("x-file-offset")
        .unwrap_or("0")
        .parse::<u64>()
        .map_err(|_| ApiError::bad_request("bad X-File-Offset"))?;
    let request = GuestRequest::WriteFile {
        id: "1".into(),
        path: path.clone(),
        size: req.body.len() as u64,
        mode,
        offset,
        sha256: expect.to_string(),
    };
    let mut guest = runtime::guest_call(
        &runtime::vsock_sock(&app.config.paths.state_dir, id),
        &request,
    )
    .map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = guest.set_read_timeout(Some(Duration::from_secs(60)));
    guest
        .write_all(&req.body)
        .map_err(|_| ApiError::agent_timeout())?;
    guest.flush().map_err(|_| ApiError::agent_timeout())?;
    let mut reader = BufReader::new(guest);
    let line = runtime::read_line_limited(&mut reader, runtime::MAX_AGENT_LINE)
        .map_err(|_| ApiError::agent_timeout())?;
    let value: Value =
        serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
    if value.get("type").and_then(|t| t.as_str()) == Some("error") {
        return Err(ApiError::bad_request(
            value["message"].as_str().unwrap_or("guest write failed"),
        ));
    }
    let wrote = value
        .get("wrote")
        .and_then(|v| v.as_u64())
        .unwrap_or(req.body.len() as u64);
    app.metrics.add_bytes(wrote);
    log_meta(&meta, json!({"bytes": wrote}));
    let body = json!({"path": path, "wrote": wrote, "offset": offset}).to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn get_file(app: &App, id: &str, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let _meta = require_live(app, id)?;
    let path = req
        .query_value("path")
        .ok_or_else(|| ApiError::bad_request("missing path"))?
        .to_string();
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains('\0')
        || Path::new(&path)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ApiError::bad_request("bad path"));
    }
    let offset = req
        .query_value("offset")
        .unwrap_or("0")
        .parse::<u64>()
        .map_err(|_| ApiError::bad_request("bad offset"))?;
    let max = match req.query_value("max") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ApiError::bad_request("bad max"))?,
        None => app.config.limits.max_read_bytes,
    };
    if max > app.config.limits.max_read_bytes {
        return Err(ApiError::file_too_large());
    }
    let request = GuestRequest::ReadFile {
        id: "1".into(),
        path,
        offset,
        max,
    };
    let guest = runtime::guest_call(
        &runtime::vsock_sock(&app.config.paths.state_dir, id),
        &request,
    )
    .map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_read_timeout(Some(Duration::from_secs(60)));
    let mut reader = BufReader::new(guest);
    let line = runtime::read_line_limited(&mut reader, runtime::MAX_AGENT_LINE)
        .map_err(|_| ApiError::agent_timeout())?;
    let value: Value =
        serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
    if value.get("type").and_then(|t| t.as_str()) == Some("error") {
        return Err(ApiError::bad_request(
            value["message"].as_str().unwrap_or("guest read failed"),
        ));
    }
    let size = value.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    if size > max {
        return Err(ApiError::bad_request("guest returned more than max"));
    }
    let mut body = vec![0; size as usize];
    if size > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| ApiError::agent_timeout())?;
    }
    let sha = value
        .get("sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if protocol::sha256_hex(&body) != sha {
        return Err(ApiError::checksum_mismatch());
    }
    let eof = value.get("eof").and_then(|v| v.as_bool()).unwrap_or(true);
    let file_offset = value
        .get("offset")
        .and_then(|v| v.as_u64())
        .unwrap_or(offset);
    app.metrics.add_bytes(size);
    let mut resp = Response::new(200, "OK", "application/octet-stream", body);
    resp.headers
        .push(("X-File-Offset".into(), file_offset.to_string()));
    resp.headers.push(("X-File-Size".into(), size.to_string()));
    resp.headers.push((
        "X-File-Eof".into(),
        if eof { "true" } else { "false" }.into(),
    ));
    resp.headers.push(("X-File-Sha256".into(), sha));
    resp.write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

#[derive(Debug, Deserialize)]
struct ForwardBody {
    guest_port: u16,
}

#[derive(Debug, Deserialize)]
struct ExtendBody {
    ttl_s: u64,
}

fn extend(app: &App, id: &str, req: &Request, stream: &mut impl Write) -> Result<(), ApiError> {
    let meta = require_live(app, id)?;
    let body: ExtendBody = serde_json::from_slice(&req.body)
        .map_err(|err| ApiError::bad_request(format!("json: {err}")))?;
    let expires_at = runtime::extend_ttl(app, id, body.ttl_s)?;
    log_meta(&meta, json!({"extended_expires_at": expires_at}));
    let body = json!({
        "sandbox_id": id,
        "expires_at": expires_at,
    })
    .to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn tunnel<S: TunnelStream>(
    app: &App,
    id: &str,
    req: &Request,
    stream: &mut S,
    trailing: &[u8],
) -> Result<(), ApiError> {
    let meta = require_live(app, id)?;
    let port = req
        .query_value("port")
        .ok_or_else(|| ApiError::bad_request("missing port"))?
        .parse::<u16>()
        .map_err(|_| ApiError::bad_request("bad port"))?;
    if port == 0 {
        return Err(ApiError::bad_request("port is 0"));
    }
    let request = GuestRequest::Dial {
        id: "1".into(),
        port,
    };
    let guest = runtime::guest_call(
        &runtime::vsock_sock(&app.config.paths.state_dir, id),
        &request,
    )
    .map_err(|_| ApiError::agent_timeout())?;
    let _ = guest.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(guest);
    let line = runtime::read_line_limited(&mut reader, runtime::MAX_AGENT_LINE)
        .map_err(|_| ApiError::agent_timeout())?;
    if line.is_empty() {
        return Err(ApiError::agent_timeout());
    }
    let value: Value =
        serde_json::from_str(&line).map_err(|err| ApiError::bad_request(err.to_string()))?;
    match value.get("type").and_then(|t| t.as_str()) {
        Some("connected") => {}
        Some("error") => {
            return Err(ApiError::guest_port_closed_msg(
                value["message"]
                    .as_str()
                    .unwrap_or("guest port unreachable"),
            ));
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "unexpected guest dial event {other:?}"
            )));
        }
    }
    let guest_trailing = reader.buffer().to_vec();
    let mut guest = reader.into_inner();
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
        .and_then(|()| stream.flush())
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    log_meta(&meta, json!({"tunnel_port": port}));
    let _ = crate::tunnel::pump(stream, &mut guest, trailing, &guest_trailing);
    Ok(())
}

fn forward_port(
    app: &App,
    id: &str,
    req: &Request,
    stream: &mut impl Write,
) -> Result<(), ApiError> {
    let meta = require_live(app, id)?;
    let body: ForwardBody = serde_json::from_slice(&req.body)
        .map_err(|err| ApiError::bad_request(format!("json: {err}")))?;
    if body.guest_port == 0 {
        return Err(ApiError::bad_request("guest_port is 0"));
    }
    if let Some(existing_host_port) = existing_forward(app, id, body.guest_port) {
        let body = json!({
            "host_bind": "127.0.0.1",
            "host_port": existing_host_port,
            "guest_port": body.guest_port,
        })
        .to_string();
        return Response::json(200, body)
            .write_to(stream)
            .map_err(|err| ApiError::bad_request(err.to_string()));
    }
    let (host_port, child) = forward::publish(id, body.guest_port).map_err(map_forward_err)?;
    record_forward(app, id, body.guest_port, host_port, child)?;
    log_meta(
        &meta,
        json!({"guest_port": body.guest_port, "host_port": host_port}),
    );
    let body = json!({
        "host_bind": "127.0.0.1",
        "host_port": host_port,
        "guest_port": body.guest_port,
    })
    .to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn unforward_port(
    app: &App,
    id: &str,
    guest_port: u16,
    stream: &mut impl Write,
) -> Result<(), ApiError> {
    let _meta = require_live(app, id)?;
    let (removed, mut children, meta_to_write) = {
        let mut map = runtime::lock_sandboxes(app);
        let Some(sandbox) = map.get_mut(id).filter(|s| s.state == SandboxState::Running) else {
            return Err(ApiError::unknown_sandbox());
        };
        let before = sandbox.meta.forwards.len();
        sandbox.meta.forwards.retain(|f| f.guest_port != guest_port);
        let removed = sandbox.meta.forwards.len() != before;
        let mut kept = Vec::new();
        let mut killed = Vec::new();
        for (port, child) in std::mem::take(&mut sandbox.forward_children) {
            if port == guest_port {
                killed.push(child);
            } else {
                kept.push((port, child));
            }
        }
        sandbox.forward_children = kept;
        let meta = if removed {
            Some(sandbox.meta.clone())
        } else {
            None
        };
        (removed, killed, meta)
    };
    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Some(meta) = meta_to_write {
        write_sandbox_meta(app, id, &meta);
    }
    let body = json!({
        "removed": removed,
        "guest_port": guest_port,
    })
    .to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn existing_forward(app: &App, id: &str, guest_port: u16) -> Option<u16> {
    let mut map = runtime::lock_sandboxes(app);
    let sandbox = map
        .get_mut(id)
        .filter(|s| s.state == SandboxState::Running)?;
    // Prune exited forward helpers first.
    let mut dead_ports = Vec::new();
    sandbox.forward_children.retain_mut(|(port, child)| {
        let alive = matches!(child.try_wait(), Ok(None));
        if !alive {
            dead_ports.push(*port);
        }
        alive
    });
    if !dead_ports.is_empty() {
        sandbox
            .meta
            .forwards
            .retain(|f| !dead_ports.contains(&f.guest_port));
    }
    sandbox
        .meta
        .forwards
        .iter()
        .find(|f| f.guest_port == guest_port)
        .map(|f| f.host_port)
}

fn write_sandbox_meta(app: &App, id: &str, meta: &Meta) {
    let path = app
        .config
        .paths
        .state_dir
        .join("sandboxes")
        .join(id)
        .join("meta.json");
    if let Ok(bytes) = serde_json::to_vec_pretty(meta) {
        let _ = fs::write(path, bytes);
    }
}

fn delete(app: &App, id: &str, stream: &mut impl Write) -> Result<(), ApiError> {
    let destroyed = runtime::destroy(app, id)?;
    let body = json!({
        "destroyed": true,
        "existed": destroyed.existed,
        "persist_error": destroyed.persist_error,
    })
    .to_string();
    Response::json(200, body)
        .write_to(stream)
        .map_err(|err| ApiError::bad_request(err.to_string()))
}

fn map_forward_err(err: io::Error) -> ApiError {
    if err.kind() == io::ErrorKind::ConnectionRefused || err.to_string().contains("closed") {
        ApiError::guest_port_closed()
    } else {
        ApiError::bad_request(err.to_string())
    }
}

fn record_forward(
    app: &App,
    id: &str,
    guest_port: u16,
    host_port: u16,
    mut child: Child,
) -> Result<(), ApiError> {
    let mut map = runtime::lock_sandboxes(app);
    let Some(sandbox) = map.get_mut(id).filter(|s| s.state == SandboxState::Running) else {
        drop(map);
        let _ = child.kill();
        let _ = child.wait();
        return Err(ApiError::unknown_sandbox());
    };
    sandbox.meta.forwards.push(runtime::ForwardMeta {
        guest_port,
        host_port,
    });
    sandbox.forward_children.push((guest_port, child));
    let meta = sandbox.meta.clone();
    drop(map);
    write_sandbox_meta(app, id, &meta);
    Ok(())
}

fn require_live(app: &App, id: &str) -> Result<Meta, ApiError> {
    let decision = {
        let map = runtime::lock_sandboxes(app);
        match map.get(id) {
            None => Err(ApiError::unknown_sandbox()),
            Some(sandbox) if sandbox.state != SandboxState::Running => {
                Err(ApiError::unknown_sandbox())
            }
            Some(sandbox) if runtime::expired(&sandbox.meta.expires_at) => {
                Err(ApiError::ttl_expired())
            }
            Some(sandbox) => Ok(sandbox.meta.clone()),
        }
    };
    if matches!(decision, Err(ref err) if err.code == "ttl_expired") {
        let _ = runtime::destroy(app, id);
    }
    decision
}

fn try_busy(app: &App, id: &str) -> Result<(), ApiError> {
    let mut map = runtime::lock_sandboxes(app);
    let Some(sandbox) = map.get_mut(id).filter(|s| s.state == SandboxState::Running) else {
        return Err(ApiError::unknown_sandbox());
    };
    if sandbox.busy {
        return Err(ApiError::sandbox_busy());
    }
    sandbox.busy = true;
    Ok(())
}

fn clear_busy(app: &App, id: &str) {
    if let Some(sandbox) = runtime::lock_sandboxes(app).get_mut(id) {
        sandbox.busy = false;
    }
}

struct BusyGuard<'a> {
    app: &'a App,
    id: String,
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        clear_busy(self.app, &self.id);
    }
}

fn quota_now(app: &App, id: &str) -> QuotaState {
    runtime::rootfs_quota(app, id)
}

fn parse_mode(text: &str) -> Result<u32, ApiError> {
    let text = text.trim();
    let mode = if text.starts_with('0') {
        u32::from_str_radix(text, 8)
    } else {
        text.parse::<u32>()
    }
    .map_err(|_| ApiError::bad_request("bad X-File-Mode"))?;
    Ok(mode & 0o777)
}

fn write_error(stream: &mut impl Write, err: &ApiError) -> io::Result<()> {
    Response::json(err.status, err.body()).write_to(stream)
}

fn log_meta(meta: &Meta, extra: Value) {
    let mut line = json!({
        "sandbox_id": meta.sandbox_id,
        "template": meta.template,
        "template_version": meta.template_version,
    });
    if let (Some(obj), Some(more)) = (line.as_object_mut(), extra.as_object()) {
        for (key, value) in more {
            obj.insert(key.clone(), value.clone());
        }
    }
    println!("{line}");
}

pub fn insert_sandbox(app: &App, meta: Meta) {
    runtime::lock_sandboxes(app).insert(
        meta.sandbox_id.clone(),
        Sandbox {
            meta,
            state: SandboxState::Running,
            busy: false,
            child: None,
            forward_children: Vec::new(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::handle_conn;
    use crate::config::Config;
    use crate::http_codec::read_response;
    use crate::runtime::{ForwardMeta, Meta};
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::thread;

    fn test_app(dir: &Path) -> Arc<App> {
        test_app_quota(dir, 12_884_901_888)
    }

    fn test_app_quota(dir: &Path, quota: u64) -> Arc<App> {
        let mut config = Config::default();
        config.paths.state_dir = dir.to_path_buf();
        config.paths.api_sock = dir.join("api.sock");
        config.limits.rootfs_quota_bytes = quota;
        let mut app = App::new(config, true);
        app.allowed_gids = vec![nix::unistd::getgid().as_raw()];
        Arc::new(app)
    }

    fn request(method: &str, target: &str, extra_headers: &str, body: &str) -> String {
        format!(
            "{method} {target} HTTP/1.1\r\nHost: x\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn meta(id: &str, expires: &str) -> Meta {
        Meta {
            sandbox_id: id.into(),
            template: "compose".into(),
            template_version: "1.0.0".into(),
            spec_sha256: "abc".into(),
            slot: 19,
            mem_mib: 4096,
            vcpu: 2,
            created_at: "2026-11-22T00:00:00Z".into(),
            expires_at: expires.into(),
            pid: 0,
            forwards: Vec::<ForwardMeta>::new(),
            name: String::new(),
            persists: Vec::new(),
        }
    }

    fn call(app: &Arc<App>, raw: &str) -> http_codec::Incoming {
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let app = Arc::clone(app);
        thread::spawn(move || {
            let _ = serve_one(&app, server);
        });
        client.write_all(raw.as_bytes()).unwrap();
        read_response(&mut BufReader::new(client)).unwrap()
    }

    fn spawn_vsock(path: &Path) {
        let _ = fs::remove_file(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(path).unwrap();
        thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { break };
                thread::spawn(move || {
                    let mut line = Vec::new();
                    let mut byte = [0u8; 1];
                    loop {
                        if stream.read(&mut byte).ok().unwrap_or(0) == 0 || byte[0] == b'\n' {
                            break;
                        }
                        line.push(byte[0]);
                    }
                    let _ = stream.write_all(b"OK 52\n");
                    let _ = stream.flush();
                    let _ = handle_conn(stream, || true);
                });
            }
        });
    }

    #[test]
    fn routes_match_the_api() {
        assert_eq!(route("POST", "/v1/sandboxes"), Some(Route::Create));
        assert_eq!(route("GET", "/v1/sandboxes"), Some(Route::List));
        assert_eq!(route("POST", "/v1/images"), Some(Route::PublishImage));
        assert_eq!(
            route("POST", "/v1/sandboxes/sb-01/exec"),
            Some(Route::Exec { id: "sb-01".into() })
        );
        assert_eq!(route("POST", "/v1/sandboxes/nope/exec"), None);
        assert!(
            translate_guest_event(r#"{"id":"1","type":"stdout","data":"aGk="}"#)
                .unwrap()
                .line()
                .contains("hi")
        );
    }

    #[test]
    fn publish_image_records_the_parent_and_rejects_an_unknown_one() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-api-img-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let parent = dir.join("templates/python/1.0.0");
        fs::create_dir_all(&parent).unwrap();
        for name in ["vmlinux", "rootfs.ext4", "snapshot", "mem"] {
            fs::write(parent.join(name), b"x").unwrap();
        }
        fs::write(
            parent.join("manifest.json"),
            r#"{
                "schema": 1,
                "name": "python",
                "version": "1.0.0",
                "parent": null,
                "spec_sha256": "s",
                "artifact_sha256": "a",
                "firecracker_version": "v1.12.1",
                "kernel_build": "fc-6.1-docker1",
                "kernel_sha256": "k",
                "agent_version": "0.1.0",
                "built_at": "2026-11-22T00:00:00Z",
                "mem_mib": 4096,
                "vcpu": 2,
                "rootfs_bytes": 1,
                "images": []
            }"#,
        )
        .unwrap();
        let app = test_app(&dir);
        let reference = crate::image::parse_ref("myapp:feature-auth").unwrap();
        let context = dir.join("context-src");
        fs::create_dir_all(context.join("src")).unwrap();
        fs::write(context.join("src/main.py"), b"print(1)\n").unwrap();
        let packed = crate::image::pack_dir(&context).unwrap();
        let body = crate::image::encode_request(&reference, "python@1.0.0", &packed);
        let raw = request("POST", "/v1/images", "", &String::from_utf8(body).unwrap());
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 201, "{}", String::from_utf8_lossy(&resp.body));
        let value: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(value["name"], "myapp");
        assert_eq!(value["tag"], "feature-auth");
        assert_eq!(value["parent"], "python@1.0.0");
        let missing = crate::image::encode_request(&reference, "missing@1.0.0", &packed);
        let raw = request(
            "POST",
            "/v1/images",
            "",
            &String::from_utf8(missing).unwrap(),
        );
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 404, "{}", String::from_utf8_lossy(&resp.body));
        let value: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(value["error"]["code"], "unknown_template");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_utf8_stream_uses_replacement() {
        let b64 = protocol::b64_encode(&[0xff, 0xfe]);
        let line = format!(r#"{{"id":"1","type":"stderr","data":"{b64}"}}"#);
        let piece = translate_guest_event(&line).unwrap();
        let text = piece.line();
        assert!(text.contains("stderr"));
        assert!(text.contains('\u{FFFD}'));
    }

    #[test]
    fn delete_unknown_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("arenad-api-del-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        let resp = call(&app, &request("DELETE", "/v1/sandboxes/sb-missing", "", ""));
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["existed"], false);
        assert_eq!(body["destroyed"], true);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checksum_is_rejected_before_the_guest() {
        let dir = std::env::temp_dir().join(format!("arenad-api-sum-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        insert_sandbox(&app, meta("sb-sum", "2099-01-01T00:00:00Z"));
        let raw = request(
            "PUT",
            "/v1/sandboxes/sb-sum/files?path=%2Fwork%2Fa.txt",
            "X-File-Sha256: 0000\r\nX-File-Mode: 0644\r\n",
            "hello",
        );
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 400);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["error"]["code"], "checksum_mismatch");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_content_length_is_413() {
        let dir = std::env::temp_dir().join(format!("arenad-api-big-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        let raw = "\
PUT /v1/sandboxes/sb-big/files?path=%2Fwork%2Fa.txt HTTP/1.1\r\n\
Host: x\r\n\
Content-Length: 67108865\r\n\
\r\n";
        let resp = call(&app, raw);
        assert_eq!(resp.status, 413);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_translates_stdout_and_exit() {
        let dir = std::env::temp_dir().join(format!("arenad-api-exec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        let id = "sb-exec";
        insert_sandbox(&app, meta(id, "2099-01-01T00:00:00Z"));
        spawn_vsock(&runtime::vsock_sock(&dir, id));
        let raw = request(
            "POST",
            "/v1/sandboxes/sb-exec/exec",
            "Content-Type: application/json\r\n",
            r#"{"cmd":["/bin/echo","hi"],"cwd":"/","timeout_s":5}"#,
        );
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let text = String::from_utf8_lossy(&resp.body);
        assert!(text.contains("\"stream\":\"stdout\""));
        assert!(text.contains("hi"));
        assert!(text.contains("\"exit_code\":0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quota_before_exec_is_507_and_removes_the_sandbox() {
        let dir = std::env::temp_dir().join(format!("arenad-api-q-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sandboxes/sb-q")).unwrap();
        fs::write(dir.join("sandboxes/sb-q/rootfs.ext4"), vec![1u8; 64]).unwrap();
        let app = test_app_quota(&dir, 1);
        insert_sandbox(&app, meta("sb-q", "2099-01-01T00:00:00Z"));
        let raw = request(
            "POST",
            "/v1/sandboxes/sb-q/exec",
            "",
            r#"{"cmd":["/bin/echo","hi"],"timeout_s":5}"#,
        );
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 507);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["error"]["code"], "disk_quota");
        assert!(!app.sandboxes.lock().unwrap().contains_key("sb-q"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quota_after_status_line_stays_200() {
        let dir = std::env::temp_dir().join(format!("arenad-api-q2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rootfs = dir.join("sandboxes/sb-q2/rootfs.ext4");
        fs::create_dir_all(rootfs.parent().unwrap()).unwrap();
        fs::write(&rootfs, [1u8]).unwrap();
        let app = test_app_quota(&dir, 1_048_576);
        let id = "sb-q2";
        insert_sandbox(&app, meta(id, "2099-01-01T00:00:00Z"));
        spawn_vsock(&runtime::vsock_sock(&dir, id));
        let rootfs2 = rootfs.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            let _ = fs::write(&rootfs2, vec![7u8; 2 * 1024 * 1024]);
        });
        let raw = request(
            "POST",
            "/v1/sandboxes/sb-q2/exec",
            "",
            r#"{"cmd":["/bin/sleep","1"],"cwd":"/","timeout_s":5}"#,
        );
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let text = String::from_utf8_lossy(&resp.body);
        assert!(text.contains("\"code\":\"disk_quota\""), "{text}");
        assert!(!text.contains("exit_code"));
        assert!(!app.sandboxes.lock().unwrap().contains_key(id));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_exec_is_busy() {
        let dir = std::env::temp_dir().join(format!("arenad-api-busy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        let id = "sb-busy";
        insert_sandbox(&app, meta(id, "2099-01-01T00:00:00Z"));
        spawn_vsock(&runtime::vsock_sock(&dir, id));
        let raw = request(
            "POST",
            "/v1/sandboxes/sb-busy/exec",
            "",
            r#"{"cmd":["/bin/sleep","1"],"cwd":"/","timeout_s":5}"#,
        );
        let app2 = Arc::clone(&app);
        let raw2 = raw.clone();
        let first = thread::spawn(move || call(&app2, &raw2));
        thread::sleep(Duration::from_millis(200));
        let second = call(&app, &raw);
        assert_eq!(second.status, 409);
        let body: Value = serde_json::from_slice(&second.body).unwrap();
        assert_eq!(body["error"]["code"], "sandbox_busy");
        let first = first.join().unwrap();
        assert_eq!(first.status, 200);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_exec_is_410() {
        let dir = std::env::temp_dir().join(format!("arenad-api-ttl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        insert_sandbox(&app, meta("sb-old", "2000-01-01T00:00:00Z"));
        let raw = request(
            "POST",
            "/v1/sandboxes/sb-old/exec",
            "",
            r#"{"cmd":["/bin/echo","hi"],"timeout_s":5}"#,
        );
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 410);
        assert!(!app.sandboxes.lock().unwrap().contains_key("sb-old"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mtls_client_reaches_delete() {
        let dir = std::env::temp_dir().join(format!("arenad-api-mtls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let issued = crate::tls::issue_for_test(&["127.0.0.1".into()]).unwrap();
        let server = crate::tls::server_for_test(&issued).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let app = test_app(&dir);
        let app_thread = Arc::clone(&app);
        let server_thread = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut stream = crate::tls::accept(&server, tcp).unwrap();
            serve_tls(&app_thread, &mut stream).unwrap();
        });
        let mut client =
            crate::tls::connect_for_test(&addr.to_string(), "127.0.0.1", &issued).unwrap();
        let raw = request("DELETE", "/v1/sandboxes/sb-missing", "", "");
        client.write_all(raw.as_bytes()).unwrap();
        client.flush().unwrap();
        let resp = read_response(&mut BufReader::new(client)).unwrap();
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["existed"], false);
        server_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_template_does_not_need_kvm() {
        let dir = std::env::temp_dir().join(format!("arenad-api-tmpl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        let raw = request("POST", "/v1/sandboxes", "", r#"{"template":"missing"}"#);
        let resp = call(&app, &raw);
        assert_eq!(resp.status, 404);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["error"]["code"], "unknown_template");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_templates_and_images() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-api-catalog-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let parent = dir.join("templates/base/1.1.0");
        fs::create_dir_all(&parent).unwrap();
        for name in ["vmlinux", "rootfs.ext4", "snapshot", "mem"] {
            fs::write(parent.join(name), b"x").unwrap();
        }
        fs::write(
            parent.join("manifest.json"),
            r#"{
                "schema": 1,
                "name": "base",
                "version": "1.1.0",
                "parent": null,
                "spec_sha256": "s",
                "artifact_sha256": "a",
                "firecracker_version": "v1.12.1",
                "kernel_build": "fc-6.1-docker1",
                "kernel_sha256": "k",
                "agent_version": "0.1.0",
                "built_at": "2026-11-22T00:00:00Z",
                "mem_mib": 4096,
                "vcpu": 2,
                "rootfs_bytes": 1,
                "images": [],
                "volume_slots": 4,
                "volume_bytes": 4294967296
            }"#,
        )
        .unwrap();
        let reference = crate::image::parse_ref("app:dev").unwrap();
        crate::image::publish(
            &dir,
            &reference,
            "base@1.1.0",
            &[crate::image::ContextFile {
                path: "README.md".into(),
                mode: 0o644,
                bytes: b"hi\n".to_vec(),
            }],
        )
        .unwrap();
        let app = test_app(&dir);
        let t_resp = call(&app, &request("GET", "/v1/templates", "", ""));
        assert_eq!(t_resp.status, 200);
        let templates: Value = serde_json::from_slice(&t_resp.body).unwrap();
        assert_eq!(templates.as_array().unwrap().len(), 1);
        assert_eq!(templates[0]["name"], "base");
        assert_eq!(templates[0]["volume_slots"], 4);

        let i_resp = call(&app, &request("GET", "/v1/images", "", ""));
        assert_eq!(i_resp.status, 200);
        let images: Value = serde_json::from_slice(&i_resp.body).unwrap();
        assert_eq!(images.as_array().unwrap().len(), 1);
        assert_eq!(images[0]["name"], "app");
        assert_eq!(images[0]["tag"], "dev");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_allowlist_crud() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-api-allow-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);

        let r0 = call(&app, &request("GET", "/v1/registry/allowlist", "", ""));
        assert_eq!(r0.status, 200);
        let v0: Value = serde_json::from_slice(&r0.body).unwrap();
        assert_eq!(v0["allowlist"].as_array().unwrap().len(), 0);

        let r1 = call(
            &app,
            &request(
                "POST",
                "/v1/registry/allowlist",
                "",
                r#"{"repo":"postgres:16"}"#,
            ),
        );
        assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.body));
        let v1: Value = serde_json::from_slice(&r1.body).unwrap();
        assert_eq!(v1["repo"], "library/postgres");
        assert_eq!(v1["allowlist"], json!(["library/postgres"]));

        let bad = call(
            &app,
            &request(
                "POST",
                "/v1/registry/allowlist",
                "",
                r#"{"repo":"../escape"}"#,
            ),
        );
        assert_eq!(bad.status, 400);

        let r2 = call(
            &app,
            &request("DELETE", "/v1/registry/allowlist?repo=postgres", "", ""),
        );
        assert_eq!(r2.status, 200);
        let v2: Value = serde_json::from_slice(&r2.body).unwrap();
        assert_eq!(v2["removed"], true);
        assert_eq!(v2["allowlist"], json!([]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extend_sandbox_updates_expiry() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-api-ext-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sandboxes/sb-ext")).unwrap();
        let app = test_app(&dir);
        insert_sandbox(&app, meta("sb-ext", "2099-01-01T00:00:00Z"));
        let resp = call(
            &app,
            &request(
                "POST",
                "/v1/sandboxes/sb-ext/extend",
                "",
                r#"{"ttl_s":3600}"#,
            ),
        );
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["sandbox_id"], "sb-ext");
        assert_ne!(body["expires_at"], "2099-01-01T00:00:00Z");
        let bad = call(
            &app,
            &request(
                "POST",
                "/v1/sandboxes/sb-ext/extend",
                "",
                r#"{"ttl_s":999999}"#,
            ),
        );
        assert_eq!(bad.status, 400);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extend_no_ttl_respects_host_policy_and_never_expires() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-api-nottl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sandboxes/sb-long")).unwrap();

        // Disabled by default.
        let app_disabled = test_app(&dir);
        insert_sandbox(&app_disabled, meta("sb-long", "2099-01-01T00:00:00Z"));
        let denied = call(
            &app_disabled,
            &request("POST", "/v1/sandboxes/sb-long/extend", "", r#"{"ttl_s":0}"#),
        );
        assert_eq!(denied.status, 400);
        let denied_body: Value = serde_json::from_slice(&denied.body).unwrap();
        assert!(
            denied_body["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("allow_no_ttl")
        );

        // Enabled via limits.allow_no_ttl = true.
        let mut config = Config::default();
        config.paths.state_dir = dir.clone();
        config.paths.api_sock = dir.join("api.sock");
        config.limits.allow_no_ttl = true;
        let mut app = App::new(config, true);
        app.allowed_gids = vec![nix::unistd::getgid().as_raw()];
        let app = Arc::new(app);
        insert_sandbox(&app, meta("sb-long", "2099-01-01T00:00:00Z"));
        spawn_vsock(&runtime::vsock_sock(&dir, "sb-long"));

        let resp = call(
            &app,
            &request("POST", "/v1/sandboxes/sb-long/extend", "", r#"{"ttl_s":0}"#),
        );
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["expires_at"], crate::config::NEVER_EXPIRES);

        // A no-TTL sandbox stays live for exec and can be given a finite TTL again.
        let exec_resp = call(
            &app,
            &request(
                "POST",
                "/v1/sandboxes/sb-long/exec",
                "Content-Type: application/json\r\n",
                r#"{"cmd":["/bin/echo","still-here"],"cwd":"/","timeout_s":5}"#,
            ),
        );
        assert_eq!(
            exec_resp.status,
            200,
            "{}",
            String::from_utf8_lossy(&exec_resp.body)
        );
        assert!(String::from_utf8_lossy(&exec_resp.body).contains("still-here"));

        let back = call(
            &app,
            &request(
                "POST",
                "/v1/sandboxes/sb-long/extend",
                "",
                r#"{"ttl_s":1800}"#,
            ),
        );
        assert_eq!(back.status, 200);
        let back_body: Value = serde_json::from_slice(&back.body).unwrap();
        assert_ne!(back_body["expires_at"], crate::config::NEVER_EXPIRES);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_relays_to_guest_loopback() {
        let dir = std::env::temp_dir().join(format!(
            "arenad-api-tun-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app = test_app(&dir);
        let id = "sb-tun";
        insert_sandbox(&app, meta(id, "2099-01-01T00:00:00Z"));
        spawn_vsock(&runtime::vsock_sock(&dir, id));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 5];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"hello");
            conn.write_all(b"world").unwrap();
        });

        let (mut client, server) = UnixStream::pair().unwrap();
        let app2 = Arc::clone(&app);
        let srv = thread::spawn(move || {
            let _ = serve_one(&app2, server);
        });
        let raw = request(
            "POST",
            &format!("/v1/sandboxes/{id}/tunnel?port={port}"),
            "",
            "",
        );
        client.write_all(raw.as_bytes()).unwrap();
        let mut reader = BufReader::new(client);
        let head = http_codec::read_response_head(&mut reader).unwrap();
        assert_eq!(head.status, 200);
        let mut client = reader.into_inner();
        client.write_all(b"hello").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"world");
        echo.join().unwrap();
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    impl ExecPiece {
        fn line(&self) -> &str {
            match self {
                ExecPiece::Line(text) => text,
                ExecPiece::Exit(_) => "",
            }
        }
    }
}
