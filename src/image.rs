use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use semver::Version;
use sha2::{Digest, Sha256};

use crate::error::ApiError;

pub const DEFAULT_TAG: &str = "main";
const ARCHIVE_MAGIC: &str = "arena-context-v1";
const REQUEST_MAGIC: &str = "ARENAIMG1";
const MAX_FILE: u64 = 32 * 1024 * 1024;
const MAX_ARCHIVE: u64 = 64 * 1024 * 1024 - 1024;
const MAX_FILES: usize = 10_000;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub name: String,
    pub tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextFile {
    pub path: String,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ImageManifest {
    pub schema: u32,
    pub name: String,
    pub tag: String,
    pub parent: String,
    pub context_sha256: String,
    pub built_at: String,
    pub mem_mib: u32,
    pub vcpu: u32,
    pub firecracker_version: String,
    pub kernel_build: String,
}

#[derive(Debug, Clone)]
pub struct PublishedImage {
    pub manifest: ImageManifest,
    pub dir: PathBuf,
}

pub fn parse_ref(text: &str) -> Result<ImageRef, ApiError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(ApiError::bad_request("image name is empty"));
    }
    let (name, tag) = match text.split_once(':') {
        Some((name, tag)) => (name, tag),
        None => (text, DEFAULT_TAG),
    };
    if !valid_component(name) {
        return Err(ApiError::bad_request(format!(
            "image name {name:?} must be a single path component"
        )));
    }
    if !valid_component(tag) {
        return Err(ApiError::bad_request(format!(
            "image tag {tag:?} must be a single path component"
        )));
    }
    Ok(ImageRef {
        name: name.to_string(),
        tag: tag.to_string(),
    })
}

fn valid_component(text: &str) -> bool {
    if text.is_empty() || text.len() > 128 || text == "." || text == ".." {
        return false;
    }
    let Some(first) = text.chars().next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() && first != '_' {
        return false;
    }
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

pub fn pack_dir(root: &Path) -> io::Result<Vec<u8>> {
    let files = collect_files(root)?;
    let mut out = Vec::new();
    writeln!(out, "{ARCHIVE_MAGIC}")?;
    writeln!(out, "{}", files.len())?;
    for file in &files {
        writeln!(out, "{}", file.path)?;
        writeln!(
            out,
            "{:o} {} {}",
            file.mode,
            file.bytes.len(),
            sha256(&file.bytes)
        )?;
        out.extend_from_slice(&file.bytes);
    }
    if out.len() as u64 > MAX_ARCHIVE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("context is larger than {MAX_ARCHIVE} bytes"),
        ));
    }
    Ok(out)
}

pub fn unpack(archive: &[u8]) -> Result<Vec<ContextFile>, ApiError> {
    let mut cursor = 0usize;
    let magic = next_line(archive, &mut cursor)?;
    if magic != ARCHIVE_MAGIC {
        return Err(ApiError::bad_request("context magic mismatch"));
    }
    let count: usize = next_line(archive, &mut cursor)?
        .parse()
        .map_err(|_| ApiError::bad_request("context count is not a number"))?;
    if count > MAX_FILES {
        return Err(ApiError::bad_request("context has too many files"));
    }
    let mut files = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let path = next_line(archive, &mut cursor)?.to_string();
        check_rel_path(&path)?;
        let meta = next_line(archive, &mut cursor)?;
        let mut parts = meta.split_whitespace();
        let mode = u32::from_str_radix(parts.next().unwrap_or(""), 8)
            .map_err(|_| ApiError::bad_request("context mode is bad"))?
            & 0o777;
        let size: usize = parts
            .next()
            .unwrap_or("")
            .parse()
            .map_err(|_| ApiError::bad_request("context size is bad"))?;
        let sha = parts
            .next()
            .ok_or_else(|| ApiError::bad_request("context sha is missing"))?
            .to_string();
        let end = cursor
            .checked_add(size)
            .ok_or_else(|| ApiError::bad_request("context size overflow"))?;
        if end > archive.len() {
            return Err(ApiError::bad_request("context body is truncated"));
        }
        let bytes = archive[cursor..end].to_vec();
        cursor = end;
        if sha256(&bytes) != sha {
            return Err(ApiError::checksum_mismatch());
        }
        files.push(ContextFile { path, mode, bytes });
    }
    Ok(files)
}

fn next_line<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a str, ApiError> {
    let start = *cursor;
    let rest = bytes
        .get(start..)
        .ok_or_else(|| ApiError::bad_request("context is truncated"))?;
    let end = rest
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| ApiError::bad_request("context line is truncated"))?;
    let line = std::str::from_utf8(&rest[..end])
        .map_err(|_| ApiError::bad_request("context line is not utf-8"))?;
    *cursor = start + end + 1;
    Ok(line)
}

pub fn encode_request(reference: &ImageRef, parent: &str, archive: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "{REQUEST_MAGIC}\n{}\n{}\n{parent}\n",
        reference.name, reference.tag
    )
    .into_bytes();
    out.extend_from_slice(archive);
    out
}

pub fn decode_request(body: &[u8]) -> Result<(ImageRef, String, Vec<ContextFile>), ApiError> {
    let mut cursor = 0usize;
    let magic = next_line(body, &mut cursor)?;
    if magic != REQUEST_MAGIC {
        return Err(ApiError::bad_request("image request magic mismatch"));
    }
    let name = next_line(body, &mut cursor)?.to_string();
    let tag = next_line(body, &mut cursor)?.to_string();
    let parent = next_line(body, &mut cursor)?.to_string();
    let reference = parse_ref(&format!("{name}:{tag}"))?;
    parse_parent(&parent)?;
    let files = unpack(&body[cursor..])?;
    Ok((reference, parent, files))
}

fn parse_parent(pinned: &str) -> Result<(String, Version), ApiError> {
    let (name, version) = pinned
        .rsplit_once('@')
        .ok_or_else(|| ApiError::bad_request("parent must be name@version (missing @version)"))?;
    if !valid_component(name) {
        return Err(ApiError::bad_request(
            "parent name must be a single path component",
        ));
    }
    let version = Version::parse(version)
        .map_err(|err| ApiError::bad_request(format!("parent must be name@version ({err})")))?;
    Ok((name.to_string(), version))
}

#[derive(Debug, serde::Deserialize)]
struct ParentManifest {
    mem_mib: u32,
    vcpu: u32,
    firecracker_version: String,
    kernel_build: String,
}

pub fn publish(
    state_dir: &Path,
    reference: &ImageRef,
    parent: &str,
    files: &[ContextFile],
) -> Result<ImageManifest, ApiError> {
    let (parent_name, parent_version) = parse_parent(parent)?;
    let parent_dir = state_dir
        .join("templates")
        .join(&parent_name)
        .join(parent_version.to_string());
    let manifest_path = parent_dir.join("manifest.json");
    let text = fs::read_to_string(&manifest_path)
        .map_err(|_| ApiError::unknown_template(format!("parent {parent} is not published")))?;
    let parent_manifest: ParentManifest = serde_json::from_str(&text)
        .map_err(|err| ApiError::bad_request(format!("parent manifest: {err}")))?;
    for name in ["vmlinux", "rootfs.ext4", "snapshot", "mem"] {
        if !parent_dir.join(name).is_file() {
            return Err(ApiError::bad_request(format!(
                "parent {parent} is missing {name}"
            )));
        }
    }
    let archive = pack_files(files)?;
    let manifest = ImageManifest {
        schema: 1,
        name: reference.name.clone(),
        tag: reference.tag.clone(),
        parent: format!("{parent_name}@{parent_version}"),
        context_sha256: sha256(&archive),
        built_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        mem_mib: parent_manifest.mem_mib,
        vcpu: parent_manifest.vcpu,
        firecracker_version: parent_manifest.firecracker_version,
        kernel_build: parent_manifest.kernel_build,
    };
    let image_root = state_dir.join("images").join(&reference.name);
    fs::create_dir_all(&image_root).map_err(|err| ApiError::bad_request(err.to_string()))?;
    let staging = image_root.join(format!(".tmp-{}-{}", reference.tag, unique_suffix()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|err| ApiError::bad_request(err.to_string()))?;
    fs::write(staging.join("context.bin"), &archive)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    fs::write(
        staging.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("manifest"),
    )
    .map_err(|err| ApiError::bad_request(err.to_string()))?;
    let dest = image_root.join(&reference.tag);
    let trash = image_root.join(format!(".old-{}-{}", reference.tag, unique_suffix()));
    if dest.exists() {
        fs::rename(&dest, &trash).map_err(|err| ApiError::bad_request(err.to_string()))?;
    }
    if let Err(err) = fs::rename(&staging, &dest) {
        if trash.exists() {
            let _ = fs::rename(&trash, &dest);
        }
        return Err(ApiError::bad_request(format!("publish image: {err}")));
    }
    let _ = fs::remove_dir_all(&trash);
    Ok(manifest)
}

pub fn load_catalog(images_dir: &Path) -> Result<BTreeMap<String, Vec<PublishedImage>>, ApiError> {
    let mut out: BTreeMap<String, Vec<PublishedImage>> = BTreeMap::new();
    if !images_dir.exists() {
        return Ok(out);
    }
    for name_ent in fs::read_dir(images_dir)
        .map_err(|err| ApiError::bad_request(format!("images dir: {err}")))?
    {
        let name_ent = name_ent.map_err(|err| ApiError::bad_request(err.to_string()))?;
        let name = name_ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || !name_ent.path().is_dir() {
            continue;
        }
        for tag_ent in fs::read_dir(name_ent.path())
            .map_err(|err| ApiError::bad_request(format!("image tag dir: {err}")))?
        {
            let tag_ent = tag_ent.map_err(|err| ApiError::bad_request(err.to_string()))?;
            let tag = tag_ent.file_name().to_string_lossy().to_string();
            if tag.starts_with('.') || !tag_ent.path().is_dir() {
                continue;
            }
            let path = tag_ent.path().join("manifest.json");
            if !path.is_file() {
                continue;
            }
            let text =
                fs::read_to_string(&path).map_err(|err| ApiError::bad_request(err.to_string()))?;
            let manifest: ImageManifest = serde_json::from_str(&text)
                .map_err(|err| ApiError::bad_request(format!("image manifest: {err}")))?;
            if manifest.schema != 1 {
                return Err(ApiError::bad_request(format!(
                    "unsupported image schema {}",
                    manifest.schema
                )));
            }
            out.entry(manifest.name.clone())
                .or_default()
                .push(PublishedImage {
                    manifest,
                    dir: tag_ent.path(),
                });
        }
    }
    Ok(out)
}

pub fn resolve<'a>(
    catalog: &'a BTreeMap<String, Vec<PublishedImage>>,
    reference: &ImageRef,
) -> Result<&'a PublishedImage, ApiError> {
    let tags = catalog.get(&reference.name).ok_or_else(|| {
        ApiError::unknown_template(format!("no image {}:{}", reference.name, reference.tag))
    })?;
    tags.iter()
        .find(|image| image.manifest.tag == reference.tag)
        .ok_or_else(|| {
            ApiError::unknown_template(format!("no image {}:{}", reference.name, reference.tag))
        })
}

pub fn read_context(dir: &Path) -> Result<Vec<ContextFile>, ApiError> {
    let bytes = fs::read(dir.join("context.bin"))
        .map_err(|err| ApiError::bad_request(format!("context: {err}")))?;
    unpack(&bytes)
}

pub fn parent_pins(images_dir: &Path) -> Vec<String> {
    let Ok(catalog) = load_catalog(images_dir) else {
        return Vec::new();
    };
    let mut pins = Vec::new();
    for images in catalog.values() {
        for image in images {
            if !pins.contains(&image.manifest.parent) {
                pins.push(image.manifest.parent.clone());
            }
        }
    }
    pins
}

pub fn guest_path(relative: &str) -> String {
    format!("/work/{relative}")
}

fn collect_files(root: &Path) -> io::Result<Vec<ContextFile>> {
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<ContextFile>) -> io::Result<()> {
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let name = ent.file_name().to_string_lossy().to_string();
        let file_type = ent.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(root, &ent.path(), out)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let rel = ent
            .path()
            .strip_prefix(root)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/");
        if check_rel_path(&rel).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing context path {rel}"),
            ));
        }
        let meta = ent.metadata()?;
        if meta.len() > MAX_FILE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel} is larger than {MAX_FILE} bytes"),
            ));
        }
        let mut file = File::open(ent.path())?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let mode = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            }
            #[cfg(not(unix))]
            {
                0o644
            }
        };
        out.push(ContextFile {
            path: rel,
            mode,
            bytes,
        });
    }
    Ok(())
}

fn pack_files(files: &[ContextFile]) -> Result<Vec<u8>, ApiError> {
    let mut ordered = files.to_vec();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));
    let mut out = Vec::new();
    writeln!(out, "{ARCHIVE_MAGIC}").map_err(|err| ApiError::bad_request(err.to_string()))?;
    writeln!(out, "{}", ordered.len()).map_err(|err| ApiError::bad_request(err.to_string()))?;
    for file in &ordered {
        check_rel_path(&file.path)?;
        writeln!(out, "{}", file.path).map_err(|err| ApiError::bad_request(err.to_string()))?;
        writeln!(
            out,
            "{:o} {} {}",
            file.mode & 0o777,
            file.bytes.len(),
            sha256(&file.bytes)
        )
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
        out.extend_from_slice(&file.bytes);
    }
    if out.len() as u64 > MAX_ARCHIVE {
        return Err(ApiError::file_too_large());
    }
    Ok(out)
}

fn check_rel_path(path: &str) -> Result<(), ApiError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\0')
        || path.contains('\n')
        || path.contains('\r')
    {
        return Err(ApiError::bad_request(format!("bad context path {path}")));
    }
    for component in Path::new(path).components() {
        match component {
            Component::Normal(text) => {
                let text = text.to_string_lossy();
                if text == "." || text == ".." || text.contains('\\') {
                    return Err(ApiError::bad_request(format!("bad context path {path}")));
                }
            }
            _ => return Err(ApiError::bad_request(format!("bad context path {path}"))),
        }
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_name_uses_main_and_rejects_dot_segments() {
        let image = parse_ref("myapp").unwrap();
        assert_eq!(image.name, "myapp");
        assert_eq!(image.tag, "main");
        let image = parse_ref("myapp:feature-auth").unwrap();
        assert_eq!(image.tag, "feature-auth");
        assert!(parse_ref("myapp:..").is_err());
        assert!(parse_ref("myapp:.").is_err());
        assert!(parse_ref("myapp:feature/auth").is_err());
        assert!(parse_ref(".hidden:main").is_err());
        assert!(parse_ref("myapp:").is_err());
    }

    #[test]
    fn pack_skips_git_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!("arena-ctx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::write(dir.join("src/main.py"), b"print(1)\n").unwrap();
        fs::write(dir.join("src/data.bin"), b"a\0b\n").unwrap();
        fs::write(dir.join(".git/config"), b"secret").unwrap();
        fs::write(dir.join("target/out"), b"built").unwrap();
        let archive = pack_dir(&dir).unwrap();
        let files = unpack(&archive).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].path, "src/data.bin");
        assert_eq!(files[0].bytes, b"a\0b\n");
        assert_eq!(files[1].path, "src/main.py");
        assert_eq!(files[1].bytes, b"print(1)\n");
        let reference = parse_ref("myapp:feature-auth").unwrap();
        let encoded = encode_request(&reference, "python@1.0.0", &archive);
        let (decoded, parent, files) = decode_request(&encoded).unwrap();
        assert_eq!(decoded, reference);
        assert_eq!(parent, "python@1.0.0");
        assert_eq!(files[0].bytes, b"a\0b\n");
        assert_eq!(files[1].path, "src/main.py");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn republish_replaces_the_tag_and_pins_the_parent() {
        let state = std::env::temp_dir().join(format!("arena-img-{}", unique_suffix()));
        let _ = fs::remove_dir_all(&state);
        let parent = state.join("templates/python/1.0.0");
        fs::create_dir_all(&parent).unwrap();
        for name in ["vmlinux", "rootfs.ext4", "snapshot", "mem"] {
            fs::write(parent.join(name), b"x").unwrap();
        }
        let manifest = serde_json::json!({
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
        });
        fs::write(parent.join("manifest.json"), manifest.to_string()).unwrap();
        let reference = parse_ref("myapp:feature-auth").unwrap();
        let first = vec![ContextFile {
            path: "src/main.py".into(),
            mode: 0o644,
            bytes: b"one".to_vec(),
        }];
        publish(&state, &reference, "python@1.0.0", &first).unwrap();
        let second = vec![ContextFile {
            path: "src/main.py".into(),
            mode: 0o644,
            bytes: b"two".to_vec(),
        }];
        publish(&state, &reference, "python@1.0.0", &second).unwrap();
        let catalog = load_catalog(&state.join("images")).unwrap();
        let image = resolve(&catalog, &reference).unwrap();
        let files = read_context(&image.dir).unwrap();
        assert_eq!(files[0].bytes, b"two");
        assert_eq!(image.manifest.parent, "python@1.0.0");
        assert_eq!(
            parent_pins(&state.join("images")),
            vec!["python@1.0.0".to_string()]
        );
        let main = parse_ref("myapp").unwrap();
        assert!(resolve(&catalog, &main).is_err());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn unpack_rejects_huge_count_overflow_traversal_and_newlines() {
        assert!(unpack(b"arena-context-v1\n99999999999999\n").is_err());
        let overflow = format!("arena-context-v1\n1\na.txt\n644 {} deadbeef\n", usize::MAX);
        assert!(unpack(overflow.as_bytes()).is_err());
        assert!(parse_parent("../../etc@1.0.0").is_err());
        assert!(check_rel_path("a\nb").is_err());
    }
}
