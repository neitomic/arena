use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ApiError;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct TemplateSpec {
    pub schema: u32,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub base: Option<String>,
    pub guest: GuestSpec,
    pub rootfs: RootfsSpec,
    #[serde(default)]
    pub docker: DockerSpec,
    pub proxy: ProxySpec,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct GuestSpec {
    pub kernel_build: String,
    pub arch: String,
    pub agent_version: String,
    pub mem_mib: u32,
    pub vcpu: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct RootfsSpec {
    pub distro: String,
    pub suite: String,
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct DockerSpec {
    #[serde(default)]
    pub images: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProxySpec {
    pub apt: String,
    pub pip: String,
    pub npm: String,
    pub goproxy: String,
    pub cargo: String,
    pub registry_mirror: String,
    pub dns: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Manifest {
    pub schema: u32,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub parent: Option<String>,
    pub spec_sha256: String,
    pub artifact_sha256: String,
    pub firecracker_version: String,
    pub kernel_build: String,
    pub kernel_sha256: String,
    pub agent_version: String,
    pub built_at: String,
    pub mem_mib: u32,
    pub vcpu: u32,
    pub rootfs_bytes: u64,
    pub images: Vec<String>,
    #[serde(default)]
    pub volume_slots: u8,
    #[serde(default)]
    pub volume_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct Published {
    pub manifest: Manifest,
    pub dir: PathBuf,
}

pub fn parse_spec(text: &str) -> Result<TemplateSpec, ApiError> {
    let spec: TemplateSpec = toml::from_str(text)
        .map_err(|err| ApiError::bad_request(format!("template.toml: {err}")))?;
    validate_spec(&spec)?;
    Ok(spec)
}

pub fn validate_spec(spec: &TemplateSpec) -> Result<(), ApiError> {
    if spec.schema != 1 {
        return Err(ApiError::bad_request(format!(
            "unsupported template schema {}",
            spec.schema
        )));
    }
    Version::parse(&spec.version)
        .map_err(|err| ApiError::bad_request(format!("version: {err}")))?;
    if let Some(base) = &spec.base {
        parse_name_version(base)
            .map_err(|err| ApiError::bad_request(format!("base must be name@version ({err})")))?;
    }
    if spec.guest.mem_mib < 512 || spec.guest.vcpu == 0 {
        return Err(ApiError::bad_request(
            "guest mem_mib must be at least 512 and vcpu at least 1",
        ));
    }
    Ok(())
}

pub fn parse_name_version(pinned: &str) -> Result<(String, Version), String> {
    let (name, version) = pinned
        .rsplit_once('@')
        .ok_or_else(|| "missing @version".to_string())?;
    if name.is_empty() {
        return Err("empty name".into());
    }
    let version = Version::parse(version).map_err(|err| err.to_string())?;
    Ok((name.to_string(), version))
}

pub fn merge_specs(parent: &TemplateSpec, child: &TemplateSpec) -> TemplateSpec {
    let mut packages = parent.rootfs.packages.clone();
    for pkg in &child.rootfs.packages {
        if !packages.contains(pkg) {
            packages.push(pkg.clone());
        }
    }
    let mut images = parent.docker.images.clone();
    for image in &child.docker.images {
        if !images.contains(image) {
            images.push(image.clone());
        }
    }
    let mut merged = child.clone();
    merged.rootfs.packages = packages;
    merged.docker.images = images;
    merged
}

/// `postgres:16` becomes `library/postgres`. `org/app:tag` stays `org/app`.
pub fn hub_repository(image: &str) -> String {
    let name = image.split('@').next().unwrap_or(image);
    let name = name.rsplit_once(':').map(|(n, _)| n).unwrap_or(name);
    if name.contains('/') {
        name.to_string()
    } else {
        format!("library/{name}")
    }
}

pub fn select_version(published: &[Version], requested: Option<&str>) -> Result<Version, ApiError> {
    if let Some(raw) = requested {
        let want = Version::parse(raw)
            .map_err(|err| ApiError::bad_request(format!("template_version: {err}")))?;
        if published.iter().any(|v| v == &want) {
            return Ok(want);
        }
        return Err(ApiError::unknown_template(format!("no template @{raw}")));
    }
    published
        .iter()
        .filter(|v| v.pre.is_empty())
        .max()
        .cloned()
        .ok_or_else(|| ApiError::unknown_template("no stable template version is published"))
}

pub fn spec_sha256(
    spec: &TemplateSpec,
    parent_spec_sha256: Option<&str>,
    kernel_sha256: &str,
    agent_sha256: &str,
) -> String {
    let canonical = serde_json::json!({
        "spec": spec,
        "parent_spec_sha256": parent_spec_sha256,
        "kernel_sha256": kernel_sha256,
        "agent_sha256": agent_sha256,
    });
    hex::encode(Sha256::digest(canonical.to_string().as_bytes()))
}

pub fn load_catalog(templates_dir: &Path) -> Result<BTreeMap<String, Vec<Published>>, ApiError> {
    let mut out: BTreeMap<String, Vec<Published>> = BTreeMap::new();
    if !templates_dir.exists() {
        return Ok(out);
    }
    for name_ent in fs::read_dir(templates_dir)
        .map_err(|err| ApiError::bad_request(format!("templates dir: {err}")))?
    {
        let name_ent = name_ent.map_err(|err| ApiError::bad_request(err.to_string()))?;
        if !name_ent.path().is_dir() {
            continue;
        }
        for ver_ent in fs::read_dir(name_ent.path())
            .map_err(|err| ApiError::bad_request(format!("template version dir: {err}")))?
        {
            let ver_ent = ver_ent.map_err(|err| ApiError::bad_request(err.to_string()))?;
            let manifest_path = ver_ent.path().join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            let text = fs::read_to_string(&manifest_path)
                .map_err(|err| ApiError::bad_request(err.to_string()))?;
            let manifest: Manifest = serde_json::from_str(&text)
                .map_err(|err| ApiError::bad_request(format!("manifest: {err}")))?;
            if manifest.schema != 1 {
                return Err(ApiError::bad_request(format!(
                    "unsupported manifest schema {}",
                    manifest.schema
                )));
            }
            out.entry(manifest.name.clone())
                .or_default()
                .push(Published {
                    manifest,
                    dir: ver_ent.path(),
                });
        }
    }
    Ok(out)
}

pub fn resolve<'a>(
    catalog: &'a BTreeMap<String, Vec<Published>>,
    name: &str,
    version: Option<&str>,
) -> Result<&'a Published, ApiError> {
    let versions = catalog
        .get(name)
        .ok_or_else(|| ApiError::unknown_template(format!("no template {name}")))?;
    let parsed: Vec<(Version, &Published)> = versions
        .iter()
        .filter_map(|p| Version::parse(&p.manifest.version).ok().map(|v| (v, p)))
        .collect();
    let want = select_version(
        &parsed.iter().map(|(v, _)| v.clone()).collect::<Vec<_>>(),
        version,
    )?;
    parsed
        .into_iter()
        .find(|(v, _)| v == &want)
        .map(|(_, p)| p)
        .ok_or_else(|| ApiError::unknown_template(format!("no template {name}@{want}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        name: &str,
        version: &str,
        base: Option<&str>,
        pkgs: &[&str],
        images: &[&str],
    ) -> TemplateSpec {
        TemplateSpec {
            schema: 1,
            name: name.into(),
            version: version.into(),
            base: base.map(str::to_string),
            guest: GuestSpec {
                kernel_build: "fc-6.1-docker1".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                mem_mib: 4096,
                vcpu: 2,
            },
            rootfs: RootfsSpec {
                distro: "ubuntu".into(),
                suite: "noble".into(),
                packages: pkgs.iter().map(|s| (*s).to_string()).collect(),
            },
            docker: DockerSpec {
                images: images.iter().map(|s| (*s).to_string()).collect(),
            },
            proxy: ProxySpec {
                apt: "http://10.0.0.1:3128".into(),
                pip: "http://10.0.0.1:3141/root/pypi/+simple/".into(),
                npm: "http://10.0.0.1:4873/".into(),
                goproxy: "http://10.0.0.1:3000".into(),
                cargo: "sparse+http://10.0.0.1:3080/index/".into(),
                registry_mirror: "http://10.0.0.1:5000".into(),
                dns: "10.0.0.1".into(),
            },
        }
    }

    #[test]
    fn unpinned_base_is_rejected() {
        let spec = sample("node", "1.0.0", Some("base"), &[], &[]);
        let err = validate_spec(&spec).unwrap_err();
        assert_eq!(err.code, "bad_request");
    }

    #[test]
    fn merge_unions_packages_and_images() {
        let parent = sample("base", "1.0.0", None, &["curl", "git"], &[]);
        let child = sample(
            "compose",
            "1.0.0",
            Some("base@1.0.0"),
            &["git"],
            &["postgres:16"],
        );
        let merged = merge_specs(&parent, &child);
        assert_eq!(merged.rootfs.packages, vec!["curl", "git"]);
        assert_eq!(merged.docker.images, vec!["postgres:16"]);
    }

    #[test]
    fn hub_names() {
        assert_eq!(hub_repository("postgres:16"), "library/postgres");
        assert_eq!(hub_repository("library/redis:7"), "library/redis");
        assert_eq!(hub_repository("org/app:1"), "org/app");
    }

    #[test]
    fn default_version_skips_prereleases_and_uses_semver() {
        let versions = vec![
            Version::parse("1.9.0").unwrap(),
            Version::parse("1.10.0").unwrap(),
            Version::parse("1.11.0-rc.1").unwrap(),
        ];
        assert_eq!(
            select_version(&versions, None).unwrap().to_string(),
            "1.10.0"
        );
        assert_eq!(
            select_version(&versions, Some("1.11.0-rc.1"))
                .unwrap()
                .to_string(),
            "1.11.0-rc.1"
        );
        let only_pre = vec![Version::parse("1.0.0-rc.1").unwrap()];
        assert_eq!(select_version(&only_pre, None).unwrap_err().status, 404);
    }
}
