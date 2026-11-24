//! Bundled agent skill (`skills/arena/SKILL.md`) and installer.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const SKILL_NAME: &str = "arena";
pub const SKILL_MD: &str = include_str!("../skills/arena/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Agents,
    Claude,
    Codex,
    Grok,
}

impl Target {
    pub const ALL: [Target; 4] = [Target::Agents, Target::Claude, Target::Codex, Target::Grok];

    pub fn parse(raw: &str) -> Result<Vec<Target>, String> {
        match raw.to_ascii_lowercase().as_str() {
            "all" => Ok(Self::ALL.to_vec()),
            "agents" | "antigravity" | "agy" | "gemini" => Ok(vec![Target::Agents]),
            "claude" => Ok(vec![Target::Claude]),
            "codex" => Ok(vec![Target::Codex]),
            "grok" => Ok(vec![Target::Grok]),
            other => Err(format!(
                "unknown target {other:?} (expected all, agents, antigravity, claude, codex, or grok)"
            )),
        }
    }

    pub fn root_dir(self, home: &Path) -> PathBuf {
        match self {
            Target::Agents => home.join(".agents"),
            Target::Claude => home.join(".claude"),
            Target::Codex => home.join(".codex"),
            Target::Grok => home.join(".grok"),
        }
    }

    pub fn skill_dir(self, home: &Path) -> PathBuf {
        self.root_dir(home).join("skills").join(SKILL_NAME)
    }
}

/// Choose default targets when neither `--target` nor `--dir` is passed:
/// every known agent root that already exists under `home` (including `~/.gemini`
/// mapping to `~/.agents`), or `~/.agents` if none exist.
pub fn detect_targets(home: &Path) -> Vec<Target> {
    let found: Vec<Target> = Target::ALL
        .into_iter()
        .filter(|t| match t {
            Target::Agents => t.root_dir(home).is_dir() || home.join(".gemini").is_dir(),
            _ => t.root_dir(home).is_dir(),
        })
        .collect();
    if found.is_empty() {
        vec![Target::Agents]
    } else {
        found
    }
}

/// Write `SKILL.md` into `skill_dir`, replacing any existing symlink at `skill_dir`.
pub fn install_to(skill_dir: &Path) -> io::Result<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(skill_dir) {
        if meta.file_type().is_symlink() {
            fs::remove_file(skill_dir)?;
        }
    }
    fs::create_dir_all(skill_dir)?;
    let path = skill_dir.join("SKILL.md");
    fs::write(&path, SKILL_MD)?;
    Ok(path)
}

/// Remove an installed skill directory or symlink at `skill_dir`.
/// Returns `Ok(true)` if something was removed, `Ok(false)` if nothing existed.
pub fn uninstall_from(skill_dir: &Path) -> io::Result<bool> {
    let Ok(meta) = fs::symlink_metadata(skill_dir) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        fs::remove_file(skill_dir)?;
    } else {
        fs::remove_dir_all(skill_dir)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arena-skill-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bundled_skill_has_frontmatter_and_ext4_docs() {
        assert!(SKILL_MD.starts_with("---\nname: arena\n"));
        assert!(SKILL_MD.contains("virtio-blk"));
        assert!(SKILL_MD.contains("--persist NAME:DIR"));
    }

    #[test]
    fn detect_targets_falls_back_to_agents_and_finds_existing_roots() {
        let home = tmp_home("detect");
        assert_eq!(detect_targets(&home), vec![Target::Agents]);
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        assert_eq!(detect_targets(&home), vec![Target::Claude, Target::Codex]);
        fs::create_dir_all(home.join(".gemini")).unwrap();
        assert_eq!(
            detect_targets(&home),
            vec![Target::Agents, Target::Claude, Target::Codex]
        );
        assert_eq!(Target::parse("antigravity").unwrap(), vec![Target::Agents]);
        assert_eq!(Target::parse("agy").unwrap(), vec![Target::Agents]);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn install_replaces_dangling_symlink_and_uninstalls_cleanly() {
        let home = tmp_home("inst");
        let skills = home.join(".agents/skills");
        fs::create_dir_all(&skills).unwrap();
        let dest = skills.join("arena");
        std::os::unix::fs::symlink(home.join("does-not-exist"), &dest).unwrap();

        let written = install_to(&dest).unwrap();
        assert_eq!(written, dest.join("SKILL.md"));
        assert_eq!(fs::read_to_string(&written).unwrap(), SKILL_MD);
        assert!(uninstall_from(&dest).unwrap());
        assert!(!dest.exists());
        assert!(!uninstall_from(&dest).unwrap());
        let _ = fs::remove_dir_all(&home);
    }
}
