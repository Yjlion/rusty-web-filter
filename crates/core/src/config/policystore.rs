use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::fsutil::atomic_write;
use crate::models::Policy;

#[derive(Debug, thiserror::Error)]
pub enum PolicyStoreError {
    #[error("policy not found")]
    NotFound,
    #[error("policy already exists")]
    Exists,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Filesystem-safe filename stem: every char outside `[A-Za-z0-9_-]` -> `_`.
pub fn safe_name(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect()
}

/// `policies/*.json`, one file per policy; the file is the source of truth.
#[derive(Debug, Clone)]
pub struct PolicyStore {
    pub dir: PathBuf,
}

impl PolicyStore {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        PolicyStore { dir: dir.as_ref().to_path_buf() }
    }

    fn path_for(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{}.json", safe_name(name)))
    }

    /// All policies sorted by filename (the within-tier tie-break order).
    pub fn list(&self) -> Result<Vec<Policy>> {
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e).with_context(|| format!("read policies dir {}", self.dir.display())),
        };
        let mut names: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| !t.is_dir()).unwrap_or(false))
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        names.sort();
        names.iter().map(|p| Self::load_file(p)).collect()
    }

    fn load_file(path: &Path) -> Result<Policy> {
        let data = std::fs::read(path).with_context(|| format!("read policy {}", path.display()))?;
        Policy::from_json(&data).with_context(|| format!("parse policy {}", path.display()))
    }

    pub fn get(&self, name: &str) -> Result<Policy, PolicyStoreError> {
        let path = self.path_for(name);
        if !path.exists() {
            return Err(PolicyStoreError::NotFound);
        }
        Ok(Self::load_file(&path)?)
    }

    pub fn create(&self, p: &Policy) -> Result<(), PolicyStoreError> {
        if self.path_for(&p.name).exists() {
            return Err(PolicyStoreError::Exists);
        }
        Ok(self.write(p)?)
    }

    /// Replace `old_name` with `p`, renaming the file when the name changes.
    pub fn update(&self, old_name: &str, p: &Policy) -> Result<(), PolicyStoreError> {
        let old = self.path_for(old_name);
        if !old.exists() {
            return Err(PolicyStoreError::NotFound);
        }
        let new = self.path_for(&p.name);
        if new != old && new.exists() {
            return Err(PolicyStoreError::Exists);
        }
        self.write(p)?;
        if new != old {
            std::fs::remove_file(&old).context("remove old policy file")?;
        }
        Ok(())
    }

    pub fn delete(&self, name: &str) -> Result<(), PolicyStoreError> {
        match std::fs::remove_file(self.path_for(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(PolicyStoreError::NotFound),
            Err(e) => Err(anyhow::Error::from(e).context("delete policy").into()),
        }
    }

    /// Write the full document (never a partial body - see settingsvc).
    pub fn write(&self, p: &Policy) -> Result<()> {
        atomic_write(&self.path_for(&p.name), p.to_json_pretty().as_bytes()).context("write policy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud() {
        let dir = tempfile::tempdir().unwrap();
        let s = PolicyStore::new(dir.path());
        assert!(s.list().unwrap().is_empty());
        s.create(&Policy::named("kids room")).unwrap();
        assert!(dir.path().join("kids_room.json").exists());
        assert!(matches!(s.create(&Policy::named("kids room")), Err(PolicyStoreError::Exists)));
        s.update("kids room", &Policy::named("teen")).unwrap();
        assert!(!dir.path().join("kids_room.json").exists());
        assert_eq!(s.get("teen").unwrap().name, "teen");
        s.create(&Policy::named("a")).unwrap();
        let names: Vec<_> = s.list().unwrap().into_iter().map(|p| p.name).collect();
        assert_eq!(names, vec!["a", "teen"]);
        assert!(matches!(s.update("a", &Policy::named("teen")), Err(PolicyStoreError::Exists)));
        s.delete("a").unwrap();
        assert!(matches!(s.delete("a"), Err(PolicyStoreError::NotFound)));
    }
}
