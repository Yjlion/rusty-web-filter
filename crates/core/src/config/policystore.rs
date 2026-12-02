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

/// A policy and the file it came from.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub file: String,
    pub policy: Policy,
}

/// A policy file that could not be loaded.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct PolicyLoadError {
    pub file: String,
    pub error: String,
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

    fn files(&self) -> Result<Vec<PathBuf>> {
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
        Ok(names)
    }

    /// Every policy file, sorted by filename (the within-tier tie-break
    /// order). A file that cannot be read or parsed is reported in the
    /// second list instead of failing the whole set: one bad file must never
    /// switch off every other policy.
    pub fn load_all(&self) -> Result<(Vec<LoadedPolicy>, Vec<PolicyLoadError>)> {
        let (mut ok, mut bad) = (vec![], vec![]);
        for path in self.files()? {
            let file = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            match Self::load_file(&path) {
                Ok(policy) => ok.push(LoadedPolicy { file, policy }),
                // The file name is reported separately: keep only the cause.
                Err(e) => bad.push(PolicyLoadError { file, error: e.root_cause().to_string() }),
            }
        }
        Ok((ok, bad))
    }

    /// The policies that load (broken files are skipped; see [`Self::load_all`]).
    pub fn list(&self) -> Result<Vec<Policy>> {
        Ok(self.load_all()?.0.into_iter().map(|l| l.policy).collect())
    }

    /// File stems of every policy file, whether it parses or not.
    pub fn file_stems(&self) -> Result<Vec<String>> {
        Ok(self.files()?.iter().filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned())).collect())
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

    #[test]
    fn broken_file_does_not_hide_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let s = PolicyStore::new(dir.path());
        s.create(&Policy::named("kids")).unwrap();
        std::fs::write(dir.path().join("zzz.json"), "{").unwrap();
        let (ok, bad) = s.load_all().unwrap();
        assert_eq!(ok.iter().map(|l| l.policy.name.as_str()).collect::<Vec<_>>(), vec!["kids"]);
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].file, "zzz.json");
        assert_eq!(s.list().unwrap().len(), 1);
    }
}
