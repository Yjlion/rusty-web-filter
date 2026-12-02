//! Shared domain-category blocklists (`categories/<name>/domains[.gz]`).
//!
//! Sets above 100k domains are held as sorted 64-bit FNV-1a hashes (~8 MB
//! instead of ~100 MB of strings); a collision can only over-block.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const CHECK_INTERVAL: Duration = Duration::from_secs(60);
const HASH_SET_THRESHOLD: usize = 100_000;

pub fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

#[derive(Debug, Default)]
pub enum DomainSet {
    #[default]
    Empty,
    Exact(HashSet<String>),
    Hashed(Vec<u64>),
}

impl DomainSet {
    pub fn contains(&self, d: &str) -> bool {
        match self {
            DomainSet::Empty => false,
            DomainSet::Exact(s) => s.contains(d),
            DomainSet::Hashed(h) => h.binary_search(&fnv1a(d)).is_ok(),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            DomainSet::Empty => 0,
            DomainSet::Exact(s) => s.len(),
            DomainSet::Hashed(h) => h.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn build(r: impl Read) -> DomainSet {
        let mut exact: Option<HashSet<String>> = Some(HashSet::new());
        let mut hashes = Vec::new();
        for line in BufReader::new(r).lines() {
            let Ok(line) = line else { break };
            let line = line.trim().to_ascii_lowercase();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            hashes.push(fnv1a(&line));
            if let Some(e) = &mut exact {
                e.insert(line);
                if e.len() > HASH_SET_THRESHOLD {
                    exact = None;
                }
            }
        }
        match exact {
            Some(e) => DomainSet::Exact(e),
            None => {
                hashes.sort_unstable();
                hashes.dedup();
                DomainSet::Hashed(hashes)
            }
        }
    }

    /// Whether `host` or any parent domain (excluding the bare TLD) is listed.
    pub fn matches_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = host.as_str();
        while let Some(i) = rest.find('.') {
            if self.contains(rest) {
                return true;
            }
            rest = &rest[i + 1..];
        }
        false
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CategoryMeta {
    pub name: String,
    #[serde(default)]
    pub count: i64,
    #[serde(default)]
    pub updated: String,
}

struct Entry {
    mtime: Option<SystemTime>,
    set: Arc<DomainSet>,
    checked: Instant,
}

/// Lazily-loaded, mtime-checked category sets.
pub struct CategoryStore {
    base: Mutex<PathBuf>,
    cache: Mutex<HashMap<String, Entry>>,
}

impl CategoryStore {
    pub fn new(base: impl AsRef<Path>) -> CategoryStore {
        CategoryStore { base: Mutex::new(base.as_ref().to_path_buf()), cache: Mutex::new(HashMap::new()) }
    }

    pub fn base(&self) -> PathBuf {
        self.base.lock().clone()
    }

    /// Re-point at another directory (a hot settings change).
    pub fn configure(&self, base: impl AsRef<Path>) {
        let new = base.as_ref().to_path_buf();
        let mut b = self.base.lock();
        if *b != new {
            *b = new;
            self.cache.lock().clear();
        }
    }

    /// Drop a cached set so the next lookup reloads it.
    pub fn invalidate(&self, name: &str) {
        self.cache.lock().remove(name);
    }

    fn index(&self) -> serde_json::Map<String, serde_json::Value> {
        std::fs::read(self.base().join("index.json"))
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default()
    }

    pub fn list(&self) -> Vec<CategoryMeta> {
        self.index().get("categories").and_then(|c| serde_json::from_value(c.clone()).ok()).unwrap_or_default()
    }

    /// The index document minus the category list.
    pub fn index_meta(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut m = self.index();
        m.remove("categories");
        m
    }

    fn domains_file(base: &Path, name: &str) -> Option<(PathBuf, bool, SystemTime)> {
        for (f, gz) in [("domains.gz", true), ("domains", false)] {
            let p = base.join(name).join(f);
            if let Ok(md) = std::fs::metadata(&p) {
                return Some((p, gz, md.modified().unwrap_or(SystemTime::UNIX_EPOCH)));
            }
        }
        None
    }

    pub fn domains(&self, name: &str) -> Arc<DomainSet> {
        let now = Instant::now();
        if let Some(e) = self.cache.lock().get(name)
            && now.duration_since(e.checked) < CHECK_INTERVAL
        {
            return e.set.clone();
        }
        // Reject path tricks in category names outright.
        if name.is_empty() || name.contains(['/', '\\']) || name.starts_with('.') {
            return Arc::new(DomainSet::Empty);
        }
        let base = self.base();
        let Some((path, gz, mtime)) = Self::domains_file(&base, name) else {
            self.cache.lock().insert(name.into(), Entry { mtime: None, set: Arc::new(DomainSet::Empty), checked: now });
            return Arc::new(DomainSet::Empty);
        };
        if let Some(e) = self.cache.lock().get_mut(name)
            && e.mtime == Some(mtime)
        {
            e.checked = now;
            return e.set.clone();
        }
        let set = Arc::new(match std::fs::File::open(&path) {
            Ok(f) if gz => DomainSet::build(flate2::read::GzDecoder::new(f)),
            Ok(f) => DomainSet::build(f),
            Err(_) => DomainSet::Empty,
        });
        tracing::debug!("categories: loaded {name} ({} domains)", set.len());
        self.cache.lock().insert(name.into(), Entry { mtime: Some(mtime), set: set.clone(), checked: now });
        set
    }

    pub fn host_matches(&self, host: &str, name: &str) -> bool {
        self.domains(name).matches_host(host)
    }

    /// First category in `names` containing `host` (or a parent of it).
    pub fn match_any<'a>(&self, host: &str, names: &'a [String]) -> Option<&'a str> {
        names.iter().filter(|n| !n.is_empty()).find(|n| self.host_matches(host, n)).map(|s| s.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn exact_and_gz_and_parents() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("porn")).unwrap();
        std::fs::write(dir.path().join("porn/domains"), "# c\nbad.com\nEvil.org\n").unwrap();
        std::fs::create_dir_all(dir.path().join("bank")).unwrap();
        let mut gz = flate2::write::GzEncoder::new(std::fs::File::create(dir.path().join("bank/domains.gz")).unwrap(), Default::default());
        gz.write_all(b"chase.com\n").unwrap();
        gz.finish().unwrap();
        let s = CategoryStore::new(dir.path());
        assert!(s.host_matches("www.bad.com", "porn"));
        assert!(s.host_matches("evil.org.", "porn"));
        assert!(!s.host_matches("com", "porn"));
        assert!(!s.host_matches("notbad.com", "porn"));
        let names = vec!["porn".to_string(), "bank".to_string()];
        assert_eq!(s.match_any("x.chase.com", &names), Some("bank"));
        assert_eq!(s.match_any("x.com", &names), None);
        assert!(!s.host_matches("a.com", "../etc"));
    }

    #[test]
    fn hashed_set() {
        let mut data = String::new();
        for i in 0..100_050 {
            data.push_str(&format!("d{i}.example\n"));
        }
        let set = DomainSet::build(data.as_bytes());
        assert!(matches!(set, DomainSet::Hashed(_)));
        assert!(set.matches_host("www.d77.example"));
        assert!(!set.matches_host("nope.example"));
    }
}
