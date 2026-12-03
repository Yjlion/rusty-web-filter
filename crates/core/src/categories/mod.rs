//! Shared domain-category blocklists (`categories/<name>/domains[.gz]`).
//!
//! Sets above 100k domains are held as sorted 64-bit FNV-1a hashes (~8 MB
//! instead of ~100 MB of strings); a collision can only over-block.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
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
        std::fs::read(self.base().join("index.json")).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default()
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
        let mut gz =
            flate2::write::GzEncoder::new(std::fs::File::create(dir.path().join("bank/domains.gz")).unwrap(), Default::default());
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

// ------------------------------------------------------------------ download

pub const DEFAULT_LIST_BASE_URL: &str = "https://dbl.ipfire.org/lists/";
pub const KNOWN_REMOTE_CATEGORIES: &[&str] = &[
    "ads",
    "dating",
    "doh",
    "gambling",
    "games",
    "malware",
    "phishing",
    "piracy",
    "porn",
    "shopping",
    "smart-tv",
    "social",
    "streaming",
    "violence",
];
const MAX_CATEGORY_BYTES: usize = 64 << 20;
static INDEX_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

pub fn valid_category_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && name.chars().all(|c| c == '_' || c == '-' || c == '.' || c.is_alphanumeric())
}

/// A category as the UI and CLI list it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CategoryStatus {
    pub name: String,
    pub installed: bool,
    /// Offered by the default list source.
    pub known: bool,
    pub count: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub updated: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct IndexDoc {
    #[serde(default)]
    source: String,
    #[serde(default)]
    updated: String,
    #[serde(default)]
    categories: Vec<CategoryMeta>,
}

fn read_index(dir: &Path) -> IndexDoc {
    std::fs::read(dir.join("index.json")).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default()
}

fn write_index(dir: &Path, mut doc: IndexDoc) -> std::io::Result<()> {
    doc.categories.sort_by(|a, b| a.name.cmp(&b.name));
    crate::config::atomic_write(&dir.join("index.json"), &serde_json::to_vec_pretty(&doc).unwrap_or_default())
}

/// Write a de-duplicated, lowercased domain list as gzip; returns the count.
pub fn write_clean_gz(path: &Path, text: &str) -> std::io::Result<i64> {
    use std::io::Write;
    let mut seen = HashSet::new();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut count = 0;
    for line in text.lines() {
        let l = line.trim().to_ascii_lowercase();
        if l.is_empty() || l.starts_with('#') || !seen.insert(fnv1a(&l)) {
            continue;
        }
        gz.write_all(l.as_bytes())?;
        gz.write_all(b"\n")?;
        count += 1;
    }
    crate::config::atomic_write(path, &gz.finish()?)?;
    Ok(count)
}

impl CategoryStore {
    /// Download one category list (`<base>/<name>/domains.txt`) into
    /// `<dir>/<name>/domains.gz` and record it in index.json.
    pub async fn download(&self, name: &str, base_url: Option<&str>) -> Result<CategoryMeta, String> {
        if !valid_category_name(name) {
            return Err(format!("invalid category name {name:?}"));
        }
        // An explicit URL wins; otherwise the mirror the lists came from.
        let recorded = self.source();
        let mut base = base_url
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| if recorded.is_empty() { DEFAULT_LIST_BASE_URL.to_string() } else { recorded });
        if !base.ends_with('/') {
            base.push('/');
        }
        let url = format!("{base}{name}/domains.txt");
        let (status, _, body) = crate::proxy::upstream::fetch(
            http::Method::GET,
            &url,
            &[],
            bytes::Bytes::new(),
            std::time::Duration::from_secs(600),
            MAX_CATEGORY_BYTES,
        )
        .await
        .map_err(|e| format!("download {url}: {e}"))?;
        if status != http::StatusCode::OK {
            return Err(format!("download {url}: HTTP {}", status.as_u16()));
        }
        let dir = self.base();
        let text = String::from_utf8_lossy(&body).into_owned();
        let (dir2, name2) = (dir.clone(), name.to_string());
        let count = tokio::task::spawn_blocking(move || {
            let stage = dir2.join(format!(".dl-{name2}"));
            let _ = std::fs::remove_dir_all(&stage);
            std::fs::create_dir_all(&stage)?;
            let n = write_clean_gz(&stage.join("domains.gz"), &text)?;
            if n == 0 {
                let _ = std::fs::remove_dir_all(&stage);
                return Ok(0);
            }
            let dest = dir2.join(&name2);
            let _ = std::fs::remove_dir_all(&dest);
            std::fs::rename(&stage, &dest)?;
            Ok::<_, std::io::Error>(n)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("write {name}: {e}"))?;
        if count == 0 {
            return Err(format!("download {url}: list is empty"));
        }
        let meta =
            CategoryMeta { name: name.into(), count, updated: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string() };
        {
            let _g = INDEX_LOCK.lock();
            let mut doc = read_index(&dir);
            doc.source = base;
            doc.updated = meta.updated.clone();
            doc.categories.retain(|m| m.name != name);
            doc.categories.push(meta.clone());
            write_index(&dir, doc).map_err(|e| e.to_string())?;
        }
        self.invalidate(name);
        Ok(meta)
    }

    /// Base URL lists are downloaded from (recorded in index.json; empty =
    /// the default).
    pub fn source(&self) -> String {
        read_index(&self.base()).source
    }

    /// Every known or installed category with its install state.
    pub fn status(&self) -> Vec<CategoryStatus> {
        let installed = self.list();
        let mut names: Vec<String> = KNOWN_REMOTE_CATEGORIES.iter().map(|s| s.to_string()).collect();
        names.extend(installed.iter().map(|m| m.name.clone()));
        names.sort();
        names.dedup();
        let base = self.base();
        names
            .into_iter()
            .map(|name| {
                let meta = installed.iter().find(|m| m.name == name).cloned().unwrap_or_default();
                CategoryStatus {
                    installed: Self::domains_file(&base, &name).is_some(),
                    known: KNOWN_REMOTE_CATEGORIES.contains(&name.as_str()),
                    count: meta.count,
                    updated: meta.updated,
                    name,
                }
            })
            .collect()
    }

    /// What `update` with no names refreshes: installed categories plus the
    /// ones `referenced` (by policies), else every known category.
    pub fn default_update_names(&self, referenced: &[String]) -> Vec<String> {
        let mut names: Vec<String> = self.list().into_iter().map(|m| m.name).collect();
        names.extend(referenced.iter().filter(|n| valid_category_name(n)).cloned());
        names.sort();
        names.dedup();
        if names.is_empty() {
            names = KNOWN_REMOTE_CATEGORIES.iter().map(|s| s.to_string()).collect();
        }
        names
    }

    pub fn delete(&self, name: &str) -> Result<(), String> {
        if !valid_category_name(name) {
            return Err(format!("invalid category name {name:?}"));
        }
        let dir = self.base();
        match std::fs::remove_dir_all(dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
            _ => {}
        }
        let _g = INDEX_LOCK.lock();
        let mut doc = read_index(&dir);
        let before = doc.categories.len();
        doc.categories.retain(|m| m.name != name);
        if doc.categories.len() != before {
            write_index(&dir, doc).map_err(|e| e.to_string())?;
        }
        self.invalidate(name);
        Ok(())
    }
}
