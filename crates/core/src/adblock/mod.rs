//! Ad and tracker blocking from standard filter lists (EasyList & co.),
//! compiled with Brave's adblock-rust engine. Lists are downloaded at runtime
//! (never embedded: licences), stored gzipped as `<dir>/<name>.txt.gz` with
//! an `index.json` (same layout as the Go original), refreshed in the
//! background, and compiled off the request path.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::models::{AdblockListSource, AdblockSettings};

const MAX_LIST_BYTES: usize = 32 << 20;
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ListSource {
    pub name: String,
    pub title: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    #[serde(default)]
    pub builtin: bool,
}

/// Built-in lists offered in the UI (downloaded on demand).
pub fn presets() -> Vec<ListSource> {
    [
        ("easylist", "EasyList (ads)", "https://easylist.to/easylist/easylist.txt", "GPLv3 / CC-BY-SA 3.0"),
        ("easyprivacy", "EasyPrivacy (trackers)", "https://easylist.to/easylist/easyprivacy.txt", "GPLv3 / CC-BY-SA 3.0"),
        (
            "fanboy-annoyance",
            "Fanboy's Annoyance (cookie banners, pop-ups)",
            "https://secure.fanboy.co.nz/fanboy-annoyance.txt",
            "GPLv3 / CC-BY-SA 3.0",
        ),
        (
            "peter-lowe",
            "Peter Lowe's ad and tracking server list",
            "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext",
            "custom, free for non-commercial use",
        ),
        ("adguard-base", "AdGuard Base", "https://filters.adtidy.org/extension/ublock/filters/2.txt", "GPLv3"),
        ("ublock-filters", "uBlock Origin filters", "https://ublockorigin.github.io/uAssets/filters/filters.txt", "GPLv3"),
        ("ublock-privacy", "uBlock Origin privacy", "https://ublockorigin.github.io/uAssets/filters/privacy.txt", "GPLv3"),
    ]
    .into_iter()
    .map(|(n, t, u, l)| ListSource { name: n.into(), title: t.into(), url: u.into(), license: l.into(), builtin: true })
    .collect()
}

/// Lists a policy uses when it enables adblock without naming any.
pub const DEFAULT_LISTS: &[&str] = &["easylist", "easyprivacy"];

pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexEntry {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub rules: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct IndexDoc {
    #[serde(default)]
    lists: std::collections::BTreeMap<String, IndexEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListMeta {
    #[serde(flatten)]
    pub source: ListSource,
    pub installed: bool,
    pub rules: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub updated: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// A compiled engine for one set of lists.
pub struct CompiledEngine {
    pub engine: adblock::Engine,
    pub network_rules: usize,
    pub cosmetic_rules: usize,
}

/// The outcome of checking one request.
#[derive(Debug, Clone, Default)]
pub struct Verdict {
    pub blocked: bool,
    pub rule: String,
    pub redirect: Option<String>,
}

impl CompiledEngine {
    pub fn compile(lists: &[String]) -> CompiledEngine {
        let mut set = adblock::lists::FilterSet::new(true);
        let (mut network_rules, mut cosmetic_rules) = (0, 0);
        for text in lists {
            let (n, c) = adblock::lists::parse_filters(text.lines(), false, Default::default());
            network_rules += n.len();
            cosmetic_rules += c.len();
            set.add_filter_list(text.clone(), Default::default());
        }
        CompiledEngine { engine: adblock::Engine::new_with_filter_set(set), network_rules, cosmetic_rules }
    }

    pub fn check(&self, url: &str, source_url: &str, typ: &str, method: &str) -> Verdict {
        let Ok(req) = adblock::request::Request::new(url, if source_url.is_empty() { url } else { source_url }, typ, method)
        else {
            return Verdict::default();
        };
        let r = self.engine.check_network_request(&req);
        Verdict { blocked: r.should_block(), rule: r.filter.and_then(|f| f.raw_line).unwrap_or_default(), redirect: r.redirect }
    }

    /// Element-hiding selectors for a page: site-specific ones plus generic
    /// class/id rules for classes and ids present in the HTML.
    pub fn cosmetic_selectors(&self, url: &str, html: &[u8]) -> Vec<String> {
        let res = self.engine.url_cosmetic_resources(url);
        let mut sel: Vec<String> = res.hide_selectors.iter().cloned().collect();
        if !res.generichide {
            let (classes, ids) = classes_and_ids(html);
            sel.extend(self.engine.hidden_class_id_selectors(&classes, &ids, &res.exceptions));
        }
        // Injected verbatim into <style>: refuse anything that could escape it.
        sel.retain(|s| !s.is_empty() && !s.contains(['<', '{', '}', '\\']));
        sel.sort();
        sel.dedup();
        sel
    }
}

static CLASS_RE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r#"(?i)\sclass\s*=\s*["']([^"']{1,500})["']"#).unwrap());
static ID_RE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r#"(?i)\sid\s*=\s*["']([^"'\s]{1,200})["']"#).unwrap());

fn classes_and_ids(html: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut classes = HashSet::new();
    for c in CLASS_RE.captures_iter(html) {
        for cl in String::from_utf8_lossy(&c[1]).split_whitespace() {
            classes.insert(cl.to_string());
        }
    }
    let ids: HashSet<String> = ID_RE.captures_iter(html).map(|c| String::from_utf8_lossy(&c[1]).into_owned()).collect();
    (classes.into_iter().collect(), ids.into_iter().collect())
}

/// Build the stylesheet injected into pages (one rule per selector so a
/// selector the browser rejects cannot void the others).
pub fn cosmetic_css(selectors: &[String]) -> String {
    selectors.iter().map(|s| format!("{s}{{display:none!important}}\n")).collect()
}

/// Insert a `<style>` before `</head>` (or after `<body ...>`, else at the top).
pub fn inject_style(body: &[u8], css: &str) -> Vec<u8> {
    let tag = format!("<style id=\"webfilter-adblock\">\n{css}</style>");
    let lower = body.to_ascii_lowercase();
    let find = |n: &[u8]| lower.windows(n.len()).position(|w| w == n);
    let at = if let Some(i) = find(b"</head>") {
        i
    } else if let Some(i) = find(b"<body") {
        body[i..].iter().position(|&c| c == b'>').map(|j| i + j + 1).unwrap_or(0)
    } else {
        0
    };
    [&body[..at], tag.as_bytes(), &body[at..]].concat()
}

fn looks_like_html(body: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&body[..body.len().min(1024)]).trim().to_ascii_lowercase();
    head.starts_with("<!doctype html") || head.starts_with("<html") || head.contains("<head>") || head.contains("<body")
}

struct Cached {
    engine: Option<Arc<CompiledEngine>>,
    mtimes: HashMap<String, SystemTime>,
    checked: Option<Instant>,
    building: bool,
}

struct Config {
    dir: PathBuf,
    custom: Vec<AdblockListSource>,
    update_hours: i64,
}

pub struct AdblockStore {
    cfg: RwLock<Config>,
    engines: Mutex<HashMap<String, Cached>>,
    wanted: Mutex<HashSet<String>>,
    wake: Notify,
    index_lock: Mutex<()>,
}

impl AdblockStore {
    pub fn new(s: &AdblockSettings) -> AdblockStore {
        AdblockStore {
            cfg: RwLock::new(Config { dir: PathBuf::from(&s.dir), custom: s.custom_lists.clone(), update_hours: s.update_hours }),
            engines: Mutex::new(HashMap::new()),
            wanted: Mutex::new(HashSet::new()),
            wake: Notify::new(),
            index_lock: Mutex::new(()),
        }
    }

    pub fn apply(&self, s: &AdblockSettings) {
        let mut c = self.cfg.write();
        if c.dir != s.dir {
            self.engines.lock().clear();
        }
        c.dir = PathBuf::from(&s.dir);
        c.custom = s.custom_lists.clone();
        c.update_hours = s.update_hours;
    }

    pub fn dir(&self) -> PathBuf {
        self.cfg.read().dir.clone()
    }

    pub fn catalog(&self) -> Vec<ListSource> {
        let mut out = presets();
        let preset_names: Vec<String> = out.iter().map(|p| p.name.clone()).collect();
        for c in &self.cfg.read().custom {
            if valid_name(&c.name) && !preset_names.contains(&c.name) {
                out.push(ListSource {
                    name: c.name.clone(),
                    title: c.name.clone(),
                    url: c.url.clone(),
                    license: String::new(),
                    builtin: false,
                });
            }
        }
        out
    }

    pub fn source(&self, name: &str) -> Option<ListSource> {
        self.catalog().into_iter().find(|s| s.name == name)
    }

    fn list_path(&self, name: &str) -> PathBuf {
        self.dir().join(format!("{name}.txt.gz"))
    }

    fn read_index(&self) -> IndexDoc {
        std::fs::read(self.dir().join("index.json")).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default()
    }

    /// Read-modify-write index.json under the index lock.
    fn update_index(&self, f: impl FnOnce(&mut IndexDoc)) {
        let _g = self.index_lock.lock();
        let mut doc = self.read_index();
        f(&mut doc);
        if let Ok(data) = serde_json::to_vec_pretty(&doc) {
            let _ = crate::config::atomic_write(&self.dir().join("index.json"), &data);
        }
    }

    pub fn status(&self) -> Vec<ListMeta> {
        let idx = self.read_index();
        self.catalog()
            .into_iter()
            .map(|src| {
                let e = idx.lists.get(&src.name).cloned().unwrap_or_default();
                ListMeta {
                    installed: self.list_path(&src.name).exists(),
                    rules: e.rules,
                    updated: e.updated,
                    error: e.error,
                    source: src,
                }
            })
            .collect()
    }

    /// Download (and validate) one list now.
    pub async fn download(&self, name: &str) -> Result<ListMeta, String> {
        let src = self.source(name).ok_or_else(|| format!("unknown adblock list {name:?}"))?;
        let dir = self.dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let result = self.fetch_list(&src).await;
        let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let url = src.url.clone();
        let res2 = result.clone();
        let now2 = now.clone();
        self.update_index(move |doc| {
            let entry = doc.lists.entry(name.to_string()).or_default();
            entry.url = url;
            match &res2 {
                Ok(rules) => {
                    entry.rules = *rules;
                    entry.updated = now2;
                    entry.error.clear();
                }
                Err(err) => entry.error = err.clone(),
            }
        });
        let rules = result?;
        self.invalidate();
        Ok(ListMeta { source: src, installed: true, rules, updated: now, error: String::new() })
    }

    async fn fetch_list(&self, src: &ListSource) -> Result<i64, String> {
        let (status, _, body) = crate::proxy::upstream::fetch(
            http::Method::GET,
            &src.url,
            &[],
            bytes::Bytes::new(),
            Duration::from_secs(300),
            MAX_LIST_BYTES,
        )
        .await
        .map_err(|e| format!("download {}: {e}", src.url))?;
        if status != http::StatusCode::OK {
            return Err(format!("download {}: HTTP {}", src.url, status.as_u16()));
        }
        if looks_like_html(&body) {
            return Err(format!("download {}: got an HTML page, not a filter list", src.url));
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        let (n, c) = adblock::lists::parse_filters(text.lines(), false, Default::default());
        let rules = (n.len() + c.len()) as i64;
        if rules == 0 {
            return Err(format!("download {}: no usable rules", src.url));
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&body).map_err(|e| e.to_string())?;
        let data = gz.finish().map_err(|e| e.to_string())?;
        crate::config::atomic_write(&self.list_path(&src.name), &data).map_err(|e| e.to_string())?;
        Ok(rules)
    }

    pub fn delete(&self, name: &str) -> Result<(), String> {
        if !valid_name(name) {
            return Err(format!("invalid list name {name:?}"));
        }
        match std::fs::remove_file(self.list_path(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
            _ => {}
        }
        self.update_index(|doc| {
            doc.lists.remove(name);
        });
        self.invalidate();
        Ok(())
    }

    fn invalidate(&self) {
        for c in self.engines.lock().values_mut() {
            c.checked = None;
        }
    }

    fn key(lists: &[String]) -> (String, Vec<String>) {
        let mut names: Vec<String> = lists.iter().map(|l| l.trim().to_ascii_lowercase()).filter(|l| valid_name(l)).collect();
        names.sort();
        names.dedup();
        (names.join(","), names)
    }

    fn stat(&self, names: &[String]) -> (HashMap<String, SystemTime>, Vec<String>) {
        let mut m = HashMap::new();
        let mut missing = vec![];
        for n in names {
            match std::fs::metadata(self.list_path(n)).and_then(|md| md.modified()) {
                Ok(t) => {
                    m.insert(n.clone(), t);
                }
                Err(_) => missing.push(n.clone()),
            }
        }
        (m, missing)
    }

    fn read_lists(&self, names: &[String]) -> Vec<String> {
        names
            .iter()
            .filter_map(|n| {
                let f = std::fs::File::open(self.list_path(n)).ok()?;
                let mut s = String::new();
                flate2::read::GzDecoder::new(f).take(MAX_LIST_BYTES as u64 * 4).read_to_string(&mut s).ok()?;
                Some(s)
            })
            .collect()
    }

    /// The engine for `lists`, never blocking the caller: returns the last
    /// built engine (or None = fail open) and (re)compiles in the background.
    pub fn engine(self: &Arc<Self>, lists: &[String]) -> Option<Arc<CompiledEngine>> {
        let (key, names) = Self::key(lists);
        if key.is_empty() {
            return None;
        }
        let (eng, stale) = {
            let mut e = self.engines.lock();
            let c =
                e.entry(key.clone()).or_insert(Cached { engine: None, mtimes: HashMap::new(), checked: None, building: false });
            let stale = c.checked.is_none_or(|t| t.elapsed() > CHECK_INTERVAL);
            if stale {
                c.checked = Some(Instant::now());
            }
            (c.engine.clone(), stale)
        };
        if !stale {
            return eng;
        }
        let (mtimes, missing) = self.stat(&names);
        if !missing.is_empty() {
            self.wanted.lock().extend(missing);
            self.wake.notify_one();
        }
        let need = {
            let mut e = self.engines.lock();
            let c = e.get_mut(&key).unwrap();
            let need = !c.building && !mtimes.is_empty() && c.mtimes != mtimes;
            if need {
                c.building = true;
            }
            need
        };
        if need {
            let me = self.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                let built = CompiledEngine::compile(&me.read_lists(&names));
                tracing::info!(
                    "adblock: engine ready for {key} ({} network, {} cosmetic rules, {:?})",
                    built.network_rules,
                    built.cosmetic_rules,
                    started.elapsed()
                );
                let mut e = me.engines.lock();
                if let Some(c) = e.get_mut(&key) {
                    c.building = false;
                    c.engine = Some(Arc::new(built));
                    c.mtimes = mtimes;
                }
            });
        }
        eng
    }

    /// Lists in `lists` that are not downloaded yet, and whether their
    /// first engine is still compiling. Meanwhile requests pass unfiltered
    /// (fail open).
    pub fn readiness(&self, lists: &[String]) -> (Vec<String>, bool) {
        let (key, names) = Self::key(lists);
        let (_, missing) = self.stat(&names);
        let compiling = self.engines.lock().get(&key).is_some_and(|c| c.building && c.engine.is_none());
        (missing, compiling)
    }

    /// Compile synchronously (tests, diagnostics).
    pub fn engine_sync(&self, lists: &[String]) -> Option<Arc<CompiledEngine>> {
        let (key, names) = Self::key(lists);
        if key.is_empty() {
            return None;
        }
        let (mtimes, _) = self.stat(&names);
        let eng = Arc::new(CompiledEngine::compile(&self.read_lists(&names)));
        self.engines
            .lock()
            .insert(key, Cached { engine: Some(eng.clone()), mtimes, checked: Some(Instant::now()), building: false });
        Some(eng)
    }

    /// Keep referenced (and requested) lists downloaded and fresh.
    pub fn spawn_refresher(self: Arc<Self>, refs: impl Fn() -> Vec<String> + Send + Sync + 'static) {
        tokio::spawn(async move {
            let mut failed: HashMap<String, Instant> = HashMap::new();
            loop {
                let mut names: HashSet<String> = refs().into_iter().collect();
                names.extend(std::mem::take(&mut *self.wanted.lock()));
                let max_age = Duration::from_secs(self.cfg.read().update_hours.max(1) as u64 * 3600);
                let idx = self.read_index();
                for n in names {
                    if self.source(&n).is_none() || failed.get(&n).is_some_and(|t| t.elapsed() < Duration::from_secs(900)) {
                        continue;
                    }
                    let fresh = idx
                        .lists
                        .get(&n)
                        .filter(|_| self.list_path(&n).exists())
                        .and_then(|e| chrono::DateTime::parse_from_rfc3339(&e.updated).ok())
                        .is_some_and(|t| {
                            (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).to_std().unwrap_or_default() < max_age
                        });
                    if fresh {
                        continue;
                    }
                    match self.download(&n).await {
                        Ok(m) => {
                            failed.remove(&n);
                            tracing::info!("adblock: list {n} updated ({} rules)", m.rules);
                        }
                        Err(e) => {
                            failed.insert(n.clone(), Instant::now());
                            tracing::warn!("adblock: list {n} download failed: {e}");
                        }
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                    _ = self.wake.notified() => {}
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_and_cosmetics() {
        let list =
            "||ads.example^\n@@||ads.example/allowed.js\nexample.com##.sponsor\n##.ad-banner\n##div[onclick<x]\n".to_string();
        let e = CompiledEngine::compile(&[list]);
        let v = e.check("https://ads.example/x.js", "https://example.com/", "script", "GET");
        assert!(v.blocked && v.rule.contains("ads.example"), "{v:?}");
        assert!(!e.check("https://ads.example/allowed.js", "https://example.com/", "script", "GET").blocked);
        assert!(!e.check("https://cdn.example/x.js", "https://example.com/", "script", "GET").blocked);
        let sel = e.cosmetic_selectors("https://example.com/", b"<div class=\"ad-banner other\"></div>");
        assert!(sel.contains(&".sponsor".to_string()) && sel.contains(&".ad-banner".to_string()), "{sel:?}");
        let out = inject_style(b"<html><head></head><body>x</body></html>", &cosmetic_css(&sel));
        assert!(String::from_utf8(out).unwrap().contains(".sponsor{display:none!important}\n</style></head>"));
        assert!(valid_name("easylist") && !valid_name("-x") && !valid_name("A"));
    }

    #[test]
    fn index_updates_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let st = AdblockStore::new(&AdblockSettings { dir: dir.path().to_string_lossy().into_owned(), ..Default::default() });
        let set = |rules, updated: &str| {
            st.update_index(|doc| {
                let e = doc.lists.entry("easylist".into()).or_default();
                e.rules = rules;
                e.updated = updated.into();
            })
        };
        set(1, "2026-01-01T00:00:00Z");
        set(2, "2026-02-01T00:00:00Z");
        let idx = st.read_index();
        assert_eq!((idx.lists["easylist"].rules, idx.lists["easylist"].updated.as_str()), (2, "2026-02-01T00:00:00Z"));
        st.delete("easylist").unwrap();
        assert!(!st.read_index().lists.contains_key("easylist"));
        assert!(st.status().iter().all(|m| m.rules == 0 && !m.installed));
    }
}
