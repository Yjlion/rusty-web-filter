//! The engine's shared, hot-reloaded runtime state.

mod policy_match;

pub use policy_match::*;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use tokio::sync::watch;

use crate::categories::CategoryStore;
use crate::certs::{Ca, LeafIssuer};
use crate::config::{PolicyLoadError, PolicyStore, load_settings};
use crate::logstore::LogStore;
use crate::models::{GlobalSettings, MitmMode, Policy};
use crate::settingsvc;

/// Adblock lists that active, adblock-enabled policies use (the defaults
/// when a policy names none), in first-use order.
pub fn adblock_lists_referenced<P: AsRef<Policy>>(policies: &[P]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for p in policies.iter().map(AsRef::as_ref).filter(|p| !p.inactive && p.adblock.enabled) {
        let lists = if p.adblock.lists.is_empty() {
            crate::adblock::DEFAULT_LISTS.iter().map(|s| s.to_string()).collect()
        } else {
            p.adblock.lists.clone()
        };
        for l in lists {
            if !out.contains(&l) {
                out.push(l);
            }
        }
    }
    out
}

/// Categories that active policies allow or block, sorted.
pub fn categories_referenced<P: AsRef<Policy>>(policies: &[P]) -> Vec<String> {
    let mut out: Vec<String> = policies
        .iter()
        .map(AsRef::as_ref)
        .filter(|p| !p.inactive)
        .flat_map(|p| p.url_filter.category_actions.keys().cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}

pub type MacLookup = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Point outbound connections at the configured upstream proxy (a value
/// the settings validation would reject leaves connections direct).
fn apply_parent_proxy(s: &GlobalSettings) {
    match crate::proxy::upstream::parse_parent_proxy(&s.upstream_proxy, &s.upstream_auth) {
        Ok(p) => crate::proxy::upstream::set_parent_proxy(p),
        Err(e) => {
            tracing::warn!("{e}; connecting directly");
            crate::proxy::upstream::set_parent_proxy(None);
        }
    }
}

/// One enforced policy (see [`Runtime::policy_entries`]).
#[derive(Debug, Clone)]
pub struct PolicyEntry {
    pub file: String,
    pub policy: Arc<Policy>,
    /// Set when the file no longer parses and this is its last good version.
    pub load_error: Option<String>,
}

impl PolicyEntry {
    /// The policy as the API serves it, plus `load_error` when broken.
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(&*self.policy).unwrap_or_default();
        if let (Some(e), serde_json::Value::Object(m)) = (&self.load_error, &mut v) {
            m.insert("load_error".into(), serde_json::Value::String(e.clone()));
        }
        v
    }
}

/// Shared state every front-end and addon reads.
pub struct Runtime {
    pub settings_path: PathBuf,
    settings: ArcSwap<GlobalSettings>,
    settings_tx: watch::Sender<Arc<GlobalSettings>>,
    policies: ArcSwap<Vec<Arc<Policy>>>,
    /// Source file of each entry in `policies` (same order).
    policy_files: parking_lot::Mutex<Vec<String>>,
    policy_errors: parking_lot::RwLock<Vec<PolicyLoadError>>,
    generation: AtomicU64,
    policy_store: PolicyStore,
    pub leaf_issuer: Arc<LeafIssuer>,
    pub logs: LogStore,
    pub categories: CategoryStore,
    pub adblock: Arc<crate::adblock::AdblockStore>,
    mac_lookup: parking_lot::RwLock<MacLookup>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime").field("settings_path", &self.settings_path).finish()
    }
}

impl Runtime {
    /// Load settings once and wire up the CA, log store, category store and
    /// the initial policy set.
    pub fn new(settings_path: impl AsRef<Path>) -> Result<Arc<Runtime>> {
        let settings_path = settings_path.as_ref().to_path_buf();
        let s = load_settings(&settings_path)?;
        Self::with_settings(settings_path, s)
    }

    /// Build a runtime from explicit settings (tests, embedders).
    pub fn with_settings(settings_path: PathBuf, s: GlobalSettings) -> Result<Arc<Runtime>> {
        let ca = Arc::new(Ca::load_or_create(&s.cert_dir)?);
        let leaf_issuer = Arc::new(LeafIssuer::new(ca)?);
        let logs = LogStore::open(s.db_path(), s.log_retention_days, s.log_requests, s.log_blocks)?;
        crate::neighbors::configure_oui(&s.oui_path);
        apply_parent_proxy(&s);
        let s = Arc::new(s);
        let (settings_tx, _) = watch::channel(s.clone());
        let rt = Arc::new(Runtime {
            settings_path,
            categories: CategoryStore::new(&s.categories_dir),
            adblock: Arc::new(crate::adblock::AdblockStore::new(&s.adblock)),
            policy_store: PolicyStore::new(&s.policies_dir),
            settings: ArcSwap::new(s),
            settings_tx,
            policies: ArcSwap::new(Arc::new(vec![])),
            policy_files: parking_lot::Mutex::new(vec![]),
            policy_errors: parking_lot::RwLock::new(vec![]),
            generation: AtomicU64::new(0),
            leaf_issuer,
            logs,
            mac_lookup: parking_lot::RwLock::new(Arc::new(crate::neighbors::lookup)),
        });
        rt.reload_policies();
        Ok(rt)
    }

    /// The live settings snapshot (immutable; swapped wholesale on reload).
    pub fn settings(&self) -> Arc<GlobalSettings> {
        self.settings.load_full()
    }

    /// Subscribe to applied settings changes.
    pub fn subscribe_settings(&self) -> watch::Receiver<Arc<GlobalSettings>> {
        self.settings_tx.subscribe()
    }

    pub fn policy_store(&self) -> &PolicyStore {
        &self.policy_store
    }

    /// Replace the MAC resolver (tests).
    pub fn set_mac_lookup(&self, f: MacLookup) {
        *self.mac_lookup.write() = f;
    }

    /// Apply a new settings document: hot fields take effect, the rest stay
    /// at their running values. Returns the fields that need a restart.
    pub fn apply_settings(&self, next: GlobalSettings) -> Vec<String> {
        let live = self.settings();
        let pending = settingsvc::restart_required(&live, &next);
        let merged = settingsvc::merge_hot(&live, &next);
        if merged == *live {
            return pending;
        }
        self.categories.configure(&merged.categories_dir);
        self.adblock.apply(&merged.adblock);
        apply_parent_proxy(&merged);
        self.logs.configure(merged.log_retention_days, merged.log_requests, merged.log_blocks);
        crate::neighbors::configure_oui(&merged.oui_path);
        let merged = Arc::new(merged);
        self.settings.store(merged.clone());
        self.settings_tx.send_replace(merged);
        pending
    }

    /// Re-read settings.json from disk and apply it.
    pub fn reload_settings(&self) {
        match load_settings(&self.settings_path) {
            Ok(next) => {
                let pending = self.apply_settings(next);
                if pending.is_empty() {
                    tracing::info!("settings: reloaded");
                } else {
                    tracing::info!("settings: reloaded; restart required for: {}", pending.join(","));
                }
            }
            Err(e) => tracing::warn!("settings: reload failed, keeping current settings: {e:#}"),
        }
    }

    /// Re-read every policies/*.json file. A file that fails to parse keeps
    /// its last good version (if it had one) instead of disappearing, so a
    /// half-saved or mistyped edit never switches filtering off.
    pub fn reload_policies(&self) {
        let (loaded, errors) = match self.policy_store.load_all() {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("policies: reload failed, keeping current policies: {e:#}");
                return;
            }
        };
        let mut files = self.policy_files.lock();
        let previous: std::collections::HashMap<String, Arc<Policy>> =
            files.iter().cloned().zip(self.policies().iter().cloned()).collect();
        let mut entries: Vec<(String, Arc<Policy>)> = loaded.into_iter().map(|l| (l.file, Arc::new(l.policy))).collect();
        for e in &errors {
            match previous.get(&e.file) {
                Some(old) => {
                    tracing::warn!("policies: {} is invalid, keeping its last good version: {}", e.file, e.error);
                    entries.push((e.file.clone(), old.clone()));
                }
                None => tracing::warn!("policies: {} is invalid and was skipped: {}", e.file, e.error),
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        tracing::info!("policies: loaded {} from {}", entries.len(), self.policy_store.dir.display());
        *files = entries.iter().map(|(f, _)| f.clone()).collect();
        self.policies.store(Arc::new(entries.into_iter().map(|(_, p)| p).collect()));
        *self.policy_errors.write() = errors;
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Policy files that failed to load on the last reload.
    pub fn policy_errors(&self) -> Vec<PolicyLoadError> {
        self.policy_errors.read().clone()
    }

    /// The enforced policy set with each entry's source file and, when that
    /// file is currently broken, the parse error (the entry is then its last
    /// good version). Admin views read this, not the disk, so they show what
    /// is actually applied.
    pub fn policy_entries(&self) -> Vec<PolicyEntry> {
        let files = self.policy_files.lock().clone();
        let policies = self.policies();
        let errors = self.policy_errors();
        files
            .into_iter()
            .zip(policies.iter().cloned())
            .map(|(file, policy)| {
                let load_error = errors.iter().find(|e| e.file == file).map(|e| e.error.clone());
                PolicyEntry { file, policy, load_error }
            })
            .collect()
    }

    /// Bumped on every policy reload (the ICAP ISTag).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub fn policies(&self) -> Arc<Vec<Arc<Policy>>> {
        self.policies.load_full()
    }

    /// The policy that applies to `client_ip` right now.
    pub fn get_policy(&self, client_ip: &str) -> Option<Arc<Policy>> {
        self.match_policy_at(client_ip, chrono::Local::now().naive_local()).1
    }

    pub fn match_policy_at(&self, client_ip: &str, now: chrono::NaiveDateTime) -> (PolicyMatch, Option<Arc<Policy>>) {
        let policies = self.policies();
        let lookup = self.mac_lookup.read().clone();
        let default = self.settings().default_policy.clone();
        let m = match_policy(&policies, client_ip, now, Some(&*lookup), default.as_deref());
        let p = m.index().map(|i| policies[i].clone());
        (m, p)
    }

    /// Adblock list names referenced by active, adblock-enabled policies.
    pub fn adblock_lists_in_use(&self) -> Vec<String> {
        adblock_lists_referenced(&self.policies())
    }

    /// Start the policy/settings directory watchers and background refreshers.
    pub fn start(self: &Arc<Self>) {
        let rt = self.clone();
        spawn_dir_watch(self.policy_store.dir.clone(), None, move || rt.reload_policies());
        if let Some(dir) = self.settings_path.parent() {
            let rt = self.clone();
            // Watch the directory (atomic rename replaces the file's inode),
            // but only react to the settings file: logs or databases next to
            // it would otherwise trigger a reload on every write.
            let name = self.settings_path.file_name().map(|n| n.to_os_string());
            spawn_dir_watch(if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir.to_path_buf() }, name, move || {
                rt.reload_settings()
            });
        }
        let rt = self.clone();
        self.adblock.clone().spawn_refresher(move || rt.adblock_lists_in_use());
    }
}

/// Whether `host` falls under a policy's MITM exclusions (decided per
/// client, unlike the Go original's process-wide union of every policy).
pub fn should_splice(policy: Option<&Policy>, host: &str, user_agent: Option<&str>) -> bool {
    let Some(p) = policy else { return false };
    let host = host.to_ascii_lowercase();
    let in_list = |sites: &[String]| {
        sites.iter().any(|s| {
            let d = s.trim().trim_start_matches("*.").to_ascii_lowercase();
            !d.is_empty() && (host == d || host.ends_with(&format!(".{d}")))
        })
    };
    match p.mitm.mode {
        MitmMode::Exclude => {
            if in_list(&p.mitm.sites) {
                return true;
            }
        }
        MitmMode::Include => {
            if !p.mitm.sites.is_empty() && !in_list(&p.mitm.sites) {
                return true;
            }
        }
    }
    if let Some(ua) = user_agent
        && crate::proxy::ua_passthrough(p, ua)
    {
        return true;
    }
    false
}

/// Watch `dir` (not recursively) and call `on_change` after each burst of
/// changes; with `only`, just changes to the entry with that file name.
fn spawn_dir_watch(dir: PathBuf, only: Option<std::ffi::OsString>, on_change: impl Fn() + Send + 'static) {
    use notify::{RecursiveMode, Watcher};
    let _ = std::fs::create_dir_all(&dir);
    std::thread::Builder::new()
        .name("watch".into())
        .spawn(move || {
            let (tx, rx) = std::sync::mpsc::channel();
            let mut w = match notify::recommended_watcher(move |ev: notify::Result<notify::Event>| {
                if let Ok(ev) = ev
                    && !ev.kind.is_access()
                    && only.as_ref().is_none_or(|n| ev.paths.iter().any(|p| p.file_name() == Some(n.as_os_str())))
                {
                    let _ = tx.send(());
                }
            }) {
                Ok(w) => w,
                Err(e) => return tracing::warn!("watch {}: {e}", dir.display()),
            };
            if let Err(e) = w.watch(&dir, RecursiveMode::NonRecursive) {
                return tracing::warn!("watch {}: {e}", dir.display());
            }
            // Debounce bursts (temp file + rename) into one reload.
            while rx.recv().is_ok() {
                while rx.recv_timeout(Duration::from_millis(300)).is_ok() {}
                on_change();
            }
        })
        .ok();
}
