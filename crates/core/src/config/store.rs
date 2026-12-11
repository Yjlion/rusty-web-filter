use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::fsutil::atomic_write;
use super::policystore::PolicyStore;
use crate::models::{GlobalSettings, Policy};

/// Load settings.json; a missing file yields the documented defaults.
pub fn load_settings(path: &Path) -> Result<GlobalSettings> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(GlobalSettings::default()),
        Err(e) => return Err(e).with_context(|| format!("read settings {}", path.display())),
    };
    let mut s = GlobalSettings::from_json(&data).with_context(|| format!("parse settings {}", path.display()))?;
    // A runtime dir the file does not set would otherwise default to a
    // CWD-relative path ("./certs" ...); root it beside the config instead.
    // Values the file does set are kept as written.
    let v: serde_json::Value = serde_json::from_slice(crate::models::de::strip_bom(&data)).unwrap_or_default();
    let boot = bootstrap_settings(path);
    let missing = |k: &str| v.get(k).is_none();
    if missing("cert_dir") {
        s.cert_dir = boot.cert_dir;
    }
    if missing("policies_dir") {
        s.policies_dir = boot.policies_dir;
    }
    if missing("categories_dir") {
        s.categories_dir = boot.categories_dir;
    }
    // A legacy `blocks_log_path` already placed the logs (see GlobalSettings).
    if missing("logs_dir") && missing("blocks_log_path") {
        s.logs_dir = boot.logs_dir;
    }
    if v.get("adblock").and_then(|a| a.get("dir")).is_none() {
        s.adblock.dir = boot.adblock.dir;
    }
    Ok(s)
}

pub fn save_settings(path: &Path, s: &GlobalSettings) -> Result<()> {
    atomic_write(path, s.to_json_pretty().as_bytes()).with_context(|| format!("write settings {}", path.display()))
}

/// The runtime root for a settings path: `<root>/config/settings.json` -> `<root>`.
pub fn runtime_root(settings_path: &Path) -> PathBuf {
    let mut root = settings_path.parent().map(Path::to_path_buf).unwrap_or_default();
    if root.as_os_str().is_empty() {
        root = PathBuf::from(".");
    }
    if root.file_name().is_some_and(|n| n == "config") {
        root = root.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        if root.as_os_str().is_empty() {
            root = PathBuf::from(".");
        }
    }
    std::path::absolute(&root).unwrap_or(root)
}

/// First-run settings with absolute runtime directories beside the config dir.
/// `WEBFILTER_MGMT_HOST` sets the first-run management address (containers,
/// where the UI must listen on the container's interface).
pub fn bootstrap_settings(settings_path: &Path) -> GlobalSettings {
    let root = runtime_root(settings_path);
    let p = |n: &str| root.join(n).to_string_lossy().into_owned();
    let mgmt_host = std::env::var("WEBFILTER_MGMT_HOST")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| crate::models::DEFAULT_MGMT_HOST.into());
    GlobalSettings {
        mgmt_host,
        cert_dir: p("certs"),
        policies_dir: p("policies"),
        categories_dir: p("categories"),
        logs_dir: p("logs"),
        adblock: crate::models::AdblockSettings { dir: p("adblock"), ..Default::default() },
        ..Default::default()
    }
}

/// Create settings.json and policies/default.json if missing; never overwrites.
pub fn bootstrap_runtime_files(settings_path: &Path) -> Result<()> {
    if !settings_path.exists() {
        save_settings(settings_path, &bootstrap_settings(settings_path)).context("bootstrap settings")?;
    }
    let settings = load_settings(settings_path)?;
    let store = PolicyStore::new(&settings.policies_dir);
    if store.get("default").is_err() {
        store.write(&Policy::named("default")).context("bootstrap default policy")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_dirs_are_rooted_beside_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config").join("settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, r#"{"proxy_port": 18080, "logs_dir": "rel/logs"}"#).unwrap();
        let s = load_settings(&path).unwrap();
        let root = runtime_root(&path);
        assert_eq!(Path::new(&s.cert_dir), root.join("certs"));
        assert_eq!(Path::new(&s.policies_dir), root.join("policies"));
        assert_eq!(Path::new(&s.categories_dir), root.join("categories"));
        assert_eq!(Path::new(&s.adblock.dir), root.join("adblock"));
        assert_eq!(s.logs_dir, "rel/logs", "explicit values are kept");
    }
}
