use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::fsutil::atomic_write;

/// Records that configuration is provisioned by an external manager (MDM).
/// Lives beside settings.json, re-read per request, never writable through
/// the settings API it gates. Missing file = unmanaged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagedState {
    pub managed: bool,
    pub settings_locked: bool,
    pub restrictions_hash: String,
    pub applied_at: String,
}

pub fn managed_state_path(settings_path: &Path) -> PathBuf {
    settings_path.parent().unwrap_or(Path::new(".")).join("managed.json")
}

pub fn load_managed_state(settings_path: &Path) -> Result<ManagedState> {
    match std::fs::read(managed_state_path(settings_path)) {
        Ok(d) => serde_json::from_slice(&d).context("parse managed state"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ManagedState::default()),
        Err(e) => Err(e).context("read managed state"),
    }
}

pub fn save_managed_state(settings_path: &Path, st: &ManagedState) -> Result<()> {
    let data = serde_json::to_vec_pretty(st)?;
    atomic_write(&managed_state_path(settings_path), &data).context("write managed state")
}

pub fn clear_managed_state(settings_path: &Path) -> Result<()> {
    match std::fs::remove_file(managed_state_path(settings_path)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).context("clear managed state"),
        _ => Ok(()),
    }
}
