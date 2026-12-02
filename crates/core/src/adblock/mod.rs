//! Ad and tracker blocking from standard filter lists (EasyList & co.),
//! compiled with Brave's adblock-rust engine. Lists are downloaded at runtime
//! (never embedded: licences) and refreshed in the background.

use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::Serialize;

use crate::models::{AdblockListSource, AdblockSettings};

#[derive(Debug, Clone, Serialize)]
pub struct ListSource {
    pub name: String,
    pub title: String,
    pub url: String,
    pub license: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub custom: bool,
}

/// Built-in lists offered in the UI (downloaded on demand).
pub fn presets() -> Vec<ListSource> {
    [
        ("easylist", "EasyList (ads)", "https://easylist.to/easylist/easylist.txt", "GPLv3 / CC-BY-SA 3.0"),
        ("easyprivacy", "EasyPrivacy (trackers)", "https://easylist.to/easylist/easyprivacy.txt", "GPLv3 / CC-BY-SA 3.0"),
        ("fanboy-annoyance", "Fanboy's Annoyance (cookie banners, pop-ups)", "https://secure.fanboy.co.nz/fanboy-annoyance.txt", "GPLv3 / CC-BY-SA 3.0"),
        ("peter-lowe", "Peter Lowe's ad and tracking server list", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext", "custom, free for non-commercial use"),
        ("adguard-base", "AdGuard Base", "https://filters.adtidy.org/extension/ublock/filters/2.txt", "GPLv3"),
        ("ublock-filters", "uBlock Origin filters", "https://ublockorigin.github.io/uAssets/filters/filters.txt", "GPLv3"),
        ("ublock-privacy", "uBlock Origin privacy", "https://ublockorigin.github.io/uAssets/filters/privacy.txt", "GPLv3"),
    ]
    .into_iter()
    .map(|(n, t, u, l)| ListSource { name: n.into(), title: t.into(), url: u.into(), license: l.into(), custom: false })
    .collect()
}

/// Lists a policy uses when it enables adblock without naming any.
pub const DEFAULT_LISTS: &[&str] = &["easylist", "easyprivacy"];

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

struct Config {
    dir: PathBuf,
    custom: Vec<AdblockListSource>,
    update_hours: i64,
}

pub struct AdblockStore {
    cfg: RwLock<Config>,
}

impl AdblockStore {
    pub fn new(s: &AdblockSettings) -> AdblockStore {
        AdblockStore {
            cfg: RwLock::new(Config { dir: PathBuf::from(&s.dir), custom: s.custom_lists.clone(), update_hours: s.update_hours }),
        }
    }

    pub fn apply(&self, s: &AdblockSettings) {
        let mut c = self.cfg.write();
        c.dir = PathBuf::from(&s.dir);
        c.custom = s.custom_lists.clone();
        c.update_hours = s.update_hours;
    }

    pub fn dir(&self) -> PathBuf {
        self.cfg.read().dir.clone()
    }

    pub fn spawn_refresher(self: Arc<Self>, _refs: impl Fn() -> Vec<String> + Send + Sync + 'static) {}
}
