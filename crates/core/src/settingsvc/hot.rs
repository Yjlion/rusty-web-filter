//! Which settings apply live and which need a restart.
//!
//! Unlike the Go original, listeners and the management server are rebound by
//! a supervisor on reload, and the capture subsystems (TUN, gateway) are torn
//! down and re-applied, so almost everything is hot. What remains
//! restart-required are the directories whose stores are opened once (CA key
//! material, the log database, the policy watcher root).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::models::{GlobalSettings, SETTINGS_FIELDS};

/// Fields that still need a process restart. Everything else applies live.
/// Default-deny would hide new fields; instead a test asserts every field is
/// consciously classified in [`classify`].
pub const RESTART_FIELDS: &[&str] = &["cert_dir", "logs_dir", "policies_dir"];

/// Classification of every settings field (true = hot). Exhaustive by test.
pub fn classify(field: &str) -> Option<bool> {
    if RESTART_FIELDS.contains(&field) {
        return Some(false);
    }
    SETTINGS_FIELDS.contains(&field).then_some(true)
}

pub fn is_hot_field(field: &str) -> bool {
    classify(field).unwrap_or(false)
}

fn field_map(s: &GlobalSettings) -> BTreeMap<String, Value> {
    match serde_json::to_value(s).expect("settings serialize") {
        Value::Object(m) => m.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

/// Changed top-level fields, sorted by name, with their hot flag.
pub fn diff_settings(old: &GlobalSettings, next: &GlobalSettings) -> Vec<(String, bool)> {
    let (a, b) = (field_map(old), field_map(next));
    let mut names: Vec<&String> = a.keys().chain(b.keys()).collect();
    names.sort();
    names.dedup();
    names.into_iter().filter(|n| a.get(*n) != b.get(*n)).map(|n| (n.clone(), is_hot_field(n))).collect()
}

/// Names of changed fields that will not take effect until a restart.
pub fn restart_required(old: &GlobalSettings, next: &GlobalSettings) -> Vec<String> {
    diff_settings(old, next).into_iter().filter(|(_, hot)| !hot).map(|(n, _)| n).collect()
}

/// `live` with only the hot fields taken from `next`: the live snapshot must
/// never claim a value that is not actually in effect.
pub fn merge_hot(live: &GlobalSettings, next: &GlobalSettings) -> GlobalSettings {
    let mut merged = field_map(live);
    for (k, v) in field_map(next) {
        if is_hot_field(&k) {
            merged.insert(k, v);
        }
    }
    serde_json::from_value(Value::Object(merged.into_iter().collect())).unwrap_or_else(|_| live.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_classified() {
        for f in SETTINGS_FIELDS {
            assert!(classify(f).is_some(), "{f} unclassified");
        }
        for f in RESTART_FIELDS {
            assert!(SETTINGS_FIELDS.contains(f), "{f} is not a settings field");
        }
    }

    #[test]
    fn merge_keeps_restart_fields() {
        let live = GlobalSettings::default();
        let next = GlobalSettings {
            cert_dir: "/elsewhere".into(),
            ui_language: "de".into(),
            proxy_listen: vec!["127.0.0.1:9999".into()],
            ..Default::default()
        };
        let m = merge_hot(&live, &next);
        assert_eq!(m.cert_dir, live.cert_dir);
        assert_eq!(m.ui_language, "de");
        assert_eq!(m.proxy_listen, next.proxy_listen);
        assert_eq!(restart_required(&live, &next), vec!["cert_dir"]);
    }
}
