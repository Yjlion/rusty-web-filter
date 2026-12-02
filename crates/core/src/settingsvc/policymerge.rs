use serde_json::{Map, Value};

use super::SettingsError;
use crate::models::Policy;

/// RFC 7386 merge-patch `patch` into `cur`, then round-trip through [`Policy`]
/// so defaults and normalisation apply. Never deserialize a partial body over
/// a policy directly: sub-configs take defaults for absent fields.
pub fn merge_policy_patch(cur: &Policy, patch: &[u8]) -> Result<Policy, SettingsError> {
    let mut cur_v = serde_json::to_value(cur).expect("policy serializes");
    let patch_v: Value = serde_json::from_slice(patch)
        .map_err(|e| SettingsError::validation(format!("invalid policy patch: {e}")))?;
    let Value::Object(patch_m) = &patch_v else {
        return Err(SettingsError::validation("invalid policy patch: expected an object"));
    };
    drop_superseded_category_actions(&mut cur_v, patch_m);
    let merged = merge_values(cur_v, &patch_v);
    serde_json::from_value(merged).map_err(|e| SettingsError::validation(format!("invalid policy patch: {e}")))
}

fn merge_values(target: Value, patch: &Value) -> Value {
    let Value::Object(pm) = patch else { return patch.clone() };
    let mut out = match target {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    for (k, pv) in pm {
        if pv.is_null() {
            out.remove(k);
            continue;
        }
        if pv.is_object() {
            let t = out.remove(k).unwrap_or(Value::Null);
            out.insert(k.clone(), merge_values(t, pv));
        } else {
            out.insert(k.clone(), pv.clone());
        }
    }
    Value::Object(out)
}

/// A patch naming categories (legacy list or the action map) replaces the
/// stored actions instead of merging into them.
fn drop_superseded_category_actions(cur: &mut Value, patch: &Map<String, Value>) {
    let Some(Value::Object(uf)) = patch.get("url_filter") else { return };
    if !uf.contains_key("categories") && !uf.contains_key("category_actions") {
        return;
    }
    if let Some(Value::Object(cuf)) = cur.get_mut("url_filter") {
        cuf.remove("category_actions");
        if uf.contains_key("category_actions") {
            cuf.remove("categories");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CategoryAction, UrlFilterMode};

    #[test]
    fn partial_patch_keeps_other_fields() {
        let mut p = Policy::named("x");
        p.text_classifier.threshold = 0.6;
        p.text_classifier.exclude = vec!["a.com".into()];
        let out = merge_policy_patch(&p, br#"{"text_classifier":{"enabled":true}}"#).unwrap();
        assert!(out.text_classifier.enabled);
        assert_eq!(out.text_classifier.threshold, 0.6);
        assert_eq!(out.text_classifier.exclude, vec!["a.com"]);
    }

    #[test]
    fn categories_replace() {
        let mut p = Policy::named("x");
        p.url_filter.category_actions.insert("porn".into(), CategoryAction::Block);
        let out = merge_policy_patch(&p, br#"{"url_filter":{"categories":["gambling"]}}"#).unwrap();
        assert_eq!(out.url_filter.category_names(), vec!["gambling"]);
        let out = merge_policy_patch(&p, br#"{"url_filter":{"category_actions":{"bank":"allow"}}}"#).unwrap();
        assert_eq!(out.url_filter.category_names(), vec!["bank"]);
        assert_eq!(out.url_filter.mode, UrlFilterMode::Blacklist);
    }
}
