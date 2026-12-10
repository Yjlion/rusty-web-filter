//! Settings/policy merge and validation shared by every writer (HTTP API,
//! managed-config apply, future native front-ends) so they behave identically.

mod hot;
mod policymerge;

pub use hot::*;
pub use policymerge::*;

use serde_json::{Map, Value};

use crate::models::GlobalSettings;
use crate::pwhash;

/// A user-correctable problem (HTTP 400); anything else is a 500.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("{0}")]
    Validation(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl SettingsError {
    pub fn validation(msg: impl Into<String>) -> Self {
        SettingsError::Validation(msg.into())
    }
}

pub const SECRET_FIELDS: &[&str] = &["password_hash", "secret_key", "proxy_auth_password_hash"];

/// Shallow-overlay `body` (a partial settings object) over `cur` and validate.
/// Secret fields are never accepted directly - only via `new_password` /
/// `new_proxy_auth_password`, which are hashed here.
pub fn merge_settings(cur: &GlobalSettings, body: &[u8]) -> Result<GlobalSettings, SettingsError> {
    let patch: Map<String, Value> =
        serde_json::from_slice(body).map_err(|_| SettingsError::validation("invalid settings body"))?;
    let mut base = match serde_json::to_value(cur).expect("settings serialize") {
        Value::Object(m) => m,
        _ => unreachable!(),
    };
    for (k, v) in &patch {
        if SECRET_FIELDS.contains(&k.as_str()) || k == "new_password" || k == "new_proxy_auth_password" {
            continue;
        }
        if v.is_null() {
            continue; // null leaves the current value (overlay semantics)
        }
        base.insert(k.clone(), v.clone());
    }
    let mut merged: GlobalSettings =
        serde_json::from_value(Value::Object(base)).map_err(|_| SettingsError::validation("invalid settings body"))?;
    merged.password_hash = cur.password_hash.clone();
    merged.secret_key = cur.secret_key.clone();
    merged.proxy_auth_password_hash = cur.proxy_auth_password_hash.clone();

    let s = |k: &str| patch.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let new_pw = s("new_password");
    if !new_pw.is_empty() {
        merged.password_hash = pwhash::hash(&new_pw);
        if merged.secret_key.is_empty() {
            merged.secret_key = pwhash::random_hex(32);
        }
    }
    let new_proxy_pw = s("new_proxy_auth_password");
    if !new_proxy_pw.is_empty() {
        merged.proxy_auth_password_hash = pwhash::hash(&new_proxy_pw);
    }
    validate_settings(&merged)?;
    Ok(merged)
}

/// Checks that apply to any settings document about to be saved.
pub fn validate_settings(s: &GlobalSettings) -> Result<(), SettingsError> {
    if s.auth_enabled && s.password_hash.is_empty() {
        return Err(SettingsError::validation("Set a password before enabling authentication."));
    }
    if s.proxy_auth_enabled && s.proxy_auth_password_hash.is_empty() {
        return Err(SettingsError::validation("Set a proxy auth password before enabling proxy authentication."));
    }
    crate::proxy::upstream::parse_parent_proxy(&s.upstream_proxy, &s.upstream_auth).map_err(SettingsError::validation)?;
    if s.log_retention_days < 0 {
        return Err(SettingsError::validation("log_retention_days must be 0 (keep forever) or more."));
    }
    for e in &s.proxy_listen {
        crate::models::ListenSpec::validate_entry(e).map_err(|m| SettingsError::validation(format!("proxy_listen: {m}")))?;
    }
    crate::capture::validate_tun_config(&s.tun2socks).map_err(SettingsError::Validation)?;
    crate::capture::validate_gateway_config(&s.gateway, s.mgmt_port).map_err(SettingsError::Validation)?;
    crate::capture::validate_capture(s).map_err(SettingsError::Validation)?;
    validate_mgmt_tls(s)
}

fn validate_mgmt_tls(s: &GlobalSettings) -> Result<(), SettingsError> {
    let (cert, key) = (s.mgmt_cert_file.trim(), s.mgmt_key_file.trim());
    if cert.is_empty() != key.is_empty() {
        return Err(SettingsError::validation("Set both mgmt_cert_file and mgmt_key_file, or neither (to use the built-in CA)."));
    }
    if cert.is_empty() {
        return Ok(());
    }
    crate::certs::load_key_pair_files(cert, key)
        .map(|_| ())
        .map_err(|e| SettingsError::validation(format!("Management TLS certificate could not be loaded: {e}")))
}

/// Settings as the UI sees them: secrets stripped, `has_*` flags added.
pub fn settings_dto(s: &GlobalSettings) -> Value {
    let mut v = serde_json::to_value(s).expect("settings serialize");
    if let Value::Object(m) = &mut v {
        for f in SECRET_FIELDS {
            m.remove(*f);
        }
        m.insert("has_password".into(), Value::Bool(!s.password_hash.is_empty()));
        m.insert("has_proxy_auth".into(), Value::Bool(!s.proxy_auth_password_hash.is_empty()));
    }
    v
}
