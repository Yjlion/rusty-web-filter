//! Core REST handlers: auth, status, policies, settings, logs, certs,
//! categories, adblock, backup/restore, ops.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{MgmtServer, SESSION_COOKIE, TlsConn, json_error, json_response, session_token};
use crate::config::{PolicyStoreError, save_settings};
use crate::logstore::{PolicyChangeEntry, now_ts};
use crate::metrics::VERSION;
use crate::models::Policy;
use crate::settingsvc::{self, SettingsError};

type S = State<Arc<MgmtServer>>;

pub async fn version() -> Response {
    json_response(StatusCode::OK, json!({"version": VERSION}))
}

pub async fn auth_status(State(s): S, headers: HeaderMap) -> Response {
    let c = s.rt.settings();
    json_response(
        StatusCode::OK,
        json!({"enabled": c.auth_enabled && !c.password_hash.is_empty(), "has_password": !c.password_hash.is_empty(),
               "authenticated": s.auth_valid(&headers)}),
    )
}

#[derive(Deserialize)]
pub struct LoginBody {
    #[serde(default)]
    password: String,
}

pub async fn login(State(s): S, tls: Option<axum::Extension<TlsConn>>, body: Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<LoginBody>(&body) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let c = s.rt.settings();
    if c.password_hash.is_empty() || !c.auth_enabled {
        return json_response(StatusCode::OK, json!({"ok": true}));
    }
    let (pw, hash) = (b.password, c.password_hash.clone());
    let ok = tokio::task::spawn_blocking(move || crate::pwhash::verify(&pw, &hash)).await.unwrap_or(false);
    if !ok {
        return json_error(StatusCode::UNAUTHORIZED, "Invalid password");
    }
    let secure = if tls.is_some() { "; Secure" } else { "" };
    let cookie = format!(
        "{SESSION_COOKIE}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
        session_token(&c.secret_key, &c.password_hash),
        7 * 24 * 3600
    );
    let mut r = json_response(StatusCode::OK, json!({"ok": true}));
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    r
}

pub async fn logout() -> Response {
    let mut r = json_response(StatusCode::OK, json!({"ok": true}));
    r.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_static("wf_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"));
    r
}

async fn port_open(port: u16) -> bool {
    for host in ["127.0.0.1", "[::1]"] {
        if let Ok(Ok(_)) =
            tokio::time::timeout(std::time::Duration::from_millis(300), tokio::net::TcpStream::connect(format!("{host}:{port}")))
                .await
        {
            return true;
        }
    }
    false
}

fn default_capture_status(enabled: bool) -> Value {
    json!({"enabled": enabled, "running": false, "supported": true, "detail": "not started"})
}

pub fn tun_status_value(s: &MgmtServer) -> Value {
    s.tun_status.read().as_ref().map(|f| f()).unwrap_or_else(|| default_capture_status(s.rt.settings().tun2socks.enabled))
}

pub fn gateway_status_value(s: &MgmtServer) -> Value {
    s.gateway_status.read().as_ref().map(|f| f()).unwrap_or_else(|| default_capture_status(s.rt.settings().gateway.enabled))
}

pub async fn status(State(s): S) -> Response {
    let c = s.rt.settings();
    let port = c.primary_proxy_port();
    let reader = s.rt.logs.reader().clone();
    let (blocks, requests) =
        tokio::task::spawn_blocking(move || (reader.tail("blocks", 50), reader.tail("requests", 50))).await.unwrap_or_default();
    json_response(
        StatusCode::OK,
        json!({"proxy_running": port_open(port).await, "proxy_port": port, "proxy_listen": c.proxy_listen, "mgmt_port": c.mgmt_port,
               "recent_blocks": blocks, "recent_requests": requests, "tun2socks": tun_status_value(&s), "gateway": gateway_status_value(&s)}),
    )
}

pub async fn tun_status(State(s): S) -> Response {
    json_response(StatusCode::OK, tun_status_value(&s))
}

pub async fn gateway_status(State(s): S) -> Response {
    json_response(StatusCode::OK, gateway_status_value(&s))
}

/// TUN capture is built in: there is nothing to download any more.
pub async fn tun_download() -> Response {
    json_response(
        StatusCode::OK,
        json!({"status": "ok", "binary": {"path": "built-in", "version": VERSION, "source": "built-in"}}),
    )
}

fn client_ip(addr: &SocketAddr) -> String {
    addr.ip().to_string()
}

fn audit(s: &MgmtServer, action: &str, name: &str, old: &str, addr: &SocketAddr) {
    s.rt.logs.log_policy_change(PolicyChangeEntry {
        ts: now_ts(),
        action: action.into(),
        policy_name: name.into(),
        old_name: old.into(),
        client_ip: client_ip(addr),
    });
}

pub async fn list_policies(State(s): S) -> Response {
    match s.rt.policy_store().list() {
        Ok(l) => json_response(StatusCode::OK, l),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

pub async fn get_policy(State(s): S, Path(name): Path<String>) -> Response {
    match s.rt.policy_store().get(&name) {
        Ok(p) => json_response(StatusCode::OK, p),
        Err(PolicyStoreError::NotFound) => json_error(StatusCode::NOT_FOUND, format!("Policy '{name}' not found")),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn parse_policy(body: &[u8]) -> Result<Policy, Response> {
    Policy::from_json(body).map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid policy body: {e}")))
}

pub async fn create_policy(State(s): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, body: Bytes) -> Response {
    let p = match parse_policy(&body) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match s.rt.policy_store().create(&p) {
        Ok(()) => {
            audit(&s, "created", &p.name, "", &addr);
            s.rt.reload_policies();
            json_response(StatusCode::CREATED, p)
        }
        Err(PolicyStoreError::Exists) => json_error(StatusCode::CONFLICT, format!("Policy '{}' already exists", p.name)),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn update_policy(
    State(s): S,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let p = match parse_policy(&body) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match s.rt.policy_store().update(&name, &p) {
        Ok(()) => {
            audit(&s, "updated", &p.name, if name != p.name { &name } else { "" }, &addr);
            s.rt.reload_policies();
            json_response(StatusCode::OK, p)
        }
        Err(PolicyStoreError::NotFound) => json_error(StatusCode::NOT_FOUND, format!("Policy '{name}' not found")),
        Err(PolicyStoreError::Exists) => json_error(StatusCode::CONFLICT, format!("Policy '{}' already exists", p.name)),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn delete_policy(State(s): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, Path(name): Path<String>) -> Response {
    match s.rt.policy_store().delete(&name) {
        Ok(()) => {
            audit(&s, "deleted", &name, "", &addr);
            s.rt.reload_policies();
            StatusCode::NO_CONTENT.into_response()
        }
        Err(PolicyStoreError::NotFound) => json_error(StatusCode::NOT_FOUND, format!("Policy '{name}' not found")),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn get_settings(State(s): S) -> Response {
    json_response(StatusCode::OK, settingsvc::settings_dto(&s.rt.settings()))
}

pub async fn update_settings(State(s): S, body: Bytes) -> Response {
    let before = (*s.rt.settings()).clone();
    // Merge from what is on disk so restart-pending values are not lost.
    let disk = crate::config::load_settings(&s.rt.settings_path).unwrap_or_else(|_| before.clone());
    let merged = match tokio::task::spawn_blocking(move || settingsvc::merge_settings(&disk, &body)).await {
        Ok(Ok(m)) => m,
        Ok(Err(SettingsError::Validation(m))) => return json_error(StatusCode::BAD_REQUEST, m),
        Ok(Err(e)) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = save_settings(&s.rt.settings_path, &merged) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
    }
    let pending = s.rt.apply_settings(merged.clone());
    let mut dto = settingsvc::settings_dto(&merged);
    dto["restart_required"] = json!(pending);
    let _ = before;
    json_response(StatusCode::OK, dto)
}

#[derive(Deserialize)]
pub struct LogsQuery {
    kind: Option<String>,
    limit: Option<String>,
}

pub async fn logs(State(s): S, Query(q): Query<LogsQuery>) -> Response {
    let kind = q.kind.unwrap_or_else(|| "blocks".into());
    if !crate::logstore::valid_kind(&kind) {
        return json_error(StatusCode::BAD_REQUEST, "kind must be \"blocks\", \"requests\", or \"policy_changes\"");
    }
    let limit = q.limit.and_then(|l| l.parse::<i64>().ok()).unwrap_or(500).clamp(1, 5000);
    let reader = s.rt.logs.reader().clone();
    let k2 = kind.clone();
    let entries = tokio::task::spawn_blocking(move || reader.tail(&k2, limit)).await.unwrap_or_default();
    json_response(StatusCode::OK, json!({"kind": kind, "entries": entries}))
}

#[derive(Deserialize)]
pub struct HoursQuery {
    hours: Option<String>,
}

pub async fn analytics(State(s): S, Query(q): Query<HoursQuery>) -> Response {
    let hours = q.hours.and_then(|h| h.parse::<i64>().ok()).unwrap_or(24).clamp(1, 720);
    let reader = s.rt.logs.reader().clone();
    let a = tokio::task::spawn_blocking(move || reader.analytics(now_ts() - hours * 3600, hours)).await.unwrap_or_default();
    json_response(StatusCode::OK, a)
}

pub async fn wireguard_stub() -> Response {
    json_response(
        StatusCode::NOT_IMPLEMENTED,
        json!({"enabled": false, "error": "WireGuard mode is not supported in this build"}),
    )
}

pub async fn health(State(s): S) -> Response {
    json_response(StatusCode::OK, json!({"status": "ok", "version": VERSION, "uptime_seconds": s.started.elapsed().as_secs()}))
}

pub async fn metrics(State(s): S) -> Response {
    if !s.rt.settings().metrics_enabled {
        return json_error(StatusCode::NOT_FOUND, "Metrics are disabled.");
    }
    let mut r = crate::metrics::render().into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    r
}

fn download(body: String, ctype: &'static str, filename: &str) -> Response {
    let mut r = body.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    r.headers_mut()
        .insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")).unwrap());
    r
}

pub async fn ca_cert(State(s): S) -> Response {
    download(s.rt.leaf_issuer.ca().cert_pem.clone(), "application/x-x509-ca-cert", "webfilter-ca-cert.pem")
}

pub async fn certs_export(State(s): S) -> Response {
    download(s.rt.leaf_issuer.ca().bundle_pem(), "application/x-pem-file", "webfilter-ca.pem")
}

const MAX_CERT_IMPORT: usize = 256 * 1024;

pub async fn certs_import(State(s): S, mut mp: Multipart) -> Response {
    let mut data = None;
    while let Ok(Some(field)) = mp.next_field().await {
        if field.name() == Some("file") {
            match field.bytes().await {
                Ok(b) if b.len() <= MAX_CERT_IMPORT => data = Some(b),
                Ok(_) => return json_error(StatusCode::BAD_REQUEST, "File too large for a CA bundle."),
                Err(_) => return json_error(StatusCode::BAD_REQUEST, "Failed to read upload."),
            }
        }
    }
    let Some(data) = data else { return json_error(StatusCode::BAD_REQUEST, "Missing \"file\" field.") };
    match crate::certs::Ca::import_bundle(&s.rt.settings().cert_dir, &data) {
        Ok(ca) => {
            // The new CA takes effect immediately for every new interception.
            s.rt.leaf_issuer.set_ca(Arc::new(ca));
            json_response(StatusCode::OK, json!({"ok": true, "note": "CA imported and active for new connections."}))
        }
        Err(e) => json_error(StatusCode::BAD_REQUEST, format!("Invalid CA bundle: {e:#}")),
    }
}

pub async fn categories(State(s): S) -> Response {
    s.rt.categories.configure(&s.rt.settings().categories_dir);
    let mut body = serde_json::Map::new();
    body.insert("categories".into(), json!(s.rt.categories.list()));
    for (k, v) in s.rt.categories.index_meta() {
        body.entry(k).or_insert(v);
    }
    body.insert("available".into(), json!(crate::categories::KNOWN_REMOTE_CATEGORIES));
    json_response(StatusCode::OK, Value::Object(body))
}

pub async fn category_download(State(s): S, Path(name): Path<String>) -> Response {
    match s.rt.categories.download(&name, None).await {
        Ok(m) => json_response(StatusCode::OK, m),
        Err(e) => json_error(StatusCode::BAD_GATEWAY, e),
    }
}

pub async fn category_delete(State(s): S, Path(name): Path<String>) -> Response {
    match s.rt.categories.delete(&name) {
        Ok(()) => json_response(StatusCode::OK, json!({"ok": true})),
        Err(e) => json_error(StatusCode::BAD_REQUEST, e),
    }
}

/// Refresh every installed category.
pub async fn categories_update(State(s): S) -> Response {
    let mut results = serde_json::Map::new();
    for m in s.rt.categories.list() {
        let r = s.rt.categories.download(&m.name, None).await;
        results.insert(m.name, json!(r.map(|_| "ok".to_string()).unwrap_or_else(|e| e)));
    }
    json_response(StatusCode::OK, json!({"results": results, "categories": s.rt.categories.list()}))
}

pub async fn adblock_lists(State(s): S) -> Response {
    let st = &s.rt.adblock;
    json_response(StatusCode::OK, json!({"lists": st.status(), "default_lists": crate::adblock::DEFAULT_LISTS, "dir": st.dir()}))
}

pub async fn adblock_download(State(s): S, Path(name): Path<String>) -> Response {
    match s.rt.adblock.download(&name).await {
        Ok(m) => json_response(StatusCode::OK, m),
        Err(e) => json_error(StatusCode::BAD_GATEWAY, e),
    }
}

pub async fn adblock_update_all(State(s): S) -> Response {
    let mut results = serde_json::Map::new();
    for m in s.rt.adblock.status().into_iter().filter(|m| m.installed) {
        let r = s.rt.adblock.download(&m.source.name).await;
        results.insert(m.source.name, json!(r.map(|_| "ok".to_string()).unwrap_or_else(|e| e)));
    }
    json_response(StatusCode::OK, json!({"results": results, "lists": s.rt.adblock.status()}))
}

pub async fn adblock_delete(State(s): S, Path(name): Path<String>) -> Response {
    match s.rt.adblock.delete(&name) {
        Ok(()) => json_response(StatusCode::OK, json!({"ok": true})),
        Err(e) => json_error(StatusCode::BAD_REQUEST, e),
    }
}

/// Settings + every policy as one JSON document.
pub async fn backup(State(s): S) -> Response {
    let settings = crate::config::load_settings(&s.rt.settings_path).unwrap_or_else(|_| (*s.rt.settings()).clone());
    let policies = s.rt.policy_store().list().unwrap_or_default();
    let doc = json!({"format": "webfilter-backup", "version": 1, "created": chrono::Utc::now().to_rfc3339(),
                     "settings": settings, "policies": policies});
    let mut r = json_response(StatusCode::OK, doc);
    r.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "attachment; filename=\"webfilter-backup-{}.json\"",
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        ))
        .unwrap(),
    );
    r
}

/// Restore a backup: validated first, then written as full documents.
pub async fn restore(State(s): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, body: Bytes) -> Response {
    #[derive(Deserialize)]
    struct Doc {
        settings: Option<Value>,
        #[serde(default)]
        policies: Vec<Value>,
    }
    let Ok(doc) = serde_json::from_slice::<Doc>(&body) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid backup document");
    };
    let mut policies = vec![];
    for p in doc.policies {
        match serde_json::from_value::<Policy>(p) {
            Ok(p) if !p.name.is_empty() => policies.push(p),
            Ok(_) => return json_error(StatusCode::BAD_REQUEST, "backup contains a policy without a name"),
            Err(e) => return json_error(StatusCode::BAD_REQUEST, format!("invalid policy in backup: {e}")),
        }
    }
    let settings = match doc.settings.map(serde_json::from_value::<crate::models::GlobalSettings>) {
        Some(Ok(st)) => match settingsvc::validate_settings(&st) {
            Ok(()) => Some(st),
            Err(e) => return json_error(StatusCode::BAD_REQUEST, e.to_string()),
        },
        Some(Err(e)) => return json_error(StatusCode::BAD_REQUEST, format!("invalid settings in backup: {e}")),
        None => None,
    };
    let mut pending = vec![];
    if let Some(st) = settings {
        if let Err(e) = save_settings(&s.rt.settings_path, &st) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
        }
        pending = s.rt.apply_settings(st);
    }
    let store = s.rt.policy_store();
    for p in &policies {
        if let Err(e) = store.write(p) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
        }
        audit(&s, "updated", &p.name, "", &addr);
    }
    s.rt.reload_policies();
    json_response(StatusCode::OK, json!({"ok": true, "policies": policies.len(), "restart_required": pending}))
}
