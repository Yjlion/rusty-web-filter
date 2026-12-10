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

use super::{MgmtServer, SESSION_COOKIE, TlsConn, json_error, json_response};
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

pub async fn login(
    State(s): S,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    tls: Option<axum::Extension<TlsConn>>,
    body: Bytes,
) -> Response {
    let Ok(b) = serde_json::from_slice::<LoginBody>(&body) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let c = s.rt.settings();
    if c.password_hash.is_empty() || !c.auth_enabled {
        return json_response(StatusCode::OK, json!({"ok": true}));
    }
    let ip = addr.ip();
    if let Some(wait) = s.sessions.locked_for(ip) {
        let secs = wait.as_secs().max(1);
        let mut r = json_error(StatusCode::TOO_MANY_REQUESTS, format!("Too many failed logins. Try again in {secs} s."));
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs));
        return r;
    }
    let (pw, hash) = (b.password, c.password_hash.clone());
    let ok = tokio::task::spawn_blocking(move || crate::pwhash::verify(&pw, &hash)).await.unwrap_or(false);
    if !ok {
        s.sessions.record_failure(ip);
        tracing::warn!("mgmt: failed login from {ip}");
        return json_error(StatusCode::UNAUTHORIZED, "Invalid password");
    }
    s.sessions.record_success(ip);
    let secure = if tls.is_some() { "; Secure" } else { "" };
    let cookie = format!(
        "{SESSION_COOKIE}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
        s.sessions.create(&c.password_hash),
        super::session::SESSION_TTL.as_secs()
    );
    let mut r = json_response(StatusCode::OK, json!({"ok": true}));
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    r
}

pub async fn logout(State(s): S, headers: axum::http::HeaderMap) -> Response {
    if let Some(tok) = super::cookie_value(&headers, SESSION_COOKIE) {
        s.sessions.revoke(tok);
    }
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

pub fn host_capture_status_value(s: &MgmtServer) -> Value {
    s.host_capture_status
        .read()
        .as_ref()
        .map(|f| f())
        .unwrap_or_else(|| default_capture_status(s.rt.settings().host_capture.enabled))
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
               "policy_count": s.rt.policies().len(), "warnings": status_warnings(&s),
               "recent_blocks": blocks, "recent_requests": requests, "tun2socks": tun_status_value(&s), "gateway": gateway_status_value(&s),
               "host_capture": host_capture_status_value(&s)}),
    )
}

fn warning(code: &str, message: String) -> Value {
    json!({"code": code, "message": message})
}

/// Conditions an administrator must know about: filtering that is silently
/// off or open, and an unprotected management UI.
pub fn status_warnings(s: &MgmtServer) -> Vec<Value> {
    let c = s.rt.settings();
    let mut out = vec![];
    if crate::app::mgmt_exposed_without_auth(&c) {
        out.push(warning(
            "mgmt_exposed",
            format!(
                "The management UI listens on {} with sign-in off, so any device that can reach port {} can change settings. Turn on Authentication below, or set the management host to 127.0.0.1.",
                c.mgmt_host, c.mgmt_port
            ),
        ));
    }
    for e in s.rt.policy_errors() {
        out.push(warning("policy_file", format!("Policy file {} could not be loaded: {}", e.file, e.error)));
    }
    if let Some(name) = c.default_policy.as_deref().filter(|n| !n.trim().is_empty())
        && !s.rt.policies().iter().any(|p| p.name == name)
    {
        out.push(warning("default_policy", format!("The default policy \"{name}\" does not exist.")));
    }
    if let Some(f) = crate::dns::recent_failure(std::time::Duration::from_secs(600)) {
        out.push(warning(
            "doh_failed",
            format!("DNS filter server {} did not answer recently; sites were allowed while it was unreachable.", f.server),
        ));
    }
    for p in s.rt.policies().iter().filter(|p| !p.inactive && p.adblock.enabled) {
        let lists = if p.adblock.lists.is_empty() {
            crate::adblock::DEFAULT_LISTS.iter().map(|s| s.to_string()).collect()
        } else {
            p.adblock.lists.clone()
        };
        let (missing, compiling) = s.rt.adblock.readiness(&lists);
        if !missing.is_empty() {
            out.push(warning(
                "adblock_missing",
                format!(
                    "Policy \"{}\": ad-block lists not downloaded yet ({}); ads are not blocked until they are.",
                    p.name,
                    missing.join(", ")
                ),
            ));
        } else if compiling {
            out.push(warning(
                "adblock_compiling",
                format!("Policy \"{}\": ad-block lists are being compiled; ads pass until ready.", p.name),
            ));
        }
    }
    out
}

pub async fn policy_errors(State(s): S) -> Response {
    json_response(StatusCode::OK, json!({"errors": s.rt.policy_errors()}))
}

pub async fn tun_status(State(s): S) -> Response {
    json_response(StatusCode::OK, tun_status_value(&s))
}

pub async fn gateway_status(State(s): S) -> Response {
    json_response(StatusCode::OK, gateway_status_value(&s))
}

pub async fn host_capture_status(State(s): S) -> Response {
    json_response(StatusCode::OK, host_capture_status_value(&s))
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

/// The enforced policy set (a policy whose file broke shows its last good
/// version with `load_error`), so the list matches what clients get.
pub async fn list_policies(State(s): S) -> Response {
    let l: Vec<Value> = s.rt.policy_entries().iter().map(|e| e.to_json()).collect();
    json_response(StatusCode::OK, l)
}

pub async fn get_policy(State(s): S, Path(name): Path<String>) -> Response {
    let file = format!("{}.json", crate::config::safe_name(&name));
    if let Some(e) = s.rt.policy_entries().into_iter().find(|e| e.file == file) {
        return json_response(StatusCode::OK, e.to_json());
    }
    // Not enforced: either absent, or a file that has never parsed.
    match s.rt.policy_store().get(&name) {
        Ok(p) => json_response(StatusCode::OK, p),
        Err(PolicyStoreError::NotFound) => json_error(StatusCode::NOT_FOUND, format!("Policy '{name}' not found")),
        Err(e) => json_error(StatusCode::UNPROCESSABLE_ENTITY, format!("Policy file {file} is broken and not in use: {e:#}")),
    }
}

fn parse_policy(body: &[u8]) -> Result<Policy, Response> {
    Policy::from_api_json(body).map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid policy body: {e}")))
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
        Err(PolicyStoreError::Exists) => conflict(&s, &p.name),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// 409 naming the policy that owns the file (names that differ only in
/// characters a file name cannot hold, like "a b" and "a_b", share one).
fn conflict(s: &MgmtServer, name: &str) -> Response {
    let existing = s.rt.policy_store().get(name).map(|p| p.name).unwrap_or_default();
    if existing.is_empty() || existing == name {
        json_error(StatusCode::CONFLICT, format!("Policy '{name}' already exists"))
    } else {
        json_error(
            StatusCode::CONFLICT,
            format!("Policy '{name}' would use the same file as existing policy '{existing}'; choose a different name"),
        )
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
        Err(PolicyStoreError::Exists) => conflict(&s, &p.name),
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
    if merged.password_hash != before.password_hash || (before.auth_enabled && !merged.auth_enabled) {
        s.sessions.revoke_all();
    }
    let pending = s.rt.apply_settings(merged.clone());
    let mut dto = settingsvc::settings_dto(&merged);
    dto["restart_required"] = json!(pending);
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

/// With sign-in off, anyone who can reach the management port is an admin.
/// Material that compromises every client (the CA private key, password
/// hashes) is only handed out to this machine in that case.
fn secrets_refused(s: &MgmtServer, addr: &SocketAddr) -> Option<Response> {
    let c = s.rt.settings();
    let auth_on = c.auth_enabled && !c.password_hash.is_empty();
    let local = crate::state::parse_client_ip(&addr.ip().to_string()).is_some_and(|ip| ip.is_loopback());
    (!auth_on && !local).then(|| {
        json_error(
            StatusCode::FORBIDDEN,
            "Turn on management sign-in (Settings > Authentication) to export keys from another device, or use this page on the server itself.",
        )
    })
}

pub async fn certs_export(State(s): S, ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Response {
    if let Some(r) = secrets_refused(&s, &addr) {
        return r;
    }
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
    body.insert("lists".into(), json!(s.rt.categories.status()));
    body.insert("in_use".into(), json!(crate::state::categories_referenced(&s.rt.policies())));
    let src = s.rt.categories.source();
    body.insert("source".into(), json!(if src.is_empty() { crate::categories::DEFAULT_LIST_BASE_URL.to_string() } else { src }));
    json_response(StatusCode::OK, Value::Object(body))
}

pub async fn category_download(State(s): S, Path(name): Path<String>) -> Response {
    s.rt.categories.configure(&s.rt.settings().categories_dir);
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

#[derive(Deserialize, Default)]
pub struct UpdateAllQuery {
    all: Option<String>,
}

/// Refresh every installed category (and the ones policies use);
/// `?all=1` also downloads every known category.
pub async fn categories_update(State(s): S, Query(q): Query<UpdateAllQuery>) -> Response {
    let st = &s.rt.categories;
    st.configure(&s.rt.settings().categories_dir);
    let mut names = st.default_update_names(&crate::state::categories_referenced(&s.rt.policies()));
    if q.all.is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")) {
        names.extend(crate::categories::KNOWN_REMOTE_CATEGORIES.iter().map(|s| s.to_string()));
        names.sort();
        names.dedup();
    }
    let mut results = serde_json::Map::new();
    let mut failed = 0;
    for n in names {
        let r = st.download(&n, None).await;
        failed += r.is_err() as usize;
        results.insert(n, json!(r.map(|_| "ok".to_string()).unwrap_or_else(|e| e)));
    }
    json_response(StatusCode::OK, json!({"results": results, "failed": failed, "categories": st.list(), "lists": st.status()}))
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

#[derive(Deserialize, Default)]
pub struct BackupQuery {
    include_secrets: Option<String>,
}

/// Settings + every policy as one JSON document. Password hashes and the
/// session key are left out unless `?include_secrets=1`.
pub async fn backup(State(s): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, Query(q): Query<BackupQuery>) -> Response {
    let with_secrets = q.include_secrets.is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if with_secrets && let Some(r) = secrets_refused(&s, &addr) {
        return r;
    }
    let settings = crate::config::load_settings(&s.rt.settings_path).unwrap_or_else(|_| (*s.rt.settings()).clone());
    let mut settings = serde_json::to_value(&settings).unwrap_or_default();
    if !with_secrets && let Value::Object(m) = &mut settings {
        for f in settingsvc::SECRET_FIELDS {
            m.remove(*f);
        }
    }
    // What is enforced: a broken file contributes its last good version.
    let policies: Vec<Policy> = s.rt.policies().iter().map(|p| (**p).clone()).collect();
    let doc = json!({"format": "webfilter-backup", "version": 1, "created": chrono::Utc::now().to_rfc3339(),
                     "secrets_included": with_secrets, "settings": settings, "policies": policies});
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

/// A backup without secrets keeps the current password and keys; then the
/// result is validated.
fn keep_current_secrets(s: &MgmtServer, st: &mut crate::models::GlobalSettings) -> Result<(), SettingsError> {
    let cur = crate::config::load_settings(&s.rt.settings_path).unwrap_or_else(|_| (*s.rt.settings()).clone());
    if st.password_hash.is_empty() {
        st.password_hash = cur.password_hash;
    }
    if st.secret_key.is_empty() {
        st.secret_key = cur.secret_key;
    }
    if st.proxy_auth_password_hash.is_empty() {
        st.proxy_auth_password_hash = cur.proxy_auth_password_hash;
    }
    settingsvc::validate_settings(st)
}

/// Restore a backup: validated first, then written as full documents.
pub async fn restore(State(s): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, body: Bytes) -> Response {
    #[derive(Deserialize)]
    struct Doc {
        settings: Option<Value>,
        /// Present: the backup's policy set replaces the current one.
        policies: Option<Vec<Value>>,
    }
    let Ok(doc) = serde_json::from_slice::<Doc>(&body) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid backup document");
    };
    let replace_policies = doc.policies.is_some();
    let mut policies = vec![];
    for p in doc.policies.unwrap_or_default() {
        match serde_json::from_value::<Policy>(p) {
            Ok(p) => match p.validate() {
                Ok(()) => policies.push(p),
                Err(e) => return json_error(StatusCode::BAD_REQUEST, format!("invalid policy in backup: {e}")),
            },
            Err(e) => return json_error(StatusCode::BAD_REQUEST, format!("invalid policy in backup: {e}")),
        }
    }
    let settings = match doc.settings.map(serde_json::from_value::<crate::models::GlobalSettings>) {
        Some(Ok(mut st)) => match keep_current_secrets(&s, &mut st) {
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
    // Restore means "make it like the backup": drop policies it lacks.
    if replace_policies {
        let keep: std::collections::HashSet<String> = policies.iter().map(|p| crate::config::safe_name(&p.name)).collect();
        // Every file, including ones that do not parse (their last good
        // version would otherwise stay enforced and invisible).
        for stem in store.file_stems().unwrap_or_default() {
            if !keep.contains(&stem) {
                if let Err(e) = store.delete(&stem) {
                    return json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}"));
                }
                audit(&s, "deleted", &stem, "", &addr);
            }
        }
    }
    s.rt.reload_policies();
    json_response(StatusCode::OK, json!({"ok": true, "policies": policies.len(), "restart_required": pending}))
}
