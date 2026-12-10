//! Management UI + REST API (axum), route-compatible with the original so
//! the shipped web UI works unchanged.

mod export;
mod pac;
mod routes;
mod session;
mod tools;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::state::Runtime;

pub use pac::render_pac;

pub type StatusFn = Arc<dyn Fn() -> Value + Send + Sync>;

/// Shared management-server state.
pub struct MgmtServer {
    pub rt: Arc<Runtime>,
    pub started: Instant,
    /// TUN capture status for /api/status and /api/tun2socks/status.
    pub tun_status: parking_lot::RwLock<Option<StatusFn>>,
    pub gateway_status: parking_lot::RwLock<Option<StatusFn>>,
    pub host_capture_status: parking_lot::RwLock<Option<StatusFn>>,
    /// Embedders (mobile) can switch the web UI off entirely.
    pub web_ui_disabled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Ignore `mgmt_tls` (embedders whose webview cannot trust the CA).
    pub force_plaintext: bool,
    /// Login sessions and failed-login throttling.
    pub sessions: session::Sessions,
}

pub fn json_response(status: StatusCode, v: impl serde::Serialize) -> Response {
    let mut r = (status, serde_json::to_vec(&v).unwrap_or_default()).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

pub fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    json_response(status, json!({"detail": msg.into()}))
}

pub const MANAGED_LOCKED_MSG: &str = "Settings are managed by your organization and cannot be changed here.";

const PUBLIC_PATHS: &[&str] = &[
    "/login.html",
    "/api/login",
    "/api/logout",
    "/api/auth-status",
    "/api/version",
    "/proxy.pac",
    "/wpad.dat",
    "/wpad.da",
    "/health",
];
const WEB_UI_OFF_PATHS: &[&str] = &["/proxy.pac", "/wpad.dat", "/wpad.da", "/api/ca-cert", "/health"];

pub const SESSION_COOKIE: &str = "wf_session";

pub(crate) fn cookie_value<'a>(req: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    req.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

impl MgmtServer {
    pub fn new(rt: Arc<Runtime>) -> Arc<MgmtServer> {
        Arc::new(MgmtServer {
            rt,
            started: Instant::now(),
            tun_status: Default::default(),
            gateway_status: Default::default(),
            host_capture_status: Default::default(),
            web_ui_disabled: None,
            force_plaintext: false,
            sessions: Default::default(),
        })
    }

    pub fn auth_valid(&self, headers: &axum::http::HeaderMap) -> bool {
        let s = self.rt.settings();
        if !s.auth_enabled || s.password_hash.is_empty() {
            return true;
        }
        cookie_value(headers, SESSION_COOKIE).is_some_and(|c| self.sessions.valid(c, &s.password_hash))
    }

    pub fn router(self: &Arc<Self>) -> Router {
        let locked = |r: axum::routing::MethodRouter<Arc<MgmtServer>>| {
            r.route_layer(middleware::from_fn_with_state(self.clone(), require_unlocked))
        };
        Router::new()
            .route("/api/version", get(routes::version))
            .route("/api/auth-status", get(routes::auth_status))
            .route("/api/login", post(routes::login))
            .route("/api/logout", post(routes::logout))
            .route("/api/status", get(routes::status))
            .route("/api/tun2socks/status", get(routes::tun_status))
            .route("/api/gateway/status", get(routes::gateway_status))
            .route("/api/host-capture/status", get(routes::host_capture_status))
            .route("/api/tun2socks/download", locked(post(routes::tun_download)))
            .route("/api/policy-errors", get(routes::policy_errors))
            .route("/api/policies", get(routes::list_policies).merge(locked(post(routes::create_policy))))
            .route(
                "/api/policies/{name}",
                get(routes::get_policy).merge(locked(axum::routing::put(routes::update_policy).delete(routes::delete_policy))),
            )
            .route("/api/settings", get(routes::get_settings).merge(locked(axum::routing::put(routes::update_settings))))
            .route("/api/logs", get(routes::logs))
            .route("/api/logs/export", get(export::export_logs))
            .route("/api/analytics", get(routes::analytics))
            .route("/proxy.pac", get(pac::pac))
            .route("/wpad.dat", get(pac::pac))
            .route("/wpad.da", get(pac::pac))
            .route("/api/wireguard", get(routes::wireguard_stub).post(routes::wireguard_stub))
            .route("/health", get(routes::health))
            .route("/metrics", get(routes::metrics))
            .route("/api/ca-cert", get(routes::ca_cert))
            .route("/api/certs/export", get(routes::certs_export))
            .route("/api/certs/import", locked(post(routes::certs_import)))
            .route("/api/categories", get(routes::categories))
            .route("/api/categories/{name}", locked(post(routes::category_download).delete(routes::category_delete)))
            .route("/api/categories/update", locked(post(routes::categories_update)))
            .route("/api/categories/{name}/update", locked(post(routes::category_download)))
            .route("/api/adblock/lists", get(routes::adblock_lists))
            .route("/api/adblock/lists/{name}/update", locked(post(routes::adblock_download)))
            .route("/api/adblock/lists/{name}", locked(axum::routing::delete(routes::adblock_delete)))
            .route("/api/adblock/update", locked(post(routes::adblock_update_all)))
            .route("/api/backup", get(routes::backup))
            .route("/api/backup/restore", locked(post(routes::restore)))
            .route("/api/tools/scan", post(tools::scan))
            .route("/api/tools/youtube", post(tools::youtube))
            .route("/api/tools/doh", post(tools::doh))
            .route("/api/tools/public-ip", get(tools::public_ip))
            .route("/api/tools/neighbors", get(tools::neighbors))
            .route("/api/tools/classifier-health", get(tools::classifier_health))
            .route("/api/tools/policy-simulate", post(tools::policy_simulate))
            .fallback(static_file)
            .layer(middleware::from_fn_with_state(self.clone(), auth_middleware))
            .layer(middleware::from_fn(same_origin_guard))
            .layer(middleware::from_fn_with_state(self.clone(), host_guard))
            .layer(middleware::from_fn_with_state(self.clone(), web_ui_gate))
            .layer(axum::extract::DefaultBodyLimit::max(64 << 20))
            .with_state(self.clone())
    }

    /// Serve until the listener fails; TLS when `mgmt_tls` (and not forced off).
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        let s = self.rt.settings();
        let app = self.router().into_make_service_with_connect_info::<SocketAddr>();
        if !s.mgmt_tls || self.force_plaintext {
            return axum::serve(listener, app).await;
        }
        let cfg = mgmt_tls_config(&self.rt, &s)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let router = self.router();
        loop {
            let (stream, peer) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let router = router.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else { return };
                let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(axum::extract::ConnectInfo(peer));
                    req.extensions_mut().insert(TlsConn);
                    let r = router.clone();
                    async move { tower::ServiceExt::oneshot(r, req.map(Body::new)).await }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    }
}

/// Marker extension: the request arrived over TLS (cookie `Secure` flag).
#[derive(Clone, Copy)]
pub struct TlsConn;

fn mgmt_tls_config(rt: &Runtime, s: &crate::models::GlobalSettings) -> std::io::Result<rustls::ServerConfig> {
    let alpn: &[&[u8]] = &[b"h2", b"http/1.1"];
    if !s.mgmt_cert_file.trim().is_empty() {
        let ck =
            crate::certs::load_key_pair_files(s.mgmt_cert_file.trim(), s.mgmt_key_file.trim()).map_err(std::io::Error::other)?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(crate::certs::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(std::io::Error::other)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(ck)));
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        return Ok(cfg);
    }
    let fallback =
        if s.mgmt_host.is_empty() || s.mgmt_host == "0.0.0.0" || s.mgmt_host == "::" { "127.0.0.1" } else { &s.mgmt_host };
    Ok(crate::certs::server_tls_config(rt.leaf_issuer.clone(), fallback, alpn))
}

async fn web_ui_gate(State(s): State<Arc<MgmtServer>>, req: Request, next: Next) -> Response {
    if let Some(off) = &s.web_ui_disabled
        && off()
        && !WEB_UI_OFF_PATHS.contains(&req.uri().path())
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(req).await
}

async fn auth_middleware(State(s): State<Arc<MgmtServer>>, req: Request, next: Next) -> Response {
    let cfg = s.rt.settings();
    let path = req.uri().path().to_string();
    if !cfg.auth_enabled || cfg.password_hash.is_empty() || PUBLIC_PATHS.contains(&path.as_str()) || is_public_asset(&path) {
        return next.run(req).await;
    }
    if path == "/metrics" && !cfg.metrics_token.is_empty() {
        let got = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        if let Some(tok) = got.strip_prefix("Bearer ")
            && ct_eq(tok, &cfg.metrics_token)
        {
            return next.run(req).await;
        }
    }
    if s.auth_valid(req.headers()) {
        return next.run(req).await;
    }
    if path.starts_with("/api/") || path == "/metrics" {
        return json_error(StatusCode::UNAUTHORIZED, "Not authenticated");
    }
    (StatusCode::FOUND, [(header::LOCATION, "/login.html")]).into_response()
}

/// Scripts and stylesheets of the embedded UI (the login page needs them).
/// Only real files qualify: an API path that merely ends in `.js` does not.
fn is_public_asset(path: &str) -> bool {
    !path.starts_with("/api/")
        && (path.ends_with(".css") || path.ends_with(".js") || path.ends_with(".svg") || path == "/favicon.ico")
        && Ui::get(ui_file_for(path)).is_some()
}

/// The host part of a `Host` header value: port and IPv6 brackets removed,
/// lowercased, trailing dot dropped.
fn host_name_only(authority: &str) -> String {
    let a = authority.trim();
    let h = if let Some(rest) = a.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if a.matches(':').count() == 1 {
        a.split(':').next().unwrap_or("")
    } else {
        a
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

/// This machine's host name (lowercase), if it can be found.
fn machine_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for its length; gethostname NUL-terminates
        // within it on success (or truncates, which is still a valid prefix).
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if rc != 0 {
            return None;
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        let h = String::from_utf8_lossy(&buf[..end]).trim().to_ascii_lowercase();
        (!h.is_empty()).then_some(h)
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME").ok().map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty())
    }
}

/// Whether a `Host` name may reach the UI while sign-in is off. Names a web
/// page could point at this machine (DNS rebinding) are refused; IP
/// literals cannot be rebound, and localhost/the machine's own name are not
/// under an attacker's control.
pub(crate) fn host_allowed(host: &str, mgmt_host: &str) -> bool {
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    let mh = host_name_only(mgmt_host);
    if !mh.is_empty() && mh.parse::<std::net::IpAddr>().is_err() && host == mh {
        return true;
    }
    machine_hostname().is_some_and(|m| {
        let short = m.split('.').next().unwrap_or(&m).to_string();
        host == m || host == short || host == format!("{short}.local")
    })
}

/// DNS-rebinding guard. With sign-in off nothing else ties a request to this
/// server, so a page whose domain resolves to 127.0.0.1 could read the CA
/// key through the visitor's browser. Only names that cannot be rebound are
/// served; PAC/WPAD and the public CA certificate stay reachable by any name.
async fn host_guard(State(s): State<Arc<MgmtServer>>, req: Request, next: Next) -> Response {
    let cfg = s.rt.settings();
    if (cfg.auth_enabled && !cfg.password_hash.is_empty()) || WEB_UI_OFF_PATHS.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
        .map(|a| host_name_only(&a))
        .unwrap_or_default();
    if host_allowed(&host, &cfg.mgmt_host) {
        return next.run(req).await;
    }
    json_error(
        StatusCode::MISDIRECTED_REQUEST,
        "Unknown host name. Open the management UI by IP address or localhost, or turn on sign-in (Settings > Authentication) to use other names.",
    )
}

fn host_of_authority(a: &str) -> String {
    a.trim().to_ascii_lowercase()
}

/// Refuse cross-site state changes. Browsers send `Origin` on every
/// cross-origin POST/PUT/DELETE (whatever the Content-Type), so a page on
/// another site can never change settings through a visitor's browser.
/// Clients that send no Origin (curl, scripts) are not browsers and pass.
async fn same_origin_guard(req: Request, next: Next) -> Response {
    use axum::http::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let h = req.headers();
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
        .map(|a| host_of_authority(&a));
    let origin = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()).map(str::trim);
    let cross_site = h.get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("cross-site"));
    let origin_ok = match origin {
        None => true,
        Some(o) => {
            let auth = o.split_once("://").map(|(_, rest)| rest).unwrap_or("");
            !o.eq_ignore_ascii_case("null") && host.as_deref() == Some(host_of_authority(auth).as_str())
        }
    };
    if !origin_ok || cross_site {
        return json_error(StatusCode::FORBIDDEN, "Cross-site request refused");
    }
    next.run(req).await
}

async fn require_unlocked(State(s): State<Arc<MgmtServer>>, req: Request, next: Next) -> Response {
    match crate::config::load_managed_state(&s.rt.settings_path) {
        Ok(st) if !(st.managed && st.settings_locked) => next.run(req).await,
        _ => json_error(StatusCode::FORBIDDEN, MANAGED_LOCKED_MSG),
    }
}

#[derive(rust_embed::RustEmbed)]
#[folder = "../../ui/"]
#[exclude = "tailwind.input.css"]
#[exclude = "tailwind.config.js"]
struct Ui;

/// Embedded file name for a request path (`/favicon.ico` is the SVG icon:
/// browsers ask for it even when a page names its icon).
fn ui_file_for(path: &str) -> &str {
    match path {
        "/favicon.ico" => "favicon.svg",
        p => p.trim_start_matches('/'),
    }
}

/// Embedded UI files. `/` serves index.html directly (no redirects: a
/// redirecting file server loops with this UI's navigation).
async fn static_file(req: Request) -> Response {
    let mut p = ui_file_for(req.uri().path()).to_string();
    if p.is_empty() {
        p = "index.html".into();
    }
    let Some(f) = Ui::get(&p) else { return json_error(StatusCode::NOT_FOUND, "Not Found") };
    let mime = match p.rsplit('.').next().unwrap_or("") {
        "js" => "text/javascript; charset=utf-8".to_string(),
        "css" => "text/css; charset=utf-8".to_string(),
        "html" => "text/html; charset=utf-8".to_string(),
        _ => mime_guess::from_path(&p).first_or_octet_stream().to_string(),
    };
    let mut r = Response::new(Body::from(f.data.into_owned()));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(&mime).unwrap());
    r
}

/// Names of the embedded UI files (tests, diagnostics).
pub fn ui_files() -> Vec<String> {
    Ui::iter().map(|s| s.into_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names() {
        assert_eq!(host_name_only("Example.COM.:8081"), "example.com");
        assert_eq!(host_name_only("[::1]:8081"), "::1");
        assert_eq!(host_name_only("::1"), "::1");
        assert!(host_allowed("127.0.0.1", "127.0.0.1"));
        assert!(host_allowed("192.168.1.5", "0.0.0.0"));
        assert!(host_allowed("::1", ""));
        assert!(host_allowed("localhost", ""));
        assert!(host_allowed("app.localhost", ""));
        assert!(host_allowed("filter.lan", "filter.lan"));
        assert!(!host_allowed("attacker.example", "127.0.0.1"));
        assert!(!host_allowed("localhost.attacker.example", "0.0.0.0"));
        if let Some(h) = machine_hostname() {
            assert!(host_allowed(&h, ""));
        }
    }
}
