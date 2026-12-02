//! Proxy Basic authentication. A connection authenticated once (CONNECT or
//! SOCKS5) stays authenticated; verified credentials are cached so PBKDF2
//! does not run on every plain-HTTP request.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use http::{HeaderMap, HeaderValue, StatusCode};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::proxy::{Addon, AuthGate, Flow, FlowResponse};
use crate::pwhash;
use crate::state::Runtime;

const CACHE_TTL: Duration = Duration::from_secs(600);

pub struct ProxyAuth {
    rt: Arc<Runtime>,
    authed: Mutex<HashSet<u64>>,
    /// sha256(user:pass:stored_hash) -> verified at
    verified: Mutex<HashMap<[u8; 32], Instant>>,
}

pub fn parse_basic(header: &str) -> Option<(String, String)> {
    let rest = header.get(..6).filter(|p| p.eq_ignore_ascii_case("basic "))?;
    let _ = rest;
    let decoded = base64::engine::general_purpose::STANDARD.decode(header[6..].trim()).ok()?;
    let s = String::from_utf8_lossy(&decoded).into_owned();
    Some(match s.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (s, String::new()),
    })
}

impl ProxyAuth {
    pub fn new(rt: Arc<Runtime>) -> ProxyAuth {
        ProxyAuth { rt, authed: Mutex::new(HashSet::new()), verified: Mutex::new(HashMap::new()) }
    }

    fn enabled(&self) -> bool {
        let s = self.rt.settings();
        s.proxy_auth_enabled && !s.proxy_auth_password_hash.is_empty()
    }

    fn check(&self, user: &str, pass: &str) -> bool {
        let s = self.rt.settings();
        if user != s.proxy_auth_username {
            return false;
        }
        let key: [u8; 32] = Sha256::digest(format!("{user}:{pass}:{}", s.proxy_auth_password_hash)).into();
        if let Some(t) = self.verified.lock().get(&key)
            && t.elapsed() < CACHE_TTL
        {
            return true;
        }
        let ok = pwhash::verify(pass, &s.proxy_auth_password_hash);
        if ok {
            let mut v = self.verified.lock();
            if v.len() > 1024 {
                v.clear();
            }
            v.insert(key, Instant::now());
        }
        ok
    }

    fn valid_headers(&self, h: &HeaderMap) -> bool {
        h.get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_basic)
            .is_some_and(|(u, p)| self.check(&u, &p))
    }
}

impl AuthGate for ProxyAuth {
    fn auth_required(&self) -> bool {
        self.enabled()
    }

    fn authorize_headers(&self, headers: &HeaderMap, conn_id: u64) -> bool {
        if !self.enabled() || self.valid_headers(headers) {
            self.authed.lock().insert(conn_id);
            return true;
        }
        false
    }

    fn authorize_userpass(&self, user: &str, pass: &str, conn_id: u64) -> bool {
        if !self.enabled() || self.check(user, pass) {
            self.authed.lock().insert(conn_id);
            return true;
        }
        false
    }

    fn client_disconnected(&self, conn_id: u64) {
        self.authed.lock().remove(&conn_id);
    }
}

#[async_trait]
impl Addon for ProxyAuth {
    fn name(&self) -> &'static str {
        "proxy_auth"
    }

    fn auth_gate(&self) -> Option<&dyn AuthGate> {
        Some(self)
    }

    async fn on_request(&self, f: &mut Flow) {
        if f.url_allowed || f.skips_frontend_addons() || !self.enabled() {
            return;
        }
        if self.authed.lock().contains(&f.conn_id) {
            return;
        }
        if !self.valid_headers(&f.req_headers) {
            let mut r =
                FlowResponse::new(StatusCode::PROXY_AUTHENTICATION_REQUIRED, "text/plain", "Proxy Authentication Required");
            r.headers.insert(http::header::PROXY_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"WebFilter Proxy\""));
            f.response = Some(r);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn basic() {
        assert_eq!(super::parse_basic("Basic dXNlcjpwYXNz"), Some(("user".into(), "pass".into())));
        assert_eq!(super::parse_basic("bearer x"), None);
    }
}
