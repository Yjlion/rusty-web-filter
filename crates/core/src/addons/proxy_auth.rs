//! Proxy Basic authentication. A connection authenticated once (CONNECT or
//! SOCKS5) stays authenticated; verification results are cached so PBKDF2
//! does not run on every plain-HTTP request, nor on every retry of a wrong
//! password.

use std::collections::HashSet;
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
/// A rejected password is not re-verified for this long.
const REJECT_TTL: Duration = Duration::from_secs(5);

/// Keeps accepted credentials for CACHE_TTL, rejected ones for REJECT_TTL.
struct VerdictExpiry;

impl moka::Expiry<[u8; 32], bool> for VerdictExpiry {
    fn expire_after_create(&self, _: &[u8; 32], ok: &bool, _: Instant) -> Option<Duration> {
        Some(if *ok { CACHE_TTL } else { REJECT_TTL })
    }
}

pub struct ProxyAuth {
    rt: Arc<Runtime>,
    authed: Mutex<HashSet<u64>>,
    /// sha256(user:pass:stored_hash) -> password verified. Concurrent
    /// checks of the same credentials run PBKDF2 once.
    verdicts: moka::sync::Cache<[u8; 32], bool>,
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
        let verdicts = moka::sync::Cache::builder().max_capacity(4096).expire_after(VerdictExpiry).build();
        ProxyAuth { rt, authed: Mutex::new(HashSet::new()), verdicts }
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
        // PBKDF2 (200k iterations) takes 50-300 ms: keep it off the async
        // worker's poll loop where the runtime allows it.
        self.verdicts.get_with(key, || off_runtime(|| pwhash::verify(pass, &s.proxy_auth_password_hash)))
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

/// Run CPU-heavy `f` with `block_in_place` on a multi-thread runtime (other
/// tasks move to another worker), inline otherwise.
fn off_runtime<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn basic() {
        assert_eq!(super::parse_basic("Basic dXNlcjpwYXNz"), Some(("user".into(), "pass".into())));
        assert_eq!(super::parse_basic("bearer x"), None);
    }

    #[test]
    fn rejected_password_is_cached_briefly() {
        use moka::Expiry;
        let now = std::time::Instant::now();
        assert_eq!(super::VerdictExpiry.expire_after_create(&[0; 32], &true, now), Some(super::CACHE_TTL));
        assert_eq!(super::VerdictExpiry.expire_after_create(&[0; 32], &false, now), Some(super::REJECT_TTL));
        let cache: moka::sync::Cache<[u8; 32], bool> =
            moka::sync::Cache::builder().max_capacity(16).expire_after(super::VerdictExpiry).build();
        let mut runs = 0;
        for _ in 0..3 {
            assert!(!cache.get_with([1; 32], || {
                runs += 1;
                false
            }));
        }
        assert_eq!(runs, 1, "wrong password verified once, not per attempt");
    }

    #[test]
    fn off_runtime_works_on_both_runtime_flavors() {
        assert_eq!(super::off_runtime(|| 1), 1);
        let ct = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert_eq!(ct.block_on(async { super::off_runtime(|| 2) }), 2);
        let mt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().unwrap();
        assert_eq!(mt.block_on(async { tokio::spawn(async { super::off_runtime(|| 3) }).await.unwrap() }), 3);
    }
}
