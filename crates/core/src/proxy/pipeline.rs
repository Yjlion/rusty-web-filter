//! The ordered addon chain. Request hooks all run even after one has set a
//! response (only the upstream fetch is skipped); response hooks then run on
//! whatever response exists.

use std::sync::Arc;

use async_trait::async_trait;
use http::HeaderMap;

use super::flow::Flow;

#[async_trait]
pub trait Addon: Send + Sync {
    fn name(&self) -> &'static str;

    /// Buffer the request body before `on_request` (DoH POST bodies, ...).
    fn wants_request_body(&self, _flow: &Flow) -> bool {
        false
    }
    async fn on_request(&self, _flow: &mut Flow) {}

    /// Buffer + decode the upstream body before `on_response`. Only called
    /// once the upstream response head is known (status/headers set).
    fn wants_response_body(&self, _flow: &Flow) -> bool {
        false
    }
    async fn on_response(&self, _flow: &mut Flow) {}

    async fn on_error(&self, _flow: &mut Flow) {}

    /// Connection-level auth (CONNECT / SOCKS / every plain request).
    fn auth_gate(&self) -> Option<&dyn AuthGate> {
        None
    }
}

/// Proxy authentication at connection level.
pub trait AuthGate: Send + Sync {
    fn auth_required(&self) -> bool;
    /// Check `Proxy-Authorization` (CONNECT and plain-HTTP requests).
    fn authorize_headers(&self, headers: &HeaderMap, conn_id: u64) -> bool;
    /// Check SOCKS5 username/password.
    fn authorize_userpass(&self, user: &str, pass: &str, conn_id: u64) -> bool;
    fn client_disconnected(&self, conn_id: u64);
}

#[derive(Clone, Default)]
pub struct Pipeline {
    pub addons: Vec<Arc<dyn Addon>>,
}

impl Pipeline {
    pub fn new(addons: Vec<Arc<dyn Addon>>) -> Pipeline {
        Pipeline { addons }
    }

    pub fn wants_request_body(&self, f: &Flow) -> bool {
        self.addons.iter().any(|a| a.wants_request_body(f))
    }

    pub fn wants_response_body(&self, f: &Flow) -> bool {
        self.addons.iter().any(|a| a.wants_response_body(f))
    }

    pub async fn run_request(&self, f: &mut Flow) {
        for a in &self.addons {
            a.on_request(f).await;
        }
    }

    pub async fn run_response(&self, f: &mut Flow) {
        for a in &self.addons {
            a.on_response(f).await;
        }
    }

    pub async fn run_error(&self, f: &mut Flow) {
        for a in &self.addons {
            a.on_error(f).await;
        }
    }

    pub fn auth_gate(&self) -> Option<&dyn AuthGate> {
        self.addons.iter().find_map(|a| a.auth_gate())
    }
}
