//! Per-request state shared by every addon in the pipeline.

use std::sync::Arc;

use http::{HeaderMap, HeaderValue, Method, StatusCode, Version};
use url::Url;

use super::block::render_block_page;
use super::body::Body;
use crate::logstore::{BlockEntry, now_ts};
use crate::metrics;
use crate::models::Policy;
use crate::state::Runtime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frontend {
    /// HTTP/SOCKS/transparent/TUN proxy listener.
    Proxy,
    /// ICAP adaptation service (Squid in front).
    Icap,
}

/// The upstream (or synthesized) response.
#[derive(Debug)]
pub struct FlowResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Body,
    /// Set for responses an addon produced (block pages etc.).
    pub synthetic: bool,
}

impl FlowResponse {
    pub fn new(status: StatusCode, content_type: &str, body: impl Into<bytes::Bytes>) -> FlowResponse {
        let mut headers = HeaderMap::new();
        if !content_type.is_empty() {
            headers.insert(http::header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
        }
        FlowResponse { status, headers, body: Body::Full(body.into()), synthetic: true }
    }

    pub fn content_type(&self) -> String {
        self.headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase()
    }

    /// Buffered, identity-encoded body bytes (None when streaming).
    pub fn body_bytes(&self) -> Option<&bytes::Bytes> {
        self.body.bytes()
    }

    /// Replace the body with new identity bytes, fixing framing headers.
    pub fn set_body(&mut self, b: impl Into<bytes::Bytes>) {
        super::body::strip_encoding_headers(&mut self.headers);
        self.body = Body::Full(b.into());
    }
}

/// Everything known about one HTTP exchange.
pub struct Flow {
    pub rt: Arc<Runtime>,
    pub client_ip: String,
    pub conn_id: u64,
    /// Local address the client connected to.
    pub proxy_sock_name: String,
    pub frontend: Frontend,

    pub method: Method,
    pub url: Url,
    pub version: Version,
    pub req_headers: HeaderMap,
    pub req_body: Body,

    pub response: Option<FlowResponse>,

    /// A url_filter allow rule (or the management host) matched: content
    /// filters must leave this flow alone.
    pub url_allowed: bool,
    /// MITM include/UA rules say "don't filter this one".
    pub mitm_passthrough: bool,
    pub wf_action: String,
    pub wf_component: String,
    pub wf_logged: bool,
    pub policy: Option<Arc<Policy>>,
}

impl std::fmt::Debug for Flow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flow").field("method", &self.method).field("url", &self.url.as_str()).finish()
    }
}

pub const TRANSPARENT_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x21,
    0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44,
    0x01, 0x00, 0x3b,
];

impl Flow {
    pub fn new(rt: Arc<Runtime>, method: Method, url: Url) -> Flow {
        Flow {
            rt,
            client_ip: String::new(),
            conn_id: 0,
            proxy_sock_name: String::new(),
            frontend: Frontend::Proxy,
            method,
            url,
            version: Version::HTTP_11,
            req_headers: HeaderMap::new(),
            req_body: Body::Empty,
            response: None,
            url_allowed: false,
            mitm_passthrough: false,
            wf_action: String::new(),
            wf_component: String::new(),
            wf_logged: false,
            policy: None,
        }
    }

    /// Lowercase host (no port, no brackets).
    pub fn host(&self) -> String {
        self.url.host_str().unwrap_or("").trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase()
    }

    pub fn path(&self) -> &str {
        self.url.path()
    }

    pub fn req_header(&self, name: &str) -> &str {
        self.req_headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
    }

    pub fn user_agent(&self) -> &str {
        self.req_header("user-agent")
    }

    /// ICAP excuses the addons that only make sense on a direct client
    /// connection (proxy auth, management redirect).
    pub fn skips_frontend_addons(&self) -> bool {
        self.frontend == Frontend::Icap
    }

    /// Filtering addons must skip this flow.
    pub fn exempt(&self) -> bool {
        self.url_allowed || self.mitm_passthrough
    }

    pub fn policy_name(&self) -> String {
        self.policy.as_ref().map(|p| p.name.clone()).unwrap_or_else(|| "unknown".into())
    }

    /// Record a block (metrics + blocks log) without changing the response.
    pub fn log_block(&mut self, reason: &str, component: &str) {
        self.wf_action = "blocked".into();
        self.wf_component = component.into();
        metrics::blocks(component);
        self.rt.logs.log_block(BlockEntry {
            ts: now_ts(),
            domain: self.host(),
            url: self.url.to_string(),
            reason: reason.into(),
            component: component.into(),
            policy: self.policy_name(),
            client_ip: self.client_ip.clone(),
        });
    }

    /// Replace the response with the styled block page (HTTP 200).
    pub fn block(&mut self, reason: &str, component: &str) {
        self.log_block(reason, component);
        let settings = self.rt.settings();
        let (policy, message) = match &self.policy {
            Some(p) => (p.name.clone(), p.block_page.message.clone()),
            None => ("unknown".into(), String::new()),
        };
        let html = render_block_page(&settings.ui_language, &self.host(), reason, component, &policy, &message);
        let mut r = FlowResponse::new(StatusCode::OK, "text/html; charset=utf-8", html);
        r.headers.insert(http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        self.response = Some(r);
    }

    /// Block with a minimal typed empty body (subresources: ads, trackers).
    pub fn block_empty(&mut self, reason: &str, component: &str, resource_type: &str) {
        self.log_block(reason, component);
        let (status, ctype, body): (StatusCode, &str, &[u8]) = match resource_type {
            "image" => (StatusCode::OK, "image/gif", TRANSPARENT_GIF),
            "script" => (StatusCode::OK, "application/javascript", b""),
            "stylesheet" => (StatusCode::OK, "text/css", b""),
            _ => (StatusCode::NO_CONTENT, "", b""),
        };
        self.response = Some(FlowResponse::new(status, ctype, bytes::Bytes::from_static(body)));
    }
}
