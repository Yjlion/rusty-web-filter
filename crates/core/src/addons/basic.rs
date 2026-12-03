//! The small addons: routing, MITM control, URL filter, QUIC blocker,
//! management access, DoH verdicts and the request logger.

use std::net::IpAddr;

use async_trait::async_trait;
use http::{HeaderValue, StatusCode};

use crate::logstore::{RequestEntry, now_ts};
use crate::metrics;
use crate::proxy::hostgate::{CategoryDecision, category_verdict, host_filter_verdict};
use crate::proxy::matching::{domain_in_list, url_matches};
use crate::proxy::{Addon, Flow, FlowResponse, ua_passthrough};

/// Redirects the management pseudo-hostname to the UI and keeps traffic to
/// the management port itself out of every filter.
pub struct ManagementAccess;

fn is_local_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let h = h.split('%').next().unwrap_or(h);
    h.parse::<IpAddr>().is_ok_and(|a| a.is_loopback() || a.is_unspecified())
}

#[async_trait]
impl Addon for ManagementAccess {
    fn name(&self) -> &'static str {
        "management_access"
    }

    async fn on_request(&self, f: &mut Flow) {
        if f.skips_frontend_addons() {
            return;
        }
        let s = f.rt.settings();
        let host = f.host();
        let mgmt_host = if s.mgmt_hostname.is_empty() { "web.filter".to_string() } else { s.mgmt_hostname.to_ascii_lowercase() };
        if host == mgmt_host {
            let mut ip = if f.proxy_sock_name.is_empty() { "127.0.0.1".to_string() } else { f.proxy_sock_name.clone() };
            if ip.contains(':') && !ip.starts_with('[') {
                ip = format!("[{ip}]");
            }
            let scheme = if s.mgmt_tls { "https" } else { "http" };
            let mut r = FlowResponse::new(StatusCode::FOUND, "text/plain", bytes::Bytes::new());
            if let Ok(v) = HeaderValue::from_str(&format!("{scheme}://{ip}:{}/", s.mgmt_port)) {
                r.headers.insert(http::header::LOCATION, v);
            }
            f.response = Some(r);
            f.url_allowed = true;
            f.mitm_passthrough = true;
            return;
        }
        let port = f.url.port_or_known_default().unwrap_or(80);
        if port == s.mgmt_port && (is_local_host(&host) || host == f.proxy_sock_name.to_ascii_lowercase()) {
            f.url_allowed = true;
            f.mitm_passthrough = true;
        }
    }
}

/// Resolves the client's policy for every later addon.
pub struct PolicyRouter;

#[async_trait]
impl Addon for PolicyRouter {
    fn name(&self) -> &'static str {
        "policy_router"
    }
    async fn on_request(&self, f: &mut Flow) {
        f.policy = f.rt.get_policy(&f.client_ip);
    }
}

/// MITM include-mode and user-agent rules: flows the policy says not to
/// inspect pass through every content filter untouched. (Most such hosts
/// never get here: the tunnel planner splices them without decrypting.)
pub struct MitmControl;

#[async_trait]
impl Addon for MitmControl {
    fn name(&self) -> &'static str {
        "mitm_control"
    }
    async fn on_request(&self, f: &mut Flow) {
        let Some(p) = f.policy.clone() else { return };
        if p.mitm.mode == crate::models::MitmMode::Include
            && !p.mitm.sites.is_empty()
            && !domain_in_list(&f.host(), &p.mitm.sites)
        {
            f.mitm_passthrough = true;
        }
        if ua_passthrough(&p, f.user_agent()) {
            f.mitm_passthrough = true;
        }
    }
}

/// Custom allow/block lists and shared categories.
pub struct UrlFilter;

#[async_trait]
impl Addon for UrlFilter {
    fn name(&self) -> &'static str {
        "url_filter"
    }
    async fn on_request(&self, f: &mut Flow) {
        let Some(p) = f.policy.clone() else { return };
        if !p.url_filter.enabled {
            return;
        }
        if f.mitm_passthrough {
            // Not inspected (MITM include mode, pass-through user agent): the
            // same host-level rules a spliced HTTPS tunnel gets, so a client
            // cannot skip the block list by sending a listed user agent.
            let v = host_filter_verdict(Some(&f.rt.categories), Some(&p), &f.host());
            if v.blocked {
                f.block(&v.reason, &v.component);
            } else if v.allowed {
                f.url_allowed = true;
            }
            return;
        }
        let (host, url) = (f.host(), crate::proxy::matching::canonical_url(&f.url));
        if p.url_filter.allow.iter().any(|pat| url_matches(&host, &url, pat)) {
            f.url_allowed = true;
            return;
        }
        if p.url_filter.block.iter().any(|pat| url_matches(&host, &url, pat)) {
            f.block("URL blocked by policy", "url_filter");
            return;
        }
        match category_verdict(Some(&f.rt.categories), &host, &p.url_filter) {
            CategoryDecision::Allowed => f.url_allowed = true,
            CategoryDecision::Blocked(reason) => f.block(&reason, "url_filter"),
            CategoryDecision::None => {}
        }
    }
}

/// Strips Alt-Svc so browsers never discover HTTP/3 (which would bypass the
/// TCP pipeline entirely).
pub struct QuicBlocker;

#[async_trait]
impl Addon for QuicBlocker {
    fn name(&self) -> &'static str {
        "quic_blocker"
    }
    async fn on_response(&self, f: &mut Flow) {
        if f.exempt() || !f.policy.as_ref().is_some_and(|p| p.url_filter.block_quic) {
            return;
        }
        if let Some(r) = f.response.as_mut() {
            r.headers.remove("alt-svc");
        }
    }
}

/// Blocks hosts the policy's DoH resolver refuses to resolve.
pub struct DohFilter;

#[async_trait]
impl Addon for DohFilter {
    fn name(&self) -> &'static str {
        "doh_filter"
    }
    async fn on_request(&self, f: &mut Flow) {
        // Pass-through flows are still checked, as spliced tunnels are.
        if f.url_allowed || f.response.is_some() {
            return;
        }
        let Some(p) = f.policy.clone() else { return };
        if !p.doh.enabled {
            return;
        }
        let host = f.host();
        if !crate::dns::should_filter(&host, &p.doh) {
            return;
        }
        if crate::dns::query_doh(&host, &p.doh.server).await {
            f.block(&format!("Domain blocked by DNS policy ({})", p.doh.server), "doh");
        }
    }
}

/// One `requests` row (and metric) per flow.
pub struct RequestLogger;

/// Write the flow's `requests` row now (paths that bypass the response
/// hooks, such as a relayed WebSocket).
pub fn log_request(f: &mut Flow, status: u16) {
    if !f.wf_logged {
        record(f, status);
    }
}

fn record(f: &mut Flow, status: u16) {
    f.wf_logged = true;
    let action = if f.wf_action.is_empty() { "ok".to_string() } else { f.wf_action.clone() };
    let policy = f.policy.as_ref().map(|p| p.name.clone()).unwrap_or_default();
    let mut path = f.path().to_string();
    if path.len() > 200 {
        let mut cut = 200;
        while !path.is_char_boundary(cut) {
            cut -= 1;
        }
        path.truncate(cut);
    }
    metrics::requests(&action, &f.wf_component, &policy);
    f.rt.logs.log_request(RequestEntry {
        ts: now_ts(),
        method: f.method.to_string(),
        host: f.host(),
        path,
        status: status as i64,
        action,
        component: f.wf_component.clone(),
        policy,
        client_ip: f.client_ip.clone(),
        user_agent: f.user_agent().to_string(),
    });
}

#[async_trait]
impl Addon for RequestLogger {
    fn name(&self) -> &'static str {
        "request_logger"
    }
    async fn on_response(&self, f: &mut Flow) {
        let status = f.response.as_ref().map(|r| r.status.as_u16()).unwrap_or(0);
        record(f, status);
    }
    async fn on_error(&self, f: &mut Flow) {
        if !f.wf_logged {
            record(f, 0);
        }
    }
}
