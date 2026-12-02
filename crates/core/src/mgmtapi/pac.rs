//! PAC / WPAD file generation.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};

use super::MgmtServer;

const PRIVATE_V4: &[(&str, &str)] = &[
    ("127.0.0.0", "255.0.0.0"),
    ("10.0.0.0", "255.0.0.0"),
    ("172.16.0.0", "255.240.0.0"),
    ("192.168.0.0", "255.255.0.0"),
    ("169.254.0.0", "255.255.0.0"),
];

fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn v4_cidr_to_netmask(entry: &str) -> Option<(String, String)> {
    if !entry.contains('/') {
        let ip: std::net::Ipv4Addr = entry.parse().ok()?;
        return Some((ip.to_string(), "255.255.255.255".into()));
    }
    let net: ipnet::Ipv4Net = entry.parse().ok()?;
    Some((net.network().to_string(), net.netmask().to_string()))
}

pub fn render_pac(proxy_host: &str, proxy_port: u16, direct_hosts: &[String], direct_ips: &[String]) -> String {
    let mut b = String::from("function FindProxyForURL(url, host) {\n  host = host.toLowerCase();\n\n");
    b.push_str("  if (isPlainHostName(host) || host === \"localhost\" || shExpMatch(host, \"*.local\")) {\n    return \"DIRECT\";\n  }\n\n");
    b.push_str("  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host)) {\n");
    for (n, m) in PRIVATE_V4 {
        b.push_str(&format!("    if (isInNet(host, {}, {})) {{ return \"DIRECT\"; }}\n", q(n), q(m)));
    }
    for e in direct_ips.iter().map(|e| e.trim()).filter(|e| !e.is_empty() && !e.contains(':')) {
        if let Some((n, m)) = v4_cidr_to_netmask(e) {
            b.push_str(&format!("    if (isInNet(host, {}, {})) {{ return \"DIRECT\"; }}\n", q(&n), q(&m)));
        }
    }
    b.push_str("  }\n\n");
    for e in direct_ips.iter().map(|e| e.trim()).filter(|e| e.contains(':')) {
        let addr = e.split('/').next().unwrap_or(e);
        b.push_str(&format!("  if (host === {}) {{ return \"DIRECT\"; }}\n", q(addr)));
    }
    for e in direct_hosts.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        if e.contains('*') {
            b.push_str(&format!("  if (shExpMatch(host, {})) {{ return \"DIRECT\"; }}\n", q(e)));
        } else {
            b.push_str(&format!(
                "  if (shExpMatch(host, {}) || shExpMatch(host, {})) {{ return \"DIRECT\"; }}\n",
                q(e),
                q(&format!("*.{e}"))
            ));
        }
    }
    b.push_str(&format!("\n  return {};\n}}\n", q(&format!("PROXY {proxy_host}:{proxy_port}"))));
    b
}

pub async fn pac(State(s): State<Arc<MgmtServer>>, headers: HeaderMap) -> Response {
    let cfg = s.rt.settings();
    let host = if cfg.pac_proxy_host.is_empty() {
        let h = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1");
        crate::models::split_host_port(h).0
    } else {
        cfg.pac_proxy_host.clone()
    };
    let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host };
    let mut r = render_pac(&host, cfg.primary_regular_proxy_port(), &cfg.pac_direct_hosts, &cfg.pac_direct_ips).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ns-proxy-autoconfig"));
    r
}

#[cfg(test)]
mod tests {
    #[test]
    fn pac() {
        let p = super::render_pac(
            "10.0.0.1",
            8080,
            &["school.edu".into(), "*.bank.com".into()],
            &["192.0.2.0/24".into(), "2001:db8::1".into()],
        );
        assert!(p.contains("return \"PROXY 10.0.0.1:8080\";"));
        assert!(p.contains("isInNet(host, \"192.0.2.0\", \"255.255.255.0\")"));
        assert!(p.contains("shExpMatch(host, \"*.school.edu\")"));
        assert!(p.contains("if (host === \"2001:db8::1\")"));
    }
}
