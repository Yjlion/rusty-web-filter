//! Gateway mode: this Linux host routes LAN clients and REDIRECTs their TCP
//! into a transparent listener. Source addresses survive REDIRECT, so
//! per-client policies keep working. All rules live in one nftables table
//! (`inet webfilter`, IPv4 and IPv6); nothing else is touched, and the two
//! sysctls changed are restored on shutdown.

use std::path::PathBuf;

use serde::Serialize;

use crate::models::GatewayConfig;

pub const TABLE: &str = "webfilter";

fn split_families(list: &[String]) -> (Vec<String>, Vec<String>) {
    list.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).partition(|s| !s.contains(':'))
}

fn port_list(ports: &[u16]) -> String {
    let mut p: Vec<u16> = ports.iter().copied().filter(|p| *p > 0).collect();
    p.sort_unstable();
    p.dedup();
    p.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
}

/// Render the complete ruleset (deletes and recreates the table, so
/// re-applying replaces instead of stacking). Pure: pinned by tests.
pub fn build_ruleset(cfg: &GatewayConfig, transparent_port: u16) -> String {
    let mut b = String::new();
    let mut w = |s: String| {
        b.push_str(&s);
        b.push('\n');
    };
    w(format!("table inet {TABLE}"));
    w(format!("delete table inet {TABLE}"));
    w(format!("table inet {TABLE} {{"));
    let sets: [(&str, &[String]); 3] =
        [("bypass", &cfg.bypass_cidrs), ("exempt", &cfg.exempt_clients), ("clients", &cfg.client_cidrs)];
    let mut have = std::collections::HashSet::new();
    for (name, list) in sets {
        let (v4, v6) = split_families(list);
        for (fam, ty, elems) in [("4", "ipv4_addr", v4), ("6", "ipv6_addr", v6)] {
            if elems.is_empty() {
                continue;
            }
            have.insert(format!("{name}{fam}"));
            w(format!("  set {name}{fam} {{"));
            w(format!("    type {ty}"));
            w("    flags interval".into());
            w(format!("    elements = {{ {} }}", elems.join(", ")));
            w("  }".into());
        }
    }
    let has = |n: &str| have.contains(n);
    let skip_rules = |w: &mut dyn FnMut(String), include_clients: bool| {
        for fam in ["4", "6"] {
            let ip = if fam == "4" { "ip" } else { "ip6" };
            if has(&format!("bypass{fam}")) {
                w(format!("    {ip} daddr @bypass{fam} return"));
            }
            if has(&format!("exempt{fam}")) {
                w(format!("    {ip} saddr @exempt{fam} return"));
            }
        }
        if include_clients && (has("clients4") || has("clients6")) {
            // Restricted to listed sources: anything else is left alone.
            if has("clients4") {
                w("    meta nfproto ipv4 ip saddr != @clients4 return".into());
            } else {
                w("    meta nfproto ipv4 return".into());
            }
            if has("clients6") {
                w("    meta nfproto ipv6 ip6 saddr != @clients6 return".into());
            } else {
                w("    meta nfproto ipv6 return".into());
            }
        }
    };
    w("  chain prerouting {".into());
    w("    type nat hook prerouting priority dstnat; policy accept;".into());
    w("    iif \"lo\" return".into());
    if !cfg.interface.is_empty() {
        w(format!("    iifname != \"{}\" return", cfg.interface));
    }
    skip_rules(&mut w, true);
    w(format!("    tcp dport {{ {} }} redirect to :{transparent_port}", port_list(&cfg.intercept_ports)));
    w("  }".into());
    if cfg.drop_quic {
        // Transparent capture is TCP-only: drop HTTP/3 and DoQ so clients
        // fall back to TCP/TLS the filter can inspect.
        w("  chain forward {".into());
        w("    type filter hook forward priority filter; policy accept;".into());
        skip_rules(&mut w, false);
        w("    udp dport { 443, 853 } drop".into());
        w("  }".into());
    }
    if cfg.masquerade && !cfg.wan_interface.is_empty() {
        w("  chain postrouting {".into());
        w("    type nat hook postrouting priority srcnat; policy accept;".into());
        w(format!("    oifname \"{}\" masquerade", cfg.wan_interface));
        w("  }".into());
    }
    w("}".into());
    b
}

pub fn nft_path() -> Option<PathBuf> {
    ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"].iter().map(PathBuf::from).find(|p| p.exists())
}

/// Saves sysctl values before changing them so shutdown can restore them.
#[derive(Debug, Default)]
pub struct SysctlSaver {
    root: PathBuf,
    prior: Vec<(String, String)>,
}

impl SysctlSaver {
    pub fn new(root: impl Into<PathBuf>) -> SysctlSaver {
        SysctlSaver { root: root.into(), prior: vec![] }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.root.join(key.replace('.', "/"))
    }

    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let cur = match std::fs::read_to_string(self.path(key)) {
            Ok(c) => c.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("read sysctl {key}: {e}")),
        };
        if !self.prior.iter().any(|(k, _)| k == key) {
            self.prior.push((key.to_string(), cur.clone()));
        }
        if cur != value {
            std::fs::write(self.path(key), format!("{value}\n")).map_err(|e| format!("write sysctl {key}={value}: {e}"))?;
        }
        Ok(())
    }

    pub fn restore(&mut self) {
        for (k, v) in self.prior.drain(..).rev() {
            if let Err(e) = std::fs::write(self.root.join(k.replace('.', "/")), format!("{v}\n")) {
                tracing::warn!("gateway: could not restore sysctl {k}: {e}");
            }
        }
    }

    pub fn changed(&self) -> Vec<String> {
        self.prior.iter().map(|(k, _)| k.clone()).collect()
    }
}

pub fn apply_sysctls(s: &mut SysctlSaver, cfg: &GatewayConfig) -> Result<(), String> {
    if cfg.ip_forward {
        s.set("net.ipv4.ip_forward", "1")?;
        // IPv6 forwarding is best effort: v6 may be disabled or read-only.
        if let Err(e) = s.set("net.ipv6.conf.all.forwarding", "1") {
            tracing::warn!("gateway: {e}; IPv6 clients will not be routed");
        }
    }
    // Without this the kernel tells clients to route around the gateway.
    for iface in ["all", cfg.interface.as_str()] {
        if !iface.is_empty() {
            s.set(&format!("net.ipv4.conf.{iface}.send_redirects"), "0")?;
        }
    }
    Ok(())
}

pub fn run_nft(stdin: Option<&str>, args: &[&str]) -> Result<(), String> {
    use std::io::Write;
    let nft = nft_path().ok_or("the nftables CLI (nft) is not installed; on Debian/Ubuntu: apt install nftables")?;
    let mut cmd = std::process::Command::new(nft);
    cmd.args(args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("nft {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

/// Remove the table (best effort; used by shutdown and `gateway cleanup`).
pub fn cleanup() {
    let _ = run_nft(None, &["delete", "table", "inet", TABLE]);
    let _ = run_nft(None, &["delete", "table", "ip", TABLE]); // left by the Go version
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GatewayStatus {
    pub configured: bool,
    pub enabled: bool,
    pub active: bool,
    pub supported: bool,
    pub platform: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interface: String,
    pub intercept_ports: Vec<u16>,
    pub drop_quic: bool,
    pub ip_forward: bool,
    pub privilege: String,
    pub privilege_ok: bool,
    pub nft_present: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub nft_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub transparent_addr: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub transparent_port: u16,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sysctls_changed: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_pinned() {
        let cfg = GatewayConfig {
            enabled: true,
            interface: "eth1".into(),
            intercept_ports: vec![443, 80, 443],
            client_cidrs: vec!["192.168.1.0/24".into()],
            exempt_clients: vec!["192.168.1.5".into(), "fd00::5".into()],
            masquerade: true,
            wan_interface: "eth0".into(),
            ..Default::default()
        };
        let r = build_ruleset(&cfg, 15001);
        assert!(r.starts_with("table inet webfilter\ndelete table inet webfilter\ntable inet webfilter {\n"));
        assert!(r.contains("    iifname != \"eth1\" return\n"));
        assert!(r.contains("    ip daddr @bypass4 return\n"));
        assert!(r.contains("    ip6 saddr @exempt6 return\n"));
        assert!(r.contains("    meta nfproto ipv4 ip saddr != @clients4 return\n    meta nfproto ipv6 return\n"));
        assert!(r.contains("    tcp dport { 80, 443 } redirect to :15001\n"));
        assert!(r.contains("    udp dport { 443, 853 } drop\n"));
        assert!(r.contains("    oifname \"eth0\" masquerade\n"));
        assert!(r.trim_end().ends_with('}'));
    }

    #[test]
    fn sysctl_save_restore() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("net/ipv4/conf/all")).unwrap();
        std::fs::write(d.path().join("net/ipv4/ip_forward"), "0\n").unwrap();
        std::fs::write(d.path().join("net/ipv4/conf/all/send_redirects"), "1\n").unwrap();
        let mut s = SysctlSaver::new(d.path());
        apply_sysctls(&mut s, &GatewayConfig { ip_forward: true, ..Default::default() }).unwrap();
        assert_eq!(std::fs::read_to_string(d.path().join("net/ipv4/ip_forward")).unwrap(), "1\n");
        assert_eq!(s.changed(), vec!["net.ipv4.ip_forward", "net.ipv4.conf.all.send_redirects"]);
        s.restore();
        assert_eq!(std::fs::read_to_string(d.path().join("net/ipv4/ip_forward")).unwrap(), "0\n");
        assert_eq!(std::fs::read_to_string(d.path().join("net/ipv4/conf/all/send_redirects")).unwrap(), "1\n");
    }
}
