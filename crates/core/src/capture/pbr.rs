//! Policy-based routing capture: nftables marks the selected TCP flows and
//! hands them to an `IP_TRANSPARENT` listener with TPROXY; an `ip rule` on
//! the mark sends them through a private table whose only route is
//! `local default dev lo`, so packets for foreign addresses are delivered to
//! this host without NAT. The accepted socket's local address *is* the
//! original destination.
//!
//! Gateway mode marks forwarded client traffic in prerouting. Host mode marks
//! this host's own packets in a `route` output chain, which re-routes them
//! over `lo` into prerouting, where TPROXY takes them. The engine's own
//! sockets carry the egress mark and are skipped.
//!
//! The eBPF gateway backend reuses the routing half ([`setup_commands`]).

use super::nft::{Ruleset, port_list};
use super::routes::{self, Cmd};
use crate::models::{GatewayConfig, HostCaptureConfig};

pub const TABLE: &str = "webfilter_pbr";
pub const TABLE_HOST: &str = "webfilter_pbr_host";
pub const ROUTE_TABLE: &str = "8889";
pub const PREF: &str = "9050";
/// Packet mark that selects [`ROUTE_TABLE`].
pub const MARK: u32 = 0x5749;

fn mark() -> String {
    format!("{MARK:#x}")
}

fn tproxy_rules(r: &mut Ruleset, ports: &[u16], port: u16) {
    // Packets of connections already owned by a transparent socket.
    r.line(format!("    meta l4proto tcp socket transparent 1 meta mark set {} accept", mark()));
    r.line(format!("    tcp dport {{ {} }} tproxy to :{port} meta mark set {} accept", port_list(ports), mark()));
}

/// Gateway ruleset: TPROXY forwarded client TCP, plus the shared QUIC drop
/// and masquerade chains. Pure: pinned by tests.
pub fn gateway_ruleset(cfg: &GatewayConfig, port: u16) -> String {
    let mut r = Ruleset::new(TABLE);
    r.sets(&[("bypass", &cfg.bypass_cidrs), ("exempt", &cfg.exempt_clients), ("clients", &cfg.client_cidrs)]);
    r.line("  chain prerouting {");
    r.line("    type filter hook prerouting priority mangle; policy accept;");
    r.line("    iif \"lo\" return");
    if !cfg.interface.is_empty() {
        r.line(format!("    iifname != \"{}\" return", cfg.interface));
    }
    r.skip_rules(true);
    tproxy_rules(&mut r, &cfg.intercept_ports, port);
    r.line("  }");
    super::gateway::tail_chains(&mut r, cfg);
    r.finish()
}

/// Host ruleset: mark this host's own TCP in output (re-routed over `lo`),
/// TPROXY it in prerouting. Pure: pinned by tests.
pub fn host_ruleset(cfg: &HostCaptureConfig, port: u16, egress_mark: u32) -> String {
    let mut r = Ruleset::new(TABLE_HOST);
    r.sets(&[("bypass", &cfg.bypass_cidrs)]);
    r.line("  chain output {");
    r.line("    type route hook output priority mangle; policy accept;");
    r.line(format!("    meta mark {egress_mark:#x} return"));
    host_skip_rules(&mut r, cfg);
    r.line(format!("    tcp dport {{ {} }} meta mark set {}", port_list(&cfg.intercept_ports), mark()));
    r.line("  }");
    r.line("  chain prerouting {");
    r.line("    type filter hook prerouting priority mangle; policy accept;");
    r.line("    iif != \"lo\" return");
    r.line(format!("    meta mark != {} return", mark()));
    tproxy_rules(&mut r, &cfg.intercept_ports, port);
    r.line("  }");
    if cfg.drop_quic {
        host_quic_drop(&mut r, cfg, egress_mark);
    }
    r.finish()
}

/// Bypass and exempt-uid rules for host chains (output hook: `meta skuid`).
pub fn host_skip_rules(r: &mut Ruleset, cfg: &HostCaptureConfig) {
    r.skip_rules(false);
    if !cfg.exempt_uids.is_empty() {
        let uids: Vec<String> = cfg.exempt_uids.iter().map(|u| u.to_string()).collect();
        r.line(format!("    meta skuid {{ {} }} return", uids.join(", ")));
    }
}

/// An output-chain QUIC/DoQ drop for this host's own traffic.
pub fn host_quic_drop(r: &mut Ruleset, cfg: &HostCaptureConfig, egress_mark: u32) {
    r.line("  chain quic {");
    r.line("    type filter hook output priority filter; policy accept;");
    r.line(format!("    meta mark {egress_mark:#x} return"));
    host_skip_rules(r, cfg);
    r.line("    udp dport { 443, 853 } drop");
    r.line("  }");
}

fn cmd(args: &[&str]) -> Cmd {
    args.iter().map(|s| s.to_string()).collect()
}

/// Rules and routes that deliver marked packets locally.
pub fn setup_commands(ipv6: bool) -> Vec<Cmd> {
    let m = mark();
    let mut out = vec![];
    for (fam, enabled) in [("-4", true), ("-6", ipv6)] {
        if !enabled {
            continue;
        }
        out.push(cmd(&["ip", fam, "route", "replace", "local", "default", "dev", "lo", "table", ROUTE_TABLE]));
        out.push(cmd(&["ip", fam, "rule", "add", "fwmark", &m, "lookup", ROUTE_TABLE, "pref", PREF]));
    }
    out
}

pub fn teardown_commands() -> Vec<Cmd> {
    let mut out = vec![];
    for fam in ["-4", "-6"] {
        out.push(cmd(&["ip", fam, "rule", "del", "pref", PREF]));
        out.push(cmd(&["ip", fam, "route", "flush", "table", ROUTE_TABLE]));
    }
    out
}

/// Install the routing half. IPv6 failures are tolerated (v6 may be off).
pub fn setup_routes() -> Result<(), String> {
    // `ip rule add` is additive: clear what a crashed run may have left.
    teardown_routes();
    for c in setup_commands(true) {
        match routes::run(&c) {
            Ok(()) => {}
            Err(e) if c.get(1).is_some_and(|f| f == "-6") => tracing::warn!("pbr: IPv6 capture unavailable: {e}"),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn teardown_routes() {
    for c in teardown_commands() {
        // `ip rule del pref` removes one rule per call; repeat until gone.
        for _ in 0..8 {
            if routes::run(&c).is_err() || c[3] != "del" {
                break;
            }
        }
    }
}

/// Remove an nftables table (best effort).
pub fn cleanup_table(table: &str) {
    let _ = super::gateway::run_nft(None, &["delete", "table", "inet", table]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_ruleset_pinned() {
        let cfg = GatewayConfig {
            interface: "eth1".into(),
            intercept_ports: vec![443, 80],
            client_cidrs: vec!["10.0.0.0/8".into()],
            exempt_clients: vec!["10.0.0.5".into()],
            masquerade: true,
            wan_interface: "eth0".into(),
            ..Default::default()
        };
        let r = gateway_ruleset(&cfg, 15002);
        assert!(r.starts_with("table inet webfilter_pbr\ndelete table inet webfilter_pbr\n"));
        assert!(r.contains("    type filter hook prerouting priority mangle; policy accept;\n    iif \"lo\" return\n    iifname != \"eth1\" return\n"));
        assert!(r.contains("    ip saddr @exempt4 return\n"));
        assert!(r.contains("    meta nfproto ipv4 ip saddr != @clients4 return\n    meta nfproto ipv6 return\n"));
        assert!(r.contains("    meta l4proto tcp socket transparent 1 meta mark set 0x5749 accept\n"));
        assert!(r.contains("    tcp dport { 80, 443 } tproxy to :15002 meta mark set 0x5749 accept\n"));
        assert!(r.contains("    udp dport { 443, 853 } drop\n"));
        assert!(r.contains("    oifname \"eth0\" masquerade\n"));
    }

    #[test]
    fn host_ruleset_pinned() {
        let cfg = HostCaptureConfig { exempt_uids: vec![0, 1000], ..Default::default() };
        let r = host_ruleset(&cfg, 15003, 0x5745);
        assert!(r.contains("    type route hook output priority mangle; policy accept;\n    meta mark 0x5745 return\n"));
        assert!(r.contains("    ip daddr @bypass4 return\n    ip6 daddr @bypass6 return\n    meta skuid { 0, 1000 } return\n"));
        assert!(r.contains("    tcp dport { 80, 443 } meta mark set 0x5749\n"));
        assert!(r.contains("    iif != \"lo\" return\n    meta mark != 0x5749 return\n"));
        assert!(r.contains("tproxy to :15003 meta mark set 0x5749 accept\n"));
        assert!(r.contains("  chain quic {\n    type filter hook output priority filter; policy accept;\n"));
    }

    #[test]
    fn routes_pinned() {
        let c = setup_commands(true);
        assert_eq!(c[0].join(" "), "ip -4 route replace local default dev lo table 8889");
        assert_eq!(c[1].join(" "), "ip -4 rule add fwmark 0x5749 lookup 8889 pref 9050");
        assert_eq!(c[3].join(" "), "ip -6 rule add fwmark 0x5749 lookup 8889 pref 9050");
        assert_eq!(teardown_commands()[0].join(" "), "ip -4 rule del pref 9050");
        assert_eq!(setup_commands(false).len(), 2);
    }
}
