//! Pieces shared by the nftables rulesets (gateway REDIRECT, PBR/TPROXY,
//! NFQUEUE): address sets split by family, the "never intercept" rules and
//! port lists. Everything here is pure text so tests can pin it.

use std::collections::HashSet;

pub fn split_families(list: &[String]) -> (Vec<String>, Vec<String>) {
    list.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).partition(|s| !s.contains(':'))
}

pub fn port_list(ports: &[u16]) -> String {
    let mut p: Vec<u16> = ports.iter().copied().filter(|p| *p > 0).collect();
    p.sort_unstable();
    p.dedup();
    p.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
}

/// A ruleset under construction.
#[derive(Default)]
pub struct Ruleset {
    pub text: String,
    have: HashSet<String>,
}

impl Ruleset {
    /// Start `table inet <name>`, replacing any previous copy (so applying
    /// twice replaces instead of stacking).
    pub fn new(table: &str) -> Ruleset {
        let mut r = Ruleset::default();
        r.line(format!("table inet {table}"));
        r.line(format!("delete table inet {table}"));
        r.line(format!("table inet {table} {{"));
        r
    }

    pub fn line(&mut self, s: impl AsRef<str>) {
        self.text.push_str(s.as_ref());
        self.text.push('\n');
    }

    /// Declare `<name>4` / `<name>6` interval sets for the non-empty families.
    pub fn sets(&mut self, sets: &[(&str, &[String])]) {
        for (name, list) in sets {
            let (v4, v6) = split_families(list);
            for (fam, ty, elems) in [("4", "ipv4_addr", v4), ("6", "ipv6_addr", v6)] {
                if elems.is_empty() {
                    continue;
                }
                self.have.insert(format!("{name}{fam}"));
                self.line(format!("  set {name}{fam} {{"));
                self.line(format!("    type {ty}"));
                self.line("    flags interval");
                self.line(format!("    elements = {{ {} }}", elems.join(", ")));
                self.line("  }");
            }
        }
    }

    pub fn has(&self, set: &str) -> bool {
        self.have.contains(set)
    }

    /// `return` for bypassed destinations and exempt sources (sets named
    /// `bypass` and `exempt`), and, with `clients`, for sources outside the
    /// `clients` sets when any are declared.
    pub fn skip_rules(&mut self, clients: bool) {
        for fam in ["4", "6"] {
            let ip = if fam == "4" { "ip" } else { "ip6" };
            if self.has(&format!("bypass{fam}")) {
                self.line(format!("    {ip} daddr @bypass{fam} return"));
            }
            if self.has(&format!("exempt{fam}")) {
                self.line(format!("    {ip} saddr @exempt{fam} return"));
            }
        }
        if clients && (self.has("clients4") || self.has("clients6")) {
            // Restricted to listed sources: anything else is left alone.
            if self.has("clients4") {
                self.line("    meta nfproto ipv4 ip saddr != @clients4 return");
            } else {
                self.line("    meta nfproto ipv4 return");
            }
            if self.has("clients6") {
                self.line("    meta nfproto ipv6 ip6 saddr != @clients6 return");
            } else {
                self.line("    meta nfproto ipv6 return");
            }
        }
    }

    /// A forward-chain QUIC/DoQ drop (transparent capture is TCP only).
    pub fn quic_drop_forward(&mut self) {
        self.line("  chain forward {");
        self.line("    type filter hook forward priority filter; policy accept;");
        self.skip_rules(false);
        self.line("    udp dport { 443, 853 } drop");
        self.line("  }");
    }

    pub fn masquerade(&mut self, wan: &str) {
        self.line("  chain postrouting {");
        self.line("    type nat hook postrouting priority srcnat; policy accept;");
        self.line(format!("    oifname \"{wan}\" masquerade"));
        self.line("  }");
    }

    pub fn finish(mut self) -> String {
        self.line("}");
        self.text
    }
}
