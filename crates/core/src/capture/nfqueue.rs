//! NFQUEUE steering: nftables queues the SYN of each new TCP flow to an
//! intercepted port; the filter answers with a packet mark that conntrack
//! keeps for the whole connection:
//!
//! - `STEER`: REDIRECT into the transparent listener (the MITM proxy);
//! - `PASS`: forwarded by the kernel untouched; the proxy never sees it;
//! - `REJECT`: answered with a TCP reset.
//!
//! A SYN carries no host name, so with `learn_dns` the filter also reads DNS
//! answers (queued and always accepted unchanged) to map addresses to the
//! names clients asked for. A flow is passed or rejected only when every
//! name seen for its address agrees; anything unknown is steered, so a shared
//! CDN address never lets a filtered name slip past.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use super::nft::{Ruleset, port_list};
use crate::models::{GatewayConfig, HostCaptureConfig, NfqueueConfig, Policy};
use crate::proxy::hostgate::{HostVerdict, host_filter_verdict};

pub const TABLE: &str = "webfilter_nfq";
pub const TABLE_HOST: &str = "webfilter_nfq_host";
pub const MARK_STEER: u32 = 0x5746;
pub const MARK_PASS: u32 = 0x5747;
pub const MARK_REJECT: u32 = 0x5748;

fn marks() -> String {
    format!("{{ {MARK_STEER:#x}, {MARK_PASS:#x}, {MARK_REJECT:#x} }}")
}

fn queue_stmt(q: &NfqueueConfig) -> String {
    if q.fail_open { format!("queue num {} bypass", q.queue_num) } else { format!("queue num {}", q.queue_num) }
}

/// Gateway ruleset (forwarded client traffic). Pure: pinned by tests.
pub fn gateway_ruleset(cfg: &GatewayConfig, port: u16) -> String {
    let q = &cfg.nfqueue;
    let mut r = Ruleset::new(TABLE);
    r.sets(&[("bypass", &cfg.bypass_cidrs), ("exempt", &cfg.exempt_clients), ("clients", &cfg.client_cidrs)]);
    r.line("  chain steer {");
    r.line("    type filter hook prerouting priority mangle; policy accept;");
    if q.learn_dns {
        // Answers arrive from the upstream side: learn before the LAN check.
        r.line(format!("    udp sport 53 {}", queue_stmt(q)));
    }
    r.line("    iif \"lo\" return");
    if !cfg.interface.is_empty() {
        r.line(format!("    iifname != \"{}\" return", cfg.interface));
    }
    r.line(format!("    ct mark {} return", marks()));
    r.skip_rules(true);
    r.line(format!("    tcp dport {{ {} }} tcp flags syn ct state new {}", port_list(&cfg.intercept_ports), queue_stmt(q)));
    r.line("  }");
    save_chain(&mut r, "prerouting");
    r.line("  chain nat {");
    r.line("    type nat hook prerouting priority dstnat; policy accept;");
    r.line(format!("    meta l4proto tcp ct mark {MARK_STEER:#x} redirect to :{port}"));
    r.line("  }");
    r.line("  chain deny {");
    r.line("    type filter hook forward priority filter; policy accept;");
    // Only the client's direction: the reset itself belongs to the same
    // connection and would otherwise be rejected on its way back.
    r.line(format!("    meta l4proto tcp ct direction original ct mark {MARK_REJECT:#x} reject with tcp reset"));
    r.line("  }");
    super::gateway::tail_chains(&mut r, cfg);
    r.finish()
}

/// Host ruleset (this host's own connections). Pure: pinned by tests.
pub fn host_ruleset(cfg: &HostCaptureConfig, port: u16, egress_mark: u32) -> String {
    let q = &cfg.nfqueue;
    let mut r = Ruleset::new(TABLE_HOST);
    r.sets(&[("bypass", &cfg.bypass_cidrs)]);
    if q.learn_dns {
        r.line("  chain dns {");
        r.line("    type filter hook prerouting priority mangle; policy accept;");
        r.line(format!("    udp sport 53 {}", queue_stmt(q)));
        r.line("  }");
    }
    r.line("  chain steer {");
    r.line("    type filter hook output priority mangle; policy accept;");
    r.line(format!("    meta mark {egress_mark:#x} return"));
    r.line(format!("    ct mark {} return", marks()));
    super::pbr::host_skip_rules(&mut r, cfg);
    r.line(format!("    tcp dport {{ {} }} tcp flags syn ct state new {}", port_list(&cfg.intercept_ports), queue_stmt(q)));
    r.line("  }");
    save_chain(&mut r, "output");
    r.line("  chain nat {");
    r.line("    type nat hook output priority dstnat; policy accept;");
    r.line(format!("    meta l4proto tcp ct mark {MARK_STEER:#x} redirect to :{port}"));
    r.line("  }");
    r.line("  chain deny {");
    r.line("    type filter hook output priority filter; policy accept;");
    // Only the client's direction: the reset itself belongs to the same
    // connection and would otherwise be rejected on its way back.
    r.line(format!("    meta l4proto tcp ct direction original ct mark {MARK_REJECT:#x} reject with tcp reset"));
    r.line("  }");
    if cfg.drop_quic {
        super::pbr::host_quic_drop(&mut r, cfg, egress_mark);
    }
    r.finish()
}

/// Right after the queue chain: keep the verdict on the connection.
fn save_chain(r: &mut Ruleset, hook: &str) {
    r.line("  chain save {");
    r.line(format!("    type filter hook {hook} priority -149; policy accept;"));
    r.line(format!("    meta mark {} ct mark set meta mark", marks()));
    r.line("  }");
}

// ---------------------------------------------------------------- packets

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// A TCP SYN: source, destination, destination port.
    Syn {
        src: IpAddr,
        dst: IpAddr,
        port: u16,
    },
    /// A DNS answer's UDP payload.
    Dns(Vec<u8>),
    Other,
}

/// Parse an IPv4/IPv6 packet as queued (from the network header on).
pub fn parse_packet(p: &[u8]) -> Packet {
    let Some(&b0) = p.first() else { return Packet::Other };
    let (src, dst, proto, l4) = match b0 >> 4 {
        4 if p.len() >= 20 => {
            let ihl = usize::from(b0 & 0x0f) * 4;
            // Fragments (offset or MF set) carry no usable L4 header.
            if ihl < 20 || p.len() < ihl || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
                return Packet::Other;
            }
            let s = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
            let d = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
            (IpAddr::V4(s), IpAddr::V4(d), p[9], &p[ihl..])
        }
        6 if p.len() >= 40 => {
            let s: [u8; 16] = p[8..24].try_into().unwrap();
            let d: [u8; 16] = p[24..40].try_into().unwrap();
            (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)), p[6], &p[40..])
        }
        _ => return Packet::Other,
    };
    match proto {
        6 if l4.len() >= 14 => {
            let port = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            if flags & 0x02 != 0 && flags & 0x10 == 0 { Packet::Syn { src, dst, port } } else { Packet::Other }
        }
        17 if l4.len() >= 8 && u16::from_be_bytes([l4[0], l4[1]]) == 53 => Packet::Dns(l4[8..].to_vec()),
        _ => Packet::Other,
    }
}

fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = vec![];
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some((labels.join("."), end.unwrap_or(pos + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            if ptr >= pos {
                return None; // forward pointers would let a message loop
            }
            pos = ptr;
            continue;
        }
        let label = msg.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
    }
    None
}

/// The question name and the A/AAAA addresses of a DNS response.
pub fn parse_dns_answer(msg: &[u8]) -> Option<(String, Vec<(IpAddr, u32)>)> {
    if msg.len() < 12 || msg[2] & 0x80 == 0 || msg[3] & 0x0f != 0 {
        return None; // not a response, or an error response
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]);
    let an = u16::from_be_bytes([msg[6], msg[7]]);
    if qd != 1 {
        return None;
    }
    let (qname, mut pos) = read_name(msg, 12)?;
    pos += 4; // qtype, qclass
    let mut out = vec![];
    for _ in 0..an.min(64) {
        let (_, p) = read_name(msg, pos)?;
        let h = msg.get(p..p + 10)?;
        let (ty, ttl, len) = (
            u16::from_be_bytes([h[0], h[1]]),
            u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            u16::from_be_bytes([h[8], h[9]]) as usize,
        );
        let data = msg.get(p + 10..p + 10 + len)?;
        match (ty, len) {
            (1, 4) => out.push((IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])), ttl)),
            (28, 16) => out.push((IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap())), ttl)),
            _ => {}
        }
        pos = p + 10 + len;
    }
    (!qname.is_empty()).then_some((qname, out))
}

// ---------------------------------------------------------------- names

/// Names seen for each address, from DNS answers.
pub struct NameCache {
    names: moka::sync::Cache<IpAddr, Arc<Vec<String>>>,
}

const MAX_NAMES_PER_ADDR: usize = 16;

impl Default for NameCache {
    fn default() -> Self {
        // Long enough to outlive typical TTLs; addresses are re-learned on
        // every answer.
        NameCache { names: moka::sync::Cache::builder().max_capacity(65536).time_to_live(Duration::from_secs(3600)).build() }
    }
}

impl NameCache {
    pub fn learn(&self, name: &str, addr: IpAddr) {
        let mut v = self.names.get(&addr).map(|v| (*v).clone()).unwrap_or_default();
        if v.iter().any(|n| n == name) {
            return;
        }
        if v.len() >= MAX_NAMES_PER_ADDR {
            v.remove(0);
        }
        v.push(name.to_string());
        self.names.insert(addr, Arc::new(v));
    }

    pub fn names(&self, addr: &IpAddr) -> Vec<String> {
        self.names.get(addr).map(|v| (*v).clone()).unwrap_or_default()
    }

    pub fn learn_answer(&self, msg: &[u8]) {
        if let Some((name, addrs)) = parse_dns_answer(msg) {
            for (a, _) in addrs {
                self.learn(&name, a);
            }
        }
    }
}

// ---------------------------------------------------------------- decision

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Steer,
    Pass,
    Reject(String, HostVerdict),
}

impl Decision {
    pub fn mark(&self) -> u32 {
        match self {
            Decision::Steer => MARK_STEER,
            Decision::Pass => MARK_PASS,
            Decision::Reject(..) => MARK_REJECT,
        }
    }
}

/// Decide a new flow from the client's policy and the names known for its
/// destination. Pure apart from the category store.
pub fn decide(cats: Option<&crate::categories::CategoryStore>, policy: Option<&Policy>, names: &[String]) -> Decision {
    // No policy applies: the proxy would only forward it.
    let Some(p) = policy else { return Decision::Pass };
    if names.is_empty() {
        return Decision::Steer;
    }
    let verdicts: Vec<HostVerdict> = names.iter().map(|n| host_filter_verdict(cats, Some(p), n)).collect();
    if verdicts.iter().all(|v| v.blocked) {
        return Decision::Reject(names[0].clone(), verdicts[0].clone());
    }
    if names.iter().zip(&verdicts).all(|(n, v)| !v.blocked && crate::state::should_splice(Some(p), n, None)) {
        return Decision::Pass;
    }
    Decision::Steer
}

// ---------------------------------------------------------------- queue

#[cfg(target_os = "linux")]
pub use queue::Steering;

#[cfg(target_os = "linux")]
mod queue {
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::{Decision, NameCache, Packet, decide, parse_packet};
    use crate::proxy::Engine;

    /// The thread that answers one queue. Dropping it stops the thread.
    pub struct Steering {
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
        pub counters: Arc<Counters>,
    }

    #[derive(Default)]
    pub struct Counters {
        pub steered: AtomicU64,
        pub passed: AtomicU64,
        pub rejected: AtomicU64,
        pub dns_answers: AtomicU64,
    }

    impl Counters {
        pub fn json(&self) -> serde_json::Value {
            serde_json::json!({
                "steered": self.steered.load(Ordering::Relaxed),
                "passed": self.passed.load(Ordering::Relaxed),
                "rejected": self.rejected.load(Ordering::Relaxed),
                "dns_answers": self.dns_answers.load(Ordering::Relaxed),
            })
        }
    }

    impl Steering {
        pub fn start(engine: Arc<Engine>, queue_num: u16, fail_open: bool) -> Result<Steering, String> {
            let mut q = nfq::Queue::open().map_err(|e| format!("nfqueue: open netlink socket: {e}"))?;
            q.bind(queue_num).map_err(|e| format!("nfqueue: bind queue {queue_num}: {e}"))?;
            if let Err(e) = q.set_fail_open(queue_num, fail_open) {
                tracing::warn!("nfqueue: fail-open not set: {e}");
            }
            let _ = q.set_queue_max_len(queue_num, 4096);
            // Wake up regularly to notice a stop request.
            let tv = libc::timeval { tv_sec: 0, tv_usec: 250_000 };
            unsafe {
                libc::setsockopt(
                    q.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &tv as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
            let stop = Arc::new(AtomicBool::new(false));
            let counters = Arc::new(Counters::default());
            let (s2, c2) = (stop.clone(), counters.clone());
            let thread = std::thread::Builder::new()
                .name(format!("nfqueue-{queue_num}"))
                .spawn(move || run(engine, q, queue_num, s2, c2))
                .map_err(|e| e.to_string())?;
            Ok(Steering { stop, thread: Some(thread), counters })
        }
    }

    impl Drop for Steering {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    fn run(engine: Arc<Engine>, mut q: nfq::Queue, queue_num: u16, stop: Arc<AtomicBool>, c: Arc<Counters>) {
        let names = NameCache::default();
        tracing::info!("nfqueue: steering queue {queue_num}");
        while !stop.load(Ordering::SeqCst) {
            let mut msg = match q.recv() {
                Ok(m) => m,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    tracing::warn!("nfqueue: receive: {e}");
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
            };
            match parse_packet(msg.get_payload()) {
                Packet::Dns(payload) => {
                    c.dns_answers.fetch_add(1, Ordering::Relaxed);
                    names.learn_answer(&payload);
                }
                Packet::Syn { src, dst, port } => {
                    let client = src.to_string();
                    let policy = engine.rt.get_policy(&client);
                    let d = decide(Some(&engine.rt.categories), policy.as_deref(), &names.names(&dst));
                    match &d {
                        Decision::Steer => c.steered.fetch_add(1, Ordering::Relaxed),
                        Decision::Pass => c.passed.fetch_add(1, Ordering::Relaxed),
                        Decision::Reject(host, v) => {
                            engine.log_connection_block(v, host, port, policy.as_deref(), &client);
                            c.rejected.fetch_add(1, Ordering::Relaxed)
                        }
                    };
                    tracing::debug!("nfqueue: {client} -> {dst}:{port}: {d:?}");
                    msg.set_nfmark(d.mark());
                }
                Packet::Other => {}
            }
            msg.set_verdict(nfq::Verdict::Accept);
            if let Err(e) = q.verdict(msg) {
                tracing::warn!("nfqueue: verdict: {e}");
            }
        }
        let _ = q.unbind(queue_num);
        tracing::info!("nfqueue: queue {queue_num} released");
    }
}

/// Remove both tables (best effort).
pub fn cleanup() {
    for t in [TABLE, TABLE_HOST] {
        let _ = super::gateway::run_nft(None, &["delete", "table", "inet", t]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{MitmMode, UrlFilterMode};

    #[test]
    fn gateway_ruleset_pinned() {
        let cfg = GatewayConfig {
            interface: "lan0".into(),
            client_cidrs: vec!["10.1.0.0/16".into()],
            nfqueue: NfqueueConfig { queue_num: 9, fail_open: true, learn_dns: true },
            ..Default::default()
        };
        let r = gateway_ruleset(&cfg, 15004);
        assert!(r.contains(
            "    type filter hook prerouting priority mangle; policy accept;\n    udp sport 53 queue num 9 bypass\n    iif \"lo\" return\n    iifname != \"lan0\" return\n    ct mark { 0x5746, 0x5747, 0x5748 } return\n"
        ));
        assert!(r.contains("    tcp dport { 80, 443 } tcp flags syn ct state new queue num 9 bypass\n"));
        assert!(r.contains("    type filter hook prerouting priority -149; policy accept;\n    meta mark { 0x5746, 0x5747, 0x5748 } ct mark set meta mark\n"));
        assert!(r.contains("    type nat hook prerouting priority dstnat; policy accept;\n    meta l4proto tcp ct mark 0x5746 redirect to :15004\n"));
        assert!(r.contains("    type filter hook forward priority filter; policy accept;\n    meta l4proto tcp ct direction original ct mark 0x5748 reject with tcp reset\n"));
        let closed = GatewayConfig { nfqueue: NfqueueConfig { fail_open: false, learn_dns: false, ..Default::default() }, ..cfg };
        let r = gateway_ruleset(&closed, 1);
        assert!(!r.contains("udp sport 53"));
        assert!(r.contains("ct state new queue num 5745\n"));
    }

    #[test]
    fn host_ruleset_pinned() {
        let r = host_ruleset(&HostCaptureConfig::default(), 15005, 0x5745);
        assert!(r.starts_with("table inet webfilter_nfq_host\n"));
        assert!(r.contains("  chain dns {\n    type filter hook prerouting priority mangle; policy accept;\n    udp sport 53 queue num 5746 bypass\n"));
        assert!(r.contains("    type filter hook output priority mangle; policy accept;\n    meta mark 0x5745 return\n"));
        assert!(r.contains(
            "    type nat hook output priority dstnat; policy accept;\n    meta l4proto tcp ct mark 0x5746 redirect to :15005\n"
        ));
        assert!(r.contains("    type filter hook output priority filter; policy accept;\n    meta l4proto tcp ct direction original ct mark 0x5748 reject"));
    }

    fn ipv4_tcp(flags: u8, dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34];
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        p.extend(tcp);
        p
    }

    #[test]
    fn packets() {
        assert_eq!(
            parse_packet(&ipv4_tcp(0x02, 443)),
            Packet::Syn { src: "10.0.0.2".parse().unwrap(), dst: "93.184.216.34".parse().unwrap(), port: 443 }
        );
        assert_eq!(parse_packet(&ipv4_tcp(0x12, 443)), Packet::Other); // SYN-ACK
        assert_eq!(parse_packet(&ipv4_tcp(0x10, 443)), Packet::Other);
        let mut v6 = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        v6.extend("fd00::2".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend(&ipv4_tcp(0x02, 80)[20..]);
        assert_eq!(
            parse_packet(&v6),
            Packet::Syn { src: "fd00::2".parse().unwrap(), dst: "2001:db8::1".parse().unwrap(), port: 80 }
        );
        assert_eq!(parse_packet(&[]), Packet::Other);
        assert_eq!(parse_packet(&[0x45, 1, 2]), Packet::Other);
    }

    /// A response for `www.example.com` with a CNAME (compressed) and A/AAAA.
    fn dns_response() -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        for l in ["www", "example", "com"] {
            m.push(l.len() as u8);
            m.extend(l.as_bytes());
        }
        m.extend([0, 0, 1, 0, 1]);
        // CNAME www.example.com -> cdn.example.com (ptr to "example.com" at 16)
        m.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'c', b'd', b'n', 0xc0, 16]);
        let cdn = m.len() - 6;
        m.extend([0xc0, cdn as u8, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 192, 0, 2, 7]);
        m.extend([0xc0, cdn as u8, 0, 28, 0, 1, 0, 0, 1, 0, 0, 16]);
        m.extend("2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        m
    }

    #[test]
    fn dns_answers() {
        let (name, addrs) = parse_dns_answer(&dns_response()).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(addrs.iter().map(|a| a.0.to_string()).collect::<Vec<_>>(), vec!["192.0.2.7", "2001:db8::7"]);
        let mut query = dns_response();
        query[2] = 0x01;
        assert!(parse_dns_answer(&query).is_none());
        let mut nx = dns_response();
        nx[3] = 0x83;
        assert!(parse_dns_answer(&nx).is_none());
        // Truncated and self-referencing messages are refused, not looped on.
        assert!(parse_dns_answer(&dns_response()[..40]).is_none());
        let mut looped = dns_response();
        looped[12] = 0xc0;
        looped[13] = 12;
        assert!(parse_dns_answer(&looped).is_none());
        let c = NameCache::default();
        c.learn_answer(&dns_response());
        c.learn("other.example", "192.0.2.7".parse().unwrap());
        c.learn("other.example", "192.0.2.7".parse().unwrap());
        assert_eq!(c.names(&"192.0.2.7".parse().unwrap()), vec!["www.example.com", "other.example"]);
    }

    #[test]
    fn decisions() {
        let mut p = Policy::named("p");
        p.url_filter.enabled = true;
        p.url_filter.mode = UrlFilterMode::Blacklist;
        p.url_filter.block = vec!["blocked.test".into()];
        p.mitm.mode = MitmMode::Exclude;
        p.mitm.sites = vec!["bank.test".into()];
        let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(decide(None, None, &n(&["blocked.test"])), Decision::Pass);
        assert_eq!(decide(None, Some(&p), &[]), Decision::Steer);
        assert!(matches!(decide(None, Some(&p), &n(&["www.blocked.test"])), Decision::Reject(h, _) if h == "www.blocked.test"));
        assert_eq!(decide(None, Some(&p), &n(&["www.bank.test"])), Decision::Pass);
        // Mixed names on one address: neither shortcut is safe.
        assert_eq!(decide(None, Some(&p), &n(&["blocked.test", "news.test"])), Decision::Steer);
        assert_eq!(decide(None, Some(&p), &n(&["bank.test", "news.test"])), Decision::Steer);
        assert_eq!(decide(None, Some(&p), &n(&["news.test"])), Decision::Steer);
    }
}
