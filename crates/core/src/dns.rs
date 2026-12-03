//! DNS filtering through a policy's DoH resolver: verdicts for the doh
//! addon and the host gate, and full query forwarding for the SOCKS5 UDP
//! relay and TUN capture.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hickory_resolver::proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};
use parking_lot::Mutex;
use serde::Serialize;

use crate::logstore::{BlockEntry, now_ts};
use crate::models::{DohConfig, Policy};
use crate::proxy::matching::domain_in_list;
use crate::proxy::upstream;

const DOH_TIMEOUT: Duration = Duration::from_secs(4);
const FAIL_TTL: Duration = Duration::from_secs(30);
const MAX_TTL: Duration = Duration::from_secs(600);
pub const MAX_SNIFFED_QUERY: usize = 512;

/// Sinkhole and block-page answers that mean "blocked".
const BLOCK_ADDRS: &[&str] =
    &["0.0.0.0", "::", "127.0.0.1", "94.140.14.35", "94.140.14.36", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"];
/// Extended DNS Error codes for Blocked / Censored / Filtered.
const EDE_BLOCK: &[u16] = &[15, 16, 17];
const EDE_OPTION: u16 = 15;

pub fn should_filter(host: &str, cfg: &DohConfig) -> bool {
    if host.is_empty() {
        return false;
    }
    if !cfg.include_only.is_empty() {
        return domain_in_list(host, &cfg.include_only);
    }
    !domain_in_list(host, &cfg.exclude)
}

/// Strict "this is a stub-resolver query" check: anything looser starts
/// rerouting ordinary UDP protocols into the resolver.
pub fn looks_like_dns_query(p: &[u8]) -> bool {
    if p.len() < 12 + 5 || p.len() > MAX_SNIFFED_QUERY {
        return false;
    }
    let flags = u16::from_be_bytes([p[2], p[3]]);
    // QR, AA, TC, Z set or a non-zero RCODE: not a query.
    if flags & (0x8000 | 0x0400 | 0x0200 | 0x0040 | 0x000F) != 0 || (flags >> 11) & 0xF != 0 {
        return false;
    }
    let count = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
    if count(4) != 1 || count(6) != 0 || count(8) != 0 || count(10) > 2 {
        return false;
    }
    match Message::from_vec(p) {
        Ok(m) => {
            m.queries.len() == 1
                && !m.queries[0].name().is_root()
                && matches!(m.queries[0].query_class(), DNSClass::IN | DNSClass::ANY)
        }
        Err(_) => false,
    }
}

/// Lowercase question name without the trailing dot.
pub fn question_name(query: &[u8]) -> String {
    Message::from_vec(query)
        .ok()
        .and_then(|m| m.queries.first().map(|q| q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase()))
        .unwrap_or_default()
}

fn rr_addr(d: &RData) -> Option<IpAddr> {
    match d {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    }
}

fn ede_detail(m: &Message) -> Option<String> {
    let edns = m.edns.as_ref()?;
    for (code, opt) in edns.options().as_ref() {
        if u16::from(*code) != EDE_OPTION {
            continue;
        }
        if let hickory_resolver::proto::rr::rdata::opt::EdnsOption::Unknown(_, data) = opt
            && data.len() >= 2
        {
            let info = u16::from_be_bytes([data[0], data[1]]);
            if EDE_BLOCK.contains(&info) {
                let text = String::from_utf8_lossy(&data[2..]).trim().to_string();
                return Some(if text.is_empty() { format!("EDE {info}") } else { format!("EDE {info}: {text}") });
            }
        }
    }
    None
}

/// (blocked, detail, cache ttl)
pub fn classify(messages: &[Message]) -> (bool, String, Duration) {
    let mut ttl = Duration::from_secs(300);
    for m in messages {
        if m.metadata.response_code == ResponseCode::NXDomain {
            return (true, "NXDOMAIN".into(), Duration::from_secs(300));
        }
        if let Some(d) = ede_detail(m) {
            return (true, d, Duration::from_secs(300));
        }
        for rr in &m.answers {
            let rt = Duration::from_secs(rr.ttl.max(1) as u64);
            if let Some(a) = rr_addr(&rr.data)
                && BLOCK_ADDRS.iter().any(|b| b.parse::<IpAddr>().ok() == Some(a))
            {
                return (true, format!("block-ip {a}"), rt);
            }
            if rr.ttl > 0 && rt < ttl {
                ttl = rt;
            }
        }
    }
    (false, String::new(), ttl)
}

pub fn response_blocked(resp: &[u8]) -> bool {
    Message::from_vec(resp).map(|m| classify(&[m]).0).unwrap_or(false)
}

fn build_query(host: &str, qtype: RecordType) -> Option<Vec<u8>> {
    let name = Name::from_ascii(format!("{}.", host.trim_end_matches('.'))).ok()?;
    let mut m = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(name, qtype));
    let mut e = Edns::new();
    e.set_max_payload(1232);
    m.set_edns(e);
    m.to_vec().ok()
}

/// POST a wire-format query to a DoH server.
pub async fn doh_exchange(server: &str, query: &[u8]) -> Option<Vec<u8>> {
    let (status, _, body) = upstream::fetch(
        http::Method::POST,
        server,
        &[("content-type", "application/dns-message"), ("accept", "application/dns-message")],
        Bytes::copy_from_slice(query),
        DOH_TIMEOUT,
        64 * 1024,
    )
    .await
    .map_err(|e| tracing::debug!("doh {server}: {e}"))
    .ok()?;
    (status == http::StatusCode::OK).then(|| body.to_vec())
}

async fn resolve_both(host: &str, server: &str) -> (Vec<Message>, Option<String>) {
    let a = async { doh_exchange(server, &build_query(host, RecordType::A)?).await };
    let aaaa = async { doh_exchange(server, &build_query(host, RecordType::AAAA)?).await };
    let (a, aaaa) = tokio::join!(a, aaaa);
    let msgs: Vec<Message> = [a, aaaa].into_iter().flatten().filter_map(|b| Message::from_vec(&b).ok()).collect();
    let err = msgs.is_empty().then(|| "query failed".to_string());
    (msgs, err)
}

static CACHE: LazyLock<Mutex<HashMap<(String, String), (bool, Instant)>>> = LazyLock::new(Default::default);

#[derive(Debug, Clone)]
pub struct DohFailure {
    pub server: String,
    at: Instant,
    /// Unix seconds.
    pub ts: i64,
}

static LAST_FAILURE: LazyLock<Mutex<Option<DohFailure>>> = LazyLock::new(|| Mutex::new(None));

/// The last DoH lookup failure within `window` (lookups that fail let the
/// site through, so the admin should hear about it).
pub fn recent_failure(window: Duration) -> Option<DohFailure> {
    LAST_FAILURE.lock().clone().filter(|f| f.at.elapsed() < window)
}

/// Whether the DoH server answers `host` with a block. Fails open; verdicts
/// are cached for the answer TTL (capped).
pub async fn query_doh(host: &str, server: &str) -> bool {
    let key = (host.to_string(), server.to_string());
    if let Some((b, exp)) = CACHE.lock().get(&key)
        && Instant::now() < *exp
    {
        return *b;
    }
    let (msgs, _) = resolve_both(host, server).await;
    let (blocked, ttl) = if msgs.is_empty() {
        tracing::warn!("doh_filter: lookup failed for {host} via {server}; allowing (fail open)");
        *LAST_FAILURE.lock() = Some(DohFailure { server: server.to_string(), at: Instant::now(), ts: now_ts() });
        (false, FAIL_TTL)
    } else {
        let (b, detail, ttl) = classify(&msgs);
        if b {
            tracing::info!("doh_filter: blocked {host} via {server} ({detail})");
        }
        (b, ttl.min(MAX_TTL))
    };
    let mut c = CACHE.lock();
    if c.len() > 50_000 {
        c.clear();
    }
    c.insert(key, (blocked, Instant::now() + ttl));
    blocked
}

#[derive(Debug, Clone, Serialize)]
pub struct DohRecord {
    #[serde(rename = "type")]
    pub rtype: String,
    pub name: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DohToolResult {
    pub server: String,
    pub domain: String,
    pub records: Vec<DohRecord>,
    pub blocked: bool,
    pub detail: String,
    pub rcode: String,
}

/// The management "DoH lookup" tool.
pub async fn query_doh_detailed(domain: &str, server: &str) -> DohToolResult {
    let mut r = DohToolResult {
        server: server.into(),
        domain: domain.into(),
        records: vec![],
        blocked: false,
        detail: String::new(),
        rcode: String::new(),
    };
    let (msgs, err) = resolve_both(domain, server).await;
    if msgs.is_empty() {
        r.rcode = "SERVFAIL".into();
        r.detail = format!("query failed: {}", err.unwrap_or_default());
        return r;
    }
    let (b, d, _) = classify(&msgs);
    r.blocked = b;
    r.detail = d;
    r.rcode = format!("{:?}", msgs[0].metadata.response_code).to_uppercase();
    for m in &msgs {
        for rr in &m.answers {
            r.records.push(DohRecord {
                rtype: rr.record_type().to_string(),
                name: rr.name.to_string(),
                ttl: rr.ttl,
                data: rr_addr(&rr.data).map(|a| a.to_string()).unwrap_or_else(|| rr.data.to_string()),
            });
        }
    }
    r
}

/// Plain UDP DNS exchange (marked socket).
pub async fn forward_plain(query: &[u8], server: SocketAddr) -> Option<Vec<u8>> {
    let local: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = upstream::bind_udp(local).await.ok()?;
    sock.send_to(query, server).await.ok()?;
    let mut buf = vec![0u8; 65535];
    let fut = async {
        loop {
            let (n, from) = sock.recv_from(&mut buf).await.ok()?;
            if from == server {
                return Some(buf[..n].to_vec());
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), fut).await.ok().flatten()
}

/// Answer a client's DNS query: through the policy's DoH resolver when it
/// filters DNS (logging a block), else forwarded to where it was sent.
pub async fn resolve_for_client(rt: &crate::state::Runtime, client_ip: &str, query: &[u8], dst: SocketAddr) -> Option<Vec<u8>> {
    let policy = rt.get_policy(client_ip);
    let name = question_name(query);
    if let Some(p) = policy.as_deref()
        && p.doh.enabled
        && should_filter(&name, &p.doh)
    {
        if let Some(resp) = doh_exchange(&p.doh.server, query).await {
            if response_blocked(&resp) {
                log_dns_block(rt, &name, p, client_ip);
            }
            return Some(resp);
        }
        tracing::warn!("doh_filter: DoH resolve failed for {name}; falling back to plain DNS");
    }
    forward_plain(query, dst).await
}

fn log_dns_block(rt: &crate::state::Runtime, name: &str, p: &Policy, client_ip: &str) {
    crate::metrics::blocks("doh");
    tracing::info!("doh_filter: blocked {name} via {} (dns)", p.doh.server);
    rt.logs.log_block(BlockEntry {
        ts: now_ts(),
        domain: name.into(),
        url: format!("dns://{name}"),
        reason: format!("Domain blocked by DNS policy ({})", p.doh.server),
        component: "doh".into(),
        policy: p.name.clone(),
        client_ip: client_ip.into(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff() {
        let q = build_query("example.com", RecordType::A).unwrap();
        assert!(looks_like_dns_query(&q));
        assert_eq!(question_name(&q), "example.com");
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert!(!looks_like_dns_query(&resp));
        assert!(!looks_like_dns_query(b"\x00\x01hello world this is not dns"));
        let mut m = Message::from_vec(&q).unwrap();
        m.metadata.message_type = MessageType::Response;
        m.metadata.response_code = ResponseCode::NXDomain;
        assert!(response_blocked(&m.to_vec().unwrap()));
    }

    #[test]
    fn scope() {
        let cfg = DohConfig { exclude: vec!["school.edu".into()], ..Default::default() };
        assert!(!should_filter("a.school.edu", &cfg));
        assert!(should_filter("x.com", &cfg));
        assert!(!should_filter("", &cfg));
    }
}
