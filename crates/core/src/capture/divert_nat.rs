//! The packet half of the WinDivert backend, kept free of WinDivert so it
//! is tested on every platform: TCP/IP parsing, checksums, the reflection
//! flow table and the WinDivert filter string.
//!
//! Reflection (as in WinDivert's `streamdump` example): an outbound packet
//! of this host to `server:443` from `local:cport` is rewritten to arrive at
//! the proxy as `server:cport -> local:proxy` and re-injected inbound. The
//! proxy's answers, `local:proxy -> server:cport`, are rewritten back to
//! `server:443 -> local:cport`. The proxy so sees the server address and
//! the client port as its peer, which is the key of the flow table and of
//! the original-destination lookup.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

const TCP: u8 = 6;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// A flow that never completed its handshake.
const EMBRYONIC_TTL: Duration = Duration::from_secs(30);
/// An established flow with no packet at all (long-poll and WebSocket
/// connections idle for a long time, so this is generous).
const IDLE_TTL: Duration = Duration::from_secs(2 * 3600);
/// A closed (FIN both ways, or RST) flow, kept for late retransmissions.
const CLOSED_TTL: Duration = Duration::from_secs(10);

/// The TCP/IP fields the reflection needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpPacket {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub flags: u8,
    /// Offset of the TCP header.
    tcp_off: usize,
}

impl TcpPacket {
    pub fn is_syn(&self) -> bool {
        self.flags & (SYN | ACK) == SYN
    }
}

/// Parse an IPv4 or IPv6 TCP packet (no IPv6 extension headers, no
/// fragments: anything else is not ours to touch).
pub fn parse(p: &[u8]) -> Option<TcpPacket> {
    let (src_ip, dst_ip, tcp_off): (IpAddr, IpAddr, usize) = match p.first()? >> 4 {
        4 => {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let frag = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
            if ihl < 20 || p.len() < ihl || p[9] != TCP || frag & 0x3fff != 0 {
                return None;
            }
            (Ipv4Addr::new(p[12], p[13], p[14], p[15]).into(), Ipv4Addr::new(p[16], p[17], p[18], p[19]).into(), ihl)
        }
        6 => {
            if p.len() < 40 || p[6] != TCP {
                return None;
            }
            let a = |o: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&p[o..o + 16]).unwrap());
            (a(8).into(), a(24).into(), 40)
        }
        _ => return None,
    };
    let t = p.get(tcp_off..tcp_off + 20)?;
    let sport = u16::from_be_bytes([t[0], t[1]]);
    let dport = u16::from_be_bytes([t[2], t[3]]);
    Some(TcpPacket { src: SocketAddr::new(src_ip, sport), dst: SocketAddr::new(dst_ip, dport), flags: t[13], tcp_off })
}

/// Rewrite the addresses and ports of a parsed packet (same IP family) and
/// recompute its checksums.
pub fn rewrite(p: &mut [u8], pkt: &TcpPacket, src: SocketAddr, dst: SocketAddr) {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            p[12..16].copy_from_slice(&s.octets());
            p[16..20].copy_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            p[8..24].copy_from_slice(&s.octets());
            p[24..40].copy_from_slice(&d.octets());
        }
        _ => return,
    }
    let o = pkt.tcp_off;
    p[o..o + 2].copy_from_slice(&src.port().to_be_bytes());
    p[o + 2..o + 4].copy_from_slice(&dst.port().to_be_bytes());
    fix_checksums(p, pkt.tcp_off);
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        acc += u32::from(u16::from_be_bytes(*c));
    }
    if let [b] = rest {
        acc += u32::from(*b) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Recompute the IPv4 header and TCP checksums of `p`.
pub fn fix_checksums(p: &mut [u8], tcp_off: usize) {
    let v4 = p[0] >> 4 == 4;
    let tcp_len = if v4 {
        p[10] = 0;
        p[11] = 0;
        let c = fold(sum16(&p[..tcp_off], 0));
        p[10..12].copy_from_slice(&c.to_be_bytes());
        usize::from(u16::from_be_bytes([p[2], p[3]])).saturating_sub(tcp_off)
    } else {
        usize::from(u16::from_be_bytes([p[4], p[5]]))
    };
    let end = (tcp_off + tcp_len).min(p.len());
    p[tcp_off + 16] = 0;
    p[tcp_off + 17] = 0;
    let mut acc = if v4 { sum16(&p[12..20], 0) } else { sum16(&p[8..40], 0) };
    acc += u32::from(TCP) + (end - tcp_off) as u32;
    let c = fold(sum16(&p[tcp_off..end], acc));
    p[tcp_off + 16..tcp_off + 18].copy_from_slice(&c.to_be_bytes());
}

#[derive(Debug, Clone)]
struct Flow {
    orig_dst: SocketAddr,
    local_ip: IpAddr,
    established: bool,
    fin_client: bool,
    fin_proxy: bool,
    closed: bool,
    last: Instant,
}

/// What to do with a diverted (outbound) packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Re-inject unchanged, outbound.
    Pass,
    /// The packet was rewritten: inject it inbound.
    Reflect,
}

/// The reflection flow table, keyed by the proxy's peer: (server address,
/// client port).
pub struct Nat {
    proxy_port: u16,
    ports: Vec<u16>,
    bypass: Vec<ipnet::IpNet>,
    flows: HashMap<(IpAddr, u16), Flow>,
    last_sweep: Instant,
}

impl Nat {
    pub fn new(proxy_port: u16, ports: &[u16], bypass: &[ipnet::IpNet]) -> Nat {
        Nat { proxy_port, ports: ports.to_vec(), bypass: bypass.to_vec(), flows: HashMap::new(), last_sweep: Instant::now() }
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// The destination the client dialled, for the proxy's peer address.
    pub fn original_dst(&self, peer: SocketAddr) -> Option<SocketAddr> {
        self.flows.get(&(peer.ip(), peer.port())).map(|f| f.orig_dst)
    }

    /// Handle one outbound packet. `own` says whether a local port belongs
    /// to one of the filter's own connections (never captured).
    pub fn outbound(&mut self, p: &mut [u8], now: Instant, own: impl Fn(u16) -> bool) -> Verdict {
        let Some(pkt) = parse(p) else { return Verdict::Pass };
        if pkt.src.port() == self.proxy_port {
            // The proxy answering a reflected client.
            let key = (pkt.dst.ip(), pkt.dst.port());
            let Some(f) = self.flows.get_mut(&key) else { return Verdict::Pass };
            f.last = now;
            f.established = true;
            f.fin_proxy |= pkt.flags & FIN != 0;
            f.closed |= pkt.flags & RST != 0 || (f.fin_proxy && f.fin_client);
            let (src, dst) = (f.orig_dst, SocketAddr::new(f.local_ip, pkt.dst.port()));
            rewrite(p, &pkt, src, dst);
            return Verdict::Reflect;
        }
        if !self.ports.contains(&pkt.dst.port()) {
            return Verdict::Pass;
        }
        let key = (pkt.dst.ip(), pkt.src.port());
        match self.flows.get_mut(&key) {
            // A new connection on a port of a flow that is closing (or a
            // different server port): start over.
            Some(f) if pkt.is_syn() && (f.closed || f.orig_dst != pkt.dst) => {
                self.flows.remove(&key);
            }
            Some(f) => {
                f.last = now;
                f.fin_client |= pkt.flags & FIN != 0;
                f.closed |= pkt.flags & RST != 0 || (f.fin_proxy && f.fin_client);
                let (src, dst) = (SocketAddr::new(pkt.dst.ip(), pkt.src.port()), SocketAddr::new(pkt.src.ip(), self.proxy_port));
                rewrite(p, &pkt, src, dst);
                return Verdict::Reflect;
            }
            None => {}
        }
        // Only a SYN starts a flow: connections open before capture began
        // keep going straight to the server.
        if !pkt.is_syn() || own(pkt.src.port()) || self.bypass.iter().any(|n| n.contains(&pkt.dst.ip())) {
            return Verdict::Pass;
        }
        self.flows.insert(
            key,
            Flow {
                orig_dst: pkt.dst,
                local_ip: pkt.src.ip(),
                established: false,
                fin_client: false,
                fin_proxy: false,
                closed: false,
                last: now,
            },
        );
        let (src, dst) = (SocketAddr::new(pkt.dst.ip(), pkt.src.port()), SocketAddr::new(pkt.src.ip(), self.proxy_port));
        rewrite(p, &pkt, src, dst);
        Verdict::Reflect
    }

    /// Drop expired flows (at most every few seconds).
    pub fn sweep(&mut self, now: Instant) {
        if now.duration_since(self.last_sweep) < Duration::from_secs(5) {
            return;
        }
        self.last_sweep = now;
        self.flows.retain(|_, f| {
            let ttl = if f.closed {
                CLOSED_TTL
            } else if f.established {
                IDLE_TTL
            } else {
                EMBRYONIC_TTL
            };
            now.duration_since(f.last) < ttl
        });
    }
}

/// The WinDivert filter: outbound TCP to an intercepted port (minus the
/// bypassed destinations), and everything the proxy listener sends.
pub fn filter_string(ports: &[u16], proxy_port: u16, bypass: &[ipnet::IpNet]) -> String {
    let dst = ports.iter().map(|p| format!("tcp.DstPort == {p}")).collect::<Vec<_>>().join(" or ");
    let mut capture = format!("({dst})");
    for n in bypass {
        let (f, lo, hi) = match n {
            ipnet::IpNet::V4(n) => ("ip", n.network().to_string(), n.broadcast().to_string()),
            ipnet::IpNet::V6(n) => ("ipv6", n.network().to_string(), n.broadcast().to_string()),
        };
        // WinDivert negates single tests only, not a parenthesised group.
        capture.push_str(&format!(" and (!{f} or {f}.DstAddr < {lo} or {f}.DstAddr > {hi})"));
    }
    format!("outbound and !loopback and tcp and (({capture}) or tcp.SrcPort == {proxy_port})")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: u16 = 15001;

    fn v4_packet(src: SocketAddr, dst: SocketAddr, flags: u8, payload: &[u8]) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else { panic!() };
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = TCP;
        p[12..16].copy_from_slice(&s.octets());
        p[16..20].copy_from_slice(&d.octets());
        p[20..22].copy_from_slice(&src.port().to_be_bytes());
        p[22..24].copy_from_slice(&dst.port().to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[40..].copy_from_slice(payload);
        fix_checksums(&mut p, 20);
        p
    }

    fn v6_packet(src: SocketAddr, dst: SocketAddr, flags: u8) -> Vec<u8> {
        let (IpAddr::V6(s), IpAddr::V6(d)) = (src.ip(), dst.ip()) else { panic!() };
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&20u16.to_be_bytes());
        p[6] = TCP;
        p[7] = 64;
        p[8..24].copy_from_slice(&s.octets());
        p[24..40].copy_from_slice(&d.octets());
        p[40..42].copy_from_slice(&src.port().to_be_bytes());
        p[42..44].copy_from_slice(&dst.port().to_be_bytes());
        p[52] = 0x50;
        p[53] = flags;
        fix_checksums(&mut p, 40);
        p
    }

    /// A checksum over a packet including its checksum field folds to 0.
    fn checksums_ok(p: &[u8]) -> bool {
        let pkt = parse(p).unwrap();
        let o = pkt.tcp_off;
        let v4 = p[0] >> 4 == 4;
        if v4 && fold(sum16(&p[..o], 0)) != 0 {
            return false;
        }
        let mut acc = if v4 { sum16(&p[12..20], 0) } else { sum16(&p[8..40], 0) };
        acc += u32::from(TCP) + (p.len() - o) as u32;
        fold(sum16(&p[o..], acc)) == 0
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_checksums() {
        let p = v4_packet(sa("192.168.1.5:50000"), sa("93.184.216.34:443"), SYN, b"hello");
        let t = parse(&p).unwrap();
        assert_eq!(t.src, sa("192.168.1.5:50000"));
        assert_eq!(t.dst, sa("93.184.216.34:443"));
        assert!(t.is_syn());
        assert!(checksums_ok(&p));
        assert!(parse(&p[..30]).is_none(), "truncated TCP header");
        let mut udp = p.clone();
        udp[9] = 17;
        assert!(parse(&udp).is_none());
        let mut frag = p;
        frag[6] = 0x20; // MF
        assert!(parse(&frag).is_none());
    }

    #[test]
    fn reflects_a_v4_flow_both_ways() {
        let mut nat = Nat::new(PROXY, &[80, 443], &[]);
        let now = Instant::now();
        let (client, server) = (sa("192.168.1.5:50000"), sa("93.184.216.34:443"));

        let mut syn = v4_packet(client, server, SYN, b"");
        assert_eq!(nat.outbound(&mut syn, now, |_| false), Verdict::Reflect);
        let t = parse(&syn).unwrap();
        assert_eq!(t.src, sa("93.184.216.34:50000"), "the proxy's peer: server address, client port");
        assert_eq!(t.dst, sa("192.168.1.5:15001"));
        assert!(checksums_ok(&syn));
        assert_eq!(nat.original_dst(t.src), Some(server));

        // The proxy's SYN-ACK goes back to the client as if from the server.
        let mut synack = v4_packet(sa("192.168.1.5:15001"), sa("93.184.216.34:50000"), SYN | ACK, b"");
        assert_eq!(nat.outbound(&mut synack, now, |_| false), Verdict::Reflect);
        let t = parse(&synack).unwrap();
        assert_eq!((t.src, t.dst), (server, client));
        assert!(checksums_ok(&synack));

        // Data with a payload, client side.
        let mut data = v4_packet(client, server, ACK, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(nat.outbound(&mut data, now, |_| false), Verdict::Reflect);
        assert!(checksums_ok(&data));
        assert_eq!(&data[40..], b"GET / HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn reflects_v6() {
        let mut nat = Nat::new(PROXY, &[443], &[]);
        let (client, server) = (sa("[2001:db8::5]:40000"), sa("[2001:db8:1::1]:443"));
        let mut syn = v6_packet(client, server, SYN);
        assert_eq!(nat.outbound(&mut syn, Instant::now(), |_| false), Verdict::Reflect);
        let t = parse(&syn).unwrap();
        assert_eq!(t.src, sa("[2001:db8:1::1]:40000"));
        assert_eq!(t.dst, sa("[2001:db8::5]:15001"));
        assert!(checksums_ok(&syn));
        let mut back = v6_packet(sa("[2001:db8::5]:15001"), sa("[2001:db8:1::1]:40000"), SYN | ACK);
        assert_eq!(nat.outbound(&mut back, Instant::now(), |_| false), Verdict::Reflect);
        assert_eq!((parse(&back).unwrap().src, parse(&back).unwrap().dst), (server, client));
        assert!(checksums_ok(&back));
    }

    #[test]
    fn passes_what_it_must_not_capture() {
        let bypass = vec!["10.0.0.0/8".parse().unwrap()];
        let mut nat = Nat::new(PROXY, &[443], &bypass);
        let now = Instant::now();
        // Not an intercepted port.
        let mut p = v4_packet(sa("192.168.1.5:50000"), sa("1.1.1.1:22"), SYN, b"");
        assert_eq!(nat.outbound(&mut p, now, |_| false), Verdict::Pass);
        // The filter's own upstream connection.
        let mut p = v4_packet(sa("192.168.1.5:50001"), sa("1.1.1.1:443"), SYN, b"");
        assert_eq!(nat.outbound(&mut p, now, |port| port == 50001), Verdict::Pass);
        // A bypassed destination.
        let mut p = v4_packet(sa("192.168.1.5:50002"), sa("10.1.2.3:443"), SYN, b"");
        assert_eq!(nat.outbound(&mut p, now, |_| false), Verdict::Pass);
        // Mid-flow packet of a connection opened before capture.
        let mut p = v4_packet(sa("192.168.1.5:50003"), sa("1.1.1.1:443"), ACK, b"x");
        let before = p.clone();
        assert_eq!(nat.outbound(&mut p, now, |_| false), Verdict::Pass);
        assert_eq!(p, before, "passed packets are not modified");
        // From the proxy port, but no such flow.
        let mut p = v4_packet(sa("192.168.1.5:15001"), sa("1.1.1.1:50004"), ACK, b"");
        assert_eq!(nat.outbound(&mut p, now, |_| false), Verdict::Pass);
        assert!(nat.is_empty());
    }

    #[test]
    fn expiry() {
        let mut nat = Nat::new(PROXY, &[443], &[]);
        let t0 = Instant::now();
        let (client, server) = (sa("192.168.1.5:50000"), sa("1.1.1.1:443"));
        let proxy_side = sa("192.168.1.5:15001");
        let peer = sa("1.1.1.1:50000");
        nat.outbound(&mut v4_packet(client, server, SYN, b""), t0, |_| false);
        // An embryonic flow expires after 30 s.
        nat.sweep(t0 + Duration::from_secs(31));
        assert!(nat.is_empty());

        nat.outbound(&mut v4_packet(client, server, SYN, b""), t0, |_| false);
        nat.outbound(&mut v4_packet(proxy_side, peer, SYN | ACK, b""), t0, |_| false);
        // Established flows survive a long idle period...
        nat.sweep(t0 + Duration::from_secs(600));
        assert_eq!(nat.len(), 1);
        // ...but not after both sides closed.
        let t1 = t0 + Duration::from_secs(601);
        nat.outbound(&mut v4_packet(client, server, FIN | ACK, b""), t1, |_| false);
        nat.outbound(&mut v4_packet(proxy_side, peer, FIN | ACK, b""), t1, |_| false);
        nat.sweep(t1 + Duration::from_secs(5));
        assert_eq!(nat.len(), 1, "closed flows linger for retransmissions");
        nat.sweep(t1 + Duration::from_secs(11));
        assert!(nat.is_empty());

        // A RST closes at once, and a new SYN on the port starts a new flow.
        nat.outbound(&mut v4_packet(client, server, SYN, b""), t1, |_| false);
        nat.outbound(&mut v4_packet(client, server, RST, b""), t1, |_| false);
        let other = sa("1.1.1.1:80");
        let mut nat80 = Nat::new(PROXY, &[80, 443], &[]);
        nat80.outbound(&mut v4_packet(client, server, SYN, b""), t1, |_| false);
        nat80.outbound(&mut v4_packet(client, server, RST, b""), t1, |_| false);
        nat80.outbound(&mut v4_packet(client, other, SYN, b""), t1, |_| false);
        assert_eq!(nat80.original_dst(peer), Some(other));
    }

    #[test]
    fn filter() {
        let bypass = vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()];
        assert_eq!(
            filter_string(&[80, 443], 15001, &bypass),
            "outbound and !loopback and tcp and (((tcp.DstPort == 80 or tcp.DstPort == 443) \
             and (!ip or ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) \
             and (!ipv6 or ipv6.DstAddr < fd00:: or ipv6.DstAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)) \
             or tcp.SrcPort == 15001)"
        );
    }
}
