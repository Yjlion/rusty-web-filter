//! The programs. Contexts are read field by field with 4-byte accesses
//! (the verifier refuses wider loads of `user_ip6` / `local_ip6`), packets
//! with `bpf_skb_load_bytes`.

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::{BPF_F_CURRENT_NETNS, BPF_SOCK_OPS_TCP_CONNECT_CB, TC_ACT_OK, TC_ACT_SHOT, bpf_sock, bpf_sock_tuple};
use aya_ebpf::helpers::{
    bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_get_socket_cookie, bpf_sk_assign, bpf_sk_release, bpf_skc_lookup_tcp,
};
use aya_ebpf::macros::{cgroup_skb, cgroup_sock_addr, classifier, map, sock_ops};
use aya_ebpf::maps::lpm_trie::Key;
use aya_ebpf::maps::{Array, HashMap, LpmTrie, LruHashMap};
use aya_ebpf::programs::{SkBuffContext, SockAddrContext, SockOpsContext, TcContext};
use webfilter_ebpf_common::{Endpoint, FLAG_CLIENTS4, FLAG_CLIENTS6, FLAG_DROP_QUIC, GwCfg, HostCfg};

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const SOCK_STREAM: u32 = 1;
const TCP_LISTEN: u32 = 10;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

// ------------------------------------------------------------------ host maps

#[map]
static HOST_CFG: Array<HostCfg> = Array::with_max_entries(1, 0);
#[map]
static HOST_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);
#[map]
static HOST_BYPASS4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(1024, 0);
#[map]
static HOST_BYPASS6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(1024, 0);
#[map]
static HOST_EXEMPT_UIDS: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);
/// Socket cookie -> original destination, from connect until the source
/// port is known.
#[map]
static COOKIES: LruHashMap<u64, Endpoint> = LruHashMap::with_max_entries(65536, 0);
/// Client endpoint (as the listener sees it) -> original destination.
#[map]
static ORIG: LruHashMap<Endpoint, Endpoint> = LruHashMap::with_max_entries(65536, 0);

// ------------------------------------------------------------------ gateway maps

#[map]
static GW_CFG: Array<GwCfg> = Array::with_max_entries(1, 0);
#[map]
static GW_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);
#[map]
static GW_BYPASS4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(1024, 0);
#[map]
static GW_BYPASS6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(1024, 0);
#[map]
static GW_EXEMPT4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(1024, 0);
#[map]
static GW_EXEMPT6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(1024, 0);
#[map]
static GW_CLIENTS4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(1024, 0);
#[map]
static GW_CLIENTS6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(1024, 0);

#[inline(always)]
fn v4_mapped_word() -> u32 {
    u32::from_ne_bytes([0, 0, 0xff, 0xff])
}

#[inline(always)]
fn words_to_bytes(w: [u32; 4]) -> [u8; 16] {
    let mut b = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        let x = w[i].to_ne_bytes();
        b[i * 4] = x[0];
        b[i * 4 + 1] = x[1];
        b[i * 4 + 2] = x[2];
        b[i * 4 + 3] = x[3];
        i += 1;
    }
    b
}

/// Processes that are never redirected: the filter itself and exempt uids.
#[inline(always)]
fn exempt_process(cfg: &HostCfg) -> bool {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if pid == cfg.own_pid {
        return true;
    }
    let uid = bpf_get_current_uid_gid() as u32;
    unsafe { HOST_EXEMPT_UIDS.get(&uid) }.is_some()
}

/// Common checks for both connect hooks: a TCP connect to an intercepted
/// port by a process that is not exempt. Returns the config.
#[inline(always)]
fn host_candidate(sa: *mut aya_ebpf::bindings::bpf_sock_addr) -> Option<(&'static HostCfg, u16)> {
    let ty = unsafe { read_volatile(addr_of!((*sa).type_)) };
    if ty != SOCK_STREAM {
        return None;
    }
    let cfg = HOST_CFG.get(0)?;
    if cfg.listen_port == 0 {
        return None;
    }
    let port = u16::from_be(unsafe { read_volatile(addr_of!((*sa).user_port)) } as u16);
    unsafe { HOST_PORTS.get(&port) }?;
    if exempt_process(cfg) {
        return None;
    }
    Some((cfg, port))
}

#[cgroup_sock_addr(connect4)]
pub fn wf_connect4(ctx: SockAddrContext) -> i32 {
    let sa = ctx.sock_addr;
    let Some((cfg, port)) = host_candidate(sa) else { return 1 };
    let ip = unsafe { read_volatile(addr_of!((*sa).user_ip4)) };
    if HOST_BYPASS4.get(&Key::new(32, ip.to_ne_bytes())).is_some() {
        return 1;
    }
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let orig = Endpoint { addr: [ip, 0, 0, 0], port: port as u32, family: 4 };
    if COOKIES.insert(&cookie, &orig, 0).is_err() {
        return 1;
    }
    unsafe {
        write_volatile(addr_of_mut!((*sa).user_ip4), u32::from_ne_bytes([127, 0, 0, 1]));
        write_volatile(addr_of_mut!((*sa).user_port), u32::from((cfg.listen_port as u16).to_be()));
    }
    1
}

#[cgroup_sock_addr(connect6)]
pub fn wf_connect6(ctx: SockAddrContext) -> i32 {
    let sa = ctx.sock_addr;
    let Some((cfg, port)) = host_candidate(sa) else { return 1 };
    let w = unsafe {
        [
            read_volatile(addr_of!((*sa).user_ip6[0])),
            read_volatile(addr_of!((*sa).user_ip6[1])),
            read_volatile(addr_of!((*sa).user_ip6[2])),
            read_volatile(addr_of!((*sa).user_ip6[3])),
        ]
    };
    let mapped = w[0] == 0 && w[1] == 0 && w[2] == v4_mapped_word();
    let (orig, loopback_last) = if mapped {
        if HOST_BYPASS4.get(&Key::new(32, w[3].to_ne_bytes())).is_some() {
            return 1;
        }
        (Endpoint { addr: [w[3], 0, 0, 0], port: port as u32, family: 4 }, u32::from_ne_bytes([127, 0, 0, 1]))
    } else {
        if HOST_BYPASS6.get(&Key::new(128, words_to_bytes(w))).is_some() {
            return 1;
        }
        (Endpoint { addr: w, port: port as u32, family: 6 }, u32::from_ne_bytes([0, 0, 0, 1]))
    };
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if COOKIES.insert(&cookie, &orig, 0).is_err() {
        return 1;
    }
    unsafe {
        // ::1, or ::ffff:127.0.0.1 for a dual-stack socket dialling IPv4.
        write_volatile(addr_of_mut!((*sa).user_ip6[0]), 0);
        write_volatile(addr_of_mut!((*sa).user_ip6[1]), 0);
        write_volatile(addr_of_mut!((*sa).user_ip6[2]), if mapped { v4_mapped_word() } else { 0 });
        write_volatile(addr_of_mut!((*sa).user_ip6[3]), loopback_last);
        write_volatile(addr_of_mut!((*sa).user_port), u32::from((cfg.listen_port as u16).to_be()));
    }
    1
}

/// Once connect has picked a source port, file the original destination
/// under the client endpoint the listener will see.
#[sock_ops]
pub fn wf_sockops(ctx: SockOpsContext) -> u32 {
    if ctx.op() != BPF_SOCK_OPS_TCP_CONNECT_CB {
        return 1;
    }
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let Some(orig) = (unsafe { COOKIES.get(&cookie) }).copied() else { return 1 };
    let _ = COOKIES.remove(&cookie);
    let ops = ctx.ops;
    let port = unsafe { read_volatile(addr_of!((*ops).local_port)) };
    let key = if ctx.family() == AF_INET {
        Endpoint { addr: [unsafe { read_volatile(addr_of!((*ops).local_ip4)) }, 0, 0, 0], port, family: 4 }
    } else if ctx.family() == AF_INET6 {
        let l = unsafe {
            [
                read_volatile(addr_of!((*ops).local_ip6[0])),
                read_volatile(addr_of!((*ops).local_ip6[1])),
                read_volatile(addr_of!((*ops).local_ip6[2])),
                read_volatile(addr_of!((*ops).local_ip6[3])),
            ]
        };
        if l[0] == 0 && l[1] == 0 && l[2] == v4_mapped_word() {
            Endpoint { addr: [l[3], 0, 0, 0], port, family: 4 }
        } else {
            Endpoint { addr: l, port, family: 6 }
        }
    } else {
        return 1;
    };
    let _ = ORIG.insert(&key, &orig, 0);
    1
}

fn is_quic_port(port: u16) -> bool {
    port == 443 || port == 853
}

/// Drop this host's outgoing QUIC/DoQ so applications fall back to TCP.
#[cgroup_skb(egress)]
pub fn wf_quic_egress(ctx: SkBuffContext) -> i32 {
    let Some(cfg) = HOST_CFG.get(0) else { return 1 };
    if cfg.flags & FLAG_DROP_QUIC == 0 {
        return 1;
    }
    let Ok(b0) = ctx.load::<u8>(0) else { return 1 };
    match b0 >> 4 {
        4 => {
            let ihl = usize::from(b0 & 0x0f) * 4;
            if ctx.load::<u8>(9) != Ok(IPPROTO_UDP) {
                return 1;
            }
            let (Ok(dport), Ok(daddr)) = (ctx.load::<u16>(ihl + 2), ctx.load::<[u8; 4]>(16)) else { return 1 };
            if is_quic_port(u16::from_be(dport)) && HOST_BYPASS4.get(&Key::new(32, daddr)).is_none() {
                return 0;
            }
        }
        6 => {
            if ctx.load::<u8>(6) != Ok(IPPROTO_UDP) {
                return 1;
            }
            let (Ok(dport), Ok(daddr)) = (ctx.load::<u16>(42), ctx.load::<[u8; 16]>(24)) else { return 1 };
            if is_quic_port(u16::from_be(dport)) && HOST_BYPASS6.get(&Key::new(128, daddr)).is_none() {
                return 0;
            }
        }
        _ => {}
    }
    1
}

// ------------------------------------------------------------------ gateway

/// Hand client TCP to the transparent listener (TPROXY semantics):
/// connections already owned by one of our sockets are only marked (the
/// policy-routing table delivers them locally, where the normal lookup finds
/// the socket); a new SYN is assigned to the listener with `bpf_sk_assign`.
/// Anything without a socket of ours is left to be forwarded.
#[classifier]
pub fn wf_gw_ingress(ctx: TcContext) -> i32 {
    let Some(cfg) = GW_CFG.get(0) else { return TC_ACT_OK as i32 };
    if cfg.listen_port == 0 {
        return TC_ACT_OK as i32;
    }
    let Ok(proto) = ctx.load::<u16>(12) else { return TC_ACT_OK as i32 };
    match u16::from_be(proto) {
        0x0800 => gw4(&ctx, cfg),
        0x86dd => gw6(&ctx, cfg),
        _ => TC_ACT_OK as i32,
    }
}

const L3: usize = 14;

fn gw4(ctx: &TcContext, cfg: &GwCfg) -> i32 {
    let ok = TC_ACT_OK as i32;
    let Ok(b0) = ctx.load::<u8>(L3) else { return ok };
    let ihl = usize::from(b0 & 0x0f) * 4;
    let (Ok(frag), Ok(l4proto), Ok(saddr), Ok(daddr)) =
        (ctx.load::<u16>(L3 + 6), ctx.load::<u8>(L3 + 9), ctx.load::<[u8; 4]>(L3 + 12), ctx.load::<[u8; 4]>(L3 + 16))
    else {
        return ok;
    };
    if ihl < 20 || u16::from_be(frag) & 0x3fff != 0 {
        return ok;
    }
    if cfg.flags & (FLAG_CLIENTS4 | FLAG_CLIENTS6) != 0
        && (cfg.flags & FLAG_CLIENTS4 == 0 || GW_CLIENTS4.get(&Key::new(32, saddr)).is_none())
    {
        return ok;
    }
    if GW_EXEMPT4.get(&Key::new(32, saddr)).is_some() || GW_BYPASS4.get(&Key::new(32, daddr)).is_some() {
        return ok;
    }
    let l4 = L3 + ihl;
    let (Ok(sport), Ok(dport)) = (ctx.load::<u16>(l4), ctx.load::<u16>(l4 + 2)) else { return ok };
    if l4proto == IPPROTO_UDP {
        if cfg.flags & FLAG_DROP_QUIC != 0 && is_quic_port(u16::from_be(dport)) {
            return TC_ACT_SHOT as i32;
        }
        return ok;
    }
    if l4proto != IPPROTO_TCP || unsafe { GW_PORTS.get(&u16::from_be(dport)) }.is_none() {
        return ok;
    }
    let Ok(flags) = ctx.load::<u8>(l4 + 13) else { return ok };
    let mut t: bpf_sock_tuple = unsafe { core::mem::zeroed() };
    t.__bindgen_anon_1.ipv4.saddr = u32::from_ne_bytes(saddr);
    t.__bindgen_anon_1.ipv4.daddr = u32::from_ne_bytes(daddr);
    t.__bindgen_anon_1.ipv4.sport = sport;
    t.__bindgen_anon_1.ipv4.dport = dport;
    assign(ctx, cfg, &mut t, 12, flags)
}

fn gw6(ctx: &TcContext, cfg: &GwCfg) -> i32 {
    let ok = TC_ACT_OK as i32;
    let (Ok(l4proto), Ok(saddr), Ok(daddr)) =
        (ctx.load::<u8>(L3 + 6), ctx.load::<[u8; 16]>(L3 + 8), ctx.load::<[u8; 16]>(L3 + 24))
    else {
        return ok;
    };
    if cfg.flags & (FLAG_CLIENTS4 | FLAG_CLIENTS6) != 0
        && (cfg.flags & FLAG_CLIENTS6 == 0 || GW_CLIENTS6.get(&Key::new(128, saddr)).is_none())
    {
        return ok;
    }
    if GW_EXEMPT6.get(&Key::new(128, saddr)).is_some() || GW_BYPASS6.get(&Key::new(128, daddr)).is_some() {
        return ok;
    }
    let l4 = L3 + 40;
    let (Ok(sport), Ok(dport)) = (ctx.load::<u16>(l4), ctx.load::<u16>(l4 + 2)) else { return ok };
    if l4proto == IPPROTO_UDP {
        if cfg.flags & FLAG_DROP_QUIC != 0 && is_quic_port(u16::from_be(dport)) {
            return TC_ACT_SHOT as i32;
        }
        return ok;
    }
    if l4proto != IPPROTO_TCP || unsafe { GW_PORTS.get(&u16::from_be(dport)) }.is_none() {
        return ok;
    }
    let Ok(flags) = ctx.load::<u8>(l4 + 13) else { return ok };
    let mut t: bpf_sock_tuple = unsafe { core::mem::zeroed() };
    let w = |b: [u8; 16], i: usize| u32::from_ne_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
    t.__bindgen_anon_1.ipv6.saddr = [w(saddr, 0), w(saddr, 1), w(saddr, 2), w(saddr, 3)];
    t.__bindgen_anon_1.ipv6.daddr = [w(daddr, 0), w(daddr, 1), w(daddr, 2), w(daddr, 3)];
    t.__bindgen_anon_1.ipv6.sport = sport;
    t.__bindgen_anon_1.ipv6.dport = dport;
    assign(ctx, cfg, &mut t, 36, flags)
}

#[inline(always)]
fn lookup(ctx: &TcContext, t: &mut bpf_sock_tuple, size: u32) -> *mut bpf_sock {
    unsafe { bpf_skc_lookup_tcp(ctx.as_ptr(), t, size, BPF_F_CURRENT_NETNS as u64, 0) }
}

#[inline(always)]
fn assign(ctx: &TcContext, cfg: &GwCfg, t: &mut bpf_sock_tuple, size: u32, tcp_flags: u8) -> i32 {
    let ok = TC_ACT_OK as i32;
    // A connection of ours (established, half-open or in TIME_WAIT)?
    let sk = lookup(ctx, t, size);
    if !sk.is_null() {
        let state = unsafe { (*sk).state };
        unsafe { bpf_sk_release(sk.cast()) };
        if state != TCP_LISTEN {
            ctx.set_mark(cfg.mark);
            return ok;
        }
    }
    // Only a new SYN is handed to the listener.
    if tcp_flags & 0x02 == 0 || tcp_flags & 0x10 != 0 {
        return ok;
    }
    let listen_be = (cfg.listen_port as u16).to_be();
    if size == 12 {
        t.__bindgen_anon_1.ipv4.dport = listen_be;
    } else {
        t.__bindgen_anon_1.ipv6.dport = listen_be;
    }
    let sk = lookup(ctx, t, size);
    if sk.is_null() {
        return ok;
    }
    let state = unsafe { (*sk).state };
    if state == TCP_LISTEN && unsafe { bpf_sk_assign(ctx.as_ptr(), sk.cast(), 0) } == 0 {
        ctx.set_mark(cfg.mark);
    }
    unsafe { bpf_sk_release(sk.cast()) };
    ok
}
