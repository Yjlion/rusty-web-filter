//! Transparent listeners for captured connections: recover the destination
//! the client dialled, peek the hostname without consuming it, and join the
//! ordinary tunnel path. The client already believes it has an end-to-end
//! connection, so nothing is ever written back as a "ready" signal.
//!
//! How the destination is recovered depends on how the flow was captured:
//! REDIRECT (nftables, NFQUEUE steering) keeps it in conntrack
//! (`SO_ORIGINAL_DST`); TPROXY and `bpf_sk_assign` deliver to a transparent
//! socket whose local address is the destination; the eBPF connect hook
//! records it in a map, looked up by the client's address. On Windows the
//! WinDivert backend reflects packets into the listener and keeps the
//! destination in its flow table, looked up the same way.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use parking_lot::RwLock;

use tokio::net::TcpStream;

use super::engine::{ConnInfo, Engine};
use super::redirected::serve_redirected;

/// The destination the client dialled before netfilter redirected it.
/// IPv4 clients on a dual-stack listener appear v4-mapped, so the IPv4
/// option is tried first and the IPv6 one second.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn original_dst(s: &TcpStream) -> std::io::Result<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsRawFd;
    let fd = s.as_raw_fd();
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::getsockopt(fd, libc::SOL_IP, libc::SO_ORIGINAL_DST, &mut addr as *mut _ as *mut _, &mut len) == 0 {
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            return Ok(SocketAddr::new(IpAddr::V4(ip), u16::from_be(addr.sin_port)));
        }
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // IP6T_SO_ORIGINAL_DST shares the value 80 with SO_ORIGINAL_DST.
        if libc::getsockopt(fd, libc::SOL_IPV6, libc::SO_ORIGINAL_DST, &mut addr as *mut _ as *mut _, &mut len) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        Ok(SocketAddr::new(ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(ip)), u16::from_be(addr.sin6_port)))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn original_dst(_: &TcpStream) -> std::io::Result<SocketAddr> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "SO_ORIGINAL_DST is Linux-only"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrigDstSource {
    /// `SO_ORIGINAL_DST` (REDIRECT).
    Conntrack,
    /// The socket's local address (TPROXY, `bpf_sk_assign`).
    LocalAddr,
    /// The lookup registered with [`set_peer_lookup`] (eBPF connect hook,
    /// WinDivert flow table).
    PeerLookup,
}

impl OrigDstSource {
    pub fn for_mode(mode: &str) -> Option<OrigDstSource> {
        match mode {
            "transparent" => Some(OrigDstSource::Conntrack),
            "tproxy" => Some(OrigDstSource::LocalAddr),
            "bpfredir" | "divert" => Some(OrigDstSource::PeerLookup),
            _ => None,
        }
    }
}

type PeerLookup = Arc<dyn Fn(SocketAddr) -> Option<SocketAddr> + Send + Sync>;
static PEER_LOOKUP: RwLock<Option<PeerLookup>> = RwLock::new(None);

/// Install (or clear) the client-address → destination lookup used by
/// [`OrigDstSource::PeerLookup`] listeners.
pub fn set_peer_lookup(f: Option<PeerLookup>) {
    *PEER_LOOKUP.write() = f;
}

/// IPv4 peers of a dual-stack socket appear v4-mapped.
pub fn unmap(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(|v4| SocketAddr::new(IpAddr::V4(v4), a.port())).unwrap_or(a),
        _ => a,
    }
}

fn resolve(stream: &TcpStream, how: OrigDstSource) -> std::io::Result<SocketAddr> {
    let missing = || std::io::Error::new(std::io::ErrorKind::NotFound, "no recorded destination");
    match how {
        OrigDstSource::Conntrack => original_dst(stream),
        OrigDstSource::LocalAddr => stream.local_addr().map(unmap),
        OrigDstSource::PeerLookup => {
            let peer = unmap(stream.peer_addr()?);
            let f = PEER_LOOKUP.read().clone().ok_or_else(missing)?;
            f(peer).ok_or_else(missing)
        }
    }
}

/// `listen_port` is the listener's own bound port.
pub async fn serve(engine: Arc<Engine>, stream: TcpStream, conn: ConnInfo, how: OrigDstSource, listen_port: u16) {
    let dst = match resolve(&stream, how) {
        Ok(d) => d,
        Err(e) => {
            let peer = stream.peer_addr().map(|p| p.to_string()).unwrap_or_default();
            return tracing::debug!("transparent: no original destination for {peer}: {e}");
        }
    };
    tracing::trace!("transparent: {:?} -> {dst}", stream.peer_addr());
    // A connection straight to the listener (not redirected) would loop.
    let local =
        conn.local.map(|l| SocketAddr::new(crate::state::parse_client_ip(&l.ip().to_string()).unwrap_or(l.ip()), l.port()));
    // A transparent socket's local address is the client's destination, so
    // only a destination on the listener's own port is a direct hit.
    let direct = match how {
        OrigDstSource::LocalAddr => dst.port() == listen_port,
        _ => Some(dst) == local,
    };
    if direct {
        return tracing::debug!("transparent: dropped a direct connection to the listener from {}", conn.client_ip);
    }
    serve_redirected(engine, stream, conn, dst).await
}
