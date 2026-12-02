//! Transparent (REDIRECT) listener for gateway mode: recover the pre-NAT
//! destination with SO_ORIGINAL_DST, peek the hostname without consuming it,
//! and join the ordinary tunnel path. The client already believes it has an
//! end-to-end connection, so nothing is ever written back as a "ready" signal.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use tokio::net::TcpStream;

use super::engine::{ConnInfo, Engine};
use super::redirected::serve_redirected;

/// The destination the client dialled before netfilter redirected it.
/// IPv4 clients on a dual-stack listener appear v4-mapped, so the IPv4
/// option is tried first and the IPv6 one second.
pub fn original_dst(s: &TcpStream) -> std::io::Result<SocketAddr> {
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

pub async fn serve(engine: Arc<Engine>, stream: TcpStream, conn: ConnInfo) {
    let dst = match original_dst(&stream) {
        Ok(d) => d,
        Err(e) => return tracing::debug!("transparent: no original destination: {e}"),
    };
    // A connection straight to the listener (not redirected) would loop.
    let local =
        conn.local.map(|l| SocketAddr::new(crate::state::parse_client_ip(&l.ip().to_string()).unwrap_or(l.ip()), l.port()));
    if Some(dst) == local {
        return;
    }
    serve_redirected(engine, stream, conn, dst).await
}
