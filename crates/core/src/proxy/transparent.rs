//! Transparent (REDIRECT) listener for gateway mode: recover the pre-NAT
//! destination with SO_ORIGINAL_DST, peek the hostname without consuming it,
//! and join the ordinary tunnel path. The client already believes it has an
//! end-to-end connection, so nothing is ever written back as a "ready" signal.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use super::engine::{ConnInfo, Engine, TunnelPlan, splice};
use super::rewind::Rewind;
use super::sniff;
use super::upstream::{self, UPSTREAM_TIMEOUT};

/// The destination the client dialled before netfilter redirected it.
pub fn original_dst(s: &TcpStream) -> std::io::Result<SocketAddr> {
    let fd = s.as_raw_fd();
    let is_v6 = s.local_addr()?.is_ipv6();
    unsafe {
        if !is_v6 {
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::getsockopt(fd, libc::SOL_IP, libc::SO_ORIGINAL_DST, &mut addr as *mut _ as *mut _, &mut len) != 0 {
                return Err(std::io::Error::last_os_error());
            }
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

/// Read enough of the stream to sniff a hostname (bounded in size and time).
pub async fn peek_name<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> (Vec<u8>, Option<String>) {
    let mut buf = Vec::with_capacity(2048);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut chunk = [0u8; 4096];
        let n = match tokio::time::timeout_at(deadline, r.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(need) = sniff::tls_record_len(&buf) {
            if buf.len() >= need || buf.len() >= 16 * 1024 + 5 {
                break;
            }
            continue;
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 8192 || buf[0] != b'G' && buf[0] != b'P' && buf[0] != b'H' && buf[0] != b'D' && buf[0] != b'O' {
            break;
        }
    }
    let name = sniff::tls_sni(&buf).or_else(|| sniff::http_host(&buf));
    (buf, name)
}

pub async fn serve(engine: Arc<Engine>, mut stream: TcpStream, conn: ConnInfo) {
    let dst = match original_dst(&stream) {
        Ok(d) => d,
        Err(e) => return tracing::debug!("transparent: no original destination: {e}"),
    };
    // A connection straight to the listener (not redirected) would loop.
    if Some(dst) == conn.local {
        return;
    }
    let (first, name) = peek_name(&mut stream).await;
    let host = name.unwrap_or_else(|| dst.ip().to_string());
    let io = Rewind::new(stream, Bytes::from(first));
    match engine.plan_tunnel(&conn, &host, dst.port(), None) {
        TunnelPlan::Refuse(_) => {}
        TunnelPlan::Splice => {
            // Splice to the address the client chose, not a fresh lookup.
            if let Ok(up) = upstream::connect_addr(dst, UPSTREAM_TIMEOUT).await {
                splice(io, up).await;
            }
        }
        TunnelPlan::Intercept => engine.intercept(io, conn, host, dst.port()).await,
    }
}
