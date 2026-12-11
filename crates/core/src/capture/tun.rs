//! In-process TUN capture: a tun-rs device feeds a userspace TCP/IP stack
//! (ipstack); every TCP flow joins the same tunnel path as the proxy
//! listeners, and UDP follows the SOCKS5 relay rules (DNS through the policy
//! filter, QUIC/DoQ dropped). No external tun2socks, no SOCKS hop.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use crate::proxy::engine::{ConnInfo, Engine};
use crate::proxy::socks::{UdpVerdict, udp_verdict};

/// Client address reported for captured local traffic (policies match the
/// host itself as loopback, as they did with the SOCKS-based capture).
pub const LOCAL_CLIENT: &str = "127.0.0.1";
const MTU: u16 = 1500;

/// Packet-preserving AsyncRead/AsyncWrite over a TUN device.
struct PacketIo {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    pending: Option<(Vec<u8>, usize)>,
}

impl AsyncRead for PacketIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pending.is_none() {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(p)) => self.pending = Some((p, 0)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let (p, off) = self.pending.as_mut().unwrap();
        let n = (p.len() - *off).min(buf.remaining());
        buf.put_slice(&p[*off..*off + n]);
        *off += n;
        if *off >= p.len() {
            self.pending = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PacketIo {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let _ = self.tx.send(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct TunSettings {
    pub name: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub ipv6: bool,
}

pub const TUN_V6: Ipv6Addr = Ipv6Addr::new(0xfd77, 0x7766, 0, 0, 0, 0, 0, 1);

pub fn netmask_prefix(mask: &str) -> u8 {
    mask.parse::<Ipv4Addr>().map(|m| u32::from(m).count_ones() as u8).unwrap_or(15)
}

/// Create the device and start the stack; returns the device name and the
/// task driving it.
pub fn start(engine: Arc<Engine>, s: &TunSettings) -> Result<(String, tokio::task::JoinHandle<()>), String> {
    let mut b = tun_rs::DeviceBuilder::new().name(&s.name).mtu(MTU).ipv4(s.address, s.prefix, None);
    if s.ipv6 {
        b = b.ipv6(TUN_V6, 64u8);
    }
    let dev = Arc::new(b.build_async().map_err(|e| format!("create TUN device {}: {e}", s.name))?);
    let name = dev.name().unwrap_or_else(|_| s.name.clone());
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let own_net = (s.address, s.prefix);
    let task = tokio::spawn(async move {
        let d1 = dev.clone();
        // Aborted with this task (stop_tun aborts it): they hold the device,
        // which must close so the adapter goes away.
        let mut io = AbortOnDrop(Vec::new());
        io.0.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = d1.recv(&mut buf).await {
                if in_tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        }));
        let d2 = dev.clone();
        io.0.push(tokio::spawn(async move {
            while let Some(p) = out_rx.recv().await {
                let _ = d2.send(&p).await;
            }
        }));
        drop(dev);
        let mut cfg = ipstack::IpStackConfig::default();
        cfg.mtu_unchecked(MTU);
        let mut stack = ipstack::IpStack::new(cfg, PacketIo { rx: in_rx, tx: out_tx, pending: None });
        while let Ok(s) = stack.accept().await {
            let engine = engine.clone();
            match s {
                ipstack::IpStackStream::Tcp(tcp) => {
                    let dst = tcp.peer_addr();
                    let conn = ConnInfo {
                        client_ip: LOCAL_CLIENT.into(),
                        local: None,
                        conn_id: engine.next_conn_id(),
                        mode: "tun",
                        auth_lease: None,
                    };
                    crate::metrics::connection("tun");
                    tokio::spawn(async move {
                        let _a = crate::metrics::ActiveConn::new();
                        crate::proxy::redirected::serve_redirected(engine, tcp, conn, dst).await
                    });
                }
                ipstack::IpStackStream::Udp(udp) => {
                    tokio::spawn(serve_udp(engine, udp, own_net));
                }
                _ => {}
            }
        }
        drop(io);
    });
    Ok((name, task))
}

struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

/// A DNS query to an address inside the TUN's own subnet (the adapter's
/// DNS server on Windows) has no real server behind it: send it to the
/// system's nameservers instead, in turn.
fn dns_targets(dst: SocketAddr, own_net: (Ipv4Addr, u8)) -> Vec<SocketAddr> {
    let inside = match dst.ip() {
        IpAddr::V4(ip) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(own_net.1.min(32))).unwrap_or(0);
            u32::from(ip) & mask == u32::from(own_net.0) & mask
        }
        IpAddr::V6(ip) => ip.segments()[..4] == TUN_V6.segments()[..4],
    };
    if inside {
        let mut v = crate::proxy::upstream::system_nameservers();
        v.truncate(3);
        v
    } else {
        vec![dst]
    }
}

async fn serve_udp(engine: Arc<Engine>, mut udp: ipstack::IpStackUdpStream, own_net: (Ipv4Addr, u8)) {
    let dst = udp.peer_addr();
    let mut buf = vec![0u8; 65535];
    let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_secs(30), udp.read(&mut buf)).await else { return };
    let first = buf[..n].to_vec();
    match udp_verdict(dst.port(), &first) {
        UdpVerdict::Drop => {}
        UdpVerdict::ResolveDns => {
            let servers = dns_targets(dst, own_net);
            let mut q = first;
            loop {
                let mut answer = None;
                for server in &servers {
                    answer = crate::dns::resolve_for_client(&engine.rt, LOCAL_CLIENT, &q, *server).await;
                    if answer.is_some() {
                        break;
                    }
                    tracing::debug!("tun: no DNS answer from {server} (asked {dst})");
                }
                if let Some(r) = answer
                    && udp.write_all(&r).await.is_err()
                {
                    return;
                }
                match tokio::time::timeout(std::time::Duration::from_secs(30), udp.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => q = buf[..n].to_vec(),
                    _ => return,
                }
            }
        }
        UdpVerdict::Forward => {
            let local: SocketAddr = if dst.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let Ok(sock) = crate::proxy::upstream::bind_udp(local).await else { return };
            if sock.connect(dst).await.is_err() || sock.send(&first).await.is_err() {
                return;
            }
            let mut rbuf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    r = udp.read(&mut buf) => match r {
                        Ok(n) if n > 0 => { let _ = sock.send(&buf[..n]).await; }
                        _ => return,
                    },
                    r = tokio::time::timeout(std::time::Duration::from_secs(120), sock.recv(&mut rbuf)) => match r {
                        Ok(Ok(n)) => { if udp.write_all(&rbuf[..n]).await.is_err() { return; } }
                        _ => return,
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_to_the_tun_subnet_goes_to_a_real_server() {
        let net = (Ipv4Addr::new(198, 18, 0, 1), 15);
        let real: SocketAddr = "10.0.2.3:53".parse().unwrap();
        assert_eq!(dns_targets(real, net), vec![real]);
        let other: SocketAddr = "198.20.0.2:53".parse().unwrap();
        assert_eq!(dns_targets(other, net), vec![other]);
        for own in ["198.18.0.2:53", "198.19.255.1:53", "[fd77:7766::2]:53"] {
            let t = dns_targets(own.parse().unwrap(), net);
            assert!(!t.is_empty() && t.len() <= 3);
            assert!(t.iter().all(|a| a.to_string() != own && a.port() == 53));
        }
    }
}
