//! SOCKS4/4a and SOCKS5 front-ends. CONNECT joins the same tunnel path as
//! HTTP CONNECT; SOCKS5 also relays UDP (DNS answered through the policy's
//! DoH filter, QUIC/DoQ dropped so they cannot bypass the pipeline).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::engine::{ConnInfo, Engine, TunnelPlan, splice};
use super::upstream::{self, UPSTREAM_TIMEOUT};
use crate::dns;

const REP_OK: u8 = 0x00;
const REP_FAIL: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_REFUSED: u8 = 0x05;
const REP_CMD_UNSUPPORTED: u8 = 0x07;
const REP_ATYP_UNSUPPORTED: u8 = 0x08;

fn reply(rep: u8, bound: Option<SocketAddr>) -> Vec<u8> {
    let mut v = vec![0x05, rep, 0x00];
    match bound {
        Some(SocketAddr::V6(a)) => {
            v.push(0x04);
            v.extend_from_slice(&a.ip().octets());
            v.extend_from_slice(&a.port().to_be_bytes());
        }
        Some(SocketAddr::V4(a)) => {
            v.push(0x01);
            v.extend_from_slice(&a.ip().octets());
            v.extend_from_slice(&a.port().to_be_bytes());
        }
        None => v.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0]),
    }
    v
}

fn dial_error_rep(e: &std::io::Error) -> u8 {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => REP_REFUSED,
        std::io::ErrorKind::NotFound | std::io::ErrorKind::TimedOut => REP_HOST_UNREACHABLE,
        _ => REP_FAIL,
    }
}

async fn read_addr<R: AsyncRead + Unpin>(r: &mut R, atyp: u8) -> std::io::Result<Option<String>> {
    Ok(Some(match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        0x03 => {
            let len = r.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        _ => return Ok(None),
    }))
}

pub async fn serve_socks5<IO>(engine: Arc<Engine>, mut io: IO, conn: ConnInfo)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let gate = engine.pipeline.auth_gate();
    let need_auth = gate.is_some_and(|g| g.auth_required());
    let _ = async {
        if io.read_u8().await? != 0x05 {
            return Ok::<_, std::io::Error>(());
        }
        let n = io.read_u8().await? as usize;
        let mut methods = vec![0u8; n];
        io.read_exact(&mut methods).await?;
        let want = if need_auth { 0x02 } else { 0x00 };
        if !methods.contains(&want) {
            io.write_all(&[0x05, 0xFF]).await?;
            return Ok(());
        }
        io.write_all(&[0x05, want]).await?;
        if need_auth {
            if io.read_u8().await? != 0x01 {
                return Ok(());
            }
            let ul = io.read_u8().await? as usize;
            let mut u = vec![0u8; ul];
            io.read_exact(&mut u).await?;
            let pl = io.read_u8().await? as usize;
            let mut p = vec![0u8; pl];
            io.read_exact(&mut p).await?;
            let ok = gate.unwrap().authorize_userpass(&String::from_utf8_lossy(&u), &String::from_utf8_lossy(&p), conn.conn_id);
            io.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await?;
            if !ok {
                return Ok(());
            }
        }
        let mut head = [0u8; 4];
        io.read_exact(&mut head).await?;
        if head[0] != 0x05 {
            return Ok(());
        }
        let Some(host) = read_addr(&mut io, head[3]).await? else {
            io.write_all(&reply(REP_ATYP_UNSUPPORTED, None)).await?;
            return Ok(());
        };
        let port = io.read_u16().await?;
        match head[1] {
            0x01 => connect(engine.clone(), io, conn.clone(), host, port).await,
            0x03 => udp_associate(engine.clone(), io, conn.clone()).await,
            _ => {
                io.write_all(&reply(REP_CMD_UNSUPPORTED, None)).await?;
                Ok(())
            }
        }
    }
    .await;
    if let Some(g) = engine.pipeline.auth_gate() {
        g.client_disconnected(conn.conn_id);
    }
}

async fn connect<IO>(engine: Arc<Engine>, mut io: IO, conn: ConnInfo, host: String, port: u16) -> std::io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match engine.plan_tunnel(&conn, &host, port, None).await {
        TunnelPlan::Refuse(_) => io.write_all(&reply(REP_NOT_ALLOWED, None)).await,
        TunnelPlan::Splice => match upstream::connect(&host, port, UPSTREAM_TIMEOUT).await {
            Ok(up) => {
                let local = up.local_addr().ok();
                io.write_all(&reply(REP_OK, local)).await?;
                splice(io, up).await;
                Ok(())
            }
            Err(e) => io.write_all(&reply(dial_error_rep(&e), None)).await,
        },
        TunnelPlan::Intercept => {
            io.write_all(&reply(REP_OK, conn.local)).await?;
            engine.intercept(io, conn, host, port).await;
            Ok(())
        }
    }
}

/// What the relay does with one client datagram.
#[derive(Debug, PartialEq, Eq)]
pub enum UdpVerdict {
    Drop,
    ResolveDns,
    Forward,
}

/// QUIC (443) and DoQ (853) are always dropped; port 53 - and anything that
/// strictly parses as a DNS query - is answered through the DNS filter.
pub fn udp_verdict(dst_port: u16, payload: &[u8]) -> UdpVerdict {
    match dst_port {
        443 | 853 => UdpVerdict::Drop,
        53 => UdpVerdict::ResolveDns,
        _ if dns::looks_like_dns_query(payload) => UdpVerdict::ResolveDns,
        _ => UdpVerdict::Forward,
    }
}

fn parse_udp_header(d: &[u8]) -> Option<(String, u16, usize)> {
    if d.len() < 4 || d[2] != 0 {
        return None; // fragmentation unsupported
    }
    let (host, off) = match d[3] {
        0x01 if d.len() >= 10 => (Ipv4Addr::new(d[4], d[5], d[6], d[7]).to_string(), 8),
        0x04 if d.len() >= 22 => (Ipv6Addr::from(<[u8; 16]>::try_from(&d[4..20]).ok()?).to_string(), 20),
        0x03 if d.len() > 5 => {
            let l = d[4] as usize;
            if d.len() < 5 + l + 2 {
                return None;
            }
            (String::from_utf8_lossy(&d[5..5 + l]).into_owned(), 5 + l)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([d[off], d[off + 1]]);
    Some((host, port, off + 2))
}

fn udp_header(from: SocketAddr) -> Vec<u8> {
    let mut v = vec![0, 0, 0];
    match from {
        SocketAddr::V4(a) => {
            v.push(1);
            v.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            v.push(4);
            v.extend_from_slice(&a.ip().octets());
        }
    }
    v.extend_from_slice(&from.port().to_be_bytes());
    v
}

async fn udp_associate<IO>(engine: Arc<Engine>, mut io: IO, conn: ConnInfo) -> std::io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let bind_ip = conn.local.map(|a| a.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let relay = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
        Ok(s) => Arc::new(s),
        Err(_) => return io.write_all(&reply(REP_FAIL, None)).await,
    };
    io.write_all(&reply(REP_OK, relay.local_addr().ok())).await?;
    let task = tokio::spawn(udp_relay_loop(engine, relay, conn));
    // The association lives as long as the TCP control connection.
    let mut sink = [0u8; 256];
    while let Ok(n) = io.read(&mut sink).await {
        if n == 0 {
            break;
        }
    }
    task.abort();
    Ok(())
}

/// A UDP association closes a destination's upstream socket after this long
/// without replies.
const UDP_IDLE: Duration = Duration::from_secs(120);

/// Upstream sockets of one UDP association, one per destination. Each has a
/// task relaying replies to the client; when it goes idle the task ends and
/// the entry is dropped, so the next datagram opens a fresh socket instead of
/// sending from one nobody reads. Dropping this aborts every reply task.
struct UdpSessions {
    map: HashMap<SocketAddr, Arc<UdpSocket>>,
    closed_tx: tokio::sync::mpsc::UnboundedSender<(SocketAddr, Arc<UdpSocket>)>,
    closed_rx: tokio::sync::mpsc::UnboundedReceiver<(SocketAddr, Arc<UdpSocket>)>,
    tasks: tokio::task::JoinSet<()>,
    idle: Duration,
}

impl UdpSessions {
    fn new(idle: Duration) -> UdpSessions {
        let (closed_tx, closed_rx) = tokio::sync::mpsc::unbounded_channel();
        UdpSessions { map: HashMap::new(), closed_tx, closed_rx, tasks: tokio::task::JoinSet::new(), idle }
    }

    /// The upstream socket for `dst`, opened (with its reply task) on first use.
    async fn socket_for(&mut self, dst: SocketAddr, relay: &Arc<UdpSocket>, client: SocketAddr) -> Option<Arc<UdpSocket>> {
        if let Some(s) = self.map.get(&dst) {
            return Some(s.clone());
        }
        let local: SocketAddr = if dst.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let s = Arc::new(upstream::bind_udp(local).await.ok()?);
        self.map.insert(dst, s.clone());
        let (s2, relay2, closed, idle) = (s.clone(), relay.clone(), self.closed_tx.clone(), self.idle);
        self.tasks.spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok(Ok((n, src))) = tokio::time::timeout(idle, s2.recv_from(&mut b)).await {
                let mut out = udp_header(src);
                out.extend_from_slice(&b[..n]);
                let _ = relay2.send_to(&out, client).await;
            }
            let _ = closed.send((dst, s2));
        });
        Some(s)
    }

    /// Forget a destination whose reply task ended (unless it was replaced).
    fn closed(&mut self, dst: SocketAddr, sock: &Arc<UdpSocket>) {
        if self.map.get(&dst).is_some_and(|s| Arc::ptr_eq(s, sock)) {
            self.map.remove(&dst);
        }
    }
}

async fn udp_relay_loop(engine: Arc<Engine>, relay: Arc<UdpSocket>, conn: ConnInfo) {
    let mut client: Option<SocketAddr> = None;
    let mut sessions = UdpSessions::new(UDP_IDLE);
    // Resolved destination names, so known destinations do not wait for DNS
    // on every datagram.
    let mut resolved: HashMap<String, IpAddr> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, from) = tokio::select! {
            r = relay.recv_from(&mut buf) => match r {
                Ok(v) => v,
                Err(_) => return,
            },
            Some((dst, sock)) = sessions.closed_rx.recv() => {
                sessions.closed(dst, &sock);
                continue;
            }
        };
        // Pin the association to the first sender: otherwise the relay port
        // is an open forwarder for any local process that guesses it.
        match client {
            None => client = Some(from),
            Some(c) if c != from => continue,
            _ => {}
        }
        let Some((host, port, off)) = parse_udp_header(&buf[..n]) else { continue };
        let payload = buf[off..n].to_vec();
        match udp_verdict(port, &payload) {
            UdpVerdict::Drop => continue,
            UdpVerdict::ResolveDns => {
                let engine = engine.clone();
                let relay = relay.clone();
                let client_ip = conn.client_ip.clone();
                sessions.tasks.spawn(async move {
                    let Some(ip) = upstream::resolve(&host).await.ok().and_then(|v| v.into_iter().next()) else { return };
                    let dst = SocketAddr::new(ip, port);
                    if let Some(resp) = dns::resolve_for_client(&engine.rt, &client_ip, &payload, dst).await {
                        let mut out = udp_header(dst);
                        out.extend_from_slice(&resp);
                        let _ = relay.send_to(&out, from).await;
                    }
                });
            }
            UdpVerdict::Forward => {
                let ip = match resolved.get(&host) {
                    Some(ip) => *ip,
                    None => {
                        let Some(ip) = upstream::resolve(&host).await.ok().and_then(|v| v.into_iter().next()) else { continue };
                        if resolved.len() >= 1024 {
                            resolved.clear();
                        }
                        resolved.insert(host, ip);
                        ip
                    }
                };
                let dst = SocketAddr::new(ip, port);
                if let Some(sock) = sessions.socket_for(dst, &relay, from).await {
                    let _ = sock.send_to(&payload, dst).await;
                }
            }
        }
        // Reap finished DNS tasks so the set does not grow.
        while sessions.tasks.try_join_next().is_some() {}
    }
}

/// SOCKS4/4a (CONNECT only; no password channel, so an auth-requiring proxy
/// refuses SOCKS4 clients).
pub async fn serve_socks4<IO>(engine: Arc<Engine>, mut io: IO, conn: ConnInfo)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _ = async {
        let mut head = [0u8; 8];
        io.read_exact(&mut head).await?;
        if head[0] != 0x04 {
            return Ok::<_, std::io::Error>(());
        }
        // user id (NUL-terminated)
        read_cstr(&mut io).await?;
        let port = u16::from_be_bytes([head[2], head[3]]);
        let ip = Ipv4Addr::new(head[4], head[5], head[6], head[7]);
        let host = if head[4..7] == [0, 0, 0] && head[7] != 0 { read_cstr(&mut io).await? } else { ip.to_string() };
        let rej = [0x00, 91, 0, 0, 0, 0, 0, 0];
        let ok = [0x00, 90, 0, 0, 0, 0, 0, 0];
        if head[1] != 0x01 || engine.pipeline.auth_gate().is_some_and(|g| g.auth_required()) {
            return io.write_all(&rej).await;
        }
        match engine.plan_tunnel(&conn, &host, port, None).await {
            TunnelPlan::Refuse(_) => io.write_all(&rej).await,
            TunnelPlan::Splice => match upstream::connect(&host, port, UPSTREAM_TIMEOUT).await {
                Ok(up) => {
                    io.write_all(&ok).await?;
                    splice(io, up).await;
                    Ok(())
                }
                Err(_) => io.write_all(&rej).await,
            },
            TunnelPlan::Intercept => {
                io.write_all(&ok).await?;
                engine.intercept(io, conn, host, port).await;
                Ok(())
            }
        }
    }
    .await;
}

async fn read_cstr<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<String> {
    let mut v = vec![];
    loop {
        let b = r.read_u8().await?;
        if b == 0 {
            break;
        }
        v.push(b);
        if v.len() > 255 {
            return Err(std::io::Error::other("SOCKS4 string too long"));
        }
    }
    Ok(String::from_utf8_lossy(&v).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        assert_eq!(udp_verdict(443, b"x"), UdpVerdict::Drop);
        assert_eq!(udp_verdict(853, b"x"), UdpVerdict::Drop);
        assert_eq!(udp_verdict(53, b"x"), UdpVerdict::ResolveDns);
        assert_eq!(udp_verdict(5353, b"not dns"), UdpVerdict::Forward);
        let (h, p, off) = parse_udp_header(&[0, 0, 0, 3, 3, b'a', b'.', b'b', 0, 53, 9]).unwrap();
        assert_eq!((h.as_str(), p, off), ("a.b", 53, 10));
        assert!(parse_udp_header(&[0, 0, 1, 1, 0, 0, 0, 0, 0, 0]).is_none(), "fragments rejected");
    }

    #[tokio::test]
    async fn idle_udp_session_is_reopened() {
        // QA: an idle reply task used to exit while its entry stayed, so later
        // replies from that destination were never relayed.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], from).await;
            }
        });
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut sessions = UdpSessions::new(Duration::from_millis(100));
        let roundtrip = async |sessions: &mut UdpSessions, msg: &[u8]| {
            let s = sessions.socket_for(dst, &relay, client.local_addr().unwrap()).await.unwrap();
            s.send_to(msg, dst).await.unwrap();
            let mut b = [0u8; 128];
            let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut b)).await.expect("reply relayed").unwrap();
            assert!(b[..n].ends_with(msg));
        };
        roundtrip(&mut sessions, b"one").await;
        let (d, sock) = tokio::time::timeout(Duration::from_secs(2), sessions.closed_rx.recv()).await.unwrap().unwrap();
        sessions.closed(d, &sock);
        assert!(sessions.map.is_empty(), "idle session forgotten");
        roundtrip(&mut sessions, b"two").await;
    }
}
