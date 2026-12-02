//! Connections whose destination was captured rather than requested
//! (transparent REDIRECT, TUN): sniff a hostname without consuming it, then
//! join the ordinary tunnel path. Nothing is ever written back as a "ready"
//! signal: the client believes it already has an end-to-end connection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use super::engine::{ConnInfo, Engine, TunnelPlan, splice};
use super::rewind::Rewind;
use super::sniff;
use super::upstream::{self, UPSTREAM_TIMEOUT};

/// Read enough of the stream to sniff a hostname (bounded in size and time).
pub async fn peek_name<R: AsyncRead + Unpin>(r: &mut R) -> (Vec<u8>, Option<String>) {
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
        if buf.windows(4).any(|w| w == b"\r\n\r\n")
            || buf.len() >= 8192
            || buf[0] != b'G' && buf[0] != b'P' && buf[0] != b'H' && buf[0] != b'D' && buf[0] != b'O'
        {
            break;
        }
    }
    let name = sniff::tls_sni(&buf).or_else(|| sniff::http_host(&buf));
    (buf, name)
}

/// Serve a captured connection to `dst`. Unparseable input falls back to
/// the address (guessing a name would misroute policy).
pub async fn serve_redirected<IO>(engine: Arc<Engine>, mut io: IO, conn: ConnInfo, dst: SocketAddr)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (first, name) = peek_name(&mut io).await;
    let host = name.unwrap_or_else(|| dst.ip().to_string());
    let io = Rewind::new(io, Bytes::from(first));
    match engine.plan_tunnel(&conn, &host, dst.port(), None).await {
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
