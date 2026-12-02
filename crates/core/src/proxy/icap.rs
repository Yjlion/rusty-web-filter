//! ICAP (RFC 3507) front-end bridging Squid into the addon pipeline.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use super::engine::{ConnInfo, Engine};

pub async fn serve<IO>(_engine: Arc<Engine>, _io: IO, _conn: ConnInfo)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
}
