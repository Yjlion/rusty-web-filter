//! Every outbound connection the engine makes goes through here, so that in
//! TUN-capture mode each socket carries the egress fwmark that exempts it
//! from capture - including DNS, which uses a resolver built on the same
//! socket factory (no global resolver bypass to work around).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, TokioHandle, TokioTime};
use http::Uri;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);

/// fwmark stamped on engine sockets while TUN capture runs (0 = off).
static EGRESS_MARK: AtomicU32 = AtomicU32::new(0);

pub fn set_egress_mark(mark: u32) {
    EGRESS_MARK.store(mark, Ordering::SeqCst);
}

pub fn egress_mark() -> u32 {
    EGRESS_MARK.load(Ordering::Relaxed)
}

fn apply_mark(sock: socket2::SockRef<'_>) {
    let mark = egress_mark();
    if mark == 0 {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = sock.set_mark(mark) {
        tracing::warn!("upstream: could not mark socket: {e}");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = sock;
}

fn new_tcp_socket(addr: &SocketAddr) -> io::Result<TcpSocket> {
    let s = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    apply_mark(socket2::SockRef::from(&s));
    s.set_nodelay(true)?;
    Ok(s)
}

/// A marked UDP socket bound to `local`.
pub async fn bind_udp(local: SocketAddr) -> io::Result<UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(local), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    apply_mark(socket2::SockRef::from(&s));
    s.set_nonblocking(true)?;
    s.bind(&local.into())?;
    UdpSocket::from_std(s.into())
}

/// Connect to one address with the egress mark and a timeout.
pub async fn connect_addr(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let s = new_tcp_socket(&addr)?;
    match tokio::time::timeout(timeout, s.connect(addr)).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr}: timed out"))),
    }
}

// ------------------------------------------------------------------ DNS

#[derive(Clone, Default)]
pub struct MarkedRuntime(TokioHandle);

impl RuntimeProvider for MarkedRuntime {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.0.clone()
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        bind: Option<SocketAddr>,
        wait: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        Box::pin(async move {
            let s = new_tcp_socket(&server)?;
            if let Some(b) = bind {
                s.bind(b)?;
            }
            match tokio::time::timeout(wait.unwrap_or(Duration::from_secs(5)), s.connect(server)).await {
                Ok(r) => r.map(AsyncIoTokioAsStd),
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out")),
            }
        })
    }

    fn bind_udp(&self, local: SocketAddr, _server: SocketAddr) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        Box::pin(bind_udp(local))
    }
}

pub type DnsResolver = Resolver<MarkedRuntime>;

/// The process resolver: system configuration, falling back to public
/// resolvers when none can be read (containers, Android).
pub fn resolver() -> &'static DnsResolver {
    static R: OnceLock<DnsResolver> = OnceLock::new();
    R.get_or_init(|| match Resolver::builder(MarkedRuntime::default()) {
        Ok(b) => b.build().expect("resolver"),
        Err(e) => {
            tracing::warn!("dns: system configuration unreadable ({e}); using Cloudflare");
            Resolver::builder_with_config(
                hickory_resolver::config::ResolverConfig::udp_and_tcp(&hickory_resolver::config::CLOUDFLARE),
                MarkedRuntime::default(),
            )
            .build()
            .expect("resolver")
        }
    })
}

/// Resolve `host` (an IP literal short-circuits).
pub async fn resolve(host: &str) -> io::Result<Vec<IpAddr>> {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let lookup = resolver().lookup_ip(h).await.map_err(|e| io::Error::other(format!("dns lookup {h}: {e}")))?;
    let mut ips: Vec<IpAddr> = lookup.iter().collect();
    // Prefer IPv4 first, then v6: the common working path on dual-stack LANs.
    ips.sort_by_key(|ip| ip.is_ipv6());
    if ips.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("dns lookup {h}: no addresses")));
    }
    Ok(ips)
}

/// Resolve and connect, trying each address in turn.
pub async fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let ips = resolve(host).await?;
    let mut last = None;
    for ip in ips.into_iter().take(4) {
        match connect_addr(SocketAddr::new(ip, port), timeout).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no addresses")))
}

// ------------------------------------------------------------------ TLS

static EXTRA_ROOTS: LazyLock<parking_lot::RwLock<Vec<rustls_pki_types::CertificateDer<'static>>>> =
    LazyLock::new(Default::default);

fn base_roots() -> Arc<rustls::RootCertStore> {
    static R: LazyLock<Arc<rustls::RootCertStore>> = LazyLock::new(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Also trust the OS store, so enterprise roots keep working.
        let native = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(native.certs);
        tracing::debug!("tls: {} roots ({added} from the OS store)", roots.len());
        Arc::new(roots)
    });
    R.clone()
}

fn build_verifier() -> Arc<rustls::client::WebPkiServerVerifier> {
    let extra = EXTRA_ROOTS.read().clone();
    let roots = if extra.is_empty() {
        base_roots()
    } else {
        let mut r = (*base_roots()).clone();
        r.add_parsable_certificates(extra);
        Arc::new(r)
    };
    rustls::client::WebPkiServerVerifier::builder_with_provider(roots, crate::certs::crypto_provider()).build().expect("verifier")
}

static VERIFIER: LazyLock<arc_swap::ArcSwap<rustls::client::WebPkiServerVerifier>> =
    LazyLock::new(|| arc_swap::ArcSwap::new(build_verifier()));

/// Additionally trust `der` for upstream origins (tests, private CAs). Takes
/// effect for every client, including already-pooled ones.
pub fn add_trusted_root(der: rustls_pki_types::CertificateDer<'static>) {
    EXTRA_ROOTS.write().push(der);
    VERIFIER.store(build_verifier());
}

/// Web PKI verification against a root set that can grow at runtime.
#[derive(Debug)]
struct DynamicVerifier;

impl rustls::client::danger::ServerCertVerifier for DynamicVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &rustls_pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        VERIFIER.load().verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        VERIFIER.load().verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        VERIFIER.load().verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        VERIFIER.load().supported_verify_schemes()
    }
}

/// Client TLS config for upstream origins. `alpn` empty = no ALPN.
pub fn client_tls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut c = rustls::ClientConfig::builder_with_provider(crate::certs::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DynamicVerifier))
        .with_no_client_auth();
    c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(c)
}

/// Connect + TLS handshake to an origin (WebSocket and raw TLS relays).
pub async fn connect_tls(host: &str, port: u16, alpn: &[&[u8]]) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = connect(host, port, UPSTREAM_TIMEOUT).await?;
    let name = rustls_pki_types::ServerName::try_from(host.trim_start_matches('[').trim_end_matches(']').to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn = tokio_rustls::TlsConnector::from(client_tls_config(alpn));
    tokio::time::timeout(UPSTREAM_TIMEOUT, conn.connect(name, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
}

// ------------------------------------------------------------------ hyper connector

/// `tower::Service<Uri>` producing marked TCP connections for hyper-util.
#[derive(Clone, Default)]
pub struct UpstreamConnector;

impl tower_service::Service<Uri> for UpstreamConnector {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing host"))?.to_string();
            let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
            Ok(TokioIo::new(connect(&host, port, UPSTREAM_TIMEOUT).await?))
        })
    }
}

pub type HttpsConnector = hyper_rustls::HttpsConnector<UpstreamConnector>;

pub fn https_connector() -> HttpsConnector {
    let tls = (*client_tls_config(&[])).clone();
    hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_all_versions()
        .wrap_connector(UpstreamConnector)
}

pub type SharedClient = hyper_util::client::legacy::Client<HttpsConnector, crate::proxy::body::HttpBody>;

/// Largest HTTP/2 header block accepted, upstream and from clients.
pub const MAX_HEADER_LIST_SIZE: u32 = 256 * 1024;

/// The process-wide pooled upstream client (h2 + HTTP/1.1).
pub fn http_client() -> &'static SharedClient {
    static C: OnceLock<SharedClient> = OnceLock::new();
    C.get_or_init(|| {
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(16)
            // hyper's h2 default (16 KiB) rejects real sites' response
            // headers (large CSP/cookie sets) with a 502.
            .http2_max_header_list_size(MAX_HEADER_LIST_SIZE)
            .build(https_connector())
    })
}

/// Simple GET/POST helper on the shared client (downloads, DoH, ...).
pub async fn fetch(
    method: http::Method,
    url: &str,
    headers: &[(&str, &str)],
    body: bytes::Bytes,
    timeout: Duration,
    limit: usize,
) -> io::Result<(http::StatusCode, http::HeaderMap, bytes::Bytes)> {
    use crate::proxy::body::{Body, Collected, box_incoming, collect_limited};
    let uri: Uri = url.parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?;
    let mut req = http::Request::new(if body.is_empty() { Body::Empty } else { Body::Full(body) }.into_http());
    *req.method_mut() = method;
    *req.uri_mut() = uri;
    req.headers_mut()
        .insert(http::header::USER_AGENT, http::HeaderValue::from_static(concat!("webfilter/", env!("CARGO_PKG_VERSION"))));
    for (k, v) in headers {
        if let (Ok(k), Ok(v)) = (http::HeaderName::from_bytes(k.as_bytes()), http::HeaderValue::from_str(v)) {
            req.headers_mut().insert(k, v);
        }
    }
    let fut = async {
        let resp = http_client().request(req).await.map_err(io::Error::other)?;
        let (parts, b) = resp.into_parts();
        let raw = match collect_limited(box_incoming(b), limit).await.map_err(io::Error::other)? {
            Collected::Complete(b) => b,
            Collected::TooLarge(_) => return Err(io::Error::other(format!("response larger than {limit} bytes"))),
        };
        let enc = parts.headers.get(http::header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("");
        let data = if enc.is_empty() {
            raw
        } else {
            crate::proxy::body::decode(&raw, enc, limit)
                .map(bytes::Bytes::from)
                .ok_or_else(|| io::Error::other("undecodable body"))?
        };
        Ok((parts.status, parts.headers, data))
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request timed out"))?
}
