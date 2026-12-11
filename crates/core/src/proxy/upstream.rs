//! Every outbound connection the engine makes goes through here, so that
//! while capture runs each socket is exempt from it - including DNS, which
//! uses a resolver built on the same socket factory (no global resolver
//! bypass to work around). On Linux sockets carry the egress fwmark; on
//! Windows they are pinned to the physical interface (`IP_UNICAST_IF`), and
//! with the WinDivert backend their local ports are recorded so the packet
//! loop can tell them from the host's own connections.
//!
//! With an upstream (parent) proxy configured, origin connections are
//! tunnelled through it with CONNECT and plain-HTTP requests are sent to it
//! in absolute form; loopback destinations stay direct.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, TokioHandle, TokioTime};
use http::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

/// Windows: interface indexes (IPv4, IPv6) engine sockets are pinned to
/// while TUN capture runs (0 = not pinned).
static EGRESS_IF_V4: AtomicU32 = AtomicU32::new(0);
static EGRESS_IF_V6: AtomicU32 = AtomicU32::new(0);

/// Pin engine sockets to these interfaces (Windows; 0 unpins), so they leave
/// by the physical interface instead of looping into the TUN.
pub fn set_egress_interface(v4: u32, v6: u32) {
    EGRESS_IF_V4.store(v4, Ordering::SeqCst);
    EGRESS_IF_V6.store(v6, Ordering::SeqCst);
}

pub fn egress_interface() -> (u32, u32) {
    (EGRESS_IF_V4.load(Ordering::Relaxed), EGRESS_IF_V6.load(Ordering::Relaxed))
}

/// Exempt a new engine socket of family `v6` from capture.
fn apply_egress(sock: socket2::SockRef<'_>, v6: bool) {
    let mark = egress_mark();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if mark != 0
        && let Err(e) = sock.set_mark(mark)
    {
        tracing::warn!("upstream: could not mark socket: {e}");
    }
    #[cfg(windows)]
    {
        let (i4, i6) = egress_interface();
        let idx = if v6 { i6 } else { i4 };
        if idx != 0
            && let Err(e) = set_unicast_if(&sock, v6, idx)
        {
            tracing::warn!("upstream: could not pin socket to interface {idx}: {e}");
        }
    }
    let _ = (sock, v6, mark);
}

/// `IP_UNICAST_IF` (index in network byte order) / `IPV6_UNICAST_IF` (host
/// order): the socket leaves by `idx` whatever the routing table says.
#[cfg(windows)]
fn set_unicast_if(sock: &socket2::SockRef<'_>, v6: bool, idx: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock as ws;
    let (level, opt, val) =
        if v6 { (ws::IPPROTO_IPV6, ws::IPV6_UNICAST_IF, idx) } else { (ws::IPPROTO_IP, ws::IP_UNICAST_IF, idx.to_be()) };
    let rc = unsafe {
        ws::setsockopt(
            sock.as_raw_socket() as ws::SOCKET,
            level,
            opt,
            &val as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// ------------------------------------------------------------------ own ports

/// Whether the engine records the local ports of its outgoing TCP
/// connections (the WinDivert backend sees every host connection to the
/// intercepted ports, its own included, and must let those pass).
static TRACK_OWN_PORTS: AtomicBool = AtomicBool::new(false);
static OWN_PORTS: LazyLock<parking_lot::Mutex<std::collections::HashSet<u16>>> = LazyLock::new(Default::default);

/// Turn own-port tracking on or off (off forgets every recorded port).
pub fn track_own_ports(on: bool) {
    TRACK_OWN_PORTS.store(on, Ordering::SeqCst);
    if !on {
        OWN_PORTS.lock().clear();
    }
}

/// Whether `port` is the local port of an engine connection still being
/// established (its SYN, and any retransmission, must not be captured).
pub fn is_own_port(port: u16) -> bool {
    TRACK_OWN_PORTS.load(Ordering::Relaxed) && OWN_PORTS.lock().contains(&port)
}

/// Keeps a local port recorded until the connection attempt ends: after
/// the handshake no packet can start a captured flow.
struct OwnPort(u16);

impl Drop for OwnPort {
    fn drop(&mut self) {
        OWN_PORTS.lock().remove(&self.0);
    }
}

/// When tracking, bind `s` (to `bind` or an ephemeral port) before the
/// connect so its local port is known before the first SYN leaves.
fn reserve_own_port(s: &TcpSocket, server: &SocketAddr, bind: Option<SocketAddr>) -> io::Result<Option<OwnPort>> {
    if !TRACK_OWN_PORTS.load(Ordering::Relaxed) {
        if let Some(b) = bind {
            s.bind(b)?;
        }
        return Ok(None);
    }
    let any: IpAddr =
        if server.is_ipv4() { std::net::Ipv4Addr::UNSPECIFIED.into() } else { std::net::Ipv6Addr::UNSPECIFIED.into() };
    s.bind(bind.unwrap_or(SocketAddr::new(any, 0)))?;
    let port = s.local_addr()?.port();
    OWN_PORTS.lock().insert(port);
    Ok(Some(OwnPort(port)))
}

fn new_tcp_socket(addr: &SocketAddr) -> io::Result<TcpSocket> {
    let s = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    apply_egress(socket2::SockRef::from(&s), addr.is_ipv6());
    s.set_nodelay(true)?;
    Ok(s)
}

/// An exempt UDP socket bound to `local`.
pub async fn bind_udp(local: SocketAddr) -> io::Result<UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(local), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    apply_egress(socket2::SockRef::from(&s), local.is_ipv6());
    s.set_nonblocking(true)?;
    s.bind(&local.into())?;
    UdpSocket::from_std(s.into())
}

/// Connect an exempt socket to `addr` within `timeout`.
async fn connect_exempt(addr: SocketAddr, bind: Option<SocketAddr>, timeout: Duration) -> io::Result<TcpStream> {
    let s = new_tcp_socket(&addr)?;
    let _own = reserve_own_port(&s, &addr, bind)?;
    match tokio::time::timeout(timeout, s.connect(addr)).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr}: timed out"))),
    }
}

/// Connect to one address, exempt from capture, with a timeout.
pub async fn connect_addr(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    connect_exempt(addr, None, timeout).await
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
        Box::pin(async move { connect_exempt(server, bind, wait.unwrap_or(Duration::from_secs(5))).await.map(AsyncIoTokioAsStd) })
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
    R.get_or_init(|| match hickory_resolver::system_conf::read_system_conf() {
        Ok((config, opts)) => {
            let _ = SYSTEM_DNS.set(config.name_servers().iter().map(|n| n.ip).collect());
            let mut b = Resolver::builder_with_config(config, MarkedRuntime::default());
            *b.options_mut() = opts;
            b.build().expect("resolver")
        }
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

static SYSTEM_DNS: OnceLock<Vec<IpAddr>> = OnceLock::new();

/// Where plain DNS goes when a client asked a server that does not exist
/// (the TUN adapter's own DNS address on Windows), in the order to try:
/// the system's servers as the process resolver read them, IPv4 first,
/// else Cloudflare.
pub fn system_nameservers() -> Vec<SocketAddr> {
    let _ = resolver();
    usable_nameservers(SYSTEM_DNS.get().map(Vec::as_slice).unwrap_or_default())
}

/// Windows lists `fec0:0:0:ffff::1`-`3` (withdrawn site-local defaults) as
/// the DNS servers of an adapter without any, such as a new TUN adapter:
/// nothing answers there.
fn usable_nameservers(ips: &[IpAddr]) -> Vec<SocketAddr> {
    let usable = |ip: &IpAddr| match ip {
        IpAddr::V4(a) => !a.is_unspecified(),
        IpAddr::V6(a) => !a.is_unspecified() && (a.segments()[0] & 0xffc0) != 0xfec0,
    };
    let mut out: Vec<SocketAddr> = vec![];
    for ip in ips.iter().filter(|ip| ip.is_ipv4()).chain(ips.iter().filter(|ip| ip.is_ipv6())) {
        let a = SocketAddr::new(*ip, 53);
        if usable(ip) && !out.contains(&a) {
            out.push(a);
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53));
    }
    out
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

// ------------------------------------------------------------------ upstream proxy

/// The configured upstream (parent) HTTP proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentProxy {
    pub host: String,
    pub port: u16,
    /// `Proxy-Authorization` value, when credentials are configured.
    pub authorization: Option<String>,
}

/// Parse the `upstream_proxy` / `upstream_auth` settings: `host:port` or
/// `http://[user:pass@]host[:port]`, credentials `user:pass` (the separate
/// field wins). Empty = no upstream proxy.
pub fn parse_parent_proxy(url: &str, auth: &str) -> Result<Option<ParentProxy>, String> {
    use base64::Engine as _;
    let url = url.trim();
    if url.is_empty() {
        return Ok(None);
    }
    let full = if url.contains("://") { url.to_string() } else { format!("http://{url}") };
    let u = url::Url::parse(&full).map_err(|e| format!("upstream proxy {url:?}: {e}"))?;
    if u.scheme() != "http" {
        return Err(format!("upstream proxy {url:?}: only http:// proxies are supported"));
    }
    let host = u.host_str().filter(|h| !h.is_empty()).ok_or_else(|| format!("upstream proxy {url:?}: missing host"))?;
    let creds = match auth.trim() {
        "" if !u.username().is_empty() => {
            Some(format!("{}:{}", percent_decode(u.username()), percent_decode(u.password().unwrap_or(""))))
        }
        "" => None,
        a => Some(a.to_string()),
    };
    Ok(Some(ParentProxy {
        host: host.trim_start_matches('[').trim_end_matches(']').to_string(),
        port: u.port_or_known_default().unwrap_or(80),
        authorization: creds.map(|c| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(c))),
    }))
}

/// `%XX` escapes in URL user info.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), b.get(i + 2).and_then(|c| hex(*c)))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

static PARENT: LazyLock<arc_swap::ArcSwapOption<ParentProxy>> = LazyLock::new(Default::default);

/// Route origin connections through `p` (None = direct). Process-wide, like
/// the egress mark; pooled connections made before the change are reused
/// until they idle out.
pub fn set_parent_proxy(p: Option<ParentProxy>) {
    if PARENT.load().as_deref() != p.as_ref() {
        match &p {
            Some(p) => tracing::info!("upstream: forwarding through http://{}:{}", p.host, p.port),
            None if PARENT.load().is_some() => tracing::info!("upstream: connecting directly"),
            None => {}
        }
        PARENT.store(p.map(Arc::new));
        CLIENT.store(Arc::new(build_client()));
    }
}

/// The parent proxy to use for `host`, if any (loopback stays direct).
fn parent_for(host: &str) -> Option<Arc<ParentProxy>> {
    let p = PARENT.load_full()?;
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let local = h.eq_ignore_ascii_case("localhost") || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    (!local).then_some(p)
}

/// `Proxy-Authorization` to add to a plain-HTTP request for `uri` that goes
/// to the parent proxy in absolute form.
pub fn parent_authorization(uri: &Uri) -> Option<http::HeaderValue> {
    if uri.scheme_str() != Some("http") {
        return None;
    }
    let p = parent_for(uri.host()?)?;
    http::HeaderValue::from_str(p.authorization.as_deref()?).ok()
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// Open a CONNECT tunnel to `host:port` through `p`.
async fn tunnel(p: &ParentProxy, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let mut s = connect_direct(&p.host, p.port, timeout).await?;
    let target = authority(host, port);
    let mut head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(a) = &p.authorization {
        head.push_str(&format!("Proxy-Authorization: {a}\r\n"));
    }
    head.push_str("\r\n");
    let handshake = async {
        s.write_all(head.as_bytes()).await?;
        // Byte by byte: nothing after the blank line may be consumed here.
        let mut resp = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            if resp.len() > 16 * 1024 || s.read(&mut b).await? == 0 {
                return Err(io::Error::other(format!("upstream proxy closed during CONNECT {target}")));
            }
            resp.push(b[0]);
        }
        let line = String::from_utf8_lossy(&resp[..resp.iter().position(|&c| c == b'\r').unwrap_or(0)]).into_owned();
        match line.split_whitespace().nth(1).and_then(|c| c.parse::<u16>().ok()) {
            Some(200..=299) => Ok(()),
            _ => Err(io::Error::other(format!("upstream proxy refused CONNECT {target}: {line}"))),
        }
    };
    match tokio::time::timeout(timeout, handshake).await {
        Ok(Ok(())) => Ok(s),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("CONNECT {target} via upstream proxy: timed out"))),
    }
}

/// Connect to an origin: through the upstream proxy when one is set.
pub async fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    match parent_for(host) {
        Some(p) => tunnel(&p, host, port, timeout).await,
        None => connect_direct(host, port, timeout).await,
    }
}

/// Resolve and connect, trying each address in turn.
async fn connect_direct(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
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

/// Client TLS config for upstream origins. `alpn` empty = no ALPN. Shared
/// per ALPN list so its session cache lets reconnects resume; the verifier
/// reads the current trust settings on every handshake.
pub fn client_tls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    static CONFIGS: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<Vec<Vec<u8>>, Arc<rustls::ClientConfig>>>> =
        std::sync::LazyLock::new(Default::default);
    let key: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
    CONFIGS.lock().entry(key).or_insert_with(|| new_client_tls_config(alpn)).clone()
}

fn new_client_tls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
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

/// A connection from [`UpstreamConnector`]: plain-HTTP connections to the
/// parent proxy are flagged so hyper sends absolute-form requests.
pub struct UpstreamIo {
    io: TokioIo<TcpStream>,
    proxied: bool,
}

impl Connection for UpstreamIo {
    fn connected(&self) -> Connected {
        self.io.connected().proxy(self.proxied)
    }
}

impl hyper::rt::Read for UpstreamIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: hyper::rt::ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for UpstreamIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }
}

/// `tower::Service<Uri>` producing marked TCP connections for hyper-util.
#[derive(Clone, Default)]
pub struct UpstreamConnector;

impl tower_service::Service<Uri> for UpstreamConnector {
    type Response = UpstreamIo;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing host"))?.to_string();
            let https = uri.scheme_str() == Some("https");
            let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
            // Plain HTTP goes to the parent as absolute-form requests (no
            // CONNECT, which proxies often allow to port 443 only).
            if !https && let Some(p) = parent_for(&host) {
                let io = TokioIo::new(connect_direct(&p.host, p.port, UPSTREAM_TIMEOUT).await?);
                return Ok(UpstreamIo { io, proxied: true });
            }
            Ok(UpstreamIo { io: TokioIo::new(connect(&host, port, UPSTREAM_TIMEOUT).await?), proxied: false })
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

fn build_client() -> SharedClient {
    hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(16)
        // hyper's h2 default (16 KiB) rejects real sites' response
        // headers (large CSP/cookie sets) with a 502.
        .http2_max_header_list_size(MAX_HEADER_LIST_SIZE)
        .build(https_connector())
}

static CLIENT: LazyLock<arc_swap::ArcSwap<SharedClient>> = LazyLock::new(|| arc_swap::ArcSwap::from_pointee(build_client()));

/// The process-wide pooled upstream client (h2 + HTTP/1.1). Replaced (with
/// an empty pool) when the upstream proxy changes, so kept-alive
/// connections cannot keep the old route: fetch it per request.
pub fn http_client() -> SharedClient {
    (**CLIENT.load()).clone()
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
    if let Some(a) = parent_authorization(req.uri()) {
        req.headers_mut().insert(http::header::PROXY_AUTHORIZATION, a);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// With own-port tracking on, sockets are bound before connecting and
    /// their port is recorded only while the connection is being made.
    #[tokio::test]
    async fn own_ports_while_connecting() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { while l.accept().await.is_ok() {} });
        track_own_ports(true);
        let s = TcpSocket::new_v4().unwrap();
        let guard = reserve_own_port(&s, &addr, None).unwrap().expect("tracking is on");
        let port = s.local_addr().unwrap().port();
        assert_eq!(guard.0, port);
        assert!(is_own_port(port), "recorded before the SYN leaves");
        let stream = s.connect(addr).await.unwrap();
        drop(guard);
        assert!(!is_own_port(port), "forgotten once connected");
        assert_eq!(stream.local_addr().unwrap().port(), port);
        // The full path connects too.
        connect_addr(addr, Duration::from_secs(5)).await.unwrap();
        track_own_ports(false);
        assert!(!is_own_port(port));
    }

    #[test]
    fn parent_proxy_settings() {
        assert_eq!(parse_parent_proxy("", "u:p").unwrap(), None);
        let p = parse_parent_proxy("proxy.lan:3128", "").unwrap().unwrap();
        assert_eq!((p.host.as_str(), p.port, p.authorization), ("proxy.lan", 3128, None));
        let p = parse_parent_proxy("http://alice:s%40cret@10.0.0.1:8080/", "").unwrap().unwrap();
        assert_eq!(p.authorization.as_deref(), Some("Basic YWxpY2U6c0BjcmV0"));
        let p = parse_parent_proxy("http://alice:x@[::1]:8080", "bob:pw").unwrap().unwrap();
        assert_eq!((p.host.as_str(), p.authorization.as_deref()), ("::1", Some("Basic Ym9iOnB3")));
        assert_eq!(parse_parent_proxy("http://proxy", "").unwrap().unwrap().port, 80);
        assert!(parse_parent_proxy("socks5://proxy:1080", "").is_err());
        assert!(parse_parent_proxy("https://proxy:443", "").is_err());
    }

    #[test]
    fn nameserver_order() {
        let ips: Vec<IpAddr> = ["fec0:0:0:ffff::1", "2001:db8::53", "10.0.2.3", "0.0.0.0", "10.0.2.3", "168.63.129.16"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let got: Vec<String> = usable_nameservers(&ips).iter().map(|a| a.to_string()).collect();
        assert_eq!(got, ["10.0.2.3:53", "168.63.129.16:53", "[2001:db8::53]:53"]);
        assert_eq!(usable_nameservers(&["fec0:0:0:ffff::2".parse().unwrap()]), vec!["1.1.1.1:53".parse().unwrap()]);
    }
}
