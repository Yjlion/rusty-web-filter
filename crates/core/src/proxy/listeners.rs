//! Binds the `proxy_listen` entries and keeps them in step with settings:
//! entries added or removed in a live settings change are bound or closed
//! without a restart.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::engine::{ConnInfo, Engine};

/// Client connections served at once, over all listeners.
pub const MAX_CONNECTIONS: usize = 4096;
static CONNECTIONS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS)));
use crate::metrics;
use crate::models::ListenSpec;

/// Modes this build serves; others are skipped with a warning.
pub fn served_mode(mode: &str) -> bool {
    matches!(mode, "regular" | "socks4" | "socks5" | "icap")
        || (mode == "transparent" && cfg!(any(target_os = "linux", target_os = "android")))
        || (mode == "divert" && cfg!(windows))
}

#[derive(Debug, Clone)]
pub struct BoundListener {
    pub entry: String,
    pub spec: ListenSpec,
    pub addr: SocketAddr,
}

struct Active {
    bound: BoundListener,
    task: JoinHandle<()>,
}

pub struct ListenerSet {
    engine: Arc<Engine>,
    active: Mutex<HashMap<String, Active>>,
    internal: Mutex<std::collections::HashSet<String>>,
}

impl ListenerSet {
    pub fn new(engine: Arc<Engine>) -> Arc<ListenerSet> {
        Arc::new(ListenerSet { engine, active: Mutex::new(HashMap::new()), internal: Default::default() })
    }

    pub fn bound(&self) -> Vec<BoundListener> {
        let mut v: Vec<BoundListener> = self.active.lock().values().map(|a| a.bound.clone()).collect();
        v.sort_by(|a, b| a.entry.cmp(&b.entry));
        v
    }

    /// Bind every entry not yet bound and close the ones no longer listed.
    /// Returns bind errors (other listeners keep serving).
    pub async fn reconcile(self: &Arc<Self>, entries: &[String]) -> Vec<String> {
        let wanted: Vec<(String, ListenSpec)> = entries
            .iter()
            .map(|e| (e.trim().to_string(), ListenSpec::parse(e)))
            .filter(|(e, s)| {
                if !served_mode(&s.mode) {
                    tracing::warn!("proxy: listener mode {:?} is not supported here; skipping {e}", s.mode);
                    return false;
                }
                true
            })
            .collect();
        {
            let mut active = self.active.lock();
            let internal = self.internal.lock().clone();
            active.retain(|k, a| {
                let keep = internal.contains(k) || wanted.iter().any(|(e, _)| e == k);
                if !keep {
                    tracing::info!("proxy: closing listener {k}");
                    a.task.abort();
                }
                keep
            });
        }
        let mut errors = vec![];
        for (entry, spec) in wanted {
            if self.active.lock().contains_key(&entry) {
                continue;
            }
            match self.bind(&entry, spec).await {
                Ok(()) => {}
                Err(e) => {
                    tracing::error!("proxy: cannot listen on {entry}: {e}");
                    errors.push(format!("{entry}: {e}"));
                }
            }
        }
        errors
    }

    async fn bind(self: &Arc<Self>, entry: &str, spec: ListenSpec) -> std::io::Result<()> {
        let listener = match spec.mode.as_str() {
            "tproxy" => bind_transparent(&spec)?,
            "divert" => bind_dual_stack(&spec)?,
            _ => TcpListener::bind(spec.bind_addr()).await?,
        };
        let addr = listener.local_addr()?;
        tracing::info!("proxy: listening on {addr} ({}{})", spec.mode, if spec.tls { "+tls" } else { "" });
        let engine = self.engine.clone();
        // The bound port (internal listeners ask for port 0).
        let s2 = ListenSpec { port: addr.port(), ..spec.clone() };
        let task = tokio::spawn(async move {
            loop {
                // At the cap, stop accepting: new clients wait in the kernel
                // backlog instead of exhausting file descriptors and memory.
                let Ok(permit) = CONNECTIONS.clone().acquire_owned().await else { return };
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        let engine = engine.clone();
                        let spec = s2.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            dispatch(engine, stream, peer, spec).await
                        });
                    }
                    Err(e) => {
                        tracing::warn!("proxy: accept on {addr}: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });
        let bound = BoundListener { entry: entry.to_string(), spec, addr };
        self.active.lock().insert(entry.to_string(), Active { bound, task });
        Ok(())
    }

    /// Port of a bound listener entry.
    pub fn port_of(&self, entry: &str) -> Option<u16> {
        self.active.lock().get(entry).map(|a| a.bound.addr.port())
    }

    /// Bind an engine-owned listener that is not part of `proxy_listen`
    /// (and so is left alone by `reconcile`). Returns an error message.
    /// `entry` is `mode@addr`, optionally followed by `#owner` to keep
    /// otherwise identical entries apart.
    /// Modes: `transparent` (REDIRECT, `SO_ORIGINAL_DST`), `tproxy` (TPROXY
    /// or `bpf_sk_assign`: the local address is the destination) and
    /// `bpfredir` (cgroup connect hook: looked up in the eBPF map) and
    /// `divert` (WinDivert reflection: looked up in its flow table).
    pub async fn reconcile_internal(self: &Arc<Self>, entry: &str) -> Option<String> {
        if self.active.lock().contains_key(entry) {
            return None;
        }
        let spec_text = entry.split('#').next().unwrap_or(entry);
        let (mode, rest) = spec_text.split_once('@').unwrap_or(("transparent", spec_text));
        let (host, port) = crate::models::split_host_port(rest);
        let spec = ListenSpec { mode: mode.to_string(), tls: false, host, port };
        match self.bind(entry, spec).await {
            Ok(()) => {
                self.internal.lock().insert(entry.to_string());
                None
            }
            Err(e) => Some(format!("{entry}: {e}")),
        }
    }

    pub fn remove_internal(&self, entry: &str) {
        self.internal.lock().remove(entry);
        if let Some(a) = self.active.lock().remove(entry) {
            a.task.abort();
        }
    }

    pub fn shutdown(&self) {
        for (_, a) in self.active.lock().drain() {
            a.task.abort();
        }
    }
}

fn mode_label(spec: &ListenSpec) -> &'static str {
    match (spec.mode.as_str(), spec.tls) {
        ("regular", false) => "regular",
        ("regular", true) => "https",
        ("socks5", false) => "socks5",
        ("socks5", true) => "tls+socks5",
        ("socks4", false) => "socks4",
        ("socks4", true) => "tls+socks4",
        ("icap", false) => "icap",
        ("icap", true) => "icaps",
        ("transparent" | "tproxy" | "bpfredir" | "divert", _) => "transparent",
        _ => "other",
    }
}

/// Serve one accepted client connection according to the listener's mode.
async fn dispatch(engine: Arc<Engine>, stream: TcpStream, peer: SocketAddr, spec: ListenSpec) {
    let _active = metrics::ActiveConn::new();
    let label = mode_label(&spec);
    metrics::connection(label);
    let _ = stream.set_nodelay(true);
    let local = stream.local_addr().ok();
    // WinDivert reflects captured flows: the peer is the server's address,
    // and the client is always this host.
    let client_ip = if spec.mode == "divert" {
        crate::capture::tun::LOCAL_CLIENT.to_string()
    } else {
        crate::state::parse_client_ip(&peer.ip().to_string()).map(|i| i.to_string()).unwrap_or_default()
    };
    let conn = ConnInfo { client_ip, local, conn_id: engine.next_conn_id(), mode: label, auth_lease: None };
    if spec.tls {
        // TLS-wrapped listener: present a CA-minted leaf for the address the
        // client connected to (IP-literal clients send no SNI).
        let fallback = local.map(|a| a.ip().to_string()).unwrap_or_default();
        let cfg = crate::certs::server_tls_config(engine.rt.leaf_issuer.clone(), &fallback, &[b"http/1.1"]);
        let tls = match tokio_rustls::TlsAcceptor::from(Arc::new(cfg)).accept(stream).await {
            Ok(t) => t,
            Err(e) => return tracing::debug!("tls listener handshake from {peer}: {e}"),
        };
        serve_mode(engine, tls, conn, &spec.mode).await
    } else {
        if let Some(how) = super::transparent::OrigDstSource::for_mode(&spec.mode) {
            return super::transparent::serve(engine, stream, conn, how, spec.port).await;
        }
        serve_mode(engine, stream, conn, &spec.mode).await
    }
}

async fn serve_mode<IO>(engine: Arc<Engine>, io: IO, conn: ConnInfo, mode: &str)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    match mode {
        "regular" => engine.serve_http_proxy(io, conn).await,
        "socks5" => super::socks::serve_socks5(engine, io, conn).await,
        "socks4" => super::socks::serve_socks4(engine, io, conn).await,
        "icap" => super::icap::serve(engine, io, conn).await,
        _ => {}
    }
}

/// A listener on `[::]` that also takes IPv4: Windows defaults to
/// `IPV6_V6ONLY`, and the reflected WinDivert SYNs are mostly IPv4.
fn bind_dual_stack(spec: &ListenSpec) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let addr: SocketAddr = spec
        .bind_addr()
        .parse()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "listener needs an IP address"))?;
    let sock = Socket::new(if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 }, Type::STREAM, None)?;
    if addr.is_ipv6() {
        sock.set_only_v6(false)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

/// A dual-stack listener with `IP_TRANSPARENT`, which TPROXY and
/// `bpf_sk_assign` need to hand it connections for foreign addresses.
fn bind_transparent(spec: &ListenSpec) -> std::io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Socket, Type};
        let addr: SocketAddr = spec
            .bind_addr()
            .parse()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "transparent listener needs an IP address"))?;
        let sock = Socket::new(if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 }, Type::STREAM, None)?;
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(false);
        }
        sock.set_reuse_address(true)?;
        // IPV6_TRANSPARENT and IP_TRANSPARENT set the same socket flag.
        let (level, opt) =
            if addr.is_ipv6() { (libc::SOL_IPV6, libc::IPV6_TRANSPARENT) } else { (libc::SOL_IP, libc::IP_TRANSPARENT) };
        let one: libc::c_int = 1;
        let rc = unsafe {
            use std::os::fd::AsRawFd;
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        sock.listen(1024)?;
        TcpListener::from_std(sock.into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = spec;
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "transparent sockets are Linux-only"))
    }
}
