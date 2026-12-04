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
        let listener = TcpListener::bind(spec.bind_addr()).await?;
        let addr = listener.local_addr()?;
        tracing::info!("proxy: listening on {addr} ({}{})", spec.mode, if spec.tls { "+tls" } else { "" });
        let engine = self.engine.clone();
        let s2 = spec.clone();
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

    /// Bind an engine-owned listener that is not part of `proxy_listen`
    /// (and so is left alone by `reconcile`). Returns an error message.
    pub async fn reconcile_internal(self: &Arc<Self>, entry: &str) -> Option<String> {
        if self.active.lock().contains_key(entry) {
            return None;
        }
        let spec = ListenSpec::parse(entry);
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
        ("transparent", _) => "transparent",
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
    let conn = ConnInfo {
        client_ip: crate::state::parse_client_ip(&peer.ip().to_string()).map(|i| i.to_string()).unwrap_or_default(),
        local,
        conn_id: engine.next_conn_id(),
        mode: label,
        auth_lease: None,
    };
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
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if spec.mode == "transparent" {
            return super::transparent::serve(engine, stream, conn).await;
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
