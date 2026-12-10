//! Engine wiring shared by every front-end. The addon order is fixed and
//! matters: edit it here, never per front-end.

use std::sync::Arc;

use crate::addons::*;
use crate::proxy::{Addon, Engine, Pipeline};
use crate::state::Runtime;

pub fn build_pipeline(rt: &Arc<Runtime>) -> Pipeline {
    let addons: Vec<Arc<dyn Addon>> = vec![
        Arc::new(ManagementAccess),
        Arc::new(ProxyAuth::new(rt.clone())),
        Arc::new(PolicyRouter),
        Arc::new(MitmControl),
        Arc::new(UrlFilter),
        Arc::new(Adblock),
        Arc::new(QuicBlocker),
        Arc::new(DohFilter),
        Arc::new(SafeSearch),
        Arc::new(YouTubeFilter),
        Arc::new(TextClassifier),
        Arc::new(ImageClassifier),
        Arc::new(RequestLogger),
    ];
    Pipeline::new(addons)
}

pub fn build_engine(rt: &Arc<Runtime>) -> Arc<Engine> {
    Engine::new(rt.clone(), build_pipeline(rt))
}

/// What a process serves.
#[derive(Debug, Clone, Copy)]
pub struct Roles {
    pub proxy: bool,
    pub mgmt: bool,
}

/// A running instance: runtime, engine, listeners and management server,
/// all following settings changes live.
pub struct Instance {
    pub rt: Arc<Runtime>,
    pub engine: Option<Arc<Engine>>,
    pub listeners: Option<Arc<crate::proxy::listeners::ListenerSet>>,
    pub mgmt: Option<Arc<crate::mgmtapi::MgmtServer>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    pub capture: Option<Arc<crate::capture::CaptureManager>>,
}

impl Instance {
    pub async fn start(settings_path: &std::path::Path, roles: Roles) -> anyhow::Result<Instance> {
        crate::config::bootstrap_runtime_files(settings_path)?;
        let rt = Runtime::new(settings_path)?;
        rt.start();
        let mut inst = Instance { rt: rt.clone(), engine: None, listeners: None, mgmt: None, tasks: vec![], capture: None };
        // Bind before anything touches the host (capture), so a busy port
        // fails startup cleanly instead of leaving the process half-running.
        let first = if roles.mgmt { Some(bind_mgmt(&rt.settings()).await?) } else { None };
        if roles.proxy {
            let engine = build_engine(&rt);
            let listeners = crate::proxy::listeners::ListenerSet::new(engine.clone());
            let errors = listeners.reconcile(&rt.settings().proxy_listen).await;
            if listeners.bound().is_empty() && !errors.is_empty() {
                // Nothing to serve: fail loudly instead of running idle.
                anyhow::bail!("proxy: no listener could be started: {}", errors.join("; "));
            }
            let capture = crate::capture::CaptureManager::new(engine.clone(), listeners.clone());
            capture.apply(&rt.settings()).await;
            let (l2, c2, mut rx) = (listeners.clone(), capture.clone(), rt.subscribe_settings());
            inst.tasks.push(tokio::spawn(async move {
                while rx.changed().await.is_ok() {
                    let s = rx.borrow_and_update().clone();
                    for e in l2.reconcile(&s.proxy_listen).await {
                        tracing::error!("proxy: {e}");
                    }
                    c2.apply(&s).await;
                }
            }));
            if rt.policies().iter().any(|p| !p.source_macs.is_empty()) {
                crate::neighbors::warm();
            }
            if rt.policies().iter().any(|p| p.image_classifier.enabled) {
                // Load the CNN up front so the first image is not slow.
                tokio::task::spawn_blocking(|| {
                    if let Err(e) = crate::classify::image::warm_up() {
                        tracing::error!("image_classifier: {e}");
                    }
                });
            }
            inst.engine = Some(engine);
            inst.listeners = Some(listeners);
            inst.capture = Some(capture);
        }
        if roles.mgmt {
            warn_if_exposed(&rt.settings());
            let mgmt = crate::mgmtapi::MgmtServer::new(rt.clone());
            if let Some(c) = &inst.capture {
                let (c1, c2, c3) = (c.clone(), c.clone(), c.clone());
                *mgmt.tun_status.write() = Some(Arc::new(move || c1.tun_status()));
                *mgmt.gateway_status.write() = Some(Arc::new(move || c2.gateway_status()));
                *mgmt.host_capture_status.write() = Some(Arc::new(move || c3.host_status()));
            }
            inst.tasks.push(tokio::spawn(run_mgmt(mgmt.clone(), first)));
            inst.mgmt = Some(mgmt);
        }
        Ok(inst)
    }

    /// Stop serving and undo host changes (routes, nftables, sysctls).
    pub async fn shutdown(self) {
        for t in &self.tasks {
            t.abort();
        }
        if let Some(c) = &self.capture {
            c.shutdown().await;
        }
        if let Some(l) = &self.listeners {
            l.shutdown();
        }
        self.rt.logs.flush();
    }
}

fn mgmt_key(s: &crate::models::GlobalSettings) -> (String, u16, bool, String, String) {
    (s.mgmt_host.clone(), s.mgmt_port, s.mgmt_tls, s.mgmt_cert_file.clone(), s.mgmt_key_file.clone())
}

async fn bind_mgmt(s: &crate::models::GlobalSettings) -> anyhow::Result<tokio::net::TcpListener> {
    let spec = crate::models::ListenSpec { mode: "regular".into(), tls: false, host: s.mgmt_host.clone(), port: s.mgmt_port };
    let l = tokio::net::TcpListener::bind(spec.bind_addr())
        .await
        .map_err(|e| anyhow::anyhow!("mgmt: cannot listen on {}: {e}", spec.bind_addr()))?;
    tracing::info!("mgmt: listening on {} ({})", spec.bind_addr(), if s.mgmt_tls { "https" } else { "http" });
    Ok(l)
}

/// Whether the management UI is reachable from other devices with no
/// sign-in (anyone who can reach it can change settings).
pub fn mgmt_exposed_without_auth(s: &crate::models::GlobalSettings) -> bool {
    let auth_on = s.auth_enabled && !s.password_hash.is_empty();
    let host = s.mgmt_host.trim().trim_start_matches('[').trim_end_matches(']');
    let local = host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    !auth_on && !local
}

fn warn_if_exposed(s: &crate::models::GlobalSettings) {
    if mgmt_exposed_without_auth(s) {
        tracing::warn!(
            "mgmt: the management UI listens on {} with sign-in off: any device that can reach port {} can change settings. \
             Turn on Settings > Authentication or set mgmt_host to 127.0.0.1.",
            s.mgmt_host,
            s.mgmt_port
        );
    }
}

/// Serve the management API, rebinding when its address or TLS settings change.
async fn run_mgmt(mgmt: Arc<crate::mgmtapi::MgmtServer>, mut first: Option<tokio::net::TcpListener>) {
    let mut rx = mgmt.rt.subscribe_settings();
    let mut initial = true;
    loop {
        let s = mgmt.rt.settings();
        let key = mgmt_key(&s);
        let listener = if std::mem::take(&mut initial) {
            first.take()
        } else {
            warn_if_exposed(&s);
            rebind_mgmt(&s).await
        };
        let server = listener.map(|l| {
            let m = mgmt.clone();
            tokio::spawn(async move {
                if let Err(e) = m.serve(l).await {
                    tracing::error!("mgmt: {e}");
                }
            })
        });
        // Wait for a change that affects the binding.
        loop {
            if rx.changed().await.is_err() {
                return;
            }
            if mgmt_key(&rx.borrow_and_update()) != key {
                break;
            }
        }
        if let Some(t) = server {
            // Wait until the old listener is really closed: binding the same
            // port on another address (127.0.0.1 -> 0.0.0.0) fails until then.
            t.abort();
            let _ = t.await;
        }
    }
}

/// Bind after a settings change, retrying briefly while the old socket goes.
async fn rebind_mgmt(s: &crate::models::GlobalSettings) -> Option<tokio::net::TcpListener> {
    let mut last = None;
    for _ in 0..10 {
        match bind_mgmt(s).await {
            Ok(l) => return Some(l),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    if let Some(e) = last {
        tracing::error!("{e}");
    }
    None
}
