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
        if roles.proxy {
            let engine = build_engine(&rt);
            let listeners = crate::proxy::listeners::ListenerSet::new(engine.clone());
            for e in listeners.reconcile(&rt.settings().proxy_listen).await {
                tracing::error!("proxy: {e}");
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
            let mgmt = crate::mgmtapi::MgmtServer::new(rt.clone());
            if let Some(c) = &inst.capture {
                let (c1, c2) = (c.clone(), c.clone());
                *mgmt.tun_status.write() = Some(Arc::new(move || c1.tun_status()));
                *mgmt.gateway_status.write() = Some(Arc::new(move || c2.gateway_status()));
            }
            inst.tasks.push(tokio::spawn(run_mgmt(mgmt.clone())));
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

/// Serve the management API, rebinding when its address or TLS settings change.
async fn run_mgmt(mgmt: Arc<crate::mgmtapi::MgmtServer>) {
    let mut rx = mgmt.rt.subscribe_settings();
    loop {
        let s = mgmt.rt.settings();
        let key = mgmt_key(&s);
        let spec = crate::models::ListenSpec { mode: "regular".into(), tls: false, host: s.mgmt_host.clone(), port: s.mgmt_port };
        let server = match tokio::net::TcpListener::bind(spec.bind_addr()).await {
            Ok(l) => {
                tracing::info!("mgmt: listening on {} ({})", spec.bind_addr(), if s.mgmt_tls { "https" } else { "http" });
                let m = mgmt.clone();
                Some(tokio::spawn(async move {
                    if let Err(e) = m.serve(l).await {
                        tracing::error!("mgmt: {e}");
                    }
                }))
            }
            Err(e) => {
                tracing::error!("mgmt: cannot listen on {}: {e}", spec.bind_addr());
                None
            }
        };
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
            t.abort();
        }
    }
}
