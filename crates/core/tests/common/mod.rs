#![allow(dead_code)]
//! Shared harness: a runtime in a temp dir, origin servers, a proxy client.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use webfilter_core::models::{GlobalSettings, Policy};
use webfilter_core::proxy::Engine;
use webfilter_core::proxy::listeners::ListenerSet;
use webfilter_core::state::Runtime;

pub struct Harness {
    pub dir: tempfile::TempDir,
    pub rt: Arc<Runtime>,
    pub engine: Arc<Engine>,
    pub listeners: Arc<ListenerSet>,
    pub proxy_addr: SocketAddr,
}

pub fn settings_for(dir: &std::path::Path) -> GlobalSettings {
    let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
    GlobalSettings {
        proxy_listen: vec!["127.0.0.1:0".into()],
        cert_dir: p("certs"),
        policies_dir: p("policies"),
        categories_dir: p("categories"),
        logs_dir: p("logs"),
        adblock: webfilter_core::models::AdblockSettings { dir: p("adblock"), ..Default::default() },
        ..Default::default()
    }
}

impl Harness {
    pub async fn new(policies: Vec<Policy>) -> Harness {
        Self::with_settings(policies, |_| {}).await
    }

    pub async fn with_settings(policies: Vec<Policy>, f: impl FnOnce(&mut GlobalSettings)) -> Harness {
        let _ = tracing_subscriber_init();
        let dir = tempfile::tempdir().unwrap();
        let mut s = settings_for(dir.path());
        f(&mut s);
        let store = webfilter_core::config::PolicyStore::new(&s.policies_dir);
        for p in &policies {
            store.write(p).unwrap();
        }
        let settings_path = dir.path().join("config/settings.json");
        webfilter_core::config::save_settings(&settings_path, &s).unwrap();
        let rt = Runtime::new(&settings_path).unwrap();
        rt.set_mac_lookup(Arc::new(|_| String::new()));
        let engine = webfilter_core::app::build_engine(&rt);
        let listeners = ListenerSet::new(engine.clone());
        let errs = listeners.reconcile(&s.proxy_listen).await;
        assert!(errs.is_empty(), "{errs:?}");
        let proxy_addr = listeners.bound()[0].addr;
        Harness { dir, rt, engine, listeners, proxy_addr }
    }

    pub fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    /// A reqwest client using the proxy and trusting the runtime CA.
    pub fn client(&self) -> reqwest::Client {
        self.client_opts(None, &[b"h2", b"http/1.1"])
    }

    pub fn proxy(&self) -> reqwest::Proxy {
        reqwest::Proxy::all(format!("http://{}", self.proxy_addr)).unwrap()
    }

    /// `proxy` None = the plain proxy; `alpn` offered to the MITM.
    pub fn client_opts(&self, proxy: Option<reqwest::Proxy>, alpn: &[&[u8]]) -> reqwest::Client {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.rt.leaf_issuer.ca().cert_der.clone()).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(webfilter_core::certs::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let mut b = reqwest::Client::builder().proxy(proxy.unwrap_or_else(|| self.proxy())).tls_backend_preconfigured(tls);
        if !alpn.contains(&&b"h2"[..]) {
            b = b.http1_only();
        }
        b.build().unwrap()
    }
}

fn tracing_subscriber_init() -> Option<()> {
    None
}

pub type Handler = Arc<dyn Fn(Request<hyper::body::Incoming>) -> Response<Full<Bytes>> + Send + Sync>;

/// Plain HTTP origin on 127.0.0.1.
pub async fn http_origin(h: Handler) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let h = h.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |r| {
                    let h = h.clone();
                    async move { Ok::<_, Infallible>(h(r)) }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// HTTPS origin (h2 + http/1.1) with a cert for `localhost` from a test CA
/// the engine is told to trust.
pub async fn https_origin(h: Handler) -> SocketAddr {
    use rcgen::{CertificateParams, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    webfilter_core::proxy::upstream::add_trusted_root(ca_cert.der().clone());
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".into()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
    let mut cfg = rustls::ServerConfig::builder_with_provider(webfilter_core::certs::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (h, acceptor) = (h.clone(), acceptor.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else { return };
                let svc = service_fn(move |r| {
                    let h = h.clone();
                    async move { Ok::<_, Infallible>(h(r)) }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    addr
}

pub fn text(body: &str) -> Response<Full<Bytes>> {
    Response::builder().header("content-type", "text/html; charset=utf-8").body(Full::new(Bytes::from(body.to_string()))).unwrap()
}

pub async fn body_string(r: Response<hyper::body::Incoming>) -> String {
    String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned()
}
