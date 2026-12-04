//! The filtering proxy engine: CONNECT/forward handling, the tunnel decision
//! (refuse, splice, or intercept), TLS interception with HTTP/2 and HTTP/1.1,
//! WebSocket relay, and the addon pipeline around each upstream exchange.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use url::Url;

use super::body::{Body, Collected, HttpBody, box_incoming, collect_limited, decode, filter_accept_encoding};
use super::flow::{Flow, FlowResponse, Frontend};
use super::hostgate::{DOT_PORT, HostVerdict, connection_url, host_filter_verdict};
use super::pipeline::Pipeline;
use super::rewind::Rewind;
use super::upstream::{self, HttpsConnector, UPSTREAM_TIMEOUT};
use crate::logstore::{BlockEntry, now_ts};
use crate::metrics;
use crate::models::Policy;
use crate::state::{Runtime, should_splice};

/// Bodies larger than this are streamed through uninspected.
pub const MAX_INSPECT_BYTES: usize = 24 << 20;
const MAX_REQUEST_BODY: usize = 1 << 20;
/// A client must finish sending request headers this soon (slowloris).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

pub const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn strip_hop_by_hop(h: &mut HeaderMap) {
    // Headers named in Connection are hop-by-hop too (RFC 9110 7.6.1).
    let named: Vec<String> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|s| s.trim().to_ascii_lowercase()))
        .filter(|s| !s.is_empty())
        .collect();
    for n in named {
        if let Ok(n) = HeaderName::from_bytes(n.as_bytes()) {
            h.remove(n);
        }
    }
    for n in HOP_BY_HOP {
        h.remove(*n);
    }
}

/// Per-connection facts every request on it shares.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    pub client_ip: String,
    pub local: Option<SocketAddr>,
    pub conn_id: u64,
    pub mode: &'static str,
    /// Keeps the connection's proxy-auth grant alive while any clone of this
    /// ConnInfo exists, including a tunnel task that outlives the HTTP/1
    /// connection that issued the CONNECT.
    pub auth_lease: Option<Arc<AuthGuard>>,
}

impl ConnInfo {
    pub fn proxy_sock_name(&self) -> String {
        self.local.map(|a| a.ip().to_string()).unwrap_or_default()
    }
}

/// The destination of an established tunnel.
#[derive(Debug, Clone)]
pub struct TunnelTarget {
    pub host: String,
    pub port: u16,
    /// Scheme for origin-form requests inside the tunnel ("https"/"http").
    pub scheme: &'static str,
}

/// What to do with a tunnel before telling the client it is ready.
pub enum TunnelPlan {
    Refuse(HostVerdict),
    Splice,
    Intercept,
}

pub type UpstreamClient = Client<HttpsConnector, HttpBody>;

pub struct Engine {
    pub rt: Arc<Runtime>,
    pub pipeline: Arc<Pipeline>,
    conn_ids: AtomicU64,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Engine")
    }
}

fn text_response(status: StatusCode, msg: &str) -> Response<HttpBody> {
    let mut r = Response::new(Body::full(msg.to_string()).into_http());
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r
}

pub fn proxy_auth_required() -> Response<HttpBody> {
    let mut r = text_response(StatusCode::PROXY_AUTHENTICATION_REQUIRED, "Proxy Authentication Required");
    r.headers_mut().insert(header::PROXY_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"WebFilter Proxy\""));
    r
}

fn is_websocket_upgrade(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && h.get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
}

/// Split a CONNECT/SOCKS authority into host and port.
pub fn split_authority(auth: &str, default_port: u16) -> (String, u16) {
    let (h, p) = crate::models::split_host_port(auth);
    if p == 0 { (auth.trim_start_matches('[').trim_end_matches(']').to_string(), default_port) } else { (h, p) }
}

impl Engine {
    pub fn new(rt: Arc<Runtime>, pipeline: Pipeline) -> Arc<Engine> {
        // Install the process-wide rustls provider up front (the upstream
        // client is built lazily, and other TLS users rely on the default).
        let _ = crate::certs::crypto_provider();
        Arc::new(Engine { rt, pipeline: Arc::new(pipeline), conn_ids: AtomicU64::new(1) })
    }

    pub fn next_conn_id(&self) -> u64 {
        self.conn_ids.fetch_add(1, Ordering::Relaxed)
    }

    /// The shared upstream client (see [`upstream::http_client`]).
    pub fn client(&self) -> UpstreamClient {
        upstream::http_client()
    }

    /// Log + count a refused tunnel (no request row: no flow exists).
    pub fn log_connection_block(&self, v: &HostVerdict, host: &str, port: u16, policy: Option<&Policy>, client_ip: &str) {
        tracing::info!(component = %v.component, host, port, reason = %v.reason, "proxy: refused tunnel");
        metrics::blocks(&v.component);
        self.rt.logs.log_block(BlockEntry {
            ts: now_ts(),
            domain: host.to_string(),
            url: connection_url(host, port),
            reason: v.reason.clone(),
            component: v.component.clone(),
            policy: policy.map(|p| p.name.clone()).unwrap_or_else(|| "unknown".into()),
            client_ip: client_ip.to_string(),
        });
    }

    /// Decide refuse/splice/intercept for a tunnel. `user_agent` is the
    /// CONNECT request's UA when the front-end has one.
    pub async fn plan_tunnel(&self, conn: &ConnInfo, host: &str, port: u16, user_agent: Option<&str>) -> TunnelPlan {
        let policy = self.rt.get_policy(&conn.client_ip);
        let p = policy.as_deref();
        let refuse = |v: HostVerdict| {
            self.log_connection_block(&v, host, port, p, &conn.client_ip);
            TunnelPlan::Refuse(v)
        };
        let is_dot = port == DOT_PORT;
        if is_dot && p.is_some_and(|p| p.doh.enabled) {
            // Refuse DoT so the client falls back to a resolver we can filter.
            return refuse(HostVerdict {
                blocked: true,
                reason: "DNS-over-TLS blocked so DNS filtering applies (port 853)".into(),
                component: "doh".into(),
                ..Default::default()
            });
        }
        if is_dot || should_splice(p, host, user_agent) {
            let v = self.spliced_host_verdict(p, host).await;
            if v.blocked {
                return refuse(v);
            }
            return TunnelPlan::Splice;
        }
        TunnelPlan::Intercept
    }

    /// Everything that can judge a tunnel by its host alone: the host-scoped
    /// url_filter rules, then the policy's DoH filter (unless an allow rule
    /// matched, as on intercepted traffic).
    async fn spliced_host_verdict(&self, p: Option<&Policy>, host: &str) -> HostVerdict {
        let v = host_filter_verdict(Some(&self.rt.categories), p, host);
        if v.blocked || v.allowed {
            return v;
        }
        let host = crate::proxy::matching::normalize_host(host);
        if let Some(p) = p
            && p.doh.enabled
            && host.parse::<std::net::IpAddr>().is_err()
            && crate::dns::should_filter(&host, &p.doh)
            && crate::dns::query_doh(&host, &p.doh.server).await
        {
            return HostVerdict {
                blocked: true,
                reason: format!("Domain blocked by DNS policy ({})", p.doh.server),
                component: "doh".into(),
                ..Default::default()
            };
        }
        v
    }

    /// Host-gate a tunnel we decided to splice late (non-HTTP payload).
    async fn late_splice_allowed(&self, conn: &ConnInfo, host: &str, port: u16) -> bool {
        let policy = self.rt.get_policy(&conn.client_ip);
        let v = self.spliced_host_verdict(policy.as_deref(), host).await;
        if v.blocked {
            self.log_connection_block(&v, host, port, policy.as_deref(), &conn.client_ip);
            return false;
        }
        true
    }

    // ------------------------------------------------------------ plain proxy listener

    /// Serve one HTTP-proxy client connection (forward requests + CONNECT).
    pub async fn serve_http_proxy<IO>(self: Arc<Self>, io: IO, conn: ConnInfo)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut conn = conn;
        conn.auth_lease = Some(Arc::new(AuthGuard::new(self.clone(), conn.conn_id)));
        let engine = self.clone();
        let c = conn.clone();
        let svc = service_fn(move |req| {
            let engine = engine.clone();
            let c = c.clone();
            async move { Ok::<_, Infallible>(engine.handle(c, None, req).await) }
        });
        let res = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .preserve_header_case(true)
            .title_case_headers(false)
            .serve_connection(TokioIo::new(io), svc)
            .with_upgrades()
            .await;
        if let Err(e) = res {
            tracing::debug!("proxy conn {}: {e}", conn.conn_id);
        }
    }

    /// Serve decrypted (or plaintext) HTTP inside a tunnel, HTTP/1.1 or h2.
    pub async fn serve_tunnel_http<IO>(self: Arc<Self>, io: IO, conn: ConnInfo, target: TunnelTarget)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let engine = self.clone();
        let svc = service_fn(move |req| {
            let engine = engine.clone();
            let c = conn.clone();
            let t = target.clone();
            async move { Ok::<_, Infallible>(engine.handle(c, Some(t), req).await) }
        });
        let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        b.http1().timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(HEADER_READ_TIMEOUT).preserve_header_case(true);
        b.http2().max_concurrent_streams(250).max_header_list_size(upstream::MAX_HEADER_LIST_SIZE);
        if let Err(e) = b.serve_connection_with_upgrades(TokioIo::new(io), svc).await {
            tracing::debug!("tunnel http: {e}");
        }
    }

    // ------------------------------------------------------------ request handling

    /// Handle one request (boxed: the CONNECT path recurses into tunnels).
    pub fn handle(
        self: Arc<Self>,
        conn: ConnInfo,
        tunnel: Option<TunnelTarget>,
        req: Request<Incoming>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<HttpBody>> + Send>> {
        Box::pin(self.handle_inner(conn, tunnel, req))
    }

    async fn handle_inner(
        self: Arc<Self>,
        conn: ConnInfo,
        tunnel: Option<TunnelTarget>,
        mut req: Request<Incoming>,
    ) -> Response<HttpBody> {
        if req.method() == Method::CONNECT {
            if tunnel.is_some() {
                return text_response(StatusCode::METHOD_NOT_ALLOWED, "proxy: nested CONNECT is not supported");
            }
            return self.handle_connect(conn, req).await;
        }
        let url = match request_url(&req, tunnel.as_ref()) {
            Some(u) => u,
            None => return text_response(StatusCode::BAD_REQUEST, "proxy: request-target must be an absolute URI"),
        };
        let ws = is_websocket_upgrade(req.headers()) && req.version() <= Version::HTTP_11;
        let on_upgrade = ws.then(|| hyper::upgrade::on(&mut req));
        let (parts, body) = req.into_parts();

        let mut flow = Flow::new(self.rt.clone(), parts.method, url);
        flow.client_ip = conn.client_ip.clone();
        flow.conn_id = conn.conn_id;
        flow.proxy_sock_name = conn.proxy_sock_name();
        flow.frontend = Frontend::Proxy;
        flow.version = parts.version;
        flow.req_headers = parts.headers;
        flow.req_body = Body::Stream(box_incoming(body));

        if self.pipeline.wants_request_body(&flow) {
            let body = std::mem::take(&mut flow.req_body);
            if let Body::Stream(s) = body {
                flow.req_body = match collect_limited(s, MAX_REQUEST_BODY).await {
                    Ok(Collected::Complete(b)) => Body::Full(b),
                    Ok(Collected::TooLarge(rest)) => Body::Stream(rest),
                    Err(e) => return text_response(StatusCode::BAD_REQUEST, &format!("proxy: {e}")),
                };
            }
        }

        self.pipeline.run_request(&mut flow).await;

        if flow.response.is_none() {
            if let Some(on_upgrade) = on_upgrade {
                return self.websocket(flow, on_upgrade).await;
            }
            if let Err(e) = self.fetch(&mut flow).await {
                metrics::upstream_error();
                self.pipeline.run_error(&mut flow).await;
                tracing::debug!("upstream {}: {e}", flow.url);
                return text_response(StatusCode::BAD_GATEWAY, &format!("proxy: {e}"));
            }
        }
        self.pipeline.run_response(&mut flow).await;
        finish_response(flow)
    }

    /// Fetch the upstream response into `flow.response`, buffering + decoding
    /// the body only when an addon wants to inspect it.
    pub async fn fetch(&self, flow: &mut Flow) -> Result<(), String> {
        let uri: Uri = flow.url.as_str().parse().map_err(|e| format!("bad url: {e}"))?;
        let mut headers = flow.req_headers.clone();
        strip_hop_by_hop(&mut headers);
        headers.remove(header::HOST);
        // Only advertise codings we can decode, so inspecting addons always
        // see plain bytes - whatever the client asked for.
        if let Some(ae) = headers.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).map(filter_accept_encoding) {
            match HeaderValue::from_str(&ae) {
                Ok(v) if !ae.is_empty() => {
                    headers.insert(header::ACCEPT_ENCODING, v);
                }
                _ => {
                    headers.remove(header::ACCEPT_ENCODING);
                }
            }
        }
        if let Some(a) = upstream::parent_authorization(&uri) {
            headers.insert(header::PROXY_AUTHORIZATION, a);
        }
        let mut req = Request::new(std::mem::take(&mut flow.req_body).into_http());
        *req.method_mut() = flow.method.clone();
        *req.uri_mut() = uri;
        *req.headers_mut() = headers;
        let resp = tokio::time::timeout(Duration::from_secs(120), upstream::http_client().request(req))
            .await
            .map_err(|_| "upstream response timed out".to_string())?
            .map_err(|e| {
                use std::error::Error;
                let mut msg = e.to_string();
                let mut src = e.source();
                while let Some(s) = src {
                    msg = format!("{msg}: {s}");
                    src = s.source();
                }
                msg
            })?;
        let (parts, body) = resp.into_parts();
        flow.response = Some(FlowResponse {
            status: parts.status,
            headers: parts.headers,
            body: Body::Stream(box_incoming(body)),
            synthetic: false,
        });
        let bodyless = flow.method == Method::HEAD
            || parts.status.is_informational()
            || parts.status == StatusCode::NO_CONTENT
            || parts.status == StatusCode::NOT_MODIFIED;
        if !bodyless && self.pipeline.wants_response_body(flow) {
            // A body cut off mid-transfer must not reach the client as a
            // complete (empty or partial) 200.
            if let Err(e) = buffer_response(flow.response.as_mut().unwrap()).await {
                flow.response = None;
                return Err(format!("upstream body truncated: {e}"));
            }
        }
        Ok(())
    }

    async fn websocket(&self, mut flow: Flow, client_upgrade: hyper::upgrade::OnUpgrade) -> Response<HttpBody> {
        let r = match ws_relay(&flow, client_upgrade).await {
            Ok(r) => r,
            Err(e) => text_response(StatusCode::BAD_GATEWAY, &format!("proxy: {e}")),
        };
        if flow.wf_component.is_empty() {
            flow.wf_component = "websocket".into();
        }
        crate::addons::log_request(&mut flow, r.status().as_u16());
        r
    }

    // ------------------------------------------------------------ CONNECT

    async fn handle_connect(self: Arc<Self>, conn: ConnInfo, mut req: Request<Incoming>) -> Response<HttpBody> {
        let Some(auth) = req.uri().authority().map(|a| a.to_string()) else {
            return text_response(StatusCode::BAD_REQUEST, "proxy: CONNECT needs host:port");
        };
        if let Some(gate) = self.pipeline.auth_gate()
            && gate.auth_required()
            && !gate.authorize_headers(req.headers(), conn.conn_id)
        {
            return proxy_auth_required();
        }
        let (host, port) = split_authority(&auth, 443);
        let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_string);
        let on_upgrade = hyper::upgrade::on(&mut req);
        match self.plan_tunnel(&conn, &host, port, ua.as_deref()).await {
            TunnelPlan::Refuse(v) => text_response(StatusCode::FORBIDDEN, &format!("proxy: {}", v.reason)),
            TunnelPlan::Splice => {
                let upstream = match upstream::connect(&host, port, UPSTREAM_TIMEOUT).await {
                    Ok(s) => s,
                    Err(e) => return text_response(StatusCode::SERVICE_UNAVAILABLE, &format!("proxy: {e}")),
                };
                tokio::spawn(async move {
                    if let Ok(up) = on_upgrade.await {
                        splice(TokioIo::new(up), upstream).await;
                    }
                });
                Response::new(Body::Empty.into_http())
            }
            TunnelPlan::Intercept => {
                let engine = self.clone();
                tokio::spawn(async move {
                    if let Ok(up) = on_upgrade.await {
                        engine.intercept(TokioIo::new(up), conn, host, port).await;
                    }
                });
                Response::new(Body::Empty.into_http())
            }
        }
    }

    /// Run an established, client-acknowledged tunnel through interception:
    /// TLS is terminated with a CA-minted leaf; plaintext HTTP is served
    /// directly; anything else is host-gated and spliced.
    pub async fn intercept<IO>(self: Arc<Self>, io: IO, conn: ConnInfo, host: String, port: u16)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut io = io;
        let mut first = vec![0u8; 8];
        // Server-speaks-first protocols never send; don't wait forever on
        // ports that are not conventionally HTTP(S).
        let web = matches!(port, 80 | 443 | 8000 | 8008 | 8080 | 8443 | 8888);
        let wait = if web { Duration::from_secs(60) } else { Duration::from_secs(3) };
        let n = match tokio::time::timeout(wait, io.read(&mut first)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return,
            Err(_) => 0,
        };
        if n == 0 && web {
            return;
        }
        first.truncate(n);
        let io = Rewind::new(io, Bytes::from(first.clone()));

        if first.first() == Some(&0x16) {
            self.intercept_tls(io, conn, host, port).await;
        } else if looks_like_http(&first) {
            self.serve_tunnel_http(io, conn, TunnelTarget { host, port, scheme: "http" }).await;
        } else if self.late_splice_allowed(&conn, &host, port).await {
            match upstream::connect(&host, port, UPSTREAM_TIMEOUT).await {
                Ok(up) => splice(io, up).await,
                Err(e) => tracing::debug!("splice {host}:{port}: {e}"),
            }
        }
    }

    async fn intercept_tls<IO>(self: Arc<Self>, io: IO, conn: ConnInfo, host: String, port: u16)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let acceptor = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
        let start = match tokio::time::timeout(Duration::from_secs(30), acceptor).await {
            Ok(Ok(s)) => s,
            _ => return,
        };
        let hello = start.client_hello();
        let sni = hello.server_name().map(str::to_string);
        let offers: Vec<Vec<u8>> = hello.alpn().map(|a| a.map(|p| p.to_vec()).collect()).unwrap_or_default();
        let offered = |p: &[u8]| offers.iter().any(|o| o == p);
        let mut alpn: Vec<&[u8]> = vec![];
        if offered(b"h2") {
            alpn.push(b"h2");
        }
        if offered(b"http/1.1") {
            alpn.push(b"http/1.1");
        }
        let name = sni.clone().unwrap_or_else(|| host.clone());
        // With SNI the shared config resolves the leaf and lets browsers
        // resume sessions; without it the leaf name is per connection.
        let cfg = if sni.is_some() {
            self.rt.leaf_issuer.shared_server_config(&alpn)
        } else {
            Arc::new(crate::certs::server_tls_config(self.rt.leaf_issuer.clone(), &name, &alpn))
        };
        let tls = match tokio::time::timeout(Duration::from_secs(30), start.into_stream(cfg)).await {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                tracing::debug!("mitm handshake {name}: {e}");
                return;
            }
            Err(_) => return,
        };
        let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        let target = TunnelTarget { host: sni.unwrap_or(host), port, scheme: "https" };
        if negotiated.is_some() || port == 443 {
            return self.serve_tunnel_http(tls, conn, target).await;
        }
        // No ALPN on a non-web port: peek the plaintext; relay non-HTTP.
        let mut tls = tls;
        let mut first = vec![0u8; 8];
        let n = match tokio::time::timeout(Duration::from_secs(3), tls.read(&mut first)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return,
            Err(_) => 0,
        };
        first.truncate(n);
        let tls = Rewind::new(tls, Bytes::from(first.clone()));
        if looks_like_http(&first) {
            return self.serve_tunnel_http(tls, conn, target).await;
        }
        if !self.late_splice_allowed(&conn, &target.host, port).await {
            return;
        }
        match upstream::connect_tls(&target.host, port, &[]).await {
            Ok(up) => splice(tls, up).await,
            Err(e) => tracing::debug!("tls relay {}:{port}: {e}", target.host),
        }
    }
}

fn looks_like_http(b: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC", b"TRAC", b"CONN", b"PRI "];
    b.len() >= 4 && METHODS.iter().any(|m| b.starts_with(m))
}

/// Copy both directions until either side closes.
pub async fn splice<A, B>(mut a: A, mut b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
}

/// Reconstruct the absolute URL of a request (forward or in-tunnel).
fn request_url(req: &Request<Incoming>, tunnel: Option<&TunnelTarget>) -> Option<Url> {
    let uri = req.uri();
    match tunnel {
        None => {
            uri.scheme()?;
            Url::parse(&uri.to_string()).ok()
        }
        Some(t) => {
            let authority = uri
                .authority()
                .map(|a| a.to_string())
                .or_else(|| req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string))
                .unwrap_or_else(|| {
                    if t.host.contains(':') { format!("[{}]:{}", t.host, t.port) } else { format!("{}:{}", t.host, t.port) }
                });
            let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            Url::parse(&format!("{}://{}{}", t.scheme, authority, pq)).ok()
        }
    }
}

async fn buffer_response(resp: &mut FlowResponse) -> Result<(), String> {
    let Body::Stream(stream) = std::mem::take(&mut resp.body) else { return Ok(()) };
    let declared = resp.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > MAX_INSPECT_BYTES) {
        resp.body = Body::Stream(stream);
        return Ok(());
    }
    match collect_limited(stream, MAX_INSPECT_BYTES).await {
        Ok(Collected::Complete(raw)) => {
            let enc = resp.headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            if enc.is_empty() {
                resp.set_body(raw);
            } else {
                match decode(&raw, &enc, MAX_INSPECT_BYTES * 4) {
                    Some(plain) => resp.set_body(plain),
                    // Undecodable: pass the original bytes through untouched.
                    None => resp.body = Body::Stream(Body::Full(raw).into_http()),
                }
            }
        }
        Ok(Collected::TooLarge(rest)) => resp.body = Body::Stream(rest),
        Err(e) => return Err(e.to_string()),
    }
    Ok(())
}

/// Turn the flow's response into what the client receives.
pub fn finish_response(flow: Flow) -> Response<HttpBody> {
    let Some(fr) = flow.response else { return text_response(StatusCode::BAD_GATEWAY, "proxy: no response") };
    let mut headers = fr.headers;
    strip_hop_by_hop(&mut headers);
    if let Body::Full(b) = &fr.body {
        headers.remove(header::CONTENT_ENCODING);
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(b.len()));
    }
    let mut r = Response::new(fr.body.into_http());
    *r.status_mut() = fr.status;
    *r.headers_mut() = headers;
    r
}

/// Relay a WebSocket upgrade: replay the handshake upstream over a fresh
/// HTTP/1.1 connection and splice the two upgraded streams. Frames are opaque
/// to every addon (same trade-off as a spliced tunnel).
async fn ws_relay(flow: &Flow, client_upgrade: hyper::upgrade::OnUpgrade) -> Result<Response<HttpBody>, String> {
    let host = flow.host();
    let https = flow.url.scheme() == "https" || flow.url.scheme() == "wss";
    let port = flow.url.port().unwrap_or(if https { 443 } else { 80 });
    let mut req = Request::new(Body::Empty.into_http());
    *req.method_mut() = flow.method.clone();
    let pq = match flow.url.query() {
        Some(q) => format!("{}?{q}", flow.url.path()),
        None => flow.url.path().to_string(),
    };
    *req.uri_mut() = pq.parse().map_err(|e| format!("bad path: {e}"))?;
    let mut headers = flow.req_headers.clone();
    headers.remove(header::PROXY_AUTHORIZATION);
    headers.remove("proxy-connection");
    let host_hdr = match flow.url.port() {
        Some(p) => format!("{}:{p}", flow.url.host_str().unwrap_or("")),
        None => flow.url.host_str().unwrap_or("").to_string(),
    };
    headers.insert(header::HOST, HeaderValue::from_str(&host_hdr).map_err(|e| e.to_string())?);
    *req.headers_mut() = headers;

    macro_rules! exchange {
        ($io:expr) => {{
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new($io)).await.map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                let _ = connection.with_upgrades().await;
            });
            sender.send_request(req).await.map_err(|e| e.to_string())?
        }};
    }
    let mut resp = if https {
        exchange!(upstream::connect_tls(&host, port, &[b"http/1.1"]).await.map_err(|e| e.to_string())?)
    } else {
        exchange!(upstream::connect(&host, port, UPSTREAM_TIMEOUT).await.map_err(|e| e.to_string())?)
    };
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (parts, body) = resp.into_parts();
        let mut h = parts.headers;
        strip_hop_by_hop(&mut h);
        let mut r = Response::new(box_incoming(body));
        *r.status_mut() = parts.status;
        *r.headers_mut() = h;
        return Ok(r);
    }
    let upstream_upgrade = hyper::upgrade::on(&mut resp);
    let mut out = Response::new(Body::Empty.into_http());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *out.headers_mut() = resp.headers().clone();
    tokio::spawn(async move {
        if let (Ok(c), Ok(u)) = (client_upgrade.await, upstream_upgrade.await) {
            splice(TokioIo::new(c), TokioIo::new(u)).await;
        }
    });
    Ok(out)
}

/// Tells the auth gate when a client connection (and every tunnel it
/// opened) has ended.
pub struct AuthGuard {
    engine: Arc<Engine>,
    conn_id: u64,
}

impl std::fmt::Debug for AuthGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthGuard").field("conn_id", &self.conn_id).finish()
    }
}

impl AuthGuard {
    fn new(engine: Arc<Engine>, conn_id: u64) -> AuthGuard {
        AuthGuard { engine, conn_id }
    }
}

impl Drop for AuthGuard {
    fn drop(&mut self) {
        if let Some(g) = self.engine.pipeline.auth_gate() {
            g.client_disconnected(self.conn_id);
        }
    }
}

/// Collect a body fully (bounded), for tests and small payloads.
pub async fn read_body(b: HttpBody, limit: usize) -> Result<Bytes, String> {
    match collect_limited(b, limit).await.map_err(|e| e.to_string())? {
        Collected::Complete(b) => Ok(b),
        Collected::TooLarge(_) => Err("body too large".into()),
    }
}
