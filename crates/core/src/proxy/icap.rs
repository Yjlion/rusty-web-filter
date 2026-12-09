//! ICAP (RFC 3507) adaptation service: lets an existing proxy (Squid) hand
//! requests and responses to the same addon pipeline the proxy listeners use.
//!
//! Protocol notes kept from the original: the client IP comes from
//! `X-Client-IP` (the peer is Squid); proxy auth and the management redirect
//! are skipped for ICAP flows; REQMOD stays silent unless it terminates the
//! transaction; RESPMOD runs the request phase then the response phase so
//! one `requests` row records the real status; never infer "blocked" from a
//! response existing (RESPMOD parks the upstream response there).

use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use url::Url;

use super::body::{Body, decode, filter_accept_encoding};
use super::engine::{ConnInfo, Engine};
use super::flow::{Flow, FlowResponse, Frontend};
use super::hostgate::{connection_url, host_filter_verdict};

const MAX_HEADER_BYTES: usize = 64 << 10;
const IDLE: std::time::Duration = std::time::Duration::from_secs(120);

#[derive(Debug, Default)]
pub struct IcapRequest {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub req_head: Option<Vec<u8>>,
    pub res_head: Option<Vec<u8>>,
    pub has_body: bool,
    pub preview: Option<usize>,
    pub allow_204: bool,
}

impl IcapRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn client_ip(&self) -> Option<String> {
        ["X-Client-IP", "X-Forwarded-For"].iter().find_map(|h| {
            let v = self.header(h)?.split(',').next()?.trim().to_string();
            (!v.is_empty()).then_some(v)
        })
    }
}

/// `Encapsulated` header entries, sorted by offset.
pub fn parse_encapsulated(v: &str) -> Result<Vec<(String, usize)>, String> {
    let mut out = vec![];
    for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (n, o) = part.split_once('=').ok_or_else(|| format!("malformed Encapsulated entry {part:?}"))?;
        let o: usize = o.trim().parse().map_err(|_| format!("malformed Encapsulated offset in {part:?}"))?;
        out.push((n.trim().to_ascii_lowercase(), o));
    }
    out.sort_by_key(|e| e.1);
    Ok(out)
}

async fn read_line<R: AsyncBufReadExt + Unpin>(r: &mut R, limit: usize) -> std::io::Result<String> {
    let mut buf = Vec::new();
    let n = (&mut *r).take(limit as u64 + 2).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    if !buf.ends_with(b"\n") {
        return Err(std::io::Error::other("line too long"));
    }
    while buf.ends_with(b"\n") || buf.ends_with(b"\r") {
        buf.pop();
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub async fn read_request_head<R: AsyncBufReadExt + Unpin>(r: &mut R) -> std::io::Result<IcapRequest> {
    let line = read_line(r, 8192).await?;
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 3 || !f[2].to_ascii_uppercase().starts_with("ICAP/") {
        return Err(std::io::Error::other(format!("malformed request line {line:?}")));
    }
    let mut req = IcapRequest { method: f[0].to_ascii_uppercase(), uri: f[1].to_string(), ..Default::default() };
    let mut total = 0;
    loop {
        let l = read_line(r, 8192).await?;
        if l.is_empty() {
            break;
        }
        total += l.len();
        if total > MAX_HEADER_BYTES {
            return Err(std::io::Error::other("ICAP header too large"));
        }
        if let Some((k, v)) = l.split_once(':') {
            req.headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    req.preview = req.header("Preview").and_then(|v| v.trim().parse().ok());
    req.allow_204 =
        req.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Allow")).any(|(_, v)| v.split(',').any(|t| t.trim() == "204"));
    let entries = parse_encapsulated(req.header("Encapsulated").unwrap_or("")).map_err(std::io::Error::other)?;
    for (i, (name, off)) in entries.iter().enumerate() {
        if matches!(name.as_str(), "req-body" | "res-body" | "opt-body" | "null-body") {
            req.has_body = name != "null-body";
            break;
        }
        let next = entries.get(i + 1).ok_or_else(|| std::io::Error::other(format!("Encapsulated part {name:?} is unbounded")))?.1;
        let len = next
            .checked_sub(*off)
            .filter(|l| *l <= MAX_HEADER_BYTES)
            .ok_or_else(|| std::io::Error::other("bad Encapsulated length"))?;
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).await?;
        match name.as_str() {
            "req-hdr" => req.req_head = Some(buf),
            "res-hdr" => req.res_head = Some(buf),
            other => return Err(std::io::Error::other(format!("unexpected Encapsulated part {other:?}"))),
        }
    }
    Ok(req)
}

/// Where a chunked body read stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tail {
    /// The terminating zero-size chunk was read (`ieof` set on it).
    Done { ieof: bool },
    /// `limit` was reached: `in_chunk` bytes of the current chunk are still
    /// unread, then more chunks. The stream must be relayed or drained.
    Overflow { in_chunk: usize },
}

impl Tail {
    pub fn overflowed(self) -> bool {
        matches!(self, Tail::Overflow { .. })
    }
}

async fn chunk_size<R: AsyncBufReadExt + Unpin>(r: &mut R) -> std::io::Result<(usize, bool)> {
    let line = read_line(r, 1024).await?;
    let (size, ext) = line.split_once(';').unwrap_or((line.as_str(), ""));
    let n = usize::from_str_radix(size.trim(), 16).map_err(|_| std::io::Error::other(format!("bad chunk size {size:?}")))?;
    Ok((n, ext.split(';').any(|p| p.trim().eq_ignore_ascii_case("ieof"))))
}

async fn chunk_end<R: AsyncBufReadExt + Unpin>(r: &mut R) -> std::io::Result<()> {
    if !read_line(r, 2).await?.is_empty() {
        return Err(std::io::Error::other("expected CRLF after chunk"));
    }
    Ok(())
}

async fn trailers<R: AsyncBufReadExt + Unpin>(r: &mut R) -> std::io::Result<()> {
    while !read_line(r, 1024).await?.is_empty() {}
    Ok(())
}

/// Append a chunked body to `buf` until it ends or `buf` reaches `limit`;
/// in the latter case the rest stays unread (see [`Tail::Overflow`]).
pub async fn read_chunks<R: AsyncBufReadExt + Unpin>(r: &mut R, buf: &mut Vec<u8>, limit: usize) -> std::io::Result<Tail> {
    loop {
        let (size, ieof) = chunk_size(r).await?;
        if size == 0 {
            trailers(r).await?;
            return Ok(Tail::Done { ieof });
        }
        let take = size.min(limit.saturating_sub(buf.len()));
        let start = buf.len();
        buf.resize(start + take, 0);
        r.read_exact(&mut buf[start..]).await?;
        if size > take {
            return Ok(Tail::Overflow { in_chunk: size - take });
        }
        chunk_end(r).await?;
    }
}

/// Read and discard what is left of a body after [`read_chunks`].
async fn drain<R: AsyncBufReadExt + Unpin>(r: &mut R, tail: Tail) -> std::io::Result<()> {
    let Tail::Overflow { in_chunk } = tail else { return Ok(()) };
    let mut skip = in_chunk;
    loop {
        tokio::io::copy(&mut (&mut *r).take(skip as u64), &mut tokio::io::sink()).await?;
        chunk_end(r).await?;
        let (size, _) = chunk_size(r).await?;
        if size == 0 {
            return trailers(r).await;
        }
        skip = size;
    }
}

/// Write `prefix` as a chunk, then relay the rest of the client's body
/// (if `tail` overflowed) chunk by chunk, then the last chunk.
async fn relay<R, W>(r: &mut R, w: &mut W, prefix: &[u8], tail: Tail) -> std::io::Result<()>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWrite + Unpin,
{
    if !prefix.is_empty() {
        w.write_all(format!("{:x}\r\n", prefix.len()).as_bytes()).await?;
        w.write_all(prefix).await?;
        w.write_all(b"\r\n").await?;
    }
    if let Tail::Overflow { in_chunk } = tail {
        let mut size = in_chunk;
        loop {
            w.write_all(format!("{size:x}\r\n").as_bytes()).await?;
            let n = tokio::io::copy(&mut (&mut *r).take(size as u64), w).await?;
            if n != size as u64 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            chunk_end(r).await?;
            w.write_all(b"\r\n").await?;
            let (next, _) = chunk_size(r).await?;
            if next == 0 {
                trailers(r).await?;
                break;
            }
            size = next;
        }
    }
    w.write_all(b"0\r\n\r\n").await
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 16);
    if !body.is_empty() {
        out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn reason(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "ICAP Service Not Found",
        405 => "Method Not Allowed For Service",
        500 => "Server Error",
        501 => "Not Implemented",
        _ => "Unknown",
    }
}

/// What the service answers.
pub enum IcapReply {
    NoContent,
    Status(u16),
    Options(Vec<(String, String)>),
    /// An encapsulated HTTP request head (+ optional body).
    Request(Vec<u8>, Option<Vec<u8>>),
    /// An encapsulated HTTP response head + optional body (none for HEAD,
    /// 204 and 304 responses).
    Response(Vec<u8>, Option<Vec<u8>>),
}

pub fn render_reply(code: u16, istag: &str, reply: &IcapReply) -> Vec<u8> {
    let mut head = format!("ICAP/1.0 {code} {}\r\nISTag: {istag}\r\n", reason(code));
    let (encap, parts, body): (String, Vec<u8>, Option<&[u8]>) = match reply {
        IcapReply::Request(h, b) => {
            let e = if b.is_some() {
                format!("req-hdr=0, req-body={}", h.len())
            } else {
                format!("req-hdr=0, null-body={}", h.len())
            };
            (e, h.clone(), b.as_deref())
        }
        IcapReply::Response(h, b) => {
            let e = if b.is_some() {
                format!("res-hdr=0, res-body={}", h.len())
            } else {
                format!("res-hdr=0, null-body={}", h.len())
            };
            (e, h.clone(), b.as_deref())
        }
        IcapReply::Options(hs) => {
            for (k, v) in hs {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            ("null-body=0".into(), vec![], None)
        }
        _ => ("null-body=0".into(), vec![], None),
    };
    head.push_str(&format!("Encapsulated: {encap}\r\n\r\n"));
    let mut out = head.into_bytes();
    out.extend_from_slice(&parts);
    if let Some(b) = body {
        out.extend_from_slice(&chunked(b));
    }
    out
}

/// A 200 whose encapsulated body follows as a stream (see [`relay`]).
fn render_relay_head(istag: &str, part: &str, head: &[u8]) -> Vec<u8> {
    let mut out = format!("ICAP/1.0 200 OK\r\nISTag: {istag}\r\nEncapsulated: {part}-hdr=0, {part}-body={}\r\n\r\n", head.len())
        .into_bytes();
    out.extend_from_slice(head);
    out
}

pub fn methods_for_service(uri: &str) -> &'static str {
    let path = match uri.find("://") {
        Some(i) => uri[i + 3..].find('/').map(|j| &uri[i + 3 + j..]).unwrap_or("/"),
        None => uri,
    }
    .to_ascii_lowercase();
    if path.contains("resp") {
        "RESPMOD"
    } else if path.contains("req") {
        "REQMOD"
    } else {
        "REQMOD, RESPMOD"
    }
}

// ------------------------------------------------------------------ HTTP heads

struct HttpReqHead {
    method: Method,
    target: String,
    headers: HeaderMap,
}

struct HttpResHead {
    status: u16,
    reason: String,
    headers: HeaderMap,
}

fn to_headers(hs: &[httparse::Header<'_>]) -> HeaderMap {
    let mut m = HeaderMap::new();
    for h in hs {
        if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(h.name.as_bytes()), HeaderValue::from_bytes(h.value)) {
            m.append(k, v);
        }
    }
    m
}

fn parse_req_head(b: &[u8]) -> Option<HttpReqHead> {
    let mut hs = [httparse::EMPTY_HEADER; 128];
    let mut r = httparse::Request::new(&mut hs);
    r.parse(b).ok()?;
    Some(HttpReqHead { method: r.method?.parse().ok()?, target: r.path?.to_string(), headers: to_headers(r.headers) })
}

fn parse_res_head(b: &[u8]) -> Option<HttpResHead> {
    let mut hs = [httparse::EMPTY_HEADER; 128];
    let mut r = httparse::Response::new(&mut hs);
    r.parse(b).ok()?;
    Some(HttpResHead { status: r.code?, reason: r.reason.unwrap_or("").to_string(), headers: to_headers(r.headers) })
}

/// `body_len`: the length of the body sent with this head, or `None` to keep
/// the message's own `Content-Length` (body relayed unchanged, or no body as
/// for HEAD). `Transfer-Encoding` is always dropped: ICAP carries the body.
fn write_headers(out: &mut String, h: &HeaderMap, body_len: Option<usize>) {
    for (k, v) in h {
        if k == http::header::TRANSFER_ENCODING || (k == http::header::CONTENT_LENGTH && body_len.is_some()) {
            continue;
        }
        out.push_str(&format!("{}: {}\r\n", k, String::from_utf8_lossy(v.as_bytes())));
    }
    if let Some(n) = body_len {
        out.push_str(&format!("Content-Length: {n}\r\n"));
    }
    out.push_str("\r\n");
}

fn render_req_head(method: &Method, target: &str, h: &HeaderMap, body_len: Option<usize>) -> Vec<u8> {
    let mut s = format!("{method} {target} HTTP/1.1\r\n");
    write_headers(&mut s, h, body_len);
    s.into_bytes()
}

fn render_res_head(status: u16, reason: &str, h: &HeaderMap, body_len: Option<usize>) -> Vec<u8> {
    let reason = if reason.is_empty() {
        StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("")
    } else {
        reason
    };
    let mut s = format!("HTTP/1.1 {status} {reason}\r\n");
    write_headers(&mut s, h, body_len);
    s.into_bytes()
}

// ------------------------------------------------------------------ the bridge

struct Txn {
    flow: Flow,
    req: HttpReqHead,
    request_modified: bool,
    blocked: bool,
    finished: bool,
    /// Header-only response changes waiting for the raw body to re-send.
    header_change: Option<(u16, HeaderMap)>,
}

fn absolute_url(h: &HttpReqHead, icap_uri: &str) -> Option<Url> {
    if h.method == Method::CONNECT {
        return Url::parse(&format!("https://{}/", h.target)).ok();
    }
    if h.target.contains("://") {
        return Url::parse(&h.target).ok();
    }
    let host = h.headers.get(http::header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let https = host.ends_with(":443") || icap_uri.to_ascii_lowercase().starts_with("icaps://");
    Url::parse(&format!("{}://{host}{}", if https { "https" } else { "http" }, h.target)).ok()
}

/// What [`Service::decide`] concluded.
enum Decision {
    /// Leave the message alone: 204 where allowed, else echo it.
    Unmodified,
    /// A complete answer.
    Reply(IcapReply),
    /// Send this (request or response) head, then the client's body
    /// unchanged: used once the body is too large to hold.
    Relay(Vec<u8>),
}

struct Service {
    engine: Arc<Engine>,
    cfg: crate::models::IcapConfig,
    peer_ip: String,
}

impl Service {
    async fn request_phase(&self, ireq: &IcapRequest) -> Option<Txn> {
        let mut head = parse_req_head(ireq.req_head.as_deref()?)?;
        let url = absolute_url(&head, &ireq.uri)?;
        let client_ip =
            if self.cfg.trust_client_ip_header { ireq.client_ip() } else { None }.unwrap_or_else(|| self.peer_ip.clone());
        let mut flow = Flow::new(self.engine.rt.clone(), head.method.clone(), url);
        flow.client_ip = client_ip;
        flow.frontend = Frontend::Icap;
        let mut txn = Txn {
            flow,
            req: HttpReqHead { method: head.method.clone(), target: head.target.clone(), headers: HeaderMap::new() },
            request_modified: false,
            blocked: false,
            finished: false,
            header_change: None,
        };
        if head.method == Method::CONNECT {
            // Only host-level rules can decide a tunnel.
            let host = txn.flow.host();
            let port = txn.flow.url.port_or_known_default().unwrap_or(443);
            let policy = self.engine.rt.get_policy(&txn.flow.client_ip);
            txn.flow.policy = policy.clone();
            let v = host_filter_verdict(Some(&self.engine.rt.categories), policy.as_deref(), &host);
            if v.blocked {
                if let Ok(u) = Url::parse(&connection_url(&host, port)) {
                    txn.flow.url = u;
                }
                txn.flow.block(&v.reason, &v.component);
                if let Some(r) = txn.flow.response.as_mut() {
                    r.status = StatusCode::FORBIDDEN;
                }
                txn.blocked = true;
            }
            txn.req = head;
            return Some(txn);
        }
        if self.cfg.normalize_accept_encoding
            && let Some(ae) = head.headers.get(http::header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok())
        {
            let f = filter_accept_encoding(ae);
            if f != ae {
                if f.is_empty() {
                    head.headers.remove(http::header::ACCEPT_ENCODING);
                } else {
                    head.headers.insert(http::header::ACCEPT_ENCODING, HeaderValue::from_str(&f).unwrap());
                }
                txn.request_modified = true;
            }
        }
        txn.flow.req_headers = head.headers.clone();
        let before_url = txn.flow.url.clone();
        self.engine.pipeline.run_request(&mut txn.flow).await;
        txn.blocked = txn.flow.response.is_some();
        if txn.flow.wf_action == "modified" || txn.flow.url != before_url || txn.flow.req_headers != head.headers {
            txn.request_modified = true;
        }
        head.headers = txn.flow.req_headers.clone();
        if txn.flow.url != before_url {
            head.target = if head.target.contains("://") {
                txn.flow.url.to_string()
            } else {
                let mut t = txn.flow.url.path().to_string();
                if let Some(q) = txn.flow.url.query() {
                    t = format!("{t}?{q}");
                }
                t
            };
        }
        txn.req = head;
        Some(txn)
    }

    async fn finish(&self, txn: &mut Txn) {
        if !txn.finished {
            txn.finished = true;
            self.engine.pipeline.run_response(&mut txn.flow).await;
        }
    }

    async fn block_reply(&self, txn: &mut Txn) -> IcapReply {
        self.finish(txn).await;
        let r = txn.flow.response.as_ref().unwrap();
        let body = r.body_bytes().cloned().unwrap_or_default().to_vec();
        IcapReply::Response(render_res_head(r.status.as_u16(), "", &r.headers, Some(body.len())), Some(body))
    }

    /// Decide with the body so far. None = ask for the rest (100 Continue).
    /// `truncated`: the body stopped at `max_body_bytes` and the rest is
    /// still unread, so the only answers that can carry it are
    /// `Unmodified` and `Relay`.
    async fn decide(
        &self,
        ireq: &IcapRequest,
        txn: &mut Option<Txn>,
        body: &[u8],
        complete: bool,
        truncated: bool,
    ) -> Option<Decision> {
        if txn.is_none() {
            *txn = self.request_phase(ireq).await;
        }
        let Some(t) = txn.as_mut() else { return Some(Decision::Unmodified) };
        if t.blocked {
            return Some(Decision::Reply(self.block_reply(t).await));
        }
        if ireq.method == "REQMOD" {
            if !t.request_modified {
                return Some(Decision::Unmodified);
            }
            if ireq.has_body && !complete {
                return None;
            }
            if truncated {
                return Some(Decision::Relay(render_req_head(&t.req.method, &t.req.target, &t.req.headers, None)));
            }
            let b = ireq.has_body.then(|| body.to_vec());
            let len = b.as_ref().map(|b| b.len());
            return Some(Decision::Reply(IcapReply::Request(
                render_req_head(&t.req.method, &t.req.target, &t.req.headers, len),
                b,
            )));
        }
        // RESPMOD
        let Some(res) = ireq.res_head.as_deref().and_then(parse_res_head) else { return Some(Decision::Unmodified) };
        if t.flow.response.is_none() {
            t.flow.response = Some(FlowResponse {
                status: StatusCode::from_u16(res.status).unwrap_or(StatusCode::OK),
                headers: res.headers.clone(),
                body: Body::Empty,
                synthetic: false,
            });
        }
        if let Some((status, h)) = t.header_change.clone() {
            if !complete {
                return None;
            }
            return Some(header_only(status, &h, ireq.has_body, body, truncated));
        }
        let declared =
            res.headers.get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<i64>().ok());
        let wants = ireq.has_body && self.engine.pipeline.wants_response_body(&t.flow);
        if !wants || truncated || declared.is_some_and(|n| n > self.cfg.max_body_bytes) {
            // Nothing will inspect this body (or it is too large): don't pull it.
            if let Some(r) = t.flow.response.as_mut() {
                r.body = Body::Stream(Body::Empty.into_http());
            }
            self.finish(t).await;
            let r = t.flow.response.as_ref().unwrap();
            if r.headers == res.headers && r.status.as_u16() == res.status {
                return Some(Decision::Unmodified);
            }
            // Headers changed (e.g. Alt-Svc stripped): re-send them with the
            // untouched body (which keeps its Content-Encoding).
            let (status, h) = (r.status.as_u16(), r.headers.clone());
            t.header_change = Some((status, h.clone()));
            if ireq.has_body && !complete {
                return None;
            }
            return Some(header_only(status, &h, ireq.has_body, body, truncated));
        }
        if !complete {
            return None;
        }
        let enc = res.headers.get(http::header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let Some(decoded) = decode(body, &enc, self.cfg.max_body_bytes as usize * 4) else {
            self.finish(t).await;
            return Some(Decision::Unmodified);
        };
        if let Some(r) = t.flow.response.as_mut() {
            r.set_body(decoded.clone());
        }
        let before = res.headers.clone();
        self.finish(t).await;
        let r = t.flow.response.as_ref().unwrap();
        let out = r.body_bytes().cloned().unwrap_or_default();
        let mut h_after = r.headers.clone();
        let mut h_cmp = before.clone();
        for h in [&mut h_after, &mut h_cmp] {
            h.remove(http::header::CONTENT_ENCODING);
            h.remove(http::header::CONTENT_LENGTH);
            h.remove(http::header::TRANSFER_ENCODING);
        }
        if out[..] == decoded[..] && h_after == h_cmp && r.status.as_u16() == res.status {
            return Some(Decision::Unmodified);
        }
        let rs = if r.status.as_u16() == res.status { res.reason.as_str() } else { "" };
        Some(Decision::Reply(IcapReply::Response(
            render_res_head(r.status.as_u16(), rs, &h_after, Some(out.len())),
            Some(out.to_vec()),
        )))
    }
}

/// A response whose headers changed but whose body is passed on untouched.
fn header_only(status: u16, h: &HeaderMap, has_body: bool, body: &[u8], truncated: bool) -> Decision {
    if !has_body {
        return Decision::Reply(IcapReply::Response(render_res_head(status, "", h, None), None));
    }
    if truncated {
        return Decision::Relay(render_res_head(status, "", h, None));
    }
    Decision::Reply(IcapReply::Response(render_res_head(status, "", h, Some(body.len())), Some(body.to_vec())))
}

pub async fn serve<IO>(engine: Arc<Engine>, io: IO, conn: ConnInfo)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (r, mut w) = tokio::io::split(io);
    let mut r = BufReader::new(r);
    let istag = |e: &Engine| format!("\"wf-{}\"", e.rt.generation());
    loop {
        let cfg = engine.rt.settings().icap.clone();
        let ireq = match tokio::time::timeout(IDLE, read_request_head(&mut r)).await {
            Ok(Ok(q)) => q,
            Ok(Err(e)) => {
                if e.kind() != std::io::ErrorKind::UnexpectedEof {
                    let _ = w.write_all(&render_reply(400, &istag(&engine), &IcapReply::Status(400))).await;
                }
                return;
            }
            Err(_) => return,
        };
        let svc = Service { engine: engine.clone(), cfg: cfg.clone(), peer_ip: conn.client_ip.clone() };
        let preview = if cfg.preview_size > 0 { cfg.preview_size as usize } else { 4096 };
        let reply: IcapReply = match ireq.method.as_str() {
            "OPTIONS" => IcapReply::Options(vec![
                ("Methods".into(), methods_for_service(&ireq.uri).into()),
                ("Service".into(), "WebFilter ICAP".into()),
                ("Allow".into(), "204".into()),
                ("Preview".into(), preview.to_string()),
                ("Transfer-Preview".into(), "*".into()),
                ("Transfer-Ignore".into(), "iso,zip,gz,bz2,xz,7z,rar,exe,msi,dmg,deb,rpm,mp4,mkv,avi,mov,webm,mp3,flac".into()),
                ("Max-Connections".into(), "256".into()),
                ("Options-TTL".into(), "600".into()),
            ]),
            "REQMOD" | "RESPMOD" => {
                // Never truncate inside the preview: the client is waiting
                // for 100 Continue at its end.
                let max = (cfg.max_body_bytes.max(1) as usize).max(preview);
                let mut txn = None;
                let mut body = Vec::new();
                let mut tail = Tail::Done { ieof: true };
                if ireq.has_body {
                    let Ok(t) = read_chunks(&mut r, &mut body, max).await else { return };
                    tail = t;
                }
                // The client sent a preview and waits for our verdict on it.
                let in_preview = ireq.has_body && ireq.preview.is_some() && tail == Tail::Done { ieof: false };
                let mut answered_preview = in_preview;
                let mut decision = svc.decide(&ireq, &mut txn, &body, !in_preview, tail.overflowed()).await;
                if decision.is_none() {
                    if !in_preview || w.write_all(b"ICAP/1.0 100 Continue\r\n\r\n").await.is_err() {
                        return;
                    }
                    answered_preview = false;
                    let Ok(t) = read_chunks(&mut r, &mut body, max).await else { return };
                    tail = t;
                    decision = svc.decide(&ireq, &mut txn, &body, true, tail.overflowed()).await;
                }
                let decision = decision.unwrap_or(Decision::Unmodified);
                // A 204 is always allowed in answer to a preview (RFC 3507
                // 4.5); otherwise only with `Allow: 204`. Squid leaves that
                // out when it cannot keep a copy of the body (large or of
                // unknown length), so then the message is echoed back.
                let res = match decision {
                    Decision::Unmodified if answered_preview || ireq.allow_204 => {
                        if drain(&mut r, tail).await.is_err() {
                            return;
                        }
                        w.write_all(&render_reply(204, &istag(&engine), &IcapReply::NoContent)).await
                    }
                    Decision::Unmodified => match echo_unmodified(&ireq) {
                        Some((part, head)) if ireq.has_body => {
                            match w.write_all(&render_relay_head(&istag(&engine), part, &head)).await {
                                Ok(()) => relay(&mut r, &mut w, &body, tail).await,
                                Err(e) => Err(e),
                            }
                        }
                        Some(("res", head)) => {
                            w.write_all(&render_reply(200, &istag(&engine), &IcapReply::Response(head, None))).await
                        }
                        Some((_, head)) => {
                            w.write_all(&render_reply(200, &istag(&engine), &IcapReply::Request(head, None))).await
                        }
                        None => w.write_all(&render_reply(204, &istag(&engine), &IcapReply::NoContent)).await,
                    },
                    Decision::Relay(head) => {
                        let part = if ireq.method == "REQMOD" { "req" } else { "res" };
                        match w.write_all(&render_relay_head(&istag(&engine), part, &head)).await {
                            Ok(()) => relay(&mut r, &mut w, &body, tail).await,
                            Err(e) => Err(e),
                        }
                    }
                    Decision::Reply(rep) => {
                        // A final answer to a preview ends the message; past
                        // it, unread body bytes are skipped.
                        if !answered_preview && drain(&mut r, tail).await.is_err() {
                            return;
                        }
                        w.write_all(&render_reply(200, &istag(&engine), &rep)).await
                    }
                };
                if res.is_err() {
                    return;
                }
                if ireq.header("Connection").is_some_and(|c| c.eq_ignore_ascii_case("close")) {
                    return;
                }
                continue;
            }
            _ => IcapReply::Status(501),
        };
        let code = match &reply {
            IcapReply::Status(c) => *c,
            _ => 200,
        };
        if w.write_all(&render_reply(code, &istag(&engine), &reply)).await.is_err() {
            return;
        }
        if ireq.header("Connection").is_some_and(|c| c.eq_ignore_ascii_case("close")) {
            return;
        }
    }
}

/// The part (`req`/`res`) and head to echo for an unmodified message when a
/// 204 is not allowed: the response for RESPMOD, else the request.
fn echo_unmodified(ireq: &IcapRequest) -> Option<(&'static str, Vec<u8>)> {
    if ireq.method == "RESPMOD"
        && let Some(h) = &ireq.res_head
    {
        return Some(("res", h.clone()));
    }
    ireq.req_head.clone().map(|h| ("req", h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parse_and_render() {
        let http = b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let raw = format!(
            "REQMOD icap://127.0.0.1/req ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\nX-Client-IP: 10.0.0.9\r\nPreview: 0\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n{}",
            http.len(),
            String::from_utf8_lossy(http)
        );
        let mut r = BufReader::new(raw.as_bytes());
        let q = read_request_head(&mut r).await.unwrap();
        assert_eq!(q.method, "REQMOD");
        assert!(q.allow_204 && !q.has_body);
        assert_eq!(q.preview, Some(0));
        assert_eq!(q.client_ip().as_deref(), Some("10.0.0.9"));
        assert_eq!(q.req_head.as_deref(), Some(&http[..]));
        let mut c = BufReader::new(&b"5\r\nhello\r\n0; ieof\r\n\r\n"[..]);
        let mut b = vec![];
        assert_eq!(read_chunks(&mut c, &mut b, 10).await.unwrap(), Tail::Done { ieof: true });
        assert_eq!(b, b"hello");
        let out = render_reply(200, "\"t\"", &IcapReply::Response(b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), Some(b"ab".to_vec())));
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("Encapsulated: res-hdr=0, res-body=19\r\n\r\nHTTP/1.1 200 OK\r\n\r\n2\r\nab\r\n0\r\n\r\n"));
        assert_eq!(methods_for_service("icap://h/respmod"), "RESPMOD");
    }

    const BODY: &[u8] = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nNEXT";

    #[tokio::test]
    async fn overflow_then_relay() {
        let mut r = BufReader::new(BODY);
        let mut b = vec![];
        let tail = read_chunks(&mut r, &mut b, 7).await.unwrap();
        assert_eq!((b.as_slice(), tail), (&b"hello w"[..], Tail::Overflow { in_chunk: 4 }));
        let mut out = vec![];
        relay(&mut r, &mut out, &b, tail).await.unwrap();
        assert_eq!(out, b"7\r\nhello w\r\n4\r\norld\r\n0\r\n\r\n");
        // The stream is left at the next message.
        let mut rest = String::new();
        r.read_to_string(&mut rest).await.unwrap();
        assert_eq!(rest, "NEXT");
    }

    #[tokio::test]
    async fn overflow_then_drain() {
        for limit in [0, 3, 5, 8] {
            let mut r = BufReader::new(BODY);
            let mut b = vec![];
            let tail = read_chunks(&mut r, &mut b, limit).await.unwrap();
            assert!(tail.overflowed());
            drain(&mut r, tail).await.unwrap();
            let mut rest = String::new();
            r.read_to_string(&mut rest).await.unwrap();
            assert_eq!(rest, "NEXT", "limit {limit}");
        }
    }

    #[test]
    fn heads_keep_content_length_only_when_relayed() {
        let mut h = HeaderMap::new();
        h.insert("content-length", "99".parse().unwrap());
        h.insert("transfer-encoding", "chunked".parse().unwrap());
        let kept = String::from_utf8(render_res_head(200, "", &h, None)).unwrap();
        assert!(kept.contains("content-length: 99") && !kept.contains("chunked"), "{kept}");
        let set = String::from_utf8(render_res_head(200, "", &h, Some(3))).unwrap();
        assert!(set.contains("Content-Length: 3") && !set.contains("99"), "{set}");
    }
}
