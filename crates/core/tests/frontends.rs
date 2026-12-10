mod common;

use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use common::*;
use http_body_util::Full;
use hyper::Response;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use webfilter_core::models::{Policy, TextClassifierMode};

/// Minimal SOCKS5 CONNECT; returns the stream after a successful reply.
async fn socks5_connect(proxy: std::net::SocketAddr, host: &str, port: u16) -> Result<tokio::net::TcpStream, u8> {
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(b, [5, 0]);
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    if rep[1] != 0 { Err(rep[1]) } else { Ok(s) }
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5_connect_filtered() {
    let origin = http_origin(Arc::new(|r| text(&format!("socks ok {}", r.uri().path())))).await;
    let mut p = Policy::named("default");
    p.url_filter.enabled = true;
    p.url_filter.block = vec!["*/nope".into()];
    p.mitm.sites = vec!["blocked.test".into()];
    p.url_filter.block.push("blocked.test".into());
    let h = Harness::with_settings(vec![p], |s| s.proxy_listen = vec!["socks5@127.0.0.1:0".into()]).await;
    // Plain HTTP inside the tunnel is intercepted and filtered.
    let mut s = socks5_connect(h.proxy_addr, "127.0.0.1", origin.port()).await.unwrap();
    s.write_all(format!("GET /hello HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", origin.port()).as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.contains("socks ok /hello"), "{out}");
    let mut s = socks5_connect(h.proxy_addr, "127.0.0.1", origin.port()).await.unwrap();
    s.write_all(format!("GET /nope HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", origin.port()).as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.contains("Access Blocked"), "{out}");
    // Spliced + blocked host is refused with reply 0x02.
    assert_eq!(socks5_connect(h.proxy_addr, "blocked.test", 443).await.unwrap_err(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn content_filters_through_proxy() {
    let origin = http_origin(Arc::new(|r| {
        let body = match r.uri().path() {
            "/swear" => {
                "<html lang=\"en\"><head></head><body><p>what the fuck is this</p><script>var fuck=1</script></body></html>"
                    .to_string()
            }
            "/ads" => "<html><head></head><body><div class=\"ad-banner\">x</div></body></html>".to_string(),
            "/porn" => "<html><body>porn xxx nude</body></html>".to_string(),
            p => format!("path={p} query={}", r.uri().query().unwrap_or("")),
        };
        let mut gz = flate2::write::GzEncoder::new(vec![], Default::default());
        gz.write_all(body.as_bytes()).unwrap();
        Response::builder()
            .header("content-type", "text/html")
            .header("content-encoding", "gzip")
            .body(Full::new(Bytes::from(gz.finish().unwrap())))
            .unwrap()
    }))
    .await;
    let mut p = Policy::named("default");
    p.text_classifier.enabled = true;
    p.text_classifier.mode = TextClassifierMode::Both;
    p.adblock.enabled = true;
    p.adblock.lists = vec!["test".into()];
    p.safesearch.enabled = true;
    let h = Harness::with_settings(vec![p], |s| {
        s.adblock.custom_lists =
            vec![webfilter_core::models::AdblockListSource { name: "test".into(), url: "http://unused.invalid/".into() }];
    })
    .await;
    // Install the "test" list directly and compile it synchronously.
    let mut gz = flate2::write::GzEncoder::new(vec![], Default::default());
    gz.write_all(b"##.ad-banner\n||ads.test^\n").unwrap();
    std::fs::create_dir_all(h.path("adblock")).unwrap();
    std::fs::write(h.path("adblock/test.txt.gz"), gz.finish().unwrap()).unwrap();
    h.rt.adblock.engine_sync(&["test".into()]).unwrap();

    let c = h.client();
    let t = c.get(format!("http://{origin}/swear")).send().await.unwrap().text().await.unwrap();
    assert!(t.contains("what the **** is this") && t.contains("var fuck=1"), "{t}");
    let t = c.get(format!("http://{origin}/porn")).send().await.unwrap().text().await.unwrap();
    assert!(t.contains("Adult text content detected"), "{t}");
    let t = c.get(format!("http://{origin}/ads")).send().await.unwrap().text().await.unwrap();
    assert!(t.contains(".ad-banner{display:none!important}"), "{t}");
    let r = c.get("http://ads.test/pixel.gif").header("sec-fetch-dest", "image").send().await.unwrap();
    assert_eq!(r.headers()["content-type"], "image/gif");
    h.rt.logs.flush();
    let blocks = h.rt.logs.reader().tail("blocks", 10);
    assert!(blocks.iter().any(|b| b["component"] == "adblock"), "{blocks:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn icap_reqmod_and_respmod() {
    let mut p = Policy::named("default");
    p.url_filter.enabled = true;
    p.url_filter.block = vec!["blocked.test".into()];
    p.text_classifier.enabled = true;
    p.text_classifier.mode = TextClassifierMode::Censor;
    let h = Harness::with_settings(vec![p], |s| s.proxy_listen = vec!["icap@127.0.0.1:0".into()]).await;
    let mut s = tokio::net::TcpStream::connect(h.proxy_addr).await.unwrap();
    let send = |req: String| req.into_bytes();

    // OPTIONS
    s.write_all(&send("OPTIONS icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: x\r\nEncapsulated: null-body=0\r\n\r\n".into()))
        .await
        .unwrap();
    let resp = read_icap(&mut s).await;
    assert!(resp.starts_with("ICAP/1.0 200") && resp.contains("Methods: REQMOD"), "{resp}");

    // REQMOD for a blocked URL -> block page.
    let http = "GET http://blocked.test/ HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
    s.write_all(&send(format!(
        "REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nX-Client-IP: 10.1.2.3\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n{http}",
        http.len()
    )))
    .await
    .unwrap();
    let resp = read_icap(&mut s).await;
    assert!(resp.starts_with("ICAP/1.0 200") && resp.contains("Access Blocked"), "{resp}");

    // REQMOD for an allowed URL -> 204.
    let http = "GET http://fine.test/ HTTP/1.1\r\nHost: fine.test\r\n\r\n";
    s.write_all(&send(format!(
        "REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n{http}",
        http.len()
    )))
    .await
    .unwrap();
    assert!(read_icap(&mut s).await.starts_with("ICAP/1.0 204"));

    // RESPMOD with preview: censor needs the body -> 100 Continue -> modified.
    let req = "GET http://fine.test/page HTTP/1.1\r\nHost: fine.test\r\n\r\n";
    let res = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 30\r\n\r\n";
    let body = "<p>what the fuck is this</p>\n";
    let hdr = format!(
        "RESPMOD icap://127.0.0.1/respmod ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nPreview: 4\r\nEncapsulated: req-hdr=0, res-hdr={}, res-body={}\r\n\r\n{req}{res}",
        req.len(),
        req.len() + res.len()
    );
    s.write_all(hdr.as_bytes()).await.unwrap();
    s.write_all(format!("4\r\n{}\r\n0\r\n\r\n", &body[..4]).as_bytes()).await.unwrap();
    let cont = read_icap(&mut s).await;
    assert!(cont.starts_with("ICAP/1.0 100"), "{cont}");
    s.write_all(format!("{:x}\r\n{}\r\n0\r\n\r\n", body.len() - 4, &body[4..]).as_bytes()).await.unwrap();
    let resp = read_icap(&mut s).await;
    assert!(resp.starts_with("ICAP/1.0 200") && resp.contains("what the **** is this"), "{resp}");
}

/// Squid leaves out `Allow: 204` when it cannot keep a copy of the body;
/// then an unmodified message must be echoed with its body, and bodies over
/// `max_body_bytes` are relayed rather than cut.
#[tokio::test(flavor = "multi_thread")]
async fn icap_echo_and_relay_bodies() {
    let mut p = Policy::named("default");
    p.text_classifier.enabled = true;
    p.text_classifier.mode = TextClassifierMode::Censor;
    let h = Harness::with_settings(vec![p], |s| {
        s.proxy_listen = vec!["icap@127.0.0.1:0".into()];
        s.icap.preview_size = 16;
        s.icap.max_body_bytes = 64;
    })
    .await;
    let mut s = tokio::net::TcpStream::connect(h.proxy_addr).await.unwrap();
    let req = "GET http://fine.test/file HTTP/1.1\r\nHost: fine.test\r\n\r\n";
    let respmod = |res: &str, extra: &str| {
        format!(
            "RESPMOD icap://127.0.0.1/respmod ICAP/1.0\r\nHost: x\r\n{extra}Encapsulated: req-hdr=0, res-hdr={}, res-body={}\r\n\r\n{req}{res}",
            req.len(),
            req.len() + res.len()
        )
    };

    // RESPMOD, no Allow: 204, no preview: echoed with the whole body.
    let body = "x".repeat(40);
    let res = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 40\r\n\r\n";
    s.write_all(format!("{}28\r\n{body}\r\n0\r\n\r\n", respmod(res, "")).as_bytes()).await.unwrap();
    let r = read_icap(&mut s).await;
    assert!(r.starts_with("ICAP/1.0 200") && r.contains("res-body="), "{r}");
    assert_eq!(icap_body(&r), body);

    // The same over max_body_bytes, chunked as Squid does: relayed intact.
    let body: String = (0..200).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
    let res = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n";
    s.write_all(format!("{}32\r\n{}\r\n96\r\n{}\r\n0\r\n\r\n", respmod(res, ""), &body[..50], &body[50..]).as_bytes())
        .await
        .unwrap();
    let r = read_icap(&mut s).await;
    assert!(r.starts_with("ICAP/1.0 200"), "{r}");
    assert_eq!(icap_body(&r), body);

    // A preview answered without Allow: 204 may still be a 204 (RFC 3507 4.5).
    s.write_all(format!("{}10\r\n{}\r\n0\r\n\r\n", respmod(res, "Preview: 16\r\n"), &body[..16]).as_bytes()).await.unwrap();
    let r = read_icap(&mut s).await;
    assert!(r.starts_with("ICAP/1.0 204"), "{r}");

    // REQMOD, no Allow: 204: an unmodified POST keeps its body.
    let http = "POST http://fine.test/up HTTP/1.1\r\nHost: fine.test\r\nContent-Length: 10\r\n\r\n";
    s.write_all(
        format!(
            "REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: x\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n{http}a\r\n0123456789\r\n0\r\n\r\n",
            http.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let r = read_icap(&mut s).await;
    assert!(r.starts_with("ICAP/1.0 200") && r.contains("req-body="), "{r}");
    assert_eq!(icap_body(&r), "0123456789");

    // REQMOD modified (Accept-Encoding rewritten) with a body over
    // max_body_bytes: new head, body relayed whole, its length kept.
    let http =
        "POST http://fine.test/up HTTP/1.1\r\nHost: fine.test\r\nAccept-Encoding: gzip, sdch\r\nContent-Length: 200\r\n\r\n";
    s.write_all(
        format!(
            "REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n{http}c8\r\n{body}\r\n0\r\n\r\n",
            http.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let r = read_icap(&mut s).await;
    assert!(r.starts_with("ICAP/1.0 200") && r.contains("accept-encoding: gzip\r\n"), "{r}");
    assert!(r.contains("content-length: 200\r\n") && !r.contains("sdch"), "{r}");
    assert_eq!(icap_body(&r), body);

    // The connection is still in step.
    s.write_all(b"OPTIONS icap://127.0.0.1/respmod ICAP/1.0\r\nHost: x\r\nEncapsulated: null-body=0\r\n\r\n").await.unwrap();
    assert!(read_icap(&mut s).await.starts_with("ICAP/1.0 200"));
}

/// The de-chunked encapsulated body of an ICAP reply.
fn icap_body(reply: &str) -> String {
    let (_, rest) = reply.split_once("\r\n\r\n").unwrap();
    let (_, mut chunks) = rest.split_once("\r\n\r\n").unwrap();
    let mut out = String::new();
    loop {
        let (size, after) = chunks.split_once("\r\n").unwrap();
        let n = usize::from_str_radix(size.split(';').next().unwrap().trim(), 16).unwrap();
        if n == 0 {
            return out;
        }
        out.push_str(&after[..n]);
        chunks = &after[n + 2..];
    }
}

async fn read_icap(s: &mut tokio::net::TcpStream) -> String {
    let mut buf = vec![0u8; 65536];
    let mut out = Vec::new();
    loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap();
        out.extend_from_slice(&buf[..n]);
        let t = String::from_utf8_lossy(&out);
        if let Some(i) = t.find("\r\n\r\n") {
            let head = &t[..i];
            // The body starts at the Encapsulated offset, after the ICAP head;
            // it is complete at its last-chunk. An encapsulated HTTP head can
            // itself end in "0\r\n\r\n" ("Content-Length: 200"), so only
            // look inside the body.
            let body_at = head
                .split("\r\n")
                .find_map(|l| l.strip_prefix("Encapsulated: "))
                .and_then(|e| e.split(", ").find_map(|p| p.strip_prefix("res-body=").or(p.strip_prefix("req-body="))))
                .and_then(|n| n.trim().parse::<usize>().ok());
            // No body: complete after the encapsulated HTTP head, if any.
            let has_hdr = head.contains("req-hdr=") || head.contains("res-hdr=");
            match body_at {
                None if !has_hdr || t[i + 4..].contains("\r\n\r\n") => return t.into_owned(),
                None => {}
                Some(off) => {
                    if let Some(body) = t.get(i + 4 + off..)
                        && (body.starts_with("0\r\n\r\n") || body.ends_with("\r\n0\r\n\r\n"))
                    {
                        return t.into_owned();
                    }
                }
            }
        }
        if n == 0 {
            return t.into_owned();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn safesearch_param_and_header() {
    // A fake "google" reached via the proxy: the URL is rewritten.
    let origin = http_origin(Arc::new(|r| text(&format!("q={}", r.uri().query().unwrap_or(""))))).await;
    let mut p = Policy::named("default");
    p.safesearch.enabled = true;
    let h = Harness::new(vec![p]).await;
    // Route www.google.com to the local origin by asking the engine directly.
    let mut f = webfilter_core::proxy::Flow::new(
        h.rt.clone(),
        http::Method::GET,
        url::Url::parse("http://www.google.com/search?q=cats&safe=off").unwrap(),
    );
    f.client_ip = "127.0.0.1".into();
    h.engine.pipeline.run_request(&mut f).await;
    assert_eq!(f.url.query(), Some("q=cats&safe=active"));
    assert_eq!(f.wf_action, "modified");
    let _ = origin;
}
