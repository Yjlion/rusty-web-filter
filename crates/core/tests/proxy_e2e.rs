mod common;

use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use common::*;
use http_body_util::Full;
use hyper::Response;
use webfilter_core::models::Policy;

fn blocking_policy() -> Policy {
    let mut p = Policy::named("default");
    p.url_filter.enabled = true;
    p.url_filter.block = vec!["blocked.test".into(), "*/forbidden*".into()];
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn http_forward_and_block() {
    let origin = http_origin(Arc::new(|r| {
        if r.uri().path() == "/gz" {
            let mut e = flate2::write::GzEncoder::new(vec![], Default::default());
            e.write_all(b"<p>compressed hello</p>").unwrap();
            return Response::builder()
                .header("content-type", "text/html")
                .header("content-encoding", "gzip")
                .header("alt-svc", "h3=\":443\"")
                .body(Full::new(Bytes::from(e.finish().unwrap())))
                .unwrap();
        }
        text(&format!("hello from {}", r.uri().path()))
    }))
    .await;
    let h = Harness::new(vec![blocking_policy()]).await;
    let c = h.client();

    let r = c.get(format!("http://{origin}/x")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "hello from /x");

    // Blocked page: 200 with the block page body.
    let r = c.get("http://blocked.test/").send().await.unwrap();
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    assert!(body.contains("Access Blocked") && body.contains("URL blocked by policy"), "{body}");

    let r = c.get(format!("http://{origin}/forbidden/page")).send().await.unwrap();
    assert!(r.text().await.unwrap().contains("Access Blocked"));

    // gzip passes through (client decodes); Alt-Svc stripped by quic_blocker.
    let r = c.get(format!("http://{origin}/gz")).send().await.unwrap();
    assert!(r.headers().get("alt-svc").is_none());
    assert_eq!(r.text().await.unwrap(), "<p>compressed hello</p>");

    h.rt.logs.flush();
    let blocks = h.rt.logs.reader().tail("blocks", 10);
    assert_eq!(blocks.len(), 2, "{blocks:?}");
    let reqs = h.rt.logs.reader().tail("requests", 10);
    assert!(reqs.iter().any(|r| r["action"] == "blocked" && r["host"] == "blocked.test"));
    assert!(reqs.iter().any(|r| r["action"] == "ok"));
}

#[tokio::test(flavor = "multi_thread")]
async fn https_mitm_h1_and_h2() {
    let origin = https_origin(Arc::new(|r| text(&format!("secure {} {:?}", r.uri().path(), r.version())))).await;
    let h = Harness::new(vec![blocking_policy()]).await;

    // HTTP/2 to the client (ALPN) through the MITM.
    let c = h.client();
    let r = c.get(format!("https://localhost:{}/a", origin.port())).send().await.unwrap();
    assert_eq!(r.version(), reqwest::Version::HTTP_2);
    let t = r.text().await.unwrap();
    assert!(t.starts_with("secure /a"), "{t}");
    // Upstream negotiated h2 as well.
    assert!(t.contains("HTTP/2"), "{t}");

    // HTTP/1.1-only client.
    let c1 = h.client_opts(None, &[b"http/1.1"]);
    let r = c1.get(format!("https://localhost:{}/b", origin.port())).send().await.unwrap();
    assert_eq!(r.version(), reqwest::Version::HTTP_11);
    assert!(r.text().await.unwrap().starts_with("secure /b"));

    // Path rule inside the decrypted tunnel.
    let r = c.get(format!("https://localhost:{}/forbidden", origin.port())).send().await.unwrap();
    assert!(r.text().await.unwrap().contains("Access Blocked"));
}

#[tokio::test(flavor = "multi_thread")]
async fn mitm_excluded_host_is_spliced_and_host_gated() {
    let origin = https_origin(Arc::new(|_| text("direct"))).await;
    let mut p = blocking_policy();
    p.mitm.sites = vec!["localhost".into()];
    let h = Harness::new(vec![p]).await;
    // Spliced: the client sees the origin's own certificate, which it does
    // not trust (only our CA) -> TLS error proves no interception happened.
    let err = h.client().get(format!("https://localhost:{}/", origin.port())).send().await.unwrap_err();
    assert!(format!("{err:?}").to_lowercase().contains("cert") || err.is_connect(), "{err:?}");

    // A spliced host on the block list is refused at CONNECT.
    let mut p = blocking_policy();
    p.mitm.sites = vec!["blocked.test".into()];
    let h = Harness::new(vec![p]).await;
    let err = h.client().get("https://blocked.test/").send().await.unwrap_err();
    assert!(err.is_connect(), "{err:?}");
    h.rt.logs.flush();
    let blocks = h.rt.logs.reader().tail("blocks", 10);
    assert_eq!(blocks[0]["url"], "https://blocked.test");
    assert!(h.rt.logs.reader().tail("requests", 10).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_auth_required() {
    let origin = http_origin(Arc::new(|_| text("ok"))).await;
    let h = Harness::with_settings(vec![Policy::named("default")], |s| {
        s.proxy_auth_enabled = true;
        s.proxy_auth_username = "kid".into();
        s.proxy_auth_password_hash = webfilter_core::pwhash::hash("pw");
    })
    .await;
    let r = h.client().get(format!("http://{origin}/")).send().await.unwrap();
    assert_eq!(r.status(), 407);
    let authed = h.client_opts(Some(h.proxy().basic_auth("kid", "pw")), &[b"h2", b"http/1.1"]);
    let r = authed.get(format!("http://{origin}/")).send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), "ok");
}
