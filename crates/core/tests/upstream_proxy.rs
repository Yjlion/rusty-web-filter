//! `upstream_proxy` / `upstream_auth`. Its own test binary: the upstream
//! proxy is process-wide, like the TUN egress mark.

mod common;

use std::sync::Arc;

use common::*;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use webfilter_core::models::Policy;

/// A parent proxy that records each request head. Absolute-form requests
/// get their head echoed back; CONNECT gets 200 and then the connection is
/// closed (only the tunnel request matters here).
async fn parent_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(vec![]));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = vec![];
                let mut b = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).split("\r\n\r\n").next().unwrap_or("").to_string();
                log.lock().push(head.clone());
                let reply = if head.starts_with("CONNECT ") {
                    "HTTP/1.1 200 Connection established\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{head}",
                        head.len()
                    )
                };
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn forwards_through_the_upstream_proxy() {
    let (port, seen) = parent_proxy().await;
    let direct = http_origin(Arc::new(|_| text("direct"))).await;
    let mut p = Policy::named("default");
    p.safesearch.enabled = true;
    p.mitm.sites = vec!["spliced.test".into()];
    let h = Harness::with_settings(vec![p], |s| {
        s.upstream_proxy = format!("http://127.0.0.1:{port}");
        s.upstream_auth = "qa:pw".into();
    })
    .await;
    let c = h.client();

    // Plain HTTP: absolute form, with credentials, after the filters ran.
    let echo = c.get("http://www.bing.com/search?q=cats").send().await.unwrap().text().await.unwrap();
    assert!(echo.starts_with("GET http://www.bing.com/search?q=cats&adlt=strict HTTP/1.1"), "{echo}");
    assert!(echo.to_ascii_lowercase().contains("proxy-authorization: basic cwe6chc="), "{echo}");
    // The client's own proxy credentials never reach the upstream.
    let echo = c
        .get("http://site.test/")
        .header("proxy-authorization", "Basic bGVhazptZQ==")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!echo.contains("bGVhazptZQ"), "{echo}");

    // A spliced tunnel is opened with CONNECT through the upstream.
    let _ = c.get("https://spliced.test/").send().await;
    let connect = seen.lock().iter().find(|h| h.starts_with("CONNECT spliced.test:443 ")).cloned().expect("CONNECT seen");
    assert!(connect.contains("Proxy-Authorization: Basic cWE6cHc="), "{connect}");

    // Loopback destinations stay direct.
    assert_eq!(c.get(format!("http://{direct}/")).send().await.unwrap().text().await.unwrap(), "direct");

    // Clearing the setting applies live: the upstream sees nothing more.
    let mut s = (*h.rt.settings()).clone();
    s.upstream_proxy.clear();
    h.rt.apply_settings(s);
    let before = seen.lock().len();
    let _ = c.get("http://site.invalid/").send().await;
    assert_eq!(seen.lock().len(), before);
}
