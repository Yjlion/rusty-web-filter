//! One test per policy area, exercising every option end to end through the
//! proxy (local origins) or the engine pipeline (well-known hostnames such as
//! search engines, which must not be contacted from tests).

mod common;

use std::sync::Arc;

use bytes::Bytes;
use common::*;
use http_body_util::Full;
use hyper::Response;
use webfilter_core::models::{
    CategoryAction, ImageClassifierAction, MitmUaMode, Policy, TextClassifierMode, TimeWindow, UrlFilterMode, YouTubeMode,
};
use webfilter_core::proxy::{Flow, FlowResponse};

const TESTDATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/");

fn named(name: &str, ips: &[&str]) -> Policy {
    let mut p = Policy::named(name);
    p.source_ips = ips.iter().map(|s| s.to_string()).collect();
    p
}

/// Run the request hooks for `url` as client 127.0.0.1 (nothing is fetched).
async fn request(h: &Harness, url: &str, ua: &str) -> Flow {
    let mut f = Flow::new(h.rt.clone(), http::Method::GET, url::Url::parse(url).unwrap());
    f.client_ip = "127.0.0.1".into();
    if !ua.is_empty() {
        f.req_headers.insert(http::header::USER_AGENT, ua.parse().unwrap());
    }
    h.engine.pipeline.run_request(&mut f).await;
    f
}

/// Request hooks, then a canned upstream response through the response hooks.
async fn respond(h: &Harness, url: &str, ctype: &str, body: &str) -> Flow {
    let mut f = request(h, url, "").await;
    if f.response.is_none() {
        f.response = Some(FlowResponse::new(http::StatusCode::OK, ctype, Bytes::from(body.to_string())));
        h.engine.pipeline.run_response(&mut f).await;
    }
    f
}

fn body_of(f: &Flow) -> String {
    String::from_utf8_lossy(f.response.as_ref().and_then(|r| r.body_bytes()).map(|b| &b[..]).unwrap_or(b"")).into_owned()
}

fn blocked(f: &Flow) -> bool {
    f.wf_action == "blocked"
}

#[tokio::test(flavor = "multi_thread")]
async fn matching_tiers_schedules_inactive_and_default() {
    use chrono::{Datelike, NaiveDate};
    // 2026-12-02 is a Wednesday (day 2, Monday = 0).
    let at = |h: u32| NaiveDate::from_ymd_opt(2026, 12, 2).unwrap().and_hms_opt(h, 0, 0).unwrap();
    assert_eq!(at(9).weekday().num_days_from_monday(), 2);
    let mut mac = named("mac", &[]);
    mac.source_macs = vec!["AA-BB-CC-DD-EE-01".into()];
    let mut evening = named("evening", &["10.0.0.0/8"]);
    evening.schedule.enabled = true;
    evening.schedule.active_windows = vec![TimeWindow { days: vec![2], start: "18:00".into(), end: "06:00".into() }];
    let mut off = named("off", &["10.9.9.9"]);
    off.inactive = true;
    let h = Harness::with_settings(
        vec![named("exact", &["10.1.1.1"]), named("wide", &["10.0.0.0/8"]), named("narrow", &["10.1.0.0/16"]), mac, evening, off],
        |s| s.default_policy = Some("wide".into()),
    )
    .await;
    h.rt.set_mac_lookup(Arc::new(|ip: &str| if ip == "10.7.7.7" { "aa:bb:cc:dd:ee:01".into() } else { String::new() }));
    let pick = |ip: &str, hour: u32| h.rt.match_policy_at(ip, at(hour)).1.map(|p| p.name.clone());
    assert_eq!(pick("10.1.1.1", 9).as_deref(), Some("exact"));
    assert_eq!(pick("10.1.2.3", 9).as_deref(), Some("narrow"), "longest prefix wins");
    assert_eq!(pick("10.7.7.7", 9).as_deref(), Some("mac"), "MAC outranks IP");
    // An actively scheduled policy outranks an unscheduled one in its tier,
    // including after midnight of an overnight window.
    assert_eq!(pick("10.200.0.1", 9).as_deref(), Some("wide"));
    assert_eq!(pick("10.200.0.1", 20).as_deref(), Some("evening"));
    assert_eq!(h.rt.match_policy_at("10.200.0.1", at(0).with_day(3).unwrap()).1.unwrap().name, "evening");
    // Inactive policies are skipped; the configured default catches the rest.
    assert_eq!(pick("10.9.9.9", 9).as_deref(), Some("wide"));
    assert_eq!(pick("192.168.1.1", 9).as_deref(), Some("wide"));
    assert_eq!(h.rt.match_policy_at("192.168.1.1", at(9)).0.tier, webfilter_core::state::MatchTier::Default);
}

#[tokio::test(flavor = "multi_thread")]
async fn url_filter_lists_modes_categories_block_page_and_quic() {
    let origin = http_origin(Arc::new(|r| {
        let mut resp = text(&format!("page {}", r.uri().path()));
        resp.headers_mut().insert("alt-svc", "h3=\":443\"".parse().unwrap());
        resp
    }))
    .await;
    let mut p = Policy::named("default");
    p.url_filter.enabled = true;
    p.url_filter.block = vec!["blocked.test".into(), "127.0.0.1/secret/*".into()];
    p.url_filter.allow = vec!["ok.blocked.test".into()];
    p.url_filter.category_actions.insert("games".into(), CategoryAction::Block);
    p.url_filter.category_actions.insert("edu".into(), CategoryAction::Allow);
    p.block_page.message = "Ask a parent".into();
    let h = Harness::new(vec![p.clone()]).await;
    for (cat, domain) in [("games", "games.test"), ("edu", "school.games.test")] {
        std::fs::create_dir_all(h.path(&format!("categories/{cat}"))).unwrap();
        std::fs::write(h.path(&format!("categories/{cat}/domains")), domain).unwrap();
    }
    let c = h.client();
    let get = |u: String| {
        let c = c.clone();
        async move {
            let r = c.get(u).send().await.unwrap();
            let alt = r.headers().contains_key("alt-svc");
            (r.text().await.unwrap(), alt)
        }
    };
    let (t, _) = get("http://a.blocked.test/".into()).await;
    assert!(t.contains("URL blocked by policy") && t.contains("Ask a parent"), "{t}");
    assert!(request(&h, "http://ok.blocked.test/", "").await.response.is_none(), "allow beats block");
    // A path pattern without a port matches the site on any port.
    let (t, _) = get(format!("http://{origin}/secret/x")).await;
    assert!(t.contains("URL blocked"), "{t}");
    let (t, alt) = get(format!("http://{origin}/public")).await;
    assert!(t.contains("page /public") && !alt, "block_quic strips Alt-Svc: {t}");
    assert!(blocked(&request(&h, "http://www.games.test/", "").await), "category block");
    assert!(!blocked(&request(&h, "http://school.games.test/", "").await), "category allow beats block");

    // Whitelist mode: only allowed lists/categories pass.
    let mut w = p.clone();
    w.url_filter.mode = UrlFilterMode::Whitelist;
    w.url_filter.allow = vec!["127.0.0.1".into()];
    w.url_filter.block_quic = false;
    h.rt.policy_store().write(&w).unwrap();
    h.rt.reload_policies();
    assert!(blocked(&request(&h, "http://elsewhere.test/", "").await));
    assert!(!blocked(&request(&h, "http://school.games.test/", "").await));
    let (t, alt) = get(format!("http://{origin}/public")).await;
    assert!(t.contains("page /public") && alt, "block_quic=false keeps Alt-Svc");

    // Disabled: lists are ignored.
    let mut d = p.clone();
    d.url_filter.enabled = false;
    h.rt.policy_store().write(&d).unwrap();
    h.rt.reload_policies();
    assert!(!blocked(&request(&h, "http://a.blocked.test/", "").await));
}

#[tokio::test(flavor = "multi_thread")]
async fn mitm_passthrough_user_agent_cannot_skip_host_rules() {
    // QA: a listed (pass-through) user agent skipped the block list and the
    // DoH filter on plain HTTP, while HTTPS still applied them.
    let mut p = Policy::named("default");
    p.url_filter.enabled = true;
    p.url_filter.block = vec!["blocked.test".into(), "*/forbidden*".into()];
    p.mitm.ua_mode = MitmUaMode::Exclude;
    p.mitm.user_agents = vec!["QAApp".into()];
    let h = Harness::new(vec![p.clone()]).await;
    let f = request(&h, "http://x.blocked.test/", "QAApp/1.0").await;
    assert!(f.mitm_passthrough && blocked(&f), "host rule applies to pass-through flows");
    // Path rules need inspection: a pass-through flow is judged by host only.
    assert!(!blocked(&request(&h, "http://ok.test/forbidden", "QAApp/1.0").await));
    assert!(blocked(&request(&h, "http://ok.test/forbidden", "Mozilla/5.0").await));
    // Include mode: user agents not listed pass through, listed are inspected.
    let mut inc = p.clone();
    inc.mitm.ua_mode = MitmUaMode::Include;
    inc.mitm.user_agents = vec!["Mozilla".into()];
    h.rt.policy_store().write(&inc).unwrap();
    h.rt.reload_policies();
    assert!(request(&h, "http://ok.test/", "curl/8").await.mitm_passthrough);
    assert!(!request(&h, "http://ok.test/", "Mozilla/5.0").await.mitm_passthrough);
}

#[tokio::test(flavor = "multi_thread")]
async fn safesearch_engines_tabs_and_scope() {
    let mut p = Policy::named("default");
    p.safesearch.enabled = true;
    let h = Harness::new(vec![p.clone()]).await;
    for (url, want) in [
        ("http://www.google.com/search?q=cats&safe=off", "safe=active"),
        ("http://www.google.de/search?q=cats", "safe=active"),
        ("http://www.bing.com/search?q=cats", "adlt=strict"),
        ("http://duckduckgo.com/?q=cats", "kp=1"),
        ("http://search.yahoo.com/search?p=cats", "vm=r"),
        ("http://search.brave.com/search?q=cats", "safesearch=strict"),
        ("http://yandex.ru/search/?text=cats", "fyandex=1"),
    ] {
        let f = request(&h, url, "").await;
        assert!(f.url.query().unwrap_or("").contains(want), "{url} -> {}", f.url);
    }
    let f = request(&h, "http://www.youtube.com/results?search_query=cats", "").await;
    assert_eq!(f.req_headers.get("youtube-restrict").map(|v| v.to_str().unwrap()), Some("Strict"));
    // Tabs are allowed unless asked; then blocked per engine.
    assert!(!blocked(&request(&h, "http://www.google.com/search?q=cats&tbm=isch", "").await));
    let mut tabs = p.clone();
    let g = tabs.safesearch.engines.entry("google".into()).or_default();
    (g.block_images_tab, g.block_videos_tab, g.block_ai_tab) = (true, true, true);
    tabs.safesearch.engines.entry("bing".into()).or_default().enabled = false;
    tabs.safesearch.exclude = vec!["duckduckgo.com".into()];
    h.rt.policy_store().write(&tabs).unwrap();
    h.rt.reload_policies();
    for url in [
        "http://www.google.com/search?q=cats&tbm=isch",
        "http://www.google.com/search?q=cats&udm=2",
        "http://www.google.com/search?q=cats&tbm=vid",
        "http://www.google.com/search?q=cats&udm=50",
        "http://gemini.google.com/app",
    ] {
        assert!(blocked(&request(&h, url, "").await), "{url}");
    }
    assert!(!blocked(&request(&h, "http://www.google.com/search?q=cats", "").await));
    assert!(!request(&h, "http://www.bing.com/search?q=cats", "").await.url.as_str().contains("adlt"), "engine disabled");
    assert!(!request(&h, "http://duckduckgo.com/?q=cats", "").await.url.as_str().contains("kp=1"), "excluded");
}

#[tokio::test(flavor = "multi_thread")]
async fn youtube_channel_lists_home_and_scope() {
    let watch = r#"<html><script>var ytInitialPlayerResponse = {"videoDetails":{"channelId":"UCX6OQ3DkcsbYNE6H8uQQuVA","author":"MrBeast"}};</script>
        <link itemprop="name" content="MrBeast"><script>"canonicalBaseUrl":"/@MrBeast"</script></html>"#;
    let mut p = Policy::named("default");
    p.youtube.enabled = true;
    let h = Harness::new(vec![]).await;
    let set = |cfg: &dyn Fn(&mut Policy)| {
        let mut q = p.clone();
        cfg(&mut q);
        h.rt.policy_store().write(&q).unwrap();
        h.rt.reload_policies();
    };
    let watch_blocked = || async {
        body_of(&respond(&h, "https://www.youtube.com/watch?v=abc", "text/html", watch).await).contains("blocked by policy")
    };
    for entry in ["UCX6OQ3DkcsbYNE6H8uQQuVA", "@MrBeast", "mrbeast"] {
        set(&|q| q.youtube.channels = vec![entry.into()]);
        assert!(watch_blocked().await, "blacklist {entry}");
    }
    set(&|q| q.youtube.channels = vec!["@NASA".into()]);
    assert!(!watch_blocked().await, "other channel");
    set(&|q| {
        q.youtube.mode = YouTubeMode::Whitelist;
        q.youtube.channels = vec!["@NASA".into()];
    });
    assert!(watch_blocked().await, "whitelist: unlisted channel blocked");
    set(&|q| {
        q.youtube.mode = YouTubeMode::Whitelist;
        q.youtube.channels = vec!["@MrBeast".into()];
    });
    assert!(!watch_blocked().await, "whitelist: listed channel allowed");
    set(&|q| {
        q.youtube.channels = vec!["@MrBeast".into()];
        q.youtube.exclude = vec!["youtube.com".into()];
    });
    assert!(!watch_blocked().await, "excluded host");
}

#[tokio::test(flavor = "multi_thread")]
async fn text_classifier_modes_threshold_scope_and_words() {
    let filler = "The library opens at nine and volunteers sort donated books for the reading hour. ".repeat(120);
    let pages: Arc<std::collections::HashMap<&'static str, String>> = Arc::new(
        [
            ("/adult", format!("<html><body>{}</body></html>", "free porn videos, xxx and nude cams. ".repeat(20))),
            // Like the encyclopedia articles QA saw blocked (art, biology):
            // a few stray terms in a long text.
            (
                "/article",
                format!(
                    "<html><body>{filler} A nude statue. {filler} A naked runner and sexual symbolism. {filler} Nude bathers in an erotic poem. {filler}</body></html>"
                ),
            ),
            ("/swear", "<html lang=\"en\"><body><p>what the fuck, banana</p><pre>fuck</pre></body></html>".into()),
            ("/fr", "<html lang=\"fr\"><body><p>quelle merde</p></body></html>".into()),
        ]
        .into_iter()
        .collect(),
    );
    let origin = http_origin(Arc::new(move |r| text(pages.get(r.uri().path()).map(String::as_str).unwrap_or("none")))).await;
    let mut p = Policy::named("default");
    p.text_classifier.enabled = true;
    let h = Harness::new(vec![p.clone()]).await;
    let c = h.client();
    let get = |path: &str| {
        let (c, u) = (c.clone(), format!("http://{origin}{path}"));
        async move { c.get(u).send().await.unwrap().text().await.unwrap() }
    };
    let set = |q: &Policy| {
        h.rt.policy_store().write(q).unwrap();
        h.rt.reload_policies();
    };
    const BLOCK: &str = "Adult text content detected";
    assert!(get("/adult").await.contains(BLOCK));
    assert!(!get("/article").await.contains(BLOCK), "a long article with stray terms is not adult");
    assert!(get("/swear").await.contains("what the fuck"), "block mode does not censor");

    let mut q = p.clone();
    q.text_classifier.exclude = vec![format!("127.0.0.1:{}/adult", origin.port())];
    set(&q);
    assert!(!get("/adult").await.contains(BLOCK), "exclude");
    q.text_classifier.exclude = vec![];
    q.text_classifier.include_only = vec!["elsewhere.test".into()];
    set(&q);
    assert!(!get("/adult").await.contains(BLOCK), "include_only");

    let mut q = p.clone();
    q.text_classifier.mode = TextClassifierMode::Censor;
    q.text_classifier.censor_words = vec!["banana".into()];
    set(&q);
    let t = get("/swear").await;
    assert!(t.contains("what the ****, ******") && t.contains("<pre>fuck</pre>"), "{t}");
    assert!(!get("/adult").await.contains(BLOCK), "censor mode does not block");
    assert!(!get("/fr").await.contains("merde"), "page language");
    q.text_classifier.censor_languages = vec!["en".into()];
    set(&q);
    assert!(get("/fr").await.contains("merde"), "pinned languages");

    let mut q = p.clone();
    q.text_classifier.mode = TextClassifierMode::Both;
    set(&q);
    assert!(get("/adult").await.contains(BLOCK) && get("/swear").await.contains("****"));
}

#[tokio::test(flavor = "multi_thread")]
async fn image_classifier_actions_threshold_size_scope_and_inline() {
    let nude = Bytes::from(std::fs::read(format!("{TESTDATA}nude.jpg")).unwrap());
    let scene = Bytes::from(std::fs::read(format!("{TESTDATA}scene.jpg")).unwrap());
    let inline = {
        use base64::Engine as _;
        format!(
            "<html><body><img src=\"data:image/jpeg;base64,{}\"></body></html>",
            base64::engine::general_purpose::STANDARD.encode(&nude)
        )
    };
    let (n, s) = (nude.clone(), scene.clone());
    let origin = http_origin(Arc::new(move |r| match r.uri().path() {
        "/inline" => text(&inline),
        path => Response::builder()
            .header("content-type", "image/jpeg")
            .body(Full::new(if path == "/nude.jpg" { n.clone() } else { s.clone() }))
            .unwrap(),
    }))
    .await;
    // nude.jpg scores ~0.11 and scene.jpg ~0.07 (see classify::image); 0.09
    // exercises every action deterministically.
    let mut p = Policy::named("default");
    p.image_classifier.enabled = true;
    p.image_classifier.threshold = 0.09;
    let h = Harness::new(vec![]).await;
    let c = h.client();
    let fetch = |path: &str| {
        let (c, u) = (c.clone(), format!("http://{origin}{path}"));
        async move {
            let r = c.get(u).send().await.unwrap();
            let ct = r.headers()["content-type"].to_str().unwrap().to_string();
            (ct, r.bytes().await.unwrap())
        }
    };
    let set = |cfg: &dyn Fn(&mut Policy)| {
        let mut q = p.clone();
        cfg(&mut q);
        h.rt.policy_store().write(&q).unwrap();
        h.rt.reload_policies();
    };
    for (action, ct) in [
        (ImageClassifierAction::Block, "image/gif"),
        (ImageClassifierAction::Checkerboard, "image/png"),
        (ImageClassifierAction::Blur, "image/jpeg"),
    ] {
        set(&|q| q.image_classifier.action = action);
        let (got, body) = fetch("/nude.jpg").await;
        assert_eq!(got, ct, "{action:?}");
        assert_ne!(body, nude, "{action:?} replaced the image");
    }
    assert_eq!(fetch("/scene.jpg").await.1, scene, "clean image untouched");
    set(&|q| q.image_classifier.min_dimension = 1000);
    assert_eq!(fetch("/nude.jpg").await.1, nude, "smaller than min_dimension");
    set(&|q| q.image_classifier.exclude = vec!["127.0.0.1".into()]);
    assert_eq!(fetch("/nude.jpg").await.1, nude, "excluded");
    set(&|q| q.image_classifier.include_only = vec!["elsewhere.test".into()]);
    assert_eq!(fetch("/nude.jpg").await.1, nude, "outside include_only");
    set(&|q| q.image_classifier.threshold = 0.9);
    assert_eq!(fetch("/nude.jpg").await.1, nude, "below threshold");
    set(&|_| {});
    let page = String::from_utf8_lossy(&fetch("/inline").await.1).into_owned();
    assert!(
        !page.contains(&base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &nude[..60])),
        "inline data URI rewritten"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn adblock_lists_cosmetic_and_allow() {
    use std::io::Write;
    let mut p = Policy::named("default");
    p.adblock.enabled = true;
    p.adblock.lists = vec!["test".into()];
    let h = Harness::with_settings(vec![], |s| {
        s.adblock.custom_lists =
            vec![webfilter_core::models::AdblockListSource { name: "test".into(), url: "http://unused.invalid/".into() }];
    })
    .await;
    let mut gz = flate2::write::GzEncoder::new(vec![], Default::default());
    gz.write_all(b"##.ad-banner\n||ads.test^\n").unwrap();
    std::fs::create_dir_all(h.path("adblock")).unwrap();
    std::fs::write(h.path("adblock/test.txt.gz"), gz.finish().unwrap()).unwrap();
    h.rt.adblock.engine_sync(&["test".into()]).unwrap();
    let set = |cfg: &dyn Fn(&mut Policy)| {
        let mut q = p.clone();
        cfg(&mut q);
        h.rt.policy_store().write(&q).unwrap();
        h.rt.reload_policies();
    };
    let c = h.client();
    set(&|_| {});
    let r = c.get("http://ads.test/a.js").header("sec-fetch-dest", "script").send().await.unwrap();
    assert_eq!(r.headers()["content-type"], "application/javascript");
    assert!(r.text().await.unwrap().is_empty());
    let f = request(&h, "http://ads.test/", "").await;
    assert!(blocked(&f), "a top-level ad document gets the block page");
    set(&|q| q.adblock.allow = vec!["ads.test".into()]);
    assert!(!blocked(&request(&h, "http://ads.test/", "").await), "allowed site");
    set(&|q| q.adblock.cosmetic = false);
    let f =
        respond(&h, "http://news.test/", "text/html", "<html><head></head><body><div class=\"ad-banner\">x</div></body></html>")
            .await;
    assert!(!body_of(&f).contains("display:none"), "cosmetic off");
    set(&|_| {});
    let f =
        respond(&h, "http://news.test/", "text/html", "<html><head></head><body><div class=\"ad-banner\">x</div></body></html>")
            .await;
    assert!(body_of(&f).contains(".ad-banner{display:none!important}"), "cosmetic on");
}

/// Policy for the image tests below: nude.jpg (~0.11) is flagged, scene.jpg
/// (~0.07) is not.
fn image_policy(escalate_after: i64) -> Policy {
    let mut p = Policy::named("default");
    p.image_classifier.enabled = true;
    p.image_classifier.threshold = 0.09;
    p.image_classifier.escalate_after = escalate_after;
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn image_revalidation_and_ranges_cannot_bypass_the_filter() {
    let nude = Bytes::from(std::fs::read(format!("{TESTDATA}nude.jpg")).unwrap());
    let n = nude.clone();
    let origin = http_origin(Arc::new(move |r| {
        let h = r.headers();
        if h.contains_key("if-none-match") || h.contains_key("if-modified-since") {
            return Response::builder().status(304).header("etag", "\"orig\"").body(Full::new(Bytes::new())).unwrap();
        }
        if h.contains_key("range") {
            return Response::builder()
                .status(206)
                .header("content-type", "image/jpeg")
                .header("content-range", format!("bytes 0-99/{}", n.len()))
                .body(Full::new(n.slice(..100)))
                .unwrap();
        }
        Response::builder()
            .header("content-type", "image/jpeg")
            .header("etag", "\"orig\"")
            .header("last-modified", "Wed, 01 Oct 2025 20:32:58 GMT")
            .body(Full::new(n.clone()))
            .unwrap()
    }))
    .await;
    let h = Harness::new(vec![image_policy(0)]).await;
    let c = h.client();
    let url = format!("http://{origin}/thumb.jpg");
    // A browser revalidating a copy it cached before filtering applied.
    let r = c.get(&url).header("if-none-match", "\"orig\"").header("if-modified-since", "x").send().await.unwrap();
    assert_eq!(r.status(), 200, "conditional headers dropped, full image fetched");
    assert!(r.headers().get("etag").is_none() && r.headers().get("last-modified").is_none(), "origin validators removed");
    assert_ne!(r.bytes().await.unwrap(), nude, "and it was filtered");
    // A range request would hand the classifier an undecodable fragment.
    let r = c.get(&url).header("range", "bytes=0-99").send().await.unwrap();
    assert_eq!(r.status(), 200);
    let body = r.bytes().await.unwrap();
    assert!(body.len() > 100 && body != nude, "whole image fetched and filtered");
    // Non-image requests keep their conditional headers.
    let r = c.get(format!("http://{origin}/page.html")).header("if-none-match", "\"orig\"").send().await.unwrap();
    assert_eq!(r.status(), 304);
}

#[tokio::test(flavor = "multi_thread")]
async fn image_site_escalation_blocks_previews_and_missed_thumbnails() {
    let nude = Bytes::from(std::fs::read(format!("{TESTDATA}nude.jpg")).unwrap());
    let scene = Bytes::from(std::fs::read(format!("{TESTDATA}scene.jpg")).unwrap());
    let (n, s) = (nude.clone(), scene.clone());
    let origin = http_origin(Arc::new(move |r| {
        let (ct, body, status) = match r.uri().path() {
            "/preview.mp4" => ("video/mp4", Bytes::from_static(b"\0\0\0\x18ftypmp42 fake video"), 200),
            "/range.mp4" => ("video/mp4", Bytes::from_static(b"partial"), 206),
            p if p.starts_with("/nude") => ("image/jpeg", n.clone(), 200),
            _ => ("image/jpeg", s.clone(), 200),
        };
        Response::builder().status(status).header("content-type", ct).body(Full::new(body)).unwrap()
    }))
    .await;
    let h = Harness::new(vec![image_policy(3)]).await;
    let c = h.client();
    let get = |path: &str, referer: &str| {
        let (c, u, referer) = (c.clone(), format!("http://{origin}{path}"), referer.to_string());
        async move {
            let r = c.get(u).header("referer", referer).send().await.unwrap();
            (r.status().as_u16(), r.bytes().await.unwrap())
        }
    };
    let site = "https://tube.test/category/1";
    // Below the count: previews play and clean thumbnails pass.
    for i in 0..2 {
        assert_ne!(get(&format!("/nude{i}.jpg"), site).await.1, nude);
    }
    assert_eq!(get("/preview.mp4", site).await.0, 200, "not escalated yet");
    assert_eq!(get("/scene.jpg", site).await.1, scene, "not escalated yet");
    // The third flagged image (3 of 4 scored, over a quarter) escalates the site.
    get("/nude2.jpg", site).await;
    assert_eq!(get("/preview.mp4", site).await, (403, Bytes::new()), "hover preview blocked");
    assert_eq!(get("/range.mp4", site).await.0, 403, "ranged video blocked");
    assert_ne!(get("/scene.jpg", site).await.1, scene, "thumbnail the model misses is replaced");
    // Scoped to the site (Referer host): other sites are unaffected.
    assert_eq!(get("/preview.mp4", "https://other.test/").await.0, 200);
    assert_eq!(get("/scene.jpg", "https://other.test/").await.1, scene);
    h.rt.logs.flush();
    let blocks = h.rt.logs.reader().tail("blocks", 10);
    assert!(
        blocks.iter().any(|b| b["reason"].as_str().is_some_and(|r| r.contains("site with explicit images"))),
        "video blocks are logged: {blocks:?}"
    );

    // escalate_after 0 turns it off.
    h.rt.policy_store().write(&image_policy(0)).unwrap();
    h.rt.reload_policies();
    let fresh = "https://tube2.test/";
    for i in 0..5 {
        get(&format!("/nude{i}.jpg"), fresh).await;
    }
    assert_eq!(get("/preview.mp4", fresh).await.0, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn image_filter_over_https_h2_with_many_concurrent_requests() {
    // Thumbnail grids arrive as many parallel streams on one h2 connection.
    let nude = Bytes::from(std::fs::read(format!("{TESTDATA}nude.jpg")).unwrap());
    let n = nude.clone();
    let origin = https_origin(Arc::new(move |_| {
        Response::builder().header("content-type", "image/jpeg").body(Full::new(n.clone())).unwrap()
    }))
    .await;
    let h = Harness::new(vec![image_policy(0)]).await;
    for alpn in [&[&b"h2"[..]][..], &[&b"http/1.1"[..]][..]] {
        let c = h.client_opts(None, alpn);
        let fetches = (0..14).map(|i| {
            let (c, u) = (c.clone(), format!("https://localhost:{}/t{i}.jpg", origin.port()));
            async move { c.get(u).send().await.unwrap().bytes().await.unwrap() }
        });
        for body in futures_util::future::join_all(fetches).await {
            assert_ne!(body, nude, "{alpn:?}");
        }
    }
}
