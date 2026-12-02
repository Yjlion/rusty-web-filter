//! Diagnostic tools exposed in the UI.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{MgmtServer, json_error, json_response};
use crate::addons::text::{keyword_score, strip_html};
use crate::classify::image::{Scores, score_detailed};
use crate::classify::textbayes::Model;
use crate::models::{MitmMode, Policy};
use crate::proxy::hostgate::{CategoryDecision, category_verdict};
use crate::proxy::matching::url_matches;
use crate::proxy::upstream;

type S = State<Arc<MgmtServer>>;

async fn get(url: &str, limit: usize) -> Result<(http::HeaderMap, bytes::Bytes), String> {
    let (status, h, b) = upstream::fetch(http::Method::GET, url, &[], bytes::Bytes::new(), Duration::from_secs(8), limit)
        .await
        .map_err(|e| e.to_string())?;
    if status != http::StatusCode::OK {
        return Err(format!("unexpected HTTP status {}", status.as_u16()));
    }
    Ok((h, b))
}

fn detections(s: &Scores) -> Vec<Value> {
    let mut rows =
        vec![("porn", s.porn), ("hentai", s.hentai), ("sexy", s.sexy), ("drawings", s.drawings), ("neutral", s.neutral)];
    rows.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    rows.into_iter().map(|(c, v)| json!({"class": c, "score": v})).collect()
}

async fn scan_image(url: &str, body: bytes::Bytes, threshold: f64) -> Value {
    match tokio::task::spawn_blocking(move || score_detailed(&body)).await.ok().flatten() {
        None => json!({"type": "image", "url": url, "error": "image could not be decoded or classified"}),
        Some(s) => {
            json!({"type": "image", "url": url, "nsfw": s.nsfw() >= threshold, "score": s.nsfw(), "threshold": threshold, "detections": detections(&s)})
        }
    }
}

static IMG_SRC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<img\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']"#).unwrap());

#[derive(Deserialize, Default)]
pub struct ScanReq {
    #[serde(default)]
    url: String,
    text_threshold: Option<f64>,
    image_threshold: Option<f64>,
    max_images: Option<i64>,
}

fn clamp01(v: Option<f64>, d: f64) -> f64 {
    v.filter(|v| (0.0..=1.0).contains(v)).unwrap_or(d)
}

pub async fn scan(body: Bytes) -> Response {
    let p: ScanReq = serde_json::from_slice(&body).unwrap_or_default();
    let raw = p.url.trim();
    if raw.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "url is required");
    }
    let target = match url::Url::parse(raw) {
        Ok(u) if (u.scheme() == "http" || u.scheme() == "https") && u.host_str().is_some() => u,
        _ => return json_error(StatusCode::BAD_REQUEST, "url must be an absolute http:// or https:// URL"),
    };
    let tt = clamp01(p.text_threshold, 0.80);
    let it = clamp01(p.image_threshold, 0.40);
    let max_images = p.max_images.filter(|n| *n > 0).map(|n| n.min(200)).unwrap_or(50) as usize;
    let (headers, body) = match get(target.as_str(), 4 << 20).await {
        Ok(r) => r,
        Err(e) => return json_response(StatusCode::OK, json!({"type": "error", "error": e, "url": target.as_str()})),
    };
    let ct = headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if ct.starts_with("image/") {
        return json_response(StatusCode::OK, scan_image(target.as_str(), body, it).await);
    }
    if !ct.contains("text/html") {
        return json_response(StatusCode::OK, json!({"type": "other", "url": target.as_str(), "content_type": ct}));
    }
    let html = String::from_utf8_lossy(&body).into_owned();
    let text = strip_html(&html);
    let keyword = keyword_score(&text);
    let mut nsfw = keyword >= 1.0;
    let mut ml: Value = Value::Null;
    if !nsfw && let Some(p) = Model::embedded().score(&text) {
        ml = json!(p);
        nsfw = p >= tt;
    }
    let mut seen = std::collections::HashSet::new();
    let targets: Vec<url::Url> = IMG_SRC
        .captures_iter(&html)
        .filter_map(|c| target.join(c[1].trim()).ok())
        .filter(|u| (u.scheme() == "http" || u.scheme() == "https") && seen.insert(u.to_string()))
        .take(max_images)
        .collect();
    let sem = Arc::new(tokio::sync::Semaphore::new(8));
    let futs = targets.into_iter().map(|u| {
        let sem = sem.clone();
        async move {
            let _p = sem.acquire().await;
            match get(u.as_str(), 16 << 20).await {
                Ok((_, b)) => scan_image(u.as_str(), b, it).await,
                Err(e) => json!({"url": u.as_str(), "nsfw": false, "error": e}),
            }
        }
    });
    let images = futures_util::future::join_all(futs).await;
    json_response(
        StatusCode::OK,
        json!({"type": "page", "url": target.as_str(),
               "text": {"nsfw": nsfw, "keyword_score": keyword, "ml_score": ml, "threshold": tt}, "images": images}),
    )
}

static YT_VIDEO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:youtube\.com/(?:watch\?(?:.*&)?v=|embed/|shorts/)|youtu\.be/)([A-Za-z0-9_-]{11})").unwrap());
static YT_CHANNEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"youtube\.com/channel/(UC[A-Za-z0-9_-]{22})").unwrap());
static YT_HANDLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"youtube\.com/(@[A-Za-z0-9_.\-]+)").unwrap());
static YT_CUSTOM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"youtube\.com/(?:c|user)/([A-Za-z0-9_.\-]+)").unwrap());

#[derive(Deserialize, Default)]
pub struct UrlReq {
    #[serde(default)]
    url: String,
}

pub async fn youtube(body: Bytes) -> Response {
    let p: UrlReq = serde_json::from_slice(&body).unwrap_or_default();
    let u = p.url.trim().to_string();
    if u.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "url is required");
    }
    let cap = |re: &Regex| re.captures(&u).map(|c| c[1].to_string());
    let (kind, video, channel) = if let Some(v) = cap(&YT_VIDEO) {
        ("video", Some(v), None)
    } else if let Some(c) = cap(&YT_CHANNEL).or_else(|| cap(&YT_HANDLE)).or_else(|| cap(&YT_CUSTOM)) {
        ("channel", None, Some(c))
    } else {
        ("unknown", None, None)
    };
    let mut r = json!({"kind": kind, "video_id": video, "channel": channel, "url": u});
    if kind == "video" {
        let oembed = format!(
            "https://www.youtube.com/oembed?url={}&format=json",
            url::form_urlencoded::byte_serialize(u.as_bytes()).collect::<String>()
        );
        match get(&oembed, 1 << 20).await.and_then(|(_, b)| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())) {
            Ok(o) => {
                for k in ["title", "author_name", "author_url", "thumbnail_url"] {
                    r[k] = o.get(k).cloned().unwrap_or(Value::Null);
                }
            }
            Err(e) => r["oembed_error"] = json!(e),
        }
    }
    json_response(StatusCode::OK, r)
}

#[derive(Deserialize, Default)]
pub struct DohReq {
    #[serde(default)]
    domain: String,
    #[serde(default)]
    server: String,
}

pub async fn doh(State(s): S, body: Bytes) -> Response {
    let p: DohReq = serde_json::from_slice(&body).unwrap_or_default();
    let domain = p.domain.trim();
    if domain.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "domain is required");
    }
    let server = if p.server.trim().is_empty() {
        s.rt.policies()
            .iter()
            .map(|p| p.doh.server.trim().to_string())
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| "https://1.1.1.3/dns-query".into())
    } else {
        p.server.trim().to_string()
    };
    json_response(StatusCode::OK, crate::dns::query_doh_detailed(domain, &server).await)
}

pub async fn public_ip() -> Response {
    if let Ok((_, b)) = get("https://api.ipify.org?format=json", 1 << 20).await
        && let Ok(v) = serde_json::from_slice::<Value>(&b)
    {
        return json_response(StatusCode::OK, v);
    }
    if let Ok((_, b)) = get("https://ifconfig.me/ip", 1 << 20).await {
        return json_response(StatusCode::OK, json!({"ip": String::from_utf8_lossy(&b).trim()}));
    }
    json_error(StatusCode::BAD_GATEWAY, "all public-ip providers failed")
}

pub async fn neighbors(State(s): S) -> Response {
    crate::neighbors::configure_oui(&s.rt.settings().oui_path);
    let n = tokio::task::spawn_blocking(crate::neighbors::scan).await.unwrap_or_default();
    json_response(StatusCode::OK, json!({"neighbors": n}))
}

#[derive(Deserialize)]
pub struct DeepQuery {
    deep: Option<String>,
}

pub async fn classifier_health(Query(q): Query<DeepQuery>) -> Response {
    let deep = q.deep.is_some_and(|d| d == "1" || d.eq_ignore_ascii_case("true"));
    let image = match tokio::task::spawn_blocking(crate::classify::image::warm_up).await.unwrap_or(Err("panicked".into())) {
        Ok(()) => {
            json!({"status": "available", "available": true, "detail": "embedded image classifier model loaded successfully"})
        }
        Err(e) => json!({"status": "load_failed", "available": false, "detail": e}),
    };
    let _ = Model::embedded();
    json_response(
        StatusCode::OK,
        json!({"text_classifier": {"configured": true, "model_path": null, "deep_check": deep, "ml_enabled": true, "fallback": null,
                                   "status": "available", "detail": "embedded Bayesian text classifier loaded successfully"},
               "image_classifier": image}),
    )
}

#[derive(Deserialize, Default)]
pub struct SimReq {
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    client_mac: String,
    #[serde(default)]
    url: String,
}

fn decision(component: &str, action: &str, reason: &str) -> Value {
    json!({"component": component, "action": action, "reason": reason})
}

fn simulate_url(s: &MgmtServer, p: &Policy, raw: &str) -> (Vec<Value>, &'static str) {
    if raw.is_empty() {
        return (vec![decision("policy_router", "matched", "policy selected; no URL supplied for addon simulation")], "ok");
    }
    let raw = if raw.contains("://") { raw.to_string() } else { format!("http://{raw}") };
    let parsed = match url::Url::parse(&raw) {
        Ok(u) if u.host_str().is_some() => u,
        Ok(_) => return (vec![decision("input", "invalid", "missing host")], "invalid"),
        Err(e) => return (vec![decision("input", "invalid", &e.to_string())], "invalid"),
    };
    let host = crate::proxy::matching::normalize_host(parsed.host_str().unwrap_or(""));
    let url = crate::proxy::matching::canonical_url(&parsed);
    if p.mitm.mode == MitmMode::Include && !p.mitm.sites.iter().any(|pat| url_matches(&host, &url, pat)) {
        return (
            vec![decision(
                "mitm_control",
                "passthrough",
                "MITM include mode does not list this host; it is spliced without inspection",
            )],
            "passthrough",
        );
    }
    let mut out = vec![];
    let uf = &p.url_filter;
    let d = if !uf.enabled {
        decision("url_filter", "skipped", "URL filter is disabled")
    } else if let Some(pat) = uf.allow.iter().find(|pat| url_matches(&host, &url, pat)) {
        decision("url_filter", "allowed", &format!("matched allow pattern {pat}"))
    } else if let Some(pat) = uf.block.iter().find(|pat| url_matches(&host, &url, pat)) {
        decision("url_filter", "blocked", &format!("matched block pattern {pat}"))
    } else {
        match category_verdict(Some(&s.rt.categories), &host, uf) {
            CategoryDecision::Allowed => {
                let (allow, _) = uf.category_lists();
                let cat = s.rt.categories.match_any(&host, &allow).unwrap_or("").to_string();
                decision("url_filter", "allowed", &format!("matched allowed category {cat}"))
            }
            CategoryDecision::Blocked(r) => decision("url_filter", "blocked", &r),
            CategoryDecision::None => decision("url_filter", "no_match", "no URL allow/block/category rule matched"),
        }
    };
    let action = d["action"].as_str().unwrap_or("").to_string();
    out.push(d);
    match action.as_str() {
        "blocked" => return (out, "blocked"),
        "allowed" => return (out, "allowed"),
        _ => {}
    }
    if p.adblock.enabled {
        out.push(decision("adblock", "would_inspect", "ad/tracker filter lists are enabled for this policy"));
    }
    if p.doh.enabled {
        out.push(decision("doh_filter", "would_inspect", "DoH filtering is enabled for this policy"));
    }
    if p.safesearch.enabled {
        out.push(decision("safesearch", "would_modify", "SafeSearch may rewrite search URLs or block configured search tabs"));
    }
    if p.youtube.enabled {
        out.push(decision("youtube", "would_inspect", "YouTube filtering is enabled for this policy"));
    }
    if p.text_classifier.enabled {
        out.push(decision(
            "text_classifier",
            "would_inspect_response",
            "text classifier runs after the response body is available",
        ));
    }
    if p.image_classifier.enabled {
        out.push(decision(
            "image_classifier",
            "would_inspect_response",
            "image classifier runs after image or inline-image response content is available",
        ));
    }
    (out, "ok")
}

pub async fn policy_simulate(State(s): S, body: Bytes) -> Response {
    let p: SimReq = serde_json::from_slice(&body).unwrap_or_default();
    let ip = p.client_ip.trim().to_string();
    if ip.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "client_ip is required");
    }
    // The enforced set (not the disk): a broken file keeps its last good
    // version in force, and the simulator must say so.
    let entries = s.rt.policy_entries();
    let policies: Vec<crate::models::Policy> = entries.iter().map(|e| (*e.policy).clone()).collect();
    let now = chrono::Local::now();
    let mac_override = crate::macutil::normalize(&p.client_mac);
    let lookup = move |ip: &str| mac_override.clone().unwrap_or_else(|| crate::neighbors::lookup(ip));
    let m = tokio::task::block_in_place(|| {
        crate::state::match_policy(&policies, &ip, now.naive_local(), Some(&lookup), s.rt.settings().default_policy.as_deref())
    });
    let note = if m.inactive_policies.is_empty() {
        "all matching policies with schedules are active or unscheduled"
    } else {
        "some policies were skipped because their schedules are inactive"
    };
    let mut r = json!({"client_ip": ip, "evaluated_at": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, false), "policy_match": m, "schedule_note": note});
    let Some(idx) = m.index() else {
        r["action"] = json!("no_policy");
        return json_response(StatusCode::OK, r);
    };
    let policy = &policies[idx];
    r["policy"] = json!(policy.name);
    if let Some(err) = &entries[idx].load_error {
        r["policy_load_error"] = json!(err);
    }
    let (decisions, action) = simulate_url(&s, policy, p.url.trim());
    r["action"] = json!(action);
    r["decisions"] = json!(decisions);
    json_response(StatusCode::OK, r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn youtube_url_patterns() {
        let cap = |re: &Regex, s: &str| re.captures(s).map(|c| c[1].to_string());
        assert_eq!(cap(&YT_VIDEO, "https://www.youtube.com/watch?feature=x&v=dQw4w9WgXcQ").as_deref(), Some("dQw4w9WgXcQ"));
        assert_eq!(cap(&YT_VIDEO, "https://youtu.be/dQw4w9WgXcQ").as_deref(), Some("dQw4w9WgXcQ"));
        assert_eq!(
            cap(&YT_CHANNEL, "https://youtube.com/channel/UCaaaaaaaaaaaaaaaaaaaaaa").as_deref(),
            Some("UCaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(cap(&YT_HANDLE, "https://www.youtube.com/@some.one").as_deref(), Some("@some.one"));
        assert!(cap(&YT_CUSTOM, "https://www.youtube.com/user/foo").is_some());
        assert!(IMG_SRC.is_match("<img alt=x src='a.png'>"));
    }
}
