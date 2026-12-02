//! SafeSearch enforcement and search-tab blocking. Tab matching is scoped by
//! host *and* path/params for engines whose AI/images/videos tabs live on the
//! same domain as regular search (DuckDuckGo, Google's `udm=` navigation);
//! whole-host blocking is only for tabs that genuinely live elsewhere.

use async_trait::async_trait;
use http::HeaderValue;
use url::Url;

use crate::proxy::{Addon, Flow};

pub struct Engine {
    pub name: &'static str,
    domains: &'static [&'static str],
    domain_suffix: &'static str,
    safe_param: Option<(&'static str, &'static str)>,
    safe_header: Option<(&'static str, &'static str)>,
    safe_cookie: Option<(&'static str, &'static str)>,
    path_prefix: &'static str,
    images_paths: &'static [&'static str],
    videos_paths: &'static [&'static str],
    ai_domains: &'static [&'static str],
    ai_paths: &'static [&'static str],
    images_params: &'static [(&'static str, &'static str)],
    videos_params: &'static [(&'static str, &'static str)],
    ai_params: &'static [(&'static str, &'static str)],
    image_cdn_domains: &'static [&'static str],
    /// Sharded CDN hosts (encrypted-tbn0..N.gstatic.com): prefix + suffix.
    image_cdn_pattern: Option<(&'static str, &'static str)>,
}

const BASE: Engine = Engine {
    name: "",
    domains: &[],
    domain_suffix: "",
    safe_param: None,
    safe_header: None,
    safe_cookie: None,
    path_prefix: "/",
    images_paths: &[],
    videos_paths: &[],
    ai_domains: &[],
    ai_paths: &[],
    images_params: &[],
    videos_params: &[],
    ai_params: &[],
    image_cdn_domains: &[],
    image_cdn_pattern: None,
};

pub static ENGINES: &[Engine] = &[
    Engine {
        name: "google",
        domains: &["www.google.com", "google.com"],
        domain_suffix: ".google.",
        safe_param: Some(("safe", "active")),
        path_prefix: "/search",
        images_paths: &["/imghp"],
        videos_paths: &["/videohp"],
        ai_domains: &["gemini.google.com", "bard.google.com"],
        images_params: &[("tbm", "isch"), ("udm", "2")],
        videos_params: &[("tbm", "vid"), ("udm", "7")],
        ai_params: &[("udm", "50")],
        image_cdn_domains: &["encrypted-tbn0.gstatic.com"],
        image_cdn_pattern: Some(("encrypted-tbn", ".gstatic.com")),
        ..BASE
    },
    Engine {
        name: "bing",
        domains: &["www.bing.com", "bing.com"],
        safe_param: Some(("adlt", "strict")),
        path_prefix: "/search",
        images_paths: &["/images/"],
        videos_paths: &["/videos/"],
        ai_domains: &["copilot.microsoft.com"],
        image_cdn_domains: &["th.bing.com"],
        ..BASE
    },
    Engine {
        name: "duckduckgo",
        domains: &["duckduckgo.com", "www.duckduckgo.com", "ddg.gg"],
        safe_param: Some(("kp", "1")),
        ai_paths: &["/duckchat"],
        images_params: &[("iar", "images")],
        videos_params: &[("iar", "videos")],
        ..BASE
    },
    Engine {
        name: "yahoo",
        domains: &["search.yahoo.com"],
        domain_suffix: ".yahoo.com",
        safe_param: Some(("vm", "r")),
        path_prefix: "/search",
        images_paths: &["/images/search"],
        videos_paths: &["/video/search"],
        ..BASE
    },
    Engine {
        name: "brave",
        domains: &["search.brave.com"],
        safe_param: Some(("safesearch", "strict")),
        safe_cookie: Some(("safesearch", "strict")),
        path_prefix: "/search",
        images_paths: &["/images"],
        videos_paths: &["/videos"],
        ai_paths: &["/ask", "/chat"],
        ..BASE
    },
    Engine {
        name: "yandex",
        domains: &["yandex.com", "www.yandex.com", "yandex.ru", "www.yandex.ru", "ya.ru"],
        domain_suffix: ".yandex.",
        safe_param: Some(("fyandex", "1")),
        path_prefix: "/search",
        images_paths: &["/images/"],
        videos_paths: &["/video/"],
        ai_domains: &["alice.yandex.ru"],
        ..BASE
    },
    Engine {
        name: "youtube",
        domains: &["www.youtube.com", "youtube.com", "m.youtube.com", "music.youtube.com", "youtu.be"],
        domain_suffix: ".youtube.com",
        safe_header: Some(("YouTube-Restrict", "Strict")),
        ..BASE
    },
];

fn under(host: &str, d: &str) -> bool {
    host == d || host.ends_with(&format!(".{d}"))
}

pub fn is_image_cdn_host(e: &Engine, host: &str) -> bool {
    e.image_cdn_domains.contains(&host) || e.image_cdn_pattern.is_some_and(|(p, s)| host.starts_with(p) && host.ends_with(s))
}

pub fn match_engine(host: &str) -> Option<&'static Engine> {
    ENGINES.iter().find(|e| {
        e.domains.contains(&host)
            || is_image_cdn_host(e, host)
            || (!e.domain_suffix.is_empty() && host.contains(e.domain_suffix))
            || e.ai_domains.iter().any(|d| under(host, d))
    })
}

fn param_matches(url: &Url, matches: &[(&str, &str)]) -> bool {
    matches.iter().any(|(k, v)| url.query_pairs().find(|(qk, _)| qk == k).is_some_and(|(_, qv)| qv == *v))
}

/// Set `key=value` once, keeping every other parameter in place. Returns
/// whether the URL changed.
pub fn inject_param(url: &mut Url, key: &str, value: &str) -> bool {
    let pairs: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let ours: Vec<&(String, String)> = pairs.iter().filter(|(k, _)| k == key).collect();
    if ours.len() == 1 && ours[0].1 == value {
        return false;
    }
    let mut out: Vec<(String, String)> = pairs.into_iter().filter(|(k, _)| k != key).collect();
    out.push((key.to_string(), value.to_string()));
    url.query_pairs_mut().clear().extend_pairs(out);
    true
}

/// Force `key=value` in a Cookie header (collapsing duplicates).
pub fn inject_cookie(raw: &str, key: &str, value: &str) -> (String, bool) {
    let want = format!("{key}={value}");
    if raw.trim().is_empty() {
        return (want, true);
    }
    let mut out = vec![];
    let (mut found, mut changed) = (false, false);
    for pair in raw.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let name = pair.split('=').next().unwrap_or("").trim();
        if name != key {
            out.push(pair.to_string());
            continue;
        }
        if found {
            changed = true;
            continue;
        }
        found = true;
        changed |= pair != want;
        out.push(want.clone());
    }
    if !found {
        out.push(want);
        changed = true;
    }
    (out.join("; "), changed)
}

pub struct SafeSearch;

#[async_trait]
impl Addon for SafeSearch {
    fn name(&self) -> &'static str {
        "safesearch"
    }

    async fn on_request(&self, f: &mut Flow) {
        if f.exempt() {
            return;
        }
        let Some(p) = f.policy.clone() else { return };
        let cfg = &p.safesearch;
        if !cfg.enabled {
            return;
        }
        let host = f.host();
        let in_list = |l: &[String]| l.iter().any(|d| under(&host, d));
        if !cfg.include_only.is_empty() && !in_list(&cfg.include_only) || cfg.include_only.is_empty() && in_list(&cfg.exclude) {
            return;
        }
        let Some(e) = match_engine(&host) else { return };
        let ec = cfg.engines.get(e.name);
        if ec.is_some_and(|c| !c.enabled) {
            return;
        }
        let (block_images, block_videos, block_ai) =
            ec.map(|c| (c.block_images_tab, c.block_videos_tab, c.block_ai_tab)).unwrap_or_default();
        if is_image_cdn_host(e, &host) {
            if block_images {
                f.block("Image search blocked by policy", "safesearch");
            }
            return;
        }
        let path = f.path().to_string();
        if block_ai
            && (e.ai_domains.iter().any(|d| under(&host, d))
                || e.ai_paths.iter().any(|p| path.starts_with(p))
                || param_matches(&f.url, e.ai_params))
        {
            return f.block("AI search blocked by policy", "safesearch");
        }
        if block_images && (e.images_paths.iter().any(|p| path.starts_with(p)) || param_matches(&f.url, e.images_params)) {
            return f.block("Image search blocked by policy", "safesearch");
        }
        if block_videos && (e.videos_paths.iter().any(|p| path.starts_with(p)) || param_matches(&f.url, e.videos_params)) {
            return f.block("Video search blocked by policy", "safesearch");
        }
        let mut modified = false;
        if let Some((k, v)) = e.safe_header {
            f.req_headers.insert(http::HeaderName::from_static_lower(k), HeaderValue::from_static(v));
            modified = true;
        }
        if let Some((k, v)) = e.safe_cookie {
            // HTTP/2 may split cookies across fields: join them first.
            let raw: Vec<String> =
                f.req_headers.get_all(http::header::COOKIE).iter().filter_map(|v| v.to_str().ok().map(str::to_string)).collect();
            let (cookie, changed) = inject_cookie(&raw.join("; "), k, v);
            if changed || raw.len() > 1 {
                f.req_headers.remove(http::header::COOKIE);
                if let Ok(v) = HeaderValue::from_str(&cookie) {
                    f.req_headers.insert(http::header::COOKIE, v);
                }
            }
            modified |= changed;
        }
        if let Some((k, v)) = e.safe_param
            && path.starts_with(e.path_prefix)
        {
            modified |= inject_param(&mut f.url, k, v);
        }
        if modified {
            f.wf_action = "modified".into();
            f.wf_component = "safesearch".into();
        }
    }
}

trait FromStaticLower {
    fn from_static_lower(s: &'static str) -> http::HeaderName;
}
impl FromStaticLower for http::HeaderName {
    fn from_static_lower(s: &'static str) -> http::HeaderName {
        http::HeaderName::from_bytes(s.to_ascii_lowercase().as_bytes()).expect("valid header name")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_matching() {
        assert_eq!(match_engine("www.google.co.uk").unwrap().name, "google");
        assert_eq!(match_engine("encrypted-tbn3.gstatic.com").unwrap().name, "google");
        assert_eq!(match_engine("gemini.google.com").unwrap().name, "google");
        assert_eq!(match_engine("duckduckgo.com").unwrap().name, "duckduckgo");
        assert_eq!(match_engine("m.youtube.com").unwrap().name, "youtube");
        assert!(match_engine("example.com").is_none());
    }

    #[test]
    fn params_and_cookies() {
        let mut u = Url::parse("https://www.google.com/search?q=cats&safe=off&hl=en").unwrap();
        assert!(inject_param(&mut u, "safe", "active"));
        assert_eq!(u.query(), Some("q=cats&hl=en&safe=active"));
        assert!(!inject_param(&mut u, "safe", "active"));
        assert_eq!(
            inject_cookie("a=1; safesearch=off; safesearch=x", "safesearch", "strict"),
            ("a=1; safesearch=strict".into(), true)
        );
        assert_eq!(inject_cookie("safesearch=strict", "safesearch", "strict"), ("safesearch=strict".into(), false));
        assert_eq!(inject_cookie("", "k", "v"), ("k=v".into(), true));
    }
}
