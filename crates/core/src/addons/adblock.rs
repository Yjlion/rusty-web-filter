//! Network blocking and element hiding from the policy's adblock lists.

use async_trait::async_trait;

use crate::adblock::{DEFAULT_LISTS, cosmetic_css, inject_style};
use crate::models::AdblockConfig;
use crate::proxy::matching::domain_in_list;
use crate::proxy::{Addon, Flow};

pub struct Adblock;

fn active(f: &Flow) -> Option<AdblockConfig> {
    let p = f.policy.as_ref()?;
    (p.adblock.enabled && !f.exempt()).then(|| p.adblock.clone())
}

fn lists(cfg: &AdblockConfig) -> Vec<String> {
    if cfg.lists.is_empty() { DEFAULT_LISTS.iter().map(|s| s.to_string()).collect() } else { cfg.lists.clone() }
}

fn site_allowed(cfg: &AdblockConfig, host: &str, source_host: &str, typ: &str) -> bool {
    if cfg.allow.is_empty() {
        return false;
    }
    let site = if source_host.is_empty() || typ == "document" { host } else { source_host };
    domain_in_list(site, &cfg.allow)
}

/// (source url, source host) from Referer, else Origin.
fn request_source(f: &Flow) -> (String, String) {
    for h in ["referer", "origin"] {
        let v = f.req_header(h);
        if let Ok(u) = url::Url::parse(v)
            && let Some(host) = u.host_str()
        {
            return (v.to_string(), host.to_ascii_lowercase());
        }
    }
    (String::new(), String::new())
}

/// adblock resource type from Sec-Fetch-Dest / Accept / extension.
pub fn resource_type(f: &Flow) -> &'static str {
    if f.req_header("upgrade").eq_ignore_ascii_case("websocket") {
        return "websocket";
    }
    let dest = match f.req_header("sec-fetch-dest").to_ascii_lowercase().as_str() {
        "document" => Some("document"),
        "iframe" | "frame" => Some("subdocument"),
        "script" | "worker" | "sharedworker" | "serviceworker" => Some("script"),
        "style" => Some("stylesheet"),
        "image" => Some("image"),
        "font" => Some("font"),
        "audio" | "video" | "track" => Some("media"),
        "object" | "embed" => Some("object"),
        "empty" => Some("xmlhttprequest"),
        "report" => Some("ping"),
        _ => None,
    };
    if let Some(d) = dest {
        return d;
    }
    let accept = f.req_header("accept").to_ascii_lowercase();
    if accept.starts_with("text/html") {
        return "document";
    }
    if accept.starts_with("image/") {
        return "image";
    }
    if accept.starts_with("text/css") {
        return "stylesheet";
    }
    let path = f.path().to_ascii_lowercase();
    let ext = path.rsplit_once('.').map(|(_, e)| e).filter(|e| !e.contains('/')).unwrap_or("");
    match ext {
        "js" | "mjs" => "script",
        "css" => "stylesheet",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg" | "ico" => "image",
        "woff" | "woff2" | "ttf" | "otf" => "font",
        "mp4" | "webm" | "mp3" | "m3u8" => "media",
        "html" | "htm" => {
            if f.req_header("referer").is_empty() {
                "document"
            } else {
                "subdocument"
            }
        }
        _ => "other",
    }
}

#[async_trait]
impl Addon for Adblock {
    fn name(&self) -> &'static str {
        "adblock"
    }

    async fn on_request(&self, f: &mut Flow) {
        let Some(cfg) = active(f) else { return };
        if f.response.is_some() {
            return;
        }
        let host = f.host();
        let (source_url, source_host) = request_source(f);
        let typ = resource_type(f);
        if site_allowed(&cfg, &host, &source_host, typ) {
            return;
        }
        let Some(eng) = f.rt.adblock.engine(&lists(&cfg)) else { return };
        let v = eng.check(f.url.as_str(), &source_url, typ, f.method.as_str());
        if !v.blocked {
            return;
        }
        let reason = format!("Blocked by ad/tracker filter: {}", v.rule);
        if typ == "document" {
            f.block(&reason, "adblock");
        } else {
            f.block_empty(&reason, "adblock", typ);
        }
    }

    fn wants_response_body(&self, f: &Flow) -> bool {
        let Some(cfg) = active(f) else { return false };
        let Some(r) = f.response.as_ref() else { return false };
        cfg.cosmetic && f.wf_action != "blocked" && r.status == http::StatusCode::OK && r.content_type().contains("text/html")
    }

    async fn on_response(&self, f: &mut Flow) {
        if !self.wants_response_body(f) {
            return;
        }
        let Some(cfg) = active(f) else { return };
        let host = f.host();
        if site_allowed(&cfg, &host, "", "document") {
            return;
        }
        let Some(eng) = f.rt.adblock.engine(&lists(&cfg)) else { return };
        let Some(body) = f.response.as_ref().and_then(|r| r.body_bytes().cloned()) else { return };
        let css = cosmetic_css(&eng.cosmetic_selectors(f.url.as_str(), &body));
        if css.is_empty() {
            return;
        }
        let out = inject_style(&body, &css);
        if let Some(r) = f.response.as_mut() {
            r.set_body(out);
        }
    }
}
