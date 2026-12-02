//! YouTube channel allow/block lists, home-feed blocking (whitelist mode),
//! and comment/recommendation stripping - applied to the InnerTube JSON APIs
//! the apps use and to the server-rendered HTML pages.

use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::models::{Policy, YouTubeConfig, YouTubeMode};
use crate::proxy::{Addon, Flow};

const HOSTS: &[&str] = &["www.youtube.com", "youtube.com", "m.youtube.com", "youtubei.googleapis.com"];
const PLAYER: &str = "/youtubei/v1/player";
const GET_WATCH: &str = "/youtubei/v1/get_watch";
const NEXT: &str = "/youtubei/v1/next";
const BROWSE: &str = "/youtubei/v1/browse";

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).unwrap());
    };
}
re!(CHANNEL_ID, r#""channelId":"(UC[A-Za-z0-9_-]{22})""#);
re!(AUTHOR, r#""author":"((?:[^"\\]|\\.)*)""#);
re!(HANDLE, r#""canonicalBaseUrl":"/(@[A-Za-z0-9_.\-]+)""#);
re!(YT_INITIAL_DATA, r#"(?:var\s+ytInitialData|window\["ytInitialData"\])\s*="#);
re!(OWNER_HANDLE, r"/(@[A-Za-z0-9_.\-]+)");
re!(EXTERNAL_ID, r#""externalId":"(UC[A-Za-z0-9_-]{22})""#);
re!(VANITY, r#""vanityChannelUrl":"https?://(?:www\.)?youtube\.com/(@[A-Za-z0-9_.\-]+)""#);
re!(CHANNEL_TITLE, r#""channelMetadataRenderer":\{"title":"((?:[^"\\]|\\.)*)""#);
re!(CHANNEL_PATH, r"^/(?:(channel)/(UC[A-Za-z0-9_-]{22})|(@[A-Za-z0-9_.\-]+)|(?:c|user)/[A-Za-z0-9_.\-]+)/?");

fn in_scope(host: &str, cfg: &YouTubeConfig) -> bool {
    let under = |l: &[String]| l.iter().any(|d| host == d || host.ends_with(&format!(".{d}")));
    if !cfg.include_only.is_empty() {
        return under(&cfg.include_only);
    }
    !under(&cfg.exclude)
}

fn norm(s: &str) -> String {
    s.trim().trim_start_matches('@').to_lowercase()
}

fn json_unescape(raw: &str) -> String {
    serde_json::from_str::<String>(&format!("\"{raw}\"")).unwrap_or_else(|_| raw.to_string())
}

pub fn channel_listed(id: &str, author: &str, handle: &str, channels: &[String]) -> bool {
    let names: Vec<String> = [(!author.is_empty()).then(|| author.to_lowercase()), (!handle.is_empty()).then(|| norm(handle))]
        .into_iter()
        .flatten()
        .collect();
    channels.iter().map(|e| e.trim()).filter(|e| !e.is_empty()).any(|e| (!id.is_empty() && e == id) || names.contains(&norm(e)))
}

pub fn is_blocked(id: &str, author: &str, handle: &str, cfg: &YouTubeConfig) -> bool {
    let listed = channel_listed(id, author, handle, &cfg.channels);
    if cfg.mode == YouTubeMode::Whitelist { !listed } else { listed }
}

fn s<'a>(v: Option<&'a Value>, k: &str) -> &'a str {
    v.and_then(|v| v.get(k)).and_then(Value::as_str).unwrap_or("")
}

fn is_comment_item(item: &Value) -> bool {
    let Some(m) = item.as_object() else { return false };
    const KEYS: &[&str] = &[
        "commentThreadRenderer",
        "commentViewModel",
        "commentRepliesRenderer",
        "commentsHeaderRenderer",
        "commentSectionRenderer",
        "commentSimpleboxRenderer",
    ];
    if KEYS.iter().any(|k| m.get(*k).is_some_and(Value::is_object)) {
        return true;
    }
    m.get("itemSectionRenderer")
        .and_then(|i| i.get("sectionIdentifier"))
        .and_then(Value::as_str)
        .is_some_and(|sid| sid == "comment-item-section" || sid == "comments-entry-point")
}

fn is_comment_continuation(ep: &Value) -> bool {
    [
        "reloadContinuationItemsCommand",
        "appendContinuationItemsAction",
        "appendContinuationItemsCommand",
        "replaceContinuationItemsCommand",
    ]
    .iter()
    .filter_map(|k| ep.get(*k).filter(|v| v.is_object()))
    .any(|cmd| {
        let target = s(Some(cmd), "targetId");
        target == "comments-section"
            || target.starts_with("comment-")
            || cmd.get("continuationItems").and_then(Value::as_array).is_some_and(|items| items.iter().any(is_comment_item))
    })
}

pub fn strip_comments(data: &mut Value) -> bool {
    let mut changed = false;
    for key in ["onResponseReceivedEndpoints", "onResponseReceivedActions", "onResponseReceivedCommands"] {
        if let Some(Value::Array(items)) = data.get_mut(key) {
            let before = items.len();
            items.retain(|i| !is_comment_continuation(i));
            changed |= items.len() != before;
        }
    }
    if let Some(Value::Array(items)) = data.pointer_mut("/contents/twoColumnWatchNextResults/results/results/contents") {
        let before = items.len();
        items.retain(|i| !is_comment_item(i));
        changed |= items.len() != before;
    }
    changed
}

pub fn strip_sidebar(data: &mut Value) -> bool {
    let Some(Value::Object(two)) = data.pointer_mut("/contents/twoColumnWatchNextResults") else { return false };
    ["secondaryResults", "autoplay", "playlist"].iter().filter(|k| two.remove(**k).is_some()).count() > 0
}

fn strip_next(data: &mut Value, cfg: &YouTubeConfig) -> bool {
    let a = cfg.remove_comments && strip_comments(data);
    let b = cfg.remove_recommendations && strip_sidebar(data);
    a || b
}

/// Turn a player response into a playability error when its channel is
/// blocked. Returns the channel label when it did.
pub fn block_player_response(pr: &mut Value, p: &Policy) -> Option<String> {
    let vd = pr.get("videoDetails");
    let micro = pr.pointer("/microformat/playerMicroformatRenderer");
    let id = Some(s(vd, "channelId")).filter(|x| !x.is_empty()).unwrap_or(s(micro, "externalChannelId")).to_string();
    let author = Some(s(vd, "author")).filter(|x| !x.is_empty()).unwrap_or(s(micro, "ownerChannelName")).to_string();
    let handle = OWNER_HANDLE.captures(s(micro, "ownerProfileUrl")).map(|c| c[1].to_string()).unwrap_or_default();
    if id.is_empty() && author.is_empty() || !is_blocked(&id, &author, &handle, &p.youtube) {
        return None;
    }
    let label = if author.is_empty() { id } else { author };
    let msg =
        if p.block_page.message.is_empty() { "This video is blocked by your network policy." } else { &p.block_page.message };
    let obj = pr.as_object_mut()?;
    obj.insert(
        "playabilityStatus".into(),
        json!({"status": "ERROR", "reason": msg, "errorScreen": {"playerErrorMessageRenderer": {
            "reason": {"simpleText": msg}, "subreason": {"simpleText": format!("Blocked channel: {label}")}}}}),
    );
    obj.remove("streamingData");
    Some(label)
}

/// Index just past the JSON object starting at `start` (string-aware).
pub fn json_object_end(s: &[u8], start: usize) -> Option<usize> {
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for (i, &c) in s.iter().enumerate().skip(start) {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

pub struct YouTubeFilter;

impl YouTubeFilter {
    fn applies(f: &Flow) -> Option<std::sync::Arc<Policy>> {
        if f.exempt() {
            return None;
        }
        let p = f.policy.clone()?;
        let host = f.host();
        (p.youtube.enabled && HOSTS.contains(&host.as_str()) && in_scope(&host, &p.youtube)).then_some(p)
    }
}

#[async_trait]
impl Addon for YouTubeFilter {
    fn name(&self) -> &'static str {
        "youtube_filter"
    }

    fn wants_response_body(&self, f: &Flow) -> bool {
        if Self::applies(f).is_none() {
            return false;
        }
        let ct = f.response.as_ref().map(|r| r.content_type()).unwrap_or_default();
        ct.contains("json") || ct.contains("text/html")
    }

    async fn on_response(&self, f: &mut Flow) {
        let Some(p) = Self::applies(f) else { return };
        let path = f.path().to_string();
        let Some(resp) = f.response.as_ref() else { return };
        let ct = resp.content_type();
        let Some(body) = resp.body_bytes().cloned() else { return };
        let yt = &p.youtube;
        let mut new_body: Option<Vec<u8>> = None;
        let mut block: Option<(String, bool)> = None; // (reason, full block page?)
        match path.as_str() {
            PLAYER | NEXT | BROWSE | GET_WATCH => {
                if !ct.contains("json") {
                    return;
                }
                let Ok(mut data) = serde_json::from_slice::<Value>(&body) else { return };
                match path.as_str() {
                    PLAYER => {
                        if let Some(label) = block_player_response(&mut data, &p) {
                            block = Some((format!("YouTube channel '{label}' blocked by policy"), false));
                            new_body = serde_json::to_vec(&data).ok();
                        }
                    }
                    NEXT => {
                        if strip_next(&mut data, yt) {
                            new_body = serde_json::to_vec(&data).ok();
                        }
                    }
                    GET_WATCH => {
                        let is_array = data.is_array();
                        let mut changed = false;
                        let els: Vec<&mut Value> = match &mut data {
                            Value::Array(a) => a.iter_mut().collect(),
                            v => vec![v],
                        };
                        for el in els {
                            if let Some(pr) = el.get_mut("playerResponse")
                                && let Some(label) = block_player_response(pr, &p)
                            {
                                changed = true;
                                block = Some((format!("YouTube channel '{label}' blocked by policy"), false));
                            }
                            if let Some(wn) = el.get_mut("watchNextResponse") {
                                changed |= strip_next(wn, yt);
                            }
                        }
                        let _ = is_array;
                        if changed {
                            new_body = serde_json::to_vec(&data).ok();
                        }
                    }
                    _ => {
                        let meta = data.pointer("/metadata/channelMetadataRenderer");
                        let id = s(meta, "externalId").to_string();
                        let title = s(meta, "title").to_string();
                        let handle =
                            OWNER_HANDLE.captures(s(meta, "vanityChannelUrl")).map(|c| c[1].to_string()).unwrap_or_default();
                        let reason = if !id.is_empty() || !title.is_empty() || !handle.is_empty() {
                            is_blocked(&id, &title, &handle, yt).then(|| {
                                let label = [title, handle, id].into_iter().find(|x| !x.is_empty()).unwrap_or_default();
                                format!("YouTube channel '{label}' blocked by policy")
                            })
                        } else {
                            (yt.mode == YouTubeMode::Whitelist && yt.block_home)
                                .then(|| "YouTube home/feed blocked (whitelist mode)".to_string())
                        };
                        if let Some(r) = reason {
                            let rc = data.get("responseContext").cloned().unwrap_or(Value::Object(Map::new()));
                            new_body = serde_json::to_vec(&json!({"responseContext": rc})).ok();
                            block = Some((r, false));
                        }
                    }
                }
            }
            _ if ct.contains("text/html") => {
                if path.starts_with("/watch") {
                    let mut html = body.to_vec();
                    if (yt.remove_comments || yt.remove_recommendations)
                        && let Some(m) = YT_INITIAL_DATA.find(&String::from_utf8_lossy(&html))
                        && let Some(off) = html[m.end()..].iter().position(|&c| c == b'{')
                    {
                        let start = m.end() + off;
                        if let Some(end) = json_object_end(&html, start)
                            && let Ok(mut data) = serde_json::from_slice::<Value>(&html[start..end])
                            && strip_next(&mut data, yt)
                            && let Ok(j) = serde_json::to_vec(&data)
                        {
                            html = [&html[..start], &j[..], &html[end..]].concat();
                            new_body = Some(html.clone());
                        }
                    }
                    let text = String::from_utf8_lossy(&html);
                    let id = CHANNEL_ID.captures(&text).map(|c| c[1].to_string()).unwrap_or_default();
                    let author = AUTHOR.captures(&text).map(|c| json_unescape(&c[1])).unwrap_or_default();
                    let handle = HANDLE.captures(&text).map(|c| c[1].to_string()).unwrap_or_default();
                    if !(id.is_empty() && author.is_empty()) && is_blocked(&id, &author, &handle, yt) {
                        let label = if author.is_empty() { id } else { author };
                        block = Some((format!("YouTube channel '{label}' blocked by policy"), true));
                    }
                } else if let Some(c) = CHANNEL_PATH.captures(&path) {
                    let text = String::from_utf8_lossy(&body);
                    let mut id = c.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
                    let mut handle = c.get(3).map(|m| m.as_str().to_string()).unwrap_or_default();
                    if id.is_empty() {
                        id = EXTERNAL_ID.captures(&text).map(|c| c[1].to_string()).unwrap_or_default();
                    }
                    if handle.is_empty() {
                        handle = VANITY.captures(&text).map(|c| c[1].to_string()).unwrap_or_default();
                    }
                    let name = CHANNEL_TITLE.captures(&text).map(|c| json_unescape(&c[1])).unwrap_or_default();
                    if !(id.is_empty() && handle.is_empty() && name.is_empty()) && is_blocked(&id, &name, &handle, yt) {
                        let label = [name, handle, id].into_iter().find(|x| !x.is_empty()).unwrap_or_default();
                        block = Some((format!("YouTube channel '{label}' blocked by policy"), true));
                    }
                } else if (path.is_empty() || path == "/" || path.starts_with("/feed"))
                    && yt.mode == YouTubeMode::Whitelist
                    && yt.block_home
                {
                    block = Some(("YouTube home page blocked (whitelist mode)".into(), true));
                }
            }
            _ => {}
        }
        if let Some(b) = new_body
            && let Some(r) = f.response.as_mut()
        {
            r.set_body(b);
        }
        match block {
            Some((reason, true)) => f.block(&reason, "youtube"),
            Some((reason, false)) => f.log_block(&reason, "youtube"),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(mode: YouTubeMode, ch: &[&str]) -> YouTubeConfig {
        YouTubeConfig { enabled: true, mode, channels: ch.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn listing() {
        let c = cfg(YouTubeMode::Blacklist, &["@BadChan", "UCaaaaaaaaaaaaaaaaaaaaaa"]);
        assert!(is_blocked("", "", "@badchan", &c));
        assert!(is_blocked("UCaaaaaaaaaaaaaaaaaaaaaa", "", "", &c));
        assert!(is_blocked("", "BadChan", "", &c));
        assert!(!is_blocked("", "Good", "", &c));
        let w = cfg(YouTubeMode::Whitelist, &["Good"]);
        assert!(is_blocked("", "Other", "", &w) && !is_blocked("", "good", "", &w));
    }

    #[test]
    fn strip_and_player() {
        let mut next = json!({"contents": {"twoColumnWatchNextResults": {"secondaryResults": {}, "autoplay": {},
            "results": {"results": {"contents": [{"videoPrimaryInfoRenderer": {}}, {"itemSectionRenderer": {"sectionIdentifier": "comment-item-section"}}]}}}},
            "onResponseReceivedEndpoints": [{"reloadContinuationItemsCommand": {"targetId": "comments-section"}}, {"x": 1}]});
        assert!(strip_comments(&mut next));
        assert_eq!(
            next.pointer("/contents/twoColumnWatchNextResults/results/results/contents").unwrap().as_array().unwrap().len(),
            1
        );
        assert_eq!(next["onResponseReceivedEndpoints"].as_array().unwrap().len(), 1);
        assert!(strip_sidebar(&mut next));
        assert!(next.pointer("/contents/twoColumnWatchNextResults/secondaryResults").is_none());

        let mut p = Policy::named("p");
        p.youtube = cfg(YouTubeMode::Blacklist, &["Bad"]);
        let mut pr = json!({"videoDetails": {"author": "Bad", "channelId": "UCbbbbbbbbbbbbbbbbbbbbbb"}, "streamingData": {}});
        assert_eq!(block_player_response(&mut pr, &p).as_deref(), Some("Bad"));
        assert_eq!(pr["playabilityStatus"]["status"], "ERROR");
        assert!(pr.get("streamingData").is_none());
        assert_eq!(json_object_end(br#"x = {"a": "}{", "b": {}} rest"#, 4), Some(24));
    }
}
