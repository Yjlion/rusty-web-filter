//! Per-client filtering policy (`policies/*.json`).
//!
//! Every sub-config takes its documented default for absent fields and
//! migrates the legacy schemas the original project accepted.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use super::de::{lenient_f64, lenient_i64, null_default, trim};
use super::schedule::ScheduleConfig;
use crate::lenient_enum;

fn d_true() -> bool {
    true
}

// ---------------------------------------------------------------- DoH

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DohConfig {
    #[serde(deserialize_with = "null_default")]
    pub enabled: bool,
    #[serde(deserialize_with = "de_trimmed")]
    pub server: String,
    #[serde(deserialize_with = "null_default")]
    pub exclude: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_only: Vec<String>,
}

fn de_trimmed<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(trim(&Option::<String>::deserialize(d)?.unwrap_or_default()))
}

impl Default for DohConfig {
    fn default() -> Self {
        DohConfig { enabled: false, server: "https://1.1.1.3/dns-query".into(), exclude: vec![], include_only: vec![] }
    }
}

// ---------------------------------------------------------------- Adblock

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdblockConfig {
    #[serde(deserialize_with = "null_default")]
    pub enabled: bool,
    #[serde(deserialize_with = "null_default")]
    pub lists: Vec<String>,
    #[serde(default = "d_true")]
    pub cosmetic: bool,
    #[serde(deserialize_with = "null_default")]
    pub allow: Vec<String>,
}

impl Default for AdblockConfig {
    fn default() -> Self {
        AdblockConfig { enabled: false, lists: vec!["easylist".into(), "easyprivacy".into()], cosmetic: true, allow: vec![] }
    }
}

// ---------------------------------------------------------------- Text classifier

lenient_enum! {
    /// What the text classifier does with a page.
    TextClassifierMode { Block = "block", Censor = "censor", Both = "both" } default Block
}

impl TextClassifierMode {
    pub fn blocks(self) -> bool {
        self != TextClassifierMode::Censor
    }
    pub fn censors(self) -> bool {
        matches!(self, TextClassifierMode::Censor | TextClassifierMode::Both)
    }
}

fn d_text_threshold() -> f64 {
    0.80
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TextClassifierConfig {
    #[serde(deserialize_with = "null_default")]
    pub enabled: bool,
    pub mode: TextClassifierMode,
    #[serde(deserialize_with = "lenient_f64")]
    pub threshold: f64,
    #[serde(deserialize_with = "null_default")]
    pub exclude: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_only: Vec<String>,
    /// Extra words masked in censor modes, on top of the embedded lists.
    #[serde(deserialize_with = "null_default")]
    pub censor_words: Vec<String>,
    /// Pin Latin-script censor languages; empty = page language, then English.
    #[serde(deserialize_with = "null_default")]
    pub censor_languages: Vec<String>,
}

impl Default for TextClassifierConfig {
    fn default() -> Self {
        TextClassifierConfig {
            enabled: false,
            mode: TextClassifierMode::Block,
            threshold: d_text_threshold(),
            exclude: vec![],
            include_only: vec![],
            censor_words: vec![],
            censor_languages: vec![],
        }
    }
}

// ---------------------------------------------------------------- Image classifier

lenient_enum! {
    /// How a flagged image is replaced.
    ImageClassifierAction { Blur = "blur", Block = "block", Checkerboard = "checkerboard" } default Blur
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ImageClassifierConfig {
    #[serde(deserialize_with = "null_default")]
    pub enabled: bool,
    pub action: ImageClassifierAction,
    #[serde(deserialize_with = "lenient_f64")]
    pub threshold: f64,
    #[serde(deserialize_with = "lenient_i64")]
    pub min_dimension: i64,
    /// Replace images that cannot be decoded (unsupported or broken
    /// formats) instead of letting them through.
    #[serde(deserialize_with = "null_default")]
    pub block_undecodable: bool,
    /// After this many flagged images on one site (per client, 10 minutes),
    /// every image and video that site's pages load is replaced or blocked
    /// without scoring. 0 = off.
    #[serde(deserialize_with = "lenient_i64")]
    pub escalate_after: i64,
    #[serde(deserialize_with = "null_default")]
    pub exclude: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_only: Vec<String>,
}

impl Default for ImageClassifierConfig {
    fn default() -> Self {
        ImageClassifierConfig {
            enabled: false,
            action: ImageClassifierAction::Blur,
            threshold: 0.45,
            min_dimension: 100,
            block_undecodable: false,
            escalate_after: 10,
            exclude: vec![],
            include_only: vec![],
        }
    }
}

// ---------------------------------------------------------------- SafeSearch

/// Engines configurable per policy (also the legacy-migration target set).
pub const SAFESEARCH_ENGINES: &[&str] = &["google", "bing", "duckduckgo", "yahoo", "youtube", "brave", "yandex"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SafeSearchEngineConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(deserialize_with = "null_default")]
    pub block_images_tab: bool,
    #[serde(deserialize_with = "null_default")]
    pub block_videos_tab: bool,
    #[serde(deserialize_with = "null_default")]
    pub block_ai_tab: bool,
}

impl Default for SafeSearchEngineConfig {
    fn default() -> Self {
        SafeSearchEngineConfig { enabled: true, block_images_tab: false, block_videos_tab: false, block_ai_tab: false }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SafeSearchConfig {
    pub enabled: bool,
    pub engines: BTreeMap<String, SafeSearchEngineConfig>,
    pub exclude: Vec<String>,
    pub include_only: Vec<String>,
}

impl<'de> Deserialize<'de> for SafeSearchConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Raw {
            #[serde(deserialize_with = "null_default")]
            enabled: bool,
            engines: Option<BTreeMap<String, SafeSearchEngineConfig>>,
            #[serde(deserialize_with = "null_default")]
            exclude: Vec<String>,
            #[serde(deserialize_with = "null_default")]
            include_only: Vec<String>,
            block_images_tab: Option<bool>,
            block_videos_tab: Option<bool>,
            block_ai_tab: Option<bool>,
        }
        let r = Raw::deserialize(d)?;
        let has_legacy = r.block_images_tab.is_some() || r.block_videos_tab.is_some() || r.block_ai_tab.is_some();
        let engines = match r.engines {
            Some(e) => e,
            None if has_legacy => {
                // Legacy flat flags: apply them to every known engine.
                let flags = SafeSearchEngineConfig {
                    enabled: true,
                    block_images_tab: r.block_images_tab.unwrap_or(false),
                    block_videos_tab: r.block_videos_tab.unwrap_or(false),
                    block_ai_tab: r.block_ai_tab.unwrap_or(false),
                };
                SAFESEARCH_ENGINES.iter().map(|n| (n.to_string(), flags)).collect()
            }
            None => BTreeMap::new(),
        };
        Ok(SafeSearchConfig { enabled: r.enabled, engines, exclude: r.exclude, include_only: r.include_only })
    }
}

// ---------------------------------------------------------------- YouTube

lenient_enum! {
    YouTubeMode { Blacklist = "blacklist", Whitelist = "whitelist" } default Blacklist
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct YouTubeConfig {
    #[serde(deserialize_with = "null_default")]
    pub enabled: bool,
    pub mode: YouTubeMode,
    #[serde(deserialize_with = "null_default")]
    pub channels: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub exclude: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_only: Vec<String>,
    #[serde(default = "d_true")]
    pub block_home: bool,
    #[serde(deserialize_with = "null_default")]
    pub remove_comments: bool,
    #[serde(deserialize_with = "null_default")]
    pub remove_recommendations: bool,
}

impl Default for YouTubeConfig {
    fn default() -> Self {
        YouTubeConfig {
            enabled: false,
            mode: YouTubeMode::Blacklist,
            channels: vec![],
            exclude: vec![],
            include_only: vec![],
            block_home: true,
            remove_comments: false,
            remove_recommendations: false,
        }
    }
}

// ---------------------------------------------------------------- MITM

lenient_enum! {
    MitmMode { Exclude = "exclude", Include = "include" } default Exclude
}
lenient_enum! {
    MitmUaMode { Off = "off", Exclude = "exclude", Include = "include" } default Off
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MitmConfig {
    pub mode: MitmMode,
    #[serde(deserialize_with = "null_default")]
    pub sites: Vec<String>,
    pub ua_mode: MitmUaMode,
    #[serde(deserialize_with = "null_default")]
    pub user_agents: Vec<String>,
}

// ---------------------------------------------------------------- URL filter

lenient_enum! {
    /// Default verdict for sites nothing matched: blacklist = allow, whitelist = block.
    UrlFilterMode { Blacklist = "blacklist", Whitelist = "whitelist" } default Blacklist
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CategoryAction {
    Block,
    Allow,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UrlFilterConfig {
    pub enabled: bool,
    pub allow: Vec<String>,
    pub block: Vec<String>,
    pub mode: UrlFilterMode,
    /// Category -> block/allow; absent = off.
    pub category_actions: BTreeMap<String, CategoryAction>,
    pub block_quic: bool,
}

impl Default for UrlFilterConfig {
    fn default() -> Self {
        UrlFilterConfig {
            enabled: false,
            allow: vec![],
            block: vec![],
            mode: UrlFilterMode::Blacklist,
            category_actions: BTreeMap::new(),
            // Stripping Alt-Svc has no false-positive cost; keeps traffic on TCP.
            block_quic: true,
        }
    }
}

impl UrlFilterConfig {
    /// Sorted category names that have an action (the legacy `categories` list).
    pub fn category_names(&self) -> Vec<String> {
        self.category_actions.keys().cloned().collect()
    }

    /// Sorted (allow, block) category lists.
    pub fn category_lists(&self) -> (Vec<String>, Vec<String>) {
        let mut allow = vec![];
        let mut block = vec![];
        for (k, v) in &self.category_actions {
            match v {
                CategoryAction::Allow => allow.push(k.clone()),
                CategoryAction::Block => block.push(k.clone()),
            }
        }
        (allow, block)
    }
}

impl Serialize for UrlFilterConfig {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Out<'a> {
            enabled: bool,
            allow: &'a [String],
            block: &'a [String],
            mode: UrlFilterMode,
            category_actions: &'a BTreeMap<String, CategoryAction>,
            categories: Vec<String>,
            block_quic: bool,
        }
        Out {
            enabled: self.enabled,
            allow: &self.allow,
            block: &self.block,
            mode: self.mode,
            category_actions: &self.category_actions,
            categories: self.category_names(),
            block_quic: self.block_quic,
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for UrlFilterConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(default)]
        struct Raw {
            #[serde(deserialize_with = "null_default")]
            enabled: bool,
            #[serde(deserialize_with = "null_default")]
            allow: Vec<String>,
            #[serde(deserialize_with = "null_default")]
            block: Vec<String>,
            mode: UrlFilterMode,
            category_actions: Option<BTreeMap<String, Option<String>>>,
            #[serde(deserialize_with = "null_default")]
            categories: Vec<String>,
            #[serde(default = "d_true")]
            block_quic: bool,
        }
        impl Default for Raw {
            fn default() -> Self {
                Raw {
                    enabled: false,
                    allow: vec![],
                    block: vec![],
                    mode: UrlFilterMode::Blacklist,
                    category_actions: None,
                    categories: vec![],
                    block_quic: true,
                }
            }
        }
        let r = Raw::deserialize(d)?;
        let mut mode = r.mode;
        let mut actions = BTreeMap::new();
        match r.category_actions {
            Some(map) => {
                for (name, act) in map {
                    let name = name.trim().to_string();
                    let act = match act.unwrap_or_default().trim().to_ascii_lowercase().as_str() {
                        "block" => CategoryAction::Block,
                        "allow" => CategoryAction::Allow,
                        _ => continue, // "off", "", typos -> off
                    };
                    if !name.is_empty() {
                        actions.insert(name, act);
                    }
                }
            }
            None => {
                // Legacy list: meaning came from the global mode.
                let act = if mode == UrlFilterMode::Whitelist { CategoryAction::Allow } else { CategoryAction::Block };
                for name in &r.categories {
                    let name = name.trim();
                    if !name.is_empty() {
                        actions.insert(name.to_string(), act);
                    }
                }
                // A legacy whitelist with no categories never blocked anything.
                if mode == UrlFilterMode::Whitelist && actions.is_empty() {
                    tracing::warn!(
                        "url_filter: legacy whitelist without categories is treated as allow-all; \
                         re-save the policy in the editor to make unlisted sites blocked"
                    );
                    mode = UrlFilterMode::Blacklist;
                }
            }
        }
        Ok(UrlFilterConfig {
            enabled: r.enabled,
            allow: r.allow,
            block: r.block,
            mode,
            category_actions: actions,
            block_quic: r.block_quic,
        })
    }
}

// ---------------------------------------------------------------- Block page

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockPageConfig {
    #[serde(deserialize_with = "null_default")]
    pub template: String,
    #[serde(deserialize_with = "null_default")]
    pub message: String,
}

impl Default for BlockPageConfig {
    fn default() -> Self {
        BlockPageConfig { template: "default".into(), message: String::new() }
    }
}

// ---------------------------------------------------------------- Policy

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Policy {
    pub name: String,
    pub inactive: bool,
    pub source_ips: Vec<String>,
    pub source_macs: Vec<String>,
    pub schedule: ScheduleConfig,
    pub doh: DohConfig,
    pub text_classifier: TextClassifierConfig,
    pub image_classifier: ImageClassifierConfig,
    pub safesearch: SafeSearchConfig,
    pub youtube: YouTubeConfig,
    pub mitm: MitmConfig,
    pub url_filter: UrlFilterConfig,
    pub adblock: AdblockConfig,
    pub block_page: BlockPageConfig,
}

impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Raw {
            #[serde(deserialize_with = "null_default")]
            name: String,
            #[serde(deserialize_with = "null_default")]
            inactive: bool,
            #[serde(deserialize_with = "null_default")]
            source_ips: Vec<String>,
            #[serde(deserialize_with = "null_default")]
            source_macs: Vec<String>,
            #[serde(deserialize_with = "null_default")]
            schedule: ScheduleConfig,
            #[serde(deserialize_with = "null_default")]
            doh: DohConfig,
            #[serde(deserialize_with = "null_default")]
            text_classifier: TextClassifierConfig,
            #[serde(deserialize_with = "null_default")]
            image_classifier: ImageClassifierConfig,
            #[serde(deserialize_with = "null_default")]
            safesearch: SafeSearchConfig,
            #[serde(deserialize_with = "null_default")]
            youtube: YouTubeConfig,
            #[serde(deserialize_with = "null_default")]
            mitm: MitmConfig,
            #[serde(deserialize_with = "null_default")]
            url_filter: UrlFilterConfig,
            #[serde(deserialize_with = "null_default")]
            adblock: AdblockConfig,
            #[serde(deserialize_with = "null_default")]
            block_page: BlockPageConfig,
        }
        let r = Raw::deserialize(d)?;
        Ok(Policy {
            name: r.name,
            inactive: r.inactive,
            source_ips: r.source_ips,
            source_macs: r.source_macs.iter().filter_map(|m| crate::macutil::normalize(m)).collect(),
            schedule: r.schedule,
            doh: r.doh,
            text_classifier: r.text_classifier,
            image_classifier: r.image_classifier,
            safesearch: r.safesearch,
            youtube: r.youtube,
            mitm: r.mitm,
            url_filter: r.url_filter,
            adblock: r.adblock,
            block_page: r.block_page,
        })
    }
}

impl Policy {
    /// A policy with every sub-config at its default and the given name.
    pub fn named(name: &str) -> Policy {
        Policy { name: name.to_string(), ..Default::default() }
    }

    pub fn from_json(data: &[u8]) -> serde_json::Result<Policy> {
        serde_json::from_slice(super::de::strip_bom(data))
    }

    /// Parse a policy submitted through the API: the legacy downgrade of an
    /// empty whitelist (an old file format quirk) is not applied, so asking
    /// for "block unlisted sites" never silently becomes "allow everything".
    /// The result is validated.
    pub fn from_api_json(data: &[u8]) -> Result<Policy, String> {
        let raw: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
        let mut p: Policy = serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
        let asked_whitelist =
            raw.pointer("/url_filter/mode").and_then(|m| m.as_str()).is_some_and(|m| m.trim().eq_ignore_ascii_case("whitelist"));
        if asked_whitelist {
            p.url_filter.mode = UrlFilterMode::Whitelist;
        }
        p.validate()?;
        Ok(p)
    }

    /// Reject values that would be stored but could never work.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("policy name is required".into());
        }
        for ip in &self.source_ips {
            let t = ip.trim();
            let ok = if t.contains('/') { t.parse::<ipnet::IpNet>().is_ok() } else { crate::state::parse_client_ip(t).is_some() };
            if !ok {
                return Err(format!("invalid source IP or CIDR {ip:?}"));
            }
        }
        for mac in &self.source_macs {
            if crate::macutil::normalize(mac).is_none() {
                return Err(format!("invalid MAC address {mac:?}"));
            }
        }
        for (what, t) in
            [("text_classifier", self.text_classifier.threshold), ("image_classifier", self.image_classifier.threshold)]
        {
            if !(0.0..=1.0).contains(&t) {
                return Err(format!("{what}.threshold must be between 0 and 1 (got {t})"));
            }
        }
        if self.image_classifier.escalate_after < 0 {
            return Err(format!(
                "image_classifier.escalate_after must be 0 (off) or more (got {})",
                self.image_classifier.escalate_after
            ));
        }
        for w in &self.schedule.active_windows {
            for t in [&w.start, &w.end] {
                if crate::models::schedule::parse_hhmm(t).is_none() {
                    return Err(format!("invalid schedule time {t:?} (use HH:MM)"));
                }
            }
        }
        Ok(())
    }

    /// Pretty JSON with two-space indent (the on-disk format).
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("policy serializes")
    }
}

impl AsRef<Policy> for Policy {
    fn as_ref(&self) -> &Policy {
        self
    }
}
