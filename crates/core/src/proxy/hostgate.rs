//! Connection-level filtering for tunnels that are spliced (never decrypted):
//! the host-scoped url_filter rules are the only filtering such a connection
//! can get.

use super::matching::{domain_in_list, host_matches};
use crate::categories::CategoryStore;
use crate::models::{MitmMode, Policy, UrlFilterConfig, UrlFilterMode};

pub const DOT_PORT: u16 = 853;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostVerdict {
    pub blocked: bool,
    /// An allow rule or allowed category matched (later host checks skip).
    pub allowed: bool,
    pub reason: String,
    pub component: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CategoryDecision {
    None,
    Allowed,
    Blocked(String),
}

/// Category precedence (shared by the url_filter addon, this gate and the
/// policy simulator): allow-category > block-category > mode default.
pub fn category_verdict(cats: Option<&CategoryStore>, host: &str, cfg: &UrlFilterConfig) -> CategoryDecision {
    let (allow, block) = cfg.category_lists();
    if let Some(cats) = cats {
        if !allow.is_empty() && cats.match_any(host, &allow).is_some() {
            return CategoryDecision::Allowed;
        }
        if !block.is_empty()
            && let Some(cat) = cats.match_any(host, &block)
        {
            return CategoryDecision::Blocked(format!("Site category '{cat}' blocked by policy"));
        }
    }
    if cfg.mode == UrlFilterMode::Whitelist {
        return CategoryDecision::Blocked("Site not in an allowed category or list (unlisted sites are blocked)".into());
    }
    CategoryDecision::None
}

fn is_host_pattern(p: &str) -> bool {
    let p = p.trim();
    !p.is_empty() && !p.contains('/')
}

/// Host-only url_filter verdict for a spliced tunnel. Patterns with a path
/// are skipped (a hostname cannot decide them).
pub fn host_filter_verdict(cats: Option<&CategoryStore>, policy: Option<&Policy>, host: &str) -> HostVerdict {
    let Some(p) = policy else { return HostVerdict::default() };
    if !p.url_filter.enabled {
        return HostVerdict::default();
    }
    // Include-mode MITM: hosts outside the list are deliberately unfiltered.
    if p.mitm.mode == MitmMode::Include && !p.mitm.sites.is_empty() && !domain_in_list(host, &p.mitm.sites) {
        return HostVerdict::default();
    }
    let cfg = &p.url_filter;
    if cfg.allow.iter().any(|pat| is_host_pattern(pat) && host_matches(host, pat)) {
        return HostVerdict { allowed: true, ..Default::default() };
    }
    if cfg.block.iter().any(|pat| is_host_pattern(pat) && host_matches(host, pat)) {
        return HostVerdict {
            blocked: true,
            reason: "URL blocked by policy".into(),
            component: "url_filter".into(),
            ..Default::default()
        };
    }
    match category_verdict(cats, host, cfg) {
        CategoryDecision::Blocked(reason) => {
            HostVerdict { blocked: true, reason, component: "url_filter".into(), ..Default::default() }
        }
        CategoryDecision::Allowed => HostVerdict { allowed: true, ..Default::default() },
        CategoryDecision::None => HostVerdict::default(),
    }
}

pub fn connection_url(host: &str, port: u16) -> String {
    match port {
        443 => format!("https://{host}"),
        DOT_PORT => format!("dot://{host}"),
        _ if host.contains(':') => format!("tcp://[{host}]:{port}"),
        _ => format!("tcp://{host}:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::CategoryAction;

    #[test]
    fn host_gate() {
        let mut p = Policy::named("p");
        p.url_filter.enabled = true;
        p.url_filter.block = vec!["*.bad.com".into(), "good.com/path".into()];
        p.url_filter.allow = vec!["ok.bad.com".into()];
        assert!(host_filter_verdict(None, Some(&p), "x.bad.com").blocked);
        assert!(!host_filter_verdict(None, Some(&p), "ok.bad.com").blocked);
        assert!(!host_filter_verdict(None, Some(&p), "good.com").blocked, "path patterns skipped");
        p.url_filter.mode = UrlFilterMode::Whitelist;
        assert!(host_filter_verdict(None, Some(&p), "other.com").blocked);
        p.url_filter.category_actions.insert("x".into(), CategoryAction::Block);
        p.mitm.mode = MitmMode::Include;
        p.mitm.sites = vec!["inspected.com".into()];
        assert!(!host_filter_verdict(None, Some(&p), "other.com").blocked, "include-mode outsiders unfiltered");
        assert_eq!(connection_url("1.2.3.4", 853), "dot://1.2.3.4");
    }
}
