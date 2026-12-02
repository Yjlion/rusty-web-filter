//! Client -> policy selection: MAC, exact IP, CIDR (longest prefix),
//! catch-all (no source IPs and no source MACs), then `default_policy`.
//! Within a tier an actively-scheduled policy outranks an unscheduled one;
//! inactive and out-of-schedule policies are skipped entirely.

use std::net::IpAddr;

use chrono::NaiveDateTime;
use serde::Serialize;

use crate::models::Policy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchTier {
    None,
    Mac,
    ExactIp,
    Cidr,
    CatchAll,
    /// `default_policy` from the settings (nothing else matched).
    Default,
}

/// Explains a policy selection (also used by the policy simulator).
#[derive(Debug, Clone, Serialize)]
pub struct PolicyMatch {
    pub policy_index: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub policy_name: String,
    pub tier: MatchTier,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resolved_mac: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inactive_policies: Vec<String>,
}

impl PolicyMatch {
    pub fn index(&self) -> Option<usize> {
        usize::try_from(self.policy_index).ok()
    }
}

/// Parse a client address, tolerating zone ids and v4-mapped v6.
pub fn parse_client_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    let s = s.split('%').next().unwrap_or(s);
    let s = s.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = s.parse().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    })
}

fn usable(p: &Policy, now: NaiveDateTime) -> bool {
    !p.inactive && p.schedule.is_active_at(now)
}

pub fn match_policy<P: AsRef<Policy>>(
    policies: &[P],
    client_ip: &str,
    now: NaiveDateTime,
    lookup_mac: Option<&dyn Fn(&str) -> String>,
    default_policy: Option<&str>,
) -> PolicyMatch {
    let mut result = PolicyMatch {
        policy_index: -1,
        policy_name: String::new(),
        tier: MatchTier::None,
        source: String::new(),
        resolved_mac: String::new(),
        inactive_policies: vec![],
    };
    let Some(addr) = parse_client_ip(client_ip) else { return result };
    let inactive: Vec<String> = policies.iter().map(AsRef::as_ref).filter(|p| !usable(p, now)).map(|p| p.name.clone()).collect();
    let done = |idx: usize, tier: MatchTier, source: String, mac: &str| PolicyMatch {
        policy_index: idx as i64,
        policy_name: policies[idx].as_ref().name.clone(),
        tier,
        source,
        resolved_mac: mac.to_string(),
        inactive_policies: inactive.clone(),
    };
    // Pick the scheduled candidate first, then the fallback.
    let pick = |s: Option<(usize, String)>, f: Option<(usize, String)>| s.or(f);

    // Tier 0: MAC.
    if let Some(lookup) = lookup_mac
        && policies.iter().any(|p| !p.as_ref().source_macs.is_empty())
    {
        let mac = lookup(&addr.to_string());
        if !mac.is_empty() {
            result.resolved_mac = mac.clone();
            let (mut s, mut f) = (None, None);
            for (i, p) in policies.iter().map(AsRef::as_ref).enumerate() {
                if !usable(p, now) || !p.source_macs.contains(&mac) {
                    continue;
                }
                let slot = if p.schedule.enabled { &mut s } else { &mut f };
                slot.get_or_insert((i, mac.clone()));
            }
            if let Some((i, src)) = pick(s, f) {
                return done(i, MatchTier::Mac, src, &mac);
            }
        }
    }
    let mac = result.resolved_mac.clone();

    // Tier 1: exact IP.
    let (mut s, mut f) = (None, None);
    for (i, p) in policies.iter().map(AsRef::as_ref).enumerate() {
        if !usable(p, now) {
            continue;
        }
        if let Some(src) = p.source_ips.iter().find(|src| !src.contains('/') && parse_client_ip(src) == Some(addr)) {
            let slot = if p.schedule.enabled { &mut s } else { &mut f };
            slot.get_or_insert((i, src.clone()));
        }
    }
    if let Some((i, src)) = pick(s, f) {
        return done(i, MatchTier::ExactIp, src, &mac);
    }

    // Tier 2: CIDR, longest prefix.
    let (mut s, mut f): (Option<(usize, String, u8)>, Option<(usize, String, u8)>) = (None, None);
    for (i, p) in policies.iter().map(AsRef::as_ref).enumerate() {
        if !usable(p, now) {
            continue;
        }
        for src in p.source_ips.iter().filter(|s| s.contains('/')) {
            let Ok(net) = src.trim().parse::<ipnet::IpNet>() else { continue };
            if !net.contains(&addr) {
                continue;
            }
            let slot = if p.schedule.enabled { &mut s } else { &mut f };
            if slot.as_ref().is_none_or(|(_, _, len)| net.prefix_len() > *len) {
                *slot = Some((i, src.clone(), net.prefix_len()));
            }
        }
    }
    if let Some((i, src, _)) = s.or(f) {
        return done(i, MatchTier::Cidr, src, &mac);
    }

    // Tier 3: catch-all (no source_ips and no source_macs: a MAC-only
    // policy applies to that device alone).
    let (mut s, mut f) = (None, None);
    for (i, p) in policies.iter().map(AsRef::as_ref).enumerate() {
        if !usable(p, now) || !p.source_ips.is_empty() || !p.source_macs.is_empty() {
            continue;
        }
        let slot = if p.schedule.enabled { &mut s } else { &mut f };
        slot.get_or_insert((i, String::new()));
    }
    if let Some((i, _)) = pick(s, f) {
        return done(i, MatchTier::CatchAll, String::new(), &mac);
    }

    // Tier 4: the configured default policy.
    if let Some(name) = default_policy.map(str::trim).filter(|n| !n.is_empty())
        && let Some(i) = policies.iter().map(AsRef::as_ref).position(|p| p.name == name && usable(p, now))
    {
        return done(i, MatchTier::Default, String::new(), &mac);
    }
    result.inactive_policies = inactive;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ScheduleConfig, TimeWindow};
    use chrono::NaiveDate;

    fn p(name: &str, ips: &[&str]) -> Policy {
        Policy { source_ips: ips.iter().map(|s| s.to_string()).collect(), ..Policy::named(name) }
    }
    fn now() -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 11, 30).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    #[test]
    fn tiers() {
        let mut mac = p("mac", &["10.0.0.0/8"]);
        mac.source_macs = vec!["aa:bb:cc:dd:ee:ff".into()];
        let ps =
            vec![p("default", &[]), p("wide", &["10.0.0.0/8"]), p("narrow", &["10.1.0.0/16"]), p("exact", &["10.1.2.3"]), mac];
        let lookup = |ip: &str| if ip == "10.9.9.9" { "aa:bb:cc:dd:ee:ff".to_string() } else { String::new() };
        let m = match_policy(&ps, "10.1.2.3", now(), Some(&lookup), None);
        assert_eq!((m.policy_name.as_str(), m.tier), ("exact", MatchTier::ExactIp));
        let m = match_policy(&ps, "10.1.5.5", now(), Some(&lookup), None);
        assert_eq!((m.policy_name.as_str(), m.tier), ("narrow", MatchTier::Cidr));
        let m = match_policy(&ps, "10.2.0.1", now(), Some(&lookup), None);
        assert_eq!(m.policy_name, "wide");
        let m = match_policy(&ps, "::ffff:10.9.9.9", now(), Some(&lookup), None);
        assert_eq!((m.policy_name.as_str(), m.tier), ("mac", MatchTier::Mac));
        let m = match_policy(&ps, "192.168.0.1", now(), None, None);
        assert_eq!((m.policy_name.as_str(), m.tier), ("default", MatchTier::CatchAll));
        assert_eq!(match_policy(&ps, "garbage", now(), None, None).tier, MatchTier::None);
    }

    #[test]
    fn schedules_and_inactive() {
        let mut bedtime = p("bedtime", &[]);
        bedtime.schedule = ScheduleConfig {
            enabled: true,
            active_windows: vec![TimeWindow { days: (0..7).collect(), start: "11:00".into(), end: "13:00".into() }],
        };
        let mut off = p("off", &["1.2.3.4"]);
        off.inactive = true;
        let ps = vec![p("a-default", &[]), bedtime, off];
        let m = match_policy(&ps, "1.2.3.4", now(), None, None);
        assert_eq!(m.policy_name, "bedtime", "scheduled catch-all outranks unscheduled");
        assert_eq!(m.inactive_policies, vec!["off"]);
        let later = now() + chrono::Duration::hours(3);
        assert_eq!(match_policy(&ps, "1.2.3.4", later, None, None).policy_name, "a-default");
    }

    #[test]
    fn mac_only_is_not_catch_all() {
        let mut phone = p("kids-phone", &[]);
        phone.source_macs = vec!["aa:bb:cc:dd:ee:ff".into()];
        let ps = vec![phone, p("default", &[])];
        let m = match_policy(&ps, "10.1.2.3", now(), None, None);
        assert_eq!((m.policy_name.as_str(), m.tier), ("default", MatchTier::CatchAll));
        let lookup = |_: &str| "aa:bb:cc:dd:ee:ff".to_string();
        let m = match_policy(&ps, "10.1.2.3", now(), Some(&lookup), None);
        assert_eq!((m.policy_name.as_str(), m.tier), ("kids-phone", MatchTier::Mac));
        // Without a catch-all nobody else gets the MAC-only policy.
        let m = match_policy(&ps[..1], "127.0.0.1", now(), None, None);
        assert_eq!(m.tier, MatchTier::None);
    }

    #[test]
    fn default_policy_is_last_resort() {
        let ps = vec![p("lan", &["10.0.0.0/8"]), p("strict", &["192.0.2.1"])];
        let m = match_policy(&ps, "172.16.0.9", now(), None, Some("strict"));
        assert_eq!((m.policy_name.as_str(), m.tier), ("strict", MatchTier::Default));
        assert_eq!(match_policy(&ps, "10.0.0.9", now(), None, Some("strict")).policy_name, "lan");
        assert_eq!(match_policy(&ps, "172.16.0.9", now(), None, Some("missing")).tier, MatchTier::None);
    }
}
