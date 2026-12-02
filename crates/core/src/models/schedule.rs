//! Weekly time windows that switch a policy on and off.

use chrono::{Datelike, Local, NaiveDateTime, Timelike};
use serde::{Deserialize, Deserializer, Serialize};

use super::de::null_default;

/// A recurring weekly window. Days are `0 = Monday .. 6 = Sunday`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimeWindow {
    pub days: Vec<i64>,
    pub start: String,
    pub end: String,
}

impl Default for TimeWindow {
    fn default() -> Self {
        TimeWindow { days: (0..7).collect(), start: "00:00".into(), end: "23:59".into() }
    }
}

fn wrap_day(d: i64) -> i64 {
    d.rem_euclid(7)
}

/// Validate and zero-pad an `H:M` string.
pub fn parse_hhmm(v: &str) -> Option<String> {
    let (h, m) = v.split_once(':')?;
    let h: i64 = h.parse().ok()?;
    let m: i64 = m.parse().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(format!("{h:02}:{m:02}"))
}

fn minutes(v: &str) -> i64 {
    let (h, m) = v.split_once(':').unwrap_or(("0", "0"));
    h.parse::<i64>().unwrap_or(0) * 60 + m.parse::<i64>().unwrap_or(0)
}

impl TimeWindow {
    /// Day wrap + zero-padded HH:MM; malformed times keep their value only if
    /// they are empty (which then takes the default) - fail open.
    pub fn normalize(&mut self) {
        self.days = self.days.iter().map(|d| wrap_day(*d)).collect();
        match parse_hhmm(&self.start) {
            Some(v) => self.start = v,
            None if self.start.is_empty() => self.start = "00:00".into(),
            None => {}
        }
        match parse_hhmm(&self.end) {
            Some(v) => self.end = v,
            None if self.end.is_empty() => self.end = "23:59".into(),
            None => {}
        }
    }
}

impl<'de> Deserialize<'de> for TimeWindow {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            days: Option<Vec<serde_json::Value>>,
            #[serde(default, deserialize_with = "null_default")]
            start: String,
            #[serde(default, deserialize_with = "null_default")]
            end: String,
        }
        let r = Raw::deserialize(d)?;
        let days = match r.days {
            None => TimeWindow::default().days,
            // Non-integer entries are dropped, as the original validator did.
            Some(v) => v.iter().filter_map(|x| x.as_i64()).collect(),
        };
        let mut w = TimeWindow { days, start: r.start, end: r.end };
        w.normalize();
        Ok(w)
    }
}

/// Controls when a policy is active.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScheduleConfig {
    #[serde(deserialize_with = "null_default")]
    pub enabled: bool,
    #[serde(deserialize_with = "null_default")]
    pub active_windows: Vec<TimeWindow>,
}

impl ScheduleConfig {
    pub fn is_active_now(&self) -> bool {
        self.is_active_at(Local::now().naive_local())
    }

    /// Disabled or empty schedules are always active (fail open). A window
    /// whose end precedes its start runs overnight into the next day.
    pub fn is_active_at(&self, now: NaiveDateTime) -> bool {
        if !self.enabled || self.active_windows.is_empty() {
            return true;
        }
        let weekday = now.weekday().num_days_from_monday() as i64;
        let hm = (now.hour() * 60 + now.minute()) as i64;
        for w in &self.active_windows {
            let start = parse_hhmm(if w.start.is_empty() { "00:00" } else { &w.start })
                .unwrap_or_else(|| "00:00".into());
            let end = parse_hhmm(if w.end.is_empty() { "23:59" } else { &w.end })
                .unwrap_or_else(|| "23:59".into());
            let (s, e) = (minutes(&start), minutes(&end));
            let has = |day: i64| w.days.iter().any(|d| wrap_day(*d) == day);
            if s <= e {
                if has(weekday) && hm >= s && hm <= e {
                    return true;
                }
                continue;
            }
            if has(weekday) && hm >= s {
                return true;
            }
            if has((weekday + 6) % 7) && hm <= e {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(y, mo, d).unwrap().and_hms_opt(h, mi, 0).unwrap()
    }

    #[test]
    fn overnight_window() {
        // 2026-11-30 is a Monday.
        let s: ScheduleConfig = serde_json::from_str(
            r#"{"enabled":true,"active_windows":[{"days":[0],"start":"22:00","end":"6:00"}]}"#,
        )
        .unwrap();
        assert_eq!(s.active_windows[0].end, "06:00");
        assert!(s.is_active_at(at(2026, 11, 30, 23, 0)));
        assert!(s.is_active_at(at(2026, 12, 1, 5, 59)));
        assert!(!s.is_active_at(at(2026, 12, 1, 7, 0)));
        assert!(!s.is_active_at(at(2026, 11, 30, 12, 0)));
    }

    #[test]
    fn disabled_or_empty_is_active() {
        let s = ScheduleConfig::default();
        assert!(s.is_active_at(at(2026, 1, 1, 0, 0)));
        let s = ScheduleConfig { enabled: true, active_windows: vec![] };
        assert!(s.is_active_at(at(2026, 1, 1, 0, 0)));
    }

    #[test]
    fn day_wrap_and_defaults() {
        let w: TimeWindow = serde_json::from_str(r#"{"days":[7,-1,"x"]}"#).unwrap();
        assert_eq!(w.days, vec![0, 6]);
        assert_eq!(w.start, "00:00");
        assert_eq!(w.end, "23:59");
        let w: TimeWindow = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(w.days.len(), 7);
    }
}
