//! Process-wide Prometheus counters, exposed at `/metrics` in the text
//! exposition format. Labels are config-bounded only (action, component,
//! policy, mode, classifier) - never hostnames or client addresses.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const BUCKETS: &[f64] = &[0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

#[derive(Default)]
struct Hist {
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

struct Registry {
    counters: Mutex<BTreeMap<(&'static str, Vec<String>), u64>>,
    hists: Mutex<BTreeMap<Vec<String>, Hist>>,
    upstream_errors: AtomicU64,
    active: AtomicI64,
    start: i64,
}

static R: LazyLock<Registry> = LazyLock::new(|| Registry {
    counters: Mutex::new(BTreeMap::new()),
    hists: Mutex::new(BTreeMap::new()),
    upstream_errors: AtomicU64::new(0),
    active: AtomicI64::new(0),
    start: crate::logstore::now_ts(),
});

fn inc(name: &'static str, labels: &[&str]) {
    *R.counters.lock().entry((name, labels.iter().map(|s| s.to_string()).collect())).or_default() += 1;
}

pub fn requests(action: &str, component: &str, policy: &str) {
    inc("webfilter_requests_total", &[action, component, policy]);
}
pub fn blocks(component: &str) {
    inc("webfilter_blocks_total", &[component]);
}
pub fn connection(mode: &str) {
    inc("webfilter_connections_total", &[mode]);
}
pub fn upstream_error() {
    R.upstream_errors.fetch_add(1, Ordering::Relaxed);
}

/// RAII guard for the active-connections gauge.
pub struct ActiveConn;
impl ActiveConn {
    pub fn new() -> ActiveConn {
        R.active.fetch_add(1, Ordering::Relaxed);
        ActiveConn
    }
}
impl Default for ActiveConn {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for ActiveConn {
    fn drop(&mut self) {
        R.active.fetch_sub(1, Ordering::Relaxed);
    }
}

pub const RESULT_NSFW: &str = "nsfw";
pub const RESULT_CLEAN: &str = "clean";
pub const RESULT_ERROR: &str = "error";

pub fn observe_classifier(classifier: &str, started: Instant, result: &str) {
    let secs = started.elapsed().as_secs_f64();
    {
        let mut h = R.hists.lock();
        let e = h
            .entry(vec![classifier.to_string()])
            .or_insert_with(|| Hist { counts: vec![0; BUCKETS.len()], ..Default::default() });
        for (i, b) in BUCKETS.iter().enumerate() {
            if secs <= *b {
                e.counts[i] += 1;
            }
        }
        e.sum += secs;
        e.count += 1;
    }
    inc("webfilter_classifier_results_total", &[classifier, result]);
}

fn esc(v: &str) -> String {
    v.replace('\\', r"\\").replace('"', "\\\"").replace('\n', r"\n")
}

fn labels(names: &[&str], values: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = names.iter().zip(values).map(|(n, v)| format!("{n}=\"{}\"", esc(v))).collect();
    format!("{{{}}}", parts.join(","))
}

/// Render every family in the Prometheus text format.
pub fn render() -> String {
    let families: &[(&str, &str, &str, &[&str])] = &[
        (
            "webfilter_blocks_total",
            "counter",
            "Block decisions by the component that made them, including connection-level refusals that never reach the request pipeline.",
            &["component"],
        ),
        ("webfilter_build_info", "counter", "Build metadata. Always 1; the version is in the labels.", &["version"]),
        (
            "webfilter_classifier_duration_seconds",
            "histogram",
            "Time spent scoring content in an NSFW classifier.",
            &["classifier"],
        ),
        (
            "webfilter_classifier_results_total",
            "counter",
            "Classifier outcomes: nsfw (over threshold), clean (under), or error (could not score, content passed through).",
            &["classifier", "result"],
        ),
        ("webfilter_connections_active", "gauge", "Client connections currently being served.", &[]),
        ("webfilter_connections_total", "counter", "Client connections accepted, by listener mode.", &["mode"]),
        (
            "webfilter_requests_total",
            "counter",
            "Requests processed by the filtering pipeline, by final action, deciding component and policy.",
            &["action", "component", "policy"],
        ),
        ("webfilter_start_time_seconds", "gauge", "Process start time as a Unix timestamp.", &[]),
        ("webfilter_upstream_errors_total", "counter", "Upstream fetches that failed before a response was received.", &[]),
    ];
    let counters = R.counters.lock().clone();
    let mut out = String::new();
    for (name, typ, help, lnames) in families {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {typ}");
        match *name {
            "webfilter_build_info" => {
                let _ = writeln!(out, "{name}{} 1", labels(lnames, &[VERSION.to_string()]));
            }
            "webfilter_connections_active" => {
                let _ = writeln!(out, "{name} {}", R.active.load(Ordering::Relaxed));
            }
            "webfilter_start_time_seconds" => {
                let _ = writeln!(out, "{name} {}", R.start);
            }
            "webfilter_upstream_errors_total" => {
                let _ = writeln!(out, "{name} {}", R.upstream_errors.load(Ordering::Relaxed));
            }
            "webfilter_classifier_duration_seconds" => {
                for (lv, h) in R.hists.lock().iter() {
                    let base = lnames.iter().zip(lv).map(|(n, v)| format!("{n}=\"{}\"", esc(v))).collect::<Vec<_>>().join(",");
                    for (i, b) in BUCKETS.iter().enumerate() {
                        let _ = writeln!(out, "{name}_bucket{{{base},le=\"{b}\"}} {}", h.counts[i]);
                    }
                    let _ = writeln!(out, "{name}_bucket{{{base},le=\"+Inf\"}} {}", h.count);
                    let _ = writeln!(out, "{name}_sum{{{base}}} {}", h.sum);
                    let _ = writeln!(out, "{name}_count{{{base}}} {}", h.count);
                }
            }
            _ => {
                for ((n, lv), v) in counters.iter().filter(|((n, _), _)| n == name) {
                    let _ = writeln!(out, "{n}{} {v}", labels(lnames, lv));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn renders() {
        super::blocks("url_filter");
        super::requests("blocked", "url_filter", "kids \"room\"");
        super::observe_classifier("image", std::time::Instant::now(), super::RESULT_CLEAN);
        let t = super::render();
        assert!(t.contains("webfilter_blocks_total{component=\"url_filter\"}"));
        assert!(t.contains("policy=\"kids \\\"room\\\"\""));
        assert!(t.contains("webfilter_classifier_duration_seconds_bucket{classifier=\"image\",le=\"+Inf\"} "));
        assert!(t.contains("# TYPE webfilter_connections_active gauge"));
    }
}
