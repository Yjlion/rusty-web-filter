//! LAN neighbor (ARP/NDP) table: IP -> MAC for MAC-based policies, plus
//! vendor lookup from an embedded IEEE OUI table.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use regex::Regex;
use serde::Serialize;

use crate::macutil;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Entry {
    pub ip: String,
    pub mac: String,
    pub iface: String,
    pub vendor: String,
}

const TTL: Duration = Duration::from_secs(30);

pub fn normalize_ip(ip: &str) -> String {
    let mut ip = ip.trim().to_ascii_lowercase();
    if let Some(i) = ip.find('%') {
        ip.truncate(i);
    }
    if let Some(v4) = ip.strip_prefix("::ffff:")
        && v4.contains('.')
    {
        ip = v4.to_string();
    }
    ip
}

fn run(argv: &[&str]) -> String {
    std::process::Command::new(argv[0])
        .args(&argv[1..])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

static LINUX_NEIGH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\S+)\s+dev\s+(\S+)\s+.*?lladdr\s+([0-9a-fA-F:]{17})").unwrap());
static PROC_ARP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+([0-9a-fA-F:]{17})\s+\S*\s+(\S+)").unwrap());
static WIN_ARP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s").unwrap());
static WIN_NETSH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([0-9a-fA-F:]+:[0-9a-fA-F:]*|\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s").unwrap()
});
static BSD_ARP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\(([0-9a-fA-F:.]+)\)\s+at\s+([0-9a-fA-F:]+)(?:\s+on\s+(\S+))?").unwrap());
static BSD_NDP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^([0-9a-fA-F:][0-9a-fA-F:.%a-zA-Z0-9]*:[0-9a-fA-F:.%a-zA-Z0-9]*)\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\s+(\S+)",
    )
    .unwrap()
});

fn parse_with(text: &str, re: &Regex, ip: usize, mac: usize, iface: Option<usize>, skip_header: bool) -> Vec<Entry> {
    text.lines()
        .skip(usize::from(skip_header))
        .filter_map(|line| {
            let c = re.captures(line.trim())?;
            let mac = macutil::normalize(c.get(mac)?.as_str())?;
            if mac == "00:00:00:00:00:00" {
                return None;
            }
            Some(Entry {
                ip: normalize_ip(c.get(ip)?.as_str()),
                mac,
                iface: iface.and_then(|i| c.get(i)).map(|m| m.as_str().to_string()).unwrap_or_default(),
                vendor: String::new(),
            })
        })
        .collect()
}

pub fn parse_linux_ip_neigh(t: &str) -> Vec<Entry> {
    parse_with(t, &LINUX_NEIGH, 1, 3, Some(2), false)
}
pub fn parse_proc_net_arp(t: &str) -> Vec<Entry> {
    parse_with(t, &PROC_ARP, 1, 2, Some(3), true)
}
pub fn parse_windows_arp(t: &str) -> Vec<Entry> {
    parse_with(t, &WIN_ARP, 1, 2, None, false)
}
pub fn parse_windows_netsh(t: &str) -> Vec<Entry> {
    parse_with(t, &WIN_NETSH, 1, 2, None, false)
}
pub fn parse_bsd_arp(t: &str) -> Vec<Entry> {
    parse_with(t, &BSD_ARP, 1, 2, Some(3), false)
}
pub fn parse_bsd_ndp(t: &str) -> Vec<Entry> {
    parse_with(t, &BSD_NDP, 1, 2, Some(3), false)
}

fn raw_scan() -> Vec<Entry> {
    if cfg!(target_os = "linux") {
        let rows = parse_linux_ip_neigh(&run(&["ip", "neigh", "show"]));
        if !rows.is_empty() {
            return rows;
        }
        return std::fs::read_to_string("/proc/net/arp").map(|t| parse_proc_net_arp(&t)).unwrap_or_default();
    }
    if cfg!(windows) {
        let mut rows = parse_windows_arp(&run(&["arp", "-a"]));
        rows.extend(parse_windows_netsh(&run(&["netsh", "interface", "ipv6", "show", "neighbors"])));
        return rows;
    }
    let mut rows = parse_bsd_arp(&run(&["arp", "-an"]));
    rows.extend(parse_bsd_ndp(&run(&["ndp", "-an"])));
    rows
}

fn is_unicast(mac: &str) -> bool {
    u8::from_str_radix(mac.get(..2).unwrap_or("ff"), 16).map(|b| b & 1 == 0).unwrap_or(false)
}

/// A deduplicated (by MAC), vendor-annotated neighbor scan, sorted by IP.
pub fn scan() -> Vec<Entry> {
    let mut seen = HashMap::new();
    let mut out = vec![];
    for e in raw_scan() {
        if e.mac.is_empty() || !is_unicast(&e.mac) || seen.contains_key(&e.mac) {
            continue;
        }
        seen.insert(e.mac.clone(), ());
        out.push(e);
    }
    for e in &mut out {
        e.vendor = vendor_for(&e.mac);
    }
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

struct Table {
    macs: HashMap<String, String>,
    at: Option<Instant>,
}

static TABLE: LazyLock<ArcSwap<Table>> = LazyLock::new(|| ArcSwap::from_pointee(Table { macs: HashMap::new(), at: None }));
static REFRESHING: AtomicBool = AtomicBool::new(false);
/// An unknown IP refreshes the table early (new device), at most this often.
const MISS_REFRESH: Duration = Duration::from_secs(2);

/// MAC for `ip` from the cached neighbor table ("" if unknown).
///
/// Never blocks: scanning (`ip neigh`, `arp -a`, ...) spawns a process, so it
/// runs in the background when the table is older than 30 s, or 2 s for an
/// IP not in it. Until the first scan finishes every lookup misses; `warm`
/// starts it at start-up.
pub fn lookup(ip: &str) -> String {
    if ip.is_empty() {
        return String::new();
    }
    let t = TABLE.load();
    let mac = t.macs.get(&normalize_ip(ip)).cloned();
    let age = t.at.map(|at| at.elapsed());
    if age.is_none_or(|a| a > TTL || (mac.is_none() && a > MISS_REFRESH)) {
        refresh_in_background();
    }
    mac.unwrap_or_default()
}

/// Start the first neighbor scan now instead of on the first lookup.
pub fn warm() {
    if TABLE.load().at.is_none() {
        refresh_in_background();
    }
}

fn refresh_in_background() {
    if REFRESHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let job = || {
        struct Done;
        impl Drop for Done {
            fn drop(&mut self) {
                REFRESHING.store(false, Ordering::Release);
            }
        }
        let _done = Done;
        let macs = raw_scan().into_iter().filter(|e| !e.ip.is_empty()).map(|e| (e.ip, e.mac)).collect();
        TABLE.store(Arc::new(Table { macs, at: Some(Instant::now()) }));
    };
    match tokio::runtime::Handle::try_current() {
        Ok(h) => drop(h.spawn_blocking(job)),
        Err(_) => drop(std::thread::spawn(job)),
    }
}

// ------------------------------------------------------------------ OUI

pub const DEFAULT_OUI_PATH: &str = "./data/oui.txt";
static BUILTIN_OUI_GZ: &[u8] = include_bytes!("../../../assets/oui.tsv.gz");

fn builtin_oui() -> &'static HashMap<String, String> {
    static T: OnceLock<HashMap<String, String>> = OnceLock::new();
    T.get_or_init(|| {
        let mut s = String::new();
        let _ = flate2::read::GzDecoder::new(BUILTIN_OUI_GZ).read_to_string(&mut s);
        parse_oui_tsv(&s)
    })
}

/// `prefix<TAB>vendor` lines (the override file format and the embedded table).
pub fn parse_oui_tsv(s: &str) -> HashMap<String, String> {
    s.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (p, v) = l.split_once('\t')?;
            let p = p.trim().to_ascii_lowercase();
            let v = v.trim();
            (p.len() == 6 && p.chars().all(|c| c.is_ascii_hexdigit()) && !v.is_empty()).then(|| (p, v.to_string()))
        })
        .collect()
}

/// Convert Wireshark's `manuf` file into the `prefix<TAB>vendor` format.
pub fn wireshark_manuf_to_tsv(manuf: &str) -> String {
    let mut out = String::new();
    for line in manuf.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 2 || f[0].contains('/') {
            continue;
        }
        let p: String = f[0].trim().replace(':', "").to_ascii_lowercase();
        if p.len() != 6 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let long = f.get(2).map(|s| s.trim()).unwrap_or("");
        let v = if long.is_empty() { f[1].trim() } else { long };
        if !v.is_empty() {
            out.push_str(&format!("{p}\t{v}\n"));
        }
    }
    out
}

/// Where Wireshark publishes its MAC-vendor table.
pub const DEFAULT_OUI_URL: &str = "https://www.wireshark.org/download/automated/data/manuf";
const MAX_OUI_BYTES: usize = 32 << 20;

/// The override table path for an `oui_path` setting ("" = default).
pub fn oui_path(setting: &str) -> PathBuf {
    PathBuf::from(if setting.trim().is_empty() { DEFAULT_OUI_PATH } else { setting.trim() })
}

/// State of the MAC-vendor table.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OuiStatus {
    pub path: PathBuf,
    /// The override file exists and is used before the built-in table.
    pub installed: bool,
    /// Vendors in the override file (0 when not installed).
    pub vendors: usize,
    pub builtin_vendors: usize,
    /// Override file modification time (RFC 3339, UTC).
    pub updated: String,
}

pub fn oui_status(path: &Path) -> OuiStatus {
    let md = std::fs::metadata(path).ok();
    let vendors = md.as_ref().and_then(|_| std::fs::read_to_string(path).ok()).map(|s| parse_oui_tsv(&s).len()).unwrap_or(0);
    let updated = md
        .and_then(|m| m.modified().ok())
        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default();
    OuiStatus { path: path.to_path_buf(), installed: !updated.is_empty(), vendors, builtin_vendors: builtin_oui().len(), updated }
}

/// Download Wireshark's `manuf` table from `url` (default
/// [`DEFAULT_OUI_URL`]) and install it as the override at `path`.
pub async fn download_oui(path: &Path, url: Option<&str>) -> Result<OuiStatus, String> {
    let url = url.map(str::trim).filter(|u| !u.is_empty()).unwrap_or(DEFAULT_OUI_URL);
    let (status, _, body) =
        crate::proxy::upstream::fetch(http::Method::GET, url, &[], bytes::Bytes::new(), Duration::from_secs(120), MAX_OUI_BYTES)
            .await
            .map_err(|e| format!("download {url}: {e}"))?;
    if !status.is_success() {
        return Err(format!("download {url}: HTTP {}", status.as_u16()));
    }
    let tsv = wireshark_manuf_to_tsv(&String::from_utf8_lossy(&body));
    let n = tsv.lines().count();
    if n < 1000 {
        return Err(format!("download {url}: table looks wrong ({n} entries)"));
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    crate::config::atomic_write(path, tsv.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))?;
    OUI.lock().checked = None;
    Ok(oui_status(path))
}

/// Remove the override (lookups fall back to the built-in table).
pub fn delete_oui(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("remove {}: {e}", path.display())),
        _ => {
            OUI.lock().checked = None;
            Ok(())
        }
    }
}

struct OuiOverride {
    path: PathBuf,
    table: Option<HashMap<String, String>>,
    mtime: Option<SystemTime>,
    checked: Option<Instant>,
}

static OUI: LazyLock<Mutex<OuiOverride>> =
    LazyLock::new(|| Mutex::new(OuiOverride { path: PathBuf::from(DEFAULT_OUI_PATH), table: None, mtime: None, checked: None }));

/// Point vendor lookups at an override table ("" = default path).
pub fn configure_oui(path: &str) {
    let p = oui_path(path);
    let mut o = OUI.lock();
    if o.path != p {
        *o = OuiOverride { path: p, table: None, mtime: None, checked: None };
    }
}

pub fn vendor_for(mac: &str) -> String {
    let Some(m) = macutil::normalize(mac) else { return String::new() };
    let prefix: String = m.replace(':', "")[..6].to_string();
    let mut o = OUI.lock();
    if o.checked.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
        o.checked = Some(Instant::now());
        match std::fs::metadata(&o.path).and_then(|m| m.modified()) {
            Ok(mt) if o.mtime != Some(mt) => {
                o.table = std::fs::read_to_string(&o.path).ok().map(|s| parse_oui_tsv(&s));
                o.mtime = Some(mt);
            }
            Ok(_) => {}
            Err(_) => {
                o.table = None;
                o.mtime = None;
            }
        }
    }
    if let Some(t) = &o.table
        && let Some(v) = t.get(&prefix)
    {
        return v.clone();
    }
    builtin_oui().get(&prefix).cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_reads_the_published_table_without_scanning() {
        let macs = HashMap::from([("192.0.2.7".to_string(), "aa:bb:cc:dd:ee:07".to_string())]);
        TABLE.store(Arc::new(Table { macs, at: Some(Instant::now()) }));
        let t = Instant::now();
        assert_eq!(lookup("192.0.2.7"), "aa:bb:cc:dd:ee:07");
        assert_eq!(lookup(" 192.0.2.7 "), "aa:bb:cc:dd:ee:07");
        assert_eq!(lookup(""), "");
        assert!(t.elapsed() < Duration::from_millis(50), "lookup must not wait for a scan");
    }

    #[test]
    fn parsers() {
        let l = parse_linux_ip_neigh(
            "192.168.1.5 dev eth0 lladdr AA:BB:CC:DD:EE:FF REACHABLE\nfe80::1%eth0 dev eth0 lladdr 11:22:33:44:55:66 STALE\n10.0.0.1 dev eth0 FAILED",
        );
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(l[1].ip, "fe80::1");
        let p = parse_proc_net_arp(
            "IP address HW type Flags HW address Mask Device\n192.168.1.9 0x1 0x2 aa:bb:cc:dd:ee:01 * wlan0\n192.168.1.10 0x1 0x0 00:00:00:00:00:00 * wlan0",
        );
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].iface, "wlan0");
        let w = parse_windows_arp("  192.168.1.1          aa-bb-cc-dd-ee-02     dynamic   ");
        assert_eq!(w[0].mac, "aa:bb:cc:dd:ee:02");
        let b = parse_bsd_arp("? (192.168.1.3) at aa:bb:cc:dd:ee:3 on en0 ifscope [ethernet]");
        assert!(b.is_empty(), "short octets are rejected by normalize");
        assert!(is_unicast("aa:bb:cc:dd:ee:ff") && !is_unicast("01:00:5e:00:00:01"));
    }

    #[test]
    fn builtin_vendor() {
        assert!(builtin_oui().len() > 30000);
        assert!(vendor_for("00:03:e7:00:00:01").contains("Logostek"));
    }
}
