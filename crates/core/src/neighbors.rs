//! LAN neighbor (ARP/NDP) table: IP -> MAC for MAC-based policies, plus
//! vendor lookup from an embedded IEEE OUI table.

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime};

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

static CACHE: LazyLock<Mutex<(HashMap<String, String>, Option<Instant>)>> = LazyLock::new(|| Mutex::new((HashMap::new(), None)));

/// MAC for `ip` from a 30-second cached neighbor table ("" if unknown).
pub fn lookup(ip: &str) -> String {
    if ip.is_empty() {
        return String::new();
    }
    let key = normalize_ip(ip);
    let mut c = CACHE.lock();
    if c.1.is_none_or(|t| t.elapsed() > TTL) {
        c.0 = raw_scan().into_iter().filter(|e| !e.ip.is_empty()).map(|e| (e.ip, e.mac)).collect();
        c.1 = Some(Instant::now());
    }
    c.0.get(&key).cloned().unwrap_or_default()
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
    let p = PathBuf::from(if path.is_empty() { DEFAULT_OUI_PATH } else { path });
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
