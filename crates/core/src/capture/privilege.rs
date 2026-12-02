//! Root-or-CAP_NET_ADMIN check (the shipped systemd units run unprivileged
//! with ambient CAP_NET_ADMIN, so euid alone is the wrong test).

const CAP_NET_ADMIN: u32 = 12;

/// Pure: decide from euid and the CapEff hex mask.
pub fn describe(euid: u32, cap_eff_hex: Option<&str>) -> (bool, String) {
    if euid == 0 {
        return (true, "root".into());
    }
    match cap_eff_hex.and_then(|h| u64::from_str_radix(h.trim(), 16).ok()) {
        Some(m) if m & (1 << CAP_NET_ADMIN) != 0 => (true, "CAP_NET_ADMIN".into()),
        Some(_) => (false, "not root and CAP_NET_ADMIN is not in the effective set".into()),
        None => (false, "not root (capabilities unknown)".into()),
    }
}

pub fn has_net_admin() -> (bool, String) {
    #[cfg(target_os = "linux")]
    {
        let euid = unsafe { libc::geteuid() };
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let capeff = status.lines().find_map(|l| l.strip_prefix("CapEff:")).map(|s| s.trim().to_string());
        describe(euid, capeff.as_deref())
    }
    #[cfg(windows)]
    {
        (true, "administrator (assumed)".into())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let euid = unsafe { libc::geteuid() };
        describe(euid, None)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn caps() {
        assert!(super::describe(0, None).0);
        assert!(super::describe(1000, Some("0000000000001000")).0);
        assert!(!super::describe(1000, Some("0000000000000000")).0);
    }
}
