//! Root-or-CAP_NET_ADMIN check (the shipped systemd units run unprivileged
//! with ambient CAP_NET_ADMIN, so euid alone is the wrong test).

const CAP_NET_ADMIN: u32 = 12;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_BPF: u32 = 39;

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

/// Pure: eBPF capture loads programs (CAP_BPF, or CAP_SYS_ADMIN before Linux
/// 5.8) and attaches them to cgroups and interfaces (CAP_NET_ADMIN).
pub fn describe_bpf(euid: u32, cap_eff_hex: Option<&str>) -> (bool, String) {
    if euid == 0 {
        return (true, "root".into());
    }
    let Some(m) = cap_eff_hex.and_then(|h| u64::from_str_radix(h.trim(), 16).ok()) else {
        return (false, "not root (capabilities unknown)".into());
    };
    let has = |c: u32| m & (1 << c) != 0;
    match (has(CAP_NET_ADMIN), has(CAP_BPF) || has(CAP_SYS_ADMIN)) {
        (true, true) => (true, "CAP_NET_ADMIN + CAP_BPF".into()),
        (false, _) => (false, "not root and CAP_NET_ADMIN is not in the effective set".into()),
        (true, false) => (false, "CAP_BPF (or CAP_SYS_ADMIN) is not in the effective set".into()),
    }
}

pub fn has_bpf() -> (bool, String) {
    #[cfg(target_os = "linux")]
    {
        let euid = unsafe { libc::geteuid() };
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let capeff = status.lines().find_map(|l| l.strip_prefix("CapEff:")).map(|s| s.trim().to_string());
        describe_bpf(euid, capeff.as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    {
        (false, "eBPF capture is Linux-only".into())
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
        if is_elevated() {
            (true, "administrator".into())
        } else {
            (false, "not elevated: run as Administrator (or as the Windows service)".into())
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let euid = unsafe { libc::geteuid() };
        describe(euid, None)
    }
}

/// Whether this process runs with an elevated (administrator) token.
#[cfg(windows)]
fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut e as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && e.TokenIsElevated != 0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn caps() {
        assert!(super::describe(0, None).0);
        assert!(super::describe(1000, Some("0000000000001000")).0);
        assert!(!super::describe(1000, Some("0000000000000000")).0);
        assert!(super::describe_bpf(1000, Some("0000008000001000")).0);
        assert!(!super::describe_bpf(1000, Some("0000000000001000")).0);
        assert!(!super::describe_bpf(1000, Some("0000008000000000")).0);
    }
}
