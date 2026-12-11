//! Windows routing for TUN capture. Like the Linux private table, the
//! default route is never touched: two half-default routes (`0.0.0.0/1`,
//! `128.0.0.0/1`, and `::/1`, `8000::/1` with IPv6) send everything into
//! the TUN, and each bypass CIDR gets a route via the physical gateway.
//! The filter's own sockets are pinned to the physical interface
//! (`IP_UNICAST_IF`, see `proxy::upstream`), so they never loop.
//!
//! Every route carries [`ROUTE_METRIC`], so a crashed run's leftovers can be
//! found and removed; the TUN routes disappear with the adapter anyway.

use ipnet::IpNet;

/// Metric of every route this module adds (also its cleanup marker).
pub const ROUTE_METRIC: u32 = 5745;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub dest: IpNet,
    /// Into the TUN; otherwise via the physical gateway (a bypass).
    pub via_tun: bool,
}

/// The routes TUN capture installs. Bypass entries that routing cannot
/// express (loopback, link-local, multicast: never routed through a TUN
/// anyway) are skipped, and IPv6 ones only count with `ipv6`.
pub fn plan_routes(bypass: &[String], ipv6: bool) -> Vec<Route> {
    let mut v = vec![];
    for d in ["0.0.0.0/1", "128.0.0.0/1"] {
        v.push(Route { dest: d.parse().unwrap(), via_tun: true });
    }
    if ipv6 {
        for d in ["::/1", "8000::/1"] {
            v.push(Route { dest: d.parse().unwrap(), via_tun: true });
        }
    }
    for c in bypass {
        let Some(net) = c.parse::<IpNet>().ok().or_else(|| c.parse::<std::net::IpAddr>().ok().map(IpNet::from)) else {
            continue;
        };
        let a = net.network();
        let special = match a {
            std::net::IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_multicast(),
            std::net::IpAddr::V6(a) => a.is_loopback() || a.is_multicast() || a.is_unicast_link_local() || !ipv6,
        };
        if !special {
            v.push(Route { dest: net.trunc(), via_tun: false });
        }
    }
    v
}

/// The DNS servers set on the adapter: the configured ones, or else an
/// address inside the TUN subnet other than the adapter's own (queries to
/// a local address never enter the TUN), so the filter answers them.
pub fn adapter_dns(dns_servers: &[String], tun_address: &str, tun_gateway: &str) -> Vec<String> {
    if !dns_servers.is_empty() {
        return dns_servers.to_vec();
    }
    if tun_gateway != tun_address && tun_gateway.parse::<std::net::Ipv4Addr>().is_ok() {
        return vec![tun_gateway.to_string()];
    }
    match tun_address.parse::<std::net::Ipv4Addr>() {
        Ok(a) => vec![std::net::Ipv4Addr::from(u32::from(a).wrapping_add(1)).to_string()],
        Err(_) => vec![],
    }
}

#[cfg(windows)]
pub use imp::{RouteGuard, cleanup};

#[cfg(windows)]
mod imp {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use ipnet::IpNet;
    use parking_lot::Mutex;
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper as ih;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_NETMGMT, SOCKADDR_INET};

    use super::{ROUTE_METRIC, Route, adapter_dns, plan_routes};
    use crate::models::TunConfig;

    /// The physical interface the host's default route uses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Phys {
        index: u32,
        gateway: IpAddr,
    }

    fn to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
        let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        match ip {
            IpAddr::V4(a) => {
                s.Ipv4.sin_family = AF_INET;
                s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.octets());
            }
            IpAddr::V6(a) => {
                s.Ipv6.sin6_family = AF_INET6;
                s.Ipv6.sin6_addr.u.Byte = a.octets();
            }
        }
        s
    }

    fn from_sockaddr(s: &SOCKADDR_INET) -> Option<IpAddr> {
        unsafe {
            match s.si_family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::from(s.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))),
                AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(s.Ipv6.sin6_addr.u.Byte))),
                _ => None,
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Interface index of the adapter called `alias`.
    pub fn index_of(alias: &str) -> Result<u32, String> {
        let w = wide(alias);
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let mut index = 0u32;
        unsafe {
            if ih::ConvertInterfaceAliasToLuid(w.as_ptr(), &mut luid) != NO_ERROR
                || ih::ConvertInterfaceLuidToIndex(&luid, &mut index) != NO_ERROR
            {
                return Err(format!("no network interface named {alias:?}"));
            }
        }
        Ok(index)
    }

    /// Every route of `family` (AF_INET, AF_INET6 or AF_UNSPEC).
    fn routes(family: u16) -> Vec<ih::MIB_IPFORWARD_ROW2> {
        let mut table: *mut ih::MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if unsafe { ih::GetIpForwardTable2(family, &mut table) } != NO_ERROR || table.is_null() {
            return vec![];
        }
        let rows = unsafe {
            let t = &*table;
            std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize).to_vec()
        };
        unsafe { ih::FreeMibTable(table.cast()) };
        rows
    }

    fn interface_metric(family: u16, index: u32) -> u32 {
        let mut row: ih::MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        unsafe { ih::InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceIndex = index;
        if unsafe { ih::GetIpInterfaceEntry(&mut row) } == NO_ERROR { row.Metric } else { u32::MAX / 2 }
    }

    /// The best default route of `family` that does not use `skip` (the
    /// TUN), or the one on `only` when an interface is configured.
    fn physical(family: u16, skip: u32, only: Option<u32>) -> Option<Phys> {
        routes(family)
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0 && r.InterfaceIndex != skip)
            .filter(|r| only.is_none_or(|i| r.InterfaceIndex == i))
            .filter_map(|r| {
                let gw = from_sockaddr(&r.NextHop)?;
                Some((
                    r.Metric.saturating_add(interface_metric(family, r.InterfaceIndex)),
                    Phys { index: r.InterfaceIndex, gateway: gw },
                ))
            })
            .min_by_key(|(m, _)| *m)
            .map(|(_, p)| p)
    }

    fn row(dest: IpNet, index: u32, next_hop: IpAddr) -> ih::MIB_IPFORWARD_ROW2 {
        let mut r: ih::MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        unsafe { ih::InitializeIpForwardEntry(&mut r) };
        r.InterfaceIndex = index;
        r.DestinationPrefix.Prefix = to_sockaddr(dest.network());
        r.DestinationPrefix.PrefixLength = dest.prefix_len();
        r.NextHop = to_sockaddr(next_hop);
        r.Metric = ROUTE_METRIC;
        r.Protocol = MIB_IPPROTO_NETMGMT;
        r
    }

    fn add(r: &ih::MIB_IPFORWARD_ROW2) -> Result<(), String> {
        match unsafe { ih::CreateIpForwardEntry2(r) } {
            NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
            e => Err(format!(
                "add route {:?}/{} on interface {}: error {e}",
                from_sockaddr(&r.DestinationPrefix.Prefix),
                r.DestinationPrefix.PrefixLength,
                r.InterfaceIndex
            )),
        }
    }

    fn delete(r: &ih::MIB_IPFORWARD_ROW2) {
        match unsafe { ih::DeleteIpForwardEntry2(r) } {
            NO_ERROR | ERROR_NOT_FOUND => {}
            e => tracing::debug!("tun: delete route: error {e}"),
        }
    }

    /// Remove every route a previous run left (identified by its metric).
    pub fn cleanup() {
        for r in routes(AF_UNSPEC).iter().filter(|r| r.Metric == ROUTE_METRIC) {
            delete(r);
        }
    }

    fn unspecified(v6: bool) -> IpAddr {
        if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }
    }

    /// Prefer the adapter for DNS and routing ties: interface metric 1.
    fn set_tun_metric(index: u32, v6: bool) {
        let mut r: ih::MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        unsafe { ih::InitializeIpInterfaceEntry(&mut r) };
        r.Family = if v6 { AF_INET6 } else { AF_INET };
        r.InterfaceIndex = index;
        if unsafe { ih::GetIpInterfaceEntry(&mut r) } != NO_ERROR {
            return;
        }
        r.UseAutomaticMetric = false;
        r.Metric = 1;
        if !v6 {
            // SetIpInterfaceEntry rejects IPv4 rows with a site prefix.
            r.SitePrefixLength = 0;
        }
        let e = unsafe { ih::SetIpInterfaceEntry(&mut r) };
        if e != NO_ERROR {
            tracing::debug!("tun: set interface metric: error {e}");
        }
    }

    /// Point the adapter's DNS at `servers` (answered by the filter, since
    /// they are reached through the TUN).
    fn set_dns(alias: &str, servers: &[String]) {
        for (fam, list) in [
            ("ipv4", servers.iter().filter(|s| !s.contains(':')).collect::<Vec<_>>()),
            ("ipv6", servers.iter().filter(|s| s.contains(':')).collect::<Vec<_>>()),
        ] {
            for (i, s) in list.iter().enumerate() {
                let name = format!("name={alias}");
                let idx = format!("index={}", i + 1);
                let args: Vec<&str> = if i == 0 {
                    vec!["interface", fam, "set", "dnsservers", &name, "static", s, "register=none", "validate=no"]
                } else {
                    vec!["interface", fam, "add", "dnsservers", &name, s, &idx, "validate=no"]
                };
                run_netsh(&args);
            }
        }
    }

    fn run_netsh(args: &[&str]) {
        run_cmd("netsh", args);
    }

    fn run_cmd(cmd: &str, args: &[&str]) {
        match std::process::Command::new(cmd).args(args).output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => tracing::warn!("tun: {cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&o.stdout).trim()),
            Err(e) => tracing::warn!("tun: {cmd}: {e}"),
        }
    }

    struct Applied {
        tun: u32,
        only: Option<u32>,
        bypass: Vec<IpNet>,
        phys4: Option<Phys>,
        phys6: Option<Phys>,
        tun_rows: Vec<ih::MIB_IPFORWARD_ROW2>,
        bypass_rows: Vec<ih::MIB_IPFORWARD_ROW2>,
    }

    // SAFETY: plain route rows (no pointers into foreign memory).
    unsafe impl Send for Applied {}

    impl Applied {
        /// Follow the physical interface: re-pin engine sockets and move
        /// the bypass routes when it changes (`force`: apply regardless).
        fn refresh(&mut self, force: bool) {
            let p4 = physical(AF_INET, self.tun, self.only);
            let p6 = physical(AF_INET6, self.tun, self.only);
            if !force && (p4, p6) == (self.phys4, self.phys6) {
                return;
            }
            tracing::info!("tun: physical interface v4 {:?}, v6 {:?}", p4.map(|p| p.index), p6.map(|p| p.index));
            (self.phys4, self.phys6) = (p4, p6);
            let i4 = p4.map(|p| p.index).unwrap_or(0);
            crate::proxy::upstream::set_egress_interface(i4, p6.map(|p| p.index).unwrap_or(i4));
            for r in self.bypass_rows.drain(..) {
                delete(&r);
            }
            for net in &self.bypass {
                let Some(p) = (if net.network().is_ipv4() { p4 } else { p6 }) else { continue };
                let r = row(*net, p.index, p.gateway);
                match add(&r) {
                    Ok(()) => self.bypass_rows.push(r),
                    Err(e) => tracing::warn!("tun: bypass {net}: {e}"),
                }
            }
        }

        fn remove_all(&mut self) {
            for r in self.tun_rows.drain(..).chain(self.bypass_rows.drain(..)) {
                delete(&r);
            }
            crate::proxy::upstream::set_egress_interface(0, 0);
        }
    }

    /// Installed routes; dropping it removes them and unpins sockets.
    pub struct RouteGuard {
        state: Arc<Mutex<Applied>>,
        task: Option<tokio::task::JoinHandle<()>>,
    }

    impl RouteGuard {
        pub fn start(alias: &str, cfg: &TunConfig) -> Result<RouteGuard, String> {
            let tun = index_of(alias)?;
            let only = if cfg.interface_name.is_empty() { None } else { Some(index_of(&cfg.interface_name)?) };
            let plan = plan_routes(&cfg.bypass_cidrs, cfg.ipv6);
            let mut g = RouteGuard {
                state: Arc::new(Mutex::new(Applied {
                    tun,
                    only,
                    bypass: plan.iter().filter(|r| !r.via_tun).map(|r| r.dest).collect(),
                    phys4: None,
                    phys6: None,
                    tun_rows: vec![],
                    bypass_rows: vec![],
                })),
                task: None,
            };
            {
                let mut st = g.state.lock();
                // Pin first: the moment the TUN routes exist, an unpinned
                // engine socket would loop.
                st.refresh(true);
                if st.phys4.is_none() {
                    return Err("no default route outside the TUN: cannot tell which interface the filter should use".into());
                }
                set_tun_metric(tun, false);
                if cfg.ipv6 {
                    set_tun_metric(tun, true);
                }
                // The engine's resolver reads the system DNS configuration
                // once: it must do so before the adapter's servers (inside
                // the TUN, unreachable for pinned sockets) are part of it.
                let _ = crate::proxy::upstream::resolver();
                set_dns(alias, &adapter_dns(&cfg.dns_servers, &cfg.tun_address, &cfg.tun_gateway));
                for Route { dest, .. } in plan.iter().filter(|r| r.via_tun) {
                    let r = row(*dest, tun, unspecified(dest.network().is_ipv6()));
                    match add(&r) {
                        Ok(()) => st.tun_rows.push(r),
                        // IPv6 may be disabled on this host: capture IPv4 anyway.
                        Err(e) if dest.network().is_ipv6() => tracing::warn!("tun: IPv6 capture unavailable: {e}"),
                        Err(e) => return Err(e), // `g` drops: everything added is removed
                    }
                }
            }
            // Lookups made before the DNS client noticed the adapter's
            // servers went out elsewhere (blocked by the leak guard) and
            // their failures are cached.
            run_cmd("ipconfig", &["/flushdns"]);
            let s2 = g.state.clone();
            g.task = Some(tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let s = s2.clone();
                    let _ = tokio::task::spawn_blocking(move || s.lock().refresh(false)).await;
                }
            }));
            Ok(g)
        }
    }

    impl Drop for RouteGuard {
        fn drop(&mut self) {
            if let Some(t) = self.task.take() {
                t.abort();
            }
            self.state.lock().remove_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan() {
        let bypass: Vec<String> =
            ["127.0.0.0/8", "10.0.0.0/8", "192.168.1.7", "fe80::/10", "2001:db8::/32", "nope"].map(String::from).to_vec();
        let r = plan_routes(&bypass, true);
        let tun: Vec<String> = r.iter().filter(|r| r.via_tun).map(|r| r.dest.to_string()).collect();
        assert_eq!(tun, ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
        let byp: Vec<String> = r.iter().filter(|r| !r.via_tun).map(|r| r.dest.to_string()).collect();
        assert_eq!(byp, ["10.0.0.0/8", "192.168.1.7/32", "2001:db8::/32"]);
        let r = plan_routes(&bypass, false);
        assert_eq!(r.iter().filter(|r| r.dest.network().is_ipv6()).count(), 0);
    }

    #[test]
    fn dns() {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(adapter_dns(&own(&["1.1.1.3"]), "198.18.0.1", "198.18.0.1"), own(&["1.1.1.3"]));
        // The default gateway is the adapter's own address: use the next one.
        assert_eq!(adapter_dns(&[], "198.18.0.1", "198.18.0.1"), own(&["198.18.0.2"]));
        assert_eq!(adapter_dns(&[], "198.18.0.1", "198.18.0.9"), own(&["198.18.0.9"]));
    }
}
