//! Types shared by `crates/ebpf` (the kernel side) and the loader in
//! `webfilter-core` (`capture::ebpf`). All are `#[repr(C)]` plain data.
//! Addresses are kept as the kernel stores them: network byte order words
//! (`u32::from_ne_bytes(octets)`); ports are host order unless named `_be`.
#![no_std]

/// `HostCfg::flags` / `GwCfg::flags`: drop UDP/443 and UDP/853.
pub const FLAG_DROP_QUIC: u32 = 1;
/// `GwCfg::flags`: an IPv4 / IPv6 client list is configured (sources not in
/// it are left alone); any list at all restricts the other family too.
pub const FLAG_CLIENTS4: u32 = 2;
pub const FLAG_CLIENTS6: u32 = 4;

/// Host capture configuration (array map `HOST_CFG`, index 0).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostCfg {
    /// Port of the loopback listener connections are redirected to (0 = off).
    pub listen_port: u32,
    /// The filter's own process id (thread group id): never redirected.
    pub own_pid: u32,
    pub flags: u32,
    pub _pad: u32,
}

/// Gateway configuration (array map `GW_CFG`, index 0).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GwCfg {
    /// Port of the transparent listener (0 = off).
    pub listen_port: u32,
    /// Packet mark for the local-delivery routing table.
    pub mark: u32,
    pub flags: u32,
    pub _pad: u32,
}

/// A TCP endpoint: IPv4 uses `addr[0]` only, with `family` 4; IPv6 has
/// `family` 6. IPv4-mapped IPv6 endpoints are stored as IPv4.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub addr: [u32; 4],
    pub port: u32,
    pub family: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for HostCfg {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for GwCfg {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Endpoint {}
