//! eBPF capture backends (Linux, `ebpf` cargo feature).
//!
//! - Host: `cgroup/connect4` + `connect6` on the cgroup v2 root rewrite this
//!   host's connections to intercepted ports so they go to a loopback
//!   listener, after saving the original destination under the socket
//!   cookie; a `sockops` program moves it to a key of the client's address
//!   once the source port is known; the listener looks it up there.
//!   `cgroup_skb/egress` drops QUIC.
//! - Gateway: a TC ingress classifier on the LAN interface hands matching
//!   client TCP to the transparent (`IP_TRANSPARENT`) listener with
//!   `bpf_sk_assign` and marks it, so the policy-routing table of the `pbr`
//!   backend delivers it locally. The accepted socket's local address is the
//!   original destination. QUIC is dropped in the same program.
//!
//! The programs are in `crates/ebpf` (aya-ebpf), built by `build.rs` with
//! aya-build and embedded in the binary. They only read UAPI contexts
//! (`bpf_sock_addr`, `bpf_sock_ops`, `__sk_buff`, packet bytes), so they need
//! no CO-RE relocations; the object still carries BTF, and the loader takes
//! the running kernel's BTF from `/sys/kernel/btf/vmlinux`.

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod imp;

use std::net::SocketAddr;

use crate::models::{GatewayConfig, HostCaptureConfig};

/// Whether this build carries the eBPF programs.
pub const COMPILED_IN: bool = cfg!(all(target_os = "linux", feature = "ebpf"));

const NOT_BUILT: &str = "eBPF capture is not compiled into this build (build with --features ebpf)";

/// Why eBPF capture cannot run here, if it cannot.
pub fn unsupported_reason() -> Option<String> {
    if !COMPILED_IN {
        return Some(NOT_BUILT.into());
    }
    if !std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Some("eBPF host capture needs the unified cgroup v2 hierarchy at /sys/fs/cgroup".into());
    }
    None
}

/// Host capture programs; detached when dropped.
pub struct HostHook {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    inner: imp::Host,
}

impl HostHook {
    pub fn start(cfg: &HostCaptureConfig, listen_port: u16, egress_mark: u32) -> Result<HostHook, String> {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            imp::Host::start(cfg, listen_port, egress_mark).map(|inner| HostHook { inner })
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            let _ = (cfg, listen_port, egress_mark);
            Err(NOT_BUILT.into())
        }
    }

    /// The destination a redirected client (as seen by the listener) dialled.
    /// Each entry is handed out once.
    pub fn take_original(&self, peer: SocketAddr) -> Option<SocketAddr> {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            self.inner.take_original(peer)
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            let _ = peer;
            None
        }
    }
}

/// Gateway TC program; detached when dropped.
pub struct GatewayHook {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    _inner: imp::Gateway,
}

impl GatewayHook {
    pub fn start(cfg: &GatewayConfig, listen_port: u16) -> Result<GatewayHook, String> {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            imp::Gateway::start(cfg, listen_port).map(|_inner| GatewayHook { _inner })
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            let _ = (cfg, listen_port);
            Err(NOT_BUILT.into())
        }
    }
}

/// Remove programs a killed process left attached. cgroup programs are
/// attached through bpf links and go away with the process; TC programs on
/// kernels without TCX links are netlink filters and stay.
pub fn cleanup(interface: &str) {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    imp::cleanup(interface);
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let _ = interface;
}
