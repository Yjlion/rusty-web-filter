//! Loader for the embedded eBPF object (aya).

use std::net::{IpAddr, SocketAddr};

use aya::maps::lpm_trie::Key;
use aya::maps::{Array, HashMap, LpmTrie, MapData};
use aya::programs::links::CgroupAttachMode;
use aya::programs::{CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, SchedClassifier, SockOps, TcAttachType, tc};
use aya::{Ebpf, EbpfLoader};
use parking_lot::Mutex;
use webfilter_ebpf_common::{Endpoint, FLAG_CLIENTS4, FLAG_CLIENTS6, FLAG_DROP_QUIC, GwCfg, HostCfg};

use crate::models::{GatewayConfig, HostCaptureConfig};

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/webfilter-ebpf"));

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const GW_PROGRAM: &str = "wf_gw_ingress";

/// "ebpf: WHAT: error: cause: ..." (aya keeps the errno in the source).
fn err(what: &str) -> impl Fn(&dyn std::error::Error) -> String + '_ {
    move |e| {
        let mut s = format!("ebpf: {what}: {e}");
        let mut src = e.source();
        while let Some(c) = src {
            s.push_str(&format!(": {c}"));
            src = c.source();
        }
        s
    }
}

fn load() -> Result<Ebpf, String> {
    // BTF for CO-RE comes from /sys/kernel/btf/vmlinux (aya's default).
    EbpfLoader::new().load(OBJECT).map_err(|e| format!("ebpf: load object: {e:#}"))
}

fn map<'a>(bpf: &'a mut Ebpf, name: &str) -> Result<&'a mut aya::maps::Map, String> {
    bpf.map_mut(name).ok_or_else(|| format!("ebpf: map {name} missing"))
}

fn set_ports(bpf: &mut Ebpf, name: &str, ports: &[u16]) -> Result<(), String> {
    let mut m: HashMap<&mut MapData, u16, u8> = HashMap::try_from(map(bpf, name)?).map_err(|e| err(name)(&e))?;
    for p in ports {
        m.insert(p, &1, 0).map_err(|e| err(name)(&e))?;
    }
    Ok(())
}

/// Fill the `<base>4` / `<base>6` LPM tries from CIDR or address strings.
/// Returns which families got entries.
fn set_cidrs(bpf: &mut Ebpf, base: &str, list: &[String]) -> Result<(bool, bool), String> {
    let mut nets: Vec<ipnet::IpNet> = vec![];
    for s in list {
        let net = s
            .parse::<ipnet::IpNet>()
            .or_else(|_| s.parse::<IpAddr>().map(ipnet::IpNet::from))
            .map_err(|_| format!("ebpf: invalid CIDR {s:?} in {base}"))?;
        nets.push(net.trunc());
    }
    let (mut has4, mut has6) = (false, false);
    {
        let name = format!("{base}4");
        let mut t: LpmTrie<&mut MapData, [u8; 4], u8> = LpmTrie::try_from(map(bpf, &name)?).map_err(|e| err(&name)(&e))?;
        for n in &nets {
            if let ipnet::IpNet::V4(v) = n {
                t.insert(&Key::new(u32::from(v.prefix_len()), v.addr().octets()), &1, 0).map_err(|e| err(&name)(&e))?;
                has4 = true;
            }
        }
    }
    let name = format!("{base}6");
    let mut t: LpmTrie<&mut MapData, [u8; 16], u8> = LpmTrie::try_from(map(bpf, &name)?).map_err(|e| err(&name)(&e))?;
    for n in &nets {
        if let ipnet::IpNet::V6(v) = n {
            t.insert(&Key::new(u32::from(v.prefix_len()), v.addr().octets()), &1, 0).map_err(|e| err(&name)(&e))?;
            has6 = true;
        }
    }
    Ok((has4, has6))
}

fn endpoint(a: SocketAddr) -> Endpoint {
    match a.ip() {
        IpAddr::V4(v4) => Endpoint { addr: [u32::from_ne_bytes(v4.octets()), 0, 0, 0], port: u32::from(a.port()), family: 4 },
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let w = |i: usize| u32::from_ne_bytes([o[i * 4], o[i * 4 + 1], o[i * 4 + 2], o[i * 4 + 3]]);
            Endpoint { addr: [w(0), w(1), w(2), w(3)], port: u32::from(a.port()), family: 6 }
        }
    }
}

fn socket_addr(e: &Endpoint) -> Option<SocketAddr> {
    let port = u16::try_from(e.port).ok()?;
    match e.family {
        4 => Some(SocketAddr::new(IpAddr::from(e.addr[0].to_ne_bytes()), port)),
        6 => {
            let mut o = [0u8; 16];
            for (i, w) in e.addr.iter().enumerate() {
                o[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
            }
            Some(SocketAddr::new(IpAddr::from(o), port))
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ host

pub struct Host {
    /// Keeps the programs attached (links detach on drop).
    _bpf: Ebpf,
    orig: Mutex<HashMap<MapData, Endpoint, Endpoint>>,
}

impl Host {
    pub fn start(cfg: &HostCaptureConfig, listen_port: u16, _egress_mark: u32) -> Result<Host, String> {
        let mut bpf = load()?;
        let mut flags = 0;
        if cfg.drop_quic {
            flags |= FLAG_DROP_QUIC;
        }
        set_ports(&mut bpf, "HOST_PORTS", &cfg.intercept_ports)?;
        set_cidrs(&mut bpf, "HOST_BYPASS", &cfg.bypass_cidrs)?;
        {
            let mut uids: HashMap<&mut MapData, u32, u8> =
                HashMap::try_from(map(&mut bpf, "HOST_EXEMPT_UIDS")?).map_err(|e| err("HOST_EXEMPT_UIDS")(&e))?;
            for u in &cfg.exempt_uids {
                uids.insert(u, &1, 0).map_err(|e| err("HOST_EXEMPT_UIDS")(&e))?;
            }
        }
        {
            let mut c: Array<&mut MapData, HostCfg> =
                Array::try_from(map(&mut bpf, "HOST_CFG")?).map_err(|e| err("HOST_CFG")(&e))?;
            let v = HostCfg { listen_port: u32::from(listen_port), own_pid: std::process::id(), flags, _pad: 0 };
            c.set(0, &v, 0).map_err(|e| err("HOST_CFG")(&e))?;
        }
        // Attached as bpf_links (Linux 5.7+), which always coexist with other
        // programs on the cgroup; the kernel refuses BPF_F_ALLOW_MULTI there.
        let cgroup = std::fs::File::open(CGROUP_ROOT).map_err(|e| format!("ebpf: open {CGROUP_ROOT}: {e}"))?;
        // sockops first: a connect rewritten before it is attached would
        // never get its source port filed.
        {
            let p: &mut SockOps = prog(&mut bpf, "wf_sockops")?;
            p.load().map_err(|e| err("load wf_sockops")(&e))?;
            p.attach(&cgroup, CgroupAttachMode::Single).map_err(|e| err("attach wf_sockops")(&e))?;
        }
        for name in ["wf_connect4", "wf_connect6"] {
            let p: &mut CgroupSockAddr = prog(&mut bpf, name)?;
            p.load().map_err(|e| err(&format!("load {name}"))(&e))?;
            p.attach(&cgroup, CgroupAttachMode::Single).map_err(|e| err(&format!("attach {name}"))(&e))?;
        }
        if cfg.drop_quic {
            let p: &mut CgroupSkb = prog(&mut bpf, "wf_quic_egress")?;
            p.load().map_err(|e| err("load wf_quic_egress")(&e))?;
            p.attach(&cgroup, CgroupSkbAttachType::Egress, CgroupAttachMode::Single)
                .map_err(|e| err("attach wf_quic_egress")(&e))?;
        }
        let orig = HashMap::try_from(bpf.take_map("ORIG").ok_or("ebpf: map ORIG missing")?).map_err(|e| err("ORIG")(&e))?;
        Ok(Host { _bpf: bpf, orig: Mutex::new(orig) })
    }

    pub fn take_original(&self, peer: SocketAddr) -> Option<SocketAddr> {
        let key = endpoint(peer);
        let mut m = self.orig.lock();
        let v = m.get(&key, 0).ok()?;
        let _ = m.remove(&key);
        socket_addr(&v)
    }
}

fn prog<'a, T>(bpf: &'a mut Ebpf, name: &str) -> Result<&'a mut T, String>
where
    &'a mut T: TryFrom<&'a mut aya::programs::Program, Error = aya::programs::ProgramError>,
{
    bpf.program_mut(name).ok_or_else(|| format!("ebpf: program {name} missing"))?.try_into().map_err(|e| err(name)(&e))
}

// ------------------------------------------------------------------ gateway

pub struct Gateway {
    _bpf: Ebpf,
}

impl Gateway {
    pub fn start(cfg: &GatewayConfig, listen_port: u16) -> Result<Gateway, String> {
        let mut bpf = load()?;
        set_ports(&mut bpf, "GW_PORTS", &cfg.intercept_ports)?;
        set_cidrs(&mut bpf, "GW_BYPASS", &cfg.bypass_cidrs)?;
        set_cidrs(&mut bpf, "GW_EXEMPT", &cfg.exempt_clients)?;
        let (c4, c6) = set_cidrs(&mut bpf, "GW_CLIENTS", &cfg.client_cidrs)?;
        let mut flags = 0;
        if cfg.drop_quic {
            flags |= FLAG_DROP_QUIC;
        }
        if c4 {
            flags |= FLAG_CLIENTS4;
        }
        if c6 {
            flags |= FLAG_CLIENTS6;
        }
        {
            let mut c: Array<&mut MapData, GwCfg> = Array::try_from(map(&mut bpf, "GW_CFG")?).map_err(|e| err("GW_CFG")(&e))?;
            let v = GwCfg { listen_port: u32::from(listen_port), mark: crate::capture::pbr::MARK, flags, _pad: 0 };
            c.set(0, &v, 0).map_err(|e| err("GW_CFG")(&e))?;
        }
        let iface = std::ffi::CString::new(cfg.interface.clone()).map_err(|_| "ebpf: bad interface name")?;
        // TCX (Linux 6.6+) needs no qdisc; older kernels attach to clsact.
        let _ = tc::qdisc_add_clsact(&iface);
        let p: &mut SchedClassifier = prog(&mut bpf, GW_PROGRAM)?;
        p.load().map_err(|e| err("load wf_gw_ingress")(&e))?;
        p.attach(&iface, TcAttachType::Ingress).map_err(|e| err(&format!("attach to {} ingress", cfg.interface))(&e))?;
        Ok(Gateway { _bpf: bpf })
    }
}

/// Netlink TC filters (kernels before 6.6) outlive the process.
pub fn cleanup(interface: &str) {
    if let Ok(i) = std::ffi::CString::new(interface) {
        let _ = tc::qdisc_detach_program(&i, TcAttachType::Ingress.into(), GW_PROGRAM);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_round_trip() {
        for a in ["192.0.2.1:443", "[2001:db8::1]:80"] {
            let a: SocketAddr = a.parse().unwrap();
            assert_eq!(socket_addr(&endpoint(a)), Some(a));
        }
        assert_eq!(endpoint("127.0.0.1:5".parse().unwrap()).addr[0], u32::from_ne_bytes([127, 0, 0, 1]));
    }

    #[test]
    fn object_is_embedded() {
        assert!(OBJECT.starts_with(b"\x7fELF"));
        let bpf = aya::EbpfLoader::new();
        drop(bpf);
    }
}
