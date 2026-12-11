//! Global settings (`config/settings.json`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

use super::de::{clean_list, null_default, trim};
use super::listen::ListenSpec;

/// The UI and API listen on this machine only unless configured otherwise:
/// with sign-in off, anyone who can reach them is an administrator.
pub const DEFAULT_MGMT_HOST: &str = "127.0.0.1";

fn default_listen() -> Vec<String> {
    vec!["0.0.0.0:8080".into(), "socks5@127.0.0.1:1080".into()]
}

// ---------------------------------------------------------------- TUN capture

/// In-process TUN capture of this host's traffic (the `tun2socks` key is kept
/// for config compatibility; there is no external tun2socks binary anymore).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TunConfig {
    pub enabled: bool,
    pub device_name: String,
    /// Windows: the physical interface the filter's own connections leave
    /// by (empty = the interface of the best default route).
    pub interface_name: String,
    pub tun_address: String,
    pub tun_gateway: String,
    pub tun_netmask: String,
    /// Windows only: DNS servers set on the adapter.
    pub dns_servers: Vec<String>,
    pub auto_routes: bool,
    pub bypass_cidrs: Vec<String>,
    /// Also capture IPv6 (the in-process stack handles both families).
    pub ipv6: bool,
    /// Windows: block DNS and QUIC that would leave outside the TUN (for
    /// every program but the filter), so nothing resolves around it.
    pub leak_guard: bool,
}

fn default_tun_bypass() -> Vec<String> {
    ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map(String::from).to_vec()
}

impl Default for TunConfig {
    fn default() -> Self {
        TunConfig {
            enabled: false,
            device_name: "webfilter-tun".into(),
            interface_name: String::new(),
            tun_address: "198.18.0.1".into(),
            tun_gateway: "198.18.0.1".into(),
            tun_netmask: "255.254.0.0".into(),
            dns_servers: vec![],
            auto_routes: true,
            bypass_cidrs: default_tun_bypass(),
            ipv6: true,
            leak_guard: true,
        }
    }
}

impl<'de> Deserialize<'de> for TunConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(default)]
        struct Raw {
            #[serde(deserialize_with = "null_default")]
            enabled: bool,
            #[serde(deserialize_with = "null_default")]
            device_name: String,
            #[serde(deserialize_with = "null_default")]
            interface_name: String,
            #[serde(deserialize_with = "null_default")]
            tun_address: String,
            #[serde(deserialize_with = "null_default")]
            tun_gateway: String,
            #[serde(deserialize_with = "null_default")]
            tun_netmask: String,
            #[serde(deserialize_with = "null_default")]
            dns_servers: Vec<String>,
            auto_routes: bool,
            #[serde(deserialize_with = "null_default")]
            bypass_cidrs: Vec<String>,
            ipv6: bool,
            leak_guard: bool,
        }
        impl Default for Raw {
            fn default() -> Self {
                let t = TunConfig::default();
                Raw {
                    enabled: t.enabled,
                    device_name: t.device_name,
                    interface_name: t.interface_name,
                    tun_address: t.tun_address,
                    tun_gateway: String::new(),
                    tun_netmask: t.tun_netmask,
                    dns_servers: t.dns_servers,
                    auto_routes: t.auto_routes,
                    bypass_cidrs: t.bypass_cidrs,
                    ipv6: t.ipv6,
                    leak_guard: t.leak_guard,
                }
            }
        }
        let r = Raw::deserialize(d)?;
        let def = TunConfig::default();
        let or = |v: String, d: &str| if v.is_empty() { d.to_string() } else { v };
        let tun_address = or(trim(&r.tun_address), &def.tun_address);
        let bypass = clean_list(&r.bypass_cidrs);
        Ok(TunConfig {
            enabled: r.enabled,
            device_name: or(trim(&r.device_name), &def.device_name),
            interface_name: trim(&r.interface_name),
            tun_gateway: or(trim(&r.tun_gateway), &tun_address),
            tun_address,
            tun_netmask: or(trim(&r.tun_netmask), &def.tun_netmask),
            dns_servers: clean_list(&r.dns_servers),
            auto_routes: r.auto_routes,
            bypass_cidrs: if bypass.is_empty() { default_tun_bypass() } else { bypass },
            ipv6: r.ipv6,
            leak_guard: r.leak_guard,
        })
    }
}

// ---------------------------------------------------------------- Gateway

/// Capture backends (`gateway.backend`, `host_capture.backend`). All are
/// Linux backends except `windivert`, which is Windows-only.
pub const BACKEND_NFTABLES: &str = "nftables";
pub const BACKEND_PBR: &str = "pbr";
pub const BACKEND_NFQUEUE: &str = "nfqueue";
pub const BACKEND_EBPF: &str = "ebpf";
pub const BACKEND_WINDIVERT: &str = "windivert";
pub const GATEWAY_BACKENDS: &[&str] = &[BACKEND_NFTABLES, BACKEND_PBR, BACKEND_NFQUEUE, BACKEND_EBPF];
pub const HOST_BACKENDS: &[&str] = &[BACKEND_PBR, BACKEND_NFQUEUE, BACKEND_EBPF, BACKEND_WINDIVERT];

/// Host-capture backends that run on `os` (`std::env::consts::OS`).
pub fn host_backends_for(os: &str) -> &'static [&'static str] {
    match os {
        "windows" => &[BACKEND_WINDIVERT],
        "linux" => &[BACKEND_PBR, BACKEND_NFQUEUE, BACKEND_EBPF],
        _ => &[],
    }
}

/// The host-capture backend used when none is configured.
pub fn default_host_backend() -> &'static str {
    if cfg!(windows) { BACKEND_WINDIVERT } else { BACKEND_PBR }
}

fn backend_or(v: &str, def: &str) -> String {
    let v = v.trim().to_ascii_lowercase();
    if v.is_empty() { def.to_string() } else { v }
}

/// NFQUEUE steering: the filter decides per new flow whether it enters the
/// proxy, bypasses it in the kernel, or is reset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NfqueueConfig {
    /// Netfilter queue number (0-65535).
    pub queue_num: u16,
    /// Accept packets (unsteered) when the filter is not reading the queue.
    pub fail_open: bool,
    /// Learn address-to-name mappings from DNS answers, so flows to names
    /// that are spliced or blocked by host can be decided at the SYN.
    pub learn_dns: bool,
}

impl Default for NfqueueConfig {
    fn default() -> Self {
        NfqueueConfig { queue_num: 5745, fail_open: true, learn_dns: true }
    }
}

fn de_nfqueue<'de, D: Deserializer<'de>>(d: D) -> Result<NfqueueConfig, D::Error> {
    Ok(Option::<NfqueueConfig>::deserialize(d)?.unwrap_or_default())
}

/// Host capture defaults to the next queue, so it can run beside a gateway.
fn host_nfqueue_default() -> NfqueueConfig {
    NfqueueConfig { queue_num: 5746, ..Default::default() }
}

fn de_host_nfqueue<'de, D: Deserializer<'de>>(d: D) -> Result<NfqueueConfig, D::Error> {
    Ok(Option::<NfqueueConfig>::deserialize(d)?.unwrap_or_else(host_nfqueue_default))
}

// ---------------------------------------------------------------- Host capture

/// Transparent capture of this host's own TCP without a TUN device: TPROXY
/// with policy routing (`pbr`), NFQUEUE steering (`nfqueue`) or a cgroup
/// connect hook (`ebpf`). Linux only.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostCaptureConfig {
    pub enabled: bool,
    pub backend: String,
    pub intercept_ports: Vec<u16>,
    /// *Destinations* never intercepted.
    pub bypass_cidrs: Vec<String>,
    /// Processes running as these user ids are never intercepted.
    pub exempt_uids: Vec<u32>,
    /// Drop outgoing UDP/443 + UDP/853 so applications fall back to TCP.
    pub drop_quic: bool,
    pub nfqueue: NfqueueConfig,
}

fn default_host_bypass() -> Vec<String> {
    ["127.0.0.0/8", "::1/128"].map(String::from).to_vec()
}

impl Default for HostCaptureConfig {
    fn default() -> Self {
        HostCaptureConfig {
            enabled: false,
            backend: default_host_backend().into(),
            intercept_ports: vec![80, 443],
            bypass_cidrs: default_host_bypass(),
            exempt_uids: vec![],
            drop_quic: true,
            nfqueue: host_nfqueue_default(),
        }
    }
}

impl<'de> Deserialize<'de> for HostCaptureConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(default)]
        struct Raw {
            #[serde(deserialize_with = "null_default")]
            enabled: bool,
            #[serde(deserialize_with = "null_default")]
            backend: String,
            #[serde(deserialize_with = "null_default")]
            intercept_ports: Vec<u16>,
            bypass_cidrs: Option<Vec<String>>,
            #[serde(deserialize_with = "null_default")]
            exempt_uids: Vec<u32>,
            drop_quic: bool,
            #[serde(deserialize_with = "de_host_nfqueue")]
            nfqueue: NfqueueConfig,
        }
        impl Default for Raw {
            fn default() -> Self {
                let h = HostCaptureConfig::default();
                Raw {
                    enabled: h.enabled,
                    backend: h.backend,
                    intercept_ports: h.intercept_ports,
                    bypass_cidrs: None,
                    exempt_uids: h.exempt_uids,
                    drop_quic: h.drop_quic,
                    nfqueue: h.nfqueue,
                }
            }
        }
        let r = Raw::deserialize(d)?;
        let mut uids = r.exempt_uids;
        uids.sort_unstable();
        uids.dedup();
        Ok(HostCaptureConfig {
            enabled: r.enabled,
            backend: backend_or(&r.backend, default_host_backend()),
            intercept_ports: if r.intercept_ports.is_empty() { vec![80, 443] } else { r.intercept_ports },
            // An explicit empty list means "bypass nothing"; missing/null
            // takes the default.
            bypass_cidrs: r.bypass_cidrs.map(|l| clean_list(&l)).unwrap_or_else(default_host_bypass),
            exempt_uids: uids,
            drop_quic: r.drop_quic,
            nfqueue: r.nfqueue,
        })
    }
}

// ---------------------------------------------------------------- Gateway

/// Turns this Linux host into a filtering router for LAN clients. The
/// backend decides how flows reach the transparent listener: nftables
/// REDIRECT (default), TPROXY with policy routing, NFQUEUE steering or a TC
/// eBPF program. Source addresses survive, so per-client policies apply.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GatewayConfig {
    pub enabled: bool,
    pub interface: String,
    pub intercept_ports: Vec<u16>,
    /// Source ranges to intercept (empty = any).
    pub client_cidrs: Vec<String>,
    /// *Destinations* never intercepted.
    pub bypass_cidrs: Vec<String>,
    /// *Sources* never intercepted.
    pub exempt_clients: Vec<String>,
    /// Drop forwarded UDP/443 + UDP/853 so clients fall back to inspectable TCP.
    pub drop_quic: bool,
    pub ip_forward: bool,
    pub masquerade: bool,
    pub wan_interface: String,
    /// `nftables`, `pbr`, `nfqueue` or `ebpf`.
    pub backend: String,
    /// Traffic arrives policy-routed by another router (this host is not
    /// the clients' default gateway): set loose reverse-path filtering on
    /// `interface` so asymmetric paths are not dropped.
    pub accept_routed: bool,
    pub nfqueue: NfqueueConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        GatewayConfig {
            enabled: false,
            interface: String::new(),
            intercept_ports: vec![80, 443],
            client_cidrs: vec![],
            bypass_cidrs: ["127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"].map(String::from).to_vec(),
            exempt_clients: vec![],
            drop_quic: true,
            ip_forward: true,
            masquerade: false,
            wan_interface: String::new(),
            backend: BACKEND_NFTABLES.into(),
            accept_routed: false,
            nfqueue: NfqueueConfig::default(),
        }
    }
}

impl<'de> Deserialize<'de> for GatewayConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(default)]
        struct Raw {
            #[serde(deserialize_with = "null_default")]
            enabled: bool,
            #[serde(deserialize_with = "null_default")]
            interface: String,
            #[serde(deserialize_with = "null_default")]
            intercept_ports: Vec<u16>,
            #[serde(deserialize_with = "null_default")]
            client_cidrs: Vec<String>,
            #[serde(deserialize_with = "null_default")]
            bypass_cidrs: Vec<String>,
            #[serde(deserialize_with = "null_default")]
            exempt_clients: Vec<String>,
            drop_quic: bool,
            ip_forward: bool,
            #[serde(deserialize_with = "null_default")]
            masquerade: bool,
            #[serde(deserialize_with = "null_default")]
            wan_interface: String,
            #[serde(deserialize_with = "null_default")]
            backend: String,
            #[serde(deserialize_with = "null_default")]
            accept_routed: bool,
            #[serde(deserialize_with = "de_nfqueue")]
            nfqueue: NfqueueConfig,
        }
        impl Default for Raw {
            fn default() -> Self {
                let g = GatewayConfig::default();
                Raw {
                    enabled: g.enabled,
                    interface: g.interface,
                    intercept_ports: g.intercept_ports,
                    client_cidrs: g.client_cidrs,
                    bypass_cidrs: g.bypass_cidrs,
                    exempt_clients: g.exempt_clients,
                    drop_quic: g.drop_quic,
                    ip_forward: g.ip_forward,
                    masquerade: g.masquerade,
                    wan_interface: g.wan_interface,
                    backend: g.backend,
                    accept_routed: g.accept_routed,
                    nfqueue: g.nfqueue,
                }
            }
        }
        let r = Raw::deserialize(d)?;
        Ok(GatewayConfig {
            enabled: r.enabled,
            interface: trim(&r.interface),
            intercept_ports: if r.intercept_ports.is_empty() { vec![80, 443] } else { r.intercept_ports },
            client_cidrs: clean_list(&r.client_cidrs),
            bypass_cidrs: clean_list(&r.bypass_cidrs),
            exempt_clients: clean_list(&r.exempt_clients),
            drop_quic: r.drop_quic,
            ip_forward: r.ip_forward,
            masquerade: r.masquerade,
            wan_interface: trim(&r.wan_interface),
            backend: backend_or(&r.backend, BACKEND_NFTABLES),
            accept_routed: r.accept_routed,
            nfqueue: r.nfqueue,
        })
    }
}

// ---------------------------------------------------------------- ICAP

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IcapConfig {
    pub preview_size: i64,
    pub max_body_bytes: i64,
    pub normalize_accept_encoding: bool,
    pub trust_client_ip_header: bool,
}

impl Default for IcapConfig {
    fn default() -> Self {
        IcapConfig { preview_size: 4096, max_body_bytes: 8 << 20, normalize_accept_encoding: true, trust_client_ip_header: true }
    }
}

impl<'de> Deserialize<'de> for IcapConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(default)]
        struct Raw {
            preview_size: i64,
            max_body_bytes: i64,
            normalize_accept_encoding: bool,
            trust_client_ip_header: bool,
        }
        impl Default for Raw {
            fn default() -> Self {
                let c = IcapConfig::default();
                Raw {
                    preview_size: c.preview_size,
                    max_body_bytes: c.max_body_bytes,
                    normalize_accept_encoding: c.normalize_accept_encoding,
                    trust_client_ip_header: c.trust_client_ip_header,
                }
            }
        }
        let r = Raw::deserialize(d)?;
        Ok(IcapConfig {
            preview_size: r.preview_size.max(0),
            max_body_bytes: if r.max_body_bytes <= 0 { 8 << 20 } else { r.max_body_bytes },
            normalize_accept_encoding: r.normalize_accept_encoding,
            trust_client_ip_header: r.trust_client_ip_header,
        })
    }
}

// ---------------------------------------------------------------- Adblock store

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdblockListSource {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AdblockSettings {
    pub dir: String,
    pub update_hours: i64,
    pub custom_lists: Vec<AdblockListSource>,
}

impl Default for AdblockSettings {
    fn default() -> Self {
        AdblockSettings { dir: "./adblock".into(), update_hours: 24, custom_lists: vec![] }
    }
}

impl<'de> Deserialize<'de> for AdblockSettings {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Raw {
            #[serde(deserialize_with = "null_default")]
            dir: String,
            #[serde(deserialize_with = "null_default")]
            update_hours: i64,
            #[serde(deserialize_with = "null_default")]
            custom_lists: Vec<AdblockListSource>,
        }
        let r = Raw::deserialize(d)?;
        Ok(AdblockSettings {
            dir: if r.dir.is_empty() { "./adblock".into() } else { r.dir },
            update_hours: if r.update_hours <= 0 { 24 } else { r.update_hours },
            custom_lists: r.custom_lists,
        })
    }
}

// ---------------------------------------------------------------- GlobalSettings

macro_rules! settings_struct {
    ($( $(#[$m:meta])* $field:ident : $ty:ty = $def:expr ),+ $(,)?) => {
        /// Mirrors `config/settings.json`.
        #[derive(Debug, Clone, PartialEq, Serialize)]
        pub struct GlobalSettings {
            $( $(#[$m])* pub $field: $ty, )+
        }
        impl Default for GlobalSettings {
            fn default() -> Self { GlobalSettings { $( $field: $def, )+ } }
        }
        #[derive(Deserialize)]
        #[serde(default)]
        struct RawSettings {
            $( #[serde(deserialize_with = "null_default")] $field: $ty, )+
            #[serde(deserialize_with = "null_default")]
            proxy_port: Option<i64>,
            #[serde(deserialize_with = "null_default")]
            listen_host: Option<String>,
            #[serde(deserialize_with = "null_default")]
            blocks_log_path: Option<String>,
        }
        impl Default for RawSettings {
            fn default() -> Self {
                let s = GlobalSettings::default();
                RawSettings { $( $field: s.$field, )+ proxy_port: None, listen_host: None, blocks_log_path: None }
            }
        }
        /// Every settings.json key, in declaration order.
        pub const SETTINGS_FIELDS: &[&str] = &[ $( stringify!($field) ),+ ];
    };
}

settings_struct! {
    proxy_listen: Vec<String> = default_listen(),
    mgmt_host: String = DEFAULT_MGMT_HOST.into(),
    mgmt_port: u16 = 8000,
    /// Serve the management UI/API over HTTPS.
    mgmt_tls: bool = false,
    mgmt_cert_file: String = String::new(),
    mgmt_key_file: String = String::new(),
    cert_dir: String = "./certs".into(),
    policies_dir: String = "./policies".into(),
    categories_dir: String = "./categories".into(),
    ui_language: String = "en".into(),
    logs_dir: String = "./logs".into(),
    log_blocks: bool = true,
    log_requests: bool = true,
    log_retention_days: i64 = 30,
    default_policy: Option<String> = None,
    auth_enabled: bool = false,
    password_hash: String = String::new(),
    secret_key: String = String::new(),
    pac_proxy_host: String = String::new(),
    pac_direct_hosts: Vec<String> = vec![],
    pac_direct_ips: Vec<String> = vec![],
    mgmt_hostname: String = "web.filter".into(),
    mgmt_hostname_ip: String = String::new(),
    upstream_proxy: String = String::new(),
    upstream_auth: String = String::new(),
    proxy_auth_enabled: bool = false,
    proxy_auth_username: String = String::new(),
    proxy_auth_password_hash: String = String::new(),
    metrics_enabled: bool = true,
    /// Bearer token accepted on /metrics (scrapers cannot hold a session).
    metrics_token: String = String::new(),
    tun2socks: TunConfig = TunConfig::default(),
    gateway: GatewayConfig = GatewayConfig::default(),
    /// Transparent capture of this host's traffic without TUN (Linux).
    host_capture: HostCaptureConfig = HostCaptureConfig::default(),
    icap: IcapConfig = IcapConfig::default(),
    adblock: AdblockSettings = AdblockSettings::default(),
    /// Optional IEEE OUI table override (embedded table otherwise).
    #[serde(skip_serializing_if = "String::is_empty")]
    oui_path: String = String::new(),
    /// Deprecated and ignored; kept so old files round-trip.
    #[serde(skip_serializing_if = "String::is_empty")]
    text_classifier_model_path: String = String::new(),
    /// Unused: kept so old files round-trip (`run` never shows a tray).
    disable_tray: bool = false,
}

impl<'de> Deserialize<'de> for GlobalSettings {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Presence checks for the legacy migration need the raw object.
        let v = serde_json::Value::deserialize(d)?;
        let has = |k: &str| v.get(k).is_some();
        let (has_listen, has_mgmt_host, has_logs_dir) = (has("proxy_listen"), has("mgmt_host"), has("logs_dir"));
        let r: RawSettings = serde_json::from_value(v).map_err(serde::de::Error::custom)?;
        let mut s = GlobalSettings {
            proxy_listen: r.proxy_listen,
            mgmt_host: r.mgmt_host,
            mgmt_port: r.mgmt_port,
            mgmt_tls: r.mgmt_tls,
            mgmt_cert_file: r.mgmt_cert_file,
            mgmt_key_file: r.mgmt_key_file,
            cert_dir: r.cert_dir,
            policies_dir: r.policies_dir,
            categories_dir: r.categories_dir,
            ui_language: r.ui_language,
            logs_dir: r.logs_dir,
            log_blocks: r.log_blocks,
            log_requests: r.log_requests,
            log_retention_days: r.log_retention_days,
            default_policy: r.default_policy,
            auth_enabled: r.auth_enabled,
            password_hash: r.password_hash,
            secret_key: r.secret_key,
            pac_proxy_host: r.pac_proxy_host,
            pac_direct_hosts: r.pac_direct_hosts,
            pac_direct_ips: r.pac_direct_ips,
            mgmt_hostname: r.mgmt_hostname,
            mgmt_hostname_ip: r.mgmt_hostname_ip,
            upstream_proxy: r.upstream_proxy,
            upstream_auth: r.upstream_auth,
            proxy_auth_enabled: r.proxy_auth_enabled,
            proxy_auth_username: r.proxy_auth_username,
            proxy_auth_password_hash: r.proxy_auth_password_hash,
            metrics_enabled: r.metrics_enabled,
            metrics_token: r.metrics_token,
            tun2socks: r.tun2socks,
            gateway: r.gateway,
            host_capture: r.host_capture,
            icap: r.icap,
            adblock: r.adblock,
            oui_path: r.oui_path,
            text_classifier_model_path: r.text_classifier_model_path,
            disable_tray: r.disable_tray,
        };
        // Legacy flat schema: proxy_port + listen_host, blocks_log_path.
        if !has_listen && let Some(port) = r.proxy_port {
            let host = r.listen_host.clone().unwrap_or_else(|| "0.0.0.0".into());
            s.proxy_listen = vec![format!("{host}:{port}")];
        }
        if !has_mgmt_host && let Some(h) = &r.listen_host {
            s.mgmt_host = h.clone();
        }
        if !has_logs_dir && let Some(p) = &r.blocks_log_path {
            s.logs_dir = Path::new(p).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| ".".into());
            if s.logs_dir.is_empty() {
                s.logs_dir = ".".into();
            }
        }
        let cleaned = clean_list(&s.proxy_listen);
        s.proxy_listen = if cleaned.is_empty() { default_listen() } else { cleaned };
        Ok(s)
    }
}

impl GlobalSettings {
    pub fn from_json(data: &[u8]) -> serde_json::Result<GlobalSettings> {
        serde_json::from_slice(super::de::strip_bom(data))
    }

    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("settings serialize")
    }

    pub fn db_path(&self) -> PathBuf {
        Path::new(&self.logs_dir).join("webfilter.db")
    }

    pub fn listen_specs(&self) -> Vec<ListenSpec> {
        self.proxy_listen.iter().map(|e| ListenSpec::parse(e)).collect()
    }

    /// First plaintext regular/socks5 port, 8080 fallback.
    pub fn primary_proxy_port(&self) -> u16 {
        self.listen_specs()
            .into_iter()
            .find(|s| !s.tls && (s.mode == "regular" || s.mode == "socks5") && s.port != 0)
            .map(|s| s.port)
            .unwrap_or(8080)
    }

    /// First plaintext regular (HTTP) port - what a PAC `PROXY` can name.
    pub fn primary_regular_proxy_port(&self) -> u16 {
        self.listen_specs().into_iter().find(|s| !s.tls && s.mode == "regular" && s.port != 0).map(|s| s.port).unwrap_or(8080)
    }

    pub fn primary_socks5_port(&self) -> u16 {
        self.listen_specs().into_iter().find(|s| !s.tls && s.mode == "socks5" && s.port != 0).map(|s| s.port).unwrap_or(0)
    }
}
