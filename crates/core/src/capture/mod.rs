//! Traffic capture: in-process TUN for this host, nftables gateway for LAN
//! clients. Both follow settings live: the manager tears down and re-applies
//! when their configuration changes, always through one teardown path.

pub mod gateway;
pub mod privilege;
pub mod routes;
pub mod tun;

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::models::{GatewayConfig, GlobalSettings, TunConfig};
use crate::proxy::Engine;
use crate::proxy::listeners::ListenerSet;

fn platform() -> &'static str {
    std::env::consts::OS
}

#[derive(Default)]
struct TunState {
    cfg: Option<TunConfig>,
    device: String,
    task: Option<tokio::task::JoinHandle<()>>,
    routes: bool,
    last_error: String,
}

#[derive(Default)]
struct GatewayState {
    cfg: Option<(GatewayConfig, u16)>,
    active: bool,
    port: u16,
    sysctl: Option<gateway::SysctlSaver>,
    last_error: String,
    listener_entry: String,
}

/// Owns TUN and gateway capture for one engine.
pub struct CaptureManager {
    engine: Arc<Engine>,
    listeners: Arc<ListenerSet>,
    tun: Mutex<TunState>,
    gw: Mutex<GatewayState>,
    tun_snapshot: parking_lot::Mutex<Value>,
    gw_snapshot: parking_lot::Mutex<Value>,
}

impl CaptureManager {
    pub fn new(engine: Arc<Engine>, listeners: Arc<ListenerSet>) -> Arc<CaptureManager> {
        Arc::new(CaptureManager {
            engine,
            listeners,
            tun: Mutex::new(TunState::default()),
            gw: Mutex::new(GatewayState::default()),
            tun_snapshot: parking_lot::Mutex::new(Value::Null),
            gw_snapshot: parking_lot::Mutex::new(Value::Null),
        })
    }

    /// Bring capture in line with `s` (no-op when nothing relevant changed).
    pub async fn apply(&self, s: &GlobalSettings) {
        self.apply_tun(&s.tun2socks).await;
        self.apply_gateway(&s.gateway, s.mgmt_port).await;
    }

    async fn apply_tun(&self, cfg: &TunConfig) {
        let mut st = self.tun.lock().await;
        let want = cfg.enabled.then(|| cfg.clone());
        if st.cfg == want && (st.task.is_some() || want.is_none()) {
            self.snapshot_tun(&st, cfg);
            return;
        }
        Self::stop_tun(&mut st);
        st.cfg = want.clone();
        st.last_error.clear();
        if let Some(cfg) = want
            && let Err(e) = self.start_tun(&mut st, &cfg)
        {
            tracing::warn!("tun: capture not started: {e}");
            st.last_error = e;
            Self::stop_tun(&mut st);
        }
        self.snapshot_tun(&st, cfg);
    }

    fn start_tun(&self, st: &mut TunState, cfg: &TunConfig) -> Result<(), String> {
        let (ok, detail) = privilege::has_net_admin();
        if !ok {
            return Err(format!("TUN capture needs root or CAP_NET_ADMIN ({detail})"));
        }
        validate_tun_config(cfg)?;
        let address: std::net::Ipv4Addr = cfg.tun_address.parse().map_err(|_| "tun_address must be IPv4")?;
        let settings = tun::TunSettings {
            name: cfg.device_name.clone(),
            address,
            prefix: tun::netmask_prefix(&cfg.tun_netmask),
            ipv6: cfg.ipv6,
        };
        if cfg!(target_os = "linux") {
            // Pre-clean: `ip rule add` is additive, and a crashed run may
            // have left rules selecting a dead device.
            routes::teardown(&cfg.device_name, true);
        }
        let (dev, task) = tun::start(self.engine.clone(), &settings)?;
        st.device = dev.clone();
        st.task = Some(task);
        if cfg.auto_routes {
            if !cfg!(target_os = "linux") {
                tracing::warn!("tun: automatic routes are only managed on Linux; add routes for {dev} manually");
                return Ok(());
            }
            // Mark our own sockets first so they never loop into the TUN.
            crate::proxy::upstream::set_egress_mark(routes::MARK);
            for c in routes::setup_commands(&dev, &cfg.bypass_cidrs, cfg.ipv6) {
                match routes::run(&c) {
                    Ok(()) => {}
                    // IPv6 may be disabled on this host: capture IPv4 anyway.
                    Err(e) if c.get(1).is_some_and(|f| f == "-6") => tracing::warn!("tun: IPv6 capture unavailable: {e}"),
                    Err(e) => return Err(e),
                }
            }
            st.routes = true;
        }
        tracing::info!("tun: capturing on {dev}");
        Ok(())
    }

    fn stop_tun(st: &mut TunState) {
        if let Some(t) = st.task.take() {
            t.abort();
        }
        if st.routes || !st.device.is_empty() {
            if cfg!(target_os = "linux") {
                routes::teardown(&st.device, true);
            }
            crate::proxy::upstream::set_egress_mark(0);
        }
        st.routes = false;
        st.device.clear();
    }

    fn snapshot_tun(&self, st: &TunState, cfg: &TunConfig) {
        let (ok, privilege) = privilege::has_net_admin();
        *self.tun_snapshot.lock() = json!({
            "configured": true, "enabled": cfg.enabled, "running": st.task.is_some(), "supported": true,
            "platform": platform(), "device_name": if st.device.is_empty() { cfg.device_name.clone() } else { st.device.clone() },
            "interface_name": cfg.interface_name, "auto_routes": cfg.auto_routes, "privilege": privilege, "privilege_ok": ok,
            "last_error": st.last_error, "socks_addr": "in-process", "binary_present": true, "binary_path": "built-in",
            "binary_version": crate::metrics::VERSION, "binary_source": "built-in", "ipv6": cfg.ipv6,
        });
    }

    pub fn tun_status(&self) -> Value {
        self.tun_snapshot.lock().clone()
    }

    async fn apply_gateway(&self, cfg: &GatewayConfig, mgmt_port: u16) {
        let mut st = self.gw.lock().await;
        let want = cfg.enabled.then(|| (cfg.clone(), mgmt_port));
        if st.cfg == want && (st.active || want.is_none()) {
            self.snapshot_gw(&st, cfg);
            return;
        }
        self.stop_gateway(&mut st).await;
        st.cfg = want.clone();
        st.last_error.clear();
        if want.is_some()
            && let Err(e) = self.start_gateway(&mut st, cfg, mgmt_port).await
        {
            tracing::warn!("gateway: not started: {e}");
            st.last_error = e;
            self.stop_gateway(&mut st).await;
        }
        self.snapshot_gw(&st, cfg);
    }

    async fn start_gateway(&self, st: &mut GatewayState, cfg: &GatewayConfig, mgmt_port: u16) -> Result<(), String> {
        if !cfg!(target_os = "linux") {
            return Err(format!("gateway mode needs netfilter and is Linux-only; this is {}", platform()));
        }
        let (ok, detail) = privilege::has_net_admin();
        if !ok {
            return Err(format!("gateway mode needs root or CAP_NET_ADMIN ({detail})"));
        }
        if gateway::nft_path().is_none() {
            return Err("the nftables CLI (nft) is not installed; on Debian/Ubuntu: apt install nftables".into());
        }
        validate_gateway_config(cfg, mgmt_port)?;
        // An engine-owned transparent listener (dual-stack, any port).
        let entry = "transparent@[::]:0".to_string();
        let errs = self.listeners.reconcile_internal(&entry).await;
        if let Some(e) = errs {
            return Err(e);
        }
        st.listener_entry = entry.clone();
        let port = self
            .listeners
            .bound()
            .into_iter()
            .find(|b| b.entry == entry)
            .map(|b| b.addr.port())
            .ok_or("transparent listener missing")?;
        let mut sysctl = gateway::SysctlSaver::new("/proc/sys");
        let res = gateway::apply_sysctls(&mut sysctl, cfg);
        st.sysctl = Some(sysctl);
        res?;
        gateway::run_nft(Some(&gateway::build_ruleset(cfg, port)), &["-f", "-"])?;
        st.active = true;
        st.port = port;
        tracing::info!("gateway: active (transparent port {port}, ports {:?})", cfg.intercept_ports);
        Ok(())
    }

    async fn stop_gateway(&self, st: &mut GatewayState) {
        if st.active {
            gateway::cleanup();
        }
        if let Some(mut s) = st.sysctl.take() {
            s.restore();
        }
        if !st.listener_entry.is_empty() {
            self.listeners.remove_internal(&st.listener_entry);
            st.listener_entry.clear();
        }
        st.active = false;
        st.port = 0;
    }

    fn snapshot_gw(&self, st: &GatewayState, cfg: &GatewayConfig) {
        let (ok, privilege) = privilege::has_net_admin();
        let nft = gateway::nft_path();
        let s = gateway::GatewayStatus {
            configured: true,
            enabled: cfg.enabled,
            active: st.active,
            supported: cfg!(target_os = "linux"),
            platform: platform().into(),
            interface: cfg.interface.clone(),
            intercept_ports: cfg.intercept_ports.clone(),
            drop_quic: cfg.drop_quic,
            ip_forward: cfg.ip_forward,
            privilege,
            privilege_ok: ok,
            nft_present: nft.is_some(),
            nft_path: nft.map(|p| p.display().to_string()).unwrap_or_default(),
            transparent_addr: if st.port > 0 { format!("[::]:{}", st.port) } else { String::new() },
            transparent_port: st.port,
            sysctls_changed: st.sysctl.as_ref().map(|s| s.changed()).unwrap_or_default(),
            last_error: st.last_error.clone(),
        };
        *self.gw_snapshot.lock() = serde_json::to_value(s).unwrap_or_default();
    }

    pub fn gateway_status(&self) -> Value {
        self.gw_snapshot.lock().clone()
    }

    /// Undo everything (always awaited on shutdown).
    pub async fn shutdown(&self) {
        Self::stop_tun(&mut *self.tun.lock().await);
        self.stop_gateway(&mut *self.gw.lock().await).await;
    }
}

/// Best-effort removal of anything a previous run left behind.
pub fn cleanup_host(device: &str) {
    if cfg!(target_os = "linux") {
        routes::teardown(device, true);
        gateway::cleanup();
    }
}

pub fn validate_tun_config(cfg: &TunConfig) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.device_name.trim().is_empty() {
        return Err("tun2socks device_name is required".into());
    }
    if cfg.tun_address.parse::<IpAddr>().is_err() {
        return Err("tun2socks tun_address must be an IP address".into());
    }
    if cfg.tun_gateway.parse::<IpAddr>().is_err() {
        return Err("tun2socks tun_gateway must be an IP address".into());
    }
    if cfg.tun_netmask.parse::<IpAddr>().is_err() {
        return Err("tun2socks tun_netmask must be a dotted netmask".into());
    }
    for d in &cfg.dns_servers {
        if d.parse::<IpAddr>().is_err() {
            return Err(format!("tun2socks dns_servers contains invalid IP {d:?}"));
        }
    }
    for c in &cfg.bypass_cidrs {
        if c.parse::<ipnet::IpNet>().is_err() {
            return Err(format!("tun2socks bypass_cidrs contains invalid CIDR {c:?}"));
        }
    }
    Ok(())
}

pub fn validate_gateway_config(cfg: &GatewayConfig, mgmt_port: u16) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.intercept_ports.is_empty() {
        return Err("gateway intercept_ports must list at least one port".into());
    }
    for p in &cfg.intercept_ports {
        if *p == 0 {
            return Err(format!("gateway intercept_ports contains invalid port {p}"));
        }
        // Redirecting the management port would lock the operator out.
        if *p == mgmt_port {
            return Err(format!("gateway intercept_ports must not include the management port {p}"));
        }
    }
    for (name, list) in
        [("client_cidrs", &cfg.client_cidrs), ("bypass_cidrs", &cfg.bypass_cidrs), ("exempt_clients", &cfg.exempt_clients)]
    {
        for c in list {
            if c.parse::<ipnet::IpNet>().is_err() && c.parse::<IpAddr>().is_err() {
                return Err(format!("gateway {name} contains invalid CIDR {c:?}"));
            }
        }
    }
    if cfg.masquerade && cfg.wan_interface.is_empty() {
        return Err("gateway masquerade needs wan_interface set".into());
    }
    Ok(())
}
