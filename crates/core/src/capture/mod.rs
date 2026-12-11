//! Traffic capture: in-process TUN for this host; transparent host capture
//! without TUN (PBR/TPROXY, NFQUEUE steering or an eBPF connect hook on
//! Linux, WinDivert on Windows); and a gateway for LAN clients (nftables
//! REDIRECT, PBR/TPROXY, NFQUEUE steering or TC eBPF). All follow settings
//! live: the manager tears down and re-applies when their configuration
//! changes, always through one teardown path per subsystem.

pub mod divert;
pub mod divert_nat;
pub mod ebpf;
pub mod gateway;
pub mod nfqueue;
pub mod nft;
pub mod pbr;
pub mod privilege;
pub mod routes;
pub mod tun;
pub mod wfp;
pub mod winroute;

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::models::{
    BACKEND_EBPF, BACKEND_NFQUEUE, BACKEND_NFTABLES, BACKEND_PBR, BACKEND_WINDIVERT, GATEWAY_BACKENDS, GatewayConfig,
    GlobalSettings, HOST_BACKENDS, HostCaptureConfig, TunConfig, host_backends_for,
};
use crate::proxy::Engine;
use crate::proxy::listeners::ListenerSet;

fn platform() -> &'static str {
    std::env::consts::OS
}

/// Windows-only state that is released by dropping it (routes, WFP filters).
#[derive(Default)]
struct WinGuards {
    #[cfg(windows)]
    routes: Option<winroute::RouteGuard>,
    #[cfg(windows)]
    wfp: Option<wfp::Guard>,
}

impl WinGuards {
    fn release(&mut self) {
        // Filters first: they block what leaves outside the TUN, and the
        // TUN routes are about to go.
        #[cfg(windows)]
        {
            self.wfp = None;
            self.routes = None;
        }
    }

    fn wfp_filters(&self) -> usize {
        #[cfg(windows)]
        {
            self.wfp.as_ref().map(|g| g.filters).unwrap_or(0)
        }
        #[cfg(not(windows))]
        0
    }
}

#[derive(Default)]
struct TunState {
    cfg: Option<TunConfig>,
    device: String,
    task: Option<tokio::task::JoinHandle<()>>,
    routes: bool,
    win: WinGuards,
    last_error: String,
}

/// What a running backend holds; dropping it releases the userspace half
/// (queue thread, BPF links). Kernel state is removed by the teardown path.
#[derive(Default)]
enum Backend {
    #[default]
    None,
    Nft,
    Pbr,
    #[cfg(target_os = "linux")]
    Nfqueue(nfqueue::Steering),
    EbpfGateway(#[allow(dead_code)] ebpf::GatewayHook),
    EbpfHost(#[allow(dead_code)] Arc<ebpf::HostHook>),
    Divert(divert::Steering),
}

impl Backend {
    fn uses_pbr_routes(&self) -> bool {
        matches!(self, Backend::Pbr | Backend::EbpfGateway(_))
    }

    /// Reads the backend's live counters, if it has any.
    fn counters(&self) -> Option<LiveCounters> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Nfqueue(s) => {
                let c = s.counters.clone();
                Some(Arc::new(move || c.json()))
            }
            Backend::Divert(s) => Some(s.counters()),
            _ => None,
        }
    }
}

#[derive(Default)]
struct GatewayState {
    cfg: Option<(GatewayConfig, u16)>,
    active: bool,
    port: u16,
    backend: Backend,
    sysctl: Option<gateway::SysctlSaver>,
    last_error: String,
    listener_entry: String,
}

#[derive(Default)]
struct HostState {
    cfg: Option<HostCaptureConfig>,
    active: bool,
    port: u16,
    backend: Backend,
    win: WinGuards,
    last_error: String,
    listener_entry: String,
}

/// Owns TUN, host and gateway capture for one engine.
pub struct CaptureManager {
    engine: Arc<Engine>,
    listeners: Arc<ListenerSet>,
    tun: Mutex<TunState>,
    gw: Mutex<GatewayState>,
    host: Mutex<HostState>,
    /// Whether the policy-routing rule/table of the PBR backend is installed
    /// (shared by gateway PBR/eBPF and host PBR).
    pbr_routes: parking_lot::Mutex<bool>,
    tun_snapshot: parking_lot::Mutex<Value>,
    gw_snapshot: parking_lot::Mutex<(Value, Option<LiveCounters>)>,
    host_snapshot: parking_lot::Mutex<(Value, Option<LiveCounters>)>,
}

type LiveCounters = Arc<dyn Fn() -> Value + Send + Sync>;

/// A status snapshot with the backend's counters read now.
fn with_counters(snap: &(Value, Option<LiveCounters>)) -> Value {
    let mut v = snap.0.clone();
    if let Some(f) = &snap.1
        && v.is_object()
    {
        v["counters"] = f();
    }
    v
}

/// The transparent listener each backend needs (the `#owner` suffix keeps
/// host and gateway listeners apart).
fn listener_entry(backend: &str, host: bool) -> String {
    let mode = match (backend, host) {
        (BACKEND_PBR, _) | (BACKEND_EBPF, false) => "tproxy",
        (BACKEND_EBPF, true) => "bpfredir",
        (BACKEND_WINDIVERT, _) => "divert",
        _ => "transparent",
    };
    format!("{mode}@[::]:0#{}", if host { "host" } else { "gateway" })
}

fn nft_missing() -> String {
    "the nftables CLI (nft) is not installed; on Debian/Ubuntu: apt install nftables".into()
}

impl CaptureManager {
    pub fn new(engine: Arc<Engine>, listeners: Arc<ListenerSet>) -> Arc<CaptureManager> {
        Arc::new(CaptureManager {
            engine,
            listeners,
            tun: Mutex::new(TunState::default()),
            gw: Mutex::new(GatewayState::default()),
            host: Mutex::new(HostState::default()),
            pbr_routes: parking_lot::Mutex::new(false),
            tun_snapshot: parking_lot::Mutex::new(Value::Null),
            gw_snapshot: parking_lot::Mutex::new((Value::Null, None)),
            host_snapshot: parking_lot::Mutex::new((Value::Null, None)),
        })
    }

    /// Bring capture in line with `s` (no-op when nothing relevant changed).
    pub async fn apply(&self, s: &GlobalSettings) {
        self.apply_tun(&s.tun2socks).await;
        self.apply_host(&s.host_capture).await;
        self.apply_gateway(&s.gateway, s.mgmt_port).await;
        self.sync_shared().await;
    }

    /// Egress mark and PBR routes are shared: keep them while anyone needs
    /// them. (Starting a user installs them first, so nothing loops.)
    async fn sync_shared(&self) {
        let tun = self.tun.lock().await.routes;
        let host = self.host.lock().await;
        let gw = self.gw.lock().await;
        let mark = tun || host.active;
        crate::proxy::upstream::set_egress_mark(if mark { routes::MARK } else { 0 });
        let need = host.backend.uses_pbr_routes() || gw.backend.uses_pbr_routes();
        let mut have = self.pbr_routes.lock();
        if !need && *have {
            pbr::teardown_routes();
            *have = false;
        }
    }

    fn ensure_pbr_routes(&self) -> Result<(), String> {
        let mut have = self.pbr_routes.lock();
        if !*have {
            pbr::setup_routes()?;
            *have = true;
        }
        Ok(())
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
        // Pre-clean: `ip rule add` is additive, and a crashed run may have
        // left rules selecting a dead device (or, on Windows, bypass routes).
        cleanup_tun(&cfg.device_name);
        let (dev, task) = tun::start(self.engine.clone(), &settings)?;
        st.device = dev.clone();
        st.task = Some(task);
        #[cfg(windows)]
        {
            if cfg.auto_routes {
                st.win.routes = Some(winroute::RouteGuard::start(&dev, cfg)?);
                st.routes = true;
            } else {
                tracing::warn!("tun: auto_routes is off; add routes to {dev} yourself");
            }
            if cfg.leak_guard {
                st.win.wfp = Some(wfp::Guard::start(&wfp::plan(false, Some(&dev)))?);
            }
            tracing::info!("tun: capturing on {dev}");
            return Ok(());
        }
        #[allow(unreachable_code)]
        if cfg.auto_routes {
            if !cfg!(target_os = "linux") {
                tracing::warn!("tun: automatic routes are not managed on {}; add routes for {dev} manually", platform());
                return Ok(());
            }
            // Mark our own sockets first so they never loop into the TUN.
            crate::proxy::upstream::set_egress_mark(routes::MARK);
            st.routes = true;
            for c in routes::setup_commands(&dev, &cfg.bypass_cidrs, cfg.ipv6) {
                match routes::run(&c) {
                    Ok(()) => {}
                    // IPv6 may be disabled on this host: capture IPv4 anyway.
                    Err(e) if c.get(1).is_some_and(|f| f == "-6") => tracing::warn!("tun: IPv6 capture unavailable: {e}"),
                    Err(e) => return Err(e),
                }
            }
        }
        tracing::info!("tun: capturing on {dev}");
        Ok(())
    }

    /// The egress mark is reset by [`Self::sync_shared`], not here: host
    /// capture may still need it.
    fn stop_tun(st: &mut TunState) {
        st.win.release();
        if let Some(t) = st.task.take() {
            t.abort();
        }
        if (st.routes || !st.device.is_empty()) && cfg!(target_os = "linux") {
            routes::teardown(&st.device, true);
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
            "leak_guard": cfg.leak_guard, "wfp_filters": st.win.wfp_filters(),
        });
    }

    pub fn tun_status(&self) -> Value {
        self.tun_snapshot.lock().clone()
    }

    /// Bind (or reuse) the internal transparent listener `entry`.
    async fn bind_listener(&self, entry: &str) -> Result<u16, String> {
        if let Some(e) = self.listeners.reconcile_internal(entry).await {
            return Err(e);
        }
        self.listeners.port_of(entry).ok_or_else(|| "transparent listener missing".to_string())
    }

    // ------------------------------------------------------------ host

    async fn apply_host(&self, cfg: &HostCaptureConfig) {
        let mut st = self.host.lock().await;
        let want = cfg.enabled.then(|| cfg.clone());
        if st.cfg == want && (st.active || want.is_none()) {
            self.snapshot_host(&st, cfg);
            return;
        }
        self.stop_host(&mut st);
        st.cfg = want.clone();
        st.last_error.clear();
        if let Some(cfg) = want
            && let Err(e) = self.start_host(&mut st, &cfg).await
        {
            tracing::warn!("host capture: not started: {e}");
            st.last_error = e;
            self.stop_host(&mut st);
        }
        self.snapshot_host(&st, cfg);
    }

    async fn start_host(&self, st: &mut HostState, cfg: &HostCaptureConfig) -> Result<(), String> {
        validate_host_config(cfg)?;
        let backend = cfg.backend.as_str();
        let here = host_backends_for(platform());
        if here.is_empty() {
            return Err(format!("host capture is not available on {}", platform()));
        }
        if !here.contains(&backend) {
            return Err(format!("host_capture backend {backend:?} does not run on {}; use {}", platform(), here.join(" or ")));
        }
        let (ok, detail) = if backend == BACKEND_EBPF { privilege::has_bpf() } else { privilege::has_net_admin() };
        if !ok {
            return Err(format!("host capture ({backend}) needs elevated privileges ({detail})"));
        }
        match backend {
            BACKEND_EBPF => {
                if let Some(why) = ebpf::unsupported_reason() {
                    return Err(why);
                }
            }
            BACKEND_WINDIVERT => {
                if let Some(why) = divert::unsupported_reason() {
                    return Err(why);
                }
                if !cfg.exempt_uids.is_empty() {
                    tracing::warn!("host capture: exempt_uids is not supported by the windivert backend; ignored");
                }
            }
            _ if gateway::nft_path().is_none() => return Err(nft_missing()),
            _ => {}
        }
        let entry = listener_entry(backend, true);
        st.listener_entry = entry.clone();
        let port = self.bind_listener(&entry).await?;
        st.port = port;
        // The engine's own sockets must be exempt before anything captures.
        crate::proxy::upstream::set_egress_mark(routes::MARK);
        st.active = true;
        match backend {
            BACKEND_PBR => {
                st.backend = Backend::Pbr;
                self.ensure_pbr_routes()?;
                gateway::run_nft(Some(&pbr::host_ruleset(cfg, port, routes::MARK)), &["-f", "-"])?;
            }
            BACKEND_NFQUEUE => {
                #[cfg(target_os = "linux")]
                {
                    let q = &cfg.nfqueue;
                    st.backend = Backend::Nfqueue(nfqueue::Steering::start(self.engine.clone(), q.queue_num, q.fail_open)?);
                }
                gateway::run_nft(Some(&nfqueue::host_ruleset(cfg, port, routes::MARK)), &["-f", "-"])?;
            }
            BACKEND_EBPF => {
                let hook = Arc::new(ebpf::HostHook::start(cfg, port, routes::MARK)?);
                #[cfg(target_os = "linux")]
                {
                    let h2 = hook.clone();
                    crate::proxy::transparent::set_peer_lookup(Some(Arc::new(move |peer| h2.take_original(peer))));
                }
                st.backend = Backend::EbpfHost(hook);
            }
            BACKEND_WINDIVERT => {
                // Our own upstream connections must be told apart from the
                // host's before the first packet is diverted.
                crate::proxy::upstream::track_own_ports(true);
                // Before the first reflected SYN: Windows Firewall would
                // refuse it at the listener.
                #[cfg(windows)]
                {
                    let mut rules = wfp::accept_listener(port);
                    rules.extend(wfp::plan(cfg.drop_quic, None));
                    st.win.wfp = Some(wfp::Guard::start(&rules)?);
                }
                let steering = divert::Steering::start(cfg, port)?;
                crate::proxy::transparent::set_peer_lookup(Some(steering.lookup()));
                st.backend = Backend::Divert(steering);
            }
            other => return Err(format!("host_capture backend {other:?} is not supported")),
        }
        tracing::info!("host capture: active ({backend}, transparent port {port}, ports {:?})", cfg.intercept_ports);
        Ok(())
    }

    /// The single host teardown path (every step is safe when not applied).
    fn stop_host(&self, st: &mut HostState) {
        if st.active {
            if cfg!(target_os = "linux") {
                pbr::cleanup_table(pbr::TABLE_HOST);
                let _ = gateway::run_nft(None, &["delete", "table", "inet", nfqueue::TABLE_HOST]);
            }
            if matches!(st.backend, Backend::EbpfHost(_) | Backend::Divert(_)) {
                crate::proxy::transparent::set_peer_lookup(None);
            }
        }
        st.win.release();
        // Rules are gone: now stop the queue thread / detach programs (the
        // WinDivert handle closes here: traffic goes direct again).
        st.backend = Backend::None;
        crate::proxy::upstream::track_own_ports(false);
        if !st.listener_entry.is_empty() {
            self.listeners.remove_internal(&st.listener_entry);
            st.listener_entry.clear();
        }
        st.active = false;
        st.port = 0;
    }

    fn snapshot_host(&self, st: &HostState, cfg: &HostCaptureConfig) {
        let (ok, privilege) = if cfg.backend == BACKEND_EBPF { privilege::has_bpf() } else { privilege::has_net_admin() };
        let backend_supported = match cfg.backend.as_str() {
            BACKEND_EBPF => ebpf::unsupported_reason().is_none(),
            BACKEND_WINDIVERT => divert::unsupported_reason().is_none(),
            b => HOST_BACKENDS.contains(&b) && host_backends_for(platform()).contains(&b),
        };
        let v = json!({
            "configured": true, "enabled": cfg.enabled, "active": st.active, "running": st.active,
            "supported": !host_backends_for(platform()).is_empty(), "platform": platform(),
            "backends": host_backends_for(platform()),
            "backend": cfg.backend, "backend_supported": backend_supported, "ebpf_compiled_in": ebpf::COMPILED_IN,
            "windivert_compiled_in": divert::COMPILED_IN, "wfp_filters": st.win.wfp_filters(),
            "intercept_ports": cfg.intercept_ports, "drop_quic": cfg.drop_quic,
            "queue_num": if cfg.backend == BACKEND_NFQUEUE { cfg.nfqueue.queue_num } else { 0 },
            "transparent_port": st.port, "privilege": privilege, "privilege_ok": ok,
            "counters": Value::Null, "last_error": st.last_error,
        });
        *self.host_snapshot.lock() = (v, st.backend.counters());
    }

    pub fn host_status(&self) -> Value {
        with_counters(&self.host_snapshot.lock())
    }

    // ------------------------------------------------------------ gateway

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
        let backend = cfg.backend.as_str();
        let (ok, detail) = if backend == BACKEND_EBPF { privilege::has_bpf() } else { privilege::has_net_admin() };
        if !ok {
            return Err(format!("gateway mode ({backend}) needs root or capabilities ({detail})"));
        }
        validate_gateway_config(cfg, mgmt_port)?;
        let needs_nft = backend != BACKEND_EBPF || cfg.masquerade;
        if needs_nft && gateway::nft_path().is_none() {
            return Err(nft_missing());
        }
        if backend == BACKEND_EBPF
            && let Some(why) = ebpf::unsupported_reason()
        {
            return Err(why);
        }
        let entry = listener_entry(backend, false);
        st.listener_entry = entry.clone();
        let port = self.bind_listener(&entry).await?;
        st.port = port;
        let mut sysctl = gateway::SysctlSaver::new("/proc/sys");
        let res = gateway::apply_sysctls(&mut sysctl, cfg);
        st.sysctl = Some(sysctl);
        res?;
        st.active = true;
        match backend {
            BACKEND_NFTABLES => {
                st.backend = Backend::Nft;
                gateway::run_nft(Some(&gateway::build_ruleset(cfg, port)), &["-f", "-"])?;
            }
            BACKEND_PBR => {
                st.backend = Backend::Pbr;
                self.ensure_pbr_routes()?;
                gateway::run_nft(Some(&pbr::gateway_ruleset(cfg, port)), &["-f", "-"])?;
            }
            BACKEND_NFQUEUE => {
                #[cfg(target_os = "linux")]
                {
                    let q = &cfg.nfqueue;
                    st.backend = Backend::Nfqueue(nfqueue::Steering::start(self.engine.clone(), q.queue_num, q.fail_open)?);
                }
                gateway::run_nft(Some(&nfqueue::gateway_ruleset(cfg, port)), &["-f", "-"])?;
            }
            BACKEND_EBPF => {
                self.ensure_pbr_routes()?;
                st.backend = Backend::EbpfGateway(ebpf::GatewayHook::start(cfg, port)?);
                if cfg.masquerade {
                    gateway::run_nft(Some(&gateway::masquerade_ruleset(cfg)), &["-f", "-"])?;
                }
            }
            other => return Err(format!("gateway backend {other:?} is not supported")),
        }
        tracing::info!("gateway: active ({backend}, transparent port {port}, ports {:?})", cfg.intercept_ports);
        Ok(())
    }

    /// The single gateway teardown path (every step is safe when not applied).
    async fn stop_gateway(&self, st: &mut GatewayState) {
        if st.active {
            gateway::cleanup();
            pbr::cleanup_table(pbr::TABLE);
            let _ = gateway::run_nft(None, &["delete", "table", "inet", nfqueue::TABLE]);
        }
        st.backend = Backend::None;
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
        let (ok, privilege) = if cfg.backend == BACKEND_EBPF { privilege::has_bpf() } else { privilege::has_net_admin() };
        let nft = gateway::nft_path();
        let backend_supported = match cfg.backend.as_str() {
            BACKEND_EBPF => ebpf::unsupported_reason().is_none(),
            b => GATEWAY_BACKENDS.contains(&b) && cfg!(target_os = "linux"),
        };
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
            backend: cfg.backend.clone(),
            backend_supported,
            queue_num: if cfg.backend == BACKEND_NFQUEUE { cfg.nfqueue.queue_num } else { 0 },
            privilege,
            privilege_ok: ok,
            nft_present: nft.is_some(),
            nft_path: nft.map(|p| p.display().to_string()).unwrap_or_default(),
            transparent_addr: if st.port > 0 { format!("[::]:{}", st.port) } else { String::new() },
            transparent_port: st.port,
            sysctls_changed: st.sysctl.as_ref().map(|s| s.changed()).unwrap_or_default(),
            last_error: st.last_error.clone(),
        };
        let v = serde_json::to_value(s).unwrap_or_default();
        *self.gw_snapshot.lock() = (v, st.backend.counters());
    }

    pub fn gateway_status(&self) -> Value {
        with_counters(&self.gw_snapshot.lock())
    }

    /// Undo everything (always awaited on shutdown).
    pub async fn shutdown(&self) {
        Self::stop_tun(&mut *self.tun.lock().await);
        self.stop_host(&mut *self.host.lock().await);
        self.stop_gateway(&mut *self.gw.lock().await).await;
        self.sync_shared().await;
    }
}

/// Best-effort removal of anything a previous run left behind.
pub fn cleanup_host(device: &str) {
    cleanup_tun(device);
    if cfg!(target_os = "linux") {
        gateway::cleanup();
        cleanup_capture(None);
    }
}

/// Remove TUN routing state a previous run left: Linux rules and table
/// 8888, Windows routes carrying [`winroute::ROUTE_METRIC`]. (WFP filters
/// and WinDivert handles die with the process.)
pub fn cleanup_tun(device: &str) {
    if cfg!(target_os = "linux") {
        routes::teardown(device, true);
    }
    #[cfg(windows)]
    {
        let _ = device;
        winroute::cleanup();
    }
}

/// Remove host-capture and gateway backend state (nftables tables, the PBR
/// rule and table, eBPF programs left on `interface`).
pub fn cleanup_capture(interface: Option<&str>) {
    if !cfg!(target_os = "linux") {
        return;
    }
    for t in [pbr::TABLE, pbr::TABLE_HOST] {
        pbr::cleanup_table(t);
    }
    nfqueue::cleanup();
    pbr::teardown_routes();
    if let Some(i) = interface.filter(|i| !i.is_empty()) {
        ebpf::cleanup(i);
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

fn validate_ports(what: &str, ports: &[u16], mgmt_port: Option<u16>) -> Result<(), String> {
    if ports.is_empty() {
        return Err(format!("{what} intercept_ports must list at least one port"));
    }
    for p in ports {
        if *p == 0 {
            return Err(format!("{what} intercept_ports contains invalid port {p}"));
        }
        // Redirecting the management port would lock the operator out.
        if Some(*p) == mgmt_port {
            return Err(format!("{what} intercept_ports must not include the management port {p}"));
        }
    }
    Ok(())
}

fn validate_cidrs(what: &str, lists: &[(&str, &Vec<String>)]) -> Result<(), String> {
    for (name, list) in lists {
        for c in *list {
            if c.parse::<ipnet::IpNet>().is_err() && c.parse::<IpAddr>().is_err() {
                return Err(format!("{what} {name} contains invalid CIDR {c:?}"));
            }
        }
    }
    Ok(())
}

pub fn validate_gateway_config(cfg: &GatewayConfig, mgmt_port: u16) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    if !GATEWAY_BACKENDS.contains(&cfg.backend.as_str()) {
        return Err(format!("gateway backend must be one of {}; got {:?}", GATEWAY_BACKENDS.join(", "), cfg.backend));
    }
    validate_ports("gateway", &cfg.intercept_ports, Some(mgmt_port))?;
    validate_cidrs(
        "gateway",
        &[("client_cidrs", &cfg.client_cidrs), ("bypass_cidrs", &cfg.bypass_cidrs), ("exempt_clients", &cfg.exempt_clients)],
    )?;
    if cfg.masquerade && cfg.wan_interface.is_empty() {
        return Err("gateway masquerade needs wan_interface set".into());
    }
    if cfg.backend == BACKEND_EBPF && cfg.interface.is_empty() {
        return Err("gateway backend ebpf needs interface (the LAN-facing interface the TC program attaches to)".into());
    }
    Ok(())
}

pub fn validate_host_config(cfg: &HostCaptureConfig) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    if !HOST_BACKENDS.contains(&cfg.backend.as_str()) {
        return Err(format!("host_capture backend must be one of {}; got {:?}", HOST_BACKENDS.join(", "), cfg.backend));
    }
    validate_ports("host_capture", &cfg.intercept_ports, None)?;
    validate_cidrs("host_capture", &[("bypass_cidrs", &cfg.bypass_cidrs)])
}

/// Checks that need the whole settings object.
pub fn validate_capture(s: &GlobalSettings) -> Result<(), String> {
    validate_host_config(&s.host_capture)?;
    if s.host_capture.enabled && s.tun2socks.enabled {
        return Err("host_capture and tun2socks both capture this host's traffic: enable only one".into());
    }
    let (h, g) = (&s.host_capture, &s.gateway);
    if h.enabled
        && g.enabled
        && h.backend == BACKEND_NFQUEUE
        && g.backend == BACKEND_NFQUEUE
        && h.nfqueue.queue_num == g.nfqueue.queue_num
    {
        return Err(format!("host_capture and gateway use the same nfqueue queue_num {}", h.nfqueue.queue_num));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        let mut s = GlobalSettings::default();
        assert!(validate_capture(&s).is_ok());
        s.host_capture.enabled = true;
        s.host_capture.backend = "tun".into();
        assert!(validate_capture(&s).unwrap_err().contains("backend must be one of"));
        s.host_capture.backend = BACKEND_NFQUEUE.into();
        s.tun2socks.enabled = true;
        assert!(validate_capture(&s).unwrap_err().contains("enable only one"));
        s.tun2socks.enabled = false;
        s.gateway.enabled = true;
        s.gateway.backend = BACKEND_NFQUEUE.into();
        s.gateway.nfqueue.queue_num = s.host_capture.nfqueue.queue_num;
        assert!(validate_capture(&s).unwrap_err().contains("same nfqueue"));
        let gw = GatewayConfig { enabled: true, backend: BACKEND_EBPF.into(), ..Default::default() };
        assert!(validate_gateway_config(&gw, 8000).unwrap_err().contains("needs interface"));
        let gw = GatewayConfig { enabled: true, backend: "iptables".into(), ..Default::default() };
        assert!(validate_gateway_config(&gw, 8000).is_err());
        let h = HostCaptureConfig { enabled: true, bypass_cidrs: vec!["nope".into()], ..Default::default() };
        assert!(validate_host_config(&h).is_err());
    }

    #[test]
    fn listener_per_backend() {
        assert_eq!(listener_entry(BACKEND_NFTABLES, false), "transparent@[::]:0#gateway");
        assert_eq!(listener_entry(BACKEND_NFQUEUE, true), "transparent@[::]:0#host");
        assert_eq!(listener_entry(BACKEND_PBR, true), "tproxy@[::]:0#host");
        assert_eq!(listener_entry(BACKEND_EBPF, false), "tproxy@[::]:0#gateway");
        assert_eq!(listener_entry(BACKEND_EBPF, true), "bpfredir@[::]:0#host");
        assert_eq!(listener_entry(BACKEND_WINDIVERT, true), "divert@[::]:0#host");
        use crate::proxy::transparent::OrigDstSource;
        assert_eq!(OrigDstSource::for_mode("divert"), Some(OrigDstSource::PeerLookup));
    }
}
