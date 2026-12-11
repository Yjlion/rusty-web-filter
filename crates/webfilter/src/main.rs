//! `webfilter`: a parental-control filtering proxy with a web management UI,
//! in one self-contained binary.

mod tray;
#[cfg(windows)]
mod winsvc;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use webfilter_core::app::{Instance, Roles};

#[derive(Parser)]
#[command(name = "webfilter", version, about = "Policy-based, TLS-intercepting web filter with a browser management UI")]
struct Cli {
    #[command(flatten)]
    cfg: ConfigArgs,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct ConfigArgs {
    /// Path to settings.json (accepted before or after the command).
    #[arg(long, global = true, default_value = "config/settings.json", env = "WEBFILTER_SETTINGS")]
    settings: PathBuf,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the proxy engine and the management server in one process.
    Run,
    /// Run only the filtering proxy engine.
    Proxy,
    /// Run only the management server (API + web UI).
    Mgmt,
    /// System-tray controller (self-hosts the server if none is running).
    Tray,
    /// URL-category domain lists.
    Categories {
        #[command(subcommand)]
        cmd: CategoriesCmd,
    },
    /// Ad/tracker filter lists.
    Adblock {
        #[command(subcommand)]
        cmd: AdblockCmd,
    },
    /// MAC-vendor (OUI) table override.
    Oui {
        #[command(subcommand)]
        cmd: OuiCmd,
    },
    /// TUN capture of this host's traffic.
    #[command(alias = "tun2socks")]
    Tun {
        #[command(subcommand)]
        cmd: CaptureCmd,
    },
    /// Gateway (router) mode for LAN clients (Linux).
    Gateway {
        #[command(subcommand)]
        cmd: CaptureCmd,
    },
    /// Transparent capture of this host's traffic without TUN (Linux).
    HostCapture {
        #[command(subcommand)]
        cmd: CaptureCmd,
    },
    /// Configuration utilities.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Windows service management.
    #[cfg(windows)]
    Service {
        #[command(subcommand)]
        cmd: winsvc::ServiceCmd,
    },
    /// Print the version.
    Version,
}

// `categories`, `adblock` and `oui` share one shape:
//   list | update [NAME...] | delete NAME...

#[derive(Subcommand)]
enum CategoriesCmd {
    /// Show known and installed categories.
    #[command(alias = "status")]
    List,
    /// Download or refresh lists (default: installed ones and those policies use; on first use, all known).
    Update {
        /// Categories to fetch.
        names: Vec<String>,
        /// Deprecated: comma-separated names (use positional names).
        #[arg(long, hide = true, value_delimiter = ',')]
        keep: Vec<String>,
        /// Base URL serving `<name>/domains.txt` (default: the source recorded at the last download).
        #[arg(long)]
        url: Option<String>,
    },
    /// Remove downloaded categories.
    Delete {
        #[arg(required = true)]
        names: Vec<String>,
    },
}

#[derive(Subcommand)]
enum AdblockCmd {
    /// Show available and downloaded lists.
    #[command(alias = "status")]
    List,
    /// Download or refresh lists (default: those policies use, else the downloaded ones).
    Update {
        /// Lists to fetch.
        names: Vec<String>,
    },
    /// Remove downloaded lists.
    Delete {
        #[arg(required = true)]
        names: Vec<String>,
    },
}

#[derive(Subcommand)]
enum OuiCmd {
    /// Show the override table and the built-in one.
    #[command(alias = "status")]
    List,
    /// Download Wireshark's manuf table as the override.
    Update {
        /// Source URL (default: Wireshark's automated `manuf`).
        #[arg(long)]
        url: Option<String>,
    },
    /// Remove the override (use the built-in table).
    Delete,
}

#[derive(Subcommand)]
enum CaptureCmd {
    /// Show capture status.
    Status,
    /// Remove routes/rules/tables a previous run left behind.
    Cleanup,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate settings.json and every policy file.
    Validate,
}

fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("WEBFILTER_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).with_target(false).try_init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

/// Run until a shutdown signal (or `stop` resolves), then clean up.
pub async fn serve(settings: &Path, roles: Roles, stop: impl std::future::Future<Output = ()>) -> Result<()> {
    let inst = Instance::start(settings, roles).await?;
    tokio::select! {
        _ = shutdown_signal() => {}
        _ = stop => {}
    }
    tracing::info!("shutting down");
    inst.shutdown().await;
    Ok(())
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime")
}

fn main() -> Result<()> {
    init_logging();
    let _ = webfilter_core::certs::crypto_provider();
    let cli = Cli::parse();
    let settings = cli.cfg.settings;
    match cli.cmd {
        Cmd::Run => {
            #[cfg(windows)]
            if let Some(r) = winsvc::run_if_service(&settings) {
                return r;
            }
            runtime().block_on(serve(&settings, Roles { proxy: true, mgmt: true }, std::future::pending()))
        }
        Cmd::Proxy => runtime().block_on(serve(&settings, Roles { proxy: true, mgmt: false }, std::future::pending())),
        Cmd::Mgmt => runtime().block_on(serve(&settings, Roles { proxy: false, mgmt: true }, std::future::pending())),
        Cmd::Tray => tray::run(&settings),
        Cmd::Categories { cmd } => runtime().block_on(categories(&settings, cmd)),
        Cmd::Adblock { cmd } => runtime().block_on(adblock(&settings, cmd)),
        Cmd::Oui { cmd } => runtime().block_on(oui(&settings, cmd)),
        Cmd::Tun { cmd } => capture_cmd(&settings, cmd, Capture::Tun),
        Cmd::Gateway { cmd } => capture_cmd(&settings, cmd, Capture::Gateway),
        Cmd::HostCapture { cmd } => capture_cmd(&settings, cmd, Capture::Host),
        Cmd::Config { cmd: ConfigCmd::Validate } => validate(&settings),
        #[cfg(windows)]
        Cmd::Service { cmd } => winsvc::command(cmd, &settings),
        Cmd::Version => {
            println!("webfilter {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

fn load(settings: &Path) -> Result<webfilter_core::models::GlobalSettings> {
    webfilter_core::config::load_settings(settings)
}

/// One row of `list` output, the same for every list kind.
struct Row {
    name: String,
    installed: bool,
    count: i64,
    unit: &'static str,
    updated: String,
    note: String,
}

fn print_rows(rows: &[Row]) {
    let w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).max(4);
    println!("{:<w$}  {:<13}  {:>9}  {:<7}  UPDATED", "NAME", "STATE", "COUNT", "");
    for r in rows {
        let state = if r.installed { "installed" } else { "not installed" };
        let count = if r.installed { r.count.to_string() } else { "-".into() };
        let unit = if r.installed { r.unit } else { "" };
        let updated = if r.updated.is_empty() { "-" } else { &r.updated };
        let note = if r.note.is_empty() { String::new() } else { format!("  {}", r.note) };
        println!("{:<w$}  {state:<13}  {count:>9}  {unit:<7}  {updated}{note}", r.name);
    }
}

/// Run `f` for each name, printing one line per result; fails if any did.
async fn for_each<T, F, Fut>(what: &str, names: Vec<String>, mut f: F) -> Result<()>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
    T: std::fmt::Display,
{
    if names.is_empty() {
        println!("nothing to do");
        return Ok(());
    }
    let mut failed = 0;
    for n in names {
        match f(n.clone()).await {
            Ok(m) => println!("{n:<18} {m}"),
            Err(e) => {
                failed += 1;
                eprintln!("{n:<18} error: {e}");
            }
        }
    }
    if failed > 0 {
        bail!("{failed} {what} failed");
    }
    Ok(())
}

fn policies(s: &webfilter_core::models::GlobalSettings) -> Vec<webfilter_core::models::Policy> {
    webfilter_core::config::PolicyStore::new(&s.policies_dir).list().unwrap_or_default()
}

async fn categories(settings: &Path, cmd: CategoriesCmd) -> Result<()> {
    let s = load(settings)?;
    let store = webfilter_core::categories::CategoryStore::new(&s.categories_dir);
    match cmd {
        CategoriesCmd::List => {
            let rows: Vec<Row> = store
                .status()
                .into_iter()
                .map(|c| Row {
                    note: if c.known { String::new() } else { "(local)".into() },
                    name: c.name,
                    installed: c.installed,
                    count: c.count,
                    unit: "domains",
                    updated: c.updated,
                })
                .collect();
            print_rows(&rows);
            let src = store.source();
            println!(
                "\nsource: {}",
                if src.is_empty() { webfilter_core::categories::DEFAULT_LIST_BASE_URL.to_string() } else { src }
            );
            Ok(())
        }
        CategoriesCmd::Update { mut names, keep, url } => {
            names.extend(keep.into_iter().map(|k| k.trim().to_string()).filter(|k| !k.is_empty()));
            if names.is_empty() {
                names = store.default_update_names(&webfilter_core::state::categories_referenced(&policies(&s)));
            }
            let store = &store;
            let url = url.as_deref();
            for_each(
                "categories",
                names,
                |n| async move { store.download(&n, url).await.map(|m| format!("{:>9} domains", m.count)) },
            )
            .await
        }
        CategoriesCmd::Delete { names } => {
            for_each("categories", names, |n| {
                let r = store.delete(&n).map(|()| "deleted");
                async move { r }
            })
            .await
        }
    }
}

async fn adblock(settings: &Path, cmd: AdblockCmd) -> Result<()> {
    let s = load(settings)?;
    let store = webfilter_core::adblock::AdblockStore::new(&s.adblock);
    match cmd {
        AdblockCmd::List => {
            let in_use = webfilter_core::state::adblock_lists_referenced(&policies(&s));
            let rows: Vec<Row> = store
                .status()
                .into_iter()
                .map(|m| Row {
                    note: [
                        if in_use.contains(&m.source.name) { "used by a policy".to_string() } else { String::new() },
                        if m.error.is_empty() { String::new() } else { format!("last update failed: {}", m.error) },
                    ]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("; "),
                    name: m.source.name,
                    installed: m.installed,
                    count: m.rules,
                    unit: "rules",
                    updated: m.updated,
                })
                .collect();
            print_rows(&rows);
            Ok(())
        }
        AdblockCmd::Update { mut names } => {
            if names.is_empty() {
                names = webfilter_core::state::adblock_lists_referenced(&policies(&s));
            }
            if names.is_empty() {
                names = store.status().into_iter().filter(|m| m.installed).map(|m| m.source.name).collect();
            }
            let store = &store;
            for_each("lists", names, |n| async move { store.download(&n).await.map(|m| format!("{:>9} rules", m.rules)) }).await
        }
        AdblockCmd::Delete { names } => {
            for_each("lists", names, |n| {
                let r = store.delete(&n).map(|()| "deleted");
                async move { r }
            })
            .await
        }
    }
}

async fn oui(settings: &Path, cmd: OuiCmd) -> Result<()> {
    use webfilter_core::neighbors;
    let s = load(settings)?;
    let path = neighbors::oui_path(&s.oui_path);
    match cmd {
        OuiCmd::List => {
            let st = neighbors::oui_status(&path);
            print_rows(&[
                Row {
                    name: "override".into(),
                    installed: st.installed,
                    count: st.vendors as i64,
                    unit: "vendors",
                    updated: st.updated,
                    note: path.display().to_string(),
                },
                Row {
                    name: "built-in".into(),
                    installed: true,
                    count: st.builtin_vendors as i64,
                    unit: "vendors",
                    updated: String::new(),
                    note: if st.installed { "fallback".into() } else { "in use".into() },
                },
            ]);
            Ok(())
        }
        OuiCmd::Update { url } => {
            let st = neighbors::download_oui(&path, url.as_deref()).await.map_err(anyhow::Error::msg)?;
            println!("{:<18} {:>9} vendors  {}", "override", st.vendors, st.path.display());
            Ok(())
        }
        OuiCmd::Delete => {
            neighbors::delete_oui(&path).map_err(anyhow::Error::msg)?;
            println!("{:<18} deleted (using the built-in table)", "override");
            Ok(())
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Capture {
    Tun,
    Gateway,
    Host,
}

fn capture_cmd(settings: &Path, cmd: CaptureCmd, which: Capture) -> Result<()> {
    use webfilter_core::capture::{divert, ebpf, gateway, nfqueue, pbr, privilege, routes};
    use webfilter_core::models::{BACKEND_EBPF, BACKEND_NFQUEUE, BACKEND_PBR};
    let s = load(settings)?;
    match cmd {
        CaptureCmd::Status => {
            let (na_ok, detail) = privilege::has_net_admin();
            let label = |b: bool| if b { "ok" } else { "insufficient" };
            let nft = || gateway::nft_path().map(|p| p.display().to_string()).unwrap_or_else(|| "not installed".into());
            let ebpf_line = || ebpf::unsupported_reason().unwrap_or_else(|| "available".into());
            // Rulesets are shown with placeholder port 15001.
            match which {
                Capture::Tun => {
                    println!(
                        "enabled:   {}\ndevice:    {}\nroutes:    {}\nprivilege: {detail} ({})\nengine:    built-in (no external tun2socks needed)",
                        s.tun2socks.enabled,
                        s.tun2socks.device_name,
                        s.tun2socks.auto_routes,
                        label(na_ok)
                    );
                    if cfg!(windows) {
                        let iface = if s.tun2socks.interface_name.is_empty() { "automatic" } else { &s.tun2socks.interface_name };
                        println!("interface: {iface}\nleak guard: {}", s.tun2socks.leak_guard);
                    }
                }
                Capture::Gateway => {
                    let g = &s.gateway;
                    println!(
                        "enabled:   {}\nbackend:   {}\ninterface: {}\nports:     {:?}\nnft:       {}\nebpf:      {}\nprivilege: {detail} ({})",
                        g.enabled,
                        g.backend,
                        g.interface,
                        g.intercept_ports,
                        nft(),
                        ebpf_line(),
                        label(na_ok)
                    );
                    let rules = match g.backend.as_str() {
                        BACKEND_PBR => Some(pbr::gateway_ruleset(g, 15001)),
                        BACKEND_NFQUEUE => Some(nfqueue::gateway_ruleset(g, 15001)),
                        BACKEND_EBPF => g.masquerade.then(|| gateway::masquerade_ruleset(g)),
                        _ => Some(gateway::build_ruleset(g, 15001)),
                    };
                    if let Some(r) = rules {
                        println!("\nruleset that would be installed (transparent port shown as 15001):\n{r}");
                    }
                }
                Capture::Host if cfg!(windows) => {
                    let h = &s.host_capture;
                    println!(
                        "enabled:   {}\nbackend:   {}\nports:     {:?}\nwindivert: {}\nprivilege: {detail} ({})",
                        h.enabled,
                        h.backend,
                        h.intercept_ports,
                        divert::unsupported_reason().unwrap_or_else(|| "available".into()),
                        label(na_ok)
                    );
                    let bypass: Vec<_> = h.bypass_cidrs.iter().filter_map(|c| c.parse().ok()).collect();
                    println!(
                        "\nWinDivert filter (transparent port shown as 15001):\n{}",
                        webfilter_core::capture::divert_nat::filter_string(&h.intercept_ports, 15001, &bypass)
                    );
                }
                Capture::Host => {
                    let h = &s.host_capture;
                    let (bok, bdetail) = privilege::has_bpf();
                    println!(
                        "enabled:   {}\nbackend:   {}\nports:     {:?}\nnft:       {}\nebpf:      {}\nprivilege: {detail} ({}); eBPF: {bdetail} ({})",
                        h.enabled,
                        h.backend,
                        h.intercept_ports,
                        nft(),
                        ebpf_line(),
                        label(na_ok),
                        label(bok)
                    );
                    let rules = match h.backend.as_str() {
                        BACKEND_PBR => Some(pbr::host_ruleset(h, 15001, routes::MARK)),
                        BACKEND_NFQUEUE => Some(nfqueue::host_ruleset(h, 15001, routes::MARK)),
                        _ => None,
                    };
                    if let Some(r) = rules {
                        println!("\nruleset that would be installed (transparent port shown as 15001):\n{r}");
                    }
                }
            }
            Ok(())
        }
        CaptureCmd::Cleanup => {
            match which {
                Capture::Tun => webfilter_core::capture::cleanup_tun(&s.tun2socks.device_name),
                Capture::Gateway => {
                    gateway::cleanup();
                    webfilter_core::capture::cleanup_capture(Some(&s.gateway.interface));
                }
                Capture::Host => webfilter_core::capture::cleanup_capture(None),
            }
            println!("cleanup done");
            Ok(())
        }
    }
}

fn validate(settings: &Path) -> Result<()> {
    let data = std::fs::read(settings).with_context(|| format!("read {}", settings.display()))?;
    let s = webfilter_core::models::GlobalSettings::from_json(&data).context("settings.json")?;
    webfilter_core::settingsvc::validate_settings(&s).map_err(|e| anyhow::anyhow!("settings.json: {e}"))?;
    let mut errors = 0;
    let dir = PathBuf::from(&s.policies_dir);
    for e in std::fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))?.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "json") {
            match std::fs::read(&p).map_err(anyhow::Error::from).and_then(|d| Ok(webfilter_core::models::Policy::from_json(&d)?))
            {
                Ok(pol) => println!("ok    {} ({})", p.display(), pol.name),
                Err(err) => {
                    errors += 1;
                    println!("ERROR {}: {err:#}", p.display());
                }
            }
        }
    }
    if errors > 0 {
        bail!("{errors} invalid policy files");
    }
    println!("settings and policies are valid");
    Ok(())
}
