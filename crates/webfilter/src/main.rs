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
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct ConfigArgs {
    /// Path to settings.json.
    #[arg(long, default_value = "config/settings.json", env = "WEBFILTER_SETTINGS")]
    settings: PathBuf,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the proxy engine and the management server in one process.
    Run(ConfigArgs),
    /// Run only the filtering proxy engine.
    Proxy(ConfigArgs),
    /// Run only the management server (API + web UI).
    Mgmt(ConfigArgs),
    /// System-tray controller (self-hosts the server if none is running).
    Tray(ConfigArgs),
    /// Manage URL-category blocklists.
    Categories {
        #[command(subcommand)]
        cmd: CategoriesCmd,
    },
    /// Manage ad/tracker filter lists.
    Adblock {
        #[command(subcommand)]
        cmd: AdblockCmd,
    },
    /// Refresh the MAC-vendor (OUI) table override.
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

#[derive(Subcommand)]
enum CategoriesCmd {
    /// Download/refresh category lists (default: the installed ones, or all known on first run).
    Update {
        #[command(flatten)]
        cfg: ConfigArgs,
        /// Comma-separated categories to fetch (default: installed, else all known).
        #[arg(long, default_value = "")]
        keep: String,
        /// Base URL serving `<name>/domains.txt`.
        #[arg(long, default_value = webfilter_core::categories::DEFAULT_LIST_BASE_URL)]
        url: String,
    },
    /// List installed categories.
    List(ConfigArgs),
}

#[derive(Subcommand)]
enum AdblockCmd {
    /// Download lists (default: every list a policy uses).
    Update {
        #[command(flatten)]
        cfg: ConfigArgs,
        lists: Vec<String>,
    },
    /// Show list status.
    Status(ConfigArgs),
}

#[derive(Subcommand)]
enum OuiCmd {
    /// Download Wireshark's manuf table into the override file.
    Update(ConfigArgs),
}

#[derive(Subcommand)]
enum CaptureCmd {
    /// Show capture status.
    Status(ConfigArgs),
    /// Remove routes/rules/tables a previous run left behind.
    Cleanup(ConfigArgs),
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate settings.json and every policy file.
    Validate(ConfigArgs),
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
    match cli.cmd {
        Cmd::Run(c) => {
            #[cfg(windows)]
            if let Some(r) = winsvc::run_if_service(&c.settings) {
                return r;
            }
            if tray::should_auto_start(&c.settings) {
                return tray::run(&c.settings);
            }
            runtime().block_on(serve(&c.settings, Roles { proxy: true, mgmt: true }, std::future::pending()))
        }
        Cmd::Proxy(c) => runtime().block_on(serve(&c.settings, Roles { proxy: true, mgmt: false }, std::future::pending())),
        Cmd::Mgmt(c) => runtime().block_on(serve(&c.settings, Roles { proxy: false, mgmt: true }, std::future::pending())),
        Cmd::Tray(c) => tray::run(&c.settings),
        Cmd::Categories { cmd } => runtime().block_on(categories(cmd)),
        Cmd::Adblock { cmd } => runtime().block_on(adblock(cmd)),
        Cmd::Oui { cmd: OuiCmd::Update(c) } => runtime().block_on(oui_update(&c.settings)),
        Cmd::Tun { cmd } => capture_cmd(cmd, true),
        Cmd::Gateway { cmd } => capture_cmd(cmd, false),
        Cmd::Config { cmd: ConfigCmd::Validate(c) } => validate(&c.settings),
        #[cfg(windows)]
        Cmd::Service { cmd } => winsvc::command(cmd),
        Cmd::Version => {
            println!("webfilter {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

fn load(settings: &Path) -> Result<webfilter_core::models::GlobalSettings> {
    webfilter_core::config::load_settings(settings)
}

async fn categories(cmd: CategoriesCmd) -> Result<()> {
    match cmd {
        CategoriesCmd::Update { cfg, keep, url } => {
            let s = load(&cfg.settings)?;
            let store = webfilter_core::categories::CategoryStore::new(&s.categories_dir);
            let mut names: Vec<String> = keep.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            if names.is_empty() {
                names = store.list().into_iter().map(|m| m.name).collect();
            }
            if names.is_empty() {
                names = webfilter_core::categories::KNOWN_REMOTE_CATEGORIES.iter().map(|s| s.to_string()).collect();
            }
            let mut failed = 0;
            for n in names {
                match store.download(&n, Some(&url)).await {
                    Ok(m) => println!("{:<12} {:>9} domains", m.name, m.count),
                    Err(e) => {
                        failed += 1;
                        eprintln!("{n}: {e}");
                    }
                }
            }
            if failed > 0 {
                bail!("{failed} categories failed");
            }
            Ok(())
        }
        CategoriesCmd::List(cfg) => {
            let s = load(&cfg.settings)?;
            for m in webfilter_core::categories::CategoryStore::new(&s.categories_dir).list() {
                println!("{:<12} {:>9} domains  {}", m.name, m.count, m.updated);
            }
            Ok(())
        }
    }
}

async fn adblock(cmd: AdblockCmd) -> Result<()> {
    match cmd {
        AdblockCmd::Update { cfg, mut lists } => {
            let s = load(&cfg.settings)?;
            let store = webfilter_core::adblock::AdblockStore::new(&s.adblock);
            if lists.is_empty() {
                let policies = webfilter_core::config::PolicyStore::new(&s.policies_dir).list()?;
                for p in policies.iter().filter(|p| p.adblock.enabled && !p.inactive) {
                    let l = if p.adblock.lists.is_empty() {
                        webfilter_core::adblock::DEFAULT_LISTS.iter().map(|s| s.to_string()).collect()
                    } else {
                        p.adblock.lists.clone()
                    };
                    lists.extend(l);
                }
                lists.sort();
                lists.dedup();
            }
            if lists.is_empty() {
                println!("no policy uses adblock; name lists to download explicitly");
            }
            let mut failed = 0;
            for l in lists {
                match store.download(&l).await {
                    Ok(m) => println!("{:<18} {:>7} rules", m.source.name, m.rules),
                    Err(e) => {
                        failed += 1;
                        eprintln!("{l}: {e}");
                    }
                }
            }
            if failed > 0 {
                bail!("{failed} lists failed");
            }
            Ok(())
        }
        AdblockCmd::Status(cfg) => {
            let s = load(&cfg.settings)?;
            for m in webfilter_core::adblock::AdblockStore::new(&s.adblock).status() {
                println!(
                    "{:<18} {:<10} {:>7} rules  {}{}",
                    m.source.name,
                    if m.installed { "installed" } else { "-" },
                    m.rules,
                    m.updated,
                    if m.error.is_empty() { String::new() } else { format!("  error: {}", m.error) }
                );
            }
            Ok(())
        }
    }
}

async fn oui_update(settings: &Path) -> Result<()> {
    let s = load(settings)?;
    let path = if s.oui_path.is_empty() {
        PathBuf::from(webfilter_core::neighbors::DEFAULT_OUI_PATH)
    } else {
        PathBuf::from(&s.oui_path)
    };
    let (status, _, body) = webfilter_core::proxy::upstream::fetch(
        http::Method::GET,
        "https://www.wireshark.org/download/automated/data/manuf",
        &[],
        bytes::Bytes::new(),
        std::time::Duration::from_secs(120),
        32 << 20,
    )
    .await?;
    if !status.is_success() {
        bail!("download failed: HTTP {status}");
    }
    let tsv = webfilter_core::neighbors::wireshark_manuf_to_tsv(&String::from_utf8_lossy(&body));
    if tsv.lines().count() < 1000 {
        bail!("downloaded table looks wrong ({} entries)", tsv.lines().count());
    }
    webfilter_core::config::atomic_write(&path, tsv.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    println!("wrote {} ({} vendors)", path.display(), tsv.lines().count());
    Ok(())
}

fn capture_cmd(cmd: CaptureCmd, tun: bool) -> Result<()> {
    match cmd {
        CaptureCmd::Status(c) => {
            let s = load(&c.settings)?;
            let (ok, detail) = webfilter_core::capture::privilege::has_net_admin();
            if tun {
                println!(
                    "enabled:   {}\ndevice:    {}\nroutes:    {}\nprivilege: {detail} ({})\nengine:    built-in (no external tun2socks needed)",
                    s.tun2socks.enabled,
                    s.tun2socks.device_name,
                    s.tun2socks.auto_routes,
                    if ok { "ok" } else { "insufficient" }
                );
            } else {
                let nft = webfilter_core::capture::gateway::nft_path();
                println!(
                    "enabled:   {}\nports:     {:?}\nnft:       {}\nprivilege: {detail} ({})",
                    s.gateway.enabled,
                    s.gateway.intercept_ports,
                    nft.map(|p| p.display().to_string()).unwrap_or_else(|| "not installed".into()),
                    if ok { "ok" } else { "insufficient" }
                );
                println!(
                    "\nruleset that would be installed (transparent port shown as 15001):\n{}",
                    webfilter_core::capture::gateway::build_ruleset(&s.gateway, 15001)
                );
            }
            Ok(())
        }
        CaptureCmd::Cleanup(c) => {
            let s = load(&c.settings)?;
            if tun {
                webfilter_core::capture::routes::teardown(&s.tun2socks.device_name, true);
            } else {
                webfilter_core::capture::gateway::cleanup();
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
