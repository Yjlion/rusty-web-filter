//! Windows service integration: `webfilter service install|uninstall|start|
//! stop|status`, and running `webfilter run` under the Service Control
//! Manager. Installed services restart automatically after a crash.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Subcommand;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const DEFAULT_NAME: &str = "WebFilterProxy";

#[derive(Subcommand)]
pub enum ServiceCmd {
    /// Register `webfilter run` as an auto-start service.
    Install {
        #[arg(long, default_value = DEFAULT_NAME)]
        name: String,
        /// settings.json (made absolute; services start in System32).
        #[arg(long, default_value = "config/settings.json")]
        settings: PathBuf,
    },
    Uninstall {
        #[arg(long, default_value = DEFAULT_NAME)]
        name: String,
    },
    Start {
        #[arg(long, default_value = DEFAULT_NAME)]
        name: String,
    },
    Stop {
        #[arg(long, default_value = DEFAULT_NAME)]
        name: String,
    },
    Status {
        #[arg(long, default_value = DEFAULT_NAME)]
        name: String,
    },
}

pub fn command(cmd: ServiceCmd) -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .context("open service manager (run as Administrator)")?;
    match cmd {
        ServiceCmd::Install { name, settings } => {
            let exe = std::env::current_exe()?;
            let settings = std::path::absolute(&settings)?;
            let info = ServiceInfo {
                name: OsString::from(&name),
                display_name: OsString::from("WebFilter Proxy"),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: exe,
                launch_arguments: vec!["run".into(), "--settings".into(), settings.into_os_string()],
                dependencies: vec![],
                account_name: None,
                account_password: None,
            };
            let svc = mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
            svc.set_description("Policy-based web filtering proxy with a browser management UI")?;
            let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) };
            svc.update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
                reboot_msg: None,
                command: None,
                actions: Some(vec![restart.clone(), restart.clone(), restart]),
            })?;
            svc.set_failure_actions_on_non_crash_failures(true)?;
            println!("installed service {name}");
        }
        ServiceCmd::Uninstall { name } => {
            let svc = mgr.open_service(&name, ServiceAccess::DELETE | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
            if svc.query_status()?.current_state != ServiceState::Stopped {
                let _ = svc.stop();
            }
            svc.delete()?;
            println!("removed service {name}");
        }
        ServiceCmd::Start { name } => {
            mgr.open_service(&name, ServiceAccess::START)?.start::<&str>(&[])?;
            println!("started {name}");
        }
        ServiceCmd::Stop { name } => {
            mgr.open_service(&name, ServiceAccess::STOP)?.stop()?;
            println!("stopping {name}");
        }
        ServiceCmd::Status { name } => {
            let st = mgr.open_service(&name, ServiceAccess::QUERY_STATUS)?.query_status()?;
            println!("{name}: {:?}", st.current_state);
        }
    }
    Ok(())
}

static SETTINGS: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    // Logs go to a file beside the settings: the SCM has no console.
    let settings = SETTINGS.get().cloned().unwrap_or_else(|| PathBuf::from("config/settings.json"));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let mut stop_tx = Some(stop_tx);
    let handler = move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.take() {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(h) = service_control_handler::register(DEFAULT_NAME, handler) else { return };
    let status = |state, accept| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    };
    let _ = h.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN));
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
    let res = rt.block_on(crate::serve(&settings, webfilter_core::app::Roles { proxy: true, mgmt: true }, async {
        let _ = stop_rx.await;
    }));
    if let Err(e) = res {
        tracing::error!("service: {e:#}");
    }
    let _ = h.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()));
}

/// When launched by the SCM, run as a service and return its result; an
/// interactive launch returns None.
pub fn run_if_service(settings: &Path) -> Option<Result<()>> {
    let settings = std::path::absolute(settings).unwrap_or_else(|_| settings.to_path_buf());
    let _ = SETTINGS.set(settings.clone());
    if let Some(dir) = settings.parent().and_then(|p| p.parent()) {
        // Relative paths in settings.json must not resolve under System32.
        let _ = std::env::set_current_dir(dir);
    }
    match service_dispatcher::start(DEFAULT_NAME, ffi_service_main) {
        Ok(()) => Some(Ok(())),
        Err(_) => None, // not started by the SCM
    }
}
