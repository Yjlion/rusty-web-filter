//! System-tray controller: opens the web UI, and hosts the proxy + mgmt
//! server itself when nothing is answering on the management port yet.
//! Linux uses the D-Bus StatusNotifierItem protocol (pure Rust, no GTK);
//! Windows uses the native notification area.

use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use webfilter_core::app::Roles;

static ICON_PNG: &[u8] = include_bytes!("../../../assets/tray-icon.png");

fn loopback(host: &str) -> &str {
    match host {
        "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1",
        h => h,
    }
}

pub fn mgmt_url(settings: &webfilter_core::models::GlobalSettings) -> String {
    let host = loopback(&settings.mgmt_host);
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    format!("{}://{host}:{}/", if settings.mgmt_tls { "https" } else { "http" }, settings.mgmt_port)
}

fn reachable(settings: &webfilter_core::models::GlobalSettings) -> bool {
    let addr = format!("{}:{}", loopback(&settings.mgmt_host), settings.mgmt_port);
    std::net::ToSocketAddrs::to_socket_addrs(&addr)
        .ok()
        .and_then(|mut a| a.next())
        .is_some_and(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_millis(300)).is_ok())
}

pub fn open_url(url: &str) {
    let r = if cfg!(windows) {
        std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if let Err(e) = r {
        tracing::warn!("tray: cannot open {url}: {e}");
    }
}

/// Start the server in a background runtime unless one is already serving.
fn host_server_if_needed(settings: &Path, s: &webfilter_core::models::GlobalSettings) {
    if reachable(s) {
        return;
    }
    let path = settings.to_path_buf();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
        if let Err(e) = rt.block_on(crate::serve(&path, Roles { proxy: true, mgmt: true }, std::future::pending())) {
            tracing::error!("tray: server failed: {e:#}");
        }
        std::process::exit(0);
    });
}

fn rgba_icon() -> Result<(u32, u32, Vec<u8>)> {
    let img = image::load_from_memory(ICON_PNG).map_err(|e| anyhow::anyhow!("tray icon: {e}"))?.to_rgba8();
    let (w, h) = img.dimensions();
    Ok((w, h, img.into_raw()))
}

#[cfg(target_os = "linux")]
pub fn run(settings: &Path) -> Result<()> {
    use ksni::TrayMethods;

    webfilter_core::config::bootstrap_runtime_files(settings)?;
    let s = webfilter_core::config::load_settings(settings)?;
    host_server_if_needed(settings, &s);
    let url = mgmt_url(&s);

    struct WfTray {
        url: String,
        quit: tokio::sync::mpsc::UnboundedSender<()>,
    }
    impl ksni::Tray for WfTray {
        fn id(&self) -> String {
            "webfilter".into()
        }
        fn title(&self) -> String {
            "WebFilter Proxy".into()
        }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let (w, h, rgba) = match rgba_icon() {
                Ok(i) => i,
                Err(e) => {
                    tracing::warn!("{e:#}");
                    return Vec::new();
                }
            };
            // ARGB32, network byte order.
            let data = rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
            vec![ksni::Icon { width: w as i32, height: h as i32, data }]
        }
        fn activate(&mut self, _x: i32, _y: i32) {
            open_url(&self.url);
        }
        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            vec![
                ksni::menu::StandardItem {
                    label: "Open Management UI".into(),
                    activate: Box::new(|t: &mut Self| open_url(&t.url)),
                    ..Default::default()
                }
                .into(),
                ksni::MenuItem::Separator,
                ksni::menu::StandardItem {
                    label: "Quit".into(),
                    activate: Box::new(|t: &mut Self| {
                        let _ = t.quit.send(());
                    }),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async move {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let _handle = WfTray { url, quit: tx }
            .spawn()
            .await
            .map_err(|e| anyhow::anyhow!("tray: {e} (is a StatusNotifier host running?)"))?;
        rx.recv().await;
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(())
}

#[cfg(windows)]
pub fn run(settings: &Path) -> Result<()> {
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};

    unsafe {
        // Interactive runs from a console get their own window hidden.
        let hwnd = windows_sys::Win32::System::Console::GetConsoleWindow();
        if !hwnd.is_null() {
            windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(hwnd, windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE);
        }
    }
    webfilter_core::config::bootstrap_runtime_files(settings)?;
    let s = webfilter_core::config::load_settings(settings)?;
    host_server_if_needed(settings, &s);
    let url = mgmt_url(&s);
    let (w, h, rgba) = rgba_icon()?;
    let menu = Menu::new();
    let open = MenuItem::new("Open Management UI", true, None);
    let quit = MenuItem::new("Quit", true, None);
    menu.append(&open)?;
    menu.append(&quit)?;
    let _tray = TrayIconBuilder::new()
        .with_tooltip("WebFilter Proxy")
        .with_icon(Icon::from_rgba(rgba, w, h)?)
        .with_menu(Box::new(menu))
        .build()?;
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage};
        let mut msg: MSG = std::mem::zeroed();
        loop {
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if let Ok(ev) = MenuEvent::receiver().try_recv() {
                if ev.id == *open.id() {
                    open_url(&url);
                } else if ev.id == *quit.id() {
                    std::process::exit(0);
                }
            }
            if let Ok(TrayIconEvent::DoubleClick { .. }) = TrayIconEvent::receiver().try_recv() {
                open_url(&url);
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn run(settings: &Path) -> Result<()> {
    webfilter_core::config::bootstrap_runtime_files(settings)?;
    let s = webfilter_core::config::load_settings(settings)?;
    let url = mgmt_url(&s);
    open_url(&url);
    if reachable(&s) {
        return Ok(());
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(crate::serve(
        settings,
        Roles { proxy: true, mgmt: true },
        std::future::pending(),
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn icon_decodes() {
        let (w, h, rgba) = super::rgba_icon().unwrap();
        assert_eq!((w, h), (64, 64));
        assert_eq!(rgba.len(), 64 * 64 * 4);
    }
}
