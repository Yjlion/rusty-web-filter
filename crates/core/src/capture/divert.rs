//! WinDivert host capture (Windows): this host's outbound TCP to the
//! intercepted ports is reflected into the `divert` transparent listener by
//! a packet loop on its own thread (the rewriting is in
//! [`super::divert_nat`]). The original destination is looked up in the
//! flow table by the proxy's peer address ([`OrigDstSource::PeerLookup`]).
//!
//! WinDivert handles are closed by the kernel when the process dies, so a
//! crash leaves nothing behind: traffic simply goes direct again.
//!
//! [`OrigDstSource::PeerLookup`]: crate::proxy::transparent::OrigDstSource::PeerLookup

use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::Value;

use crate::models::HostCaptureConfig;

/// Whether this build has the WinDivert backend.
pub const COMPILED_IN: bool = cfg!(all(windows, feature = "windivert"));

/// Client-address → original-destination lookup for the listener.
pub type Lookup = Arc<dyn Fn(SocketAddr) -> Option<SocketAddr> + Send + Sync>;

/// Why the WinDivert backend cannot run here, if it cannot.
pub fn unsupported_reason() -> Option<String> {
    if !cfg!(windows) {
        return Some(format!("the windivert backend is Windows-only; this is {}", std::env::consts::OS));
    }
    if !COMPILED_IN {
        return Some("WinDivert support is not compiled in (build with --features windivert)".into());
    }
    imp::driver_problem()
}

pub use imp::Steering;

#[cfg(all(windows, feature = "windivert"))]
mod imp {
    use std::ffi::CString;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    use parking_lot::Mutex;
    use serde_json::{Value, json};
    use windivert_sys as sys;
    use windows::Win32::Foundation::HANDLE;

    use super::Lookup;
    use crate::capture::divert_nat::{Nat, Verdict, filter_string, parse};
    use crate::models::HostCaptureConfig;

    const SYS_NAME: &str = "WinDivert64.sys";
    /// Above the default (0): nothing else on the host should see our
    /// rewritten packets first.
    const PRIORITY: i16 = 1000;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const ERROR_NO_DATA: i32 = 232;
    const ERROR_INVALID_HANDLE: i32 = 6;
    const ERROR_OPERATION_ABORTED: i32 = 995;

    #[cfg(windivert_sys_embedded)]
    static EMBEDDED_SYS: &[u8] = include_bytes!(env!("WEBFILTER_WINDIVERT_SYS"));
    #[cfg(not(windivert_sys_embedded))]
    static EMBEDDED_SYS: &[u8] = &[];

    fn sys_path() -> Option<std::path::PathBuf> {
        std::env::current_exe().ok().map(|p| p.with_file_name(SYS_NAME))
    }

    /// The statically linked WinDivert library loads the driver from the
    /// executable's directory: write the embedded copy there when missing
    /// or different.
    fn ensure_driver() -> Result<(), String> {
        let path = sys_path().ok_or("cannot locate the executable")?;
        if EMBEDDED_SYS.is_empty() {
            return if path.exists() {
                Ok(())
            } else {
                Err(format!("{SYS_NAME} is missing: put it next to the executable ({})", path.display()))
            };
        }
        if std::fs::read(&path).is_ok_and(|b| b == EMBEDDED_SYS) {
            return Ok(());
        }
        std::fs::write(&path, EMBEDDED_SYS).map_err(|e| format!("write {}: {e}", path.display()))
    }

    pub fn driver_problem() -> Option<String> {
        let path = sys_path()?;
        (EMBEDDED_SYS.is_empty() && !path.exists())
            .then(|| format!("{SYS_NAME} is missing: put it next to the executable ({})", path.display()))
    }

    /// Load WinDivert.dll before the first call into it. Release (MSVC)
    /// builds delay-load it, and a call that cannot resolve would crash
    /// the process instead of failing.
    fn init_library() -> Result<(), String> {
        static LOADED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let ok = *LOADED.get_or_init(|| {
            let name: Vec<u16> = "WinDivert.dll".encode_utf16().chain(Some(0)).collect();
            // SAFETY: a NUL-terminated name; the module stays loaded.
            !unsafe { windows_sys::Win32::System::LibraryLoader::LoadLibraryW(name.as_ptr()) }.is_null()
        });
        if !ok {
            return Err("WinDivert: WinDivert.dll not found: put it next to webfilter.exe".into());
        }
        Ok(())
    }

    /// WinDivert's own diagnosis of a filter: (message, byte position).
    fn compile_error(filter: &CString) -> Option<(String, u32)> {
        let mut msg: *const std::ffi::c_char = std::ptr::null();
        let mut pos = 0u32;
        let ok = unsafe {
            sys::WinDivertHelperCompileFilter(
                filter.as_ptr(),
                sys::WinDivertLayer::Network,
                std::ptr::null_mut(),
                0,
                &mut msg,
                &mut pos,
            )
        };
        if ok.as_bool() || msg.is_null() {
            return None;
        }
        // SAFETY: WinDivert returns a static NUL-terminated string.
        let msg = unsafe { std::ffi::CStr::from_ptr(msg) }.to_string_lossy().into_owned();
        Some((msg, pos))
    }

    /// An open WinDivert handle (closed on drop).
    struct Handle(HANDLE);

    // SAFETY: WinDivert handles may be used from any thread; recv and send
    // run on the packet thread, shutdown from the owner.
    unsafe impl Send for Handle {}
    unsafe impl Sync for Handle {}

    impl Handle {
        fn open(filter: &str) -> Result<Handle, String> {
            init_library()?;
            let f = CString::new(filter).map_err(|e| e.to_string())?;
            let h = unsafe { sys::WinDivertOpen(f.as_ptr(), sys::WinDivertLayer::Network, PRIORITY, sys::WinDivertFlags::new()) };
            if h.is_invalid() {
                let e = std::io::Error::last_os_error();
                return Err(match e.raw_os_error() {
                    Some(5) => "WinDivert: access denied (run as Administrator)".into(),
                    Some(577) => "WinDivert: the driver signature was rejected (Secure Boot / driver policy)".into(),
                    Some(87) => match compile_error(&f) {
                        Some((msg, pos)) => format!("WinDivert: invalid filter ({msg} at {pos}): {filter:?}"),
                        None => format!("WinDivert: open failed: {e} (filter {filter:?} compiles)"),
                    },
                    _ => format!("WinDivert: open failed: {e}"),
                });
            }
            Ok(Handle(h))
        }

        fn shutdown(&self) {
            unsafe {
                let _ = sys::WinDivertShutdown(self.0, sys::WinDivertShutdownMode::Both);
            }
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                let _ = sys::WinDivertClose(self.0);
            }
        }
    }

    #[derive(Default)]
    struct Counters {
        flows: AtomicU64,
        reflected: AtomicU64,
        passed: AtomicU64,
    }

    /// The running packet loop; dropping it stops capture.
    pub struct Steering {
        handle: Arc<Handle>,
        nat: Arc<Mutex<Nat>>,
        counters: Arc<Counters>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Steering {
        pub fn start(cfg: &HostCaptureConfig, proxy_port: u16) -> Result<Steering, String> {
            ensure_driver()?;
            let bypass: Vec<ipnet::IpNet> = cfg
                .bypass_cidrs
                .iter()
                .filter_map(|c| c.parse::<ipnet::IpNet>().ok().or_else(|| c.parse::<std::net::IpAddr>().ok().map(Into::into)))
                .collect();
            let handle = Arc::new(Handle::open(&filter_string(&cfg.intercept_ports, proxy_port, &bypass))?);
            let nat = Arc::new(Mutex::new(Nat::new(proxy_port, &cfg.intercept_ports, &bypass)));
            let counters = Arc::new(Counters::default());
            let (h, n, c) = (handle.clone(), nat.clone(), counters.clone());
            let thread = std::thread::Builder::new()
                .name("windivert".into())
                .spawn(move || run(&h, &n, &c))
                .map_err(|e| format!("start the WinDivert thread: {e}"))?;
            Ok(Steering { handle, nat, counters, thread: Some(thread) })
        }

        /// The original-destination lookup for the `divert` listener.
        pub fn lookup(&self) -> Lookup {
            let nat = self.nat.clone();
            Arc::new(move |peer| nat.lock().original_dst(peer))
        }

        pub fn counters(&self) -> Arc<dyn Fn() -> Value + Send + Sync> {
            let (c, nat) = (self.counters.clone(), self.nat.clone());
            Arc::new(move || {
                json!({
                    "flows": c.flows.load(Ordering::Relaxed),
                    "active_flows": nat.lock().len(),
                    "reflected": c.reflected.load(Ordering::Relaxed),
                    "passed": c.passed.load(Ordering::Relaxed),
                })
            })
        }
    }

    impl Drop for Steering {
        fn drop(&mut self) {
            self.handle.shutdown();
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    fn run(h: &Handle, nat: &Mutex<Nat>, c: &Counters) {
        let mut buf = vec![0u8; sys::WINDIVERT_MTU_MAX as usize];
        // Debug: the first reflections, as received and as re-injected; the
        // proxy's own packets (SYN-ACK, data) have their own budget.
        let (mut traced_in, mut traced_out) = (0u32, 0u32);
        let proxy_port = nat.lock().proxy_port();
        loop {
            let mut addr = sys::address::WINDIVERT_ADDRESS::default();
            let mut len = 0u32;
            let ok = unsafe { sys::WinDivertRecv(h.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut len, &mut addr).as_bool() };
            if !ok {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(ERROR_NO_DATA | ERROR_INVALID_HANDLE | ERROR_OPERATION_ABORTED) => return,
                    Some(ERROR_INSUFFICIENT_BUFFER) => continue,
                    e => {
                        tracing::warn!("windivert: recv failed ({e:?}); capture stopped");
                        return;
                    }
                }
            }
            let p = &mut buf[..len as usize];
            let now = Instant::now();
            let seen = if tracing::enabled!(tracing::Level::DEBUG) { parse(p) } else { None };
            let from_proxy = seen.as_ref().is_some_and(|a| a.src.port() == proxy_port);
            let trace = seen.is_some() && if from_proxy { traced_out < 40 } else { traced_in < 12 };
            let verdict = {
                let mut n = nat.lock();
                let before = n.len();
                let v = n.outbound(p, now, crate::proxy::upstream::is_own_port);
                if n.len() > before {
                    c.flows.fetch_add(1, Ordering::Relaxed);
                }
                n.sweep(now);
                v
            };
            if verdict == Verdict::Reflect {
                c.reflected.fetch_add(1, Ordering::Relaxed);
                // Re-injected as if received: the listener accepts it.
                addr.set_outbound(false);
                unsafe {
                    let _ = sys::WinDivertHelperCalcChecksums(p.as_mut_ptr().cast(), len, &mut addr, sys::ChecksumFlags::new());
                }
                if let (Some(a), Some(b)) = (seen.as_ref(), parse(p).filter(|_| trace)) {
                    if from_proxy {
                        traced_out += 1;
                    } else {
                        traced_in += 1;
                    }
                    tracing::debug!(
                        "windivert: {} -> {} flags {:#04x} reflected as {} -> {} ({addr:?})",
                        a.src,
                        a.dst,
                        a.flags,
                        b.src,
                        b.dst
                    );
                }
            } else {
                c.passed.fetch_add(1, Ordering::Relaxed);
                if let Some(a) = seen.as_ref().filter(|_| trace) {
                    traced_out += 1;
                    tracing::debug!("windivert: {} -> {} flags {:#04x} passed", a.src, a.dst, a.flags);
                }
            }
            let sent = unsafe { sys::WinDivertSend(h.0, p.as_ptr().cast(), len, std::ptr::null_mut(), &addr).as_bool() };
            if !sent {
                tracing::debug!("windivert: send failed: {}", std::io::Error::last_os_error());
            }
        }
    }
}

#[cfg(not(all(windows, feature = "windivert")))]
mod imp {
    use super::{Lookup, unsupported_reason};
    use crate::models::HostCaptureConfig;
    use serde_json::Value;
    use std::sync::Arc;

    pub fn driver_problem() -> Option<String> {
        None
    }

    /// Stand-in where the backend is not compiled in: never starts.
    pub struct Steering(());

    impl Steering {
        pub fn start(_: &HostCaptureConfig, _: u16) -> Result<Steering, String> {
            Err(unsupported_reason().unwrap_or_else(|| "WinDivert is unavailable".into()))
        }

        pub fn lookup(&self) -> Lookup {
            Arc::new(|_| None)
        }

        pub fn counters(&self) -> Arc<dyn Fn() -> Value + Send + Sync> {
            Arc::new(|| Value::Null)
        }
    }
}

// Keep the public signatures checked on every platform.
#[allow(dead_code)]
fn _signatures(c: &HostCaptureConfig) -> Result<(Lookup, Arc<dyn Fn() -> Value + Send + Sync>), String> {
    let s = Steering::start(c, 0)?;
    Ok((s.lookup(), s.counters()))
}
