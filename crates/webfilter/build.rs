//! With the `windivert` feature, MSVC builds delay-load `WinDivert.dll`:
//! the filter starts without it, and the WinDivert backend checks for it
//! before its first call (`capture::divert`). GNU builds import it at load.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let msvc = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if msvc && std::env::var_os("CARGO_FEATURE_WINDIVERT").is_some() {
        println!("cargo::rustc-link-arg-bins=/DELAYLOAD:WinDivert.dll");
        println!("cargo::rustc-link-arg-bins=delayimp.lib");
    }
}
