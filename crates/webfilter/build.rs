//! Windows: an 8 MiB main-thread stack. The default (1 MiB with MSVC) does
//! not hold `main`'s frame in unoptimised builds, where every command's
//! future gets its own stack slot, and the process overflows on start.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if let Some(flag) = windows_stack_flag() {
        println!("cargo::rustc-link-arg-bins={flag}");
    }
}

fn windows_stack_flag() -> Option<&'static str> {
    if std::env::var("CARGO_CFG_TARGET_OS").ok()? != "windows" {
        return None;
    }
    Some(match std::env::var("CARGO_CFG_TARGET_ENV").ok()?.as_str() {
        "msvc" => "/STACK:8388608",
        _ => "-Wl,--stack,8388608",
    })
}
