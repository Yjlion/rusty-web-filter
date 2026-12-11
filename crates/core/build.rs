//! With the `ebpf` feature on a Linux target, compile `crates/ebpf` for
//! `bpfel-unknown-none` (nightly + rust-src + bpf-linker, BTF included) and
//! leave the object in OUT_DIR for `capture::ebpf` to embed.
//!
//! With the `windivert` feature on a Windows target, embed
//! `$WINDIVERT_PATH/WinDivert64.sys` (the signed driver cannot be built
//! here) for `capture::divert` to write next to the executable.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(windivert_sys_embedded)");
    println!("cargo::rustc-check-cfg=cfg(windivert_static)");
    #[cfg(feature = "windivert")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo::rerun-if-env-changed=WINDIVERT_PATH");
        // windivert-sys compiles the library in (instead of linking
        // WinDivert.dll) when this is set: capture::divert must then run
        // the library's process-attach itself.
        println!("cargo::rerun-if-env-changed=WINDIVERT_STATIC");
        if std::env::var_os("WINDIVERT_STATIC").is_some() {
            println!("cargo::rustc-cfg=windivert_static");
        }
        let sys = std::env::var_os("WINDIVERT_PATH").map(|d| std::path::PathBuf::from(d).join("WinDivert64.sys"));
        match sys.filter(|p| p.is_file()) {
            Some(p) => {
                println!("cargo::rerun-if-changed={}", p.display());
                println!("cargo::rustc-env=WEBFILTER_WINDIVERT_SYS={}", p.display());
                println!("cargo::rustc-cfg=windivert_sys_embedded");
            }
            None => println!(
                "cargo::warning=WinDivert64.sys not found in WINDIVERT_PATH: it will not be embedded and must be placed next to the executable"
            ),
        }
    }
    #[cfg(feature = "ebpf")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../ebpf");
        let pkg = aya_build::Package { name: "webfilter-ebpf", root_dir: root, ..Default::default() };
        if let Err(e) = aya_build::build_ebpf([pkg], aya_build::Toolchain::default()) {
            panic!(
                "building the eBPF programs failed: {e:#}\n\
                 The `ebpf` feature needs: rustup toolchain install nightly --component rust-src, \
                 and bpf-linker on PATH (see docs/building.md)."
            );
        }
    }
}
