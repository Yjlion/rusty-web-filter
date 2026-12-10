//! With the `ebpf` feature on a Linux target, compile `crates/ebpf` for
//! `bpfel-unknown-none` (nightly + rust-src + bpf-linker, BTF included) and
//! leave the object in OUT_DIR for `capture::ebpf` to embed.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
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
