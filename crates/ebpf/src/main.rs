//! eBPF capture programs. Built only for `bpfel-unknown-none` (by
//! `crates/core/build.rs` through aya-build); on any other target this is an
//! empty program so `cargo build --workspace` keeps working.
#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]

#[cfg(target_arch = "bpf")]
mod progs;

#[cfg(not(target_arch = "bpf"))]
fn main() {}
