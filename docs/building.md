---
title: Building
nav_order: 11
---

# Building
{: .no_toc }

1. TOC
{:toc}

## Build from source

Requires a recent stable Rust toolchain (edition 2024).

```bash
cargo build -p webfilter                 # dev build (dependencies are optimised)
cargo test --workspace                   # unit and end-to-end tests
cargo build --release -p webfilter       # fat LTO, slow: only for shipping
```

Don't use `--release` for tests: the release profile is fat-LTO and very
slow to build on small machines.

| Target | Notes |
|---|---|
| `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` | Fully static binaries (install `musl-tools`) |
| `x86_64-pc-windows-msvc` | Embeds `wintun.dll`. GNU builds need `wintun.dll` beside the exe. Add `--features windivert` for WinDivert host capture ([below](#windivert)) |
| `aarch64-apple-darwin`, `x86_64-apple-darwin` | macOS. TUN routes must be added by hand (see [capture](capture.html)) |

Docker: `docker build -t webfilter .`

### eBPF

The `ebpf` capture backends ([Transparent capture](capture.html#ebpf)) are
behind the `ebpf` cargo feature, which is off by default: without it the
backends report "not compiled in" and no BPF toolchain is needed.

```bash
cargo build -p webfilter --features ebpf
```

The feature makes `crates/core/build.rs` compile `crates/ebpf` (Rust,
`aya-ebpf`, target `bpfel-unknown-none`) with `aya-build` and embed the
object in the binary. It needs:

- a nightly toolchain with `rust-src` (`rustup toolchain install nightly --component rust-src`);
- [`bpf-linker`](https://github.com/aya-rs/bpf-linker) on `PATH`
  (`cargo install bpf-linker`, or a release binary).

The object is linked with `--btf`, so it carries BTF and CO-RE records and
loads on any kernel with BTF (`/sys/kernel/btf/vmlinux`), without a
per-kernel build. The programs use only stable UAPI contexts
(`bpf_sock_addr`, `bpf_sock_ops`, `__sk_buff`). `crates/ebpf` is not a
default workspace member, so `cargo build --workspace` does not try to
build it for the host. The development container has everything installed.
The Linux release binaries are built with the feature.

### WinDivert

The Windows `windivert` host-capture backend
([Transparent capture](capture.html#windows-windivert)) is behind the
`windivert` cargo feature, off by default. It uses the
[`windivert-sys`](https://crates.io/crates/windivert-sys) bindings to
[WinDivert](https://reqrypt.org/windivert.html) 2.2. The signed kernel
driver `WinDivert64.sys` cannot be built here, so it is taken from the
official release:

```powershell
# WinDivert-2.2.2-A.zip, sha256 63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15
Invoke-WebRequest https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip -OutFile WinDivert.zip
Expand-Archive WinDivert.zip .
$env:WINDIVERT_PATH = "$PWD\WinDivert-2.2.2-A\x64"
cargo build --release -p webfilter --features windivert
Copy-Item "$env:WINDIVERT_PATH\WinDivert.dll" target\release\
```

- `WinDivert.dll` from `WINDIVERT_PATH` is linked and goes beside the exe.
  MSVC builds delay-load it, so the filter also starts without it; only
  the `windivert` backend then reports it missing. `WINDIVERT_STATIC`
  (windivert-sys compiling the library in) is refused: WinDivert's own
  `memcpy`/`memset` would replace the C runtime's and crash the process.
- `crates/core/build.rs` embeds `WINDIVERT_PATH\WinDivert64.sys`. At
  start-up the filter writes it next to the executable, which is where
  WinDivert loads the driver from. If it was not embedded, copy it there
  yourself.

The Windows release binary is built this way, and its archive carries
`WinDivert.dll` and WinDivert's licence (LGPLv3, or GPLv2 at your option; the Rust bindings
are LGPL-3.0-or-later). The development container can type-check the
Windows code with the GNU target; set `WINDIVERT_PATH` to any directory
that holds the three files from the `x64` folder:

```bash
docker/dev.sh cargo clippy -p webfilter --target x86_64-pc-windows-gnu -- -D warnings
```

## Develop in Docker

`docker/dev.sh` runs any command in a development container
(`docker/dev.Dockerfile`: the Rust toolchain with rustfmt and clippy,
nightly with `rust-src` and `bpf-linker` for the `ebpf` feature, `bpftool`, and
a Python venv with torch (CPU), transformers, onnx, onnxruntime and datasets
for the model tools). Nothing has to be installed on the host apart from
Docker. The repository is mounted at `/src`. The cargo registry and
`target/` live in named volumes (`webfilter-cargo-registry`,
`webfilter-target`), so builds stay incremental and do not mix with a host
`target/`.

```bash
docker/dev.sh cargo build -p webfilter
docker/dev.sh cargo test --workspace
docker/dev.sh cargo clippy --workspace --all-targets -- -D warnings
docker/dev.sh python -I tools/hf_text_to_onnx.py REPO eval-data/models/NAME
```

The image is built on first use. Set `DEV_REBUILD=1` to rebuild it. To
take a binary out of the target volume:
`docker/dev.sh cp target/debug/webfilter some/dir/`.

## Layout

- `crates/core` (`webfilter-core`): the engine (proxy, filters, capture,
  management API, logs). Usable as a library.
- `crates/webfilter`: the CLI, the tray and the Windows service.
- `ui/`: the management UI, embedded verbatim. Keep it CDN-free.
- `assets/`: embedded models, word lists and the block-page template.

The image model (`assets/nsfw224.onnx`) was rebuilt from an NSFWG1
`model.bin` with `tools/modelbin_to_onnx.py`, which also checks it against
onnxruntime reference outputs.

## Checks

CI (`.github/workflows/ci.yml`) runs on every push and pull request:
`cargo fmt --check`, `cargo clippy -D warnings`, the test suite, release
builds for the Linux and Windows targets, and a Docker build. The macOS build
runs in its own workflow (`macos.yml`), so an unavailable macOS runner never
blocks a pull request.

`scripts/smoke.sh target/debug/webfilter` drives real traffic through a
running binary. It needs internet access.

`tests/squid/run.sh` runs the ICAP service behind a real Squid, in Docker,
for every example configuration (see [ICAP with Squid](icap-squid.html#testing)).
CI runs it too.

`tests/qemu/run.sh` tests every transparent capture backend against a real
kernel in a QEMU VM (see [Testing transparent capture](testing-capture.html)).
CI runs it too.

## Making a release

See [Releasing](releasing.html): `scripts/release.sh` bumps the version,
updates `Cargo.lock` and `CHANGELOG.md`, runs the checks and tags; pushing the
tag runs `.github/workflows/release.yml`, which builds the five targets and
publishes the GitHub release.

## Documentation site

This site is built with Jekyll from `docs/`. Screenshots live in
`screenshots/` at the repository root, and `.github/workflows/pages.yml`
copies them into the site at build time. To preview locally:

```bash
cp -r screenshots docs/
cd docs && bundle exec jekyll serve   # needs the github-pages gem
```
