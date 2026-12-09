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
| `x86_64-pc-windows-msvc` | Embeds `wintun.dll`. GNU builds need `wintun.dll` beside the exe |
| `aarch64-apple-darwin`, `x86_64-apple-darwin` | macOS. TUN routes must be added by hand (see [capture](capture.html)) |

Docker: `docker build -t webfilter .`

## Develop in Docker

`docker/dev.sh` runs any command in a development container
(`docker/dev.Dockerfile`: the Rust toolchain with rustfmt and clippy, and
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

The image model (`assets/nsfw224.onnx`) was rebuilt from gowebfilter's
`model.bin` with `tools/modelbin_to_onnx.py`, which also checks it against
onnxruntime reference outputs.

## Checks

CI (`.github/workflows/ci.yml`) runs on every push and pull request:
`cargo fmt --check`, `cargo clippy -D warnings`, the test suite, release
builds for every target, and a Docker build.

`scripts/smoke.sh target/debug/webfilter` drives real traffic through a
running binary. It needs internet access.

`tests/squid/run.sh` runs the ICAP service behind a real Squid, in Docker,
for every example configuration (see [ICAP with Squid](icap-squid.html#testing)).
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
