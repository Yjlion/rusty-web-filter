---
title: Building & releasing
nav_order: 11
---

# Building and releasing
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

## Making a release

1. Bump `version` in the root `Cargo.toml` (`[workspace.package]`), and commit.
2. Tag and push:

   ```bash
   git tag v0.2.0
   git push origin v0.2.0
   ```

`.github/workflows/release.yml` then runs the checks and builds the five
targets. Each binary is packed with the README, licence and example
configuration into a `.tar.gz` (or a `.zip` on Windows), and a GitHub Release
is published with these archives, `SHA256SUMS` and generated release notes.
The tag must match the `Cargo.toml` version, or the workflow stops.

Tags with a suffix (`v0.2.0-rc.1`) are published as pre-releases. Running
the workflow by hand (**Actions → Release → Run workflow**) builds the
archives as workflow artifacts without publishing anything.

## Documentation site

This site is built with Jekyll from `docs/`. Screenshots live in
`screenshots/` at the repository root, and `.github/workflows/pages.yml`
copies them into the site at build time. To preview locally:

```bash
cp -r screenshots docs/
cd docs && bundle exec jekyll serve   # needs the github-pages gem
```
