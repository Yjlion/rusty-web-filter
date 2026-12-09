# CLAUDE.md

Guidance for working in this repository.

## What this is

A Rust rewrite of gowebfilter (Go): a parental-control MITM proxy with
per-client policies, filtering addons, embedded classifiers, SQLite logs
and a browser management UI, shipped as one binary. Config files, the REST
API and the `ui/` files are compatible with the Go version. See README.md
for what was deliberately done differently.

## Build / test

All development runs in Docker: prefix commands with `docker/dev.sh`
(Rust toolchain + Python model tools; cargo registry and `target/` in named
volumes). `tests/squid/run.sh` is the Squid/ICAP integration test.

```bash
docker/dev.sh cargo build -p webfilter            # dev build (deps are optimised: see Cargo.toml)
docker/dev.sh cargo test --workspace              # unit + e2e tests (tests/ spin up real origins)
docker/dev.sh cargo build --release -p webfilter  # fat LTO: slow, only for shipping
tests/squid/run.sh                                # ICAP behind real Squid, all example setups
```

Never use `--release` for tests: the release profile is fat-LTO and takes
very long on small machines.

## Releasing

Follow `docs/releasing.md`: `scripts/release.sh X.Y.Z` (or `--pr` then
`--tag`). The version lives only in `[workspace.package]`; `Cargo.lock` must
be bumped with it (`cargo update -w`), and the tag must be pushed after the
bump is on `main`. Add user-visible changes to `CHANGELOG.md` `[Unreleased]`
in the same change; that section becomes the release notes.

## Layout

- `crates/core` (`webfilter_core`): everything. `crates/webfilter`: the
  CLI, tray and Windows service only.
- `core::app` single-sources wiring. **The addon order lives in
  `build_pipeline` and mirrors the original:** ManagementAccess →
  ProxyAuth → PolicyRouter → MitmControl → UrlFilter → Adblock →
  QuicBlocker → DohFilter → SafeSearch → YouTube → Text → Image →
  RequestLogger. `Instance` runs proxy/mgmt and follows settings changes.
- `core::proxy`: `engine.rs` (hyper service, CONNECT, tunnel planning,
  TLS interception, WebSocket relay), `listeners.rs` (live rebinding),
  `socks.rs`, `transparent.rs` + `redirected.rs`, `icap.rs`, `upstream.rs`
  (**every outbound socket must be created here**: it carries the TUN egress
  mark; DNS uses a resolver built on the same socket factory), `body.rs`.
- `core::addons`: one file per addon family.
- `core::state`: `Runtime` (ArcSwap settings/policies, watch channel for
  settings changes) and `policy_match.rs`.
- `core::capture`: TUN (tun-rs + ipstack), Linux routing (table 8888,
  fwmark 0x5745), gateway (nftables `inet webfilter`), privilege check.
- `core::mgmtapi`: axum router; mutating routes go through the
  `require_unlocked` layer (MDM lock in `config/managed.json`).

## Gotchas

- Request hooks all run even after one sets `flow.response`; only the
  upstream fetch is skipped. Blocked responses are HTTP 200 block pages.
- Addons that inspect bodies must say so in `wants_response_body`; only then
  is the body buffered and decoded (identity bytes, `Content-Encoding`
  removed). Everything else streams.
- Never deserialize a partial policy over an existing one: sub-configs take
  defaults for missing fields. Use `settingsvc::merge_policy_patch`.
- Settings fields must be classified in `settingsvc::hot` (a test enforces
  it). Restart-required fields keep their running value in the live
  snapshot.
- Capture teardown has one path (`routes::teardown`, `gateway::cleanup`);
  `Instance::shutdown` must be awaited or rules/devices leak.
- `ui/` is embedded verbatim; keep it CDN-free.
