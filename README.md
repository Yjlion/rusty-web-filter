# rusty-web-filter

A parental-control web filter in **one self-contained binary**, written in
Rust: a TLS-intercepting proxy with per-client policies, filtering addons,
embedded classifiers, SQLite logs and a browser management UI.

**[Documentation](https://yjlion.github.io/rusty-web-filter/)** ·
**[Download](https://github.com/Yjlion/rusty-web-filter/releases/latest)**

![Management UI dashboard](screenshots/dashboard.png)

- TLS-intercepting proxy (HTTP/1.1 **and HTTP/2**, both towards the browser
  and towards origin servers), with per-client policies matched by MAC, IP,
  CIDR or catch-all, and time schedules.
- Listeners: HTTP proxy, HTTPS proxy, SOCKS4/4a, SOCKS5 (+UDP relay),
  transparent (Linux), ICAP for Squid, each optionally TLS-wrapped.
- Filters: URL allow/block lists and shared category lists, ad/tracker
  blocking from EasyList-style lists (Brave's adblock engine) with element
  hiding, SafeSearch and search-tab blocking, YouTube channel filtering,
  DNS-over-HTTPS classification, QUIC/DoT/DoQ blocking, an adult-text
  classifier with a multilingual profanity censor, and an NSFW image
  classifier (MobileNetV2) that also rewrites inline `data:` images.
- Capture: built-in TUN capture of the host's own traffic (no external
  tun2socks); on Linux, host capture without a TUN device and a gateway mode
  for LAN clients, each with policy routing (TPROXY), NFQUEUE per-flow
  steering or eBPF backends (gateway also nftables REDIRECT), including
  upstream-router policy routing; on Windows, TUN capture with managed
  routes and a WFP leak guard, and host capture with WinDivert; IPv4 and
  IPv6. Tested against a real kernel in QEMU and on a Windows runner.
- Management UI: policy editor, logs/analytics, PAC/WPAD, tools (page
  scanner, DoH lookup, policy simulator, neighbor scan), CA import/export,
  backup/restore, `/metrics` and `/health`.
- Extras: system tray (Linux and Windows), Windows service, systemd units,
  Docker image.

Coming from gowebfilter? See
[Migrating from gowebfilter](https://yjlion.github.io/rusty-web-filter/migrating-from-gowebfilter.html).

## Quick start

Download the archive for your platform from
[Releases](https://github.com/Yjlion/rusty-web-filter/releases/latest)
(Linux x86_64/arm64, Windows x64, macOS arm64/x64), or build it:

```bash
cargo build --release -p webfilter
./target/release/webfilter run --settings config/settings.json
```

The first start writes `config/settings.json`, `policies/default.json` and a
new CA in `certs/`. Open `http://127.0.0.1:8000` for the management UI, point
clients at `127.0.0.1:8080` as their HTTP(S) proxy, and install
`certs/ca.crt` (also downloadable at `/api/ca-cert`) as a trusted root on
each client.

### Commands

```
webfilter run          proxy + management UI in one process
webfilter proxy        proxy engine only
webfilter mgmt         management UI only
webfilter tray         system-tray controller
webfilter categories list | update [name...] | delete name...
webfilter adblock    list | update [name...] | delete name...
webfilter oui        list | update           | delete
webfilter tun status | cleanup        (alias: tun2socks)
webfilter host-capture status | cleanup
webfilter gateway status | cleanup
webfilter config validate
webfilter service install|uninstall|start|stop|status   (Windows)
webfilter version
```

All commands take `--settings <path>`, before or after the command (default `config/settings.json`, or
`$WEBFILTER_SETTINGS`). Log verbosity: `WEBFILTER_LOG=debug`.

### Docker

```bash
docker compose up -d
```

## Configuration

See `config/settings.example.json` and `policies/default.json.example`. The
`tun2socks` block configures the built-in TUN capture (the key name is kept
for compatibility with older configs).

`PUT /api/settings` answers with `restart_required: [...]`, which is now
empty except for `cert_dir`, `logs_dir` and `policies_dir`. Runtime
directories that `settings.json` does not set live beside the config
directory, not in the current working directory.

### Management UI access

With sign-in off (the default) the management UI only answers requests
addressed to an IP address, `localhost`, the configured `mgmt_host` or this
machine's host name; any other name gets `421`. This stops DNS-rebinding
pages from reading the CA key through a visitor's browser. To reach the UI
by another name, turn on sign-in. PAC/WPAD files and the public CA
certificate answer on any name.

Failed sign-ins are throttled per client address. Behind a reverse proxy
every user shares the proxy's address, so one person's failed sign-ins slow
down everyone: protect the UI with the reverse proxy's own authentication,
or connect to it directly.

## Transparent capture

TUN capture, host capture and gateway mode are described, with a
comparison of the Linux backends, in [docs/capture.md](docs/capture.md);
how to test them in a VM is in
[docs/testing-capture.md](docs/testing-capture.md).
All need root or `CAP_NET_ADMIN` (eBPF also `CAP_BPF` and `CAP_SYS_ADMIN`),
or Administrator on Windows. For systemd, install
`packaging/capture.conf` as a drop-in (`packaging/install.sh <binary>
--capture` does this). TUN capture uses a private routing table (8888) and
an fwmark (0x5745) on the engine's own sockets, so it never edits the main
table and cannot loop; `webfilter tun cleanup` removes everything if a
process was killed, as do `webfilter host-capture cleanup` and
`webfilter gateway cleanup` for the other modes. The nftables backends each
install one table (`inet webfilter`, `webfilter_pbr`, `webfilter_nfq`) and
the sysctls changed are restored on stop. On Windows, TUN capture adds
half-default routes and pins the engine's sockets to the physical
interface, and WFP filters and WinDivert handles close with the process.

## Size and footprint

Measured on Linux x86_64: the static musl release binary is about 51 MB
(the image model is 8.6 MB of it), idles at about 52 MB RSS, and loads the
image model in about 0.35 s on first use.

## Building and testing

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
```

Release builds: `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`
give fully static binaries; Windows release builds should use the MSVC
target, which embeds `wintun.dll` (GNU builds need `wintun.dll` beside the
exe), with `--features windivert` for WinDivert host capture
([docs/building.md](docs/building.md)). `.github/workflows/ci.yml` builds all of them. Releases are cut with
`scripts/release.sh` and published by `.github/workflows/release.yml` (archives,
`SHA256SUMS`, notes from [CHANGELOG.md](CHANGELOG.md)); see
[docs/releasing.md](docs/releasing.md).

Screenshots in `screenshots/` are produced by `scripts/screenshots.cjs`.

The image model (`assets/nsfw224.onnx`) was rebuilt from an NSFWG1
`model.bin` with `tools/modelbin_to_onnx.py`, which also checks it against
onnxruntime reference outputs.

## Licences

The NSFW model is GantMan/nsfw_model (MIT). The profanity word lists are
LDNOOBW (CC-BY-4.0, see `assets/profanity-words/NOTICE`). The web UI vendors
Alpine.js and qrcodejs (see `ui/NOTICE`). Ad-block lists are downloaded at
runtime, never embedded.
