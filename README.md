# rusty-web-filter

A parental-control web filter in **one self-contained binary**, written in
Rust. It is a rewrite of [gowebfilter](https://github.com/Yjlion/gowebfilter)
and a drop-in replacement for it: the same `config/settings.json`, the same
`policies/*.json`, the same REST API and the same browser management UI.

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
  tun2socks), and a Linux gateway mode (nftables REDIRECT) for LAN clients,
  both IPv4 and IPv6.
- Management UI: policy editor, logs/analytics, PAC/WPAD, tools (page
  scanner, DoH lookup, policy simulator, neighbor scan), CA import/export,
  backup/restore, `/metrics` and `/health`.
- Extras: system tray (Linux and Windows), Windows service, systemd units,
  Docker image.

## What changed compared to gowebfilter

The Go version made several decisions because of Go/`CGO_ENABLED=0`
constraints. This rewrite does not carry them over:

| gowebfilter | rusty-web-filter |
|---|---|
| Hand-written pure-Go neural network executing a custom `model.bin` | Standard ONNX model run by [tract](https://github.com/sonos/tract); same weights, verified against the same reference outputs |
| Pure-Go SQLite translation (needed a libc patch on Android x86) | Real SQLite, statically linked |
| TUN capture by downloading and supervising an external `tun2socks` binary | In-process userspace TCP/IP stack; nothing to download |
| MITM spoke HTTP/1.1 only | HTTP/2 negotiated with clients and origins |
| Only gzip responses could be inspected (others forced to gzip) | gzip, deflate, brotli and zstd are decoded; uninspected bodies stream through untouched |
| Every response body buffered in memory | Only bodies an addon inspects are buffered; downloads and video stream |
| Hand-written ABP parser that skipped unsupported rules | Brave's adblock-rust engine (much wider syntax coverage) |
| MITM exclusions applied to every client (process-wide) | MITM exclusions and include-mode follow each client's own policy; excluded hosts are spliced without decryption |
| Listener, management address, TLS and capture changes needed a restart | Applied live; only `cert_dir`, `logs_dir` and `policies_dir` need a restart |
| Gateway mode IPv4-only; TUN capture IPv4-only | IPv4 and IPv6 |
| Proxy auth ran PBKDF2 on every plain-HTTP request | Verified credentials are cached |
| Log pruning ran only every 500 inserts; audit log never pruned | Timed pruning with incremental vacuum; audit log kept at least a year |
| Animated GIF/WebP scored on the first frame only | Several frames are scored |
| No category download/delete in the desktop API; no backup | `POST/DELETE /api/categories/{name}`, `/api/categories/update`, `/api/backup`, `/api/backup/restore` |

Not ported: the Android app (the engine is a library crate, `webfilter-core`,
so a binding can be added later).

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

Existing gowebfilter installs can point the new binary at the same
directory: settings, policies, the CA (`ca.crt`/`ca.key`) and the log
database are read as they are.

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

Settings and policies use exactly the gowebfilter schema; see
`config/settings.example.json` and `policies/default.json.example`. The
`tun2socks` block configures the built-in TUN capture (the name is kept for
compatibility) and gains an `ipv6` switch.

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

## TUN capture and gateway mode

Both need root or `CAP_NET_ADMIN`. For systemd, install
`packaging/capture.conf` as a drop-in (`packaging/install.sh <binary>
--capture` does this). TUN capture uses a private routing table (8888) and
an fwmark (0x5745) on the engine's own sockets, so it never edits the main
table and cannot loop; `webfilter tun cleanup` removes everything if a
process was killed. Gateway mode installs one nftables table
(`inet webfilter`) and restores the two sysctls it changes.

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
exe). `.github/workflows/ci.yml` builds all of them. Releases are cut with
`scripts/release.sh` and published by `.github/workflows/release.yml` (archives,
`SHA256SUMS`, notes from [CHANGELOG.md](CHANGELOG.md)); see
[docs/releasing.md](docs/releasing.md).

Screenshots in `screenshots/` are produced by `scripts/screenshots.cjs`.

The image model (`assets/nsfw224.onnx`) was rebuilt from gowebfilter's
`model.bin` with `tools/modelbin_to_onnx.py`, which also checks it against
onnxruntime reference outputs.

## Licences

The NSFW model is GantMan/nsfw_model (MIT). The profanity word lists are
LDNOOBW (CC-BY-4.0, see `assets/profanity-words/NOTICE`). The web UI vendors
Alpine.js and qrcodejs (see `ui/NOTICE`). Ad-block lists are downloaded at
runtime, never embedded.
