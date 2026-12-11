# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The section of a version is used
as its GitHub release notes; see [docs/releasing.md](docs/releasing.md).

## [Unreleased]

## [0.1.7] - 2026-12-11

### Added
- Windows TUN capture manages its routes (`auto_routes`): two half-default
  routes into the TUN and bypass routes via the physical gateway, without
  touching the default route. The filter's own connections are pinned to
  the physical interface (`interface_name`, or automatically the default
  route's, followed when it changes). `dns_servers` are set on the adapter
  (default: an address inside the TUN, answered by the filter).
- `tun2socks.leak_guard` (default on, Windows): WFP filters block DNS and
  QUIC that would leave outside the TUN for every program but the filter.
- Windows host capture (`host_capture.backend: "windivert"`, the default
  on Windows): this machine's web traffic is reflected into the filter by
  WinDivert, without a TUN device. `drop_quic` is enforced with WFP. Built
  with `--features windivert`; the Windows release has it, with
  `WinDivert.dll` next to `webfilter.exe` in the archive.
- `webfilter tun cleanup` removes Windows routes left by a killed process.

### Fixed
- Turning TUN capture off closes the device: it stayed open until exit
  (the Windows adapter remained; Linux removed the link during route teardown).
- Settings and policy files saved with a UTF-8 byte order mark (Notepad,
  Windows PowerShell) load.

### Changed
- On Windows, capture reports missing elevation instead of assuming
  Administrator.
- CI: the macOS build runs in its own workflow and no longer fails CI when
  no macOS runner is available.

## [0.1.6] - 2026-12-10

### Added
- Linux host capture (`host_capture`): this machine's own web traffic
  into the filter without a TUN device, with a `pbr` (nft TPROXY + policy
  routing), `nfqueue` or `ebpf` (cgroup connect hook) backend.
- Gateway backends (`gateway.backend`): `pbr` (TPROXY, no NAT), `nfqueue`
  and `ebpf` (TC classifier with `bpf_sk_assign`) besides `nftables`.
- NFQUEUE steering: the filter decides each new flow at its first packet.
  Names learned from DNS answers let MITM-excluded sites bypass the proxy
  in the kernel and blocked sites be reset at SYN; everything else is
  steered into the proxy. Counters in the status.
- eBPF backends, built with `--features ebpf` (aya, CO-RE objects with
  BTF); the Linux release binaries include them.
- Upstream-router policy routing: `gateway.accept_routed` and example
  router configurations in `docs/examples/pbr/`.
- `webfilter host-capture status|cleanup`, `/api/host-capture/status`,
  and a "Linux capture backends" card in Settings. `gateway status` also
  shows the backend and the ruleset it would install.
- `tests/qemu/run.sh`: every capture mode tested against a real kernel in a
  QEMU VM (also run in CI); `docs/testing-capture.md` compares the ways to
  test transparent filtering.
- `tests/squid/run.sh`: every Squid example, ICAP over TLS and Squid
  without preview, tested in Docker against a real Squid 6 with all HTTP
  methods, large bodies and HTTPS bumping; also run in CI.
- `docker/dev.sh`: a development container (Rust toolchain and the Python
  model tools) for building and testing without installing anything else.

### Changed
- `packaging/capture.conf` also grants `CAP_BPF` and `CAP_SYS_ADMIN` (for
  eBPF) and runs `host-capture cleanup` after the service stops.
- Docs: "TUN capture & gateway" is now "Transparent capture", with a
  comparison of the methods.

### Fixed
- ICAP: bodies are no longer lost behind Squid. When Squid leaves out
  `Allow: 204` (large or chunked messages), unmodified responses came back
  empty and request bodies were dropped; they are now echoed whole.
  Uploads larger than `icap.max_body_bytes` no longer hang. Rewritten
  requests (for example a narrowed `Accept-Encoding`) were cut to
  `max_body_bytes`; their bodies are now relayed unchanged. A `204` is
  answered to a preview even without `Allow: 204`, as RFC 3507 allows.
- ICAP: `HEAD` and other body-less responses with changed headers keep their
  `Content-Length` and are sent with `null-body`.
- Squid example `4-transparent-intercept.conf` did not start on Squid 6
  (an ordinary forward port is required). The ssl-bump examples now say how
  to create `/var/lib/squid/ssl_db`.

## [0.1.5] - 2026-12-04

### Added
- Image classifier: AVIF images are decoded (pure Rust, `rav1d` +
  `avif-parse`) and scored. They used to pass unchecked, and adult tube sites
  serve 20-38 % of their thumbnails as AVIF.
- Image classifier `escalate_after` (default 10): once that many images on one
  site are flagged for a client (and at least a quarter of those scored
  there), every image that site's pages load is replaced without scoring and
  video is blocked, which stops hover previews (`preview.mp4`) and catches
  thumbnails the model scores low. Lasts until 10 minutes after the site's
  last image. `0` turns it off.
- Image classifier `block_undecodable` (default off): images the filter
  cannot decode are replaced with a checkerboard instead of passing.
- Image classifier decisions (URL, score, verdict) are logged at `debug`.

### Fixed
- Image classifier: a browser could show an unfiltered image from its cache
  by revalidating it (`If-None-Match` -> `304`), and range requests gave the
  classifier a fragment it could not decode. Conditional and range headers
  are now dropped from image requests, and replaced images no longer carry
  the origin's `ETag` / `Last-Modified`.
- Settings were reloaded on every change in the settings directory (a log
  file or database next to `settings.json` caused a reload every 300 ms); only
  the settings file is watched now.

## [0.1.4] - 2026-12-04

### Performance
- Intercepted TLS: browsers now resume sessions (shared server configs with
  session tickets), and concurrent connections to a new host sign one leaf
  certificate instead of one each. Upstream TLS client configs are shared so
  reconnects to origins resume too.
- Image classifier: scores are cached by image content, so a thumbnail or
  sprite served repeatedly runs the model once.
- MAC-based policies no longer stall requests while the neighbor table is
  rescanned: the scan runs in the background, and an unknown device triggers
  an early refresh (within 2 s instead of up to 30 s).
- Proxy authentication: PBKDF2 no longer blocks an async worker, and a
  rejected password is not re-verified for 5 s.

### Fixed
- SOCKS5 UDP: after a destination was idle for 2 minutes its replies were no
  longer relayed to the client; the session now reopens.
- Proxy listeners cap concurrent client connections (4096) and close
  connections that do not send request headers within 30 s (slowloris).

### Changed
- Image classifier defaults, measured on a labelled set (ROC-AUC 0.979 ->
  0.996): every image now runs through the model (the skin-tone prefilter
  skipped real nudity and saved little time), the `sexy` class no longer
  counts toward the score, and the default threshold is 0.45 (was 0.4). At
  the new default 2.2 % of safe photos are flagged instead of 4.8 %, recall
  rises from 96 % to 97 %, and fewer lingerie/swimwear images are blurred
  (46 % instead of 58 %). Policies that set `threshold` keep it.
- Image blur: much stronger and the same at any size (thumbnails stayed
  recognisable), desaturated, keeps transparency (PNG), and a flagged image
  that cannot be re-encoded is replaced by the checkerboard instead of being
  passed through.

### Tools
- `examples/eval_images.rs`: an evaluation harness for the image classifier
  (ROC-AUC, precision/recall, latency).
- `examples/eval_text.rs` and `tools/hf_text_to_onnx.py`: compare the text
  classifier with a BERT-family model exported to ONNX.

## [0.1.3] - 2026-12-03

### Release process
- `scripts/release.sh` and [docs/releasing.md](docs/releasing.md): one
  documented way to cut a release.
- The release workflow checks that `Cargo.lock` matches `Cargo.toml` and that
  the tag is on `main`; CI checks the lockfile on every pull request.
- Research notes on classifiers and post-port optimisations in `docs/research/`.
- A pre-release tag (`v0.2.0-rc.1`) now needs the same version in
  `Cargo.toml`, so the binary reports what it was released as.

### Fixed
- Image classifier: animations are scored on frames spread across the first
  12 (first and last included); a benign first frame no longer hides a short GIF.
- Text classifier: evidence is weighed per 300 words and the keyword prefilter
  needs one hit per 250 words on long pages, so ordinary encyclopedia articles
  are no longer blocked. The Tools scan uses the same decision as the filter.
- A pass-through user agent or include-mode bypass no longer skips the host
  block list and DoH filter on plain HTTP.
- `upstream_proxy` / `upstream_auth` are now used (CONNECT for TLS, tunnels,
  SOCKS and DoH; absolute form for plain HTTP) and apply live.
- URL path patterns without a port also match the site on another port.
- Management server: with sign-in off, requests whose `Host` is not an IP,
  localhost, `mgmt_host` or the machine name are refused (DNS rebinding).
- Policy views, simulator and backup show the enforced set, including the last
  good version of a broken file with `load_error`; restore deletes every
  policy not in the backup.
- Runtime directories not set in `settings.json` are rooted beside the config
  directory instead of the working directory.

### Added
- Embedded SVG favicon.
- Offline end-to-end tests for every policy area and the upstream proxy.

## [0.1.2] - 2026-12-02

### Fixed
- A malformed policy file no longer disables every policy; bad files are
  reported (`/api/policy-errors`, dashboard) and keep their last good version.
- Proxy auth covers HTTPS; MAC-only policies are no longer catch-alls.
- Host matching ignores case and a trailing dot; a bare domain covers its
  subdomains. DoH filtering applies to spliced hosts.
- Management hardening: default `mgmt_host` 127.0.0.1, cross-origin mutations
  refused, revocable sessions with login throttling, secrets omitted from
  backups by default, restore replaces policies.
- Changing the management address no longer fails with "address in use".

### Added
- Settings: URL category lists (download, update, delete); the policy editor
  can download missing categories.
- CLI: `categories`, `adblock` and `oui` share `list | update | delete`.

## [0.1.1] - 2026-12-02

### Fixed
- Corrupt tray icon that made the tray panic.
- `run` no longer starts the tray on Windows; use `webfilter tray`.

### Changed
- Release builds use a reusable workflow; macOS archives are added after the
  release is published, so a slow macOS runner no longer blocks it.

## [0.1.0] - 2026-12-02

First release. Proxy engine (HTTP/1.1 and
HTTP/2 MITM, CONNECT, SOCKS4/5, transparent, ICAP), filtering addons, image
and text classifiers, ad blocking, management UI and API, TUN and gateway
capture, CLI, tray and Windows service.

[Unreleased]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.7...HEAD
[0.1.7]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Yjlion/rusty-web-filter/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Yjlion/rusty-web-filter/releases/tag/v0.1.0
