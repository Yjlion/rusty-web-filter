---
title: Migrating from gowebfilter
nav_order: 10
---

# Migrating from gowebfilter

rusty-web-filter is a drop-in replacement. Point the new binary at an
existing install directory:

```bash
./webfilter run --settings /path/to/gowebfilter/config/settings.json
```

It reads these as they are:

- `config/settings.json` and `policies/*.json` (same schema)
- the CA (`certs/ca.crt`, `certs/ca.key`), so clients don't need a new certificate
- the SQLite log database
- the REST API and UI, so scripts and bookmarks keep working

The `tun2socks` settings block now configures the built-in TUN capture, and
gains an `ipv6` switch. No external `tun2socks` binary is downloaded.

## What changed

The Go version made several choices because of Go and `CGO_ENABLED=0`
limits. This rewrite doesn't carry them over:

| gowebfilter | rusty-web-filter |
|---|---|
| Hand-written pure-Go neural network running a custom `model.bin` | Standard ONNX model run by [tract](https://github.com/sonos/tract); same weights, checked against the same reference outputs |
| Pure-Go SQLite translation | Real SQLite, statically linked |
| TUN capture by supervising an external `tun2socks` binary | In-process TCP/IP stack; nothing to download |
| MITM spoke HTTP/1.1 only | HTTP/2 negotiated with clients and origins |
| Only gzip responses could be inspected | gzip, deflate, brotli and zstd decoded; uninspected bodies stream through untouched |
| Every response body buffered in memory | Only bodies a filter inspects are buffered; downloads and video stream |
| Hand-written ABP parser that skipped unsupported rules | Brave's adblock-rust engine (much wider syntax coverage) |
| MITM exclusions applied to every client | MITM exclusions and include-mode follow each client's own policy |
| Listener, management, TLS and capture changes needed a restart | Applied live; only `cert_dir`, `logs_dir` and `policies_dir` need a restart |
| Gateway and TUN capture IPv4 only | IPv4 and IPv6 |
| Proxy auth ran PBKDF2 on every plain-HTTP request | Verified credentials are cached |
| Log pruning every 500 inserts; audit log never pruned | Timed pruning with incremental vacuum; audit log kept at least a year |
| Animated GIF/WebP scored on the first frame | Several frames scored |
| No category download/delete or backup in the desktop API | `POST/DELETE /api/categories/{name}`, `/api/categories/update`, `/api/backup`, `/api/backup/restore` |

Not ported: the Android app. The engine is a library crate (`webfilter-core`),
so a binding can be added later.
