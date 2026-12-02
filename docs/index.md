---
title: Home
layout: home
nav_order: 1
---

# rusty-web-filter
{: .fs-9 }

A parental-control web filter in **one self-contained binary**: a
TLS-intercepting proxy with per-device policies, content classifiers, ad
blocking, logs and a browser management UI.
{: .fs-6 .fw-300 }

[Download](https://github.com/Yjlion/rusty-web-filter/releases/latest){: .btn .btn-primary .fs-5 .mb-4 .mb-md-0 .mr-2 }
[Get started](installation.html){: .btn .fs-5 .mb-4 .mb-md-0 .mr-2 }
[View on GitHub](https://github.com/Yjlion/rusty-web-filter){: .btn .fs-5 .mb-4 .mb-md-0 }

![Dashboard]({{ '/screenshots/dashboard.png' | relative_url }})

## What it does

- **Per-device policies.** Each client is matched by MAC address, IP, CIDR
  range or a catch-all policy. Policies can follow a weekly schedule.
- **TLS interception.** Speaks HTTP/1.1 and HTTP/2 to browsers and to origin
  servers. Banking and other sensitive sites can be spliced through without
  decryption, per policy.
- **Filters**
  - URL allow/block lists and shared category lists
  - ad and tracker blocking with EasyList-style lists and element hiding
  - SafeSearch, with optional blocking of the image, video and AI tabs
  - YouTube channel filtering
  - DNS-over-HTTPS classification
  - QUIC/DoT/DoQ blocking
  - an adult-text classifier with a multilingual profanity censor
  - an NSFW image classifier that blurs or blocks flagged images
- **Many ways in.** HTTP and HTTPS proxy, SOCKS4/4a, SOCKS5 with UDP, a
  transparent proxy, ICAP for Squid, built-in TUN capture of the host's own
  traffic, and a Linux gateway mode for a whole LAN.
- **Management UI.** Includes a policy editor, logs and analytics, diagnostic
  tools, PAC/WPAD, CA import and export, and backup and restore. Also exposes
  `/metrics` and `/health`.
- **Runs anywhere.** Single static binary for Linux (x86_64, arm64), Windows
  and macOS. Also includes a system tray, a Windows service, systemd units and a Docker image.

It is a drop-in replacement for
[gowebfilter](https://github.com/Yjlion/gowebfilter). It reads the same
settings, policies, CA and log database. See
[Migrating from gowebfilter](migrating-from-gowebfilter.html).

## Quick start

```bash
# Linux / macOS: unpack a release archive, then
./webfilter run
```

1. Open <http://127.0.0.1:8000> for the management UI.
2. Point clients at `127.0.0.1:8080` as their HTTP(S) proxy.
3. Install `certs/ca.crt` as a trusted root on each client. It can also be
   downloaded from the UI.

The full walkthrough is in [Installation](installation.html).
