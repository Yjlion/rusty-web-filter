---
title: Management UI
nav_order: 6
---

# Management UI
{: .no_toc }

The UI is served on `mgmt_host:mgmt_port` (default `127.0.0.1:8000`), and is
embedded in the binary. It works offline, with no CDN. The theme (light,
dark or automatic), the accent colour and the language are selected from the
sidebar.

1. TOC
{:toc}

## Dashboard

Shows proxy status, the policy list with each policy's active filters, and
recent blocks and requests. A **Needs attention** box lists problems that
leave traffic unfiltered or the UI open: a policy file that failed to load,
an unreachable DNS filter, ad-block lists not yet downloaded or compiling,
and a management UI reachable from the network without a password.

![Dashboard]({{ '/screenshots/dashboard.png' | relative_url }})

![Dashboard, dark theme]({{ '/screenshots/dashboard-dark.png' | relative_url }})

## Policies

Lists all policies. Each one can be edited, cloned or deleted.

![Policies]({{ '/screenshots/policies.png' | relative_url }})

The policy editor has one card per filter. Use **Scan network** to fill in
MAC addresses of devices on the LAN, and the ad-block and category sections
to download lists (**Download category lists** when none are installed, or
**Download** next to a single category). See [Policies](policies.html) for what each option does.

![Policy editor]({{ '/screenshots/policy-editor.png' | relative_url }})

![Policy editor, dark theme]({{ '/screenshots/policy-editor-dark.png' | relative_url }})

## Logs

Has three tabs: blocks, all requests, and policy changes (the audit log).
Logs can be filtered, auto-refreshed, and exported to CSV or Excel (XLSX) for a date
range.

![Logs]({{ '/screenshots/logs.png' | relative_url }})

## Analytics

Shows totals and block rate, the top blocked domains, blocks per filter, an
hourly timeline, and a per-device breakdown.

![Analytics]({{ '/screenshots/analytics.png' | relative_url }})

## Tools

- **Classifier health:** checks that the text and image models loaded.
- **NSFW URL scanner:** fetches a page and scores its text and images.
- **YouTube decoder:** resolves a video or channel URL to its channel ID.
- **DNS / DoH query:** tests a domain against a DoH resolver.
- **Policy simulator:** shows which policy a client IP gets for a URL, and why.
- **Public IP:** the address the filter's traffic leaves from.

![Tools]({{ '/screenshots/tools.png' | relative_url }})

## Settings

Covers listeners, TUN capture, upstream proxy, the management server and its
HTTPS, PAC/WPAD, UI and proxy authentication, monitoring, ad-block and
URL category lists, CA import and export, and configuration backup and
restore. **URL Category Lists** shows every known category with its domain
count and date, and downloads, refreshes or deletes them one at a time or
all at once. Gateway mode is set in
`settings.json` (see [TUN capture & gateway](capture.html)).
Almost every change applies without a restart (see
[Configuration](configuration.html)).

![Settings]({{ '/screenshots/settings.png' | relative_url }})

## Reaching the UI through the proxy

Clients that use the proxy can open `http://web.filter/` (`mgmt_hostname`).
The proxy sends that hostname to the management server.

## Regenerating these screenshots

```bash
cargo build -p webfilter
node scripts/screenshots.cjs target/debug/webfilter screenshots
```

The script needs Playwright and internet access. It starts the binary in a
temporary directory with sample policies and sends a few requests through it
so that logs and analytics have data. If Playwright's own browser isn't
installed, set `CHROMIUM=/path/to/chromium`.
