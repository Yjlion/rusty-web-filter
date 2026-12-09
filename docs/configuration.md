---
title: Configuration
nav_order: 3
---

# Configuration
{: .no_toc }

1. TOC
{:toc}

Global settings live in `config/settings.json`. Choose a different file
with `--settings` or `$WEBFILTER_SETTINGS`. The schema is identical to
gowebfilter's. Everything can also be edited in the UI under **Settings**,
or through `PUT /api/settings`.

![Settings page]({{ '/screenshots/settings.png' | relative_url }})

## What applies live

Nearly every change applies immediately. Listeners are rebound, the
management server restarts on its new address, and TUN/gateway capture is
torn down and re-applied. Only three fields need a process restart:

| Field | Why |
|---|---|
| `cert_dir` | The CA key pair is loaded once |
| `logs_dir` | The log database is opened once |
| `policies_dir` | The policy file watcher root |

`PUT /api/settings` returns `restart_required: [...]`, which lists any of
these fields that changed. Until a restart, the running process keeps the
old values.

## Listeners: `proxy_listen`

A list of `[mode@]host:port` entries. Default: `["0.0.0.0:8080", "socks5@127.0.0.1:1080"]`.

| Entry | Meaning |
|---|---|
| `0.0.0.0:8080` | HTTP proxy (also handles HTTPS through `CONNECT`) |
| `[::]:8080` | The same, IPv6 |
| `https@0.0.0.0:8443` | HTTP proxy wrapped in TLS |
| `socks5@127.0.0.1:1080` | SOCKS5 (CONNECT and UDP ASSOCIATE) |
| `socks4@0.0.0.0:1081` | SOCKS4 / 4a |
| `tls@…`, `tls+socks5@…`, `tls+socks4@…` | SOCKS wrapped in TLS |
| `transparent@0.0.0.0:8081` | Transparent proxy (Linux; uses `SO_ORIGINAL_DST`) |
| `icap@127.0.0.1:1344` / `icaps@…` | ICAP service for Squid ([guide](icap-squid.html)) |

The TLS variants present a certificate signed by the filter's own CA.

## Settings reference

### Management server

| Key | Default | |
|---|---|---|
| `mgmt_host`, `mgmt_port` | `127.0.0.1`, `8000` | Address of the UI and API. Set `0.0.0.0` to manage from other devices, and turn on sign-in when you do: the dashboard warns while the UI is reachable from the network without a password. `WEBFILTER_MGMT_HOST` sets the value written on first run (the Docker image uses `0.0.0.0`) |
| `mgmt_tls` | `false` | Serve the UI over HTTPS |
| `mgmt_cert_file`, `mgmt_key_file` | empty | Certificate to use; if empty, one is issued by the CA |
| `mgmt_hostname` | `web.filter` | Hostname that clients going through the proxy can use to reach the UI |
| `mgmt_hostname_ip` | empty | IP that `mgmt_hostname` resolves to for clients |
| `auth_enabled`, `password_hash`, `secret_key` | off | UI login. Set the password in the UI. Backups leave these out unless asked to include them |
| `ui_language` | `en` | Language of the UI and the block page |
| `metrics_enabled`, `metrics_token` | on, empty | `/metrics`. Scrapers can send the token as a bearer token |

### Storage and logs

| Key | Default | |
|---|---|---|
| `cert_dir` | `./certs` | `ca.crt` / `ca.key` |
| `policies_dir` | `./policies` | One JSON file per policy |
| `categories_dir` | `./categories` | Downloaded category lists |
| `logs_dir` | `./logs` | SQLite log database |
| `log_blocks`, `log_requests` | `true` | What gets logged |
| `log_retention_days` | `30` | Pruned on a timer. `0` keeps everything; negative values are refused. The audit log is kept for at least a year |
| `default_policy` | `null` | Name of the policy for clients that no MAC, IP, range or catch-all policy matched |

### Proxy behaviour

| Key | |
|---|---|
| `upstream_proxy`, `upstream_auth` | Forward through another HTTP proxy: `host:port` or `http://[user:pass@]host[:port]`, credentials `user:pass`. Plain HTTP is sent to it in absolute form; HTTPS, spliced tunnels, SOCKS and DoH lookups go through `CONNECT`. Loopback destinations and transparent/TUN-captured connections stay direct. Applies live |
| `proxy_auth_enabled`, `proxy_auth_username`, `proxy_auth_password_hash` | Require Basic auth on the proxy. Verified credentials are cached |
| `pac_proxy_host`, `pac_direct_hosts`, `pac_direct_ips` | Contents of `/proxy.pac` and `/wpad.dat` |

### Ad blocking: `adblock`

| Key | Default | |
|---|---|---|
| `dir` | `./adblock` | Downloaded filter lists |
| `update_hours` | `24` | Refresh interval |
| `custom_lists` | `[]` | Extra lists: `[{"name": "...", "url": "..."}]` |

Which lists each client uses is set per policy.

### Capture: `tun2socks` and `gateway`

See [TUN capture and gateway mode](capture.html).

### ICAP: `icap`

| Key | Default | |
|---|---|---|
| `preview_size` | `4096` | Preview size the service asks for in its OPTIONS reply (Squid's own `icap_preview_size` applies too) |
| `max_body_bytes` | `8388608` | Most body bytes held per message. Larger bodies are relayed back to Squid unchanged and uninspected, never cut |
| `normalize_accept_encoding` | `true` | Ask origins for encodings the filter can decode |
| `trust_client_ip_header` | `true` | Use Squid's `X-Client-IP` for policy matching |

### Other

| Key | |
|---|---|
| `oui_path` | Override the embedded MAC-vendor table |
| `disable_tray` | Accepted for compatibility and ignored: `run` never shows a tray, use `webfilter tray` |

## Managed (MDM) lock

If `config/managed.json` (next to `settings.json`) contains
`{"managed": true, "settings_locked": true}`, every mutating API route
answers *"Settings are managed by your organization"*. Read-only routes keep
working. This file cannot be written through the API.

## Logging

The process log goes to stderr. Set its verbosity with `WEBFILTER_LOG`, for
example `WEBFILTER_LOG=debug` or `WEBFILTER_LOG=webfilter_core::proxy=trace`.
