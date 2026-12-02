---
title: REST API
nav_order: 7
---

# REST API
{: .no_toc }

The management server exposes a JSON API under `/api`. It is the same API
gowebfilter has, with a few additions (marked **new**).

1. TOC
{:toc}

## Authentication

When `auth_enabled` is on, send `POST /api/login` with
`{"password": "..."}` to get a session cookie, and `POST /api/logout` to
end it. Requests without a session are rejected, and browsers are
redirected to `/login.html`. `GET /api/auth-status` reports whether a login
is needed.

`/metrics` also accepts `Authorization: Bearer <metrics_token>`.

Routes that change state (shown below with ✎) are refused while the
[MDM lock](configuration.html#managed-mdm-lock) is on.

## Status

| Method | Path | |
|---|---|---|
| GET | `/health` | `{"status":"ok"}` |
| GET | `/metrics` | Prometheus metrics |
| GET | `/api/version` | Build version |
| GET | `/api/status` | Proxy status, listeners, policy count |
| GET | `/api/tun2socks/status` | TUN capture status |
| GET | `/api/gateway/status` | Gateway mode status |

## Policies and settings

| Method | Path | |
|---|---|---|
| GET | `/api/policies` | All policies |
| POST ✎ | `/api/policies` | Create a policy (full JSON body) |
| GET | `/api/policies/{name}` | One policy |
| PUT ✎ | `/api/policies/{name}` | Replace a policy. Renaming is allowed |
| DELETE ✎ | `/api/policies/{name}` | Delete a policy |
| GET | `/api/settings` | Current settings (secrets redacted) |
| PUT ✎ | `/api/settings` | Partial update; returns `restart_required` |

Policy changes are recorded in the audit log (`kind=policy_changes`).

## Logs and analytics

| Method | Path | |
|---|---|---|
| GET | `/api/logs?kind=blocks\|requests\|policy_changes&limit=N` | Most recent entries |
| GET | `/api/logs/export?kind=…&format=csv\|xlsx&start=YYYY-MM-DD&end=YYYY-MM-DD` | Download |
| GET | `/api/analytics?hours=24` | Totals, top domains, per filter, timeline, per device (1 to 720 hours) |

## Lists

| Method | Path | |
|---|---|---|
| GET | `/api/categories` | Installed and available URL categories |
| POST ✎ | `/api/categories/{name}` | Download one category (**new**) |
| DELETE ✎ | `/api/categories/{name}` | Remove one category (**new**) |
| POST ✎ | `/api/categories/update` | Refresh installed categories (**new**) |
| GET | `/api/adblock/lists` | Ad-block lists and their status |
| POST ✎ | `/api/adblock/lists/{name}/update` | Download one list |
| DELETE ✎ | `/api/adblock/lists/{name}` | Remove one list |
| POST ✎ | `/api/adblock/update` | Refresh every list in use |

## Certificates and backup

| Method | Path | |
|---|---|---|
| GET | `/api/ca-cert` | The CA certificate to install on clients |
| GET | `/api/certs/export` | CA certificate and key |
| POST ✎ | `/api/certs/import` | Replace the CA |
| GET | `/api/backup` | Settings and policies as one JSON document (**new**) |
| POST ✎ | `/api/backup/restore` | Restore a backup (**new**) |

## Tools

| Method | Path | |
|---|---|---|
| POST | `/api/tools/scan` | Score a URL's text and images |
| POST | `/api/tools/youtube` | Decode a YouTube URL |
| POST | `/api/tools/doh` | Query a DoH resolver |
| POST | `/api/tools/policy-simulate` | `{"client_ip": "...", "url": "..."}` → which policy matches and why |
| GET | `/api/tools/public-ip` | Public IP |
| GET | `/api/tools/neighbors` | LAN neighbours (IP, MAC, vendor) |
| GET | `/api/tools/classifier-health` | Whether the models loaded |

## Client configuration

| Path | |
|---|---|
| `/proxy.pac`, `/wpad.dat` | Proxy auto-config |

## Example

```bash
# Block a site for the "kids" policy
curl -s localhost:8000/api/policies/kids \
  | jq '.url_filter.block += ["example.com"]' \
  | curl -s -X PUT localhost:8000/api/policies/kids --data-binary @-
```
