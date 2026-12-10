---
title: REST API
nav_order: 7
---

# REST API
{: .no_toc }

The management server exposes a JSON API under `/api`. Endpoints added
since the first release are marked **new**.

1. TOC
{:toc}

## Authentication

When `auth_enabled` is on, send `POST /api/login` with
`{"password": "..."}` to get a session cookie, and `POST /api/logout` to
end it. Each login gets its own session; logout revokes it, changing the
password revokes all of them, and sessions do not survive a restart. After
five wrong passwords from one address, logins from it are refused with
`429` for a growing interval (up to five minutes). Requests without a session are rejected, and browsers are
redirected to `/login.html`. `GET /api/auth-status` reports whether a login
is needed.

`/metrics` also accepts `Authorization: Bearer <metrics_token>`.

Routes that change state (shown below with ✎) are refused while the
[MDM lock](configuration.html#managed-mdm-lock) is on.

Browsers always send an `Origin` header on cross-site `POST`, `PUT` and
`DELETE` requests. Such requests are refused with `403` unless the origin is
the management server itself, so a web page on another site cannot change
settings through an administrator's browser. Clients that send no `Origin`
(curl, scripts) are not affected.

## Status

| Method | Path | |
|---|---|---|
| GET | `/health` | `{"status":"ok"}` |
| GET | `/metrics` | Prometheus metrics |
| GET | `/api/version` | Build version |
| GET | `/api/status` | Proxy status, listeners, `policy_count`, and `warnings` (**new**): an unprotected management UI, policy files that failed to load, an unreachable DNS filter, ad-block lists not ready |
| GET | `/api/tun2socks/status` | TUN capture status |
| GET | `/api/host-capture/status` | Host capture status (**new**): `backend`, `backend_supported`, `ebpf_compiled_in`, `active`, `transparent_port`, `queue_num`, `counters` (nfqueue), `last_error` |
| GET | `/api/gateway/status` | Gateway mode status. **New** fields: `backend`, `backend_supported`, `queue_num` and `counters` (`steered`, `passed`, `rejected`, `dns_answers`) for the nfqueue backend |

## Policies and settings

| Method | Path | |
|---|---|---|
| GET | `/api/policies` | All policies that loaded |
| GET | `/api/policy-errors` | Policy files that could not be loaded (**new**) |
| POST ✎ | `/api/policies` | Create a policy (full JSON body; invalid IPs, MACs, thresholds or times are refused with `400`) |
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
| GET | `/api/logs/export?kind=…&format=csv\|xlsx&start=…&end=…` | Download. `start`/`end` are local dates (`YYYY-MM-DD`, whole days) or Unix seconds. CSV cells that a spreadsheet would run as formulas are prefixed with `'` |
| GET | `/api/analytics?hours=24` | Totals, top domains, per filter, timeline, per device (1 to 720 hours) |

## Lists

| Method | Path | |
|---|---|---|
| GET | `/api/categories` | Installed and available URL categories; `lists` gives each with `installed`, `count` and `updated`, `in_use` the ones policies use, `source` the download URL |
| POST ✎ | `/api/categories/{name}/update` | Download or refresh one category (**new**; `POST /api/categories/{name}` also works) |
| DELETE ✎ | `/api/categories/{name}` | Remove one category (**new**) |
| POST ✎ | `/api/categories/update` | Refresh installed categories and those policies use; `?all=1` downloads every known category (**new**) |
| GET | `/api/adblock/lists` | Ad-block lists and their status |
| POST ✎ | `/api/adblock/lists/{name}/update` | Download one list |
| DELETE ✎ | `/api/adblock/lists/{name}` | Remove one list |
| POST ✎ | `/api/adblock/update` | Refresh every list in use |

## Certificates and backup

| Method | Path | |
|---|---|---|
| GET | `/api/ca-cert` | The CA certificate to install on clients |
| GET | `/api/certs/export` | CA certificate and key. With sign-in off, only from the server itself |
| POST ✎ | `/api/certs/import` | Replace the CA |
| GET | `/api/backup` | Settings and policies as one JSON document (**new**). Password hashes and the session key are left out unless `?include_secrets=1` (with sign-in off, only from the server itself) |
| POST ✎ | `/api/backup/restore` | Restore a backup (**new**): the policy set becomes the backup's (policies it lacks are deleted); a backup without secrets keeps the current password |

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
