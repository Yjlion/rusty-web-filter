---
title: ICAP with Squid
nav_order: 9
---

# ICAP with Squid
{: .no_toc }

1. TOC
{:toc}

If you already run Squid, it can hand requests and responses to the filter
over ICAP (RFC 3507) instead of the clients connecting to the filter
directly. Squid does the proxying and the TLS work. The filter runs the same
policies, filters and logs as in its other modes.

## Setup

1. Add an ICAP listener to `proxy_listen`: `"icap@127.0.0.1:1344"`, or
   `"icaps@…"` for ICAP over TLS (see [below](#icap-over-tls)).
2. Configure Squid with both a `reqmod_precache` and a `respmod_precache`
   service, and **`icap_send_client_ip on`**. Without it, every client
   appears as Squid's own address and per-device policies stop working.
3. Keep `bypass=off` on both services so traffic is not let through
   unfiltered when the filter is down. Squid then answers with an error
   page instead.

The repository has ready-made Squid configurations in
[`docs/examples/squid`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid).
They are tested as shipped against Squid 6.13 (see [Testing](#testing)):

| File | Setup |
|---|---|
| [`common-icap.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/common-icap.conf) | ICAP wiring shared by all the examples |
| [`1-forward.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/1-forward.conf) | Plain forward proxy (HTTPS stays opaque) |
| [`2-ssl-bump.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/2-ssl-bump.conf) | Squid decrypts everything (bump all) |
| [`3-peek-and-splice.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/3-peek-and-splice.conf) | Decrypt selectively, splice banks and similar sites |
| [`4-transparent-intercept.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/4-transparent-intercept.conf) | Intercepting Squid on a router |

For the bumping setups (2 to 4), clients trust Squid's CA rather than the
filter's. Before the first start, create the CA and Squid's certificate
database (the commands are at the top of `2-ssl-bump.conf`).
`security_file_certgen -c` does not create `/var/lib/squid` on Debian, and
the database must be owned by Squid's user (`proxy`).

ICAP-specific settings (preview size, body limit, whether to trust
`X-Client-IP`) are in the [`icap` block](configuration.html#icap-icap).

## What the filter sees

| Traffic | REQMOD (request) | RESPMOD (response) |
|---|---|---|
| Plain HTTP, any method | URL, headers and request body: URL, category and host rules, SafeSearch and YouTube rewrites, the block page | Status, headers and body: text and image filters, censoring, ad-block cosmetics |
| HTTPS, not bumped (setup 1, spliced hosts in setup 3) | Only the `CONNECT host:443`: host and category rules | Nothing |
| HTTPS, bumped (setups 2 to 4) | The `CONNECT`, then every decrypted request as for plain HTTP | As for plain HTTP |
| HTTPS, intercepted (setup 4) | A `CONNECT` to the server's **IP address** (Squid has no host name yet), then the decrypted requests | As for plain HTTP |

Consequences:

- **Spliced or opaque HTTPS gets host-level filtering only.** Path rules
  (`*/forbidden`) and content filters never see inside those tunnels.
- **A blocked HTTPS host is refused at the `CONNECT`** with a 403 in setups
  1 to 3, even when Squid would bump the connection: Squid passes the
  filter's answer back as the `CONNECT` reply and does not bump to show it.
  Browsers show a connection error, not the block page. In setup 4 the
  `CONNECT` names only the IP address, so the block comes from the first
  decrypted request and the browser shows the block page.
- **The client's address comes from `X-Client-IP`**, which Squid sends with
  `icap_send_client_ip on`. With `trust_client_ip_header` off the filter
  uses the connecting address, which is Squid's own.

## Bodies, preview and 204

- **Preview.** With `icap_preview_enable on`, Squid sends the first
  `icap_preview_size` bytes of each body first. The filter decides on the
  headers and the preview where it can: for nearly all requests and for
  responses no filter wants to read (binaries, video) it answers `204` at
  once and Squid streams the rest of the body itself. It asks for the rest
  (`100 Continue`) only when a filter needs the whole body, for example to
  censor an HTML page, or when it rewrote a request that has a body.
- **Without `Allow: 204`.** Squid leaves `Allow: 204` out when it cannot
  keep a copy of the body. In the tests that happened for the large and the
  chunked messages. The filter then echoes the message back unchanged. A
  `204` remains allowed in answer to a preview (RFC 3507 section 4.5).
- **Large bodies.** The filter holds at most `max_body_bytes` of a body.
  When a body is larger, it stops inspecting and relays the body back to
  Squid chunk by chunk, unchanged, without cutting it. Header changes (for
  example a rewritten `Accept-Encoding`) still apply. Raise `max_body_bytes`
  if large pages must be filtered.
- **Compressed responses.** With `normalize_accept_encoding` on, requests
  only ask for encodings the filter can decode. Responses it rewrites are
  sent back decoded, without `Content-Encoding`.

## ICAP over TLS

Add an `icaps@` listener and point Squid at it with `icaps://` and the
filter's CA (`ca.crt` in `cert_dir`). The filter presents a certificate
minted by that CA for the address Squid connects to:

```
icap_service wf_req  reqmod_precache  icaps://127.0.0.1:11344/reqmod  bypass=off tls-cafile=/etc/squid/webfilter-ca.pem
icap_service wf_resp respmod_precache icaps://127.0.0.1:11344/respmod bypass=off tls-cafile=/etc/squid/webfilter-ca.pem
```

## Running Squid in Docker

Docker gives containers a very high open-files limit, and Squid sizes its
descriptor table from it. It then dies at start with
`FATAL: xcalloc: Unable to allocate 1073741816 blocks`. Start it with
`--ulimit nofile=65536:65536`, or set `max_filedescriptors` in `squid.conf`.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `essential ICAP service is down after an options fetch failure` in Squid's `cache.log` | The filter is not listening where `icap_service` points, or TLS failed (wrong `tls-cafile` for `icaps`) |
| Every client gets the same policy | `icap_send_client_ip on` is missing, or `trust_client_ip_header` is off |
| `ERROR: No forward-proxy ports configured`, then a `FATAL` at start | Intercept-only configuration. Squid 6 needs one ordinary `http_port`, as in `4-transparent-intercept.conf` |
| `Cannot create /var/lib/squid/ssl_db` | Create `/var/lib/squid` and the database before starting Squid (see `2-ssl-bump.conf`) |
| HTTPS sites blocked by path rules still load | The connection is spliced or not bumped, so only host rules apply (see [What the filter sees](#what-the-filter-sees)) |

## Testing

`tests/squid/run.sh` runs the examples as shipped through Squid 6.13
(Debian trixie, `squid-openssl`) and the filter, in Docker, with no other
dependencies. It uses four containers on one network: an origin server,
Squid (sharing its network namespace with the filter, because the examples
point ICAP at `127.0.0.1`), the filter, and a curl client. Setup 4 routes
the client through Squid with an iptables `REDIRECT`, as a router would.

```bash
tests/squid/run.sh                    # every setup (builds the binary with docker/dev.sh)
tests/squid/run.sh 2-ssl-bump         # one setup
WEBFILTER_BIN=target/x86_64-unknown-linux-musl/debug/webfilter tests/squid/run.sh
                                      # a binary built elsewhere: static musl, or glibc <= 2.41
```

Each setup runs this matrix over HTTP, and also over HTTPS where Squid
bumps:

| Check | Expected |
|---|---|
| `GET`, `HEAD`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` | Reach the origin with method and body intact |
| `POST` of 100 B, 50 kB (past the preview) and 2 MB (past `max_body_bytes`) | Body arrives byte for byte (SHA-256 checked) |
| The same `POST`s with an `Accept-Encoding` the filter rewrites | Rewritten head, body intact |
| HTML with a profanity, plain and gzip | Censored |
| URL path rule, blocked host | Block page (a 403 `CONNECT` for blocked HTTPS hosts, see above) |
| 3 MB download with a length, chunked 3 MB download, 200 kB and chunked 3 MB HTML | Arrive byte for byte |
| Setup 1: HTTPS | Tunnelled, the `CONNECT` of a blocked host is refused, paths are not visible |
| Setup 3: spliced `bank.example` | Origin certificate, paths not visible |
| Filter request log | Every row has the client's address, none has Squid's |
| Squid `cache.log`, filter log | No ICAP errors |

Two more runs repeat a setup with ICAP over TLS (`1-forward:icaps`) and
with Squid's preview turned off (`2-ssl-bump:nopreview`). The second makes
Squid send whole bodies without `Allow: 204`, so large messages go through
the filter's echo and relay path. The script prints one PASS/FAIL line per
check and keeps Squid's ICAP transaction log (method, outcome such as
`ICAP_ECHO` or `ICAP_MOD`, status) in `tests/squid/.out/`. CI runs it on
every push.

Results (December 2026, Squid 6.13): all 216 checks pass.

| Run | Checks |
|---|---|
| `1-forward` | 25 |
| `2-ssl-bump` | 41 |
| `3-peek-and-splice` | 43 |
| `4-transparent-intercept` | 41 |
| `1-forward:icaps` | 25 |
| `2-ssl-bump:nopreview` | 41 |
