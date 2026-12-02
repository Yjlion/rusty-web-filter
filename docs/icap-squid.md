---
title: ICAP with Squid
nav_order: 9
---

# ICAP with Squid

If you already run Squid, it can hand requests and responses to the filter
over ICAP instead of the clients connecting to the filter directly.

1. Add an ICAP listener to `proxy_listen`, for example `"icap@127.0.0.1:1344"`
   (or `icaps@` for TLS).
2. Configure Squid with both a `reqmod` and a `respmod` service, and
   **`icap_send_client_ip on`**. Without it, every client appears as Squid's
   own address and per-device policies stop working.

The repository has ready-made Squid configurations in
[`docs/examples/squid`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid):

| File | Setup |
|---|---|
| [`common-icap.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/common-icap.conf) | ICAP wiring shared by all the examples |
| [`1-forward.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/1-forward.conf) | Plain forward proxy (HTTPS stays opaque) |
| [`2-ssl-bump.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/2-ssl-bump.conf) | Squid decrypts everything (bump all) |
| [`3-peek-and-splice.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/3-peek-and-splice.conf) | Decrypt selectively, splice banks and similar sites |
| [`4-transparent-intercept.conf`](https://github.com/Yjlion/rusty-web-filter/blob/main/docs/examples/squid/4-transparent-intercept.conf) | Intercepting Squid on a router |

With ICAP, Squid does the TLS work, so clients trust Squid's CA rather than the
filter's. ICAP-specific settings (preview size, body limit, whether to trust
`X-Client-IP`) are in the [`icap` block](configuration.html#icap-icap).
