---
title: TUN capture & gateway
nav_order: 5
---

# TUN capture and gateway mode
{: .no_toc }

These modes filter traffic without setting a proxy on each client.

1. TOC
{:toc}

Both modes need elevated privileges: root or `CAP_NET_ADMIN` on Linux, and
Administrator on Windows. Under systemd, install the capability drop-in with
`packaging/install.sh <binary> --capture`, or copy `packaging/capture.conf`
to `/etc/systemd/system/webfilter.service.d/`.

Both modes can be turned on and off from **Settings** without restarting.

## TUN capture: this machine's own traffic

Creates a virtual network device and sends the host's own TCP traffic
through the filter. The TCP/IP stack runs inside the process, so no external
`tun2socks` binary is needed. The settings key is still called `tun2socks`
for compatibility with older configs.

```json
"tun2socks": {
  "enabled": true,
  "device_name": "webfilter-tun",
  "tun_address": "198.18.0.1",
  "tun_netmask": "255.254.0.0",
  "auto_routes": true,
  "bypass_cidrs": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
  "ipv6": true
}
```

| Key | |
|---|---|
| `auto_routes` | Linux: manage routes automatically (see below). On other platforms, add routes to the device yourself |
| `bypass_cidrs` | Destinations that never enter the TUN (the LAN by default) |
| `ipv6` | Capture IPv6 as well. If the host has IPv6 disabled, IPv4 is still captured |
| `dns_servers` | Windows only: DNS servers set on the adapter |
| `interface_name` | Windows: the adapter name |

On **Linux**, routing uses a private table (`8888`) and an fwmark
(`0x5745`). The filter's own outbound sockets carry the mark, so they bypass
the TUN and can't loop. The main routing table is never touched.

On **Windows**, the WinTun driver is embedded in the binary.

## Gateway mode: a whole LAN (Linux)

Turns the host into a filtering router. Point clients' default gateway (or
the DHCP router option) at this machine. Ports `80` and `443` are redirected
into a transparent listener with nftables. Source addresses are kept, so
per-device policies still apply.

```json
"gateway": {
  "enabled": true,
  "interface": "eth0",
  "intercept_ports": [80, 443],
  "client_cidrs": ["192.168.1.0/24"],
  "exempt_clients": ["192.168.1.10"],
  "drop_quic": true,
  "ip_forward": true,
  "masquerade": true,
  "wan_interface": "eth1"
}
```

| Key | |
|---|---|
| `interface` | LAN-facing interface |
| `client_cidrs` | Sources to intercept (empty = any) |
| `bypass_cidrs` | Destinations that are never intercepted |
| `exempt_clients` | Sources that are never intercepted |
| `drop_quic` | Drop forwarded UDP/443 and UDP/853 so clients fall back to TCP |
| `ip_forward` | Enable forwarding (the original sysctl values are restored on stop) |
| `masquerade`, `wan_interface` | NAT outbound traffic when this host is the real router |

All rules live in a single nftables table, `inet webfilter`. Both IPv4 and
IPv6 are handled.

## Status and cleanup

```bash
webfilter tun status        # also: /api/tun2socks/status
webfilter gateway status    # also: /api/gateway/status
```

A clean shutdown removes everything. If the process was killed, run
`webfilter tun cleanup` or `webfilter gateway cleanup` to remove leftover
routes, rules, devices and tables.
