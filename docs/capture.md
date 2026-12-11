---
title: Transparent capture
nav_order: 5
---

# Transparent capture
{: .no_toc }

These modes filter traffic without setting a proxy on each client.

1. TOC
{:toc}

All modes need elevated privileges: root or `CAP_NET_ADMIN` on Linux, and
Administrator (or the Windows service) on Windows. The eBPF backends also need `CAP_BPF` and
`CAP_SYS_ADMIN`. Under systemd, install the capability drop-in with
`packaging/install.sh <binary> --capture`, or copy `packaging/capture.conf`
to `/etc/systemd/system/webfilter.service.d/`.

Every mode can be turned on, off or reconfigured from **Settings** without
restarting. How to try them on a disposable machine is in
[Testing transparent capture](testing-capture.html).

## Choosing a method

| | Scope | How flows reach the proxy | Kernel-level decisions | Needs |
|---|---|---|---|---|
| [TUN](#tun-capture-this-machines-own-traffic) | this host | virtual device, TCP/IP stack in the process | none (Windows: WFP leak guard) | Linux or Windows |
| [Host, `pbr`](#host-capture-this-host-without-a-tun-device) | this host | nft `meta mark` + `ip rule`, TPROXY | none | `nft`, kernel `nft_tproxy` |
| [Host, `nfqueue`](#nfqueue-per-flow-decisions) | this host | NFQUEUE verdict, then REDIRECT | pass or reject known names at SYN | `nft`, `nfnetlink_queue` |
| [Host, `ebpf`](#ebpf) | this host | cgroup `connect()` hook rewrites the destination | QUIC drop | cgroup v2, `CAP_BPF`, `--features ebpf` build |
| [Host, `windivert`](#windows-windivert) | this host (Windows) | WinDivert reflects packets into the proxy | QUIC drop and listener permit (WFP) | Administrator, `--features windivert` build |
| [Gateway, `nftables`](#gateway-mode-a-whole-lan) | LAN | nft REDIRECT (DNAT) | none | `nft` |
| [Gateway, `pbr`](#gateway-backends) | LAN | nft TPROXY + `ip rule` (no NAT) | none | `nft`, `nft_tproxy` |
| [Gateway, `nfqueue`](#nfqueue-per-flow-decisions) | LAN | NFQUEUE verdict, then REDIRECT | pass or reject known names at SYN | `nft`, `nfnetlink_queue` |
| [Gateway, `ebpf`](#ebpf) | LAN | TC classifier + `bpf_sk_assign` | QUIC drop | kernel 6.6+ preferred, `CAP_BPF`, `--features ebpf` build |
| [Upstream PBR](#upstream-router-policy-routing) | part of a LAN | the main router sends chosen clients here | as the gateway backend | a router with policy routing |

- **TUN** is the most portable. Every TCP packet crosses userspace. On
  Windows it is the only option that captures every port.
- **`windivert`** (Windows) captures only the intercepted ports and leaves
  every other packet alone, without a virtual adapter.
- **`pbr`** keeps packets in the kernel until the proxy accepts them, with
  no NAT: the proxy sees the original destination as its local address.
- **`nfqueue`** asks the filter about the first packet of each flow. Names
  it learned from DNS answers can be **passed** (MITM-excluded sites never
  touch the proxy) or **rejected** with a TCP reset (blocked sites), and
  everything else is steered into the proxy. If the filter stops, the queue
  lets traffic through (`fail_open`, the default) or drops it.
- **`ebpf`** does the steering in a BPF program. It is the cheapest per
  packet, but needs a build with the `ebpf` feature
  ([Building](building.html#ebpf)).

Whatever the method, the filter sees the client's own address, so
per-device policies apply, and HTTPS is intercepted with the filter's CA
(clients must trust it, see [Installation](installation.html)).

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
| `dns_servers` | Windows only: DNS servers set on the adapter (default: `tun_gateway` if it differs from `tun_address`, else the address after `tun_address`) |
| `interface_name` | Windows: the physical interface the filter's own connections use (default: the one of the default route) |
| `leak_guard` | Windows: block DNS and QUIC outside the TUN (default on) |

On **Linux**, routing uses a private table (`8888`) and an fwmark
(`0x5745`). The filter's own outbound sockets carry the mark, so they bypass
the TUN and can't loop. The main routing table is never touched.

On **Windows**, the WinTun driver is embedded in the binary. With
`auto_routes`:

- `0.0.0.0/1` and `128.0.0.0/1` (and `::/1`, `8000::/1` with `ipv6`) send
  everything into the TUN. The default route is never edited, and every
  route has metric `5745`, which `webfilter tun cleanup` uses to find
  leftovers.
- Each `bypass_cidrs` entry gets a route via the physical gateway.
  Loopback, link-local and multicast entries need none.
- The filter's own sockets are pinned to the physical interface
  (`IP_UNICAST_IF`), so they leave directly instead of looping into the
  TUN. The interface is re-checked every 5 seconds and followed when the
  default route moves (Wi-Fi to Ethernet, for example).
- The adapter gets interface metric 1 and `dns_servers`. DNS sent into the
  TUN is answered by the filter with the client's policy.

Windows asks every adapter's DNS servers at once, and on-link routes reach
a LAN resolver without the TUN. The **leak guard** closes both: WFP filters
in a dynamic session block UDP/TCP 53 and UDP 443/853 leaving by any other
interface, for every program except `webfilter.exe` and loopback. The
filters disappear with the process, so a crash never blocks DNS.

## Host capture: this host without a TUN device

Linux and Windows. Captures this machine's own connections to the
intercepted ports and hands them to the proxy, leaving every other packet
alone. It cannot be enabled together with TUN capture.

```json
"host_capture": {
  "enabled": true,
  "backend": "pbr",
  "intercept_ports": [80, 443],
  "bypass_cidrs": ["127.0.0.0/8", "::1/128"],
  "exempt_uids": [],
  "drop_quic": true,
  "nfqueue": { "queue_num": 5746, "fail_open": true, "learn_dns": true }
}
```

| Key | |
|---|---|
| `backend` | Linux: `pbr` (default), `nfqueue` or `ebpf`. Windows: `windivert` (default) |
| `intercept_ports` | TCP destination ports to capture |
| `bypass_cidrs` | Destinations that are never captured |
| `exempt_uids` | Linux: local users whose traffic is never captured (for example a backup agent) |
| `drop_quic` | Drop outgoing UDP/443 and UDP/853 so browsers fall back to TCP |
| `nfqueue` | Options of the `nfqueue` backend (below) |

The filter's own sockets carry the fwmark `0x5745` (the `ebpf` backend
exempts the filter's process instead), so its upstream connections are
never captured.

- **`pbr`**: an nft `route` chain in `inet webfilter_pbr_host` marks
  matching packets `0x5749`; `ip rule fwmark 0x5749 lookup 8889` with
  `local default dev lo table 8889` reroutes them to loopback, where a
  prerouting `tproxy` rule hands them to an `IP_TRANSPARENT` listener.
- **`nfqueue`**: `inet webfilter_nfq_host`, see
  [NFQUEUE](#nfqueue-per-flow-decisions). Steered flows are redirected with
  NAT in the output hook.
- **`ebpf`**: `connect4`/`connect6` programs on the root cgroup rewrite the
  destination of matching sockets to the proxy and keep the original in a
  map, which the proxy reads back; a `sockops` program records the local
  port. QUIC is dropped by a `cgroup_skb/egress` program.

### Windows: WinDivert

The `windivert` backend opens a [WinDivert](https://reqrypt.org/windivert.html)
handle for outbound TCP to `intercept_ports` (minus `bypass_cidrs` and
loopback). The first SYN of a connection, `local:port → server:443`, is
rewritten to `server:port → local:listener` and injected as if received,
so the proxy's transparent listener accepts it. The proxy's answers are
rewritten back. The flow table, keyed by the server address and client
port, gives the proxy the original destination. Connections open before
capture started keep going direct. Policies see the client as this host
(`127.0.0.1`), as with TUN capture.

- The filter's own upstream sockets are bound before they connect, and
  their ports are passed while the connection is made, so they never loop.
- `drop_quic` installs WFP filters blocking UDP 443/853 for every program
  but the filter.
- A reflected connection reaches the listener as an inbound connection
  from the server's address, which Windows Firewall would refuse. A WFP
  permit for TCP to the listener's port, which the firewall cannot
  override, lets it in. Anything else that connects to that port has no
  flow and is closed.
- Every packet of a captured flow crosses userspace twice, so heavy
  downloads cost more CPU than with TUN.
- WinDivert handles and WFP filters close with the process. A crash
  leaves nothing behind: traffic goes direct again.
- Needs a build with `--features windivert` (the Windows release has it)
  and Administrator. The signed driver `WinDivert64.sys` is written next to
  `webfilter.exe` on first use. Secure Boot policies that block third-party
  drivers make it fail with "the driver signature was rejected".

## Gateway mode: a whole LAN

Linux only (on Windows, use host or TUN capture on each machine). Turns
the host into a filtering router. Point clients' default
gateway (or the DHCP router option) at this machine. Ports `80` and `443`
are sent into a transparent listener; source addresses are kept, so
per-device policies still apply.

```json
"gateway": {
  "enabled": true,
  "backend": "nftables",
  "interface": "eth0",
  "intercept_ports": [80, 443],
  "client_cidrs": ["192.168.1.0/24"],
  "exempt_clients": ["192.168.1.10"],
  "drop_quic": true,
  "ip_forward": true,
  "masquerade": true,
  "wan_interface": "eth1",
  "accept_routed": false,
  "nfqueue": { "queue_num": 5745, "fail_open": true, "learn_dns": true }
}
```

| Key | |
|---|---|
| `backend` | `nftables` (default), `pbr`, `nfqueue` or `ebpf` |
| `interface` | LAN-facing interface (required for `ebpf`) |
| `client_cidrs` | Sources to intercept (empty = any) |
| `bypass_cidrs` | Destinations that are never intercepted |
| `exempt_clients` | Sources that are never intercepted |
| `drop_quic` | Drop forwarded UDP/443 and UDP/853 so clients fall back to TCP |
| `ip_forward` | Enable forwarding (the original sysctl values are restored on stop) |
| `masquerade`, `wan_interface` | NAT outbound traffic when this host is the real router |
| `accept_routed` | Loose reverse-path filtering on `interface`, for [upstream policy routing](#upstream-router-policy-routing) |
| `nfqueue` | Options of the `nfqueue` backend |

Both IPv4 and IPv6 are handled by every backend.

### Gateway backends

| Backend | nftables table | Notes |
|---|---|---|
| `nftables` | `inet webfilter` | `redirect to :port`; the original destination comes from conntrack (`SO_ORIGINAL_DST`) |
| `pbr` | `inet webfilter_pbr` | `tproxy to :port meta mark set 0x5749`, plus `ip rule fwmark 0x5749 lookup 8889 pref 9050` |
| `nfqueue` | `inet webfilter_nfq` | the filter decides per flow, steered flows are redirected |
| `ebpf` | none (only for `masquerade`) | a TC ingress program on `interface` assigns new connections to the proxy's socket and marks them `0x5749`, using the same routing rule as `pbr` |

### NFQUEUE: per-flow decisions

The first packet (SYN) of each new connection to an intercepted port is
queued to the filter, which answers with a mark that conntrack keeps for
the whole connection:

| Mark | Verdict | Then |
|---|---|---|
| `0x5746` | steer | redirected into the proxy, filtered as usual |
| `0x5747` | pass | forwarded untouched (a MITM-excluded site) |
| `0x5748` | reject | answered with a TCP reset (a blocked site), logged as a block |

With `learn_dns` the filter also reads the DNS answers that cross it, so
it knows which names an address belongs to. It passes or rejects only when
every name seen for that address agrees; any doubt, or no name at all,
means steer, and the proxy decides from the SNI or `Host` header.
`queue_num` must differ between host capture and the gateway. With
`fail_open` (default) the kernel accepts packets while no filter is
listening on the queue; without it they are dropped.

Counters (`steered`, `passed`, `rejected`, `dns_answers`) are in the status.

### eBPF

The `ebpf` backends are compiled in only with `--features ebpf`
([Building](building.html#ebpf)); the release binaries for Linux include it.
They need cgroup v2 (host) and, for the gateway, a kernel with
`bpf_sk_assign` (5.7+; TCX attach on 6.6+, `clsact` otherwise). The
programs are CO-RE objects with BTF and use only stable UAPI contexts.
`webfilter host-capture status` and `webfilter gateway status` say whether
eBPF is available and why not.

## Upstream router policy routing

The filter box does not have to be the clients' default gateway. The main
router can send only some clients, or only web ports, to it as next hop:

```text
 client 192.168.1.20 ──▶ main router ──(policy route: from 192.168.1.0/25)──▶ filter 192.168.2.2
                              │                                                 │
                              └───────────── everything else ─────▶ internet ◀───┘
```

On the filter, use the `pbr` (or any) gateway backend on the interface
facing the router, keep `masquerade` off so the router still sees client
addresses, and set `accept_routed: true`: replies may take a different path
than requests, which strict reverse-path filtering would drop.
`send_redirects` is turned off so the filter never tells clients to bypass
it. Example router configurations (Linux `ip rule`, OpenWrt, nft marking of
ports 80/443 only) are in
[`docs/examples/pbr`](https://github.com/Yjlion/rusty-web-filter/tree/main/docs/examples/pbr).

## Status and cleanup

```bash
webfilter tun status            # also: /api/tun2socks/status
webfilter host-capture status   # also: /api/host-capture/status
webfilter gateway status        # also: /api/gateway/status
```

The status commands also print the nftables ruleset that would be
installed (on Windows: the WinDivert filter). A clean shutdown removes
everything. If the process was killed, run `webfilter tun cleanup`,
`webfilter host-capture cleanup` or `webfilter gateway cleanup` to remove
leftover routes, rules, devices, tables and eBPF programs. On Windows only
bypass routes can be left over; WFP filters and WinDivert handles die with
the process.
