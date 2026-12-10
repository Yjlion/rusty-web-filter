# Upstream router policy routing

Configurations for the **main router** when the filter box is not the
clients' default gateway but receives selected traffic as next hop. See
[Transparent capture → Upstream router policy routing](../../capture.md#upstream-router-policy-routing).

The examples assume:

| | |
|---|---|
| LAN | `192.168.1.0/24` on the router's `br-lan`, router `192.168.1.1` |
| filter link | `192.168.2.0/24` on a separate router port or VLAN `lan2`: router `192.168.2.1`, filter box `192.168.2.2` (`eth0`) |
| filtered clients | `192.168.1.0/25` (the first half of the LAN) |

The filter sits on its own link because it forwards the clients' packets
back to the router with their source addresses unchanged: on a separate
interface the router can tell them from packets that come straight from
the clients (`iif`), and routes them normally. If the filter must share the
LAN, match on the client side by MAC instead (`ether saddr != <filter MAC>`
in the nft example).

Filter side (`config/settings.json`):

```json
"gateway": {
  "enabled": true,
  "backend": "pbr",
  "interface": "eth0",
  "client_cidrs": ["192.168.1.0/25"],
  "accept_routed": true,
  "masquerade": false,
  "ip_forward": true
}
```

The filter routes everything back through the router:

```sh
ip route add 192.168.1.0/24 via 192.168.2.1
ip route replace default via 192.168.2.1
```

Packets the filter does not intercept are forwarded on unchanged.

| File | Router |
|---|---|
| [`linux-ip-rule.sh`](linux-ip-rule.sh) | any Linux router: `ip rule` + a routing table, by source |
| [`linux-nft-mark.sh`](linux-nft-mark.sh) | any Linux router: only TCP 80/443 (and UDP 443 to drop QUIC), by fwmark |
| [`openwrt-pbr.conf`](openwrt-pbr.conf) | OpenWrt with the `pbr` package |

The same topology runs in the QEMU test (`tests/qemu/run.sh upstream-pbr`).
