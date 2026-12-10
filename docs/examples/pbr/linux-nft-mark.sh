#!/bin/sh
# Main router (Linux, nftables): send only web traffic of the filtered clients
# to the filter box. Everything else takes the normal route.
# Undo: nft delete table inet pbr_filter; ip rule del fwmark 0x10 lookup 100
LAN_IF=br-lan       # clients, 192.168.1.0/24
FILTER_IF=lan2      # the filter's link, 192.168.2.0/24
FILTER=192.168.2.2
CLIENTS=192.168.1.0/25
TABLE=100

nft -f - <<NFT
table inet pbr_filter {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname "$LAN_IF" ip saddr $CLIENTS ip daddr != 192.168.1.0/24 tcp dport { 80, 443 } meta mark set 0x10
    # QUIC too, so the filter can drop it and browsers fall back to TCP.
    iifname "$LAN_IF" ip saddr $CLIENTS ip daddr != 192.168.1.0/24 udp dport { 443, 853 } meta mark set 0x10
  }
}
NFT
ip route add default via "$FILTER" dev "$FILTER_IF" table "$TABLE"
ip rule add fwmark 0x10 lookup "$TABLE" pref 100
