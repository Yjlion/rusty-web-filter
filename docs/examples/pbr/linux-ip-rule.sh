#!/bin/sh
# Main router (Linux): send everything from the first half of the LAN to the
# filter box as next hop. Undo with the same commands, "add" -> "del".
LAN_IF=br-lan       # clients, 192.168.1.0/24
FILTER_IF=lan2      # the filter's link, 192.168.2.0/24
FILTER=192.168.2.2
CLIENTS=192.168.1.0/25
TABLE=100

ip route add default via "$FILTER" dev "$FILTER_IF" table "$TABLE"
# Traffic between LAN hosts stays local.
ip rule add from "$CLIENTS" to 192.168.1.0/24 lookup main pref 99
# Only packets arriving from the LAN: what the filter forwards back arrives
# on $FILTER_IF and takes the main table.
ip rule add from "$CLIENTS" iif "$LAN_IF" lookup "$TABLE" pref 100
