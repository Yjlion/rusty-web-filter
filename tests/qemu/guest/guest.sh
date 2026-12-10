#!/bin/bash
# Transparent-capture test, run as root inside a throwaway Linux machine (the
# QEMU VM from tests/qemu/run.sh, or any disposable host: it rewrites
# /etc/hosts and /etc/resolv.conf, creates network namespaces and nftables
# tables, and restores what it can at the end).
#
#   guest.sh [MODE...]      (default: every mode)
#   WEBFILTER=/path/to/webfilter guest.sh gateway-pbr
#
# Topology (network namespaces; this machine is the filter / router):
#
#   client ns 10.90.1.2   --lan0--  [this host 10.90.1.1 | 10.90.2.1]  --wan0--  origin ns 10.90.2.10-12
#   fd90:1::2                        fd90:1::1   fd90:2::1                          fd90:2::10-12
#
# upstream-pbr instead puts a `mainrouter` ns between client and origin that
# policy-routes 10.90.1.0/25 to this host (10.90.3.2) as next hop.
#
# Every check prints "WFTEST PASS|FAIL|SKIP <mode> <check>"; the last line is
# "WFTEST DONE pass=N fail=N".
set -u
here=$(cd "$(dirname "$0")" && pwd)
WF=${WEBFILTER:-$here/webfilter}
ALL_MODES=(tun gateway-nftables gateway-pbr gateway-nfqueue gateway-ebpf host-pbr host-nfqueue host-ebpf upstream-pbr)
MODES=("$@")
[[ ${#MODES[@]} -eq 0 ]] && MODES=("${ALL_MODES[@]}")
STATE=/var/lib/wftest
PKI=$STATE/pki
DATA=$STATE/wf
LOGS=$STATE/logs
WFCA=$DATA/certs/ca.crt
MGMT=http://127.0.0.1:8000
pass=0 fail=0
mode=setup

out() {
  echo "WFTEST $*"
  [[ -w /dev/ttyS0 && -z ${WFTEST_NO_CONSOLE:-} ]] && echo "WFTEST $*" >/dev/ttyS0
  return 0
}
ok() { pass=$((pass + 1)); out "PASS $mode $1"; }
bad() { fail=$((fail + 1)); out "FAIL $mode $1${2:+: ${2:0:300}}"; }
skip() { out "SKIP $mode $1${2:+: $2}"; }

# --------------------------------------------------------------- one-time setup

setup() {
  mkdir -p "$STATE" "$LOGS" /run/wftest
  install -m 0755 "$WF" /usr/local/bin/webfilter 2>/dev/null || true
  WF=/usr/local/bin/webfilter
  [[ -f /etc/hosts.wftest-orig ]] || cp /etc/hosts /etc/hosts.wftest-orig
  [[ -f /etc/resolv.conf.wftest-orig ]] || cp -L /etc/resolv.conf /etc/resolv.conf.wftest-orig
  if [[ ! -f $PKI/origin.pem ]]; then
    mkdir -p "$PKI"
    (cd "$PKI" &&
      openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=WF Test Origin CA" \
        -keyout origin-ca.key -out origin-ca.pem 2>/dev/null &&
      openssl req -newkey rsa:2048 -nodes -subj "/CN=allowed.test" -keyout origin.key -out origin.csr 2>/dev/null &&
      printf 'subjectAltName=DNS:allowed.test,DNS:blocked.test,DNS:bank.test,DNS:www.bank.test\n' >san.ext &&
      openssl x509 -req -in origin.csr -CA origin-ca.pem -CAkey origin-ca.key -CAcreateserial \
        -days 30 -extfile san.ext -out origin.pem 2>/dev/null)
    # The filter verifies origins against the system store.
    cp "$PKI/origin-ca.pem" /usr/local/share/ca-certificates/wftest-origin.crt
    update-ca-certificates >/dev/null 2>&1
  fi
  mkdir -p "$DATA/config" "$DATA/policies"
  cat >"$DATA/policies/default.json" <<'EOF'
{
  "name": "default",
  "url_filter": { "enabled": true, "mode": "blacklist", "block": ["blocked.test"] },
  "mitm": { "mode": "exclude", "sites": ["bank.test"] }
}
EOF
  IP_FORWARD0=$(cat /proc/sys/net/ipv4/ip_forward)
  IP6_FORWARD0=$(cat /proc/sys/net/ipv6/conf/all/forwarding)
  # Resolve through /etc/resolv.conf only (Debian's nss-resolve would ask
  # systemd-resolved, which does not know the test names).
  systemctl stop systemd-resolved 2>/dev/null
  rm -f /etc/resolv.conf
}

hosts_file() {  # on|off: resolve test names from /etc/hosts, or only via DNS
  cp /etc/hosts.wftest-orig /etc/hosts
  if [[ $1 == on ]]; then
    cat >>/etc/hosts <<'EOF'
10.90.2.10 allowed.test
10.90.2.11 blocked.test
10.90.2.12 bank.test www.bank.test
EOF
  fi
  echo "nameserver 10.90.2.10" >/etc/resolv.conf
}

# --------------------------------------------------------------- network

ns() { ip netns exec "$@"; }

net_down() {
  for n in client origin mainrouter; do
    ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null
    ip netns del "$n" 2>/dev/null
  done
  for l in lan0 wan0 link0; do ip link del "$l" 2>/dev/null; done
  ip route del 10.90.1.0/24 2>/dev/null
  ip route del 10.90.2.0/24 2>/dev/null
  rm -rf /etc/netns/client
}

veth() {  # HOST_SIDE NS NS_SIDE: a veth pair with one end moved into NS
  ip link add "$1" type veth peer name "$3" netns "$2"
  ip link set "$1" up
  ns "$2" ip link set "$3" up
}

origin_up() {  # in ns origin, on interface eth0
  ns origin ip link set lo up
  for i in 10 11 12; do
    ns origin ip addr add 10.90.2.$i/24 dev eth0
    ns origin ip -6 addr add fd90:2::$i/64 dev eth0 nodad
  done
  ns origin ip route add default via 10.90.2.1
  ns origin ip -6 route add default via fd90:2::1
  ns origin python3 -u "$here/origin.py" "$PKI" >"$LOGS/origin-$mode.log" 2>&1 &
  for _ in $(seq 50); do ns origin python3 -c 'import socket; socket.create_connection(("127.0.0.1", 443), 1)' 2>/dev/null && break; sleep 0.1; done
}

client_dns() {
  # The client resolves through the network (no /etc/hosts entries), so
  # DNS answers cross the filter.
  mkdir -p /etc/netns/client
  printf '127.0.0.1 localhost\n::1 localhost\n' >/etc/netns/client/hosts
  echo "nameserver 10.90.2.10" >/etc/netns/client/resolv.conf
}

net_direct() {
  ip netns add origin
  ip netns add client
  veth wan0 origin eth0
  ip addr add 10.90.2.1/24 dev wan0
  ip -6 addr add fd90:2::1/64 dev wan0 nodad
  origin_up
  veth lan0 client eth0
  ip addr add 10.90.1.1/24 dev lan0
  ip -6 addr add fd90:1::1/64 dev lan0 nodad
  ns client ip link set lo up
  ns client ip addr add 10.90.1.2/24 dev eth0
  ns client ip -6 addr add fd90:1::2/64 dev eth0 nodad
  ns client ip route add default via 10.90.1.1
  ns client ip -6 route add default via fd90:1::1
  client_dns
}

net_upstream() {
  ip netns add origin
  ip netns add client
  ip netns add mainrouter
  ip link add wan type veth peer name eth0 netns origin
  ip link set wan netns mainrouter
  ip link add lan type veth peer name eth0 netns client
  ip link set lan netns mainrouter
  ip link add link0 type veth peer name flt netns mainrouter
  ip link set link0 up
  ip addr add 10.90.3.2/24 dev link0
  ip route add 10.90.1.0/24 via 10.90.3.1
  ip route add 10.90.2.0/24 via 10.90.3.1
  ns mainrouter sh -c '
    ip link set lo up
    for l in wan lan flt; do ip link set $l up; done
    ip addr add 10.90.2.1/24 dev wan
    ip addr add 10.90.1.1/24 dev lan
    ip addr add 10.90.3.1/24 dev flt
    sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    for l in wan lan flt; do sysctl -qw net.ipv4.conf.$l.rp_filter=0; done
    # Policy routing: the first half of the LAN goes through the filter.
    ip rule add from 10.90.1.0/25 iif lan lookup 100 pref 100
    ip route add default via 10.90.3.2 table 100'
  ns origin ip link set eth0 up
  origin_up
  ns client ip link set lo up
  ns client ip link set eth0 up
  ns client ip addr add 10.90.1.2/24 dev eth0
  ns client ip addr add 10.90.1.200/24 dev eth0
  ns client ip route add default via 10.90.1.1
  client_dns
}

baseline() {  # before the filter starts: the origin answers without it
  local o
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  o=$("${C[@]}" curl -sS -m 5 --resolve allowed.test:80:10.90.2.10 http://allowed.test/echo 2>&1)
  if [[ $o == *"origin method=GET"* ]]; then ok "baseline: origin reachable"; else bad "baseline: origin reachable" "$o"; fi
  o=$("${C[@]}" getent ahostsv4 allowed.test 2>&1)
  if [[ $o == *10.90.2.10* ]]; then ok "baseline: dns"; else bad "baseline: dns" "$o"; fi
  sysctl -qw net.ipv4.ip_forward="$IP_FORWARD0" net.ipv6.conf.all.forwarding="$IP6_FORWARD0"
}

# --------------------------------------------------------------- the filter

settings() {  # JSON fragment with the capture blocks -> settings.json
  cat >"$DATA/config/settings.json" <<EOF
{
  "proxy_listen": ["127.0.0.1:3128"],
  "mgmt_host": "127.0.0.1",
  "mgmt_port": 8000,
  "cert_dir": "$DATA/certs",
  "policies_dir": "$DATA/policies",
  "logs_dir": "$DATA/logs",
  "categories_dir": "$DATA/categories",
  "log_blocks": true,
  "log_requests": true,
  $1
}
EOF
}

WFPID=
start_filter() {  # STATUS_PATH
  WEBFILTER_LOG=info,webfilter_core::capture=debug "$WF" run --settings "$DATA/config/settings.json" \
    >>"$LOGS/webfilter-$mode.log" 2>&1 &
  WFPID=$!
  local st=""
  for _ in $(seq 100); do
    st=$(curl -s -m 1 "$MGMT$1" 2>/dev/null)
    if [[ $st == *'"active":true'* || $st == *'"running":true'* ]]; then
      return 0
    fi
    if ! kill -0 "$WFPID" 2>/dev/null; then break; fi
    sleep 0.1
  done
  bad "capture started" "$(grep -m1 -o 'not started: .*' "$LOGS/webfilter-$mode.log" | head -c 400) $st"
  return 1
}

stop_filter() {  # [KILL]
  [[ -z $WFPID ]] && return
  if [[ ${1:-} == KILL ]]; then kill -9 "$WFPID"; else kill -TERM "$WFPID"; fi
  for _ in $(seq 100); do kill -0 "$WFPID" 2>/dev/null || break; sleep 0.1; done
  kill -9 "$WFPID" 2>/dev/null
  wait "$WFPID" 2>/dev/null
  WFPID=
}

status() { curl -s -m 2 "$MGMT$1"; }

json_get() {  # JSON_TEXT DOTTED.PATH -> value (empty when missing)
  python3 -c 'import json,sys
v=json.loads(sys.argv[1])
for k in sys.argv[2].split("."):
    v = v.get(k) if isinstance(v, dict) else None
print("" if v is None else v)' "$1" "$2" 2>/dev/null
}

# --------------------------------------------------------------- checks

C=()  # command prefix for the client side (empty = this host)

expect() {  # NAME NEEDLE CURL_ARGS...
  local name=$1 needle=$2; shift 2
  local o; o=$("${C[@]}" curl -sS -m 10 "$@" 2>&1)
  if [[ $o == *"$needle"* ]]; then ok "$name"; else bad "$name" "$o"; fi
}

expect_refused() {  # NAME CURL_ARGS...: connection reset/refused at connect
  local name=$1; shift
  local o rc; o=$("${C[@]}" curl -sS -m 10 "$@" 2>&1); rc=$?
  if [[ $rc == 7 || $rc == 35 || $rc == 56 ]]; then ok "$name"; else bad "$name" "curl exit $rc: $o"; fi
}

check_filtering() {  # [nfqueue]
  local nfq=${1:-}
  expect "http allowed" "origin method=GET host=allowed.test tls=0" http://allowed.test/echo
  if [[ -z $nfq ]]; then
    expect "http blocked" "Access Blocked" http://blocked.test/echo
    expect "https blocked (MITM)" "Access Blocked" --cacert "$WFCA" https://blocked.test/echo
  else
    # The first lookup taught the filter blocked.test's address: the SYN is
    # answered with a reset before the proxy is involved.
    expect_refused "http blocked at SYN" http://blocked.test/echo
    expect_refused "https blocked at SYN" --cacert "$WFCA" https://blocked.test/echo
    # Steered to the proxy (the address is allowed.test's): blocked by SNI.
    expect "https blocked (MITM)" "Access Blocked" --cacert "$WFCA" \
      --resolve blocked.test:443:10.90.2.10 https://blocked.test/echo
  fi
  # Only the filter's CA is trusted: success means it was intercepted.
  expect "https allowed (MITM)" "origin method=GET host=allowed.test tls=1" --cacert "$WFCA" https://allowed.test/echo
  # MITM-excluded: the origin's own certificate reaches the client.
  expect "https spliced" "origin method=GET host=bank.test tls=1" --cacert "$PKI/origin-ca.pem" https://bank.test/echo
}

check_ipv6() {
  expect "ipv6 http blocked" "Access Blocked" -g -H "Host: blocked.test" "http://[fd90:2::10]/echo"
  expect "ipv6 http allowed" "origin method=GET host=allowed.test" -g -H "Host: allowed.test" "http://[fd90:2::10]/echo"
}

check_quic() {
  local before after
  before=$(cat /run/wftest/quic-count 2>/dev/null || echo 0)
  "${C[@]}" bash -c 'for i in 1 2 3; do echo quic >/dev/udp/10.90.2.10/443; done' 2>/dev/null
  sleep 0.5
  after=$(cat /run/wftest/quic-count 2>/dev/null || echo 0)
  if [[ $before == "$after" ]]; then ok "quic dropped"; else bad "quic dropped" "origin received $((after - before)) datagrams"; fi
}

check_logged_client() {  # IP... (any of the client's addresses)
  local st ip; st=$(status /api/status)
  for ip in "$@"; do
    if [[ $st == *"\"client_ip\":\"$ip\""* ]]; then ok "client ip $ip in block log"; return; fi
  done
  bad "client ip $* in block log" "${st:0:300}"
}

check_counters() {  # STATUS_PATH
  local st; st=$(status "$1")
  local s p r
  s=$(json_get "$st" counters.steered) p=$(json_get "$st" counters.passed) r=$(json_get "$st" counters.rejected)
  if [[ ${s:-0} -ge 1 && ${p:-0} -ge 1 && ${r:-0} -ge 1 ]]; then
    ok "nfqueue counters (steered=$s passed=$p rejected=$r)"
  else
    bad "nfqueue counters" "$st"
  fi
}

check_clean() {  # LABEL: nothing of ours is left in the kernel
  local left=()
  nft list tables 2>/dev/null | grep -q webfilter && left+=("nft: $(nft list tables | grep webfilter | tr '\n' ' ')")
  for f in -4 -6; do
    ip "$f" rule 2>/dev/null | grep -qE '^(9000|9050|9100):' && left+=("ip $f rule")
    [[ -n $(ip "$f" route show table 8888 2>/dev/null) ]] && left+=("ip $f table 8888")
    [[ -n $(ip "$f" route show table 8889 2>/dev/null) ]] && left+=("ip $f table 8889")
  done
  ip link show webfilter-tun >/dev/null 2>&1 && left+=("webfilter-tun")
  command -v bpftool >/dev/null && bpftool prog show 2>/dev/null | grep -q ' name wf_' && left+=("bpf: $(bpftool prog show | grep -o 'name wf_[a-z0-9_]*' | tr '\n' ' ')")
  # A killed process cannot restore the sysctls it changed.
  [[ $1 == "clean stop" && $(cat /proc/sys/net/ipv4/ip_forward) != "$IP_FORWARD0" ]] && left+=("ip_forward")
  if [[ ${#left[@]} -eq 0 ]]; then ok "$1: nothing left"; else bad "$1: nothing left" "${left[*]}"; fi
}

# start, check, stop cleanly, start again, kill -9, clean up with the CLI
lifecycle() {  # STATUS_PATH CLEANUP_CMD...
  local st=$1; shift
  stop_filter
  check_clean "clean stop"
  start_filter "$st" || return
  stop_filter KILL
  "$WF" "$@" cleanup --settings "$DATA/config/settings.json" >/dev/null 2>&1
  check_clean "kill -9 + $* cleanup"
  sysctl -qw net.ipv4.ip_forward="$IP_FORWARD0" net.ipv6.conf.all.forwarding="$IP6_FORWARD0"
}

dump_state() {  # kernel and filter state while a mode runs, for the logs
  {
    echo "### nft list ruleset"; nft list ruleset
    for f in -4 -6; do
      echo "### ip $f rule"; ip "$f" rule
      for t in 8888 8889; do echo "### ip $f route table $t"; ip "$f" route show table "$t"; done
    done
    echo "### ss -ltnp"; ss -ltnp
    echo "### origin ss"; ns origin ss -lntup
    echo "### ss -tn (connections)"; ss -tnae
    echo "### bpftool prog"; bpftool prog show 2>&1 | grep -A2 ' wf_'
    echo "### bpftool net"; bpftool net show 2>&1
    echo "### bpftool cgroup"; bpftool cgroup show /sys/fs/cgroup 2>&1
    echo "### conntrack"; cat /proc/net/nf_conntrack 2>/dev/null | head -50
    echo "### status"; status /api/status | head -c 4000; echo
    for p in /api/gateway/status /api/host-capture/status /api/tun2socks/status; do echo "### $p"; status "$p"; echo; done
    echo "### sysctl"; sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.lan0.rp_filter net.ipv4.conf.link0.rp_filter 2>&1
  } >"$LOGS/state-$mode.txt" 2>&1
}

# --------------------------------------------------------------- modes

gateway_json() {  # BACKEND [EXTRA]
  echo "\"gateway\": { \"enabled\": true, \"backend\": \"$1\", \"interface\": \"${GW_IF:-lan0}\", \"intercept_ports\": [80, 443],
    \"client_cidrs\": [\"10.90.1.0/24\", \"fd90:1::/64\"], \"bypass_cidrs\": [\"127.0.0.0/8\"], \"drop_quic\": true,
    \"ip_forward\": true, \"masquerade\": false ${2:-} }"
}

host_json() {  # BACKEND
  echo "\"host_capture\": { \"enabled\": true, \"backend\": \"$1\", \"intercept_ports\": [80, 443],
    \"bypass_cidrs\": [\"127.0.0.0/8\", \"::1/128\", \"10.0.2.0/24\"], \"drop_quic\": true }"
}

run_gateway() {  # BACKEND
  net_direct
  hosts_file on
  C=(ip netns exec client)
  baseline
  settings "$(gateway_json "$1")"
  start_filter /api/gateway/status || return
  if [[ $1 == nfqueue ]]; then check_filtering nfqueue; else check_filtering; fi
  check_ipv6
  check_quic
  check_logged_client 10.90.1.2 fd90:1::2
  [[ $1 == nfqueue ]] && check_counters /api/gateway/status
  dump_state
  lifecycle /api/gateway/status gateway
}

run_host() {  # BACKEND
  net_direct
  C=()
  if [[ $1 == nfqueue ]]; then hosts_file off; else hosts_file on; fi
  baseline
  settings "$(host_json "$1")"
  start_filter /api/host-capture/status || return
  if [[ $1 == nfqueue ]]; then check_filtering nfqueue; else check_filtering; fi
  check_ipv6
  check_quic
  [[ $1 == nfqueue ]] && check_counters /api/host-capture/status
  dump_state
  lifecycle /api/host-capture/status host-capture
}

run_tun() {
  net_direct
  hosts_file on
  C=()
  settings '"tun2socks": { "enabled": true, "device_name": "webfilter-tun", "auto_routes": true, "ipv6": true,
    "bypass_cidrs": ["127.0.0.0/8", "10.0.2.0/24"] }'
  start_filter /api/tun2socks/status || return
  check_filtering
  check_ipv6
  dump_state
  lifecycle /api/tun2socks/status tun
}

run_upstream() {
  net_upstream
  hosts_file on
  GW_IF=link0
  C=(ip netns exec client)
  settings "$(gateway_json pbr ', "accept_routed": true')"
  GW_IF=
  start_filter /api/gateway/status || return
  check_filtering
  check_logged_client 10.90.1.2
  # 10.90.1.200 is outside the policy-routed half: it reaches the origin
  # directly and is not filtered.
  expect "unrouted client not filtered" "origin method=GET host=blocked.test tls=0" \
    --interface 10.90.1.200 http://blocked.test/echo
  dump_state
  lifecycle /api/gateway/status gateway
}

kernel_supports() {  # MODE -> reason to skip, if any
  case $1 in
    *ebpf)
      [[ -f /sys/fs/cgroup/cgroup.controllers ]] || { echo "no cgroup v2"; return; }
      [[ -f /sys/kernel/btf/vmlinux ]] || { echo "no kernel BTF"; return; }
      echo '{}' >"$STATE/empty.json"
      local e; e=$("$WF" --settings "$STATE/empty.json" host-capture status 2>&1 | sed -n 's/^ebpf: *//p')
      [[ $e == available ]] || echo "eBPF: ${e:-unknown}" ;;
    *nfqueue) modprobe nfnetlink_queue 2>/dev/null; modprobe nft_queue 2>/dev/null ;;
    *pbr) modprobe nft_tproxy 2>/dev/null; modprobe nft_socket 2>/dev/null ;;
  esac
}

setup
if ! v=$("$WF" --version 2>&1); then
  bad "binary runs" "$v"
  out "DONE pass=$pass fail=$fail"
  exit 1
fi
for mode in "${MODES[@]}"; do
  out "MODE $mode"
  net_down
  why=$(kernel_supports "$mode")
  if [[ -n $why ]]; then skip all "$why"; continue; fi
  case $mode in
    tun) run_tun ;;
    gateway-nftables) run_gateway nftables ;;
    gateway-pbr) run_gateway pbr ;;
    gateway-nfqueue) run_gateway nfqueue ;;
    gateway-ebpf) run_gateway ebpf ;;
    host-pbr) run_host pbr ;;
    host-nfqueue) run_host nfqueue ;;
    host-ebpf) run_host ebpf ;;
    upstream-pbr) run_upstream ;;
    *) bad "unknown mode" ;;
  esac
  stop_filter
  "$WF" gateway cleanup --settings "$DATA/config/settings.json" >/dev/null 2>&1
  "$WF" host-capture cleanup --settings "$DATA/config/settings.json" >/dev/null 2>&1
  "$WF" tun cleanup --settings "$DATA/config/settings.json" >/dev/null 2>&1
done
mode=teardown
net_down
cp /etc/hosts.wftest-orig /etc/hosts
cp /etc/resolv.conf.wftest-orig /etc/resolv.conf
systemctl start systemd-resolved 2>/dev/null
out "DONE pass=$pass fail=$fail"
[[ $fail -eq 0 ]]
