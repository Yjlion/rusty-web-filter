#!/bin/bash
# Squid + ICAP integration test: runs every docs/examples/squid setup, plus
# ICAP over TLS and Squid without ICAP preview, through a real Squid and the
# webfilter binary, with the HTTP method matrix in cases.sh.
#
#   tests/squid/run.sh [SETUP...]        # default: all
#   WEBFILTER_BIN=path/to/webfilter tests/squid/run.sh
#
# The binary runs in a Debian trixie container (glibc 2.41): give a static
# musl build, or one built against an older glibc. By default the debug
# build from docker/dev.sh (Debian bookworm) is copied out of its volume.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
if [[ -n ${WEBFILTER_BIN:-} ]]; then   # resolve before changing directory
  [[ -x $WEBFILTER_BIN ]] || { echo "WEBFILTER_BIN=$WEBFILTER_BIN is not an executable" >&2; exit 1; }
  WEBFILTER_BIN=$(cd "$(dirname "$WEBFILTER_BIN")" && pwd)/$(basename "$WEBFILTER_BIN")
fi
cd "$here"

if [[ -z ${WEBFILTER_BIN:-} ]]; then
  mkdir -p "$here/.bin"
  "$root/docker/dev.sh" sh -c 'cargo build -q -p webfilter && cp target/debug/webfilter tests/squid/.bin/webfilter' || exit 1
  WEBFILTER_BIN=$here/.bin/webfilter
fi

runs=("$@")
[[ ${#runs[@]} -eq 0 ]] && runs=(1-forward 2-ssl-bump 3-peek-and-splice 4-transparent-intercept 1-forward:icaps 2-ssl-bump:nopreview)

P=wf-squid-test            # prefix for the network, volumes and containers
NET=$P-lan
IMG=$P
cleanup() {
  docker rm -f $P-origin $P-squid $P-webfilter $P-client >/dev/null 2>&1
  docker volume rm $P-pki $P-wfdata >/dev/null 2>&1
  return 0
}
trap 'cleanup; docker network rm $NET >/dev/null 2>&1' EXIT
dx() { docker exec -i "$P-$1" "${@:2}"; }

docker build -q -t $IMG "$here" >/dev/null || exit 1
docker network inspect $NET >/dev/null 2>&1 ||
  docker network create --subnet 10.89.0.0/24 $NET >/dev/null || exit 1   # inside the examples' "localnet" ACL
hosts=(--add-host allowed.test:10.89.0.10 --add-host blocked.test:10.89.0.10 --add-host www.bank.example:10.89.0.10)

start() {  # SETUP ICAP_VARIANT
  cleanup
  docker run --rm -v $P-pki:/pki -v "$here:/tests:ro" $IMG /tests/pki.sh || return 1
  docker run -d --name $P-origin --network $NET --ip 10.89.0.10 \
    -v "$here:/tests:ro" -v $P-pki:/pki:ro $IMG python3 -u /tests/origin.py >/dev/null
  # Squid runs docs/examples/squid/$SETUP.conf as shipped (squid-entry.sh).
  docker run -d --name $P-squid --network $NET --ip 10.89.0.12 "${hosts[@]}" \
    --ulimit nofile=65536:65536 --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.send_redirects=0 \
    -e SETUP="$1" -e ICAP_VARIANT="$2" \
    -v "$here:/tests:ro" -v "$root/docs/examples/squid:/examples:ro" -v $P-pki:/pki -v $P-wfdata:/wfdata:ro \
    $IMG /tests/squid-entry.sh >/dev/null
  # The filter shares Squid's network namespace: the examples use 127.0.0.1.
  docker run -d --name $P-webfilter --network container:$P-squid \
    -v "$WEBFILTER_BIN:/usr/local/bin/webfilter:ro" -v "$here/webfilter:/seed:ro" -v $P-wfdata:/data \
    $IMG sh -c 'mkdir -p /data/config /data/policies && cp /seed/settings.json /data/config/ &&
      cp /seed/default.json /data/policies/ && exec webfilter run --settings /data/config/settings.json' >/dev/null
  docker run -d --name $P-client --network $NET --ip 10.89.0.13 "${hosts[@]}" --cap-add NET_ADMIN \
    -v "$here:/tests:ro" -v $P-pki:/pki:ro $IMG sleep infinity >/dev/null
}

results=()
failed=0
for run in "${runs[@]}"; do
  SETUP=${run%%:*} ICAP_VARIANT=
  [[ $run == *:* ]] && ICAP_VARIANT=${run#*:}
  echo "=== $run"
  start "$SETUP" "$ICAP_VARIANT" || exit 1
  # Ready when the filter answers and Squid has started (it then fetches
  # ICAP OPTIONS before the first request).
  for i in $(seq 90); do
    dx squid sh -c 'curl -sf -o /dev/null http://127.0.0.1:8000/health && [ -s /run/squid.pid ]' 2>/dev/null && break
    sleep 1
  done
  sleep 2
  mkdir -p "$here/.out"
  if [[ $(docker inspect -f '{{.State.Running}}' $P-squid 2>/dev/null) != true ]]; then
    docker logs $P-squid 2>&1 | grep -vE 'Processing Configuration' | tail -20
    results+=("FAIL $run squid did not start")
    failed=1
    continue
  fi
  if ! dx squid curl -sf -o /dev/null http://127.0.0.1:8000/health; then
    echo "webfilter is not answering; its container is $(docker inspect -f '{{.State.Status}} (exit {{.State.ExitCode}})' $P-webfilter 2>&1). Its log:"
    docker logs $P-webfilter 2>&1 | tail -40
    docker logs $P-webfilter > "$here/.out/${run//:/_}.webfilter.log" 2>&1
    results+=("FAIL $run webfilter did not start")
    failed=1
    continue
  fi
  if [[ $SETUP == 4-* ]]; then
    dx client ip route add 10.89.0.10/32 via 10.89.0.12
  fi
  out=$(dx client /tests/cases.sh "$run")
  rc=$?
  echo "$out"
  # Filter side: every request came with the client's address, and no ICAP
  # trouble was logged by either side.
  logs=$(dx squid curl -s 'http://127.0.0.1:8000/api/logs?kind=requests&limit=1000')
  n_client=$(grep -o '"10\.89\.0\.13"' <<<"$logs" | wc -l)
  n_local=$(grep -o '"127\.0\.0\.1"' <<<"$logs" | wc -l)
  if (( n_client > 0 && n_local == 0 )); then out+=$'\n'"PASS $run client-ip $n_client log rows from 10.89.0.13"
  else out+=$'\n'"FAIL $run client-ip rows from client $n_client, from squid $n_local"; rc=1; fi
  icap_err=$(dx squid grep -iE 'ICAP.*(down|fail|error)|essential' /var/log/squid/cache.log)
  if [[ -z $icap_err ]]; then out+=$'\n'"PASS $run squid-cache.log no ICAP errors"
  else out+=$'\n'"FAIL $run squid-cache.log ${icap_err:0:300}"; rc=1; fi
  wf_err=$(docker logs $P-webfilter 2>&1 | grep -iE 'icap|panic' | grep -iE 'error|warn|panic')
  if [[ -z $wf_err ]]; then out+=$'\n'"PASS $run webfilter-log no ICAP errors"
  else out+=$'\n'"FAIL $run webfilter-log ${wf_err:0:300}"; rc=1; fi
  echo "$out" | tail -3
  docker logs $P-webfilter > "$here/.out/${run//:/_}.webfilter.log" 2>&1
  dx squid cat /var/log/squid/icap.log > "$here/.out/${run//:/_}.icap.log" 2>/dev/null
  dx squid cat /var/log/squid/cache.log > "$here/.out/${run//:/_}.cache.log" 2>/dev/null
  results+=("$out")
  (( rc != 0 )) && failed=1
done

echo
echo "=== summary"
printf '%s\n' "${results[@]}" | grep -c '^PASS' | sed 's/^/passed: /'
printf '%s\n' "${results[@]}" | grep '^FAIL' || echo "no failures"
squid_v=$(docker run --rm $IMG squid -v 2>/dev/null | head -1)
echo "$squid_v"
exit $failed
