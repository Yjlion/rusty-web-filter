#!/bin/bash
# The request matrix, run inside the client container by run.sh.
# Prints one "PASS|FAIL <setup> <case> <detail>" line per check.
set -u
SETUP=$1
case $SETUP in
  4-*) PX=() ;;                                   # routed through Squid
  *)   PX=(-x http://10.89.0.12:3128) ;;
esac
ORIGIN_CA=/pki/origin-ca.pem
SQUID_CA=/pki/squid-ca.crt
fails=0
say() { echo "$1 $SETUP $2 ${3:-}"; [ "$1" = FAIL ] && fails=$((fails+1)); return 0; }
c() { curl -sS --max-time 60 "${PX[@]}" "$@"; }

mk() { [ -f /tmp/p$1 ] || head -c "$1" /dev/urandom > /tmp/p$1; }
sha() { sha256sum "$1" | cut -c1-16; }

# expect_body NAME NEEDLE CURL-ARGS...: response body contains NEEDLE
expect_body() {
  local name=$1 needle=$2; shift 2
  local out; out=$(c "$@" 2>&1)
  if [[ $out == *"$needle"* ]]; then say PASS "$name"; else say FAIL "$name" "want '$needle' got: ${out:0:200}"; fi
}

# The same checks for one scheme (http, or https through a bumping Squid).
matrix() {
  local s=$1 ca=() h; h="$s://allowed.test"
  [ "$s" = https ] && ca=(--cacert "$SQUID_CA")
  expect_body "$s GET" "method=GET len=0" "${ca[@]}" "$h/echo"
  local hd; hd=$(c "${ca[@]}" -I "$h/echo" 2>&1)
  if [[ $hd == *"200"* && $hd == *"X-Origin: 1"* ]]; then say PASS "$s HEAD"; else say FAIL "$s HEAD" "${hd:0:200}"; fi
  for n in 100 50000 2000000; do
    mk $n
    expect_body "$s POST ${n}B" "len=$n sha=$(sha /tmp/p$n)" "${ca[@]}" --data-binary @/tmp/p$n -H 'Content-Type: application/octet-stream' "$h/echo"
  done
  # Accept-Encoding the filter rewrites: REQMOD modifies the request, so
  # the body must come back through the ICAP reply (streamed past max_body_bytes).
  for n in 50000 2000000; do
    expect_body "$s POST ${n}B modified" "len=$n sha=$(sha /tmp/p$n)" "${ca[@]}" -H 'Accept-Encoding: gzip, sdch' --data-binary @/tmp/p$n "$h/echo"
  done
  mk 10000
  expect_body "$s PUT 10000B" "method=PUT len=10000 sha=$(sha /tmp/p10000)" "${ca[@]}" -X PUT --data-binary @/tmp/p10000 "$h/echo"
  expect_body "$s PATCH" "method=PATCH len=100" "${ca[@]}" -X PATCH --data-binary @/tmp/p100 "$h/echo"
  expect_body "$s DELETE" "method=DELETE len=0" "${ca[@]}" -X DELETE "$h/echo"
  expect_body "$s OPTIONS" "method=OPTIONS len=0" "${ca[@]}" -X OPTIONS "$h/echo"
  expect_body "$s censor" "what the **** is this" "${ca[@]}" "$h/swear"
  expect_body "$s censor gzip" "what the **** is this" "${ca[@]}" --compressed "$h/swear-gz"
  expect_body "$s blocked path" "Access Blocked" "${ca[@]}" "$h/forbidden"
  if [ "$s" = http ]; then
    expect_body "$s blocked host" "Access Blocked" "${ca[@]}" "$s://blocked.test/echo"
  else
    # The CONNECT is refused (403) before Squid bumps, so the browser shows
    # a connection error rather than the block page.
    local out; out=$(c "${ca[@]}" "$s://blocked.test/echo" 2>&1)
    if [[ $out == *"403"* || $out == *"Access Blocked"* ]]; then say PASS "$s blocked host" "$out"; else say FAIL "$s blocked host" "${out:0:200}"; fi
  fi
  # Large downloads: declared over max_body_bytes, chunked (length unknown),
  # and HTML the text filter wants but cannot hold.
  for p in "big?n=3000000" "bigchunk?n=3000000" "bightml?n=200000" "bightml?n=3000000&chunked=1"; do
    local got; got=$(c "${ca[@]}" -D /tmp/dlh -o /tmp/dl -w '%{http_code} %{size_download}' "$h/$p" 2>&1)
    local want; want=${p#*n=}; want=${want%%&*}
    [[ $p == bightml* ]] && want=$((want + 37))   # <html><body><pre>...</pre></body></html>
    # The body is byte for byte what the origin sent (its hash in X-Sha).
    local osha; osha=$(tr -d '\r' </tmp/dlh | sed -n 's/^[Xx]-[Ss]ha: //p')
    [[ $osha == "$(sha /tmp/dl)" ]] || got="$got sha mismatch"
    if [[ $got == "200 $want" ]]; then say PASS "$s GET ${p%%\?*} $want B"; else say FAIL "$s GET $p" "got '$got' want 200 $want"; fi
  done
}

matrix http
case $SETUP in
  1-*)
    # HTTPS stays opaque: only the CONNECT goes through REQMOD.
    expect_body "https tunnel allowed" "method=GET" --cacert "$ORIGIN_CA" https://allowed.test/echo
    out=$(c --cacert "$ORIGIN_CA" https://blocked.test/echo 2>&1)
    if [[ $out == *"403"* ]]; then say PASS "https CONNECT blocked" "$out"; else say FAIL "https CONNECT blocked" "${out:0:200}"; fi
    expect_body "https path not visible" "should have been blocked" --cacert "$ORIGIN_CA" https://allowed.test/forbidden
    ;;
  *)
    matrix https
    ;;
esac
case $SETUP in
  3-*)
    # Spliced: the origin's own certificate, not filtered beyond the host.
    expect_body "https spliced bank" "method=GET" --cacert "$ORIGIN_CA" https://www.bank.example/echo
    expect_body "https spliced path not visible" "should have been blocked" --cacert "$ORIGIN_CA" https://www.bank.example/forbidden
    ;;
esac
exit $((fails > 0))
