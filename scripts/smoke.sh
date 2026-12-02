#!/bin/sh
# Live smoke test: start the binary in a scratch directory, drive real
# traffic through it, and check the management API and logs.
# Usage: scripts/smoke.sh path/to/webfilter
set -eu
BIN=$(realpath "${1:?usage: smoke.sh path/to/webfilter}")
D=$(mktemp -d)
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null; rm -rf "$D"' EXIT
mkdir -p "$D/config" "$D/policies"
cat > "$D/config/settings.json" <<JSON
{"proxy_listen": ["127.0.0.1:18080", "socks5@127.0.0.1:11080"], "mgmt_host": "127.0.0.1", "mgmt_port": 18000,
 "cert_dir": "$D/certs", "policies_dir": "$D/policies", "categories_dir": "$D/categories", "logs_dir": "$D/logs",
 "adblock": {"dir": "$D/adblock"}}
JSON
cat > "$D/policies/default.json" <<JSON
{"name": "default", "url_filter": {"enabled": true, "block": ["example.org"]}, "safesearch": {"enabled": true},
 "text_classifier": {"enabled": true, "mode": "both"}}
JSON
"$BIN" run --settings "$D/config/settings.json" >"$D/log.txt" 2>&1 &
PID=$!
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:18000/health && break; sleep 0.2; done
CA="$D/certs/ca.crt"
ok() { echo "ok   $*"; }
fail() { echo "FAIL $*"; cat "$D/log.txt" | tail -20; exit 1; }

curl -s http://127.0.0.1:18000/health | grep -q '"ok"' && ok health || fail health
v=$(curl -s -x http://127.0.0.1:18080 --cacert "$CA" -o /dev/null -w '%{http_code} %{http_version}' https://example.com/)
[ "$v" = "200 2" ] && ok "https://example.com via MITM over HTTP/2" || fail "MITM h2: $v"
curl -s -x http://127.0.0.1:18080 --cacert "$CA" --http1.1 https://example.com/ | grep -q "Example Domain" && ok "MITM http/1.1" || fail "MITM h1"
curl -s -x http://127.0.0.1:18080 --cacert "$CA" https://example.org/ | grep -q "Access Blocked" && ok "block page" || fail "block page"
curl -s -x socks5h://127.0.0.1:11080 --cacert "$CA" https://example.com/ | grep -q "Example Domain" && ok "socks5" || fail socks5
curl -s -x http://127.0.0.1:18080 --cacert "$CA" -o /dev/null -w '%{http_code}' 'https://www.google.com/search?q=test' | grep -q 200 && ok "google search via safesearch" || fail safesearch
curl -s --compressed -x http://127.0.0.1:18080 --cacert "$CA" 'https://en.wikipedia.org/wiki/Rust_(programming_language)' | grep -q "Rust" && ok "brotli/gzip page through text classifier" || fail "wikipedia"
sleep 1
curl -s 'http://127.0.0.1:18000/api/logs?kind=requests&limit=50' | grep -q '"action":"modified"' && ok "safesearch logged as modified" || fail "requests log"
curl -s 'http://127.0.0.1:18000/api/logs?kind=blocks' | grep -q 'example.org' && ok "block logged" || fail "blocks log"
curl -s http://127.0.0.1:18000/ | grep -qi "<html" && ok "UI served" || fail UI
# Live listener change without restart.
curl -s -X PUT http://127.0.0.1:18000/api/settings -d '{"proxy_listen": ["127.0.0.1:18081"]}' | grep -q '"restart_required":\[\]' && ok "listener change needs no restart" || fail "settings"
sleep 0.5
curl -s -x http://127.0.0.1:18081 --cacert "$CA" -o /dev/null -w '%{http_code}' https://example.com/ | grep -q 200 && ok "new listener serving" || fail "rebind"
curl -s -x http://127.0.0.1:18080 -o /dev/null https://example.com/ 2>/dev/null && fail "old listener still open" || ok "old listener closed"
echo "all smoke checks passed"
