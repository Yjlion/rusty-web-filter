#!/bin/sh
# Start Squid with docs/examples/squid/$SETUP.conf, as shipped, plus the
# few lines a test network needs (overlay.conf).
set -eu
mkdir -p /etc/squid/ssl_cert
install -m 600 -o proxy /pki/squidCA.pem /etc/squid/ssl_cert/squidCA.pem
cp /examples/common-icap.conf /etc/squid/common-icap.conf
case "${ICAP_VARIANT:-}" in
  icaps)   # ICAP over TLS to the filter's icaps@ listener
    i=0; until [ -f /wfdata/certs/ca.crt ] || [ $i -ge 60 ]; do sleep 0.5; i=$((i+1)); done
    cp /wfdata/certs/ca.crt /etc/squid/webfilter-ca.pem
    sed -i -e 's|icap://127.0.0.1:1344/\([a-z]*\) bypass=off|icaps://127.0.0.1:11344/\1 bypass=off tls-cafile=/etc/squid/webfilter-ca.pem|' \
      /etc/squid/common-icap.conf ;;
  nopreview)   # whole bodies up front: Squid sends Allow: 204 only for
               # bodies it can keep a copy of, so large ones must be echoed
    sed -i -e 's|^icap_preview_enable on|icap_preview_enable off|' /etc/squid/common-icap.conf ;;
esac
{ echo "include /examples/${SETUP}.conf"; cat /tests/overlay.conf; } > /etc/squid/squid.conf
if grep -q sslcrtd_program "/examples/${SETUP}.conf"; then
  mkdir -p /var/lib/squid && rm -rf /var/lib/squid/ssl_db
  /usr/lib/squid/security_file_certgen -c -s /var/lib/squid/ssl_db -M 4MB >/dev/null
  chown -R proxy:proxy /var/lib/squid
fi
if [ "$SETUP" = 4-transparent-intercept ]; then
  # What the router does: send the client's web traffic to Squid.
  iptables -t nat -A PREROUTING -s 10.89.0.13 -p tcp --dport 80 -j REDIRECT --to-ports 3129
  iptables -t nat -A PREROUTING -s 10.89.0.13 -p tcp --dport 443 -j REDIRECT --to-ports 3130
fi
mkdir -p /var/log/squid && chown proxy:proxy /var/log/squid
squid -k parse -f /etc/squid/squid.conf 2>&1 | grep -E 'ERROR|WARNING|FATAL' >&2 || true
exec squid -N -d1 -f /etc/squid/squid.conf
