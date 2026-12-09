#!/bin/sh
# Test certificates, made once into the shared pki volume:
# an origin CA and server certificate, and Squid's ssl-bump CA.
set -eu
cd /pki
[ -f done ] && exit 0
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Test Origin CA" \
  -keyout origin-ca.key -out origin-ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=allowed.test" -keyout origin.key -out origin.csr 2>/dev/null
printf 'subjectAltName=DNS:allowed.test,DNS:blocked.test,DNS:www.bank.example\n' > san.ext
openssl x509 -req -in origin.csr -CA origin-ca.pem -CAkey origin-ca.key -CAcreateserial \
  -days 30 -extfile san.ext -out origin.pem 2>/dev/null
# Squid wants key and certificate in one file (cert= in the examples).
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Test Squid CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout squid-ca.key -out squid-ca.crt 2>/dev/null
cat squid-ca.crt squid-ca.key > squidCA.pem
chmod 644 *
touch done
