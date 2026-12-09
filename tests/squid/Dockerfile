# One image for the Squid, origin and client roles of the ICAP test stack.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends squid-openssl curl ca-certificates openssl \
      iproute2 iptables python3 \
 && rm -rf /var/lib/apt/lists/*
