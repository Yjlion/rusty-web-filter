# Static musl build of the single binary, shipped on Alpine.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev perl make cmake
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p webfilter \
 && strip target/release/webfilter

FROM alpine:3
RUN apk add --no-cache ca-certificates tzdata nftables iproute2 \
 && addgroup -S -g 1000 webfilter \
 && adduser -S -u 1000 -G webfilter -h /data webfilter \
 && mkdir -p /data && chown webfilter:webfilter /data
COPY --from=build /src/target/release/webfilter /usr/local/bin/webfilter
USER webfilter
WORKDIR /data
VOLUME ["/data"]
# First run only: listen on the container interface. docker-compose.yml
# publishes the UI on the host's loopback.
ENV WEBFILTER_MGMT_HOST=0.0.0.0
EXPOSE 8080 1080 8000 1344
ENTRYPOINT ["/usr/local/bin/webfilter"]
CMD ["run", "--settings", "/data/config/settings.json"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8000/health || exit 1
