# Runs QEMU for tests/qemu/run.sh (so the host needs only Docker and,
# for speed, /dev/kvm).
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      qemu-system-x86 qemu-utils xorriso curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
