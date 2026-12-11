# Development image: Rust toolchain plus the Python tools used by
# tools/hf_text_to_onnx.py and tools/eval_data/. Not the shipping image
# (see ../Dockerfile). Build and use it through docker/dev.sh.
FROM rust:1-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang cmake perl python3-venv curl jq \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add rustfmt clippy
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -U pip \
 && /opt/venv/bin/pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu torch \
 && /opt/venv/bin/pip install --no-cache-dir transformers onnx onnxruntime datasets
ENV PATH=/opt/venv/bin:$PATH \
    CARGO_HOME=/usr/local/cargo \
    HF_HOME=/src/eval-data/.hf
# eBPF (the `ebpf` feature of webfilter-core): nightly with rust-src builds
# crates/ebpf for bpfel-unknown-none, bpf-linker links it (with BTF for
# CO-RE), bpftool inspects programs and maps. Kept in its own layer so the
# Python layer above stays cached.
ARG BPF_LINKER_VERSION=v0.13.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends bpftool zstd iproute2 nftables \
 && rm -rf /var/lib/apt/lists/* \
 && rustup toolchain install nightly --profile minimal --component rust-src \
 && curl -fsSL "https://github.com/aya-rs/bpf-linker/releases/download/${BPF_LINKER_VERSION}/bpf-linker-x86_64-unknown-linux-musl.tar.zst" \
    | tar --zstd -x -C /usr/local/bin \
 && bpf-linker --version
# Windows type-checking (`cargo clippy --target x86_64-pc-windows-gnu`):
# the capture code behind cfg(windows) is otherwise never compiled here.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-pc-windows-gnu
# Named volumes start from these directories: writable for any --user.
RUN mkdir -p /src/target /usr/local/cargo/registry \
 && chmod 1777 /src/target /usr/local/cargo/registry
WORKDIR /src
