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
# Named volumes start from these directories: writable for any --user.
RUN mkdir -p /src/target /usr/local/cargo/registry \
 && chmod 1777 /src/target /usr/local/cargo/registry
WORKDIR /src
