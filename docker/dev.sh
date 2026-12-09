#!/usr/bin/env bash
# Run a command in the development container, with the repository mounted at
# /src and the cargo registry and target directory in named volumes (so the
# host's target/ is not shared with a different libc).
#
#   docker/dev.sh cargo test --workspace
#   docker/dev.sh cargo build -p webfilter
#   docker/dev.sh python -I tools/hf_text_to_onnx.py REPO eval-data/models/NAME
#
# The image is built on first use; rebuild with DEV_REBUILD=1.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
image=${DEV_IMAGE:-webfilter-dev}
if [[ -n ${DEV_REBUILD:-} ]] || ! docker image inspect "$image" >/dev/null 2>&1; then
  docker build -t "$image" -f "$root/docker/dev.Dockerfile" "$root/docker"
fi
tty=()
[[ -t 0 && -t 1 ]] && tty=(-it)
exec docker run --rm "${tty[@]}" \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$root:/src" \
  -v webfilter-cargo-registry:/usr/local/cargo/registry \
  -v webfilter-target:/src/target \
  -w /src "$image" "$@"
