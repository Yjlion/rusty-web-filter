#!/bin/bash
# Transparent-capture test in a QEMU VM (Debian 13, kernel 6.12): every
# capture backend against a real kernel, with network namespaces for the
# client, the origin and (upstream-pbr) the main router. See
# docs/testing-capture.md.
#
#   tests/qemu/run.sh [MODE...]     # default: all modes (see guest/guest.sh)
#   tests/qemu/run.sh --shell       # boot the test VM and log in (root/wftest)
#   WEBFILTER_BIN=path tests/qemu/run.sh gateway-pbr
#     (a static musl build, or one linked against glibc 2.41 or older)
#
# Needs Docker; uses /dev/kvm when present (TCG otherwise, much slower).
# The cloud image and the prepared base disk are cached in tests/qemu/.cache.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
if [[ -n ${WEBFILTER_BIN:-} ]]; then
  [[ -x $WEBFILTER_BIN ]] || { echo "WEBFILTER_BIN=$WEBFILTER_BIN is not an executable" >&2; exit 1; }
  WEBFILTER_BIN=$(cd "$(dirname "$WEBFILTER_BIN")" && pwd)/$(basename "$WEBFILTER_BIN")
fi
shell=
modes=()
for a in "$@"; do
  case $a in
    --shell) shell=1 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) modes+=("$a") ;;
  esac
done

IMAGE_URL=${QEMU_IMAGE_URL:-https://cloud.debian.org/images/cloud/trixie/latest}
IMAGE=debian-13-generic-amd64.qcow2
cache=$here/.cache
out=$here/.out
work=$cache/run
mkdir -p "$cache" "$out" "$work"

# ------------------------------------------------------------- the binary
if [[ -z ${WEBFILTER_BIN:-} ]]; then
  mkdir -p "$here/.bin"
  # Built in the dev container (Debian bookworm): runs on the trixie guest.
  "$root/docker/dev.sh" sh -c 'cargo build -q -p webfilter --features ebpf && cp target/debug/webfilter tests/qemu/.bin/webfilter' || exit 1
  WEBFILTER_BIN=$here/.bin/webfilter
fi

# ------------------------------------------------------------- the runner
RUNNER=wf-qemu-runner
docker build -q -t $RUNNER "$here" >/dev/null || exit 1
kvm=()
accel=(-accel tcg -cpu max)
# The container gets the device and its group, so this works even when the
# user running the test is not in the kvm group.
if [[ -c /dev/kvm && -z ${QEMU_NO_KVM:-} ]]; then
  kvm=(--device /dev/kvm --group-add "$(stat -c %g /dev/kvm)")
  accel=(-accel kvm -cpu host)
else
  echo "note: no usable /dev/kvm, using TCG (slow)" >&2
fi
tty=()
[[ -t 0 && -t 1 ]] && tty=(-it)
rx() {  # run in the runner, with tests/qemu at /w and the binary at /w/.bin
  docker run --rm -i "${tty[@]}" "${kvm[@]}" --user "$(id -u):$(id -g)" \
    -v "$here:/w" -v "$WEBFILTER_BIN:/wfbin:ro" -w /w $RUNNER "$@"
}

# ------------------------------------------------------------- cloud image
if [[ ! -f $cache/$IMAGE ]]; then
  echo "downloading $IMAGE"
  rx sh -c "set -e; cd .cache
    curl -fsSLo SHA512SUMS '$IMAGE_URL/SHA512SUMS'
    curl -fSLo $IMAGE.part '$IMAGE_URL/$IMAGE'
    want=\$(awk '\$2==\"$IMAGE\" {print \$1}' SHA512SUMS)
    [ -n \"\$want\" ] && echo \"\$want  $IMAGE.part\" | sha512sum -c --quiet
    mv $IMAGE.part $IMAGE" || { echo "download or checksum failed" >&2; exit 1; }
fi

seed() {  # DIR INSTANCE_ID USER_DATA_FILE -> DIR/seed.iso (cloud-init NoCloud)
  printf 'instance-id: %s\nlocal-hostname: wftest\n' "$2" >"$1/meta-data"
  cp "$3" "$1/user-data"
  rx xorriso -as mkisofs -quiet -o "${1#$here/}/seed.iso" -V cidata -J -r \
    "${1#$here/}/user-data" "${1#$here/}/meta-data"
}

qemu() {  # DISK SERIAL_LOG [EXTRA...]
  local disk=$1 log=$2; shift 2
  rx timeout "${QEMU_TIMEOUT:-2400}" qemu-system-x86_64 "${accel[@]}" -m 2048 -smp 2 \
    -drive "file=$disk,if=virtio" -nic user,model=virtio-net-pci \
    -display none -no-reboot "$@" ${log:+-serial "file:$log"}
}

# ------------------------------------------------------------- base disk
# The cloud image plus the guest's packages, prepared once.
base=$cache/base.qcow2
if [[ ! -f $base ]]; then
  echo "preparing the base disk (one-time)"
  d=$work/prep
  rm -rf "$d" && mkdir -p "$d"
  cat >"$d/ud" <<'UD'
#cloud-config
package_update: true
packages: [nftables, bpftool, python3, curl, openssl, ca-certificates, iproute2, kmod]
runcmd:
  - [systemctl, disable, --now, apt-daily.timer, apt-daily-upgrade.timer]
  - [sh, -c, 'echo WFTEST PREPARED >/dev/ttyS0']
power_state: { mode: poweroff, condition: true }
UD
  seed "$d" "wftest-prep-$(date +%s)" "$d/ud" || exit 1
  rx sh -c "qemu-img create -q -f qcow2 -F qcow2 -b ../../$IMAGE .cache/run/prep/disk.qcow2 6G" || exit 1
  # Flatten afterwards so the base no longer needs the download.
  qemu .cache/run/prep/disk.qcow2 .cache/run/prep/serial.log -drive file=.cache/run/prep/seed.iso,media=cdrom,readonly=on
  if ! grep -q 'WFTEST PREPARED' "$d/serial.log"; then
    echo "base disk preparation failed; serial log: $d/serial.log" >&2
    tail -30 "$d/serial.log" >&2
    exit 1
  fi
  rx qemu-img convert -q -O qcow2 .cache/run/prep/disk.qcow2 .cache/base.qcow2.part && mv "$base.part" "$base" || exit 1
  rm -rf "$d"
fi

# ------------------------------------------------------------- test run
d=$work/test
rm -rf "$d" && mkdir -p "$d/payload"
cp "$here/guest/guest.sh" "$here/guest/origin.py" "$d/payload/"
cp "$WEBFILTER_BIN" "$d/payload/webfilter"
chmod +x "$d/payload/"*
printf '%s\n' "${modes[@]}" >"$d/payload/modes"
rx xorriso -as mkisofs -quiet -o .cache/run/test/payload.iso -V WFTEST -J -r .cache/run/test/payload || exit 1

if [[ -n $shell ]]; then
  cat >"$d/ud" <<'UD'
#cloud-config
chpasswd: { expire: false, users: [{ name: root, password: wftest, type: text }] }
ssh_pwauth: false
runcmd:
  - [sh, -c, 'mkdir -p /mnt/wftest && mount -L WFTEST /mnt/wftest && cp -r /mnt/wftest /root/wftest']
UD
else
  cat >"$d/ud" <<'UD'
#cloud-config
runcmd:
  - |
    mkdir -p /mnt/wftest && mount -L WFTEST /mnt/wftest && cp -r /mnt/wftest /root/wftest
    mkdir -p /var/lib/wftest/logs
    /root/wftest/guest.sh $(cat /root/wftest/modes) >/var/lib/wftest/logs/guest.out 2>&1
    dmesg >/var/lib/wftest/logs/dmesg.txt
    { echo WFTEST-LOGS-BEGIN; tar -C /var/lib/wftest -czf - logs | base64; echo WFTEST-LOGS-END; } >/dev/ttyS0
power_state: { mode: poweroff, condition: true }
UD
fi
seed "$d" "wftest-$(date +%s)" "$d/ud" || exit 1
rx qemu-img create -q -f qcow2 -F qcow2 -b ../../base.qcow2 .cache/run/test/disk.qcow2 || exit 1
media=(-drive file=.cache/run/test/seed.iso,media=cdrom,readonly=on -drive file=.cache/run/test/payload.iso,media=cdrom,readonly=on)

if [[ -n $shell ]]; then
  echo "booting; log in as root / wftest; the test files are in /root/wftest (Ctrl-A X quits)"
  qemu .cache/run/test/disk.qcow2 "" "${media[@]}" -nographic
  exit 0
fi

echo "booting the test VM (modes: ${modes[*]:-all})"
start=$(date +%s)
qemu .cache/run/test/disk.qcow2 .cache/run/test/serial.log "${media[@]}"
log=$d/serial.log
stamp=$(date +%Y%m%d-%H%M%S)
res=$out/$stamp
mkdir -p "$res"
cp "$log" "$res/serial.log"
# Console lines may carry a login prompt or terminal escapes before ours.
tr -d '\r' <"$log" | sed -n '/WFTEST-LOGS-BEGIN/,/WFTEST-LOGS-END/p' | sed '1d;$d' | base64 -d 2>/dev/null |
  tar -C "$res" -xzf - 2>/dev/null
tr -d '\r' <"$log" | grep -ao 'WFTEST [A-Z].*' | sed 's/^WFTEST //' | tee "$res/results.txt"
echo "($(($(date +%s) - start))s; logs in ${res#$root/})"
grep -q '^DONE pass=[0-9]* fail=0' "$res/results.txt"
