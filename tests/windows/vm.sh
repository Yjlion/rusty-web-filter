#!/usr/bin/env bash
# Windows capture test in a Windows Server 2022 VM under QEMU/KVM: runs
# tests/windows/run.ps1 (TUN with routes and the WFP leak guard, the
# WinDivert backend, live teardown, kill + CLI cleanup) on real Windows.
#
#   tests/windows/vm.sh                 # build, (install once,) test
#   WEBFILTER_EXE=path tests/windows/vm.sh   # test a given webfilter.exe
#                                            # (wintun.dll and WinDivert.dll beside it)
#
# Needs Docker, /dev/kvm (Windows under TCG is far too slow) and about
# 15 GB of disk for the first run. The first run downloads the Server 2022
# Evaluation ISO (~4.7 GB) and installs it unattended into
# .cache/win2022.qcow2 (15-30 minutes); later runs boot a throwaway overlay
# of that image, so each test starts from the same clean Windows. Delete
# .cache/server2022-eval.iso afterwards to get its space back.
#
# The binary is cross-built for x86_64-pc-windows-gnu in the development
# container: wintun.dll and WinDivert.dll are shipped beside it, and the
# WinDivert64.sys driver is embedded. Results stream over the VM's serial
# port into .out/<time>/serial.log.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cache=$here/.cache
out=$here/.out/$(date +%Y%m%d-%H%M%S)
mkdir -p "$cache" "$out/payload"

# Windows Server 2022 Evaluation, en-us (Microsoft's evaluation center link).
ISO_URL=${WIN_ISO_URL:-https://go.microsoft.com/fwlink/p/?LinkID=2195280}
ISO=server2022-eval.iso
BASE=win2022.qcow2
WINDIVERT_VERSION=2.2.2
WINDIVERT_SHA256=63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15
MEM=${WIN_MEM:-2560}
CPUS=${WIN_CPUS:-2}

[[ -c /dev/kvm ]] || { echo "no /dev/kvm: a Windows VM needs KVM" >&2; exit 1; }
RUNNER=wf-qemu-runner
docker build -q -t $RUNNER "$root/tests/qemu" >/dev/null
rx() {  # run in the QEMU runner with tests/windows at /w
  docker run --rm -i --device /dev/kvm --group-add "$(stat -c %g /dev/kvm)" \
    --user "$(id -u):$(id -g)" -v "$here:/w" -w /w $RUNNER "$@"
}

# ------------------------------------------------------------- WinDivert
wd=$cache/WinDivert-$WINDIVERT_VERSION-A
if [[ ! -f $wd/x64/WinDivert64.sys ]]; then
  echo "downloading WinDivert $WINDIVERT_VERSION"
  rx sh -c "set -e; cd .cache
    curl -fsSLo wd.zip https://github.com/basil00/WinDivert/releases/download/v$WINDIVERT_VERSION/WinDivert-$WINDIVERT_VERSION-A.zip
    echo '$WINDIVERT_SHA256  wd.zip' | sha256sum -c --quiet"
  docker run --rm --user "$(id -u):$(id -g)" -v "$cache:/c" -w /c webfilter-dev \
    python3 -I -c 'import zipfile; zipfile.ZipFile("wd.zip").extractall(".")'
  rm -f "$cache/wd.zip"
fi

# ------------------------------------------------------------- binary
if [[ -n ${WEBFILTER_EXE:-} ]]; then
  cp "$WEBFILTER_EXE" "$(dirname "$WEBFILTER_EXE")"/*.dll "$out/payload/"
else
  echo "building webfilter.exe (x86_64-pc-windows-gnu, --features windivert)"
  "$root/docker/dev.sh" true  # builds the dev image if needed
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$root:/src" -v webfilter-cargo-registry:/usr/local/cargo/registry -v webfilter-target:/src/target \
    -v "$wd/x64:/windivert:ro" -e WINDIVERT_PATH=/windivert -v "$out/payload:/payload" -w /src webfilter-dev sh -c '
      set -e
      t=target/x86_64-pc-windows-gnu/debug
      mkdir -p $t/examples   # ipstack build script copies wintun.dll there
      cargo build -q -p webfilter --target x86_64-pc-windows-gnu --features windivert
      cp $t/webfilter.exe /payload/
      cp "$(ls /usr/local/cargo/registry/src/*/wintun-*/wintun/bin/amd64/wintun.dll | tail -n1)" /payload/
      cp /windivert/WinDivert.dll /payload/'
fi
cp "$here/run.ps1" "$here/vm/wfrun.ps1" "$out/payload/"

qemu() {  # SERIAL_LOG DRIVES... (runs until the guest powers off)
  local serial=$1; shift
  rx qemu-system-x86_64 -machine pc,accel=kvm \
    -cpu host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time -smp "$CPUS" -m "$MEM" \
    -rtc base=utc -nic user,model=e1000e -display none -serial "file:$serial" -boot order=cd "$@"
}

# ------------------------------------------------------------- base image
if [[ ! -f $cache/$BASE ]]; then
  if [[ ! -f $cache/$ISO ]]; then
    echo "downloading the Windows Server 2022 Evaluation ISO"
    rx sh -c "set -e; curl -fsSL --retry 3 -o .cache/$ISO.part '$ISO_URL'; mv .cache/$ISO.part .cache/$ISO"
  fi
  rx xorriso -indev ".cache/$ISO" -pvd_info 2>/dev/null | grep -E "Volume Id|Creation" || true
  echo "installing Windows (unattended; serial log in .cache/install-serial.log)"
  mkdir -p "$cache/answer"
  cp "$here/vm/autounattend.xml" "$here/vm/provision.ps1" "$here/vm/wfboot.ps1" "$cache/answer/"
  rx xorriso -as mkisofs -quiet -o .cache/answer.iso -V WFANSWER -J -r .cache/answer
  rx qemu-img create -q -f qcow2 ".cache/$BASE.part" 40G
  start=$SECONDS
  timeout 5400 bash -c "$(declare -f rx qemu); RUNNER=$RUNNER here=$here CPUS=$CPUS MEM=$MEM; qemu .cache/install-serial.log \
    -drive file=.cache/$BASE.part,if=ide,index=0,format=qcow2 \
    -drive file=.cache/$ISO,media=cdrom,if=ide,index=1 \
    -drive file=.cache/answer.iso,media=cdrom,if=ide,index=2" || { echo "install timed out or failed" >&2; exit 1; }
  grep -q "WFPROV done" "$cache/install-serial.log" || { echo "provisioning did not finish:" >&2; cat "$cache/install-serial.log" >&2; exit 1; }
  mv "$cache/$BASE.part" "$cache/$BASE"
  echo "installed in $(( (SECONDS - start) / 60 )) min"
fi

# ------------------------------------------------------------- test run
rel=${out#$here/}
rx xorriso -as mkisofs -quiet -o "$rel/payload.iso" -V WFPAYLOAD -J -r "$rel/payload"
rx qemu-img create -q -f qcow2 -b "../../.cache/$BASE" -F qcow2 "$rel/disk.qcow2"
echo "testing (serial log: $out/serial.log)"
timeout 3600 bash -c "$(declare -f rx qemu); RUNNER=$RUNNER here=$here CPUS=$CPUS MEM=$MEM; qemu $rel/serial.log \
  -drive file=$rel/disk.qcow2,if=ide,index=0,format=qcow2 \
  -drive file=$rel/payload.iso,media=cdrom,if=ide,index=1" || echo "the VM did not power off in time" >&2
rm -rf "$out/disk.qcow2" "$out/payload.iso" "$out/payload"
tr -d '\r' <"$out/serial.log" | grep -vE '^  ' || true
code=$(tr -d '\r' <"$out/serial.log" | sed -n 's/^WFTEST-EXIT //p' | tail -n1)
echo "(full log with the filter's own logs: $out/serial.log)"
[[ $code == 0 ]]
