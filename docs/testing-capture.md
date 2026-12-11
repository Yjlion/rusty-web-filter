---
title: Testing transparent capture
nav_order: 5.5
---

# Testing transparent capture
{: .no_toc }

[Transparent capture](capture.html) changes the routing, nftables and BPF
state of a real kernel, so it cannot be tested in an ordinary container.
These are the ways to try it without risking the machine you work on,
from the most automated to the most realistic.

1. TOC
{:toc}

## 1. The automated QEMU suite

```bash
tests/qemu/run.sh                      # every mode
tests/qemu/run.sh gateway-pbr host-ebpf
WEBFILTER_BIN=target/debug/webfilter tests/qemu/run.sh tun
```

It needs only Docker (QEMU runs in a container) and is fast with
`/dev/kvm`; without it QEMU emulates the CPU, which takes much longer.
Set `QEMU_NO_KVM=1` to force emulation.

1. The binary is built with `--features ebpf` in the development container,
   unless `WEBFILTER_BIN` names one. The guest is Debian 13 (glibc 2.41):
   give a static musl build, or one linked against an older glibc.
2. The Debian 13 cloud image is downloaded once and checked against its
   `SHA512SUMS`. A first boot installs `nftables`, `bpftool`, `python3`,
   `curl` and `openssl`, and the result is kept as the base disk. Both are in
   `tests/qemu/.cache`; delete `base.qcow2` to rebuild it.
3. Each run boots a throwaway overlay of the base disk with two CD-ROMs: a
   cloud-init seed, and the payload (the binary, `guest/guest.sh` and
   `guest/origin.py`). The guest runs `guest.sh`, sends its results and logs
   back over the serial console and powers off.
4. Results and logs land in `tests/qemu/.out/<time>/`: `results.txt`,
   `serial.log`, and `logs/` with the filter's log for each mode, the
   origin's log, `guest.out` and `dmesg.txt`.

Inside the VM, network namespaces make a small network, with the VM itself
as the filter:

```text
 client ns                 VM (filter, router)                origin ns
 10.90.1.2, fd90:1::2  ⇄  lan0 10.90.1.1 | wan0 10.90.2.1  ⇄  10.90.2.10-12, fd90:2::10-12
```

The origin answers HTTP on 80, HTTPS on 443 (with its own test CA), DNS on
53 (`allowed.test`, `blocked.test`, `bank.test`) and counts UDP/443
datagrams. The policy blocks `blocked.test` and excludes `bank.test` from
MITM.

| Mode | What runs |
|---|---|
| `tun` | TUN capture of the VM's own traffic |
| `host-pbr`, `host-nfqueue`, `host-ebpf` | host capture of the VM's own traffic |
| `gateway-nftables`, `gateway-pbr`, `gateway-nfqueue`, `gateway-ebpf` | gateway mode for the client namespace |
| `upstream-pbr` | a `mainrouter` namespace policy-routes `10.90.1.0/25` to the filter; a second client address, `10.90.1.200`, is routed directly |

Each mode checks that:

- `allowed.test` gets the origin's answer, over HTTP and HTTPS. HTTPS is
  checked trusting only the filter's CA, so success proves interception;
- `blocked.test` gets the block page;
- `bank.test` arrives with the origin's own certificate (spliced);
- IPv6 is captured, and QUIC (UDP/443) is dropped;
- gateway modes log the client's own address;
- `nfqueue` modes, where names are learned from DNS: a blocked name is
  reset at SYN without reaching the proxy, and the counters show steered,
  passed and rejected flows;
- after a clean stop, and after `kill -9` followed by `webfilter … cleanup`,
  no nftables table, `ip rule`, routing table, TUN device, BPF program or
  changed sysctl is left behind.

Every check prints `PASS`, `FAIL` or `SKIP` (a mode the kernel or the
binary cannot run, for example eBPF in a build without the feature).

## 2. An interactive VM

```bash
tests/qemu/run.sh --shell
```

boots the same VM on your terminal. Log in as `root` with password
`wftest`; the payload is in `/root/wftest`. `/root/wftest/guest.sh MODE`
runs one mode and leaves its logs in `/var/lib/wftest/logs`. To experiment
by hand, set up the namespaces the way `guest.sh` does (`net_direct`),
then run the filter with your own settings and use
`ip netns exec client curl …`, `nft list ruleset`, `ip rule`,
`bpftool prog` and `bpftool net`. Quit QEMU with `Ctrl-A X`.

## 3. Two VMs: a real client behind the gateway

To see what a real client OS does (captive-portal checks, DoH, QUIC,
certificate warnings), put a desktop VM behind a filter VM on a private
QEMU network:

```bash
# The filter: NAT to the internet on the first NIC, the LAN on the second.
qemu-system-x86_64 -accel kvm -m 2048 -drive file=filter.qcow2,if=virtio \
  -nic user,model=virtio-net-pci \
  -nic socket,listen=:5555,model=virtio-net-pci,mac=52:54:00:00:00:01
# The client: only the LAN.
qemu-system-x86_64 -accel kvm -m 4096 -drive file=desktop.qcow2,if=virtio \
  -nic socket,connect=127.0.0.1:5555,model=virtio-net-pci,mac=52:54:00:00:00:02
```

In the filter VM, give the LAN NIC an address (`192.168.50.1/24`), run a
DHCP server on it (`dnsmasq --interface=eth1 --dhcp-range=192.168.50.10,192.168.50.99`)
and enable gateway mode with `"interface": "eth1"`, `"masquerade": true`
and `"wan_interface": "eth0"`. Install the filter's CA
(`http://<filter>:8000/api/ca-cert`, see [Installation](installation.html)) in
the client. For upstream policy routing, add a third VM as the main router
with a second socket network to the filter.

## 4. A disposable host or network namespaces directly

`tests/qemu/guest/guest.sh` does not need QEMU: it runs on any Linux
machine you can afford to disturb (a cloud instance, a spare box, a VM you
already have), as root:

```bash
sudo apt install nftables bpftool python3 curl openssl
cargo build -p webfilter --features ebpf
sudo WEBFILTER=target/debug/webfilter tests/qemu/guest/guest.sh gateway-nfqueue
```

It creates the `client` and `origin` namespaces, installs a test CA in the
system store, rewrites `/etc/hosts` and `/etc/resolv.conf` (restored at the
end), and changes forwarding sysctls while a mode runs. Host-capture and
TUN modes capture the whole machine's web traffic while they run. Do not
use it on a workstation.

## 5. Windows

```powershell
cargo build -p webfilter --features windivert   # WINDIVERT_PATH set, see Building
pwsh tests/windows/run.ps1 -Exe target\debug\webfilter.exe [-Modes tun,windivert]
```

Run it as Administrator on a disposable Windows machine with Internet
access: while a mode runs, the machine's web traffic goes through the
filter, and its CA is in the machine's root store until the script ends.
For each mode it checks that a blocked site gets the block page over HTTP
and HTTPS and that an allowed one loads through the MITM (so the filter's
own connections do not loop). It also checks the routes or the WinDivert
driver and the WFP filters. Then it turns capture off through the API,
starts again, kills the process and runs the CLI cleanup, and checks
each time that no route, adapter or WFP filter is left and that traffic
goes direct. The `Windows capture` workflow
(`.github/workflows/windows.yml`) runs it on GitHub's `windows-latest`
runner. Logs are in `tests/windows/logs/`.

### In a local VM

```bash
tests/windows/vm.sh                         # cross-build, install once, test
WEBFILTER_EXE=path/webfilter.exe tests/windows/vm.sh   # test a given build
```

`vm.sh` runs the same script in a Windows Server 2022 VM under QEMU/KVM
on a Linux host (Docker and `/dev/kvm`). It cross-builds `webfilter.exe`
for `x86_64-pc-windows-gnu` in the development container and fetches the
pinned WinDivert release. The first run downloads the Server 2022
Evaluation ISO (about 5 GB), accepts its licence and installs it unattended
(`tests/windows/vm/autounattend.xml`, Server Core, about 20 minutes) into
`tests/windows/.cache/win2022.qcow2`. After that you may delete the ISO.
Each run boots a throwaway overlay of that image, so it starts from a clean
Windows. The binary, `wintun.dll` and `WinDivert.dll` go in on a CD. The
results, with the filter's logs, come back over the serial port into
`tests/windows/.out/<time>/serial.log`. A run takes about five minutes.
The first run needs about 15 GB of disk.

## 6. Why not Docker

Containers share the host's kernel, so a capture test in one would:

- change the host's own state. eBPF host capture attaches to the root
  cgroup (every process on the host), and BPF programs and `ip rule`s are
  not cleaned up when the container dies;
- need `--privileged` or `CAP_BPF`/`CAP_SYS_ADMIN`, plus the host's
  `nft_tproxy`, `nfnetlink_queue` and TUN modules, and a kernel with BTF;
- not show what the capture does to a whole machine (its own resolver,
  route lookups and traffic of other services).

The Squid suite (`tests/squid/run.sh`) does run in Docker, because ICAP
needs nothing from the kernel beyond the network namespace Docker already
gives each container.
