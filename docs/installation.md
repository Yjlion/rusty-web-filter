---
title: Installation
nav_order: 2
---

# Installation
{: .no_toc }

1. TOC
{:toc}

## Download a release

Pre-built archives are attached to every
[GitHub release](https://github.com/Yjlion/rusty-web-filter/releases/latest):

| Platform | Archive |
|---|---|
| Linux x86_64 (static, musl) | `webfilter-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 (static, musl) | `webfilter-<version>-aarch64-unknown-linux-musl.tar.gz` |
| Windows x64 | `webfilter-<version>-x86_64-pc-windows-msvc.zip` |
| macOS Apple silicon | `webfilter-<version>-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `webfilter-<version>-x86_64-apple-darwin.tar.gz` |

Each archive contains the `webfilter` binary, the README, the licence, an
example `settings.json` and an example policy. Linux archives also include
the systemd files from `packaging/`. Verify downloads against `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

The binary has everything built in: the UI, the classifiers and the Windows
TUN driver. Nothing else needs to be installed. On Windows, keep
`WinDivert.dll` from the archive next to `webfilter.exe`: the `windivert`
host capture uses it, and writes the WinDivert driver (`WinDivert64.sys`,
embedded in the binary) beside them. WinDivert's licence is in
`WinDivert-LICENSE.txt` in the archive.

## First run

```bash
./webfilter run
```

The first start creates `config/settings.json`, `policies/default.json` and
a new certificate authority in `certs/`, relative to the working directory.
To keep them elsewhere, pass `--settings /path/to/settings.json` or set
`$WEBFILTER_SETTINGS`.

With no settings file, the defaults are:

- Management UI on `0.0.0.0:8000`: open <http://127.0.0.1:8000>
- HTTP/HTTPS proxy on `0.0.0.0:8080`, and SOCKS5 on `127.0.0.1:1080`

Listen addresses can be changed under **Settings**. The change applies
without a restart.

## Trust the CA on each client

The filter decrypts HTTPS, so every client must trust its CA. Download it
from the sidebar link **Download CA Cert** or from `/api/ca-cert`, then:

- **Windows:** double-click `ca.crt`, then choose *Install Certificate*,
  *Local Machine*, and *Trusted Root Certification Authorities*.
- **macOS:** open it in Keychain Access, add it to *System*, and set it to
  *Always Trust*.
- **Linux:** copy it to `/usr/local/share/ca-certificates/webfilter.crt` and
  run `update-ca-certificates`. Firefox has its own certificate store.
- **iOS / Android:** install the profile or certificate, then enable full
  trust for it (*Settings → General → About → Certificate Trust Settings* on iOS).

Sites listed under a policy's MITM exclusions, such as banks, are spliced
through without decryption.

## Point clients at the proxy

- **Manually:** set the HTTP and HTTPS proxy to `<filter-ip>:8080`.
- **PAC/WPAD:** use `http://<filter-ip>:8000/proxy.pac`, or serve `wpad.dat`
  through DHCP/DNS.
- **No client configuration:** use [transparent capture](capture.html) (TUN, host capture or gateway mode).

## Linux service (systemd)

```bash
sudo packaging/install.sh ./webfilter            # proxy + UI as a service
sudo packaging/install.sh ./webfilter --capture  # also grant capture capabilities (CAP_NET_ADMIN, CAP_BPF, ...)
```

This installs to `/opt/webfilter`, creates a `webfilter` system user, and
enables the service. The CA is at `/opt/webfilter/certs/ca.crt`. Manage the
service with `systemctl status webfilter`.

## Windows service

From an elevated prompt:

```powershell
webfilter.exe service install
webfilter.exe service start
```

`webfilter.exe tray` adds a system-tray icon that controls the service or
hosts the server itself.

## Docker

```bash
docker compose up -d
```

The repository's `docker-compose.yml` publishes the proxy on port 8080 and
the UI on `127.0.0.1:8000`. All state goes in the `webfilter-data` volume
(`/data`). Capture modes in a container need `NET_ADMIN`, `/dev/net/tun` and
host networking; see the comments in the file.

## Management password

{: .warning }
By default the UI has no password, so new installs listen on `127.0.0.1`
only. Before setting `mgmt_host` to `0.0.0.0` to manage the filter from other
devices, set a password under **Settings → Authentication** (and consider
`mgmt_tls`); until then anyone on the network can change policies, and the
dashboard says so. Installs created by earlier versions keep the `0.0.0.0` in their
`settings.json`.

The CA private key (`certs/ca.key`) lets whoever holds it intercept every
filtered device. On Unix it is written readable by its owner only. On
Windows it inherits the folder's permissions, so keep the data folder
somewhere only administrators can read (not a shared drive).
