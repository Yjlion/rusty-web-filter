---
title: Command line
nav_order: 8
---

# Command line

```
webfilter <command> [--settings <path>]
```

Every command takes `--settings <path>`. The default is
`config/settings.json`, or `$WEBFILTER_SETTINGS` if it is set. Relative
directories in the settings resolve against the working directory.

| Command | |
|---|---|
| `webfilter run` | Proxy and management UI in one process (the usual way to run) |
| `webfilter proxy` | Filtering proxy only |
| `webfilter mgmt` | Management UI and API only |
| `webfilter tray` | System-tray controller (Linux and Windows). Hosts the server itself if none is running |
| `webfilter categories update [--keep porn,gambling] [--url <base>]` | Download or refresh URL category lists. By default refreshes the installed ones, or all known categories on first use |
| `webfilter categories list` | Installed categories |
| `webfilter adblock update [list...]` | Download ad-block lists. By default, every list a policy uses |
| `webfilter adblock status` | List status |
| `webfilter oui update` | Download Wireshark's MAC-vendor table as an override |
| `webfilter tun status` / `webfilter tun cleanup` | TUN capture status, and cleanup after a crash. `tun2socks` is an alias |
| `webfilter gateway status` / `webfilter gateway cleanup` | The same for gateway mode |
| `webfilter config validate` | Check `settings.json` and every policy file |
| `webfilter service install\|uninstall\|start\|stop\|status` | Windows service |
| `webfilter version` | Print the version |

## Environment

| Variable | |
|---|---|
| `WEBFILTER_SETTINGS` | Default for `--settings` |
| `WEBFILTER_LOG` | Log filter, for example `debug` or `webfilter_core::proxy=trace` (default `info`) |
