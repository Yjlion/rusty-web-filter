---
title: Command line
nav_order: 8
---

# Command line

```
webfilter [--settings <path>] <command> [--settings <path>]
```

Every command takes `--settings <path>`, before or after the command name.
The default is `config/settings.json`, or `$WEBFILTER_SETTINGS` if it is
set. Relative directories in the settings resolve against the working
directory.

| Command | |
|---|---|
| `webfilter run` | Proxy and management UI in one process (the usual way to run) |
| `webfilter proxy` | Filtering proxy only |
| `webfilter mgmt` | Management UI and API only |
| `webfilter tray` | System-tray controller (Linux and Windows). Hosts the server itself if none is running |
| `webfilter categories list` | Known and installed URL categories, with domain counts and dates |
| `webfilter categories update [name...] [--url <base>]` | Download or refresh categories. By default the installed ones and those policies use, or every known category on first use. `--url` sets the mirror, which later updates reuse |
| `webfilter categories delete <name...>` | Remove categories |
| `webfilter adblock list` | Ad-block lists, whether downloaded, rule counts, and which ones policies use |
| `webfilter adblock update [name...]` | Download or refresh lists. By default every list a policy uses, else the downloaded ones |
| `webfilter adblock delete <name...>` | Remove lists |
| `webfilter oui list` | The MAC-vendor override table and the built-in one |
| `webfilter oui update [--url <url>]` | Download Wireshark's MAC-vendor table as the override |
| `webfilter oui delete` | Remove the override (use the built-in table) |
| `webfilter tun status` / `webfilter tun cleanup` | TUN capture status, and cleanup after a crash. `tun2socks` is an alias |
| `webfilter host-capture status` / `webfilter host-capture cleanup` | The same for host capture (Linux) |
| `webfilter gateway status` / `webfilter gateway cleanup` | The same for gateway mode. `status` also shows the backend, whether eBPF is available, and the nftables ruleset that would be installed |
| `webfilter config validate` | Check `settings.json` and every policy file |
| `webfilter service install\|uninstall\|start\|stop\|status` | Windows service. `install` records the `--settings` path |
| `webfilter version` | Print the version |

`categories`, `adblock` and `oui` share one shape: `list`, `update`, `delete`.
`status` still works as another name for `list`, and `categories update
--keep a,b` as another way to name categories. `update` exits non-zero if
any download failed.

## Environment

| Variable | |
|---|---|
| `WEBFILTER_SETTINGS` | Default for `--settings` |
| `WEBFILTER_LOG` | Log filter, for example `debug` or `webfilter_core::proxy=trace` (default `info`) |
