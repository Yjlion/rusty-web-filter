# Windows capture test: TUN (auto routes, WFP leak guard) and the WinDivert
# host-capture backend, on a disposable Windows machine with Internet access
# (the GitHub windows-latest runner in .github/workflows/windows.yml).
#
#   pwsh tests/windows/run.ps1 [-Exe target\debug\webfilter.exe] [-Modes tun,windivert]
#
# Works in PowerShell 7 and Windows PowerShell 5.1 (Server Core).
# tests/windows/vm.sh runs it in a Windows Server VM under QEMU/KVM.
#
# Needs Administrator. Each mode: start, check that a blocked site gets the
# block page over HTTP and HTTPS and an allowed one loads through the MITM,
# turn capture off live (the teardown path), start again, kill the process,
# run the CLI cleanup, and check that nothing is left behind.
#
# Caution: while a mode runs, this machine's web traffic goes through the
# filter, and its CA is trusted machine-wide until the end of the run.

param(
    [string]$Exe = "target\debug\webfilter.exe",
    [string[]]$Modes = @("tun", "windivert")
)

# Not "Stop": Windows PowerShell 5.1 turns native stderr into errors.
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$Exe = (Resolve-Path $Exe).Path
$Data = Join-Path ([IO.Path]::GetTempPath()) "wf-wintest-$PID"
$Logs = if ($env:WF_LOGS) { $env:WF_LOGS } else { Join-Path $PSScriptRoot "logs" }
$Mgmt = "http://127.0.0.1:8000"
$Settings = Join-Path $Data "config\settings.json"
$script:Fail = 0
$script:Proc = $null
$script:Mode = ""
$script:Capture = ""
$script:Starts = 0

New-Item -ItemType Directory -Force -Path "$Data\config", "$Data\policies", $Logs | Out-Null

# No byte order mark (Set-Content -Encoding utf8 writes one in 5.1).
function Write-Text([string]$path, [string]$text) { [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false)) }

# Sites: a blocked one and an allowed one. GitHub's own endpoints are not
# intercepted, so the runner keeps talking to GitHub while capture is on.
@'
{
  "name": "default",
  "url_filter": { "enabled": true, "mode": "blacklist", "block": ["example.org"] },
  "mitm": { "mode": "exclude", "sites": ["github.com", "githubusercontent.com", "githubapp.com", "actions.githubusercontent.com", "blob.core.windows.net", "visualstudio.com", "microsoft.com", "windowsupdate.com"] }
}
'@ | ForEach-Object { Write-Text "$Data\policies\default.json" $_ }

function Ok([string]$name) { Write-Host "  ok    $name" }
function Bad([string]$name, [string]$detail) {
    Write-Host "  FAIL  $name" -ForegroundColor Red
    if ($detail) { Write-Host "        $($detail.Substring(0, [Math]::Min(400, $detail.Length)))" }
    $script:Fail++
}

function Write-Settings([string]$capture) {
    $script:Capture = $capture
    $d = $Data -replace '\\', '/'
    @"
{
  "proxy_listen": ["127.0.0.1:3128"],
  "mgmt_host": "127.0.0.1",
  "mgmt_port": 8000,
  "cert_dir": "$d/certs",
  "policies_dir": "$d/policies",
  "logs_dir": "$d/logs",
  "categories_dir": "$d/categories",
  "log_blocks": true,
  $capture
}
"@ | ForEach-Object { Write-Text $Settings $_ }
}

function Status([string]$path) {
    try { return (Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 "$Mgmt$path").Content } catch { return "" }
}

function Start-Filter([string]$statusPath) {
    $script:Starts++
    $log = Join-Path $Logs "webfilter-$($script:Starts)-$($script:Mode).log"
    $env:WEBFILTER_LOG = "info,webfilter_core::capture=debug,webfilter_core::proxy::transparent=trace,webfilter_core::dns=debug"
    $script:Proc = Start-Process -FilePath $Exe -ArgumentList @("run", "--settings", $Settings) -PassThru -NoNewWindow `
        -RedirectStandardOutput "$log.out" -RedirectStandardError $log
    for ($i = 0; $i -lt 150; $i++) {
        $st = Status $statusPath
        if ($st -match '"(active|running)":true') { return $true }
        if ($script:Proc.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    Bad "capture started" "$st $(Get-Content $log -Tail 5 -ErrorAction SilentlyContinue)"
    return $false
}

function Stop-Filter {
    if ($script:Proc -and -not $script:Proc.HasExited) { Stop-Process -Id $script:Proc.Id -Force; $script:Proc.WaitForExit(10000) | Out-Null }
    $script:Proc = $null
}

function Fetch([string]$url) {
    # curl.exe uses Schannel: the filter's CA is trusted through the machine store.
    # (as text: 5.1 wraps native stderr in error records)
    $out = & curl.exe -sS -m 20 --ssl-no-revoke $url 2>&1 | ForEach-Object { "$_" } | Out-String
    return $out
}

function Expect([string]$name, [string]$needle, [string]$url) {
    $o = Fetch $url
    if ($o.Contains($needle)) { Ok $name } else { Bad $name $o }
}

function Show-Dns([string]$label) {
    $d = Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } |
        ForEach-Object { "$($_.InterfaceAlias)/$($_.AddressFamily): $($_.ServerAddresses -join ',')" }
    Write-Host "  info  DNS servers ($label): $($d -join '; ')"
}

function Expect-Filtered([string]$statusPath) {
    Expect "http blocked" "Access Blocked" "http://example.org/"
    Expect "https blocked (MITM)" "Access Blocked" "https://example.org/"
    Expect "https allowed (MITM, own connections do not loop)" "Example Domain" "https://example.com/"
    Write-Host "  info  $(Status $statusPath)"
    $st = Status "/api/status"
    if ($st -match '"client_ip":"127\.0\.0\.1"') { Ok "client is this host in the block log" } else { Bad "client is this host in the block log" $st }
}

function Expect-Direct([string]$label) {
    $o = Fetch "https://example.org/"
    if ($o.Contains("Example Domain") -and -not $o.Contains("Access Blocked")) { Ok "$label`: traffic goes direct" } else { Bad "$label`: traffic goes direct" $o }
}

function Our-Routes { @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.RouteMetric -eq 5745 }) }

function Wfp-Filters {
    $f = Join-Path $Data "wfp.xml"
    & netsh wfp show filters file="$f" | Out-Null
    if (-not (Test-Path $f)) { return 0 }
    return ([regex]::Matches((Get-Content $f -Raw), "webfilter: ")).Count
}

function Check-Clean([string]$label) {
    $left = @()
    $r = Our-Routes
    if ($r.Count -gt 0) { $left += "routes: $($r.DestinationPrefix -join ' ')" }
    if (Get-NetAdapter -Name "webfilter-tun" -ErrorAction SilentlyContinue) { $left += "adapter webfilter-tun" }
    $w = Wfp-Filters
    if ($w -gt 0) { $left += "$w WFP filters" }
    if ($left.Count -eq 0) { Ok "$label`: nothing left" } else { Bad "$label`: nothing left" ($left -join "; ") }
}

function Disable-Live([string]$key, [string]$statusPath) {
    $body = "{`"$key`": {`"enabled`": false}}"
    try { Invoke-WebRequest -UseBasicParsing -Method Put -Body $body -ContentType "application/json" "$Mgmt/api/settings" | Out-Null }
    catch { Bad "disable $key live" $_.Exception.Message; return }
    for ($i = 0; $i -lt 50; $i++) {
        if ((Status $statusPath) -notmatch '"(active|running)":true') { Ok "disable $key live"; return }
        Start-Sleep -Milliseconds 200
    }
    Bad "disable $key live" (Status $statusPath)
}

# start, check, turn off live, start again, kill, CLI cleanup
function Lifecycle([string]$key, [string]$statusPath, [string]$cli) {
    Disable-Live $key $statusPath
    Check-Clean "turned off live"
    Expect-Direct "turned off live"
    Stop-Filter
    Write-Settings $script:Capture  # the live change was saved as disabled
    if (-not (Start-Filter $statusPath)) { return }
    Stop-Filter
    & $Exe $cli cleanup --settings $Settings | Out-Null
    Check-Clean "killed + $cli cleanup"
    Expect-Direct "killed"
}

function Mode-Tun {
    Write-Settings @'
"tun2socks": { "enabled": true, "device_name": "webfilter-tun", "auto_routes": true, "ipv6": true, "leak_guard": true,
               "bypass_cidrs": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "168.63.129.16/32"] }
'@
    if (-not (Start-Filter "/api/tun2socks/status")) { return }
    Show-Dns "TUN"
    $half = @(Our-Routes | Where-Object { $_.DestinationPrefix -in @("0.0.0.0/1", "128.0.0.0/1") })
    if ($half.Count -eq 2) { Ok "half-default routes into the TUN" } else { Bad "half-default routes into the TUN" ((Our-Routes | Out-String)) }
    if ((Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Where-Object { $_.RouteMetric -eq 5745 }).Count -eq 0) { Ok "default route untouched" } else { Bad "default route untouched" "" }
    $w = Wfp-Filters
    if ($w -gt 0) { Ok "WFP leak guard ($w filters)" } else { Bad "WFP leak guard" "no webfilter filters" }
    # Windows' DNS client takes a moment to use the adapter's server.
    $t0 = Get-Date; $res = $null
    for ($i = 0; $i -lt 30 -and -not $res; $i++) {
        $res = Resolve-DnsName example.org -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
        if (-not $res) { Clear-DnsClientCache; Start-Sleep -Milliseconds 500 }
    }
    if ($res) { Ok "DNS through the TUN ($([int]((Get-Date) - $t0).TotalMilliseconds) ms)" } else { Bad "DNS through the TUN" "no answer for example.org in 15 s" }
    Expect-Filtered "/api/tun2socks/status"
    Lifecycle "tun2socks" "/api/tun2socks/status" "tun"
}

# Why reflected packets go nowhere: WFP drop audit events (5152/5157) with the filter that dropped them.
function Show-WfpDrops([datetime]$since) {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 5152, 5157; StartTime = $since } -MaxEvents 400 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match "54\d\d\d|\b(80|443)\b" } | Select-Object -First 12)
    Write-Host "  info  $($ev.Count) WFP drop events since $since"
    $ids = @{}
    foreach ($e in $ev) {
        $x = [xml]$e.ToXml()
        $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        Write-Host "        $($e.Id) dir=$($d.Direction) $($d.SourceAddress):$($d.SourcePort) -> $($d.DestAddress):$($d.DestPort) if=$($d.InterfaceIndex) filter=$($d.FilterRTID) layer=$($d.LayerName) app=$($d.Application)"
        $ids[$d.FilterRTID] = 1
    }
    if ($ids.Count -gt 0) {
        $f = Join-Path $Data "wfp-all.xml"
        & netsh wfp show filters file="$f" | Out-Null
        if (Test-Path $f) {
            $xml = [xml](Get-Content $f -Raw)
            foreach ($item in $xml.SelectNodes("//filters/item")) {
                if ($ids.ContainsKey("$($item.filterId)")) { Write-Host "        filter $($item.filterId): $($item.displayData.name) / $($item.displayData.description) provider=$($item.providerKey) layer=$($item.layerKey)" }
            }
        }
    }
}

function Mode-Windivert {
    Write-Settings @'
"host_capture": { "enabled": true, "backend": "windivert", "intercept_ports": [80, 443], "drop_quic": true,
                  "bypass_cidrs": ["127.0.0.0/8", "::1/128", "168.63.129.16/32"] }
'@
    if (-not (Start-Filter "/api/host-capture/status")) { return }
    $w = Wfp-Filters
    if ($w -gt 0) { Ok "WFP QUIC drop ($w filters)" } else { Bad "WFP QUIC drop" "no webfilter filters" }
    $sys = Join-Path (Split-Path $Exe) "WinDivert64.sys"
    if (Test-Path $sys) { Ok "driver written next to the exe" } else { Bad "driver written next to the exe" $sys }
    & auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:enable /failure:enable | Out-Null
    & auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable | Out-Null
    $since = Get-Date
    $before = $script:Fail
    Expect-Filtered "/api/host-capture/status"
    Show-WfpDrops $since
    if ($script:Fail -gt $before) {
        # probe only: does the firewall eat the reflected SYNs?
        Set-NetFirewallProfile -All -Enabled False
        $o = Fetch "http://example.org/"
        Write-Host "  info  firewall off: $(if ($o.Contains('Access Blocked')) { 'filtered' } else { $o.Trim() })"
        Set-NetFirewallProfile -All -Enabled True
        Write-Host "  info  excluded TCP ports: $((& netsh int ipv4 show excludedportrange protocol=tcp | Select-String '^\s*\d') -join '; ')"
        Get-NetIPInterface -AddressFamily IPv4 | ForEach-Object { Write-Host "  info  if $($_.ifIndex) $($_.InterfaceAlias): forwarding=$($_.Forwarding) weakhost=$($_.WeakHostReceive)/$($_.WeakHostSend)" }
    }
    Get-NetFirewallProfile | ForEach-Object { Write-Host "  info  firewall $($_.Name): $($_.Enabled) in=$($_.DefaultInboundAction)" }
    $st = Status "/api/host-capture/status"
    if ($st -match '"reflected":[1-9]') { Ok "counters" } else { Bad "counters" $st }
    Lifecycle "host_capture" "/api/host-capture/status" "host-capture"
}

# The CA must exist before it can be trusted: a first run creates it.
Write-Settings '"tun2socks": { "enabled": false }'
$script:Mode = "init"
$init = Start-Process -FilePath $Exe -ArgumentList @("run", "--settings", $Settings) -PassThru -NoNewWindow
for ($i = 0; $i -lt 100 -and -not (Test-Path "$Data\certs\ca.crt"); $i++) { Start-Sleep -Milliseconds 200 }
Stop-Process -Id $init.Id -Force
$ca = Import-Certificate -FilePath "$Data\certs\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root

Show-Dns "before"
try {
    foreach ($m in $Modes) {
        $script:Mode = $m
        Write-Host "== $m"
        try {
            switch ($m) {
                "tun" { Mode-Tun }
                "windivert" { Mode-Windivert }
                default { Bad "mode $m" "unknown mode" }
            }
        } finally {
            Stop-Filter
            foreach ($c in "tun", "host-capture") { & $Exe $c cleanup --settings $Settings 2>$null | Out-Null }
        }
    }
} finally {
    Remove-Item -Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)" -ErrorAction SilentlyContinue
}

if ($script:Fail -gt 0) { Write-Host "$($script:Fail) check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "all checks passed"
