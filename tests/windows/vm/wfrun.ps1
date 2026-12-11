# On the payload CD (tests/windows/vm.sh): copy the payload to C:\wf (the
# exe directory must be writable: WinDivert64.sys is written next to it),
# run run.ps1, stream every line to the serial port, then the logs, then
# WFTEST-EXIT <code>, and power off.
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$port = New-Object IO.Ports.SerialPort COM1, 115200
$port.Open()
function Say([string]$m) { $port.WriteLine($m) }
$code = 1
try {
    Say "WFTEST start $(Get-Date -Format o) $((Get-CimInstance Win32_OperatingSystem).Caption) build $([Environment]::OSVersion.Version)"
    New-Item -ItemType Directory -Force C:\wf, C:\wf\logs | Out-Null
    Copy-Item "$PSScriptRoot\*" C:\wf -Recurse -Force
    Get-ChildItem C:\wf | ForEach-Object { Say "payload $($_.Name) $($_.Length)" }
    # Wait for DHCP and DNS (QEMU user networking).
    for ($i = 0; $i -lt 60; $i++) {
        if (Resolve-DnsName example.com -ErrorAction SilentlyContinue) { break }
        Start-Sleep 2
    }
    Get-NetIPConfiguration | Out-String -Stream | Where-Object { $_.Trim() } | ForEach-Object { Say "net $_" }
    $env:WF_LOGS = "C:\wf\logs"
    & powershell -NoProfile -ExecutionPolicy Bypass -File C:\wf\run.ps1 -Exe C:\wf\webfilter.exe 2>&1 |
        ForEach-Object { Say "$_" }
    $code = $LASTEXITCODE
    foreach ($f in Get-ChildItem C:\wf\logs -File) {
        Say "===== log $($f.Name)"
        Get-Content $f.FullName -Tail 200 | ForEach-Object { Say "  $_" }
    }
} catch {
    Say "WFTEST error $_"
} finally {
    Say "WFTEST-EXIT $code"
    $port.Close()
    shutdown /s /t 0 /f
}
