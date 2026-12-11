# First logon of the freshly installed test image (from the answer CD):
# make every later boot run the test payload, keep Windows Update and
# Defender scans out of the way, and shut down. tests/windows/vm.sh keeps
# the result as the base image.
$ErrorActionPreference = "Continue"
function Say([string]$m) {
    try { $p = New-Object IO.Ports.SerialPort COM1, 115200; $p.Open(); $p.WriteLine("WFPROV $m"); $p.Close() } catch {}
}
Say "start"
# The test changes routing and drivers on purpose; nothing else should.
Stop-Service wuauserv -Force; Set-Service wuauserv -StartupType Disabled
Add-MpPreference -ExclusionPath "C:\wf" -ErrorAction SilentlyContinue
# Every boot: run wfrun.ps1 from the payload CD, if one is attached.
Copy-Item "$PSScriptRoot\wfboot.ps1" C:\wfboot.ps1 -Force
schtasks /create /tn wfrun /sc onstart /ru SYSTEM /rl HIGHEST /f `
    /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\wfboot.ps1" | Out-Null
Say "done"
shutdown /s /t 5 /f
