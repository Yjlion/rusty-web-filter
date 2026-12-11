# Scheduled at every boot (SYSTEM) by provision.ps1: run the test payload
# from whichever CD drive holds wfrun.ps1.
foreach ($d in Get-PSDrive -PSProvider FileSystem) {
    $f = Join-Path $d.Root "wfrun.ps1"
    if (Test-Path $f) { & powershell -NoProfile -ExecutionPolicy Bypass -File $f; break }
}
