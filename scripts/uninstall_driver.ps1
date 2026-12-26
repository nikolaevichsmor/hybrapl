<#
.SYNOPSIS
    Cleanly stops and removes the hybrapl.sys kernel service (triggering DriverUnload to restore factory MSR 0x610 + MMIO 0x59A0).
#>
$ErrorActionPreference = 'Continue'
$svc = Get-Service -Name 'hybrapl' -ErrorAction SilentlyContinue
if (-not $svc) {
    Write-Output "Service 'hybrapl' is not installed."
    exit 0
}
if ($svc.Status -eq 'Running') {
    Write-Output "Stopping hybrapl.sys (restoring boot RAPL registers and draining callbacks)..."
    sc.exe stop hybrapl | Out-Host
    Start-Sleep -Milliseconds 500
}
Write-Output "Deleting kernel service 'hybrapl'..."
sc.exe delete hybrapl | Out-Host
Write-Output "hybrapl.sys cleanly unloaded and removed."
