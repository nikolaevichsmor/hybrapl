<#
.SYNOPSIS
    Installs the local test certificate (if testsigning is enabled) and loads hybrapl.sys as an on-demand WDM kernel service.
#>
param(
    [string]$PackageDir = (Join-Path $PSScriptRoot '..\target\release\package'),
    [switch]$AutoStart
)

$ErrorActionPreference = 'Stop'
$pkg = (Resolve-Path $PackageDir).Path
$sysPath = Join-Path $pkg 'hybrapl.sys'
$cerPath = Join-Path $pkg 'hybrapl_test.cer'

if (-not (Test-Path $sysPath)) {
    throw "hybrapl.sys not found at $sysPath. Run 'scripts\package_driver.ps1' first."
}

$sb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled
$bcd = (bcdedit /enum '{current}') -join "`n"
if ($sb -eq 1 -or $bcd -notmatch 'testsigning\s+Yes') {
    Write-Warning "Windows Test Signing is NOT active (SecureBoot=$sb)."
    Write-Warning "To load a self-signed kernel driver on bare metal:"
    Write-Warning "  1. Back up BitLocker recovery key: manage-bde -protectors -get C:"
    Write-Warning "  2. Temporarily disable Secure Boot in UEFI/BIOS settings."
    Write-Warning "  3. Run as Admin: bcdedit /set testsigning on   (then reboot)."
    throw "Blocked by Windows Driver Signature Enforcement (DSE). Run inside a test-signing VM or enable testsigning first."
}

if (Test-Path $cerPath) {
    Write-Output "Importing test certificate into LocalMachine\Root and TrustedPublisher..."
    Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
}

$startMode = if ($AutoStart) { 'auto' } else { 'demand' }
$existing = Get-Service -Name 'hybrapl' -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -eq 'Running') {
        sc.exe stop hybrapl | Out-Null
        Start-Sleep -Milliseconds 500
    }
    Write-Output "Updating existing kernel service 'hybrapl' ($sysPath, start=$startMode; preserving Parameters)..."
    sc.exe config hybrapl type= kernel start= $startMode error= normal binPath= "$sysPath" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config failed with exit code $LASTEXITCODE" }
} else {
    Write-Output "Creating kernel service 'hybrapl' ($sysPath, start=$startMode)..."
    sc.exe create hybrapl type= kernel start= $startMode error= normal binPath= "$sysPath" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed with exit code $LASTEXITCODE" }
}

sc.exe start hybrapl | Out-Host
if ($LASTEXITCODE -ne 0) { throw "sc.exe start failed with exit code $LASTEXITCODE" }

Write-Output "hybrapl.sys is RUNNING."
