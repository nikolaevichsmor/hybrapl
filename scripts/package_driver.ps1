<#
.SYNOPSIS
    Packages, validates (PE/HVCI gate), and test-signs hybrapl.sys into target\release\package.
.DESCRIPTION
    1. Copies target\release\hybrapl_drv.dll to hybrapl.sys and target\release\package\hybrapl.sys
    2. Runs scripts\validate_pe.ps1 (FORCE_INTEGRITY, zero RWX sections, kernel imports, zero XMM)
    3. Stamps crates\driver\hybrapl.inx -> hybrapl.inf for amd64
    4. Creates or reuses a local self-signed Code Signing certificate (hybrapl_test.cer)
    5. Generates hybrapl.cat (via WDK inf2cat.exe) and SHA-256 test-signs hybrapl.sys and hybrapl.cat
#>
param(
    [string]$ReleaseDir = (Join-Path $PSScriptRoot '..\target\release'),
    [string]$PackageDir = (Join-Path $PSScriptRoot '..\target\release\package'),
    [string]$CertSubject = 'CN=hybrapl Local Test Signing'
)

$ErrorActionPreference = 'Stop'

$rel = (Resolve-Path $ReleaseDir).Path
$drvDll = Join-Path $rel 'hybrapl_drv.dll'
if (-not (Test-Path $drvDll)) {
    throw "Built driver not found at $drvDll. Run 'cargo build --release -p hybrapl-driver' first."
}

$rootSys = Join-Path $rel 'hybrapl.sys'
Copy-Item $drvDll $rootSys -Force

& (Join-Path $PSScriptRoot 'validate_pe.ps1') -DriverPath $rootSys

New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
$pkg = (Resolve-Path $PackageDir).Path
$pkgSys = Join-Path $pkg 'hybrapl.sys'
Copy-Item $rootSys $pkgSys -Force

$inxPath = Join-Path $PSScriptRoot '..\crates\driver\hybrapl.inx'
$infPath = Join-Path $pkg 'hybrapl.inf'
if (Test-Path $inxPath) {
    $inxContent = Get-Content $inxPath -Raw
    $infContent = $inxContent -replace '\$ARCH\$', 'amd64'
    Set-Content -Path $infPath -Value $infContent -Encoding ASCII -NoNewline
}

function Find-WdkTool([string]$ToolName) {
    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kitsBin = 'C:\Program Files (x86)\Windows Kits\10\bin'
    if (Test-Path $kitsBin) {
        $hit = Get-ChildItem $kitsBin -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^10\.' } |
            Sort-Object Name -Descending |
            ForEach-Object {
                foreach ($arch in @('x64', 'x86')) {
                    $p = Join-Path $_.FullName "$arch\$ToolName"
                    if (Test-Path $p) { $p }
                }
            } | Select-Object -First 1
        if ($hit) { return $hit }
        foreach ($arch in @('x64', 'x86')) {
            $flat = Join-Path $kitsBin "$arch\$ToolName"
            if (Test-Path $flat) { return $flat }
        }
    }
    return $null
}

$signtool = Find-WdkTool 'signtool.exe'
if (-not $signtool) {
    throw "signtool.exe not found in PATH or Windows Kits 10 bin. Install the Windows SDK/WDK."
}

$cert = Get-ChildItem 'Cert:\CurrentUser\My' -CodeSigningCert -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -eq $CertSubject -and $_.NotAfter -gt (Get-Date) } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

if (-not $cert) {
    Write-Output "Creating local self-signed test certificate ($CertSubject)..."
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $CertSubject `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -HashAlgorithm SHA256 `
        -KeyLength 2048 `
        -NotAfter (Get-Date).AddYears(5)
}

$cerPath = Join-Path $pkg 'hybrapl_test.cer'
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null

$inf2cat = Find-WdkTool 'inf2cat.exe'
$catPath = Join-Path $pkg 'hybrapl.cat'
if ($inf2cat -and (Test-Path $infPath)) {
    Write-Output "Generating catalog via inf2cat..."
    & $inf2cat "/driver:$pkg" '/os:10_VB_X64' | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "inf2cat returned exit code $LASTEXITCODE; continuing with signed .sys."
    }
}

Write-Output "Signing hybrapl.sys (SHA-256) with thumbprint $($cert.Thumbprint)..."
& $signtool sign /v /s My /sha1 $cert.Thumbprint /fd SHA256 $pkgSys | Out-Host
if ($LASTEXITCODE -ne 0) { throw "signtool failed on $pkgSys" }

if (Test-Path $catPath) {
    Write-Output "Signing hybrapl.cat (SHA-256)..."
    & $signtool sign /v /s My /sha1 $cert.Thumbprint /fd SHA256 $catPath | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "signtool failed on $catPath" }
}

Write-Output "PASS: Driver package ready at $pkg"
