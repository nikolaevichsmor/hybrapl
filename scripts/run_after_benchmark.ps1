<#
.SYNOPSIS
    Loads hybrapl.sys (requires testsigning environment or VM), configures Dual-RAPL + E-core quarantine,
    runs the AFTER benchmark, and prints the side-by-side BEFORE vs AFTER delta table.
#>
param(
    [string]$BaselineJson = (Join-Path $PSScriptRoot '..\baseline_before.json'),
    [string]$AcWatts = '28/45',
    [string]$DcWatts = '15/25',
    [int]$SoakSecs = 10
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$cli = Join-Path $root 'target\release\hybrapl.exe'

& (Join-Path $PSScriptRoot 'install_driver.ps1')

Write-Output "`n=== 1. INITIAL RING-0 HARDWARE STATUS ==="
& $cli status

Write-Output "`n=== 2. CONFIGURING RING-0 E-CORE QUARANTINE & DUAL-RAPL ==="
& $cli rule clear
& $cli rule add hybrapl-bg-worker.exe Discord.exe OneDrive.exe boincmgr.exe --ecoqos --always-ecores --inherit
& $cli power --ac $AcWatts --dc $DcWatts --tau 28

Write-Output "`n=== 3. RUNNING AFTER BENCHMARK & A/B COMPARISON ==="
$afterJson = Join-Path $root 'after_hybrapl.json'
if (Test-Path $BaselineJson) {
    & $cli bench --label hybrapl_after --soak-secs $SoakSecs --out $afterJson --compare $BaselineJson
} else {
    & $cli bench --label hybrapl_after --soak-secs $SoakSecs --out $afterJson
}

Write-Output "`n=== 4. POST-BENCHMARK RING-0 TELEMETRY ==="
& $cli status
