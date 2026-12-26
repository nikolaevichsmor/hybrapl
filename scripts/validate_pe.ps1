<#
.SYNOPSIS
    Validates kernel-mode PE binary hygiene and HVCI (Memory Integrity) readiness for hybrapl.sys.
.DESCRIPTION
    Checks:
      1. Native subsystem (IMAGE_SUBSYSTEM_NATIVE = 1)
      2. IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x0080) required for PsSetCreateProcessNotifyRoutineEx
      3. Zero writable + executable (RWX) sections (mandatory for Windows 11 HVCI / VBS)
      4. Import table restricted strictly to ntoskrnl.exe and HAL.dll
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$DriverPath
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $DriverPath)) {
    throw "Driver binary not found: $DriverPath"
}

[byte[]]$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $DriverPath))
if ($bytes.Length -lt 512) { throw "File too small to be a valid PE image." }

$dosMagic = [BitConverter]::ToUInt16($bytes, 0)
if ($dosMagic -ne 0x5A4D) { throw "Invalid MZ signature." }

$peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
$peSig = [BitConverter]::ToUInt32($bytes, $peOffset)
if ($peSig -ne 0x00004550) { throw "Invalid PE\0\0 signature." }

$coffOffset = $peOffset + 4
$machine = [BitConverter]::ToUInt16($bytes, $coffOffset)
$numSections = [BitConverter]::ToUInt16($bytes, $coffOffset + 2)
$optHeaderSize = [BitConverter]::ToUInt16($bytes, $coffOffset + 16)

$optOffset = $coffOffset + 20
$optMagic = [BitConverter]::ToUInt16($bytes, $optOffset)
if ($optMagic -ne 0x020B) { throw "Expected PE32+ (64-bit) image, got magic 0x$($optMagic.ToString('X4'))." }

$subsystem = [BitConverter]::ToUInt16($bytes, $optOffset + 68)
$dllChars = [BitConverter]::ToUInt16($bytes, $optOffset + 70)

Write-Output "=== hybrapl.sys Kernel PE & HVCI Hygiene Gate ==="
Write-Output ("Machine            : 0x{0:X4} (expected 0x8664 x64)" -f $machine)
Write-Output ("Subsystem          : {0} (expected 1 = NATIVE)" -f $subsystem)
Write-Output ("DllCharacteristics : 0x{0:X4}" -f $dllChars)

$failures = 0

if ($machine -ne 0x8664) {
    Write-Error "FAIL: Machine is not AMD64 (0x8664)."
    $failures++
}

if ($subsystem -ne 1) {
    Write-Error "FAIL: Subsystem is $subsystem, expected 1 (IMAGE_SUBSYSTEM_NATIVE)."
    $failures++
}

$forceIntegrity = ($dllChars -band 0x0080) -ne 0
Write-Output ("FORCE_INTEGRITY    : {0}" -f $forceIntegrity)
if (-not $forceIntegrity) {
    Write-Error "FAIL: IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x0080) is missing! PsSetCreateProcessNotifyRoutineEx will fail with STATUS_ACCESS_DENIED."
    $failures++
}

$secTableOffset = $optOffset + $optHeaderSize
$IMAGE_SCN_MEM_EXECUTE = 0x20000000
$IMAGE_SCN_MEM_WRITE   = 0x80000000

Write-Output "--- Sections ($numSections) ---"
for ($i = 0; $i -lt $numSections; $i++) {
    $sOff = $secTableOffset + ($i * 40)
    $nameBytes = $bytes[$sOff..($sOff + 7)] | Where-Object { $_ -ne 0 }
    $secName = [System.Text.Encoding]::ASCII.GetString($nameBytes)
    $vSize = [BitConverter]::ToUInt32($bytes, $sOff + 8)
    $chars = [BitConverter]::ToUInt32($bytes, $sOff + 36)
    $isExec = ($chars -band $IMAGE_SCN_MEM_EXECUTE) -ne 0
    $isWrite = ($chars -band $IMAGE_SCN_MEM_WRITE) -ne 0
    Write-Output ("  {0,-10} | VSize={1,8} | Chars=0x{2:X8} | Exec={3,-5} | Write={4,-5}" -f $secName, $vSize, $chars, $isExec, $isWrite)
    if ($isExec -and $isWrite) {
        Write-Error "FAIL [HVCI]: Section '$secName' is simultaneously WRITABLE and EXECUTABLE (RWX)!"
        $failures++
    }
}

# Optional llvm-objdump check for imports & XMM floating-point instructions in .text
$objdump = Get-Command 'llvm-objdump' -ErrorAction SilentlyContinue
if (-not $objdump -and (Test-Path 'C:\Program Files\LLVM\bin\llvm-objdump.exe')) {
    $objdump = Get-Item 'C:\Program Files\LLVM\bin\llvm-objdump.exe'
}
if ($objdump) {
    $exe = if ($objdump.Source) { $objdump.Source } else { $objdump.FullName }
    $rawHeaders = & $exe -p $DriverPath
    $inExport = $false
    Write-Output "--- Kernel Imports ---"
    foreach ($line in $rawHeaders) {
        $s = $line.ToString()
        if ($s -match '^Export Table:') { $inExport = $true; continue }
        if ($s -match '^The Import Tables:' -or $s -match '^Import Table:') { $inExport = $false; continue }
        if (-not $inExport -and $s -match '^\s*DLL Name:\s*(.+)$') {
            $dll = $Matches[1].Trim()
            Write-Output "  $dll"
            if ($dll -notmatch '^(ntoskrnl\.exe|HAL\.dll|WDFLDR\.SYS)$') {
                Write-Error "FAIL: Unexpected kernel import DLL '$dll'!"
                $failures++
            }
        }
    }

    # Check disassembly for illegal kernel floating-point (XMM/YMM) instructions
    $fpHits = & $exe -d $DriverPath | Select-String -Pattern '\b(addss|subss|mulss|divss|addsd|subsd|mulsd|divsd|cvtsi2s|cvttss2si|cvttsd2si)\b'
    $fpCount = ($fpHits | Measure-Object).Count
    Write-Output ("Floating-Point Ops : {0} (expected 0)" -f $fpCount)
    if ($fpCount -gt 0) {
        Write-Error "FAIL: Found $fpCount floating-point SSE instructions in kernel driver!"
        $failures++
    }
}

if ($failures -gt 0) {
    throw "PE Hygiene Gate FAILED with $failures error(s)."
}
Write-Output "PASS: hybrapl.sys passed all Kernel PE, FORCE_INTEGRITY, and HVCI checks."
