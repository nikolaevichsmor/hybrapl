# hybrapl

Windows 11 `#![no_std]` Rust WDM driver (`hybrapl.sys`) and CLI (`hybrapl.exe`) for Intel Dual-RAPL synchronization and Ring-0 P/E-core process steering.

## What it solves

1. **MSR 0x610 vs MMIO MCHBAR+0x59A0 power clamps.**
   Intel's PCU enforces `min(MSR 0x610, MMIO MCHBAR+0x59A0)` for package `PL1`/`PL2`. On many laptops, `Intel DTT` (`ipf_cpu.sys`) or the OEM Embedded Controller clamps the MMIO copy (e.g. down to `11 W`, or an inverted `PL2 < PL1` state after AC/DC changes or sleep) while `MSR 0x610` still reads `55 W`. Tools that only write `MSR 0x610` cannot clear that clamp, and `WinRing0`-based tools are blocked by HVCI and the Vulnerable Driver Blocklist.

   `hybrapl.sys` finds `MCHBAR` through `ACPI MCFG` (`00:00.0 + 0x48`) with a validated Intel client `MCHBAR` fallback, maps only the 4 KiB PCU page (`MCHBAR + 0x5000`) via `MmMapIoSpaceEx(PAGE_READWRITE | PAGE_NOCACHE)`, and checks `MMIO +0x5938` against `MSR 0x606` before touching `0x59A0`. All MSR accesses run inside non-leaf kernel SEH frames (`seh_msr.c` built with `/Od` so `#GP` unwinds under VBS preserve caller registers), limits stay within `MSR_PKG_POWER_INFO (0x614)` bounds without setting hardware lock bits, and a finite 7-stage `KTIMER` (`+0.6 s` .. `+90 s`, then `0%` idle polling) re-checks `MMIO +0x59A0` after boot, OEM power daemon startup (`ipfsvc.exe`, `litssvc.exe`, `esif_uf.exe`), AC/DC switches, and sleep/Modern Standby wake.

2. **Process steering at creation time without user-mode polling.**
   Short-lived updaters, helpers, and Chromium/Electron crash handlers often start on P-cores before user-space pollers (`250-1000 ms` intervals) notice them. `hybrapl.sys` registers `PsSetCreateProcessNotifyRoutineEx`, parses NT image paths at `PASSIVE_LEVEL` on the stack, matches rules and inherited parent PIDs with zero heap allocations, and dispatches a bounded `PIO_WORKITEM` (`<= 64` in flight) to apply `ProcessPowerThrottlingState` (`EcoQoS`) and `CPUID.1Ah` E-core affinity masks.

Power source changes (`GUID_ACDC_POWER_SOURCE`), Modern Standby wake (`GUID_CONSOLE_DISPLAY_STATE`), and S3/S4 resume (`\Callback\PowerState`) are handled in Ring 0. When persisted with `hybrapl apply --persist`, `DriverEntry` loads the saved profile directly from `HKLM\SYSTEM\CurrentControlSet\Services\hybrapl\Parameters`, so no background daemon is needed.

## Security and test-signing caveats

- `\Device\HybRapl` uses `WdmlibIoCreateDeviceSecure` with `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` (`SYSTEM` and `Administrators` only).
- The IOCTL ABI does not expose raw `rdmsr`/`wrmsr` or arbitrary physical memory access. Limits are clamped in `#![forbid(unsafe_code)]` `hybrapl-core` (`5.0 W .. SKU_MAX`), and lock bits (`bit 31`, `bit 63`) are never set.
- `hybrapl.sys` links with `/INTEGRITYCHECK`, has no `RWX` sections, allocates from `POOL_FLAG_NON_PAGED`, and emits zero SSE/XMM instructions (checked by `scripts/validate_pe.ps1`), so it runs with Windows 11 HVCI enabled.
- Without a commercial EV certificate cross-signed via Microsoft Partner Center Attestation, loading a locally built `.sys` requires disabling UEFI Secure Boot and running `bcdedit /set testsigning on`.
  - If BitLocker is enabled on `C:`, run `Suspend-BitLocker -MountPoint "C:" -RebootCount 2` and keep your 48-digit recovery key handy before changing Secure Boot or `testsigning`.
  - Kernel anti-cheats (Riot Vanguard, FACEIT, and some EAC/BattlEye games) will refuse to run while Test Mode is active.

## Hardware support

| Platform | Dual-RAPL (`MSR 0x610` / `MMIO +0x59A0`) | Process steerer |
| :--- | :--- | :--- |
| Intel 12th-14th Gen, Bartlett, Core Ultra 100/200/300, Nova Lake | `MSR + MMIO` (`MCHBAR` via `ACPI MCFG`, verified with `+0x5938`) | `CPUID.1Ah` E/LP-E affinity + `EcoQoS` |
| Intel 6th-11th Gen client (Skylake through Tiger/Rocket Lake) | `MSR + MMIO` | `EcoQoS` only |
| Intel 2nd-5th Gen client and Goldmont/Tremont Atom | `MSR 0x610` only | `EcoQoS` only |
| Intel Xeon, pre-Sandy Bridge, AMD / non-Intel x64 | Disabled (`Steerer-only`, no MSR/MMIO access) | `EcoQoS` only |
| Hyper-V / VM guest | `SimBackend` fallback | Native `PsSetCreateProcessNotifyRoutineEx` |

Under Windows 11 HVCI, `CPUID(1).ECX[31]` is set on bare metal too. `hybrapl.sys` inspects Hyper-V leaf `0x4000_0003` (`EBX[0]`, `CreatePartitions`) so the physical host root partition uses real registers while guest VMs stay on `SimBackend`.

## Repository layout

- `crates/abi`: `#![no_std]`, `#![forbid(unsafe_code)]` `#[repr(C)]` IOCTL structs with compile-time size checks.
- `crates/core`: `#![no_std]`, `#![forbid(unsafe_code)]` integer-only RAPL codec, Auto-TDP calculator, Intel model table, `ACPI MCFG` parser, and UTF-16 FNV-1a path/tree matcher.
- `crates/driver`: `#![no_std]` WDM kernel driver (`hybrapl.sys`, built with `windows-drivers-rs`).
- `crates/cli`: Win32 CLI (`hybrapl.exe`), `hybrapl.toml` loader, running-process steerer, and A/B benchmark.
- `scripts/`: `validate_pe.ps1`, `package_driver.ps1` (INF/CAT generation + local SHA-256 test signing), `install_driver.ps1`, `uninstall_driver.ps1`, and `run_after_benchmark.ps1`.

## Building

User-space crates and unit tests only need standard Rust (`stable-x86_64-pc-windows-msvc`). Building `hybrapl.sys` also needs:

- Visual Studio 2022 Build Tools (`MSVC v143 x64`)
- Windows SDK and WDK (`10.0.26100+`)
- LLVM (`libclang.dll` via `LIBCLANG_PATH` for `wdk-sys`)

```powershell
# Unit tests
cargo test

# CLI binary
cargo build --release -p hybrapl-cli

# Kernel driver + PE/HVCI validation + test-signed package
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
cargo build --release -p hybrapl-driver
powershell -ExecutionPolicy Bypass -File scripts\package_driver.ps1
```

## Usage

```powershell
# Load test-signed package (use -AutoStart to start on boot)
powershell -ExecutionPolicy Bypass -File scripts\install_driver.ps1 -AutoStart

# Generate hybrapl.toml if missing, scale AC/DC limits from SKU TDP,
# steer running + future background processes, and persist to Services\hybrapl\Parameters
.\target\release\hybrapl.exe apply --persist

# Check MSR vs MMIO registers, repaired EC clamps, and steerer counters
.\target\release\hybrapl.exe status

# Unload driver and restore boot MSR 0x610 + MMIO 0x59A0 values
powershell -ExecutionPolicy Bypass -File scripts\uninstall_driver.ps1
```

## Measurements (`Core i5-1245U`, Windows 11 Build 26100, HVCI enabled)

Tested on a ThinkPad X1 Carbon Gen 10 (`Core i5-1245U`, `2P/4T` mask `0x000F` + `8E` mask `0x0FF0`, `MCHBAR = 0xFEDC0000`, `SKU TDP = 15.0 W`).

Sample output from `hybrapl status` on bare metal (DC battery):

```text
hybrapl.sys ABI v2 [HARDWARE (Bare-Metal Ring 0)]
CPU Family/Model : 0x069A (Gen code 12) | Power Source: DC (Battery)
Capabilities     : Intel=true | MSR_RAPL=true | MMIO_59A0=true | Hybrid_PE=true
MCHBAR Base      : 0x0000FEDC0000 (PCU RAPL @ +0x59A0, PerfStatus @ +0x58F0)
Core Masks       : P-Cores = 0x0000000F | E-Cores = 0x00000FF0
MSR 0x610        : PL1 =  15.00 W | PL2 =  25.00 W | Tau = 28.00 s | Locked = false
MMIO +0x59A0     : PL1 =  15.00 W | PL2 =  25.00 W | Tau = 28.00 s | Locked = false
EFFECTIVE LIMIT  : PL1 =  15.00 W | PL2 =  25.00 W  [min(MSR, MMIO)]
Throttle & Therm : RAPL Throttle = 0 ms | IA32_THERM_STATUS = 0x88302A82 | EC Clamps Repaired = 34
Process Steerer  : Active Rules = 31 | Auto-BG = true | Inspected = 2740 | Steered = 31 | Dropped = 0
Boot Registry    : Power Loaded = true | Rules Loaded = true
```

On initial load (`66 C`, `IA32_THERM_STATUS = 0x88222A82`), `hybrapl status` reported:
- `MSR 0x610`: `PL1 = 55.00 W | PL2 = 55.00 W | Locked = false`
- `MMIO +0x59A0`: `PL1 = 11.00 W | PL2 = 11.00 W | Locked = false` (effective package limit stuck at `11.00 W`; an AC transition later produced an inverted `PL1 = 31.12 W / PL2 = 11.00 W` state)

### AC power (lifting stuck 11 W MMIO clamp to 28/45 W + E-core quarantine)

| Metric (8s soak + 24-worker spawn storm) | Clamped (`55W MSR / 11W MMIO`) | `hybrapl.sys` (`28/45W` + Quarantine) | Delta |
| :--- | ---: | ---: | ---: |
| Foreground P-core `LP 0` throughput | `175.91 MOps/s` | `282.80 MOps/s` | `+60.76%` |
| Foreground frame `p50` latency | `187.4 us` | `109.2 us` | `-41.73%` |
| Foreground frame `p99` tail latency | `233.8 us` | `142.5 us` | `-39.05%` |
| BG workers started on P-cores (`LP 0..3`) | `14 / 24` | `0 / 24` | `-14` |
| BG worker P-core CPU time share | `35.05%` | `0.00%` | `-35.05 pp` |
| BG workers quarantined (`E-cores` + `EcoQoS`) | `0 / 24` | `24 / 24` | `+24` (`0` dropped) |
| Sustained all-core throughput | `1781.15 MOps/s` | `2491.64 MOps/s` | `+39.89%` |

The `+40-60%` throughput jump comes from lifting the stuck `11 W` MMIO clamp back to `28/45 W`; when firmware is not stuck on AC, throughput stays at normal thermal headroom while P-core background time remains `0.00%`.

### DC battery (15/25 W profile + E-core quarantine)

| Metric (10s soak + 24-worker spawn storm) | Stock DC | `hybrapl.sys` DC (`15/25W`) | Delta |
| :--- | ---: | ---: | ---: |
| Foreground P-core `LP 0` throughput | `167.15 MOps/s` | `169.96 MOps/s` | `+1.68%` |
| Foreground frame `p99` tail latency | `277.4 us` | `272.8 us` | `-1.66%` |
| BG workers started on P-cores (`LP 0..3`) | `19 / 24` (`79.2%`) | `0 / 24` (`0.0%`) | `-19` |
| BG worker P-core CPU time share | `30.44%` | `0.00%` | `-30.44 pp` |
| BG workers quarantined (`E-cores` + `EcoQoS`) | `0 / 24` | `24 / 24` | `+24` (`0` dropped) |
| Whole-laptop battery discharge rate | `19.43 W` | `15.45 W` | `-20.46%` |
| System compute per watt (`MOps/W`) | `83.13 MOps/W` | `86.52 MOps/W` | `+4.08%` |

During the DC soak with `hybrapl.sys`, battery charge crossed `30% -> 29%`, engaging Windows 11 Energy Saver HWP capping alongside the `15 W` RAPL cap (`1615.04 -> 1336.98 MOps/s` at `-20.46%` system draw).

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
