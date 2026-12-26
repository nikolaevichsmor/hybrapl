# hybrapl

`hybrapl` (`hybrapl.sys` + `hybrapl.exe`) is a `#![no_std]` Rust WDM kernel driver for Windows 11 on Intel client processors (6th Gen Skylake through 12th–14th Gen Alder/Raptor Lake and Core Ultra Series 1/2).

It addresses two firmware and scheduler behaviors on Intel laptops:

1. **Dual-RAPL `MSR 0x610` vs `MMIO MCHBAR + 0x59A0` desynchronization.**
   Intel's Power Control Unit enforces `min(MSR 0x610, MMIO MCHBAR + 0x59A0)` for package `PL1`/`PL2`. On many laptops, `Intel DTT` (`ipf_cpu.sys`) and the OEM Embedded Controller clamp the `MMIO +0x59A0` copy (for example to `11 W`, or an inverted `PL2 < PL1` state after sleep or AC/DC transitions) while `MSR 0x610` still reports `55 W`. Tools that write only `MSR 0x610` cannot lift that clamp, and legacy `WinRing0`-based tools are blocked by Windows 11 HVCI / Vulnerable Driver Blocklist. `hybrapl.sys` locates `MCHBAR` via `ACPI MCFG` (`00:00.0 + 0x48`), maps only the 4 KiB PCU page (`MCHBAR + 0x5000`) with `MmMapIoSpaceEx(PAGE_READWRITE | PAGE_NOCACHE)`, synchronizes both registers within silicon `MSR_PKG_POWER_INFO (0x614)` bounds without setting hardware lock bits, and re-verifies `MMIO +0x59A0` via a two-stage one-shot `KTIMER` (`+600 ms` and `+2000 ms`) after power transitions.

2. **Birth-time P/E-core steering without user-mode polling.**
   Short-lived console helpers, updaters, and Electron/Chromium crash handlers start on Performance (P) cores on battery before `250–1000 ms` user-space pollers see them, waking P-cores and raising ring voltage. `hybrapl.sys` subscribes to `PsSetCreateProcessNotifyRoutineEx`, matches NT image paths and parent PIDs in `O(1)` without heap allocation, and queues a bounded `PIO_WORKITEM` (`<= 64` in flight) to apply `ProcessPowerThrottlingState` (`EcoQoS`) and `CPUID.1Ah`-discovered Efficiency (E) core affinity masks.

Both paths hook `PoRegisterPowerSettingCallback(GUID_ACDC_POWER_SOURCE)` in Ring 0 and optionally load persisted configuration directly in `DriverEntry` from `HKLM\SYSTEM\CurrentControlSet\Services\hybrapl\Parameters`, requiring no background user-space daemon (`0.00%` idle polling).

## Security & Test-Signing Limitations

- `\Device\HybRapl` is created via `WdmlibIoCreateDeviceSecure` with `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` (`SYSTEM` and `Administrators` only).
- The IOCTL ABI exposes no generic `ReadMsr`, `WriteMsr`, or physical memory mapping primitives. All power limits are validated in `#![forbid(unsafe_code)]` `hybrapl-core` against `5.0 W .. SKU_MAX`, and hardware lock bits (`bit 31`, `bit 63`) are never set.
- `hybrapl.sys` builds with `/INTEGRITYCHECK`, contains zero `Write + Execute` sections, uses `POOL_FLAG_NON_PAGED`, and emits zero SSE/XMM floating-point instructions (validated by `scripts/validate_pe.ps1`), allowing it to run with **Windows 11 HVCI (Memory Integrity) enabled**.
- **Driver Signature Enforcement & Anti-Cheat Notice:** Unless signed with a commercial EV certificate cross-signed via Microsoft Partner Center Attestation, loading a self-built `.sys` on bare metal requires disabling UEFI `Secure Boot` and enabling `bcdedit /set testsigning on`.
  - If **BitLocker** is active on `C:`, always run `Suspend-BitLocker -MountPoint "C:" -RebootCount 2` and back up your 48-digit recovery key before changing `Secure Boot` or `testsigning`.
  - Kernel anti-cheats (**Riot Vanguard**, **FACEIT**, and some **Easy Anti-Cheat / BattlEye** titles) refuse to launch while Windows runs in Test Mode.

## Hardware Support Matrix

| Platform | Dual-RAPL (`MSR 0x610 + MMIO 0x59A0`) | Process Steerer |
| :--- | :--- | :--- |
| **Intel 12th–14th Gen & Core Ultra 100/200** (Alder, Raptor, Meteor, Arrow, Lunar, Panther Lake) | `MSR + MMIO` (`MCHBAR` via `ACPI MCFG`) | `CPUID.1Ah` E-core affinity + `EcoQoS` |
| **Intel 6th–11th Gen Client** (Skylake through Tiger Lake) | `MSR + MMIO` | `EcoQoS` only (non-hybrid) |
| **Intel Xeon Server / Non-Intel x64** | Client `MMIO 0x59A0` disabled | `EcoQoS` only |
| **Hyper-V / VM Guest** | `SimBackend` fallback (avoids `#GP` on unvirtualized `MSR 0x610`) | Native `PsSetCreateProcessNotifyRoutineEx` |

*(Note: Under Windows 11 HVCI, `CPUID(1).ECX[31]` is set even on bare metal. `hybrapl.sys` checks Hyper-V leaf `0x4000_0003` `EBX[0]` `CreatePartitions` so the physical host Root Partition uses hardware registers while unprivileged guest VMs fall back to `SimBackend`.)*

## Workspace Layout

- `crates/abi` — `#![no_std]`, `#![forbid(unsafe_code)]` `#[repr(C)]` IOCTL types with compile-time size assertions.
- `crates/core` — `#![no_std]`, `#![forbid(unsafe_code)]`, integer-only RAPL encoder/decoder, Auto-TDP profile calculator, Intel Family/Model table, `ACPI MCFG` parser, and UTF-16 FNV-1a path/tree matcher.
- `crates/driver` — `#![no_std]` WDM kernel driver (`hybrapl.sys`, built via `microsoft/windows-drivers-rs`).
- `crates/cli` — Zero-dependency Win32 CLI (`hybrapl.exe`), `hybrapl.toml` parser, live process steerer, and A/B benchmark tool.
- `scripts/` — `validate_pe.ps1` (PE/HVCI gate), `install_driver.ps1`, `uninstall_driver.ps1`, and `run_after_benchmark.ps1`.

## Prerequisites & Building

Building user-space crates and running tests requires only standard Rust (`stable-x86_64-pc-windows-msvc`). Compiling `hybrapl.sys` additionally requires:
- Visual Studio 2022 Build Tools (`MSVC v143 x64`)
- Windows SDK & Windows Driver Kit (`10.0.26100+`)
- LLVM (`libclang.dll` on `LIBCLANG_PATH` for `wdk-sys` bindgen)

```powershell
# Run core & ABI unit tests
cargo test -p hybrapl-abi -p hybrapl-core

# Build CLI & benchmark executable
cargo build --release -p hybrapl-cli

# Build kernel driver and run PE / FORCE_INTEGRITY / HVCI section checks
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
cargo build --release -p hybrapl-driver
Copy-Item target\release\hybrapl_drv.dll target\release\hybrapl.sys -Force
powershell -ExecutionPolicy Bypass -File scripts\validate_pe.ps1 -DriverPath target\release\hybrapl.sys
```

## Usage (`hybrapl.toml` & Boot Persistence)

```powershell
# 1. Load signed package in a test-signing environment (add -AutoStart for boot start=auto)
powershell -ExecutionPolicy Bypass -File scripts\install_driver.ps1 -AutoStart

# 2. Generate hybrapl.toml (or copy hybrapl.example.toml), scale AC/DC watts from silicon TDP,
#    quarantine running + future background apps/updaters, and save to Services\hybrapl\Parameters:
.\target\release\hybrapl.exe apply --persist

# 3. Inspect live MSR vs MMIO registers, repaired EC clamps, and steered process counts
.\target\release\hybrapl.exe status

# 4. Unload driver and restore boot MSR 0x610 + MMIO 0x59A0 registers
powershell -ExecutionPolicy Bypass -File scripts\uninstall_driver.ps1
```

## Hardware Measurements (`Core i5-1245U`, Windows 11 Build 26300, HVCI Enabled)

Measured on a Lenovo ThinkPad X1 Carbon Gen 10 (`Core i5-1245U`, `2P/4T` mask `0x000F` + `8E` mask `0x0FF0`, `MCHBAR = 0xFEDC0000`, `SKU TDP = 15.0 W`) with HVCI active.

At initial driver load (`66 °C` package temperature, `IA32_THERM_STATUS = 0x88222A82`), `hybrapl status` observed:
- `MSR 0x610`: `PL1 = 55.00 W | PL2 = 55.00 W | Locked = false`
- `MMIO +0x59A0`: `PL1 = 11.00 W | PL2 = 11.00 W | Locked = false` (effective package limit clamped to `11.00 W`; a subsequent AC transition also exhibited an inverted `PL1 = 31.12 W / PL2 = 11.00 W` state in `MMIO +0x59A0`).

### AC Power — Lifting `11 W` `MMIO +0x59A0` Clamp + E-Core Quarantine (`28/45 W`)

| Metric (8s soak + 24-worker spawn storm) | Clamped State (`55W MSR / 11W MMIO`) | `hybrapl.sys` (`28/45W` + Quarantine) | Delta |
| :--- | ---: | ---: | ---: |
| Foreground P-Core `LP 0` Throughput | `175.91 MOps/s` | `282.80 MOps/s` | `+60.76%` |
| Foreground Frame `p50` Latency | `187.4 us` | `109.2 us` | `-41.73%` |
| Foreground Frame `p99` Tail Latency | `233.8 us` | `142.5 us` | `-39.05%` |
| BG Workers Birthed on P-Cores (`LP 0..3`) | `14 / 24` | `0 / 24` | `-14` |
| BG Worker P-Core CPU Time Share | `35.05%` | `0.00%` | `-35.05 pp` |
| BG Workers Quarantined (`E-Cores` + `EcoQoS`) | `0 / 24` | `24 / 24` | `+24` (`0` dropped) |
| Sustained All-Core Throughput | `1781.15 MOps/s` | `2491.64 MOps/s` | `+39.89%` |

*(Note: The `+40–60%` compute delta reflects lifting the stuck `11 W` `MMIO +0x59A0` clamp back to `28/45 W`. When OEM firmware is not stuck in a low `MMIO` clamp on AC, raw sustained throughput matches normal thermal headroom while P-core background contamination remains `0.00%`.)*

### DC Battery — `15/25 W` Profile + E-Core Quarantine

| Metric (10s soak + 24-worker spawn storm) | Stock DC | `hybrapl.sys` DC (`15/25W`) | Delta |
| :--- | ---: | ---: | ---: |
| Foreground P-Core `LP 0` Throughput | `167.15 MOps/s` | `169.96 MOps/s` | `+1.68%` |
| Foreground Frame `p99` Tail Latency | `277.4 us` | `272.8 us` | `-1.66%` |
| BG Workers Birthed on P-Cores (`LP 0..3`) | `19 / 24` (`79.2%`) | `0 / 24` (`0.0%`) | `-19` |
| BG Worker P-Core CPU Time Share | `30.44%` | `0.00%` | `-30.44 pp` |
| BG Workers Quarantined (`E-Cores` + `EcoQoS`) | `0 / 24` | `24 / 24` | `+24` (`0` dropped) |
| Whole-Laptop Battery Discharge Rate | `19.43 W` | `15.45 W` | `-20.46%` |
| System Compute per Watt (`MOps/W`) | `83.13 MOps/W` | `86.52 MOps/W` | `+4.08%` |

*(Note: During the DC `hybrapl.sys` soak, battery charge crossed `30% -> 29%`, activating Windows 11 Energy Saver HWP frequency capping alongside the `15 W` RAPL limit (`1615.04 -> 1336.98 MOps/s` at `-20.46%` system draw).)*

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
