//! Ring-0 Dual-RAPL (`MSR 0x610` + `MMIO MCHBAR+0x59A0`) hardware arbiter
//! and VM-safe `SimBackend`.

use core::arch::asm;
use core::ffi::c_void;
use core::ptr::{null_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use hybrapl_abi::{
    HybRaplStatus, PowerLimits, PowerProfilePair, ABI_VERSION, CAP_ACDC_CALLBACK, CAP_ECOQOS,
    CAP_HYBRID_PE, CAP_INTEL_CPU, CAP_MMIO_RAPL, CAP_MSR_RAPL, CAP_SIMULATION,
};
use hybrapl_core::cpu_model::{
    decode_mchbar_reg, parse_acpi_mcfg_bus0_ecam, ArchGeneration, MCHBAR_PCU_PAGE_OFFSET,
    PCU_PAGE_PERF_STATUS_OFFSET, PCU_PAGE_RAPL_LIMIT_OFFSET,
};
use hybrapl_core::rapl::{
    compute_effective_limits, decode_rapl_limit, decode_sku_bounds, encode_rapl_limit_rmw,
    perf_status_ticks_to_ms, RaplEncodeError, RaplUnits, SkuPowerBounds, MSR_IA32_THERM_STATUS,
    MSR_PKG_POWER_INFO, MSR_PKG_POWER_LIMIT, MSR_RAPL_POWER_UNIT,
};
use wdk_sys::ntddk::{ExAllocatePool2, ExFreePool, MmMapIoSpaceEx, MmUnmapIoSpace};
use wdk_sys::{NTSTATUS, PAGE_NOCACHE, PAGE_READWRITE, PHYSICAL_ADDRESS, POOL_FLAG_NON_PAGED};

use crate::ffi::{AuxKlibGetSystemFirmwareTable, AuxKlibInitialize, POOL_TAG_HYBRAPL};
use crate::topology::TopologyInfo;

const STATUS_SUCCESS_NT: NTSTATUS = 0;
const STATUS_INVALID_PARAMETER_NT: NTSTATUS = -1073741811i32; // 0xC000000D
const STATUS_ACCESS_DENIED_NT: NTSTATUS = -1073741790i32; // 0xC0000022

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = (val & 0xFFFF_FFFF) as u32;
    let hi = (val >> 32) as u32;
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
}

pub struct DualRaplEngine {
    pub use_simulation: AtomicBool,
    pub capabilities: AtomicU32,
    pub cpu_family_model: AtomicU32,
    pub arch_generation: AtomicU32,
    pub pcore_mask: AtomicU64,
    pub ecore_mask: AtomicU64,
    pub mchbar_phys_base: AtomicU64,
    // Mapped 4 KiB virtual pointer to `MCHBAR + 0x5000` (stored as usize, 0 if unmapped)
    pcu_page_va: AtomicU64,
    // Units & SKU bounds
    raw_msr_606: AtomicU64,
    raw_msr_614: AtomicU64,
    // Original boot register snapshot for clean restore on `hybrapl restore` and `DriverUnload`
    boot_msr_610: AtomicU64,
    boot_mmio_59a0: AtomicU64,
    has_boot_snapshot: AtomicBool,
    // Active AC / DC policy pair
    pub on_ac_power: AtomicBool,
    ac_pl1_mw: AtomicU32,
    ac_pl2_mw: AtomicU32,
    ac_tau_ms: AtomicU32,
    ac_sync_mmio: AtomicBool,
    ac_enabled: AtomicBool,
    dc_pl1_mw: AtomicU32,
    dc_pl2_mw: AtomicU32,
    dc_tau_ms: AtomicU32,
    dc_sync_mmio: AtomicBool,
    dc_enabled: AtomicBool,
    pub boot_config_loaded: AtomicU8,
    pub ec_clamps_repaired: AtomicU32,
    // Simulated registers for Guest VM / Driver Verifier testing
    sim_msr_610: AtomicU64,
    sim_mmio_59a0: AtomicU64,
    sim_perf_ticks: AtomicU32,
}

impl DualRaplEngine {
    pub const fn new() -> Self {
        Self {
            use_simulation: AtomicBool::new(true),
            capabilities: AtomicU32::new(0),
            cpu_family_model: AtomicU32::new(0),
            arch_generation: AtomicU32::new(0),
            pcore_mask: AtomicU64::new(0),
            ecore_mask: AtomicU64::new(0),
            mchbar_phys_base: AtomicU64::new(0),
            pcu_page_va: AtomicU64::new(0),
            raw_msr_606: AtomicU64::new(0x000A_0E03),
            raw_msr_614: AtomicU64::new((45_000u64 * 8 / 1000) << 32 | (15_000u64 * 8 / 1000)),
            boot_msr_610: AtomicU64::new(0),
            boot_mmio_59a0: AtomicU64::new(0),
            has_boot_snapshot: AtomicBool::new(false),
            on_ac_power: AtomicBool::new(true),
            ac_pl1_mw: AtomicU32::new(0),
            ac_pl2_mw: AtomicU32::new(0),
            ac_tau_ms: AtomicU32::new(28_000),
            ac_sync_mmio: AtomicBool::new(true),
            ac_enabled: AtomicBool::new(false),
            dc_pl1_mw: AtomicU32::new(0),
            dc_pl2_mw: AtomicU32::new(0),
            dc_tau_ms: AtomicU32::new(28_000),
            dc_sync_mmio: AtomicBool::new(true),
            dc_enabled: AtomicBool::new(false),
            boot_config_loaded: AtomicU8::new(0),
            ec_clamps_repaired: AtomicU32::new(0),
            // Realistic simulated split-brain boot state: MSR PL1=28W/PL2=45W, MMIO clamped to PL1=15W/PL2=45W!
            sim_msr_610: AtomicU64::new(0x001C_8168_00DC_80E0),
            sim_mmio_59a0: AtomicU64::new(0x001C_8168_00DC_8078),
            sim_perf_ticks: AtomicU32::new(4096), // 4000 ms simulated prior throttle
        }
    }

    /// Discovers `MCHBAR` physical address via `AuxKlibGetSystemFirmwareTable('ACPI', 'MCFG')`
    /// -> temporary 4 KiB mapping of `ECAM_Base` (`Bus 0, Dev 0, Func 0`) -> `+0x48`.
    unsafe fn probe_mchbar_via_acpi_mcfg() -> Option<u64> {
        let st = unsafe { AuxKlibInitialize() };
        if st < 0 {
            return None;
        }
        let acpi_sig = u32::from_be_bytes(*b"ACPI");
        let mcfg_id = u32::from_le_bytes(*b"MCFG");
        let mut req_len = 0u32;
        let _ = unsafe {
            AuxKlibGetSystemFirmwareTable(acpi_sig, mcfg_id, null_mut(), 0, &mut req_len)
        };
        if req_len < 60 || req_len > 4096 {
            return None;
        }

        let buf = unsafe {
            ExAllocatePool2(POOL_FLAG_NON_PAGED, req_len as u64, POOL_TAG_HYBRAPL) as *mut u8
        };
        if buf.is_null() {
            return None;
        }

        let mut actual_len = 0u32;
        let st2 = unsafe {
            AuxKlibGetSystemFirmwareTable(
                acpi_sig,
                mcfg_id,
                buf.cast::<c_void>(),
                req_len,
                &mut actual_len,
            )
        };

        let ecam_opt = if st2 >= 0 && actual_len >= 60 {
            let slice = unsafe { core::slice::from_raw_parts(buf, actual_len as usize) };
            parse_acpi_mcfg_bus0_ecam(slice)
        } else {
            None
        };
        unsafe {
            ExFreePool(buf.cast::<c_void>());
        }

        let ecam_base = ecam_opt?;
        let phys = PHYSICAL_ADDRESS {
            QuadPart: ecam_base as i64,
        };
        let va = unsafe {
            MmMapIoSpaceEx(phys, 4096, (PAGE_READWRITE | PAGE_NOCACHE) as u32) as *const u8
        };
        if va.is_null() {
            return None;
        }

        let vendor_device = unsafe { read_volatile(va.cast::<u32>()) };
        let mchbar_raw = if (vendor_device & 0xFFFF) == 0x8086 {
            let lo = unsafe { read_volatile(va.add(0x48).cast::<u32>()) } as u64;
            let hi = unsafe { read_volatile(va.add(0x4C).cast::<u32>()) } as u64;
            (hi << 32) | lo
        } else {
            0
        };

        unsafe {
            MmUnmapIoSpace(va as *mut c_void, 4096);
        }

        decode_mchbar_reg(mchbar_raw)
    }

    pub unsafe fn init(&self, topo: &TopologyInfo) {
        self.cpu_family_model
            .store(topo.model_info.family_model_id, Ordering::Relaxed);
        self.arch_generation
            .store(topo.model_info.generation as u32, Ordering::Relaxed);
        self.pcore_mask.store(topo.pcore_mask, Ordering::Relaxed);
        self.ecore_mask.store(topo.ecore_mask, Ordering::Relaxed);

        let mut caps = CAP_ECOQOS;
        if topo.ecore_mask != 0 && topo.pcore_mask != 0 {
            caps |= CAP_HYBRID_PE;
        }
        if topo.is_genuine_intel {
            caps |= CAP_INTEL_CPU;
        }

        // Only access physical RAPL MSRs & MCHBAR MMIO on genuine bare-metal Intel
        // (never in a Guest VM where unvirtualized MSR 0x610 triggers #GP BSOD!).
        if topo.is_genuine_intel
            && !topo.is_guest_vm
            && topo.model_info.generation != ArchGeneration::NonIntel
        {
            self.use_simulation.store(false, Ordering::Release);
            let u606 = unsafe { rdmsr(MSR_RAPL_POWER_UNIT) };
            let u614 = unsafe { rdmsr(MSR_PKG_POWER_INFO) };
            let u610 = unsafe { rdmsr(MSR_PKG_POWER_LIMIT) };
            self.raw_msr_606.store(u606, Ordering::Relaxed);
            self.raw_msr_614.store(u614, Ordering::Relaxed);
            self.boot_msr_610.store(u610, Ordering::Relaxed);
            caps |= CAP_MSR_RAPL;

            if topo.model_info.supports_client_mchbar_59a0 {
                if let Some(mchbar_base) = unsafe { Self::probe_mchbar_via_acpi_mcfg() } {
                    let pcu_phys = PHYSICAL_ADDRESS {
                        QuadPart: (mchbar_base + MCHBAR_PCU_PAGE_OFFSET) as i64,
                    };
                    let pcu_va = unsafe {
                        MmMapIoSpaceEx(pcu_phys, 4096, (PAGE_READWRITE | PAGE_NOCACHE) as u32)
                    };
                    if !pcu_va.is_null() {
                        let mmio_59a0 = unsafe {
                            let ptr =
                                (pcu_va as *const u8).add(PCU_PAGE_RAPL_LIMIT_OFFSET) as *const u64;
                            read_volatile(ptr)
                        };
                        self.mchbar_phys_base.store(mchbar_base, Ordering::Relaxed);
                        self.pcu_page_va.store(pcu_va as u64, Ordering::Release);
                        self.boot_mmio_59a0.store(mmio_59a0, Ordering::Relaxed);
                        caps |= CAP_MMIO_RAPL;
                    }
                }
            }
            self.has_boot_snapshot.store(true, Ordering::Release);
        } else {
            // Safe Guest VM / non-Intel simulation mode for RAPL registers
            self.use_simulation.store(true, Ordering::Release);
            let units = RaplUnits::from_msr_606(0x000A_0E03);
            let bounds = SkuPowerBounds {
                tdp_mw: 15_000,
                min_mw: 5_000,
                max_mw: 64_000,
            };
            let sim_msr =
                encode_rapl_limit_rmw(0, 28_000, 45_000, 28_000, units, bounds).unwrap_or(0);
            let sim_mmio =
                encode_rapl_limit_rmw(0, 15_000, 45_000, 28_000, units, bounds).unwrap_or(0);
            self.sim_msr_610.store(sim_msr, Ordering::Relaxed);
            self.sim_mmio_59a0.store(sim_mmio, Ordering::Relaxed);
            self.boot_msr_610.store(sim_msr, Ordering::Relaxed);
            self.boot_mmio_59a0.store(sim_mmio, Ordering::Relaxed);
            self.has_boot_snapshot.store(true, Ordering::Release);
            caps |= CAP_SIMULATION;
        }

        self.capabilities.store(caps, Ordering::Release);
    }

    pub fn units_and_bounds(&self) -> (RaplUnits, SkuPowerBounds) {
        let units = RaplUnits::from_msr_606(self.raw_msr_606.load(Ordering::Relaxed));
        let bounds = decode_sku_bounds(self.raw_msr_614.load(Ordering::Relaxed), units);
        (units, bounds)
    }

    fn read_raw_registers(&self) -> (u64, Option<u64>, u32, u32) {
        if self.use_simulation.load(Ordering::Acquire) {
            let msr = self.sim_msr_610.load(Ordering::Relaxed);
            let mmio = self.sim_mmio_59a0.load(Ordering::Relaxed);
            let ticks = self.sim_perf_ticks.load(Ordering::Relaxed);
            (msr, Some(mmio), ticks, 0)
        } else {
            let msr = unsafe { rdmsr(MSR_PKG_POWER_LIMIT) };
            let therm = (unsafe { rdmsr(MSR_IA32_THERM_STATUS) } & 0xFFFF_FFFF) as u32;
            let va = self.pcu_page_va.load(Ordering::Acquire) as *const u8;
            if !va.is_null() {
                let mmio =
                    unsafe { read_volatile(va.add(PCU_PAGE_RAPL_LIMIT_OFFSET).cast::<u64>()) };
                let ticks =
                    unsafe { read_volatile(va.add(PCU_PAGE_PERF_STATUS_OFFSET).cast::<u32>()) };
                (msr, Some(mmio), ticks, therm)
            } else {
                (msr, None, 0, therm)
            }
        }
    }

    fn write_limits_internal(&self, lim: &PowerLimits) -> NTSTATUS {
        if lim.enabled == 0 {
            return STATUS_SUCCESS_NT;
        }
        let (units, bounds) = self.units_and_bounds();
        let (cur_msr, cur_mmio, _, _) = self.read_raw_registers();

        let new_msr =
            match encode_rapl_limit_rmw(cur_msr, lim.pl1_mw, lim.pl2_mw, lim.tau_ms, units, bounds)
            {
                Ok(v) => v,
                Err(RaplEncodeError::RegisterLocked) => return STATUS_ACCESS_DENIED_NT,
                Err(_) => return STATUS_INVALID_PARAMETER_NT,
            };

        let new_mmio_opt = if lim.sync_mmio != 0 {
            if let Some(m) = cur_mmio {
                match encode_rapl_limit_rmw(m, lim.pl1_mw, lim.pl2_mw, lim.tau_ms, units, bounds) {
                    Ok(v) => Some(v),
                    Err(RaplEncodeError::RegisterLocked) => return STATUS_ACCESS_DENIED_NT,
                    Err(_) => return STATUS_INVALID_PARAMETER_NT,
                }
            } else {
                None
            }
        } else {
            None
        };

        if self.use_simulation.load(Ordering::Acquire) {
            self.sim_msr_610.store(new_msr, Ordering::Relaxed);
            if let Some(nm) = new_mmio_opt {
                self.sim_mmio_59a0.store(nm, Ordering::Relaxed);
            }
        } else {
            unsafe {
                wrmsr(MSR_PKG_POWER_LIMIT, new_msr);
            }
            if let Some(nm) = new_mmio_opt {
                let va = self.pcu_page_va.load(Ordering::Acquire) as *mut u8;
                if !va.is_null() {
                    unsafe {
                        write_volatile(va.add(PCU_PAGE_RAPL_LIMIT_OFFSET).cast::<u64>(), nm);
                    }
                }
            }
        }
        STATUS_SUCCESS_NT
    }

    pub fn apply_profile_pair(&self, pair: &PowerProfilePair) -> NTSTATUS {
        if pair.abi_version != ABI_VERSION {
            return STATUS_INVALID_PARAMETER_NT;
        }
        let (units, bounds) = self.units_and_bounds();
        let _ = units;

        // Pre-validate both AC and DC profiles before storing
        for lim in [&pair.ac, &pair.dc] {
            if lim.enabled != 0 {
                if lim.pl1_mw < bounds.min_mw
                    || lim.pl1_mw > lim.pl2_mw
                    || lim.pl2_mw > bounds.max_mw
                {
                    return STATUS_INVALID_PARAMETER_NT;
                }
            }
        }

        self.ac_pl1_mw.store(pair.ac.pl1_mw, Ordering::Relaxed);
        self.ac_pl2_mw.store(pair.ac.pl2_mw, Ordering::Relaxed);
        self.ac_tau_ms.store(pair.ac.tau_ms, Ordering::Relaxed);
        self.ac_sync_mmio
            .store(pair.ac.sync_mmio != 0, Ordering::Relaxed);
        self.ac_enabled
            .store(pair.ac.enabled != 0, Ordering::Release);

        self.dc_pl1_mw.store(pair.dc.pl1_mw, Ordering::Relaxed);
        self.dc_pl2_mw.store(pair.dc.pl2_mw, Ordering::Relaxed);
        self.dc_tau_ms.store(pair.dc.tau_ms, Ordering::Relaxed);
        self.dc_sync_mmio
            .store(pair.dc.sync_mmio != 0, Ordering::Relaxed);
        self.dc_enabled
            .store(pair.dc.enabled != 0, Ordering::Release);

        let active = if self.on_ac_power.load(Ordering::Acquire) {
            &pair.ac
        } else {
            &pair.dc
        };
        self.write_limits_internal(active)
    }

    /// Invoked automatically by `PoRegisterPowerSettingCallback(GUID_ACDC_POWER_SOURCE)` in Ring 0.
    pub fn on_power_source_change(&self, is_ac: bool) {
        self.on_ac_power.store(is_ac, Ordering::Release);
        let lim = if is_ac {
            PowerLimits {
                pl1_mw: self.ac_pl1_mw.load(Ordering::Relaxed),
                pl2_mw: self.ac_pl2_mw.load(Ordering::Relaxed),
                tau_ms: self.ac_tau_ms.load(Ordering::Relaxed),
                sync_mmio: self.ac_sync_mmio.load(Ordering::Relaxed) as u8,
                enabled: self.ac_enabled.load(Ordering::Acquire) as u8,
                reserved: [0; 2],
            }
        } else {
            PowerLimits {
                pl1_mw: self.dc_pl1_mw.load(Ordering::Relaxed),
                pl2_mw: self.dc_pl2_mw.load(Ordering::Relaxed),
                tau_ms: self.dc_tau_ms.load(Ordering::Relaxed),
                sync_mmio: self.dc_sync_mmio.load(Ordering::Relaxed) as u8,
                enabled: self.dc_enabled.load(Ordering::Acquire) as u8,
                reserved: [0; 2],
            }
        };
        if lim.enabled != 0 {
            let _ = self.write_limits_internal(&lim);
        }
    }

    /// Re-verifies and re-asserts active Dual-RAPL limits from the delayed one-shot `KTIMER`
    /// (`+600 ms` and `+2000 ms` after AC/DC transitions or profile updates) so asynchronous
    /// OEM EC / Intel DTT writes to `MMIO +0x59A0` cannot silently re-clamp the CPU.
    pub fn reapply_active_for_settle(&self) {
        let is_ac = self.on_ac_power.load(Ordering::Acquire);
        let lim = if is_ac {
            PowerLimits {
                pl1_mw: self.ac_pl1_mw.load(Ordering::Relaxed),
                pl2_mw: self.ac_pl2_mw.load(Ordering::Relaxed),
                tau_ms: self.ac_tau_ms.load(Ordering::Relaxed),
                sync_mmio: self.ac_sync_mmio.load(Ordering::Relaxed) as u8,
                enabled: self.ac_enabled.load(Ordering::Acquire) as u8,
                reserved: [0; 2],
            }
        } else {
            PowerLimits {
                pl1_mw: self.dc_pl1_mw.load(Ordering::Relaxed),
                pl2_mw: self.dc_pl2_mw.load(Ordering::Relaxed),
                tau_ms: self.dc_tau_ms.load(Ordering::Relaxed),
                sync_mmio: self.dc_sync_mmio.load(Ordering::Relaxed) as u8,
                enabled: self.dc_enabled.load(Ordering::Acquire) as u8,
                reserved: [0; 2],
            }
        };
        if lim.enabled == 0 {
            return;
        }
        if lim.sync_mmio != 0 {
            let (units, _) = self.units_and_bounds();
            let (_, raw_mmio_opt, _, _) = self.read_raw_registers();
            if let Some(raw_mmio) = raw_mmio_opt {
                let dec = decode_rapl_limit(raw_mmio, units);
                let target_pl1 = units.raw_to_mw(units.mw_to_raw(lim.pl1_mw));
                let target_pl2 = units.raw_to_mw(units.mw_to_raw(lim.pl2_mw));
                if dec.pl1_mw != target_pl1 || dec.pl2_mw != target_pl2 || !dec.pl1_enabled {
                    self.ec_clamps_repaired.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let _ = self.write_limits_internal(&lim);
    }

    pub fn restore_boot_snapshot(&self) {
        self.ac_enabled.store(false, Ordering::Release);
        self.dc_enabled.store(false, Ordering::Release);
        if !self.has_boot_snapshot.load(Ordering::Acquire) {
            return;
        }
        let orig_msr = self.boot_msr_610.load(Ordering::Relaxed) & !(1u64 << 63) & !(1u64 << 31);
        let orig_mmio = self.boot_mmio_59a0.load(Ordering::Relaxed) & !(1u64 << 63) & !(1u64 << 31);

        if self.use_simulation.load(Ordering::Acquire) {
            self.sim_msr_610.store(orig_msr, Ordering::Relaxed);
            self.sim_mmio_59a0.store(orig_mmio, Ordering::Relaxed);
        } else {
            let cur_msr = unsafe { rdmsr(MSR_PKG_POWER_LIMIT) };
            if (cur_msr & ((1u64 << 63) | (1u64 << 31))) == 0 {
                unsafe {
                    wrmsr(MSR_PKG_POWER_LIMIT, orig_msr);
                }
            }
            let va = self.pcu_page_va.load(Ordering::Acquire) as *mut u8;
            if !va.is_null() {
                let cur_mmio =
                    unsafe { read_volatile(va.add(PCU_PAGE_RAPL_LIMIT_OFFSET).cast::<u64>()) };
                if (cur_mmio & ((1u64 << 63) | (1u64 << 31))) == 0 {
                    unsafe {
                        write_volatile(va.add(PCU_PAGE_RAPL_LIMIT_OFFSET).cast::<u64>(), orig_mmio);
                    }
                }
            }
        }
    }

    pub unsafe fn shutdown(&self) {
        self.restore_boot_snapshot();
        let va = self.pcu_page_va.swap(0, Ordering::AcqRel) as *mut c_void;
        if !va.is_null() {
            unsafe {
                MmUnmapIoSpace(va, 4096);
            }
        }
    }

    pub fn snapshot_status(
        &self,
        active_rules: u8,
        auto_bg_enabled: bool,
        inspected: u64,
        steered: u64,
        dropped: u64,
    ) -> HybRaplStatus {
        let (units, bounds) = self.units_and_bounds();
        let (raw_msr, raw_mmio_opt, perf_ticks, therm) = self.read_raw_registers();
        let dec_msr = decode_rapl_limit(raw_msr, units);
        let dec_mmio = raw_mmio_opt.map(|m| decode_rapl_limit(m, units));
        let (eff_pl1, eff_pl2) = compute_effective_limits(&dec_msr, dec_mmio.as_ref());
        let repaired = self
            .ec_clamps_repaired
            .load(Ordering::Relaxed)
            .min(u16::MAX as u32) as u16;

        HybRaplStatus {
            abi_version: ABI_VERSION,
            capabilities: self.capabilities.load(Ordering::Relaxed),
            cpu_family_model: self.cpu_family_model.load(Ordering::Relaxed),
            arch_generation: self.arch_generation.load(Ordering::Relaxed),
            mchbar_phys_base: self.mchbar_phys_base.load(Ordering::Relaxed),
            pcore_mask: self.pcore_mask.load(Ordering::Relaxed),
            ecore_mask: self.ecore_mask.load(Ordering::Relaxed),
            msr_pl1_mw: dec_msr.pl1_mw,
            msr_pl2_mw: dec_msr.pl2_mw,
            msr_tau_ms: dec_msr.tau_ms,
            mmio_pl1_mw: dec_mmio.map(|m| m.pl1_mw).unwrap_or(0),
            mmio_pl2_mw: dec_mmio.map(|m| m.pl2_mw).unwrap_or(0),
            mmio_tau_ms: dec_mmio.map(|m| m.tau_ms).unwrap_or(0),
            effective_pl1_mw: eff_pl1,
            effective_pl2_mw: eff_pl2,
            sku_min_mw: bounds.min_mw,
            sku_max_mw: bounds.max_mw,
            sku_tdp_mw: bounds.tdp_mw,
            thermal_status_raw: therm,
            rapl_throttle_ms: perf_status_ticks_to_ms(perf_ticks),
            processes_inspected: inspected,
            processes_steered: steered,
            workitems_dropped: dropped,
            on_ac_power: self.on_ac_power.load(Ordering::Relaxed) as u8,
            msr_locked: dec_msr.locked as u8,
            mmio_locked: dec_mmio.map(|m| m.locked as u8).unwrap_or(0),
            active_rule_count: active_rules,
            auto_bg_enabled: auto_bg_enabled as u8,
            boot_config_loaded: self.boot_config_loaded.load(Ordering::Relaxed),
            ec_clamps_repaired: repaired,
        }
    }

    pub fn mark_acdc_callback_registered(&self) {
        self.capabilities
            .fetch_or(CAP_ACDC_CALLBACK, Ordering::Release);
    }
}
