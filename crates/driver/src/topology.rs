//! Ring-0 CPU vendor, generation, hypervisor partition role, and per-core
//! `CPUID.1Ah` P-core / E-core topology discovery.

use core::arch::x86_64::{__cpuid, __cpuid_count};

use hybrapl_core::cpu_model::{
    classify_cpuid_1a, decode_intel_cpuid_eax, CpuModelInfo, HybridCoreType,
};
use wdk_sys::ntddk::{
    KeQueryGroupAffinity, KeRevertToUserGroupAffinityThread, KeSetSystemGroupAffinityThread,
};
use wdk_sys::GROUP_AFFINITY;

#[derive(Clone, Copy, Debug)]
pub struct TopologyInfo {
    pub is_genuine_intel: bool,
    pub is_guest_vm: bool,
    pub has_dts: bool,
    pub max_basic_leaf: u32,
    pub model_info: CpuModelInfo,
    pub active_lp_count: u32,
    pub pcore_mask: u64,
    pub ecore_mask: u64,
}

/// Distinguishes bare-metal Windows 11 (including Hyper-V Root Partition when HVCI / VBS is on)
/// from an unprivileged Guest Virtual Machine where `RDMSR 0x610` would `#GP` fault.
fn detect_guest_vm() -> bool {
    let leaf1 = __cpuid(1);
    let hypervisor_present = (leaf1.ecx & (1 << 31)) != 0;
    if !hypervisor_present {
        // Pure bare metal with hypervisor off
        return false;
    }

    let hv0 = __cpuid(0x4000_0000);
    let max_hv_leaf = hv0.eax;
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&hv0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&hv0.ecx.to_le_bytes());
    vendor[8..12].copy_from_slice(&hv0.edx.to_le_bytes());

    // Under Microsoft Hyper-V (including Windows 11 HVCI / VBS), leaf 0x40000003 EBX bit 0
    // (`CreatePartitions`) is 1 ONLY in the physical host Root Partition and 0 in Guest VMs.
    if &vendor == b"Microsoft Hv" && max_hv_leaf >= 0x4000_0003 {
        let hv3 = __cpuid(0x4000_0003);
        let is_root_partition = (hv3.ebx & 1) != 0;
        return !is_root_partition;
    }

    // Any third-party hypervisor signature (VMware, KVM, QEMU, VirtualBox) is a guest VM
    true
}

/// Must be called at `PASSIVE_LEVEL` during `DriverEntry`.
pub fn discover_cpu_topology() -> TopologyInfo {
    let leaf0 = __cpuid(0);
    let max_basic_leaf = leaf0.eax;

    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());
    let is_genuine_intel = &vendor == b"GenuineIntel";

    let leaf1 = __cpuid(1);
    let model_info = decode_intel_cpuid_eax(leaf1.eax, is_genuine_intel);
    let is_guest_vm = detect_guest_vm();
    // CPUID leaf 6 EAX[0]: Digital Thermal Sensor (IA32_THERM_STATUS MSR 0x19C)
    let has_dts = max_basic_leaf >= 6 && (__cpuid(6).eax & 1) != 0;

    // Query the exact Group 0 active processor affinity mask (handles sparse masks safely)
    let g0_mask = unsafe { KeQueryGroupAffinity(0) };
    let active_lp_count = g0_mask.count_ones();

    let mut pcore_mask = 0u64;
    let mut ecore_mask = 0u64;

    if is_genuine_intel && max_basic_leaf >= 0x1A && g0_mask != 0 {
        for lp in 0..64u32 {
            let bit = 1u64 << lp;
            if (g0_mask & bit) == 0 {
                continue;
            }
            let mut target_aff = GROUP_AFFINITY {
                Mask: bit,
                Group: 0,
                Reserved: [0; 3],
            };
            let mut prev_aff = GROUP_AFFINITY {
                Mask: 0,
                Group: 0,
                Reserved: [0; 3],
            };
            unsafe {
                KeSetSystemGroupAffinityThread(&mut target_aff, &mut prev_aff);
            }
            let leaf1a = __cpuid_count(0x1A, 0);
            unsafe {
                KeRevertToUserGroupAffinityThread(&mut prev_aff);
            }

            match classify_cpuid_1a(leaf1a.eax) {
                HybridCoreType::Performance => pcore_mask |= bit,
                HybridCoreType::Efficiency => ecore_mask |= bit,
                HybridCoreType::Unknown(_) => {}
            }
        }
    }

    // If non-hybrid (ecore_mask == 0 or pcore_mask == 0):
    // - In a Guest VM with >= 2 vCPUs, synthesize a split P/E mask (lower half P, upper half E)
    //   so VM testing exercises both EcoQoS AND real kernel ProcessAffinityMask isolation.
    // - On non-hybrid physical hardware (e.g. 6th-11th Gen Intel, Xeon, or AMD), set pcore_mask
    //   to all active Group 0 logical processors and ecore_mask = 0 (clean EcoQoS-only mode).
    if pcore_mask == 0 || ecore_mask == 0 {
        let all_mask = if g0_mask != 0 { g0_mask } else { 1 };

        if is_guest_vm && active_lp_count >= 2 {
            let half = active_lp_count / 2;
            let mut assigned = 0u32;
            pcore_mask = 0;
            ecore_mask = 0;
            for lp in 0..64u32 {
                let bit = 1u64 << lp;
                if (all_mask & bit) != 0 {
                    if assigned < half {
                        pcore_mask |= bit;
                    } else {
                        ecore_mask |= bit;
                    }
                    assigned += 1;
                }
            }
        } else {
            pcore_mask = all_mask;
            ecore_mask = 0;
        }
    }

    TopologyInfo {
        is_genuine_intel,
        is_guest_vm,
        has_dts,
        max_basic_leaf,
        model_info,
        active_lp_count,
        pcore_mask,
        ecore_mask,
    }
}
