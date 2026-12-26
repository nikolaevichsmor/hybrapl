//! Ring-0 CPU vendor, generation, hypervisor partition role, and per-core
//! `CPUID.1Ah` P-core / E-core topology discovery.

use core::arch::x86_64::{__cpuid, __cpuid_count};

use hybrapl_core::cpu_model::{
    classify_cpuid_1a, decode_intel_cpuid_eax, CpuModelInfo, HybridCoreType,
};
use wdk_sys::ntddk::{
    KeQueryActiveProcessorCountEx, KeRevertToUserGroupAffinityThread,
    KeSetSystemGroupAffinityThread,
};
use wdk_sys::GROUP_AFFINITY;

#[derive(Clone, Copy, Debug)]
pub struct TopologyInfo {
    pub is_genuine_intel: bool,
    pub is_guest_vm: bool,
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

    let active_lp_count = unsafe { KeQueryActiveProcessorCountEx(0) };
    let count_g0 = active_lp_count.min(64);

    let mut pcore_mask = 0u64;
    let mut ecore_mask = 0u64;

    if is_genuine_intel && max_basic_leaf >= 0x1A {
        for lp in 0..count_g0 {
            let mut target_aff = GROUP_AFFINITY {
                Mask: 1u64 << lp,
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
                HybridCoreType::Performance => pcore_mask |= 1u64 << lp,
                HybridCoreType::Efficiency => ecore_mask |= 1u64 << lp,
                HybridCoreType::Unknown(_) => {}
            }
        }
    }

    // If non-hybrid (ecore_mask == 0 or pcore_mask == 0):
    // - In a Guest VM with >= 2 vCPUs, synthesize a split P/E mask (lower half P, upper half E)
    //   so VM testing exercises both EcoQoS AND real kernel ProcessAffinityMask isolation.
    // - On non-hybrid physical hardware (e.g. 6th-11th Gen Intel or AMD), set pcore_mask to all
    //   cores and ecore_mask = 0 so the steerer cleanly degrades to EcoQoS-only mode.
    if pcore_mask == 0 || ecore_mask == 0 {
        let all_mask = if count_g0 >= 64 {
            u64::MAX
        } else if count_g0 == 0 {
            1
        } else {
            (1u64 << count_g0) - 1
        };

        if is_guest_vm && count_g0 >= 2 {
            let split = count_g0 / 2;
            pcore_mask = (1u64 << split) - 1;
            ecore_mask = all_mask & !pcore_mask;
        } else {
            pcore_mask = all_mask;
            ecore_mask = 0;
        }
    }

    TopologyInfo {
        is_genuine_intel,
        is_guest_vm,
        max_basic_leaf,
        model_info,
        active_lp_count,
        pcore_mask,
        ecore_mask,
    }
}
