#![no_std]
#![forbid(unsafe_code)]

//! IOCTL contract shared between user mode and `hybrapl.sys`.
//!
//! Requests carry bounded power limits (milliwatts / milliseconds) and process
//! basenames rather than raw physical addresses, kernel pointers, or MSR numbers.

pub const ABI_VERSION: u32 = 2;

pub const NT_DEVICE_NAME_UTF16: &[u16] = &[
    b'\\' as u16,
    b'D' as u16,
    b'e' as u16,
    b'v' as u16,
    b'i' as u16,
    b'c' as u16,
    b'e' as u16,
    b'\\' as u16,
    b'H' as u16,
    b'y' as u16,
    b'b' as u16,
    b'R' as u16,
    b'a' as u16,
    b'p' as u16,
    b'l' as u16,
    0,
];

pub const DOS_DEVICE_NAME_UTF16: &[u16] = &[
    b'\\' as u16,
    b'D' as u16,
    b'o' as u16,
    b's' as u16,
    b'D' as u16,
    b'e' as u16,
    b'v' as u16,
    b'i' as u16,
    b'c' as u16,
    b'e' as u16,
    b's' as u16,
    b'\\' as u16,
    b'H' as u16,
    b'y' as u16,
    b'b' as u16,
    b'R' as u16,
    b'a' as u16,
    b'p' as u16,
    b'l' as u16,
    0,
];

pub const WIN32_DEVICE_PATH: &str = r"\\.\HybRapl";

pub const FILE_DEVICE_HYBRAPL: u32 = 0x8000;
pub const METHOD_BUFFERED: u32 = 0;
pub const FILE_ANY_ACCESS: u32 = 0;
pub const FILE_READ_ACCESS: u32 = 1;
pub const FILE_WRITE_ACCESS: u32 = 2;
pub const FILE_RW_ACCESS: u32 = FILE_READ_ACCESS | FILE_WRITE_ACCESS;

pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

pub const IOCTL_HYBRAPL_GET_STATUS: u32 = ctl_code(
    FILE_DEVICE_HYBRAPL,
    0x801,
    METHOD_BUFFERED,
    FILE_READ_ACCESS,
);
pub const IOCTL_HYBRAPL_SET_POWER_PROFILE: u32 =
    ctl_code(FILE_DEVICE_HYBRAPL, 0x802, METHOD_BUFFERED, FILE_RW_ACCESS);
pub const IOCTL_HYBRAPL_RESTORE_BOOT_POWER: u32 =
    ctl_code(FILE_DEVICE_HYBRAPL, 0x803, METHOD_BUFFERED, FILE_RW_ACCESS);
pub const IOCTL_HYBRAPL_SET_STEER_RULES: u32 =
    ctl_code(FILE_DEVICE_HYBRAPL, 0x804, METHOD_BUFFERED, FILE_RW_ACCESS);
pub const IOCTL_HYBRAPL_GET_STEER_RULES: u32 = ctl_code(
    FILE_DEVICE_HYBRAPL,
    0x805,
    METHOD_BUFFERED,
    FILE_READ_ACCESS,
);

// Hardware / OS runtime capability flags
pub const CAP_INTEL_CPU: u32 = 1 << 0;
pub const CAP_MSR_RAPL: u32 = 1 << 1;
pub const CAP_MMIO_RAPL: u32 = 1 << 2;
pub const CAP_HYBRID_PE: u32 = 1 << 3;
pub const CAP_ECOQOS: u32 = 1 << 4;
pub const CAP_ACDC_CALLBACK: u32 = 1 << 5;
pub const CAP_SIMULATION: u32 = 1 << 7;

// Process steering rule flags
pub const RULE_ECOQOS: u8 = 1 << 0;
pub const RULE_PIN_ECORES_DC: u8 = 1 << 1;
pub const RULE_PIN_ECORES_ALWAYS: u8 = 1 << 2;
pub const RULE_INHERIT_CHILDREN: u8 = 1 << 3;
pub const RULE_EXEMPT: u8 = 1 << 7;

// Global steerer policy flags
pub const STEER_GLOBAL_AUTO_BG_HEURISTICS: u32 = 1 << 0;

// Boot registry config status bitmask in HybRaplStatus.boot_config_loaded
pub const BOOT_CFG_POWER_LOADED: u8 = 1 << 0;
pub const BOOT_CFG_RULES_LOADED: u8 = 1 << 1;

pub const MAX_RULE_NAME_BYTES: usize = 32;
pub const MAX_STEER_RULES: usize = 64;

// Hard safety bounds enforced in Ring 0 even if SKU MSR reports wider values
pub const HARD_FLOOR_PL_MW: u32 = 5_000; // 5.0 W minimum to prevent CPU brownout/freeze
pub const HARD_CEILING_PL_MW: u32 = 350_000; // 350.0 W absolute sanity cap (covers 253W+ K-series SKUs)

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerLimits {
    pub pl1_mw: u32,
    pub pl2_mw: u32,
    pub tau_ms: u32,
    pub sync_mmio: u8,
    pub enabled: u8,
    pub reserved: [u8; 2],
}

impl PowerLimits {
    pub const fn disabled() -> Self {
        Self {
            pl1_mw: 0,
            pl2_mw: 0,
            tau_ms: 0,
            sync_mmio: 0,
            enabled: 0,
            reserved: [0; 2],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerProfilePair {
    pub abi_version: u32,
    pub flags: u32,
    pub ac: PowerLimits,
    pub dc: PowerLimits,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SteerRule {
    pub name_lower: [u8; MAX_RULE_NAME_BYTES],
    pub name_len: u8,
    pub flags: u8,
    pub reserved: [u8; 6],
    pub fnv1a_hash: u64,
}

impl SteerRule {
    pub const fn empty() -> Self {
        Self {
            name_lower: [0; MAX_RULE_NAME_BYTES],
            name_len: 0,
            flags: 0,
            reserved: [0; 6],
            fnv1a_hash: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SteerRuleTable {
    pub abi_version: u32,
    pub rule_count: u32,
    pub global_flags: u32,
    pub auto_bg_flags: u8,
    pub reserved: [u8; 3],
    pub rules: [SteerRule; MAX_STEER_RULES],
}

impl SteerRuleTable {
    pub const fn empty() -> Self {
        Self {
            abi_version: ABI_VERSION,
            rule_count: 0,
            global_flags: 0,
            auto_bg_flags: 0,
            reserved: [0; 3],
            rules: [SteerRule::empty(); MAX_STEER_RULES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybRaplStatus {
    pub abi_version: u32,
    pub capabilities: u32,
    pub cpu_family_model: u32,
    pub arch_generation: u32,
    pub mchbar_phys_base: u64,
    pub pcore_mask: u64,
    pub ecore_mask: u64,
    pub msr_pl1_mw: u32,
    pub msr_pl2_mw: u32,
    pub msr_tau_ms: u32,
    pub mmio_pl1_mw: u32,
    pub mmio_pl2_mw: u32,
    pub mmio_tau_ms: u32,
    pub effective_pl1_mw: u32,
    pub effective_pl2_mw: u32,
    pub sku_min_mw: u32,
    pub sku_max_mw: u32,
    pub sku_tdp_mw: u32,
    pub thermal_status_raw: u32,
    pub rapl_throttle_ms: u64,
    pub processes_inspected: u64,
    pub processes_steered: u64,
    pub workitems_dropped: u64,
    pub on_ac_power: u8,
    pub msr_locked: u8,
    pub mmio_locked: u8,
    pub active_rule_count: u8,
    pub auto_bg_enabled: u8,
    pub boot_config_loaded: u8,
    pub ec_clamps_repaired: u16,
}

// Compile-time layout locks so x64 Ring-3 and Ring-0 ABI never drift
const _: [(); 16] = [(); core::mem::size_of::<PowerLimits>()];
const _: [(); 40] = [(); core::mem::size_of::<PowerProfilePair>()];
const _: [(); 48] = [(); core::mem::size_of::<SteerRule>()];
const _: [(); 3088] = [(); core::mem::size_of::<SteerRuleTable>()];
const _: [(); 128] = [(); core::mem::size_of::<HybRaplStatus>()];
