//! Cross-generation Intel CPU identification, MCHBAR address decoding,
//! and `CPUID.1Ah` hybrid core-type classification.

/// High-level CPU generation classification for RAPL & MCHBAR support.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchGeneration {
    Unknown = 0,
    NonIntel = 1,
    IntelServerOrLegacy = 2,
    SandyToBroadwell = 5,     // 2nd-5th Gen Client (MSR RAPL only, non-hybrid)
    SkylakeToCometLake = 6,   // 6th-10th Gen (14nm, 32KB MCHBAR, non-hybrid)
    IntelAtomClient = 7,      // Goldmont / Tremont / Lakefield (MSR RAPL only)
    IceLakeToRocketLake = 10, // 10th-11th Gen (64KB MCHBAR, non-hybrid)
    TigerLake = 11,           // 11th Gen Mobile (128KB MCHBAR, non-hybrid)
    AlderLake = 12,           // 12th Gen (128KB MCHBAR, Hybrid P+E)
    RaptorLake = 13,          // 13th/14th Gen & Bartlett Lake (128KB MCHBAR, Hybrid P+E)
    MeteorLake = 14,          // Core Ultra Series 1 (128KB MCHBAR, Hybrid P+E+LPE)
    ArrowLake = 15,           // Core Ultra Series 2 H/S/U (128KB MCHBAR, Hybrid)
    LunarLake = 16,           // Core Ultra Series 2 200V (128KB MCHBAR, Hybrid)
    PantherLake = 17,         // Core Ultra Series 3 / Wildcat Lake (128KB MCHBAR, Hybrid)
    NovaLake = 18,            // Family 18 Client (128KB MCHBAR, Hybrid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuModelInfo {
    pub family: u16,
    pub model: u16,
    pub stepping: u8,
    pub family_model_id: u32,
    pub generation: ArchGeneration,
    pub supports_msr_rapl: bool,
    pub supports_client_mchbar_59a0: bool,
    pub mchbar_aperture_bytes: usize,
    pub mchbar_addr_mask: u64,
}

/// Masks for extracting the physical base of `MCHBAR` from PCI `00:00.0 + 0x48` (64-bit).
/// Bit 0 is `MCHBAREN`.
/// - 6th-9th Gen (32KB): bits 38:15 (`0x0000_007F_FFFF_8000`)
/// - 10th-11th Gen Ice/Rocket Lake (64KB): bits 38:16 (`0x0000_007F_FFFF_0000`)
/// - 11th-14th Gen Tiger/Alder/Raptor Lake (128KB): bits 41:17 (`0x0000_03FF_FFFE_0000`)
/// - Core Ultra Series 1/2/3 & Nova Lake: bits 41:16 (`0x0000_03FF_FFFF_0000`)
pub const MCHBAR_ENABLE_BIT: u64 = 1 << 0;
pub const MCHBAR_ADDR_MASK_39BIT_32K: u64 = 0x0000_007F_FFFF_8000;
pub const MCHBAR_ADDR_MASK_39BIT_64K: u64 = 0x0000_007F_FFFF_0000;
pub const MCHBAR_ADDR_MASK_42BIT_128K: u64 = 0x0000_03FF_FFFE_0000;
pub const MCHBAR_ADDR_MASK_42BIT_64K: u64 = 0x0000_03FF_FFFF_0000;
pub const MCHBAR_ADDR_MASK: u64 = MCHBAR_ADDR_MASK_42BIT_64K;
pub const MCHBAR_MAX_PHYS_ADDR: u64 = 0x0400_0000_0000; // 4 TiB (42-bit MCHBAR address ceiling)
pub const MCHBAR_PCU_PAGE_OFFSET: u64 = 0x5000;
pub const PCU_PAGE_PERF_STATUS_OFFSET: usize = 0x8F0; // MCHBAR + 0x58F0 (u32, 1/1024s ticks)
pub const PCU_PAGE_RAPL_UNIT_OFFSET: usize = 0x938; // MCHBAR + 0x5938 (u64, mirrors MSR 0x606)
pub const PCU_PAGE_TEMP_TARGET_OFFSET: usize = 0x99C; // MCHBAR + 0x599C (u32)
pub const PCU_PAGE_RAPL_LIMIT_OFFSET: usize = 0x9A0; // MCHBAR + 0x59A0 (u64)

/// `CPUID` leaf `0x1A` (`EAX[31:24]`) Native Model ID core types.
pub const CPUID_1A_CORE_TYPE_ATOM: u8 = 0x20; // E-core / LP-E core (Gracemont, Crestmont, Skymont)
pub const CPUID_1A_CORE_TYPE_CORE: u8 = 0x40; // P-core (Golden Cove, Raptor Cove, Redwood Cove, Lion Cove)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HybridCoreType {
    Performance,
    Efficiency,
    Unknown(u8),
}

/// Decodes `CPUID(1).EAX` into `(family, model, stepping)` and classifies Intel client CPUs
/// for safe `MSR 0x610` and `MMIO MCHBAR + 0x59A0` access.
pub const fn decode_intel_cpuid_eax(eax: u32, is_genuine_intel: bool) -> CpuModelInfo {
    let stepping = (eax & 0x0F) as u8;
    let base_model = ((eax >> 4) & 0x0F) as u16;
    let base_family = ((eax >> 8) & 0x0F) as u16;
    let ext_model = ((eax >> 16) & 0x0F) as u16;
    let ext_family = ((eax >> 20) & 0xFF) as u16;

    let family = if base_family == 0x0F {
        base_family + ext_family
    } else {
        base_family
    };

    let model = if base_family == 0x06 || base_family == 0x0F {
        (ext_model << 4) | base_model
    } else {
        base_model
    };

    let family_model_id = ((family as u32) << 8) | (model as u32);

    if !is_genuine_intel {
        return CpuModelInfo {
            family,
            model,
            stepping,
            family_model_id,
            generation: ArchGeneration::NonIntel,
            supports_msr_rapl: false,
            supports_client_mchbar_59a0: false,
            mchbar_aperture_bytes: 0,
            mchbar_addr_mask: 0,
        };
    }

    let (
        generation,
        supports_msr_rapl,
        supports_client_mchbar_59a0,
        mchbar_aperture_bytes,
        mchbar_addr_mask,
    ) = match family_model_id {
        // 2nd-5th Gen Client (Sandy Bridge, Ivy Bridge, Haswell, Broadwell): standard MSR RAPL, no MCHBAR MMIO
        0x062A | 0x063A | 0x063C | 0x0645 | 0x0646 | 0x063D | 0x0647 => {
            (ArchGeneration::SandyToBroadwell, true, false, 0, 0)
        }
        // Modern client Atom (Goldmont, Goldmont Plus, Tremont, Lakefield): standard MSR RAPL, no MCHBAR MMIO
        0x065C | 0x067A | 0x0686 | 0x068A | 0x0696 | 0x069C => {
            (ArchGeneration::IntelAtomClient, true, false, 0, 0)
        }
        // 6th-10th Gen 14nm Client (Skylake, Kaby Lake, Coffee Lake, Comet Lake)
        0x064E | 0x065E | 0x068E | 0x069E | 0x06A5 | 0x06A6 => (
            ArchGeneration::SkylakeToCometLake,
            true,
            true,
            0x8000,
            MCHBAR_ADDR_MASK_39BIT_32K,
        ),
        // Cannon Lake, Ice Lake Client, Rocket Lake Client
        0x0666 | 0x067D | 0x067E | 0x06A7 => (
            ArchGeneration::IceLakeToRocketLake,
            true,
            true,
            0x10000,
            MCHBAR_ADDR_MASK_39BIT_64K,
        ),
        // 11th Gen Tiger Lake Client
        0x068C | 0x068D => (
            ArchGeneration::TigerLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_128K,
        ),
        // 12th Gen Alder Lake Client (Desktop/Mobile/U/N)
        0x0697 | 0x069A | 0x06BE => (
            ArchGeneration::AlderLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_128K,
        ),
        // 13th / 14th Gen Raptor Lake Client & Bartlett Lake
        0x06B7 | 0x06BA | 0x06BF | 0x06D7 => (
            ArchGeneration::RaptorLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_128K,
        ),
        // Core Ultra Series 1 (Meteor Lake)
        0x06AA | 0x06AC => (
            ArchGeneration::MeteorLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_64K,
        ),
        // Core Ultra Series 2 (Arrow Lake S/H/U)
        0x06B5 | 0x06C5 | 0x06C6 => (
            ArchGeneration::ArrowLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_64K,
        ),
        // Core Ultra Series 2 200V (Lunar Lake)
        0x06BD => (
            ArchGeneration::LunarLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_64K,
        ),
        // Panther Lake / Panther Lake-R / Wildcat Lake Client
        0x06CC | 0x06D5 | 0x06E5 => (
            ArchGeneration::PantherLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_64K,
        ),
        // Nova Lake Client (Family 18 / 0x12)
        0x1201 | 0x1203 => (
            ArchGeneration::NovaLake,
            true,
            true,
            0x20000,
            MCHBAR_ADDR_MASK_42BIT_64K,
        ),
        // Server Xeon (_X / _D / Scalable), pre-Sandy Bridge, or unknown Intel models:
        // disable both MSR and MMIO RAPL writes to prevent #GP / multi-socket / wrong-register hazards!
        _ => (ArchGeneration::IntelServerOrLegacy, false, false, 0, 0),
    };

    CpuModelInfo {
        family,
        model,
        stepping,
        family_model_id,
        generation,
        supports_msr_rapl,
        supports_client_mchbar_59a0,
        mchbar_aperture_bytes,
        mchbar_addr_mask,
    }
}

/// Validates and extracts the physical `MCHBAR` base address from the 64-bit register
/// at PCI `00:00.0` offset `0x48` using a generation-appropriate address mask.
///
/// Returns `None` if `MCHBAREN` (bit 0) is clear, if all bits are `0xFF` (unpopulated bus),
/// or if the physical address falls outside plausible x86_64 MMIO space.
pub const fn decode_mchbar_reg_with_mask(raw_pci_reg_48: u64, addr_mask: u64) -> Option<u64> {
    if raw_pci_reg_48 == 0 || raw_pci_reg_48 == u64::MAX || addr_mask == 0 {
        return None;
    }
    if (raw_pci_reg_48 & MCHBAR_ENABLE_BIT) == 0 {
        return None;
    }
    // Reject bogus upper reserved bits (> 42-bit MCHBAR window) that indicate garbage PCI reads
    if (raw_pci_reg_48 & !0x0000_03FF_FFFF_FFFF) != 0 {
        return None;
    }
    let base = raw_pci_reg_48 & addr_mask;
    // Client MCHBAR resides in PCI/chipset MMIO space (>= 2 GiB, < 4 TiB) and is at least 32 KiB aligned
    if base < 0x8000_0000 || base >= MCHBAR_MAX_PHYS_ADDR || (base & 0x7FFF) != 0 {
        return None;
    }
    Some(base)
}

/// Convenience wrapper using the 32 KiB-aligned 42-bit mask.
pub const fn decode_mchbar_reg(raw_pci_reg_48: u64) -> Option<u64> {
    decode_mchbar_reg_with_mask(raw_pci_reg_48, 0x0000_03FF_FFFF_8000)
}

/// Verifies that the mapped `MCHBAR + 0x5000` page actually exposes a live Intel PCU RAPL block
/// before `hybrapl.sys` allows reads/writes to `+0x59A0`:
/// - `MMIO +0x59A0` must not be all-ones (`0xFFFFFFFF` unmapped bus) or all-zero.
/// - `MMIO +0x5938` (`PACKAGE_RAPL_UNIT`) must be valid and match `MSR 0x606` power & time units.
pub const fn validate_pcu_mmio_window(msr_606: u64, mmio_5938: u64, mmio_59a0: u64) -> bool {
    if mmio_59a0 == 0 || mmio_59a0 == u64::MAX || (mmio_59a0 as u32) == u32::MAX {
        return false;
    }
    if mmio_5938 == 0 || mmio_5938 == u64::MAX || (mmio_5938 as u32) == u32::MAX {
        return false;
    }
    let msr_pwr = msr_606 & 0x0F;
    let mmio_pwr = mmio_5938 & 0x0F;
    let msr_time = (msr_606 >> 16) & 0x0F;
    let mmio_time = (mmio_5938 >> 16) & 0x0F;
    msr_pwr == mmio_pwr && msr_time == mmio_time
}

/// Parses `ACPI MCFG` table raw bytes to extract PCIe ECAM physical base address for Segment 0, Bus 0.
/// Standard MCFG layout: 36-byte ACPI header + 8-byte reserved = 44-byte header,
/// followed by 16-byte allocation entries: `[base: u64, seg: u16, start_bus: u8, end_bus: u8, reserved: u32]`.
pub fn parse_acpi_mcfg_bus0_ecam(table: &[u8]) -> Option<u64> {
    if table.len() < 60 {
        return None;
    }
    // Verify 'MCFG' signature if full ACPI header is present
    if &table[0..4] != b"MCFG" {
        return None;
    }
    let mut offset = 44;
    while offset + 16 <= table.len() {
        let base = u64::from_le_bytes([
            table[offset],
            table[offset + 1],
            table[offset + 2],
            table[offset + 3],
            table[offset + 4],
            table[offset + 5],
            table[offset + 6],
            table[offset + 7],
        ]);
        let segment = u16::from_le_bytes([table[offset + 8], table[offset + 9]]);
        let start_bus = table[offset + 10];
        let _end_bus = table[offset + 11];

        if segment == 0 && start_bus == 0 && base >= 0x8000_0000 && (base & 0xFFF) == 0 {
            return Some(base);
        }
        offset += 16;
    }
    None
}

/// Classifies `CPUID` leaf `0x1A` `EAX` into Performance (P-core) or Efficiency (E-core / LP-E).
pub const fn classify_cpuid_1a(cpuid_1a_eax: u32) -> HybridCoreType {
    let core_type = ((cpuid_1a_eax >> 24) & 0xFF) as u8;
    match core_type {
        CPUID_1A_CORE_TYPE_CORE => HybridCoreType::Performance,
        CPUID_1A_CORE_TYPE_ATOM => HybridCoreType::Efficiency,
        other => HybridCoreType::Unknown(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_alder_lake_i5_1245u_and_newer_generations() {
        // i5-1245U: Family 6, Model 0x9A (154) -> EAX e.g. 0x000906A4
        let adl = decode_intel_cpuid_eax(0x0009_06A4, true);
        assert_eq!(adl.family, 6);
        assert_eq!(adl.model, 0x9A);
        assert_eq!(adl.generation, ArchGeneration::AlderLake);
        assert!(adl.supports_msr_rapl);
        assert!(adl.supports_client_mchbar_59a0);
        assert_eq!(adl.mchbar_aperture_bytes, 0x20000);

        // Core Ultra 200V Lunar Lake: Family 6, Model 0xBD -> EAX 0x000B06D1
        let lnl = decode_intel_cpuid_eax(0x000B_06D1, true);
        assert_eq!(lnl.model, 0xBD);
        assert_eq!(lnl.generation, ArchGeneration::LunarLake);
        assert!(lnl.supports_msr_rapl);
        assert!(lnl.supports_client_mchbar_59a0);

        // Nova Lake Client: Family 18 (base=0xF, ext=0x03), Model 0x03 -> EAX 0x0030_0F30
        let nvl = decode_intel_cpuid_eax(0x0030_0F30, true);
        assert_eq!(nvl.family, 18);
        assert_eq!(nvl.model, 0x03);
        assert_eq!(nvl.generation, ArchGeneration::NovaLake);
        assert!(nvl.supports_msr_rapl);
        assert!(nvl.supports_client_mchbar_59a0);

        // Haswell Client (0x3C): MSR RAPL enabled, client MCHBAR MMIO disabled
        let hsw = decode_intel_cpuid_eax(0x0003_06C3, true);
        assert_eq!(hsw.generation, ArchGeneration::SandyToBroadwell);
        assert!(hsw.supports_msr_rapl);
        assert!(!hsw.supports_client_mchbar_59a0);

        // Xeon Scalable Sapphire Rapids (0x8F) must disable both MSR and client MCHBAR MMIO
        let xeon = decode_intel_cpuid_eax(0x0008_06F3, true);
        assert_eq!(xeon.generation, ArchGeneration::IntelServerOrLegacy);
        assert!(!xeon.supports_msr_rapl);
        assert!(!xeon.supports_client_mchbar_59a0);

        // Pre-Sandy Bridge Nehalem (0x1A) must NOT attempt MSR 0x606/0x610
        let nhm = decode_intel_cpuid_eax(0x0001_06A5, true);
        assert_eq!(nhm.generation, ArchGeneration::IntelServerOrLegacy);
        assert!(!nhm.supports_msr_rapl);

        // Non-Intel (AMD Ryzen) must disable both MSR and MMIO
        let amd = decode_intel_cpuid_eax(0x00A7_0F41, false);
        assert_eq!(amd.generation, ArchGeneration::NonIntel);
        assert!(!amd.supports_msr_rapl);
        assert!(!amd.supports_client_mchbar_59a0);
    }

    #[test]
    fn decodes_mchbar_across_8th_12th_and_high_42bit_addresses() {
        assert_eq!(decode_mchbar_reg(0xFED1_0001), Some(0xFED1_0000));
        assert_eq!(decode_mchbar_reg(0xFEDC_0001), Some(0xFEDC_0000));
        // 42-bit physical address above 512 GiB (e.g. 1 TiB + 0xFEDC_0000 on 64GB+ Core Ultra)
        assert_eq!(
            decode_mchbar_reg_with_mask(0x0000_0100_FEDC_0001, MCHBAR_ADDR_MASK_42BIT_128K),
            Some(0x0000_0100_FEDC_0000)
        );
        // Disabled bit 0 -> None
        assert_eq!(decode_mchbar_reg(0xFEDC_0000), None);
        // Unmapped PCI 0xFFFF_FFFF_FFFF_FFFF -> None
        assert_eq!(decode_mchbar_reg(u64::MAX), None);
        // Bogus upper reserved bits -> None
        assert_eq!(decode_mchbar_reg(0x00FF_0000_FEDC_0001), None);
    }

    #[test]
    fn validates_pcu_mmio_window_against_msr_606() {
        assert!(validate_pcu_mmio_window(
            0x000A_0E03,
            0x000A_0E03,
            0x001C_8168_00DC_8078
        ));
        // Unmapped all-ones MMIO rejected
        assert!(!validate_pcu_mmio_window(
            0x000A_0E03,
            0x000A_0E03,
            u64::MAX
        ));
        assert!(!validate_pcu_mmio_window(0x000A_0E03, u64::MAX, 0x8078));
        // Zero / disconnected MMIO rejected
        assert!(!validate_pcu_mmio_window(0x000A_0E03, 0x000A_0E03, 0));
        // Mismatched power unit rejected
        assert!(!validate_pcu_mmio_window(0x000A_0E03, 0x000A_0E04, 0x8078));
    }

    #[test]
    fn parses_real_thinkpad_mcfg_table() {
        let mut mcfg = [0u8; 60];
        mcfg[0..4].copy_from_slice(b"MCFG");
        mcfg[44..52].copy_from_slice(&0x0000_0000_C000_0000u64.to_le_bytes());
        mcfg[52..54].copy_from_slice(&0u16.to_le_bytes());
        mcfg[54] = 0;
        mcfg[55] = 255;
        assert_eq!(parse_acpi_mcfg_bus0_ecam(&mcfg), Some(0xC000_0000));
    }

    #[test]
    fn classifies_cpuid_1a_p_and_e_cores() {
        assert_eq!(classify_cpuid_1a(0x4000_0001), HybridCoreType::Performance);
        assert_eq!(classify_cpuid_1a(0x2000_0001), HybridCoreType::Efficiency);
        assert_eq!(classify_cpuid_1a(0), HybridCoreType::Unknown(0));
    }
}
