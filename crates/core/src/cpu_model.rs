//! Cross-generation Intel CPU identification, MCHBAR address decoding,
//! and `CPUID.1Ah` hybrid core-type classification.

/// High-level CPU generation classification for RAPL & MCHBAR support.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchGeneration {
    Unknown = 0,
    NonIntel = 1,
    IntelServerOrLegacy = 2,
    SkylakeToCometLake = 6,   // 6th-10th Gen (14nm, 32KB MCHBAR, non-hybrid)
    IceLakeToRocketLake = 10, // 10th-11th Gen (64KB MCHBAR, non-hybrid)
    TigerLake = 11,           // 11th Gen Mobile (128KB MCHBAR, non-hybrid)
    AlderLake = 12,           // 12th Gen (128KB MCHBAR, Hybrid P+E)
    RaptorLake = 13,          // 13th/14th Gen (128KB MCHBAR, Hybrid P+E)
    MeteorLake = 14,          // Core Ultra Series 1 (128KB MCHBAR, Hybrid P+E+LPE)
    ArrowLake = 15,           // Core Ultra Series 2 H/S/U (128KB MCHBAR, Hybrid)
    LunarLake = 16,           // Core Ultra Series 2 200V (128KB MCHBAR, Hybrid)
    PantherLake = 17,         // Next-gen Client (128KB MCHBAR, Hybrid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuModelInfo {
    pub family: u16,
    pub model: u16,
    pub stepping: u8,
    pub family_model_id: u32,
    pub generation: ArchGeneration,
    pub supports_client_mchbar_59a0: bool,
    pub mchbar_aperture_bytes: usize,
}

/// Mask for extracting physical base of `MCHBAR` from PCI `00:00.0 + 0x48` (64-bit).
/// Per Intel datasheets (6th Gen through Core Ultra 200V Doc 831649), bit 0 is `MCHBAREN`
/// and bits 38:15 hold the 32KB/64KB/128KB-aligned physical base address.
pub const MCHBAR_ENABLE_BIT: u64 = 1 << 0;
pub const MCHBAR_ADDR_MASK: u64 = 0x0000_007F_FFFF_8000;
pub const MCHBAR_PCU_PAGE_OFFSET: u64 = 0x5000;
pub const PCU_PAGE_PERF_STATUS_OFFSET: usize = 0x8F0; // MCHBAR + 0x58F0 (u32, 1/1024s ticks)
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

/// Decodes `CPUID(1).EAX` into `(family, model, stepping)` and maps client Intel models
/// that expose `PACKAGE_RAPL_LIMIT_0_0_0_MCHBAR_PCU` at `MCHBAR + 0x59A0`.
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
            supports_client_mchbar_59a0: false,
            mchbar_aperture_bytes: 0,
        };
    }

    let (generation, supports_client_mchbar_59a0, mchbar_aperture_bytes) = match family_model_id {
        // 6th-10th Gen 14nm Client (Skylake, Kaby Lake, Coffee Lake, Comet Lake)
        0x064E | 0x065E | 0x068E | 0x069E | 0x06A5 | 0x06A6 => {
            (ArchGeneration::SkylakeToCometLake, true, 0x8000)
        }
        // Cannon Lake, Ice Lake Client, Rocket Lake Client
        0x0666 | 0x067D | 0x067E | 0x06A7 => (ArchGeneration::IceLakeToRocketLake, true, 0x10000),
        // 11th Gen Tiger Lake Client
        0x068C | 0x068D => (ArchGeneration::TigerLake, true, 0x20000),
        // 12th Gen Alder Lake Client (Desktop/Mobile/U/N)
        0x0697 | 0x069A | 0x06BE => (ArchGeneration::AlderLake, true, 0x20000),
        // 13th / 14th Gen Raptor Lake Client
        0x06B7 | 0x06BA | 0x06BF => (ArchGeneration::RaptorLake, true, 0x20000),
        // Core Ultra Series 1 (Meteor Lake)
        0x06AA | 0x06AC => (ArchGeneration::MeteorLake, true, 0x20000),
        // Core Ultra Series 2 (Arrow Lake S/H/U)
        0x06B5 | 0x06C5 | 0x06C6 => (ArchGeneration::ArrowLake, true, 0x20000),
        // Core Ultra Series 2 200V (Lunar Lake)
        0x06BD => (ArchGeneration::LunarLake, true, 0x20000),
        // Panther Lake / Wildcat Lake Client
        0x06CC | 0x06D5 => (ArchGeneration::PantherLake, true, 0x20000),
        // Server Xeon (_X / _D / Scalable) or older pre-Skylake: disable client MCHBAR 0x59A0 MMIO!
        _ => (ArchGeneration::IntelServerOrLegacy, false, 0),
    };

    CpuModelInfo {
        family,
        model,
        stepping,
        family_model_id,
        generation,
        supports_client_mchbar_59a0,
        mchbar_aperture_bytes,
    }
}

/// Validates and extracts the physical `MCHBAR` base address from the 64-bit register
/// at PCI `00:00.0` offset `0x48`.
///
/// Returns `None` if `MCHBAREN` (bit 0) is clear, if all bits are `0xFF` (unpopulated bus),
/// or if the physical address falls outside plausible x86_64 MMIO space.
pub const fn decode_mchbar_reg(raw_pci_reg_48: u64) -> Option<u64> {
    if raw_pci_reg_48 == 0 || raw_pci_reg_48 == u64::MAX {
        return None;
    }
    if (raw_pci_reg_48 & MCHBAR_ENABLE_BIT) == 0 {
        return None;
    }
    let base = raw_pci_reg_48 & MCHBAR_ADDR_MASK;
    // Client MCHBAR always resides in PCI/chipset MMIO space (>= 2 GiB, < 512 GiB)
    if base < 0x8000_0000 || base >= 0x0080_0000_0000 {
        return None;
    }
    Some(base)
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
        assert!(adl.supports_client_mchbar_59a0);
        assert_eq!(adl.mchbar_aperture_bytes, 0x20000);

        // Core Ultra 200V Lunar Lake: Family 6, Model 0xBD -> EAX 0x000B06D1
        let lnl = decode_intel_cpuid_eax(0x000B_06D1, true);
        assert_eq!(lnl.model, 0xBD);
        assert_eq!(lnl.generation, ArchGeneration::LunarLake);
        assert!(lnl.supports_client_mchbar_59a0);

        // Xeon Scalable Sapphire Rapids (0x8F) must NOT map client MCHBAR 0x59A0
        let xeon = decode_intel_cpuid_eax(0x0008_06F3, true);
        assert_eq!(xeon.generation, ArchGeneration::IntelServerOrLegacy);
        assert!(!xeon.supports_client_mchbar_59a0);

        // Non-Intel (AMD Ryzen) must NOT map client MCHBAR 0x59A0
        let amd = decode_intel_cpuid_eax(0x00A7_0F41, false);
        assert_eq!(amd.generation, ArchGeneration::NonIntel);
        assert!(!amd.supports_client_mchbar_59a0);
    }

    #[test]
    fn decodes_mchbar_across_8th_and_12th_gen() {
        assert_eq!(decode_mchbar_reg(0xFED1_0001), Some(0xFED1_0000));
        assert_eq!(decode_mchbar_reg(0xFEDC_0001), Some(0xFEDC_0000));
        // Disabled bit 0 -> None
        assert_eq!(decode_mchbar_reg(0xFEDC_0000), None);
        // Unmapped PCI 0xFFFF_FFFF_FFFF_FFFF -> None
        assert_eq!(decode_mchbar_reg(u64::MAX), None);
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
