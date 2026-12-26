//! Pure integer (`#![no_std]`, zero-float) Intel RAPL register decoding, encoding,
//! Dual-RAPL (`MSR 0x610` + `MMIO MCHBAR+0x59A0`) reconciliation, and safety bounds checking.

use hybrapl_abi::{
    PowerLimits, PowerProfilePair, ABI_VERSION, HARD_CEILING_PL_MW, HARD_FLOOR_PL_MW,
};

pub const MSR_RAPL_POWER_UNIT: u32 = 0x606;
pub const MSR_PKG_POWER_LIMIT: u32 = 0x610;
pub const MSR_PKG_ENERGY_STATUS: u32 = 0x611;
pub const MSR_PKG_POWER_INFO: u32 = 0x614;
pub const MSR_IA32_THERM_STATUS: u32 = 0x19C;

const PL_VALUE_MASK: u64 = 0x7FFF; // bits 14:0 (and 46:32 shifted)
const PL1_ENABLE_BIT: u64 = 1 << 15;
const PL1_CLAMP_BIT: u64 = 1 << 16;
const PL1_TAU_SHIFT: u64 = 17;
const PL1_TAU_MASK: u64 = 0x7F << PL1_TAU_SHIFT; // bits 23:17

const PL2_SHIFT: u64 = 32;
const PL2_ENABLE_BIT: u64 = 1 << 47;
const PL2_CLAMP_BIT: u64 = 1 << 48;
const HIGH_LOCK_BIT: u64 = 1 << 63;

// Writable mask we touch: PL1[14:0], EN1[15], CLAMP1[16], TAU1[23:17], PL2[46:32], EN2[47].
// Everything else (reserved bits 30:24, 62:48, and LOCK bits 31 & 63) is strictly preserved
// and LOCK bits are NEVER set by `hybrapl`.
const MUTABLE_FIELD_MASK: u64 = PL_VALUE_MASK
    | PL1_ENABLE_BIT
    | PL1_CLAMP_BIT
    | PL1_TAU_MASK
    | (PL_VALUE_MASK << PL2_SHIFT)
    | PL2_ENABLE_BIT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaplUnits {
    pub power_shift: u8,  // 1 / 2^power_shift Watts (default 3 -> 125 mW)
    pub energy_shift: u8, // 1 / 2^energy_shift Joules (default 14 -> ~61 uJ)
    pub time_shift: u8,   // 1 / 2^time_shift Seconds (default 10 -> 976.56 us)
}

impl RaplUnits {
    pub const fn from_msr_606(raw: u64) -> Self {
        let p = (raw & 0x0F) as u8;
        let e = ((raw >> 8) & 0x1F) as u8;
        let t = ((raw >> 16) & 0x0F) as u8;
        Self {
            power_shift: if p <= 15 { p } else { 3 },
            energy_shift: if e <= 30 { e } else { 14 },
            time_shift: if t <= 15 { t } else { 10 },
        }
    }

    pub const fn raw_to_mw(self, raw_15bit: u16) -> u32 {
        let num = (raw_15bit as u64) * 1000;
        let half = if self.power_shift > 0 {
            1u64 << (self.power_shift - 1)
        } else {
            0
        };
        ((num + half) >> self.power_shift) as u32
    }

    pub const fn mw_to_raw(self, mw: u32) -> u16 {
        let scaled = ((mw as u64) << self.power_shift) + 500;
        let raw = scaled / 1000;
        if raw == 0 {
            1
        } else if raw > 0x7FFF {
            0x7FFF
        } else {
            raw as u16
        }
    }

    /// Decodes 7-bit RAPL time window `tau_raw` (`bits[6:5] = X`, `bits[4:0] = Y`)
    /// into milliseconds using integer math: `((4 + X) * 2^Y / 4) * (1000 / 2^time_shift)`.
    pub const fn raw_tau_to_ms(self, tau_7bit: u8) -> u32 {
        let x = ((tau_7bit >> 5) & 0x03) as u64;
        let y = (tau_7bit & 0x1F) as u32;
        let numer = (4 + x) * 1000;
        let denom_shift = (self.time_shift as u32) + 2;
        let ms = if y >= denom_shift {
            let sh = y - denom_shift;
            if sh >= 32 {
                u32::MAX as u64
            } else {
                numer.saturating_mul(1u64 << sh)
            }
        } else {
            let sh = denom_shift - y;
            if sh >= 64 {
                0
            } else {
                numer >> sh
            }
        };
        if ms > u32::MAX as u64 {
            u32::MAX
        } else {
            ms as u32
        }
    }

    /// Finds the optimal 7-bit `(X, Y)` encoding across all 128 possible values
    /// minimizing `|decoded_ms - target_ms|` with zero floating-point arithmetic.
    pub fn ms_to_raw_tau(self, target_ms: u32) -> u8 {
        let clamped = if target_ms == 0 { 1000 } else { target_ms };
        let mut best_code = 0u8;
        let mut best_err = u32::MAX;
        let mut code = 0u8;
        while code < 128 {
            let ms = self.raw_tau_to_ms(code);
            let err = ms.abs_diff(clamped);
            if err < best_err {
                best_err = err;
                best_code = code;
                if err == 0 {
                    break;
                }
            }
            code += 1;
        }
        best_code
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedRaplLimit {
    pub pl1_mw: u32,
    pub pl1_enabled: bool,
    pub pl1_clamped: bool,
    pub tau_ms: u32,
    pub pl2_mw: u32,
    pub pl2_enabled: bool,
    pub pl2_clamped: bool,
    pub locked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkuPowerBounds {
    pub tdp_mw: u32,
    pub min_mw: u32,
    pub max_mw: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaplEncodeError {
    RegisterLocked,
    Pl1BelowSafetyFloor { requested_mw: u32, min_mw: u32 },
    Pl2AboveSafetyCeiling { requested_mw: u32, max_mw: u32 },
    Pl1ExceedsPl2 { pl1_mw: u32, pl2_mw: u32 },
}

pub const fn decode_rapl_limit(raw: u64, units: RaplUnits) -> DecodedRaplLimit {
    let pl1_raw = (raw & PL_VALUE_MASK) as u16;
    let pl2_raw = ((raw >> PL2_SHIFT) & PL_VALUE_MASK) as u16;
    let tau_raw = ((raw >> PL1_TAU_SHIFT) & 0x7F) as u8;
    // Per Intel SDM & Linux intel_rapl, PACKAGE_RAPL_LIMIT lock is bit 63 (bit 31 is reserved).
    let locked = (raw & HIGH_LOCK_BIT) != 0;

    DecodedRaplLimit {
        pl1_mw: units.raw_to_mw(pl1_raw),
        pl1_enabled: (raw & PL1_ENABLE_BIT) != 0,
        pl1_clamped: (raw & PL1_CLAMP_BIT) != 0,
        tau_ms: units.raw_tau_to_ms(tau_raw),
        pl2_mw: units.raw_to_mw(pl2_raw),
        pl2_enabled: (raw & PL2_ENABLE_BIT) != 0,
        pl2_clamped: (raw & PL2_CLAMP_BIT) != 0,
        locked,
    }
}

/// Decodes `MSR_PKG_POWER_INFO` (`0x614`) and normalizes zero/bogus firmware fields
/// into safe Ring-0 enforcement bounds. If `MSR 0x614` leaves `TDP == 0`, falls back
/// to the factory `boot_msr_610` PL1 (so 65W/125W desktops are never throttled down to 15W).
pub const fn decode_sku_bounds_with_fallback(
    raw_614: u64,
    boot_msr_610: u64,
    units: RaplUnits,
) -> SkuPowerBounds {
    let tdp_raw = (raw_614 & PL_VALUE_MASK) as u16;
    let min_raw = ((raw_614 >> 16) & PL_VALUE_MASK) as u16;
    let max_raw = ((raw_614 >> 32) & PL_VALUE_MASK) as u16;

    let boot_pl1_mw = if boot_msr_610 != 0 {
        let dec = decode_rapl_limit(boot_msr_610, units);
        if dec.pl1_enabled && dec.pl1_mw >= HARD_FLOOR_PL_MW && dec.pl1_mw <= HARD_CEILING_PL_MW {
            dec.pl1_mw
        } else {
            0
        }
    } else {
        0
    };

    let tdp_mw = if tdp_raw > 0 {
        units.raw_to_mw(tdp_raw)
    } else if boot_pl1_mw > 0 {
        boot_pl1_mw
    } else {
        15_000
    };

    let raw_min_mw = if min_raw > 0 {
        units.raw_to_mw(min_raw)
    } else {
        HARD_FLOOR_PL_MW
    };
    let min_mw = if raw_min_mw < HARD_FLOOR_PL_MW {
        HARD_FLOOR_PL_MW
    } else {
        raw_min_mw
    };

    // Many mobile BIOSes leave MAX_POWER (46:32) as 0 in 0x614; allow up to max(4 * TDP, 65W)
    // capped by HARD_CEILING_PL_MW.
    let fallback_max = if tdp_mw.saturating_mul(4) > 65_000 {
        tdp_mw.saturating_mul(4)
    } else {
        65_000
    };
    let raw_max_mw = if max_raw > 0 {
        let m = units.raw_to_mw(max_raw);
        if m >= tdp_mw {
            m
        } else {
            fallback_max
        }
    } else {
        fallback_max
    };
    let max_mw = if raw_max_mw > HARD_CEILING_PL_MW || raw_max_mw < min_mw {
        HARD_CEILING_PL_MW
    } else {
        raw_max_mw
    };

    SkuPowerBounds {
        tdp_mw,
        min_mw,
        max_mw,
    }
}

/// Decodes `MSR_PKG_POWER_INFO` (`0x614`) without a boot `MSR 0x610` fallback.
pub const fn decode_sku_bounds(raw_614: u64, units: RaplUnits) -> SkuPowerBounds {
    decode_sku_bounds_with_fallback(raw_614, 0, units)
}

/// Computes effective hardware PL1 and PL2 enforced by Intel's PCU:
/// `min(MSR, MMIO)` across enabled limits (`0` if neither is enabled).
pub const fn compute_effective_limits(
    msr: &DecodedRaplLimit,
    mmio: Option<&DecodedRaplLimit>,
) -> (u32, u32) {
    let eff_pl1 = match (msr.pl1_enabled, mmio) {
        (true, Some(m)) if m.pl1_enabled => {
            if msr.pl1_mw < m.pl1_mw {
                msr.pl1_mw
            } else {
                m.pl1_mw
            }
        }
        (true, _) => msr.pl1_mw,
        (false, Some(m)) if m.pl1_enabled => m.pl1_mw,
        _ => 0,
    };

    let eff_pl2 = match (msr.pl2_enabled, mmio) {
        (true, Some(m)) if m.pl2_enabled => {
            if msr.pl2_mw < m.pl2_mw {
                msr.pl2_mw
            } else {
                m.pl2_mw
            }
        }
        (true, _) => msr.pl2_mw,
        (false, Some(m)) if m.pl2_enabled => m.pl2_mw,
        _ => 0,
    };

    (eff_pl1, eff_pl2)
}

/// Read-modify-write encoder for `MSR 0x610` and `MMIO MCHBAR + 0x59A0`.
///
/// Guarantees:
/// - Refuses mutation if `PKG_PWR_LIM_LOCK` (`bit 63`) is already set.
/// - Never sets `bit 63` (and preserves reserved bit 31 and `PL2_CLAMP` from `prev_raw`).
/// - Enforces `bounds.min_mw <= pl1_mw <= pl2_mw <= bounds.max_mw`.
pub fn encode_rapl_limit_rmw(
    prev_raw: u64,
    pl1_mw: u32,
    pl2_mw: u32,
    tau_ms: u32,
    units: RaplUnits,
    bounds: SkuPowerBounds,
) -> Result<u64, RaplEncodeError> {
    if (prev_raw & HIGH_LOCK_BIT) != 0 {
        return Err(RaplEncodeError::RegisterLocked);
    }
    if pl1_mw < bounds.min_mw {
        return Err(RaplEncodeError::Pl1BelowSafetyFloor {
            requested_mw: pl1_mw,
            min_mw: bounds.min_mw,
        });
    }
    if pl1_mw > pl2_mw {
        return Err(RaplEncodeError::Pl1ExceedsPl2 { pl1_mw, pl2_mw });
    }
    if pl2_mw > bounds.max_mw {
        return Err(RaplEncodeError::Pl2AboveSafetyCeiling {
            requested_mw: pl2_mw,
            max_mw: bounds.max_mw,
        });
    }

    let pl1_raw = units.mw_to_raw(pl1_mw) as u64;
    let pl2_raw = units.mw_to_raw(pl2_mw) as u64;
    let tau_raw = units.ms_to_raw_tau(tau_ms) as u64;

    let preserved = prev_raw & !MUTABLE_FIELD_MASK & !HIGH_LOCK_BIT;
    let updated = preserved
        | (pl1_raw & PL_VALUE_MASK)
        | PL1_ENABLE_BIT
        | PL1_CLAMP_BIT
        | ((tau_raw & 0x7F) << PL1_TAU_SHIFT)
        | ((pl2_raw & PL_VALUE_MASK) << PL2_SHIFT)
        | PL2_ENABLE_BIT;

    debug_assert_eq!(updated & HIGH_LOCK_BIT, 0);
    Ok(updated)
}

/// Converts `PACKAGE_RAPL_PERF_STATUS` (`MCHBAR + 0x58F0`) 1/1024-second counts into milliseconds.
pub const fn perf_status_ticks_to_ms(ticks_1024s: u32) -> u64 {
    ((ticks_1024s as u64) * 1000) >> 10
}

#[inline]
const fn round_500mw(mw: u64) -> u32 {
    let r = ((mw + 250) / 500) * 500;
    if r > u32::MAX as u64 {
        u32::MAX
    } else {
        r as u32
    }
}

#[inline]
const fn clamp_u32(val: u32, lo: u32, hi: u32) -> u32 {
    if val < lo {
        lo
    } else if val > hi {
        hi
    } else {
        val
    }
}

/// Computes an automatic AC/DC `PowerProfilePair` from silicon `MSR_PKG_POWER_INFO (0x614)`
/// bounds using pure integer arithmetic:
/// - **DC (Battery):** `PL1 = min(1.00 * TDP, 28 W)`, `PL2 = min(1.65 * DC_PL1, 45 W, SKU_Max)`
/// - **AC (Mobile <= 55 W TDP):** `PL1 = min(1.85 * TDP, SKU_Max)`, `PL2 = min(3.00 * TDP, SKU_Max)`
/// - **AC (Desktop >= 65 W TDP):** `PL1 = min(1.25 * TDP, SKU_Max)`, `PL2 = min(2.05 * TDP, SKU_Max)`
pub const fn compute_auto_power_profile(
    bounds: SkuPowerBounds,
    tau_ms: u32,
    sync_mmio: bool,
) -> PowerProfilePair {
    let eff_tau = if tau_ms == 0 { 28_000 } else { tau_ms };
    let tdp = clamp_u32(bounds.tdp_mw, bounds.min_mw, bounds.max_mw);

    let dc_base = if tdp > 28_000 { 28_000 } else { tdp };
    let dc_pl1 = clamp_u32(dc_base, bounds.min_mw, bounds.max_mw);
    let dc_pl2_raw = round_500mw((dc_pl1 as u64) * 165 / 100);
    let dc_pl2_cap = if bounds.max_mw < 45_000 {
        bounds.max_mw
    } else {
        45_000
    };
    let dc_pl2 = clamp_u32(dc_pl2_raw, dc_pl1, dc_pl2_cap);

    let (ac_pl1_num, ac_pl2_num) = if tdp >= 65_000 {
        (125u64, 205u64)
    } else {
        (185u64, 300u64)
    };
    let ac_pl1_raw = round_500mw((tdp as u64) * ac_pl1_num / 100);
    let ac_pl1 = clamp_u32(ac_pl1_raw, tdp, bounds.max_mw);
    let ac_pl2_raw = round_500mw((tdp as u64) * ac_pl2_num / 100);
    let ac_pl2 = clamp_u32(ac_pl2_raw, ac_pl1, bounds.max_mw);

    let sync = if sync_mmio { 1 } else { 0 };
    PowerProfilePair {
        abi_version: ABI_VERSION,
        flags: 0,
        ac: PowerLimits {
            pl1_mw: ac_pl1,
            pl2_mw: ac_pl2,
            tau_ms: eff_tau,
            sync_mmio: sync,
            enabled: 1,
            reserved: [0; 2],
        },
        dc: PowerLimits {
            pl1_mw: dc_pl1,
            pl2_mw: dc_pl2,
            tau_ms: eff_tau,
            sync_mmio: sync,
            enabled: 1,
            reserved: [0; 2],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_units() -> RaplUnits {
        // PWR_UNIT = 3 (1/8 W = 125 mW), ENERGY_UNIT = 14, TIME_UNIT = 10 (1/1024 s)
        RaplUnits::from_msr_606(0x000A_0E03)
    }

    #[test]
    fn decodes_and_encodes_watts_and_tau_accurately() {
        let u = standard_units();
        assert_eq!(u.mw_to_raw(15_000), 120); // 15W * 8 = 120
        assert_eq!(u.raw_to_mw(120), 15_000);

        let tau_28s = u.ms_to_raw_tau(28_000);
        assert_eq!(u.raw_tau_to_ms(tau_28s), 28_000); // X=3, Y=14 -> (7/4)*16384/1024 = 28.0s exact!
    }

    #[test]
    fn enforces_lock_and_bounds_and_never_sets_lock_bits() {
        let u = standard_units();
        let bounds = SkuPowerBounds {
            tdp_mw: 15_000,
            min_mw: 5_000,
            max_mw: 64_000,
        };

        // Locked register must fail cleanly
        let locked_raw = 0x8000_0000_0000_8078u64;
        assert_eq!(
            encode_rapl_limit_rmw(locked_raw, 20_000, 35_000, 28_000, u, bounds),
            Err(RaplEncodeError::RegisterLocked)
        );

        // Below 5W safety floor must be rejected
        assert!(matches!(
            encode_rapl_limit_rmw(0, 3_000, 35_000, 28_000, u, bounds),
            Err(RaplEncodeError::Pl1BelowSafetyFloor { .. })
        ));

        // Reserved bit 50 and bit 31 in prev_raw must be preserved (bit 31 is not a Package lock),
        // and lock bit 63 must remain 0
        let prev = (1u64 << 50) | (1u64 << 31);
        let encoded = encode_rapl_limit_rmw(prev, 25_000, 45_000, 28_000, u, bounds).unwrap();
        assert_ne!(encoded & (1u64 << 50), 0);
        assert_ne!(encoded & (1u64 << 31), 0);
        assert_eq!(encoded & HIGH_LOCK_BIT, 0);

        let dec = decode_rapl_limit(encoded, u);
        assert_eq!(dec.pl1_mw, 25_000);
        assert_eq!(dec.pl2_mw, 45_000);
        assert_eq!(dec.tau_ms, 28_000);
        assert!(dec.pl1_enabled && dec.pl2_enabled && !dec.locked);
    }

    #[test]
    fn computes_effective_min_of_msr_and_mmio() {
        let u = standard_units();
        let bounds = SkuPowerBounds {
            tdp_mw: 15_000,
            min_mw: 5_000,
            max_mw: 64_000,
        };
        let msr = decode_rapl_limit(
            encode_rapl_limit_rmw(0, 28_000, 45_000, 28_000, u, bounds).unwrap(),
            u,
        );
        let mmio_clamped = decode_rapl_limit(
            encode_rapl_limit_rmw(0, 15_000, 45_000, 28_000, u, bounds).unwrap(),
            u,
        );
        assert_eq!(
            compute_effective_limits(&msr, Some(&mmio_clamped)),
            (15_000, 45_000)
        );
    }

    #[test]
    fn computes_auto_power_profiles_across_intel_skus() {
        // 15W U-series (e.g. Core i5-1245U: TDP=15W, Min=5W, Max=65W)
        let u15 = compute_auto_power_profile(
            SkuPowerBounds {
                tdp_mw: 15_000,
                min_mw: 5_000,
                max_mw: 65_000,
            },
            28_000,
            true,
        );
        assert_eq!((u15.dc.pl1_mw, u15.dc.pl2_mw), (15_000, 25_000));
        assert_eq!((u15.ac.pl1_mw, u15.ac.pl2_mw), (28_000, 45_000));

        // 45W H-series gaming laptop (TDP=45W, Min=5W, Max=115W): DC capped at 28/45W, AC scales to 83.5/115W
        let h45 = compute_auto_power_profile(
            SkuPowerBounds {
                tdp_mw: 45_000,
                min_mw: 5_000,
                max_mw: 115_000,
            },
            28_000,
            true,
        );
        assert_eq!((h45.dc.pl1_mw, h45.dc.pl2_mw), (28_000, 45_000));
        assert_eq!((h45.ac.pl1_mw, h45.ac.pl2_mw), (83_500, 115_000));

        // 125W Desktop K-series (e.g. i9-14900K / Ultra 9 285K): moderate AC PL1=156.5W, PL2=256W <= 350W cap
        let k125 = compute_auto_power_profile(
            SkuPowerBounds {
                tdp_mw: 125_000,
                min_mw: 5_000,
                max_mw: 350_000,
            },
            28_000,
            true,
        );
        assert_eq!((k125.ac.pl1_mw, k125.ac.pl2_mw), (156_500, 256_500));

        // Zero MSR 0x614 falls back to boot MSR 0x610 PL1 instead of throttling a desktop to 15W
        let u = standard_units();
        let boot_125w = encode_rapl_limit_rmw(
            0,
            125_000,
            253_000,
            28_000,
            u,
            SkuPowerBounds {
                tdp_mw: 125_000,
                min_mw: 5_000,
                max_mw: 350_000,
            },
        )
        .unwrap();
        let fb = decode_sku_bounds_with_fallback(0, boot_125w, u);
        assert_eq!(fb.tdp_mw, 125_000);
        assert_eq!(fb.max_mw, 350_000);
    }
}
