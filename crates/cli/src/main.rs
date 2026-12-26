mod bench;
mod ioctl;
mod preset;

use std::env;
use std::fs;
use std::path::Path;
use std::process;

use hybrapl_abi::{
    PowerLimits, PowerProfilePair, SteerRuleTable, ABI_VERSION, BOOT_CFG_POWER_LOADED,
    BOOT_CFG_RULES_LOADED, CAP_HYBRID_PE, CAP_INTEL_CPU, CAP_MMIO_RAPL, CAP_MSR_RAPL,
    CAP_SIMULATION, MAX_STEER_RULES, RULE_ECOQOS, RULE_EXEMPT, RULE_INHERIT_CHILDREN,
    RULE_PIN_ECORES_ALWAYS, RULE_PIN_ECORES_DC, STEER_GLOBAL_AUTO_BG_HEURISTICS,
};
use hybrapl_core::matcher::make_steer_rule;
use hybrapl_core::rapl::{compute_auto_power_profile, SkuPowerBounds};
use ioctl::DriverClient;
use preset::{
    apply_rules_to_existing_processes, load_or_create_config, persist_to_driver_registry,
    DEFAULT_CONFIG_PATH, DEFAULT_HYBRAPL_TOML,
};

fn print_usage() {
    println!(
        "hybrapl - Dual-RAPL (MSR 0x610 + MMIO 0x59A0) Arbiter & Ring-0 Hybrid P/E Steerer\n\n\
         USAGE:\n  \
           hybrapl status\n  \
           hybrapl init [--config <hybrapl.toml>] [--force]\n  \
           hybrapl apply [--config <hybrapl.toml>] [--persist] [--no-existing]\n  \
           hybrapl power --auto [--tau <SEC>] [--msr-only]\n  \
           hybrapl power --ac <PL1_W>/<PL2_W> --dc <PL1_W>/<PL2_W> [--tau <SEC>] [--msr-only]\n  \
           hybrapl restore\n  \
           hybrapl rule list\n  \
           hybrapl rule clear\n  \
           hybrapl rule auto-bg <on|off>\n  \
           hybrapl rule add <exe1> [exe2 ...] [--ecoqos] [--dc-ecores] [--always-ecores] [--inherit] [--exempt]\n  \
           hybrapl bench [--label <NAME>] [--soak-secs <N>] [--out <FILE.json>] [--compare <BEFORE.json>]"
    );
}

fn parse_watt_pair(s: &str) -> Result<(u32, u32), String> {
    let (a, b) = s
        .split_once('/')
        .ok_or_else(|| format!("expected <PL1_W>/<PL2_W>, got '{s}'"))?;
    let pl1_w: f64 = a.parse().map_err(|_| format!("invalid PL1 watts '{a}'"))?;
    let pl2_w: f64 = b.parse().map_err(|_| format!("invalid PL2 watts '{b}'"))?;
    Ok((
        (pl1_w * 1000.0).round() as u32,
        (pl2_w * 1000.0).round() as u32,
    ))
}

fn cmd_status() -> Result<(), String> {
    let client = DriverClient::open(false)
        .map_err(|e| format!("failed to open \\\\.\\HybRapl (is hybrapl.sys loaded?): {e}"))?;
    let s = client
        .get_status()
        .map_err(|e| format!("IOCTL_HYBRAPL_GET_STATUS failed: {e}"))?;

    let is_sim = (s.capabilities & CAP_SIMULATION) != 0;
    let rapl_supported = (s.capabilities & CAP_MSR_RAPL) != 0 || is_sim;
    let mode = if is_sim {
        "SIMULATION (Guest VM Test Backend)"
    } else if (s.capabilities & CAP_MSR_RAPL) != 0 {
        "HARDWARE (Bare-Metal Ring 0)"
    } else {
        "STEERER-ONLY (RAPL unavailable on this CPU)"
    };
    println!("hybrapl.sys ABI v{} [{}]", s.abi_version, mode);
    println!(
        "CPU Family/Model : 0x{:04X} (Gen code {}) | Power Source: {}",
        s.cpu_family_model,
        s.arch_generation,
        if s.on_ac_power != 0 {
            "AC"
        } else {
            "DC (Battery)"
        }
    );
    println!(
        "Capabilities     : Intel={} | MSR_RAPL={} | MMIO_59A0={} | Hybrid_PE={}",
        (s.capabilities & CAP_INTEL_CPU) != 0,
        (s.capabilities & CAP_MSR_RAPL) != 0,
        (s.capabilities & CAP_MMIO_RAPL) != 0,
        (s.capabilities & CAP_HYBRID_PE) != 0
    );
    if s.mchbar_phys_base != 0 {
        println!(
            "MCHBAR Base      : 0x{:012X} (PCU RAPL @ +0x59A0, PerfStatus @ +0x58F0)",
            s.mchbar_phys_base
        );
    }
    println!(
        "Core Masks       : P-Cores = 0x{:08X} | E-Cores = 0x{:08X}",
        s.pcore_mask, s.ecore_mask
    );
    if rapl_supported {
        println!(
            "SKU Power Bounds : TDP = {:.2} W | Min = {:.2} W | Max = {:.2} W",
            s.sku_tdp_mw as f64 / 1000.0,
            s.sku_min_mw as f64 / 1000.0,
            s.sku_max_mw as f64 / 1000.0
        );
        println!(
            "MSR 0x610        : PL1 = {:6.2} W | PL2 = {:6.2} W | Tau = {:5.2} s | Locked = {}",
            s.msr_pl1_mw as f64 / 1000.0,
            s.msr_pl2_mw as f64 / 1000.0,
            s.msr_tau_ms as f64 / 1000.0,
            s.msr_locked != 0
        );
        if (s.capabilities & CAP_MMIO_RAPL) != 0 || is_sim {
            println!(
                "MMIO +0x59A0     : PL1 = {:6.2} W | PL2 = {:6.2} W | Tau = {:5.2} s | Locked = {}",
                s.mmio_pl1_mw as f64 / 1000.0,
                s.mmio_pl2_mw as f64 / 1000.0,
                s.mmio_tau_ms as f64 / 1000.0,
                s.mmio_locked != 0
            );
        }
        println!(
            "EFFECTIVE LIMIT  : PL1 = {:6.2} W | PL2 = {:6.2} W  [min(MSR, MMIO)]",
            s.effective_pl1_mw as f64 / 1000.0,
            s.effective_pl2_mw as f64 / 1000.0
        );
        if s.mmio_pl1_mw > 0 && s.mmio_pl1_mw < s.msr_pl1_mw {
            println!(
                "  [!] Split-Brain Detected: MMIO 0x59A0 ({:.2} W) is clamping below MSR 0x610 ({:.2} W)!",
                s.mmio_pl1_mw as f64 / 1000.0,
                s.msr_pl1_mw as f64 / 1000.0
            );
        }
        println!(
            "Throttle & Therm : RAPL Throttle = {} ms | IA32_THERM_STATUS = 0x{:08X} | EC Clamps Repaired = {}",
            s.rapl_throttle_ms, s.thermal_status_raw, s.ec_clamps_repaired
        );
    } else {
        println!(
            "Dual-RAPL        : Disabled (unsupported or blocked on this CPU; Process Steerer active)"
        );
        if s.thermal_status_raw != 0 {
            println!(
                "Thermal Status   : IA32_THERM_STATUS = 0x{:08X}",
                s.thermal_status_raw
            );
        }
    }
    println!(
        "Process Steerer  : Active Rules = {} | Auto-BG = {} | Inspected = {} | Steered = {} | Dropped = {}",
        s.active_rule_count,
        s.auto_bg_enabled != 0,
        s.processes_inspected,
        s.processes_steered,
        s.workitems_dropped
    );
    println!(
        "Boot Registry    : Power Loaded = {} | Rules Loaded = {}",
        (s.boot_config_loaded & BOOT_CFG_POWER_LOADED) != 0,
        (s.boot_config_loaded & BOOT_CFG_RULES_LOADED) != 0
    );
    Ok(())
}

fn cmd_power(args: &[String]) -> Result<(), String> {
    let mut auto_mode = false;
    let mut ac_pair: Option<(u32, u32)> = None;
    let mut dc_pair: Option<(u32, u32)> = None;
    let mut tau_ms: u32 = 28_000;
    let mut sync_mmio: u8 = 1;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--auto" => auto_mode = true,
            "--ac" => {
                i += 1;
                let val = args.get(i).ok_or("missing value for --ac")?;
                ac_pair = Some(parse_watt_pair(val)?);
            }
            "--dc" => {
                i += 1;
                let val = args.get(i).ok_or("missing value for --dc")?;
                dc_pair = Some(parse_watt_pair(val)?);
            }
            "--tau" => {
                i += 1;
                let sec: f64 = args
                    .get(i)
                    .ok_or("missing value for --tau")?
                    .parse()
                    .map_err(|_| "invalid --tau seconds")?;
                tau_ms = (sec * 1000.0).round() as u32;
            }
            "--msr-only" => sync_mmio = 0,
            other => return Err(format!("unknown power flag '{other}'")),
        }
        i += 1;
    }

    let client = DriverClient::open(true)
        .map_err(|e| format!("failed to open \\\\.\\HybRapl with Administrator rights: {e}"))?;

    let cur_status = client
        .get_status()
        .map_err(|e| format!("IOCTL_HYBRAPL_GET_STATUS failed: {e}"))?;
    if (cur_status.capabilities & (CAP_MSR_RAPL | CAP_SIMULATION)) == 0 {
        return Err(
            "RAPL power control is unavailable on this CPU (driver is running in Steerer-only mode)"
                .to_string(),
        );
    }

    let req = if auto_mode {
        let bounds = SkuPowerBounds {
            tdp_mw: cur_status.sku_tdp_mw,
            min_mw: cur_status.sku_min_mw,
            max_mw: cur_status.sku_max_mw,
        };
        let p = compute_auto_power_profile(bounds, tau_ms, sync_mmio != 0);
        println!(
            "Auto-TDP scaling (SKU TDP = {:.2} W, Max = {:.2} W) -> AC = {:.2}/{:.2} W, DC = {:.2}/{:.2} W",
            bounds.tdp_mw as f64 / 1000.0,
            bounds.max_mw as f64 / 1000.0,
            p.ac.pl1_mw as f64 / 1000.0,
            p.ac.pl2_mw as f64 / 1000.0,
            p.dc.pl1_mw as f64 / 1000.0,
            p.dc.pl2_mw as f64 / 1000.0
        );
        p
    } else {
        if ac_pair.is_none() && dc_pair.is_none() {
            return Err("specify --auto, or at least --ac <PL1/PL2> or --dc <PL1/PL2>".to_string());
        }
        let ac = match ac_pair {
            Some((pl1_mw, pl2_mw)) => PowerLimits {
                pl1_mw,
                pl2_mw,
                tau_ms,
                sync_mmio,
                enabled: 1,
                reserved: [0; 2],
            },
            None => PowerLimits::disabled(),
        };
        let dc = match dc_pair {
            Some((pl1_mw, pl2_mw)) => PowerLimits {
                pl1_mw,
                pl2_mw,
                tau_ms,
                sync_mmio,
                enabled: 1,
                reserved: [0; 2],
            },
            None => ac,
        };
        PowerProfilePair {
            abi_version: ABI_VERSION,
            flags: 0,
            ac,
            dc,
        }
    };

    let s = client
        .set_power_profile(&req)
        .map_err(|e| format!("IOCTL_HYBRAPL_SET_POWER_PROFILE rejected by Ring 0: {e}"))?;
    println!(
        "Applied Dual-RAPL profile -> Effective PL1 = {:.2} W, PL2 = {:.2} W (MSR={:.2}W, MMIO={:.2}W)",
        s.effective_pl1_mw as f64 / 1000.0,
        s.effective_pl2_mw as f64 / 1000.0,
        s.msr_pl1_mw as f64 / 1000.0,
        s.mmio_pl1_mw as f64 / 1000.0
    );
    Ok(())
}

fn cmd_restore() -> Result<(), String> {
    let client = DriverClient::open(true)
        .map_err(|e| format!("failed to open \\\\.\\HybRapl with Administrator rights: {e}"))?;
    let s = client
        .restore_boot_power()
        .map_err(|e| format!("IOCTL_HYBRAPL_RESTORE_BOOT_POWER failed: {e}"))?;
    println!(
        "Restored boot RAPL snapshot -> Effective PL1 = {:.2} W, PL2 = {:.2} W",
        s.effective_pl1_mw as f64 / 1000.0,
        s.effective_pl2_mw as f64 / 1000.0
    );
    Ok(())
}

fn cmd_rule(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    match sub {
        "list" => {
            let client = DriverClient::open(false)
                .map_err(|e| format!("failed to open \\\\.\\HybRapl: {e}"))?;
            let tbl = client
                .get_steer_rules()
                .map_err(|e| format!("get_steer_rules failed: {e}"))?;
            println!(
                "Active Ring-0 steer rules ({} explicit, auto_bg_heuristics={}):",
                tbl.rule_count,
                (tbl.global_flags & STEER_GLOBAL_AUTO_BG_HEURISTICS) != 0
            );
            let limit = (tbl.rule_count as usize).min(MAX_STEER_RULES);
            for (i, r) in tbl.rules[..limit].iter().enumerate() {
                let name = core::str::from_utf8(&r.name_lower[..r.name_len as usize])
                    .unwrap_or("<invalid>");
                if (r.flags & RULE_EXEMPT) != 0 {
                    println!("  [{:2}] {:<28} | EXEMPT (whitelisted)", i, name);
                } else {
                    println!(
                        "  [{:2}] {:<28} | ecoqos={} dc_ecores={} always_ecores={} inherit={}",
                        i,
                        name,
                        (r.flags & RULE_ECOQOS) != 0,
                        (r.flags & RULE_PIN_ECORES_DC) != 0,
                        (r.flags & RULE_PIN_ECORES_ALWAYS) != 0,
                        (r.flags & RULE_INHERIT_CHILDREN) != 0
                    );
                }
            }
            Ok(())
        }
        "clear" => {
            let client = DriverClient::open(true)
                .map_err(|e| format!("failed to open \\\\.\\HybRapl as Admin: {e}"))?;
            client
                .set_steer_rules(&SteerRuleTable::empty())
                .map_err(|e| format!("clear rules failed: {e}"))?;
            println!("Cleared all Ring-0 process steering rules.");
            Ok(())
        }
        "auto-bg" => {
            let mode = args.get(1).map(|s| s.as_str()).unwrap_or("on");
            let enable = match mode {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                other => return Err(format!("expected 'on' or 'off', got '{other}'")),
            };
            let client = DriverClient::open(true)
                .map_err(|e| format!("failed to open \\\\.\\HybRapl as Admin: {e}"))?;
            let mut tbl = client
                .get_steer_rules()
                .unwrap_or_else(|_| SteerRuleTable::empty());
            if enable {
                tbl.global_flags |= STEER_GLOBAL_AUTO_BG_HEURISTICS;
                tbl.auto_bg_flags = RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN;
            } else {
                tbl.global_flags &= !STEER_GLOBAL_AUTO_BG_HEURISTICS;
            }
            client
                .set_steer_rules(&tbl)
                .map_err(|e| format!("set_steer_rules failed: {e}"))?;
            println!("Ring-0 auto-bg updater/crashpad heuristics: {enable}");
            Ok(())
        }
        "add" => {
            let mut names = Vec::new();
            let mut flags = 0u8;
            for a in &args[1..] {
                match a.as_str() {
                    "--ecoqos" => flags |= RULE_ECOQOS,
                    "--dc-ecores" => flags |= RULE_PIN_ECORES_DC,
                    "--always-ecores" => flags |= RULE_PIN_ECORES_ALWAYS,
                    "--inherit" => flags |= RULE_INHERIT_CHILDREN,
                    "--exempt" => flags = RULE_EXEMPT,
                    exe if !exe.starts_with('-') => names.push(exe),
                    other => return Err(format!("unknown rule flag '{other}'")),
                }
            }
            if names.is_empty() {
                return Err("provide at least one executable name (e.g. Discord.exe)".to_string());
            }
            if flags == 0 {
                flags = RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN;
            }
            let client = DriverClient::open(true)
                .map_err(|e| format!("failed to open \\\\.\\HybRapl as Admin: {e}"))?;
            let mut tbl = client
                .get_steer_rules()
                .unwrap_or_else(|_| SteerRuleTable::empty());

            for n in names {
                let rule = make_steer_rule(n, flags).ok_or_else(|| {
                    format!("invalid ASCII process basename '{n}' (max 32 chars)")
                })?;
                let count = (tbl.rule_count as usize).min(MAX_STEER_RULES);
                let mut updated = false;
                for slot in &mut tbl.rules[..count] {
                    if slot.fnv1a_hash == rule.fnv1a_hash && slot.name_len == rule.name_len {
                        *slot = rule;
                        updated = true;
                        break;
                    }
                }
                if !updated {
                    if count >= MAX_STEER_RULES {
                        return Err(format!("rule table full ({MAX_STEER_RULES} rules)"));
                    }
                    tbl.rules[count] = rule;
                    tbl.rule_count = (count + 1) as u32;
                }
            }

            client
                .set_steer_rules(&tbl)
                .map_err(|e| format!("set_steer_rules failed: {e}"))?;
            println!(
                "Loaded {} total steering rules into Ring 0.",
                tbl.rule_count
            );
            Ok(())
        }
        other => Err(format!("unknown rule subcommand '{other}'")),
    }
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let mut label = String::from("run");
    let mut soak_secs = 12u64;
    let mut out_path: Option<String> = None;
    let mut cmp_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--label" => {
                i += 1;
                label = args.get(i).ok_or("missing --label")?.clone();
            }
            "--soak-secs" => {
                i += 1;
                soak_secs = args
                    .get(i)
                    .ok_or("missing --soak-secs")?
                    .parse()
                    .map_err(|_| "invalid --soak-secs")?;
            }
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("missing --out")?.clone());
            }
            "--compare" => {
                i += 1;
                cmp_path = Some(args.get(i).ok_or("missing --compare")?.clone());
            }
            other => return Err(format!("unknown bench flag '{other}'")),
        }
        i += 1;
    }

    let report = bench::run_full_benchmark(&label, soak_secs)
        .map_err(|e| format!("benchmark execution failed: {e}"))?;

    if let Some(p) = &out_path {
        bench::save_report_json(p, &report).map_err(|e| format!("failed to write '{p}': {e}"))?;
        println!("Saved benchmark JSON report to {p}");
    }

    if let Some(cp) = &cmp_path {
        let before = bench::load_report_json(cp)
            .map_err(|e| format!("failed to load baseline '{cp}': {e}"))?;
        bench::print_comparison(&before, &report);
    }

    Ok(())
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut cfg_path = String::from(DEFAULT_CONFIG_PATH);
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                cfg_path = args.get(i).ok_or("missing --config path")?.clone();
            }
            "--force" => force = true,
            other => return Err(format!("unknown init flag '{other}'")),
        }
        i += 1;
    }
    let p = Path::new(&cfg_path);
    if p.exists() && !force {
        return Err(format!(
            "'{}' already exists (pass --force to overwrite with default preset)",
            p.display()
        ));
    }
    fs::write(p, DEFAULT_HYBRAPL_TOML)
        .map_err(|e| format!("failed to write '{}': {e}", p.display()))?;
    println!("Wrote default user configuration to '{}'.", p.display());
    Ok(())
}

fn cmd_apply(args: &[String]) -> Result<(), String> {
    let mut cfg_path = String::from(DEFAULT_CONFIG_PATH);
    let mut persist = false;
    let mut override_no_existing = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                cfg_path = args.get(i).ok_or("missing --config path")?.clone();
            }
            "--persist" => persist = true,
            "--no-existing" => override_no_existing = true,
            other => return Err(format!("unknown apply flag '{other}'")),
        }
        i += 1;
    }

    let path = Path::new(&cfg_path);
    let (cfg, created) = load_or_create_config(path)?;
    if created {
        println!(
            "Created default user preset at '{}' (edit anytime in Notepad).",
            path.display()
        );
    } else {
        println!("Loaded configuration from '{}'.", path.display());
    }

    let client = DriverClient::open(true)
        .map_err(|e| format!("failed to open \\\\.\\HybRapl as Administrator: {e}"))?;
    let init_status = client
        .get_status()
        .map_err(|e| format!("IOCTL_HYBRAPL_GET_STATUS failed: {e}"))?;

    let rules = cfg.build_rule_table()?;
    client
        .set_steer_rules(&rules)
        .map_err(|e| format!("IOCTL_HYBRAPL_SET_STEER_RULES failed: {e}"))?;
    println!(
        "Ring-0 Steerer   : {} rules loaded ({} always-E, {} DC-E, {} exempt, auto_bg={})",
        rules.rule_count,
        cfg.always_ecores.len(),
        cfg.dc_ecores.len(),
        cfg.exempt.len(),
        cfg.auto_bg_heuristics
    );

    let rapl_supported = (init_status.capabilities & (CAP_MSR_RAPL | CAP_SIMULATION)) != 0;
    let mut live_status = init_status;
    let mut persisted_power: Option<PowerProfilePair> = None;

    if rapl_supported {
        let power_pair = cfg.build_power_profile(&init_status);
        match client.set_power_profile(&power_pair) {
            Ok(post_power) => {
                println!(
                    "Dual-RAPL Policy : mode={} | AC={:.2}/{:.2} W | DC={:.2}/{:.2} W -> Active Effective={:.2}/{:.2} W",
                    if cfg.auto_power { "auto (TDP)" } else { "manual" },
                    power_pair.ac.pl1_mw as f64 / 1000.0,
                    power_pair.ac.pl2_mw as f64 / 1000.0,
                    power_pair.dc.pl1_mw as f64 / 1000.0,
                    power_pair.dc.pl2_mw as f64 / 1000.0,
                    post_power.effective_pl1_mw as f64 / 1000.0,
                    post_power.effective_pl2_mw as f64 / 1000.0
                );
                live_status = post_power;
                persisted_power = Some(power_pair);
            }
            Err(e) => {
                eprintln!(
                    "warning: Dual-RAPL limits rejected ({e}); BIOS may have locked MSR/MMIO, continuing with Process Steerer"
                );
            }
        }
    } else {
        println!(
            "Dual-RAPL Policy : skipped (RAPL unavailable on this CPU, running in Steerer-only mode)"
        );
    }

    if cfg.apply_existing && !override_no_existing {
        let on_ac = live_status.on_ac_power != 0;
        match apply_rules_to_existing_processes(&rules, live_status.ecore_mask, on_ac) {
            Ok(sum) => {
                println!(
                    "Live Processes   : scanned {} running -> steered {} background processes ({} system-protected skipped)",
                    sum.scanned,
                    sum.steered.len(),
                    sum.skipped_protected
                );
                for p in sum.steered.iter().take(18) {
                    println!(
                        "    PID {:>6} {:<28} -> EcoQoS={} | E-Core Pinned={}",
                        p.pid, p.name, p.ecoqos, p.ecore_pinned
                    );
                }
                if sum.steered.len() > 18 {
                    println!(
                        "    ... and {} more background processes",
                        sum.steered.len() - 18
                    );
                }
            }
            Err(e) => eprintln!("warning: live process scan failed: {e}"),
        }
    }

    if persist {
        persist_to_driver_registry(
            cfg.auto_power && persisted_power.is_some(),
            persisted_power.as_ref(),
            &rules,
        )?;
        println!(
            "Boot Persistence : saved to HKLM\\SYSTEM\\CurrentControlSet\\Services\\hybrapl\\Parameters (loaded automatically by DriverEntry)."
        );
    }

    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("--internal-bg-worker") {
        let pmask = args
            .get(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x000F);
        bench::run_internal_bg_worker(pmask);
        return;
    }

    let res = match args.first().map(|s| s.as_str()) {
        Some("status") => cmd_status(),
        Some("init") => cmd_init(&args[1..]),
        Some("apply") => cmd_apply(&args[1..]),
        Some("power") => cmd_power(&args[1..]),
        Some("restore") => cmd_restore(),
        Some("rule") => cmd_rule(&args[1..]),
        Some("bench") => cmd_bench(&args[1..]),
        _ => {
            print_usage();
            Ok(())
        }
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}
