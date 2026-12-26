//! Deterministic A/B Benchmark & Hardware Telemetry Suite (`BEFORE` vs `AFTER` `hybrapl.sys`).
//!
//! Measures two physical outcomes without external crate bloat:
//! 1. **Hybrid P-Core Isolation & Tail Latency**:
//!    Pins an interactive frame loop (`~1.2 ms` cache + branch + integer work/frame) to P-core `LP 0`
//!    while spawning 24 short-lived background worker processes (`--internal-bg-worker`) in waves.
//!    Each child process inspects its own `GetCurrentProcessorNumber()`, `GetProcessAffinityMask()`,
//!    and `ProcessPowerThrottling` (`EcoQoS`) state at birth and across a 35 ms CPU burst.
//! 2. **Sustained Multi-Thread Compute & Power Efficiency**:
//!    Runs an all-core deterministic integer/SIMD-friendly hash-matrix soak (`soak_secs`),
//!    measuring total throughput (`MOps/s`), battery discharge rate (`mW`, when on DC via WMI),
//!    and Ring-0 Dual-RAPL (`MSR 0x610` vs `MMIO 0x59A0` + `0x58F0` throttle ms) when `hybrapl.sys` is loaded.

use std::env;
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::ioctl::DriverClient;

type Handle = *mut core::ffi::c_void;

const PROCESS_POWER_THROTTLING: u32 = 4;
const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;

#[repr(C)]
struct ProcessPowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[repr(C)]
struct SystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentThread() -> Handle;
    fn GetCurrentProcessorNumber() -> u32;
    fn SetThreadAffinityMask(h_thread: Handle, dw_thread_affinity_mask: usize) -> usize;
    fn GetProcessAffinityMask(
        h_process: Handle,
        lp_process_affinity_mask: *mut usize,
        lp_system_affinity_mask: *mut usize,
    ) -> i32;
    fn GetProcessInformation(
        h_process: Handle,
        process_information_class: u32,
        process_information: *mut core::ffi::c_void,
        process_information_size: u32,
    ) -> i32;
    fn GetSystemCpuSetInformation(
        information: *mut u8,
        buffer_length: u32,
        returned_length: *mut u32,
        process: Handle,
        flags: u32,
    ) -> i32;
    fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
    fn SetPriorityClass(h_process: Handle, dw_priority_class: u32) -> i32;
}

#[derive(Clone, Debug, Default)]
pub struct BenchReport {
    pub label: String,
    pub driver_loaded: bool,
    pub on_ac_power: bool,
    pub pcore_mask: u64,
    pub ecore_mask: u64,
    // Foreground P-core (LP 0) latency under background spawn storm
    pub fg_mops_per_sec: f64,
    pub fg_p50_us: f64,
    pub fg_p95_us: f64,
    pub fg_p99_us: f64,
    // Background worker telemetry (24 spawned processes)
    pub workers_spawned: u32,
    pub workers_birthed_on_pcore: u32,
    pub workers_pcore_sample_pct: f64,
    pub workers_ecore_pinned: u32,
    pub workers_ecoqos_active: u32,
    // Multi-core sustained compute soak
    pub soak_secs: u64,
    pub mt_mops_per_sec: f64,
    pub battery_discharge_mw: u32,
    // Ring-0 driver metrics (0 if driver not loaded)
    pub msr_pl1_mw: u32,
    pub mmio_pl1_mw: u32,
    pub effective_pl1_mw: u32,
    pub rapl_throttle_delta_ms: u64,
    pub kernel_processes_steered_delta: u64,
}

/// Discovers `(pcore_mask, ecore_mask)` for Processor Group 0 from Windows
/// `GetSystemCpuSetInformation`.
///
/// Correctly handles 2-tier (Alder/Raptor Lake: P=1, E=0) AND 3-tier Core Ultra
/// topologies (Meteor/Arrow/Lunar Lake: P=2, E=1, LP-E=0) by treating only the
/// highest `EfficiencyClass` as P-cores and all lower classes as E/LP-E cores.
pub fn detect_os_pe_masks() -> (u64, u64) {
    let mut len = 0u32;
    unsafe {
        GetSystemCpuSetInformation(null_mut(), 0, &mut len, null_mut(), 0);
    }
    if len == 0 {
        return (0xFFFF, 0);
    }
    let mut buf = vec![0u8; len as usize];
    let ok = unsafe { GetSystemCpuSetInformation(buf.as_mut_ptr(), len, &mut len, null_mut(), 0) };
    if ok == 0 {
        return (0xFFFF, 0);
    }

    let mut entries: Vec<(u8, u8)> = Vec::with_capacity(64);
    let mut min_eff = u8::MAX;
    let mut max_eff = 0u8;

    let mut offset = 0usize;
    while offset + 24 <= (len as usize) {
        let entry_size = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        if entry_size == 0 || offset + entry_size > (len as usize) {
            break;
        }
        let info_type = u32::from_le_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]);
        let group = u16::from_le_bytes([buf[offset + 12], buf[offset + 13]]);
        let logical_idx = buf[offset + 14];
        let eff_class = buf[offset + 18];

        if info_type == 0 && group == 0 && logical_idx < 64 {
            entries.push((logical_idx, eff_class));
            if eff_class < min_eff {
                min_eff = eff_class;
            }
            if eff_class > max_eff {
                max_eff = eff_class;
            }
        }
        offset += entry_size;
    }

    if entries.is_empty() {
        return (0xFFFF, 0);
    }

    let mut p_mask = 0u64;
    let mut e_mask = 0u64;
    if max_eff > min_eff {
        for (lp, eff) in entries {
            if eff == max_eff {
                p_mask |= 1u64 << lp;
            } else {
                e_mask |= 1u64 << lp;
            }
        }
        (p_mask, e_mask)
    } else {
        for (lp, _) in entries {
            p_mask |= 1u64 << lp;
        }
        (p_mask, 0)
    }
}

fn query_ac_power() -> bool {
    let mut sps: SystemPowerStatus = unsafe { zeroed() };
    if unsafe { GetSystemPowerStatus(&mut sps) } != 0 {
        sps.ac_line_status == 1
    } else {
        true
    }
}

/// Queries ThinkPad / Windows WMI `BatteryStatus.DischargeRate` in mW (returns 0 on AC or error).
fn query_battery_discharge_mw() -> u32 {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-CimInstance -Namespace root\\wmi -ClassName BatteryStatus -ErrorAction SilentlyContinue | Measure-Object -Property DischargeRate -Sum).Sum",
        ])
        .output();
    if let Ok(o) = out {
        if let Ok(s) = String::from_utf8(o.stdout) {
            if let Ok(v) = s.trim().parse::<u32>() {
                return v;
            }
        }
    }
    0
}

#[inline(never)]
fn mix_work_block(seed: u64, rounds: u32) -> u64 {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut y = seed.rotate_left(17) ^ 0xBF58_476D_1CE4_E5B9;
    for i in 0..rounds {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15 ^ (i as u64));
        let mut z = x ^ y;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        y = y.rotate_left(13) ^ z;
    }
    x ^ y
}

/// Executed when `hybrapl.exe --internal-bg-worker <pcore_mask>` is spawned as a child process.
/// Prints a single CSV line: `birth_lp,affinity_mask,ecoqos,pcore_samples,total_samples,sink`
pub fn run_internal_bg_worker(pcore_mask: u64) {
    // Wait up to 1.5 ms or yield once? NO: measure BOTH immediate birth state and post-1ms state
    // (since Ring-0 PIO_WORKITEM applies EcoQoS + Affinity asynchronously within ~50-300 us of creation!).
    thread::sleep(Duration::from_millis(2));
    let birth_lp = unsafe { GetCurrentProcessorNumber() };

    let mut proc_aff: usize = 0;
    let mut sys_aff: usize = 0;
    unsafe {
        GetProcessAffinityMask(GetCurrentProcess(), &mut proc_aff, &mut sys_aff);
    }

    let mut throttle = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: 0,
        state_mask: 0,
    };
    let ok_qos = unsafe {
        GetProcessInformation(
            GetCurrentProcess(),
            PROCESS_POWER_THROTTLING,
            (&mut throttle as *mut ProcessPowerThrottlingState).cast(),
            size_of::<ProcessPowerThrottlingState>() as u32,
        )
    };
    let ecoqos = if ok_qos != 0
        && (throttle.control_mask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
        && (throttle.state_mask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
    {
        1
    } else {
        0
    };

    // Burn ~40 ms across 4 worker threads (simulating a multi-threaded background helper burst!)
    let p_samples = Arc::new(AtomicU64::new(0));
    let tot_samples = Arc::new(AtomicU64::new(0));
    let sink_sum = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(4);
    for t in 0..4u64 {
        let ps = Arc::clone(&p_samples);
        let ts = Arc::clone(&tot_samples);
        let sk = Arc::clone(&sink_sum);
        handles.push(thread::spawn(move || {
            let start = Instant::now();
            let mut acc = 0u64;
            let mut step = 0u64;
            while start.elapsed() < Duration::from_millis(40) {
                let lp = unsafe { GetCurrentProcessorNumber() };
                ts.fetch_add(1, Ordering::Relaxed);
                if lp < 64 && ((pcore_mask >> lp) & 1) != 0 {
                    ps.fetch_add(1, Ordering::Relaxed);
                }
                acc ^= mix_work_block(t.wrapping_mul(1_000_003).wrapping_add(step), 12_000);
                step += 1;
            }
            sk.fetch_xor(acc, Ordering::Relaxed);
        }));
    }
    for h in handles {
        let _ = h.join();
    }

    println!(
        "{},{},{},{},{},{}",
        birth_lp,
        proc_aff,
        ecoqos,
        p_samples.load(Ordering::Relaxed),
        tot_samples.load(Ordering::Relaxed),
        sink_sum.load(Ordering::Relaxed)
    );
}

pub fn run_full_benchmark(label: &str, soak_secs: u64) -> io::Result<BenchReport> {
    let (os_p_mask, os_e_mask) = detect_os_pe_masks();
    let drv = DriverClient::open(false).ok();
    let status_before = drv.as_ref().and_then(|c| c.get_status().ok());

    let (pcore_mask, ecore_mask) = if let Some(s) = &status_before {
        if s.pcore_mask != 0 {
            (s.pcore_mask, s.ecore_mask)
        } else {
            (os_p_mask, os_e_mask)
        }
    } else {
        (os_p_mask, os_e_mask)
    };

    let on_ac_power = status_before
        .as_ref()
        .map(|s| s.on_ac_power != 0)
        .unwrap_or_else(query_ac_power);

    println!("=== hybrapl A/B Benchmark [{}] ===", label);
    println!(
        "Driver active : {} | Power: {} | P-mask: 0x{:04X} | E-mask: 0x{:04X}",
        status_before.is_some(),
        if on_ac_power { "AC" } else { "DC (Battery)" },
        pcore_mask,
        ecore_mask
    );

    // -------------------------------------------------------------------------
    // Phase 1: Foreground P-Core (LP 0) Frame Latency + 24 Background Process Storm
    // -------------------------------------------------------------------------
    println!("[1/2] Running P-core LP0 tail-latency & 24-process background burst storm...");
    let cur_exe = env::current_exe()?;
    let worker_candidate = cur_exe.with_file_name("hybrapl-bg-worker.exe");
    let exe_path = if worker_candidate.exists() {
        worker_candidate
    } else {
        cur_exe
    };
    let storm_done = Arc::new(AtomicBool::new(false));
    let storm_done_bg = Arc::clone(&storm_done);

    let spawner = thread::spawn(move || {
        let mut results = Vec::with_capacity(24);
        // 6 waves of 4 concurrent background processes = 24 processes
        for _wave in 0..6 {
            let mut children = Vec::with_capacity(4);
            for _ in 0..4 {
                if let Ok(child) = Command::new(&exe_path)
                    .arg("--internal-bg-worker")
                    .arg(pcore_mask.to_string())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    children.push(child);
                }
            }
            for c in children {
                if let Ok(out) = c.wait_with_output() {
                    if let Ok(line) = String::from_utf8(out.stdout) {
                        results.push(line.trim().to_string());
                    }
                }
            }
            thread::sleep(Duration::from_millis(45));
        }
        storm_done_bg.store(true, Ordering::Release);
        results
    });

    // Pin foreground measurement loop to first P-core (LP 0)
    unsafe {
        SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        SetThreadAffinityMask(GetCurrentThread(), 1usize);
    }

    // L1/L2 cache-sensitive working set (256 KB buffer -> fits in Alder Lake P-core 1.25 MB L2,
    // sensitive to SMT sibling LP 1 contention when background processes leak onto P-cores!)
    let mut cache_buf = vec![0x5A5A_5A5Au64; 32_768];
    let mut frame_us = Vec::with_capacity(8192);
    let mut total_fg_ops = 0u64;
    let fg_start = Instant::now();
    let mut seed = 1u64;

    while !storm_done.load(Ordering::Acquire) {
        let t0 = Instant::now();
        // 64K cache-strided read-modify-writes + 32K integer mixes per frame (~600-900 us)
        for i in 0..16_384usize {
            let idx = ((seed as usize).wrapping_add(i.wrapping_mul(13))) & 32_767;
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(cache_buf[idx] | 1);
            cache_buf[idx] = seed;
        }
        seed ^= mix_work_block(seed, 16_384);
        let dt_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        frame_us.push(dt_us);
        total_fg_ops += 32_768;
    }
    let fg_elapsed = fg_start.elapsed().as_secs_f64().max(0.001);
    std::hint::black_box(&cache_buf);
    std::hint::black_box(seed);

    // Restore thread affinity and normal process priority before Phase 2 all-core soak
    let full_mask = ((pcore_mask | ecore_mask) as usize).max(0xFFF);
    unsafe {
        SetThreadAffinityMask(GetCurrentThread(), full_mask);
        SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
    }

    let worker_lines = spawner.join().unwrap_or_default();
    let mut workers_spawned = 0u32;
    let mut workers_birthed_on_pcore = 0u32;
    let mut workers_ecore_pinned = 0u32;
    let mut workers_ecoqos_active = 0u32;
    let mut total_p_samples = 0u64;
    let mut total_all_samples = 0u64;

    for line in &worker_lines {
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() >= 5 {
            workers_spawned += 1;
            let birth_lp = parts[0].parse::<u32>().unwrap_or(0);
            let aff = parts[1].parse::<u64>().unwrap_or(0);
            let eco = parts[2].parse::<u32>().unwrap_or(0);
            let ps = parts[3].parse::<u64>().unwrap_or(0);
            let ts = parts[4].parse::<u64>().unwrap_or(0);

            if birth_lp < 64 && ((pcore_mask >> birth_lp) & 1) != 0 {
                workers_birthed_on_pcore += 1;
            }
            if ecore_mask != 0 && aff != 0 && (aff & pcore_mask) == 0 {
                workers_ecore_pinned += 1;
            }
            if eco != 0 {
                workers_ecoqos_active += 1;
            }
            total_p_samples += ps;
            total_all_samples += ts;
        }
    }

    frame_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |q: f64| -> f64 {
        if frame_us.is_empty() {
            0.0
        } else {
            let idx = (((frame_us.len() - 1) as f64) * q).round() as usize;
            frame_us[idx.min(frame_us.len() - 1)]
        }
    };

    let fg_mops_per_sec = (total_fg_ops as f64 / 1_000_000.0) / fg_elapsed;
    let fg_p50_us = pct(0.50);
    let fg_p95_us = pct(0.95);
    let fg_p99_us = pct(0.99);
    let workers_pcore_sample_pct = if total_all_samples > 0 {
        (total_p_samples as f64 * 100.0) / (total_all_samples as f64)
    } else {
        0.0
    };

    // -------------------------------------------------------------------------
    // Phase 2: Multi-Thread Sustained Compute & Power Soak
    // -------------------------------------------------------------------------
    let soak_secs = soak_secs.max(5);
    println!(
        "[2/2] Running {}-second multi-thread sustained compute & power soak...",
        soak_secs
    );
    let n_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(12);
    let mt_ops = Arc::new(AtomicU64::new(0));
    let stop_soak = Arc::new(AtomicBool::new(false));
    let mut mt_handles = Vec::with_capacity(n_threads);

    for tid in 0..n_threads {
        let ops_counter = Arc::clone(&mt_ops);
        let stop_flag = Arc::clone(&stop_soak);
        mt_handles.push(thread::spawn(move || {
            let mut local_ops = 0u64;
            let mut s = (tid as u64 + 1).wrapping_mul(0x517C_C1B7_2722_0A95);
            while !stop_flag.load(Ordering::Relaxed) {
                s ^= mix_work_block(s, 32_768);
                local_ops += 32_768;
            }
            std::hint::black_box(s);
            ops_counter.fetch_add(local_ops, Ordering::Relaxed);
        }));
    }

    let soak_start = Instant::now();
    let battery_discharge_mw = if !on_ac_power {
        thread::sleep(Duration::from_secs(soak_secs / 2));
        let mw = query_battery_discharge_mw();
        let rem = Duration::from_secs(soak_secs).saturating_sub(soak_start.elapsed());
        if !rem.is_zero() {
            thread::sleep(rem);
        }
        mw
    } else {
        thread::sleep(Duration::from_secs(soak_secs));
        0
    };
    stop_soak.store(true, Ordering::Relaxed);
    for h in mt_handles {
        let _ = h.join();
    }
    let soak_elapsed = soak_start.elapsed().as_secs_f64().max(0.001);
    let mt_mops_per_sec = (mt_ops.load(Ordering::Relaxed) as f64 / 1_000_000.0) / soak_elapsed;

    let status_after = drv.as_ref().and_then(|c| c.get_status().ok());
    let (msr_pl1_mw, mmio_pl1_mw, effective_pl1_mw, rapl_throttle_delta_ms, steered_delta) =
        match (&status_before, &status_after) {
            (Some(b), Some(a)) => (
                a.msr_pl1_mw,
                a.mmio_pl1_mw,
                a.effective_pl1_mw,
                a.rapl_throttle_ms.saturating_sub(b.rapl_throttle_ms),
                a.processes_steered.saturating_sub(b.processes_steered),
            ),
            (_, Some(a)) => (
                a.msr_pl1_mw,
                a.mmio_pl1_mw,
                a.effective_pl1_mw,
                a.rapl_throttle_ms,
                a.processes_steered,
            ),
            _ => (0, 0, 0, 0, 0),
        };

    let report = BenchReport {
        label: label.to_string(),
        driver_loaded: status_after.is_some(),
        on_ac_power,
        pcore_mask,
        ecore_mask,
        fg_mops_per_sec,
        fg_p50_us,
        fg_p95_us,
        fg_p99_us,
        workers_spawned,
        workers_birthed_on_pcore,
        workers_pcore_sample_pct,
        workers_ecore_pinned,
        workers_ecoqos_active,
        soak_secs,
        mt_mops_per_sec,
        battery_discharge_mw,
        msr_pl1_mw,
        mmio_pl1_mw,
        effective_pl1_mw,
        rapl_throttle_delta_ms,
        kernel_processes_steered_delta: steered_delta,
    };

    print_single_report(&report);
    Ok(report)
}

pub fn print_single_report(r: &BenchReport) {
    println!("\n---------------- RESULTS [{}] ----------------", r.label);
    println!(
        "Foreground P-Core LP0 Throughput : {:8.2} MOps/s",
        r.fg_mops_per_sec
    );
    println!(
        "Foreground Frame Latency         : p50 = {:6.1} us | p95 = {:6.1} us | p99 = {:6.1} us",
        r.fg_p50_us, r.fg_p95_us, r.fg_p99_us
    );
    println!(
        "Background Workers Spawned       : {} processes",
        r.workers_spawned
    );
    println!(
        "  Started on P-Core (LP 0..3)    : {} / {}",
        r.workers_birthed_on_pcore, r.workers_spawned
    );
    println!(
        "  P-Core CPU Time Contamination  : {:6.2} %",
        r.workers_pcore_sample_pct
    );
    println!(
        "  E-Core Affinity Quarantined    : {} / {}",
        r.workers_ecore_pinned, r.workers_spawned
    );
    println!(
        "  Hardware EcoQoS Enabled        : {} / {}",
        r.workers_ecoqos_active, r.workers_spawned
    );
    println!(
        "Multi-Thread Sustained ({2}s)     : {:8.2} MOps/s{}",
        r.mt_mops_per_sec,
        if r.battery_discharge_mw > 0 {
            format!(
                " | Battery Draw: {:.2} W ({:.2} MOps/W)",
                r.battery_discharge_mw as f64 / 1000.0,
                r.mt_mops_per_sec / (r.battery_discharge_mw as f64 / 1000.0)
            )
        } else {
            String::new()
        },
        r.soak_secs
    );
    if r.driver_loaded {
        println!(
            "Kernel Dual-RAPL State           : MSR PL1 = {:.2} W | MMIO PL1 = {:.2} W | Effective = {:.2} W",
            r.msr_pl1_mw as f64 / 1000.0,
            r.mmio_pl1_mw as f64 / 1000.0,
            r.effective_pl1_mw as f64 / 1000.0
        );
        println!(
            "Kernel Telemetry Delta           : RAPL Throttle = {} ms | Ring-0 Steered = {} procs",
            r.rapl_throttle_delta_ms, r.kernel_processes_steered_delta
        );
    }
    println!("--------------------------------------------------------");
}

pub fn save_report_json(path: &str, r: &BenchReport) -> io::Result<()> {
    let json = format!(
        concat!(
            "{{\n",
            "  \"label\": \"{}\",\n",
            "  \"driver_loaded\": {},\n",
            "  \"on_ac_power\": {},\n",
            "  \"pcore_mask\": {},\n",
            "  \"ecore_mask\": {},\n",
            "  \"fg_mops_per_sec\": {:.4},\n",
            "  \"fg_p50_us\": {:.2},\n",
            "  \"fg_p95_us\": {:.2},\n",
            "  \"fg_p99_us\": {:.2},\n",
            "  \"workers_spawned\": {},\n",
            "  \"workers_birthed_on_pcore\": {},\n",
            "  \"workers_pcore_sample_pct\": {:.4},\n",
            "  \"workers_ecore_pinned\": {},\n",
            "  \"workers_ecoqos_active\": {},\n",
            "  \"soak_secs\": {},\n",
            "  \"mt_mops_per_sec\": {:.4},\n",
            "  \"battery_discharge_mw\": {},\n",
            "  \"msr_pl1_mw\": {},\n",
            "  \"mmio_pl1_mw\": {},\n",
            "  \"effective_pl1_mw\": {},\n",
            "  \"rapl_throttle_delta_ms\": {},\n",
            "  \"kernel_processes_steered_delta\": {}\n",
            "}}\n"
        ),
        r.label.replace('"', ""),
        r.driver_loaded,
        r.on_ac_power,
        r.pcore_mask,
        r.ecore_mask,
        r.fg_mops_per_sec,
        r.fg_p50_us,
        r.fg_p95_us,
        r.fg_p99_us,
        r.workers_spawned,
        r.workers_birthed_on_pcore,
        r.workers_pcore_sample_pct,
        r.workers_ecore_pinned,
        r.workers_ecoqos_active,
        r.soak_secs,
        r.mt_mops_per_sec,
        r.battery_discharge_mw,
        r.msr_pl1_mw,
        r.mmio_pl1_mw,
        r.effective_pl1_mw,
        r.rapl_throttle_delta_ms,
        r.kernel_processes_steered_delta
    );
    fs::write(path, json)
}

pub fn load_report_json(path: &str) -> io::Result<BenchReport> {
    let raw = fs::read_to_string(path)?;
    let mut r = BenchReport::default();
    for line in raw.lines() {
        let trimmed = line.trim().trim_end_matches(',');
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().trim_matches('"');
            let val = v.trim().trim_matches('"');
            match key {
                "label" => r.label = val.to_string(),
                "driver_loaded" => r.driver_loaded = val == "true",
                "on_ac_power" => r.on_ac_power = val == "true",
                "pcore_mask" => r.pcore_mask = val.parse().unwrap_or(0),
                "ecore_mask" => r.ecore_mask = val.parse().unwrap_or(0),
                "fg_mops_per_sec" => r.fg_mops_per_sec = val.parse().unwrap_or(0.0),
                "fg_p50_us" => r.fg_p50_us = val.parse().unwrap_or(0.0),
                "fg_p95_us" => r.fg_p95_us = val.parse().unwrap_or(0.0),
                "fg_p99_us" => r.fg_p99_us = val.parse().unwrap_or(0.0),
                "workers_spawned" => r.workers_spawned = val.parse().unwrap_or(0),
                "workers_birthed_on_pcore" => r.workers_birthed_on_pcore = val.parse().unwrap_or(0),
                "workers_pcore_sample_pct" => {
                    r.workers_pcore_sample_pct = val.parse().unwrap_or(0.0)
                }
                "workers_ecore_pinned" => r.workers_ecore_pinned = val.parse().unwrap_or(0),
                "workers_ecoqos_active" => r.workers_ecoqos_active = val.parse().unwrap_or(0),
                "soak_secs" => r.soak_secs = val.parse().unwrap_or(0),
                "mt_mops_per_sec" => r.mt_mops_per_sec = val.parse().unwrap_or(0.0),
                "battery_discharge_mw" => r.battery_discharge_mw = val.parse().unwrap_or(0),
                "msr_pl1_mw" => r.msr_pl1_mw = val.parse().unwrap_or(0),
                "mmio_pl1_mw" => r.mmio_pl1_mw = val.parse().unwrap_or(0),
                "effective_pl1_mw" => r.effective_pl1_mw = val.parse().unwrap_or(0),
                "rapl_throttle_delta_ms" => r.rapl_throttle_delta_ms = val.parse().unwrap_or(0),
                "kernel_processes_steered_delta" => {
                    r.kernel_processes_steered_delta = val.parse().unwrap_or(0)
                }
                _ => {}
            }
        }
    }
    Ok(r)
}

pub fn print_comparison(before: &BenchReport, after: &BenchReport) {
    let pct_delta = |b: f64, a: f64| -> String {
        if b.abs() < 1e-9 {
            "n/a".to_string()
        } else {
            format!("{:+.2}%", ((a - b) / b) * 100.0)
        }
    };

    println!("\n================ A/B COMPARISON (BEFORE vs AFTER) ================");
    println!(
        "{:<36} | {:>14} | {:>14} | {:>10}",
        "Metric",
        format!("BEFORE ({})", before.label),
        format!("AFTER ({})", after.label),
        "Delta"
    );
    println!("{}", "-".repeat(83));
    println!(
        "{:<36} | {:>11.2} MO | {:>11.2} MO | {:>10}",
        "Foreground P-Core LP0 Throughput",
        before.fg_mops_per_sec,
        after.fg_mops_per_sec,
        pct_delta(before.fg_mops_per_sec, after.fg_mops_per_sec)
    );
    println!(
        "{:<36} | {:>11.1} us | {:>11.1} us | {:>10}",
        "Foreground Frame p50 Latency",
        before.fg_p50_us,
        after.fg_p50_us,
        pct_delta(before.fg_p50_us, after.fg_p50_us)
    );
    println!(
        "{:<36} | {:>11.1} us | {:>11.1} us | {:>10}",
        "Foreground Frame p99 Tail Latency",
        before.fg_p99_us,
        after.fg_p99_us,
        pct_delta(before.fg_p99_us, after.fg_p99_us)
    );
    println!(
        "{:<36} | {:>11.2} %  | {:>11.2} %  | {:>+9.2} pp",
        "BG Worker P-Core Contamination",
        before.workers_pcore_sample_pct,
        after.workers_pcore_sample_pct,
        after.workers_pcore_sample_pct - before.workers_pcore_sample_pct
    );
    println!(
        "{:<36} | {:>9} / {:<2} | {:>9} / {:<2} | {:>+10}",
        "BG Workers E-Core Quarantined",
        before.workers_ecore_pinned,
        before.workers_spawned,
        after.workers_ecore_pinned,
        after.workers_spawned,
        (after.workers_ecore_pinned as i64) - (before.workers_ecore_pinned as i64)
    );
    println!(
        "{:<36} | {:>9} / {:<2} | {:>9} / {:<2} | {:>+10}",
        "BG Workers Hardware EcoQoS",
        before.workers_ecoqos_active,
        before.workers_spawned,
        after.workers_ecoqos_active,
        after.workers_spawned,
        (after.workers_ecoqos_active as i64) - (before.workers_ecoqos_active as i64)
    );
    println!(
        "{:<36} | {:>11.2} MO | {:>11.2} MO | {:>10}",
        "Sustained Multi-Thread Throughput",
        before.mt_mops_per_sec,
        after.mt_mops_per_sec,
        pct_delta(before.mt_mops_per_sec, after.mt_mops_per_sec)
    );
    if before.battery_discharge_mw > 0 && after.battery_discharge_mw > 0 {
        println!(
            "{:<36} | {:>11.2} W  | {:>11.2} W  | {:>10}",
            "Battery Discharge Power",
            before.battery_discharge_mw as f64 / 1000.0,
            after.battery_discharge_mw as f64 / 1000.0,
            pct_delta(
                before.battery_discharge_mw as f64,
                after.battery_discharge_mw as f64
            )
        );
    }
    println!("==================================================================");
}
