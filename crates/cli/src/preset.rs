//! User-facing `hybrapl.toml` preset configuration, retroactive live-process
//! steering (`CreateToolhelp32Snapshot`), and Ring-0 boot registry persistence
//! (`HKLM\SYSTEM\CurrentControlSet\Services\hybrapl\Parameters`).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};

use hybrapl_abi::{
    HybRaplStatus, PowerLimits, PowerProfilePair, SteerRuleTable, ABI_VERSION, MAX_STEER_RULES,
    RULE_ECOQOS, RULE_EXEMPT, RULE_INHERIT_CHILDREN, RULE_PIN_ECORES_ALWAYS, RULE_PIN_ECORES_DC,
    STEER_GLOBAL_AUTO_BG_HEURISTICS,
};
use hybrapl_core::matcher::{evaluate_basename_only, make_steer_rule};
use hybrapl_core::rapl::{compute_auto_power_profile, SkuPowerBounds};

pub const DEFAULT_CONFIG_PATH: &str = "hybrapl.toml";

pub const DEFAULT_HYBRAPL_TOML: &str = r#"# hybrapl configuration (Intel Dual-RAPL & Hybrid P/E-core quarantine)
# Edit freely and apply with:  hybrapl apply --persist

[power]
# "auto" scales safely from silicon TDP (MSR 0x614) on supported Intel client CPUs:
#   DC (Battery)       : PL1 = min(1.00 * TDP, 28 W), PL2 = min(1.65 * DC_PL1, 45 W)
#   AC (Mobile <=55W)  : PL1 = min(1.85 * TDP, SKU_Max), PL2 = min(3.00 * TDP, SKU_Max)
#   AC (Desktop >=65W) : PL1 = min(1.25 * TDP, SKU_Max), PL2 = min(2.05 * TDP, SKU_Max)
# Switch mode = "manual" to enforce explicit ac_watts / dc_watts below.
mode = "auto"
ac_watts = "28/45"
dc_watts = "15/25"
tau_secs = 28
sync_mmio = true

[steerer]
# Automatically catch *updater*, *update.exe*, *telemetry*, *crashpad*, *crashhandler*
auto_bg_heuristics = true
# Also move already-running matching background processes when `hybrapl apply` runs
apply_existing = true

# Background services, indexers, telemetry, and updaters ALWAYS kept on E-cores + EcoQoS:
always_ecores = [
    "TiWorker.exe",
    "MoUsoCoreWorker.exe",
    "CompatTelRunner.exe",
    "SearchIndexer.exe",
    "SearchProtocolHost.exe",
    "SearchFilterHost.exe",
    "GoogleUpdate.exe",
    "MicrosoftEdgeUpdate.exe",
    "BraveSoftwareUpdate.exe",
    "OneDriveStandaloneUpdater.exe",
    "AdobeARM.exe",
    "Widgets.exe",
    "PhoneExperienceHost.exe",
    "GameBarPresenceWriter.exe",
    # Add extra background executables here if needed
]

# Tray messengers & launchers pinned to E-cores on DC battery (+ child WebView/Electron trees),
# and given soft EcoQoS without hard core pinning when plugged into AC charger:
dc_ecores = [
    "Discord.exe",
    "Telegram.exe",
    "OneDrive.exe",
    "Spotify.exe",
    "Teams.exe",
    "ms-teams.exe",
    "Slack.exe",
    "steamwebhelper.exe",
    "EpicWebHelper.exe",
    "Battle.net.exe",
    "WhatsApp.exe",
]

# Whitelist: never quarantine these processes (overrides auto_bg_heuristics & parent inheritance):
exempt = [
    "explorer.exe",
    "dwm.exe",
    "audiodg.exe",
    "Code.exe",
    "cargo.exe",
    "rustc.exe",
]
"#;

#[derive(Clone, Debug)]
pub struct UserConfig {
    pub auto_power: bool,
    pub ac_pl1_mw: u32,
    pub ac_pl2_mw: u32,
    pub dc_pl1_mw: u32,
    pub dc_pl2_mw: u32,
    pub tau_ms: u32,
    pub sync_mmio: bool,
    pub auto_bg_heuristics: bool,
    pub apply_existing: bool,
    pub always_ecores: Vec<String>,
    pub dc_ecores: Vec<String>,
    pub exempt: Vec<String>,
}

impl Default for UserConfig {
    fn default() -> Self {
        parse_hybrapl_toml(DEFAULT_HYBRAPL_TOML).expect("built-in DEFAULT_HYBRAPL_TOML must parse")
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_quotes = !in_quotes;
        } else if bytes[i] == b'#' && !in_quotes {
            return line[..i].trim();
        }
        i += 1;
    }
    line.trim()
}

fn parse_watt_pair_str(s: &str) -> Result<(u32, u32), String> {
    let (a, b) = s
        .split_once('/')
        .ok_or_else(|| format!("expected '<PL1>/<PL2>' watts, got '{s}'"))?;
    let pl1: f64 = a
        .trim()
        .parse()
        .map_err(|_| format!("invalid PL1 watts '{a}'"))?;
    let pl2: f64 = b
        .trim()
        .parse()
        .map_err(|_| format!("invalid PL2 watts '{b}'"))?;
    Ok(((pl1 * 1000.0).round() as u32, (pl2 * 1000.0).round() as u32))
}

fn extract_quoted_items(raw: &str, out: &mut Vec<String>) -> Result<(), String> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            if end >= bytes.len() {
                return Err(format!("unterminated string literal in '{raw}'"));
            }
            let item = raw[start..end].trim();
            if !item.is_empty() {
                out.push(item.to_string());
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    Ok(())
}

pub fn parse_hybrapl_toml(text: &str) -> Result<UserConfig, String> {
    let mut cfg = UserConfig {
        auto_power: true,
        ac_pl1_mw: 28_000,
        ac_pl2_mw: 45_000,
        dc_pl1_mw: 15_000,
        dc_pl2_mw: 25_000,
        tau_ms: 28_000,
        sync_mmio: true,
        auto_bg_heuristics: true,
        apply_existing: true,
        always_ecores: Vec::new(),
        dc_ecores: Vec::new(),
        exempt: Vec::new(),
    };

    let mut section = String::new();
    let mut pending_list_key: Option<String> = None;
    let mut pending_items: Vec<String> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line);
        if line.is_empty() {
            continue;
        }

        if let Some(ref key) = pending_list_key.clone() {
            if let Some(close_pos) = line.find(']') {
                extract_quoted_items(&line[..close_pos], &mut pending_items)?;
                assign_list_field(&mut cfg, &section, key, std::mem::take(&mut pending_items))?;
                pending_list_key = None;
            } else {
                extract_quoted_items(line, &mut pending_items)?;
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }

        let (k_raw, v_raw) = line
            .split_once('=')
            .ok_or_else(|| format!("hybrapl.toml line {line_no}: expected 'key = value'"))?;
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim();

        if let Some(after_open) = val.strip_prefix('[') {
            let mut items = Vec::new();
            if let Some(close_pos) = after_open.find(']') {
                extract_quoted_items(&after_open[..close_pos], &mut items)?;
                assign_list_field(&mut cfg, &section, &key, items)?;
            } else {
                extract_quoted_items(after_open, &mut items)?;
                pending_items = items;
                pending_list_key = Some(key);
            }
            continue;
        }

        let unquoted = val.trim_matches('"').trim();
        match (section.as_str(), key.as_str()) {
            ("power", "mode") => {
                cfg.auto_power = match unquoted.to_ascii_lowercase().as_str() {
                    "auto" => true,
                    "manual" => false,
                    other => {
                        return Err(format!(
                        "line {line_no}: power.mode must be \"auto\" or \"manual\", got '{other}'"
                    ))
                    }
                };
            }
            ("power", "ac_watts") => {
                let (p1, p2) = parse_watt_pair_str(unquoted)
                    .map_err(|e| format!("line {line_no} ac_watts: {e}"))?;
                cfg.ac_pl1_mw = p1;
                cfg.ac_pl2_mw = p2;
            }
            ("power", "dc_watts") => {
                let (p1, p2) = parse_watt_pair_str(unquoted)
                    .map_err(|e| format!("line {line_no} dc_watts: {e}"))?;
                cfg.dc_pl1_mw = p1;
                cfg.dc_pl2_mw = p2;
            }
            ("power", "tau_secs") => {
                let s: f64 = unquoted
                    .parse()
                    .map_err(|_| format!("line {line_no}: invalid tau_secs '{unquoted}'"))?;
                cfg.tau_ms = (s * 1000.0).round() as u32;
            }
            ("power", "sync_mmio") => {
                cfg.sync_mmio = parse_bool(unquoted, line_no)?;
            }
            ("steerer", "auto_bg_heuristics") => {
                cfg.auto_bg_heuristics = parse_bool(unquoted, line_no)?;
            }
            ("steerer", "apply_existing") => {
                cfg.apply_existing = parse_bool(unquoted, line_no)?;
            }
            _ => {
                return Err(format!(
                    "hybrapl.toml line {line_no}: unknown key '{section}.{key}'"
                ))
            }
        }
    }

    if pending_list_key.is_some() {
        return Err("hybrapl.toml: unclosed '[' array at end of file".to_string());
    }

    Ok(cfg)
}

fn parse_bool(s: &str, line_no: usize) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!("line {line_no}: expected true/false, got '{s}'")),
    }
}

fn assign_list_field(
    cfg: &mut UserConfig,
    section: &str,
    key: &str,
    items: Vec<String>,
) -> Result<(), String> {
    match (section, key) {
        ("steerer", "always_ecores") => cfg.always_ecores = items,
        ("steerer", "dc_ecores") => cfg.dc_ecores = items,
        ("steerer", "exempt") => cfg.exempt = items,
        _ => return Err(format!("hybrapl.toml: unknown array key '{section}.{key}'")),
    }
    Ok(())
}

pub fn load_or_create_config(path: &Path) -> Result<(UserConfig, bool), String> {
    if path.exists() {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let cfg = parse_hybrapl_toml(&raw)?;
        Ok((cfg, false))
    } else {
        fs::write(path, DEFAULT_HYBRAPL_TOML)
            .map_err(|e| format!("failed to write default '{}': {e}", path.display()))?;
        let cfg = parse_hybrapl_toml(DEFAULT_HYBRAPL_TOML)?;
        Ok((cfg, true))
    }
}

impl UserConfig {
    pub fn build_power_profile(&self, status: &HybRaplStatus) -> PowerProfilePair {
        if self.auto_power {
            let bounds = SkuPowerBounds {
                tdp_mw: status.sku_tdp_mw,
                min_mw: status.sku_min_mw,
                max_mw: status.sku_max_mw,
            };
            compute_auto_power_profile(bounds, self.tau_ms, self.sync_mmio)
        } else {
            let sync = if self.sync_mmio { 1 } else { 0 };
            PowerProfilePair {
                abi_version: ABI_VERSION,
                flags: 0,
                ac: PowerLimits {
                    pl1_mw: self.ac_pl1_mw,
                    pl2_mw: self.ac_pl2_mw,
                    tau_ms: self.tau_ms,
                    sync_mmio: sync,
                    enabled: 1,
                    reserved: [0; 2],
                },
                dc: PowerLimits {
                    pl1_mw: self.dc_pl1_mw,
                    pl2_mw: self.dc_pl2_mw,
                    tau_ms: self.tau_ms,
                    sync_mmio: sync,
                    enabled: 1,
                    reserved: [0; 2],
                },
            }
        }
    }

    pub fn build_rule_table(&self) -> Result<SteerRuleTable, String> {
        let mut tbl = SteerRuleTable::empty();
        if self.auto_bg_heuristics {
            tbl.global_flags |= STEER_GLOBAL_AUTO_BG_HEURISTICS;
            tbl.auto_bg_flags = RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN;
        }

        // Insert EXEMPT rules first so whitelist entries take top priority
        for name in &self.exempt {
            push_unique_rule(&mut tbl, name, RULE_EXEMPT)?;
        }
        for name in &self.always_ecores {
            push_unique_rule(
                &mut tbl,
                name,
                RULE_ECOQOS | RULE_PIN_ECORES_ALWAYS | RULE_INHERIT_CHILDREN,
            )?;
        }
        for name in &self.dc_ecores {
            push_unique_rule(
                &mut tbl,
                name,
                RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN,
            )?;
        }
        Ok(tbl)
    }
}

fn push_unique_rule(tbl: &mut SteerRuleTable, name: &str, flags: u8) -> Result<(), String> {
    let rule = make_steer_rule(name, flags)
        .ok_or_else(|| format!("invalid process basename '{name}' (ASCII <= 32 chars required)"))?;
    let count = (tbl.rule_count as usize).min(MAX_STEER_RULES);
    for slot in &mut tbl.rules[..count] {
        if slot.fnv1a_hash == rule.fnv1a_hash && slot.name_len == rule.name_len {
            *slot = rule;
            return Ok(());
        }
    }
    if count >= MAX_STEER_RULES {
        return Err(format!(
            "steer rule table limit ({MAX_STEER_RULES}) exceeded while adding '{name}'"
        ));
    }
    tbl.rules[count] = rule;
    tbl.rule_count = (count + 1) as u32;
    Ok(())
}

// Retroactive live-process steering via Toolhelp32 snapshot

type Handle = *mut core::ffi::c_void;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_POWER_THROTTLING: u32 = 4;
const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
struct Win32PowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> Handle;
    fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> Handle;
    fn SetProcessAffinityMask(h_process: Handle, dw_process_affinity_mask: usize) -> i32;
    fn SetProcessInformation(
        h_process: Handle,
        process_information_class: u32,
        process_information: *const core::ffi::c_void,
        process_information_size: u32,
    ) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn CloseHandle(h_object: Handle) -> i32;
}

pub struct SteeredLiveProc {
    pub pid: u32,
    pub name: String,
    pub ecore_pinned: bool,
    pub ecoqos: bool,
}

pub struct RetroactiveSummary {
    pub scanned: usize,
    pub matched: usize,
    pub steered: Vec<SteeredLiveProc>,
    pub skipped_protected: usize,
}

pub fn apply_rules_to_existing_processes(
    table: &SteerRuleTable,
    ecore_mask: u64,
    on_ac: bool,
) -> io::Result<RetroactiveSummary> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }

    let mut procs: Vec<(u32, u32, String)> = Vec::with_capacity(256);
    let mut entry: ProcessEntry32W = unsafe { zeroed() };
    entry.dw_size = size_of::<ProcessEntry32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let nul_pos = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul_pos]);
            procs.push((entry.th32_process_id, entry.th32_parent_process_id, name));
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe {
        CloseHandle(snap);
    }

    let self_pid = unsafe { GetCurrentProcessId() };

    // Build PID -> (parent_pid, direct_flags, is_exempt) map for tree inheritance resolution
    let mut pid_map: HashMap<u32, (u32, Option<u8>, bool)> = HashMap::with_capacity(procs.len());
    for (pid, ppid, name) in &procs {
        let is_exempt = is_explicitly_exempt(name, table);
        let direct = if is_exempt {
            None
        } else {
            evaluate_basename_only(name, table)
        };
        pid_map.insert(*pid, (*ppid, direct, is_exempt));
    }

    let mut summary = RetroactiveSummary {
        scanned: procs.len(),
        matched: 0,
        steered: Vec::new(),
        skipped_protected: 0,
    };

    for (pid, mut cur_ppid, name) in procs {
        if pid <= 4 || pid == self_pid {
            continue;
        }
        let (_, direct, is_exempt) = match pid_map.get(&pid).copied() {
            Some(v) => v,
            None => continue,
        };
        if is_exempt {
            continue;
        }

        // Walk up to 6 ancestor levels for RULE_INHERIT_CHILDREN
        let mut inherited: Option<u8> = None;
        for _ in 0..6 {
            if cur_ppid <= 4 || cur_ppid == pid {
                break;
            }
            if let Some(&(next_ppid, p_direct, p_exempt)) = pid_map.get(&cur_ppid) {
                if p_exempt {
                    break;
                }
                if let Some(pf) = p_direct {
                    if (pf & RULE_INHERIT_CHILDREN) != 0 {
                        inherited = Some(pf);
                        break;
                    }
                }
                cur_ppid = next_ppid;
            } else {
                break;
            }
        }

        let eff_flags = match (direct, inherited) {
            (Some(d), Some(i)) => Some(d | i),
            (Some(d), None) => Some(d),
            (None, Some(i)) => Some(i),
            (None, None) => None,
        };
        let Some(flags) = eff_flags else {
            continue;
        };
        summary.matched += 1;

        let h = unsafe {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if h.is_null() {
            summary.skipped_protected += 1;
            continue;
        }

        let mut eco_ok = false;
        if (flags & RULE_ECOQOS) != 0 {
            let state = Win32PowerThrottlingState {
                version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                state_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            };
            let ok = unsafe {
                SetProcessInformation(
                    h,
                    PROCESS_POWER_THROTTLING,
                    (&state as *const Win32PowerThrottlingState).cast(),
                    size_of::<Win32PowerThrottlingState>() as u32,
                )
            };
            if ok != 0 {
                eco_ok = true;
            }
        }

        let want_pin = ecore_mask != 0
            && ((flags & RULE_PIN_ECORES_ALWAYS) != 0
                || ((flags & RULE_PIN_ECORES_DC) != 0 && !on_ac));
        let mut pin_ok = false;
        if want_pin {
            let ok = unsafe { SetProcessAffinityMask(h, ecore_mask as usize) };
            if ok != 0 {
                pin_ok = true;
            }
        }

        unsafe {
            CloseHandle(h);
        }

        if eco_ok || pin_ok {
            summary.steered.push(SteeredLiveProc {
                pid,
                name,
                ecore_pinned: pin_ok,
                ecoqos: eco_ok,
            });
        } else {
            summary.skipped_protected += 1;
        }
    }

    Ok(summary)
}

fn is_explicitly_exempt(basename: &str, table: &SteerRuleTable) -> bool {
    if let Some(probe) = make_steer_rule(basename, RULE_EXEMPT) {
        let count = (table.rule_count as usize).min(MAX_STEER_RULES);
        for r in &table.rules[..count] {
            if r.fnv1a_hash == probe.fnv1a_hash
                && r.name_len == probe.name_len
                && r.name_lower[..r.name_len as usize] == probe.name_lower[..r.name_len as usize]
            {
                return (r.flags & RULE_EXEMPT) != 0;
            }
        }
    }
    false
}

// Service registry persistence (`HKLM\SYSTEM\CurrentControlSet\Services\hybrapl\Parameters`)

const HKEY_LOCAL_MACHINE: Handle = 0x8000_0002usize as Handle;
const KEY_WRITE: u32 = 0x0002_0006;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(
        h_key: Handle,
        lp_sub_key: *const u16,
        reserved: u32,
        lp_class: *const u16,
        dw_options: u32,
        sam_desired: u32,
        lp_security_attributes: *const core::ffi::c_void,
        phk_result: *mut Handle,
        lpdw_disposition: *mut u32,
    ) -> i32;

    fn RegSetValueExW(
        h_key: Handle,
        lp_value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> i32;

    fn RegDeleteValueW(h_key: Handle, lp_value_name: *const u16) -> i32;

    fn RegCloseKey(h_key: Handle) -> i32;
}

fn wide_nul(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

pub fn persist_to_driver_registry(
    auto_power: bool,
    pair: Option<&PowerProfilePair>,
    rules: &SteerRuleTable,
) -> Result<(), String> {
    let subkey = wide_nul(r"SYSTEM\CurrentControlSet\Services\hybrapl\Parameters");
    let mut hkey: Handle = null_mut();
    let mut disp = 0u32;
    let st = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            null(),
            &mut hkey,
            &mut disp,
        )
    };
    if st != 0 || hkey.is_null() {
        return Err(format!(
            "RegCreateKeyExW(Services\\hybrapl\\Parameters) failed with Win32 error {st} (run as Administrator)"
        ));
    }

    let auto_val: u32 = if auto_power { 1 } else { 0 };
    let st_auto = unsafe {
        RegSetValueExW(
            hkey,
            wide_nul("AutoPower").as_ptr(),
            0,
            REG_DWORD,
            (&auto_val as *const u32).cast::<u8>(),
            4,
        )
    };

    let st_pwr = if let Some(p) = pair {
        unsafe {
            RegSetValueExW(
                hkey,
                wide_nul("PowerProfile").as_ptr(),
                0,
                REG_BINARY,
                (p as *const PowerProfilePair).cast::<u8>(),
                size_of::<PowerProfilePair>() as u32,
            )
        }
    } else {
        // Clear any stale PowerProfile when running in Steerer-only / BIOS-locked mode
        let _ = unsafe { RegDeleteValueW(hkey, wide_nul("PowerProfile").as_ptr()) };
        0
    };

    let st_rules = unsafe {
        RegSetValueExW(
            hkey,
            wide_nul("SteerRules").as_ptr(),
            0,
            REG_BINARY,
            (rules as *const SteerRuleTable).cast::<u8>(),
            size_of::<SteerRuleTable>() as u32,
        )
    };

    unsafe {
        RegCloseKey(hkey);
    }

    if st_auto != 0 || st_pwr != 0 || st_rules != 0 {
        return Err(format!(
            "RegSetValueExW failed (AutoPower={st_auto}, PowerProfile={st_pwr}, SteerRules={st_rules})"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_toml_parses_and_builds_valid_rule_table() {
        let cfg = parse_hybrapl_toml(DEFAULT_HYBRAPL_TOML).unwrap();
        assert!(cfg.auto_power);
        assert!(cfg.auto_bg_heuristics);
        assert!(!cfg.always_ecores.is_empty());

        let tbl = cfg.build_rule_table().unwrap();
        assert!(tbl.rule_count > 10);
        assert!((tbl.rule_count as usize) <= MAX_STEER_RULES);
        assert_ne!(tbl.global_flags & STEER_GLOBAL_AUTO_BG_HEURISTICS, 0);
    }
}
