//! Zero-allocation UTF-16 NT path basename matcher and bounded parent-PID
//! tree inheritance tracker for Ring-0 `PsSetCreateProcessNotifyRoutineEx`.

use hybrapl_abi::{
    SteerRule, SteerRuleTable, MAX_RULE_NAME_BYTES, MAX_STEER_RULES, RULE_ECOQOS, RULE_EXEMPT,
    RULE_INHERIT_CHILDREN, RULE_PIN_ECORES_DC, STEER_GLOBAL_AUTO_BG_HEURISTICS,
};

pub const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
pub const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
pub const fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

/// Computes lowercase ASCII FNV-1a 64-bit hash over a byte slice.
pub const fn fnv1a_lower_bytes(bytes: &[u8]) -> u64 {
    let mut h = FNV1A_64_OFFSET;
    let mut i = 0;
    while i < bytes.len() {
        h ^= ascii_lower(bytes[i]) as u64;
        h = h.wrapping_mul(FNV1A_64_PRIME);
        i += 1;
    }
    h
}

/// Builds a normalized `SteerRule` from an executable basename (e.g. `"Discord.exe"`).
/// Strips any leading path separators automatically.
pub fn make_steer_rule(name: &str, flags: u8) -> Option<SteerRule> {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name).trim();
    if base.is_empty() || base.len() > MAX_RULE_NAME_BYTES || flags == 0 {
        return None;
    }
    let mut name_lower = [0u8; MAX_RULE_NAME_BYTES];
    for (i, b) in base.bytes().enumerate() {
        if !b.is_ascii() {
            return None;
        }
        name_lower[i] = ascii_lower(b);
    }
    let len = base.len();
    let hash = fnv1a_lower_bytes(&name_lower[..len]);
    Some(SteerRule {
        name_lower,
        name_len: len as u8,
        flags,
        reserved: [0; 6],
        fnv1a_hash: hash,
    })
}

/// Stack-allocated, NonPaged representation of a Windows NT UTF-16 image path.
///
/// Computed at `PASSIVE_LEVEL` before acquiring any `DISPATCH_LEVEL` spinlock so
/// kernel callbacks never touch `PagedPool` `PS_CREATE_NOTIFY_INFO.ImageFileName`
/// at elevated IRQL.
#[derive(Clone, Copy, Debug)]
pub struct ParsedImagePath {
    pub base_lower: [u8; 64],
    pub base_len: u8,
    pub fnv1a_hash: u64,
    pub auto_bg_match: bool,
    pub valid: bool,
}

impl ParsedImagePath {
    pub const fn empty() -> Self {
        Self {
            base_lower: [0u8; 64],
            base_len: 0,
            fnv1a_hash: 0,
            auto_bg_match: false,
            valid: false,
        }
    }
}

/// Parses a UTF-16 Windows NT image path into a stack-only `ParsedImagePath`
/// with **zero heap allocation**. Safe to call at `PASSIVE_LEVEL` on `PagedPool` buffers.
pub fn parse_utf16_image_path(path_utf16: &[u16]) -> ParsedImagePath {
    if path_utf16.is_empty() {
        return ParsedImagePath::empty();
    }

    // Trim trailing NULs if present
    let mut end = path_utf16.len();
    while end > 0 && path_utf16[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return ParsedImagePath::empty();
    }

    // Find last '\' or '/'
    let mut start = end;
    while start > 0 {
        let ch = path_utf16[start - 1];
        if ch == (b'\\' as u16) || ch == (b'/' as u16) {
            break;
        }
        start -= 1;
    }

    let base_u16 = &path_utf16[start..end];
    if base_u16.is_empty() || base_u16.len() > 64 {
        return ParsedImagePath::empty();
    }

    let mut base_lower = [0u8; 64];
    let mut hash = FNV1A_64_OFFSET;
    for (idx, &unit) in base_u16.iter().enumerate() {
        if unit > 0x7F {
            return ParsedImagePath::empty();
        }
        let lb = ascii_lower(unit as u8);
        base_lower[idx] = lb;
        if idx < MAX_RULE_NAME_BYTES {
            hash ^= lb as u64;
            hash = hash.wrapping_mul(FNV1A_64_PRIME);
        }
    }
    let len = base_u16.len();
    let base_slice = &base_lower[..len];
    let auto_bg_match = !is_protected_system_or_dev_basename(base_slice)
        && (matches_auto_bg_basename(base_slice)
            || matches_auto_bg_path_utf16(&path_utf16[..end], base_slice));

    ParsedImagePath {
        base_lower,
        base_len: len as u8,
        fnv1a_hash: hash,
        auto_bg_match,
        valid: true,
    }
}

/// Evaluates a pre-parsed stack `ParsedImagePath` against `table` (safe at `DISPATCH_LEVEL`).
pub fn match_parsed_image_path(parsed: &ParsedImagePath, table: &SteerRuleTable) -> Option<u8> {
    let count = (table.rule_count as usize).min(MAX_STEER_RULES);
    if !parsed.valid {
        return None;
    }
    let len = parsed.base_len as usize;
    if len <= MAX_RULE_NAME_BYTES && count > 0 {
        let mut i = 0;
        while i < count {
            let r = &table.rules[i];
            if r.fnv1a_hash == parsed.fnv1a_hash
                && (r.name_len as usize) == len
                && r.name_lower[..len] == parsed.base_lower[..len]
            {
                return Some(r.flags);
            }
            i += 1;
        }
    }

    if (table.global_flags & STEER_GLOBAL_AUTO_BG_HEURISTICS) != 0 && parsed.auto_bg_match {
        let f = if table.auto_bg_flags != 0 {
            table.auto_bg_flags
        } else {
            RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN
        };
        return Some(f);
    }

    None
}

/// Extracts the basename from a UTF-16 Windows NT image path
/// (e.g. `\??\C:\Program Files\BOINC\boinc.exe`) and matches it against `table`
/// with **zero heap allocation**.
pub fn match_utf16_image_path(path_utf16: &[u16], table: &SteerRuleTable) -> Option<u8> {
    let parsed = parse_utf16_image_path(path_utf16);
    match_parsed_image_path(&parsed, table)
}

/// Evaluates an executable basename (e.g. from `CreateToolhelp32Snapshot` in Ring 3)
/// against explicit rules and optional `auto_bg_heuristics`. Returns `None` if unmatched
/// or explicitly `RULE_EXEMPT`.
pub fn evaluate_basename_only(basename: &str, table: &SteerRuleTable) -> Option<u8> {
    let trimmed = basename
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(basename)
        .trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let mut u16_buf = [0u16; 64];
    for (i, b) in trimmed.bytes().enumerate() {
        if !b.is_ascii() {
            return None;
        }
        u16_buf[i] = b as u16;
    }
    let flags = match_utf16_image_path(&u16_buf[..trimmed.len()], table)?;
    if (flags & RULE_EXEMPT) != 0 {
        None
    } else {
        Some(flags)
    }
}

#[inline]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn contains_utf16_ascii_lower(haystack_u16: &[u16], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack_u16.len() < needle_lower.len() {
        return false;
    }
    let limit = haystack_u16.len() - needle_lower.len();
    let mut i = 0;
    while i <= limit {
        let mut ok = true;
        let mut j = 0;
        while j < needle_lower.len() {
            let u = haystack_u16[i + j];
            if u > 0x7F || ascii_lower(u as u8) != needle_lower[j] {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return true;
        }
        i += 1;
    }
    false
}

fn is_protected_system_or_dev_basename(base_lower: &[u8]) -> bool {
    const PROTECTED: &[&[u8]] = &[
        b"system",
        b"smss.exe",
        b"csrss.exe",
        b"wininit.exe",
        b"winlogon.exe",
        b"lsass.exe",
        b"services.exe",
        b"svchost.exe",
        b"dwm.exe",
        b"audiodg.exe",
        b"explorer.exe",
        b"sihost.exe",
        b"taskhostw.exe",
        b"fontdrvhost.exe",
        b"conhost.exe",
        b"openconsole.exe",
        b"windowsterminal.exe",
        b"cmd.exe",
        b"powershell.exe",
        b"pwsh.exe",
        b"taskmgr.exe",
        b"hybrapl.exe",
        b"rustc.exe",
        b"cargo.exe",
        b"cl.exe",
        b"link.exe",
        b"lld-link.exe",
        b"msbuild.exe",
    ];
    let mut i = 0;
    while i < PROTECTED.len() {
        if base_lower == PROTECTED[i] {
            return true;
        }
        i += 1;
    }
    false
}

fn matches_auto_bg_basename(base_lower: &[u8]) -> bool {
    if !base_lower.ends_with(b".exe") {
        return false;
    }
    contains_subslice(base_lower, b"updater")
        || base_lower.ends_with(b"update.exe")
        || contains_subslice(base_lower, b"telemetry")
        || contains_subslice(base_lower, b"crashpad")
        || contains_subslice(base_lower, b"crashhandler")
        || contains_subslice(base_lower, b"crashreporter")
        || contains_subslice(base_lower, b"software_reporter_tool")
}

fn matches_auto_bg_path_utf16(path_u16: &[u16], base_lower: &[u8]) -> bool {
    if !base_lower.ends_with(b".exe") {
        return false;
    }
    if contains_utf16_ascii_lower(path_u16, b"\\squirreltemp\\")
        || contains_utf16_ascii_lower(path_u16, b"\\google\\update\\")
        || contains_utf16_ascii_lower(path_u16, b"\\microsoft\\edgeupdate\\")
    {
        return true;
    }
    let in_temp = contains_utf16_ascii_lower(path_u16, b"\\appdata\\local\\temp\\")
        || contains_utf16_ascii_lower(path_u16, b"\\windows\\temp\\");
    in_temp
        && (contains_subslice(base_lower, b"helper")
            || contains_subslice(base_lower, b"update")
            || contains_subslice(base_lower, b"agent"))
}

/// Returns `true` when `parsed` matches an Intel DTT / OEM thermal-power daemon
/// or Windows desktop session startup process (`userinit.exe`, `explorer.exe`) that
/// commonly overwrites `MMIO MCHBAR + 0x59A0` several seconds after `DriverEntry`.
pub fn is_power_daemon_or_shell_trigger(parsed: &ParsedImagePath) -> bool {
    if !parsed.valid {
        return false;
    }
    let base = &parsed.base_lower[..(parsed.base_len as usize)];
    const TRIGGERS: &[&[u8]] = &[
        b"ipfsvc.exe",
        b"ipf_helper.exe",
        b"esif_uf.exe",
        b"xtuservice.exe",
        b"litssvc.exe",
        b"ibmpmsvc.exe",
        b"smartsense.exe",
        b"dzservice.exe",
        b"lenovovantageservice.exe",
        b"asusoptimization.exe",
        b"armourycrate.service.exe",
        b"omencap.exe",
        b"hpsystemeventutilityhost.exe",
        b"userinit.exe",
        b"explorer.exe",
    ];
    let mut i = 0;
    while i < TRIGGERS.len() {
        if base == TRIGGERS[i] {
            return true;
        }
        i += 1;
    }
    false
}

pub const MAX_TRACKED_TREES: usize = 256;

#[derive(Clone, Copy, Debug)]
struct TrackedPid {
    pid: usize,
    flags: u8,
}

/// Fixed-capacity `no_std` tracker for `RULE_INHERIT_CHILDREN` process trees.
pub struct InheritPidTable {
    slots: [TrackedPid; MAX_TRACKED_TREES],
    evict_cursor: usize,
}

impl InheritPidTable {
    pub const fn new() -> Self {
        Self {
            slots: [TrackedPid { pid: 0, flags: 0 }; MAX_TRACKED_TREES],
            evict_cursor: 0,
        }
    }

    pub fn clear(&mut self) {
        self.slots = [TrackedPid { pid: 0, flags: 0 }; MAX_TRACKED_TREES];
        self.evict_cursor = 0;
    }

    pub fn lookup(&self, pid: usize) -> Option<u8> {
        if pid <= 4 {
            return None;
        }
        let mut i = 0;
        while i < MAX_TRACKED_TREES {
            if self.slots[i].pid == pid && self.slots[i].flags != 0 {
                return Some(self.slots[i].flags);
            }
            i += 1;
        }
        None
    }

    pub fn insert(&mut self, pid: usize, flags: u8) {
        if pid <= 4 || (flags & RULE_INHERIT_CHILDREN) == 0 {
            return;
        }
        // Update existing or claim empty slot
        let mut empty_idx = None;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.pid == pid {
                slot.flags = flags;
                return;
            }
            if empty_idx.is_none() && slot.pid == 0 {
                empty_idx = Some(i);
            }
        }
        let target = empty_idx.unwrap_or_else(|| {
            let idx = self.evict_cursor;
            self.evict_cursor = (self.evict_cursor + 1) % MAX_TRACKED_TREES;
            idx
        });
        self.slots[target] = TrackedPid { pid, flags };
    }

    pub fn remove(&mut self, pid: usize) {
        if pid == 0 {
            return;
        }
        for slot in &mut self.slots {
            if slot.pid == pid {
                *slot = TrackedPid { pid: 0, flags: 0 };
            }
        }
    }

    /// Evaluates a pre-parsed `ParsedImagePath` (safe under a `DISPATCH_LEVEL` spinlock)
    /// and records `pid` in the inheritance table if matched with `RULE_INHERIT_CHILDREN`.
    pub fn on_process_create_parsed(
        &mut self,
        pid: usize,
        parent_pid: usize,
        parsed: &ParsedImagePath,
        rules: &SteerRuleTable,
    ) -> Option<u8> {
        let direct = match_parsed_image_path(parsed, rules);
        if let Some(d) = direct {
            if (d & RULE_EXEMPT) != 0 {
                return None;
            }
        }
        let inherited = self.lookup(parent_pid);
        let effective = match (direct, inherited) {
            (Some(d), Some(inh)) => Some(d | inh),
            (Some(d), None) => Some(d),
            (None, Some(inh)) => Some(inh),
            (None, None) => None,
        };
        if let Some(flags) = effective {
            if (flags & RULE_INHERIT_CHILDREN) != 0 {
                self.insert(pid, flags);
            }
        }
        effective
    }

    /// Evaluates a newly created process `(pid, parent_pid, image_path_utf16)` and
    /// records `pid` in the inheritance table if matched with `RULE_INHERIT_CHILDREN`.
    pub fn on_process_create(
        &mut self,
        pid: usize,
        parent_pid: usize,
        image_path_utf16: &[u16],
        rules: &SteerRuleTable,
    ) -> Option<u8> {
        let parsed = parse_utf16_image_path(image_path_utf16);
        self.on_process_create_parsed(pid, parent_pid, &parsed, rules)
    }
}

impl Default for InheritPidTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hybrapl_abi::{RULE_ECOQOS, RULE_PIN_ECORES_DC};

    fn to_utf16(s: &str) -> alloc_less_vec::Buf {
        let mut b = [0u16; 128];
        let mut len = 0;
        for c in s.encode_utf16() {
            b[len] = c;
            len += 1;
        }
        alloc_less_vec::Buf { b, len }
    }

    mod alloc_less_vec {
        pub struct Buf {
            pub b: [u16; 128],
            pub len: usize,
        }
        impl Buf {
            pub fn as_slice(&self) -> &[u16] {
                &self.b[..self.len]
            }
        }
    }

    #[test]
    fn matches_case_insensitive_nt_image_path_and_inherits_children() {
        let mut table = SteerRuleTable::empty();
        table.rules[0] = make_steer_rule(
            "boincmgr.exe",
            RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN,
        )
        .unwrap();
        table.rules[1] = make_steer_rule("steamwebhelper.exe", RULE_ECOQOS).unwrap();
        table.rule_count = 2;

        let mut tree = InheritPidTable::new();

        // Direct match (case-insensitive)
        let p1 = to_utf16(r"\??\C:\Program Files\BOINC\BOINCMGR.EXE");
        let f1 = tree.on_process_create(1200, 700, p1.as_slice(), &table);
        assert_eq!(
            f1,
            Some(RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN)
        );

        // Child scientific worker spawned by PID 1200 inherits E-core + EcoQoS automatically!
        let child =
            to_utf16(r"\Device\HarddiskVolume3\ProgramData\BOINC\projects\einstein_worker.exe");
        let f_child = tree.on_process_create(2400, 1200, child.as_slice(), &table);
        assert_eq!(
            f_child,
            Some(RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN)
        );

        // Unrelated foreground process is untouched
        let game = to_utf16(r"\??\C:\Games\cyberpunk2077.exe");
        assert_eq!(
            tree.on_process_create(3000, 700, game.as_slice(), &table),
            None
        );

        // Exit cleanup removes parent PID 1200
        tree.remove(1200);
        assert_eq!(tree.lookup(1200), None);
    }

    #[test]
    fn exempt_rule_overrides_inheritance_and_auto_bg_heuristics() {
        let mut table = SteerRuleTable::empty();
        table.global_flags = STEER_GLOBAL_AUTO_BG_HEURISTICS;
        table.auto_bg_flags = RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN;
        table.rules[0] = make_steer_rule(
            "Discord.exe",
            RULE_ECOQOS | RULE_PIN_ECORES_DC | RULE_INHERIT_CHILDREN,
        )
        .unwrap();
        table.rules[1] = make_steer_rule("CustomUpdater.exe", RULE_EXEMPT).unwrap();
        table.rule_count = 2;

        let mut tree = InheritPidTable::new();

        // Unknown vendor crashpad & updater caught automatically by heuristics
        let crashpad = to_utf16(r"\??\C:\Users\user\AppData\Local\App\chrome_crashpad_handler.exe");
        assert!(tree
            .on_process_create(500, 100, crashpad.as_slice(), &table)
            .is_some());

        let zoom_upd = to_utf16(r"\??\C:\Users\user\AppData\Roaming\Zoom\ZoomUpdater.exe");
        assert!(tree
            .on_process_create(501, 100, zoom_upd.as_slice(), &table)
            .is_some());

        // Exempt binary is untouched even though its name contains "Updater" AND parent is Discord!
        let disc = to_utf16(r"\??\C:\Users\user\AppData\Local\Discord\Discord.exe");
        assert!(tree
            .on_process_create(600, 100, disc.as_slice(), &table)
            .is_some());

        let exempt_child = to_utf16(r"\??\C:\Tools\CustomUpdater.exe");
        assert_eq!(
            tree.on_process_create(601, 600, exempt_child.as_slice(), &table),
            None
        );

        // Protected OS & compiler processes are never touched by heuristics
        let dwm = to_utf16(r"\??\C:\Windows\System32\dwm.exe");
        assert_eq!(
            tree.on_process_create(700, 100, dwm.as_slice(), &table),
            None
        );

        let lits =
            parse_utf16_image_path(to_utf16(r"\??\C:\Windows\System32\LITSSVC.exe").as_slice());
        let ipf = parse_utf16_image_path(
            to_utf16(r"\??\C:\Windows\System32\DriverStore\FileRepository\ipf\ipfsvc.exe")
                .as_slice(),
        );
        let dwm_parsed = parse_utf16_image_path(dwm.as_slice());
        assert!(is_power_daemon_or_shell_trigger(&lits));
        assert!(is_power_daemon_or_shell_trigger(&ipf));
        assert!(!is_power_daemon_or_shell_trigger(&dwm_parsed));
    }
}
