//! Where and how urgently sloot runs: process priority and which kind of core it may use.
//!
//! Environment (set by the GUI, or by hand): `SLOOT_PRIORITY=normal|low|idle` and
//! `SLOOT_CORES=all|p|e|lpe` (performance cores; efficiency cores; the low-power "ultra efficiency" cores some
//! chips have, like Intel Core Ultra's two LP-E cores). On a chip with one kind of core, `SLOOT_CORES` does nothing.
//! The worker count (`knobs::threads`) follows the cores allowed, so `e` on an 8-E-core chip runs 8 workers.
//! Archives do not depend on any of this.
//!
//! While it runs, `SLOOT_CONTROL=<file>` changes both (the app's Priority and Cores menus): see `watch_control`.
//!
//! Cores are told apart by Windows' efficiency class (higher = faster; Core Ultra: 0 LP-E, 1 E, 2 P) or, on Linux,
//! by /sys/devices/cpu_core, cpu_atom and cpu_lowpower; where the kernel lists the low-power cores among the others
//! (Core Ultra), they are the efficiency cores without an L3 cache. `sloot cpus` prints what was found.

use std::sync::OnceLock;

/// Logical processors by kind (bit i of a mask = logical processor i of the first 64).
#[derive(Default, Clone, Copy, Debug)]
pub struct Layout {
    pub p: u64,
    pub e: u64,
    pub lpe: u64,
}

static CAP: OnceLock<usize> = OnceLock::new();

/// Physical cores (hyperthread pairs counted once; None if unknown). The light engines (fast engine, unpacking) are
/// memory bound and gain nothing from a core's second thread (exp 176 / 180: high on dev, 20 threads 118.8 s,
/// 12 threads 120.9 s with the same bytes and 31 % less CPU time), so they run one worker per physical core.
pub fn physical() -> Option<usize> {
    static P: OnceLock<usize> = OnceLock::new();
    match *P.get_or_init(sys::physical) {
        0 => None,
        n => Some(n),
    }
}

/// Workers the allowed cores can run (None: no restriction applied).
pub fn cap() -> Option<usize> {
    CAP.get().copied()
}

/// Which cores `word` asks for, from the layout. Zero = nothing to restrict (not hybrid, or no such cores).
fn pick(l: Layout, word: &str) -> u64 {
    let hybrid = (l.p != 0) as u8 + (l.e != 0) as u8 + (l.lpe != 0) as u8 >= 2;
    if !hybrid {
        return 0;
    }
    match word {
        "p" | "perf" => l.p,
        "e" | "eff" => {
            if l.e != 0 {
                l.e
            } else {
                l.lpe
            }
        }
        "lpe" | "ultra" => l.lpe,
        _ => 0,
    }
}

/// Core Ultra under Linux: `cpu_atom` holds the E and the LP-E cores. The LP-E cores sit outside the compute die
/// and have no L3 cache, so when only some of the E cores lack one, those are the LP-E cores. (All of them lacking
/// it, as on chips with one kind of efficiency core and no L3 for it, splits nothing.)
#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
fn split_low_power(l: Layout, has_l3: impl Fn(u32) -> bool) -> Layout {
    if l.lpe != 0 {
        return l;
    }
    let without = (0..64).filter(|&i| l.e >> i & 1 == 1 && !has_l3(i)).fold(0u64, |m, i| m | 1 << i);
    if without == 0 || without == l.e {
        return l;
    }
    Layout { e: l.e & !without, lpe: without, ..l }
}

/// Apply `SLOOT_PRIORITY` and `SLOOT_CORES` to this process (call first thing in main).
pub fn apply() {
    let pri = std::env::var("SLOOT_PRIORITY").unwrap_or_default().to_ascii_lowercase();
    if pri == "low" || pri == "idle" {
        set_priority(pri == "idle");
    }
    let cores = std::env::var("SLOOT_CORES").unwrap_or_default().to_ascii_lowercase();
    if !cores.is_empty() && cores != "all" {
        let mask = pick(layout(), &cores);
        if mask != 0 && set_affinity(mask) {
            let _ = CAP.set(mask.count_ones() as usize);
            RESTRICTED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// `SLOOT_CONTROL=<file>`: the file is read every half second while sloot runs. Lines `priority=normal|low|idle`
/// and `cores=all|p|e|lpe`, optionally with `:N` (at most N logical processors of that kind), apply to every
/// thread. The worker count stays what it was at the start: more cores than that do not make more workers.
pub fn watch_control() {
    let Some(path) = std::env::var_os("SLOOT_CONTROL").filter(|v| !v.is_empty()) else { return };
    let all = sys::all_mask();
    std::thread::spawn(move || {
        let mut last = String::new();
        for k in 0u64.. {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let Ok(s) = std::fs::read_to_string(&path) else { continue };
            // applied again every few seconds too: on Linux each thread has its own settings, and threads started
            // since inherit them from whichever thread made them
            if s != last || k % 6 == 0 {
                control(&s, layout(), all);
                last = s;
            }
        }
    });
}

/// The affinity mask a `cores=` value asks for: `all` = every processor; a kind this chip lacks = every processor.
fn cores_mask(v: &str, l: Layout, all: u64) -> u64 {
    let (word, n) = v.split_once(':').map_or((v, 0usize), |(w, n)| (w, n.trim().parse().unwrap_or(0)));
    let word = word.trim().to_ascii_lowercase();
    let mut m = if word == "all" { all } else { pick(l, &word) };
    if m == 0 {
        m = all;
    }
    if n > 0 {
        let mut keep = 0u64;
        for i in 0..64 {
            if keep.count_ones() as usize == n {
                break;
            }
            keep |= m & (1 << i);
        }
        m = keep;
    }
    m
}

/// A `cores=` line has narrowed the processors this run uses.
static RESTRICTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn control(s: &str, l: Layout, all: u64) {
    for line in s.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        match k.trim() {
            "priority" => sys::set_priority_all(match v.trim() {
                "idle" => 2,
                "low" => 1,
                _ => 0,
            }),
            "cores" => {
                let m = cores_mask(v, l, all);
                // "every core" is applied only to undo a restriction made earlier in this run: the masks have 64
                // bits, so on a machine with more logical processors (Windows: more than one processor group) it
                // would confine the run to the first 64, and the app sends it at every start
                if m != 0 && (m != all || RESTRICTED.load(std::sync::atomic::Ordering::Relaxed)) {
                    sys::set_affinity_all(m);
                    RESTRICTED.store(m != all, std::sync::atomic::Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }
}

/// `sloot cpus`: one line, `cpus <logical> p=<n> e=<n> lpe=<n>`.
pub fn cli() -> Result<(), String> {
    let l = layout();
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    // (cores = physical cores; sloot-gui reads p= / e= / lpe= by name)
    println!("cpus {} p={} e={} lpe={} cores={}", n, l.p.count_ones(), l.e.count_ones(), l.lpe.count_ones(), physical().unwrap_or(0));
    Ok(())
}

#[cfg(windows)]
mod sys {
    use super::Layout;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetPriorityClass(h: isize, class: u32) -> i32;
        fn SetProcessAffinityMask(h: isize, mask: usize) -> i32;
        fn GetProcessAffinityMask(h: isize, process: *mut usize, system: *mut usize) -> i32;
        fn GetSystemCpuSetInformation(info: *mut u8, len: u32, returned: *mut u32, process: isize, flags: u32) -> i32;
    }

    pub fn set_priority(idle: bool) {
        // BELOW_NORMAL_PRIORITY_CLASS 0x4000, IDLE_PRIORITY_CLASS 0x40
        unsafe {
            SetPriorityClass(GetCurrentProcess(), if idle { 0x40 } else { 0x4000 });
        }
    }

    pub fn set_affinity(mask: u64) -> bool {
        // SAFETY: plain call with this process' own handle
        unsafe { SetProcessAffinityMask(GetCurrentProcess(), mask as usize) != 0 }
    }

    /// The process' priority class (it covers every thread): 0 normal, 1 below normal, 2 idle.
    pub fn set_priority_all(level: u8) {
        let class = [0x20, 0x4000, 0x40][level.min(2) as usize];
        // SAFETY: plain call with this process' own handle
        unsafe {
            SetPriorityClass(GetCurrentProcess(), class);
        }
    }

    /// The process affinity mask covers every thread.
    pub fn set_affinity_all(mask: u64) {
        set_affinity(mask);
    }

    /// Every processor of the system (group 0).
    pub fn all_mask() -> u64 {
        let (mut p, mut s) = (0usize, 0usize);
        // SAFETY: two out-pointers to locals
        if unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut p, &mut s) } != 0 && s != 0 {
            s as u64
        } else {
            0
        }
    }

    /// Distinct physical cores (CoreIndex) of processor group 0; 0 if unknown.
    pub fn physical() -> usize {
        let mut len = 0u32;
        // SAFETY: as in `layout`
        unsafe {
            GetSystemCpuSetInformation(std::ptr::null_mut(), 0, &mut len, 0, 0);
            if len == 0 {
                return 0;
            }
            let mut buf = vec![0u8; len as usize];
            if GetSystemCpuSetInformation(buf.as_mut_ptr(), len, &mut len, 0, 0) == 0 {
                return 0;
            }
            let mut cores = std::collections::HashSet::new();
            let mut off = 0usize;
            while off + 20 <= len as usize {
                let size = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let kind = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap());
                if size < 20 {
                    break;
                }
                let group = u16::from_le_bytes(buf[off + 12..off + 14].try_into().unwrap());
                if kind == 0 && group == 0 {
                    cores.insert(buf[off + 15]);
                }
                off += size;
            }
            cores.len()
        }
    }

    pub fn layout() -> Layout {
        let mut len = 0u32;
        // SAFETY: the first call only asks for the size; the second fills a buffer of that size
        unsafe {
            GetSystemCpuSetInformation(std::ptr::null_mut(), 0, &mut len, 0, 0);
            if len == 0 {
                return Layout::default();
            }
            let mut buf = vec![0u8; len as usize];
            if GetSystemCpuSetInformation(buf.as_mut_ptr(), len, &mut len, 0, 0) == 0 {
                return Layout::default();
            }
            // entries: size u32, type u32 (0 = cpu set), then Id u32, Group u16, LogicalProcessorIndex u8,
            // CoreIndex u8, LastLevelCacheIndex u8, NumaNodeIndex u8, EfficiencyClass u8, ...
            let mut cpus: Vec<(u8, u8)> = Vec::new(); // (logical index, efficiency class), group 0 only
            let mut off = 0usize;
            while off + 20 <= len as usize {
                let size = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let kind = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap());
                if size < 20 {
                    break;
                }
                let group = u16::from_le_bytes(buf[off + 12..off + 14].try_into().unwrap());
                if kind == 0 && group == 0 {
                    cpus.push((buf[off + 14], buf[off + 18]));
                }
                off += size;
            }
            let mut classes: Vec<u8> = cpus.iter().map(|c| c.1).collect();
            classes.sort();
            classes.dedup();
            let mut l = Layout::default();
            let top = classes.last().copied().unwrap_or(0);
            for (i, c) in cpus {
                if i >= 64 {
                    continue;
                }
                let bit = 1u64 << i;
                if c == top {
                    l.p |= bit;
                } else if classes.len() >= 3 && c == classes[0] {
                    l.lpe |= bit;
                } else {
                    l.e |= bit;
                }
            }
            l
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod sys {
    use super::Layout;
    extern "C" {
        fn setpriority(which: i32, who: u32, prio: i32) -> i32;
        fn sched_setaffinity(pid: i32, size: usize, mask: *const u8) -> i32;
    }

    /// The threads of this process (Linux keeps priority and affinity per thread).
    fn threads() -> Vec<u32> {
        let Ok(dir) = std::fs::read_dir("/proc/self/task") else { return Vec::new() };
        dir.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
    }

    /// 0 normal (nice 0), 1 low (10), 2 idle (19). Going back up needs the right to (CAP_SYS_NICE or RLIMIT_NICE):
    /// without it the threads stay where they are.
    pub fn set_priority_all(level: u8) {
        let nice = [0, 10, 19][level.min(2) as usize];
        for t in threads() {
            // SAFETY: PRIO_PROCESS (0) with a thread id of this process
            unsafe {
                setpriority(0, t, nice);
            }
        }
    }

    pub fn set_affinity_all(mask: u64) {
        let bytes = mask.to_le_bytes();
        for t in threads() {
            // SAFETY: an 8-byte mask, a thread id of this process
            unsafe {
                sched_setaffinity(t as i32, 8, bytes.as_ptr());
            }
        }
    }

    /// The online processors (the first 64).
    pub fn all_mask() -> u64 {
        std::fs::read_to_string("/sys/devices/system/cpu/online").map(|s| ranges(&s)).unwrap_or(0)
    }

    pub fn set_priority(idle: bool) {
        unsafe {
            setpriority(0, 0, if idle { 19 } else { 10 });
        }
    }

    pub fn set_affinity(mask: u64) -> bool {
        let bytes = mask.to_le_bytes();
        // SAFETY: an 8-byte mask (the first 64 processors)
        unsafe { sched_setaffinity(0, 8, bytes.as_ptr()) == 0 }
    }

    /// "0-7,16" -> bits
    fn ranges(s: &str) -> u64 {
        let mut m = 0u64;
        for part in s.trim().split(',').filter(|p| !p.is_empty()) {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            if let (Ok(a), Ok(b)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                for i in a..=b.min(63) {
                    m |= 1 << i;
                }
            }
        }
        m
    }

    /// Distinct (package, core) pairs of the online processors; 0 if unknown.
    pub fn physical() -> usize {
        let mut cores = std::collections::HashSet::new();
        let Ok(dir) = std::fs::read_dir("/sys/devices/system/cpu") else { return 0 };
        for e in dir.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if !n.starts_with("cpu") || !n[3..].bytes().all(|b| b.is_ascii_digit()) || n.len() == 3 {
                continue;
            }
            let t = e.path().join("topology");
            let rd = |f: &str| std::fs::read_to_string(t.join(f)).ok().map(|s| s.trim().to_string());
            if let (Some(c), Some(p)) = (rd("core_id"), rd("physical_package_id")) {
                cores.insert((p, c));
            }
        }
        cores.len()
    }

    pub fn layout() -> Layout {
        let rd = |n: &str| std::fs::read_to_string(format!("/sys/devices/{n}/cpus")).map(|s| ranges(&s)).unwrap_or(0);
        let lpe = rd("cpu_lowpower");
        super::split_low_power(Layout { p: rd("cpu_core"), e: rd("cpu_atom") & !lpe, lpe }, has_l3)
    }

    /// Whether processor `i` has a level 3 cache (true if the cache list cannot be read).
    fn has_l3(i: u32) -> bool {
        let Ok(dir) = std::fs::read_dir(format!("/sys/devices/system/cpu/cpu{i}/cache")) else { return true };
        let levels: Vec<String> = dir.flatten().filter_map(|e| std::fs::read_to_string(e.path().join("level")).ok()).collect();
        levels.is_empty() || levels.iter().any(|l| l.trim() == "3")
    }
}

#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
mod sys {
    use super::Layout;
    pub fn set_priority(_idle: bool) {}
    pub fn set_affinity(_mask: u64) -> bool {
        false
    }
    pub fn set_priority_all(_level: u8) {}
    pub fn set_affinity_all(_mask: u64) {}
    pub fn all_mask() -> u64 {
        0
    }
    pub fn physical() -> usize {
        0
    }
    pub fn layout() -> Layout {
        Layout::default()
    }
}

fn set_priority(idle: bool) {
    sys::set_priority(idle)
}
fn set_affinity(mask: u64) -> bool {
    sys::set_affinity(mask)
}
fn layout() -> Layout {
    sys::layout()
}

/// Windows 11 runs background / unfocused processes under EcoQoS, which parks them on efficiency cores at reduced
/// clocks: compression would run several times slower whenever the console is not the focused window. sloot is a
/// throughput job the user is waiting for, so it opts out of execution-speed throttling.
#[cfg(windows)]
pub fn no_eco_qos() {
    #[repr(C)]
    struct PowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetProcessInformation(h: isize, class: i32, info: *const core::ffi::c_void, size: u32) -> i32;
    }
    // PROCESS_POWER_THROTTLING_CURRENT_VERSION = 1, EXECUTION_SPEED = 1, state 0 = never throttle;
    // ProcessPowerThrottling = 4. Failure (older Windows) is harmless.
    let st = PowerThrottlingState { version: 1, control_mask: 1, state_mask: 0 };
    unsafe {
        SetProcessInformation(GetCurrentProcess(), 4, &st as *const _ as *const core::ffi::c_void, std::mem::size_of::<PowerThrottlingState>() as u32);
    }
}

#[cfg(not(windows))]
pub fn no_eco_qos() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_masks() {
        let l = Layout { p: 0b1111, e: 0b11 << 4, lpe: 0 };
        let all = 0b11_1111;
        assert_eq!(cores_mask("all", l, all), all);
        assert_eq!(cores_mask("p", l, all), 0b1111);
        assert_eq!(cores_mask("p:2", l, all), 0b11);
        assert_eq!(cores_mask("e:1", l, all), 0b1 << 4);
        assert_eq!(cores_mask("lpe", l, all), all); // no LP-E cores: every core
        assert_eq!(cores_mask("all:3", l, all), 0b111);
        assert_eq!(cores_mask("p", Layout { p: 0, e: 0, lpe: 0 }, all), all); // one kind of core
        assert_eq!(cores_mask("junk:x", l, all), all);
    }

    #[test]
    fn picking() {
        let l = Layout { p: 0b11, e: 0xFF << 2, lpe: 0b11 << 10 };
        assert_eq!(pick(l, "p"), 0b11);
        assert_eq!(pick(l, "e"), 0xFF << 2);
        assert_eq!(pick(l, "lpe"), 0b11 << 10);
        assert_eq!(pick(l, "all"), 0);
        // not hybrid: nothing to restrict
        assert_eq!(pick(Layout { p: 0xFF, e: 0, lpe: 0 }, "e"), 0);
    }

    #[test]
    fn low_power_cores_are_those_without_l3() {
        // Core Ultra 5 135U: 2 P cores (4 threads), 8 E, 2 LP-E, the last two without L3
        let l = split_low_power(Layout { p: 0xF, e: 0x3FF << 4, lpe: 0 }, |i| i < 12);
        assert_eq!((l.p, l.e, l.lpe), (0xF, 0xFF << 4, 0b11 << 12));
        // one kind of efficiency core, with or without L3: unchanged
        for l3 in [true, false] {
            let l = split_low_power(Layout { p: 0xF, e: 0xF0, lpe: 0 }, |i| i < 4 || l3);
            assert_eq!((l.e, l.lpe), (0xF0, 0));
        }
    }
}
