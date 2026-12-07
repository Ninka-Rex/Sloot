//! Exp 187 / 220: large pages for the big model tables. Every allocation of `TH` bytes or more goes straight to the
//! operating system, on 2 MB pages (far fewer TLB misses on the random table lookups) where the system allows it,
//! else on ordinary pages. Smaller blocks go to the wrapped allocator. Only where memory comes from changes, never its
//! contents (the memory starts zeroed, as `alloc_zeroed` requires), so archives are identical either way.
//!
//! - Windows: VirtualAlloc with MEM_LARGE_PAGE when the account holds "Lock pages in memory" (SeLockMemoryPrivilege)
//!   and the system has contiguous memory. The pages are committed and locked up front.
//! - Linux: mmap, aligned to 2 MB, then madvise(MADV_HUGEPAGE) (transparent huge pages). No privilege and no setup
//!   where the system's mode is `madvise` or `always`; with `never` the system administrator has to change it.
//!   The memory is not locked and still committed lazily.
//!
//! `SLOOT_NOLARGE=1` turns it off; `SLOOT_LPSTAT=1` prints how many blocks got large pages. When big blocks ran on
//! ordinary pages only because the system does not allow large pages, a one-line note (`notice`) says what that costs
//! and how to enable them (terminal only; `SLOOT_NONOTICE=1` hides it).

use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::*};

const TH: usize = 32 << 20;
const MAXALIGN: usize = 1 << 16;
/// Windows only (exp 243): blocks from here up to `TH` come from VirtualAlloc on ordinary pages. The default heap
/// keeps every block of about 0.5 MB and more on one list under one lock, and with thousands of them alive (the
/// unwrapped contents of a disk image, 8 GB in 60,000 pieces) each allocation and release slowed to a crawl: the same
/// work took 5 times as long with 2 GB held, and a 3 GB image ran on 3 of 20 cores.
#[cfg(windows)]
const MID: usize = 64 << 10;
#[cfg(not(windows))]
const MID: usize = usize::MAX;

/// Big blocks from the operating system (64 KB aligned or better), the rest from `A`.
pub struct Big<A>(pub A);

// Windows: 0 = not checked yet, 1 = unavailable, else the large page size.
// Linux: 0 = not read yet, 1 = never, 2 = madvise, 3 = always, 4 = no such setting (kernel without THP).
static LP: AtomicUsize = AtomicUsize::new(0);
static N_LARGE: AtomicU64 = AtomicU64::new(0);
static N_SMALL: AtomicU64 = AtomicU64::new(0);
static B_LARGE: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn big(l: &Layout) -> bool {
    l.size() >= TH && l.align() <= MAXALIGN
}

/// Between `MID` and `TH`: ordinary pages straight from the system (Windows).
#[inline(always)]
fn mid(l: &Layout) -> bool {
    l.size() >= MID && l.size() < TH && l.align() <= MAXALIGN
}

/// The Linux THP mode from the text of `/sys/kernel/mm/transparent_hugepage/enabled` ("always [madvise] never"):
/// 1 = never, 2 = madvise, 3 = always.
#[cfg(any(test, target_os = "linux"))]
fn parse_thp(text: &[u8]) -> usize {
    let Some(a) = text.iter().position(|&b| b == b'[') else { return 1 };
    let Some(n) = text[a..].iter().position(|&b| b == b']') else { return 1 };
    match &text[a + 1..a + n] {
        b"always" => 3,
        b"madvise" => 2,
        _ => 1,
    }
}

// ---------------------------------------------------------------------------------------------------- Windows

#[cfg(windows)]
mod os {
    use super::*;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const MEM_LARGE_PAGE: u32 = 0x2000_0000;
    const PAGE_READWRITE: u32 = 0x04;

    #[repr(C)]
    struct Luid {
        low: u32,
        high: i32,
    }
    #[repr(C)]
    struct TokenPrivileges {
        count: u32,
        luid: Luid,
        attr: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualAlloc(addr: *mut u8, size: usize, ty: u32, prot: u32) -> *mut u8;
        fn VirtualFree(addr: *mut u8, size: usize, ty: u32) -> i32;
        fn GetLargePageMinimum() -> usize;
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
        fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(p: isize, access: u32, tok: *mut *mut core::ffi::c_void) -> i32;
        fn LookupPrivilegeValueW(sys: *const u16, name: *const u16, luid: *mut Luid) -> i32;
        fn AdjustTokenPrivileges(tok: *mut core::ffi::c_void, disable: i32, new: *const TokenPrivileges, len: u32, prev: *mut u8, ret: *mut u32) -> i32;
    }

    /// A UTF-16, NUL-terminated copy of an ASCII literal, on the stack (no heap use inside the allocator).
    fn wide<const N: usize>(s: &str) -> [u16; N] {
        let mut w = [0u16; N];
        for (i, b) in s.bytes().enumerate().take(N - 1) {
            w[i] = b as u16;
        }
        w
    }

    pub fn env_set(name: &str) -> bool {
        let n: [u16; 32] = wide(name);
        let mut buf = [0u16; 8];
        // SAFETY: NUL-terminated name, buffer of the length passed
        let l = unsafe { GetEnvironmentVariableW(n.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        l > 0 && !(l == 1 && buf[0] == b'0' as u16)
    }

    /// Enable SeLockMemoryPrivilege in this process's token; the large page size if that worked.
    fn probe() -> usize {
        if env_set("SLOOT_NOLARGE") {
            return 1;
        }
        // SAFETY: plain Win32 calls with valid out pointers
        unsafe {
            let min = GetLargePageMinimum();
            if min == 0 {
                return 1;
            }
            let mut tok: *mut core::ffi::c_void = std::ptr::null_mut();
            // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
            if OpenProcessToken(GetCurrentProcess(), 0x20 | 0x8, &mut tok) == 0 {
                return 1;
            }
            let name: [u16; 32] = wide("SeLockMemoryPrivilege");
            let mut tp = TokenPrivileges { count: 1, luid: Luid { low: 0, high: 0 }, attr: 2 };
            let ok = LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut tp.luid) != 0
                && AdjustTokenPrivileges(tok, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()) != 0
                // ERROR_NOT_ALL_ASSIGNED: the account does not hold the right
                && GetLastError() != 1300;
            CloseHandle(tok);
            if ok { min } else { 1 }
        }
    }

    fn large_page() -> Option<usize> {
        let mut v = LP.load(Relaxed);
        if v == 0 {
            v = probe();
            LP.store(v, Relaxed);
        }
        (v > 1).then_some(v)
    }

    pub unsafe fn valloc(size: usize) -> *mut u8 {
        if let Some(lp) = large_page() {
            let s = size.div_ceil(lp) * lp;
            // SAFETY: a fresh reservation
            let p = unsafe { VirtualAlloc(std::ptr::null_mut(), s, MEM_COMMIT | MEM_RESERVE | MEM_LARGE_PAGE, PAGE_READWRITE) };
            if !p.is_null() {
                N_LARGE.fetch_add(1, Relaxed);
                B_LARGE.fetch_add(s as u64, Relaxed);
                return p;
            }
        }
        N_SMALL.fetch_add(1, Relaxed);
        // SAFETY: a fresh reservation
        unsafe { VirtualAlloc(std::ptr::null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) }
    }

    /// Ordinary pages, no large pages (a block of 0.5 to 32 MB would waste most of a 2 MB page).
    pub unsafe fn valloc_mid(size: usize) -> *mut u8 {
        // SAFETY: a fresh reservation
        unsafe { VirtualAlloc(std::ptr::null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) }
    }

    pub unsafe fn vfree(p: *mut u8, _size: usize) {
        // SAFETY: `p` came from `valloc`
        unsafe { VirtualFree(p, 0, MEM_RELEASE) };
    }

    /// "large pages: available (...)" line for SLOOT_LPSTAT.
    pub fn state() -> &'static str {
        match LP.load(Relaxed) {
            0 => "not tried",
            1 => "unavailable",
            _ => "available",
        }
    }

    /// The note for the terminal, when ordinary pages were used because the account lacks the right.
    pub fn hint() -> Option<&'static str> {
        if LP.load(Relaxed) != 1 {
            return None; // not tried, or the right is there (a block that did not get large pages found no contiguous memory)
        }
        Some("note: large memory pages are not in use; big inputs run about 10% faster with them. Turn them on in sloot-gui (Settings > Large memory pages), or give your account the right \"Lock pages in memory\" (secpol.msc) and sign in again. Hide this note: SLOOT_NONOTICE=1")
    }
}

// ------------------------------------------------------------------------------------------------------ Linux

#[cfg(target_os = "linux")]
mod os {
    use super::*;

    const HUGE: usize = 2 << 20;
    const PROT_READ_WRITE: i32 = 0x1 | 0x2;
    const MAP_PRIVATE_ANONYMOUS: i32 = 0x02 | 0x20;
    const MADV_HUGEPAGE: i32 = 14;

    extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
        fn madvise(addr: *mut u8, len: usize, advice: i32) -> i32;
        fn getenv(name: *const u8) -> *const u8;
        fn open(path: *const core::ffi::c_char, flags: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut core::ffi::c_void, n: usize) -> isize;
        fn close(fd: i32) -> i32;
    }

    pub fn env_set(name: &str) -> bool {
        let mut n = [0u8; 32];
        for (i, b) in name.bytes().enumerate().take(31) {
            n[i] = b;
        }
        // SAFETY: NUL-terminated name; getenv returns null or a NUL-terminated string
        unsafe {
            let p = getenv(n.as_ptr());
            !p.is_null() && !(*p == b'0' && *p.add(1) == 0)
        }
    }

    /// The system's transparent huge page mode (cached; no heap use: this runs inside the allocator).
    fn mode() -> usize {
        let v = LP.load(Relaxed);
        if v != 0 {
            return v;
        }
        let m = if env_set("SLOOT_NOLARGE") {
            1
        } else {
            let mut buf = [0u8; 64];
            // SAFETY: NUL-terminated path, buffer of the length passed
            let n = unsafe {
                let fd = open(b"/sys/kernel/mm/transparent_hugepage/enabled\0".as_ptr() as *const core::ffi::c_char, 0);
                if fd < 0 {
                    -1
                } else {
                    let n = read(fd, buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len());
                    close(fd);
                    n
                }
            };
            if n < 0 { 4 } else { parse_thp(&buf[..n as usize]) }
        };
        LP.store(m, Relaxed);
        m
    }

    pub unsafe fn valloc(size: usize) -> *mut u8 {
        let len = size.next_multiple_of(HUGE);
        // reserve one extra huge page of address space, then give back what lies before and after the aligned block
        // SAFETY: a fresh anonymous mapping; the unmapped parts are the ones this call mapped and does not use
        unsafe {
            let raw = mmap(std::ptr::null_mut(), len + HUGE, PROT_READ_WRITE, MAP_PRIVATE_ANONYMOUS, -1, 0);
            if raw as isize == -1 {
                return std::ptr::null_mut();
            }
            let start = (raw as usize).next_multiple_of(HUGE);
            let head = start - raw as usize;
            if head > 0 {
                munmap(raw, head);
            }
            let tail = HUGE - head;
            if tail > 0 {
                munmap((start + len) as *mut u8, tail);
            }
            if mode() >= 2 && madvise(start as *mut u8, len, MADV_HUGEPAGE) == 0 {
                N_LARGE.fetch_add(1, Relaxed);
                B_LARGE.fetch_add(len as u64, Relaxed);
            } else {
                N_SMALL.fetch_add(1, Relaxed);
            }
            start as *mut u8
        }
    }

    pub unsafe fn vfree(p: *mut u8, size: usize) {
        // SAFETY: `p` and the rounded size are what `valloc` mapped
        unsafe { munmap(p, size.next_multiple_of(HUGE)) };
    }

    pub fn state() -> &'static str {
        match LP.load(Relaxed) {
            0 => "not tried",
            1 => "never (or off by SLOOT_NOLARGE)",
            2 => "madvise",
            3 => "always",
            _ => "not in this kernel",
        }
    }

    pub fn hint() -> Option<&'static str> {
        if LP.load(Relaxed) != 1 {
            return None; // allowed, or this kernel has no such setting
        }
        Some("note: transparent huge pages are off on this system; big inputs run about 10% faster with them (measured on Windows). Turn them on with: echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled   Hide this note: SLOOT_NONOTICE=1")
    }

    /// Memory of this process the kernel backed with huge pages, in bytes.
    pub fn huge_now() -> Option<u64> {
        let t = std::fs::read_to_string("/proc/self/smaps_rollup").ok()?;
        let l = t.lines().find(|l| l.starts_with("AnonHugePages:"))?;
        Some(l.split_whitespace().nth(1)?.parse::<u64>().ok()? * 1024)
    }
}

#[cfg(windows)]
unsafe fn valloc_mid(size: usize) -> *mut u8 {
    unsafe { os::valloc_mid(size) }
}
#[cfg(not(windows))]
unsafe fn valloc_mid(_size: usize) -> *mut u8 {
    unreachable!("no middle tier off Windows")
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for Big<A> {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if big(&l) {
            unsafe { os::valloc(l.size()) }
        } else if mid(&l) {
            unsafe { valloc_mid(l.size()) }
        } else {
            unsafe { self.0.alloc(l) }
        }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // the memory comes zeroed from the system
        if big(&l) {
            unsafe { os::valloc(l.size()) }
        } else if mid(&l) {
            unsafe { valloc_mid(l.size()) }
        } else {
            unsafe { self.0.alloc_zeroed(l) }
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if big(&l) || mid(&l) {
            unsafe { os::vfree(p, l.size()) };
        } else {
            unsafe { self.0.dealloc(p, l) }
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let nl = unsafe { Layout::from_size_align_unchecked(new, l.align()) };
        if !big(&l) && !big(&nl) && !mid(&l) && !mid(&nl) {
            return unsafe { self.0.realloc(p, l, new) };
        }
        let q = unsafe { self.alloc(nl) };
        if !q.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(p, q, l.size().min(new));
                self.dealloc(p, l);
            }
        }
        q
    }
}

/// End of a run: `SLOOT_LPSTAT=1` prints how many big blocks got large pages, and `notice` may add its note.
pub fn report() {
    if os::env_set("SLOOT_LPSTAT") {
        eprintln!(
            "large pages: {} ({} blocks, {:.2} GB large; {} blocks ordinary pages)",
            os::state(),
            N_LARGE.load(Relaxed),
            B_LARGE.load(Relaxed) as f64 / (1u64 << 30) as f64,
            N_SMALL.load(Relaxed)
        );
        #[cfg(target_os = "linux")]
        if let Some(b) = os::huge_now() {
            eprintln!("huge pages now backing this process: {:.2} GB", b as f64 / (1u64 << 30) as f64);
        }
    }
    notice();
}

/// A discreet one-line note on stderr when big model tables ran on ordinary pages because the system does not allow
/// large pages, with what that costs and how to turn them on. Only on a terminal, never when a front end reads the
/// output (`SLOOT_PROGRESS` set: sloot-gui has its own setting), never when the user turned them off or asked for
/// quiet (`SLOOT_NONOTICE`), and only when a big block was allocated at all (small jobs gain nothing).
fn notice() {
    use std::io::IsTerminal;
    if os::env_set("SLOOT_NOLARGE") || os::env_set("SLOOT_NONOTICE") || os::env_set("SLOOT_PROGRESS") || !std::io::stderr().is_terminal() {
        return;
    }
    if let Some(h) = notice_text(N_SMALL.load(Relaxed), N_LARGE.load(Relaxed)) {
        eprintln!("{h}");
    }
}

/// The note, if one is due: `small` big blocks ran on ordinary pages, `large` on large pages.
fn notice_text(small: u64, large: u64) -> Option<&'static str> {
    if small == 0 || large > 0 {
        return None;
    }
    os::hint()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thp_setting_text() {
        assert_eq!(parse_thp(b"always [madvise] never\n"), 2);
        assert_eq!(parse_thp(b"[always] madvise never\n"), 3);
        assert_eq!(parse_thp(b"always madvise [never]\n"), 1);
        assert_eq!(parse_thp(b""), 1);
        assert_eq!(parse_thp(b"garbage"), 1);
    }

    #[test]
    fn the_note_is_due_only_where_large_pages_are_off() {
        let before = LP.load(Relaxed);
        // 1 = unavailable (Windows: the account lacks the right) / never (Linux)
        LP.store(1, Relaxed);
        let t = notice_text(3, 0).expect("a note when big blocks ran on ordinary pages");
        println!("{t}");
        assert!(t.contains("10%") && t.contains("SLOOT_NONOTICE=1"));
        #[cfg(windows)]
        assert!(t.contains("Lock pages in memory") && t.contains("sloot-gui"));
        #[cfg(target_os = "linux")]
        assert!(t.contains("transparent_hugepage"));
        assert!(!t.contains('\u{2014}') && !t.contains('\u{b7}'));
        // no big block: nothing to gain; some got large pages: nothing missed
        assert_eq!(notice_text(0, 0), None);
        assert_eq!(notice_text(3, 1), None);
        // large pages allowed (2 = Linux madvise / a Windows page size): no note
        LP.store(2, Relaxed);
        assert_eq!(notice_text(3, 0), None);
        LP.store(before, Relaxed);
    }

    #[test]
    fn big_blocks_only_from_the_threshold() {
        assert!(!big(&Layout::from_size_align(TH - 1, 64).unwrap()));
        assert!(big(&Layout::from_size_align(TH, 64).unwrap()));
        assert!(!big(&Layout::from_size_align(TH, MAXALIGN * 2).unwrap()));
    }
}
