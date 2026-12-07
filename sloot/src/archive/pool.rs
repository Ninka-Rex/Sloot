//! Parallel work under one memory budget: thread count, the process-wide memory pool, block scheduling.

use super::*;

/// Run `f(i)` for i in 0..n on `jobs` threads; results in order.
pub(crate) fn par_map<T: Send>(n: usize, jobs: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    if n == 0 {
        return Vec::new();
    }
    if n == 1 || jobs <= 1 {
        return (0..n).map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let mut out: Vec<Option<T>> = (0..n).map(|_| None).collect();
    let slots = std::sync::Mutex::new(&mut out);
    std::thread::scope(|sc| {
        for _ in 0..jobs.clamp(1, n.max(1)) {
            // workers carry the caller's archive block (the live ratio is scaled per block)
            sc.spawn(crate::progress::carry(|| loop {
                let i = next.fetch_add(1, Relaxed);
                if i >= n {
                    break;
                }
                let v = f(i);
                slots.lock().unwrap()[i] = Some(v);
            }));
        }
    });
    out.into_iter().map(|v| v.unwrap()).collect()
}

/// Memory this process has committed right now (Windows: private bytes counted against the commit limit, the
/// figure an out-of-memory abort is about; Linux: resident set). 0 if it cannot be read.
pub(super) fn process_memory() -> u64 {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct Counters {
            cb: u32,
            page_faults: u32,
            peak_ws: usize,
            ws: usize,
            peak_paged_pool: usize,
            paged_pool: usize,
            peak_nonpaged_pool: usize,
            nonpaged_pool: usize,
            pagefile: usize,
            peak_pagefile: usize,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn K32GetProcessMemoryInfo(p: isize, c: *mut Counters, cb: u32) -> i32;
        }
        let mut c = Counters { cb: std::mem::size_of::<Counters>() as u32, page_faults: 0, peak_ws: 0, ws: 0, peak_paged_pool: 0, paged_pool: 0, peak_nonpaged_pool: 0, nonpaged_pool: 0, pagefile: 0, peak_pagefile: 0 };
        // SAFETY: the structure has the layout and the size field the call expects
        if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) } != 0 {
            return c.pagefile as u64;
        }
        0
    }
    #[cfg(not(windows))]
    {
        let t = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        t.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()).map_or(0, |p| p * 4096)
    }
}

/// Physical memory of the machine in bytes: (total, free right now); zeros if it cannot be read.
pub(super) fn physical_memory() -> (u64, u64) {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            length: u32,
            load: u32,
            total_phys: u64,
            avail_phys: u64,
            total_page: u64,
            avail_page: u64,
            total_virtual: u64,
            avail_virtual: u64,
            avail_ext: u64,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
        }
        let mut m = MemoryStatusEx { length: std::mem::size_of::<MemoryStatusEx>() as u32, load: 0, total_phys: 0, avail_phys: 0, total_page: 0, avail_page: 0, total_virtual: 0, avail_virtual: 0, avail_ext: 0 };
        // SAFETY: the structure has the layout and the length field the call expects
        if unsafe { GlobalMemoryStatusEx(&mut m) } != 0 {
            return (m.total_phys, m.avail_phys);
        }
        (0, 0)
    }
    #[cfg(not(windows))]
    {
        let t = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let get = |k: &str| t.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok())).map(|kb| kb << 10).unwrap_or(0);
        (get("MemTotal:"), get("MemAvailable:"))
    }
}

/// Memory this process can still commit before the system's commit limit (RAM + pagefile) stops it: what the
/// out-of-memory abort is about. Programs, drivers and services count against it with memory nobody touches (a
/// 48 GB PC with 32 GB free RAM can have ~32 GB of commit left). `u64::MAX` if it cannot be read (and on Linux,
/// where an allocation does not fail on a commit limit in the same way).
pub(super) fn commit_free() -> u64 {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            length: u32,
            load: u32,
            total_phys: u64,
            avail_phys: u64,
            total_page: u64,
            avail_page: u64,
            total_virtual: u64,
            avail_virtual: u64,
            avail_ext: u64,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
        }
        let mut m = MemoryStatusEx { length: std::mem::size_of::<MemoryStatusEx>() as u32, load: 0, total_phys: 0, avail_phys: 0, total_page: 0, avail_page: 0, total_virtual: 0, avail_virtual: 0, avail_ext: 0 };
        // SAFETY: the structure has the layout and the length field the call expects
        if unsafe { GlobalMemoryStatusEx(&mut m) } != 0 && m.avail_page > 0 {
            return m.avail_page;
        }
        u64::MAX
    }
    #[cfg(not(windows))]
    {
        u64::MAX
    }
}

/// Rough peak memory of the main model on a block of `len` bytes (slot table and its tiers, the per-bucket side
/// tables, working copies of the data). Calibrated on 1 MB..1 GB of text; it only
/// decides how many blocks run at once.
pub(crate) fn block_mem(len: u64) -> u64 {
    let tb = table_bits(len);
    let slot = 64u64 << tb;
    // + the thin slots, a quarter of the table
    slot + slot / 4 + own_mem(len, tb) + pmx_mem(len)
}

/// log2 of the slots in the table of a model of a `len`-byte block.
fn table_bits(len: u64) -> i64 {
    let lg = 64 - len.max(1).leading_zeros() as i64;
    (lg + 1).clamp(12, crate::knobs::cfg().model_table_bits())
}

/// The PPM byte model inside the mixer (knob `ppm_mixer`): its trie (`ppmi::Engine::new`: len / 120000 MB, 32..420)
/// plus tables and a copy of the text. A gang member has none.
fn pmx_mem(len: u64) -> u64 {
    if !crate::knobs::cfg().ppm_mixer {
        return 0;
    }
    ((len / 120_000).clamp(32, 420) << 20) + (96 << 20) + len
}

/// The part of `block_mem` that is not the slot table (with its thin tier).
fn own_mem(len: u64, tb: i64) -> u64 {
    (32u64 << tb) + 7 * len + (200 << 20)
}

/// Estimated memory of one gang member coding `len` bytes: its own model (tables) without the shared slot table
/// and without the per-byte buffers, which the members share with the stream. Measured (exp 170, Ultra, kernel
/// source): 8 members of 23 MB 1.2 GB each, 8 members of 196 MB 1.3 GB each. The old estimate (own_mem + 25 %, so
/// 7 bytes per piece byte) said 2.6 GB for the latter, and a 1.7 GB tar ran with 2 members on ~2 cores.
pub(crate) fn member_mem(len: u64) -> u64 {
    let tb = table_bits(len);
    // exp 184, measured (`sloot gangmem`): the run and bit-history side tables (two u32 per 2^min(tb + 2, 28)
    // entries), the word predictor sized for the piece, and ~MEMBER_REST of maps, mixers, match model and buffers
    let side = 8u64 << (tb + 2).min(28);
    let tpm = crate::model::tokpm::mem(crate::model::tokpm::member_bits(len as usize));
    side + tpm + MEMBER_REST
}

/// A main-model gang's own memory besides its members (exp 184): the shared slot table (16 bytes x 4 << tbits) and
/// the stream's buffers (input, output, transforms ~3 bytes per byte). `block_mem` describes a model without a gang
/// (thin tier, own side tables, 7 bytes per byte) and left enwik9 too little room for members.
pub(crate) fn gang_stream_mem(len: u64) -> u64 {
    let tb = table_bits(len);
    // exp 200: plus the two shared texts of the members' match models and their tables
    let shared = 2 * len + (128 << 20);
    (64u64 << tb) + 3 * len + shared
}

/// Members of a main-model gang on a `len`-byte stream (at most `want`): as many as fit in half of the machine
/// next to the gang's own memory, at least 2 (exp 055 / 170 / 184).
pub(crate) fn gang_members(len: u64, want: usize) -> usize {
    let half = mem_half();
    let room = half.saturating_sub(gang_stream_mem(len).min(half / 2));
    let mut n = want.max(1);
    while n > 2 && (n as u64) * member_mem(len / n as u64) > room {
        n -= 1;
    }
    n
}

/// The part of a gang member that is neither side tables nor word predictor (measured, exp 184).
const MEMBER_REST: u64 = 400 << 20;

/// Memory reserved right now by main-model tasks of this process, plus FIFO waiter queue to prevent heavy
/// waiters (such as image gangs) from starving behind smaller concurrent requests.
pub(super) struct MemPool {
    used: u64,
    next_ticket: u64,
    waiters: std::collections::VecDeque<(u64, u64)>,
}

pub(super) static POOL: std::sync::Mutex<MemPool> = std::sync::Mutex::new(MemPool {
    used: 0,
    next_ticket: 0,
    waiters: std::collections::VecDeque::new(),
});
pub(super) static FREED: std::sync::Condvar = std::sync::Condvar::new();

/// A task's reservation, shared with the helper threads it starts (`progress::carry` hands it on, also to
/// `par_map` workers). Nested work (`par_map_mem`, `with_extra`) on any of them lends it back to the pool; it is
/// taken again only when the last of them finishes (exp 180; external review: with a per-thread count, and then with
/// a shared amount, a helper's nested work could wait for memory its parent held, or that a sibling had just taken
/// back - a hang on machines with little memory).
/// A main model coding on the reservation pins it (`with_model_mem`): lending then keeps it until the last model
/// ends, since its memory is still in use. Before, a helper's nested work handed back the reservation a sibling's
/// model was still filling, and the pool let new work into that memory: Ultra on a Minecraft world held 22.5 GB
/// with 7.5 GB reserved (`memory=8000`). A pinned model never waits for memory, so whoever waits behind it is woken
/// when it ends.
pub(crate) struct LeaseCell {
    w: u64,
    st: std::sync::Mutex<(bool, u32, u32)>, // (reservation held, lenders, models pinning it)
}

impl LeaseCell {
    fn lend(&self) {
        let mut g = self.st.lock().unwrap();
        g.1 += 1;
        if g.0 && g.2 == 0 {
            g.0 = false;
            pool_give(self.w);
        }
    }

    /// A model starts on this reservation: false if it is lent out (the model then needs its own).
    fn pin(&self) -> bool {
        let mut g = self.st.lock().unwrap();
        if g.0 {
            g.2 += 1;
        }
        g.0
    }

    /// The model ended: a reservation lent meanwhile goes back to the pool now.
    fn unpin(&self) {
        let mut g = self.st.lock().unwrap();
        g.2 -= 1;
        if g.2 == 0 && g.1 > 0 && g.0 {
            g.0 = false;
            pool_give(self.w);
        }
    }

    fn unlend(&self, budget: u64) {
        let retake = {
            let mut g = self.st.lock().unwrap();
            g.1 -= 1;
            g.1 == 0 && !g.0
        };
        if retake {
            // waiting for memory without the lock: a sibling may lend again meanwhile
            pool_take(self.w, budget);
            let mut g = self.st.lock().unwrap();
            if g.1 == 0 && !g.0 {
                g.0 = true;
            } else {
                pool_give(self.w);
            }
        }
    }

    fn release(&self) {
        let mut g = self.st.lock().unwrap();
        if g.0 {
            g.0 = false;
            pool_give(self.w);
        }
    }
}

pub(crate) type Lease = Option<std::sync::Arc<LeaseCell>>;

thread_local! {
    /// The reservation of the task this thread works for (None = none).
    static HELD: std::cell::RefCell<Lease> = const { std::cell::RefCell::new(None) };
}

/// This thread's reservation handle (for a helper thread: `set_lease`).
pub(crate) fn lease() -> Lease {
    HELD.with(|h| h.borrow().clone())
}

pub(crate) fn set_lease(l: Lease) {
    HELD.with(|h| *h.borrow_mut() = l);
}

pub(super) fn pool_take(w: u64, budget: u64) {
    let mut p = POOL.lock().unwrap();
    let blocked_by_front = |p: &MemPool| -> bool {
        p.waiters.front().is_some_and(|&(_, fw)| p.used + w + fw > budget)
    };
    if p.used > 0 && (p.used + w > budget || blocked_by_front(&p)) {
        let ticket = p.next_ticket;
        p.next_ticket += 1;
        p.waiters.push_back((ticket, w));
        loop {
            let can = match p.waiters.front() {
                Some(&(t, _)) if t == ticket => p.used == 0 || p.used + w <= budget,
                Some(&(_, fw)) => p.used + w + fw <= budget,
                None => p.used == 0 || p.used + w <= budget,
            };
            if can {
                break;
            }
            p = FREED.wait(p).unwrap();
        }
        p.waiters.retain(|&(t, _)| t != ticket);
    }
    p.used += w;
}

pub(super) fn pool_give(w: u64) {
    let mut p = POOL.lock().unwrap();
    p.used -= w;
    FREED.notify_all();
}

/// Run `f` on 0..n with every allowed thread, but only while the running tasks' weights fit into `budget` (a task
/// heavier than the budget runs alone). Results in order. All calls share one pool, so a nested call (a block
/// whose stream is cut into pieces, exp 050: Silesia under ultra ran out of memory with two separate budgets)
/// cannot overshoot: a task that starts nested work hands its own reservation back while the pieces run (it only
/// waits for them) and takes it again afterwards. A waiting task never holds a reservation, so nothing deadlocks.
pub(crate) fn par_map_mem<T: Send>(weights: &[u64], budget: u64, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let outer = lease();
    if let Some(l) = &outer {
        l.lend();
    }
    let out = par_map(weights.len(), crate::knobs::threads(), |k| {
        let w = weights[k].min(budget);
        pool_take(w, budget);
        let mine = std::sync::Arc::new(LeaseCell { w, st: std::sync::Mutex::new((true, 0, 0)) });
        set_lease(Some(mine.clone()));
        let v = f(k);
        set_lease(None);
        mine.release();
        v
    });
    if let Some(l) = &outer {
        l.unlend(budget);
    }
    out
}

/// Run `f` holding `extra` bytes more than this task's reservation (a gang's members, exp 180), within the same
/// budget: the task's own share is handed back and taken again together with the extra, so a task never waits for
/// memory it holds itself. Without a reservation (not inside `par_map_mem`) the extra is taken alone.
pub(crate) fn with_extra<T>(extra: u64, f: impl FnOnce() -> T) -> T {
    let budget = mem_budget();
    let outer = lease();
    if let Some(l) = &outer {
        l.lend();
    }
    let w = (outer.as_ref().map_or(0, |l| l.w) + extra).min(budget);
    pool_take(w, budget);
    let v = f();
    pool_give(w);
    if let Some(l) = &outer {
        l.unlend(budget);
    }
    v
}

/// Run the main model on a `len`-byte stream (and `more` bytes of gang members) holding at least `block_mem(len)`
/// (at most the budget) plus `more`. A block is reserved by its own length, but unwrapping inside it can hand the
/// model a much longer stream, whose tables are sized for that length (an SQLite database of 298 MB unwraps to
/// ~900 MB). Tops up only what is missing, so blocks coded as they are reserve as before; it never changes what is
/// written. Not called inside `with_extra` (its callers never are), so a task never waits holding a reservation.
pub(crate) fn with_model_mem<T>(len: u64, more: u64, f: impl FnOnce() -> T) -> T {
    let need = block_mem(len).min(mem_budget());
    let outer = lease();
    let have = outer.as_ref().map_or(0, |l| l.w);
    if more == 0 && have >= need {
        if let Some(l) = &outer {
            if l.pin() {
                let v = f();
                l.unpin();
                return v;
            }
        }
    }
    // short, lent out (`with_extra` then takes the whole need afresh) or a gang: wait for the rest
    with_extra(need.saturating_sub(have) + more, f)
}

/// Half of the machine's memory (8 GB if unknown): a fixed per-machine bound, for choices that change the output
/// (gang member count) and so must not depend on how much memory happens to be free.
pub(crate) fn mem_half() -> u64 {
    let m = match crate::knobs::cfg().memory_mb {
        m if m > 0 => (m as u64) << 20,
        _ => match physical_memory() {
            (0, _) => 8 << 30,
            (total, _) => total / 2,
        },
    };
    m.min(mem_cap())
}

/// The memory ceiling (knob `memory_limit`, MB, stored with the archive so unpacking keeps to it too). It caps the
/// budget, not the model: a single block that needs more still runs, alone.
fn mem_cap() -> u64 {
    match crate::knobs::cfg().memory_limit_mb {
        0 => u64::MAX,
        m => (m as u64) << 20,
    }
}

/// Memory the main model's parallel work may fill (knob `memory` = MB): half of the machine's, and not more than
/// 60% of what is free when the process first asks (other programs keep theirs; the rest is headroom for the
/// estimate being rough).
pub(crate) fn mem_budget() -> u64 {
    static B: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let b = match crate::knobs::cfg().memory_mb {
        m if m > 0 => (m as u64) << 20,
        _ => *B.get_or_init(|| match physical_memory() {
            (0, _) => 8 << 30,
            // (commit: a pool that fills 60 % of the commit left leaves the rest for the estimate being rough)
            (total, free) => (total / 2).min(free / 5 * 3).min(commit_free() / 5 * 3).max(2 << 30),
        }),
    };
    b.min(mem_cap())
}

/// What the memory pool's tasks hold right now.
pub(crate) fn pool_used() -> u64 {
    POOL.lock().unwrap().used
}

/// Memory the fast engine's models may fill side by side (knob `memory` = MB). More than the main model's budget,
/// since one model per core is its normal speed: two thirds of the machine, and not more than 80 % of what is free
/// when first asked.
pub(crate) fn light_budget() -> u64 {
    static B: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    match crate::knobs::cfg().memory_mb {
        m if m > 0 => (m as u64) << 20,
        _ => *B.get_or_init(|| match physical_memory() {
            (0, _) => 8 << 30,
            (total, free) => (total / 3 * 2).min(free / 5 * 4).min(commit_free() / 5 * 4).max(2 << 30),
        }),
    }
}

/// Blocks of the main model run on every core as long as their estimated memory fits into half of the machine's
/// (knob `memory` = MB). The fast engine and LZ use every core.
/// Longest blocks start first (exp 071): a long block started last kept one core busy after all the others had
/// finished (blocks are independent, so the order never changes what is written). Results in block order.
pub(super) fn par_blocks<T: Send>(light: bool, lens: &[u64], drained: &(dyn Fn() + Sync), f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let mut order: Vec<usize> = (0..lens.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(lens[i]));
    // `drained` once the last block has started: the caller may start more work on the cores that free up
    let once = std::sync::Once::new();
    if lens.is_empty() {
        once.call_once(drained);
    }
    let g = |k: usize| {
        if k + 1 == lens.len() {
            once.call_once(drained);
        }
        f(order[k])
    };
    let out = if light {
        par_map(lens.len(), jobs_for(light), g)
    } else {
        let weights: Vec<u64> = order.iter().map(|&i| block_mem(lens[i])).collect();
        par_map_mem(&weights, mem_budget(), g)
    };
    let mut slots: Vec<Option<T>> = (0..lens.len()).map(|_| None).collect();
    for (k, v) in out.into_iter().enumerate() {
        slots[order[k]] = Some(v);
    }
    slots.into_iter().map(|v| v.unwrap()).collect()
}

/// Blocks coded at once when the count is fixed: 3 for the main model (memory), every physical core for the light
/// engines.
pub(crate) fn jobs_for(light: bool) -> usize {
    let cores = crate::knobs::threads();
    let n = if light { cores.min(64) } else { cores.min(3) };
    // light engines: one worker per physical core (`cpu::physical`), unless `threads` is given.
    // Not when packing with an LZ profile: its pieces follow the worker count, so its archives would change.
    let s = crate::knobs::cfg();
    if light && s.threads == 0 && s.lz.is_none() {
        if let Some(p) = crate::cpu::physical() {
            return n.min(p.max(1));
        }
    }
    n
}
