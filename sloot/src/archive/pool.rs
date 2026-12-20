//! Parallel work under one memory budget: thread count, the process-wide memory pool, block scheduling.

use super::*;

/// Global CPU worker-slot semaphore: caps total active coder workers across nested `par_map_work` / `par_map_mem`
/// calls to `threads()` so nested piece splits (LZMA2, LZ, BWT, container) do not oversubscribe cores.
static WORK_USED: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
static WORK_FREED: std::sync::Condvar = std::sync::Condvar::new();

thread_local! {
    static IN_WORK_SLOT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Active worker cap for `WorkSlot`: physical cores for memory-bound CM profiles (`light_jobs`), all allowed
/// threads for LZ profiles or explicit `threads=N`.
fn work_cap() -> usize {
    light_jobs().max(1)
}

/// Whether the current thread holds a `WorkSlot`.
pub(crate) fn in_work_slot() -> bool {
    IN_WORK_SLOT.with(|b| b.get())
}

/// Extra CPU worker slots claimed (non-blocking) by a gang (`cm::gang_run`) so multiple concurrent gangs
/// never oversubscribe physical cores and convoy on barriers.
pub(crate) struct GangSlots(usize);

impl GangSlots {
    pub(crate) fn try_acquire(want: usize) -> Self {
        if want == 0 || in_unslotted() {
            return GangSlots(0);
        }
        let cap = work_cap();
        let mut g = WORK_USED.lock().unwrap();
        let free = cap.saturating_sub(*g);
        let take = free.min(want);
        *g += take;
        GangSlots(take)
    }

    pub(crate) fn count(&self) -> usize {
        self.0
    }

    /// Try to claim more free worker slots up to `want_total` without blocking.
    pub(crate) fn try_grow(&mut self, want_total: usize) {
        if self.0 >= want_total || in_unslotted() {
            return;
        }
        let cap = work_cap();
        let mut g = WORK_USED.lock().unwrap();
        let free = cap.saturating_sub(*g);
        let take = free.min(want_total - self.0);
        *g += take;
        self.0 += take;
    }
}

impl Drop for GangSlots {
    fn drop(&mut self) {
        if self.0 > 0 {
            let mut g = WORK_USED.lock().unwrap();
            *g -= self.0;
            WORK_FREED.notify_all();
        }
    }
}

struct WorkSlot(bool);

impl WorkSlot {
    fn acquire_while(mut keep_waiting: impl FnMut() -> bool) -> Option<Self> {
        // preparing a batch: no slot is waited for (`unslotted`), none is counted
        if in_unslotted() {
            return keep_waiting().then_some(WorkSlot(false));
        }
        let mut g = WORK_USED.lock().unwrap();
        while *g >= work_cap() {
            if !keep_waiting() {
                return None;
            }
            g = WORK_FREED.wait(g).unwrap();
        }
        if !keep_waiting() {
            return None;
        }
        *g += 1;
        drop(g);
        IN_WORK_SLOT.with(|b| b.set(true));
        Some(WorkSlot(true))
    }

    fn acquire() -> Self {
        Self::acquire_while(|| true).unwrap()
    }

    /// A slot if one is free now.
    fn try_acquire() -> Option<Self> {
        let mut g = WORK_USED.lock().unwrap();
        if *g >= work_cap() {
            return None;
        }
        *g += 1;
        drop(g);
        IN_WORK_SLOT.with(|b| b.set(true));
        Some(WorkSlot(true))
    }

    /// A slot for an archive block of `rank` (its expected time; None: nothing left to start), granted only when no
    /// other block waiting for one ranks higher (exp 331): batches are coded side by side, and a free core goes to the
    /// longest block waiting in any of them, not to whichever thread wakes first (a long block of a late batch that
    /// started last ran alone at the end). Unranked waiters (work inside a running block) are not held back.
    fn acquire_ranked(mut rank: impl FnMut() -> Option<u64>) -> Option<Self> {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = WORK_USED.lock().unwrap();
        let leave = |granted: bool, used: usize| {
            BLOCKS_WAITING.lock().unwrap().retain(|w| w.0 != id);
            // the next waiter in rank may take a slot still free
            if used < work_cap() || !granted {
                WORK_FREED.notify_all();
            }
        };
        loop {
            let cap = work_cap();
            let Some(r) = rank() else {
                leave(false, *g);
                return None;
            };
            let top = {
                let mut w = BLOCKS_WAITING.lock().unwrap();
                match w.iter_mut().find(|w| w.0 == id) {
                    Some(me) => me.1 = r,
                    None => w.push((id, r)),
                }
                w.iter().map(|w| w.1).max().unwrap_or(r)
            };
            if *g < cap && r >= top {
                *g += 1;
                leave(true, *g);
                drop(g);
                IN_WORK_SLOT.with(|b| b.set(true));
                return Some(WorkSlot(true));
            }
            // a slot is free but another block ranks higher: wake the others, so the one that ranks highest takes it.
            // Without this a slot could stay free: that waiter may have woken already and gone back to sleep, seeing
            // this one's rank from before it was lowered (its block's next item), and nothing frees a slot again
            if *g < cap {
                WORK_FREED.notify_all();
            }
            g = WORK_FREED.wait(g).unwrap();
        }
    }
}

thread_local!(static UNSLOTTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

/// Run `f` (preparing a batch: unwrapping, its trial codings) without waiting for the coders' slots: its parallel
/// parts (`par_map_work`) use the worker slots free at the moment and otherwise run on this thread, and the fast
/// engine's models in it (`fast::coder_slot`) are not held back by those of the blocks. Unwrapping runs beside the
/// coding of the batches before, whose blocks hold every slot for minutes (exp 331: a 160 KB PNG's estimate waited
/// 44 s for one, a 700 KB Unity artifact 300 s; a batch of small PNGs took 150 s to unwrap instead of 3, and every
/// batch after it waited). What it gives is the same either way.
pub(crate) fn unslotted<T>(f: impl FnOnce() -> T) -> T {
    let was = UNSLOTTED.with(|t| t.replace(true));
    let v = f();
    UNSLOTTED.with(|t| t.set(was));
    v
}

/// Inside `unslotted`.
pub(crate) fn in_unslotted() -> bool {
    UNSLOTTED.with(|t| t.get())
}

/// Archive blocks waiting for a worker slot: (waiter, rank). Locked only inside `WORK_USED`.
static BLOCKS_WAITING: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());

impl Drop for WorkSlot {
    fn drop(&mut self) {
        if self.0 {
            IN_WORK_SLOT.with(|b| b.set(false));
            let mut g = WORK_USED.lock().unwrap();
            *g -= 1;
            WORK_FREED.notify_all();
        }
    }
}

/// `f` as a forked part of a job (a thread of `std::thread::scope`): it waits for a worker slot of its own before it
/// runs, like every other coder. Without one, the parts ran beside the coders the slots cap (exp 349: an unwrapped
/// file's streams and the PPMd trials, 43 coders at once on 20 threads). Call it on the forking thread, which must
/// lend its own slot while it waits for the parts (`lend_work_slot`); inside `unslotted` the part is unslotted too.
pub(crate) fn part<T>(f: impl FnOnce() -> T) -> impl FnOnce() -> T {
    let un = in_unslotted();
    move || {
        if un {
            return unslotted(f);
        }
        let _slot = WorkSlot::acquire();
        f()
    }
}

pub(crate) struct WorkLend(bool);

/// Lend this thread's CPU worker slot (if held) while blocked waiting on a join, memory pool, or coder slot.
pub(crate) fn lend_work_slot() -> WorkLend {
    WorkLend::lend_if_held()
}

impl WorkLend {
    /// If this thread holds a CPU worker slot, lend it while blocked waiting for nested work or memory.
    fn lend_if_held() -> Self {
        let held = IN_WORK_SLOT.with(|b| b.replace(false));
        if held {
            let mut g = WORK_USED.lock().unwrap();
            *g -= 1;
            WORK_FREED.notify_all();
        }
        WorkLend(held)
    }
}

impl Drop for WorkLend {
    fn drop(&mut self) {
        if self.0 {
            let mut g = WORK_USED.lock().unwrap();
            // re-read live cap on every wakeup (live ultra -> fastest switches raise work_cap())
            while *g >= work_cap() {
                g = WORK_FREED.wait(g).unwrap();
            }
            *g += 1;
            drop(g);
            IN_WORK_SLOT.with(|b| b.set(true));
        }
    }
}

/// Like `par_map`, but bounded by the process-wide CPU worker-slot semaphore (`threads()`). Nested calls lend the
/// caller's slot while waiting, so at most `threads()` CPU-bound coder tasks run at once without deadlocking.
pub(crate) fn par_map_work<T: Send>(n: usize, jobs: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    work_ranked(n, jobs, None, f)
}

/// Items 0..n handed out in order to any number of threads, and their results, kept in item order.
struct Queue<T> {
    n: usize,
    next: AtomicUsize,
    out: std::sync::Mutex<Vec<Option<T>>>,
}

impl<T> Queue<T> {
    fn new(n: usize) -> Self {
        Queue { n, next: AtomicUsize::new(0), out: std::sync::Mutex::new((0..n).map(|_| None).collect()) }
    }

    /// The next item nobody has taken, if any is left (it may be taken by another thread right after).
    fn peek(&self) -> Option<usize> {
        Some(self.next.load(Relaxed)).filter(|&i| i < self.n)
    }

    /// Take the next item, if any is left.
    fn take(&self) -> Option<usize> {
        Some(self.next.fetch_add(1, Relaxed)).filter(|&i| i < self.n)
    }

    fn put(&self, i: usize, v: T) {
        self.out.lock().unwrap()[i] = Some(v);
    }

    /// Take and run items until none is left.
    fn drain(&self, f: &impl Fn(usize) -> T) {
        while let Some(i) = self.take() {
            self.put(i, f(i));
        }
    }

    fn into_results(self) -> Vec<T> {
        self.out.into_inner().unwrap().into_iter().map(|v| v.unwrap()).collect()
    }
}

/// `par_map_work`; with `rank` (of each item, items started in order), each start waits its turn among the archive
/// blocks of every batch (`WorkSlot::acquire_ranked`).
fn work_ranked<T: Send>(n: usize, jobs: usize, rank: Option<&(dyn Fn(usize) -> u64 + Sync)>, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    if n == 0 {
        return Vec::new();
    }
    if n == 1 || jobs <= 1 {
        return (0..n).map(f).collect();
    }
    if in_unslotted() {
        return work_unslotted(n, jobs, f);
    }
    let _lent = WorkLend::lend_if_held();
    let q = Queue::new(n);
    std::thread::scope(|sc| {
        for _ in 0..jobs.min(n) {
            sc.spawn(crate::progress::carry(|| {
                while q.peek().is_some() {
                    let slot = match rank {
                        Some(r) => WorkSlot::acquire_ranked(|| q.peek().map(r)),
                        None => WorkSlot::acquire_while(|| q.peek().is_some()),
                    };
                    let Some(_slot) = slot else {
                        break;
                    };
                    let Some(i) = q.take() else {
                        break;
                    };
                    if i + 1 >= n {
                        // the last item is taken: threads waiting for a slot can give up
                        let _g = WORK_USED.lock().unwrap();
                        WORK_FREED.notify_all();
                    }
                    q.put(i, f(i));
                }
            }));
        }
    });
    q.into_results()
}

/// `par_map_work` inside `unslotted`: this thread works through the items, helped by threads on worker slots free
/// right now (none is waited for).
fn work_unslotted<T: Send>(n: usize, jobs: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let free = work_cap().saturating_sub(*WORK_USED.lock().unwrap());
    let helpers = free.min(jobs.min(n).saturating_sub(1));
    if helpers == 0 {
        return (0..n).map(f).collect();
    }
    let q = Queue::new(n);
    std::thread::scope(|sc| {
        for _ in 0..helpers {
            sc.spawn(crate::progress::carry(|| {
                let Some(_slot) = WorkSlot::try_acquire() else { return };
                unslotted(|| q.drain(&f));
            }));
        }
        q.drain(&f);
    });
    q.into_results()
}

/// Run `f(i)` for i in 0..n on `jobs` threads; results in order.
pub(crate) fn par_map<T: Send>(n: usize, jobs: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    if n == 0 {
        return Vec::new();
    }
    if n == 1 || jobs <= 1 {
        return (0..n).map(f).collect();
    }
    let q = Queue::new(n);
    std::thread::scope(|sc| {
        for _ in 0..jobs.min(n) {
            // workers carry the caller's archive block (the live ratio is scaled per block)
            sc.spawn(crate::progress::carry(|| q.drain(&f)));
        }
    });
    q.into_results()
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

/// `GlobalMemoryStatusEx`'s answer (Windows).
#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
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

#[cfg(windows)]
fn memory_status() -> Option<MemoryStatusEx> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    }
    let mut m = MemoryStatusEx { length: std::mem::size_of::<MemoryStatusEx>() as u32, ..Default::default() };
    // SAFETY: the structure has the layout and the length field the call expects
    (unsafe { GlobalMemoryStatusEx(&mut m) } != 0).then_some(m)
}

/// Physical memory of the machine in bytes: (total, free right now); zeros if it cannot be read.
pub(super) fn physical_memory() -> (u64, u64) {
    #[cfg(windows)]
    {
        memory_status().map_or((0, 0), |m| (m.total_phys, m.avail_phys))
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
        if let Some(m) = memory_status().filter(|m| m.avail_page > 0) {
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
    block_mem_for(crate::knobs::cfg(), len)
}

pub(crate) fn block_mem_for(s: &crate::knobs::Settings, len: u64) -> u64 {
    let tb = table_bits(s, len);
    let slot = 64u64 << tb;
    // + the thin slots, a quarter of the table
    slot + slot / 4 + own_mem(len, tb) + pmx_mem(s, len)
}

/// log2 of the slots in the table of a model of a `len`-byte block.
fn table_bits(s: &crate::knobs::Settings, len: u64) -> i64 {
    let lg = 64 - len.max(1).leading_zeros() as i64;
    (lg + 1).clamp(12, s.model_table_bits())
}

/// The PPM byte model inside the mixer (knob `ppm_mixer`): its trie (`ppmi::Engine::new`: len / 120000 MB, 32..420)
/// plus tables and a copy of the text. A gang member has none, nor do the profiles of the light engines (the knob is
/// on in every profile, but only the main model has the PPM input: their blocks reserved it for nothing).
fn pmx_mem(s: &crate::knobs::Settings, len: u64) -> u64 {
    if !s.ppm_mixer || s.light_coders() {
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
    let s = crate::knobs::cfg();
    let tb = table_bits(s, len);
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
    let tb = table_bits(crate::knobs::cfg(), len);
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

/// Memory reserved right now by main-model tasks of this process, plus priority-FIFO waiter queue to prevent heavy
/// waiters (such as gangs) from starving behind smaller concurrent requests or landing behind unstarted blocks when
/// upgrading their reservation.
pub(super) struct MemPool {
    used: u64,
    next_ticket: u64,
    waiters: Vec<(u8, u64, u64)>, // (priority, ticket, bytes), sorted by (Reverse(priority), ticket)
}

pub(super) static POOL: std::sync::Mutex<MemPool> = std::sync::Mutex::new(MemPool {
    used: 0,
    next_ticket: 0,
    waiters: Vec::new(),
});
pub(super) static FREED: std::sync::Condvar = std::sync::Condvar::new();

/// A task's reservation, shared with the helper threads it starts (`progress::carry` hands it on, also to
/// `par_map` workers). Nested work (`par_map_mem`, `with_extra`) on any of them lends it back to the pool; it is
/// taken again only when the last of them finishes (exp 180; external review: with a per-thread count, and then with
/// a shared amount, a helper's nested work could wait for memory its parent held, or that a sibling had just taken
/// back - a hang on machines with little memory).
/// A main model coding on the reservation pins its share of it (`with_model_mem`): lending then keeps it until the
/// last model ends, since its memory is still in use. Models side by side (a block's sub-streams run in parallel) pin
/// no more than it holds together: one that does not fit takes its own (before, any number of them shared one
/// reservation, so a block's text and binary models together could hold twice what was reserved). Before, a helper's nested work handed back the reservation a sibling's
/// model was still filling, and the pool let new work into that memory: Ultra on a Minecraft world held 22.5 GB
/// with 7.5 GB reserved (`memory=8000`). A pinned model never waits for memory, so whoever waits behind it is woken
/// when it ends.
struct LeaseState {
    held: bool,
    lenders: u32,
    pins: u32,
    pinned: u64,
    /// Bytes of it kept for the largest of the parts coded side by side (`hold_for`): the other parts' models may
    /// not pin them. 0 = none.
    hold: u64,
}

pub(crate) struct LeaseCell {
    w: u64,
    st: std::sync::Mutex<LeaseState>,
    hold_cv: std::sync::Condvar,
}

impl LeaseCell {
    fn new(w: u64) -> Self {
        LeaseCell { w, st: std::sync::Mutex::new(LeaseState { held: true, lenders: 0, pins: 0, pinned: 0, hold: 0 }), hold_cv: std::sync::Condvar::new() }
    }

    fn clear_hold(&self) {
        let mut g = self.st.lock().unwrap();
        if g.hold > 0 {
            g.hold = 0;
            self.hold_cv.notify_all();
        }
    }

    fn wait_hold(&self) {
        let _lent = WorkLend::lend_if_held();
        let deadline = std::time::Instant::now() + HOLD_WAIT;
        let mut g = self.st.lock().unwrap();
        while g.hold > 0 {
            let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else { break };
            g = self.hold_cv.wait_timeout(g, rem).unwrap().0;
        }
    }

    fn lend(&self) {
        let mut g = self.st.lock().unwrap();
        g.lenders += 1;
        // if the held part lends the reservation (gang, piece split, extra memory), it will not pin it: wake siblings
        if HELD_PART.with(|b| b.get()) && g.hold > 0 {
            g.hold = 0;
            HELD_PART.with(|b| b.set(false));
            self.hold_cv.notify_all();
        }
        if g.held && g.pins == 0 {
            g.held = false;
            pool_give(self.w);
        }
    }

    /// A model needing `need` bytes starts on this reservation: false if it is lent out or the models already on it
    /// leave too little (the model then needs its own).
    fn pin(&self, need: u64) -> bool {
        let mut g = self.st.lock().unwrap();
        // (the part the hold is for: the first model it starts takes the hold)
        let held_part = HELD_PART.with(|b| b.get());
        let kept = if held_part { 0 } else { g.hold };
        let ok = g.held && g.pinned.saturating_add(need).saturating_add(kept) <= self.w;
        if ok {
            g.pins += 1;
            g.pinned += need;
            // (a small model of that part, a segment table say, does not end the hold)
            if held_part && g.hold > 0 && need >= g.hold / 2 {
                g.hold = 0;
                HELD_PART.with(|b| b.set(false));
                self.hold_cv.notify_all();
            }
        }
        ok
    }

    /// The model ended: a reservation lent meanwhile goes back to the pool now.
    fn unpin(&self, need: u64) {
        let mut g = self.st.lock().unwrap();
        g.pins -= 1;
        g.pinned -= need;
        if g.pins == 0 && g.lenders > 0 && g.held {
            g.held = false;
            pool_give(self.w);
        }
    }

    fn unlend(&self) {
        let retake = {
            let mut g = self.st.lock().unwrap();
            g.lenders -= 1;
            g.lenders == 0 && !g.held
        };
        if retake {
            // waiting for memory without the lock: a sibling may lend again meanwhile
            pool_take(self.w);
            let mut g = self.st.lock().unwrap();
            if g.lenders == 0 && !g.held {
                g.held = true;
            } else {
                pool_give(self.w);
            }
        }
    }

    fn release(&self) {
        let mut g = self.st.lock().unwrap();
        if g.held {
            g.held = false;
            pool_give(self.w);
        }
    }
}

pub(crate) type Lease = Option<std::sync::Arc<LeaseCell>>;

thread_local! {
    /// This thread codes the part its task's reservation is held for (`as_held_part`).
    static HELD_PART: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Keeps `need` bytes of this task's reservation for one of the parts it is about to code side by side (exp 269),
/// until that part's model starts or the guard is dropped. Before, the parts' models pinned the reservation in the
/// order they started: under ultra a block's 316 KB image part pinned 329 MB of a 1.17 GB reservation, so its 3.4 MB
/// code part (1.17 GB) could not, waited 27 to 55 s for memory of its own while image gangs held the pool, and then
/// kept one core busy at the end of the job. The other parts' models that do not fit take their own memory, as they
/// did; nothing more is reserved than before, so the memory limits hold.
pub(crate) struct Hold(Option<(std::sync::Arc<LeaseCell>, u64)>);

/// Hold back `need` bytes of the reservation (none if there is no reservation, it is smaller than `need`, or a hold
/// is already set on it, e.g. by an enclosing stream).
pub(crate) fn hold_for(need: u64) -> Hold {
    match lease() {
        Some(l) if need > 0 && need <= l.w => {
            let mut g = l.st.lock().unwrap();
            if g.hold == 0 {
                g.hold = need;
                return Hold(Some((l.clone(), need)));
            }
            Hold(None)
        }
        _ => Hold(None),
    }
}

impl Hold {
    /// The hold was set (`hold_for` sets none when there is no reservation or one is set already).
    pub(crate) fn is_set(&self) -> bool {
        self.0.is_some()
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some((l, need)) = &self.0 {
            // (only our own hold, if its part has not taken it)
            let mut g = l.st.lock().unwrap();
            if g.hold == *need {
                g.hold = 0;
                l.hold_cv.notify_all();
            }
        }
    }
}

/// If this thread is the held part and is about to unwrap into sub-parts, release the outer hold so a nested
/// `hold_for` can take over (or siblings proceed if no sub-part is large enough).
pub(crate) fn release_held_part() {
    if HELD_PART.with(|b| b.replace(false)) {
        if let Some(l) = lease() {
            l.clear_hold();
        }
    }
}

/// Run `f` as the part a `hold_for` was made for (when `on`).
pub(crate) fn as_held_part<T>(on: bool, f: impl FnOnce() -> T) -> T {
    if !on {
        return f();
    }
    HELD_PART.with(|b| b.set(true));
    let v = f();
    HELD_PART.with(|b| b.set(false));
    // the part ended without a model that took the hold (coded otherwise): the others need not wait for it
    if let Some(l) = lease() {
        l.clear_hold();
    }
    v
}

/// The longest a model waits for a hold on its reservation to be taken (`with_model_mem`). Only a bound: the held
/// part's model normally starts within a second or two.
const HOLD_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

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

fn pool_insert_waiter(p: &mut MemPool, pri: u8, w: u64) -> u64 {
    let ticket = p.next_ticket;
    p.next_ticket += 1;
    let pos = p.waiters.partition_point(|&(ep, et, _)| (std::cmp::Reverse(ep), et) < (std::cmp::Reverse(pri), ticket));
    p.waiters.insert(pos, (pri, ticket, w));
    ticket
}

fn pool_remove_waiter(p: &mut MemPool, ticket: u64) {
    let was_front = p.waiters.first().is_some_and(|&(_, t, _)| t == ticket);
    p.waiters.retain(|&(_, t, _)| t != ticket);
    if was_front {
        FREED.notify_all();
    }
}

struct QueuedTicket(Option<u64>);

impl Drop for QueuedTicket {
    fn drop(&mut self) {
        if let Some(ticket) = self.0.take() {
            let mut p = POOL.lock().unwrap();
            pool_remove_waiter(&mut p, ticket);
        }
    }
}

/// Take `w` bytes from the pool, waiting while they do not fit into the budget (`mem_budget`, read afresh: memory
/// other programs free meanwhile lets more run, memory they take lets less), and while the pool and the fast
/// engine's models together would pass the light engines' budget (the fast engine counts the pool the same way,
/// `fast::coder_slot`; each alone used to keep to its own). A waiter looks again every half second, since nothing in
/// this process wakes it when another program frees memory or a fast model ends. With nothing in the pool a task
/// always runs, so nothing waits for ever.
pub(super) fn pool_take(w: u64) {
    pool_take_pri(w, 0, None, false);
}

fn pool_take_pri(w: u64, pri: u8, mut queued: Option<QueuedTicket>, abort_on_profile: bool) -> bool {
    let both = || mem_budget().min(light_budget().saturating_sub(crate::fast::held()));
    // the memory free now: taken without letting go of this thread's worker slot (lending it to wait for nothing
    // let another block take it in between, and this one then waited for a slot holding its memory)
    {
        let mut p = POOL.lock().unwrap();
        if abort_on_profile && crate::knobs::profile_changed() {
            if let Some(mut q) = queued.take() {
                if let Some(ticket) = q.0.take() {
                    pool_remove_waiter(&mut p, ticket);
                }
            }
            return false;
        }
        let budget = both();
        let can = match (queued.as_ref().and_then(|q| q.0), p.waiters.first()) {
            (Some(ticket), Some(&(_, t, _))) if t == ticket => p.used == 0 || p.used + w <= budget,
            (_, Some(&(fp, _, fw))) => p.used + w <= budget && (pri > fp || p.used + w + fw <= budget),
            (_, None) => p.used == 0 || p.used + w <= budget,
        };
        if can {
            if let Some(mut q) = queued.take() {
                if let Some(ticket) = q.0.take() {
                    pool_remove_waiter(&mut p, ticket);
                }
            }
            p.used += w;
            return true;
        }
    }
    let _lent = WorkLend::lend_if_held();
    let mut p = POOL.lock().unwrap();
    let mut budget = both();
    let ticket = match queued.as_mut().and_then(|q| q.0.take()) {
        Some(t) => t,
        None => pool_insert_waiter(&mut p, pri, w),
    };
    loop {
        if abort_on_profile && crate::knobs::profile_changed() {
            pool_remove_waiter(&mut p, ticket);
            return false;
        }
        let can = match p.waiters.first() {
            Some(&(_, t, _)) if t == ticket => p.used == 0 || p.used + w <= budget,
            Some(&(fp, _, fw)) => p.used + w <= budget && (pri > fp || p.used + w + fw <= budget),
            None => p.used == 0 || p.used + w <= budget,
        };
        if can {
            break;
        }
        p = FREED.wait_timeout(p, std::time::Duration::from_millis(500)).unwrap().0;
        budget = both();
    }
    pool_remove_waiter(&mut p, ticket);
    p.used += w;
    true
}

pub(super) fn pool_give(w: u64) {
    let mut p = POOL.lock().unwrap();
    p.used -= w;
    FREED.notify_all();
}

/// Wake all memory-pool waiters (e.g. after a live profile switch lowers upcoming blocks' memory needs).
pub(crate) fn wake_pool() {
    {
        let _p = POOL.lock().unwrap();
        FREED.notify_all();
    }
    {
        let _w = WORK_USED.lock().unwrap();
        WORK_FREED.notify_all();
    }
}

/// Like `pool_take`, but recomputes the needed weight on every wakeup (for blocks whose live compression profile
/// changed while they were waiting in the memory queue). Returns the actual weight reserved.
fn pool_take_dyn(weight: &dyn Fn() -> u64) -> u64 {
    let both = || mem_budget().min(light_budget().saturating_sub(crate::fast::held()));
    {
        let mut p = POOL.lock().unwrap();
        let w = weight();
        let budget = both();
        let can = match p.waiters.first() {
            Some(&(_, _, fw)) => p.used + w <= budget && p.used + w + fw <= budget,
            None => p.used == 0 || p.used + w <= budget,
        };
        if can {
            p.used += w;
            return w;
        }
    }
    let _lent = WorkLend::lend_if_held();
    let mut p = POOL.lock().unwrap();
    let mut w = weight();
    let ticket = pool_insert_waiter(&mut p, 0, w);
    loop {
        w = weight();
        if let Some(entry) = p.waiters.iter_mut().find(|&&mut (_, t, _)| t == ticket) {
            entry.2 = w;
        }
        let budget = both();
        let can = match p.waiters.first() {
            Some(&(_, t, _)) if t == ticket => p.used == 0 || p.used + w <= budget,
            Some(&(_, _, fw)) => p.used + w <= budget && p.used + w + fw <= budget,
            None => p.used == 0 || p.used + w <= budget,
        };
        if can {
            break;
        }
        p = FREED.wait_timeout(p, std::time::Duration::from_millis(500)).unwrap().0;
    }
    pool_remove_waiter(&mut p, ticket);
    p.used += w;
    w
}

/// Run `f` on 0..n with every allowed thread, but only while the running tasks' weights fit into the budget
/// (`mem_budget`; a task heavier than the budget runs alone). Results in order. All calls share one pool, so a nested call (a block
/// whose stream is cut into pieces, exp 050: Silesia under ultra ran out of memory with two separate budgets)
/// cannot overshoot: a task that starts nested work hands its own reservation back while the pieces run (it only
/// waits for them) and takes it again afterwards. A waiting task never holds a reservation, so nothing deadlocks.
pub(crate) fn par_map_mem<T: Send>(weights: &[u64], f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    mem_ranked(weights.len(), &|k| weights[k], None, f)
}

/// `par_map_mem`; with `ranks` (of each item), each start waits its turn among the archive blocks of every batch.
/// `weight(k)` is evaluated dynamically so a live profile switch immediately lowers queued blocks' reservations.
fn mem_ranked<T: Send>(n: usize, weight: &(dyn Fn(usize) -> u64 + Sync), ranks: Option<&[u64]>, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let _lent = WorkLend::lend_if_held();
    let outer = lease();
    if let Some(l) = &outer {
        l.lend();
    }
    let out = par_map(n, work_cap(), |k| {
        let w_fn = || weight(k).min(mem_budget());
        // blocks of several batches wait their turn (ranked): the slot first, so the ones waiting hold no memory;
        // `pool_take_dyn` lends the slot while it waits for memory
        let (w, _slot) = match ranks {
            Some(r) => {
                let s = WorkSlot::acquire_ranked(|| Some(r[k])).unwrap();
                let w = pool_take_dyn(&w_fn);
                (w, s)
            }
            None => {
                let w = pool_take_dyn(&w_fn);
                (w, WorkSlot::acquire())
            }
        };
        let mine = std::sync::Arc::new(LeaseCell::new(w));
        set_lease(Some(mine.clone()));
        let v = f(k);
        set_lease(None);
        mine.release();
        v
    });
    if let Some(l) = &outer {
        l.unlend();
    }
    out
}

/// Run `f` holding `extra` bytes more than this task's reservation (a gang's members, exp 180), within the same
/// budget: the task's own share is handed back and taken again together with the extra, so a task never waits for
/// memory it holds itself. Without a reservation (not inside `par_map_mem`) the extra is taken alone.
pub(crate) fn with_extra<T>(extra: u64, f: impl FnOnce() -> T) -> T {
    holding(|own| own + extra, f)
}

/// Run `f` holding `need(own)` bytes (at most the budget) instead of this task's own reservation of `own` bytes,
/// which is lent to the pool meanwhile (`own` is 0 outside `par_map_mem`).
fn holding<T>(need: impl FnOnce(u64) -> u64, f: impl FnOnce() -> T) -> T {
    let outer = lease();
    if let Some(l) = &outer {
        l.lend();
    }
    let w = need(outer.as_ref().map_or(0, |l| l.w)).min(mem_budget());
    pool_take_pri(w, 0, None, false);
    let v = f();
    pool_give(w);
    if let Some(l) = &outer {
        l.unlend();
    }
    v
}

fn holding_gang<T: Default>(need: impl FnOnce(u64) -> u64, f: impl FnOnce() -> T) -> T {
    let outer = lease();
    let w = need(outer.as_ref().map_or(0, |l| l.w)).min(mem_budget());
    // Enqueue at priority 1 before lending the outer reservation so lower-priority waiters cannot steal it.
    let queued = if outer.is_some() {
        let mut p = POOL.lock().unwrap();
        Some(QueuedTicket(Some(pool_insert_waiter(&mut p, 1, w))))
    } else {
        None
    };
    if let Some(l) = &outer {
        l.lend();
    }
    let v = if pool_take_pri(w, 1, queued, true) {
        let out = f();
        pool_give(w);
        out
    } else {
        T::default()
    };
    if let Some(l) = &outer {
        l.unlend();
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
    if let Some(l) = &outer {
        let try_pin = || more == 0 && have >= need && l.pin(need);
        let mut pinned = try_pin();
        // the reservation is kept for a sibling part's model (`hold_for`): wait for that model to start on it rather
        // than lend the reservation, still unpinned, to the pool through `with_extra` (exp 269). Once it is pinned,
        // `with_extra` lends nothing until that model ends, and this model's memory comes from the pool as before.
        if !pinned && !HELD_PART.with(|b| b.get()) && l.st.lock().unwrap().hold > 0 {
            l.wait_hold();
            pinned = try_pin();
        }
        if pinned {
            let v = f();
            l.unpin(need);
            return v;
        }
    }
    // short, lent out, or another model already pinned the reservation: take what this model needs
    holding(|_| need + more, f)
}

/// Run a gang of `n` members on a `len`-byte stream, reserving its actual estimated memory
/// (`gang_stream_mem(len) + n * member_mem(len / n)`) instead of `block_mem(len) + (n - 1) * member_mem(...)`
/// (a gang has no thin tier, no per-stream side tables, and no `ppmx`, so `block_mem` over-reserved ~2-3 GB).
pub(crate) fn with_gang_mem<T: Default>(len: u64, n: usize, f: impl FnOnce() -> T) -> T {
    if n < 2 {
        return with_model_mem(len, 0, f);
    }
    holding_gang(|_| gang_stream_mem(len) + (n as u64) * member_mem(len / n as u64), f)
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

/// What the archive holds besides the coders: its index, chunk table and buffers.
pub(crate) const BASE_MEM: u64 = 256 << 20;

/// Coder memory ceiling for `memory_limit_mb` MB (leaving `BASE_MEM` headroom for the index and buffers).
pub(crate) fn mem_cap_for(memory_limit_mb: usize) -> u64 {
    match memory_limit_mb {
        0 => u64::MAX,
        m => {
            let lim = (m as u64) << 20;
            lim.saturating_sub(BASE_MEM).max(lim / 2)
        }
    }
}

/// The memory ceiling (knob `memory_limit`, MB, stored with the archive so unpacking keeps to it too).
pub(crate) fn mem_cap() -> u64 {
    mem_cap_for(crate::knobs::cfg().memory_limit_mb)
}

/// Memory the main model's parallel work may fill (knob `memory` = MB): half of the machine's, and not more than
/// 60% of what is free (other programs keep theirs; the rest is headroom for the estimate being rough), counting
/// what this process holds as free to it. Read afresh (at most every 250 ms): memory other programs free during a
/// run is used, and memory they take is given up as work ends. Capped by `memory_limit`.
pub(crate) fn mem_budget() -> u64 {
    static LIVE: Live = Live::new();
    let b = match crate::knobs::cfg().memory_mb {
        m if m > 0 => (m as u64) << 20,
        _ => LIVE.get(|total, room, commit| (total / 2).min(room / 5 * 3).min(commit / 5 * 3).max(2 << 30)),
    };
    b.min(mem_cap())
}

/// A budget read from the machine's memory, again once it is 250 ms old.
struct Live(std::sync::Mutex<Option<(std::time::Instant, u64)>>);

impl Live {
    const fn new() -> Live {
        Live(std::sync::Mutex::new(None))
    }

    /// `f(total, free, commit left)`, both "free" figures counting what this process holds (8 GB if unknown).
    fn get(&self, f: impl Fn(u64, u64, u64) -> u64) -> u64 {
        let mut g = self.0.lock().unwrap();
        if let Some((t, b)) = *g {
            if t.elapsed() < std::time::Duration::from_millis(250) {
                return b;
            }
        }
        let b = match physical_memory() {
            (0, _) => 8 << 30,
            (total, free) => {
                let ours = process_memory();
                f(total, free.saturating_add(ours), commit_free().saturating_add(ours))
            }
        };
        *g = Some((std::time::Instant::now(), b));
        b
    }
}

/// What the memory pool's tasks hold right now.
pub(crate) fn pool_used() -> u64 {
    POOL.lock().unwrap().used
}

/// Memory the fast engine's models may fill side by side (knob `memory` = MB). More than the main model's budget,
/// since one model per core is its normal speed: two thirds of the machine, and not more than 80 % of what is free
/// (with what this process holds). Read afresh like `mem_budget`, and capped by `memory_limit` too.
pub(crate) fn light_budget() -> u64 {
    static LIVE: Live = Live::new();
    let b = match crate::knobs::cfg().memory_mb {
        m if m > 0 => (m as u64) << 20,
        _ => LIVE.get(|total, room, commit| (total / 3 * 2).min(room / 5 * 4).min(commit / 5 * 4).max(2 << 30)),
    };
    b.min(mem_cap())
}

/// Blocks of the main model run on every core as long as their estimated memory fits into half of the machine's
/// (knob `memory` = MB). The fast engine and LZ use every core.
/// Longest blocks start first (exp 071): a long block started last kept one core busy after all the others had
/// finished (blocks are independent, so the order never changes what is written). Results in block order.
pub(super) fn par_blocks<T: Send>(light: bool, lens: &[u64], drained: &(dyn Fn() + Sync), f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    par_blocks_by(light, lens, lens, drained, f)
}

/// `par_blocks`, started in the order of `keys` (biggest first) instead of the lengths.
pub(super) fn par_blocks_by<T: Send>(light: bool, lens: &[u64], keys: &[u64], drained: &(dyn Fn() + Sync), f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let mut order: Vec<usize> = (0..lens.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(keys[i]));
    // `drained` once the last block has started: the caller may start more work on the cores that free up
    let once = std::sync::Once::new();
    if lens.is_empty() {
        once.call_once(drained);
    }
    // a core's share of the batch: a long stream of the fast engine is cut into pieces no shorter than this, so the
    // cores all have work and each model sees as much of its block as that allows (`batch_share`)
    let share = lens.iter().sum::<u64>().div_ceil(if light { light_jobs() } else { crate::knobs::threads() }.max(1) as u64);
    let g = |k: usize| {
        if k + 1 == lens.len() {
            once.call_once(drained);
        }
        set_batch_share(share);
        let v = f(order[k]);
        set_batch_share(0);
        v
    };
    // the fast engine's coders count their own memory (`fast::coder_slot`); LZ blocks go by memory like the main
    // model's (before, any number of them ran: with 1 GB blocks, ~2 GB each, whatever the budget or memory_limit)
    let lz = crate::knobs::live_cfg().lz;
    // (each start waits its turn by expected time among the blocks of all batches being coded, exp 331)
    let ranks: Vec<u64> = order.iter().map(|&i| keys[i]).collect();
    let out = if light && lz.is_none() {
        work_ranked(lens.len(), light_jobs(), Some(&|k| ranks[k]), g)
    } else {
        let weight = |k: usize| {
            let len = lens[order[k]];
            if crate::knobs::live_overridden() {
                let s = crate::knobs::live_cfg();
                if s.lz.is_some() {
                    lz_block_mem_for(s, len)
                } else if s.light_coders() {
                    0
                } else {
                    block_mem_for(s, len)
                }
            } else if light {
                lz_block_mem(len)
            } else {
                block_mem(len)
            }
        };
        mem_ranked(lens.len(), &weight, Some(&ranks), g)
    };
    let mut slots: Vec<Option<T>> = (0..lens.len()).map(|_| None).collect();
    for (k, v) in out.into_iter().enumerate() {
        slots[order[k]] = Some(v);
    }
    slots.into_iter().map(|v| v.unwrap()).collect()
}

thread_local!(static SHARE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });

/// The bytes of the blocks coded side by side with this one, a core's share (0 outside `par_blocks`).
pub(crate) fn batch_share() -> u64 {
    SHARE.with(|s| s.get())
}

pub(crate) fn set_batch_share(share: u64) {
    SHARE.with(|s| s.set(share));
}

thread_local!(static WIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

/// The block being coded was let past the usual cap because its group is kept whole (exp 330): its text may be
/// ganged (`container::gang_wanted`) though it is shorter than a split would need.
pub(crate) fn wide_block() -> bool {
    WIDE.with(|w| w.get())
}

pub(crate) fn set_wide_block(w: bool) {
    WIDE.with(|x| x.set(w));
}

/// Memory of an LZ profile's block of `len` bytes: its output and a working copy, the far-match table (`long_range`)
/// and the coders of its pieces (match finders, PPMd: ~256 MB).
fn lz_block_mem_for(s: &crate::knobs::Settings, len: u64) -> u64 {
    let far = if s.lz.is_some_and(|l| l.long_range) { crate::lz::far_mem(len as usize) } else { 0 };
    2 * len + far + (256 << 20)
}

pub(crate) fn lz_block_mem(len: u64) -> u64 {
    lz_block_mem_for(crate::knobs::cfg(), len)
}

/// Coders of the light engines (fast, LZ, PPMd) at once: every thread allowed (at most 64), and for the fast engine
/// one per physical core (`cpu::physical`) unless `threads` is given. (Not with an LZ profile: its pieces follow the
/// worker count, so its archives would change.) The main model's blocks run by memory instead (`par_blocks`).
pub(crate) fn light_jobs() -> usize {
    let n = crate::knobs::threads().min(64);
    let s = if crate::knobs::pinned().0.is_some() { crate::knobs::cfg() } else { crate::knobs::live_cfg() };
    if s.threads == 0 && s.lz.is_none() {
        if let Some(p) = crate::cpu::physical() {
            return n.min(p.max(1));
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialize tests that inspect or saturate the process-wide `POOL`.
    static TEST_POOL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A forked part codes on a worker slot of its own (exp 349: an unwrapped file's streams ran beside the coders
    /// the slots cap, 43 at once on 20 threads); preparing a batch, it does not wait for one.
    #[test]
    fn a_forked_part_takes_a_worker_slot() {
        let on_slot = std::thread::scope(|sc| sc.spawn(part(in_work_slot)).join().unwrap());
        assert!(on_slot);
        let prep = unslotted(|| std::thread::scope(|sc| sc.spawn(part(|| (in_unslotted(), in_work_slot()))).join().unwrap()));
        assert_eq!(prep, (true, false));
    }

    /// Models side by side pin no more of a reservation than it holds; once they end, it can be lent again.
    #[test]
    fn models_share_a_reservation_only_as_far_as_it_goes() {
        let c = LeaseCell::new(100);
        assert!(c.pin(60));
        assert!(!c.pin(60), "two 60-byte models on 100 bytes");
        assert!(c.pin(40));
        c.unpin(60);
        assert!(c.pin(60));
        c.unpin(60);
        c.unpin(40);
        let g = c.st.lock().unwrap();
        assert_eq!((g.held, g.lenders, g.pins, g.pinned, g.hold), (true, 0, 0, 0, 0));
    }

    /// A hold keeps the reservation for its part: the other parts' models cannot pin into it, the part's own small
    /// models can without ending it, and its big model takes it (exp 269).
    #[test]
    fn a_hold_keeps_the_reservation_for_its_part() {
        let l = std::sync::Arc::new(LeaseCell::new(100));
        set_lease(Some(l.clone()));
        let h = hold_for(90);
        assert_eq!(l.st.lock().unwrap().hold, 90);
        assert!(h.is_set() && !hold_for(50).is_set(), "one hold at a time");
        assert!(!l.pin(30), "a sibling cannot pin into the hold");
        assert!(l.pin(10), "outside it, it can");
        l.unpin(10);
        as_held_part(true, || {
            assert!(l.pin(5), "the part's own small model");
            assert_eq!(l.st.lock().unwrap().hold, 90, "does not end the hold");
            assert!(l.pin(90));
            assert_eq!(l.st.lock().unwrap().hold, 0, "its big model takes it");
            l.unpin(90);
            l.unpin(5);
        });
        drop(h);
        // a part that ends without such a model lets the others go
        let h = hold_for(90);
        as_held_part(true, || ());
        assert_eq!(l.st.lock().unwrap().hold, 0);
        drop(h);
        set_lease(None);
        let g = l.st.lock().unwrap();
        assert_eq!((g.held, g.lenders, g.pins, g.pinned, g.hold), (true, 0, 0, 0, 0));
    }

    /// A sibling waiting for a hold lends its worker slot so the held part can take one and clear the hold.
    #[test]
    fn hold_wait_lends_worker_slot() {
        struct FillAllButOne(usize);
        impl FillAllButOne {
            fn new() -> Self {
                let cap = work_cap();
                let take = cap.saturating_sub(1);
                let mut g = WORK_USED.lock().unwrap();
                while *g + take > cap {
                    g = WORK_FREED.wait(g).unwrap();
                }
                *g += take;
                FillAllButOne(take)
            }
        }
        impl Drop for FillAllButOne {
            fn drop(&mut self) {
                if self.0 > 0 {
                    let mut g = WORK_USED.lock().unwrap();
                    *g -= self.0;
                    WORK_FREED.notify_all();
                }
            }
        }

        let _fill = FillAllButOne::new();
        let len = 1u64 << 20;
        let w = block_mem(len).min(mem_budget());
        let l = std::sync::Arc::new(LeaseCell::new(w));
        set_lease(Some(l.clone()));
        let h = hold_for(w);
        assert!(h.is_set());

        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::time::Instant::now();
        std::thread::scope(|sc| {
            let l1 = l.clone();
            let sib = sc.spawn(part(move || {
                set_lease(Some(l1));
                tx.send(()).unwrap();
                with_model_mem(len, 0, || ());
                set_lease(None);
            }));
            let l2 = l.clone();
            let held = sc.spawn(move || {
                rx.recv().unwrap();
                part(move || {
                    set_lease(Some(l2));
                    as_held_part(true, || with_model_mem(len, 0, || ()));
                    set_lease(None);
                })()
            });
            sib.join().unwrap();
            held.join().unwrap();
        });
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "hold wait starved held part: {:?}", t.elapsed());
        drop(h);
        set_lease(None);
        let g = l.st.lock().unwrap();
        assert_eq!((g.held, g.lenders, g.pins, g.pinned, g.hold), (true, 0, 0, 0, 0));
    }

    /// When the held part lends the reservation (e.g. a gang) instead of pinning it, the hold clears immediately
    /// and a small sibling asks the pool only for its own `need`, not the whole block reservation.
    #[test]
    fn held_part_lend_clears_hold_and_sibling_takes_only_need() {
        let _guard = TEST_POOL.lock().unwrap();
        let big_len = 32u64 << 20;
        let small_len = 4096u64;
        let w = block_mem(big_len).min(mem_budget());
        let small_need = block_mem(small_len).min(mem_budget());
        assert!(small_need < w);

        // account for the lease in POOL so lend/unlend balance cleanly
        pool_take(w);
        let l = std::sync::Arc::new(LeaseCell::new(w));
        set_lease(Some(l.clone()));
        let h = hold_for(w);
        assert!(h.is_set());

        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::time::Instant::now();
        std::thread::scope(|sc| {
            let l1 = l.clone();
            let sib = sc.spawn(move || {
                set_lease(Some(l1));
                tx.send(()).unwrap();
                with_model_mem(small_len, 0, || {
                    // while the held part lent out `w`, only `small_need` (+ any concurrent test) should be taken
                    assert!(pool_used() < w, "sibling over-asked: pool_used={} w={}", pool_used(), w);
                });
                set_lease(None);
            });
            let l2 = l.clone();
            let held = sc.spawn(move || {
                rx.recv().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(20));
                set_lease(Some(l2.clone()));
                as_held_part(true, || {
                    l2.lend();
                    assert_eq!(l2.st.lock().unwrap().hold, 0, "lend by held part must clear hold");
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    l2.unlend();
                });
                set_lease(None);
            });
            sib.join().unwrap();
            held.join().unwrap();
        });
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "sibling timed out on hold: {:?}", t.elapsed());
        drop(h);
        set_lease(None);
        l.release();
    }

    /// Higher-priority waiters (`pool_take_pri(..., 1)`, used by gangs) start ahead of queued lower-priority blocks.
    #[test]
    fn high_priority_waiter_runs_before_queued_normal_waiter() {
        let _guard = TEST_POOL.lock().unwrap();
        let b = mem_budget();
        let half = b / 2 + 1;
        // Fill pool so both waiters must block
        pool_take(b);
        let order = std::sync::Mutex::new(Vec::new());
        let (tx0, rx0) = std::sync::mpsc::channel();
        let (tx1, rx1) = std::sync::mpsc::channel();
        std::thread::scope(|sc| {
            let h0 = sc.spawn(|| {
                tx0.send(()).unwrap();
                pool_take_pri(half, 0, None, false);
                order.lock().unwrap().push(0);
                pool_give(half);
            });
            rx0.recv().unwrap();
            // wait until h0 is queued
            while POOL.lock().unwrap().waiters.is_empty() {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let h1 = sc.spawn(|| {
                tx1.send(()).unwrap();
                pool_take_pri(half, 1, None, false);
                order.lock().unwrap().push(1);
                pool_give(half);
            });
            rx1.recv().unwrap();
            while POOL.lock().unwrap().waiters.len() < 2 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            pool_give(b);
            h0.join().unwrap();
            h1.join().unwrap();
        });
        assert_eq!(*order.lock().unwrap(), vec![1, 0]);
    }
}
