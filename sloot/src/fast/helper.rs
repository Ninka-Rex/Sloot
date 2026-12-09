//! The ensemble's second engine on its own thread.

use super::word::WordModel;

/// The ensemble's second engine (exp 183), in line or on a thread of its own that runs one bit ahead: after the main
/// model codes bit t it publishes the bit; the helper learns it, predicts bit t + 1 and publishes that while the main
/// model updates itself and computes its own prediction. One cache line each way, spin waits; the helper only sees the
/// coded bits, so the output is the same either way.
pub(super) struct Helper {
    pub(super) sh: std::sync::Arc<HelperSh>,
    pub(super) th: bool,
    pub(super) t: u64, // bits coded so far
    pub(super) jh: Option<std::thread::JoinHandle<()>>, // its thread, joined on drop (so its memory is free when we return)
}

#[repr(C)]
pub(super) struct HelperSh {
    pub(super) ybit: Pad,  // main -> helper: (bits coded) << 1 | last bit
    pub(super) pbit: Pad,  // helper -> main: (bit index) << 17 | 1 << 16 | p (16 bits)
    pub(super) stop: std::sync::atomic::AtomicBool,
    pub(super) model: std::cell::UnsafeCell<WordModel>,
}

/// An atomic alone on its own 128-byte line (the two directions do not share a line).
#[repr(C, align(128))]
pub(super) struct Pad(std::sync::atomic::AtomicU64);

impl std::ops::Deref for Pad {
    type Target = std::sync::atomic::AtomicU64;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

// SAFETY: the model is used by one side at a time: the helper thread between seeing bit t and publishing p for bit
// t + 1, the owner only while the helper is parked waiting (after it published p for the current bit) or in line
unsafe impl Sync for HelperSh {}
unsafe impl Send for HelperSh {}

impl Helper {
    pub(super) fn new(m: WordModel) -> Helper {
        let th = crate::knobs::threads() > 1;
        Helper::start(m, 0, th)
    }

    pub(super) fn start(mut m: WordModel, t: u64, th: bool) -> Helper {
        use std::sync::atomic::Ordering::*;
        let th = th && helper_slot();
        let p0 = m.p() as u64;
        let sh = std::sync::Arc::new(HelperSh { model: std::cell::UnsafeCell::new(m), ybit: Pad(std::sync::atomic::AtomicU64::new(t << 1)), pbit: Pad(std::sync::atomic::AtomicU64::new(t << 17 | 1 << 16 | p0)), stop: std::sync::atomic::AtomicBool::new(false) });
        let mut jh = None;
        if th {
            let s2 = sh.clone();
            jh = Some(std::thread::spawn(move || {
                let mut seen = t;
                loop {
                    // wait for the next bit
                    let mut spins = 0u32;
                    let y = loop {
                        let v = s2.ybit.load(Acquire);
                        if v >> 1 > seen {
                            break v;
                        }
                        if s2.stop.load(Relaxed) {
                            HELPERS.fetch_sub(1, Relaxed);
                            return;
                        }
                        spins += 1;
                        if spins < 4096 {
                            std::hint::spin_loop();
                        } else {
                            std::thread::yield_now();
                        }
                    };
                    seen = y >> 1;
                    // SAFETY: the owner waits for pbit before touching the model again
                    let m = unsafe { &mut *s2.model.get() };
                    let p = helper_step(m, (y & 1) as u32) as u64;
                    s2.pbit.store(seen << 17 | 1 << 16 | p, Release);
                }
            }));
        }
        Helper { sh, th, t, jh }
    }

    /// The helper's probability for the current bit.
    #[inline(always)]
    pub(crate) fn p(&mut self) -> u32 {
        use std::sync::atomic::Ordering::*;
        let mut spins = 0u32;
        loop {
            let v = self.sh.pbit.load(Acquire);
            if v >> 17 == self.t && v >> 16 & 1 == 1 {
                return (v & 0xFFFF) as u32;
            }
            spins += 1;
            if spins < 4096 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
    }

    /// The current bit was y.
    #[inline(always)]
    pub(crate) fn update(&mut self, y: u32) {
        use std::sync::atomic::Ordering::*;
        self.t += 1;
        if self.th {
            self.sh.ybit.store(self.t << 1 | y as u64, Release);
        } else {
            // SAFETY: no thread
            let m = unsafe { &mut *self.sh.model.get() };
            m.update(y);
            let p = m.p() as u64;
            self.sh.pbit.store(self.t << 17 | 1 << 16 | p, Relaxed);
        }
    }
}

impl Helper {
    /// Exp 184: wait until the helper is parked on the current bit.
    pub(super) fn settle(&self) {
        use std::sync::atomic::Ordering::*;
        while self.sh.pbit.load(Acquire) >> 17 != self.t {
            std::hint::spin_loop();
        }
    }

    /// Exp 184 / 198: sort the helper's overlay changes by region (it is parked: `settle` first).
    pub(super) fn collect(&self, parts: usize) {
        self.settle();
        // SAFETY: parked until the next bit is published
        unsafe { (*self.sh.model.get()).cow_collect(parts) };
    }

    /// # Safety
    /// The helper is parked (it collected) and only the caller writes region `part` of its trunk.
    pub(super) unsafe fn apply(&self, part: usize) {
        // SAFETY: parked until the next bit is published
        unsafe { (*self.sh.model.get()).cow_apply(part) };
    }

    pub(super) fn clear(&self) {
        self.settle();
        // SAFETY: parked until the next bit is published
        unsafe { (*self.sh.model.get()).cow_clear() };
    }

    /// Exp 184: freeze the helper's table too (copy-on-write fork), while it is parked on the current bit.
    pub(super) fn freeze(&mut self, pb: u8) {
        use std::sync::atomic::Ordering::*;
        loop {
            let v = self.sh.pbit.load(Acquire);
            if v >> 17 == self.t {
                break;
            }
            std::hint::spin_loop();
        }
        // SAFETY: the helper is parked until the next bit is published
        unsafe { (*self.sh.model.get()).freeze(pb) };
    }
}

impl Clone for Helper {
    /// A copy (staggered fork): wait until the helper has published its prediction for the current bit (then it is
    /// parked), copy its model, and start the copy's own thread at the same point.
    fn clone(&self) -> Helper {
        use std::sync::atomic::Ordering::*;
        loop {
            let v = self.sh.pbit.load(Acquire);
            if v >> 17 == self.t {
                break;
            }
            std::hint::spin_loop();
        }
        // SAFETY: the helper is parked until the next bit is published
        let m = unsafe { (*self.sh.model.get()).clone() };
        let p = self.sh.pbit.load(Acquire);
        if self.th && helper_slot() {
            // start a thread on the copy (one copy of the model, not two)
            return Helper::start_parked(m, self.t, p);
        }
        let sh = std::sync::Arc::new(HelperSh { model: std::cell::UnsafeCell::new(m), ybit: Pad(std::sync::atomic::AtomicU64::new(self.t << 1)), pbit: Pad(std::sync::atomic::AtomicU64::new(p)), stop: std::sync::atomic::AtomicBool::new(false) });
        Helper { sh, th: false, t: self.t, jh: None }
    }
}

impl Helper {
    /// A thread for a copied model whose prediction for bit t is already known (`p` as published).
    pub(super) fn start_parked(m: WordModel, t: u64, p: u64) -> Helper {
        use std::sync::atomic::Ordering::*;
        let sh = std::sync::Arc::new(HelperSh { model: std::cell::UnsafeCell::new(m), ybit: Pad(std::sync::atomic::AtomicU64::new(t << 1)), pbit: Pad(std::sync::atomic::AtomicU64::new(p)), stop: std::sync::atomic::AtomicBool::new(false) });
        let s2 = sh.clone();
        let jh = Some(std::thread::spawn(move || {
            let mut seen = t;
            loop {
                let mut spins = 0u32;
                let y = loop {
                    let v = s2.ybit.load(Acquire);
                    if v >> 1 > seen {
                        break v;
                    }
                    if s2.stop.load(Relaxed) {
                        HELPERS.fetch_sub(1, Relaxed);
                        return;
                    }
                    spins += 1;
                    if spins < 4096 {
                        std::hint::spin_loop();
                    } else {
                        std::thread::yield_now();
                    }
                };
                seen = y >> 1;
                let m = unsafe { &mut *s2.model.get() };
                let p = helper_step(m, (y & 1) as u32) as u64;
                s2.pbit.store(seen << 17 | 1 << 16 | p, Release);
            }
        }));
        Helper { sh, th: true, t, jh }
    }
}

thread_local!(pub(super) static NO_ENS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
/// Run `f` with the ensemble helper off for the streams it codes (exp 183: the pieces of a long stream are coded side
/// by side, where most helpers would run in line: Linux 7.3.4's 1.7 GB tar +82 % time for -1.0 %). Such a stream
/// carries params byte 13 = 1, so its decoder leaves the helper out too.
pub fn without_helper<T>(f: impl FnOnce() -> T) -> T {
    let old = NO_ENS.with(|c| c.replace(true));
    let v = f();
    NO_ENS.with(|c| c.set(old));
    v
}

/// Whether this thread codes a piece of a long stream (`without_helper` marks them).
pub fn in_piece() -> bool {
    NO_ENS.with(|c| c.get())
}

/// The ensemble helper's table: about 2 buckets per byte, at most the `tables` limit and at
/// most the main model's own table (`Model::new` takes the smaller).
pub fn ens_tbits(len: usize) -> u32 {
    ((len * 2).max(1 << 16).next_power_of_two().trailing_zeros()).clamp(16, crate::knobs::cfg().fast_table_bits().min(27))
}

/// Helper threads allowed at once: half the physical cores; with `threads=N` (sloot kept to N processors), those the
/// models leave free (`super::coders`). A helper waits for its coder bit by bit, spinning, so two sharing one
/// processor mostly take turns: High on two 16 MB texts with threads=2 took 1,059 s with a helper beside each
/// coder, 67 s with them in line (same bytes).
pub(super) fn helper_cap() -> usize {
    match crate::cpu::thread_limit() {
        Some(n) => n.saturating_sub(super::coders()),
        None => (crate::cpu::physical().unwrap_or(4) / 2).max(1),
    }
}

/// Helper threads running now: at most half the physical cores get one (with `threads=N`, the processors the models
/// leave free), the rest run in line (same output).
pub(super) static HELPERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub(super) fn helper_slot() -> bool {
    let cap = helper_cap();
    // a compare-exchange loop: `fetch_update` is deprecated by new compilers and its successor is too new for old ones
    use std::sync::atomic::Ordering::{AcqRel, Acquire};
    let mut n = HELPERS.load(Acquire);
    while n < cap {
        match HELPERS.compare_exchange_weak(n, n + 1, AcqRel, Acquire) {
            Ok(_) => return true,
            Err(v) => n = v,
        }
    }
    false
}

/// The helper's step: learn bit y, predict the next one (the AVX2 copy where the CPU has it, like the coding loops).
#[inline(always)]
pub(super) fn helper_step_k<const V: bool>(m: &mut WordModel, y: u32) -> u32 {
    m.update(y);
    m.p()
}
v3fn!(fn helper_step(m: &mut WordModel, y: u32) -> u32 => helper_step_k);

impl Drop for Helper {
    fn drop(&mut self) {
        self.sh.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(j) = self.jh.take() {
            let _ = j.join();
        }
    }
}
