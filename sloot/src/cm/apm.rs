//! Adaptive probability map (SSE): refines a probability by a context, interpolating over the stretched input.

use super::logistic::squash16;

/// Adaptive probability map (SSE): refines a probability given a context, interpolating 33 buckets
/// over the stretched input. Each cell packs `(p: u16) << 8 | (cnt: u8)` into one `u32` so `update`
/// hits the same cache line as `p_lw` (matching `fast/mixer.rs`).
#[derive(Clone)]
pub struct Apm {
    t: Vec<u32>,
    idx: usize,
    cx: u32,
    rate: i32,
    gmark: Vec<u8>,   // gang: per context row, updated since last GSYNC (empty = not tracked)
    gdirty: Vec<u32>, // those context rows
}

const N0: i32 = 9;

/// Precomputed `ceil(2^32 / d)` for `d in 1..=256`: replaces integer division `/ k` in `Apm::update`
/// bit-for-bit for all `|g - v| <= 65792`.
static APM_INV: [u64; 257] = {
    let mut t = [0u64; 257];
    let mut d = 1usize;
    while d <= 256 {
        t[d] = (1u64 << 32).div_ceil(d as u64);
        d += 1;
    }
    t
};

impl Apm {
    pub fn new(n: usize, rate: i32) -> Self {
        let row: Vec<u32> = (0..33).map(|j| (squash16((j - 16) * 128).clamp(16, 65520) as u32) << 8).collect();
        Apm { t: row.repeat(n), idx: 0, cx: 0, rate, gmark: Vec::new(), gdirty: Vec::new() }
    }

    /// Consensus (exp 052): packed `(p: u16) << 8 | (cnt: u8)` view, 33 per context (`ty = 4`), with dirty-row
    /// tracking switched on so `GSYNC` merges only rows updated since the last sync instead of scanning all rows.
    pub fn cons_views(&mut self) -> [super::ConsView; 1] {
        self.gmark = vec![0; self.t.len() / 33];
        self.gdirty.clear();
        [super::ConsView { ptr: self.t.as_mut_ptr() as usize, len: self.t.len(), row: 33, ty: 4 }]
    }

    /// Context rows updated since the last `GSYNC` (ascending), marks cleared.
    pub fn take_dirty(&mut self) -> Vec<u32> {
        let mut d = std::mem::take(&mut self.gdirty);
        for &r in &d {
            self.gmark[r as usize] = 0;
        }
        d.sort_unstable();
        d
    }

    /// The refined 16-bit probability of the input whose stretch (+ 2048) falls in bucket `lo` at weight `w` (computed
    /// once for an input shared by several APMs).
    #[inline(always)]
    pub fn p_lw(&mut self, lo: usize, w: i32, cx: usize) -> i32 {
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        self.cx = cx as u32;
        // SAFETY: cx < n, lo <= 31, so base + 1 < t.len()
        let (a, b) = unsafe { (*self.t.get_unchecked(base) >> 8, *self.t.get_unchecked(base + 1) >> 8) };
        (a as i32 * (128 - w) + b as i32 * w) >> 7
    }

    #[inline(always)]
    pub fn prefetch(&self, cx: usize) {
        let p = self.t.as_ptr().wrapping_add(cx * 33);
        super::prefetch(p as *const u8);
        super::prefetch(p.wrapping_add(16) as *const u8);
    }

    #[inline(always)]
    pub fn update(&mut self, y: u32) {
        if !self.gmark.is_empty() {
            let cx = self.cx as usize;
            debug_assert!(cx < self.gmark.len());
            if unsafe { *self.gmark.get_unchecked(cx) } == 0 {
                unsafe { *self.gmark.get_unchecked_mut(cx) = 1 };
                self.gdirty.push(self.cx);
            }
        }
        let g = ((y as i32) << 16) + ((y as i32) << self.rate) - y as i32 - y as i32;
        // SAFETY: self.idx was set in p() to base + (w >> 6) < t.len()
        let cell = unsafe { self.t.get_unchecked_mut(self.idx) };
        let e = *cell;
        let v = (e >> 8) as i32;
        let cnt = (e & 0xFF) as i32;
        let k = cnt + N0;
        if k < 1 << self.rate {
            let diff = g - v;
            let delta = if (k as usize) < APM_INV.len() {
                if diff >= 0 {
                    ((diff as u64 * APM_INV[k as usize]) >> 32) as i32
                } else {
                    -((((-diff) as u64 * APM_INV[k as usize]) >> 32) as i32)
                }
            } else {
                diff / k
            };
            *cell = (((v + delta).clamp(16, 65520) as u32) << 8) | ((cnt + 1) as u32);
            return;
        }
        *cell = (((v + ((g - v) >> self.rate)).clamp(16, 65520) as u32) << 8) | (cnt as u32);
    }
}

impl crate::cm::snap::Snap for Apm {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, t, idx, cx, rate);
    }
}

/// A 16-bit SSE with one fixed rate (the BWT coder and the fast engine's word model): interpolates 33 buckets of
/// the stretched input like `Apm`, without per-bucket counts.
#[derive(Clone)]
pub struct Apm16 {
    t: Vec<u16>,
    idx: usize,
    rate: i32,
}

impl Apm16 {
    pub fn new(n: usize, rate: i32) -> Self {
        let row: Vec<u16> = (0..33).map(|j| squash16((j - 16) * 128).clamp(16, 65520) as u16).collect();
        Apm16 { t: row.repeat(n), idx: 0, rate }
    }

    /// `st`: stretched input probability; returns the refined 16-bit probability.
    #[inline(always)]
    pub fn p(&mut self, st: i32, cx: usize) -> i32 {
        let s = st.clamp(-2047, 2047) + 2048;
        self.p_lw((s >> 7) as usize, s & 127, cx)
    }

    /// Like `p`, with the bucket `lo` and weight `w` of a shared input computed once.
    #[inline(always)]
    pub fn p_lw(&mut self, lo: usize, w: i32, cx: usize) -> i32 {
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        debug_assert!(base + 1 < self.t.len());
        // SAFETY: cx < n and lo <= 31, so base + 1 < 33 * n
        let (a, b) = unsafe { (*self.t.get_unchecked(base), *self.t.get_unchecked(base + 1)) };
        (a as i32 * (128 - w) + b as i32 * w) >> 7
    }

    #[inline(always)]
    pub fn prefetch(&self, cx: usize) {
        let p = self.t.as_ptr().wrapping_add(cx * 33);
        super::prefetch(p as *const u8);
        super::prefetch(p.wrapping_add(16) as *const u8);
    }

    #[inline(always)]
    pub fn up(&mut self, y: u32) {
        let g = ((y as i32) << 16) + ((y as i32) << self.rate) - 2 * y as i32;
        debug_assert!(self.idx < self.t.len());
        // SAFETY: idx was set by p_lw to a cell of this table
        let cell = unsafe { self.t.get_unchecked_mut(self.idx) };
        let v = *cell as i32;
        *cell = (v + ((g - v) >> self.rate)).clamp(16, 65520) as u16;
    }
}
