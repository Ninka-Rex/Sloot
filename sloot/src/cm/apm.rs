//! Adaptive probability map (SSE): refines a probability by a context, interpolating over the stretched input.

use super::logistic::{squash16, stretch};

/// Adaptive probability map (SSE): refines a probability given a context, interpolating 33 buckets
/// over the stretched input. 16-bit probabilities.
#[derive(Clone)]
pub struct Apm {
    t: Vec<u16>,
    idx: usize,
    rate: i32,
    n: Vec<u8>, // per-bucket update count: a young bucket learns at 1 / (count + N0), then at the fixed rate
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
        let row: Vec<u16> = (0..33).map(|j| squash16((j as i32 - 16) * 128).clamp(16, 65520) as u16).collect();
        Apm { t: row.repeat(n), idx: 0, rate, n: vec![0u8; n * 33] }
    }

    /// Consensus (exp 052): the probabilities and the per-bucket counts, 33 per context.
    pub fn cons_views(&mut self) -> [super::ConsView; 2] {
        [
            super::ConsView { ptr: self.t.as_mut_ptr() as usize, len: self.t.len(), row: 33, ty: 1 },
            super::ConsView { ptr: self.n.as_mut_ptr() as usize, len: self.n.len(), row: 33, ty: 3 },
        ]
    }

    /// pr16: input probability (16-bit); returns refined 16-bit probability.
    #[allow(dead_code)]
    #[inline(always)]
    pub fn p(&mut self, pr16: i32, cx: usize) -> i32 {
        let s = stretch(pr16 >> 4) + 2048; // 1..4095
        self.p_lw((s >> 7) as usize, s & 127, cx)
    }

    /// Like `p`, with `(lo, w)` precomputed once for a shared input probability across multiple APMs.
    #[inline(always)]
    pub fn p_lw(&mut self, lo: usize, w: i32, cx: usize) -> i32 {
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        // SAFETY: cx < n, lo <= 31, so base + 1 < t.len()
        let (a, b) = unsafe { (*self.t.get_unchecked(base), *self.t.get_unchecked(base + 1)) };
        (a as i32 * (128 - w) + b as i32 * w) >> 7
    }

    #[allow(dead_code)]
    #[inline(always)]
    pub fn prefetch(&self, cx: usize) {
        let p = self.t.as_ptr().wrapping_add(cx * 33);
        super::prefetch(p as *const u8);
        super::prefetch(p.wrapping_add(16) as *const u8);
        super::prefetch(self.n.as_ptr().wrapping_add(cx * 33 + 16));
    }

    #[inline(always)]
    pub fn update(&mut self, y: u32) {
        let g = ((y as i32) << 16) + ((y as i32) << self.rate) - y as i32 - y as i32;
        // SAFETY: self.idx was set in p() to base + (w >> 6) < t.len() == n.len()
        let v = unsafe { *self.t.get_unchecked(self.idx) } as i32;
        let cnt = unsafe { self.n.get_unchecked_mut(self.idx) };
        let k = *cnt as i32 + N0;
        if k < 1 << self.rate {
            *cnt += 1;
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
            unsafe { *self.t.get_unchecked_mut(self.idx) = (v + delta).clamp(16, 65520) as u16 };
            return;
        }
        unsafe { *self.t.get_unchecked_mut(self.idx) = (v + ((g - v) >> self.rate)).clamp(16, 65520) as u16 };
    }
}

impl crate::cm::snap::Snap for Apm {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, t, idx, rate, n);
    }
}
