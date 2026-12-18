//! Adaptive maps, SSE stages and the mixers of the fast engine (with their AVX2 kernels).

use super::*;

/// Rev 9: the update count a new SSE cell starts from (its first rate is 1 / 12).
pub(super) const SSE_START: u8 = 12;

/// Rev 8: a weight set's rate in 1/256 mixer-rate units is base + extra * k / (k + its updates so far): a new set
/// learns fast (rate 21.5), a settled one slowly (1.5).
pub(super) const SET_RATE: (i32, i32, u32) = (384, 5120, 256);

/// Precomputed `(extra * k) / (k + c)` for `SET_RATE` and `c < 4096`: eliminates three 64-bit divisions per bit.
static RATE_LUT: [u16; 4096] = {
    let mut t = [0u16; 4096];
    let mut c = 0usize;
    while c < 4096 {
        t[c] = ((SET_RATE.1 as u64 * SET_RATE.2 as u64) / (SET_RATE.2 as u64 + c as u64)) as u16;
        c += 1;
    }
    t
};

/// Adaptive probability per index; entry = 22-bit p << 10 | count.
#[derive(Clone)]
pub(super) struct Sm {
    pub(super) t: Vec<u32>,
    pub(super) limit: u32,
}

pub(super) use crate::cm::statemap::DT;

impl Sm {
    pub(super) fn states(sets: usize, limit: u32) -> Sm {
        // the same 256-entry row for every set: computed once, then copied
        let row: Vec<u32> = (0..256).map(crate::cm::statemap::state_init).collect();
        Sm { t: row.repeat(sets), limit }
    }
    pub(super) fn flat(n: usize, limit: u32) -> Sm {
        Sm { t: vec![1u32 << 31; n], limit }
    }
    #[inline(always)]
    pub(super) fn p(&self, i: usize) -> i32 {
        debug_assert!(i < self.t.len());
        (unsafe { *self.t.get_unchecked(i) } >> 20) as i32
    }
    #[inline(always)]
    pub(super) fn up(&mut self, i: usize, y: u32) {
        debug_assert!(i < self.t.len());
        let cell = unsafe { self.t.get_unchecked_mut(i) };
        let e = *cell;
        let n = e & 1023;
        let p = (e >> 10) as i64;
        let np = p + ((((y as i64) << 22) - p) * unsafe { *DT.get_unchecked(n as usize) } as i64 >> 16);
        *cell = ((np as u32) << 10) | (n + (n < self.limit) as u32);
    }
}

/// Precomputed `ceil(2^32 / d)` for `d in 1..=256`: replaces integer division `/ (n + 1)` in `Apm::up`
/// bit-for-bit for all `|diff| <= 65536`.
static APM_INV: [u64; 257] = {
    let mut t = [0u64; 257];
    let mut d = 1usize;
    while d <= 256 {
        t[d] = (1u64 << 32).div_ceil(d as u64);
        d += 1;
    }
    t
};

/// SSE over 33 interpolation buckets of the stretched probability.
/// Each cell packs `(p: u16) << 8 | (cnt: u8)` into one `u32` so `Apm::up` hits the same cache line as `Apm::p`.
#[derive(Clone)]
pub(super) struct Apm {
    pub(super) t: Vec<u32>,
    pub(super) idx: usize,
    pub(super) rate: i32,
}

impl Apm {
    pub(super) fn new(n: usize, rate: i32) -> Apm {
        // every context starts with the same 33-entry row: computed once, then copied (was 2.4 M squash16 calls per
        // model, ~5 ms for every fast-engine stream and trial estimate)
        let row: Vec<u32> = (0..33)
            .map(|j| ((squash16((j - 16) * 128).clamp(16, 65520) as u32) << 8) | SSE_START as u32)
            .collect();
        let t = row.repeat(n);
        Apm { t, idx: 0, rate }
    }
    #[inline(always)]
    pub(super) fn p_lw(&mut self, lo: usize, w: i32, cx: usize) -> i32 {
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        // SAFETY: cx < n, lo <= 31, so base + 1 < self.t.len()
        let (a, b) = unsafe { (*self.t.get_unchecked(base) >> 8, *self.t.get_unchecked(base + 1) >> 8) };
        (a as i32 * (128 - w) + b as i32 * w) >> 7
    }
    #[inline(always)]
    pub(super) fn up(&mut self, y: u32) {
        // SAFETY: self.idx was set in p_lw to base + (w >> 6) < self.t.len()
        let cell = unsafe { self.t.get_unchecked_mut(self.idx) };
        let e = *cell;
        let v = (e >> 8) as i32;
        let n = (e & 0xFF) as usize;
        // a new cell learns fast and settles to the fixed rate
        if n < (1usize << self.rate) && n < 255 {
            let delta = if y != 0 {
                (((65536 - v) as u64 * APM_INV[n + 1]) >> 32) as i32
            } else {
                -(((v as u64 * APM_INV[n + 1]) >> 32) as i32)
            };
            let np = (v + delta).clamp(16, 65520) as u32;
            *cell = (np << 8) | (n + 1) as u32;
            return;
        }
        let g = ((y as i32) << 16) + ((y as i32) << self.rate) - 2 * y as i32;
        let np = (v + ((g - v) >> self.rate)).clamp(16, 65520) as u32;
        *cell = (np << 8) | (n as u32);
    }
}

#[derive(Clone)]
pub(super) struct Mixer {
    pub(super) w: Vec<i32>,
    pub(super) n: usize,
    pub(super) sel: usize,
    pub(super) sel_idx: usize,
    pub(super) lr: i32,
    pub(super) pr: i32,
    // shared weights: every set is global + its own offset; the global part learns from every bit, so rarely
    // selected sets start from what the others learned instead of from 1/n
    pub(super) g: Vec<i32>,
    pub(super) eff: Vec<i32>,
    pub(super) sr: Option<(i32, i32, u32)>, // per-weight-set rates (`SET_RATE`); None: the stream's one rate `lr`
    pub(super) cnt: Vec<u32>,               // updates of each weight set (empty without `sr`)
}
impl Mixer {
    /// Learn with per-weight-set rates.
    pub(super) fn set_rates(mut self, sr: Option<(i32, i32, u32)>) -> Mixer {
        self.sr = sr;
        if sr.is_some() {
            self.cnt = vec![0; self.w.len() / self.n];
        }
        self
    }

    /// The prediction error times this update's rate (for the selected weight set), as `mx_upd_k` takes it.
    #[inline(always)]
    pub(super) fn scaled_err(&mut self, y: u32) -> i32 {
        let d = ((y as i32) << 12) - self.pr;
        match self.sr {
            None => d * self.lr,
            Some((base, extra, k)) => {
                let s = self.sel_idx;
                debug_assert!(s < self.cnt.len());
                let cnt = unsafe { self.cnt.get_unchecked_mut(s) };
                let c = *cnt;
                *cnt = c.saturating_add(1);
                let add = if (c as usize) < RATE_LUT.len() && extra == SET_RATE.1 && k == SET_RATE.2 {
                    unsafe { *RATE_LUT.get_unchecked(c as usize) as i32 }
                } else {
                    ((extra as u64 * k as u64) / (k as u64 + c as u64)) as i32
                };
                let rate = base + add;
                // |d| < 4096 and rate <= base + extra: the product fits easily; rounded back to rate units
                (d * rate + 128) >> 8
            }
        }
    }

    pub(super) fn new(n: usize, sets: usize, lr: i32) -> Mixer {
        // Pad row stride to a multiple of 8 when n >= 8 so AVX2 kernels never run a scalar tail loop.
        // Callers pass `x` with zeros in `n..stride`, so padded weights stay 0 and dot products are bit-exact.
        let stride = if n >= 8 { (n + 7) & !7 } else { n };
        let mut g = vec![0i32; stride];
        let g0 = (1 << 16) / n as i32;
        g[..n].fill(g0);
        Mixer { w: vec![0; stride * sets], n: stride, sel: 0, sel_idx: 0, lr, pr: 2048, g, eff: vec![0; stride], sr: None, cnt: Vec::new() }
    }
    #[inline(always)]
    pub(super) fn mix_k<const V: bool>(&mut self, x: &[i32], sel: usize) -> i32 {
        self.sel_idx = sel;
        self.sel = sel * self.n;
        let mut dot = 0i32;
        #[cfg(target_arch = "x86_64")]
        if V && self.n >= 8 {
            // SAFETY: caller verified AVX2 (V == true); slices are at least self.n long (multiple of 8)
            dot = unsafe { mx_dot_k(&x[..self.n], &self.w[self.sel..self.sel + self.n], &self.g[..self.n]) };
            let s = (dot >> 4).clamp(-2047, 2047);
            self.pr = squash16(s) >> 4;
            return s;
        }
        for i in 0..self.n {
            self.eff[i] = self.g[i] + self.w[self.sel + i];
            dot = dot.wrapping_add((x[i] * (self.eff[i] >> 4)) >> 8);
        }
        let s = (dot >> 4).clamp(-2047, 2047);
        self.pr = squash16(s) >> 4;
        s
    }
    /// Learn bit `y` (rates are in 1/16 units).
    #[inline(always)]
    pub(super) fn up_k<const V: bool>(&mut self, x: &[i32], y: u32) {
        let err = self.scaled_err(y);
        #[cfg(target_arch = "x86_64")]
        if V && self.n >= 8 {
            let n = self.n;
            let ge = ((y as i32) << 12) - self.pr;
            // SAFETY: caller verified AVX2 (V == true); slices are n long (multiple of 8)
            unsafe { mx_upd_wg_k(&x[..n], &mut self.w[self.sel..self.sel + n], &mut self.g[..n], err, ge) };
            return;
        }
        let w = &mut self.w[self.sel..self.sel + self.n];
        for i in 0..self.n {
            w[i] += (x[i] * err + (1 << 13)) >> 14;
        }
        let ge = ((y as i32) << 12) - self.pr;
        for i in 0..self.n {
            self.g[i] += (x[i] * ge + (1 << 13)) >> 14;
        }
    }
}

/// Mixer dot product, AVX2 (exp 176): sum of (x * ((w + g) >> 4)) >> 8, wrapping; the same integer operations as
/// the scalar loop in `Mixer::mix` (lane order does not matter for a wrapping sum), so the output is identical.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_dot_k(x: &[i32], w: &[i32], g: &[i32]) -> i32 {
    use std::arch::x86_64::*;
    let n = x.len();
    let mut acc = _mm256_setzero_si256();
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let wv = _mm256_add_epi32(_mm256_loadu_si256(w.as_ptr().add(i) as *const __m256i), _mm256_loadu_si256(g.as_ptr().add(i) as *const __m256i));
            let t = _mm256_srai_epi32(_mm256_mullo_epi32(xv, _mm256_srai_epi32(wv, 4)), 8);
            acc = _mm256_add_epi32(acc, t);
        }
        i += 8;
    }
    let dot = unsafe {
        let s = _mm_add_epi32(_mm256_castsi256_si128(acc), _mm256_extracti128_si256(acc, 1));
        let s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0b01_00_11_10));
        let s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0b10_11_00_01));
        _mm_cvtsi128_si32(s)
    };
    debug_assert_eq!(i, n);
    dot
}

/// Fused `w` + `g` mixer update, AVX2: loads `x` once for both `w` and `g` (bit-identical to two `mx_upd_k`).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_upd_wg_k(x: &[i32], w: &mut [i32], g: &mut [i32], err: i32, ge: i32) {
    use std::arch::x86_64::*;
    let n = x.len();
    let ev = _mm256_set1_epi32(err);
    let gv = _mm256_set1_epi32(ge);
    let rnd = _mm256_set1_epi32(1 << 13);
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let pw = w.as_mut_ptr().add(i) as *mut __m256i;
            let pg = g.as_mut_ptr().add(i) as *mut __m256i;
            let wv = _mm256_loadu_si256(pw);
            let gval = _mm256_loadu_si256(pg);
            let dw = _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev), rnd), 14);
            let dg = _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, gv), rnd), 14);
            _mm256_storeu_si256(pw, _mm256_add_epi32(wv, dw));
            _mm256_storeu_si256(pg, _mm256_add_epi32(gval, dg));
        }
        i += 8;
    }
    debug_assert_eq!(i, n);
}

/// Fused 2-mixer dot product, AVX2 (`medium`): loads `x` once for both weight rows (bit-identical to two `mx_dot_k`).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_dot2_k(x: &[i32], w1: &[i32], w2: &[i32], g1: &[i32], g2: &[i32]) -> (i32, i32) {
    use std::arch::x86_64::*;
    let n = x.len();
    let (mut a1, mut a2) = (_mm256_setzero_si256(), _mm256_setzero_si256());
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let r1 = _mm256_add_epi32(_mm256_loadu_si256(w1.as_ptr().add(i) as *const __m256i), _mm256_loadu_si256(g1.as_ptr().add(i) as *const __m256i));
            let r2 = _mm256_add_epi32(_mm256_loadu_si256(w2.as_ptr().add(i) as *const __m256i), _mm256_loadu_si256(g2.as_ptr().add(i) as *const __m256i));
            a1 = _mm256_add_epi32(a1, _mm256_srai_epi32(_mm256_mullo_epi32(xv, _mm256_srai_epi32(r1, 4)), 8));
            a2 = _mm256_add_epi32(a2, _mm256_srai_epi32(_mm256_mullo_epi32(xv, _mm256_srai_epi32(r2, 4)), 8));
        }
        i += 8;
    }
    let (d1, d2) = unsafe {
        let hsum = |a: __m256i| -> i32 {
            let s = _mm_add_epi32(_mm256_castsi256_si128(a), _mm256_extracti128_si256(a, 1));
            let s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0b01_00_11_10));
            let s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0b10_11_00_01));
            _mm_cvtsi128_si32(s)
        };
        (hsum(a1), hsum(a2))
    };
    debug_assert_eq!(i, n);
    (d1, d2)
}

/// Fused 2-mixer `w` + `g` update, AVX2 (`medium`): loads `x` once for both mixers (bit-identical to two `mx_upd_wg_k`).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_upd2_wg_k(x: &[i32], w1: &mut [i32], g1: &mut [i32], w2: &mut [i32], g2: &mut [i32], e1: i32, ge1: i32, e2: i32, ge2: i32) {
    use std::arch::x86_64::*;
    let n = x.len();
    let (ev1, gv1, ev2, gv2) = (_mm256_set1_epi32(e1), _mm256_set1_epi32(ge1), _mm256_set1_epi32(e2), _mm256_set1_epi32(ge2));
    let rnd = _mm256_set1_epi32(1 << 13);
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let (pw1, pg1) = (w1.as_mut_ptr().add(i) as *mut __m256i, g1.as_mut_ptr().add(i) as *mut __m256i);
            let (pw2, pg2) = (w2.as_mut_ptr().add(i) as *mut __m256i, g2.as_mut_ptr().add(i) as *mut __m256i);
            _mm256_storeu_si256(pw1, _mm256_add_epi32(_mm256_loadu_si256(pw1), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev1), rnd), 14)));
            _mm256_storeu_si256(pg1, _mm256_add_epi32(_mm256_loadu_si256(pg1), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, gv1), rnd), 14)));
            _mm256_storeu_si256(pw2, _mm256_add_epi32(_mm256_loadu_si256(pw2), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev2), rnd), 14)));
            _mm256_storeu_si256(pg2, _mm256_add_epi32(_mm256_loadu_si256(pg2), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, gv2), rnd), 14)));
        }
        i += 8;
    }
    debug_assert_eq!(i, n);
}

/// Fused 3-mixer dot product, AVX2: loads `x` once for all three weight rows (bit-identical to three `mx_dot_k`).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_dot3_k(x: &[i32], w1: &[i32], w2: &[i32], w3: &[i32], g: (&[i32], &[i32], &[i32])) -> (i32, i32, i32) {
    use std::arch::x86_64::*;
    let n = x.len();
    let (g1, g2, g3) = g;
    let (mut a1, mut a2, mut a3) = (_mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256());
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let (mut r1, mut r2, mut r3) = (
                _mm256_loadu_si256(w1.as_ptr().add(i) as *const __m256i),
                _mm256_loadu_si256(w2.as_ptr().add(i) as *const __m256i),
                _mm256_loadu_si256(w3.as_ptr().add(i) as *const __m256i),
            );
            r1 = _mm256_add_epi32(r1, _mm256_loadu_si256(g1.as_ptr().add(i) as *const __m256i));
            r2 = _mm256_add_epi32(r2, _mm256_loadu_si256(g2.as_ptr().add(i) as *const __m256i));
            r3 = _mm256_add_epi32(r3, _mm256_loadu_si256(g3.as_ptr().add(i) as *const __m256i));
            let v1 = _mm256_srai_epi32(r1, 4);
            let v2 = _mm256_srai_epi32(r2, 4);
            let v3 = _mm256_srai_epi32(r3, 4);
            a1 = _mm256_add_epi32(a1, _mm256_srai_epi32(_mm256_mullo_epi32(xv, v1), 8));
            a2 = _mm256_add_epi32(a2, _mm256_srai_epi32(_mm256_mullo_epi32(xv, v2), 8));
            a3 = _mm256_add_epi32(a3, _mm256_srai_epi32(_mm256_mullo_epi32(xv, v3), 8));
        }
        i += 8;
    }
    let (d1, d2, d3) = unsafe {
        let h12 = _mm256_hadd_epi32(a1, a2);
        let h30 = _mm256_hadd_epi32(a3, _mm256_setzero_si256());
        let h = _mm256_hadd_epi32(h12, h30);
        let s = _mm_add_epi32(_mm256_castsi256_si128(h), _mm256_extracti128_si256(h, 1));
        let mut out = [0i32; 4];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, s);
        (out[0], out[1], out[2])
    };
    debug_assert_eq!(i, n);
    (d1, d2, d3)
}

/// Fused 3-mixer `w` + `g` update, AVX2 (`high`): loads `x` once for all three mixers' `w` and `g` rows
/// (bit-identical to two `mx_upd3_k` calls).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_upd3_wg_k(
    x: &[i32],
    w1: &mut [i32],
    g1: &mut [i32],
    w2: &mut [i32],
    g2: &mut [i32],
    w3: &mut [i32],
    g3: &mut [i32],
    e: (i32, i32, i32),
    ge: (i32, i32, i32),
) {
    use std::arch::x86_64::*;
    let n = x.len();
    let (ev1, ev2, ev3) = (_mm256_set1_epi32(e.0), _mm256_set1_epi32(e.1), _mm256_set1_epi32(e.2));
    let (gv1, gv2, gv3) = (_mm256_set1_epi32(ge.0), _mm256_set1_epi32(ge.1), _mm256_set1_epi32(ge.2));
    let rnd = _mm256_set1_epi32(1 << 13);
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let (pw1, pg1) = (w1.as_mut_ptr().add(i) as *mut __m256i, g1.as_mut_ptr().add(i) as *mut __m256i);
            let (pw2, pg2) = (w2.as_mut_ptr().add(i) as *mut __m256i, g2.as_mut_ptr().add(i) as *mut __m256i);
            let (pw3, pg3) = (w3.as_mut_ptr().add(i) as *mut __m256i, g3.as_mut_ptr().add(i) as *mut __m256i);
            _mm256_storeu_si256(pw1, _mm256_add_epi32(_mm256_loadu_si256(pw1), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev1), rnd), 14)));
            _mm256_storeu_si256(pg1, _mm256_add_epi32(_mm256_loadu_si256(pg1), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, gv1), rnd), 14)));
            _mm256_storeu_si256(pw2, _mm256_add_epi32(_mm256_loadu_si256(pw2), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev2), rnd), 14)));
            _mm256_storeu_si256(pg2, _mm256_add_epi32(_mm256_loadu_si256(pg2), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, gv2), rnd), 14)));
            _mm256_storeu_si256(pw3, _mm256_add_epi32(_mm256_loadu_si256(pw3), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev3), rnd), 14)));
            _mm256_storeu_si256(pg3, _mm256_add_epi32(_mm256_loadu_si256(pg3), _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, gv3), rnd), 14)));
        }
        i += 8;
    }
    debug_assert_eq!(i, n);
}
