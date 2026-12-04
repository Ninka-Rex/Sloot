//! Adaptive maps, SSE stages and the mixers of the fast engine (with their AVX2 kernels).

use super::*;

/// Rev 9: the update count a new SSE cell starts from (its first rate is 1 / 12).
pub(super) const SSE_START: u8 = 12;

/// Rev 8: a weight set's rate in 1/256 mixer-rate units is base + extra * k / (k + its updates so far): a new set
/// learns fast (rate 21.5), a settled one slowly (1.5).
pub(super) const SET_RATE: (i32, i32, u32) = (384, 5120, 256);

/// Adaptive probability per index; entry = 22-bit p << 10 | count.
#[derive(Clone)]
pub(super) struct Sm {
    pub(super) t: Vec<u32>,
    pub(super) limit: u32,
}

pub(super) static DT: [u32; 1024] = {
    let mut t = [0u32; 1024];
    let mut i = 0;
    while i < 1024 {
        t[i] = (1 << 17) / (2 * i as u32 + 3);
        i += 1;
    }
    t
};

impl Sm {
    pub(super) fn states(sets: usize, limit: u32) -> Sm {
        // the same 256-entry row for every set: computed once, then copied
        let row: Vec<u32> = (0..256)
            .map(|s| {
                let (n0, n1) = (crate::cm::state::STATES.n0[s] as u64, crate::cm::state::STATES.n1[s] as u64);
                ((((n1 * 2 + 1) << 22) / (2 * (n0 + n1) + 2)) as u32) << 10
            })
            .collect();
        Sm { t: row.repeat(sets), limit }
    }
    pub(super) fn flat(n: usize, limit: u32) -> Sm {
        Sm { t: vec![1u32 << 31; n], limit }
    }
    #[inline(always)]
    pub(super) fn p(&self, i: usize) -> i32 {
        (self.t[i] >> 20) as i32
    }
    #[inline(always)]
    pub(super) fn up(&mut self, i: usize, y: u32) {
        let e = self.t[i];
        let n = e & 1023;
        let p = (e >> 10) as i64;
        let np = p + ((((y as i64) << 22) - p) * DT[n as usize] as i64 >> 16);
        self.t[i] = ((np.clamp(0, (1 << 22) - 1) as u32) << 10) | (n + (n < self.limit) as u32);
    }
}

/// SSE over 33 interpolation buckets of the stretched probability.
#[derive(Clone)]
pub(super) struct Apm {
    pub(super) t: Vec<u16>,
    pub(super) idx: usize,
    pub(super) rate: i32,
    pub(super) cnt: Vec<u8>, // each cell's update count while it is young
}

impl Apm {
    pub(super) fn new(n: usize, rate: i32) -> Apm {
        // every context starts with the same 33-entry row: computed once, then copied (was 2.4 M squash16 calls per
        // model, ~5 ms for every fast-engine stream and trial estimate)
        let row: Vec<u16> = (0..33).map(|j| squash16((j as i32 - 16) * 128).clamp(16, 65520) as u16).collect();
        let t = row.repeat(n);
        let cnt = vec![SSE_START; t.len()];
        Apm { t, idx: 0, rate, cnt }
    }
    #[inline(always)]
    pub(super) fn p(&mut self, pr16: i32, cx: usize) -> i32 {
        let s = stretch(pr16 >> 4) + 2048;
        let lo = (s >> 7) as usize;
        let w = s & 127;
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        (self.t[base] as i32 * (128 - w) + self.t[base + 1] as i32 * w) >> 7
    }
    #[inline(always)]
    pub(super) fn up(&mut self, y: u32) {
        let v = self.t[self.idx] as i32;
        // a new cell learns fast and settles to the fixed rate
        let c = &mut self.cnt[self.idx];
        let n = *c as i32;
        if n < (1 << self.rate) && n < 255 {
            *c += 1;
            self.t[self.idx] = (v + (((y as i32) << 16) - v) / (n + 1)).clamp(16, 65520) as u16;
            return;
        }
        let g = ((y as i32) << 16) + ((y as i32) << self.rate) - 2 * y as i32;
        self.t[self.idx] = (v + ((g - v) >> self.rate)).clamp(16, 65520) as u16;
    }
}

#[derive(Clone)]
pub(super) struct Mixer {
    pub(super) w: Vec<i32>,
    pub(super) n: usize,
    pub(super) sel: usize,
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
                let s = self.sel / self.n;
                let c = self.cnt[s];
                self.cnt[s] = c.saturating_add(1);
                let rate = base + ((extra as u64 * k as u64) / (k as u64 + c as u64)) as i32;
                // |d| < 4096 and rate <= base + extra: the product fits easily; rounded back to rate units
                (d * rate + 128) >> 8
            }
        }
    }

    pub(super) fn new(n: usize, sets: usize, lr: i32) -> Mixer {
        Mixer { w: vec![0; n * sets], n, sel: 0, lr, pr: 2048, g: vec![(1 << 16) / n as i32; n], eff: vec![0; n], sr: None, cnt: Vec::new() }
    }
    #[inline(always)]
    pub(super) fn mix_k<const V: bool>(&mut self, x: &[i32], sel: usize) -> i32 {
        self.sel = sel * self.n;
        let mut dot = 0i32;
        #[cfg(target_arch = "x86_64")]
        if V && self.n >= 8 {
            // SAFETY: caller verified AVX2 (V == true); slices are at least n long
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
            // SAFETY: caller verified AVX2 (V == true); slices are n long
            unsafe { mx_upd_k(&x[..n], &mut self.w[self.sel..self.sel + n], err) };
            let ge = ((y as i32) << 12) - self.pr;
            unsafe { mx_upd_k(&x[..n], &mut self.g[..n], ge) };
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
    let mut lanes = [0i32; 8];
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr() as *mut __m256i, acc) };
    let mut dot = lanes.iter().fold(0i32, |a, &b| a.wrapping_add(b));
    while i < n {
        let e = w[i].wrapping_add(g[i]);
        dot = dot.wrapping_add(x[i].wrapping_mul(e >> 4) >> 8);
        i += 1;
    }
    dot
}

/// Mixer update, AVX2: w += (x * err + 2^13) >> 14 (wrapping), as the scalar loop.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_upd_k(x: &[i32], w: &mut [i32], err: i32) {
    use std::arch::x86_64::*;
    let n = x.len();
    let ev = _mm256_set1_epi32(err);
    let rnd = _mm256_set1_epi32(1 << 13);
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let wv = _mm256_loadu_si256(w.as_ptr().add(i) as *const __m256i);
            let d = _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev), rnd), 14);
            _mm256_storeu_si256(w.as_mut_ptr().add(i) as *mut __m256i, _mm256_add_epi32(wv, d));
        }
        i += 8;
    }
    while i < n {
        w[i] = w[i].wrapping_add(x[i].wrapping_mul(err).wrapping_add(1 << 13) >> 14);
        i += 1;
    }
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
    let mut l1 = [0i32; 8];
    let mut l2 = [0i32; 8];
    let mut l3 = [0i32; 8];
    unsafe {
        _mm256_storeu_si256(l1.as_mut_ptr() as *mut __m256i, a1);
        _mm256_storeu_si256(l2.as_mut_ptr() as *mut __m256i, a2);
        _mm256_storeu_si256(l3.as_mut_ptr() as *mut __m256i, a3);
    }
    let mut d1 = l1.iter().fold(0i32, |a, &b| a.wrapping_add(b));
    let mut d2 = l2.iter().fold(0i32, |a, &b| a.wrapping_add(b));
    let mut d3 = l3.iter().fold(0i32, |a, &b| a.wrapping_add(b));
    while i < n {
        let xv = x[i];
        let (e1, e2, e3) = (w1[i].wrapping_add(g1[i]), w2[i].wrapping_add(g2[i]), w3[i].wrapping_add(g3[i]));
        d1 = d1.wrapping_add(xv.wrapping_mul(e1 >> 4) >> 8);
        d2 = d2.wrapping_add(xv.wrapping_mul(e2 >> 4) >> 8);
        d3 = d3.wrapping_add(xv.wrapping_mul(e3 >> 4) >> 8);
        i += 1;
    }
    (d1, d2, d3)
}

/// Fused 3-mixer weight update, AVX2: loads `x` once for all three weight rows (bit-identical to three `mx_upd_k`).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) unsafe fn mx_upd3_k(x: &[i32], w1: &mut [i32], w2: &mut [i32], w3: &mut [i32], e1: i32, e2: i32, e3: i32) {
    use std::arch::x86_64::*;
    let n = x.len();
    let (ev1, ev2, ev3) = (_mm256_set1_epi32(e1), _mm256_set1_epi32(e2), _mm256_set1_epi32(e3));
    let rnd = _mm256_set1_epi32(1 << 13);
    let mut i = 0;
    while i + 8 <= n {
        unsafe {
            let xv = _mm256_loadu_si256(x.as_ptr().add(i) as *const __m256i);
            let p1 = w1.as_mut_ptr().add(i) as *mut __m256i;
            let p2 = w2.as_mut_ptr().add(i) as *mut __m256i;
            let p3 = w3.as_mut_ptr().add(i) as *mut __m256i;
            let wv1 = _mm256_loadu_si256(p1);
            let wv2 = _mm256_loadu_si256(p2);
            let wv3 = _mm256_loadu_si256(p3);
            let d1 = _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev1), rnd), 14);
            let d2 = _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev2), rnd), 14);
            let d3 = _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(xv, ev3), rnd), 14);
            _mm256_storeu_si256(p1, _mm256_add_epi32(wv1, d1));
            _mm256_storeu_si256(p2, _mm256_add_epi32(wv2, d2));
            _mm256_storeu_si256(p3, _mm256_add_epi32(wv3, d3));
        }
        i += 8;
    }
    while i < n {
        let xv = x[i];
        w1[i] = w1[i].wrapping_add(xv.wrapping_mul(e1).wrapping_add(1 << 13) >> 14);
        w2[i] = w2[i].wrapping_add(xv.wrapping_mul(e2).wrapping_add(1 << 13) >> 14);
        w3[i] = w3[i].wrapping_add(xv.wrapping_mul(e3).wrapping_add(1 << 13) >> 14);
        i += 1;
    }
}
