//! Gated linear mixer in the stretch domain: several weight sets chosen by selector contexts, two-speed
//! learning and normalised-LMS steps.

use super::logistic::squash;

/// Gated linear mixer in the logistic domain. Several selectors, each picks one weight row by a context;
/// each selector produces one output.
///
/// Two weight formats: 32-bit (16.16 fixed point), and the 16-bit mode (`with_q16`) of the big first layer: weights
/// i16 with 1.0 = 8192, inputs clamped to i16, rows padded to 16, dot products as wrapping i32 sums (associative, so
/// every vector width gives the same result) -> 16 multiply-adds per AVX2 operation.
#[derive(Clone)]
pub struct Mixer {
    n: usize,
    x: Vec<i32>,
    nx: usize,
    w: Vec<i32>,
    sel_off: Vec<usize>,
    row: Vec<usize>,
    row_idx: Vec<usize>,
    pr: Vec<i32>,
    pub out: Vec<i32>,
    lr: i32,
    pub lrb: i32, // if > 0: learning rate of the odd-numbered weight sets (two-speed mixing, 16-bit mode)
    nlms: i64,    // if > 0: normalised LMS, the step is scaled by nlms / (mean input energy + nlms_d)
    nlms_d: i64,
    energy: i64,
    q16: bool,
    pub sel: Vec<usize>, // context chosen by each selector for the current bit
    rl: usize,           // row length (n, or n rounded up to 16)
    w16: Vec<i16>,
    x16: Vec<i16>,
    gmark: Vec<u8>,   // gang (exp 052): per weight set, selected since the last merge (empty = not tracked)
    gdirty: Vec<u32>, // those sets
    // rare-set boost (exp 057, 16-bit mode): a weight set that has been trained few times learns faster,
    // step x (1 + rsb/8 * 16/(16 + n)); n = updates of that set so far (saturating)
    rsb: i64,
    cnt: Vec<u16>,
}

/// 16-bit mode: a weight set whose |error| (12-bit) is at most this is not updated.
const ELIM: i32 = 32;

/// Precomputed `ceil(2^64 / d)` for `d in 2..=512`: replaces per-bit 64-bit integer division `e / nx`
/// in `Mixer::mix_k` and `Mixer::mix16` bit-for-bit for all `0 <= e < 2^55`.
static NX_INV: [u64; 513] = {
    let mut t = [0u64; 513];
    let mut d = 2usize;
    while d <= 512 {
        t[d] = (1u128 << 64).div_ceil(d as u128) as u64;
        d += 1;
    }
    t
};

#[inline(always)]
fn div_nx(e: i64, nx: usize) -> i64 {
    if nx <= 1 {
        e
    } else if e >= 0 && nx < NX_INV.len() && (e as u64) < (1u64 << 55) {
        ((e as u128 * unsafe { *NX_INV.get_unchecked(nx) } as u128) >> 64) as i64
    } else {
        e / nx as i64
    }
}

/// Precomputed `ceil(2^32 / (16 + c))` for `c < 4096`: replaces 19-24 64-bit integer divisions per bit
/// in `Mixer::update16` bit-for-bit for all `num <= 65536`.
static RSB_INV: [u64; 4096] = {
    let mut t = [0u64; 4096];
    let mut c = 0usize;
    while c < 4096 {
        t[c] = (1u64 << 32).div_ceil(16 + c as u64);
        c += 1;
    }
    t
};

impl Mixer {
    pub fn new(n: usize, sizes: &[usize], lr: i32, init_w: i32) -> Self {
        let mut sel_off = Vec::new();
        let mut tot = 0;
        for &s in sizes {
            sel_off.push(tot);
            tot += s;
        }
        let k = sizes.len();
        let rl = if n >= 8 { n.div_ceil(8) * 8 } else { n };
        let mut w = vec![0; tot * rl];
        if init_w != 0 {
            for r in 0..tot {
                w[r * rl..r * rl + n].fill(init_w);
            }
        }
        Mixer {
            n,
            x: vec![0; rl],
            nx: 0,
            w,
            sel_off,
            row: vec![0; k],
            row_idx: vec![0; k],
            pr: vec![2048; k],
            out: vec![0; k],
            lr,
            lrb: 0,
            nlms: 0,
            nlms_d: 0,
            energy: 0,
            sel: vec![0; k],
            q16: false,
            rl,
            w16: Vec::new(),
            x16: Vec::new(),
            rsb: 0,
            cnt: Vec::new(),
            gmark: Vec::new(),
            gdirty: Vec::new(),
        }
    }

    /// Middle-layer init: every row of weight set i starts as the unit vector e_i (pass-through of input i).
    pub fn with_identity(mut self) -> Self {
        let rl = self.rl.max(1);
        for i in 0..self.sel_off.len() {
            let end = if i + 1 < self.sel_off.len() { self.sel_off[i + 1] } else { self.w.len() / rl };
            for r in self.sel_off[i]..end {
                for j in 0..self.n {
                    self.w[r * rl + j] = if j == i { 1 << 16 } else { 0 };
                }
            }
        }
        self
    }

    /// Rare-set boost (16-bit mode only; call after `with_q16`).
    pub fn with_rsb(mut self, k: i64) -> Self {
        if k > 0 && self.q16 {
            self.rsb = k;
            self.cnt = vec![0; self.w16.len() / self.rl.max(1)];
        }
        self
    }

    /// Set the initial weight of input j in every row.
    pub fn with_input_weight(mut self, j: usize, v: i32) -> Self {
        let rl = self.rl.max(1);
        for r in 0..self.w.len() / rl {
            self.w[r * rl + j] = v;
        }
        self
    }

    /// Switch to the 16-bit weight mode (call right after `new`).
    pub fn with_q16(mut self) -> Self {
        let old_rl = self.rl.max(1);
        let rows = self.w.len() / old_rl;
        self.rl = self.n.div_ceil(16) * 16;
        self.w16 = vec![0; rows * self.rl];
        for r in 0..rows {
            for j in 0..self.n {
                self.w16[r * self.rl + j] = (self.w[r * old_rl + j] >> 3).clamp(-32768, 32767) as i16;
            }
        }
        self.x16 = vec![0; self.rl];
        self.w = Vec::new();
        self.q16 = true;
        self
    }

    /// Normalised LMS (from adaptive filtering): the weight step is divided by the mean squared input, so the
    /// effective rate adapts to how many inputs are active and how confident they are.
    pub fn with_nlms(mut self, r: i64, d: i64) -> Self {
        self.nlms = r;
        self.nlms_d = d.max(1);
        self
    }

    pub fn with_lrb(mut self, lrb: i32) -> Self {
        self.lrb = lrb;
        self
    }

    /// The next k inputs as one slice to fill (same as k calls of `add`).
    #[inline(always)]
    pub fn tail(&mut self, k: usize) -> &mut [i32] {
        let a = self.nx;
        self.nx += k;
        &mut self.x[a..a + k]
    }

    #[inline(always)]
    pub fn add(&mut self, v: i32) {
        debug_assert!(self.nx < self.n);
        self.x[self.nx] = v;
        self.nx += 1;
    }

    /// The weights as one array of rows.
    fn cons_view(&mut self) -> super::ConsView {
        if self.q16 {
            super::ConsView { ptr: self.w16.as_mut_ptr() as usize, len: self.w16.len(), row: self.rl.max(1), ty: 0 }
        } else {
            super::ConsView { ptr: self.w.as_mut_ptr() as usize, len: self.w.len(), row: self.rl.max(1), ty: 2 }
        }
    }

    /// Dirty-row consensus (exp 052): the weights as rows (one per weight set), and the tracking of the sets that
    /// updates may change switched on.
    pub fn row_view(&mut self) -> super::ConsView {
        let v = self.cons_view();
        self.gmark = vec![0; v.len / v.row];
        self.gdirty.clear();
        v
    }

    /// Weight sets selected for an update since the last call (ascending), marks cleared.
    pub fn take_dirty(&mut self) -> Vec<u32> {
        let mut d = std::mem::take(&mut self.gdirty);
        for &r in &d {
            self.gmark[r as usize] = 0;
        }
        d.sort_unstable();
        d
    }

    #[inline(always)]
    fn mark(&mut self) {
        if !self.gmark.is_empty() {
            for &k in &self.row_idx {
                if self.gmark[k] == 0 {
                    self.gmark[k] = 1;
                    self.gdirty.push(k as u32);
                }
            }
        }
    }

    #[inline(always)]
    pub fn select(&mut self, i: usize, ctx: usize) {
        self.sel[i] = ctx;
        let k = self.sel_off[i] + ctx;
        self.row_idx[i] = k;
        let r = k * self.rl;
        self.row[i] = r;
        if self.q16 {
            // weights of the chosen set: fetched while the caller still computes inputs
            let p = self.w16[r..].as_ptr() as *const u8;
            for o in (0..self.rl * 2).step_by(64) {
                super::slots::prefetch(unsafe { p.add(o) });
            }
        } else if self.w.len() > 16384 {
            let p = self.w[r..].as_ptr() as *const u8;
            for o in (0..self.rl * 4).step_by(64) {
                super::slots::prefetch(unsafe { p.add(o) });
            }
        }
    }

    #[inline(always)]
    pub fn mix_k<const V: bool>(&mut self) {
        if self.q16 {
            return self.mix16::<V>();
        }
        let nx = self.nx;
        let len = if nx == self.n { self.rl } else { nx };
        let x = &self.x[..len];
        if self.nlms > 0 {
            let e = super::simd::dot_i32_i64_k::<V>(x, x);
            self.energy = div_nx(e, nx);
        }
        let n = self.row.len();
        let mut i = 0;
        while i + 2 <= n {
            let (r0, r1) = (self.row[i], self.row[i + 1]);
            let [d0, d1] = super::simd::dot_i32_i64x2_k::<V>(x, &self.w[r0..r0 + len], &self.w[r1..r1 + len]);
            let s0 = ((d0 >> 16) as i32).clamp(-2047, 2047);
            let s1 = ((d1 >> 16) as i32).clamp(-2047, 2047);
            self.out[i] = s0;
            self.pr[i] = squash(s0);
            self.out[i + 1] = s1;
            self.pr[i + 1] = squash(s1);
            i += 2;
        }
        if i < n {
            let r0 = self.row[i];
            let dot = super::simd::dot_i32_i64_k::<V>(x, &self.w[r0..r0 + len]);
            let s = ((dot >> 16) as i32).clamp(-2047, 2047);
            self.out[i] = s;
            self.pr[i] = squash(s);
        }
    }

    #[inline(always)]
    fn mix16<const V: bool>(&mut self) {
        let nx = self.nx;
        let e = super::simd::pack_energy16_k::<V>(&self.x[..nx], &mut self.x16);
        self.energy = div_nx(e, nx);
        let rl = self.rl;
        let n = self.row.len();
        let mut i = 0;
        while i + 4 <= n {
            let (r0, r1, r2, r3) = (self.row[i], self.row[i + 1], self.row[i + 2], self.row[i + 3]);
            let ds = super::simd::dot16x4_k::<V>(
                &self.x16,
                &self.w16[r0..r0 + rl],
                &self.w16[r1..r1 + rl],
                &self.w16[r2..r2 + rl],
                &self.w16[r3..r3 + rl],
            );
            for k in 0..4 {
                let s = (ds[k] >> 13).clamp(-2047, 2047);
                self.out[i + k] = s;
                self.pr[i + k] = squash(s);
            }
            i += 4;
        }
        while i < n {
            let dot = super::simd::dot16_k::<V>(&self.x16, &self.w16[self.row[i]..self.row[i] + rl]);
            let s = (dot >> 13).clamp(-2047, 2047);
            self.out[i] = s;
            self.pr[i] = squash(s);
            i += 1;
        }
    }

    /// The NLMS step scale (16.16): typical energy ~ nlms, so the base rates keep their meaning.
    #[inline(always)]
    fn step_scale(&self) -> i64 {
        let d = self.energy + self.nlms_d;
        if d <= (self.nlms >> 4) {
            return 16 << 16;
        }
        (self.nlms << 16) / d
    }

    #[inline(always)]
    fn update16<const V: bool>(&mut self, y: u32) {
        let rl = self.rl;
        let sc = if self.nlms > 0 { self.step_scale() } else { 1 << 16 };
        let mut jobs = [(0usize, 0i16); 32];
        let mut nj = 0usize;
        for i in 0..self.row.len() {
            let e12 = ((y as i32) << 12) - self.pr[i];
            if e12.abs() <= ELIM {
                continue;
            }
            let mut lr = if i & 1 == 1 && self.lrb > 0 { self.lrb } else { self.lr } as i64;
            if self.rsb > 0 {
                let c = &mut self.cnt[self.row_idx[i]];
                let cv = *c as usize;
                let num = lr * self.rsb * 2;
                let add = if cv < RSB_INV.len() && (0..=65536).contains(&num) {
                    ((num as u64 * unsafe { *RSB_INV.get_unchecked(cv) }) >> 32) as i64
                } else if num >= 0 && num < 16 + cv as i64 {
                    0
                } else {
                    num / (16 + cv as i64)
                };
                lr += add;
                *c = c.saturating_add(1);
            }
            let err = ((e12 as i64) * lr * sc) >> 16;
            // step (x*e + 2^12) >> 13 written as a rounded high multiply by 4e (saturated to i16)
            let e4 = ((err >> 6).clamp(-(1 << 18), 1 << 18) * 4).clamp(-32768, 32767) as i16;
            if e4 == 0 {
                continue;
            }
            let r = self.row[i];
            if nj < jobs.len() {
                jobs[nj] = (r, e4);
                nj += 1;
            } else {
                super::simd::train16_k::<V>(&mut self.w16[r..r + rl], &self.x16, e4);
            }
        }
        let mut j = 0;
        let base = self.w16.as_mut_ptr();
        while j + 4 <= nj {
            let ((r0, e0), (r1, e1), (r2, e2), (r3, e3)) = (jobs[j], jobs[j + 1], jobs[j + 2], jobs[j + 3]);
            debug_assert!(r0 != r1 && r0 != r2 && r0 != r3 && r1 != r2 && r1 != r3 && r2 != r3);
            debug_assert!(r0 + rl <= self.w16.len() && r1 + rl <= self.w16.len() && r2 + rl <= self.w16.len() && r3 + rl <= self.w16.len());
            // SAFETY: each selector i owns a disjoint row range in w16, so r0..r3 are non-overlapping
            unsafe {
                super::simd::train16x4_k::<V>(&self.x16, base.add(r0), e0, base.add(r1), e1, base.add(r2), e2, base.add(r3), e3);
            }
            j += 4;
        }
        while j < nj {
            let (r, e4) = jobs[j];
            super::simd::train16_k::<V>(&mut self.w16[r..r + rl], &self.x16, e4);
            j += 1;
        }
        self.nx = 0;
    }

    #[inline(always)]
    pub fn update_k<const V: bool>(&mut self, y: u32) {
        self.mark();
        if self.q16 {
            return self.update16::<V>(y);
        }
        let nx = self.nx;
        let len = if nx == self.n { self.rl } else { nx };
        let n = self.row.len();
        let base = self.w.as_mut_ptr();
        if self.nlms > 0 {
            let sc = self.step_scale();
            let mut i = 0;
            while i + 2 <= n {
                let e0 = (((((y as i64) << 12) - self.pr[i] as i64) * self.lr as i64 * sc) >> 16).clamp(-(1 << 30), 1 << 30);
                let e1 = (((((y as i64) << 12) - self.pr[i + 1] as i64) * self.lr as i64 * sc) >> 16).clamp(-(1 << 30), 1 << 30);
                let (r0, r1) = (self.row[i], self.row[i + 1]);
                debug_assert!(r0 != r1 && r0 + len <= self.w.len() && r1 + len <= self.w.len());
                unsafe { super::simd::train_i32x2_k::<V>(&self.x[..len], base.add(r0), e0, base.add(r1), e1) };
                i += 2;
            }
            if i < n {
                let err = (((((y as i64) << 12) - self.pr[i] as i64) * self.lr as i64 * sc) >> 16).clamp(-(1 << 30), 1 << 30);
                let r = self.row[i];
                super::simd::train_i32_k::<V>(&mut self.w[r..r + len], &self.x[..len], err);
            }
        } else {
            let mut i = 0;
            while i + 2 <= n {
                let e0 = ((((y as i32) << 12) - self.pr[i]) * self.lr) as i64;
                let e1 = ((((y as i32) << 12) - self.pr[i + 1]) * self.lr) as i64;
                let (r0, r1) = (self.row[i], self.row[i + 1]);
                debug_assert!(r0 != r1 && r0 + len <= self.w.len() && r1 + len <= self.w.len());
                unsafe { super::simd::train_i32x2_k::<V>(&self.x[..len], base.add(r0), e0, base.add(r1), e1) };
                i += 2;
            }
            if i < n {
                let err = (((y as i32) << 12) - self.pr[i]) * self.lr;
                let r = self.row[i];
                super::simd::train_i32_k::<V>(&mut self.w[r..r + len], &self.x[..len], err as i64);
            }
        }
        self.nx = 0;
    }
}

impl crate::cm::snap::Snap for Mixer {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, n, x, nx, w, sel_off, row, row_idx, pr, out, lr, lrb, nlms, nlms_d, energy, q16, sel, rl, w16, x16, rsb, cnt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn div_nx_matches_exact_division() {
        for nx in [1usize, 2, 3, 7, 16, 24, 63, 64, 127, 255, 511, 512] {
            for &e in &[0i64, 1, nx as i64 - 1, nx as i64, nx as i64 + 1, 123_456_789, 550_000_000_000, (1i64 << 54) + 17] {
                assert_eq!(div_nx(e, nx), e / nx as i64, "mismatch e={e} nx={nx}");
            }
        }
    }
}
