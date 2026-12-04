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

impl Mixer {
    pub fn new(n: usize, sizes: &[usize], lr: i32, init_w: i32) -> Self {
        let mut sel_off = Vec::new();
        let mut tot = 0;
        for &s in sizes {
            sel_off.push(tot);
            tot += s;
        }
        let k = sizes.len();
        Mixer {
            n,
            x: vec![0; n],
            nx: 0,
            w: vec![init_w; tot * n],
            sel_off,
            row: vec![0; k],
            pr: vec![2048; k],
            out: vec![0; k],
            lr,
            lrb: 0,
            nlms: 0,
            nlms_d: 0,
            energy: 0,
            sel: vec![0; k],
            q16: false,
            rl: n,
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
        let n = self.n;
        for i in 0..self.sel_off.len() {
            let end = if i + 1 < self.sel_off.len() { self.sel_off[i + 1] } else { self.w.len() / n };
            for r in self.sel_off[i]..end {
                for j in 0..n {
                    self.w[r * n + j] = if j == i { 1 << 16 } else { 0 };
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
        let n = self.n;
        for r in 0..self.w.len() / n {
            self.w[r * n + j] = v;
        }
        self
    }

    /// Switch to the 16-bit weight mode (call right after `new`).
    pub fn with_q16(mut self) -> Self {
        let n = self.n.max(1);
        let rows = self.w.len() / n;
        self.rl = self.n.div_ceil(16) * 16;
        self.w16 = vec![0; rows * self.rl];
        for r in 0..rows {
            for j in 0..self.n {
                self.w16[r * self.rl + j] = (self.w[r * n + j] >> 3).clamp(-32768, 32767) as i16;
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
            super::ConsView { ptr: self.w.as_mut_ptr() as usize, len: self.w.len(), row: self.n.max(1), ty: 2 }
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
            let rl = self.rl.max(1);
            for i in 0..self.row.len() {
                let k = self.row[i] / rl;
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
        let r = (self.sel_off[i] + ctx) * self.rl;
        self.row[i] = r;
        if self.q16 {
            // weights of the chosen set: fetched while the caller still computes inputs
            let p = self.w16[r..].as_ptr() as *const u8;
            for k in (0..self.rl * 2).step_by(64) {
                super::slots::prefetch(unsafe { p.add(k) });
            }
        }
    }

    /// The dot products and the loops around them, compiled once per CPU kind (`isa`): the kernels inline here.
    pub fn mix(&mut self) {
        mix_d(self)
    }

    #[inline(always)]
    fn mix_k<const V: bool>(&mut self) {
        if self.q16 {
            return self.mix16::<V>();
        }
        let nx = self.nx;
        let x = &self.x[..nx];
        if self.nlms > 0 {
            let e: i64 = x.iter().map(|&a| a as i64 * a as i64).sum();
            self.energy = e / nx.max(1) as i64;
        }
        for i in 0..self.row.len() {
            let w = &self.w[self.row[i]..self.row[i] + nx];
            let dot = super::simd::dot_i32_i64_k::<V>(x, w);
            let s = ((dot >> 16) as i32).clamp(-2047, 2047);
            self.out[i] = s;
            self.pr[i] = squash(s);
        }
    }

    #[inline(always)]
    fn mix16<const V: bool>(&mut self) {
        let nx = self.nx;
        let e: i64 = self.x[..nx].iter().map(|&a| a as i64 * a as i64).sum();
        self.energy = e / nx.max(1) as i64;
        for (d, &a) in self.x16.iter_mut().zip(&self.x[..nx]) {
            *d = a.clamp(-32768, 32767) as i16;
        }
        let rl = self.rl;
        for i in 0..self.row.len() {
            let dot = super::simd::dot16_k::<V>(&self.x16, &self.w16[self.row[i]..self.row[i] + rl]);
            let s = (dot >> 13).clamp(-2047, 2047);
            self.out[i] = s;
            self.pr[i] = squash(s);
        }
    }

    /// The NLMS step scale (16.16): typical energy ~ nlms, so the base rates keep their meaning.
    #[inline(always)]
    fn step_scale(&self) -> i64 {
        ((self.nlms << 16) / (self.energy + self.nlms_d)).min(16 << 16)
    }

    #[inline(always)]
    fn update16<const V: bool>(&mut self, y: u32) {
        let rl = self.rl;
        let sc = if self.nlms > 0 { self.step_scale() } else { 1 << 16 };
        for i in 0..self.row.len() {
            let e12 = ((y as i32) << 12) - self.pr[i];
            if e12.abs() <= ELIM {
                continue;
            }
            let mut lr = if i & 1 == 1 && self.lrb > 0 { self.lrb } else { self.lr } as i64;
            if self.rsb > 0 {
                let c = &mut self.cnt[self.row[i] / rl];
                lr += (lr * self.rsb * 2) / (16 + *c as i64);
                *c = c.saturating_add(1);
            }
            let err = ((e12 as i64) * lr * sc) >> 16;
            // step (x*e + 2^12) >> 13 written as a rounded high multiply by 4e (saturated to i16)
            let e4 = ((err >> 6).clamp(-(1 << 18), 1 << 18) * 4).clamp(-32768, 32767) as i16;
            if e4 == 0 {
                continue;
            }
            let r = self.row[i];
            super::simd::train16_k::<V>(&mut self.w16[r..r + rl], &self.x16, e4);
        }
        self.nx = 0;
    }

    pub fn update(&mut self, y: u32) {
        update_d(self, y)
    }

    #[inline(always)]
    fn update_k<const V: bool>(&mut self, y: u32) {
        self.mark();
        if self.q16 {
            return self.update16::<V>(y);
        }
        let nx = self.nx;
        if self.nlms > 0 {
            let sc = self.step_scale();
            for i in 0..self.row.len() {
                let err = ((((y as i64) << 12) - self.pr[i] as i64) * self.lr as i64 * sc) >> 16;
                let err = err.clamp(-(1 << 30), 1 << 30);
                let r = self.row[i];
                let w = &mut self.w[r..r + nx];
                super::simd::train_i32_k::<V>(w, &self.x[..nx], err);
            }
        } else {
            for i in 0..self.row.len() {
                let err = (((y as i32) << 12) - self.pr[i]) * self.lr;
                let r = self.row[i];
                let w = &mut self.w[r..r + nx];
                for (wj, &xj) in w.iter_mut().zip(&self.x[..nx]) {
                    *wj += (xj * err + 0x8000) >> 16;
                }
            }
        }
        self.nx = 0;
    }
}

v3fn!(fn mix_d(m: &mut Mixer) => mix_f);
#[inline(always)]
fn mix_f<const V: bool>(m: &mut Mixer) {
    m.mix_k::<V>()
}
v3fn!(fn update_d(m: &mut Mixer, y: u32) => update_f);
#[inline(always)]
fn update_f<const V: bool>(m: &mut Mixer, y: u32) {
    m.update_k::<V>(y)
}

impl crate::cm::snap::Snap for Mixer {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, n, x, nx, w, sel_off, row, pr, out, lr, lrb, nlms, nlms_d, energy, q16, sel, rl, w16, x16, rsb, cnt);
    }
}
