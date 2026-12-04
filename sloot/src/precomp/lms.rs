//! Integer audio prediction: a cascade of sign-sign LMS filters (own design, Monkey's-Audio-like structure) that
//! whitens PCM before the CM codes the residual. Everything is integer and depends only on past samples, so the
//! encoder and decoder compute identical predictions.


/// Sum of x[i] * w[i] in 64 bits. Compiled twice (exp 180): in the AVX2 copy the compiler vectorises the 32 x 32 ->
/// 64-bit products, which the baseline x86-64 build cannot; integer sums do not depend on the order, so both copies
/// give the same value. The 2048-tap stage made FLAC / WAV the slowest part of unwrapping and of unpacking.
#[inline(always)]
fn dot_k<const V: bool>(x: &[i32], w: &[i32]) -> i64 {
    x.iter().zip(w).map(|(&a, &b)| a as i64 * b as i64).sum()
}
v3fn!(fn dot(x: &[i32], w: &[i32]) -> i64 => dot_k);

/// w += d (add) or w -= d, elementwise (wrapping, as the scalar loop did in release builds).
#[inline(always)]
fn step_k<const V: bool>(w: &mut [i32], d: &[i32], add: bool) {
    if add {
        for (w, &dd) in w.iter_mut().zip(d) {
            *w = w.wrapping_add(dd);
        }
    } else {
        for (w, &dd) in w.iter_mut().zip(d) {
            *w = w.wrapping_sub(dd);
        }
    }
}
v3fn!(fn step(w: &mut [i32], d: &[i32], add: bool) => step_k);

/// One adaptive FIR stage: predicts its input from the last `n` inputs; weights adapt by sign(error) * delta.
pub struct SsLms {
    n: usize,
    shift: u32,
    sh_in: u32,
    w: Vec<i32>,
    x: Vec<i32>, // input history, ring buffer stored twice for contiguous windows
    d: Vec<i32>, // adaptation deltas, same layout
    pos: usize,
    avg: i64,
    mu: i32,
}

impl SsLms {
    pub fn new(n: usize, shift: u32, sh_in: u32, mu: i32) -> Self {
        SsLms { n, shift, sh_in, w: vec![0; n], x: vec![0; 2 * n], d: vec![0; 2 * n], pos: 0, avg: 0, mu }
    }

    #[inline]
    pub fn predict(&self) -> i32 {
        let dot = dot(&self.x[self.pos..self.pos + self.n], &self.w);
        ((dot + (1 << (self.shift - 1))) >> self.shift).clamp(i32::MIN as i64 / 4, i32::MAX as i64 / 4) as i32
            * (1 << self.sh_in)
    }

    /// `input` is the value that was predicted, `err` = input - prediction.
    #[inline]
    pub fn update(&mut self, input: i32, err: i32) {
        if err != 0 {
            step(&mut self.w, &self.d[self.pos..self.pos + self.n], err > 0);
        }
        let v = (input >> self.sh_in).clamp(-32768, 32767);
        let a = v.unsigned_abs() as i64;
        let delta = if v == 0 {
            0
        } else {
            let m = if a > self.avg * 3 { 4 } else if a * 3 > self.avg * 4 { 2 } else { 1 };
            m * self.mu * v.signum()
        };
        self.avg += (a - self.avg) / 16;
        // newest sample goes in front: position pos-1 (ring stored twice)
        self.pos = if self.pos == 0 { self.n - 1 } else { self.pos - 1 };
        self.x[self.pos] = v;
        self.x[self.pos + self.n] = v;
        self.d[self.pos] = delta;
        self.d[self.pos + self.n] = delta;
        // older deltas decay (emphasis on recent samples)
        for k in [4usize, 8] {
            if k < self.n {
                let i = self.pos + k;
                self.d[i] >>= 1;
                let j = if i >= self.n { i - self.n } else { i + self.n };
                self.d[j] = self.d[i];
            }
        }
    }
}

/// Recursive least-squares-style predictor (exponentially weighted covariance, re-solved every `every` samples).
/// f64 with IEEE basic operations only (+ - * /, no fused ops, fixed order), so results are identical on every
/// x86-64 build.
pub struct Ols {
    n: usize,
    lam: f64,
    every: usize,
    cnt: usize,
    r: Vec<f64>,   // n x n covariance
    b: Vec<f64>,   // cross-correlation with the target
    w: Vec<f64>,
    h: Vec<f64>,   // history, most recent first
    l: Vec<f64>,   // scratch for the LDL^T solve
    d: Vec<f64>,
    z: Vec<f64>,
}

impl Ols {
    pub fn new(n: usize, lam: f64, every: usize) -> Self {
        Ols { n, lam, every, cnt: 0, r: vec![0.0; n * n], b: vec![0.0; n], w: vec![0.0; n], h: vec![0.0; n], l: vec![0.0; n * n], d: vec![0.0; n], z: vec![0.0; n] }
    }

    pub fn predict(&self) -> f64 {
        let mut s = 0.0;
        for i in 0..self.n {
            s += self.w[i] * self.h[i];
        }
        s
    }

    pub fn update(&mut self, y: f64) {
        let n = self.n;
        let (lam, g) = (self.lam, 1.0 - self.lam);
        for i in 0..n {
            let hi = self.h[i] * g;
            let row = &mut self.r[i * n..i * n + n];
            for j in 0..=i {
                row[j] = row[j] * lam + hi * self.h[j];
            }
            self.b[i] = self.b[i] * lam + hi * y;
        }
        self.h.rotate_right(1);
        self.h[0] = y;
        self.cnt += 1;
        if self.cnt % self.every == 0 {
            self.solve();
        }
    }

    /// Solve (R + eps*I) w = b with an LDL^T factorisation (no square roots); keeps the old w if R is singular.
    fn solve(&mut self) {
        let n = self.n;
        let mut eps = 0.0;
        for i in 0..n {
            eps += self.r[i * n + i];
        }
        eps = eps / n as f64 * 1e-4 + 1e-3;
        for i in 0..n {
            for j in 0..=i {
                let mut s = self.r[i * n + j] + if i == j { eps } else { 0.0 };
                for k in 0..j {
                    s -= self.l[i * n + k] * self.l[j * n + k] * self.d[k];
                }
                if i == j {
                    if !(s > 0.0) {
                        return;
                    }
                    self.d[i] = s;
                    self.l[i * n + i] = 1.0;
                } else {
                    self.l[i * n + j] = s / self.d[j];
                }
            }
        }
        // forward: L z = b ; then D: z /= d ; back: L^T w = z
        for i in 0..n {
            let mut s = self.b[i];
            for k in 0..i {
                s -= self.l[i * n + k] * self.z[k];
            }
            self.z[i] = s;
        }
        for i in 0..n {
            self.z[i] /= self.d[i];
        }
        for i in (0..n).rev() {
            let mut s = self.z[i];
            for k in i + 1..n {
                s -= self.l[k * n + i] * self.w[k];
            }
            self.w[i] = s;
        }
    }
}

/// Full per-channel predictor: fixed first-order stage, sign-sign LMS cascade, final 1-tap stage.
/// Use: `p = predict()`, code `s - p`, then `update(s)`. Predictions depend only on past samples.
pub struct Chan {
    prev: i32,
    pre: i64,
    st: Vec<SsLms>,
    preds: Vec<i32>,
    last: i32,
    k1: i32,
    pk: i32,
    ols: Option<Ols>,
    po: i64,
}

pub fn bits_shift(bits: u32) -> u32 {
    bits.saturating_sub(16)
}

impl Chan {
    pub fn new(bits: u32) -> Self {
        let sh = bits_shift(bits);
        // fastest: without the 2048-tap stage, nine tenths of the time (exp 224)
        let st = match crate::knobs::cfg().audio_taps {
            0 => vec![SsLms::new(2048, 16, sh, 1), SsLms::new(256, 13, sh, 1), SsLms::new(16, 11, sh, 4)],
            1 => vec![SsLms::new(256, 13, sh, 1), SsLms::new(16, 11, sh, 4)],
            _ => vec![SsLms::new(32, 13, sh, 1), SsLms::new(16, 11, sh, 4)],
        };
        let no = if crate::knobs::cfg().audio_refine { 8 } else { 0 };
        let ols = if no > 0 { Some(Ols::new(no, 1.0 - 100.0 / 1e6, 8)) } else { None };
        Chan { prev: 0, pre: if ols.is_some() { 0 } else { 31 }, preds: vec![0; st.len()], st, last: 0, k1: 0, pk: 0, ols, po: 0 }
    }

    pub fn predict(&mut self) -> i64 {
        self.po = match &self.ols {
            Some(o) => {
                let v = o.predict();
                if v.is_finite() { v.round().clamp(-1e9, 1e9) as i64 } else { 0 }
            }
            None => (self.prev as i64 * self.pre) >> 5,
        };
        let mut p = self.po;
        for (f, q) in self.st.iter().zip(self.preds.iter_mut()) {
            *q = f.predict();
            p += *q as i64;
        }
        self.pk = ((self.last as i64 * self.k1 as i64) >> 12) as i32;
        p + self.pk as i64
    }

    /// Update with the true sample (after `predict`).
    pub fn update(&mut self, s: i32) {
        let mut x = (s as i64 - self.po) as i32;
        self.prev = s;
        if let Some(o) = &mut self.ols {
            o.update(s as f64);
        }
        for (f, &q) in self.st.iter_mut().zip(&self.preds) {
            let e = x.wrapping_sub(q);
            f.update(x, e);
            x = e;
        }
        let e = x.wrapping_sub(self.pk);
        if e != 0 && self.last != 0 {
            self.k1 = (self.k1 + if (e > 0) == (self.last > 0) { 4 } else { -4 }).clamp(-8192, 8192);
        }
        self.last = x;
    }
}
