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

impl Apm {
    pub fn new(n: usize, rate: i32) -> Self {
        let mut t = vec![0u16; n * 33];
        for i in 0..n {
            for j in 0..33 {
                t[i * 33 + j] = squash16((j as i32 - 16) * 128).clamp(16, 65520) as u16;
            }
        }
        Apm { t, idx: 0, rate, n: vec![0u8; n * 33] }
    }

    /// Consensus (exp 052): the probabilities and the per-bucket counts, 33 per context.
    pub fn cons_views(&mut self) -> [super::ConsView; 2] {
        [
            super::ConsView { ptr: self.t.as_mut_ptr() as usize, len: self.t.len(), row: 33, ty: 1 },
            super::ConsView { ptr: self.n.as_mut_ptr() as usize, len: self.n.len(), row: 33, ty: 3 },
        ]
    }

    /// pr16: input probability (16-bit); returns refined 16-bit probability.
    #[inline(always)]
    pub fn p(&mut self, pr16: i32, cx: usize) -> i32 {
        let s = stretch(pr16 >> 4) + 2048; // 1..4095
        let lo = (s >> 7) as usize;
        let w = s & 127;
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        (self.t[base] as i32 * (128 - w) + self.t[base + 1] as i32 * w) >> 7
    }

    #[inline(always)]
    pub fn update(&mut self, y: u32) {
        let g = ((y as i32) << 16) + ((y as i32) << self.rate) - y as i32 - y as i32;
        let v = self.t[self.idx] as i32;
        let k = self.n[self.idx] as i32 + N0;
        if k < 1 << self.rate {
            self.n[self.idx] += 1;
            self.t[self.idx] = (v + (g - v) / k).clamp(16, 65520) as u16;
            return;
        }
        self.t[self.idx] = (v + ((g - v) >> self.rate)).clamp(16, 65520) as u16;
    }
}

impl crate::cm::snap::Snap for Apm {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, t, idx, rate, n);
    }
}
