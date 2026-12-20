//! Dynamic Markov coding machine (extra mixer input).

/// Dynamic Markov coding (Cormack & Horspool): a bit-level state machine that starts as an order-0 byte tree and
/// grows longer contexts by cloning states whose incoming transition is frequent. Counts are 24.8 fixed point.
/// Each node packs `[nx0, nx1, n0, n1]` into one 16-byte entry so transitions and counts share one cache line.
#[derive(Clone)]
pub struct Dmc {
    nodes: Vec<[u32; 4]>,
    cur: usize,
    limit: usize,
    t1: u32,
    t2: u32,
    pub p: i32,
}

/// Exact `ceil(2^48 / (160 + 256*m))` for non-cloned DMC denominators (`n0, n1 = 64 + 256*k`, `m = 0..=255`).
/// `(n1 + 16) < 2^16` and `inv < 2^41`, so `(n1 + 16) * inv < 2^57 < u64::MAX`, and `((n1 + 16) * r) < 2^32 << 2^48`
/// ensures `(((n1 + 16) * inv) >> 36) == (((n1 + 16) << 12) / den)` bit-for-bit.
static DMC_RECIP: [u64; 256] = {
    let mut t = [0u64; 256];
    let mut m = 0usize;
    while m < 256 {
        let d = (160 + 256 * m) as u64;
        t[m] = (1u64 << 48).div_ceil(d);
        m += 1;
    }
    t
};

impl Dmc {
    pub fn new(limit: usize, t1: u32, t2: u32) -> Self {
        let mut d = Dmc { nodes: Vec::new(), cur: 1, limit: limit.max(1024), t1: t1 << 8, t2: t2 << 8, p: 2048 };
        d.reset();
        d
    }

    fn reset(&mut self) {
        self.nodes.clear();
        self.nodes.reserve(self.limit.min(1 << 20));
        // node c0 (1..255): partial byte with leading 1; children 2c0 / 2c0+1, last bit returns to the root
        for i in 0..256usize {
            let [nx0, nx1] = if i >= 128 { [1, 1] } else { [(2 * i) as u32, (2 * i + 1) as u32] };
            self.nodes.push([nx0, nx1, 64, 64]);
        }
        self.cur = 1;
    }

    /// 12-bit probability and log-scale confidence of the current state from one node load (32-bit div is exact
    /// since `n0 + n1 <= 65536` => `(n1 + 16) << 12 <= 268_500_992 < u32::MAX`).
    #[inline(always)]
    pub fn predict_conf(&mut self) -> (i32, i32) {
        // SAFETY: cur < nodes.len() is maintained by reset() and update()
        let node = unsafe { *self.nodes.get_unchecked(self.cur) };
        let (n0, n1) = (node[2], node[3]);
        let den = n0 + n1 + 32;
        let q = if (den & 255) == 160 && den <= 65440 {
            (((n1 + 16) as u64 * unsafe { *DMC_RECIP.get_unchecked((den >> 8) as usize) }) >> 36) as u32
        } else {
            ((n1 + 16) << 12) / den
        };
        let p = q.clamp(1, 4095) as i32;
        self.p = p;
        let conf = ((n0 + n1) >> 8).clamp(1, 1023).ilog2() as i32;
        (p, conf)
    }

    #[inline(always)]
    pub fn update(&mut self, y: u32) {
        let y = y as usize;
        let cur = self.cur;
        // SAFETY: cur < nodes.len() and nxt < nodes.len()
        let (nxt, tr) = unsafe {
            let nc = *self.nodes.get_unchecked(cur);
            (nc[y] as usize, nc[2 + y])
        };
        let nxt_node = unsafe { *self.nodes.get_unchecked(nxt) };
        let tot = nxt_node[2] + nxt_node[3];
        if tr >= self.t1 && tot >= tr + self.t2 && self.nodes.len() < self.limit {
            // clone nxt for this transition: the clone takes the share tr / tot of nxt's counts
            let k = self.nodes.len();
            let r = (tr << 16) / tot.max(1);
            let c0 = ((nxt_node[2] as u64 * r as u64) >> 16) as u32;
            let c1 = ((nxt_node[3] as u64 * r as u64) >> 16) as u32;
            unsafe {
                let nn = self.nodes.get_unchecked_mut(nxt);
                nn[2] -= c0;
                nn[3] -= c1;
            }
            self.nodes.push([nxt_node[0], nxt_node[1], c0, c1]);
            unsafe {
                self.nodes.get_unchecked_mut(cur)[y] = k as u32;
            }
        }
        let next_cur = unsafe {
            let nc = self.nodes.get_unchecked_mut(cur);
            nc[2 + y] += 256;
            if nc[2] + nc[3] > 255 << 8 {
                nc[2] = (nc[2] >> 1) + 1;
                nc[3] = (nc[3] >> 1) + 1;
            }
            nc[y] as usize
        };
        self.cur = next_cur;
        if self.nodes.len() >= self.limit && self.cur == 1 {
            self.reset();
        }
        // Prefetch next bit's packed node (transitions + counts in one cache line)
        super::prefetch(self.nodes.as_ptr().wrapping_add(self.cur) as *const u8);
    }
}

impl crate::cm::snap::Snap for Dmc {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, nodes, cur, limit, t1, t2, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recip_matches_exact_div() {
        for m in 0u32..256 {
            let den = 160 + 256 * m;
            let inv = DMC_RECIP[m as usize];
            let max_n1 = den - 32;
            for n1 in (0..=max_n1).step_by(7) {
                let num = (n1 + 16) << 12;
                let q = (((n1 + 16) as u64 * inv) >> 36) as u32;
                assert_eq!(q, num / den, "mismatch m={m} n1={n1} den={den}");
            }
            let num = (max_n1 + 16) << 12;
            assert_eq!((((max_n1 + 16) as u64 * inv) >> 36) as u32, num / den);
        }
    }
}
