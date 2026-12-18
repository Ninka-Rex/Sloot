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
        let p = (((n1 + 16) << 12) / (n0 + n1 + 32)).clamp(1, 4095) as i32;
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
