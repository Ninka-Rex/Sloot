//! Dynamic Markov coding machine (extra mixer input).

/// Dynamic Markov coding (Cormack & Horspool): a bit-level state machine that starts as an order-0 byte tree and
/// grows longer contexts by cloning states whose incoming transition is frequent. Counts are 24.8 fixed point.
#[derive(Clone)]
pub struct Dmc {
    nx: Vec<[u32; 2]>,
    n: Vec<[u32; 2]>,
    cur: usize,
    limit: usize,
    t1: u32,
    t2: u32,
    pub p: i32,
}

impl Dmc {
    pub fn new(limit: usize, t1: u32, t2: u32) -> Self {
        let mut d = Dmc { nx: Vec::new(), n: Vec::new(), cur: 1, limit: limit.max(1024), t1: t1 << 8, t2: t2 << 8, p: 2048 };
        d.reset();
        d
    }

    fn reset(&mut self) {
        self.nx.clear();
        self.n.clear();
        self.nx.reserve(self.limit.min(1 << 20));
        // node c0 (1..255): partial byte with leading 1; children 2c0 / 2c0+1, last bit returns to the root
        for i in 0..256usize {
            let nx = if i >= 128 { [1, 1] } else { [(2 * i) as u32, (2 * i + 1) as u32] };
            self.nx.push(nx);
            self.n.push([64, 64]);
        }
        self.cur = 1;
    }

    pub fn predict(&mut self) -> i32 {
        let [n0, n1] = self.n[self.cur];
        self.p = (((n1 as u64 + 16) << 12) / (n0 as u64 + n1 as u64 + 32)).clamp(1, 4095) as i32;
        self.p
    }

    /// Confidence of the current state (total count, log scale).
    pub fn conf(&self) -> i32 {
        let [n0, n1] = self.n[self.cur];
        ((n0 + n1) >> 8).min(1023).max(1).ilog2() as i32
    }

    pub fn update(&mut self, y: u32) {
        let y = y as usize;
        let cur = self.cur;
        let nxt = self.nx[cur][y] as usize;
        let tr = self.n[cur][y];
        let tot = self.n[nxt][0] + self.n[nxt][1];
        if tr >= self.t1 && tot >= tr + self.t2 && self.nx.len() < self.limit {
            // clone nxt for this transition: the clone takes the share tr / tot of nxt's counts
            let k = self.nx.len();
            let r = ((tr as u64) << 16) / tot.max(1) as u64;
            let c0 = ((self.n[nxt][0] as u64 * r) >> 16) as u32;
            let c1 = ((self.n[nxt][1] as u64 * r) >> 16) as u32;
            self.n[nxt][0] -= c0;
            self.n[nxt][1] -= c1;
            self.nx.push(self.nx[nxt]);
            self.n.push([c0, c1]);
            self.nx[cur][y] = k as u32;
        }
        let c = &mut self.n[cur];
        c[y] += 256;
        if c[0] + c[1] > 255 << 8 {
            c[0] = (c[0] >> 1) + 1;
            c[1] = (c[1] >> 1) + 1;
        }
        self.cur = self.nx[cur][y] as usize;
        if self.nx.len() >= self.limit && self.cur < 256 && self.cur == 1 {
            self.reset();
        }
        // Prefetch next bit's state counts and transitions so L3/DRAM latency overlaps with mixer updates
        super::prefetch(self.n.as_ptr().wrapping_add(self.cur) as *const u8);
        super::prefetch(self.nx.as_ptr().wrapping_add(self.cur) as *const u8);
    }
}

impl crate::cm::snap::Snap for Dmc {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, nx, n, cur, limit, t1, t2, p);
    }
}
