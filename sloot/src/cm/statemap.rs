//! StateMap: adaptive probability per context (bit-history state or direct index), count-based rate.

use super::state::STATES;

/// 2^17/(2n+3): adaptation rate 1/(n+1.5) for a context seen n times.
const fn build_dt() -> [u32; 1024] {
    let mut t = [0u32; 1024];
    let mut i = 0;
    while i < 1024 {
        t[i] = (1u32 << 17) / (2 * i as u32 + 3);
        i += 1;
    }
    t
}

pub(crate) static DT: [u32; 1024] = build_dt();

/// Context -> adaptive probability. Entry = 22-bit probability << 10 | 10-bit count.
#[derive(Clone)]
pub struct StateMap {
    t: Vec<u32>,
    cx: usize,
    limit: u32,
}

impl StateMap {
    pub fn new(n: usize, limit: u32) -> Self {
        StateMap { t: vec![1u32 << 31; n], cx: 0, limit }
    }

    /// 12-bit probability for context cx (remembered for update).
    #[inline(always)]
    pub fn p(&mut self, cx: usize) -> i32 {
        self.cx = cx;
        (self.t[cx] >> 20) as i32
    }

    #[inline(always)]
    pub fn prefetch(&self, cx: usize) {
        super::prefetch(self.t.as_ptr().wrapping_add(cx) as *const u8);
    }

    #[inline(always)]
    pub fn update(&mut self, y: u32) {
        // SAFETY: self.cx was bounds-checked in p()
        let e = unsafe { self.t.get_unchecked_mut(self.cx) };
        let n = *e & 1023;
        let p = (*e >> 10) as i64;
        let np = p + ((((y as i64) << 22) - p) * unsafe { *DT.get_unchecked(n as usize) } as i64 >> 16);
        *e = ((np as u32) << 10) | (n + (n < self.limit) as u32);
    }
}

impl crate::cm::snap::Snap for StateMap {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, t, cx, limit);
    }
}

/// One adaptive map per context, stored contiguously (`stride` entries each), with the entry chosen for the current
/// bit remembered per context. Same entry format and update rule as `StateMap`.
#[derive(Clone)]
pub struct FlatMaps {
    t: Vec<u32>,
    stride: usize,
    limit: u32,
    cx: Vec<u32>,
}

impl FlatMaps {
    pub fn new(n: usize, stride: usize, limit: u32, init: impl Fn(usize) -> u32) -> Self {
        let row: Vec<u32> = (0..stride).map(init).collect();
        FlatMaps { t: row.repeat(n), stride, limit, cx: vec![0; n + 8] }
    }

    /// 12-bit probability of entry idx of context i (remembered for `update`).
    #[inline(always)]
    pub fn p(&mut self, i: usize, idx: usize) -> i32 {
        let a = i * self.stride + idx;
        self.cx[i] = a as u32;
        (self.t[a] >> 20) as i32
    }

    /// Table, row stride and the remembered indices, for a caller that does `p` for many contexts in one loop.
    #[inline(always)]
    pub fn parts(&mut self) -> (&[u32], usize, &mut [u32]) {
        (&self.t, self.stride, &mut self.cx)
    }

    #[inline(always)]
    pub fn update(&mut self, i: usize, y: u32) {
        let e = &mut self.t[self.cx[i] as usize];
        let n = *e & 1023;
        let p = (*e >> 10) as i64;
        let np = p + ((((y as i64) << 22) - p) * unsafe { *DT.get_unchecked(n as usize) } as i64 >> 16);
        *e = ((np.clamp(0, (1 << 22) - 1) as u32) << 10) | (n + (n < self.limit) as u32);
    }

    #[inline(always)]
    pub fn update_all(&mut self, n: usize, y: u32) {
        let y22 = (y as i64) << 22;
        let lim = self.limit;
        let t = &mut self.t;
        let len = t.len();
        for &c in &self.cx[..n] {
            let ci = c as usize;
            debug_assert!(ci < len);
            let e = unsafe { t.get_unchecked_mut(ci) };
            let cnt = *e & 1023;
            let p = (*e >> 10) as i64;
            let np = p + ((y22 - p) * unsafe { *DT.get_unchecked(cnt as usize) } as i64 >> 16);
            *e = ((np as u32) << 10) | (cnt + (cnt < lim) as u32);
        }
    }

    /// Like `update_all`, skipping entries whose remembered index is `u32::MAX` (unused `idx == 0` run entries).
    #[inline(always)]
    pub fn update_all_opt(&mut self, n: usize, y: u32) {
        let y22 = (y as i64) << 22;
        let lim = self.limit;
        let t = &mut self.t;
        let len = t.len();
        for &c in &self.cx[..n] {
            if c == u32::MAX {
                continue;
            }
            let ci = c as usize;
            debug_assert!(ci < len);
            let e = unsafe { t.get_unchecked_mut(ci) };
            let cnt = *e & 1023;
            let p = (*e >> 10) as i64;
            let np = p + ((y22 - p) * unsafe { *DT.get_unchecked(cnt as usize) } as i64 >> 16);
            *e = ((np as u32) << 10) | (cnt + (cnt < lim) as u32);
        }
    }
}

impl crate::cm::snap::Snap for FlatMaps {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, t, stride, limit, cx);
    }
}

/// Initial entry of a bit-history state map: probability from the state's counts, count 0.
pub fn state_init(s: usize) -> u32 {
    let (n0, n1) = (STATES.n0[s & 255] as u64, STATES.n1[s & 255] as u64);
    ((((n1 * 2 + 1) << 22) / (2 * (n0 + n1) + 2)) as u32) << 10
}
