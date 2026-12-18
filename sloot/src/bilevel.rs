//! Bilevel images (exp 316): black-and-white pages, one bit per pixel, here the JBIG2 generic regions of scanned
//! books (`precomp::jbig2`). Each pixel is predicted from its neighbourhood by adaptive contexts (JBIG2's own template
//! 0 is the first; four more of 30 to 80 pixels are hashed into checked tables) mixed by three weight sets, chosen by
//! the nearest pixels, by how much the big contexts have seen, and by the ink in the rows above, then refined by two
//! APMs (exp 318: 11-15 % smaller than the first version). Pixels whose wide neighbourhood is all white (most of a
//! page) take a shortcut: one adaptive probability per small context, without the mixer; a run of 32 such pixels
//! under blank rows is one decision. The pages of a stream share one model (letters recur from page to page).
//!
//! Stream (method `M_BILEVEL`): the data is JBIG2 generic region segments back to back. Params `[BILEVEL_REV, level]`;
//! payload: page count:var, per page its recipe (`jbig2::analyse`, length:var first) and a byte (1: white is 1, the
//! model sees it flipped), then the arithmetic code of all pages, row by row.

use crate::cm::coder::{Decoder, Encoder};
use crate::cm::logistic::{squash16, stretch};

/// The hint of a unit of JBIG2 generic region segments: `(0, JBIG2)`.
pub const JBIG2: u8 = 0xB2;
/// Rev 3 (exp 324): counts of the plain tables stop at 255 (1023), the 80-pixel context's count also picks the
/// second weight set. Rev 2 is still decoded.
pub const BILEVEL_REV: u8 = 4;
/// Pages of one file that share a block (and a model) in a folder archive.
pub const JB2_GROUP: usize = 64;

/// Padding of a row buffer: 16 pixels left of the row, 64 right (window loads read 8 bytes).
const PADL: usize = 2;
const PADR: usize = 9;

/// Bits [x0, x0 + k) of a padded row, the first pixel highest (x0 >= -16, k <= 56).
#[inline(always)]
fn win(row: &[u8], x0: isize, k: u32) -> u64 {
    let b = (x0 + 16) as usize;
    let byte = b >> 3;
    debug_assert!(byte + 8 <= row.len());
    let v = unsafe { (row.as_ptr().add(byte) as *const u64).read_unaligned().to_be() } << (b & 7);
    v >> (64 - k)
}

static DT: [u32; 1024] = {
    let mut t = [0u32; 1024];
    let mut i = 0;
    while i < 1024 {
        t[i] = (1 << 16) / (i as u32 + 2);
        i += 1;
    }
    t
};

/// Adaptive probability: 22-bit p << 10 | count; the rate is 1 / (count + 2) down to 1 / (limit + 2).
#[inline(always)]
fn up(e: &mut u32, y: u32, limit: u32) {
    let n = *e & 1023;
    let p = (*e >> 10) as i64;
    let np = p + ((((y as i64) << 22) - p) * unsafe { *DT.get_unchecked(n as usize) } as i64 >> 16);
    *e = ((np.clamp(64, (1 << 22) - 64) as u32) << 10) | (n + (n < limit) as u32);
}

const P0: u32 = 1 << 31; // p = 0.5, count 0

/// A checked slot of a hashed table. The table is cache lines of 16 entries (16-bit p << 16 | 8-bit check << 8 | 8-bit
/// count); `h` picks the line, `sub` (the row's two newest pixels, the only ones not known two pixels ahead) one of its
/// buckets of 4, where the entry with this check, or the least used one started afresh, is taken. `off` aligns lines.
/// `mc` is the smallest check: 1 from rev 4, so an empty entry (all 0) is never taken for a used one (revs 2 and 3
/// could, and then started that context at p = 0).
#[inline(always)]
fn slot(t: &mut [u32], off: usize, h: u64, sub: usize, init: u32, mc: u32) -> usize {
    let b = off + ((h >> 40) as usize & (HN - 1) & !15) + sub * 4;
    let chk = ((h >> 24) as u32 & 0xFF).max(mc);
    debug_assert!(b + 4 <= t.len());
    let mut lo = b;
    let mut lo_cnt = u32::MAX;
    for i in b..b + 4 {
        let e = unsafe { *t.get_unchecked(i) };
        if (e >> 8) & 0xFF == chk {
            return i;
        }
        let cnt = e & 0xFF;
        if cnt < lo_cnt {
            lo = i;
            lo_cnt = cnt;
        }
    }
    unsafe { *t.get_unchecked_mut(lo) = (init & 0xFFFF_0000) | (chk << 8) };
    lo
}

/// A hashed table: HN entries and a cache line of room to align them (`Model::off`).
fn table() -> (Vec<u32>, usize) {
    let t = vec![0u32; HN + 16];
    let off = (64 - (t.as_ptr() as usize & 63)) % 64 / 4;
    (t, off)
}

/// `up` for a checked entry (count to 255). The product wraps only for an entry at p = 0 (an empty one taken by revs 2
/// and 3): the wrap is part of those revs' predictions, so it is kept, and written out.
#[inline(always)]
fn up16(e: &mut u32, y: u32) {
    let n = *e & 0xFF;
    let p = (*e >> 16) as i32;
    let np = p + ((((y as i32) << 16) - p).wrapping_mul(unsafe { *DT.get_unchecked(n as usize) } as i32) >> 16);
    *e = (np.clamp(16, 65535 - 16) as u32) << 16 | (*e & 0xFF00) | (n + (n < 255) as u32);
}

#[inline(always)]
fn hash(a: u64, k: u64) -> u64 {
    (a.wrapping_add(k)).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(23).wrapping_mul(0xD6E8_FEB8_6659_FD93)
}

#[cfg(test)]
thread_local!(pub(crate) static COST: std::cell::Cell<[f64; 4]> = const { std::cell::Cell::new([0.0; 4]) });

const NI: usize = 12; // c1, c2, c3, c5, c9, ink density, c4, c7, c8, bias, c1 fast, c11
const TB: u32 = 21; // hashed table bits
const HN: usize = 1 << TB;
/// A white span: this many pixels in one decision, where the rows above are blank for all of them.
const SPAN: usize = 32;

struct Model {
    lim: u32,  // the plain tables' count limit (rev 2: 1023)
    rev3: bool,
    mc: u32,   // the smallest check of a hashed entry (`slot`)
    w: usize,
    st: usize,
    rows: [Vec<u8>; 6], // rows y-5 .. y (index 5 = current), padded
    t1: Vec<u32>,       // JBIG2 template 0 (16 pixels), direct
    t2: Vec<u32>,       // 33 pixels, hashed
    t3: Vec<u32>,       // the row so far and the row above, 29 pixels, hashed
    t5: Vec<u32>,       // ~50 pixels, hashed
    t9: Vec<u32>,       // up and to the right, 16 pixels, direct
    t6: Vec<u32>,       // ink in the two rows above
    t4: Vec<u32>,       // nearest pixels and a column up to 5 rows above, direct
    t7: Vec<u32>,       // column above to 5 rows, direct
    t8: Vec<u32>,
    t10: Vec<u32>,      // template 0 again, adapting fast
    t11: Vec<u32>,      // ~80 pixels, hashed
    off: [usize; 4],    // where the cache lines of t2, t3, t5, t11 start
    ring: [(usize, [u64; 4]); 4], // keys of the hashed contexts by pixel (x + 1, keys), worked out ahead       // the row so far (12 pixels) and the pixels above, direct
    tz: Vec<u32>,       // white zone pixels
    ts: Vec<u32>,       // white spans
    mx: Vec<[i32; NI]>,
    mx2: Vec<[i32; NI]>,
    mx3: Vec<[i32; NI]>,
    ms3: usize,
    pm3: i32,
    ms2: usize,
    pm1: i32,
    pm2: i32,
    apm: Vec<u16>,
    apm2: Vec<u16>,
    ai2: usize,
    // per pixel
    x: [i32; NI],
    ix: [usize; 10],
    zi: usize,
    zone: bool,
    fail: usize, // pixels left of a span that was not all white
    si: usize,
    ms: usize,
    ai: usize,
    aw: i32,
    pm: i32,
}

impl Model {
    fn new(rev: u8) -> Model {
        let row = vec![0u8; PADL + PADR];
        let apm_row: Vec<u16> = (0..33).map(|j| squash16((j - 16) * 128).clamp(1, 65535) as u16).collect();
        let ((t2, o2), (t3, o3), (t5, o5), (t11, o11)) = (table(), table(), table(), table());
        Model {
            lim: if rev >= 3 { 255 } else { 1023 },
            rev3: rev >= 3,
            mc: (rev >= 4) as u32,
            w: 0,
            st: 0,
            rows: std::array::from_fn(|_| row.clone()),
            t1: vec![P0; 1 << 16],
            t9: vec![P0; 1 << 16],
            t6: vec![P0; 1 << 12],
            t4: vec![P0; 1 << 16],
            t7: vec![P0; 1 << 16],
            t8: vec![P0; 1 << 16],
            t10: vec![P0; 1 << 16],
            t2,
            t3,
            t5,
            t11,
            off: [o2, o3, o5, o11],
            ring: [(0, [0; 4]); 4],
            tz: vec![16u32 << 10; 1 << 5],
            ts: vec![1024u32 << 10; 1 << 4],
            mx: vec![[1 << 14; NI]; 1 << 8],
            mx2: vec![[1 << 14; NI]; 625],
            mx3: vec![[1 << 14; NI]; 1 << 8],
            ms3: 0,
            pm3: 0,
            ms2: 0,
            pm1: 0,
            pm2: 0,
            apm2: apm_row.repeat(1 << 16),
            ai2: 0,
            apm: apm_row.repeat(1 << 12),
            x: [0; NI],
            ix: [0; 10],
            zi: 0,
            zone: false,
            fail: 0,
            si: 0,
            ms: 0,
            ai: 0,
            aw: 0,
            pm: 0,
        }
    }

    /// A new page `w` pixels wide: blank rows above it, the tables keep what they learned.
    fn page(&mut self, w: usize) {
        self.w = w;
        self.st = w.div_ceil(8);
        let row = vec![0u8; PADL + self.st + PADR];
        self.rows = std::array::from_fn(|_| row.clone());
        self.fail = 0;
    }

    /// The next row: the oldest buffer becomes the (cleared) current one.
    fn next_row(&mut self) {
        self.rows.rotate_left(1);
        self.rows[5].iter_mut().for_each(|b| *b = 0);
        self.fail = 0;
        self.ring = [(0, [0; 4]); 4];
    }

    /// At pixel x of a row `w` wide: whether the next SPAN pixels can be one decision (the row so far white near x,
    /// the three rows above blank for all of them); then `span_p` is its probability of being all white.
    #[inline(always)]
    fn span_at(&mut self, x: usize, w: usize) -> bool {
        if self.fail > 0 || x + SPAN > w {
            return false;
        }
        let xi = x as isize;
        if win(&self.rows[5], xi - 12, 12) != 0
            || win(&self.rows[4], xi - 8, 17 + SPAN as u32) != 0
            || win(&self.rows[3], xi - 6, 13 + SPAN as u32) != 0
            || win(&self.rows[2], xi - 4, 9 + SPAN as u32) != 0
        {
            return false;
        }
        let r4 = win(&self.rows[1], xi - 2, 5 + SPAN as u32);
        let r5 = win(&self.rows[0], xi - 1, 3 + SPAN as u32);
        self.si = (r4 != 0) as usize | ((r5 != 0) as usize) << 1 | ((x == 0) as usize) << 2;
        true
    }

    #[inline(always)]
    fn span_p(&self) -> u32 {
        (self.ts[self.si] >> 16).clamp(1, 65535)
    }

    /// The span was all white (y = 0) or not: then its pixels are coded one by one.
    #[inline(always)]
    fn span_update(&mut self, y: u32) {
        up(&mut self.ts[self.si], y, self.lim);
        if y == 1 {
            self.fail = SPAN;
        }
    }

    /// The hashed contexts at pixel x without the row's two newest pixels (x - 2, x - 1): known two pixels ahead.
    #[inline(always)]
    fn keys(&self, x: usize) -> [u64; 4] {
        let xi = x as isize;
        let r0m = win(&self.rows[5], xi - 12, 10); // x-12 .. x-3
        let r1 = win(&self.rows[4], xi - 8, 17);
        let r2 = win(&self.rows[3], xi - 6, 13);
        let r3 = win(&self.rows[2], xi - 4, 9);
        let r4 = win(&self.rows[1], xi - 2, 5);
        let r5 = win(&self.rows[0], xi - 1, 3);
        let k2 = (r0m & 0x3F) << 25 | (r1 >> 3 & 0x7FF) << 14 | (r2 >> 2 & 0x1FF) << 5 | (r3 >> 2 & 0x1F);
        let k3 = r0m << 17 | r1;
        let k5 = k2 ^ (r4 << 33 | r5 << 38 | (r0m >> 6) << 41 | (r1 & 7) << 45 | (r1 >> 14) << 48);
        let w0 = win(&self.rows[5], xi - 16, 14); // x-16 .. x-3
        let w1 = win(&self.rows[4], xi - 12, 25);
        let w2 = win(&self.rows[3], xi - 10, 21);
        let w3 = win(&self.rows[2], xi - 8, 17);
        [hash(k2, 1), hash(k3, 2), hash(k5, 3), hash(w0 << 25 | w1, hash(w2 << 17 | w3, 11))]
    }

    /// P(pixel x is black) * 65536.
    #[inline(always)]
    fn p(&mut self, x: usize) -> u32 {
        let xi = x as isize;
        let r0 = win(&self.rows[5], xi - 12, 12); // x-12 .. x-1
        let r1 = win(&self.rows[4], xi - 8, 17); // x-8 .. x+8
        let r2 = win(&self.rows[3], xi - 6, 13); // x-6 .. x+6
        let r3 = win(&self.rows[2], xi - 4, 9); // x-4 .. x+4
        let r4 = win(&self.rows[1], xi - 2, 5); // x-2 .. x+2
        let r5 = win(&self.rows[0], xi - 1, 3); // x-1 .. x+1
        // the big neighbourhood: r0 x-8.., r1 x-5..x+5, r2 x-4..x+4, r3 x-2..x+2
        let c2 = (r0 & 0xFF) << 25 | (r1 >> 3 & 0x7FF) << 14 | (r2 >> 2 & 0x1FF) << 5 | (r3 >> 2 & 0x1F);
        if c2 == 0 && r1 == 0 && r0 == 0 {
            self.zone = true;
            self.zi = ((r4 != 0) as usize) | ((r5 != 0) as usize) << 1 | ((r3 != 0) as usize) << 2 | ((r2 != 0) as usize) << 3 | ((self.fail > 0) as usize) << 4;
            return (self.tz[self.zi] >> 16).clamp(1, 65535);
        }
        self.zone = false;
        let c1 = ((r2 >> 4 & 0x1F) << 11 | (r1 >> 5 & 0x7F) << 4 | (r0 & 0xF)) as usize;
        let c9 = ((r1 >> 1 & 0xF) << 12 | (r2 & 0x3F) << 6 | (r3 & 0x1F) << 1 | (r0 & 1)) as usize;
        let i6 = (r1.count_ones() as usize) | (r2.count_ones() as usize) << 5 | ((r0 & 3) as usize) << 9;
        let c4 = ((r0 & 3) << 14 | (r1 >> 7 & 7) << 11 | (r2 >> 5 & 7) << 8 | (r3 >> 3 & 7) << 5 | r4) as usize & 0xFFFF;
        let c7 = ((r1 >> 7 & 7) << 13 | (r2 >> 5 & 7) << 10 | (r3 >> 4 & 1) << 9 | (r4 >> 2 & 1) << 8 | (r5 >> 1 & 1) << 7 | (r0 & 1) << 6 | (r3 >> 3 & 7) << 3 | (r4 >> 1 & 7)) as usize;
        let c8 = ((r0 & 0xFFF) << 2 | (r1 >> 7 & 3) | (r1 >> 8 & 1) << 14 | (r2 >> 6 & 1) << 15) as usize;
        let p1 = self.t1[c1] >> 16 << 16;
        let k = match self.ring[x & 3] {
            (n, k) if n == x + 1 => k,
            _ => self.keys(x),
        };
        // the lines of pixel x + 2, while this one is coded
        if x + 2 < self.w {
            let k2 = self.keys(x + 2);
            self.ring[(x + 2) & 3] = (x + 3, k2);
            for (j, t) in [&self.t2, &self.t3, &self.t5, &self.t11].into_iter().enumerate() {
                crate::cm::prefetch(t.as_ptr().wrapping_add(self.off[j] + ((k2[j] >> 40) as usize & (HN - 1) & !15)) as *const u8);
            }
        }
        let sub = (r0 & 3) as usize;
        let (o, mc) = (self.off, self.mc);
        let ix = [c1, slot(&mut self.t2, o[0], k[0], sub, p1, mc), slot(&mut self.t3, o[1], k[1], sub, p1, mc), slot(&mut self.t5, o[2], k[2], sub, p1, mc), c9 & 0xFFFF, i6, c4, c7, c8, slot(&mut self.t11, o[3], k[3], sub, p1, mc)];
        self.ix = ix;
        self.x = [
            stretch((self.t1[ix[0]] >> 20) as i32),
            stretch((self.t2[ix[1]] >> 20) as i32),
            stretch((self.t3[ix[2]] >> 20) as i32),
            stretch((self.t5[ix[3]] >> 20) as i32),
            stretch((self.t9[ix[4]] >> 20) as i32),
            stretch((self.t6[ix[5]] >> 20) as i32),
            stretch((self.t4[ix[6]] >> 20) as i32),
            stretch((self.t7[ix[7]] >> 20) as i32),
            stretch((self.t8[ix[8]] >> 20) as i32),
            256,
            stretch((self.t10[ix[0]] >> 20) as i32),
            stretch((self.t11[ix[9]] >> 20) as i32),
        ];
        self.ms = ((r0 & 3) << 6 | (r1 >> 7 & 7) << 3 | (r2 >> 5 & 7)) as usize;
        // a second weight set chosen by how much the big contexts have seen
        let nb = |e: u32| match e & 0xFF { 0 => 0, 1 => 1, 2..=3 => 2, 4..=15 => 3, _ => 4 };
        self.ms2 = if self.rev3 { nb(self.t11[ix[9]]) * 125 } else { 0 } + nb(self.t2[ix[1]]) * 25 + nb(self.t5[ix[3]]) * 5 + nb(self.t3[ix[2]]);
        self.ms3 = (r1.count_ones().min(15) << 4 | r2.count_ones().min(15)) as usize;
        let (wv, wv2, wv3) = (&self.mx[self.ms], &self.mx2[self.ms2], &self.mx3[self.ms3]);
        let (mut dot, mut dot2, mut dot3) = (0i64, 0i64, 0i64);
        for i in 0..NI {
            dot += wv[i] as i64 * self.x[i] as i64;
            dot2 += wv2[i] as i64 * self.x[i] as i64;
            dot3 += wv3[i] as i64 * self.x[i] as i64;
        }
        let d3 = ((dot3 >> 16) as i32).clamp(-2047, 2047);
        self.pm3 = squash16(d3).clamp(1, 65535);
        let d1 = ((dot >> 16) as i32).clamp(-2047, 2047);
        let d2 = ((dot2 >> 16) as i32).clamp(-2047, 2047);
        self.pm1 = squash16(d1).clamp(1, 65535);
        self.pm2 = squash16(d2).clamp(1, 65535);
        let d = (d1 + d2 + d3) * 21845 >> 16;
        self.pm = squash16(d).clamp(1, 65535);
        // APM on the 12 nearest pixels, interpolated between two of 33 buckets
        let a = (c1 & 0xFFF) * 33;
        let s = d + 2048;
        let (lo, wt) = ((s >> 7) as usize, s & 127);
        self.ai = a + lo;
        self.aw = wt;
        let pa = (self.apm[self.ai] as i32 * (128 - wt) + self.apm[self.ai + 1] as i32 * wt) >> 7;
        self.ai2 = (c9 & 0xFFFF) * 33 + lo;
        let pb = (self.apm2[self.ai2] as i32 * (128 - wt) + self.apm2[self.ai2 + 1] as i32 * wt) >> 7;
        ((2 * self.pm + 3 * pa + 3 * pb) >> 3).clamp(1, 65535) as u32
    }

    #[inline(always)]
    fn update(&mut self, x: usize, y: u32) {
        if y != 0 {
            self.rows[5][PADL + (x >> 3)] |= 0x80 >> (x & 7);
        }
        self.fail = self.fail.saturating_sub(1);
        if self.zone {
            up(&mut self.tz[self.zi], y, self.lim);
            return;
        }
        let ix = self.ix;
        up(&mut self.t1[ix[0]], y, self.lim);
        up16(&mut self.t2[ix[1]], y);
        up16(&mut self.t3[ix[2]], y);
        up16(&mut self.t5[ix[3]], y);
        up16(&mut self.t11[ix[9]], y);
        up(&mut self.t9[ix[4]], y, self.lim);
        up(&mut self.t6[ix[5]], y, self.lim);
        up(&mut self.t4[ix[6]], y, self.lim);
        up(&mut self.t7[ix[7]], y, self.lim);
        up(&mut self.t8[ix[8]], y, self.lim);
        up(&mut self.t10[ix[0]], y, 30);
        let err = ((y as i32) << 16) - self.pm1;
        let wv = &mut self.mx[self.ms];
        for i in 0..NI {
            wv[i] += (self.x[i] * (err >> 6)) >> 8;
        }
        let err = ((y as i32) << 16) - self.pm3;
        let wv = &mut self.mx3[self.ms3];
        for i in 0..NI {
            wv[i] += (self.x[i] * (err >> 6)) >> 8;
        }
        let err = ((y as i32) << 16) - self.pm2;
        let wv = &mut self.mx2[self.ms2];
        for i in 0..NI {
            wv[i] += (self.x[i] * (err >> 6)) >> 8;
        }
        let t = (y as i32) << 16;
        let r = &mut self.apm[self.ai];
        *r = (*r as i32 + ((t - *r as i32) * (128 - self.aw) >> 13)).clamp(1, 65535) as u16;
        let r = &mut self.apm[self.ai + 1];
        *r = (*r as i32 + ((t - *r as i32) * self.aw >> 13)).clamp(1, 65535) as u16;
        let r = &mut self.apm2[self.ai2];
        *r = (*r as i32 + ((t - *r as i32) * (128 - self.aw) >> 13)).clamp(1, 65535) as u16;
        let r = &mut self.apm2[self.ai2 + 1];
        *r = (*r as i32 + ((t - *r as i32) * self.aw >> 13)).clamp(1, 65535) as u16;
    }
}

/// Code one page (`inv`: white is 1).
fn code_page(m: &mut Model, e: &mut Encoder, bm: &[u8], w: usize, inv: bool) {
    m.page(w);
    for row in bm.chunks(m.st) {
        m.next_row();
        let px = |x: usize| ((row[x >> 3] >> (7 - (x & 7))) as u32 & 1) ^ inv as u32;
        let mut x = 0;
        while x < w {
            if m.span_at(x, w) {
                let ink = (x..x + SPAN).any(|k| px(k) == 1) as u32;
                let p = m.span_p();
                #[cfg(test)]
                cost(p, ink, true);
                e.encode(ink, p);
                m.span_update(ink);
                if ink == 0 {
                    x += SPAN;
                    continue;
                }
            }
            let y = px(x);
            let p = m.p(x);
            #[cfg(test)]
            cost(p, y, m.zone);
            e.encode(y, p);
            m.update(x, y);
            x += 1;
        }
    }
}

#[cfg(test)]
static COSTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
fn cost(p: u32, y: u32, zone: bool) {
    if !COSTING.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    COST.with(|c| {
        let q = if y == 1 { p as f64 / 65536.0 } else { 1.0 - p as f64 / 65536.0 };
        let mut v = c.get();
        v[zone as usize] -= q.log2();
        v[2 + zone as usize] += 1.0;
        c.set(v);
    });
}

/// Decode one page `w` x `h` (`inv`: white is 1).
fn decode_page(m: &mut Model, d: &mut Decoder, w: usize, h: usize, inv: bool) -> Option<Vec<u8>> {
    m.page(w);
    let st = m.st;
    let mut out = Vec::with_capacity(st * h);
    // inverted: the row's pixels flipped back, its padding bits stay 0
    let mask: Vec<u8> = (0..st).map(|k| if !inv { 0 } else if 8 * k + 8 <= w { 0xFF } else { (0xFF00u16 >> (w - 8 * k)) as u8 }).collect();
    for _ in 0..h {
        if d.overrun() {
            return None;
        }
        m.next_row();
        let mut x = 0;
        while x < w {
            if m.span_at(x, w) {
                let ink = d.decode(m.span_p());
                m.span_update(ink);
                if ink == 0 {
                    x += SPAN;
                    continue;
                }
            }
            let y = d.decode(m.p(x));
            m.update(x, y);
            x += 1;
        }
        out.extend(m.rows[5][PADL..PADL + st].iter().zip(&mask).map(|(a, b)| a ^ b));
    }
    Some(out)
}

/// Whether a page is mostly ones (white is 1: a PDF image mask, or `/Decode [1 0]`).
fn inverted(bm: &[u8], w: usize) -> bool {
    let ones: u64 = bm.iter().map(|b| b.count_ones() as u64).sum();
    ones * 2 > (w * (bm.len() / w.div_ceil(8).max(1))) as u64
}

/// Code a unit of JBIG2 generic region segments, or None when one of them does not come back from its bitmap.
pub fn compress_jbig2(data: &[u8], lvl: u8) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut m = Model::new(BILEVEL_REV);
    let mut e = Encoder::new();
    let mut table = Vec::new();
    let mut n = 0u64;
    let pg = crate::progress::task(format!("pages {}", crate::progress::short(data.len() as u64)), data.len() as u64);
    let mut p = 0;
    while p < data.len() {
        pg.set(p as u64);
        pg.out(p as u64, e.out.len() as u64);
        let (used, bm, recon, w) = crate::precomp::jbig2::analyse(&data[p..])?;
        let inv = inverted(&bm, w);
        crate::container::put_var(&mut table, recon.len() as u64);
        table.extend_from_slice(&recon);
        table.push(inv as u8);
        code_page(&mut m, &mut e, &bm, w, inv);
        n += 1;
        p += used;
    }
    let mut payload = Vec::new();
    crate::container::put_var(&mut payload, n);
    payload.extend_from_slice(&table);
    payload.extend_from_slice(&e.finish());
    pg.out(data.len() as u64, payload.len() as u64);
    Some((vec![BILEVEL_REV, lvl], payload))
}

pub fn decompress(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    const BAD: &str = "damaged bilevel stream";
    if params.len() != 2 || !(2..=BILEVEL_REV).contains(&params[0]) {
        return Err("unknown bilevel parameters".into());
    }
    let mut r = crate::container::Rd::new(payload);
    let n = r.var()?;
    if n > payload.len() as u64 {
        return Err(BAD.into());
    }
    let mut pages = Vec::new();
    let mut stated = 0usize;
    for _ in 0..n {
        let k = r.var()? as usize;
        let recon = r.bytes(k)?;
        let inv = r.bytes(1)?[0];
        let (w, h, dl) = crate::precomp::jbig2::geometry(recon).ok_or(BAD)?;
        // (rev 4 on: every page within the bound the encoder keeps, and their segments within the output)
        stated = stated.saturating_add(dl);
        if inv > 1 || (params[0] >= 4 && (!crate::precomp::jbig2::plausible(w, h, dl) || stated > len)) {
            return Err(BAD.into());
        }
        pages.push((recon, inv == 1, w, h));
    }
    let mut d = Decoder::new(&payload[payload.len() - r.rest()..]);
    let mut m = Model::new(params[0]);
    let mut out = Vec::with_capacity(len.min(crate::container::cap(len as u64)));
    let pg = crate::progress::task(format!("pages {}", crate::progress::short(len as u64)), len as u64);
    for (recon, inv, w, h) in pages {
        pg.set(out.len() as u64);
        let bm = decode_page(&mut m, &mut d, w, h, inv).ok_or(BAD)?;
        out.extend_from_slice(&crate::precomp::jbig2::rebuild(&bm, recon).ok_or(BAD)?);
        if out.len() > len {
            return Err(BAD.into());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_round_trip() {
        // pages of several widths, one of them white-is-1, through one model
        let mut m = Model::new(BILEVEL_REV);
        let mut e = Encoder::new();
        let mut pages = Vec::new();
        for (k, w) in [1usize, 7, 8, 9, 100, 333].into_iter().enumerate() {
            let st = w.div_ceil(8);
            let h = 50;
            let mut bm = vec![0u8; st * h];
            let mut r = w as u64;
            for y in 0..h {
                for x in 0..w {
                    r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    let ink = (r >> 59) < 1 + 10 * (((x / 5) + (y / 9)) % 3 == 0) as u64;
                    if ink != (k == 4) {
                        bm[y * st + x / 8] |= 0x80 >> (x & 7);
                    }
                }
            }
            if k == 4 {
                let pad = (st * 8 - w) as u32;
                bm.chunks_mut(st).for_each(|r| r[st - 1] &= !((1u16 << pad) - 1) as u8);
            }
            let inv = inverted(&bm, w);
            assert_eq!(inv, k == 4);
            code_page(&mut m, &mut e, &bm, w, inv);
            pages.push((bm, w, h, inv));
        }
        let code = e.finish();
        let mut m = Model::new(BILEVEL_REV);
        let mut d = Decoder::new(&code);
        for (bm, w, h, inv) in pages {
            assert_eq!(decode_page(&mut m, &mut d, w, h, inv).unwrap(), bm, "w {w}");
        }
    }

    /// A damaged bilevel stream is an error, never a panic.
    #[test]
    fn damaged_streams() {
        // two small segments through the real path (segment bytes from the encoder)
        let mut data = Vec::new();
        for (w, h) in [(120usize, 40usize), (77, 30)] {
            let st = w.div_ceil(8);
            let mut bm = vec![0u8; st * h];
            for y in 0..h {
                for x in 0..w {
                    if (x / 5 + y / 7) % 3 == 0 && (x * 7 + y * 3) % 11 != 0 {
                        bm[y * st + x / 8] |= 0x80 >> (x & 7);
                    }
                }
            }
            data.extend_from_slice(&crate::precomp::jbig2::test_segment(w, h, &bm));
        }
        let (pr, pay) = compress_jbig2(&data, 2).expect("analyse");
        assert_eq!(decompress(&pr, &pay, data.len()).unwrap(), data);
        let mut r = 11u64;
        let mut next = || {
            r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            r >> 33
        };
        for it in 0..2000 {
            let mut p = pay.clone();
            for _ in 0..1 + it % 3 {
                let k = next() as usize % p.len();
                p[k] ^= next() as u8 | 1;
            }
            if it % 5 == 0 {
                p.truncate(next() as usize % p.len());
            }
            if let Ok(out) = decompress(&pr, &p, data.len()) {
                assert!(out.len() <= data.len());
            }
        }
    }

    /// Exp 316: the JBIG2 pages of a PDF (`JB2_FILE`, the first `JB2_PAGES`) coded in groups of `JB2_GROUP` pages,
    /// against their JBIG2 code; every group is decoded again and compared.
    #[test]
    #[ignore]
    fn bilevel_pdf_pages() {
        let Ok(f) = std::env::var("JB2_FILE") else { return };
        let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|s| s.parse().ok()).unwrap_or(d);
        let (lim, grp, thr) = (env("JB2_PAGES", usize::MAX), env("JB2_GROUP", 32), env("JB2_THREADS", 8));
        let skip = env("JB2_SKIP", 0);
        let d = std::fs::read(f).unwrap();
        let mut segs: Vec<&[u8]> = Vec::new();
        let mut i = 0;
        while i + 64 < d.len() && segs.len() < lim + skip {
            if crate::precomp::jbig2::maybe(&d[i..]) {
                if let Some(n) = crate::precomp::jbig2::region_len(&d[i..]) {
                    segs.push(&d[i..i + n]);
                    i += n;
                    continue;
                }
            }
            i += 1;
        }
        let segs = &segs[skip.min(segs.len())..];
        let groups: Vec<Vec<u8>> = segs.chunks(grp).map(|g| g.concat()).collect();
        COSTING.store(std::env::var("BL_COST").is_ok(), std::sync::atomic::Ordering::Relaxed);
        let t = std::time::Instant::now();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let res = std::sync::Mutex::new((0usize, 0usize, [0f64; 4], std::time::Duration::ZERO));
        std::thread::scope(|s| {
            for _ in 0..thr {
                s.spawn(|| loop {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if k >= groups.len() {
                        break;
                    }
                    let (pr, c) = compress_jbig2(&groups[k], 2).expect("analyse");
                    let t1 = std::time::Instant::now();
                    assert_eq!(decompress(&pr, &c, groups[k].len()).unwrap(), groups[k]);
                    let dt = t1.elapsed();
                    let mut r = res.lock().unwrap();
                    let v = COST.with(|c| c.replace([0.0; 4]));
                    for j in 0..4 {
                        r.2[j] += v[j];
                    }
                    r.0 += groups[k].len();
                    r.1 += c.len();
                    r.3 += dt;
                });
            }
        });
        let r = res.lock().unwrap();
        eprintln!("bytes: rest {:.0} zone {:.0}; px: rest {:.0} M zone {:.0} M", r.2[0] / 8.0, r.2[1] / 8.0, r.2[2] / 1e6, r.2[3] / 1e6);
        eprintln!("{} pages in groups of {grp}: jbig2 {} B -> bilevel {} B ({:.2} %), {:.2?} on {thr} threads (decode {:.2?} cpu)", segs.len(), r.0, r.1, 100.0 * r.1 as f64 / r.0 as f64, t.elapsed(), r.3);
    }
}
