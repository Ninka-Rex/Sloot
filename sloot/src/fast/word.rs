//! The word model: the second engine of the fast engine's text ensemble (exp 183, `word_helper`). It predicts every
//! bit beside the main model, mostly from words: the codes of a word-dictionary stream (`precomp::wdict`, bytes
//! 0x80..0xFF) or the letters of plain text. Its probability is an input of the main model's final mixer, so every
//! detail here is part of the format.
//!
//! Layout: hashed contexts in 16-byte nibble buckets (check + 15 bit-history states), adaptive state maps, a direct
//! order-1 table, a match model, three mixers with selected weight sets, a small final mixer and two APMs.

use crate::cm::logistic::{squash16, stretch};
use crate::cm::state::{next, priority};

/// Hashed contexts.
const NC: usize = 10;
/// Mixer inputs: the contexts, order 1, the match model (2), bias; padded to a multiple of 8.
const NI: usize = 16;
const I_O1: usize = NC;
const I_MATCH: usize = NC + 1;
const I_BIAS: usize = NC + 3;
const MINLEN: usize = 7;
const LR: i32 = 24;

static DT: [u32; 1024] = {
    let mut t = [0u32; 1024];
    let mut i = 0;
    while i < 1024 {
        t[i] = (1 << 17) / (2 * i as u32 + 3);
        i += 1;
    }
    t
};

/// Adaptive probability per index; entry = 22-bit p << 10 | count.
#[derive(Clone)]
struct Sm {
    t: Vec<u32>,
    limit: u32,
}

impl Sm {
    fn states(sets: usize, limit: u32) -> Sm {
        let row: Vec<u32> = (0..256)
            .map(|s| {
                let (n0, n1) = (crate::cm::state::STATES.n0[s] as u64, crate::cm::state::STATES.n1[s] as u64);
                ((((n1 * 2 + 1) << 22) / (2 * (n0 + n1) + 2)) as u32) << 10
            })
            .collect();
        Sm { t: row.repeat(sets), limit }
    }
    fn flat(n: usize, limit: u32) -> Sm {
        Sm { t: vec![1u32 << 31; n], limit }
    }
    #[inline(always)]
    fn p(&self, i: usize) -> i32 {
        (self.t[i] >> 20) as i32
    }
    #[inline(always)]
    fn up(&mut self, i: usize, y: u32) {
        let e = self.t[i];
        let n = e & 1023;
        let p = (e >> 10) as i64;
        let np = p + ((((y as i64) << 22) - p) * DT[n as usize] as i64 >> 16);
        self.t[i] = ((np.clamp(0, (1 << 22) - 1) as u32) << 10) | (n + (n < self.limit) as u32);
    }
}

#[derive(Clone)]
struct Apm {
    t: Vec<u16>,
    idx: usize,
}

impl Apm {
    const RATE: i32 = 7;

    fn new(n: usize) -> Apm {
        let row: Vec<u16> = (0..33).map(|j| squash16((j as i32 - 16) * 128).clamp(16, 65520) as u16).collect();
        Apm { t: row.repeat(n), idx: 0 }
    }
    #[inline(always)]
    fn p(&mut self, pr16: i32, cx: usize) -> i32 {
        let s = stretch(pr16 >> 4) + 2048;
        let lo = (s >> 7) as usize;
        let w = s & 127;
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        (self.t[base] as i32 * (128 - w) + self.t[base + 1] as i32 * w) >> 7
    }
    #[inline(always)]
    fn up(&mut self, y: u32) {
        let g = ((y as i32) << 16) + ((y as i32) << Self::RATE) - 2 * y as i32;
        let v = self.t[self.idx] as i32;
        self.t[self.idx] = (v + ((g - v) >> Self::RATE)).clamp(16, 65520) as u16;
    }
}

/// A mixer over `N` inputs with selected weight sets.
#[derive(Clone)]
struct Mixer<const N: usize> {
    w: Vec<i32>,
    sel: usize,
    pr: i32,
    lr: i32,
}

impl<const N: usize> Mixer<N> {
    fn new(sets: usize, lr: i32, w0: i32) -> Self {
        Mixer { w: vec![w0; sets * N], sel: 0, pr: 2048, lr }
    }
    #[inline(always)]
    fn mix(&mut self, x: &[i32; N], sel: usize) -> i32 {
        self.sel = sel * N;
        let w = &self.w[self.sel..self.sel + N];
        let mut dot = 0i32;
        for i in 0..N {
            dot = dot.wrapping_add(x[i].wrapping_mul(w[i] >> 4) >> 8);
        }
        let s = (dot >> 4).clamp(-2047, 2047);
        self.pr = squash16(s) >> 4;
        s
    }
    #[inline(always)]
    fn up(&mut self, x: &[i32; N], y: u32) {
        let err = (((y as i32) << 12) - self.pr) * self.lr;
        let w = &mut self.w[self.sel..self.sel + N];
        for i in 0..N {
            w[i] = w[i].wrapping_add(x[i].wrapping_mul(err).wrapping_add(1 << 13) >> 14);
        }
    }
}

#[inline(always)]
fn hash(a: u64, b: u64) -> u64 {
    let h = (a ^ 0x2545_F491_4F6C_DD1D).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ b.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^ (h >> 29)
}

/// Exp 184: copy-on-write fork (see `super::fork`): a frozen shared trunk table and a direct-mapped private overlay.
#[derive(Clone)]
struct Cow {
    sh: std::sync::Arc<Vec<[u8; 16]>>,
    pmask: usize,
    dirty: Vec<u64>, // overlay buckets touched since the last merge (merge rounds)
}

#[derive(Clone)]
pub(super) struct WordModel {
    t: Vec<[u8; 16]>,
    tmask: usize,
    cow: Option<Box<Cow>>,
    mq: super::MergeQ, // exp 198: this overlay's changes of the merge round, by trunk region
    slot: [usize; NC],
    cx: [u64; NC],
    sm: Sm,
    o1: Sm,
    mt: Vec<u32>,
    mmask: usize,
    mptr: usize,
    mlen: usize,
    mexp: u32,
    mm: Sm,
    x: [i32; NI],
    m1: Mixer<NI>,
    m2: Mixer<NI>,
    m3: Mixer<NI>,
    sx: [i32; 4],
    fm: Mixer<4>,
    a1: Apm,
    a2: Apm,
    buf: Vec<u8>,
    c0: u32,
    c4: u64,
    bpos: u32,
    // words
    cw: u64, // current token (code bytes or raw letters) so far, 0 at a boundary
    in_code: bool,
    in_raw: bool,
    tail: u64, // bytes since the last word ended
    w1: u64,
    w2: u64,
    w3: u64,
    k: u64, // last three word classes (lead bytes / raw marker), one per byte
    lead: u8,
    // markup
    lb: u32,  // first byte of the current line
    brk: u32, // inside [[ ]], {{ }}, after a '|' on this line, heading line (bits)
    ind1: Vec<u16>,
    ind2: Vec<u16>,
}

impl WordModel {
    pub(super) fn new(tbits: u32, len: usize) -> WordModel {
        let mb = (tbits.saturating_sub(1)).clamp(16, 24);
        let w0 = (1 << 16) / 16;
        let mut m = WordModel {
            t: vec![[0u8; 16]; 1 << tbits],
            tmask: (1 << tbits) - 1,
            cow: None,
            mq: Default::default(),
            slot: [0; NC],
            cx: [0; NC],
            sm: Sm::states(NC, 1023),
            o1: Sm::flat(1 << 16, 255),
            mt: vec![0; 1 << mb],
            mmask: (1 << mb) - 1,
            mptr: 0,
            mlen: 0,
            mexp: 0,
            mm: Sm::flat(64 * 2, 1023),
            x: [0; NI],
            m1: Mixer::new(4 * 4 * 256, LR, w0),
            m2: Mixer::new(256 * 256, LR, w0),
            m3: Mixer::new(16 * 256, LR, w0),
            sx: [0; 4],
            fm: Mixer::new(256, 2, (1 << 16) / 3),
            a1: Apm::new(256 + 64 * 256),
            a2: Apm::new(1 << 16),
            buf: Vec::with_capacity(len + 8),
            c0: 1,
            c4: 0,
            bpos: 0,
            cw: 0,
            in_code: false,
            in_raw: false,
            tail: 0,
            w1: 0,
            w2: 0,
            w3: 0,
            k: 0,
            lead: 0,
            lb: 0,
            brk: 0,
            ind1: vec![0; 256],
            ind2: vec![0; 1 << 16],
        };
        m.contexts();
        m.find_slots();
        m
    }

    #[inline(always)]
    fn end_word(&mut self) {
        let class = if self.in_raw { 0x7F } else { self.lead as u64 };
        self.w3 = self.w2;
        self.w2 = self.w1;
        self.w1 = self.cw;
        self.k = (self.k << 8 | class) & 0xFF_FFFF;
        self.cw = 0;
        self.tail = 0;
    }

    /// History after byte c.
    #[inline(always)]
    fn byte_done(&mut self, c: u8) {
        let cu = c as u64;
        if (0x80..0xC0).contains(&c) {
            if self.in_code || self.in_raw {
                self.end_word();
            }
            self.in_code = true;
            self.in_raw = false;
            self.cw = hash(0x51, cu);
            self.lead = c;
        } else if c >= 0xC0 && self.in_code {
            self.cw = hash(self.cw, cu);
        } else if c.is_ascii_alphabetic() {
            if self.in_code {
                self.end_word();
                self.in_code = false;
            }
            self.in_raw = true;
            self.cw = hash(self.cw ^ 0x77, (c | 0x20) as u64);
        } else {
            if self.in_code || self.in_raw {
                self.end_word();
                self.in_code = false;
                self.in_raw = false;
            }
            self.tail = hash(self.tail, cu);
        }
        let c1 = self.c4 & 0xFF;
        match c {
            b'\n' => {
                self.lb = 0x100;
                self.brk &= !(8 | 4);
            }
            b'[' if c1 == b'[' as u64 => self.brk |= 1,
            b']' if c1 == b']' as u64 => self.brk &= !1,
            b'{' if c1 == b'{' as u64 => self.brk |= 2,
            b'}' if c1 == b'}' as u64 => self.brk &= !2,
            b'|' => self.brk |= 4,
            _ => {}
        }
        if self.lb == 0x100 && c != b'\n' {
            self.lb = c as u32;
            if c == b'=' {
                self.brk |= 8;
            }
        }
        // indirect: the bytes that followed c1 / c2c1 last time
        let i1 = c1 as usize;
        self.ind1[i1] = self.ind1[i1] << 8 | c as u16;
        let i2 = (self.c4 & 0xFFFF) as usize;
        self.ind2[i2] = self.ind2[i2] << 8 | c as u16;
        self.c4 = self.c4 << 8 | cu;
        self.buf.push(c);
        // match model
        let n = self.buf.len();
        if self.mlen > 0 && self.mexp == c as u32 {
            self.mlen += 1;
            self.mptr += 1;
        } else {
            self.mlen = 0;
        }
        if n >= MINLEN {
            let h = (hash(self.c4 & 0x00FF_FFFF_FFFF_FFFF, 0x3a) as usize) & self.mmask;
            if self.mlen == 0 {
                let p = self.mt[h] as usize;
                if p > 0 && p < n {
                    let mut l = 0;
                    while l < 32 && l < p && self.buf[p - 1 - l] == self.buf[n - 1 - l] {
                        l += 1;
                    }
                    if l >= MINLEN {
                        self.mlen = l;
                        self.mptr = p;
                    }
                }
            }
            self.mt[h] = n as u32;
        }
        self.mexp = if self.mlen > 0 && self.mptr < n {
            self.buf[self.mptr] as u32
        } else {
            self.mlen = 0;
            0
        };
    }

    /// The contexts of the next byte: orders 4 and 6, the current word with the one or two before it, word classes,
    /// markup state, order 0, a sparse context and the indirect bytes.
    #[inline(always)]
    fn contexts(&mut self) {
        let c4 = self.c4;
        let cw = self.cw;
        let tl = self.tail.rotate_left(13);
        let c1 = c4 & 0xFF;
        self.cx = [
            hash(4, c4 & 0xFFFF_FFFF_FFFF),
            hash(5, cw ^ tl),
            hash(hash(6, self.w1), cw ^ tl),
            hash(hash(7, self.w1 ^ self.w2.rotate_left(23)), cw ^ tl),
            hash(hash(8, self.k), cw ^ (self.tail & 0xFFFF)),
            hash(hash(9, self.w2), cw ^ tl),
            hash(10, (self.brk as u64) << 40 | (self.lb as u64) << 24 | (c4 & 0xFFFF)),
            0x0F0F,
            hash(13, c4 & 0xFFFF_FF00),
            hash(14, c1 | (self.ind1[c1 as usize] as u64) << 8 | (self.ind2[(c4 & 0xFFFF) as usize] as u64) << 24),
        ];
    }

    /// Exp 184: freeze the bucket table as a shared trunk; this model and its clones write into 2^pb private buckets.
    pub(super) fn freeze(&mut self, pb: u8) {
        let t = std::mem::take(&mut self.t);
        self.cow = Some(Box::new(Cow { sh: std::sync::Arc::new(t), pmask: (1 << pb) - 1, dirty: vec![0; ((1usize << pb) / 64).max(1)] }));
        self.t = vec![[0u8; 16]; 1 << pb];
        self.find_slots();
    }

    /// Exp 184 / 198: sort this model's overlay changes by the trunk region they go to.
    pub(super) fn cow_collect(&mut self, parts: usize) {
        if let Some(c) = &self.cow {
            self.mq.reset(parts);
            let len = c.sh.len() as u64;
            for (w, &bits) in c.dirty.iter().enumerate() {
                let mut b = bits;
                while b != 0 {
                    let o = w * 64 + b.trailing_zeros() as usize;
                    b &= b - 1;
                    let key = super::cow_key(&self.t, o);
                    if key != u32::MAX {
                        self.mq.lists[(key as u64 * parts as u64 / len) as usize].push((key, o as u32));
                    }
                }
            }
        }
    }

    /// Write region `part` of the collected changes into the shared trunk. Only while no model reads the trunk.
    ///
    /// # Safety
    /// All members are parked (this model collected) and only the caller writes region `part`.
    pub(super) unsafe fn cow_apply(&self, part: usize) {
        if let Some(c) = &self.cow {
            // SAFETY: the caller's contract
            unsafe { self.mq.apply(part, c.sh.as_ptr() as *mut [u8; 16], &self.t) };
        }
    }

    /// After a merge: nothing is dirty but the buckets this model holds right now (updated in the next round).
    pub(super) fn cow_clear(&mut self) {
        if let Some(c) = &mut self.cow {
            c.dirty.iter_mut().for_each(|w| *w = 0);
            for &o in &self.slot {
                c.dirty[o >> 6] |= 1 << (o & 63);
            }
        }
    }

    fn cow_slots(&mut self) {
        let mut hs = [0u64; NC];
        let c = self.cow.as_mut().unwrap();
        for i in 0..NC {
            hs[i] = hash(self.cx[i], self.c0 as u64);
            let j = (hs[i] as usize) & self.tmask & !3;
            let o = super::cow_set(j, c.pmask);
            crate::cm::prefetch(c.sh.as_ptr().wrapping_add(j) as *const u8);
            crate::cm::prefetch(self.t.as_ptr().wrapping_add(o) as *const u8);
        }
        for i in 0..NC {
            self.slot[i] = super::cow_find(&c.sh, &mut self.t, &mut c.dirty, c.pmask, self.tmask, hs[i]);
        }
    }

    #[inline(always)]
    fn find_slots(&mut self) {
        if self.cow.is_some() {
            return self.cow_slots();
        }
        let mut hs = [0u64; NC];
        for i in 0..NC {
            hs[i] = hash(self.cx[i], self.c0 as u64);
            crate::cm::prefetch(self.t.as_ptr().wrapping_add((hs[i] as usize) & self.tmask & !3) as *const u8);
        }
        for (i, &h) in hs.iter().enumerate() {
            let chk = (h >> 56) as u8 | 1;
            let base = (h as usize) & self.tmask;
            let mut best = base;
            let mut bp = u32::MAX;
            let mut hit = false;
            for k in 0..3 {
                let j = (base ^ k) & self.tmask;
                let s = &self.t[j];
                if s[0] == chk {
                    self.slot[i] = j;
                    hit = true;
                    break;
                }
                let pr = priority(s[1]);
                if pr < bp {
                    bp = pr;
                    best = j;
                }
            }
            if !hit {
                self.t[best] = [0u8; 16];
                self.t[best][0] = chk;
                self.slot[i] = best;
            }
        }
    }

    #[inline(always)]
    fn node(&self) -> usize {
        // node inside the nibble tree: 1, 2-3, 4-7, 8-15
        let b = self.bpos & 3;
        ((1u32 << b) | (self.c0 & ((1 << b) - 1))) as usize
    }

    #[inline(always)]
    pub(super) fn p(&mut self) -> u32 {
        let ni = self.node();
        for i in 0..NC {
            let s = self.t[self.slot[i]][ni];
            self.x[i] = if s == 0 { 0 } else { stretch(self.sm.p(i * 256 + s as usize)) };
        }
        let c1 = (self.c4 & 0xFF) as usize;
        let c0 = self.c0 as usize;
        self.x[I_O1] = stretch(self.o1.p(c1 << 8 | c0));
        let mut ml = 0usize;
        let mut a1c = c0;
        self.x[I_MATCH] = 0;
        self.x[I_MATCH + 1] = 0;
        if self.mlen > 0 {
            let pb = (self.mexp | 0x100) >> (7 - self.bpos);
            if pb >> 1 == self.c0 {
                let e = (pb & 1) as usize;
                let lq = self.mlen.min(31);
                self.x[I_MATCH] = stretch(self.mm.p(lq * 2 + e));
                self.x[I_MATCH + 1] = if e == 1 { (lq as i32) << 6 } else { -((lq as i32) << 6) };
                ml = if lq < 12 { 1 } else if lq < 24 { 2 } else { 3 };
                a1c = 256 + ((lq * 2 + e) << 8 | c0);
            } else {
                self.mlen = 0;
            }
        }
        self.x[I_BIAS] = 256;
        let st = (self.in_code as usize) << 1 | self.in_raw as usize;
        let s1 = self.m1.mix(&self.x, (ml * 4 + st) * 256 + c0);
        let s2 = self.m2.mix(&self.x, ((self.brk as usize) << 4 | (self.bpos as usize) << 1 | self.in_code as usize) << 8 | c1);
        let c2 = (self.c4 >> 8 & 0xFF) as usize;
        let s3 = self.m3.mix(&self.x, (c2 >> 4) * 256 + c0);
        self.sx = [s1, s2, s3, 256];
        let p16 = squash16(self.fm.mix(&self.sx, c0));
        let pa = self.a1.p(p16, a1c);
        let pb = self.a2.p(p16, c1 << 8 | c0);
        let p = (p16 + pa + 2 * pb) >> 2;
        p.clamp(32, 65535 - 32) as u32
    }

    #[inline(always)]
    pub(super) fn update(&mut self, y: u32) {
        let ni = self.node();
        for i in 0..NC {
            let b = &mut self.t[self.slot[i]];
            let s = b[ni];
            if s != 0 {
                self.sm.up(i * 256 + s as usize, y);
            }
            b[ni] = next(s, y);
        }
        let c1 = (self.c4 & 0xFF) as usize;
        self.o1.up(c1 << 8 | self.c0 as usize, y);
        if self.mlen > 0 {
            let pb = (self.mexp | 0x100) >> (7 - self.bpos);
            let e = (pb & 1) as usize;
            self.mm.up(self.mlen.min(31) * 2 + e, y);
        }
        self.m1.up(&self.x, y);
        self.m2.up(&self.x, y);
        self.m3.up(&self.x, y);
        self.fm.up(&self.sx, y);
        self.a1.up(y);
        self.a2.up(y);
        self.c0 = self.c0 << 1 | y;
        self.bpos += 1;
        if self.bpos == 8 {
            let c = self.c0 as u8;
            self.c0 = 1;
            self.bpos = 0;
            self.byte_done(c);
            self.contexts();
            self.find_slots();
        } else if self.bpos == 4 {
            self.find_slots();
        }
    }
}
