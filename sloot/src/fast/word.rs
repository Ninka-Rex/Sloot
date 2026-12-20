//! The word model: the second engine of the fast engine's text ensemble (exp 183, `word_helper`). It predicts every
//! bit beside the main model, mostly from words: the codes of a word-dictionary stream (`precomp::wdict`, bytes
//! 0x80..0xFF) or the letters of plain text. Its probability is an input of the main model's final mixer, so every
//! detail here is part of the format.
//!
//! Layout: hashed contexts in 16-byte nibble buckets (check + 15 bit-history states), adaptive state maps, a direct
//! order-1 table, a match model, three mixers with selected weight sets, a small final mixer and two APMs.

use super::mixer::Sm;
use crate::cm::apm::Apm16;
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

/// The state maps (`Sm`) are the main model's. (Their update once clamped p to 0..2^22 here; no step can leave that
/// range, since every rate in `DT` is below 1.)
/// Fused AVX2 dot product for WordModel's 3x16 mixers (bit-identical to 3 calls of `Mixer::<16>::mix`).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn word_dot3_16_avx2(x: &[i32; NI], w1: *const i32, w2: *const i32, w3: *const i32) -> (i32, i32, i32) {
    use std::arch::x86_64::*;
    let xv0 = _mm256_loadu_si256(x.as_ptr() as *const __m256i);
    let xv1 = _mm256_loadu_si256(x.as_ptr().add(8) as *const __m256i);
    let d1 = _mm256_add_epi32(
        _mm256_srai_epi32::<8>(_mm256_mullo_epi32(xv0, _mm256_srai_epi32::<4>(_mm256_loadu_si256(w1 as *const __m256i)))),
        _mm256_srai_epi32::<8>(_mm256_mullo_epi32(xv1, _mm256_srai_epi32::<4>(_mm256_loadu_si256(w1.add(8) as *const __m256i)))),
    );
    let d2 = _mm256_add_epi32(
        _mm256_srai_epi32::<8>(_mm256_mullo_epi32(xv0, _mm256_srai_epi32::<4>(_mm256_loadu_si256(w2 as *const __m256i)))),
        _mm256_srai_epi32::<8>(_mm256_mullo_epi32(xv1, _mm256_srai_epi32::<4>(_mm256_loadu_si256(w2.add(8) as *const __m256i)))),
    );
    let d3 = _mm256_add_epi32(
        _mm256_srai_epi32::<8>(_mm256_mullo_epi32(xv0, _mm256_srai_epi32::<4>(_mm256_loadu_si256(w3 as *const __m256i)))),
        _mm256_srai_epi32::<8>(_mm256_mullo_epi32(xv1, _mm256_srai_epi32::<4>(_mm256_loadu_si256(w3.add(8) as *const __m256i)))),
    );
    let h12 = _mm256_hadd_epi32(d1, d2);
    let h30 = _mm256_hadd_epi32(d3, _mm256_setzero_si256());
    let h = _mm256_hadd_epi32(h12, h30);
    let s = _mm_add_epi32(_mm256_castsi256_si128(h), _mm256_extracti128_si256::<1>(h));
    let mut out = [0i32; 4];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, s);
    (out[0], out[1], out[2])
}

/// Fused AVX2 weight update for WordModel's 3x16 mixers (bit-identical to 3 calls of `Mixer::<16>::up`).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn word_upd3_16_avx2(x: &[i32; NI], w1: *mut i32, e1: i32, w2: *mut i32, e2: i32, w3: *mut i32, e3: i32) {
    use std::arch::x86_64::*;
    let xv0 = _mm256_loadu_si256(x.as_ptr() as *const __m256i);
    let xv1 = _mm256_loadu_si256(x.as_ptr().add(8) as *const __m256i);
    let rnd = _mm256_set1_epi32(1 << 13);
    let (ev1, ev2, ev3) = (_mm256_set1_epi32(e1), _mm256_set1_epi32(e2), _mm256_set1_epi32(e3));
    let (p1a, p1b) = (w1 as *mut __m256i, w1.add(8) as *mut __m256i);
    let (p2a, p2b) = (w2 as *mut __m256i, w2.add(8) as *mut __m256i);
    let (p3a, p3b) = (w3 as *mut __m256i, w3.add(8) as *mut __m256i);
    _mm256_storeu_si256(p1a, _mm256_add_epi32(_mm256_loadu_si256(p1a), _mm256_srai_epi32::<14>(_mm256_add_epi32(_mm256_mullo_epi32(xv0, ev1), rnd))));
    _mm256_storeu_si256(p1b, _mm256_add_epi32(_mm256_loadu_si256(p1b), _mm256_srai_epi32::<14>(_mm256_add_epi32(_mm256_mullo_epi32(xv1, ev1), rnd))));
    _mm256_storeu_si256(p2a, _mm256_add_epi32(_mm256_loadu_si256(p2a), _mm256_srai_epi32::<14>(_mm256_add_epi32(_mm256_mullo_epi32(xv0, ev2), rnd))));
    _mm256_storeu_si256(p2b, _mm256_add_epi32(_mm256_loadu_si256(p2b), _mm256_srai_epi32::<14>(_mm256_add_epi32(_mm256_mullo_epi32(xv1, ev2), rnd))));
    _mm256_storeu_si256(p3a, _mm256_add_epi32(_mm256_loadu_si256(p3a), _mm256_srai_epi32::<14>(_mm256_add_epi32(_mm256_mullo_epi32(xv0, ev3), rnd))));
    _mm256_storeu_si256(p3b, _mm256_add_epi32(_mm256_loadu_si256(p3b), _mm256_srai_epi32::<14>(_mm256_add_epi32(_mm256_mullo_epi32(xv1, ev3), rnd))));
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

#[derive(Clone)]
pub(super) struct WordModel {
    t: Vec<[u8; 16]>,
    tmask: usize,
    cow: Option<Box<super::Cow>>,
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
    msel: usize,
    mm: Sm,
    x: [i32; NI],
    m1: Mixer<NI>,
    m2: Mixer<NI>,
    m3: Mixer<NI>,
    sx: [i32; 4],
    fm: Mixer<4>,
    a1: Apm16,
    a2: Apm16,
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
            msel: 0,
            mm: Sm::flat(64 * 2, 1023),
            x: [0; NI],
            m1: Mixer::new(4 * 4 * 256, LR, w0),
            m2: Mixer::new(256 * 256, LR, w0),
            m3: Mixer::new(16 * 256, LR, w0),
            sx: [0; 4],
            fm: Mixer::new(256, 2, (1 << 16) / 3),
            a1: Apm16::new(256 + 64 * 256, 7),
            a2: Apm16::new(1 << 16, 7),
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
        self.cow = Some(super::Cow::freeze(&mut self.t, pb));
        self.find_slots();
    }

    /// Exp 184 / 198: sort this model's overlay changes by the trunk region they go to.
    pub(super) fn cow_collect(&mut self, parts: usize) {
        if let Some(c) = &self.cow {
            c.collect(&self.t, &mut self.mq, parts);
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
            c.clear(&self.slot);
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
        let tmask = self.tmask;
        debug_assert!(tmask < self.t.len() && tmask >= 3);
        let t = &mut self.t;
        for (i, &h) in hs.iter().enumerate() {
            let chk = (h >> 56) as u8 | 1;
            let base = (h as usize) & tmask;
            let j1 = base ^ 1;
            let j2 = base ^ 2;
            // SAFETY: tmask is (1 << tb) - 1 < t.len() and >= 3, so base, base^1, base^2 are all <= tmask
            unsafe {
                if t.get_unchecked(base)[0] == chk {
                    *self.slot.get_unchecked_mut(i) = base;
                    continue;
                }
                if t.get_unchecked(j1)[0] == chk {
                    *self.slot.get_unchecked_mut(i) = j1;
                    continue;
                }
                if t.get_unchecked(j2)[0] == chk {
                    *self.slot.get_unchecked_mut(i) = j2;
                    continue;
                }
                let p0 = priority(t.get_unchecked(base)[1]);
                let p1 = priority(t.get_unchecked(j1)[1]);
                let p2 = priority(t.get_unchecked(j2)[1]);
                let (mut best, mut bp) = (base, p0);
                if p1 < bp {
                    bp = p1;
                    best = j1;
                }
                if p2 < bp {
                    best = j2;
                }
                let dst = t.get_unchecked_mut(best);
                *dst = [0u8; 16];
                dst[0] = chk;
                *self.slot.get_unchecked_mut(i) = best;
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
        self.p_k::<false>()
    }

    #[inline(always)]
    pub(super) fn p_k<const V: bool>(&mut self) -> u32 {
        let ni = self.node();
        let c1 = (self.c4 & 0xFF) as usize;
        let c0 = self.c0 as usize;
        let sel2 = ((self.brk as usize) << 4 | (self.bpos as usize) << 1 | self.in_code as usize) << 8 | c1;
        let c2 = (self.c4 >> 8 & 0xFF) as usize;
        let sel3 = (c2 >> 4) * 256 + c0;
        // Prefetch L3-resident m2/m3 weight rows and a2 row before NC state lookups and mixer dot products
        crate::cm::prefetch(self.m2.w.as_ptr().wrapping_add(sel2 * NI) as *const u8);
        crate::cm::prefetch(self.m3.w.as_ptr().wrapping_add(sel3 * NI) as *const u8);
        self.a2.prefetch(c1 << 8 | c0);
        let mut ml = 0usize;
        let mut a1c = c0;
        let mut m_hit = false;
        let mut m_x0 = 0i32;
        let mut m_x1 = 0i32;
        if self.mlen > 0 {
            let pb = (self.mexp | 0x100) >> (7 - self.bpos);
            if pb >> 1 == self.c0 {
                let e = (pb & 1) as usize;
                let lq = self.mlen.min(31);
                let msel = lq * 2 + e;
                self.msel = msel;
                m_hit = true;
                m_x0 = stretch(self.mm.p(msel));
                m_x1 = if e == 1 { (lq as i32) << 6 } else { -((lq as i32) << 6) };
                ml = if lq < 12 { 1 } else if lq < 24 { 2 } else { 3 };
                a1c = 256 + (msel << 8 | c0);
            } else {
                self.mlen = 0;
            }
        }
        let st = (self.in_code as usize) << 1 | self.in_raw as usize;
        let sel1 = (ml * 4 + st) * 256 + c0;
        crate::cm::prefetch(self.m1.w.as_ptr().wrapping_add(sel1 * NI) as *const u8);
        self.a1.prefetch(a1c);
        for i in 0..NC {
            // SAFETY: slot[i] <= tmask < t.len(), ni in 1..=15; sm[i*256+0] stays 1<<31 (stretch(2048)==0)
            let s = unsafe { *self.t.get_unchecked(*self.slot.get_unchecked(i)).get_unchecked(ni) };
            self.x[i] = stretch(self.sm.p(i * 256 + s as usize));
        }
        self.x[I_O1] = stretch(self.o1.p(c1 << 8 | c0));
        self.x[I_MATCH] = if m_hit { m_x0 } else { 0 };
        self.x[I_MATCH + 1] = if m_hit { m_x1 } else { 0 };
        self.x[I_BIAS] = 256;
        let (s1, s2, s3) = {
            #[cfg(target_arch = "x86_64")]
            if V {
                self.m1.sel = sel1 * NI;
                self.m2.sel = sel2 * NI;
                self.m3.sel = sel3 * NI;
                let (d1, d2, d3) = unsafe {
                    word_dot3_16_avx2(&self.x, self.m1.w.as_ptr().add(self.m1.sel), self.m2.w.as_ptr().add(self.m2.sel), self.m3.w.as_ptr().add(self.m3.sel))
                };
                let (s1, s2, s3) = ((d1 >> 4).clamp(-2047, 2047), (d2 >> 4).clamp(-2047, 2047), (d3 >> 4).clamp(-2047, 2047));
                self.m1.pr = squash16(s1) >> 4;
                self.m2.pr = squash16(s2) >> 4;
                self.m3.pr = squash16(s3) >> 4;
                (s1, s2, s3)
            } else {
                (self.m1.mix(&self.x, sel1), self.m2.mix(&self.x, sel2), self.m3.mix(&self.x, sel3))
            }
            #[cfg(not(target_arch = "x86_64"))]
            (self.m1.mix(&self.x, sel1), self.m2.mix(&self.x, sel2), self.m3.mix(&self.x, sel3))
        };
        self.sx = [s1, s2, s3, 256];
        let p16 = squash16(self.fm.mix(&self.sx, c0));
        let st16 = stretch(p16 >> 4).clamp(-2047, 2047) + 2048;
        let (lo, w) = ((st16 >> 7) as usize, st16 & 127);
        let pa = self.a1.p_lw(lo, w, a1c);
        let pb = self.a2.p_lw(lo, w, c1 << 8 | c0);
        let p = (p16 + pa + 2 * pb) >> 2;
        p.clamp(32, 65535 - 32) as u32
    }

    #[inline(always)]
    pub(super) fn update_k<const V: bool>(&mut self, y: u32) {
        let ni = self.node();
        for i in 0..NC {
            let cell = unsafe { self.t.get_unchecked_mut(*self.slot.get_unchecked(i)).get_unchecked_mut(ni) };
            let s = *cell;
            if s != 0 {
                self.sm.up(i * 256 + s as usize, y);
            }
            *cell = next(s, y);
        }
        let c1 = (self.c4 & 0xFF) as usize;
        self.o1.up(c1 << 8 | self.c0 as usize, y);
        if self.mlen > 0 {
            self.mm.up(self.msel, y);
        }
        #[cfg(target_arch = "x86_64")]
        if V {
            let yi = (y as i32) << 12;
            let e1 = (yi - self.m1.pr) * self.m1.lr;
            let e2 = (yi - self.m2.pr) * self.m2.lr;
            let e3 = (yi - self.m3.pr) * self.m3.lr;
            unsafe {
                word_upd3_16_avx2(&self.x, self.m1.w.as_mut_ptr().add(self.m1.sel), e1, self.m2.w.as_mut_ptr().add(self.m2.sel), e2, self.m3.w.as_mut_ptr().add(self.m3.sel), e3);
            }
        } else {
            self.m1.up(&self.x, y);
            self.m2.up(&self.x, y);
            self.m3.up(&self.x, y);
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            self.m1.up(&self.x, y);
            self.m2.up(&self.x, y);
            self.m3.up(&self.x, y);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// `WordModel::p` reads state 0 (a context never seen) through the map instead of giving it 0 by a branch. That
    /// is the same input only while state 0's cells keep their first value (`update` skips them) and it stretches to 0.
    #[test]
    fn state_zero_reads_as_zero() {
        let sm = Sm::states(NC, 1023);
        for i in 0..NC {
            assert_eq!(stretch(sm.p(i * 256)), 0);
        }
    }
}
