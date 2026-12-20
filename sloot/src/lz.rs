//! LZ engine (method 5): the speed class of RAR / 7z. LZ77 with a hash-chain match finder and three remembered
//! distances; every decision is coded with adaptive binary models and a range coder. Literals are predicted by
//! three small models mixed in the logistic domain (order 1, hashed order 2, and the byte the last match distance
//! points at), which is where it gains over a plain LZ + bit-tree literal coder.
//!
//! Stream: params `[LZ_REV, o2 bits]`, payload = range coder bytes. The length comes from the container.
//! Any change to a model, a rate or the token layout changes the format: bump `LZ_REV`.
//!
//! 64 KB chunks that look random (order-0 entropy above `lzraw` millibits a byte) are stored as they are: payload =
//! var(bitmap bytes), one bit per chunk, the raw chunks, then the range coder bytes; matches never run into a raw
//! chunk. A piece's first literals take their order-1 / order-2 context from the piece only, so the pieces of a
//! long-range stream (`Far`) decode side by side: a piece that copies from an earlier one waits until that one has
//! got there.

use crate::cm::logistic::{squash, stretch};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const LZ_REV: u8 = 2;
/// Raw-chunk size (format).
const CH: usize = 64 << 10;
const MIN_LEN: usize = 2;
const MAX_LEN: usize = MIN_LEN + 8 + 8 + 256 - 1;
const RATE: u32 = 5; // token models
const LRATE: u32 = 4; // literal models

// ---------------------------------------------------------------------------------------------------------------
// range coder (carry propagation as in LZMA; probabilities are 16-bit P(bit = 1))

trait Rc {
    /// Code `b` with the adaptive probability `p` (the decoder ignores `b`); returns the bit.
    fn bit(&mut self, p: &mut u16, b: u32, rate: u32) -> u32;
    /// Code `b` with a given 12-bit probability of a one.
    fn bitp(&mut self, p12: u32, b: u32) -> u32;
    /// `n` equiprobable bits.
    fn direct(&mut self, v: u32, n: u32) -> u32;
}

#[inline(always)]
fn adapt(p: &mut u16, b: u32, rate: u32) {
    let q = *p as u32;
    *p = if b != 0 { q + ((65536 - q) >> rate) } else { q - (q >> rate) } as u16;
}

struct Enc {
    low: u64,
    range: u32,
    cache: u8,
    pending: u64,
    out: Vec<u8>,
}

impl Enc {
    fn new(cap: usize) -> Enc {
        Enc { low: 0, range: u32::MAX, cache: 0, pending: 1, out: Vec::with_capacity(cap) }
    }
    #[inline(always)]
    fn shift(&mut self) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            let carry = (self.low >> 32) as u8;
            let mut c = self.cache;
            loop {
                self.out.push(c.wrapping_add(carry));
                c = 0xFF;
                self.pending -= 1;
                if self.pending == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.pending += 1;
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }
    #[inline(always)]
    fn put(&mut self, bound: u32, b: u32) {
        if b != 0 {
            self.range = bound;
        } else {
            self.low += bound as u64;
            self.range -= bound;
        }
        while self.range < 1 << 24 {
            self.shift();
            self.range <<= 8;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift();
        }
        self.out
    }
}

impl Rc for Enc {
    #[inline(always)]
    fn bit(&mut self, p: &mut u16, b: u32, rate: u32) -> u32 {
        let bound = (self.range >> 16) * *p as u32;
        self.put(bound, b);
        adapt(p, b, rate);
        b
    }
    #[inline(always)]
    fn bitp(&mut self, p12: u32, b: u32) -> u32 {
        let bound = (self.range >> 12) * p12;
        self.put(bound, b);
        b
    }
    #[inline(always)]
    fn direct(&mut self, v: u32, n: u32) -> u32 {
        for i in (0..n).rev() {
            let bound = self.range >> 1;
            self.put(bound, (v >> i) & 1);
        }
        v
    }
}

struct Dec<'a> {
    code: u32,
    range: u32,
    src: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn new(src: &'a [u8]) -> Dec<'a> {
        let mut d = Dec { code: 0, range: u32::MAX, src, pos: 1 };
        for _ in 0..4 {
            d.code = d.code << 8 | d.next();
        }
        d
    }
    /// Read well past the data (an honest stream never does): damaged.
    fn overrun(&self) -> bool {
        self.pos > self.src.len() + 16
    }
    #[inline(always)]
    fn next(&mut self) -> u32 {
        let b = self.src.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b as u32
    }
    #[inline(always)]
    fn get(&mut self, bound: u32) -> u32 {
        let b = if self.code < bound {
            self.range = bound;
            1
        } else {
            self.code -= bound;
            self.range -= bound;
            0
        };
        while self.range < 1 << 24 {
            self.code = self.code << 8 | self.next();
            self.range <<= 8;
        }
        b
    }
}

impl Rc for Dec<'_> {
    #[inline(always)]
    fn bit(&mut self, p: &mut u16, _: u32, rate: u32) -> u32 {
        let b = self.get((self.range >> 16) * *p as u32);
        adapt(p, b, rate);
        b
    }
    #[inline(always)]
    fn bitp(&mut self, p12: u32, _: u32) -> u32 {
        self.get((self.range >> 12) * p12)
    }
    #[inline(always)]
    fn direct(&mut self, _: u32, n: u32) -> u32 {
        let mut v = 0;
        for _ in 0..n {
            v = v << 1 | self.get(self.range >> 1);
        }
        v
    }
}

// ---------------------------------------------------------------------------------------------------------------
// token models (shared by encoder and decoder: one code path, the coder supplies or returns each bit)

const HALF: u16 = 1 << 15;

fn tree<R: Rc>(rc: &mut R, p: &mut [u16], bits: u32, v: u32) -> u32 {
    let mut m = 1usize;
    for i in (0..bits).rev() {
        m = m << 1 | rc.bit(&mut p[m], (v >> i) & 1, RATE) as usize;
    }
    m as u32 - (1 << bits)
}

fn tree_rev<R: Rc>(rc: &mut R, p: &mut [u16], bits: u32, v: u32) -> u32 {
    let (mut m, mut out) = (1usize, 0);
    for i in 0..bits {
        let b = rc.bit(&mut p[m], (v >> i) & 1, RATE);
        m = m << 1 | b as usize;
        out |= b << i;
    }
    out
}

struct LenModel {
    choice: [u16; 2],
    low: [[u16; 8]; 4],
    mid: [[u16; 8]; 4],
    high: [u16; 256],
}

impl LenModel {
    fn new() -> LenModel {
        LenModel { choice: [HALF; 2], low: [[HALF; 8]; 4], mid: [[HALF; 8]; 4], high: [HALF; 256] }
    }
    /// `v` = length - MIN_LEN.
    fn code<R: Rc>(&mut self, rc: &mut R, ps: usize, v: u32) -> u32 {
        if rc.bit(&mut self.choice[0], (v >= 8) as u32, RATE) == 0 {
            return tree(rc, &mut self.low[ps], 3, v);
        }
        if rc.bit(&mut self.choice[1], (v >= 16) as u32, RATE) == 0 {
            return 8 + tree(rc, &mut self.mid[ps], 3, v.wrapping_sub(8));
        }
        16 + tree(rc, &mut self.high, 8, v.wrapping_sub(16))
    }
}

struct Model {
    is_match: [[u16; 4]; 4],
    is_rep: [u16; 4],
    rep0: [u16; 4],
    rep1: [u16; 4],
    len: LenModel,
    rlen: LenModel,
    slot: [[u16; 64]; 4],
    spec: [[u16; 32]; 14],
    align: [u16; 16],
    o1: Vec<u16>,
    o2: Vec<u16>,
    o2b: u32,
    mb: [u16; 6 * 256],
    w: [i32; 24 * 3],
    rep: [u32; 3],
    state: usize, // bit 0: previous token was a match, bit 1: the one before
}

thread_local! {
    static LZ_MODEL_POOL: std::cell::RefCell<Vec<(Vec<u16>, Vec<u16>)>> = const { std::cell::RefCell::new(Vec::new()) };
    static LZ_FINDER_POOL: std::cell::RefCell<Vec<(Vec<u32>, Vec<u32>)>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Drop for Model {
    fn drop(&mut self) {
        if self.o2.capacity() <= (256 << 16) && self.o1.capacity() <= 131_072 {
            let mut o1 = std::mem::take(&mut self.o1);
            let mut o2 = std::mem::take(&mut self.o2);
            o1.fill(HALF);
            o2.fill(HALF);
            LZ_MODEL_POOL.with(|p| {
                let mut p = p.borrow_mut();
                if p.len() < 2 {
                    p.push((o1, o2));
                }
            });
        }
    }
}

impl Model {
    fn new(o2b: u8) -> Model {
        let o2b = if o2b == 0 { 0 } else { (o2b as u32).clamp(8, 20) };
        let o2len = if o2b == 0 { 256 } else { 256 << o2b };
        let (o1, o2) = if o2len <= (256 << 16) {
            LZ_MODEL_POOL
                .with(|p| p.borrow_mut().pop())
                .map(|(mut a, mut b)| {
                    a.resize(256 * 256, HALF);
                    b.resize(o2len, HALF);
                    (a, b)
                })
                .unwrap_or_else(|| (vec![HALF; 256 * 256], vec![HALF; o2len]))
        } else {
            (vec![HALF; 256 * 256], vec![HALF; o2len])
        };
        Model {
            is_match: [[HALF; 4]; 4],
            is_rep: [HALF; 4],
            rep0: [HALF; 4],
            rep1: [HALF; 4],
            len: LenModel::new(),
            rlen: LenModel::new(),
            slot: [[HALF; 64]; 4],
            spec: [[HALF; 32]; 14],
            align: [HALF; 16],
            o1,
            o2,
            o2b,
            mb: [HALF; 6 * 256],
            w: [22000; 24 * 3],
            rep: [0; 3],
            state: 0,
        }
    }

    #[inline(always)]
    fn prefetch_o2(&self, c1: usize, c2: usize) {
        #[cfg(target_arch = "x86_64")]
        if self.o2b > 0 {
            let b2 = (((c1 | c2 << 8) as u32).wrapping_mul(0x9E37_79B1) >> (32 - self.o2b)) as usize * 256;
            unsafe {
                std::arch::x86_64::_mm_prefetch(self.o2.as_ptr().add(b2 + 1) as *const i8, std::arch::x86_64::_MM_HINT_T0);
            }
        }
    }

    /// One literal after the bytes `c1` (last) and `c2`; `exp` = the byte the last distance points at, if any.
    #[inline(always)]
    fn lit<R: Rc>(&mut self, rc: &mut R, c1: usize, c2: usize, exp: Option<u8>, sym: u32) -> u32 {
        if self.o2b > 0 {
            self.lit_k::<R, true>(rc, c1, c2, exp, sym)
        } else {
            self.lit_k::<R, false>(rc, c1, c2, exp, sym)
        }
    }

    #[inline(always)]
    fn lit_k<R: Rc, const TWO: bool>(&mut self, rc: &mut R, c1: usize, c2: usize, exp: Option<u8>, sym: u32) -> u32 {
        let mut live = exp.is_some();
        let exp = exp.unwrap_or(0) as u32;
        let b2 = if TWO { (((c1 | c2 << 8) as u32).wrapping_mul(0x9E37_79B1) >> (32 - self.o2b)) as usize * 256 } else { 0 };
        let o1_base = c1 << 8;
        let mb_base = (self.state & 1) * 768;
        let mut m = 1usize;
        for i in (0..8).rev() {
            let es = if live { 1 + ((exp >> i) & 1) as usize } else { 0 };
            let ic = mb_base + es * 256 + m;
            let wi = (es * 8 + i) * 3;
            unsafe {
                let p_o1 = self.o1.get_unchecked_mut(o1_base + m);
                let p_mb = self.mb.get_unchecked_mut(ic);
                let sa = stretch((*p_o1 >> 4) as i32);
                let sc = stretch((*p_mb >> 4) as i32);
                let w0 = *self.w.get_unchecked(wi);
                let w2 = *self.w.get_unchecked(wi + 2);
                let (sb, sum) = if TWO {
                    let sb = stretch((*self.o2.get_unchecked(b2 + m) >> 4) as i32);
                    let w1 = *self.w.get_unchecked(wi + 1);
                    (sb, w0 * sa + w1 * sb + w2 * sc)
                } else {
                    (0, w0 * sa + w2 * sc)
                };
                let p = squash(sum >> 16).clamp(1, 4095);
                let b = rc.bitp(p as u32, (sym >> i) & 1);
                let err = ((b as i32) << 12) - p;
                *self.w.get_unchecked_mut(wi) = (w0 + ((sa * err) >> 10)).clamp(-300_000, 300_000);
                *self.w.get_unchecked_mut(wi + 2) = (w2 + ((sc * err) >> 10)).clamp(-300_000, 300_000);
                adapt(p_o1, b, LRATE);
                adapt(p_mb, b, LRATE);
                if TWO {
                    let w1 = *self.w.get_unchecked(wi + 1);
                    *self.w.get_unchecked_mut(wi + 1) = (w1 + ((sb * err) >> 10)).clamp(-300_000, 300_000);
                    adapt(self.o2.get_unchecked_mut(b2 + m), b, LRATE);
                }
                m = m << 1 | b as usize;
                live &= b == (exp >> i) & 1;
            }
        }
        self.state = (self.state << 1) & 3;
        m as u32 & 255
    }

    #[inline(always)]
    fn flag<R: Rc>(&mut self, rc: &mut R, pos: usize, b: u32) -> u32 {
        rc.bit(&mut self.is_match[self.state][pos & 3], b, RATE)
    }

    /// A match after its flag : `rep` < 3 = one of the remembered distances, else a new distance `dist`.
    /// Returns (length, distance).
    fn mat<R: Rc>(&mut self, rc: &mut R, pos: usize, rep: u32, len: usize, dist: u32) -> (usize, u32) {
        let (st, ps) = (self.state, pos & 3);
        let (len, dist) = if rc.bit(&mut self.is_rep[st], (rep < 3) as u32, RATE) != 0 {
            let k = if rc.bit(&mut self.rep0[st], (rep == 0) as u32, RATE) != 0 {
                0
            } else if rc.bit(&mut self.rep1[st], (rep == 1) as u32, RATE) != 0 {
                1
            } else {
                2
            };
            let d = self.rep[k];
            self.rep.copy_within(0..k, 1);
            self.rep[0] = d;
            (self.rlen.code(rc, ps, (len - MIN_LEN) as u32) as usize + MIN_LEN, d)
        } else {
            let len = self.len.code(rc, ps, (len - MIN_LEN) as u32) as usize + MIN_LEN;
            let v = dist.wrapping_sub(1);
            let sl = if v < 4 { v } else { (62 - 2 * v.leading_zeros()) + ((v >> (30 - v.leading_zeros())) & 1) };
            let sl = tree(rc, &mut self.slot[(len - MIN_LEN).min(3)], 6, sl);
            let v = if sl < 4 {
                sl
            } else {
                let foot = (sl >> 1) - 1;
                let base = (2 | (sl & 1)) << foot;
                if sl < 14 {
                    base + tree_rev(rc, &mut self.spec[sl as usize], foot, v.wrapping_sub(base))
                } else {
                    let x = v.wrapping_sub(base);
                    let hi = rc.direct(x >> 4, foot - 4);
                    base + (hi << 4) + tree_rev(rc, &mut self.align, 4, x & 15)
                }
            };
            self.rep = [v.wrapping_add(1), self.rep[0], self.rep[1]];
            (len, v.wrapping_add(1))
        };
        self.state = (self.state << 1 | 1) & 3;
        (len, dist)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// match finder + parser

#[derive(Clone, Copy)]
struct Cfg {
    hbits: u32,
    depth: u32,
    lazy: bool,
    nice: usize,
    o2b: u8,
}

fn cfg(lvl: u8) -> Cfg {
    match lvl {
        // level 0: the size probes (lz_probe, PPMd against LZ, precomp estimates) - their thresholds were set with
        // this shape, level 1 before rev 59
        0 => Cfg { hbits: 18, depth: 4, lazy: false, nice: 32, o2b: 0 },
        1 => Cfg { hbits: 18, depth: 4, lazy: true, nice: 32, o2b: 0 },
        2 => Cfg { hbits: 20, depth: 32, lazy: true, nice: 64, o2b: 16 },
        _ => Cfg { hbits: 20, depth: 64, lazy: true, nice: 128, o2b: 16 },
    }
}

#[inline(always)]
fn match_len(d: &[u8], a: usize, b: usize, max: usize) -> usize {
    debug_assert!(a + max <= d.len() && b + max <= d.len());
    let pa = unsafe { d.as_ptr().add(a) };
    let pb = unsafe { d.as_ptr().add(b) };
    let mut l = 0;
    unsafe {
        while l + 8 <= max {
            let x = (pa.add(l) as *const u64).read_unaligned() ^ (pb.add(l) as *const u64).read_unaligned();
            if x != 0 {
                return l + (x.trailing_zeros() >> 3) as usize;
            }
            l += 8;
        }
        while l < max && *pa.add(l) == *pb.add(l) {
            l += 1;
        }
    }
    l
}

#[derive(Clone, Copy, Default)]
struct Found {
    len: usize,
    dist: u32,
    rep: u32, // 3 = new distance
}

/// Long-range index over a whole buffer, shared by the threads that code its pieces: for the 8 bytes at every
/// 8th position, the first position where they occur. A piece coded later finds repeats of anything earlier in the
/// buffer (15 bytes or longer are always seen), however far back - the reach of a solid archive's dictionary,
/// while the pieces are still coded in parallel. "First" makes it independent of thread timing.
pub struct Far {
    t: Vec<std::sync::atomic::AtomicU32>,
    bits: u32,
    /// Piece size of the stream (0 = no rule): a copy from an earlier piece may reach only as far into it as the
    /// copying piece has got into itself, so pieces decoded side by side seldom wait for each other.
    step: usize,
}

const FAR_STEP: usize = 8;

/// log2 of the far-match table's entries for `len` bytes: two a step, at most 2^28.
fn far_bits(len: usize) -> u32 {
    ((len / FAR_STEP * 2).max(1 << 12).next_power_of_two().trailing_zeros()).min(28)
}

/// Memory of the far-match table for `len` bytes (4 bytes an entry; at most 1 GB).
pub(crate) fn far_mem(len: usize) -> u64 {
    4u64 << far_bits(len)
}
const FAR_MIN: usize = 12; // shortest match worth a far distance

impl Far {
    #[inline(always)]
    fn hash(&self, d: &[u8], p: usize) -> usize {
        (u64::from_le_bytes(d[p..p + 8].try_into().unwrap()).wrapping_mul(0x9E37_79B1_85EB_CA87) >> (64 - self.bits)) as usize
    }
    pub fn build(d: &[u8], threads: usize) -> Far {
        use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
        let bits = far_bits(d.len());
        let f = Far { t: (0..1usize << bits).map(|_| AtomicU32::new(u32::MAX)).collect(), bits, step: 0 };
        let slots = d.len().saturating_sub(7).div_ceil(FAR_STEP);
        let per = slots.div_ceil(threads.max(1)).max(1);
        crate::archive::par_map_work(slots.div_ceil(per), threads.max(1), |k| {
            for q in (k * per..((k + 1) * per).min(slots)).map(|x| x * FAR_STEP) {
                f.t[f.hash(d, q)].fetch_min(q as u32, Relaxed);
            }
        });
        f
    }
    #[inline(always)]
    fn get(&self, d: &[u8], p: usize) -> usize {
        self.t[self.hash(d, p)].load(std::sync::atomic::Ordering::Relaxed) as usize
    }
}

#[inline(always)]
fn match_gain(m: Found) -> i32 {
    if m.len < MIN_LEN {
        return 0;
    }
    if m.rep < 3 {
        // rep0 costs ~3 bits, rep1/rep2 ~5 bits
        (m.len as i32) * 8 - if m.rep == 0 { 3 } else { 5 }
    } else {
        let db = (32 - m.dist.saturating_sub(1).leading_zeros()) as i32;
        (m.len as i32) * 8 - db - 6
    }
}

struct Finder<'a> {
    d: &'a [u8],
    base: usize, // first position of the piece: the chain covers base..
    far: Option<&'a Far>,
    head: Vec<u32>,
    head3: Vec<u32>, // 3-byte hash table (64K entries, lvl >= 2 only) for close 3-byte matches
    chain: Vec<u32>,
    c: Cfg,
    next: usize, // first position not yet in the table
    miss: u32,   // literals since the last match: the search gets shallower in data that does not repeat
    lim: usize,  // matches end here (the next raw chunk)
}

impl Drop for Finder<'_> {
    fn drop(&mut self) {
        if self.head.len() <= (1 << 18) && self.chain.capacity() <= (1 << 20) {
            let mut head = std::mem::take(&mut self.head);
            let mut chain = std::mem::take(&mut self.chain);
            let upto = self.next.min(self.d.len().saturating_sub(3));
            if upto > self.base && (upto - self.base) * 8 < head.len() {
                for p in self.base..upto {
                    let h = (u32::from_le_bytes(self.d[p..p + 4].try_into().unwrap()).wrapping_mul(0x9E37_79B1) >> (32 - self.c.hbits)) as usize;
                    head[h] = 0;
                }
            } else {
                head.fill(0);
            }
            chain.clear();
            LZ_FINDER_POOL.with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < 2 {
                    pool.push((head, chain));
                }
            });
        }
    }
}

impl<'a> Finder<'a> {
    fn new(d: &'a [u8], base: usize, end: usize, mut c: Cfg, far: Option<&'a Far>) -> Finder<'a> {
        let slen = end - base;
        if c.hbits > 12 {
            let need = (slen.max(1024).next_power_of_two().trailing_zeros() + 1).clamp(12, c.hbits);
            c.hbits = need;
        }
        let hlen = 1 << c.hbits;
        let clen = if c.depth > 1 { slen } else { 0 };
        let (head, chain) = if hlen <= (1 << 18) && clen <= (1 << 20) {
            LZ_FINDER_POOL
                .with(|pool| pool.borrow_mut().pop())
                .map(|(mut h, mut ch)| {
                    if h.len() != hlen {
                        h.resize(hlen, 0);
                        h.fill(0);
                    }
                    ch.resize(clen, 0);
                    (h, ch)
                })
                .unwrap_or_else(|| (vec![0; hlen], vec![0; clen]))
        } else {
            (vec![0; hlen], vec![0; clen])
        };
        let head3 = if c.depth >= 16 { vec![0; 1 << 16] } else { Vec::new() };
        Finder { d, base, far, head, head3, chain, c, next: base, miss: 0, lim: end }
    }
    #[inline(always)]
    fn hash(&self, p: usize) -> usize {
        debug_assert!(p + 4 <= self.d.len());
        let v = unsafe { (self.d.as_ptr().add(p) as *const u32).read_unaligned() };
        (v.wrapping_mul(0x9E37_79B1) >> (32 - self.c.hbits)) as usize
    }
    #[inline(always)]
    fn hash3(&self, p: usize) -> usize {
        debug_assert!(p + 4 <= self.d.len());
        let v = unsafe { (self.d.as_ptr().add(p) as *const u32).read_unaligned() } & 0x00FF_FFFF;
        (v.wrapping_mul(0x9E37_79B1) >> 16) as usize
    }
    #[inline(always)]
    fn insert(&mut self, p: usize) -> u32 {
        if !self.head3.is_empty() {
            let h3 = self.hash3(p);
            unsafe { *self.head3.get_unchecked_mut(h3) = p as u32 + 1 };
        }
        let h = self.hash(p);
        let old = unsafe { *self.head.get_unchecked(h) };
        unsafe { *self.head.get_unchecked_mut(h) = p as u32 + 1 };
        if self.c.depth > 1 {
            unsafe { *self.chain.get_unchecked_mut(p - self.base) = old };
        }
        old
    }
    /// Positions before `p` go into the table (skipped ones after a match).
    #[inline(always)]
    fn catch_up(&mut self, p: usize) {
        let end = p.min(self.d.len().saturating_sub(3));
        while self.next < end {
            self.insert(self.next);
            self.next += 1;
        }
        self.next = self.next.max(p);
    }
    /// Longest copy from `src` allowed at `p` (see `Far::step`).
    #[inline(always)]
    fn reach(&self, p: usize, src: usize) -> usize {
        match self.far {
            Some(f) if f.step > 0 && src < self.base => (p - self.base).saturating_sub(src % f.step),
            _ => usize::MAX,
        }
    }
    /// Best match at `p` given the remembered distances.
    fn find(&mut self, p: usize, rep: &[u32; 3]) -> Found {
        let d = self.d;
        let n = d.len();
        let max = (self.lim.min(n).saturating_sub(p)).min(MAX_LEN);
        let mut r = Found::default();
        if max < MIN_LEN {
            return r;
        }
        for (k, &x) in rep.iter().enumerate() {
            let x = x as usize;
            if x > 0 && x <= p && d[p] == d[p - x] {
                let l = match_len(d, p, p - x, max.min(self.reach(p, p - x)));
                if l > r.len {
                    r = Found { len: l, dist: x as u32, rep: k as u32 };
                }
            }
        }
        self.catch_up(p);
        if p + 4 > n {
            return if r.len >= MIN_LEN && (r.len >= 3 || r.rep == 0) { r } else { Found::default() };
        }
        // Check close 3-byte match before inserting `p` into head3
        let mut m = Found::default();
        let mut m_gain = 0i32;
        if !self.head3.is_empty() && max >= 3 && self.next == p {
            let c3 = self.head3[self.hash3(p)];
            if c3 != 0 {
                let c = c3 as usize - 1;
                let dist = (p - c) as u32;
                if dist < 4096 && d[c] == d[p] && d[c + 1] == d[p + 1] && d[c + 2] == d[p + 2] {
                    let cand_m = Found { len: 3, dist, rep: 3 };
                    let g = match_gain(cand_m);
                    if g > 0 {
                        m = cand_m;
                        m_gain = g;
                    }
                }
            }
        }
        let mut cand = if self.next == p {
            self.next = p + 1;
            self.insert(p)
        } else {
            // already inserted by a look-ahead: its chain link is the candidate list
            if self.c.depth > 1 { self.chain[p - self.base] } else { 0 }
        };
        if r.len >= self.c.nice {
            return r;
        }
        let mut best = 3usize;
        let mut depth = (self.c.depth >> (self.miss >> 5).min(8)).max(1);
        if best < max {
            let p4 = u32::from_ne_bytes(d[p..p + 4].try_into().unwrap());
            let mut p_best = unsafe { *d.get_unchecked(p + best) };
            let dp = d.as_ptr();
            let base = self.base;
            let chain_on = self.c.depth > 1;
            while cand != 0 && depth > 0 {
                let c = cand as usize - 1;
                let next_cand = if chain_on { unsafe { *self.chain.get_unchecked(c - base) } } else { 0 };
                if next_cand != 0 {
                    let nc = next_cand as usize - 1;
                    crate::cm::prefetch(unsafe { dp.add(nc) });
                    if chain_on {
                        crate::cm::prefetch(unsafe { self.chain.as_ptr().add(nc - base) as *const u8 });
                    }
                }
                if unsafe { *dp.add(c + best) == p_best && (dp.add(c) as *const u32).read_unaligned() == p4 } {
                    let l = match_len(d, p, c, max);
                    if l > best {
                        let cm = Found { len: l, dist: (p - c) as u32, rep: 3 };
                        let g = match_gain(cm);
                        if g > m_gain {
                            m = cm;
                            m_gain = g;
                        }
                        best = l;
                        if l >= self.c.nice || l == max {
                            break;
                        }
                        p_best = unsafe { *dp.add(p + best) };
                    }
                }
                cand = next_cand;
                depth -= 1;
            }
        }
        // the long-range index: a repeat of something anywhere earlier in the buffer
        if let Some(far) = self.far {
            // in data that does not repeat (a long run of literals) only every 7th position is looked up: each
            // lookup is a cache miss, and with the index at every 8th position a repeat of 64 bytes or more is
            // still always found (7 and 8 share no factor)
            if m.len < 48 && p + 8 <= n && (self.miss < 256 || p % 7 == 0) {
                let c = far.get(d, p);
                if c < p
                    && c + 4 <= n
                    && (unsafe { (d.as_ptr().add(c) as *const u32).read_unaligned() == (d.as_ptr().add(p) as *const u32).read_unaligned() })
                    && (m.len == 0 || p - c != m.dist as usize)
                {
                    let l = match_len(d, p, c, max.min(self.reach(p, c)));
                    if l >= FAR_MIN {
                        let cm = Found { len: l, dist: (p - c) as u32, rep: 3 };
                        let g = match_gain(cm);
                        if g > m_gain {
                            m = cm;
                            m_gain = g;
                        }
                    }
                }
            }
        }
        if m_gain <= 0 {
            m = Found::default();
        }
        if r.len >= MIN_LEN && (r.len >= 3 || r.rep == 0) && match_gain(r) >= m_gain {
            return r;
        }
        m
    }
}

pub fn compress(data: &[u8], lvl: u8) -> (Vec<u8>, Vec<u8>) {
    compress_at(data, 0, data.len(), lvl, None)
}

/// Code data[start..end]; everything before `start` is history the decoder has (context for literals, and the
/// target of far matches when a long-range index over `data` is given).
pub fn compress_at(data: &[u8], start: usize, end: usize, lvl: u8, far: Option<&Far>) -> (Vec<u8>, Vec<u8>) {
    let c = cfg(lvl);
    let data = &data[..end];
    let n = end;
    let pg = crate::progress::task(format!("lz {}", crate::progress::short((n - start) as u64)), (n - start) as u64);
    // raw chunks: random-looking 64 KB (JPEG, packed data inside a solid block) cost as much coded as stored, and
    // coding them is the slow path (every byte a literal)
    // above this many thousandths of a bit per byte a piece counts as random (8000 = noise)
    let thr = 7990;
    let nch = (n - start).div_ceil(CH);
    // ... unless the long-range index finds repeats in it (a packed file stored twice)
    let repeats = |a: usize, b: usize| match far {
        Some(fr) => (a..b.saturating_sub(8)).step_by(32).filter(|&q| { let c = fr.get(data, q); c < q && data[c..c + 8] == data[q..q + 8] }).count() > 4,
        None => false,
    };
    let raw: Vec<bool> = (0..nch).map(|k| { let (a, b) = (start + k * CH, (start + (k + 1) * CH).min(n)); thr > 0 && entropy_milli(&data[a..b]) >= thr && !repeats(a, b) }).collect();
    let mut bits = vec![0u8; if raw.iter().any(|&r| r) { nch.div_ceil(8) } else { 0 }];
    for (k, _) in raw.iter().enumerate().filter(|x| *x.1) {
        bits[k / 8] |= 1 << (k % 8);
    }
    if nch > 0 && raw.iter().all(|&r| r) {
        let rc_tail = Enc::new(0).finish();
        let mut out = Vec::with_capacity(bits.len() + (n - start) + rc_tail.len() + 16);
        put_var(&mut out, bits.len() as u64);
        out.extend_from_slice(&bits);
        out.extend_from_slice(&data[start..n]);
        out.extend_from_slice(&rc_tail);
        pg.out((n - start) as u64, out.len() as u64);
        return (vec![LZ_REV, 0], out);
    }
    let slen = n - start;
    let o2b = if c.o2b == 0 {
        0
    } else if slen < (32 << 10) {
        c.o2b.min(12)
    } else if slen < (256 << 10) {
        c.o2b.min(14)
    } else {
        c.o2b
    };
    let mut m = Model::new(o2b);
    let mut rc = Enc::new((n - start) / 3 + 64);
    let mut f = Finder::new(data, start, end, c, far);
    f.lim = start; // set at the first coded position
    let mut raws = Vec::new();
    // first raw chunk at or after a position
    let next_raw = |p: usize| -> usize {
        let k0 = (p - start).div_ceil(CH);
        (k0..nch).find(|&k| raw[k]).map(|k| start + k * CH).unwrap_or(n)
    };
    let lit = |m: &mut Model, rc: &mut Enc, pos: usize| {
        let c1 = if pos > start { data[pos - 1] as usize } else { 0 };
        let c2 = if pos > start + 1 { data[pos - 2] as usize } else { 0 };
        let d = m.rep[0] as usize;
        let exp = if d > 0 && d <= pos { Some(data[pos - d]) } else { None };
        m.lit(rc, c1, c2, exp, data[pos] as u32);
    };
    let mut pos = start;
    let mut tick = 0;
    let mut carry: Option<Found> = None;
    while pos < n {
        if pos >= tick {
            pg.set((pos - start) as u64);
            pg.out((pos - start) as u64, (bits.len() + raws.len() + rc.out.len()) as u64);
            tick = pos + (1 << 16);
        }
        if (pos - start) % CH == 0 && raw[(pos - start) / CH] {
            let e = (pos + CH).min(n);
            raws.extend_from_slice(&data[pos..e]);
            pos = e;
            carry = None;
            continue;
        }
        if f.lim <= pos {
            f.lim = next_raw(pos + 1);
        }
        let cur = match carry.take() {
            Some(x) => x,
            None => f.find(pos, &m.rep),
        };
        if cur.len >= MIN_LEN && c.lazy && cur.len < c.nice && pos + 1 < f.lim {
            let nx = f.find(pos + 1, &m.rep);
            if match_gain(nx) > match_gain(cur) + 4 {
                m.flag(&mut rc, pos, 0);
                lit(&mut m, &mut rc, pos);
                pos += 1;
                carry = Some(nx);
                continue;
            }
        }
        if cur.len >= MIN_LEN {
            m.flag(&mut rc, pos, 1);
            m.mat(&mut rc, pos, cur.rep, cur.len, cur.dist);
            pos += cur.len;
            // a short match now and then (chance, in packed data) does not end a stretch that does not repeat
            f.miss = if cur.len >= 16 { 0 } else { f.miss / 2 };
        } else {
            m.flag(&mut rc, pos, 0);
            lit(&mut m, &mut rc, pos);
            pos += 1;
            f.miss += 1;
        }
    }
    let mut out = Vec::with_capacity(bits.len() + raws.len() + rc.out.len() + 16);
    put_var(&mut out, bits.len() as u64);
    out.extend_from_slice(&bits);
    out.extend_from_slice(&raws);
    out.extend_from_slice(&rc.finish());
    pg.out((n - start) as u64, out.len() as u64);
    (vec![LZ_REV, o2b], out)
}

/// Order-0 entropy of `d` in millibits a byte.
fn entropy_milli(d: &[u8]) -> i64 {
    let mut h = [0u32; 256];
    for &b in d {
        h[b as usize] += 1;
    }
    let n = d.len().max(1) as f64;
    let e: f64 = h.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum();
    (e * 1000.0) as i64
}

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push(v as u8 | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

fn get_var(b: &[u8], p: &mut usize) -> Result<u64, String> {
    let mut v = 0u64;
    for s in (0..64).step_by(7) {
        let x = *b.get(*p).ok_or("damaged LZ stream")?;
        *p += 1;
        v |= ((x & 0x7F) as u64) << s;
        if x < 0x80 {
            return Ok(v);
        }
    }
    Err("damaged LZ stream".into())
}

pub fn decompress(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    decompress_pieces(&[(len, params, payload)])
}

fn check_params(params: &[u8]) -> Result<(), String> {
    if params.len() < 2 || params[0] != LZ_REV {
        return Err(format!("LZ stream revision {:?} (this build: {LZ_REV}): unpack it with the sloot build that made it", params.first()));
    }
    if params[1] != 0 && !(8..=20).contains(&params[1]) {
        return Err("unknown LZ parameters".into());
    }
    Ok(())
}

/// The pieces of one stream, in order: (length, params, payload). They decode side by side (every allowed thread).
pub fn decompress_pieces(pieces: &[(usize, &[u8], &[u8])]) -> Result<Vec<u8>, String> {
    for p in pieces {
        check_params(p.1)?;
    }
    let total = pieces.iter().try_fold(0usize, |a, p| a.checked_add(p.0)).ok_or("damaged LZ stream")?;
    let mut starts = Vec::with_capacity(pieces.len() + 1);
    let mut a = 0;
    for p in pieces {
        starts.push(a);
        a += p.0;
    }
    starts.push(a);
    // (a size from the archive: too big for the memory is an error, not an abort)
    let mut buf: Vec<u8> = Vec::new();
    buf.try_reserve_exact(total).map_err(|_| "damaged LZ stream: its size does not fit the memory")?;
    buf.resize(total, 0);
    let sh = Shared { p: buf.as_mut_ptr(), done: starts[..pieces.len()].iter().map(|&s| AtomicUsize::new(s)).collect(), starts, bad: AtomicBool::new(false) };
    let res = crate::archive::par_map_work(pieces.len(), crate::knobs::threads(), |k| {
        let r = decode_piece(&sh, k, pieces[k].1[1], pieces[k].2);
        if r.is_err() {
            sh.bad.store(true, Ordering::Release);
        }
        r
    });
    drop(sh);
    for r in res {
        r?;
    }
    Ok(buf)
}

/// Output buffer of a stream whose pieces decode side by side: piece k writes [starts[k], starts[k+1]) and publishes
/// in `done[k]` how far it got (absolute); reading an earlier piece's bytes waits until they are there. Pieces are
/// handed out in order, so the piece being waited for is always running: no deadlock with any thread count.
struct Shared {
    p: *mut u8,
    starts: Vec<usize>,
    done: Vec<AtomicUsize>,
    bad: AtomicBool,
}

// SAFETY: every piece writes only its own range; bytes of another range are read only below that piece's
// published `done` (Release / Acquire), after which they never change
unsafe impl Sync for Shared {}

impl Shared {
    /// Wait until bytes [a, b) of earlier pieces are written.
    fn wait(&self, a: usize, b: usize) -> Result<(), String> {
        let mut j = self.starts.partition_point(|&s| s <= a) - 1;
        let mut spins = 0u32;
        while j < self.done.len() && self.starts[j] < b {
            let need = b.min(self.starts[j + 1]);
            while self.done[j].load(Ordering::Acquire) < need {
                if self.bad.load(Ordering::Acquire) {
                    return Err("damaged LZ stream".into());
                }
                spins += 1;
                if spins < 64 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
            }
            j += 1;
        }
        Ok(())
    }
}

fn decode_piece(sh: &Shared, k: usize, o2b: u8, payload: &[u8]) -> Result<(), String> {
    let (s, e) = (sh.starts[k], sh.starts[k + 1]);
    let pg = crate::progress::task(format!("lz {}", crate::progress::short((e - s) as u64)), (e - s) as u64);
    let mut q = 0;
    let nb = get_var(payload, &mut q)? as usize;
    let bits = payload.get(q..q + nb).ok_or("damaged LZ stream")?;
    q += nb;
    let nch = (e - s).div_ceil(CH);
    if nb != 0 && nb != nch.div_ceil(8) {
        return Err("damaged LZ stream".into());
    }
    let is_raw = |c: usize| nb != 0 && bits[c / 8] >> (c % 8) & 1 != 0;
    let raw_len: usize = (0..nch).filter(|&c| is_raw(c)).map(|c| CH.min(e - s - c * CH)).sum();
    let raws = payload.get(q..q + raw_len).ok_or("damaged LZ stream")?;
    let mut rq = 0;
    let mut m = Model::new(o2b);
    let mut rc = Dec::new(&payload[q + raw_len..]);
    // SAFETY (all raw accesses below): `pos` stays inside [s, e) for writes; reads below `s` follow `sh.wait`
    let at = |i: usize| -> Result<u8, String> {
        if i < s {
            sh.wait(i, i + 1)?;
        }
        Ok(unsafe { *sh.p.add(i) })
    };
    let mut pos = s;
    let mut tick = s;
    while pos < e {
        if pos >= tick {
            sh.done[k].store(pos, Ordering::Release);
            pg.set((pos - s) as u64);
            tick = pos + (1 << 12);
            if rc.overrun() {
                return Err("damaged LZ stream".into());
            }
        }
        if nb != 0 && (pos - s) & (CH - 1) == 0 && is_raw((pos - s) / CH) {
            let l = CH.min(e - pos);
            unsafe { std::ptr::copy_nonoverlapping(raws.as_ptr().add(rq), sh.p.add(pos), l) };
            rq += l;
            pos += l;
            continue;
        }
        let c1 = if pos > s { unsafe { *sh.p.add(pos - 1) as usize } } else { 0 };
        let c2 = if pos > s + 1 { unsafe { *sh.p.add(pos - 2) as usize } } else { 0 };
        m.prefetch_o2(c1, c2);
        if m.flag(&mut rc, pos, 0) == 0 {
            let d = m.rep[0] as usize;
            let exp = if d > 0 && d <= pos { Some(at(pos - d)?) } else { None };
            let b = m.lit(&mut rc, c1, c2, exp, 0);
            unsafe { *sh.p.add(pos) = b as u8 };
            pos += 1;
        } else {
            let (l, d) = m.mat(&mut rc, pos, 0, MIN_LEN, 1);
            let d = d as usize;
            if d == 0 || d > pos || l > e - pos {
                return Err("damaged LZ stream".into());
            }
            let src = pos - d;
            if src < s {
                sh.wait(src, (src + l).min(s))?;
            }
            if d >= l {
                unsafe { std::ptr::copy_nonoverlapping(sh.p.add(src), sh.p.add(pos), l) };
            } else if d == 1 {
                unsafe { std::ptr::write_bytes(sh.p.add(pos), *sh.p.add(src), l) };
            } else {
                unsafe {
                    std::ptr::copy_nonoverlapping(sh.p.add(src), sh.p.add(pos), d);
                    let mut done = d;
                    while done < l {
                        let n = done.min(l - done);
                        std::ptr::copy_nonoverlapping(sh.p.add(pos), sh.p.add(pos + done), n);
                        done += n;
                    }
                }
            }
            pos += l;
        }
    }
    sh.done[k].store(e, Ordering::Release);
    Ok(())
}

/// A long buffer as pieces coded in parallel against one long-range index: (piece length, params, payload) each.
pub fn compress_far(data: &[u8], lvl: u8, piece: usize, threads: usize) -> Vec<(usize, Vec<u8>, Vec<u8>)> {
    let mut far = Far::build(data, threads);
    // the reach rule (level 1): pieces then unpack side by side. Level 2 keeps the full
    // reach: dev +0.2% with the rule, and normal's unpacking is dominated by its PPMd / JPEG streams anyway
    if lvl == 1 {
        far.step = piece.max(1);
    }
    let n = data.len().div_ceil(piece.max(1));
    crate::archive::par_map_work(n, threads.max(1), |k| {
        let (a, b) = (k * piece, ((k + 1) * piece).min(data.len()));
        let (p, c) = compress_at(data, a, b, lvl, Some(&far));
        (b - a, p, c)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind: u32, n: usize) -> Vec<u8> {
        let mut x: u32 = 0x1234_5678 ^ kind;
        let mut r = move || {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            x >> 8
        };
        let words: Vec<Vec<u8>> = (0..300).map(|_| (0..2 + r() % 9).map(|_| b'a' + (r() % 26) as u8).collect()).collect();
        let mut v = Vec::with_capacity(n);
        while v.len() < n {
            match kind {
                0 => {
                    v.extend_from_slice(&words[(r() % 300) as usize]);
                    v.push(if r() % 9 == 0 { b'\n' } else { b' ' });
                }
                1 => v.push((r() >> 4) as u8),
                2 => {
                    // records: a counter, a slowly changing field, noise
                    let k = (v.len() / 12) as u32;
                    v.extend_from_slice(&k.to_le_bytes());
                    v.extend_from_slice(&(k / 50).to_be_bytes());
                    v.extend_from_slice(&[(r() % 4) as u8, 0, 0xFF, (r() % 200) as u8]);
                }
                3 => v.extend(std::iter::repeat((r() % 3) as u8).take(1 + (r() % 700) as usize)),
                _ => {
                    // long repeats at long distances
                    if v.len() > 5000 && r() % 3 == 0 {
                        let (a, l) = ((r() as usize) % (v.len() - 4000), 3 + (r() % 3000) as usize);
                        v.extend_from_within(a..a + l.min(v.len() - a));
                    } else {
                        v.extend((0..40).map(|_| (r() % 64) as u8));
                    }
                }
            }
        }
        v.truncate(n);
        v
    }

    #[test]
    fn round_trip_levels_and_kinds() {
        for lvl in 1..=3u8 {
            for kind in 0..5 {
                for n in [0usize, 1, 2, 3, 4, 5, 9, 300, 70_000, 400_000] {
                    let d = sample(kind, n);
                    let (p, c) = compress(&d, lvl);
                    let back = decompress(&p, &c, n).expect("decode");
                    assert!(back == d, "level {lvl} kind {kind} len {n}");
                }
            }
        }
    }

    #[test]
    fn far_pieces_side_by_side() {
        // text, random bytes (raw chunks), long repeats across pieces; pieces of 100 KB on 1 and 8 threads
        let mut d = sample(0, 300_000);
        d.extend(sample(1, 250_000));
        let early = d[1000..200_000].to_vec();
        d.extend(sample(4, 200_000));
        d.extend_from_slice(&early);
        d.extend(sample(2, 90_001));
        for lvl in 1..=3u8 {
            let coded = compress_far(&d, lvl, 100_000, 4);
            let ps: Vec<(usize, &[u8], &[u8])> = coded.iter().map(|c| (c.0, &c.1[..], &c.2[..])).collect();
            assert!(decompress_pieces(&ps).expect("decode") == d, "level {lvl}");
            let size: usize = coded.iter().map(|c| c.2.len()).sum();
            assert!(size < d.len() * 3 / 4, "level {lvl}: {size}");
        }
    }

    #[test]
    fn damaged_streams_fail_cleanly() {
        let d = sample(4, 200_000);
        let (p, c) = compress(&d, 2);
        let mut x: u32 = 99;
        for _ in 0..200 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let mut bad = c.clone();
            let at = (x >> 8) as usize % bad.len();
            bad[at] ^= 1 << (x & 7);
            let _ = decompress(&p, &bad, d.len()); // any result but a panic
        }
        assert!(decompress(&p, &c[..c.len() / 2], d.len()).map(|b| b != d).unwrap_or(true));
    }
}
