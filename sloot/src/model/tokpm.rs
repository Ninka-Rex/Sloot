//! Word-level predictor for class-coded text (precomp kind 19 streams, Params.wd).
//!
//! The coded text spells every dictionary word as 1-4 bytes: a class lead 0x80..0xBF and continuation bytes
//! 0xC0..0xFF. A byte model must learn "which word follows" one bit at a time through hashed contexts; this model keeps
//! the statistics at the level of whole words and turns them into exact bit probabilities.
//!
//! - Token history: dictionary words, spelled words, numbers and punctuation (spaces skipped).
//! - Per context (previous 1, 2, 3 tokens) a bucket with the successors seen (up to NE words with counts) plus the
//!   count of "the next token was not a dictionary word" (NONE).
//! - Orders are interpolated Witten-Bell style: P_k(S) = (C_k(S) + u_k P_{k-1}(S)) / (n_k + u_k), down to a unigram
//!   kept as a prefix-count tree over the code bytes (64 x 64 x 64 x 64 nodes, with end-of-word counts per node).
//! - A bit's probability is the mass of the successors whose code continues the bits seen so far with a 1, over the
//!   mass of all that continue them: P(bit) = P(S1) / (P(S0) + P(S1)), for each order (mixer inputs).
//!
//! At a word's later bytes the word may already be complete: then the next byte starts the next token, which is a
//! dictionary word (lead byte, top bits 10) with the learnt rate `r`, else ASCII (top bit 0).

use crate::cm::logistic::stretch;

const NE: usize = 14; // successors per bucket
const NONE: u32 = u32::MAX;
const ORD: usize = 3;
pub const NIN: usize = ORD + 1;
/// Size of the mixer selector.
pub const SEL: usize = 6 * 16 * 8;

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Ent {
    tok: u32, // code bytes packed: b0 | b1 << 8 | b2 << 16 | b3 << 24 (b0 = lead), NONE
    cnt: u32,
}
unsafe impl crate::cm::snap::Pod for Ent {}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Bucket {
    chk: u32,
    n: u32, // total count
    e: [Ent; NE],
}
unsafe impl crate::cm::snap::Pod for Bucket {}

/// Bytes a `TokPm::new(bits)` allocates (exp 184: gang members' memory is reserved from this).
pub fn mem(bits: u32) -> u64 {
    let b = std::mem::size_of::<Bucket>() as u64;
    let tree: u64 = (1..=4).map(|l| 64u64.pow(l)).sum();
    b * ((1u64 << (bits - 2)) + (2u64 << bits)) + 2 * 4 * tree
}

/// The word predictor's table bits in a gang member coding `piece` bytes. Capped at 20 (exp 184) so enwik9-sized
/// pieces do not take 1.2 GB each; enwik8's pieces are at 20.
pub fn member_bits(piece: usize) -> u32 {
    let lg = usize::BITS - piece.max(1).leading_zeros();
    (lg as i64 - 4).clamp(12, 20) as u32
}

#[derive(Clone)]
pub struct TokPm {
    tabs: Vec<Vec<Bucket>>, // per order
    bits: u32,
    // unigram prefix tree: tot[level][node] = tokens with this prefix, end[level][node] = tokens equal to it
    tot: Vec<Vec<u32>>,
    end: Vec<Vec<u32>>,
    none: u32,
    all: u32,
    // token history (hashes), newest first
    hist: [u32; ORD],
    cur: u32,  // code bytes of the current word so far (packed)
    clen: u32, // its length in bytes (0 = at a token start)
    word: u32, // hash of a spelled word / number being read
    inword: bool,
    at_start: bool, // the next byte may start a token
    flag: bool,     // a case flag just came: the next byte is a lead
    bk: [usize; ORD], // bucket index per order for the current token (usize::MAX = no bucket)
    // after-code rate: a completed word is followed directly by another word
    r_n: u32,
    r_d: u32,
    pend_end: bool,
    esc: bool, // the previous byte was the literal escape 0x03
    out: [i32; NIN],
    // per-byte cache (not snapped; invalidated in update/locate/snap)
    cache_ok: bool,
    u_pref: [u64; 65],
    u_ends: f64,
    u_tot: f64,
    c_r: f64,
    c_mr: f64,
    c_n: [u32; ORD],
    c_u: [u32; ORD],
    c_e: [u64; ORD],
    c_none: [u64; ORD],
    c_m: [u8; ORD],
    c_ent: [[(u8, u32); NE]; ORD],
}

#[inline(always)]
fn byte_of(t: u32, k: u32) -> u32 {
    t >> (8 * k) & 0xff
}

fn tlen(t: u32) -> u32 {
    if t == 0 {
        0
    } else {
        4 - t.leading_zeros() / 8
    }
}

impl TokPm {
    pub fn new(bits: u32) -> Self {
        let b = |s: u32| vec![Bucket::default(); 1 << s];
        let mut t = TokPm {
            tabs: vec![b(bits - 2), b(bits), b(bits)],
            bits,
            tot: vec![vec![0; 64], vec![0; 64 * 64], vec![0; 64 * 64 * 64], vec![0; 64 * 64 * 64 * 64]],
            end: vec![vec![0; 64], vec![0; 64 * 64], vec![0; 64 * 64 * 64], vec![0; 64 * 64 * 64 * 64]],
            none: 1,
            all: 1,
            hist: [0; ORD],
            cur: 0,
            clen: 0,
            word: 0,
            inword: false,
            at_start: true,
            flag: false,
            bk: [0; ORD],
            r_n: 1,
            r_d: 2,
            pend_end: false,
            esc: false,
            out: [0; NIN],
            cache_ok: false,
            u_pref: [0; 65],
            u_ends: 0.0,
            u_tot: 1.0,
            c_r: 0.5,
            c_mr: 0.5,
            c_n: [0; ORD],
            c_u: [0; ORD],
            c_e: [0; ORD],
            c_none: [0; ORD],
            c_m: [0; ORD],
            c_ent: [[(0, 0); NE]; ORD],
        };
        t.locate();
        t
    }

    fn ctx_hash(&self, k: usize) -> u32 {
        let mut h = 0x9E37_79B1u32.wrapping_mul(k as u32 + 1);
        for i in 0..=k {
            h = (h ^ self.hist[i]).wrapping_mul(0x2C9E_D3A5).rotate_left(11);
        }
        h ^ h >> 15
    }

    /// Buckets of the current history (found or claimed).
    fn locate(&mut self) {
        self.cache_ok = false;
        let mut idx = [0usize; ORD];
        let mut chks = [0u32; ORD];
        for k in 0..ORD {
            let h = self.ctx_hash(k);
            let bits = if k == 0 { self.bits - 2 } else { self.bits };
            let i = (h >> (32 - bits)) as usize;
            idx[k] = i;
            chks[k] = h | 1;
            crate::cm::prefetch(self.tabs[k].as_ptr().wrapping_add(i) as *const u8);
        }
        for k in 0..ORD {
            let i = idx[k];
            let chk = chks[k];
            let b = &mut self.tabs[k][i];
            if b.chk != chk {
                *b = Bucket { chk, ..Bucket::default() };
            }
            self.bk[k] = i;
        }
    }

    /// The token following the current history was `t` (packed code, or NONE).
    fn learn(&mut self, t: u32) {
        for k in 0..ORD {
            let i = self.bk[k];
            if i == usize::MAX {
                continue;
            }
            let b = &mut self.tabs[k][i];
            b.n += 1;
            let mut j = NE;
            for q in 0..NE {
                if b.e[q].cnt > 0 && b.e[q].tok == t {
                    j = q;
                    break;
                }
            }
            if j == NE {
                // replace the least counted entry
                let mut m = 0;
                for q in 1..NE {
                    if b.e[q].cnt < b.e[m].cnt {
                        m = q;
                    }
                }
                b.e[m] = Ent { tok: t, cnt: 0 };
                j = m;
            }
            b.e[j].cnt += 1;
            if b.n > 60000 {
                b.n = 0;
                for e in b.e.iter_mut() {
                    e.cnt >>= 1;
                    b.n += e.cnt;
                }
            }
        }
        // unigram
        self.all += 1;
        if t == NONE {
            self.none += 1;
        } else {
            let mut node = 0usize;
            let l = tlen(t);
            for k in 0..l {
                node = node * 64 + (byte_of(t, k) & 63) as usize;
                self.tot[k as usize][node] += 1;
            }
            self.end[l as usize - 1][node] += 1;
        }
    }

    fn push_hist(&mut self, h: u32) {
        for i in (1..ORD).rev() {
            self.hist[i] = self.hist[i - 1];
        }
        self.hist[0] = h | 1;
        self.locate();
    }

    /// A code word just ended (packed bytes `t`).
    fn end_code(&mut self, t: u32) {
        self.learn(t);
        self.push_hist(t.wrapping_mul(0x85EB_CA6B));
        self.at_start = true;
    }

    /// Byte b was coded.
    pub fn update(&mut self, b: u8) {
        self.cache_ok = false;
        let b32 = b as u32;
        if self.esc {
            // a literal byte (UTF-8 inside a spelled word, or a control byte)
            self.esc = false;
            self.word = (self.word ^ b32).wrapping_mul(0x01F3_5A27).rotate_left(7) | 1;
            self.inword = true;
            self.at_start = false;
            return;
        }
        if self.clen > 0 {
            if b >= 0xC0 && self.clen < 4 {
                self.cur |= b32 << (8 * self.clen);
                self.clen += 1;
                return;
            }
            // the word ended before this byte
            let t = self.cur;
            self.clen = 0;
            self.cur = 0;
            self.end_code(t);
            self.r_d += 1;
            if (0x80..0xC0).contains(&b) {
                self.r_n += 1;
            }
            if self.r_d > 4000 {
                self.r_d >>= 1;
                self.r_n >>= 1;
            }
        }
        if (0x80..0xC0).contains(&b) {
            if self.inword {
                self.finish_word();
            }
            self.cur = b32;
            self.clen = 1;
            self.flag = false;
            self.at_start = false;
            return;
        }
        if self.at_start && !self.flag && b != b' ' && b != 1 && b != 2 {
            // the next token is not a dictionary word
            self.learn(NONE);
        }
        self.flag = b == 1 || b == 2;
        if self.flag {
            self.at_start = true;
            return;
        }
        let wc = b.is_ascii_alphanumeric() || b >= 0xC0;
        if wc {
            self.word = (self.word ^ b32).wrapping_mul(0x01F3_5A27).rotate_left(7) | 1;
            self.inword = true;
            self.at_start = false;
            return;
        }
        if self.inword {
            self.finish_word();
        }
        if b == 3 {
            self.esc = true;
            return;
        }
        if b != b' ' {
            self.push_hist(b32.wrapping_mul(0x3B9A_CA07).wrapping_add(0x77));
        }
        self.at_start = true;
    }

    fn finish_word(&mut self) {
        let w = self.word;
        self.word = 0;
        self.inword = false;
        self.push_hist(w);
    }

    /// Unigram mass of the codes that continue `pre` (k bytes) with a byte whose top bits are `part` (bp bits, the
    /// byte's high bits; bits 7-6 already known to be 1x for a continuation / 10 for a lead), split by the next bit:
    /// (mass with bit 0, mass with bit 1, mass of "ends here").
    #[cfg(test)]
    fn uni(&self, pre: u32, k: u32, part: u32, bp: u32) -> (f64, f64, f64) {
        let mut node = 0usize;
        for q in 0..k {
            node = node * 64 + (byte_of(pre, q) & 63) as usize;
        }
        let ends = if k == 0 { 0.0 } else { self.end[k as usize - 1][node] as f64 };
        if k >= 4 {
            return (0.0, 0.0, ends);
        }
        // children: bytes 0x80|x (lead, k = 0) or 0xC0|x (continuation); x in 0..64
        let base_hi = if k == 0 { 2u32 } else { 3u32 };
        let lev = &self.tot[k as usize][node * 64..(node + 1) * 64];
        let (mut m0, mut m1) = (0u64, 0u64);
        match bp {
            0 => {
                // bit 7 is 1 for both 0x80..=0xBF and 0xC0..=0xFF
                for &c in lev {
                    m1 += c as u64;
                }
            }
            1 => {
                if part == 1 {
                    // bit 6 is 0 for 0x80..=0xBF (k == 0), 1 for 0xC0..=0xFF (k >= 1)
                    let s: u64 = lev.iter().map(|&c| c as u64).sum();
                    if k == 0 { m0 = s; } else { m1 = s; }
                }
            }
            _ => {
                let rem = bp - 2;
                if part >> rem == base_hi {
                    let xp = part & ((1u32 << rem) - 1);
                    let shift = 6 - rem; // 8 - bp, in 1..=6
                    let lo = (xp << shift) as usize;
                    let half = 1usize << (shift - 1);
                    for &c in &lev[lo..lo + half] {
                        m0 += c as u64;
                    }
                    for &c in &lev[lo + half..lo + (half << 1)] {
                        m1 += c as u64;
                    }
                }
            }
        }
        (m0 as f64, m1 as f64, ends)
    }

    /// Mixer selector: token position (start / byte k of a word / no opinion) x confidence of the top order x bit.
    pub fn sel(&self, bp: u32) -> usize {
        let pos = if self.clen > 0 { self.clen.min(3) as usize + 1 } else if self.at_start && !self.inword { if self.flag { 5 } else { 0 } } else { 4 };
        let top = self.out.iter().rev().find(|&&x| x != 0).copied().unwrap_or(0);
        let q = ((top.abs() >> 7).min(7) as usize) * 2 + (top > 0) as usize;
        (pos * 16 + q) * 8 + bp as usize
    }

    /// Mixer inputs for the next bit (c0 = partial byte with its leading 1, bp = bits known).
    pub fn inputs(&mut self, m: &mut crate::cm::Mixer, c0: u32, bp: u32) {
        for x in self.compute(c0, bp) {
            m.add(x);
        }
    }

    fn fill_byte_cache(&mut self, k: u32, start: bool) {
        let allow_none = start && !self.flag;
        let mut node = 0usize;
        for q in 0..k {
            node = node * 64 + (byte_of(self.cur, q) & 63) as usize;
        }
        self.u_ends = if k == 0 { 0.0 } else { self.end[k as usize - 1][node] as f64 };
        if k < 4 {
            let lev = &self.tot[k as usize][node * 64..(node + 1) * 64];
            let mut acc = 0u64;
            self.u_pref[0] = 0;
            for (x, &c) in lev.iter().enumerate() {
                acc += c as u64;
                self.u_pref[x + 1] = acc;
            }
        }
        self.u_tot = (self.all as f64).max(1.0);
        let r = self.r_n as f64 / self.r_d as f64;
        self.c_r = r;
        self.c_mr = 1.0 - r;
        let kmask = if k > 0 { ((1u64 << (8 * k)) - 1) as u32 } else { 0 };
        for o in 0..ORD {
            let i = self.bk[o];
            if i == usize::MAX {
                self.c_n[o] = 0;
                continue;
            }
            let bkt = &self.tabs[o][i];
            self.c_n[o] = bkt.n;
            if bkt.n == 0 {
                continue;
            }
            let (mut e, mut none, mut u, mut m) = (0u64, 0u64, 0u32, 0usize);
            for en in bkt.e.iter() {
                if en.cnt == 0 {
                    continue;
                }
                u += 1;
                if en.tok == NONE {
                    if allow_none {
                        none += en.cnt as u64;
                    }
                    continue;
                }
                let tl = tlen(en.tok);
                if k > 0 && (tl < k || en.tok & kmask != self.cur) {
                    continue;
                }
                if tl == k {
                    e += en.cnt as u64;
                    continue;
                }
                self.c_ent[o][m] = (byte_of(en.tok, k) as u8, en.cnt);
                m += 1;
            }
            self.c_u[o] = u;
            self.c_e[o] = e;
            self.c_none[o] = none;
            self.c_m[o] = m as u8;
        }
        self.cache_ok = true;
    }

    /// The mixer inputs for the next bit (stretched probabilities; 0 = no opinion), as `inputs` adds them.
    pub fn compute(&mut self, c0: u32, bp: u32) -> [i32; NIN] {
        self.out = [0; NIN];
        let part = c0 & ((1 << bp) - 1);
        let (k, start) = if self.clen > 0 {
            (self.clen, false)
        } else if self.at_start && !self.inword {
            (0, true)
        } else {
            return [0; NIN];
        };
        // Fast reject paths where `split` always returns None before touching the 64-entry prefix tree in DRAM
        match (start, bp) {
            (true, 0) | (false, 0) => {}
            (true, _) if part >> (bp - 1) & 1 == 0 => return [0; NIN],
            (true, _) => {}
            (false, 1) if part == 1 => {}
            (false, 1) => return [0; NIN],
            (false, _) if part >> (bp - 2) == 3 => {}
            _ => return [0; NIN],
        }
        if !self.cache_ok {
            self.fill_byte_cache(k, start);
        }
        // which symbols are still possible, and what the next bit means for each
        //   start:  code (10xxxxxx) vs NONE (0xxxxxxx); after a flag only codes
        //   k >= 1: continuation (11xxxxxx) vs end (then the next token's first byte: code 10.. with rate r, else 0..)
        let (r, mr) = (self.c_r, self.c_mr);
        // unigram masses from the cached prefix sum
        let (u0, u1) = if k >= 4 {
            (0.0, 0.0)
        } else {
            let base_hi = if k == 0 { 2u32 } else { 3u32 };
            let (mut m0, mut m1) = (0u64, 0u64);
            match bp {
                0 => {
                    m1 = self.u_pref[64];
                }
                1 => {
                    if part == 1 {
                        let s = self.u_pref[64];
                        if k == 0 { m0 = s; } else { m1 = s; }
                    }
                }
                _ => {
                    let rem = bp - 2;
                    if part >> rem == base_hi {
                        let xp = part & ((1u32 << rem) - 1);
                        let shift = 6 - rem;
                        let lo = (xp << shift) as usize;
                        let half = 1usize << (shift - 1);
                        m0 = self.u_pref[lo + half] - self.u_pref[lo];
                        m1 = self.u_pref[lo + (half << 1)] - self.u_pref[lo + half];
                    }
                }
            }
            (m0 as f64, m1 as f64)
        };
        let ue = self.u_ends;
        let un = if start && !self.flag { self.none as f64 } else { 0.0 };
        // per symbol class: (mass for bit 0, mass for bit 1) given the masses of codes (c0m, c1m), ends and NONE
        let split = |c0m: f64, c1m: f64, e: f64, none: f64| -> (f64, f64) {
            match (start, bp) {
                (true, 0) => (none, c0m + c1m),
                (true, _) => (c0m, c1m),
                (false, 0) => (e * mr, c0m + c1m + e * r),
                (false, 1) => (e * r, c0m + c1m),
                (false, _) => (c0m, c1m),
            }
        };
        let tot = self.u_tot;
        let (a, b) = split(u0, u1, ue, un);
        let mut p = (a / tot, b / tot);
        let mut outs = [0i32; NIN];
        let sq = |p: (f64, f64)| -> i32 {
            let s = p.0 + p.1;
            if s <= 0.0 {
                return 0;
            }
            let q = ((p.1 / s) * 4096.0) as i32;
            stretch(q.clamp(1, 4095))
        };
        outs[0] = sq(p);
        let sh_part = 8 - bp;
        let sh_bit = 7 - bp;
        for o in 0..ORD {
            let bn = self.c_n[o];
            if bn == 0 {
                continue;
            }
            let (mut c0m, mut c1m) = (0u64, 0u64);
            let m = self.c_m[o] as usize;
            for j in 0..m {
                let (nb, cnt) = unsafe { *self.c_ent[o].get_unchecked(j) };
                let nbu = nb as u32;
                if nbu >> sh_part != part {
                    continue;
                }
                if nbu >> sh_bit & 1 != 0 {
                    c1m += cnt as u64;
                } else {
                    c0m += cnt as u64;
                }
            }
            let (a, b) = split(c0m as f64, c1m as f64, self.c_e[o] as f64, self.c_none[o] as f64);
            let n = bn as f64;
            let uf = self.c_u[o] as f64;
            p = ((a + uf * p.0) / (n + uf), (b + uf * p.1) / (n + uf));
            outs[o + 1] = sq(p);
        }
        self.out = outs;
        outs
    }
}

impl crate::cm::snap::Snap for TokPm {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        for t in self.tabs.iter_mut() {
            t.snap(s);
        }
        for t in self.tot.iter_mut() {
            t.snap(s);
        }
        for t in self.end.iter_mut() {
            t.snap(s);
        }
        crate::snap_fields!(self, s, bits, none, all, hist, cur, clen, word, inword, at_start, flag, r_n, r_d, pend_end, esc, out);
        self.locate();
    }
}

impl crate::cm::snap::Snap for Box<TokPm> {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        (**self).snap(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uni_range_matches_full_scan() {
        let mut t = TokPm::new(12);
        // populate level 0 and level 1 with distinct weights
        for x in 0..64u32 {
            t.tot[0][x as usize] = x * 3 + 1;
            t.tot[1][5 * 64 + x as usize] = x * 7 + 2;
        }
        t.end[0][5] = 42;
        for (pre, k) in [(0u32, 0u32), (0x85u32, 1u32)] {
            let base = if k == 0 { 0x80u32 } else { 0xC0 };
            let node = if k == 0 { 0usize } else { 5usize };
            for bp in 0..=7u32 {
                for part in 0..(1u32 << bp) {
                    let (mut r0, mut r1) = (0u64, 0u64);
                    for x in 0..64u32 {
                        let byte = base | x;
                        if byte >> (8 - bp) != part { continue; }
                        let c = t.tot[k as usize][node * 64 + x as usize] as u64;
                        if byte >> (7 - bp) & 1 != 0 { r1 += c; } else { r0 += c; }
                    }
                    let re = if k == 0 { 0.0 } else { t.end[k as usize - 1][node] as f64 };
                    assert_eq!(t.uni(pre, k, part, bp), (r0 as f64, r1 as f64, re), "k={k} bp={bp} part={part}");
                }
            }
        }
    }
}
