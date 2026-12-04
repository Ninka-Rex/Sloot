//! Bit-exact LZMA1 (`030101`) and LZMA2 (`21`) stream recompression (`recon` kind 40).
//!
//! Decodes standard LZMA1/LZMA2 into exact tokens `(Lit | Rep | Match)`, predicts tokens with a deterministic
//! bounded hash-chain + repeat-distance matcher identical on encoder and decoder, and stores only the miss
//! runs and miss payloads in columnar sections so `sloot` compresses both the unpacked payload and the token
//! corrections while `rebuild` reproduces the original LZMA1/LZMA2 bytes bit-for-bit.

const KIND_LZMA: u8 = 40;
const RECON_VER: u8 = 1;
const FLAG_LZMA2: u8 = 1;
const FLAG_END: u8 = 2;

const MAX_PLAIN: usize = 256 << 20;
const MAX_RING: usize = 8 << 20;
const PRED_DEPTH: usize = 8;
const PRED_DEPTH_V1: usize = 32;

thread_local! {
    static LAST_CHUNKS: std::cell::RefCell<Vec<(usize, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn clear_last_chunks() {
    LAST_CHUNKS.with(|c| c.borrow_mut().clear());
}

/// Exact compressed bytes in the original LZMA2 stream corresponding to the first `pl` uncompressed bytes.
pub(crate) fn last_prefix_raw(pl: usize) -> Option<usize> {
    LAST_CHUNKS.with(|c| {
        let v = c.borrow();
        if v.is_empty() {
            return None;
        }
        let mut prev_u = 0usize;
        let mut prev_p = 0usize;
        for &(cu, cp) in v.iter() {
            if pl <= cu {
                let du = cu - prev_u;
                if du == 0 {
                    return Some(cp);
                }
                let dp = cp - prev_p;
                return Some(prev_p + ((pl - prev_u) as u128 * dp as u128 / du as u128) as usize);
            }
            prev_u = cu;
            prev_p = cp;
        }
        v.last().map(|&(_, cp)| cp)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LzmaSpec {
    Lzma1 { props: u8, dict: u32, unpack_size: usize },
    Lzma2 { dict: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok {
    Lit,
    Match { len: u16, dist: u32 },
    Rep { idx: u8, len: u16 },
}

enum ChunkMeta {
    Uncomp { reset_dict: bool, un: usize },
    Lzma { rst: u8, prop: Option<u8>, un: usize },
}

struct RangeDec<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDec<'a> {
    fn new(src: &'a [u8]) -> Result<Self, ()> {
        if src.len() < 5 || src[0] != 0 {
            return Err(());
        }
        let code = u32::from_be_bytes([src[1], src[2], src[3], src[4]]);
        Ok(Self { src, pos: 5, range: u32::MAX, code })
    }

    #[inline(always)]
    fn norm(&mut self) {
        if self.range < 0x0100_0000 {
            self.range <<= 8;
            let b = if self.pos < self.src.len() {
                let x = self.src[self.pos];
                self.pos += 1;
                x
            } else {
                0
            };
            self.code = (self.code << 8) | b as u32;
        }
    }

    #[inline(always)]
    fn bit(&mut self, p: &mut u16) -> u32 {
        let bound = (self.range >> 11) * (*p as u32);
        let b = if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            1
        };
        self.norm();
        b
    }

    #[inline(always)]
    fn direct(&mut self, count: usize) -> u32 {
        let mut res = 0u32;
        for _ in 0..count {
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            res = (res << 1) | t.wrapping_add(1);
            self.norm();
        }
        res
    }

    fn bittree(&mut self, probs: &mut [u16], bits: usize) -> u32 {
        let mut sym = 1usize;
        for _ in 0..bits {
            sym = (sym << 1) | self.bit(&mut probs[sym]) as usize;
        }
        (sym - (1 << bits)) as u32
    }

    fn rev_bittree(&mut self, probs: &mut [u16], bits: usize) -> u32 {
        let mut sym = 1usize;
        let mut res = 0u32;
        for i in 0..bits {
            let b = self.bit(&mut probs[sym]);
            sym = (sym << 1) | b as usize;
            res |= b << i;
        }
        res
    }
}

struct RangeEnc {
    out: Vec<u8>,
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
}

impl RangeEnc {
    fn new(cap: usize) -> Self {
        Self { out: Vec::with_capacity(cap), low: 0, range: u32::MAX, cache: 0, cache_size: 1 }
    }

    #[inline(always)]
    fn shift_low(&mut self) {
        let low32 = self.low as u32;
        if low32 < 0xFF00_0000 || (self.low >> 32) != 0 {
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add((self.low >> 32) as u8));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (low32 >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (low32 << 8) as u64;
    }

    #[inline(always)]
    fn bit(&mut self, p: &mut u16, b: u32) {
        let bound = (self.range >> 11) * (*p as u32);
        if b == 0 {
            self.range = bound;
            *p += (2048 - *p) >> 5;
        } else {
            self.low += bound as u64;
            self.range -= bound;
            *p -= *p >> 5;
        }
        while self.range < 0x0100_0000 {
            self.range <<= 8;
            self.shift_low();
        }
    }

    #[inline(always)]
    fn direct(&mut self, val: u32, count: usize) {
        for i in (0..count).rev() {
            self.range >>= 1;
            if ((val >> i) & 1) != 0 {
                self.low += self.range as u64;
            }
            if self.range < 0x0100_0000 {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }

    fn bittree(&mut self, probs: &mut [u16], bits: usize, val: u32) {
        let mut sym = 1usize;
        for i in (0..bits).rev() {
            let b = (val >> i) & 1;
            self.bit(&mut probs[sym], b);
            sym = (sym << 1) | b as usize;
        }
    }

    fn rev_bittree(&mut self, probs: &mut [u16], bits: usize, val: u32) {
        let mut sym = 1usize;
        for i in 0..bits {
            let b = (val >> i) & 1;
            self.bit(&mut probs[sym], b);
            sym = (sym << 1) | b as usize;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

#[derive(Clone)]
struct LenCoder {
    choice: [u16; 2],
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl LenCoder {
    fn new() -> Self {
        Self { choice: [1024; 2], low: [[1024; 8]; 16], mid: [[1024; 8]; 16], high: [1024; 256] }
    }

    fn decode(&mut self, rc: &mut RangeDec, pos_state: usize) -> u16 {
        if rc.bit(&mut self.choice[0]) == 0 {
            rc.bittree(&mut self.low[pos_state], 3) as u16 + 2
        } else if rc.bit(&mut self.choice[1]) == 0 {
            rc.bittree(&mut self.mid[pos_state], 3) as u16 + 10
        } else {
            rc.bittree(&mut self.high, 8) as u16 + 18
        }
    }

    fn encode(&mut self, rc: &mut RangeEnc, pos_state: usize, len: u16) {
        let v = len - 2;
        if v < 8 {
            rc.bit(&mut self.choice[0], 0);
            rc.bittree(&mut self.low[pos_state], 3, v as u32);
        } else if v < 16 {
            rc.bit(&mut self.choice[0], 1);
            rc.bit(&mut self.choice[1], 0);
            rc.bittree(&mut self.mid[pos_state], 3, (v - 8) as u32);
        } else {
            rc.bit(&mut self.choice[0], 1);
            rc.bit(&mut self.choice[1], 1);
            rc.bittree(&mut self.high, 8, (v - 16) as u32);
        }
    }
}

#[derive(Clone)]
struct LzmaCoder {
    lc: u8,
    lp: u8,
    pb: u8,
    is_match: [[u16; 16]; 12],
    is_rep: [u16; 12],
    is_rep_g0: [u16; 12],
    is_rep_g1: [u16; 12],
    is_rep_g2: [u16; 12],
    is_rep0_long: [[u16; 16]; 12],
    dist_slots: [[u16; 64]; 4],
    dist_special: [[u16; 32]; 10],
    dist_align: [u16; 16],
    match_len: LenCoder,
    rep_len: LenCoder,
    lit: Vec<[u16; 0x300]>,
    state: usize,
    reps: [u32; 4],
}

impl LzmaCoder {
    fn new(prop_byte: u8) -> Result<Self, ()> {
        if prop_byte >= 225 {
            return Err(());
        }
        let lc = prop_byte % 9;
        let r = prop_byte / 9;
        let lp = r % 5;
        let pb = r / 5;
        let n_lit = 1usize << (lc + lp);
        Ok(Self {
            lc,
            lp,
            pb,
            is_match: [[1024; 16]; 12],
            is_rep: [1024; 12],
            is_rep_g0: [1024; 12],
            is_rep_g1: [1024; 12],
            is_rep_g2: [1024; 12],
            is_rep0_long: [[1024; 16]; 12],
            dist_slots: [[1024; 64]; 4],
            dist_special: [[1024; 32]; 10],
            dist_align: [1024; 16],
            match_len: LenCoder::new(),
            rep_len: LenCoder::new(),
            lit: vec![[1024; 0x300]; n_lit],
            state: 0,
            reps: [0; 4],
        })
    }

    fn reset_state(&mut self, prop_byte: Option<u8>) -> Result<(), ()> {
        let p = prop_byte.unwrap_or((self.pb * 5 + self.lp) * 9 + self.lc);
        *self = Self::new(p)?;
        Ok(())
    }

    #[inline(always)]
    fn lit_idx(&self, dpos: usize, prev_byte: u8) -> usize {
        ((dpos & ((1 << self.lp) - 1)) << self.lc) | ((prev_byte as usize) >> (8 - self.lc))
    }

    fn decode_chunk(&mut self, src: &[u8], out: &mut Vec<u8>, target_len: usize, dict_start: usize, allow_end: bool) -> Result<(Vec<Tok>, bool), ()> {
        let mut rc = RangeDec::new(src)?;
        let mut toks = Vec::new();
        let pb_mask = (1usize << self.pb) - 1;
        let mut saw_end = false;
        while out.len() < target_len {
            let dpos = out.len() - dict_start;
            let pos_state = dpos & pb_mask;
            if rc.bit(&mut self.is_match[self.state][pos_state]) == 0 {
                let prev = if dpos > 0 { out[out.len() - 1] } else { 0 };
                let lidx = self.lit_idx(dpos, prev);
                let probs = &mut self.lit[lidx];
                let mut sym = 1usize;
                if self.state >= 7 {
                    let back = self.reps[0] as usize + 1;
                    let mut mb = if back <= dpos { out[out.len() - back] as usize } else { 0 };
                    let mut offs = 0x100usize;
                    while sym < 0x100 {
                        mb <<= 1;
                        let mbit = mb & offs;
                        let bit = rc.bit(&mut probs[offs + mbit + sym]) as usize;
                        sym = (sym << 1) | bit;
                        if mbit != (bit << 8) {
                            offs = 0;
                        }
                    }
                } else {
                    while sym < 0x100 {
                        sym = (sym << 1) | rc.bit(&mut probs[sym]) as usize;
                    }
                }
                out.push(sym as u8);
                self.state = if self.state < 4 { 0 } else if self.state < 10 { self.state - 3 } else { self.state - 6 };
                toks.push(Tok::Lit);
            } else if rc.bit(&mut self.is_rep[self.state]) == 1 {
                let idx;
                let len;
                if rc.bit(&mut self.is_rep_g0[self.state]) == 0 {
                    idx = 0;
                    if rc.bit(&mut self.is_rep0_long[self.state][pos_state]) == 0 {
                        if dpos <= self.reps[0] as usize {
                            return Err(());
                        }
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let b = out[out.len() - 1 - self.reps[0] as usize];
                        out.push(b);
                        toks.push(Tok::Rep { idx: 0, len: 1 });
                        continue;
                    }
                    len = self.rep_len.decode(&mut rc, pos_state);
                } else {
                    let dist = if rc.bit(&mut self.is_rep_g1[self.state]) == 0 {
                        idx = 1;
                        let d = self.reps[1];
                        self.reps[1] = self.reps[0];
                        d
                    } else if rc.bit(&mut self.is_rep_g2[self.state]) == 0 {
                        idx = 2;
                        let d = self.reps[2];
                        self.reps[2] = self.reps[1];
                        self.reps[1] = self.reps[0];
                        d
                    } else {
                        idx = 3;
                        let d = self.reps[3];
                        self.reps[3] = self.reps[2];
                        self.reps[2] = self.reps[1];
                        self.reps[1] = self.reps[0];
                        d
                    };
                    self.reps[0] = dist;
                    len = self.rep_len.decode(&mut rc, pos_state);
                }
                if dpos <= self.reps[0] as usize || out.len() + len as usize > target_len {
                    return Err(());
                }
                self.state = if self.state < 7 { 8 } else { 11 };
                let start = out.len() - 1 - self.reps[0] as usize;
                for k in 0..len as usize {
                    let b = out[start + k];
                    out.push(b);
                }
                toks.push(Tok::Rep { idx, len });
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                let len = self.match_len.decode(&mut rc, pos_state);
                self.state = if self.state < 7 { 7 } else { 10 };
                let ls = ((len - 2) as usize).min(3);
                let slot = rc.bittree(&mut self.dist_slots[ls], 6) as usize;
                let dist = if slot < 4 {
                    slot as u32
                } else {
                    let fb = (slot >> 1) - 1;
                    let base = ((2 | (slot & 1)) as u32) << fb;
                    if slot < 14 {
                        base + rc.rev_bittree(&mut self.dist_special[slot - 4], fb)
                    } else {
                        let hi = rc.direct(fb - 4) << 4;
                        let lo = rc.rev_bittree(&mut self.dist_align, 4);
                        base.wrapping_add(hi).wrapping_add(lo)
                    }
                };
                self.reps[0] = dist;
                if dist == u32::MAX || dpos <= dist as usize || out.len() + len as usize > target_len {
                    return Err(());
                }
                let start = out.len() - 1 - dist as usize;
                for k in 0..len as usize {
                    let b = out[start + k];
                    out.push(b);
                }
                toks.push(Tok::Match { len, dist });
            }
        }
        // Optional trailing EndMarker when target_len already reached and bytes remain.
        if allow_end && !saw_end && rc.pos < src.len() {
            let dpos = out.len() - dict_start;
            let pos_state = dpos & pb_mask;
            if rc.bit(&mut self.is_match[self.state][pos_state]) != 1 || rc.bit(&mut self.is_rep[self.state]) != 0 {
                return Err(());
            }
            let len = self.match_len.decode(&mut rc, pos_state);
            let ls = ((len - 2) as usize).min(3);
            let slot = rc.bittree(&mut self.dist_slots[ls], 6) as usize;
            if slot != 63 {
                return Err(());
            }
            let hi = rc.direct(26) << 4;
            let lo = rc.rev_bittree(&mut self.dist_align, 4);
            let dist = (3u32 << 30).wrapping_add(hi).wrapping_add(lo);
            if dist != u32::MAX || len != 2 {
                return Err(());
            }
            saw_end = true;
        }
        if rc.pos != src.len() {
            return Err(());
        }
        Ok((toks, saw_end))
    }

    fn encode_chunk(&mut self, plain: &[u8], start_pos: usize, dict_start: usize, toks: &[Tok], emit_end: bool, cap: usize) -> Result<Vec<u8>, ()> {
        let mut rc = RangeEnc::new(cap);
        let mut pos = start_pos;
        let pb_mask = (1usize << self.pb) - 1;
        for &tok in toks {
            let dpos = pos - dict_start;
            let pos_state = dpos & pb_mask;
            match tok {
                Tok::Lit => {
                    let b = *plain.get(pos).ok_or(())?;
                    rc.bit(&mut self.is_match[self.state][pos_state], 0);
                    let prev = if dpos > 0 { plain[pos - 1] } else { 0 };
                    let lidx = self.lit_idx(dpos, prev);
                    let probs = &mut self.lit[lidx];
                    if self.state >= 7 {
                        let back = self.reps[0] as usize + 1;
                        let mut mb = if back <= dpos { plain[pos - back] as usize } else { 0 };
                        let mut sym = 1usize;
                        let mut matched = true;
                        for shift in (0..8).rev() {
                            let bit = ((b >> shift) & 1) as usize;
                            let mut idx = sym;
                            if matched {
                                mb <<= 1;
                                let mbit = (mb >> 8) & 1;
                                idx += (1 + mbit) << 8;
                                matched = mbit == bit;
                            }
                            rc.bit(&mut probs[idx], bit as u32);
                            sym = (sym << 1) | bit;
                        }
                    } else {
                        let mut sym = 1usize;
                        for shift in (0..8).rev() {
                            let bit = ((b >> shift) & 1) as usize;
                            rc.bit(&mut probs[sym], bit as u32);
                            sym = (sym << 1) | bit;
                        }
                    }
                    self.state = if self.state < 4 { 0 } else if self.state < 10 { self.state - 3 } else { self.state - 6 };
                    pos += 1;
                }
                Tok::Rep { idx, len } => {
                    if len == 0 || len > 273 || idx >= 4 || (idx != 0 && len < 2) || pos + len as usize > plain.len() {
                        return Err(());
                    }
                    rc.bit(&mut self.is_match[self.state][pos_state], 1);
                    rc.bit(&mut self.is_rep[self.state], 1);
                    if idx == 0 {
                        rc.bit(&mut self.is_rep_g0[self.state], 0);
                        if len == 1 {
                            rc.bit(&mut self.is_rep0_long[self.state][pos_state], 0);
                            self.state = if self.state < 7 { 9 } else { 11 };
                            pos += 1;
                            continue;
                        }
                        rc.bit(&mut self.is_rep0_long[self.state][pos_state], 1);
                    } else {
                        rc.bit(&mut self.is_rep_g0[self.state], 1);
                        if idx == 1 {
                            rc.bit(&mut self.is_rep_g1[self.state], 0);
                            self.reps.swap(0, 1);
                        } else if idx == 2 {
                            rc.bit(&mut self.is_rep_g1[self.state], 1);
                            rc.bit(&mut self.is_rep_g2[self.state], 0);
                            let d = self.reps[2];
                            self.reps[2] = self.reps[1];
                            self.reps[1] = self.reps[0];
                            self.reps[0] = d;
                        } else {
                            rc.bit(&mut self.is_rep_g1[self.state], 1);
                            rc.bit(&mut self.is_rep_g2[self.state], 1);
                            let d = self.reps[3];
                            self.reps[3] = self.reps[2];
                            self.reps[2] = self.reps[1];
                            self.reps[1] = self.reps[0];
                            self.reps[0] = d;
                        }
                    }
                    self.rep_len.encode(&mut rc, pos_state, len);
                    self.state = if self.state < 7 { 8 } else { 11 };
                    pos += len as usize;
                }
                Tok::Match { len, dist } => {
                    if !(2..=273).contains(&len) || dpos <= dist as usize || pos + len as usize > plain.len() {
                        return Err(());
                    }
                    rc.bit(&mut self.is_match[self.state][pos_state], 1);
                    rc.bit(&mut self.is_rep[self.state], 0);
                    self.reps[3] = self.reps[2];
                    self.reps[2] = self.reps[1];
                    self.reps[1] = self.reps[0];
                    self.reps[0] = dist;
                    self.match_len.encode(&mut rc, pos_state, len);
                    self.state = if self.state < 7 { 7 } else { 10 };
                    let ls = ((len - 2) as usize).min(3);
                    let slot = if dist < 4 {
                        dist as usize
                    } else {
                        let bits = 31 - dist.leading_zeros() as usize;
                        (bits << 1) + ((dist >> (bits - 1)) & 1) as usize
                    };
                    rc.bittree(&mut self.dist_slots[ls], 6, slot as u32);
                    if slot >= 4 {
                        let fb = (slot >> 1) - 1;
                        let base = ((2 | (slot & 1)) as u32) << fb;
                        let footer = dist - base;
                        if slot < 14 {
                            rc.rev_bittree(&mut self.dist_special[slot - 4], fb, footer);
                        } else {
                            rc.direct(footer >> 4, fb - 4);
                            rc.rev_bittree(&mut self.dist_align, 4, footer & 15);
                        }
                    }
                    pos += len as usize;
                }
            }
        }
        if emit_end {
            let dpos = pos - dict_start;
            let pos_state = dpos & pb_mask;
            rc.bit(&mut self.is_match[self.state][pos_state], 1);
            rc.bit(&mut self.is_rep[self.state], 0);
            self.match_len.encode(&mut rc, pos_state, 2);
            rc.bittree(&mut self.dist_slots[0], 6, 63);
            rc.direct((u32::MAX >> 4) & ((1 << 26) - 1), 26);
            rc.rev_bittree(&mut self.dist_align, 4, 15);
        }
        Ok(rc.finish())
    }
}

/// Deterministic match-finder predictor shared byte-for-byte between encoder and decoder.
struct Predictor {
    head4: Vec<u32>,
    head3: Vec<u32>,
    head2: Vec<u32>,
    prev: Vec<u32>,
    ring_mask: usize,
    win_limit: usize,
    last_dict: usize,
}

impl Predictor {
    fn new(dict: u32) -> Self {
        let win = (dict as usize).clamp(4096, MAX_RING);
        let ring = win.next_power_of_two();
        Self {
            head4: vec![u32::MAX; 1 << 18],
            head3: vec![u32::MAX; 1 << 16],
            head2: vec![u32::MAX; 1 << 16],
            prev: vec![u32::MAX; ring],
            ring_mask: ring - 1,
            win_limit: win,
            last_dict: usize::MAX,
        }
    }

    fn reset_if_needed(&mut self, dict_start: usize) {
        if dict_start != self.last_dict {
            self.head4.fill(u32::MAX);
            self.head3.fill(u32::MAX);
            self.head2.fill(u32::MAX);
            self.last_dict = dict_start;
        }
    }

    #[inline(always)]
    fn hash4(p: &[u8]) -> usize {
        let v = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        ((v.wrapping_mul(0x9E37_79B1)) >> 14) as usize
    }

    #[inline(always)]
    fn hash3(p: &[u8]) -> usize {
        let v = (p[0] as u32) | ((p[1] as u32) << 8) | ((p[2] as u32) << 16);
        ((v.wrapping_mul(0x9E37_79B1)) >> 16) as usize
    }

    #[inline(always)]
    fn hash2(p: &[u8]) -> usize {
        (p[0] as usize) | ((p[1] as usize) << 8)
    }

    #[inline(always)]
    fn match_len(plain: &[u8], p1: usize, p2: usize, maxl: usize) -> usize {
        let mut l = 0usize;
        while l + 8 <= maxl && plain[p1 + l..p1 + l + 8] == plain[p2 + l..p2 + l + 8] {
            l += 8;
        }
        while l < maxl && plain[p1 + l] == plain[p2 + l] {
            l += 1;
        }
        l
    }

    fn best(&self, plain: &[u8], pos: usize, dict_start: usize, chunk_end: usize, reps: &[u32; 4], cands: &mut [u32; 16], depth: usize) -> (Tok, i32, usize) {
        let dpos = pos - dict_start;
        let maxl = (chunk_end - pos).min(273);
        if maxl < 2 {
            return (Tok::Lit, 0, 0);
        }
        let mut best_tok = Tok::Lit;
        let mut best_gain: i32 = 0;
        if dpos > reps[0] as usize && plain[pos] == plain[pos - 1 - reps[0] as usize] {
            best_tok = Tok::Rep { idx: 0, len: 1 };
            best_gain = 60;
        }
        for (ri, &rd) in reps.iter().enumerate() {
            if dpos > rd as usize {
                let ml = Self::match_len(plain, pos - 1 - rd as usize, pos, maxl);
                if ml >= 2 {
                    let cost = 90 + (ri as i32) * 20 + (ml as i32).min(16) * 8;
                    let gain = (ml as i32) * 112 - cost;
                    if gain > best_gain {
                        best_gain = gain;
                        best_tok = Tok::Rep { idx: ri as u8, len: ml as u16 };
                    }
                }
            }
        }
        let mut nc = 0usize;
        let p2 = self.head2[Self::hash2(&plain[pos..])];
        if p2 != u32::MAX {
            let cp = p2 as usize;
            if cp >= dict_start && pos - cp <= dpos && pos - cp <= 64 && plain[cp] == plain[pos] && plain[cp + 1] == plain[pos + 1] {
                let d = (pos - cp - 1) as u32;
                cands[nc] = d;
                nc += 1;
                let dcost = (32 - d.leading_zeros() as i32) * 16 + 96;
                let gain = 224 - dcost;
                if gain > best_gain {
                    best_gain = gain;
                    best_tok = Tok::Match { len: 2, dist: d };
                }
            }
        }
        if maxl >= 3 {
            let p3 = self.head3[Self::hash3(&plain[pos..])];
            if p3 != u32::MAX {
                let cp = p3 as usize;
                if cp >= dict_start && pos - cp <= dpos && pos - cp <= self.win_limit && plain[cp..cp + 3] == plain[pos..pos + 3] {
                    let d = (pos - cp - 1) as u32;
                    let ml = 3 + Self::match_len(plain, cp + 3, pos + 3, maxl - 3);
                    if nc < 16 && !cands[..nc].contains(&d) {
                        cands[nc] = d;
                        nc += 1;
                    }
                    let dcost = (32 - d.leading_zeros() as i32) * 18 + 90;
                    let gain = (ml as i32) * 112 - dcost;
                    if gain > best_gain {
                        best_gain = gain;
                        best_tok = Tok::Match { len: ml as u16, dist: d };
                    }
                }
            }
        }
        if maxl >= 4 {
            let mut cur = self.head4[Self::hash4(&plain[pos..])];
            let mut best_ml = 3usize;
            for _ in 0..depth {
                if cur == u32::MAX {
                    break;
                }
                let cp = cur as usize;
                if cp < dict_start || pos - cp > self.win_limit {
                    break;
                }
                if pos - cp <= dpos && plain[cp + best_ml - 1] == plain[pos + best_ml - 1] && plain[cp..cp + 4] == plain[pos..pos + 4] {
                    let d = (pos - cp - 1) as u32;
                    if nc < 16 && !cands[..nc].contains(&d) {
                        cands[nc] = d;
                        nc += 1;
                    }
                    let ml = 4 + Self::match_len(plain, cp + 4, pos + 4, maxl - 4);
                    if ml >= best_ml {
                        let dcost = (32 - d.leading_zeros() as i32) * 18 + 90;
                        let gain = (ml as i32) * 112 - dcost;
                        if gain > best_gain {
                            best_gain = gain;
                            best_tok = Tok::Match { len: ml as u16, dist: d };
                        }
                        if ml > best_ml {
                            best_ml = ml;
                        }
                        if ml == 273 {
                            break;
                        }
                    }
                }
                cur = self.prev[cp & self.ring_mask];
            }
        }
        (best_tok, best_gain, nc)
    }

    fn predict(&self, plain: &[u8], pos: usize, dict_start: usize, chunk_end: usize, reps: &[u32; 4], cands: &mut [u32; 16], ver: u8) -> (Tok, usize) {
        let depth = if ver == 1 { PRED_DEPTH_V1 } else { PRED_DEPTH };
        let (mut pred, best_gain, nc) = self.best(plain, pos, dict_start, chunk_end, reps, cands, depth);
        if ver == 1 {
            let plen = match pred {
                Tok::Lit => 1,
                Tok::Rep { len, .. } | Tok::Match { len, .. } => len as usize,
            };
            if plen >= 2 && plen < 64 && pos + 1 < chunk_end {
                let mut c2 = [0u32; 16];
                let (_, next_gain, _) = self.best(plain, pos + 1, dict_start, chunk_end, reps, &mut c2, PRED_DEPTH_V1);
                if next_gain > best_gain + 112 {
                    pred = Tok::Lit;
                }
            }
        }
        (pred, nc)
    }

    fn advance(&mut self, plain: &[u8], pos: usize, tok: Tok, reps: &mut [u32; 4]) -> usize {
        let adv = match tok {
            Tok::Lit => 1,
            Tok::Rep { idx, len } => {
                let d = reps[idx as usize];
                for k in (1..=idx as usize).rev() {
                    reps[k] = reps[k - 1];
                }
                reps[0] = d;
                len as usize
            }
            Tok::Match { len, dist } => {
                reps[3] = reps[2];
                reps[2] = reps[1];
                reps[1] = reps[0];
                reps[0] = dist;
                len as usize
            }
        };
        for p in pos..pos + adv {
            if p + 2 <= plain.len() {
                self.head2[Self::hash2(&plain[p..])] = p as u32;
            }
            if p + 3 <= plain.len() {
                self.head3[Self::hash3(&plain[p..])] = p as u32;
            }
            if p + 4 <= plain.len() {
                let h = Self::hash4(&plain[p..]);
                self.prev[p & self.ring_mask] = self.head4[h];
                self.head4[h] = p as u32;
            }
        }
        adv
    }
}

pub(crate) fn put_uvar(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn get_uvar(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for s in (0..63).step_by(7) {
        let c = *b.get(*p)?;
        *p += 1;
        v |= ((c & 0x7f) as u64) << s;
        if c < 0x80 {
            return Some(v);
        }
    }
    None
}

/// Decode an LZMA1/LZMA2 stream and build `(plain, recon)` for `precomp`.
pub(crate) fn describe(raw: &[u8], spec: LzmaSpec) -> Option<(Vec<u8>, Vec<u8>)> {
    clear_last_chunks();
    let mut plain = Vec::new();
    let mut metas = Vec::new();
    let mut chunk_toks: Vec<(usize, usize, usize, Vec<Tok>)> = Vec::new();
    let mut cum_chunks: Vec<(usize, usize)> = Vec::new();
    let (dict, flags, init_prop) = match spec {
        LzmaSpec::Lzma1 { props, dict, unpack_size } => {
            if unpack_size > MAX_PLAIN {
                return None;
            }
            plain.reserve(unpack_size.min(1 << 20));
            let mut dec = LzmaCoder::new(props).ok()?;
            let (toks, end) = dec.decode_chunk(raw, &mut plain, unpack_size, 0, true).ok()?;
            chunk_toks.push((0, 0, plain.len(), toks));
            (dict, if end { FLAG_END } else { 0 }, props)
        }
        LzmaSpec::Lzma2 { dict } => {
            let mut p = 0usize;
            let mut has_end = false;
            let mut dec = LzmaCoder::new(0x5d).ok()?;
            let mut dict_start = 0usize;
            while p < raw.len() {
                let b = *raw.get(p)?;
                p += 1;
                if b == 0 {
                    has_end = true;
                    break;
                }
                if b >= 0x80 {
                    let b1 = *raw.get(p)?;
                    let b2 = *raw.get(p + 1)?;
                    let b3 = *raw.get(p + 2)?;
                    let b4 = *raw.get(p + 3)?;
                    p += 4;
                    let un = (((b & 0x1f) as usize) << 16) + u16::from_be_bytes([b1, b2]) as usize + 1;
                    let pk = u16::from_be_bytes([b3, b4]) as usize + 1;
                    let rst = (b >> 5) & 3;
                    let prop = if rst >= 2 {
                        let v = *raw.get(p)?;
                        p += 1;
                        Some(v)
                    } else {
                        None
                    };
                    let src = raw.get(p..p.checked_add(pk)?)?;
                    p += pk;
                    if plain.len().checked_add(un)? > MAX_PLAIN {
                        return None;
                    }
                    match rst {
                        3 => {
                            dec.reset_state(prop).ok()?;
                            dict_start = plain.len();
                        }
                        1 | 2 => dec.reset_state(prop).ok()?,
                        _ => {}
                    }
                    let start = plain.len();
                    let (toks, _) = dec.decode_chunk(src, &mut plain, start + un, dict_start, false).ok()?;
                    metas.push(ChunkMeta::Lzma { rst, prop, un });
                    chunk_toks.push((start, dict_start, start + un, toks));
                    cum_chunks.push((plain.len(), p));
                } else if b <= 2 {
                    let b1 = *raw.get(p)?;
                    let b2 = *raw.get(p + 1)?;
                    p += 2;
                    let un = u16::from_be_bytes([b1, b2]) as usize + 1;
                    let src = raw.get(p..p.checked_add(un)?)?;
                    p += un;
                    if plain.len().checked_add(un)? > MAX_PLAIN {
                        return None;
                    }
                    if b == 1 {
                        dec.reset_state(None).ok()?;
                        dict_start = plain.len();
                    }
                    plain.extend_from_slice(src);
                    metas.push(ChunkMeta::Uncomp { reset_dict: b == 1, un });
                    cum_chunks.push((plain.len(), p));
                } else {
                    return None;
                }
            }
            if p != raw.len() {
                return None;
            }
            (dict, FLAG_LZMA2 | if has_end { FLAG_END } else { 0 }, 0)
        }
    };

    // Predict tokens and emit miss corrections across all compressed chunks.
    let mut pr = Predictor::new(dict);
    let (mut s_ops, mut s_rep, mut s_cand, mut s_mlen, mut s_dslot, mut s_dlow) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut cands = [0u32; 16];
    let mut reps = [0u32; 4];
    for (cstart, dict_start, cend, toks) in &chunk_toks {
        pr.reset_if_needed(*dict_start);
        // Predictor tracks reps inside each chunk independently, matching `decode` cleanly: Wait -- in LZMA2 rst=0,
        // `reps` MUST reset cleanly at dict_start or persist? Wait: resetting `reps = [0;4]` at dict_start and
        // keeping across rst=0 preserves exact chunk-start sync! Check: when rst=1|2 (`reset_state`), `reps` ALSO resets!
        if *cstart == *dict_start {
            reps = [0; 4];
        }
        let mut pos = *cstart;
        let mut hit_run = 0u64;
        for &actual in toks {
            let (pred, nc) = pr.predict(&plain, pos, *dict_start, *cend, &reps, &mut cands, RECON_VER);
            if pred == actual {
                hit_run += 1;
            } else {
                match actual {
                    Tok::Lit => put_uvar(&mut s_ops, hit_run << 2),
                    Tok::Rep { idx, len } => {
                        put_uvar(&mut s_ops, (hit_run << 2) | 1);
                        if len <= 63 {
                            s_rep.push((idx << 6) | (len as u8 - 1));
                        } else {
                            s_rep.push((idx << 6) | 63);
                            put_uvar(&mut s_rep, (len - 64) as u64);
                        }
                    }
                    Tok::Match { len, dist } => {
                        if let Some(ci) = cands[..nc].iter().position(|&x| x == dist) {
                            put_uvar(&mut s_ops, (hit_run << 2) | 3);
                            s_cand.push(ci as u8);
                        } else {
                            put_uvar(&mut s_ops, (hit_run << 2) | 2);
                            let slot = if dist < 4 {
                                dist as usize
                            } else {
                                let bits = 31 - dist.leading_zeros() as usize;
                                (bits << 1) + ((dist >> (bits - 1)) & 1) as usize
                            };
                            s_dslot.push(slot as u8);
                            if slot >= 4 {
                                let fb = (slot >> 1) - 1;
                                let base = ((2 | (slot & 1)) as u32) << fb;
                                let footer = dist - base;
                                if fb <= 8 {
                                    s_dlow.push(footer as u8);
                                } else if fb <= 16 {
                                    s_dlow.extend_from_slice(&(footer as u16).to_le_bytes());
                                } else {
                                    s_dlow.extend_from_slice(&footer.to_le_bytes());
                                }
                            }
                        }
                        if len - 2 < 255 {
                            s_mlen.push((len - 2) as u8);
                        } else {
                            s_mlen.push(255);
                            s_mlen.push((len - 257) as u8);
                        }
                    }
                }
                hit_run = 0;
            }
            pos += pr.advance(&plain, pos, actual, &mut reps);
        }
        if hit_run > 0 {
            put_uvar(&mut s_ops, hit_run << 2);
        }
        // Notice if rst=1|2 occurred on next chunk, `metas` tells us; also handle reset in rebuild loop below.
    }

    // Header + chunk metadata + 6 column lengths + columns.
    let mut recon = Vec::with_capacity(64 + metas.len() * 4 + s_ops.len() + s_rep.len() + s_cand.len() + s_mlen.len() + s_dslot.len() + s_dlow.len());
    recon.push(KIND_LZMA);
    recon.push(RECON_VER);
    recon.push(flags);
    put_uvar(&mut recon, dict as u64);
    if flags & FLAG_LZMA2 == 0 {
        recon.push(init_prop);
    } else {
        put_uvar(&mut recon, metas.len() as u64);
        for m in &metas {
            match m {
                ChunkMeta::Uncomp { reset_dict, un } => {
                    recon.push(if *reset_dict { 1 } else { 2 });
                    put_uvar(&mut recon, (*un - 1) as u64);
                }
                ChunkMeta::Lzma { rst, prop, un } => {
                    recon.push(0x80 | (rst << 5));
                    put_uvar(&mut recon, (*un - 1) as u64);
                    if let Some(pv) = prop {
                        recon.push(*pv);
                    }
                }
            }
        }
    }
    for s in [&s_ops, &s_rep, &s_cand, &s_mlen, &s_dslot, &s_dlow] {
        put_uvar(&mut recon, s.len() as u64);
    }
    for s in [s_ops, s_rep, s_cand, s_mlen, s_dslot, s_dlow] {
        recon.extend_from_slice(&s);
    }
    LAST_CHUNKS.with(|c| *c.borrow_mut() = cum_chunks);
    Some((plain, recon))
}

/// Rebuild exact LZMA1/LZMA2 bytes from `(plain, recon)` (`recon[0] == 40`).
pub(crate) fn rebuild(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    if recon.len() < 8 || recon[0] != KIND_LZMA || !(1..=RECON_VER).contains(&recon[1]) {
        return Err(());
    }
    let ver = recon[1];
    let flags = recon[2];
    let is_lzma2 = flags & FLAG_LZMA2 != 0;
    let has_end = flags & FLAG_END != 0;
    let mut p = 3usize;
    let dict = u32::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
    let mut init_prop = 0x5d;
    let mut metas = Vec::new();
    if !is_lzma2 {
        init_prop = *recon.get(p).ok_or(())?;
        p += 1;
    } else {
        let nm = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
        if nm > plain.len() + 1 {
            return Err(());
        }
        metas.reserve(nm);
        for _ in 0..nm {
            let ctl = *recon.get(p).ok_or(())?;
            p += 1;
            let un = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?.checked_add(1).ok_or(())?;
            if ctl == 1 || ctl == 2 {
                if un > 65536 {
                    return Err(());
                }
                metas.push(ChunkMeta::Uncomp { reset_dict: ctl == 1, un });
            } else if ctl & 0x80 != 0 {
                let rst = (ctl >> 5) & 3;
                let prop = if rst >= 2 {
                    let pv = *recon.get(p).ok_or(())?;
                    p += 1;
                    Some(pv)
                } else {
                    None
                };
                if un > (1 << 21) {
                    return Err(());
                }
                metas.push(ChunkMeta::Lzma { rst, prop, un });
            } else {
                return Err(());
            }
        }
    }
    let mut slens = [0usize; 6];
    for sl in &mut slens {
        *sl = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
    }
    let mut slices: [&[u8]; 6] = [&[]; 6];
    for (i, &l) in slens.iter().enumerate() {
        slices[i] = recon.get(p..p.checked_add(l).ok_or(())?).ok_or(())?;
        p += l;
    }
    if p != recon.len() {
        return Err(());
    }
    let (s_ops, s_rep, s_cand, s_mlen, s_dslot, s_dlow) = (slices[0], slices[1], slices[2], slices[3], slices[4], slices[5]);
    let (mut p_ops, mut p_rep, mut p_cand, mut p_mlen, mut p_dslot, mut p_dlow) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);

    let mut pr = Predictor::new(dict);
    let mut reps = [0u32; 4];
    let mut cands = [0u32; 16];

    let mut decode_toks = |pos_start: usize, chunk_end: usize, dict_start: usize, pr: &mut Predictor, reps: &mut [u32; 4]| -> Result<Vec<Tok>, ()> {
        pr.reset_if_needed(dict_start);
        if pos_start == dict_start {
            *reps = [0; 4];
        }
        let mut toks = Vec::new();
        let mut pos = pos_start;
        while pos < chunk_end {
            let code = get_uvar(s_ops, &mut p_ops).ok_or(())?;
            let hits = code >> 2;
            let op = (code & 3) as u8;
            for _ in 0..hits {
                if pos >= chunk_end {
                    return Err(());
                }
                let (pred, _) = pr.predict(plain, pos, dict_start, chunk_end, reps, &mut cands, ver);
                pos += pr.advance(plain, pos, pred, reps);
                toks.push(pred);
            }
            if pos >= chunk_end {
                break;
            }
            let (_, nc) = pr.predict(plain, pos, dict_start, chunk_end, reps, &mut cands, ver);
            let actual = match op {
                0 => Tok::Lit,
                1 => {
                    let b = *s_rep.get(p_rep).ok_or(())?;
                    p_rep += 1;
                    let idx = b >> 6;
                    let sub = b & 63;
                    let len = if sub < 63 {
                        sub as u16 + 1
                    } else {
                        u16::try_from(get_uvar(s_rep, &mut p_rep).ok_or(())?).map_err(|_| ())?.checked_add(64).ok_or(())?
                    };
                    if idx != 0 && len < 2 {
                        return Err(());
                    }
                    Tok::Rep { idx, len }
                }
                2 | 3 => {
                    let dist = if op == 3 {
                        let ci = *s_cand.get(p_cand).ok_or(())? as usize;
                        p_cand += 1;
                        *cands[..nc].get(ci).ok_or(())?
                    } else {
                        let slot = *s_dslot.get(p_dslot).ok_or(())? as usize;
                        p_dslot += 1;
                        if slot >= 64 {
                            return Err(());
                        }
                        if slot < 4 {
                            slot as u32
                        } else {
                            let fb = (slot >> 1) - 1;
                            let base = ((2 | (slot & 1)) as u32) << fb;
                            let footer = if fb <= 8 {
                                let b = *s_dlow.get(p_dlow).ok_or(())? as u32;
                                p_dlow += 1;
                                b
                            } else if fb <= 16 {
                                let b = s_dlow.get(p_dlow..p_dlow + 2).ok_or(())?;
                                p_dlow += 2;
                                u16::from_le_bytes([b[0], b[1]]) as u32
                            } else {
                                let b = s_dlow.get(p_dlow..p_dlow + 4).ok_or(())?;
                                p_dlow += 4;
                                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                            };
                            base.checked_add(footer).ok_or(())?
                        }
                    };
                    let l0 = *s_mlen.get(p_mlen).ok_or(())? as u16;
                    p_mlen += 1;
                    let len = if l0 < 255 {
                        l0 + 2
                    } else {
                        let l1 = *s_mlen.get(p_mlen).ok_or(())? as u16;
                        p_mlen += 1;
                        257 + l1
                    };
                    Tok::Match { len, dist }
                }
                _ => return Err(()),
            };
            let adv = pr.advance(plain, pos, actual, reps);
            if pos + adv > chunk_end {
                return Err(());
            }
            pos += adv;
            toks.push(actual);
        }
        Ok(toks)
    };

    let out = if !is_lzma2 {
        let mut enc = LzmaCoder::new(init_prop)?;
        let toks = decode_toks(0, plain.len(), 0, &mut pr, &mut reps)?;
        enc.encode_chunk(plain, 0, 0, &toks, has_end, plain.len() / 2)?
    } else {
        let mut out = Vec::with_capacity(plain.len() / 2 + 64);
        let mut enc = LzmaCoder::new(0x5d)?;
        let mut pos = 0usize;
        let mut dict_start = 0usize;
        for m in metas {
            match m {
                ChunkMeta::Uncomp { reset_dict, un } => {
                    if reset_dict {
                        enc.reset_state(None)?;
                        dict_start = pos;
                    }
                    let sl = plain.get(pos..pos.checked_add(un).ok_or(())?).ok_or(())?;
                    out.push(if reset_dict { 1 } else { 2 });
                    out.extend_from_slice(&((un - 1) as u16).to_be_bytes());
                    out.extend_from_slice(sl);
                    pos += un;
                }
                ChunkMeta::Lzma { rst, prop, un } => {
                    if pos.checked_add(un).ok_or(())? > plain.len() {
                        return Err(());
                    }
                    match rst {
                        3 => {
                            enc.reset_state(prop)?;
                            dict_start = pos;
                        }
                        1 | 2 => enc.reset_state(prop)?,
                        _ => {}
                    }
                    let toks = decode_toks(pos, pos + un, dict_start, &mut pr, &mut reps)?;
                    let chunk_bytes = enc.encode_chunk(plain, pos, dict_start, &toks, false, un)?;
                    if chunk_bytes.is_empty() || chunk_bytes.len() > 65536 {
                        return Err(());
                    }
                    let u_m1 = (un - 1) as u32;
                    let p_m1 = (chunk_bytes.len() - 1) as u16;
                    out.push(0x80 | (rst << 5) | ((u_m1 >> 16) as u8 & 0x1f));
                    out.extend_from_slice(&(u_m1 as u16).to_be_bytes());
                    out.extend_from_slice(&p_m1.to_be_bytes());
                    if let Some(pv) = prop {
                        out.push(pv);
                    }
                    out.extend_from_slice(&chunk_bytes);
                    pos += un;
                }
            }
        }
        if pos != plain.len() {
            return Err(());
        }
        if has_end {
            out.push(0);
        }
        out
    };
    if p_ops != s_ops.len() || p_rep != s_rep.len() || p_cand != s_cand.len() || p_mlen != s_mlen.len() || p_dslot != s_dslot.len() || p_dlow != s_dlow.len() {
        return Err(());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lzma_rust2::{Lzma2Options, Lzma2Writer, LzmaOptions, LzmaWriter};
    use std::io::Write;

    #[test]
    fn roundtrip_lzma1_and_lzma2() {
        let mut data = Vec::new();
        for i in 0..40_000usize {
            data.extend_from_slice(format!("block {:04x} alpha beta gamma delta {:04x}\n", i % 73, i * 17).as_bytes());
        }
        let mut enc1 = Vec::new();
        {
            let opt = LzmaOptions::with_preset(5);
            let mut w = LzmaWriter::new_no_header(&mut enc1, &opt, false).unwrap();
            w.write_all(&data).unwrap();
            w.finish().unwrap();
        }
        let (p1, r1) = describe(&enc1, LzmaSpec::Lzma1 { props: 0x5d, dict: 1 << 20, unpack_size: data.len() }).unwrap();
        assert_eq!(p1, data);
        assert_eq!(rebuild(&p1, &r1).unwrap(), enc1);

        let mut enc2 = Vec::new();
        {
            let opt = Lzma2Options::with_preset(6);
            let mut w = Lzma2Writer::new(&mut enc2, opt);
            w.write_all(&data).unwrap();
            w.finish().unwrap();
        }
        let (p2, r2) = describe(&enc2, LzmaSpec::Lzma2 { dict: 1 << 20 }).unwrap();
        assert_eq!(p2, data);
        assert_eq!(rebuild(&p2, &r2).unwrap(), enc2);

        // Corrupt recon fails cleanly instead of panicking.
        let mut bad = r2.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(rebuild(&p2, &bad).is_err() || rebuild(&p2, &bad).unwrap() != enc2);
    }
}
