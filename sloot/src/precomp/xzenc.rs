//! The LZMA2 encoder of XZ Utils' liblzma 5.8 at preset 6, in Rust: the same bytes for the same input and
//! dictionary size. That is the setting most `.xz` data is made with (squashfs filesystems among it), so a block
//! can be remade from its contents alone.
//!
//! A port of `lzma2_encoder.c`, `lzma_encoder.c`, `lzma_encoder_optimum_normal.c`, the BT4 finder of
//! `lz_encoder_mf.c`, `range_encoder.h` and `price.h` (0BSD, by Lasse Collin and Igor Pavlov), narrowed to preset 6:
//! lc 3, lp 0, pb 2, nice length 64, BT4, normal mode. Names and the order of work follow the C, because the output
//! depends on both: a price table refreshed one symbol early gives other bytes.

/// The settings of liblzma's normal mode (BT4 match finder) that the presets differ in: the nice length, and the
/// depth of the tree search.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Params {
    pub nice: usize,
    pub depth: u32,
}

/// How many codes `params` knows.
pub const CODES: u8 = 5;

/// The settings by code: 0 presets 6 to 9 (they differ in the dictionary only), 1 preset 4, 2 preset 5, 3 presets 3
/// and 5 with the extreme flag, 4 the other presets with it. The depth is the preset's, or from the nice length when
/// it is 0 (16 + nice / 2).
pub fn params(code: u8) -> Option<Params> {
    let (nice, depth) = match code {
        0 => (64, 0),
        1 => (16, 0),
        2 => (32, 0),
        3 => (192, 0),
        4 => (273, 512),
        _ => return None,
    };
    Some(Params { nice, depth: if depth == 0 { 16 + nice as u32 / 2 } else { depth } })
}
const LC: u32 = 3;
const PB: u32 = 2;
const POS_MASK: u32 = (1 << PB) - 1;
const OPTS: usize = 1 << 12;
const REPS: usize = 4;
const STATES: usize = 12;
const LIT_STATES: usize = 7;
const MATCH_LEN_MIN: usize = 2;
const MATCH_LEN_MAX: usize = 273;
const DIST_STATES: usize = 4;
const DIST_SLOTS: usize = 64;
const DIST_MODEL_START: usize = 4;
const DIST_MODEL_END: usize = 14;
const FULL_DISTANCES: usize = 128;
const ALIGN_BITS: u32 = 4;
const ALIGN_SIZE: usize = 16;
const MAX_TABLE: usize = MATCH_LEN_MAX + 1 - MATCH_LEN_MIN;
const INFINITY_PRICE: u32 = 1 << 30;
const CHUNK_MAX: usize = 1 << 16;
const UNCOMPRESSED_MAX: usize = 1 << 21;
/// `back` of a literal.
const LITERAL: u32 = u32::MAX;

// every probability lives in one array; these are the offsets
const IS_MATCH: usize = 0; // [state][pos_state]
const IS_REP: usize = IS_MATCH + STATES * 16;
const IS_REP0: usize = IS_REP + STATES;
const IS_REP1: usize = IS_REP0 + STATES;
const IS_REP2: usize = IS_REP1 + STATES;
const IS_REP0_LONG: usize = IS_REP2 + STATES; // [state][pos_state]
const DIST_SLOT: usize = IS_REP0_LONG + STATES * 16; // [dist_state][64]
const DIST_SPECIAL: usize = DIST_SLOT + DIST_STATES * DIST_SLOTS;
const DIST_ALIGN: usize = DIST_SPECIAL + FULL_DISTANCES - DIST_MODEL_END;
// a length coder: choice, choice2, low [pos_state][8], mid [pos_state][8], high [256]
const LEN_SIZE: usize = 2 + 16 * 8 + 16 * 8 + 256;
const MATCH_LEN: usize = DIST_ALIGN + ALIGN_SIZE;
const REP_LEN: usize = MATCH_LEN + LEN_SIZE;
const LITERALS: usize = REP_LEN + LEN_SIZE;
const PROBS: usize = LITERALS + (0x300 << LC);

#[rustfmt::skip]
const PRICES: [u8; 128] = [
    128, 103,  91,  84,  78,  73,  69,  66,  63,  61,  58,  56,  54,  52,  51,  49,
     48,  46,  45,  44,  43,  42,  41,  40,  39,  38,  37,  36,  35,  34,  34,  33,
     32,  31,  31,  30,  29,  29,  28,  28,  27,  26,  26,  25,  25,  24,  24,  23,
     23,  22,  22,  22,  21,  21,  20,  20,  19,  19,  19,  18,  18,  17,  17,  17,
     16,  16,  16,  15,  15,  15,  14,  14,  14,  13,  13,  13,  12,  12,  12,  11,
     11,  11,  11,  10,  10,  10,  10,   9,   9,   9,   9,   8,   8,   8,   8,   7,
      7,   7,   7,   6,   6,   6,   6,   5,   5,   5,   5,   5,   4,   4,   4,   4,
      3,   3,   3,   3,   3,   2,   2,   2,   2,   2,   2,   1,   1,   1,   1,   1,
];

#[inline]
fn price(p: u16, bit: u32) -> u32 {
    PRICES[(((p as u32 ^ (0u32.wrapping_sub(bit) & 2047)) >> 4) & 127) as usize] as u32
}
#[inline]
fn price0(p: u16) -> u32 {
    price(p, 0)
}
#[inline]
fn price1(p: u16) -> u32 {
    price(p, 1)
}

fn tree_price(probs: &[u16], base: usize, bits: u32, symbol: u32) -> u32 {
    let mut s = symbol + (1 << bits);
    let mut total = 0;
    loop {
        let bit = s & 1;
        s >>= 1;
        total += price(probs[base + s as usize], bit);
        if s == 1 {
            return total;
        }
    }
}

/// Reverse bit tree whose node `m` (from 1) is `probs[base + m - 1]`.
fn rtree_price(probs: &[u16], base: usize, bits: u32, mut symbol: u32) -> u32 {
    let (mut m, mut total) = (1usize, 0);
    for _ in 0..bits {
        let bit = symbol & 1;
        symbol >>= 1;
        total += price(probs[base + m - 1], bit);
        m = (m << 1) + bit as usize;
    }
    total
}

fn dist_slot(dist: u32) -> usize {
    if dist < 4 {
        dist as usize
    } else {
        let n = 31 - dist.leading_zeros();
        ((n << 1) + ((dist >> (n - 1)) & 1)) as usize
    }
}

fn dist_state(len: usize) -> usize {
    if len < DIST_STATES + MATCH_LEN_MIN { len - MATCH_LEN_MIN } else { DIST_STATES - 1 }
}

fn after_literal(s: usize) -> usize {
    if s <= 3 { 0 } else if s <= 9 { s - 3 } else { s - 6 }
}
fn after_match(s: usize) -> usize {
    if s < LIT_STATES { 7 } else { 10 }
}
fn after_long_rep(s: usize) -> usize {
    if s < LIT_STATES { 8 } else { 11 }
}
fn after_short_rep(s: usize) -> usize {
    if s < LIT_STATES { 9 } else { 11 }
}

/// How many bytes at `a` and `b` agree, counting from `len` (already known equal) up to `limit`.
#[inline]
fn same(buf: &[u8], a: usize, b: usize, mut len: usize, limit: usize) -> usize {
    while len + 8 <= limit {
        let (Some(x), Some(y)) = (buf[a + len..].first_chunk::<8>(), buf[b + len..].first_chunk::<8>()) else { break };
        let (x, y) = (u64::from_le_bytes(*x), u64::from_le_bytes(*y));
        if x != y {
            return len + ((x ^ y).trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    while len < limit && buf[a + len] == buf[b + len] {
        len += 1;
    }
    len
}

#[derive(Clone, Copy, Default)]
struct Match {
    len: usize,
    dist: u32,
}

/// The BT4 match finder over the whole input.
struct Finder<'a> {
    buf: &'a [u8],
    read_pos: usize,
    read_ahead: usize,
    hash: Vec<u32>,
    son: Vec<u32>,
    hash_mask: u32,
    cyclic_pos: usize,
    cyclic_size: usize,
    crc: [u32; 256],
    nice: usize,
    depth: u32,
}

const HASH_2: usize = 1 << 10;
const HASH_3: usize = 1 << 16;

impl<'a> Finder<'a> {
    fn new(buf: &'a [u8], dict: u32, params: Params) -> Self {
        let mut hs = dict - 1;
        for s in [1, 2, 4, 8] {
            hs |= hs >> s;
        }
        hs >>= 1;
        hs |= 0xFFFF;
        if hs > 1 << 24 {
            hs >>= 1;
        }
        let cyclic_size = dict as usize + 1;
        let mut crc = [0u32; 256];
        for (i, e) in crc.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
            *e = c;
        }
        // only as many tree nodes as there are positions
        let nodes = cyclic_size.min(buf.len() + 1);
        Finder { buf, read_pos: 0, read_ahead: 0, hash: vec![0; hs as usize + 1 + HASH_2 + HASH_3], son: vec![0; nodes * 2], hash_mask: hs, cyclic_pos: 0, cyclic_size, crc, nice: params.nice, depth: params.depth }
    }

    fn avail(&self) -> usize {
        self.buf.len() - self.read_pos
    }

    fn move_pos(&mut self) {
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.cyclic_size {
            self.cyclic_pos = 0;
        }
        self.read_pos += 1;
    }

    /// Enter the current position in the tables: (the position as stored, the last positions with the same 2, 3
    /// and 4 byte hashes).
    fn enter(&mut self) -> (u32, u32, u32, u32) {
        let c = &self.buf[self.read_pos..self.read_pos + 4];
        let temp = self.crc[c[0] as usize] ^ c[1] as u32;
        let h2 = (temp & (HASH_2 as u32 - 1)) as usize;
        let t3 = temp ^ ((c[2] as u32) << 8);
        let h3 = HASH_2 + (t3 & (HASH_3 as u32 - 1)) as usize;
        let h4 = HASH_2 + HASH_3 + ((t3 ^ (self.crc[c[3] as usize] << 5)) & self.hash_mask) as usize;
        let pos = (self.read_pos + self.cyclic_size) as u32;
        let old = (pos, self.hash[h2], self.hash[h3], self.hash[h4]);
        self.hash[h2] = pos;
        self.hash[h3] = pos;
        self.hash[h4] = pos;
        old
    }

    /// Insert the current position into the binary tree, collecting matches longer than `best` into `out`.
    fn tree<const FIND: bool>(&mut self, len_limit: usize, pos: u32, mut cur_match: u32, mut best: usize, out: &mut [Match], count: &mut usize) {
        let cur = self.read_pos;
        let (mut ptr0, mut ptr1) = ((self.cyclic_pos << 1) + 1, self.cyclic_pos << 1);
        let (mut len0, mut len1) = (0usize, 0usize);
        let mut depth = self.depth;
        loop {
            let delta = pos.wrapping_sub(cur_match) as usize;
            if depth == 0 || delta >= self.cyclic_size {
                self.son[ptr0] = 0;
                self.son[ptr1] = 0;
                return;
            }
            depth -= 1;
            let pair = (self.cyclic_pos + if delta > self.cyclic_pos { self.cyclic_size } else { 0 } - delta) << 1;
            let pb = cur - delta;
            let mut len = len0.min(len1);
            if self.buf[pb + len] == self.buf[cur + len] {
                len = same(self.buf, pb, cur, len + 1, len_limit);
                // the finder records matches that beat the best so far; skipping only looks for a full one
                let full = if !FIND {
                    len == len_limit
                } else if best < len {
                    best = len;
                    out[*count] = Match { len, dist: delta as u32 - 1 };
                    *count += 1;
                    len == len_limit
                } else {
                    false
                };
                if full {
                    self.son[ptr1] = self.son[pair];
                    self.son[ptr0] = self.son[pair + 1];
                    return;
                }
            }
            if self.buf[pb + len] < self.buf[cur + len] {
                self.son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = self.son[ptr1];
                len1 = len;
            } else {
                self.son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = self.son[ptr0];
                len0 = len;
            }
        }
    }

    /// `lzma_mf_bt4_find`: the matches at the current position.
    fn bt4_find(&mut self, matches: &mut [Match]) -> usize {
        let mut len_limit = self.avail();
        if self.nice <= len_limit {
            len_limit = self.nice;
        } else if len_limit < 4 {
            self.read_pos += 1;
            return 0;
        }
        let cur = self.read_pos;
        let (pos, m2, m3, cur_match) = self.enter();
        let mut delta2 = pos.wrapping_sub(m2) as usize;
        let delta3 = pos.wrapping_sub(m3) as usize;
        let mut count = 0;
        let mut best = 1;
        if delta2 < self.cyclic_size && self.buf[cur - delta2] == self.buf[cur] {
            best = 2;
            matches[0] = Match { len: 2, dist: delta2 as u32 - 1 };
            count = 1;
        }
        if delta2 != delta3 && delta3 < self.cyclic_size && self.buf[cur - delta3] == self.buf[cur] {
            best = 3;
            matches[count].dist = delta3 as u32 - 1;
            count += 1;
            delta2 = delta3;
        }
        if count != 0 {
            best = same(self.buf, cur, cur - delta2, best, len_limit);
            matches[count - 1].len = best;
            if best == len_limit {
                self.tree::<false>(len_limit, pos, cur_match, 0, &mut [], &mut 0);
                self.move_pos();
                return count;
            }
        }
        best = best.max(3);
        self.tree::<true>(len_limit, pos, cur_match, best, matches, &mut count);
        self.move_pos();
        count
    }

    /// `lzma_mf_find`: (longest match length, number of matches).
    fn find(&mut self, matches: &mut [Match]) -> (usize, usize) {
        let count = self.bt4_find(matches);
        let mut best = 0;
        if count > 0 {
            best = matches[count - 1].len;
            if best == self.nice {
                let limit = (self.avail() + 1).min(MATCH_LEN_MAX);
                let p1 = self.read_pos - 1;
                let p2 = p1 - matches[count - 1].dist as usize - 1;
                best = same(self.buf, p1, p2, best, limit);
            }
        }
        self.read_ahead += 1;
        (best, count)
    }

    /// `mf_skip`.
    fn skip(&mut self, amount: usize) {
        for _ in 0..amount {
            let mut len_limit = self.avail();
            if self.nice <= len_limit {
                len_limit = self.nice;
            } else if len_limit < 4 {
                self.read_pos += 1;
                continue;
            }
            let (pos, _, _, cur_match) = self.enter();
            self.tree::<false>(len_limit, pos, cur_match, 0, &mut [], &mut 0);
            self.move_pos();
        }
        self.read_ahead += amount;
    }
}

#[derive(Clone, Copy, Default)]
struct Opt {
    state: usize,
    prev_1_is_literal: bool,
    prev_2: bool,
    pos_prev_2: usize,
    back_prev_2: u32,
    price: u32,
    pos_prev: usize,
    back_prev: u32,
    backs: [u32; REPS],
}

/// The range coder. Bits are queued and coded after the whole symbol is chosen, as in the C: until then the
/// probabilities (and any price table refreshed in between) are the old ones.
struct Range {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    queue: [Queued; 64],
    queued: usize,
    out: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Queued {
    Bit(u32, u8),
    Direct(u8),
}

impl Range {
    fn new() -> Self {
        Range { low: 0, range: u32::MAX, cache: 0, cache_size: 1, queue: [Queued::Direct(0); 64], queued: 0, out: Vec::new() }
    }

    fn reset(&mut self) {
        self.low = 0;
        self.range = u32::MAX;
        self.cache = 0;
        self.cache_size = 1;
    }

    fn bit(&mut self, prob: usize, bit: u32) {
        self.queue[self.queued] = Queued::Bit(prob as u32, bit as u8);
        self.queued += 1;
    }

    fn tree(&mut self, base: usize, bits: u32, symbol: u32) {
        let mut m = 1usize;
        for i in (0..bits).rev() {
            let bit = (symbol >> i) & 1;
            self.bit(base + m, bit);
            m = (m << 1) + bit as usize;
        }
    }

    /// Node `m` (from 1) is `base + m - 1`.
    fn rtree(&mut self, base: usize, bits: u32, mut symbol: u32) {
        let mut m = 1usize;
        for _ in 0..bits {
            let bit = symbol & 1;
            symbol >>= 1;
            self.bit(base + m - 1, bit);
            m = (m << 1) + bit as usize;
        }
    }

    fn direct(&mut self, value: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.queue[self.queued] = Queued::Direct(((value >> i) & 1) as u8);
            self.queued += 1;
        }
    }

    fn shift_low(&mut self) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            loop {
                self.out.push(self.cache.wrapping_add((self.low >> 32) as u8));
                self.cache = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }

    fn normalize(&mut self) {
        if self.range < 1 << 24 {
            self.shift_low();
            self.range <<= 8;
        }
    }

    fn encode(&mut self, probs: &mut [u16]) {
        for k in 0..self.queued {
            self.normalize();
            match self.queue[k] {
                Queued::Bit(i, 0) => {
                    let p = probs[i as usize];
                    self.range = (self.range >> 11) * p as u32;
                    probs[i as usize] = p + ((2048 - p) >> 5);
                }
                Queued::Bit(i, _) => {
                    let p = probs[i as usize];
                    let bound = p as u32 * (self.range >> 11);
                    self.low += bound as u64;
                    self.range -= bound;
                    probs[i as usize] = p - (p >> 5);
                }
                Queued::Direct(b) => {
                    self.range >>= 1;
                    if b != 0 {
                        self.low += self.range as u64;
                    }
                }
            }
        }
        self.queued = 0;
    }

    fn flush(&mut self) {
        self.normalize();
        self.range = u32::MAX;
        for _ in 0..5 {
            self.shift_low();
        }
        self.reset();
    }
}

struct LenPrices {
    base: usize,
    prices: [[u32; MAX_TABLE]; 1 << PB],
    counters: [u32; 1 << PB],
    size: usize,
}

impl LenPrices {
    fn new(base: usize, size: usize) -> Self {
        LenPrices { base, prices: [[0; MAX_TABLE]; 1 << PB], counters: [0; 1 << PB], size }
    }

    fn update(&mut self, probs: &[u16], ps: usize) {
        self.counters[ps] = self.size as u32;
        let a0 = price0(probs[self.base]);
        let a1 = price1(probs[self.base]);
        let b0 = a1 + price0(probs[self.base + 1]);
        let b1 = a1 + price1(probs[self.base + 1]);
        let (low, mid, high) = (self.base + 2 + ps * 8, self.base + 2 + 128 + ps * 8, self.base + 2 + 256);
        for i in 0..self.size {
            self.prices[ps][i] = if i < 8 {
                a0 + tree_price(probs, low, 3, i as u32)
            } else if i < 16 {
                b0 + tree_price(probs, mid, 3, i as u32 - 8)
            } else {
                b1 + tree_price(probs, high, 8, i as u32 - 16)
            };
        }
    }

    #[inline]
    fn get(&self, len: usize, ps: usize) -> u32 {
        self.prices[ps][len - MATCH_LEN_MIN]
    }
}

struct Coder {
    probs: Vec<u16>,
    rc: Range,
    state: usize,
    reps: [u32; REPS],
    uncomp_size: u64,
    started: bool,
    matches: [Match; MATCH_LEN_MAX + 1],
    matches_count: usize,
    longest: usize,
    match_len: LenPrices,
    rep_len: LenPrices,
    dist_slot_prices: [[u32; DIST_SLOTS]; DIST_STATES],
    dist_prices: [[u32; FULL_DISTANCES]; DIST_STATES],
    dist_table_size: usize,
    match_price_count: u32,
    align_prices: [u32; ALIGN_SIZE],
    align_price_count: u32,
    opts: Vec<Opt>,
    opts_end: usize,
    opts_current: usize,
    nice: usize,
}

impl Coder {
    fn new(dict: u32, params: Params) -> Self {
        let mut log = 0;
        while (1u64 << log) < dict as u64 {
            log += 1;
        }
        let mut c = Coder {
            probs: vec![1024; PROBS],
            rc: Range::new(),
            state: 0,
            reps: [0; REPS],
            uncomp_size: 0,
            started: false,
            matches: [Match::default(); MATCH_LEN_MAX + 1],
            matches_count: 0,
            longest: 0,
            match_len: LenPrices::new(MATCH_LEN, params.nice + 1 - MATCH_LEN_MIN),
            rep_len: LenPrices::new(REP_LEN, params.nice + 1 - MATCH_LEN_MIN),
            dist_slot_prices: [[0; DIST_SLOTS]; DIST_STATES],
            dist_prices: [[0; FULL_DISTANCES]; DIST_STATES],
            dist_table_size: log * 2,
            match_price_count: 0,
            align_prices: [0; ALIGN_SIZE],
            align_price_count: 0,
            opts: vec![Opt::default(); OPTS],
            opts_end: 0,
            opts_current: 0,
            nice: params.nice,
        };
        c.reset();
        c
    }

    /// `lzma_lzma_encoder_reset`: a fresh model (the position and the match finder carry on).
    fn reset(&mut self) {
        self.rc.reset();
        self.state = 0;
        self.reps = [0; REPS];
        self.probs.fill(1024);
        for ps in 0..1 << PB {
            self.match_len.update(&self.probs, ps);
        }
        for ps in 0..1 << PB {
            self.rep_len.update(&self.probs, ps);
        }
        self.match_price_count = u32::MAX / 2;
        self.align_price_count = u32::MAX / 2;
        self.opts_end = 0;
        self.opts_current = 0;
    }

    #[inline(always)]
    fn pr(&self, i: usize) -> u16 {
        debug_assert!(i < self.probs.len());
        // every index is built from the layout constants above, below PROBS
        unsafe { *self.probs.get_unchecked(i) }
    }

    fn literal_base(&self, pos: u32, prev: u8) -> usize {
        let mask = (0x100u32 << 0) - (0x100u32 >> LC);
        LITERALS + 3 * ((((pos << 8) + prev as u32) & mask) << LC) as usize
    }

    fn literal_price(&self, pos: u32, prev: u8, matched: bool, match_byte: u8, byte: u8) -> u32 {
        let base = self.literal_base(pos, prev);
        if !matched {
            return tree_price(&self.probs, base, 8, byte as u32);
        }
        let (mut offset, mut symbol, mut match_byte, mut total) = (0x100u32, byte as u32 + 0x100, match_byte as u32, 0);
        loop {
            match_byte <<= 1;
            let match_bit = match_byte & offset;
            let i = offset + match_bit + (symbol >> 8);
            total += price(self.pr(base + i as usize), (symbol >> 7) & 1);
            symbol <<= 1;
            offset &= !(match_byte ^ symbol);
            if symbol >= 1 << 16 {
                return total;
            }
        }
    }

    fn short_rep_price(&self, state: usize, ps: usize) -> u32 {
        price0(self.pr(IS_REP0 + state)) + price0(self.pr(IS_REP0_LONG + state * 16 + ps))
    }

    fn pure_rep_price(&self, rep: usize, state: usize, ps: usize) -> u32 {
        if rep == 0 {
            price0(self.pr(IS_REP0 + state)) + price1(self.pr(IS_REP0_LONG + state * 16 + ps))
        } else {
            let p = price1(self.pr(IS_REP0 + state));
            if rep == 1 { p + price0(self.pr(IS_REP1 + state)) } else { p + price1(self.pr(IS_REP1 + state)) + price(self.pr(IS_REP2 + state), rep as u32 - 2) }
        }
    }

    fn rep_price(&self, rep: usize, len: usize, state: usize, ps: usize) -> u32 {
        self.rep_len.get(len, ps) + self.pure_rep_price(rep, state, ps)
    }

    fn dist_len_price(&self, dist: u32, len: usize, ps: usize) -> u32 {
        let ds = dist_state(len);
        let p = if (dist as usize) < FULL_DISTANCES { self.dist_prices[ds][dist as usize] } else { self.dist_slot_prices[ds][dist_slot(dist)] + self.align_prices[dist as usize & (ALIGN_SIZE - 1)] };
        p + self.match_len.get(len, ps)
    }

    fn fill_dist_prices(&mut self) {
        for ds in 0..DIST_STATES {
            for slot in 0..self.dist_table_size {
                self.dist_slot_prices[ds][slot] = tree_price(&self.probs, DIST_SLOT + ds * DIST_SLOTS, 6, slot as u32);
            }
            for slot in DIST_MODEL_END..self.dist_table_size {
                self.dist_slot_prices[ds][slot] += (((slot as u32 >> 1) - 1) - ALIGN_BITS) << 4;
            }
            for i in 0..DIST_MODEL_START {
                self.dist_prices[ds][i] = self.dist_slot_prices[ds][i];
            }
        }
        for i in DIST_MODEL_START..FULL_DISTANCES {
            let slot = dist_slot(i as u32);
            let footer = (slot as u32 >> 1) - 1;
            let base = (2 | (slot & 1)) << footer;
            let p = rtree_price(&self.probs, DIST_SPECIAL + base - slot, footer, (i - base) as u32);
            for ds in 0..DIST_STATES {
                self.dist_prices[ds][i] = p + self.dist_slot_prices[ds][slot];
            }
        }
        self.match_price_count = 0;
    }

    fn fill_align_prices(&mut self) {
        for i in 0..ALIGN_SIZE {
            self.align_prices[i] = rtree_price(&self.probs, DIST_ALIGN, ALIGN_BITS, i as u32);
        }
        self.align_price_count = 0;
    }

    fn make_literal(&mut self, i: usize) {
        self.opts[i].back_prev = LITERAL;
        self.opts[i].prev_1_is_literal = false;
    }

    fn make_short_rep(&mut self, i: usize) {
        self.opts[i].back_prev = 0;
        self.opts[i].prev_1_is_literal = false;
    }

    /// Follow the cheapest path back from `cur` and turn it around: (back, len) of its first step.
    fn backward(&mut self, mut cur: usize) -> (u32, usize) {
        self.opts_end = cur;
        let mut pos_mem = self.opts[cur].pos_prev;
        let mut back_mem = self.opts[cur].back_prev;
        loop {
            if self.opts[cur].prev_1_is_literal {
                self.make_literal(pos_mem);
                self.opts[pos_mem].pos_prev = pos_mem - 1;
                if self.opts[cur].prev_2 {
                    let o = self.opts[cur];
                    self.opts[pos_mem - 1].prev_1_is_literal = false;
                    self.opts[pos_mem - 1].pos_prev = o.pos_prev_2;
                    self.opts[pos_mem - 1].back_prev = o.back_prev_2;
                }
            }
            let pos_prev = pos_mem;
            let back_cur = back_mem;
            back_mem = self.opts[pos_prev].back_prev;
            pos_mem = self.opts[pos_prev].pos_prev;
            self.opts[pos_prev].back_prev = back_cur;
            self.opts[pos_prev].pos_prev = cur;
            cur = pos_prev;
            if cur == 0 {
                break;
            }
        }
        self.opts_current = self.opts[0].pos_prev;
        (self.opts[0].back_prev, self.opts[0].pos_prev)
    }

    /// Prices of the first position: either a decision at once (`Err`: back, len) or how far the table reaches.
    fn helper1(&mut self, mf: &mut Finder, position: u32) -> Result<usize, (u32, usize)> {
        let (len_main, matches_count) = if mf.read_ahead == 0 {
            let r = mf.find(&mut self.matches);
            self.matches_count = r.1;
            r
        } else {
            (self.longest, self.matches_count)
        };
        let buf_avail = (mf.avail() + 1).min(MATCH_LEN_MAX);
        if buf_avail < 2 {
            return Err((LITERAL, 1));
        }
        let data = mf.buf;
        let at = mf.read_pos - 1;
        let mut rep_lens = [0usize; REPS];
        let mut rep_max = 0;
        for i in 0..REPS {
            let back = at - self.reps[i] as usize - 1;
            if data[at..at + 2] != data[back..back + 2] {
                continue;
            }
            rep_lens[i] = same(data, at, back, 2, buf_avail);
            if rep_lens[i] > rep_lens[rep_max] {
                rep_max = i;
            }
        }
        if rep_lens[rep_max] >= self.nice {
            let len = rep_lens[rep_max];
            mf.skip(len - 1);
            return Err((rep_max as u32, len));
        }
        if len_main >= self.nice {
            let back = self.matches[matches_count - 1].dist + REPS as u32;
            mf.skip(len_main - 1);
            return Err((back, len_main));
        }
        let current = data[at];
        let match_byte = data[at - self.reps[0] as usize - 1];
        if len_main < 2 && current != match_byte && rep_lens[rep_max] < 2 {
            return Err((LITERAL, 1));
        }
        let state = self.state;
        self.opts[0].state = state;
        let ps = (position & POS_MASK) as usize;
        self.opts[1].price = price0(self.pr(IS_MATCH + state * 16 + ps)) + self.literal_price(position, data[at - 1], state >= LIT_STATES, match_byte, current);
        self.make_literal(1);
        let match_price = price1(self.pr(IS_MATCH + state * 16 + ps));
        let rep_match_price = match_price + price1(self.pr(IS_REP + state));
        if match_byte == current {
            let p = rep_match_price + self.short_rep_price(state, ps);
            if p < self.opts[1].price {
                self.opts[1].price = p;
                self.make_short_rep(1);
            }
        }
        let len_end = len_main.max(rep_lens[rep_max]);
        if len_end < 2 {
            return Err((self.opts[1].back_prev, 1));
        }
        self.opts[1].pos_prev = 0;
        self.opts[0].backs = self.reps;
        for len in (2..=len_end).rev() {
            self.opts[len].price = INFINITY_PRICE;
        }
        for i in 0..REPS {
            let mut rep_len = rep_lens[i];
            if rep_len < 2 {
                continue;
            }
            let p = rep_match_price + self.pure_rep_price(i, state, ps);
            while rep_len >= 2 {
                let total = p + self.rep_len.get(rep_len, ps);
                if total < self.opts[rep_len].price {
                    let o = &mut self.opts[rep_len];
                    o.price = total;
                    o.pos_prev = 0;
                    o.back_prev = i as u32;
                    o.prev_1_is_literal = false;
                }
                rep_len -= 1;
            }
        }
        let normal_match_price = match_price + price0(self.pr(IS_REP + state));
        let mut len = if rep_lens[0] >= 2 { rep_lens[0] + 1 } else { 2 };
        if len <= len_main {
            let mut i = 0;
            while len > self.matches[i].len {
                i += 1;
            }
            loop {
                let dist = self.matches[i].dist;
                let total = normal_match_price + self.dist_len_price(dist, len, ps);
                if total < self.opts[len].price {
                    let o = &mut self.opts[len];
                    o.price = total;
                    o.pos_prev = 0;
                    o.back_prev = dist + REPS as u32;
                    o.prev_1_is_literal = false;
                }
                if len == self.matches[i].len {
                    i += 1;
                    if i == matches_count {
                        break;
                    }
                }
                len += 1;
            }
        }
        Ok(len_end)
    }

    fn reach(&mut self, len_end: &mut usize, to: usize) {
        while *len_end < to {
            *len_end += 1;
            self.opts[*len_end].price = INFINITY_PRICE;
        }
    }

    /// Prices of the ways on from position `cur` of the table.
    #[allow(clippy::too_many_arguments)]
    fn helper2(&mut self, reps: &mut [u32; REPS], data: &[u8], at: usize, mut len_end: usize, position: u32, cur: usize, buf_avail_full: usize) -> usize {
        let mut matches_count = self.matches_count;
        let mut new_len = self.longest;
        let o = self.opts[cur];
        let mut pos_prev = o.pos_prev;
        let mut state;
        if o.prev_1_is_literal {
            pos_prev -= 1;
            if o.prev_2 {
                state = self.opts[o.pos_prev_2].state;
                state = if (o.back_prev_2 as usize) < REPS { after_long_rep(state) } else { after_match(state) };
            } else {
                state = self.opts[pos_prev].state;
            }
            state = after_literal(state);
        } else {
            state = self.opts[pos_prev].state;
        }
        if pos_prev == cur - 1 {
            state = if o.back_prev == 0 { after_short_rep(state) } else { after_literal(state) };
        } else {
            let pos;
            if o.prev_1_is_literal && o.prev_2 {
                pos_prev = o.pos_prev_2;
                pos = o.back_prev_2;
                state = after_long_rep(state);
            } else {
                pos = o.back_prev;
                state = if (pos as usize) < REPS { after_long_rep(state) } else { after_match(state) };
            }
            let before = self.opts[pos_prev].backs;
            let pos = pos as usize;
            if pos < REPS {
                reps[0] = before[pos];
                for i in 1..=pos {
                    reps[i] = before[i - 1];
                }
                for i in pos + 1..REPS {
                    reps[i] = before[i];
                }
            } else {
                reps[0] = (pos - REPS) as u32;
                reps[1..].copy_from_slice(&before[..REPS - 1]);
            }
        }
        self.opts[cur].state = state;
        self.opts[cur].backs = *reps;
        let cur_price = self.opts[cur].price;
        let current = data[at];
        let match_byte = data[at - reps[0] as usize - 1];
        let ps = (position & POS_MASK) as usize;
        let cur_and_1 = cur_price + price0(self.pr(IS_MATCH + state * 16 + ps)) + self.literal_price(position, data[at - 1], state >= LIT_STATES, match_byte, current);
        let mut next_is_literal = false;
        if cur_and_1 < self.opts[cur + 1].price {
            self.opts[cur + 1].price = cur_and_1;
            self.opts[cur + 1].pos_prev = cur;
            self.make_literal(cur + 1);
            next_is_literal = true;
        }
        let match_price = cur_price + price1(self.pr(IS_MATCH + state * 16 + ps));
        let rep_match_price = match_price + price1(self.pr(IS_REP + state));
        if match_byte == current && !(self.opts[cur + 1].pos_prev < cur && self.opts[cur + 1].back_prev == 0) {
            let p = rep_match_price + self.short_rep_price(state, ps);
            if p <= self.opts[cur + 1].price {
                self.opts[cur + 1].price = p;
                self.opts[cur + 1].pos_prev = cur;
                self.make_short_rep(cur + 1);
                next_is_literal = true;
            }
        }
        if buf_avail_full < 2 {
            return len_end;
        }
        let buf_avail = buf_avail_full.min(self.nice);
        if !next_is_literal && match_byte != current {
            // a literal, then rep0
            let back = at - reps[0] as usize - 1;
            let limit = buf_avail_full.min(self.nice + 1);
            let len_test = same(data, at, back, 1, limit) - 1;
            if len_test >= 2 {
                let state2 = after_literal(state);
                let ps_next = ((position + 1) & POS_MASK) as usize;
                let next_rep_match = cur_and_1 + price1(self.pr(IS_MATCH + state2 * 16 + ps_next)) + price1(self.pr(IS_REP + state2));
                let offset = cur + 1 + len_test;
                self.reach(&mut len_end, offset);
                let total = next_rep_match + self.rep_price(0, len_test, state2, ps_next);
                if total < self.opts[offset].price {
                    let o = &mut self.opts[offset];
                    o.price = total;
                    o.pos_prev = cur + 1;
                    o.back_prev = 0;
                    o.prev_1_is_literal = true;
                    o.prev_2 = false;
                }
            }
        }
        let mut start_len = 2;
        for rep in 0..REPS {
            let back = at - reps[rep] as usize - 1;
            if data[at..at + 2] != data[back..back + 2] {
                continue;
            }
            let mut len_test = same(data, at, back, 2, buf_avail);
            self.reach(&mut len_end, cur + len_test);
            let full = len_test;
            let p = rep_match_price + self.pure_rep_price(rep, state, ps);
            while len_test >= 2 {
                let total = p + self.rep_len.get(len_test, ps);
                if total < self.opts[cur + len_test].price {
                    let o = &mut self.opts[cur + len_test];
                    o.price = total;
                    o.pos_prev = cur;
                    o.back_prev = rep as u32;
                    o.prev_1_is_literal = false;
                }
                len_test -= 1;
            }
            let len_test = full;
            if rep == 0 {
                start_len = len_test + 1;
            }
            let mut len2 = len_test + 1;
            let limit = buf_avail_full.min(len2 + self.nice);
            if len2 < limit {
                len2 = same(data, at, back, len2, limit);
            }
            len2 -= len_test + 1;
            if len2 >= 2 {
                // rep, a literal, then rep0
                let state2 = after_long_rep(state);
                let ps_next = ((position as usize + len_test) & POS_MASK as usize) as usize;
                let with_literal = p
                    + self.rep_len.get(len_test, ps)
                    + price0(self.pr(IS_MATCH + state2 * 16 + ps_next))
                    + self.literal_price(position + len_test as u32, data[at + len_test - 1], true, data[back + len_test], data[at + len_test]);
                let state2 = after_literal(state2);
                let ps_next = ((position as usize + len_test + 1) & POS_MASK as usize) as usize;
                let next_rep_match = with_literal + price1(self.pr(IS_MATCH + state2 * 16 + ps_next)) + price1(self.pr(IS_REP + state2));
                let offset = cur + len_test + 1 + len2;
                self.reach(&mut len_end, offset);
                let total = next_rep_match + self.rep_price(0, len2, state2, ps_next);
                if total < self.opts[offset].price {
                    let o = &mut self.opts[offset];
                    o.price = total;
                    o.pos_prev = cur + len_test + 1;
                    o.back_prev = 0;
                    o.prev_1_is_literal = true;
                    o.prev_2 = true;
                    o.pos_prev_2 = cur;
                    o.back_prev_2 = rep as u32;
                }
            }
        }
        if new_len > buf_avail {
            new_len = buf_avail;
            matches_count = 0;
            while new_len > self.matches[matches_count].len {
                matches_count += 1;
            }
            self.matches[matches_count].len = new_len;
            matches_count += 1;
        }
        if new_len >= start_len {
            let normal_match_price = match_price + price0(self.pr(IS_REP + state));
            self.reach(&mut len_end, cur + new_len);
            let mut i = 0;
            while start_len > self.matches[i].len {
                i += 1;
            }
            let mut len_test = start_len;
            loop {
                let cur_back = self.matches[i].dist;
                let mut total = normal_match_price + self.dist_len_price(cur_back, len_test, ps);
                if total < self.opts[cur + len_test].price {
                    let o = &mut self.opts[cur + len_test];
                    o.price = total;
                    o.pos_prev = cur;
                    o.back_prev = cur_back + REPS as u32;
                    o.prev_1_is_literal = false;
                }
                if len_test == self.matches[i].len {
                    // match, a literal, then rep0
                    let back = at - cur_back as usize - 1;
                    let mut len2 = len_test + 1;
                    let limit = buf_avail_full.min(len2 + self.nice);
                    if len2 < limit {
                        len2 = same(data, at, back, len2, limit);
                    }
                    len2 -= len_test + 1;
                    if len2 >= 2 {
                        let state2 = after_match(state);
                        let ps_next = (position as usize + len_test) & POS_MASK as usize;
                        let with_literal = total
                            + price0(self.pr(IS_MATCH + state2 * 16 + ps_next))
                            + self.literal_price(position + len_test as u32, data[at + len_test - 1], true, data[back + len_test], data[at + len_test]);
                        let state2 = after_literal(state2);
                        let ps_next = (ps_next + 1) & POS_MASK as usize;
                        let next_rep_match = with_literal + price1(self.pr(IS_MATCH + state2 * 16 + ps_next)) + price1(self.pr(IS_REP + state2));
                        let offset = cur + len_test + 1 + len2;
                        self.reach(&mut len_end, offset);
                        total = next_rep_match + self.rep_price(0, len2, state2, ps_next);
                        if total < self.opts[offset].price {
                            let o = &mut self.opts[offset];
                            o.price = total;
                            o.pos_prev = cur + len_test + 1;
                            o.back_prev = 0;
                            o.prev_1_is_literal = true;
                            o.prev_2 = true;
                            o.pos_prev_2 = cur;
                            o.back_prev_2 = cur_back + REPS as u32;
                        }
                    }
                    i += 1;
                    if i == matches_count {
                        break;
                    }
                }
                len_test += 1;
            }
        }
        len_end
    }

    /// `lzma_lzma_optimum_normal`: the next symbol as (back, len).
    fn optimum(&mut self, mf: &mut Finder, position: u32) -> (u32, usize) {
        if self.opts_end != self.opts_current {
            let len = self.opts[self.opts_current].pos_prev - self.opts_current;
            let back = self.opts[self.opts_current].back_prev;
            self.opts_current = self.opts[self.opts_current].pos_prev;
            return (back, len);
        }
        if mf.read_ahead == 0 {
            if self.match_price_count >= 1 << 7 {
                self.fill_dist_prices();
            }
            if self.align_price_count >= ALIGN_SIZE as u32 {
                self.fill_align_prices();
            }
        }
        let mut len_end = match self.helper1(mf, position) {
            Ok(l) => l,
            Err(decided) => return decided,
        };
        let mut reps = self.reps;
        let mut cur = 1;
        while cur < len_end {
            let (longest, count) = mf.find(&mut self.matches);
            self.longest = longest;
            self.matches_count = count;
            if longest >= self.nice {
                break;
            }
            let avail = (mf.avail() + 1).min(OPTS - 1 - cur);
            len_end = self.helper2(&mut reps, mf.buf, mf.read_pos - 1, len_end, position + cur as u32, cur, avail);
            cur += 1;
        }
        self.backward(cur)
    }

    fn length(&mut self, rep: bool, ps: usize, len: usize) {
        let coder = if rep { &mut self.rep_len } else { &mut self.match_len };
        let base = coder.base;
        let mut l = (len - MATCH_LEN_MIN) as u32;
        if l < 8 {
            self.rc.bit(base, 0);
            self.rc.tree(base + 2 + ps * 8, 3, l);
        } else {
            self.rc.bit(base, 1);
            l -= 8;
            if l < 8 {
                self.rc.bit(base + 1, 0);
                self.rc.tree(base + 2 + 128 + ps * 8, 3, l);
            } else {
                self.rc.bit(base + 1, 1);
                self.rc.tree(base + 2 + 256, 8, l - 8);
            }
        }
        coder.counters[ps] -= 1;
        if coder.counters[ps] == 0 {
            // (before the bits above change the probabilities: they are only queued)
            coder.update(&self.probs, ps);
        }
    }

    fn symbol(&mut self, mf: &mut Finder, back: u32, len: usize, position: u32) {
        let ps = (position & POS_MASK) as usize;
        let state = self.state;
        if back == LITERAL {
            self.rc.bit(IS_MATCH + state * 16 + ps, 0);
            let at = mf.read_pos - mf.read_ahead;
            let byte = mf.buf[at] as u32;
            let base = self.literal_base(position, mf.buf[at - 1]);
            self.state = after_literal(state);
            if state < LIT_STATES {
                self.rc.tree(base, 8, byte);
            } else {
                let mut match_byte = mf.buf[at - self.reps[0] as usize - 1] as u32;
                let (mut offset, mut symbol) = (0x100u32, byte + 0x100);
                loop {
                    match_byte <<= 1;
                    let match_bit = match_byte & offset;
                    let i = offset + match_bit + (symbol >> 8);
                    self.rc.bit(base + i as usize, (symbol >> 7) & 1);
                    symbol <<= 1;
                    offset &= !(match_byte ^ symbol);
                    if symbol >= 1 << 16 {
                        break;
                    }
                }
            }
        } else {
            self.rc.bit(IS_MATCH + state * 16 + ps, 1);
            if (back as usize) < REPS {
                let rep = back as usize;
                self.rc.bit(IS_REP + state, 1);
                if rep == 0 {
                    self.rc.bit(IS_REP0 + state, 0);
                    self.rc.bit(IS_REP0_LONG + state * 16 + ps, (len != 1) as u32);
                } else {
                    let dist = self.reps[rep];
                    self.rc.bit(IS_REP0 + state, 1);
                    if rep == 1 {
                        self.rc.bit(IS_REP1 + state, 0);
                    } else {
                        self.rc.bit(IS_REP1 + state, 1);
                        self.rc.bit(IS_REP2 + state, rep as u32 - 2);
                        if rep == 3 {
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = dist;
                }
                if len == 1 {
                    self.state = after_short_rep(state);
                } else {
                    self.length(true, ps, len);
                    self.state = after_long_rep(state);
                }
            } else {
                let dist = back - REPS as u32;
                self.rc.bit(IS_REP + state, 0);
                self.state = after_match(state);
                self.length(false, ps, len);
                let slot = dist_slot(dist);
                self.rc.tree(DIST_SLOT + dist_state(len) * DIST_SLOTS, 6, slot as u32);
                if slot >= DIST_MODEL_START {
                    let footer = (slot as u32 >> 1) - 1;
                    let base = (2 | (slot as u32 & 1)) << footer;
                    let reduced = dist - base;
                    if slot < DIST_MODEL_END {
                        self.rc.rtree(DIST_SPECIAL + base as usize - slot, footer, reduced);
                    } else {
                        self.rc.direct(reduced >> ALIGN_BITS, footer - ALIGN_BITS);
                        self.rc.rtree(DIST_ALIGN, ALIGN_BITS, reduced & (ALIGN_SIZE as u32 - 1));
                        self.align_price_count += 1;
                    }
                }
                self.reps = [dist, self.reps[0], self.reps[1], self.reps[2]];
                self.match_price_count += 1;
            }
        }
        mf.read_ahead -= len;
    }

    /// `lzma_lzma_encode` for one LZMA2 chunk: symbols until the input, the chunk's size or the compressed size
    /// runs out. The compressed bytes are left in `rc.out`.
    fn chunk(&mut self, mf: &mut Finder, limit: usize) {
        if !self.started {
            // the very first byte is a plain literal
            mf.skip(1);
            mf.read_ahead = 0;
            self.rc.bit(IS_MATCH, 0);
            let base = self.literal_base(0, 0);
            self.rc.tree(base, 8, mf.buf[0] as u32);
            self.uncomp_size += 1;
            self.started = true;
        }
        self.rc.encode(&mut self.probs);
        loop {
            let pending = self.rc.cache_size as usize + 5 - 1;
            if mf.read_pos - mf.read_ahead >= limit || self.rc.out.len() + pending >= CHUNK_MAX - (OPTS + 1) {
                break;
            }
            if mf.read_pos >= mf.buf.len() && mf.read_ahead == 0 {
                break;
            }
            let position = self.uncomp_size as u32;
            let (back, len) = self.optimum(mf, position);
            self.symbol(mf, back, len, position);
            self.uncomp_size += len as u64;
            self.rc.encode(&mut self.probs);
        }
        self.rc.flush();
    }
}

/// The largest input and dictionary the encoder takes (positions are 32 bit).
pub const MAX_PLAIN: usize = 1 << 30;
pub const MAX_DICT: u32 = 1 << 27;

/// `data` as a raw LZMA2 stream with a dictionary of `dict` bytes (4 KB up to 128 MB), byte for byte as liblzma
/// writes it in normal mode with the lc 3, lp 0, pb 2 of its presets. With `want`, the first chunk that differs from
/// it ends the work (`None`): a stream made by something else is found out within a chunk.
pub fn lzma2(data: &[u8], dict: u32, params: Params, want: Option<&[u8]>) -> Option<Vec<u8>> {
    if data.len() > MAX_PLAIN || dict > MAX_DICT || dict < 1 << 12 {
        return None;
    }
    let mut out = Vec::new();
    let mut mf = Finder::new(data, dict, params);
    let mut coder = Coder::new(dict, params);
    let (mut need_properties, mut need_state_reset) = (true, false);
    let mut need_dictionary_reset = true;
    while mf.read_pos < data.len() || mf.read_ahead > 0 {
        if need_state_reset {
            coder.reset();
        }
        let start = mf.read_pos - mf.read_ahead;
        let first = out.len();
        coder.rc.out.clear();
        coder.chunk(&mut mf, start + UNCOMPRESSED_MAX - MATCH_LEN_MAX);
        let mut size = mf.read_pos - mf.read_ahead - start;
        let packed = coder.rc.out.len();
        if packed >= size {
            // stored: also the bytes the finder has already looked at
            size += mf.read_ahead;
            mf.read_ahead = 0;
            out.push(if need_dictionary_reset { 1 } else { 2 });
            need_dictionary_reset = false;
            out.extend_from_slice(&((size - 1) as u16).to_be_bytes());
            out.extend_from_slice(&data[mf.read_pos - size..mf.read_pos]);
            need_state_reset = true;
        } else {
            let control: u8 = if need_properties {
                if need_dictionary_reset { 0xE0 } else { 0xC0 }
            } else if need_state_reset {
                0xA0
            } else {
                0x80
            };
            out.push(control + ((size - 1) >> 16) as u8);
            out.extend_from_slice(&((size - 1) as u16).to_be_bytes());
            out.extend_from_slice(&((packed - 1) as u16).to_be_bytes());
            if need_properties {
                out.push(((PB * 5) * 9 + LC) as u8);
            }
            need_properties = false;
            need_state_reset = false;
            need_dictionary_reset = false;
            out.extend_from_slice(&coder.rc.out);
        }
        if let Some(w) = want {
            if w.get(first..out.len()) != Some(&out[first..]) {
                return None;
            }
        }
    }
    out.push(0);
    Some(out)
}

/// Which preset settings made `raw` (an LZMA2 stream) from `plain`, if one did: the code for `params`. The first
/// 32 KB are tried with each setting, and only a setting that gets through them makes the whole stream.
pub fn find_params(plain: &[u8], dict: u32, raw: &[u8]) -> Option<u8> {
    for code in 0..CODES {
        let p = params(code)?;
        if plain.len() > 1 << 15 {
            // (the end of a cut-off stream is not what the whole stream has there: only the start is compared)
            let head = &plain[..1 << 15];
            let Some(h) = lzma2(head, dict, p, None) else { return None };
            // (past the chunk header: its sizes are those of the cut-off input)
            let n = h.len().saturating_sub(1 << 12).min(raw.len());
            // (only where both start with a coded chunk: a stored one ends where its input did)
            if n > 6 && h[0] >= 0x80 && raw[0] >= 0x80 && h[6..n] != raw[6..n] {
                continue;
            }
        }
        if lzma2(plain, dict, p, Some(raw)).is_some_and(|r| r == raw) {
            return Some(code);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    /// The cases made by liblzma, from the file `SLOOT_XZ_CASES`: dict:u32 plain_len:u32 packed_len:u32 code:u32 plain
    /// packed, little endian, repeated.
    #[test]
    fn same_bytes_as_liblzma() {
        let Ok(path) = std::env::var("SLOOT_XZ_CASES") else { return };
        let d = std::fs::read(path).unwrap();
        let word = |p: usize| u32::from_le_bytes(d[p..p + 4].try_into().unwrap()) as usize;
        let (mut p, mut n, mut bad, mut bytes, mut time) = (0, 0, Vec::new(), 0usize, std::time::Duration::ZERO);
        while p < d.len() {
            let (dict, pl, rl, code) = (word(p), word(p + 4), word(p + 8), word(p + 12));
            let plain = &d[p + 16..p + 16 + pl];
            let want = &d[p + 16 + pl..p + 16 + pl + rl];
            p += 16 + pl + rl;
            let t = std::time::Instant::now();
            let got = super::lzma2(plain, dict as u32, super::params(code as u8).unwrap(), None).unwrap();
            let c = match super::find_params(plain, dict as u32, want) {
                Some(c) => c,
                None => panic!("case {n}: dict {dict} plain {pl} packed {rl} code {code}: plain encode equals want: {}", got == want),
            };
            assert_eq!(super::lzma2(plain, dict as u32, super::params(c).unwrap(), None).unwrap(), want);
            time += t.elapsed();
            if got != want {
                let at = got.iter().zip(want).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
                bad.push((n, dict, pl, rl, got.len(), at));
            }
            n += 1;
            bytes += pl;
        }
        println!("XZ {} of {n} identical; {bytes} bytes in {:.1} s", n - bad.len(), time.as_secs_f64());
        for b in bad.iter().take(10) {
            println!("XZ differs: case {} dict {} plain {} want {} got {} first at {}", b.0, b.1, b.2, b.3, b.4, b.5);
        }
        assert!(bad.is_empty());
    }
}
