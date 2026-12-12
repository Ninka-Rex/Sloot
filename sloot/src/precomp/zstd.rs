//! Pure-Rust bit-exact Zstandard (RFC 8878) precomp (`recon` kind 43).
//!
//! Unwraps standard Zstandard frames (and contiguous multi-frame seekable Zstandard files such as Blender `.blend`
//! saves) into their uncompressed `plain` payload plus a compact columnar `recon` that reproduces the original
//! Zstandard bytes bit-for-bit (exact frame headers, block boundaries, Huffman/FSE headers, backward bitstreams,
//! and optional xxHash64 content checksums).

const KIND_ZSTD: u8 = 43;
const RECON_VER: u8 = 1;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const MAX_WIN: usize = 128 << 20;
const MAX_PLAIN: usize = 256 << 20;
const MAX_BLOCK: usize = 128 << 10;

// ---- Deterministic Zstandard `doubleFast` (level 3) sequence predictor ----

const PRIME4: u32 = 2_654_435_761;
const PRIME5: u64 = 889_523_592_379;
const PRIME8: u64 = 0xCF1B_BCDC_B7A5_6463;

thread_local! {
    static ZSTD_PRED_POOL: std::cell::RefCell<Vec<(Vec<u32>, Vec<u32>)>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct ZstdPred {
    hash_long: Vec<u32>,
    hash_small: Vec<u32>,
    hlog: u32,
    clog: u32,
    mml: u8,
    win_size: usize,
}

impl Drop for ZstdPred {
    fn drop(&mut self) {
        let hl = std::mem::take(&mut self.hash_long);
        let hs = std::mem::take(&mut self.hash_small);
        ZSTD_PRED_POOL.with(|p| {
            let mut p = p.borrow_mut();
            if p.len() < 2 {
                p.push((hl, hs));
            }
        });
    }
}

impl ZstdPred {
    fn new(frame_plain_len: usize, win_size: usize) -> Self {
        // Matches libzstd 1.5 default level 3 (`doubleFast`) size tiers:
        // <= 16 KB: (14, 14, mml=4), 16..128 KB: (16, 15, mml=5), 128..256 KB: (17, 16, mml=4), > 256 KB: (17, 16, mml=5)
        let (hlog, clog, mml) = if frame_plain_len <= (16 << 10) {
            (14u32, 14u32, 4u8)
        } else if frame_plain_len <= (128 << 10) {
            (16u32, 15u32, 5u8)
        } else if frame_plain_len <= (256 << 10) {
            (17u32, 16u32, 4u8)
        } else {
            (17u32, 16u32, 5u8)
        };
        let hlen = 1usize << hlog;
        let clen = 1usize << clog;
        let (mut hash_long, mut hash_small) = ZSTD_PRED_POOL.with(|p| p.borrow_mut().pop()).unwrap_or_default();
        if hash_long.len() < hlen {
            hash_long.resize(hlen, 0);
        }
        if hash_small.len() < clen {
            hash_small.resize(clen, 0);
        }
        hash_long[..hlen].fill(0);
        hash_small[..clen].fill(0);
        Self { hash_long, hash_small, hlog, clog, mml, win_size: win_size.max(MAX_BLOCK) }
    }

    #[inline(always)]
    fn hash8(&self, d: &[u8], p: usize) -> usize {
        let v = u64::from_le_bytes(d[p..p + 8].try_into().unwrap());
        (v.wrapping_mul(PRIME8) >> (64 - self.hlog)) as usize
    }

    #[inline(always)]
    fn hash_small(&self, d: &[u8], p: usize) -> usize {
        if self.mml == 4 {
            let v = u32::from_le_bytes(d[p..p + 4].try_into().unwrap());
            (v.wrapping_mul(PRIME4) >> (32 - self.clog)) as usize
        } else {
            let v = u64::from_le_bytes(d[p..p + 8].try_into().unwrap());
            (((v << 24).wrapping_mul(PRIME5)) >> (64 - self.clog)) as usize
        }
    }

    #[inline(always)]
    fn eq4(d: &[u8], a: usize, b: usize) -> bool {
        u32::from_le_bytes(d[a..a + 4].try_into().unwrap()) == u32::from_le_bytes(d[b..b + 4].try_into().unwrap())
    }

    #[inline(always)]
    fn eq8(d: &[u8], a: usize, b: usize) -> bool {
        u64::from_le_bytes(d[a..a + 8].try_into().unwrap()) == u64::from_le_bytes(d[b..b + 8].try_into().unwrap())
    }

    #[inline(always)]
    fn match_len(d: &[u8], a: usize, b: usize, limit: usize) -> usize {
        let maxl = limit - b;
        let mut l = 0usize;
        while l + 8 <= maxl {
            let x = u64::from_le_bytes(d[a + l..a + l + 8].try_into().unwrap());
            let y = u64::from_le_bytes(d[b + l..b + l + 8].try_into().unwrap());
            let diff = x ^ y;
            if diff != 0 {
                return l + (diff.trailing_zeros() >> 3) as usize;
            }
            l += 8;
        }
        while l < maxl && d[a + l] == d[b + l] {
            l += 1;
        }
        l
    }

    #[inline(always)]
    fn insert(&mut self, d: &[u8], p: usize, bend: usize) {
        if p + 8 <= bend {
            let h8 = self.hash8(d, p);
            let h5 = self.hash_small(d, p);
            self.hash_long[h8] = p as u32;
            self.hash_small[h5] = p as u32;
        }
    }

    /// Predict the next sequence starting from `anchor` inside `d[0..bend]`.
    /// Mutates hash tables along the search path (identical on encoder and decoder).
    fn predict_seq(&mut self, d: &[u8], anchor: usize, bend: usize, reps: &[u32; 3], after_match: bool) -> Option<Seq> {
        let ilimit = bend.saturating_sub(8);
        if anchor >= ilimit {
            return None;
        }
        let off1 = reps[0] as usize;
        let off2 = reps[1] as usize;
        // Immediate rep2 check right after a match (libzstd doubleFast inner loop)
        if after_match && off2 > 0 && anchor >= off2 && anchor + 4 <= bend && Self::eq4(d, anchor, anchor - off2) {
            let ml = 4 + Self::match_len(d, anchor - off2 + 4, anchor + 4, bend);
            return Some(Seq { ll: 0, of_val: 1, ml: ml as u32 });
        }
        let mut ip = if anchor == 0 { 1 } else { anchor };
        let mut step = 1usize;
        let mut next_step_at = ip + 128;
        while ip < ilimit {
            let h8 = self.hash8(d, ip);
            let h5 = self.hash_small(d, ip);
            let ml_pos = self.hash_long[h8] as usize;
            let ms_pos = self.hash_small[h5] as usize;
            self.hash_long[h8] = ip as u32;
            self.hash_small[h5] = ip as u32;

            // 1. Check rep1 at ip + 1
            if off1 > 0 && ip + 1 >= off1 && ip + 5 <= bend && Self::eq4(d, ip + 1, ip + 1 - off1) {
                let ml = 4 + Self::match_len(d, ip + 5 - off1, ip + 5, bend);
                return Some(Seq { ll: (ip + 1 - anchor) as u32, of_val: 1, ml: ml as u32 });
            }

            // 2. Check 8-byte long hash match
            if ml_pos > 0 && ip > ml_pos && ip - ml_pos <= self.win_size && Self::eq8(d, ml_pos, ip) {
                let mut m_ip = ip;
                let mut m_ref = ml_pos;
                while m_ip > anchor && m_ref > 0 && d[m_ip - 1] == d[m_ref - 1] {
                    m_ip -= 1;
                    m_ref -= 1;
                }
                let ml = (ip - m_ip) + 8 + Self::match_len(d, ml_pos + 8, ip + 8, bend);
                let off = (m_ip - m_ref) as u32;
                return Some(Seq { ll: (m_ip - anchor) as u32, of_val: off + 3, ml: ml as u32 });
            }

            // 3. Check 5-byte short hash match (matches 4+ bytes)
            if ms_pos > 0 && ip > ms_pos && ip - ms_pos <= self.win_size && Self::eq4(d, ms_pos, ip) {
                // Check ip + 1 in long hash for a better 8-byte match
                if ip + 1 < ilimit {
                    let h8n = self.hash8(d, ip + 1);
                    let mln = self.hash_long[h8n] as usize;
                    self.hash_long[h8n] = (ip + 1) as u32;
                    if mln > 0 && ip + 1 > mln && ip + 1 - mln <= self.win_size && Self::eq8(d, mln, ip + 1) {
                        let mut m_ip = ip + 1;
                        let mut m_ref = mln;
                        while m_ip > anchor && m_ref > 0 && d[m_ip - 1] == d[m_ref - 1] {
                            m_ip -= 1;
                            m_ref -= 1;
                        }
                        let ml = (ip + 1 - m_ip) + 8 + Self::match_len(d, mln + 8, ip + 9, bend);
                        let off = (m_ip - m_ref) as u32;
                        return Some(Seq { ll: (m_ip - anchor) as u32, of_val: off + 3, ml: ml as u32 });
                    }
                }
                let mut m_ip = ip;
                let mut m_ref = ms_pos;
                while m_ip > anchor && m_ref > 0 && d[m_ip - 1] == d[m_ref - 1] {
                    m_ip -= 1;
                    m_ref -= 1;
                }
                let ml = (ip - m_ip) + 4 + Self::match_len(d, ms_pos + 4, ip + 4, bend);
                let off = (m_ip - m_ref) as u32;
                return Some(Seq { ll: (m_ip - anchor) as u32, of_val: off + 3, ml: ml as u32 });
            }

            ip += step;
            if ip >= next_step_at {
                step += 1;
                next_step_at += 128;
            }
        }
        None
    }

    /// Update hash tables and repeat offsets after committing sequence `sq` at `anchor`.
    fn commit(&mut self, d: &[u8], anchor: usize, bend: usize, sq: &Seq, reps: &mut [u32; 3]) -> usize {
        let mstart = anchor + sq.ll as usize;
        let mend = mstart + sq.ml as usize;
        // Update repeat offsets identically to RFC 8878
        if sq.of_val > 3 {
            let off = sq.of_val - 3;
            reps[2] = reps[1];
            reps[1] = reps[0];
            reps[0] = off;
        } else {
            let idx = if sq.ll == 0 { sq.of_val } else { sq.of_val - 1 };
            let off = if idx == 3 { reps[0].saturating_sub(1) } else { reps[idx as usize] };
            if idx > 0 {
                if idx == 1 {
                    reps[1] = reps[0];
                } else {
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                }
                reps[0] = off;
            }
        }
        // Insert match boundary positions (matching libzstd doubleFast)
        if mstart > 0 {
            self.insert(d, mstart, bend);
        }
        if mend >= 2 && mend < bend {
            self.insert(d, mend - 2, bend);
        }
        mend
    }
}

// ---- RFC 8878 predefined tables ----

const PREDEF_LL_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
];
const PREDEF_OF_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const PREDEF_ML_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
    2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2,
    3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

fn ll_code(v: u32) -> (u8, u32, u8) {
    if v < 16 {
        return (v as u8, 0, 0);
    }
    let mut i = 16usize;
    while i + 1 < LL_BASE.len() && LL_BASE[i + 1] <= v {
        i += 1;
    }
    (i as u8, v - LL_BASE[i], LL_BITS[i])
}

fn ml_code(v: u32) -> (u8, u32, u8) {
    if v < 35 {
        return ((v - 3) as u8, 0, 0);
    }
    let mut i = 32usize;
    while i + 1 < ML_BASE.len() && ML_BASE[i + 1] <= v {
        i += 1;
    }
    (i as u8, v - ML_BASE[i], ML_BITS[i])
}

#[inline(always)]
fn of_code(of_val: u32) -> (u8, u32, u8) {
    let bits = 31 - of_val.leading_zeros();
    let base = 1u32 << bits;
    (bits as u8, of_val - base, bits as u8)
}

// ---- xxHash64 (seed 0) for optional Zstd content checksum ----

fn xxhash64(data: &[u8]) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;
    let round = |acc: u64, input: u64| -> u64 {
        acc.wrapping_add(input.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
    };
    let merge = |mut acc: u64, val: u64| -> u64 {
        acc ^= round(0, val);
        acc.wrapping_mul(P1).wrapping_add(P4)
    };
    let mut p = 0usize;
    let n = data.len();
    let mut h: u64 = if n >= 32 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(P1);
        while p + 32 <= n {
            v1 = round(v1, u64::from_le_bytes(data[p..p + 8].try_into().unwrap()));
            v2 = round(v2, u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap()));
            v3 = round(v3, u64::from_le_bytes(data[p + 16..p + 24].try_into().unwrap()));
            v4 = round(v4, u64::from_le_bytes(data[p + 24..p + 32].try_into().unwrap()));
            p += 32;
        }
        let mut h = v1.rotate_left(1).wrapping_add(v2.rotate_left(7)).wrapping_add(v3.rotate_left(12)).wrapping_add(v4.rotate_left(18));
        h = merge(h, v1);
        h = merge(h, v2);
        h = merge(h, v3);
        merge(h, v4)
    } else {
        P5
    };
    h = h.wrapping_add(n as u64);
    while p + 8 <= n {
        let k1 = round(0, u64::from_le_bytes(data[p..p + 8].try_into().unwrap()));
        h ^= k1;
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        p += 8;
    }
    if p + 4 <= n {
        let k = u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as u64;
        h ^= k.wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        p += 4;
    }
    while p < n {
        h ^= (data[p] as u64).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        p += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

// ---- Bitstream helpers ----

/// Backward bit reader (reads from the end of `src`, starting right below the sentinel `1` bit in the last byte).
struct RevBitRd<'a> {
    src: &'a [u8],
    bit_pos: usize, // number of bits remaining to read from index 0
}

impl<'a> RevBitRd<'a> {
    fn new(src: &'a [u8]) -> Result<Self, ()> {
        let last = *src.last().ok_or(())?;
        if last == 0 {
            return Err(());
        }
        let pad = last.leading_zeros() as usize + 1;
        let total_bits = src.len() * 8;
        if pad > total_bits {
            return Err(());
        }
        Ok(Self { src, bit_pos: total_bits - pad })
    }

    #[inline(always)]
    fn read(&mut self, n: u8) -> Result<u32, ()> {
        let n = n as usize;
        if n == 0 {
            return Ok(0);
        }
        if n > self.bit_pos {
            return Err(());
        }
        self.bit_pos -= n;
        let byte_idx = self.bit_pos >> 3;
        let bit_off = self.bit_pos & 7;
        let mut v = 0u64;
        let avail = (self.src.len() - byte_idx).min(8);
        for k in 0..avail {
            v |= (self.src[byte_idx + k] as u64) << (k * 8);
        }
        Ok(((v >> bit_off) & ((1u64 << n) - 1)) as u32)
    }

    /// Peek `n` bits (1..=16), zero-padded at the bottom if fewer than `n` bits remain (used for Huffman decoding).
    #[inline(always)]
    fn peek_padded(&self, n: u8) -> u32 {
        let n = n as usize;
        if self.bit_pos == 0 {
            return 0;
        }
        if self.bit_pos >= n {
            let start = self.bit_pos - n;
            let byte_idx = start >> 3;
            let bit_off = start & 7;
            let mut v = 0u32;
            let avail = (self.src.len() - byte_idx).min(4);
            for k in 0..avail {
                v |= (self.src[byte_idx + k] as u32) << (k * 8);
            }
            (v >> bit_off) & ((1u32 << n) - 1)
        } else {
            let avail = self.src.len().min(4);
            let mut v = 0u32;
            for k in 0..avail {
                v |= (self.src[k] as u32) << (k * 8);
            }
            let raw = v & ((1u32 << self.bit_pos) - 1);
            raw << (n - self.bit_pos)
        }
    }

    #[inline(always)]
    fn consume(&mut self, n: u8) -> Result<(), ()> {
        let n = n as usize;
        if n > self.bit_pos {
            return Err(());
        }
        self.bit_pos -= n;
        Ok(())
    }
}

/// Forward LSB-first bit writer (writes the backward bitstream in reverse order, ending with sentinel `1` bit).
struct FwdBitWr {
    out: Vec<u8>,
    acc: u64,
    bits: u32,
}

impl FwdBitWr {
    fn with_capacity(cap: usize) -> Self {
        Self { out: Vec::with_capacity(cap), acc: 0, bits: 0 }
    }

    #[inline(always)]
    fn put(&mut self, val: u32, n: u8) {
        if n == 0 {
            return;
        }
        self.acc |= (val as u64) << self.bits;
        self.bits += n as u32;
        if self.bits >= 32 {
            self.out.extend_from_slice(&(self.acc as u32).to_le_bytes());
            self.acc >>= 32;
            self.bits -= 32;
        }
    }

    fn finish_with_sentinel(mut self) -> Vec<u8> {
        self.put(1, 1);
        while self.bits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
        if self.bits > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

// ---- FSE Table (Decoder + Exact Encoder) ----

#[derive(Clone, Copy, Default)]
struct FseEntry {
    sym: u8,
    nb_bits: u8,
    baseline: u16,
}

#[derive(Clone)]
struct FseTable {
    al: u8,
    rle_sym: Option<u8>,
    dec: Vec<FseEntry>,
    // Exact encoder lookup built directly from `dec`:
    // For symbol `s`: `enc_c[s]` = effective count (`norm.max(1)`), `enc_off[s]` = start in `enc_states`
    enc_c: Vec<u16>,
    enc_off: Vec<u16>,
    enc_states: Vec<u16>,
}

impl FseTable {
    fn rle(sym: u8) -> Self {
        Self {
            al: 0,
            rle_sym: Some(sym),
            dec: vec![FseEntry { sym, nb_bits: 0, baseline: 0 }],
            enc_c: Vec::new(),
            enc_off: Vec::new(),
            enc_states: Vec::new(),
        }
    }

    fn from_dist(dist: &[i16], al: u8) -> Result<Self, ()> {
        let table_size = 1usize << al;
        let mut dec = vec![FseEntry::default(); table_size];
        let mut sym_next = vec![0u16; dist.len()];
        let mut high = table_size;
        for (s, &c) in dist.iter().enumerate() {
            if c == -1 {
                if high == 0 {
                    return Err(());
                }
                high -= 1;
                dec[high].sym = s as u8;
                sym_next[s] = 1;
            } else if c > 0 {
                sym_next[s] = c as u16;
            }
        }
        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let mask = table_size - 1;
        let mut pos = 0usize;
        for (s, &c) in dist.iter().enumerate() {
            if c > 0 {
                for _ in 0..c {
                    dec[pos].sym = s as u8;
                    pos = (pos + step) & mask;
                    while pos >= high {
                        pos = (pos + step) & mask;
                    }
                }
            }
        }
        if pos != 0 {
            return Err(());
        }
        let mut enc_c = vec![0u16; dist.len()];
        let mut enc_off = vec![0u16; dist.len()];
        let mut total = 0usize;
        for (s, &c) in dist.iter().enumerate() {
            let eff = if c == -1 { 1 } else if c > 0 { c as u16 } else { 0 };
            enc_c[s] = eff;
            enc_off[s] = total as u16;
            total += eff as usize;
        }
        if total != table_size {
            return Err(());
        }
        let mut enc_states = vec![0u16; table_size];
        for (st, e) in dec.iter_mut().enumerate() {
            let s = e.sym as usize;
            let ns = sym_next[s] as usize;
            sym_next[s] += 1;
            let hb = 31 - (ns as u32).leading_zeros();
            let nb = al as u32 - hb;
            e.nb_bits = nb as u8;
            e.baseline = ((ns << nb) - table_size) as u16;
            let c = enc_c[s] as usize;
            enc_states[enc_off[s] as usize + (ns - c)] = st as u16;
        }
        Ok(Self { al, rle_sym: None, dec, enc_c, enc_off, enc_states })
    }

    fn read_header(src: &[u8], max_sym: usize, max_al: u8) -> Result<(Self, usize), ()> {
        let mut bit_pos = 0usize;
        let read_bits = |bp: &mut usize, n: usize| -> Result<u32, ()> {
            if n == 0 {
                return Ok(0);
            }
            let byte_idx = *bp >> 3;
            let bit_off = *bp & 7;
            if *bp + n > src.len() * 8 {
                return Err(());
            }
            let mut v = 0u64;
            let avail = (src.len() - byte_idx).min(8);
            for k in 0..avail {
                v |= (src[byte_idx + k] as u64) << (k * 8);
            }
            *bp += n;
            Ok(((v >> bit_off) & ((1u64 << n) - 1)) as u32)
        };
        let al = read_bits(&mut bit_pos, 4)? as u8 + 5;
        if al > max_al {
            return Err(());
        }
        let mut remaining: i32 = (1 << al) + 1;
        let mut threshold: i32 = 1 << al;
        let mut nbits: usize = al as usize + 1;
        let mut dist = vec![0i16; max_sym + 1];
        let mut sym = 0usize;
        let mut prev_zero = false;
        while remaining > 1 && sym <= max_sym {
            if prev_zero {
                let mut r = read_bits(&mut bit_pos, 2)? as usize;
                let mut skip = r;
                while r == 3 {
                    r = read_bits(&mut bit_pos, 2)? as usize;
                    skip += r;
                }
                sym += skip;
                if sym > max_sym {
                    break;
                }
            }
            let max_val = 2 * threshold - 1 - remaining;
            let small_bits = nbits - 1;
            let byte_idx = bit_pos >> 3;
            let bit_off = bit_pos & 7;
            if byte_idx >= src.len() {
                return Err(());
            }
            let mut raw = 0u64;
            let avail = (src.len() - byte_idx).min(8);
            for k in 0..avail {
                raw |= (src[byte_idx + k] as u64) << (k * 8);
            }
            let peek = (raw >> bit_off) as i32;
            let small_mask = (1 << small_bits) - 1;
            let val = if (peek & small_mask) < max_val {
                bit_pos += small_bits;
                peek & small_mask
            } else {
                let big_mask = (1 << nbits) - 1;
                bit_pos += nbits;
                let mut v = peek & big_mask;
                if v >= threshold {
                    v -= max_val;
                }
                v
            };
            if bit_pos > src.len() * 8 {
                return Err(());
            }
            let count = val - 1;
            dist[sym] = count as i16;
            remaining -= if count == -1 { 1 } else { count };
            if remaining < 1 {
                return Err(());
            }
            prev_zero = count == 0;
            sym += 1;
            while remaining < threshold {
                nbits -= 1;
                threshold >>= 1;
            }
        }
        if remaining != 1 {
            return Err(());
        }
        let used = (bit_pos + 7) >> 3;
        if used > src.len() {
            return Err(());
        }
        let tbl = Self::from_dist(&dist[..sym], al)?;
        Ok((tbl, used))
    }

    #[inline(always)]
    fn init_enc_state(&self, sym: u8) -> Result<u16, ()> {
        if self.rle_sym.is_some() {
            return Ok(0);
        }
        let s = sym as usize;
        if s >= self.enc_c.len() || self.enc_c[s] == 0 {
            return Err(());
        }
        Ok(self.enc_states[self.enc_off[s] as usize])
    }

    /// Encode `sym` in reverse order to reach `target_st`; returns `(prev_st, bits_val, nb_bits)`.
    #[inline(always)]
    fn enc_step(&self, sym: u8, target_st: u16) -> Result<(u16, u32, u8), ()> {
        if self.rle_sym.is_some() {
            return Ok((0, 0, 0));
        }
        let s = sym as usize;
        if s >= self.enc_c.len() || self.enc_c[s] == 0 {
            return Err(());
        }
        let c = self.enc_c[s] as usize;
        let table_size = 1usize << self.al;
        let m = 31 - (c as u32).leading_zeros();
        let max_nb = self.al as u32 - m;
        let split = (c << max_nb) - table_size;
        let t = target_st as usize;
        let nb = if t < split { max_nb - 1 } else { max_nb };
        let sub = (t + table_size) >> nb;
        let prev_st = self.enc_states[self.enc_off[s] as usize + (sub - c)];
        let bits_val = (t - self.dec[prev_st as usize].baseline as usize) as u32;
        Ok((prev_st, bits_val, nb as u8))
    }
}

// ---- Huffman Table (Literals) ----

#[derive(Clone)]
struct HuffTable {
    max_bits: u8,
    dec_sym: Vec<u8>,
    dec_bits: Vec<u8>,
    enc_code: [u16; 256],
    enc_bits: [u8; 256],
}

impl HuffTable {
    fn from_weights(weights: &[u8]) -> Result<Self, ()> {
        if weights.is_empty() || weights.len() > 255 {
            return Err(());
        }
        let mut weight_sum = 0u32;
        let mut rank_count = [0u32; 13];
        for &w in weights {
            if w > 11 {
                return Err(());
            }
            if w > 0 {
                weight_sum += 1u32 << (w - 1);
                rank_count[w as usize] += 1;
            }
        }
        if weight_sum == 0 {
            return Err(());
        }
        let max_bits = (32 - weight_sum.leading_zeros()) as u8;
        if max_bits > 11 {
            return Err(());
        }
        let total = 1u32 << max_bits;
        let rem = total - weight_sum;
        if rem == 0 || !rem.is_power_of_two() {
            return Err(());
        }
        let last_w = (rem.trailing_zeros() + 1) as u8;
        rank_count[last_w as usize] += 1;

        let mut all_w = [0u8; 256];
        all_w[..weights.len()].copy_from_slice(weights);
        all_w[weights.len()] = last_w;

        let mut val_per_rank = [0u32; 13];
        let mut val = 0u32;
        for w in 1..=max_bits as usize {
            val_per_rank[w] = val;
            val = (val + rank_count[w]) >> 1;
        }
        let tsize = 1usize << max_bits;
        let mut dec_sym = vec![0u8; tsize];
        let mut dec_bits = vec![0u8; tsize];
        let mut enc_code = [0u16; 256];
        let mut enc_bits = [0u8; 256];
        for s in 0..=weights.len() {
            let w = all_w[s];
            if w > 0 {
                let nb = max_bits + 1 - w;
                let code = val_per_rank[w as usize];
                val_per_rank[w as usize] += 1;
                enc_code[s] = code as u16;
                enc_bits[s] = nb;
                let shift = max_bits - nb;
                let start = (code as usize) << shift;
                let span = 1usize << shift;
                for i in start..start + span {
                    dec_sym[i] = s as u8;
                    dec_bits[i] = nb;
                }
            }
        }
        Ok(Self { max_bits, dec_sym, dec_bits, enc_code, enc_bits })
    }

    fn read_header(src: &[u8]) -> Result<(Self, usize), ()> {
        let h = *src.first().ok_or(())?;
        if h >= 128 {
            let n = (h - 127) as usize;
            let need = 1 + n.div_ceil(2);
            if need > src.len() {
                return Err(());
            }
            let mut weights = Vec::with_capacity(n);
            for i in 0..n {
                let b = src[1 + (i >> 1)];
                weights.push(if i & 1 == 0 { b >> 4 } else { b & 0x0f });
            }
            Ok((Self::from_weights(&weights)?, need))
        } else {
            let comp_len = h as usize;
            if 1 + comp_len > src.len() || comp_len < 2 {
                return Err(());
            }
            let body = &src[1..1 + comp_len];
            let (fse, hdr_used) = FseTable::read_header(body, 12, 6)?;
            if hdr_used >= body.len() {
                return Err(());
            }
            let mut br = RevBitRd::new(&body[hdr_used..])?;
            let mut s1 = br.read(fse.al)? as usize;
            let mut s2 = br.read(fse.al)? as usize;
            let mut weights = Vec::with_capacity(256);
            loop {
                let e1 = fse.dec[s1];
                weights.push(e1.sym);
                if br.bit_pos < e1.nb_bits as usize {
                    weights.push(fse.dec[s2].sym);
                    break;
                }
                s1 = e1.baseline as usize + br.read(e1.nb_bits)? as usize;

                let e2 = fse.dec[s2];
                weights.push(e2.sym);
                if br.bit_pos < e2.nb_bits as usize {
                    weights.push(fse.dec[s1].sym);
                    break;
                }
                s2 = e2.baseline as usize + br.read(e2.nb_bits)? as usize;
                if weights.len() > 255 {
                    return Err(());
                }
            }
            Ok((Self::from_weights(&weights)?, 1 + comp_len))
        }
    }

    fn decode_stream(&self, src: &[u8], out: &mut Vec<u8>, target_len: usize) -> Result<(), ()> {
        let mut br = RevBitRd::new(src)?;
        let mb = self.max_bits;
        let end = out.len() + target_len;
        while out.len() < end {
            let idx = br.peek_padded(mb) as usize;
            let nb = self.dec_bits[idx];
            if nb == 0 {
                return Err(());
            }
            br.consume(nb)?;
            out.push(self.dec_sym[idx]);
        }
        if br.bit_pos != 0 {
            return Err(());
        }
        Ok(())
    }

    fn encode_stream(&self, lits: &[u8]) -> Result<Vec<u8>, ()> {
        let mut bw = FwdBitWr::with_capacity(lits.len());
        for &b in lits.iter().rev() {
            let nb = self.enc_bits[b as usize];
            if nb == 0 {
                return Err(());
            }
            bw.put(self.enc_code[b as usize] as u32, nb);
        }
        Ok(bw.finish_with_sentinel())
    }
}

// ---- Varint helpers ----

fn put_uvar(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

fn get_uvar(b: &[u8], p: &mut usize) -> Option<u64> {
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

// ---- Frame & Block parsing ----

struct Seq {
    ll: u32,
    of_val: u32,
    ml: u32,
}

enum BlockMeta {
    Raw { last: bool, size: u32 },
    Rle { last: bool, size: u32 },
    Comp {
        last: bool,
        ltype: u8,
        lsize_fmt: u8,
        huff_hdr: Vec<u8>,
        num_seq: u32,
        modes: u8,
        ll_hdr: Vec<u8>,
        of_hdr: Vec<u8>,
        ml_hdr: Vec<u8>,
        num_lits: u32,
    },
}

struct FrameParsed {
    fhdr: Vec<u8>,
    win_size: usize,
    plain_start: usize,
    plain_len: usize,
    blocks: Vec<BlockMeta>,
    seqs: Vec<Seq>,
}

fn parse_frame_header(raw: &[u8]) -> Result<(usize, usize, Option<u64>, bool), ()> {
    if raw.len() < 6 || !raw.starts_with(&ZSTD_MAGIC) {
        return Err(());
    }
    let fhd = raw[4];
    let fcs_flag = fhd >> 6;
    let single_seg = (fhd >> 5) & 1 != 0;
    if (fhd >> 3) & 3 != 0 {
        return Err(()); // unused/reserved bits must be 0
    }
    let has_chk = (fhd >> 2) & 1 != 0;
    let dict_flag = fhd & 3;
    if dict_flag != 0 {
        return Err(()); // external dictionary not supported
    }
    let mut p = 5usize;
    let mut win_size = 0usize;
    if !single_seg {
        let wd = *raw.get(p).ok_or(())?;
        p += 1;
        let exp = (wd >> 3) as u32;
        let mant = (wd & 7) as usize;
        let base = 1usize.checked_shl(10 + exp).ok_or(())?;
        win_size = base + (base >> 3) * mant;
    }
    let fcs = match (fcs_flag, single_seg) {
        (0, false) => None,
        (0, true) => {
            let v = *raw.get(p).ok_or(())? as u64;
            p += 1;
            Some(v)
        }
        (1, _) => {
            let b = raw.get(p..p + 2).ok_or(())?;
            p += 2;
            Some(u16::from_le_bytes([b[0], b[1]]) as u64 + 256)
        }
        (2, _) => {
            let b = raw.get(p..p + 4).ok_or(())?;
            p += 4;
            Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
        }
        _ => {
            let b = raw.get(p..p + 8).ok_or(())?;
            p += 8;
            Some(u64::from_le_bytes(b.try_into().unwrap()))
        }
    };
    if single_seg {
        win_size = fcs.ok_or(())? as usize;
    }
    if win_size > MAX_WIN {
        return Err(());
    }
    Ok((p, win_size, fcs, has_chk))
}

fn parse_one_frame(raw: &[u8], plain: &mut Vec<u8>, max_plain: usize) -> Result<(usize, FrameParsed), ()> {
    let (hdr_end, win_size, fcs, has_chk) = parse_frame_header(raw)?;
    let frame_plain_start = plain.len();
    if let Some(expected) = fcs {
        if expected as usize > max_plain.saturating_sub(frame_plain_start) {
            return Err(());
        }
    }
    let mut p = hdr_end;
    let mut blocks = Vec::new();
    let mut all_seqs = Vec::new();
    let mut prev_huff: Option<HuffTable> = None;
    let mut prev_ll: Option<FseTable> = None;
    let mut prev_of: Option<FseTable> = None;
    let mut prev_ml: Option<FseTable> = None;
    let mut reps = [1u32, 4, 8];
    let mut lits = Vec::new();

    let predef_ll = FseTable::from_dist(&PREDEF_LL_DIST, 6)?;
    let predef_of = FseTable::from_dist(&PREDEF_OF_DIST, 5)?;
    let predef_ml = FseTable::from_dist(&PREDEF_ML_DIST, 6)?;

    loop {
        let bh = raw.get(p..p + 3).ok_or(())?;
        p += 3;
        let v = (bh[0] as u32) | ((bh[1] as u32) << 8) | ((bh[2] as u32) << 16);
        let last = (v & 1) != 0;
        let btype = ((v >> 1) & 3) as u8;
        let bsize = (v >> 3) as usize;
        if bsize > MAX_BLOCK {
            return Err(());
        }
        match btype {
            0 => {
                let src = raw.get(p..p + bsize).ok_or(())?;
                p += bsize;
                if plain.len() + bsize > max_plain {
                    return Err(());
                }
                plain.extend_from_slice(src);
                blocks.push(BlockMeta::Raw { last, size: bsize as u32 });
            }
            1 => {
                let b = *raw.get(p).ok_or(())?;
                p += 1;
                let fp_len = plain.len() - frame_plain_start;
                if plain.len() + bsize > max_plain || !super::deflate::within_ratio_so_far(fp_len + bsize, p) {
                    return Err(());
                }
                plain.resize(plain.len() + bsize, b);
                blocks.push(BlockMeta::Rle { last, size: bsize as u32 });
            }
            2 => {
                let blk = raw.get(p..p + bsize).ok_or(())?;
                p += bsize;
                let mut bp = 0usize;
                // 1. Literals section
                let lb0 = *blk.get(bp).ok_or(())?;
                let ltype = lb0 & 3;
                let lsize_fmt = (lb0 >> 2) & 3;
                lits.clear();
                let mut huff_hdr = Vec::new();
                match ltype {
                    0 => {
                        let regen = match lsize_fmt {
                            0 | 2 => {
                                bp += 1;
                                (lb0 >> 3) as usize
                            }
                            1 => {
                                let lb1 = *blk.get(bp + 1).ok_or(())?;
                                bp += 2;
                                ((lb0 >> 4) as usize) | ((lb1 as usize) << 4)
                            }
                            _ => {
                                let lb1 = *blk.get(bp + 1).ok_or(())?;
                                let lb2 = *blk.get(bp + 2).ok_or(())?;
                                bp += 3;
                                ((lb0 >> 4) as usize) | ((lb1 as usize) << 4) | ((lb2 as usize) << 12)
                            }
                        };
                        let src = blk.get(bp..bp + regen).ok_or(())?;
                        bp += regen;
                        lits.extend_from_slice(src);
                    }
                    1 => {
                        let regen = match lsize_fmt {
                            0 | 2 => {
                                bp += 1;
                                (lb0 >> 3) as usize
                            }
                            1 => {
                                let lb1 = *blk.get(bp + 1).ok_or(())?;
                                bp += 2;
                                ((lb0 >> 4) as usize) | ((lb1 as usize) << 4)
                            }
                            _ => {
                                let lb1 = *blk.get(bp + 1).ok_or(())?;
                                let lb2 = *blk.get(bp + 2).ok_or(())?;
                                bp += 3;
                                ((lb0 >> 4) as usize) | ((lb1 as usize) << 4) | ((lb2 as usize) << 12)
                            }
                        };
                        let b = *blk.get(bp).ok_or(())?;
                        bp += 1;
                        if regen > MAX_BLOCK {
                            return Err(());
                        }
                        lits.resize(regen, b);
                    }
                    2 | 3 => {
                        let (nstreams, regen, comp) = match lsize_fmt {
                            0 => {
                                let b = blk.get(bp..bp + 3).ok_or(())?;
                                bp += 3;
                                let w = (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16);
                                (1usize, ((w >> 4) & 0x3ff) as usize, ((w >> 14) & 0x3ff) as usize)
                            }
                            1 => {
                                let b = blk.get(bp..bp + 3).ok_or(())?;
                                bp += 3;
                                let w = (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16);
                                (4usize, ((w >> 4) & 0x3ff) as usize, ((w >> 14) & 0x3ff) as usize)
                            }
                            2 => {
                                let b = blk.get(bp..bp + 4).ok_or(())?;
                                bp += 4;
                                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                                (4usize, ((w >> 4) & 0x3fff) as usize, ((w >> 18) & 0x3fff) as usize)
                            }
                            _ => {
                                let b = blk.get(bp..bp + 5).ok_or(())?;
                                bp += 5;
                                let w = (b[0] as u64) | ((b[1] as u64) << 8) | ((b[2] as u64) << 16) | ((b[3] as u64) << 24) | ((b[4] as u64) << 32);
                                (4usize, ((w >> 4) & 0x3ffff) as usize, ((w >> 22) & 0x3ffff) as usize)
                            }
                        };
                        if regen > MAX_BLOCK {
                            return Err(());
                        }
                        let cdata = blk.get(bp..bp + comp).ok_or(())?;
                        bp += comp;
                        let mut cp = 0usize;
                        if ltype == 2 {
                            let (ht, hu) = HuffTable::read_header(cdata)?;
                            huff_hdr = cdata[..hu].to_vec();
                            cp = hu;
                            prev_huff = Some(ht);
                        }
                        let ht = prev_huff.as_ref().ok_or(())?;
                        lits.reserve(regen);
                        if nstreams == 1 {
                            ht.decode_stream(&cdata[cp..], &mut lits, regen)?;
                        } else {
                            let jt = cdata.get(cp..cp + 6).ok_or(())?;
                            cp += 6;
                            let s0 = u16::from_le_bytes([jt[0], jt[1]]) as usize;
                            let s1 = u16::from_le_bytes([jt[2], jt[3]]) as usize;
                            let s2 = u16::from_le_bytes([jt[4], jt[5]]) as usize;
                            let total_s = cdata.len() - cp;
                            if s0 + s1 + s2 > total_s {
                                return Err(());
                            }
                            let s3 = total_s - s0 - s1 - s2;
                            let seg_len = regen.div_ceil(4);
                            if seg_len * 3 > regen {
                                return Err(());
                            }
                            let last_len = regen - seg_len * 3;
                            ht.decode_stream(&cdata[cp..cp + s0], &mut lits, seg_len)?;
                            cp += s0;
                            ht.decode_stream(&cdata[cp..cp + s1], &mut lits, seg_len)?;
                            cp += s1;
                            ht.decode_stream(&cdata[cp..cp + s2], &mut lits, seg_len)?;
                            cp += s2;
                            ht.decode_stream(&cdata[cp..cp + s3], &mut lits, last_len)?;
                        }
                    }
                    _ => unreachable!(),
                }
                let num_lits = lits.len() as u32;

                // 2. Sequences section
                let sb0 = *blk.get(bp).ok_or(())?;
                bp += 1;
                let num_seq = if sb0 == 0 {
                    0usize
                } else if sb0 < 128 {
                    sb0 as usize
                } else if sb0 < 255 {
                    let sb1 = *blk.get(bp).ok_or(())?;
                    bp += 1;
                    (((sb0 - 128) as usize) << 8) + sb1 as usize
                } else {
                    let b = blk.get(bp..bp + 2).ok_or(())?;
                    bp += 2;
                    u16::from_le_bytes([b[0], b[1]]) as usize + 0x7F00
                };

                let mut modes = 0u8;
                let mut ll_hdr = Vec::new();
                let mut of_hdr = Vec::new();
                let mut ml_hdr = Vec::new();
                let mut lit_pos = 0usize;

                if num_seq > 0 {
                    modes = *blk.get(bp).ok_or(())?;
                    bp += 1;
                    if modes & 3 != 0 {
                        return Err(());
                    }
                    let ll_mode = (modes >> 6) & 3;
                    let of_mode = (modes >> 4) & 3;
                    let ml_mode = (modes >> 2) & 3;

                    let load_tbl = |mode: u8, bp: &mut usize, predef: &FseTable, prev: &mut Option<FseTable>, hdr: &mut Vec<u8>, max_sym: usize, max_al: u8| -> Result<(), ()> {
                        match mode {
                            0 => *prev = Some(predef.clone()),
                            1 => {
                                let s = *blk.get(*bp).ok_or(())?;
                                *bp += 1;
                                if s as usize > max_sym {
                                    return Err(());
                                }
                                hdr.push(s);
                                *prev = Some(FseTable::rle(s));
                            }
                            2 => {
                                let (t, u) = FseTable::read_header(&blk[*bp..], max_sym, max_al)?;
                                hdr.extend_from_slice(&blk[*bp..*bp + u]);
                                *bp += u;
                                *prev = Some(t);
                            }
                            3 => {
                                if prev.is_none() {
                                    return Err(());
                                }
                            }
                            _ => unreachable!(),
                        }
                        Ok(())
                    };

                    load_tbl(ll_mode, &mut bp, &predef_ll, &mut prev_ll, &mut ll_hdr, 35, 9)?;
                    load_tbl(of_mode, &mut bp, &predef_of, &mut prev_of, &mut of_hdr, 31, 8)?;
                    load_tbl(ml_mode, &mut bp, &predef_ml, &mut prev_ml, &mut ml_hdr, 52, 9)?;

                    let ll_t = prev_ll.as_ref().ok_or(())?;
                    let of_t = prev_of.as_ref().ok_or(())?;
                    let ml_t = prev_ml.as_ref().ok_or(())?;

                    let mut br = RevBitRd::new(&blk[bp..])?;
                    let mut ll_st = br.read(ll_t.al)? as usize;
                    let mut of_st = br.read(of_t.al)? as usize;
                    let mut ml_st = br.read(ml_t.al)? as usize;

                    all_seqs.reserve(num_seq);
                    for i in 0..num_seq {
                        let ll_e = ll_t.dec[ll_st];
                        let of_e = of_t.dec[of_st];
                        let ml_e = ml_t.dec[ml_st];
                        let of_nb = of_e.sym;
                        let of_val = (1u32 << of_nb) + br.read(of_nb)?;
                        let ml = ML_BASE[ml_e.sym as usize] + br.read(ML_BITS[ml_e.sym as usize])?;
                        let ll = LL_BASE[ll_e.sym as usize] + br.read(LL_BITS[ll_e.sym as usize])?;
                        if i + 1 < num_seq {
                            ll_st = ll_e.baseline as usize + br.read(ll_e.nb_bits)? as usize;
                            ml_st = ml_e.baseline as usize + br.read(ml_e.nb_bits)? as usize;
                            of_st = of_e.baseline as usize + br.read(of_e.nb_bits)? as usize;
                        }
                        all_seqs.push(Seq { ll, of_val, ml });

                        // Execute sequence
                        let llu = ll as usize;
                        if lit_pos + llu > lits.len() {
                            return Err(());
                        }
                        let mlu = ml as usize;
                        let fp_len = plain.len() - frame_plain_start;
                        if plain.len() + llu + mlu > max_plain || !super::deflate::within_ratio_so_far(fp_len + llu + mlu, p) {
                            return Err(());
                        }
                        plain.extend_from_slice(&lits[lit_pos..lit_pos + llu]);
                        lit_pos += llu;

                        let offset = if of_val > 3 {
                            let off = of_val - 3;
                            reps[2] = reps[1];
                            reps[1] = reps[0];
                            reps[0] = off;
                            off
                        } else {
                            let idx = if ll == 0 { of_val } else { of_val - 1 };
                            let off = if idx == 3 {
                                reps[0].checked_sub(1).ok_or(())?
                            } else {
                                reps[idx as usize]
                            };
                            if off == 0 {
                                return Err(());
                            }
                            if idx > 0 {
                                if idx == 1 {
                                    reps[1] = reps[0];
                                } else {
                                    reps[2] = reps[1];
                                    reps[1] = reps[0];
                                }
                                reps[0] = off;
                            }
                            off
                        };
                        let off_u = offset as usize;
                        let frame_pos = plain.len() - frame_plain_start;
                        if off_u == 0 || off_u > frame_pos || off_u > win_size.max(MAX_BLOCK) {
                            return Err(());
                        }
                        let st = plain.len() - off_u;
                        if off_u >= mlu {
                            plain.extend_from_within(st..st + mlu);
                        } else {
                            for k in 0..mlu {
                                let b = plain[st + k];
                                plain.push(b);
                            }
                        }
                    }
                    if br.bit_pos != 0 {
                        return Err(());
                    }
                } else if bp != blk.len() {
                    return Err(());
                }

                // Trailing literals
                if lit_pos < lits.len() {
                    let rem = lits.len() - lit_pos;
                    if plain.len() + rem > max_plain {
                        return Err(());
                    }
                    plain.extend_from_slice(&lits[lit_pos..]);
                }

                blocks.push(BlockMeta::Comp {
                    last,
                    ltype,
                    lsize_fmt,
                    huff_hdr,
                    num_seq: num_seq as u32,
                    modes,
                    ll_hdr,
                    of_hdr,
                    ml_hdr,
                    num_lits,
                });
            }
            _ => return Err(()), // reserved block type 3
        }
        if last {
            break;
        }
    }

    let frame_plain_len = plain.len() - frame_plain_start;
    if let Some(expected) = fcs {
        if frame_plain_len as u64 != expected {
            return Err(());
        }
    }
    if has_chk {
        let chk_bytes = raw.get(p..p + 4).ok_or(())?;
        p += 4;
        let expected = u32::from_le_bytes([chk_bytes[0], chk_bytes[1], chk_bytes[2], chk_bytes[3]]);
        let actual = (xxhash64(&plain[frame_plain_start..]) & 0xFFFF_FFFF) as u32;
        if actual != expected {
            return Err(());
        }
    }
    if !super::deflate::within_ratio(frame_plain_len, p) {
        return Err(());
    }
    Ok((
        p,
        FrameParsed {
            fhdr: raw[4..hdr_end].to_vec(),
            win_size,
            plain_start: frame_plain_start,
            plain_len: frame_plain_len,
            blocks,
            seqs: all_seqs,
        },
    ))
}

/// Scan a single Zstd frame (or a contiguous run of Zstd frames when `multi == true`) at `raw[0..]`.
pub(crate) fn analyse(raw: &[u8], multi: bool) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if raw.len() < 12 || !raw.starts_with(&ZSTD_MAGIC) {
        return None;
    }
    let mut plain = Vec::new();
    let mut frames = Vec::new();
    let mut used = 0usize;
    loop {
        if used + 6 > raw.len() || !raw[used..].starts_with(&ZSTD_MAGIC) {
            break;
        }
        match parse_one_frame(&raw[used..], &mut plain, MAX_PLAIN) {
            Ok((u, fp)) => {
                used += u;
                frames.push(fp);
                if !multi {
                    break;
                }
            }
            Err(()) => break,
        }
    }
    if frames.is_empty() || plain.is_empty() {
        return None;
    }
    if !super::deflate::within_ratio(plain.len(), used) {
        return None;
    }

    // Predict sequences with deterministic doubleFast matcher and store only hit runs + missed sequences
    let mut s_run = Vec::new();
    let mut s_ll = Vec::new();
    let mut s_ml = Vec::new();
    let mut s_ofc = Vec::new();
    let mut s_ofe = Vec::new();
    let mut hit_run = 0u64;

    for f in &frames {
        let fplain = &plain[f.plain_start..f.plain_start + f.plain_len];
        let mut pred = ZstdPred::new(f.plain_len, f.win_size);
        let mut reps = [1u32, 4, 8];
        let mut fpos = 0usize;
        let mut sq_idx = 0usize;
        for b in &f.blocks {
            match b {
                BlockMeta::Raw { size, .. } | BlockMeta::Rle { size, .. } => {
                    fpos += *size as usize;
                }
                BlockMeta::Comp { num_seq, num_lits, .. } => {
                    let nseq = *num_seq as usize;
                    let bseqs = &f.seqs[sq_idx..sq_idx + nseq];
                    sq_idx += nseq;
                    let sum_ml: usize = bseqs.iter().map(|s| s.ml as usize).sum();
                    let bend = fpos + *num_lits as usize + sum_ml;
                    let mut anchor = fpos;
                    let mut after_match = false;
                    for sq in bseqs {
                        let pseq = pred.predict_seq(fplain, anchor, bend, &reps, after_match);
                        if pseq.as_ref().map(|p| p.ll == sq.ll && p.of_val == sq.of_val && p.ml == sq.ml).unwrap_or(false) {
                            hit_run += 1;
                        } else {
                            put_uvar(&mut s_run, hit_run);
                            hit_run = 0;
                            if sq.ll < 255 {
                                s_ll.push(sq.ll as u8);
                            } else {
                                s_ll.push(255);
                                put_uvar(&mut s_ll, (sq.ll - 255) as u64);
                            }
                            let mlm = sq.ml - 3;
                            if mlm < 255 {
                                s_ml.push(mlm as u8);
                            } else {
                                s_ml.push(255);
                                put_uvar(&mut s_ml, (mlm - 255) as u64);
                            }
                            let (oc, ext, nb) = of_code(sq.of_val);
                            s_ofc.push(oc);
                            if nb == 0 {
                                // no extra bytes
                            } else if nb <= 8 {
                                s_ofe.push(ext as u8);
                            } else if nb <= 16 {
                                s_ofe.extend_from_slice(&(ext as u16).to_le_bytes());
                            } else {
                                s_ofe.extend_from_slice(&ext.to_le_bytes());
                            }
                        }
                        anchor = pred.commit(fplain, anchor, bend, sq, &mut reps);
                        after_match = true;
                    }
                    fpos = bend;
                }
            }
        }
    }
    put_uvar(&mut s_run, hit_run);

    let mut recon = Vec::with_capacity(64 + s_run.len() + s_ll.len() + s_ml.len() + s_ofc.len() + s_ofe.len());
    recon.push(KIND_ZSTD);
    recon.push(RECON_VER);
    put_uvar(&mut recon, frames.len() as u64);
    for f in &frames {
        put_uvar(&mut recon, f.fhdr.len() as u64);
        recon.extend_from_slice(&f.fhdr);
        put_uvar(&mut recon, f.plain_len as u64);
        put_uvar(&mut recon, f.blocks.len() as u64);
        let mut sq_idx = 0usize;
        for b in &f.blocks {
            match b {
                BlockMeta::Raw { last, size } => {
                    recon.push((*last as u8) << 2);
                    put_uvar(&mut recon, *size as u64);
                }
                BlockMeta::Rle { last, size } => {
                    recon.push(((*last as u8) << 2) | 1);
                    put_uvar(&mut recon, *size as u64);
                }
                BlockMeta::Comp { last, ltype, lsize_fmt, huff_hdr, num_seq, modes, ll_hdr, of_hdr, ml_hdr, num_lits } => {
                    let nseq = *num_seq as usize;
                    let sum_ml: usize = f.seqs[sq_idx..sq_idx + nseq].iter().map(|s| s.ml as usize).sum();
                    sq_idx += nseq;
                    let blk_plain_len = *num_lits as usize + sum_ml;
                    recon.push(((*last as u8) << 2) | 2);
                    recon.push((lsize_fmt << 2) | ltype);
                    put_uvar(&mut recon, *num_lits as u64);
                    put_uvar(&mut recon, blk_plain_len as u64);
                    if *ltype == 2 {
                        put_uvar(&mut recon, huff_hdr.len() as u64);
                        recon.extend_from_slice(huff_hdr);
                    }
                    put_uvar(&mut recon, *num_seq as u64);
                    if *num_seq > 0 {
                        recon.push(*modes);
                        for h in [ll_hdr, of_hdr, ml_hdr] {
                            if !h.is_empty() {
                                put_uvar(&mut recon, h.len() as u64);
                                recon.extend_from_slice(h);
                            }
                        }
                    }
                }
            }
        }
    }
    for s in [&s_run, &s_ll, &s_ml, &s_ofc, &s_ofe] {
        put_uvar(&mut recon, s.len() as u64);
    }
    for s in [s_run, s_ll, s_ml, s_ofc, s_ofe] {
        recon.extend_from_slice(&s);
    }
    Some((used, plain, recon))
}

/// Bit-exact rebuild of Zstandard frame(s) from `(plain, recon)` (`recon[0] == 43`).
pub(crate) fn rebuild(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    if recon.len() < 4 || recon[0] != KIND_ZSTD || recon[1] != RECON_VER {
        return Err(());
    }
    let mut p = 2usize;
    let nf = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
    if nf == 0 || nf > plain.len() + 1 {
        return Err(());
    }

    struct FMeta<'a> {
        fhdr: &'a [u8],
        plain_len: usize,
        blocks: Vec<BMeta<'a>>,
    }
    enum BMeta<'a> {
        Raw { last: bool, size: usize },
        Rle { last: bool, size: usize },
        Comp {
            last: bool,
            ltype: u8,
            lsize_fmt: u8,
            num_lits: usize,
            blk_plain_len: usize,
            huff_hdr: &'a [u8],
            num_seq: usize,
            modes: u8,
            ll_hdr: &'a [u8],
            of_hdr: &'a [u8],
            ml_hdr: &'a [u8],
        },
    }

    let mut frames = Vec::with_capacity(nf.min(4096));
    let mut total_plain = 0usize;
    for _ in 0..nf {
        let fl = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
        let fhdr = recon.get(p..p.checked_add(fl).ok_or(())?).ok_or(())?;
        p += fl;
        let plen = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
        total_plain = total_plain.checked_add(plen).ok_or(())?;
        let nb = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
        if nb > MAX_PLAIN {
            return Err(());
        }
        let mut blocks = Vec::with_capacity(nb.min(4096));
        for _ in 0..nb {
            let tag = *recon.get(p).ok_or(())?;
            p += 1;
            let btype = tag & 3;
            let last = (tag & 4) != 0;
            match btype {
                0 => {
                    let size = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
                    blocks.push(BMeta::Raw { last, size });
                }
                1 => {
                    let size = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
                    blocks.push(BMeta::Rle { last, size });
                }
                2 => {
                    let lm = *recon.get(p).ok_or(())?;
                    p += 1;
                    let ltype = lm & 3;
                    let lsize_fmt = (lm >> 2) & 3;
                    let num_lits = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
                    let blk_plain_len = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
                    let huff_hdr = if ltype == 2 {
                        let hl = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
                        let s = recon.get(p..p.checked_add(hl).ok_or(())?).ok_or(())?;
                        p += hl;
                        s
                    } else {
                        &[]
                    };
                    let num_seq = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
                    let (modes, ll_hdr, of_hdr, ml_hdr) = if num_seq > 0 {
                        let m = *recon.get(p).ok_or(())?;
                        p += 1;
                        let read_h = |mode: u8, p: &mut usize| -> Result<&[u8], ()> {
                            if mode == 1 || mode == 2 {
                                let l = usize::try_from(get_uvar(recon, p).ok_or(())?).map_err(|_| ())?;
                                let s = recon.get(*p..p.checked_add(l).ok_or(())?).ok_or(())?;
                                *p += l;
                                Ok(s)
                            } else {
                                Ok(&[])
                            }
                        };
                        let llh = read_h((m >> 6) & 3, &mut p)?;
                        let ofh = read_h((m >> 4) & 3, &mut p)?;
                        let mlh = read_h((m >> 2) & 3, &mut p)?;
                        (m, llh, ofh, mlh)
                    } else {
                        (0, &[][..], &[][..], &[][..])
                    };
                    blocks.push(BMeta::Comp { last, ltype, lsize_fmt, num_lits, blk_plain_len, huff_hdr, num_seq, modes, ll_hdr, of_hdr, ml_hdr });
                }
                _ => return Err(()),
            }
        }
        frames.push(FMeta { fhdr, plain_len: plen, blocks });
    }
    if total_plain != plain.len() {
        return Err(());
    }

    let mut slens = [0usize; 5];
    for sl in &mut slens {
        *sl = usize::try_from(get_uvar(recon, &mut p).ok_or(())?).map_err(|_| ())?;
    }
    let mut cols = [&[][..]; 5];
    for i in 0..5 {
        let end = p.checked_add(slens[i]).ok_or(())?;
        cols[i] = recon.get(p..end).ok_or(())?;
        p = end;
    }
    if p != recon.len() {
        return Err(());
    }

    let (mut p_run, mut p_ll, mut p_ml, mut p_ofc, mut p_ofe) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut hit_run = get_uvar(cols[0], &mut p_run).ok_or(())?;
    let predef_ll = FseTable::from_dist(&PREDEF_LL_DIST, 6)?;
    let predef_of = FseTable::from_dist(&PREDEF_OF_DIST, 5)?;
    let predef_ml = FseTable::from_dist(&PREDEF_ML_DIST, 6)?;

    let mut out = Vec::with_capacity(plain.len() / 2 + 64);
    let mut plain_pos = 0usize;
    let mut lits = Vec::new();
    let mut seqs = Vec::new();
    let mut blk_buf = Vec::new();

    for f in &frames {
        let frame_start = plain_pos;
        let frame_end = frame_start.checked_add(f.plain_len).ok_or(())?;
        let fplain = plain.get(frame_start..frame_end).ok_or(())?;
        out.extend_from_slice(&ZSTD_MAGIC);
        out.extend_from_slice(f.fhdr);
        let fhd0 = *f.fhdr.first().ok_or(())?;
        let single_seg = (fhd0 >> 5) & 1 != 0;
        let has_chk = (fhd0 >> 2) & 1 != 0;
        let win_size = if single_seg {
            f.plain_len
        } else {
            let wd = *f.fhdr.get(1).ok_or(())?;
            let exp = (wd >> 3) as u32;
            let mant = (wd & 7) as usize;
            let base = 1usize.checked_shl(10 + exp).ok_or(())?;
            base + (base >> 3) * mant
        };
        if win_size > MAX_WIN {
            return Err(());
        }

        let mut pred = ZstdPred::new(f.plain_len, win_size);
        let mut reps = [1u32, 4, 8];
        let mut fpos = 0usize;

        let mut prev_huff: Option<HuffTable> = None;
        let mut prev_ll: Option<FseTable> = None;
        let mut prev_of: Option<FseTable> = None;
        let mut prev_ml: Option<FseTable> = None;

        for b in &f.blocks {
            match *b {
                BMeta::Raw { last, size } => {
                    let h = ((size as u32) << 3) | (last as u32);
                    out.extend_from_slice(&h.to_le_bytes()[..3]);
                    let src = plain.get(plain_pos..plain_pos.checked_add(size).ok_or(())?).ok_or(())?;
                    out.extend_from_slice(src);
                    plain_pos += size;
                    fpos += size;
                }
                BMeta::Rle { last, size } => {
                    let h = ((size as u32) << 3) | (1 << 1) | (last as u32);
                    out.extend_from_slice(&h.to_le_bytes()[..3]);
                    let byte = *plain.get(plain_pos).ok_or(())?;
                    out.push(byte);
                    plain_pos = plain_pos.checked_add(size).ok_or(())?;
                    fpos += size;
                }
                BMeta::Comp { last, ltype, lsize_fmt, num_lits, blk_plain_len, huff_hdr, num_seq, modes, ll_hdr, of_hdr, ml_hdr } => {
                    if num_lits > MAX_BLOCK || num_seq > MAX_BLOCK || blk_plain_len > MAX_BLOCK {
                        return Err(());
                    }
                    let bend = fpos.checked_add(blk_plain_len).ok_or(())?;
                    if bend > fplain.len() {
                        return Err(());
                    }
                    // Predict / read sequences for this block and slice literals from `plain`
                    seqs.clear();
                    lits.clear();
                    seqs.reserve(num_seq);
                    lits.reserve(num_lits);
                    let mut anchor = fpos;
                    let mut after_match = false;
                    for _ in 0..num_seq {
                        let pseq = pred.predict_seq(fplain, anchor, bend, &reps, after_match);
                        let sq = if hit_run > 0 {
                            hit_run -= 1;
                            pseq.ok_or(())?
                        } else {
                            let ll0 = *cols[1].get(p_ll).ok_or(())?;
                            p_ll += 1;
                            let ll = if ll0 < 255 {
                                ll0 as u32
                            } else {
                                255 + u32::try_from(get_uvar(cols[1], &mut p_ll).ok_or(())?).map_err(|_| ())?
                            };
                            let ml0 = *cols[2].get(p_ml).ok_or(())?;
                            p_ml += 1;
                            let ml = 3 + if ml0 < 255 {
                                ml0 as u32
                            } else {
                                255 + u32::try_from(get_uvar(cols[2], &mut p_ml).ok_or(())?).map_err(|_| ())?
                            };
                            let oc = *cols[3].get(p_ofc).ok_or(())?;
                            p_ofc += 1;
                            if oc > 31 {
                                return Err(());
                            }
                            let ext = if oc == 0 {
                                0u32
                            } else if oc <= 8 {
                                let b = *cols[4].get(p_ofe).ok_or(())?;
                                p_ofe += 1;
                                b as u32
                            } else if oc <= 16 {
                                let b = cols[4].get(p_ofe..p_ofe + 2).ok_or(())?;
                                p_ofe += 2;
                                u16::from_le_bytes([b[0], b[1]]) as u32
                            } else {
                                let b = cols[4].get(p_ofe..p_ofe + 4).ok_or(())?;
                                p_ofe += 4;
                                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                            };
                            let of_val = (1u32 << oc) + ext;
                            hit_run = get_uvar(cols[0], &mut p_run).ok_or(())?;
                            Seq { ll, of_val, ml }
                        };

                        let llu = sq.ll as usize;
                        let mlu = sq.ml as usize;
                        let lsrc = plain.get(plain_pos..plain_pos.checked_add(llu).ok_or(())?).ok_or(())?;
                        lits.extend_from_slice(lsrc);
                        plain_pos = plain_pos.checked_add(llu + mlu).ok_or(())?;
                        anchor = pred.commit(fplain, anchor, bend, &sq, &mut reps);
                        after_match = true;
                        seqs.push(sq);
                    }
                    // Trailing literals
                    if lits.len() > num_lits {
                        return Err(());
                    }
                    let rem = num_lits - lits.len();
                    if rem > 0 {
                        let lsrc = plain.get(plain_pos..plain_pos.checked_add(rem).ok_or(())?).ok_or(())?;
                        lits.extend_from_slice(lsrc);
                        plain_pos += rem;
                    }
                    fpos = bend;

                    // Build block body
                    blk_buf.clear();
                    // 1. Literals section
                    match ltype {
                        0 => {
                            let r = lits.len() as u32;
                            match lsize_fmt {
                                0 | 2 => blk_buf.push(((r as u8) << 3) | (lsize_fmt << 2)),
                                1 => {
                                    let w = (r << 4) | ((lsize_fmt as u32) << 2);
                                    blk_buf.extend_from_slice(&(w as u16).to_le_bytes());
                                }
                                _ => {
                                    let w = (r << 4) | ((lsize_fmt as u32) << 2);
                                    blk_buf.extend_from_slice(&w.to_le_bytes()[..3]);
                                }
                            }
                            blk_buf.extend_from_slice(&lits);
                        }
                        1 => {
                            let r = lits.len() as u32;
                            match lsize_fmt {
                                0 | 2 => blk_buf.push(((r as u8) << 3) | (lsize_fmt << 2) | 1),
                                1 => {
                                    let w = (r << 4) | ((lsize_fmt as u32) << 2) | 1;
                                    blk_buf.extend_from_slice(&(w as u16).to_le_bytes());
                                }
                                _ => {
                                    let w = (r << 4) | ((lsize_fmt as u32) << 2) | 1;
                                    blk_buf.extend_from_slice(&w.to_le_bytes()[..3]);
                                }
                            }
                            blk_buf.push(*lits.first().ok_or(())?);
                        }
                        2 | 3 => {
                            if ltype == 2 {
                                let (ht, hu) = HuffTable::read_header(huff_hdr)?;
                                if hu != huff_hdr.len() {
                                    return Err(());
                                }
                                prev_huff = Some(ht);
                            }
                            let ht = prev_huff.as_ref().ok_or(())?;
                            let mut cdata = Vec::new();
                            if ltype == 2 {
                                cdata.extend_from_slice(huff_hdr);
                            }
                            if lsize_fmt == 0 {
                                let st = ht.encode_stream(&lits)?;
                                cdata.extend_from_slice(&st);
                            } else {
                                let seg_len = lits.len().div_ceil(4);
                                if seg_len * 3 > lits.len() {
                                    return Err(());
                                }
                                let s0 = ht.encode_stream(&lits[0..seg_len])?;
                                let s1 = ht.encode_stream(&lits[seg_len..seg_len * 2])?;
                                let s2 = ht.encode_stream(&lits[seg_len * 2..seg_len * 3])?;
                                let s3 = ht.encode_stream(&lits[seg_len * 3..])?;
                                cdata.extend_from_slice(&(s0.len() as u16).to_le_bytes());
                                cdata.extend_from_slice(&(s1.len() as u16).to_le_bytes());
                                cdata.extend_from_slice(&(s2.len() as u16).to_le_bytes());
                                cdata.extend_from_slice(&s0);
                                cdata.extend_from_slice(&s1);
                                cdata.extend_from_slice(&s2);
                                cdata.extend_from_slice(&s3);
                            }
                            let r = lits.len() as u64;
                            let c = cdata.len() as u64;
                            match lsize_fmt {
                                0 | 1 => {
                                    let w = (ltype as u32) | ((lsize_fmt as u32) << 2) | ((r as u32) << 4) | ((c as u32) << 14);
                                    blk_buf.extend_from_slice(&w.to_le_bytes()[..3]);
                                }
                                2 => {
                                    let w = (ltype as u32) | ((lsize_fmt as u32) << 2) | ((r as u32) << 4) | ((c as u32) << 18);
                                    blk_buf.extend_from_slice(&w.to_le_bytes());
                                }
                                _ => {
                                    let w = (ltype as u64) | ((lsize_fmt as u64) << 2) | (r << 4) | (c << 22);
                                    blk_buf.extend_from_slice(&w.to_le_bytes()[..5]);
                                }
                            }
                            blk_buf.extend_from_slice(&cdata);
                        }
                        _ => return Err(()),
                    }

                    // 2. Sequences section
                    if num_seq == 0 {
                        blk_buf.push(0);
                    } else {
                        if num_seq < 128 {
                            blk_buf.push(num_seq as u8);
                        } else if num_seq < 0x7F00 {
                            blk_buf.push(((num_seq >> 8) + 128) as u8);
                            blk_buf.push((num_seq & 0xFF) as u8);
                        } else {
                            blk_buf.push(255);
                            blk_buf.extend_from_slice(&((num_seq - 0x7F00) as u16).to_le_bytes());
                        }
                        blk_buf.push(modes);
                        let ll_mode = (modes >> 6) & 3;
                        let of_mode = (modes >> 4) & 3;
                        let ml_mode = (modes >> 2) & 3;

                        let setup_tbl = |mode: u8, hdr: &[u8], predef: &FseTable, prev: &mut Option<FseTable>, max_sym: usize, max_al: u8, dst: &mut Vec<u8>| -> Result<(), ()> {
                            match mode {
                                0 => *prev = Some(predef.clone()),
                                1 => {
                                    let s = *hdr.first().ok_or(())?;
                                    dst.push(s);
                                    *prev = Some(FseTable::rle(s));
                                }
                                2 => {
                                    let (t, u) = FseTable::read_header(hdr, max_sym, max_al)?;
                                    if u != hdr.len() {
                                        return Err(());
                                    }
                                    dst.extend_from_slice(hdr);
                                    *prev = Some(t);
                                }
                                3 => {
                                    if prev.is_none() {
                                        return Err(());
                                    }
                                }
                                _ => return Err(()),
                            }
                            Ok(())
                        };
                        setup_tbl(ll_mode, ll_hdr, &predef_ll, &mut prev_ll, 35, 9, &mut blk_buf)?;
                        setup_tbl(of_mode, of_hdr, &predef_of, &mut prev_of, 31, 8, &mut blk_buf)?;
                        setup_tbl(ml_mode, ml_hdr, &predef_ml, &mut prev_ml, 52, 9, &mut blk_buf)?;

                        let ll_t = prev_ll.as_ref().ok_or(())?;
                        let of_t = prev_of.as_ref().ok_or(())?;
                        let ml_t = prev_ml.as_ref().ok_or(())?;

                        let mut bw = FwdBitWr::with_capacity(num_seq * 4);
                        let last_sq = &seqs[num_seq - 1];
                        let (llc_l, lle_l, llb_l) = ll_code(last_sq.ll);
                        let (ofc_l, ofe_l, ofb_l) = of_code(last_sq.of_val);
                        let (mlc_l, mle_l, mlb_l) = ml_code(last_sq.ml);

                        let mut ll_st = ll_t.init_enc_state(llc_l)?;
                        let mut of_st = of_t.init_enc_state(ofc_l)?;
                        let mut ml_st = ml_t.init_enc_state(mlc_l)?;

                        // Write extra bits for last sequence (in reverse of decoder read order: LL, ML, OF)
                        bw.put(lle_l, llb_l);
                        bw.put(mle_l, mlb_l);
                        bw.put(ofe_l, ofb_l);

                        for i in (0..num_seq - 1).rev() {
                            let sq = &seqs[i];
                            let (llc, lle, llb) = ll_code(sq.ll);
                            let (ofc, ofe, ofb) = of_code(sq.of_val);
                            let (mlc, mle, mlb) = ml_code(sq.ml);

                            // FSE state transitions (reverse of decoder: OF, ML, LL)
                            let (n_of, of_bits, of_nb) = of_t.enc_step(ofc, of_st)?;
                            let (n_ml, ml_bits, ml_nb) = ml_t.enc_step(mlc, ml_st)?;
                            let (n_ll, ll_bits, ll_nb) = ll_t.enc_step(llc, ll_st)?;
                            of_st = n_of;
                            ml_st = n_ml;
                            ll_st = n_ll;

                            bw.put(of_bits, of_nb);
                            bw.put(ml_bits, ml_nb);
                            bw.put(ll_bits, ll_nb);

                            // Extra bits (reverse of decoder: LL, ML, OF)
                            bw.put(lle, llb);
                            bw.put(mle, mlb);
                            bw.put(ofe, ofb);
                        }
                        // Initial states (reverse of decoder: ML, OF, LL)
                        bw.put(ml_st as u32, ml_t.al);
                        bw.put(of_st as u32, of_t.al);
                        bw.put(ll_st as u32, ll_t.al);
                        let seq_bytes = bw.finish_with_sentinel();
                        blk_buf.extend_from_slice(&seq_bytes);
                    }

                    let h = ((blk_buf.len() as u32) << 3) | (2 << 1) | (last as u32);
                    out.extend_from_slice(&h.to_le_bytes()[..3]);
                    out.extend_from_slice(&blk_buf);
                }
            }
        }
        if plain_pos - frame_start != f.plain_len {
            return Err(());
        }
        if has_chk {
            let chk = (xxhash64(&plain[frame_start..plain_pos]) & 0xFFFF_FFFF) as u32;
            out.extend_from_slice(&chk.to_le_bytes());
        }
    }
    if hit_run != 0 || p_run != cols[0].len() || p_ll != cols[1].len() || p_ml != cols[2].len() || p_ofc != cols[3].len() || p_ofe != cols[4].len() {
        return Err(());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxhash64_known_vectors() {
        assert_eq!(xxhash64(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxhash64(b"a"), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxhash64(b"hello world"), 0x45AB_6734_B21E_6968);
    }

    #[test]
    fn roundtrip_raw_and_rle_frames() {
        // Construct a valid Zstd frame with an RLE block + Raw block + xxHash64 checksum
        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC);
        // fhd: single_seg=1, fcs_flag=0 (1-byte fcs), content_checksum=1 => 0x24
        frame.push(0x24);
        frame.push(20); // fcs = 20 bytes
        // Block 1: RLE (btype=1, last=0, size=10) of 'A'
        let h1 = (10u32 << 3) | (1 << 1);
        frame.extend_from_slice(&h1.to_le_bytes()[..3]);
        frame.push(b'A');
        // Block 2: Raw (btype=0, last=1, size=10) of "0123456789"
        let h2 = (10u32 << 3) | 1;
        frame.extend_from_slice(&h2.to_le_bytes()[..3]);
        frame.extend_from_slice(b"0123456789");
        let expected_plain = b"AAAAAAAAAA0123456789";
        let chk = (xxhash64(expected_plain) & 0xFFFF_FFFF) as u32;
        frame.extend_from_slice(&chk.to_le_bytes());

        let (used, plain, recon) = analyse(&frame, true).expect("analyse");
        assert_eq!(used, frame.len());
        assert_eq!(plain, expected_plain);
        assert_eq!(rebuild(&plain, &recon).unwrap(), frame);
    }

    #[test]
    fn roundtrip_compressed_block_with_predefined_fse() {
        // Build a valid compressed Zstd frame with raw literals + predefined FSE sequences + checksum,
        // then verify `analyse` -> `rebuild` reproduces the exact frame bit-for-bit.
        let plain = b"abcdefgh01234567abcdefgh01234567abcdefgh01234567";
        // Sequence 0: ll=16 ("abcdefgh01234567"), of_val=19 (offset=16), ml=32
        let predef_ll = FseTable::from_dist(&PREDEF_LL_DIST, 6).unwrap();
        let predef_of = FseTable::from_dist(&PREDEF_OF_DIST, 5).unwrap();
        let predef_ml = FseTable::from_dist(&PREDEF_ML_DIST, 6).unwrap();
        let (llc, lle, llb) = ll_code(16);
        let (ofc, ofe, ofb) = of_code(19);
        let (mlc, mle, mlb) = ml_code(32);
        let mut bw = FwdBitWr::with_capacity(32);
        bw.put(lle, llb);
        bw.put(mle, mlb);
        bw.put(ofe, ofb);
        bw.put(predef_ml.init_enc_state(mlc).unwrap() as u32, predef_ml.al);
        bw.put(predef_of.init_enc_state(ofc).unwrap() as u32, predef_of.al);
        bw.put(predef_ll.init_enc_state(llc).unwrap() as u32, predef_ll.al);
        let seq_bits = bw.finish_with_sentinel();

        let mut blk = Vec::new();
        // Raw literals: ltype=0, lsize_fmt=0, regen=16 => (16 << 3) = 0x80
        blk.push(16u8 << 3);
        blk.extend_from_slice(&plain[..16]);
        // Sequences: num_seq=1, modes=0 (all predefined)
        blk.push(1);
        blk.push(0);
        blk.extend_from_slice(&seq_bits);

        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC);
        frame.push(0x24); // single_seg=1, fcs_flag=0 (1B), checksum=1
        frame.push(plain.len() as u8);
        let bh = ((blk.len() as u32) << 3) | (2 << 1) | 1;
        frame.extend_from_slice(&bh.to_le_bytes()[..3]);
        frame.extend_from_slice(&blk);
        let chk = (xxhash64(plain) & 0xFFFF_FFFF) as u32;
        frame.extend_from_slice(&chk.to_le_bytes());

        let (used, got_plain, recon) = analyse(&frame, true).expect("analyse compressed");
        assert_eq!(used, frame.len());
        assert_eq!(got_plain, plain);
        assert_eq!(rebuild(&got_plain, &recon).unwrap(), frame);
    }

    #[test]
    fn diag_zstd_predictor() {
        let Ok(path) = std::env::var("SLOOT_ZSTD_DIAG") else { return };
        let raw = std::fs::read(&path).unwrap();
        let mut plain = Vec::new();
        let mut used = 0usize;
        let mut tot_seqs = 0usize;
        let mut tot_hits = 0usize;
        let mut shown = 0usize;
        let mut fidx = 0usize;
        while used + 6 <= raw.len() && raw[used..].starts_with(&ZSTD_MAGIC) {
            let Ok((u, f)) = parse_one_frame(&raw[used..], &mut plain, MAX_PLAIN) else { break };
            used += u;
            let fplain = &plain[f.plain_start..f.plain_start + f.plain_len];
            let mut pred = ZstdPred::new(f.plain_len, f.win_size);
            let mut reps = [1u32, 4, 8];
            let mut fpos = 0usize;
            let mut sq_idx = 0usize;
            let mut f_seqs = 0usize;
            let mut f_hits = 0usize;
            for b in &f.blocks {
                match b {
                    BlockMeta::Raw { size, .. } | BlockMeta::Rle { size, .. } => fpos += *size as usize,
                    BlockMeta::Comp { num_seq, num_lits, .. } => {
                        let nseq = *num_seq as usize;
                        let bseqs = &f.seqs[sq_idx..sq_idx + nseq];
                        sq_idx += nseq;
                        let sum_ml: usize = bseqs.iter().map(|s| s.ml as usize).sum();
                        let bend = fpos + *num_lits as usize + sum_ml;
                        let mut anchor = fpos;
                        let mut after_match = false;
                        for (si, sq) in bseqs.iter().enumerate() {
                            f_seqs += 1;
                            let pseq = pred.predict_seq(fplain, anchor, bend, &reps, after_match);
                            if pseq.as_ref().map(|p| p.ll == sq.ll && p.of_val == sq.of_val && p.ml == sq.ml).unwrap_or(false) {
                                f_hits += 1;
                            } else if shown < 25 && fidx == 15 {
                                shown += 1;
                                eprintln!(
                                    "f={fidx} si={si} anc={anchor} reps={reps:?} pred={:?} act=({},{},{})",
                                    pseq.as_ref().map(|p| (p.ll, p.of_val, p.ml)),
                                    sq.ll, sq.of_val, sq.ml
                                );
                            }
                            anchor = pred.commit(fplain, anchor, bend, sq, &mut reps);
                            after_match = true;
                        }
                        fpos = bend;
                    }
                }
            }
            eprintln!("frame {fidx:2}: plain={:7} seqs={:6} hits={:6} ({:5.1}%)", f.plain_len, f_seqs, f_hits, 100.0 * f_hits as f64 / f_seqs.max(1) as f64);
            tot_seqs += f_seqs;
            tot_hits += f_hits;
            fidx += 1;
        }
        eprintln!("TOTAL: seqs={tot_seqs} hits={tot_hits} ({:.2}%)", 100.0 * tot_hits as f64 / tot_seqs.max(1) as f64);
    }

    #[test]
    fn malformed_recon_is_refused() {
        assert!(rebuild(b"abc", &[KIND_ZSTD, RECON_VER, 255, 255, 255]).is_err());
        assert!(rebuild(b"abc", &[KIND_ZSTD, 99, 1]).is_err());
    }
}
