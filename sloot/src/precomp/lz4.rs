//! LZ4 block format: decoder, and a port of the reference encoder's fast mode (lz4 1.9.x, acceleration 1, 64-bit
//! little-endian) that gives the same bytes, so LZ4 data made by that encoder can be unpacked and rebuilt exactly.
//! Two table variants: `small = false` is the 32-bit table (hash of 5 bytes, 2^12 entries), which
//! `LZ4_compress_default` uses from 64 KB + 11 up and which python-lz4 1.9.4 was seen to use at every size
//! (10 / 10 reference outputs identical, 16 MB Substance textures among them); `small = true` is the 16-bit table
//! (hash of 4 bytes, 2^13 entries) of the C library's small-input path (no reference output tested). Variant 2 is
//! the 32-bit table hashed on 4 bytes at every size, as 32-bit builds and older releases do: the textures of older
//! Substance Painter projects (exp 350: 1.7 GB of a folder's projects stayed packed, none matched variants 0 or 1).
//! Tables start zeroed, as in a fresh stream.

const MINMATCH: usize = 4;
const MFLIMIT: usize = 12;
const LASTLITERALS: usize = 5;
const MIN_LENGTH: usize = MFLIMIT + 1;
const LIMIT_64K: usize = 65536 + MFLIMIT - 1;
const SKIP_TRIGGER: u32 = 6;
const DISTANCE_MAX: usize = 65535;

#[inline(always)]
fn r32(d: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(d[p..p + 4].try_into().unwrap())
}

#[inline(always)]
fn r64(d: &[u8], p: usize) -> u64 {
    // reads past the end are not possible here: hashed positions are <= len - MFLIMIT
    u64::from_le_bytes(d[p..p + 8].try_into().unwrap())
}

/// The encoder variants `compress` reproduces (see the module text).
pub const VARIANTS: u8 = 3;

struct Table {
    small: bool,
    /// 4-byte hash on the 32-bit table (variant 2)
    hash4: bool,
    t: Vec<u32>,
}

impl Table {
    #[inline(always)]
    fn hash(&self, d: &[u8], p: usize) -> usize {
        if self.small {
            ((r32(d, p).wrapping_mul(2_654_435_761)) >> (32 - 13)) as usize
        } else if self.hash4 {
            ((r32(d, p).wrapping_mul(2_654_435_761)) >> (32 - 12)) as usize
        } else {
            (((r64(d, p) << 24).wrapping_mul(889_523_592_379)) >> (64 - 12)) as usize
        }
    }
}

#[inline(always)]
fn count(d: &[u8], mut a: usize, mut b: usize, limit: usize) -> usize {
    let start = a;
    while a + 8 <= limit {
        let diff = r64(d, a) ^ r64(d, b);
        if diff != 0 {
            return a - start + (diff.trailing_zeros() >> 3) as usize;
        }
        a += 8;
        b += 8;
    }
    while a < limit && d[a] == d[b] {
        a += 1;
        b += 1;
    }
    a - start
}

trait Sink {
    fn reserve_token(&mut self) -> usize;
    fn set_token(&mut self, at: usize, val: u8);
    fn add_token(&mut self, at: usize, val: u8);
    fn push(&mut self, b: u8);
    fn extend(&mut self, s: &[u8]);
    fn failed(&self) -> bool;
}

impl Sink for Vec<u8> {
    #[inline(always)]
    fn reserve_token(&mut self) -> usize {
        let at = self.len();
        self.push(0);
        at
    }
    #[inline(always)]
    fn set_token(&mut self, at: usize, val: u8) {
        self[at] = val;
    }
    #[inline(always)]
    fn add_token(&mut self, at: usize, val: u8) {
        self[at] += val;
    }
    #[inline(always)]
    fn push(&mut self, b: u8) {
        self.push(b);
    }
    #[inline(always)]
    fn extend(&mut self, s: &[u8]) {
        self.extend_from_slice(s);
    }
    #[inline(always)]
    fn failed(&self) -> bool {
        false
    }
}

/// Checks emitted bytes against `exp` without allocating, stopping on the first mismatch.
struct CheckSink<'a> {
    exp: &'a [u8],
    pos: usize,
    tok_pos: usize,
    tok_val: u8,
    has_tok: bool,
    ok: bool,
}

impl<'a> CheckSink<'a> {
    fn new(exp: &'a [u8]) -> Self {
        Self { exp, pos: 0, tok_pos: 0, tok_val: 0, has_tok: false, ok: true }
    }
    #[inline(always)]
    fn finish_tok(&mut self) {
        if self.has_tok {
            self.has_tok = false;
            if self.exp.get(self.tok_pos) != Some(&self.tok_val) {
                self.ok = false;
            }
        }
    }
}

impl Sink for CheckSink<'_> {
    #[inline(always)]
    fn reserve_token(&mut self) -> usize {
        self.finish_tok();
        let at = self.pos;
        self.tok_pos = at;
        self.tok_val = 0;
        self.has_tok = true;
        self.pos += 1;
        if self.pos > self.exp.len() {
            self.ok = false;
        }
        at
    }
    #[inline(always)]
    fn set_token(&mut self, _at: usize, val: u8) {
        self.tok_val = val;
    }
    #[inline(always)]
    fn add_token(&mut self, _at: usize, val: u8) {
        self.tok_val += val;
        self.finish_tok();
    }
    #[inline(always)]
    fn push(&mut self, b: u8) {
        if self.exp.get(self.pos) != Some(&b) {
            self.ok = false;
        }
        self.pos += 1;
    }
    #[inline(always)]
    fn extend(&mut self, s: &[u8]) {
        let end = self.pos + s.len();
        if end > self.exp.len() || &self.exp[self.pos..end] != s {
            self.ok = false;
        }
        self.pos = end;
    }
    #[inline(always)]
    fn failed(&self) -> bool {
        !self.ok
    }
}

fn put_len<S: Sink>(o: &mut S, mut n: usize) {
    while n >= 255 {
        o.push(255);
        n -= 255;
    }
    o.push(n as u8);
}

fn compress_into<S: Sink>(src: &[u8], v: u8, o: &mut S) {
    let n = src.len();
    let mut anchor = 0usize;
    let last = |o: &mut S, anchor: usize| {
        let run = n - anchor;
        if run >= 15 {
            o.push(15 << 4);
            put_len(o, run - 15);
        } else {
            o.push((run << 4) as u8);
        }
        o.extend(&src[anchor..]);
    };
    if n < MIN_LENGTH {
        last(o, 0);
        return;
    }
    let small = v == 1 && n < LIMIT_64K;
    let mut tb = Table { small, hash4: v == 2, t: vec![0u32; if small { 1 << 13 } else { 1 << 12 }] };
    let mflimit_plus_one = n - MFLIMIT + 1;
    let matchlimit = n - LASTLITERALS;
    let mut ip = 0usize;
    let h0 = tb.hash(src, ip);
    tb.t[h0] = ip as u32;
    ip += 1;
    let mut forward_h = tb.hash(src, ip);
    'main: loop {
        // find a match
        let mut mt;
        {
            let mut forward_ip = ip;
            let mut step = 1usize;
            let mut search = 1u32 << SKIP_TRIGGER;
            loop {
                let h = forward_h;
                let current = forward_ip;
                let match_index = tb.t[h] as usize;
                ip = forward_ip;
                forward_ip += step;
                step = (search >> SKIP_TRIGGER) as usize;
                search += 1;
                if forward_ip > mflimit_plus_one {
                    break 'main;
                }
                mt = match_index;
                forward_h = tb.hash(src, forward_ip);
                tb.t[h] = current as u32;
                if !small && match_index + DISTANCE_MAX < current {
                    continue;
                }
                if r32(src, mt) == r32(src, ip) {
                    break;
                }
            }
        }
        // catch up
        while ip > anchor && mt > 0 && src[ip - 1] == src[mt - 1] {
            ip -= 1;
            mt -= 1;
        }
        // literals
        let lit = ip - anchor;
        let mut token = o.reserve_token();
        if lit >= 15 {
            o.set_token(token, 15 << 4);
            put_len(o, lit - 15);
        } else {
            o.set_token(token, (lit << 4) as u8);
        }
        o.extend(&src[anchor..ip]);
        loop {
            // offset + match length
            o.extend(&((ip - mt) as u16).to_le_bytes());
            let ml = count(src, ip + MINMATCH, mt + MINMATCH, matchlimit);
            ip += ml + MINMATCH;
            if ml >= 15 {
                o.add_token(token, 15);
                put_len(o, ml - 15);
            } else {
                o.add_token(token, ml as u8);
            }
            if o.failed() {
                return;
            }
            anchor = ip;
            if ip >= mflimit_plus_one {
                break 'main;
            }
            let h = tb.hash(src, ip - 2);
            tb.t[h] = (ip - 2) as u32;
            // test next position
            let h = tb.hash(src, ip);
            let match_index = tb.t[h] as usize;
            tb.t[h] = ip as u32;
            if (small || match_index + DISTANCE_MAX >= ip) && r32(src, match_index) == r32(src, ip) {
                mt = match_index;
                token = o.reserve_token();
                continue;
            }
            break;
        }
        ip += 1;
        forward_h = tb.hash(src, ip);
    }
    last(o, anchor);
}

/// LZ4 fast mode, encoder variant `v` (see the module text; 1, the small-input table, only applies under 64 KB + 11).
pub fn compress(src: &[u8], v: u8) -> Vec<u8> {
    let mut o = Vec::with_capacity(src.len() / 2 + 16);
    compress_into(src, v, &mut o);
    o
}

/// True when `compress(src, v)` produces `expected` verbatim (no allocation, stops at the first mismatch).
pub fn matches(src: &[u8], v: u8, expected: &[u8]) -> bool {
    // variant 1 is identical to variant 0 from LIMIT_64K up
    if v == 1 && src.len() >= LIMIT_64K {
        return false;
    }
    let mut s = CheckSink::new(expected);
    compress_into(src, v, &mut s);
    s.finish_tok();
    s.ok && s.pos == expected.len()
}

/// Decode one block into exactly `raw` bytes.
pub fn decompress(s: &[u8], raw: usize) -> Option<Vec<u8>> {
    // (LZ4 expands at most ~255 times: a larger size is damaged, and is not reserved)
    if raw > s.len().saturating_mul(256).saturating_add(64) {
        return None;
    }
    let mut o: Vec<u8> = Vec::with_capacity(raw);
    let mut i = 0;
    loop {
        let t = *s.get(i)?;
        i += 1;
        let mut lit = (t >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *s.get(i)?;
                i += 1;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        o.extend_from_slice(s.get(i..i.checked_add(lit)?)?);
        i += lit;
        if o.len() > raw {
            return None;
        }
        if i == s.len() {
            break;
        }
        let off = u16::from_le_bytes(s.get(i..i + 2)?.try_into().ok()?) as usize;
        i += 2;
        let mut ml = (t & 15) as usize;
        if ml == 15 {
            loop {
                let b = *s.get(i)?;
                i += 1;
                ml += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        ml += MINMATCH;
        if off == 0 || off > o.len() || o.len() + ml > raw {
            return None;
        }
        let st = o.len() - off;
        if off == 1 {
            o.resize(o.len() + ml, o[st]);
        } else if off >= ml {
            o.extend_from_within(st..st + ml);
        } else {
            let mut rem = ml;
            while rem > 0 {
                let avail = o.len() - st;
                let step = avail.min(rem);
                o.extend_from_within(st..st + step);
                rem -= step;
            }
        }
    }
    (o.len() == raw).then_some(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stated size beyond what the block can expand to is refused before anything is reserved.
    #[test]
    fn a_size_beyond_the_block_is_refused() {
        assert!(decompress(&[0x10, b'a'], 1 << 30).is_none());
        assert_eq!(decompress(&[0x10, b'a'], 1).as_deref(), Some(&b"a"[..]));
    }

    #[test]
    fn decompress_overlapping_matches() {
        // off == 1 (RLE byte repeat), off == 3 (< ml, non-multiple), off == 4 (pixel repeat), off >= ml
        // Every LZ4 block ends with a final literals sequence (0x00 = 0 trailing literals).
        let raw = [0xAAu8, 0xBB, 0xCC, 0xDD];
        // literal 1 (0xAA), match off=1 len=100 (token = 0x1F, off=1,0, extra=81), end (0x00)
        let rle1 = [0x1Fu8, 0xAA, 1, 0, 81, 0x00];
        assert_eq!(decompress(&rle1, 101).unwrap(), vec![0xAA; 101]);
        // literal 3 (A,B,C), match off=3 len=11 (token = 0x37, off=3,0), end (0x00)
        let rle3 = [0x37u8, b'A', b'B', b'C', 3, 0, 0x00];
        let want3: Vec<u8> = b"ABCABCABCABCAB".to_vec();
        assert_eq!(decompress(&rle3, want3.len()).unwrap(), want3);
        // literal 4, match off=4 len=20 (token = 0x4F, off=4,0, extra=1), end (0x00)
        let rle4 = [0x4Fu8, raw[0], raw[1], raw[2], raw[3], 4, 0, 1, 0x00];
        let want4: Vec<u8> = raw.iter().copied().cycle().take(24).collect();
        assert_eq!(decompress(&rle4, want4.len()).unwrap(), want4);
        // off >= ml (non-overlapping copy)
        let non_ov = [0x40u8, raw[0], raw[1], raw[2], raw[3], 4, 0, 0x00];
        let want_non_ov: Vec<u8> = raw.iter().copied().cycle().take(8).collect();
        assert_eq!(decompress(&non_ov, want_non_ov.len()).unwrap(), want_non_ov);
    }

    #[test]
    fn round_trip() {
        let mut d = Vec::new();
        for k in 0..200_000u32 {
            d.push(((k / 7) % 13) as u8 ^ (k % 251 == 0) as u8);
        }
        for n in [0, 5, 13, 100, 70_000, d.len()] {
            let c = compress(&d[..n], (n % 3) as u8);
            assert_eq!(decompress(&c, n).unwrap(), d[..n]);
        }
        // reference outputs (python lz4 1.9.4) when present
        if let Ok(dir) = std::env::var("LZ4REF") {
            let mut bad = 0;
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.extension().is_some_and(|x| x == "raw") {
                    let raw = std::fs::read(&p).unwrap();
                    let lz = std::fs::read(p.with_extension("lz4")).unwrap();
                    bad += (compress(&raw, 0) != lz) as usize;
                }
            }
            assert_eq!(bad, 0);
        }
    }
}
