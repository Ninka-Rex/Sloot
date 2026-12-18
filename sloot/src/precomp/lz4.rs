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

fn count(d: &[u8], mut a: usize, mut b: usize, limit: usize) -> usize {
    let start = a;
    while a < limit && d[a] == d[b] {
        a += 1;
        b += 1;
    }
    a - start
}

fn put_len(o: &mut Vec<u8>, mut n: usize) {
    while n >= 255 {
        o.push(255);
        n -= 255;
    }
    o.push(n as u8);
}

/// LZ4 fast mode, encoder variant `v` (see the module text; 1, the small-input table, only applies under 64 KB + 11).
pub fn compress(src: &[u8], v: u8) -> Vec<u8> {
    let n = src.len();
    let mut o = Vec::with_capacity(n / 2 + 16);
    let mut anchor = 0usize;
    let last = |o: &mut Vec<u8>, anchor: usize| {
        let run = n - anchor;
        if run >= 15 {
            o.push(15 << 4);
            put_len(o, run - 15);
        } else {
            o.push((run << 4) as u8);
        }
        o.extend_from_slice(&src[anchor..]);
    };
    if n < MIN_LENGTH {
        last(&mut o, 0);
        return o;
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
        let mut token = o.len();
        o.push(0);
        if lit >= 15 {
            o[token] = 15 << 4;
            put_len(&mut o, lit - 15);
        } else {
            o[token] = (lit << 4) as u8;
        }
        o.extend_from_slice(&src[anchor..ip]);
        loop {
            // offset + match length
            o.extend_from_slice(&((ip - mt) as u16).to_le_bytes());
            let ml = count(src, ip + MINMATCH, mt + MINMATCH, matchlimit);
            ip += ml + MINMATCH;
            if ml >= 15 {
                o[token] += 15;
                put_len(&mut o, ml - 15);
            } else {
                o[token] += ml as u8;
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
                token = o.len();
                o.push(0);
                continue;
            }
            break;
        }
        ip += 1;
        forward_h = tb.hash(src, ip);
    }
    last(&mut o, anchor);
    o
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
        for k in 0..ml {
            let b = o[st + k];
            o.push(b);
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
