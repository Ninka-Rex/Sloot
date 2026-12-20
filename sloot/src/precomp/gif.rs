//! GIF images (precomp kind 26): the LZW code stream of every frame is replaced by its palette indices.
//!
//! GIF compresses each frame with LZW (12-bit codes, 1987). The plain stream is the frame's pixel indices, one
//! byte each, row by row, which the image model codes far better than LZW did. LZW has no parameters to search:
//! an encoder is fixed by when it resets its table, and nearly all of them use one of three rules. The frame is
//! decoded, encoded again with each rule, and taken only when one reproduces the original bytes exactly
//! (including the 255-byte sub-block framing).
//!
//! Recon: `[26] min_code_size rule` with rule % 3 = 0: clear when code 4095 would be assigned (giflib), 1: clear
//! when the table is full (4096 codes), 2: never clear, stop adding (deferred clear); rule / 3 = 1: the end code is
//! not widened by the table entry a decoder adds after the last data code.

use super::Seg;
use std::collections::HashMap;

fn decode(mcs: u32, d: &[u8], cap: usize) -> Option<Vec<u8>> {
    let clear = 1u32 << mcs;
    let eoi = clear + 1;
    let mut prefix = vec![0u16; 4096];
    let mut suffix = vec![0u8; 4096];
    let (mut size, mut next) = (mcs + 1, clear + 2);
    let mut prev: Option<u32> = None;
    let (mut acc, mut bits, mut p) = (0u32, 0u32, 0usize);
    let mut out = Vec::new();
    let mut stack = Vec::with_capacity(4096);
    loop {
        while bits < size {
            acc |= (*d.get(p)? as u32) << bits;
            p += 1;
            bits += 8;
        }
        let code = acc & ((1 << size) - 1);
        acc >>= size;
        bits -= size;
        if code == clear {
            size = mcs + 1;
            next = clear + 2;
            prev = None;
            continue;
        }
        if code == eoi {
            break;
        }
        let Some(pv) = prev else {
            if code >= clear {
                return None;
            }
            out.push(code as u8);
            prev = Some(code);
            continue;
        };
        // the string of `code`; code == next is the string of prev plus its own first byte
        let mut c = if code < next {
            code
        } else if code == next && next < 4096 {
            pv
        } else {
            return None;
        };
        stack.clear();
        while c >= clear {
            if c == clear || c == eoi {
                return None;
            }
            stack.push(suffix[c as usize]);
            c = prefix[c as usize] as u32;
        }
        let first = c as u8;
        out.push(first);
        out.extend(stack.iter().rev());
        if code == next {
            out.push(first);
        }
        if out.len() > cap {
            return None;
        }
        if next < 4096 {
            prefix[next as usize] = pv as u16;
            suffix[next as usize] = first;
            next += 1;
            if next == 1 << size && size < 12 {
                size += 1;
            }
        }
        prev = Some(code);
    }
    Some(out)
}

fn encode(mcs: u32, px: &[u8], rule: u8) -> Option<Vec<u8>> {
    let clear = 1u32 << mcs;
    let eoi = clear + 1;
    let (rule, wide_end) = (rule % 3, rule < 3);
    let limit = if rule == 0 { 4095 } else { 4096 };
    let mut out = Vec::with_capacity(px.len() / 2 + 16);
    let (mut acc, mut bits) = (0u64, 0u32);
    let mut size = mcs + 1;
    let mut next = clear + 2;
    let mut emit = |code: u32, size: u32, out: &mut Vec<u8>| {
        acc |= (code as u64) << bits;
        bits += size;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    };
    let mut dict: HashMap<u32, u32> = HashMap::with_capacity(8192);
    emit(clear, size, &mut out);
    let mut it = px.iter();
    let Some(&f) = it.next() else {
        emit(eoi, size, &mut out);
        emit(0, 7, &mut out);
        return Some(out);
    };
    if f as u32 >= clear {
        return None;
    }
    let mut cur = f as u32;
    for &k in it {
        if k as u32 >= clear {
            return None;
        }
        let key = cur << 8 | k as u32;
        if let Some(&c) = dict.get(&key) {
            cur = c;
            continue;
        }
        emit(cur, size, &mut out);
        if next < limit {
            dict.insert(key, next);
            next += 1;
            if next - 1 == 1 << size && size < 12 {
                size += 1;
            }
        } else if rule != 2 {
            emit(clear, size, &mut out);
            dict.clear();
            next = clear + 2;
            size = mcs + 1;
        }
        cur = k as u32;
    }
    emit(cur, size, &mut out);
    // the decoder adds one more entry after this code, which can widen the end code
    if wide_end && next == 1 << size && size < 12 {
        size += 1;
    }
    emit(eoi, size, &mut out);
    emit(0, 7, &mut out); // flush
    Some(out)
}

/// The code bytes in GIF sub-blocks: 255 bytes each, the rest, a zero terminator.
fn frame(codes: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(codes.len() + codes.len() / 255 + 2);
    for c in codes.chunks(255) {
        o.push(c.len() as u8);
        o.extend_from_slice(c);
    }
    o.push(0);
    o
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let (mcs, rule) = (*recon.get(1)? as u32, *recon.get(2)?);
    if !(2..=8).contains(&mcs) || rule > 5 {
        return None;
    }
    Some(frame(&encode(mcs, plain, rule)?))
}

/// A GIF file at `i`: one segment per frame whose LZW stream can be reproduced. Returns the end of the last one.
pub(crate) fn try_gif(data: &[u8], i: usize, out: &mut Vec<Seg>) -> Option<usize> {
    let w = &data[i..];
    if w.len() < 32 || (&w[..6] != b"GIF89a" && &w[..6] != b"GIF87a") {
        return None;
    }
    let table = |flags: u8| if flags & 0x80 != 0 { 3usize << ((flags & 7) + 1) } else { 0 };
    let mut p = 13 + table(w[10]);
    let mut end = None;
    loop {
        match *w.get(p)? {
            0x21 => {
                // extension: label, then sub-blocks
                p += 2;
                loop {
                    let n = *w.get(p)? as usize;
                    p += 1 + n;
                    if n == 0 {
                        break;
                    }
                }
            }
            0x2C => {
                let (width, height) = (u16::from_le_bytes([*w.get(p + 5)?, *w.get(p + 6)?]) as usize, u16::from_le_bytes([*w.get(p + 7)?, *w.get(p + 8)?]) as usize);
                p += 10 + table(*w.get(p + 9)?);
                let mcs = *w.get(p)? as u32;
                p += 1;
                let st = p;
                let mut codes = Vec::new();
                loop {
                    let n = *w.get(p)? as usize;
                    codes.extend_from_slice(w.get(p + 1..p + 1 + n)?);
                    p += 1 + n;
                    if n == 0 {
                        break;
                    }
                }
                let npx = width * height;
                if (2..=8).contains(&mcs) && npx >= 1024 {
                    if let Some(px) = decode(mcs, &codes, npx) {
                        if px.len() == npx {
                            for rule in 0..6u8 {
                                let recon = vec![26u8, mcs as u8, rule];
                                if rebuild(&px, &recon).as_deref() == Some(&w[st..p]) {
                                    super::record_rebuilt(&px, &recon, &w[st..p]);
                                    out.push(Seg { pos: i + st, clen: p - st, plain: px, recon, hint: Some((width as u32, 1)) });
                                    end = Some(i + p);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            _ => break,
        }
        if p >= w.len() {
            break;
        }
    }
    end
}
