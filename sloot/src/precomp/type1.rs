//! Type 1 fonts: eexec and charstring decryption (r=55665 / 4330), exactly invertible.

use super::*;

/// Adobe Type 1 encryption (eexec r=55665, charstrings r=4330). `enc` = encrypt, else decrypt; exactly invertible.
pub(crate) fn t1_crypt(d: &mut [u8], mut r: u16, enc: bool) {
    for b in d.iter_mut() {
        let c = if enc { *b ^ (r >> 8) as u8 } else { *b };
        *b ^= (r >> 8) as u8;
        r = (c as u16).wrapping_add(r).wrapping_mul(52845).wrapping_add(22719);
    }
}

/// Decrypt (or re-encrypt) every `<len> RD <bytes>` / `<len> -| <bytes>` charstring in a decrypted eexec section.
/// Only token text outside charstring payloads is ever inspected, so both directions see the same structure.
pub(crate) fn t1_charstrings(d: &mut [u8], enc: bool) {
    let n = d.len();
    let mut p = 4.min(n);
    while p < n {
        let b = d[p];
        if b.is_ascii_digit() && matches!(d[p - 1], 32 | 10 | 13 | 9) {
            let mut q = p;
            let mut len = 0usize;
            while q < n && d[q].is_ascii_digit() && len < 1 << 20 {
                len = len * 10 + (d[q] - 48) as usize;
                q += 1;
            }
            if q + 4 <= n && d[q] == 32 && ((d[q + 1] == b'R' && d[q + 2] == b'D') || (d[q + 1] == b'-' && d[q + 2] == b'|')) && d[q + 3] == 32 {
                let s = q + 4;
                if s + len > n {
                    return;
                }
                t1_crypt(&mut d[s..s + len], 4330, enc);
                p = s + len;
                continue;
            }
            p = q.max(p + 1);
            continue;
        }
        p += 1;
    }
}

/// Type 1 font program (PDF FontFile, PFA/PFB): the binary eexec section ending at `closefile` becomes plain text with
/// decrypted charstrings. Returns the end of the segment.
pub(crate) fn try_type1(data: &[u8], i: usize, out: &mut Vec<Seg>) -> Option<usize> {
    let mut s = i + 5;
    while s < data.len() && matches!(data[s], 32 | 10 | 13 | 9) {
        s += 1;
    }
    if data.get(s) == Some(&0x80) && data.get(s + 1) == Some(&2) {
        s += 6;
    }
    let lim = data.len().min(s + (16 << 20));
    let mut r: u16 = 55665;
    let mut plain = Vec::new();
    let mut end = None;
    for &c in &data[s..lim] {
        plain.push(c ^ (r >> 8) as u8);
        r = (c as u16).wrapping_add(r).wrapping_mul(52845).wrapping_add(22719);
        if plain.ends_with(b"closefile") {
            end = Some(s + plain.len());
            break;
        }
    }
    let end = end?;
    if plain.len() < 256 || (!plain.windows(6).any(|w| w == b"/Subrs") && !plain.windows(12).any(|w| w == b"/CharStrings")) {
        return None;
    }
    t1_charstrings(&mut plain, false);
    let recon = vec![9u8];
    if rebuild(&plain, &recon).ok()?.as_slice() != &data[s..end] {
        return None;
    }
    out.push(Seg { pos: s, clen: end - s, plain, recon, hint: None });
    Some(end)
}
