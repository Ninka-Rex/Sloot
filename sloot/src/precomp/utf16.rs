//! UTF-16 text (precomp kind 23).
//!
//! Windows tools write a lot of text as UTF-16 (.reg exports, .inf, .rc, some .xml / .sql / .csv / .txt, PowerShell
//! output). Every second byte is then a zero for Latin text: the text models, which know UTF-8, see
//! half the context and no words. The plain stream is the same text in UTF-8; it then takes the normal text path
//! (line ends, dictionary).
//!
//! Exact for any well-formed UTF-16 (the byte order mark is an ordinary character and survives); streams with an
//! odd length or an unpaired surrogate are left alone.
//!
//! Recon: `[23] big_endian:u8`.

/// Returns (bytes covered, plain, recon) when `d` (whole stream) is UTF-16 text.
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if d.len() < 256 || d.len() % 2 != 0 {
        return None;
    }
    let be = if d.starts_with(&[0xFF, 0xFE]) {
        false
    } else if d.starts_with(&[0xFE, 0xFF]) {
        true
    } else {
        // no mark: Latin text has a zero in every second byte and printable characters in the others
        let step = ((d.len() / 2 / 32768).max(1)) * 2;
        let (mut n, mut lo, mut hi, mut pr_e, mut pr_o) = (0usize, 0usize, 0usize, 0usize, 0usize);
        let printable = |b: u8| b == 9 || b == 10 || b == 13 || (32..127).contains(&b);
        for p in (0..d.len() - 1).step_by(step) {
            n += 1;
            lo += (d[p] == 0) as usize;
            hi += (d[p + 1] == 0) as usize;
            pr_e += printable(d[p]) as usize;
            pr_o += printable(d[p + 1]) as usize;
        }
        if hi * 100 >= n * 85 && pr_e * 100 >= n * 85 {
            false
        } else if lo * 100 >= n * 85 && pr_o * 100 >= n * 85 {
            true
        } else {
            return None;
        }
    };
    let mut plain = Vec::with_capacity(d.len() / 2 + d.len() / 16);
    let unit = |p: usize| if be { u16::from_be_bytes([d[p], d[p + 1]]) } else { u16::from_le_bytes([d[p], d[p + 1]]) };
    let mut p = 0;
    let mut buf = [0u8; 4];
    while p < d.len() {
        let u = unit(p) as u32;
        p += 2;
        let c = if (0xD800..0xDC00).contains(&u) {
            if p >= d.len() {
                return None;
            }
            let v = unit(p) as u32;
            if !(0xDC00..0xE000).contains(&v) {
                return None;
            }
            p += 2;
            0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00)
        } else if (0xDC00..0xE000).contains(&u) {
            return None;
        } else {
            u
        };
        plain.extend_from_slice(char::from_u32(c)?.encode_utf8(&mut buf).as_bytes());
    }
    Some((d.len(), plain, vec![23u8, be as u8]))
}

/// Inverse of `analyse` (recon with the kind byte).
pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let be = *recon.get(1)? != 0;
    let s = std::str::from_utf8(plain).ok()?;
    let mut out = Vec::with_capacity(plain.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&if be { u.to_be_bytes() } else { u.to_le_bytes() });
    }
    Some(out)
}
