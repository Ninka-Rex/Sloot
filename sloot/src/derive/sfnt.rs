//! TrueType / OpenType fonts (also the subsets embedded in PDFs): checksums.
//!
//! The table directory holds a checksum for every table (the sum of the table's big-endian 32-bit words), and the
//! `head` table a whole-font adjustment (`0xB1B0AFBA` minus the sum of the whole font). Both follow from the bytes.
//! Fonts are looked for anywhere in the data (a font inside a PDF sits in the middle of the unwrapped streams); a
//! candidate must have a well-formed directory.

use super::Fields;

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// Sum of the big-endian words of `d[at..at + len]` (zero-padded to 4), with the word at `skip` taken as zero.
fn sum(d: &[u8], at: usize, len: usize, skip: usize) -> u32 {
    let mut s = 0u32;
    let mut i = 0;
    while i < len {
        let mut w = [0u8; 4];
        let k = (len - i).min(4);
        w[..k].copy_from_slice(&d[at + i..at + i + k]);
        if at + i != skip {
            s = s.wrapping_add(u32::from_be_bytes(w));
        }
        i += 4;
    }
    s
}

/// Table records of a font directory at `p`, with table offsets relative to `base`.
fn directory_at(d: &[u8], base: usize, p: usize) -> Option<Vec<([u8; 4], usize, usize)>> {
    let n = u16::from_be_bytes(d.get(p + 4..p + 6)?.try_into().ok()?) as usize;
    if !(4..=64).contains(&n) {
        return None;
    }
    // searchRange = 16 * the largest power of two <= n: a strong signature
    let sr = u16::from_be_bytes(d.get(p + 6..p + 8)?.try_into().ok()?) as usize;
    if sr != 16 << (usize::BITS - 1 - n.leading_zeros()) {
        return None;
    }
    let min_off = if base == p { 12 + 16 * n } else { 12 };
    let mut t = Vec::with_capacity(n);
    for k in 0..n {
        let r = p + 12 + 16 * k;
        let tag: [u8; 4] = d.get(r..r + 4)?.try_into().ok()?;
        let (off, len) = (be32(d, r + 8)? as usize, be32(d, r + 12)? as usize);
        if !tag.iter().all(|b| (0x20..0x7F).contains(b)) || off < min_off || base.checked_add(off)?.checked_add(len)? > d.len() {
            return None;
        }
        t.push((tag, base + off, len));
    }
    Some(t)
}

fn derive_dir(f: &mut Fields, base: usize, cand: usize, seen_heads: &mut Vec<usize>) -> Option<usize> {
    let tables = directory_at(f.data(), base, cand)?;
    let nt = tables.len();
    let adj = tables.iter().find(|t| &t.0 == b"head" && t.2 >= 12).map(|t| t.1 + 8).unwrap_or(usize::MAX);
    let mut whole = sum(f.data(), cand, 12, usize::MAX);
    let mut end = cand + 12 + 16 * nt;
    for (k, &(tag, off, len)) in tables.iter().enumerate() {
        let s = sum(f.data(), off, len, adj);
        let r = cand + 12 + 16 * k;
        let stored = f.be(r + 4, 4, s as u64) as u32;
        whole = whole.wrapping_add(u32::from_be_bytes(tag)).wrapping_add(stored).wrapping_add((off - base) as u32).wrapping_add(len as u32).wrapping_add(s);
        end = end.max(off + len);
    }
    if adj != usize::MAX && !seen_heads.contains(&adj) {
        seen_heads.push(adj);
        f.be(adj, 4, 0xB1B0AFBAu32.wrapping_sub(whole) as u64);
    }
    Some(end)
}

pub fn run(f: &mut Fields) -> Option<()> {
    let n = f.len();
    let mut found = false;
    let mut p = 0;
    let mut next = [0usize; 3];
    let mut seen_heads = Vec::new();
    while p + 12 + 64 <= n {
        let cand = {
            let d = f.data();
            // SIMD search per signature, each one's next hit kept until it falls behind, the nearest wins (exp 051:
            // the window scan took 0.5 s per GB of text)
            for (i, sig) in [&[0u8, 1, 0, 0][..], b"OTTO", b"true"].iter().enumerate() {
                if next[i] < p {
                    next[i] = memchr::memmem::find(&d[p..], sig).map_or(usize::MAX, |k| p + k);
                }
            }
            match next.iter().min() {
                Some(&k) if k != usize::MAX => k,
                _ => break,
            }
        };
        p = cand + 1;
        let Some(end) = derive_dir(f, cand, cand, &mut seen_heads) else { continue };
        found = true;
        p = end.max(cand + 1);
    }
    found.then_some(())
}

/// TrueType Collection (`ttcf`) fonts: shared/per-font table checksums and `head` adjustment (deriver id 13).
pub fn run_ttc(f: &mut Fields) -> Option<()> {
    let n = f.len();
    let mut found = false;
    let mut p = 0usize;
    while p + 16 <= n {
        let Some(cand) = memchr::memmem::find(&f.data()[p..], b"ttcf").map(|k| p + k) else { break };
        p = cand + 4;
        let ok = {
            let d = f.data();
            let ver = be32(d, cand + 4).unwrap_or(0);
            let nf = be32(d, cand + 8).unwrap_or(0) as usize;
            if (ver == 0x0001_0000 || ver == 0x0002_0000) && (1..=64).contains(&nf) && cand + 12 + 4 * nf <= n {
                (0..nf).filter_map(|i| be32(d, cand + 12 + 4 * i).map(|o| cand + o as usize)).collect::<Vec<_>>()
            } else {
                Vec::new()
            }
        };
        if ok.len() != be32(f.data(), cand + 8).unwrap_or(0) as usize || ok.is_empty() {
            continue;
        }
        let mut end = cand + 12 + 4 * ok.len();
        let mut seen_heads = Vec::new();
        let mut any_dir = false;
        for dir_p in ok {
            if dir_p + 12 + 64 <= n && matches!(&f.data()[dir_p..dir_p + 4], &[0, 1, 0, 0] | b"OTTO" | b"true") {
                if let Some(e) = derive_dir(f, cand, dir_p, &mut seen_heads) {
                    any_dir = true;
                    end = end.max(e);
                }
            }
        }
        if any_dir {
            found = true;
            p = end.max(cand + 4);
        }
    }
    found.then_some(())
}

#[cfg(test)]
mod tests {
    use crate::derive::{analyse, rebuild};

    #[test]
    fn ttc_with_trailing_bytes_still_derives() {
        // Minimal 1-font TrueType Collection (`ttcf`) with 4 valid tables, followed by 32 trailing bytes.
        let mut d = Vec::new();
        d.extend_from_slice(b"ttcf");
        d.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // ver
        d.extend_from_slice(&1u32.to_be_bytes()); // numFonts = 1
        d.extend_from_slice(&16u32.to_be_bytes()); // offset to font 0 directory
        // Font directory at offset 16: 4 tables, searchRange = 64
        d.extend_from_slice(&[0, 1, 0, 0]);
        d.extend_from_slice(&4u16.to_be_bytes());
        d.extend_from_slice(&64u16.to_be_bytes());
        d.extend_from_slice(&2u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());
        let data_off = 16 + 12 + 4 * 16;
        let payloads: [(&[u8; 4], [u8; 12]); 4] = [
            (b"head", [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            (b"hhea", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            (b"maxp", [0x11; 12]),
            (b"name", [0x22; 12]),
        ];
        for (i, (tag, body)) in payloads.iter().enumerate() {
            let off = data_off + i * 12;
            let chk = super::sum(body, 0, 12, usize::MAX);
            d.extend_from_slice(*tag);
            d.extend_from_slice(&chk.to_be_bytes());
            d.extend_from_slice(&(off as u32).to_be_bytes());
            d.extend_from_slice(&12u32.to_be_bytes());
        }
        for (_, body) in &payloads {
            d.extend_from_slice(body);
        }
        // 32 trailing bytes (triggers a second loop iteration in run_ttc)
        d.extend_from_slice(&[0x55; 32]);
        let (plain, recon) = analyse(&d).expect("ttc deriver applied");
        assert_eq!(rebuild(&plain, &recon).unwrap(), d);
        assert!(plain != d);
    }
}
