//! Windows codepage tables (`C_*.NLS`, precomp kind 15).
//!
//! An NLS file holds the MultiByte -> WideChar tables (256 single-byte entries, plus for double-byte codepages one
//! 256-entry table per lead byte) followed by the WideChar -> MultiByte table: 65536 entries of 1 or 2 bytes. The
//! second table is (almost) the inverse of the first: for each code point, the lowest multibyte code that maps to
//! it, else the default character. The transform drops it and keeps only the entries that differ from that inverse
//! ("best fit" mappings), so ~64-128 KB of table becomes a short exception list; the decoder recomputes the inverse
//! from the forward tables, which stay in the stream.
//!
//! Layout (16-bit little-endian words): header of `w[0]` (= 13) words (code page, max char size, default chars,
//! lead-byte ranges); then the word `off`, 256 MB entries, a glyph-table count (+256 words if nonzero), a DBCS flag
//! (+256 per-lead-byte offsets, relative to the offset array, and the lead-byte tables); the WC table starts at word
//! `w[0] + off + 1` and runs to the end of the file.
//!
//! Recon: `[15] count:var (delta code point:var, value: 1 or 2 bytes)*` — exceptions in code point order.

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

/// Parses the forward tables at the start of `d`: (byte offset of the WC table, entry size, predicted WC table).
fn predict(d: &[u8]) -> Option<(usize, usize, Vec<u16>)> {
    let w = |i: usize| -> Option<usize> { d.get(2 * i..2 * i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize) };
    let hs = w(0)?;
    let mcs = w(2)?;
    if hs != 13 || !(mcs == 1 || mcs == 2) {
        return None;
    }
    let defc = w(3)? as u16;
    let off = w(hs)?;
    let st = 2 * (hs + off + 1);
    let mb: Vec<usize> = (0..256).map(|i| w(hs + 1 + i)).collect::<Option<_>>()?;
    let mut q = hs + 1 + 256;
    let glyphs = w(q)?;
    q += 1;
    if glyphs != 0 {
        q += 256;
    }
    let dbcs = w(q)?;
    q += 1;
    let mut lead: Vec<Option<usize>> = vec![None; 256]; // word index of each lead byte's table
    if dbcs != 0 {
        let base = q;
        for c in 0..256 {
            let o = w(base + c)?;
            if o != 0 {
                if 2 * (base + o + 256) > st {
                    return None;
                }
                lead[c] = Some(base + o);
            }
        }
    }
    if 2 * q > st {
        return None;
    }
    // inverse: the lowest code mapping to each code point wins (single bytes are below all double-byte codes)
    let mut pred = vec![u16::MAX; 65536];
    let mut set = |u: usize, code: usize| {
        if pred[u] == u16::MAX {
            pred[u] = code as u16;
        }
    };
    for c in 0..256 {
        if lead[c].is_none() {
            set(mb[c], c);
        }
    }
    for (c1, t) in lead.iter().enumerate() {
        if let Some(t) = t {
            for c2 in 0..256 {
                set(w(t + c2)?, c1 << 8 | c2);
            }
        }
    }
    for p in pred.iter_mut() {
        if *p == u16::MAX {
            *p = defc;
        }
    }
    Some((st, mcs, pred))
}

/// Returns (bytes covered, plain, recon) for an NLS file that is all of `d`.
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    let (st, mcs, pred) = predict(d)?;
    if st + 65536 * mcs != d.len() {
        return None;
    }
    let mut ex = Vec::new();
    let mut n = 0u64;
    let mut last = 0usize;
    for (u, &p) in pred.iter().enumerate() {
        let a = if mcs == 1 { d[st + u] as u16 } else { u16::from_le_bytes([d[st + 2 * u], d[st + 2 * u + 1]]) };
        if a != p {
            put_var(&mut ex, (u - last) as u64);
            if mcs == 1 {
                ex.push(a as u8);
            } else {
                ex.extend_from_slice(&a.to_le_bytes());
            }
            last = u;
            n += 1;
        }
    }
    if n as usize * (mcs + 2) > 65536 * mcs / 4 {
        return None; // not the inverse table: leave it to the model
    }
    let mut recon = vec![15u8];
    put_var(&mut recon, n);
    recon.extend_from_slice(&ex);
    Some((d.len(), d[..st].to_vec(), recon))
}

/// Inverse of `analyse` (recon without the kind byte).
pub fn rebuild(plain: &[u8], r: &[u8]) -> Option<Vec<u8>> {
    let (st, mcs, mut tab) = predict(plain)?;
    if st != plain.len() {
        return None;
    }
    let mut rd = super::Rd { b: r, p: 0 };
    let n = rd.var().ok()?;
    let mut u = 0usize;
    for _ in 0..n {
        u += rd.var().ok()? as usize;
        let v = rd.bytes(mcs).ok()?;
        *tab.get_mut(u)? = if mcs == 1 { v[0] as u16 } else { u16::from_le_bytes([v[0], v[1]]) };
    }
    let mut out = Vec::with_capacity(st + 65536 * mcs);
    out.extend_from_slice(plain);
    for &t in &tab {
        if mcs == 1 {
            out.push(t as u8);
        } else {
            out.extend_from_slice(&t.to_le_bytes());
        }
    }
    Some(out)
}
