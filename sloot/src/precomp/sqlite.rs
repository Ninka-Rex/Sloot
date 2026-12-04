//! SQLite database files: overflow-page chains (precomp kind 14).
//!
//! Large records continue in overflow pages that start with a 4-byte big-endian pointer to the next page of the chain
//! (almost always the physically next page, 0 at the end), so long text is interrupted every page by 4 bytes that the
//! model codes at ~15 bits and that break its word / line contexts. The transform removes those 4 bytes from every
//! page whose first word is "own page number + 1" or 0 and records a 2-bit code per page; payloads then run on as
//! continuous text. Purely syntactic (no b-tree walk): any page that fits the pattern is treated the same, so the
//! inverse is exact by construction.
//!
//! Recon: `[14] page_size:var npages:var codes(2 bits per page, packed LSB first)`; codes 0 = untouched,
//! 1 = removed pointer was page+1, 2 = removed pointer was 0.

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

/// Returns (bytes covered, plain, recon) for a SQLite file at the start of `d`.
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if d.len() < 4096 || !d.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let ps = match u16::from_be_bytes([d[16], d[17]]) as usize {
        1 => 65536,
        p if p >= 512 && p.is_power_of_two() => p,
        _ => return None,
    };
    let np = d.len() / ps;
    if np < 4 {
        return None;
    }
    let used = np * ps;
    let mut codes = vec![0u8; np.div_ceil(4)];
    let mut plain = Vec::with_capacity(used);
    let mut moved = 0usize;
    for i in 0..np {
        let pg = &d[i * ps..(i + 1) * ps];
        let w = u32::from_be_bytes([pg[0], pg[1], pg[2], pg[3]]) as usize;
        let code = if i > 0 && w == i + 2 { 1u8 } else if i > 0 && w == 0 && pg[4] != 0 { 2 } else { 0 };
        codes[i / 4] |= code << (2 * (i % 4));
        if code != 0 {
            plain.extend_from_slice(&pg[4..]);
            moved += 1;
        } else {
            plain.extend_from_slice(pg);
        }
    }
    if moved * 8 < np {
        return None; // few overflow pages: not worth a segment
    }
    let mut recon = vec![14u8];
    put_var(&mut recon, ps as u64);
    put_var(&mut recon, np as u64);
    recon.extend_from_slice(&codes);
    Some((used, plain, recon))
}

/// Inverse of `analyse` (recon without the kind byte).
pub fn rebuild(plain: &[u8], r: &[u8]) -> Option<Vec<u8>> {
    let mut rd = super::Rd { b: r, p: 0 };
    let ps = rd.var().ok()? as usize;
    let np = rd.var().ok()? as usize;
    if !(512..=65536).contains(&ps) || np > 1 << 24 {
        return None;
    }
    let codes = rd.bytes(np.div_ceil(4)).ok()?;
    let mut out = Vec::with_capacity(crate::container::cap(np.saturating_mul(ps) as u64));
    let mut q = 0usize;
    for i in 0..np {
        let code = (codes[i / 4] >> (2 * (i % 4))) & 3;
        match code {
            0 => {
                out.extend_from_slice(plain.get(q..q + ps)?);
                q += ps;
            }
            1 | 2 => {
                let w = if code == 1 { (i + 2) as u32 } else { 0 };
                out.extend_from_slice(&w.to_be_bytes());
                out.extend_from_slice(plain.get(q..q + ps - 4)?);
                q += ps - 4;
            }
            _ => return None,
        }
    }
    (q == plain.len()).then_some(out)
}
