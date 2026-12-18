//! PalmDOC text records (exp 317, recon kind 44): Mobipocket and PalmDOC e-books (.mobi, .azw, .prc, .pdb) keep
//! their text in records of 4 KB, each packed alone by PalmDOC's small LZ77. The general models see those bytes as
//! noise (a 7.7 MB text in 3.5 MB of records: 2.21 MB under high, against 0.93 MB for the text itself). The records
//! become their text when the packer we have (Calibre's, also what the books seen so far were made with) gives every
//! record back byte for byte; otherwise the file stays as it is.
//!
//! Recon: `[44][var records][var flags][per record: var text length, var tail length, tail]` (the tail: the trailing
//! entries Mobipocket appends after the packed bytes, kept as they are).

const MAX_TEXT: usize = 1 << 16;

fn be16(d: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_be_bytes(d.get(p..p + 2)?.try_into().ok()?) as usize)
}

fn be32(d: &[u8], p: usize) -> Option<usize> {
    Some(u32::from_be_bytes(d.get(p..p + 4)?.try_into().ok()?) as usize)
}

/// Bytes of trailing entries at the end of a record (Mobipocket's extra data flags: bits 1..15 each a size-prefixed
/// entry, its size written backwards; bit 0 the multibyte overlap, its length in the last byte's low bits).
fn tail_len(rec: &[u8], flags: usize) -> Option<usize> {
    let mut num = 0usize;
    let mut f = flags >> 1;
    while f != 0 {
        if f & 1 != 0 {
            let end = rec.len().checked_sub(num)?;
            let mut v = 0usize;
            for &b in &rec[end.saturating_sub(4)..end] {
                if b & 0x80 != 0 {
                    v = 0;
                }
                v = v << 7 | (b & 0x7F) as usize;
            }
            num = num.checked_add(v)?;
        }
        f >>= 1;
    }
    if flags & 1 != 0 {
        let b = *rec.get(rec.len().checked_sub(num + 1)?)?;
        num += (b & 3) as usize + 1;
    }
    (num <= rec.len()).then_some(num)
}

/// Unpacks one record (None: not PalmDOC).
fn unpack(c: &[u8]) -> Option<Vec<u8>> {
    let mut o = Vec::with_capacity((c.len() * 2).min(MAX_TEXT + 1));
    let mut i = 0;
    while i < c.len() {
        let b = c[i];
        i += 1;
        match b {
            0 | 9..=0x7F => o.push(b),
            1..=8 => {
                o.extend_from_slice(c.get(i..i + b as usize)?);
                i += b as usize;
            }
            0x80..=0xBF => {
                let x = ((b as usize) << 8 | *c.get(i)? as usize) & 0x3FFF;
                i += 1;
                let (d, l) = (x >> 3, (x & 7) + 3);
                if d == 0 || d > o.len() {
                    return None;
                }
                for _ in 0..l {
                    o.push(o[o.len() - d]);
                }
            }
            _ => {
                o.push(b' ');
                o.push(b ^ 0x80);
            }
        }
        if o.len() > MAX_TEXT {
            return None;
        }
    }
    Some(o)
}

fn is_lit(c: u8) -> bool {
    c == 0 || (9..0x80).contains(&c)
}

/// Packs one record as Calibre's `cpalmdoc` does: past the first and before the last 10 bytes, the longest match of
/// 10 down to 3 bytes at its nearest earlier place that ends before this one, when within 2047 bytes; else a space and
/// the next byte as one, a plain byte, or a run of up to 8 others.
pub fn pack(t: &[u8], out: &mut Vec<u8>) {
    let n = t.len();
    const HB: usize = 12;
    let mut head = vec![u32::MAX; 1 << HB];
    let mut prev = vec![u32::MAX; n];
    let h3 = |q: usize| ((t[q] as usize) << 16 | (t[q + 1] as usize) << 8 | t[q + 2] as usize).wrapping_mul(0x9E3779B1) >> (32 - HB) & ((1 << HB) - 1);
    let mut ins = 0usize; // positions below this are in the chains
    let mut i = 0usize;
    while i < n {
        if i > 10 && n - i > 10 {
            // every j <= i - 3 may start a match (it must end by i)
            while ins + 3 <= i {
                let h = h3(ins);
                prev[ins] = head[h];
                head[h] = ins as u32;
                ins += 1;
            }
            let (mut best, mut bj) = (2usize, 0usize);
            let mut j = head[h3(i)];
            while j != u32::MAX {
                let ju = j as usize;
                if i - ju > 2047 {
                    break;
                }
                let cap = (i - ju).min(10);
                let mut m = 0;
                while m < cap && t[ju + m] == t[i + m] {
                    m += 1;
                }
                if m > best {
                    best = m;
                    bj = ju;
                    if m == 10 {
                        break;
                    }
                }
                j = prev[ju];
            }
            if best >= 3 {
                let c = ((i - bj) << 3) + best - 3;
                out.push(0x80 | (c >> 8) as u8);
                out.push(c as u8);
                i += best;
                continue;
            }
        }
        let c = t[i];
        i += 1;
        if c == b' ' && i < n && (0x40..0x80).contains(&t[i]) {
            out.push(t[i] ^ 0x80);
            i += 1;
        } else if is_lit(c) {
            out.push(c);
        } else {
            let s = i - 1;
            let mut e = i;
            while e < n && e - s < 8 && !is_lit(t[e]) {
                e += 1;
            }
            out.push((e - s) as u8);
            out.extend_from_slice(&t[s..e]);
            i = e;
        }
    }
}

/// A PDB e-book at the start of `w` whose text records pack again exactly: (offset of the first text record, bytes
/// of the text records, their text, recon).
pub fn analyse(w: &[u8]) -> Option<(usize, usize, Vec<u8>, Vec<u8>)> {
    let kind = w.get(60..68)?;
    if kind != b"BOOKMOBI" && kind != b"TEXtREAd" {
        return None;
    }
    let n = be16(w, 76)?;
    if n < 3 {
        return None;
    }
    let off = |k: usize| be32(w, 78 + 8 * k);
    let r0 = w.get(off(0)?..off(1)?)?;
    let (comp, rc) = (be16(r0, 0)?, be16(r0, 8)?);
    // (the record after the last text record must exist: its start ends the text)
    if comp != 2 || rc == 0 || rc + 1 >= n {
        return None;
    }
    let flags = if r0.get(16..20) == Some(b"MOBI") && be32(r0, 20)? >= 0xE4 { be16(r0, 0xF2)? } else { 0 };
    let start = off(1)?;
    let mut plain = Vec::new();
    let mut recon = vec![44u8];
    super::put_var(&mut recon, rc as u64);
    super::put_var(&mut recon, flags as u64);
    let mut packed = Vec::with_capacity(8192);
    let mut prev_end = start;
    for k in 1..=rc {
        let (a, b) = (off(k)?, off(k + 1)?);
        if a != prev_end || b < a || b > w.len() {
            return None;
        }
        prev_end = b;
        let rec = &w[a..b];
        let tl = tail_len(rec, flags)?;
        let c = &rec[..rec.len() - tl];
        let t = unpack(c)?;
        packed.clear();
        pack(&t, &mut packed);
        if packed != c {
            return None;
        }
        super::put_var(&mut recon, t.len() as u64);
        super::put_var(&mut recon, tl as u64);
        recon.extend_from_slice(&rec[rec.len() - tl..]);
        plain.extend_from_slice(&t);
    }
    Some((start, prev_end - start, plain, recon))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let mut r = super::Rd { b: recon, p: 1 };
    let rc = r.var().ok()? as usize;
    let _flags = r.var().ok()?;
    // (capacity from what is known to be there: rc comes from the stream)
    let mut o = Vec::with_capacity(plain.len() / 2 + rc.min(recon.len()) * 8);
    let mut p = 0usize;
    for _ in 0..rc {
        let tl = r.var().ok()? as usize;
        let ta = r.var().ok()? as usize;
        if tl > MAX_TEXT {
            return None;
        }
        pack(plain.get(p..p + tl)?, &mut o);
        p += tl;
        o.extend_from_slice(recon.get(r.p..r.p.checked_add(ta)?)?);
        r.p += ta;
    }
    (p == plain.len() && r.p == recon.len()).then_some(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip() {
        // a text with runs, spaces before letters, bytes above 0x7F and zeros
        let mut t = Vec::new();
        for k in 0..300u32 {
            t.extend_from_slice(format!("Line {} of the text, the text again {} ", k, k % 7).as_bytes());
            if k % 13 == 0 {
                t.extend_from_slice(&[0xC3, 0xA9, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0, 5, 9]);
            }
        }
        for len in [0, 1, 11, 21, 22, 100, 4096] {
            let t = &t[..len.min(t.len())];
            let mut c = Vec::new();
            pack(t, &mut c);
            assert_eq!(unpack(&c).unwrap(), t);
        }
    }

    /// A small book: text records with trailing entries (multibyte byte and one sized entry), then an image record.
    fn book() -> (Vec<u8>, Vec<u8>) {
        let mut text = Vec::new();
        for k in 0..900u32 {
            text.extend_from_slice(format!("Chapter {} said the {} to the {}. ", k / 50, ["cat", "dog", "bird"][k as usize % 3], k % 17).as_bytes());
        }
        let mut recs: Vec<Vec<u8>> = Vec::new();
        let mut r0 = vec![0u8; 0xF4];
        r0[0..2].copy_from_slice(&2u16.to_be_bytes());
        let n = text.len().div_ceil(4096);
        r0[8..10].copy_from_slice(&(n as u16).to_be_bytes());
        r0[16..20].copy_from_slice(b"MOBI");
        r0[20..24].copy_from_slice(&0xE8u32.to_be_bytes());
        r0[0xF2..0xF4].copy_from_slice(&3u16.to_be_bytes());
        recs.push(r0);
        for c in text.chunks(4096) {
            let mut r = Vec::new();
            pack(c, &mut r);
            r.push(0); // multibyte overlap: none (low bits 0 = 1 byte)
            r.extend_from_slice(&[0xAA, 0xBB, 0x83]); // a sized entry: 3 bytes, its size last
            recs.push(r);
        }
        recs.push(vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3]);
        let mut f = vec![0u8; 78];
        f[60..68].copy_from_slice(b"BOOKMOBI");
        f[76..78].copy_from_slice(&(recs.len() as u16).to_be_bytes());
        let mut off = 78 + 8 * recs.len() + 2;
        for r in &recs {
            f.extend_from_slice(&(off as u32).to_be_bytes());
            f.extend_from_slice(&[0; 4]);
            off += r.len();
        }
        f.extend_from_slice(&[0, 0]);
        for r in &recs {
            f.extend_from_slice(r);
        }
        (f, text)
    }

    #[test]
    fn book_round_trip_and_damage() {
        let (f, text) = book();
        let (off, len, plain, recon) = analyse(&f).expect("analyse");
        assert_eq!(plain, text);
        assert_eq!(rebuild(&plain, &recon).unwrap(), f[off..off + len]);
        let mut r = 3u64;
        let mut next = || {
            r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            r >> 33
        };
        for it in 0..3000 {
            let (mut a, mut b) = (f.clone(), recon.clone());
            for _ in 0..1 + it % 4 {
                let k = next() as usize % a.len();
                a[k] ^= next() as u8 | 1;
                let k = next() as usize % b.len();
                b[k] ^= next() as u8 | 1;
            }
            if it % 9 == 0 {
                a.truncate(next() as usize % a.len());
            }
            if let Some((o, l, p, rc)) = analyse(&a) {
                assert_eq!(rebuild(&p, &rc).unwrap(), a[o..o + l]);
            }
            let _ = rebuild(&plain, &b);
        }
    }

    /// A record count from a damaged recipe does not size anything (2^32 and 2^64 - 1 records, no records behind).
    #[test]
    fn huge_record_count() {
        assert!(rebuild(&[], &[44, 0x80, 0x80, 0x80, 0x80, 0x10, 0]).is_none());
        let mut r = vec![44u8];
        r.extend_from_slice(&[0xFF; 9]);
        r.extend_from_slice(&[0x01, 0]);
        assert!(rebuild(&[], &r).is_none());
    }
}
