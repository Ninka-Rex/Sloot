//! Photoshop documents (`.psd` / `.psb`; precomp kind 31): PackBits (RLE) channels unpacked to raw pixels.
//!
//! Photoshop stores every layer channel and the merged image as rows packed with PackBits, plus a table of the
//! packed size of each row. Unpacked, a channel is a plain 8-bit image that the image model codes far better.
//! Each RLE channel block (row table + rows) becomes one segment whose plain data is the raw rows (geometry hint:
//! the row width, one channel); the row table is recomputed on rebuild, so it costs nothing.
//!
//! Photoshop's PackBits encoder, read off real files (CS5.1 .. 2022): a row is cut into pieces of at most 128
//! bytes that also restart at every 1024-pixel tile edge of the document (so the cut points depend on the layer's
//! left edge), and each piece is packed on its own: a run of 3+ equal bytes, or of 2 when no literal is open, is a
//! run; everything else is a literal. Other writers differ (one sample matches half its rows); the recon picks the
//! best of three cut modes per channel and keeps the rows it does not reproduce verbatim. A channel with more than
//! 1/8 of its rows off stays packed.
//!
//! Recon: `[31, mode, count_bytes, rows:var, left:var, planes:var, n_exceptions:var { row:var len:var bytes }]`
//! (planes > 1: the merged image, stored as interleaved pixels)
//! (mode 0 = whole rows, 1 = 128-byte pieces, 2 = pieces that also restart at 1024-pixel tile edges).

use super::Seg;
use crate::container::put_var;

const TILE: usize = 1024;

/// PackBits of one piece, Photoshop's choices (any length: runs and literals are cut at 128).
fn pack_piece(s: &[u8], o: &mut Vec<u8>) {
    let n = s.len();
    let mut lit_start = 0;
    let mut lit_len = 0;
    let flush = |o: &mut Vec<u8>, a: usize, l: usize| {
        let mut a = a;
        let mut l = l;
        while l > 0 {
            let c = l.min(128);
            o.push((c - 1) as u8);
            o.extend_from_slice(&s[a..a + c]);
            a += c;
            l -= c;
        }
    };
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && s[j] == s[i] && j - i < 128 {
            j += 1;
        }
        let r = j - i;
        if r >= 3 || (r == 2 && lit_len == 0) {
            flush(o, lit_start, lit_len);
            lit_len = 0;
            o.push((257 - r) as u8);
            o.push(s[i]);
            i = j;
        } else {
            if lit_len == 0 {
                lit_start = i;
            }
            lit_len += 1;
            i += 1;
            if lit_len == 128 {
                flush(o, lit_start, lit_len);
                lit_len = 0;
            }
        }
    }
    flush(o, lit_start, lit_len);
}

fn pack_row(row: &[u8], mode: u8, left: usize, o: &mut Vec<u8>) {
    if mode == 0 {
        // whole row (runs and literals split only where they reach 128)
        pack_piece(row, o);
        return;
    }
    let mut s = 0;
    while s < row.len() {
        let mut e = (s + 128).min(row.len());
        if mode == 2 {
            e = e.min(s + (TILE - (left + s) % TILE));
        }
        pack_piece(&row[s..e], o);
        s = e;
    }
}

fn unpack_row(r: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut i = 0;
    while i < r.len() {
        let n = r[i];
        i += 1;
        if n < 128 {
            let l = n as usize + 1;
            out.extend_from_slice(r.get(i..i + l)?);
            i += l;
        } else if n > 128 {
            let b = *r.get(i)?;
            out.extend(std::iter::repeat_n(b, 257 - n as usize));
            i += 1;
        }
    }
    Some(())
}

/// `k` planes one after another <-> one pixel of `k` samples after another (pixel-major for sequential memory access).
fn interleave(d: &[u8], k: usize, fwd: bool) -> Vec<u8> {
    let n = d.len() / k;
    let mut o = vec![0u8; d.len()];
    match (k, fwd) {
        (4, true) => {
            let (p0, rest) = d.split_at(n);
            let (p1, rest) = rest.split_at(n);
            let (p2, p3) = rest.split_at(n);
            for (i, dst) in o.chunks_exact_mut(4).enumerate() {
                dst[0] = p0[i];
                dst[1] = p1[i];
                dst[2] = p2[i];
                dst[3] = p3[i];
            }
        }
        (4, false) => {
            let (p0, rest) = o.split_at_mut(n);
            let (p1, rest) = rest.split_at_mut(n);
            let (p2, p3) = rest.split_at_mut(n);
            for (i, src) in d.chunks_exact(4).enumerate() {
                p0[i] = src[0];
                p1[i] = src[1];
                p2[i] = src[2];
                p3[i] = src[3];
            }
        }
        (3, true) => {
            let (p0, rest) = d.split_at(n);
            let (p1, p2) = rest.split_at(n);
            for (i, dst) in o.chunks_exact_mut(3).enumerate() {
                dst[0] = p0[i];
                dst[1] = p1[i];
                dst[2] = p2[i];
            }
        }
        (3, false) => {
            let (p0, rest) = o.split_at_mut(n);
            let (p1, p2) = rest.split_at_mut(n);
            for (i, src) in d.chunks_exact(3).enumerate() {
                p0[i] = src[0];
                p1[i] = src[1];
                p2[i] = src[2];
            }
        }
        (_, true) => {
            for i in 0..n {
                let base = i * k;
                for c in 0..k {
                    o[base + c] = d[c * n + i];
                }
            }
        }
        (_, false) => {
            for i in 0..n {
                let base = i * k;
                for c in 0..k {
                    o[c * n + i] = d[base + c];
                }
            }
        }
    }
    o
}

fn be(d: &[u8], p: usize, n: usize) -> Option<usize> {
    let mut v = 0usize;
    for &b in d.get(p..p + n)? {
        v = v << 8 | b as usize;
    }
    Some(v)
}

/// One RLE block at `p` (after its compression code): `rows` row sizes of `cw` bytes, then the rows. Returns the
/// segment when the rows unpack to one width and the encoder reproduces enough of them.
fn block(d: &[u8], p: usize, rows: usize, cw: usize, left: usize, end: usize, planes: usize, is_8bit: bool) -> Option<Seg> {
    if rows == 0 || rows > 1 << 24 {
        return None;
    }
    let table = rows.checked_mul(cw)?;
    let mut q = p.checked_add(table)?;
    if q > end {
        return None;
    }
    let mut spans = Vec::with_capacity(crate::container::cap(rows as u64));
    for k in 0..rows {
        let c = be(d, p + k * cw, cw)?;
        spans.push((q, q.checked_add(c)?));
        q += c;
    }
    if q > end {
        return None;
    }
    let mut plain = Vec::with_capacity(crate::container::cap((q - p - table) as u64));
    let mut width = None;
    for &(a, b) in &spans {
        let before = plain.len();
        unpack_row(&d[a..b], &mut plain)?;
        let w = plain.len() - before;
        if *width.get_or_insert(w) != w || w == 0 || plain.len() > 1 << 30 {
            return None;
        }
    }
    let w = width?;
    // the cut mode that reproduces the most rows
    let mut best: Option<(usize, u8, Vec<usize>)> = None;
    for mode in [2u8, 1, 0] {
        let mut bad = Vec::new();
        let mut buf = Vec::new();
        for (k, &(a, b)) in spans.iter().enumerate() {
            buf.clear();
            pack_row(&plain[k * w..(k + 1) * w], mode, left, &mut buf);
            if buf[..] != d[a..b] {
                bad.push(k);
                if bad.len() > rows / 8 {
                    break;
                }
            }
        }
        if bad.len() <= rows / 8 && best.as_ref().is_none_or(|b| bad.len() < b.0) {
            best = Some((bad.len(), mode, bad));
        }
        if best.as_ref().is_some_and(|b| b.0 == 0) {
            break;
        }
    }
    let (_, mode, bad) = best?;
    // the merged image: its channel planes interleaved into pixels (the image model sees R G B (A) together)
    let planes = if planes > 1 && rows % planes == 0 && planes <= 4 { planes } else { 1 };
    if planes > 1 {
        plain = interleave(&plain, planes, true);
    }
    let mut recon = vec![31u8, mode, cw as u8];
    put_var(&mut recon, rows as u64);
    put_var(&mut recon, (left % TILE) as u64);
    put_var(&mut recon, planes as u64);
    put_var(&mut recon, bad.len() as u64);
    for k in bad {
        let (a, b) = spans[k];
        put_var(&mut recon, k as u64);
        put_var(&mut recon, (b - a) as u64);
        recon.extend_from_slice(&d[a..b]);
    }
    let hint = if planes > 1 && w * planes <= u32::MAX as usize {
        Some(((w * planes) as u32, planes as u8))
    } else if is_8bit && rows >= 2 && w >= 2 && plain.len() >= 4096 && w <= u32::MAX as usize {
        Some((w as u32, 1))
    } else {
        None
    };
    Some(Seg { pos: p, clen: q - p, plain, recon, hint })
}

/// Every RLE channel block of a PSD / PSB starting at `d[0]`, in file order.
pub fn analyse(d: &[u8]) -> Vec<Seg> {
    walk(d).unwrap_or_default()
}

fn walk(d: &[u8]) -> Option<Vec<Seg>> {
    if d.get(..4)? != b"8BPS" {
        return None;
    }
    let ver = be(d, 4, 2)?;
    let (lw, cw) = match ver {
        1 => (4, 2),
        2 => (8, 4),
        _ => return None,
    };
    let (ch, h, w_doc, depth) = (be(d, 12, 2)?, be(d, 14, 4)?, be(d, 18, 4)?, be(d, 22, 2)?);
    if depth != 8 && depth != 16 {
        return None;
    }
    let mut p: usize = 26;
    p = p.checked_add(4 + be(d, p, 4)?)?; // color mode data
    p = p.checked_add(4 + be(d, p, 4)?)?; // image resources
    let lm_len = be(d, p, lw)?;
    let lm0 = p + lw;
    let img = lm0.checked_add(lm_len)?;
    enum Job {
        Rle { p: usize, rows: usize, left: usize, end: usize, planes: usize, exact_end: bool },
        Raw { pos: usize, len: usize, cols: u32 },
    }
    let mut jobs: Vec<Job> = Vec::new();
    // layers
    let li_len = be(d, lm0, lw)?;
    let mut q = lm0 + lw;
    if li_len > 0 {
        let li_end = q.checked_add(li_len)?;
        let n = (be(d, q, 2)? as u16 as i16).unsigned_abs() as usize;
        q += 2;
        let mut layers = Vec::with_capacity(n);
        for _ in 0..n {
            let r = |k: usize| be(d, q + 4 * k, 4).map(|v| v as u32 as i32);
            let (t, l, b, rt) = (r(0)?, r(1)?, r(2)?, r(3)?);
            q += 16;
            let nc = be(d, q, 2)?;
            q += 2;
            let mut cl = Vec::with_capacity(nc);
            for _ in 0..nc {
                let id = be(d, q, 2)? as u16 as i16;
                let len = be(d, q + 2, lw)?;
                q += 2 + lw;
                cl.push((id, len));
            }
            q += 12;
            let extra = be(d, q, 4)?;
            // layer mask rectangle (channels -2 / -3)
            let mlen = be(d, q + 4, 4)?;
            let mrect = if mlen >= 20 {
                let r = |k: usize| be(d, q + 8 + 4 * k, 4).map(|v| v as u32 as i32);
                Some((r(0)?, r(1)?, r(2)?, r(3)?))
            } else {
                None
            };
            q = q.checked_add(4 + extra)?;
            layers.push(((t, l, b, rt), cl, mrect));
        }
        for ((t, l, b, rt), cl, mrect) in layers {
            for (id, len) in cl {
                let end = q.checked_add(len)?.min(li_end).min(d.len());
                if len > 2 {
                    let comp = be(d, q, 2)?;
                    let (tt, ll, bb, rr) = if id <= -2 { mrect.unwrap_or((t, l, b, rt)) } else { (t, l, b, rt) };
                    let rows = (bb - tt).max(0) as usize;
                    if comp == 1 {
                        jobs.push(Job::Rle { p: q + 2, rows, left: ll.rem_euclid(TILE as i32) as usize, end, planes: 1, exact_end: true });
                    } else if comp == 0 && depth == 8 {
                        let cols = (rr - ll).max(0) as usize;
                        if rows >= 2 && cols >= 2 && cols <= u32::MAX as usize {
                            if let Some(raw_len) = rows.checked_mul(cols) {
                                if raw_len >= 4096 && q + 2 + raw_len == end {
                                    jobs.push(Job::Raw { pos: q + 2, len: raw_len, cols: cols as u32 });
                                }
                            }
                        }
                    }
                }
                q = q.checked_add(len)?;
            }
        }
    }
    // merged image: one block for all channels
    let mcomp = be(d, img, 2)?;
    if mcomp == 1 {
        jobs.push(Job::Rle { p: img + 2, rows: ch.checked_mul(h)?, left: 0, end: d.len(), planes: if depth == 8 { ch } else { 1 }, exact_end: false });
    } else if mcomp == 0 && depth == 8 && w_doc >= 2 && h >= 2 && ch >= 1 && w_doc <= u32::MAX as usize {
        if let Some(plane_len) = w_doc.checked_mul(h) {
            if plane_len >= 4096 && ch.checked_mul(plane_len).is_some_and(|tot| img + 2 + tot <= d.len()) {
                for c in 0..ch {
                    jobs.push(Job::Raw { pos: img + 2 + c * plane_len, len: plane_len, cols: w_doc as u32 });
                }
            }
        }
    }
    let is_8bit = depth == 8;
    let run = |j: &Job| -> Option<Seg> {
        match *j {
            Job::Rle { p, rows, left, end, planes, exact_end } => {
                let s = block(d, p, rows, cw, left, end, planes, is_8bit)?;
                (!exact_end || s.pos + s.clen == end).then_some(s)
            }
            Job::Raw { pos, len, cols } => Some(Seg {
                pos,
                clen: len,
                plain: d[pos..pos + len].to_vec(),
                recon: vec![3],
                hint: Some((cols, 1)),
            }),
        }
    };
    let n_rle = jobs.iter().filter(|j| matches!(j, Job::Rle { .. })).count();
    let results: Vec<Option<Seg>> = if n_rle > 1 && crate::knobs::threads() > 1 {
        crate::archive::par_map_work(jobs.len(), crate::archive::light_jobs().min(jobs.len()).max(1), |k| run(&jobs[k]))
    } else {
        jobs.iter().map(run).collect()
    };
    Some(results.into_iter().flatten().collect())
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let mut r = crate::container::Rd::new(recon.get(3..)?);
    let (mode, cw) = (*recon.get(1)?, *recon.get(2)? as usize);
    let rows = r.var().ok()? as usize;
    let left = r.var().ok()? as usize;
    let planes = r.var().ok()? as usize;
    let nb = r.var().ok()? as usize;
    let mut exc = std::collections::HashMap::new();
    for _ in 0..nb {
        let k = r.var().ok()? as usize;
        let l = r.var().ok()? as usize;
        exc.insert(k, r.bytes(l).ok()?);
    }
    // (rows longer than the data: a crafted count with empty data looped over billions of empty rows; external
    // review, exp 180)
    if rows == 0 || rows > plain.len() || plain.len() % rows != 0 || !(cw == 2 || cw == 4) || mode > 2 {
        return None;
    }
    let w = plain.len() / rows;
    let de;
    let plain = if planes > 1 {
        if planes > 4 || rows % planes != 0 {
            return None;
        }
        de = interleave(plain, planes, false);
        &de[..]
    } else {
        plain
    };
    let mut body = Vec::with_capacity(plain.len() / 2);
    let mut table = Vec::with_capacity(crate::container::cap(rows.saturating_mul(cw) as u64));
    let mut buf = Vec::new();
    for k in 0..rows {
        let row: &[u8] = match exc.get(&k) {
            Some(b) => b,
            None => {
                buf.clear();
                pack_row(&plain[k * w..(k + 1) * w], mode, left, &mut buf);
                &buf
            }
        };
        let c = row.len() as u64;
        if cw == 2 && c > 0xFFFF {
            return None;
        }
        table.extend_from_slice(&c.to_be_bytes()[8 - cw..]);
        body.extend_from_slice(row);
    }
    table.extend_from_slice(&body);
    Some(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces() {
        // a run longer than a piece is cut at 128 and at the tile edge
        let row: Vec<u8> = std::iter::repeat_n(0u8, 300).chain([1, 2, 2, 3, 3, 3]).collect();
        let mut o = Vec::new();
        pack_row(&row, 1, 0, &mut o);
        let mut back = Vec::new();
        unpack_row(&o, &mut back).unwrap();
        assert_eq!(back, row);
        assert_eq!(&o[..4], &[129, 0, 129, 0]);
        let mut o2 = Vec::new();
        pack_row(&row, 2, 1000, &mut o2);
        assert_eq!(&o2[..2], &[257u16.wrapping_sub(24) as u8, 0]); // 24 bytes to the tile edge
        // a block of three rows round-trips through rebuild
        let rows: Vec<Vec<u8>> = (0..3).map(|k| (0..40).map(|x| ((x / 7 + k) % 5) as u8).collect()).collect();
        let mut d = Vec::new();
        let packed: Vec<Vec<u8>> = rows.iter().map(|r| { let mut o = Vec::new(); pack_row(r, 2, 0, &mut o); o }).collect();
        for p in &packed {
            d.extend_from_slice(&(p.len() as u16).to_be_bytes());
        }
        for p in &packed {
            d.extend_from_slice(p);
        }
        let s = block(&d, 0, 3, 2, 0, d.len(), 3, true).unwrap();
        assert_eq!(s.clen, d.len());
        assert_eq!(rebuild(&s.plain, &s.recon).unwrap(), d);
        for k in [2usize, 3, 4] {
            let src: Vec<u8> = (0..(k * 19)).map(|i| (i * 37 + 11) as u8).collect();
            let fwd = interleave(&src, k, true);
            assert_eq!(interleave(&fwd, k, false), src);
        }
    }
}
