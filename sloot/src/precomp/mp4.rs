//! MP4 / MOV sample tables (precomp kind 16 legacy, kind 42 current).
//!
//! The `stco` / `co64` tables of an MP4 give the file offset of every chunk of every track — a large table (one
//! 4- or 8-byte entry per chunk; 135 KB of a 1 MB file in the corpus) that costs ~3 bits per byte, although it is
//! almost fully determined by the other tables: chunks of all tracks lie back to back in `mdat`, so each chunk starts
//! where the previous one (in file order) ends, and a chunk's size is the sum of its samples' sizes (`stsz`, with
//! samples per chunk from `stsc`). The transform walks the chunks of all tracks in file order and replaces every
//! offset, in place, by its difference from that predicted start (almost always 0); the order (which track's chunk
//! comes next) goes to the recon. Gaps, padding or odd layouts only make some differences non-zero: the inverse is
//! exact for any layout. Only the offsets change, so the box structure of the plain stream is the original one.
//!
//! Kind 42 also delta-codes `stsc.first_chunk` (`fc[i] - fc[i-1] - 1`, almost always 0) and `stss` sync-sample
//! numbers (`s[i] - s[i-1]`) in place, which are monotonically increasing 4-byte big-endian counters.
//!
//! Recon: `[42] tracks:var chunks:var track-of-chunk bytes` (chunks = 0 when `stco` was not contiguous).

struct Trak {
    co: usize,    // byte offset of the first chunk-offset entry
    n: usize,     // chunks
    w: usize,     // entry width (4 = stco, 8 = co64)
    ssz: u32,     // constant sample size (0 = per-sample table)
    sz: usize,    // byte offset of the first per-sample size
    ns: usize,    // samples in stsz
    stsc_off: usize, // byte offset of the first stsc entry
    stsc_n: usize,   // number of stsc entries
    sc: Vec<(u32, u32)>, // stsc runs: (first chunk, samples per chunk)
    stss: Option<(usize, usize)>, // (byte offset of first stss entry, entry count)
}

fn be32(d: &[u8], p: usize) -> Option<u32> {
    d.get(p..p + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn be64(d: &[u8], p: usize) -> Option<u64> {
    d.get(p..p + 8).map(|b| u64::from_be_bytes(b.try_into().unwrap()))
}

/// Boxes in [p, end): (type, payload start, box end).
fn boxes(d: &[u8], mut p: usize, end: usize) -> Vec<([u8; 4], usize, usize)> {
    let mut v = Vec::new();
    while p + 8 <= end {
        let Some(sz) = be32(d, p) else { break };
        let ty: [u8; 4] = d[p + 4..p + 8].try_into().unwrap();
        let (sz, hl) = match sz {
            1 => match be64(d, p + 8) {
                Some(s) if s <= usize::MAX as u64 => (s as usize, 16),
                _ => break,
            },
            0 => (end - p, 8),
            s => (s as usize, 8),
        };
        if sz < hl || p + sz > end {
            break;
        }
        v.push((ty, p + hl, p + sz));
        p += sz;
    }
    v
}

fn child(d: &[u8], s: usize, e: usize, ty: &[u8; 4]) -> Option<(usize, usize)> {
    boxes(d, s, e).into_iter().find(|b| &b.0 == ty).map(|b| (b.1, b.2))
}

fn parse(d: &[u8]) -> Option<Vec<Trak>> {
    let top = boxes(d, 0, d.len());
    if top.first().map(|b| &b.0) != Some(b"ftyp") {
        return None;
    }
    let (ms, me) = top.iter().find(|b| &b.0 == b"moov").map(|b| (b.1, b.2))?;
    let mut out = Vec::new();
    for (ty, ts, te) in boxes(d, ms, me) {
        if &ty != b"trak" {
            continue;
        }
        let (a, b) = child(d, ts, te, b"mdia")?;
        let (a, b) = child(d, a, b, b"minf")?;
        let (s, e) = child(d, a, b, b"stbl")?;
        let (co, w) = if let Some((p, _)) = child(d, s, e, b"stco") { (p, 4) } else { (child(d, s, e, b"co64")?.0, 8) };
        let n = be32(d, co + 4)? as usize;
        let (zp, _) = child(d, s, e, b"stsz")?;
        let ssz = be32(d, zp + 4)?;
        let ns = be32(d, zp + 8)? as usize;
        let (cp, _) = child(d, s, e, b"stsc")?;
        let nc = be32(d, cp + 4)? as usize;
        if n > 1 << 26 || ns > 1 << 28 || nc > 1 << 26 || co + 8 + n * w > d.len() || (ssz == 0 && zp + 12 + 4 * ns > d.len())
            || cp + 8 + 12 * nc > d.len()
        {
            return None;
        }
        let sc = (0..nc).map(|i| (be32(d, cp + 8 + 12 * i).unwrap(), be32(d, cp + 12 + 12 * i).unwrap())).collect();
        let stss = child(d, s, e, b"stss").and_then(|(sp, _)| {
            let nss = be32(d, sp + 4)? as usize;
            (nss <= 1 << 26 && sp + 8 + 4 * nss <= d.len()).then_some((sp + 8, nss))
        });
        out.push(Trak { co: co + 8, n, w, ssz, sz: zp + 12, ns, stsc_off: cp + 8, stsc_n: nc, sc, stss });
    }
    (!out.is_empty() && out.len() < 256).then_some(out)
}

/// Size in bytes of every chunk of track t (samples beyond the size table count as 0).
fn chunk_sizes(d: &[u8], t: &Trak) -> Vec<u64> {
    let mut v = Vec::with_capacity(t.n);
    let (mut s, mut r) = (0usize, 0usize);
    for c in 1..=t.n as u64 {
        while r + 1 < t.sc.len() && t.sc[r + 1].0 as u64 <= c {
            r += 1;
        }
        let spc = t.sc.get(r).map_or(0, |x| x.1) as usize;
        let mut sum = 0u64;
        for j in s..s + spc.min(t.ns.saturating_sub(s)) {
            sum += if t.ssz != 0 { t.ssz as u64 } else { be32(d, t.sz + 4 * j).unwrap() as u64 };
        }
        s += spc;
        v.push(sum);
    }
    v
}

fn get(d: &[u8], p: usize, w: usize) -> u64 {
    if w == 4 { be32(d, p).unwrap() as u64 } else { be64(d, p).unwrap() }
}

fn put(d: &mut [u8], p: usize, w: usize, v: u64) {
    if w == 4 {
        d[p..p + 4].copy_from_slice(&(v as u32).to_be_bytes());
    } else {
        d[p..p + 8].copy_from_slice(&v.to_be_bytes());
    }
}

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

/// Returns (bytes covered, plain, recon) for an MP4 that starts at the start of `d` (whole buffer).
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    let tr = parse(d)?;
    let total: usize = tr.iter().map(|t| t.n).sum();
    let total_stsc: usize = tr.iter().map(|t| t.stsc_n).sum();
    let total_stss: usize = tr.iter().filter_map(|t| t.stss.map(|x| x.1)).sum();
    if total < 64 && total_stsc < 64 && total_stss < 64 {
        return None;
    }
    let mut plain = d.to_vec();
    let mut seq = Vec::new();
    let mut do_stco = false;
    if total >= 64 {
        let sizes: Vec<Vec<u64>> = tr.iter().map(|t| chunk_sizes(d, t)).collect();
        let mut next = vec![0usize; tr.len()];
        let mut cand_seq = Vec::with_capacity(total);
        let mut e = 0u64;
        let mut zeros = 0usize;
        for _ in 0..total {
            // the track whose next chunk comes first in the file
            let mut best: Option<(u64, usize)> = None;
            for (i, t) in tr.iter().enumerate() {
                if next[i] < t.n {
                    let o = get(d, t.co + t.w * next[i], t.w);
                    if best.is_none_or(|b| o < b.0) {
                        best = Some((o, i));
                    }
                }
            }
            let (o, i) = best?;
            let t = &tr[i];
            let mask = if t.w == 4 { 0xffff_ffff } else { u64::MAX };
            let res = o.wrapping_sub(e) & mask;
            zeros += (res == 0) as usize;
            put(&mut plain, t.co + t.w * next[i], t.w, res);
            e = o.wrapping_add(sizes[i][next[i]]);
            cand_seq.push(i as u8);
            next[i] += 1;
        }
        if zeros * 2 >= total {
            seq = cand_seq;
            do_stco = true;
        } else {
            // not a contiguous layout: restore stco bytes
            for t in &tr {
                plain[t.co..t.co + t.w * t.n].copy_from_slice(&d[t.co..t.co + t.w * t.n]);
            }
        }
    }
    if !do_stco && total_stsc < 64 && total_stss < 64 {
        return None;
    }
    // Delta-code stsc.first_chunk (fc[i] - prev - 1) and stss sync-sample numbers (s[i] - prev) in place.
    for t in &tr {
        let mut prev = 0u32;
        for k in 0..t.stsc_n {
            let p = t.stsc_off + 12 * k;
            let fc = be32(d, p).unwrap();
            let delta = fc.wrapping_sub(prev).wrapping_sub(1);
            plain[p..p + 4].copy_from_slice(&delta.to_be_bytes());
            prev = fc;
        }
        if let Some((sp, nss)) = t.stss {
            let mut prev = 0u32;
            for k in 0..nss {
                let p = sp + 4 * k;
                let v = be32(d, p).unwrap();
                let delta = v.wrapping_sub(prev);
                plain[p..p + 4].copy_from_slice(&delta.to_be_bytes());
                prev = v;
            }
        }
    }
    let mut recon = vec![42u8];
    put_var(&mut recon, tr.len() as u64);
    put_var(&mut recon, seq.len() as u64);
    recon.extend_from_slice(&seq);
    Some((d.len(), plain, recon))
}

/// Inverse of legacy kind 16 (recon without the kind byte).
pub fn rebuild(plain: &[u8], r: &[u8]) -> Option<Vec<u8>> {
    let tr = parse(plain)?;
    let mut rd = super::Rd { b: r, p: 0 };
    let nt = rd.var().ok()? as usize;
    let total = rd.var().ok()? as usize;
    if nt != tr.len() || total != tr.iter().map(|t| t.n).sum::<usize>() {
        return None;
    }
    let seq = rd.bytes(total).ok()?;
    let sizes: Vec<Vec<u64>> = tr.iter().map(|t| chunk_sizes(plain, t)).collect();
    let mut out = plain.to_vec();
    let mut next = vec![0usize; tr.len()];
    let mut e = 0u64;
    for &s in seq {
        let i = s as usize;
        let t = tr.get(i)?;
        if next[i] >= t.n {
            return None;
        }
        let mask = if t.w == 4 { 0xffff_ffff } else { u64::MAX };
        let o = e.wrapping_add(get(plain, t.co + t.w * next[i], t.w)) & mask;
        put(&mut out, t.co + t.w * next[i], t.w, o);
        e = o.wrapping_add(sizes[i][next[i]]);
        next[i] += 1;
    }
    Some(out)
}

/// Inverse of kind 42 (recon without the kind byte): restores `stsc` and `stss` first, then `stco`/`co64`.
pub fn rebuild_v2(plain: &[u8], r: &[u8]) -> Option<Vec<u8>> {
    let tr0 = parse(plain)?;
    let mut rd = super::Rd { b: r, p: 0 };
    let nt = rd.var().ok()? as usize;
    let total = rd.var().ok()? as usize;
    if nt != tr0.len() || (total != 0 && total != tr0.iter().map(|t| t.n).sum::<usize>()) {
        return None;
    }
    let seq = rd.bytes(total).ok()?;
    let mut out = plain.to_vec();
    for t in &tr0 {
        let mut prev = 0u32;
        for k in 0..t.stsc_n {
            let p = t.stsc_off + 12 * k;
            let delta = be32(&out, p)?;
            let fc = prev.wrapping_add(delta).wrapping_add(1);
            out[p..p + 4].copy_from_slice(&fc.to_be_bytes());
            prev = fc;
        }
        if let Some((sp, nss)) = t.stss {
            let mut prev = 0u32;
            for k in 0..nss {
                let p = sp + 4 * k;
                let delta = be32(&out, p)?;
                let v = prev.wrapping_add(delta);
                out[p..p + 4].copy_from_slice(&v.to_be_bytes());
                prev = v;
            }
        }
    }
    if total == 0 {
        return Some(out);
    }
    // Re-parse so `sc` has the restored first_chunk values before computing chunk sizes.
    let tr = parse(&out)?;
    let sizes: Vec<Vec<u64>> = tr.iter().map(|t| chunk_sizes(&out, t)).collect();
    let mut next = vec![0usize; tr.len()];
    let mut e = 0u64;
    for &s in seq {
        let i = s as usize;
        let t = tr.get(i)?;
        if next[i] >= t.n {
            return None;
        }
        let mask = if t.w == 4 { 0xffff_ffff } else { u64::MAX };
        let o = e.wrapping_add(get(plain, t.co + t.w * next[i], t.w)) & mask;
        put(&mut out, t.co + t.w * next[i], t.w, o);
        e = o.wrapping_add(sizes[i][next[i]]);
        next[i] += 1;
    }
    Some(out)
}
