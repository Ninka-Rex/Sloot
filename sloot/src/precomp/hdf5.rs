//! HDF5 files (precomp kind 32): the chunks of every chunked dataset gathered in order.
//!
//! HDF5 stores a chunked dataset as fixed-size chunks anywhere in the file, indexed by a B-tree. Substance Painter
//! projects (`.spp`, `.sppr`) are HDF5 files whose datasets are whole files (textures, meshes) in 64 KB chunks,
//! and most of them are scattered, so a texture's LZ4 stream is not contiguous in the file and nothing can unwrap
//! it. Here the chunks are put back together: plain = the file without the chunks (the skeleton), then each
//! dataset's chunks in logical order. The rebuild puts every chunk back at its address.
//!
//! No full HDF5 reader: the leaf nodes of the chunk B-trees (`TREE`, type 1, level 0) are found by their
//! signature; a leaf lists (chunk size, filter mask, logical offset) keys and chunk addresses, and leaves of one
//! dataset are linked by sibling pointers, so a chain from a leaf without a left sibling is one dataset. Leaves
//! left over from freed space may turn up too; that is harmless (only bytes move), except that chunks must not
//! overlap - a chain that overlaps an earlier one is dropped.
//!
//! The plain starts with the skeleton, and so with the HDF5 signature: scanned again (the plain is a unit of its own,
//! scanned one level down), it was taken for an HDF5 file a second time and its chunks were moved by addresses that
//! no longer held, which scattered the textures (exp 350). So the signature's first byte is cleared in the plain,
//! and the rebuild puts it back.
//!
//! Recon: `[32, chains:var { chunks:var { address delta:zigzag var, size:var } }]` in plain order.

use crate::container::{put_var, Rd};

const UNDEF: u64 = u64::MAX;

fn u64le(d: &[u8], p: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(p..p + 8)?.try_into().ok()?))
}

fn u32le(d: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(p..p + 4)?.try_into().ok()?))
}

/// A leaf: (left, right, chunks as (logical offset, address, size)).
type Leaf = (u64, u64, Vec<(Vec<u64>, usize, usize)>);

fn leaf(d: &[u8], p: usize) -> Option<Leaf> {
    if d.get(p + 4..p + 6)? != [1, 0] {
        return None;
    }
    let n = u16::from_le_bytes(d.get(p + 6..p + 8)?.try_into().ok()?) as usize;
    if n == 0 || n > 4096 {
        return None;
    }
    let (left, right) = (u64le(d, p + 8)?, u64le(d, p + 16)?);
    // the key length depends on the dataset's rank, which only its object header says: take the rank whose keys
    // all make sense
    'rank: for nd in 1..=4usize {
        let ks = 8 + 8 * (nd + 1);
        let mut q = p + 24;
        let mut chunks = Vec::with_capacity(n);
        for _ in 0..n {
            let size = u32le(d, q)? as usize;
            let offs: Option<Vec<u64>> = (0..=nd).map(|k| u64le(d, q + 8 + 8 * k)).collect();
            let offs = offs?;
            let addr = u64le(d, q + ks)?;
            if offs[nd] != 0 || size == 0 || addr == UNDEF || (addr as usize).checked_add(size).is_none_or(|e| e > d.len()) {
                continue 'rank;
            }
            chunks.push((offs[..nd].to_vec(), addr as usize, size));
            q += ks + 8;
        }
        return Some((left, right, chunks));
    }
    None
}

/// The chunk chains of an HDF5 file: per dataset, (address, size) in logical order.
fn chains(d: &[u8]) -> Vec<Vec<(usize, usize)>> {
    let mut leaves = std::collections::HashMap::new();
    let threads = crate::knobs::threads().max(1);
    if threads > 1 && d.len() >= 16 << 20 {
        let target = (threads * 2).max(2);
        let csz = d.len().div_ceil(target);
        let nc = d.len().div_ceil(csz);
        let parts: Vec<Vec<(u64, Leaf)>> = crate::archive::par_map_work(nc, threads.min(nc), |ci| {
            let lo = ci * csz;
            let stop = (lo + csz).min(d.len());
            let hi = (stop + 3).min(d.len());
            let mut local = Vec::new();
            for rel in memchr::memmem::find_iter(&d[lo..hi], b"TREE") {
                let at = lo + rel;
                if at >= stop {
                    break;
                }
                if let Some(l) = leaf(d, at) {
                    local.push((at as u64, l));
                }
            }
            local
        });
        for part in parts {
            for (at, l) in part {
                leaves.insert(at, l);
            }
        }
    } else {
        for at in memchr::memmem::find_iter(d, b"TREE") {
            if let Some(l) = leaf(d, at) {
                leaves.insert(at as u64, l);
            }
        }
    }
    let mut starts: Vec<u64> = leaves.iter().filter(|(_, l)| l.0 == UNDEF).map(|(&a, _)| a).collect();
    starts.sort_unstable();
    let mut all_chains: Vec<(u64, Vec<(usize, usize)>)> = Vec::new();
    for s in starts {
        let mut ch: Vec<(Vec<u64>, usize, usize)> = Vec::new();
        let mut q = s;
        let mut hops = 0;
        while q != UNDEF && hops < 1 << 16 {
            let Some(l) = leaves.get(&q) else { break };
            ch.extend(l.2.iter().cloned());
            q = l.1;
            hops += 1;
        }
        ch.sort_by(|a, b| a.0.cmp(&b.0));
        all_chains.push((s, ch.iter().map(|c| (c.1, c.2)).collect()));
    }
    // overlapping chains: the longest is taken (a leftover from freed space is a shorter, older copy of part of a
    // dataset; taken in file order, such copies kept 27 % of a 763 MB project's chunks out, exp 350)
    all_chains.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    let mut taken: Vec<(usize, usize)> = Vec::new(); // every chunk so far (sorted, non-overlapping)
    let mut kept = Vec::new();
    for (s, mine) in all_chains {
        let mut sm = mine.clone();
        sm.sort_unstable();
        if sm.windows(2).any(|w| w[0].0 + w[0].1 > w[1].0) {
            continue;
        }
        let overlaps = sm.iter().any(|&(a, sz)| {
            let idx = taken.partition_point(|&(ta, _)| ta < a);
            (idx > 0 && taken[idx - 1].0 + taken[idx - 1].1 > a) || (idx < taken.len() && a + sz > taken[idx].0)
        });
        if overlaps {
            continue;
        }
        // merge two sorted non-overlapping slices in linear time
        let mut merged = Vec::with_capacity(taken.len() + sm.len());
        let (mut i, mut j) = (0, 0);
        while i < taken.len() && j < sm.len() {
            if taken[i].0 < sm[j].0 {
                merged.push(taken[i]);
                i += 1;
            } else {
                merged.push(sm[j]);
                j += 1;
            }
        }
        merged.extend_from_slice(&taken[i..]);
        merged.extend_from_slice(&sm[j..]);
        taken = merged;
        kept.push((s, mine));
    }
    // (in file order in the plain, as before)
    kept.sort_by_key(|k| k.0);
    kept.into_iter().map(|k| k.1).collect()
}

/// An HDF5 file at `d[0]` with chunked datasets: (plain, recon).
pub fn analyse(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if d.len() < 64 || &d[..8] != b"\x89HDF\r\n\x1a\n" {
        return None;
    }
    let cs = chains(d);
    if cs.is_empty() {
        return None;
    }
    let (mut plain, recon) = gather(d, &cs);
    plain[0] = 0;
    Some((plain, recon))
}

/// plain = skeleton + chunks of each chain; recon = the chunk list.
fn gather(d: &[u8], cs: &[Vec<(usize, usize)>]) -> (Vec<u8>, Vec<u8>) {
    let mut regions: Vec<(usize, usize)> = cs.iter().flatten().copied().collect();
    regions.sort_unstable();
    let mut plain = Vec::with_capacity(d.len());
    let mut last = 0;
    for &(a, s) in &regions {
        plain.extend_from_slice(&d[last..a]);
        last = a + s;
    }
    plain.extend_from_slice(&d[last..]);
    let mut recon = vec![32u8];
    put_var(&mut recon, cs.len() as u64);
    let mut prev = 0i64;
    for c in cs {
        put_var(&mut recon, c.len() as u64);
        for &(a, s) in c {
            plain.extend_from_slice(&d[a..a + s]);
            let delta = a as i64 - prev;
            put_var(&mut recon, ((delta << 1) ^ (delta >> 63)) as u64);
            put_var(&mut recon, s as u64);
            prev = (a + s) as i64;
        }
    }
    (plain, recon)
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let mut out = scatter(plain, recon)?;
    *out.first_mut()? = 0x89;
    Some(out)
}

/// Zero-allocation verification that `rebuild(plain, recon) == Some(orig.to_vec())`.
/// Runs in parallel for large files, avoiding a second multi-GB allocation and scatter copy.
pub fn verify(orig: &[u8], plain: &[u8], recon: &[u8]) -> bool {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    if orig.len() != plain.len() || orig.first() != Some(&0x89) {
        return false;
    }
    let Some(body) = recon.get(1..) else { return false };
    let mut r = Rd::new(body);
    let Ok(nc) = r.var() else { return false };
    let nc = nc as usize;
    let mut chunks = Vec::new();
    let mut prev = 0i64;
    let mut total = 0usize;
    for _ in 0..nc.min(1 << 20) {
        let Ok(n) = r.var() else { return false };
        let n = n as usize;
        for _ in 0..n.min(1 << 24) {
            let (Ok(z), Ok(s)) = (r.var(), r.var()) else { return false };
            let delta = (z >> 1) as i64 ^ -((z & 1) as i64);
            let Some(a) = prev.checked_add(delta) else { return false };
            let s = s as usize;
            if a < 0 {
                return false;
            }
            let Some(p2) = a.checked_add(s as i64) else { return false };
            let Some(t2) = total.checked_add(s) else { return false };
            chunks.push((a as usize, s));
            prev = p2;
            total = t2;
        }
    }
    let Some(skel) = plain.len().checked_sub(total) else { return false };
    // Build (orig_addr, size, plain_offset) for each chunk and validate bounds/non-overlap.
    let mut q = skel;
    let mut cmeta = Vec::with_capacity(chunks.len());
    let mut sorted = Vec::with_capacity(chunks.len());
    for (a, s) in chunks {
        if a.checked_add(s).is_none_or(|e| e > orig.len()) {
            return false;
        }
        cmeta.push((a, s, q));
        sorted.push((a, s));
        q += s;
    }
    sorted.sort_unstable();
    let mut gaps = Vec::with_capacity(sorted.len() + 1);
    let mut sp = 0usize;
    let mut last = 0usize;
    for (a, s) in sorted.into_iter().chain(std::iter::once((plain.len(), 0))) {
        if a < last {
            return false;
        }
        let gap = a - last;
        if gap > 0 {
            if sp.checked_add(gap).is_none_or(|e| e > skel) {
                return false;
            }
            gaps.push((last, gap, sp));
            sp += gap;
        }
        last = a + s;
    }
    if sp != skel {
        return false;
    }
    let eq_at = |oa: usize, pa: usize, len: usize| -> bool {
        if oa == 0 && len > 0 {
            // `rebuild` always restores byte 0 to 0x89 (already checked against `orig[0]`).
            orig[1..len] == plain[pa + 1..pa + len]
        } else {
            orig[oa..oa + len] == plain[pa..pa + len]
        }
    };
    let threads = crate::knobs::threads().max(1);
    if threads > 1 && orig.len() >= 16 << 20 && cmeta.len() >= 256 {
        let ok = AtomicBool::new(true);
        let target = (threads * 2).max(2);
        let check_slice = |items: &[(usize, usize, usize)]| {
            let csz = items.len().div_ceil(target);
            let nc = items.len().div_ceil(csz);
            crate::archive::par_map_work(nc, threads.min(nc), |ci| {
                let lo = ci * csz;
                let hi = (lo + csz).min(items.len());
                for &(a, s, p) in &items[lo..hi] {
                    if !ok.load(Relaxed) {
                        break;
                    }
                    if !eq_at(a, p, s) {
                        ok.store(false, Relaxed);
                        break;
                    }
                }
            });
        };
        check_slice(&cmeta);
        if ok.load(Relaxed) {
            check_slice(&gaps);
        }
        ok.load(Relaxed)
    } else {
        cmeta.iter().all(|&(a, s, p)| eq_at(a, p, s)) && gaps.iter().all(|&(a, s, p)| eq_at(a, p, s))
    }
}

/// The chunks back at their addresses, the skeleton around them.
fn scatter(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let mut r = Rd::new(recon.get(1..)?);
    let nc = r.var().ok()? as usize;
    let mut chunks = Vec::new();
    let mut prev = 0i64;
    for _ in 0..nc.min(1 << 20) {
        let n = r.var().ok()? as usize;
        for _ in 0..n.min(1 << 24) {
            let z = r.var().ok()?;
            let delta = (z >> 1) as i64 ^ -((z & 1) as i64);
            let a = prev.checked_add(delta)?;
            let s = r.var().ok()? as usize;
            if a < 0 {
                return None;
            }
            chunks.push((a as usize, s));
            prev = a.checked_add(s as i64)?;
        }
    }
    let total: usize = chunks.iter().map(|c| c.1).sum();
    let skel = plain.len().checked_sub(total)?;
    let mut out = vec![0u8; plain.len()];
    // chunks first (they follow the skeleton in plain), then the skeleton fills the gaps in order
    let mut q = skel;
    let mut sorted = Vec::with_capacity(chunks.len());
    for &(a, s) in &chunks {
        out.get_mut(a..a.checked_add(s)?)?.copy_from_slice(&plain[q..q + s]);
        q += s;
        sorted.push((a, s));
    }
    sorted.sort_unstable();
    let mut sp = 0;
    let mut last = 0;
    for (a, s) in sorted.into_iter().chain(std::iter::once((plain.len(), 0))) {
        if a < last {
            return None;
        }
        let gap = a - last;
        out[last..a].copy_from_slice(plain.get(sp..sp + gap)?);
        sp += gap;
        last = a + s;
    }
    (sp == skel).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gather_scatter() {
        let d: Vec<u8> = (0..200u32).map(|k| (k * 7 % 251) as u8).collect();
        // two datasets, chunks out of file order
        let cs = vec![vec![(120, 30), (10, 20)], vec![(60, 5)]];
        let (plain, recon) = gather(&d, &cs);
        assert_eq!(plain.len(), d.len());
        assert_eq!(&plain[145..175], &d[120..150]);
        assert_eq!(scatter(&plain, &recon).unwrap(), d);
        let mut h = d.clone();
        h[0] = 0x89;
        let (mut hp, hr) = gather(&h, &cs);
        hp[0] = 0;
        assert!(verify(&h, &hp, &hr));
        assert_eq!(rebuild(&hp, &hr).unwrap(), h);
        hp[145] ^= 1;
        assert!(!verify(&h, &hp, &hr));
        hp[145] ^= 1;
        h[0] = 0;
        assert!(!verify(&h, &hp, &hr));
    }

    /// The plain does not start with the signature (so it is not taken for an HDF5 file again), and the
    /// rebuild puts it back.
    #[test]
    fn the_plain_hides_the_signature() {
        let mut d = b"\x89HDF\r\n\x1a\n".to_vec();
        d.extend((0..200u32).map(|k| (k * 7 % 251) as u8));
        let (mut plain, recon) = gather(&d, &[vec![(120, 30), (10, 20)]]);
        plain[0] = 0;
        assert_ne!(&plain[..4], b"\x89HDF");
        assert_eq!(rebuild(&plain, &recon).unwrap(), d);
    }
}
