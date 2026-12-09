//! Git pack indexes, rebuilt from their pack (cross-file: archive recipe type 3).
//!
//! A `pack-<hash>.idx` (version 2) and `pack-<hash>.rev` hold nothing that is not in `pack-<hash>.pack`: the
//! SHA-1 of every object, the CRC-32 of its packed bytes, its offset, the pack's own checksum, and a checksum of the
//! index itself. The SHA-1s (20 random-looking bytes per object, the bulk of an index) cost the same as stored
//! data to any compressor; here they are recomputed the way `git index-pack` does: every object is inflated,
//! deltas are applied to their bases, and the object's header + content is hashed.
//!
//! An archive only keeps the derivation when the rebuilt file is byte-identical to the one on disk (other index
//! versions, SHA-256 repositories, thin packs simply stay ordinary files).

use flate2::{Decompress, FlushDecompress, Status};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::sync::Arc;

/// What a derived file is rebuilt as (recipe byte).
pub const IDX: u8 = 1;
pub const REV: u8 = 2;

struct Obj {
    off: u64,
    typ: u8,      // 1 commit 2 tree 3 blob 4 tag 6 ofs-delta 7 ref-delta
    size: usize,  // inflated size
    data: usize,  // start of the zlib stream
    end: usize,   // end of the packed entry
}

/// The per-object facts an index is made of, in pack order.
pub struct Pack {
    shas: Vec<[u8; 20]>,
    crcs: Vec<u32>,
    offs: Vec<u64>,
    trailer: [u8; 20],
}

fn inflate(p: &[u8], at: usize, size: usize) -> Option<(Vec<u8>, usize)> {
    // (deflate expands at most ~1032 times: a size beyond that is a damaged pack, and is not reserved)
    if size > p.len().saturating_sub(at).saturating_mul(1032).saturating_add(64) {
        return None;
    }
    let mut z = Decompress::new(true);
    let mut out = Vec::with_capacity(size + 1);
    match z.decompress_vec(p.get(at..)?, &mut out, FlushDecompress::Finish).ok()? {
        Status::StreamEnd if out.len() == size => Some((out, z.total_in() as usize)),
        _ => None,
    }
}

fn hash(typ: u8, d: &[u8]) -> [u8; 20] {
    let name: &[u8] = match typ {
        1 => b"commit",
        2 => b"tree",
        3 => b"blob",
        _ => b"tag",
    };
    let mut h = Sha1::new();
    h.update(name);
    h.update(format!(" {}\0", d.len()).as_bytes());
    h.update(d);
    h.finalize().into()
}

fn apply(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let mut p = 0;
    let mut var = || {
        let (mut v, mut s) = (0usize, 0);
        loop {
            let c = *delta.get(p)?;
            p += 1;
            v |= ((c & 0x7F) as usize) << s;
            s += 7;
            if c & 0x80 == 0 || s > 63 {
                return Some(v);
            }
        }
    };
    let (src, dst) = (var()?, var()?);
    if src != base.len() {
        return None;
    }
    // (grown as it is applied, stopping past `dst`: a damaged size is not reserved)
    let mut o = Vec::with_capacity(dst.min(16 << 20));
    while p < delta.len() {
        if o.len() > dst {
            return None;
        }
        let op = delta[p];
        p += 1;
        if op & 0x80 != 0 {
            let (mut off, mut len) = (0usize, 0usize);
            for k in 0..4 {
                if op & (1 << k) != 0 {
                    off |= (*delta.get(p)? as usize) << (8 * k);
                    p += 1;
                }
            }
            for k in 0..3 {
                if op & (16 << k) != 0 {
                    len |= (*delta.get(p)? as usize) << (8 * k);
                    p += 1;
                }
            }
            if len == 0 {
                len = 0x10000;
            }
            o.extend_from_slice(base.get(off..off.checked_add(len)?)?);
        } else if op != 0 {
            o.extend_from_slice(delta.get(p..p + op as usize)?);
            p += op as usize;
        } else {
            return None;
        }
    }
    (o.len() == dst).then_some(o)
}

/// Index a pack (`PACK` version 2 or 3, SHA-1). None when anything does not add up.
pub fn index_pack(p: &[u8]) -> Option<Pack> {
    if p.len() < 32 || &p[..4] != b"PACK" || !matches!(u32::from_be_bytes(p[4..8].try_into().ok()?), 2 | 3) {
        return None;
    }
    let n = u32::from_be_bytes(p[8..12].try_into().ok()?) as usize;
    let body = p.len() - 20;
    if n > body / 2 {
        return None;
    }
    // pass 1: walk the entries (inflating is the only way to find where one ends); whole objects are hashed now
    let mut objs = Vec::with_capacity(n);
    let mut shas = vec![[0u8; 20]; n];
    let mut ok = vec![false; n];
    let mut ofs_kids: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut ref_kids: HashMap<[u8; 20], Vec<usize>> = HashMap::new();
    let mut at = 12;
    for i in 0..n {
        let off = at as u64;
        let mut c = *p.get(at)?;
        at += 1;
        let typ = (c >> 4) & 7;
        let mut size = (c & 15) as usize;
        let mut s = 4;
        while c & 0x80 != 0 {
            c = *p.get(at)?;
            at += 1;
            if s > 56 {
                return None;
            }
            size |= ((c & 0x7F) as usize) << s;
            s += 7;
        }
        match typ {
            6 => {
                let mut c = *p.get(at)?;
                at += 1;
                let mut back = (c & 0x7F) as u64;
                while c & 0x80 != 0 {
                    c = *p.get(at)?;
                    at += 1;
                    back = ((back + 1) << 7) | (c & 0x7F) as u64;
                }
                ofs_kids.entry(off.checked_sub(back).filter(|&b| b >= 12)?).or_default().push(i);
            }
            7 => {
                let b: [u8; 20] = p.get(at..at + 20)?.try_into().ok()?;
                at += 20;
                ref_kids.entry(b).or_default().push(i);
            }
            1..=4 => {}
            _ => return None,
        }
        if size > 1 << 31 {
            return None;
        }
        let (d, used) = inflate(&p[..body], at, size)?;
        if typ <= 4 {
            shas[i] = hash(typ, &d);
            ok[i] = true;
        }
        objs.push(Obj { off, typ, size, data: at, end: at + used });
        at += used;
    }
    if at != body {
        return None;
    }
    // pass 2: deltas, depth first from every whole object that has any (a stack of shared bases: memory is the
    // chain, not the pack)
    let roots: Vec<usize> = (0..n).filter(|&i| objs[i].typ <= 4 && (ofs_kids.contains_key(&objs[i].off) || ref_kids.contains_key(&shas[i]))).collect();
    let jobs = crate::knobs::threads();
    let found: Vec<Option<Vec<(usize, [u8; 20])>>> = crate::archive::par_map(roots.len(), jobs, |r| {
        let i = roots[r];
        let (base, _) = inflate(&p[..body], objs[i].data, objs[i].size)?;
        let typ = objs[i].typ;
        let mut res = Vec::new();
        let kids = |off: u64, sha: &[u8; 20]| -> Vec<usize> {
            ofs_kids.get(&off).into_iter().flatten().chain(ref_kids.get(sha).into_iter().flatten()).copied().collect()
        };
        let root = Arc::new(base);
        let mut stack: Vec<(Arc<Vec<u8>>, usize)> = kids(objs[i].off, &shas[i]).into_iter().map(|k| (root.clone(), k)).collect();
        drop(root);
        while let Some((b, k)) = stack.pop() {
            let (delta, _) = inflate(&p[..body], objs[k].data, objs[k].size)?;
            let d = apply(&b, &delta)?;
            drop(b);
            let h = hash(typ, &d);
            res.push((k, h));
            let d = Arc::new(d);
            for c in kids(objs[k].off, &h) {
                stack.push((d.clone(), c));
            }
        }
        Some(res)
    });
    for f in found {
        for (k, h) in f? {
            if ok[k] {
                return None; // reached twice: a malformed pack
            }
            shas[k] = h;
            ok[k] = true;
        }
    }
    if !ok.iter().all(|&x| x) {
        return None; // a base outside the pack (thin pack) or a cycle
    }
    let crcs = objs.iter().map(|o| crate::container::crc32(&p[o.off as usize..o.end])).collect();
    Some(Pack { shas, crcs, offs: objs.iter().map(|o| o.off).collect(), trailer: p[body..].try_into().ok()? })
}

fn sha_sorted(pk: &Pack) -> Vec<usize> {
    let mut ord: Vec<usize> = (0..pk.shas.len()).collect();
    ord.sort_by(|&a, &b| pk.shas[a].cmp(&pk.shas[b]));
    ord
}

fn seal(mut o: Vec<u8>) -> Vec<u8> {
    let h: [u8; 20] = Sha1::digest(&o).into();
    o.extend_from_slice(&h);
    o
}

/// `pack-*.idx`, version 2.
pub fn idx(pk: &Pack) -> Vec<u8> {
    let ord = sha_sorted(pk);
    let n = ord.len();
    let mut o = Vec::with_capacity(8 + 1024 + 28 * n + 40);
    o.extend_from_slice(b"\xFFtOc\0\0\0\x02");
    let mut fan = [0u32; 256];
    for &i in &ord {
        fan[pk.shas[i][0] as usize] += 1;
    }
    let mut acc = 0;
    for f in fan {
        acc += f;
        o.extend_from_slice(&acc.to_be_bytes());
    }
    for &i in &ord {
        o.extend_from_slice(&pk.shas[i]);
    }
    for &i in &ord {
        o.extend_from_slice(&pk.crcs[i].to_be_bytes());
    }
    let mut large = Vec::new();
    for &i in &ord {
        let off = pk.offs[i];
        if off > 0x7FFF_FFFF {
            o.extend_from_slice(&(0x8000_0000u32 | large.len() as u32).to_be_bytes());
            large.push(off);
        } else {
            o.extend_from_slice(&(off as u32).to_be_bytes());
        }
    }
    for off in large {
        o.extend_from_slice(&off.to_be_bytes());
    }
    o.extend_from_slice(&pk.trailer);
    seal(o)
}

/// `pack-*.rev`: the index positions of the objects in pack order.
pub fn rev(pk: &Pack) -> Vec<u8> {
    let ord = sha_sorted(pk);
    let mut pos = vec![0u32; ord.len()];
    for (k, &i) in ord.iter().enumerate() {
        pos[i] = k as u32;
    }
    let mut o = b"RIDX\0\0\0\x01\0\0\0\x01".to_vec();
    // objects already are in pack (offset) order
    for p in pos {
        o.extend_from_slice(&p.to_be_bytes());
    }
    o.extend_from_slice(&pk.trailer);
    seal(o)
}

pub fn build(kind: u8, pk: &Pack) -> Option<Vec<u8>> {
    match kind {
        IDX => Some(idx(pk)),
        REV => Some(rev(pk)),
        _ => None,
    }
}

/// The derived kind for a file name, and the name of the pack it comes from.
pub fn source_of(path: &str) -> Option<(u8, String)> {
    let (stem, kind) = if let Some(s) = path.strip_suffix(".idx") {
        (s, IDX)
    } else if let Some(s) = path.strip_suffix(".rev") {
        (s, REV)
    } else {
        return None;
    };
    Some((kind, format!("{stem}.pack")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};

    /// Damaged sizes in a pack being archived are refused, not reserved (that would end sloot mid-archive).
    #[test]
    fn damaged_sizes_in_a_pack_are_refused() {
        let t = std::time::Instant::now();
        assert!(inflate(&[0x78, 0x9c, 3, 0], 0, 1 << 50).is_none());
        // a delta: base size 1, result size 2^50, one copy of the base byte
        let mut d = vec![1u8];
        let mut v = 1u64 << 50;
        while v >= 0x80 {
            d.push((v as u8) | 0x80);
            v >>= 7;
        }
        d.push(v as u8);
        d.extend_from_slice(&[0x91, 0, 1]);
        assert!(apply(b"x", &d).is_none());
        assert!(t.elapsed().as_secs() < 5);
    }
    use std::io::Write;

    fn z(d: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(d).unwrap();
        e.finish().unwrap()
    }

    fn head(typ: u8, size: usize) -> Vec<u8> {
        let mut o = vec![(typ << 4) | (size & 15) as u8];
        let mut s = size >> 4;
        while s > 0 {
            *o.last_mut().unwrap() |= 0x80;
            o.push((s & 0x7F) as u8);
            s >>= 7;
        }
        o
    }

    #[test]
    fn pack_with_deltas() {
        let base = b"hello world, this is the base blob of a delta chain".to_vec();
        // delta 1: copy the first 11 bytes, insert "!!"; delta 2 (on delta 1, by reference): copy all, insert "?"
        let d1 = [&[base.len() as u8, 13, 0x90, 11][..], &[2], b"!!"].concat();
        let t1 = apply(&base, &d1).unwrap();
        assert_eq!(t1, b"hello world!!");
        let d2 = [&[13u8, 14, 0x90, 13][..], &[1], b"?"].concat();
        let mut p = b"PACK\0\0\0\x02\0\0\0\x03".to_vec();
        let o0 = p.len();
        p.extend(head(3, base.len()));
        p.extend(z(&base));
        let o1 = p.len();
        p.extend(head(6, d1.len()));
        p.push((o1 - o0) as u8);
        p.extend(z(&d1));
        p.extend(head(7, d2.len()));
        p.extend_from_slice(&hash(3, &t1));
        p.extend(z(&d2));
        let t: [u8; 20] = Sha1::digest(&p).into();
        p.extend_from_slice(&t);
        let pk = index_pack(&p).unwrap();
        assert_eq!(pk.shas[2], hash(3, b"hello world!!?"));
        let i = idx(&pk);
        assert_eq!(i.len(), 8 + 1024 + 3 * 28 + 40);
        assert_eq!(rev(&pk).len(), 12 + 12 + 40);
        assert_eq!(source_of("a/pack-1.idx"), Some((IDX, "a/pack-1.pack".to_string())));
    }
}
