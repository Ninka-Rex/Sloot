//! Recovery record: Reed-Solomon parity at the end of an archive, so damaged bytes can be rebuilt.
//!
//! The protected bytes (the whole file before the record, settings prefix included) are cut into N data shards
//! of S bytes (the last one zero-padded); M parity shards are computed over them with a Reed-Solomon code over
//! GF(2^16) (`reed-solomon-simd`). Any M damaged shards, data or parity, can be rebuilt. Every shard has a CRC-32,
//! which is how damaged ones are found (erasures, so the full M can be used, unlike error correction blind to
//! where the damage is). The header and the CRC table are stored twice.
//!
//! ```text
//! H | crc[N+M] | parity[M*S] | H | crc[N+M] | body_len:u64le "SLRE"
//! H = "SLRR" ver:1 pct_x10:u16 S:u32 N:u32 M:u32 protected_len:u64 crc32(crc table):u32 crc32(H before this):u32
//! ```
//! The record goes last, so updating the archive means: cut the record off, append, write a new record.
//! Bytes inserted or deleted before the record (a bad copy, a transfer that changed line ends) move it: a record that
//! ends exactly at the end of the file is taken where it is, and each data shard is looked for by its CRC near where
//! it should be (`realign`); only the shards an insertion or deletion falls into are then rebuilt from parity.
//! Before, one inserted byte made the whole record unusable ("no recovery record found").

use crate::container::crc32;

const MAGIC: &[u8; 4] = b"SLRR";
const TAIL: &[u8; 4] = b"SLRE";
const HLEN: usize = 35;

#[derive(Clone, Debug)]
pub struct Info {
    pub pct_x10: u32,
    pub shard: usize,
    pub n: usize,
    pub m: usize,
    pub plen: usize,
    pub crcs: Vec<u32>,
    /// Where the record starts in the file: `plen`, unless bytes were inserted or deleted before it.
    pub at: usize,
}

impl Info {
    /// Bytes of the whole record.
    pub fn len(&self) -> usize {
        2 * (HLEN + 4 * (self.n + self.m)) + self.m * self.shard + 12
    }
    fn parity_at(&self) -> usize {
        self.at + HLEN + 4 * (self.n + self.m)
    }
    /// From the first header copy to the second.
    fn copy_gap(&self) -> usize {
        HLEN + 4 * (self.n + self.m) + self.m * self.shard
    }
}

/// How far past 0 and the total shift `realign` looks for a shard.
const SEARCH: i64 = 4096;

/// Largest shift (bytes inserted or deleted before the record, in all) that `find` accepts.
const MAX_SHIFT: usize = 1 << 20;

fn header(i: &Info) -> Vec<u8> {
    let mut h = Vec::with_capacity(HLEN);
    h.extend_from_slice(MAGIC);
    h.push(1);
    h.extend_from_slice(&(i.pct_x10 as u16).to_le_bytes());
    h.extend_from_slice(&(i.shard as u32).to_le_bytes());
    h.extend_from_slice(&(i.n as u32).to_le_bytes());
    h.extend_from_slice(&(i.m as u32).to_le_bytes());
    h.extend_from_slice(&(i.plen as u64).to_le_bytes());
    let t: Vec<u8> = i.crcs.iter().flat_map(|c| c.to_le_bytes()).collect();
    h.extend_from_slice(&crc32(&t).to_le_bytes());
    let c = crc32(&h);
    h.extend_from_slice(&c.to_le_bytes());
    h
}

/// A header + table at `p`, if intact.
fn parse_at(f: &[u8], p: usize) -> Option<Info> {
    let h = f.get(p..p + HLEN)?;
    if &h[..4] != MAGIC || h[4] != 1 || crc32(&h[..HLEN - 4]) != u32::from_le_bytes(h[HLEN - 4..].try_into().ok()?) {
        return None;
    }
    let u32_at = |o: usize| u32::from_le_bytes(h[o..o + 4].try_into().unwrap()) as usize;
    let pct_x10 = u16::from_le_bytes([h[5], h[6]]) as u32;
    let (shard, n, m) = (u32_at(7), u32_at(11), u32_at(15));
    let plen = u64::from_le_bytes(h[19..27].try_into().unwrap()) as usize;
    if shard == 0 || n == 0 || m == 0 || n + m > 65536 || plen > f.len() {
        return None;
    }
    // the sizes follow from the protected length (`geometry`, unchanged since the format began): a crafted header
    // with a matching checksum cannot ask for shards of gigabytes
    if (shard, n, m) != geometry(plen, pct_x10) {
        return None;
    }
    let t = f.get(p + HLEN..p + HLEN + 4 * (n + m))?;
    if crc32(t) != u32_at(27) as u32 {
        return None;
    }
    let crcs = t.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    Some(Info { pct_x10, shard, n, m, plen, crcs, at: p })
}

fn geometry(plen: usize, pct_x10: u32) -> (usize, usize, usize) {
    let shard = plen.div_ceil(16384).max(512).div_ceil(64) * 64;
    let n = plen.div_ceil(shard).max(1);
    let m = (n * pct_x10 as usize).div_ceil(1000).clamp(1, n.min(65536 - n).max(1));
    (shard, n, m)
}

fn data_shard(f: &[u8], k: usize, s: usize, plen: usize) -> Vec<u8> {
    let a = (k * s).min(plen);
    let b = ((k + 1) * s).min(plen);
    let mut v = f[a..b].to_vec();
    v.resize(s, 0);
    v
}

/// The record for `f` (all of it is protected), with `pct_x10` tenths of a percent of parity.
pub fn build(f: &[u8], pct_x10: u32) -> Vec<u8> {
    let plen = f.len();
    let (shard, n, m) = geometry(plen, pct_x10);
    let shards: Vec<Vec<u8>> = (0..n).map(|k| data_shard(f, k, shard, plen)).collect();
    let parity = reed_solomon_simd::encode(n, m, &shards).expect("recovery record encoding");
    let crcs: Vec<u32> = shards.iter().chain(parity.iter()).map(|s| crc32(s)).collect();
    let info = Info { pct_x10, shard, n, m, plen, crcs, at: plen };
    let h = header(&info);
    let t: Vec<u8> = info.crcs.iter().flat_map(|c| c.to_le_bytes()).collect();
    let mut o = Vec::with_capacity(info.len());
    o.extend_from_slice(&h);
    o.extend_from_slice(&t);
    for p in &parity {
        o.extend_from_slice(p);
    }
    o.extend_from_slice(&h);
    o.extend_from_slice(&t);
    let body = o.len() as u64;
    o.extend_from_slice(&body.to_le_bytes());
    o.extend_from_slice(TAIL);
    debug_assert_eq!(o.len(), info.len());
    o
}

/// The record at the end of `f`: from the tail, else by searching for an intact header copy.
pub fn find(f: &[u8]) -> Option<Info> {
    if f.len() >= 12 && &f[f.len() - 4..] == TAIL {
        let body = u64::from_le_bytes(f[f.len() - 12..f.len() - 4].try_into().unwrap()) as usize;
        if let Some(st) = (f.len() - 12).checked_sub(body) {
            if let Some(i) = parse_at(f, st) {
                // (shifted: the record is whole and ends the file, so it is this archive's own)
                if i.plen == st || i.plen.abs_diff(st) <= MAX_SHIFT {
                    return Some(i);
                }
            }
        }
    }
    // tail damaged: either header copy will do (search the last 1/8 of the file + 64 KB)
    let lo = f.len().saturating_sub(f.len() / 8 + (64 << 10));
    let mut end = f.len();
    while let Some(p) = f[lo..end].windows(4).rposition(|w| w == MAGIC) {
        let p = lo + p;
        if let Some(i) = parse_at(f, p) {
            // only where this record's own two header copies sit: a .sloot file with a recovery record, stored as it is
            // inside this archive, was taken for the archive's own record and nothing could be opened
            if p == i.plen || p == i.plen + i.copy_gap() {
                return Some(Info { at: i.plen, ..i });
            }
            // shifted by inserted or deleted bytes: only a record that ends exactly at the end of the file (a stored
            // archive's record has this archive's own bytes after it)
            let at = if p + i.len() == f.len() { Some(p) } else { (p + HLEN + 4 * (i.n + i.m) + 12 == f.len()).then(|| p.checked_sub(i.copy_gap())).flatten() };
            if let Some(at) = at.filter(|a| a.abs_diff(i.plen) <= MAX_SHIFT) {
                return Some(Info { at, ..i });
            }
        }
        end = p + 3;
        if end < lo + 4 {
            break;
        }
    }
    None
}

pub struct Report {
    pub bad_data: usize,
    pub bad_parity: usize,
    /// The record's own header copies, CRC table or tail were damaged (they are rewritten with the record).
    pub bad_frame: bool,
    /// Bytes inserted (+) or deleted (-) before the record, in all.
    pub shift: i64,
}

/// Are the record's header copies, CRC tables and tail as they should be, and nothing after it?
fn frame_intact(f: &[u8], i: &Info) -> bool {
    let mut hf = header(i);
    hf.extend(i.crcs.iter().flat_map(|c| c.to_le_bytes()));
    let second = i.at + i.copy_gap();
    let mut tail = ((i.len() - 12) as u64).to_le_bytes().to_vec();
    tail.extend_from_slice(TAIL);
    f.len() == i.at + i.len()
        && f.get(i.at..i.at + hf.len()) == Some(&hf[..])
        && f.get(second..second + hf.len()) == Some(&hf[..])
        && f.get(f.len() - 12..) == Some(&tail[..])
}

/// The protected bytes when the record sits at `i.at` != `i.plen` (bytes were inserted or deleted before it): each
/// data shard is taken from where its CRC matches, near where it should be (the shift found so far first, then
/// every shift from 4 KB below the smaller of 0 and the total to 4 KB above the larger: between an insertion and a
/// later deletion the shift can be past both). Shards found nowhere stay zero, and are rebuilt from parity.
fn realign(f: &[u8], i: &Info) -> Vec<u8> {
    let (s, plen) = (i.shard, i.plen);
    let total = i.at as i64 - plen as i64;
    let mut out = vec![0u8; plen];
    let mut cur = 0i64;
    let mut cand: Vec<i64> = (total.min(0) - SEARCH..=total.max(0) + SEARCH).collect();
    // (a bound on the searching: about 16 times the archive in CRC work, a few seconds a GB)
    let mut budget = (plen as u64).saturating_mul(16).max(1 << 30);
    let mut pad = vec![0u8; s];
    for k in 0..i.n {
        let a = k * s;
        let len = s.min(plen - a);
        let mut matches = |d: i64| -> bool {
            let st = a as i64 + d;
            if st < 0 || st as usize + len > i.at {
                return false;
            }
            let b = &f[st as usize..st as usize + len];
            if len == s {
                crc32(b) == i.crcs[k]
            } else {
                pad[..len].copy_from_slice(b);
                pad[len..].fill(0);
                crc32(&pad) == i.crcs[k]
            }
        };
        let mut found = [cur, total, 0].into_iter().find(|&d| matches(d));
        if found.is_none() && budget > 0 {
            cand.sort_by_key(|&d| (d - cur).abs());
            budget = budget.saturating_sub((cand.len() * s) as u64);
            found = cand.iter().copied().find(|&d| matches(d));
        }
        if let Some(d) = found {
            cur = d;
            let st = (a as i64 + d) as usize;
            out[a..a + len].copy_from_slice(&f[st..st + len]);
        }
    }
    out
}

/// Damaged shards (data, parity) per the CRC table.
pub fn check(f: &[u8], i: &Info) -> (Vec<usize>, Vec<usize>) {
    let bad_d: Vec<usize> = (0..i.n).filter(|&k| crc32(&data_shard(f, k, i.shard, i.plen)) != i.crcs[k]).collect();
    let pa = i.parity_at();
    let bad_p: Vec<usize> = (0..i.m)
        .filter(|&k| match f.get(pa + k * i.shard..pa + (k + 1) * i.shard) {
            Some(s) => crc32(s) != i.crcs[i.n + k],
            None => true,
        })
        .collect();
    (bad_d, bad_p)
}

/// Rebuild the protected bytes of `f` in place. Returns what was damaged; an error if it is too much. When bytes were
/// inserted or deleted before the record, `f` is laid out again first (the protected bytes, then the record), and
/// `i.at` follows.
pub fn repair(f: &mut Vec<u8>, i: &mut Info) -> Result<Report, String> {
    let shift = i.at as i64 - i.plen as i64;
    if shift != 0 {
        let mut g = realign(f, i);
        g.extend_from_slice(&f[i.at..(i.at + i.len()).min(f.len())]);
        *f = g;
        i.at = i.plen;
    }
    let (mut bad_d, bad_p) = check(f, i);
    // too much damage where everything sits in place: bytes may have been inserted and as many deleted
    if shift == 0 && bad_d.len() > i.m - bad_p.len() {
        let mut g = realign(f, i);
        g.extend_from_slice(&f[i.plen..]);
        let (d2, _) = check(&g, i);
        if d2.len() < bad_d.len() {
            *f = g;
            bad_d = d2;
        }
    }
    let rep = Report { bad_data: bad_d.len(), bad_parity: bad_p.len(), bad_frame: !frame_intact(f, i), shift };
    if bad_d.is_empty() {
        return Ok(rep);
    }
    if bad_d.len() > i.m - bad_p.len() {
        return Err(format!("{} damaged data shards, only {} intact parity shards: too much damage to repair", bad_d.len(), i.m - bad_p.len()));
    }
    let pa = i.parity_at();
    let originals: Vec<(usize, Vec<u8>)> = (0..i.n).filter(|k| !bad_d.contains(k)).map(|k| (k, data_shard(f, k, i.shard, i.plen))).collect();
    let parity: Vec<(usize, &[u8])> = (0..i.m).filter(|k| !bad_p.contains(k)).map(|k| (k, &f[pa + k * i.shard..pa + (k + 1) * i.shard])).collect();
    let restored = reed_solomon_simd::decode(i.n, i.m, originals.iter().map(|(k, v)| (*k, v.as_slice())), parity.iter().copied()).map_err(|e| format!("repair failed: {e}"))?;
    for (&k, v) in restored.iter() {
        if crc32(v) != i.crcs[k] {
            return Err("repair failed: rebuilt shard does not match its checksum".into());
        }
        let a = k * i.shard;
        let b = ((k + 1) * i.shard).min(i.plen);
        f[a..b].copy_from_slice(&v[..b - a]);
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header whose sizes do not follow from the protected length is not taken, even with matching checksums.
    #[test]
    fn crafted_sizes_are_refused() {
        let data = vec![7u8; 100];
        let mut f = data.clone();
        f.extend_from_slice(&build(&data, 50));
        assert!(find(&f).is_some());
        let i = Info { pct_x10: 50, shard: 0xFFFF_FFC0, n: 1, m: 1, plen: 100, crcs: vec![0, 0], at: 100 };
        let mut g = data.clone();
        g.extend_from_slice(&header(&i));
        g.extend_from_slice(&[0u8; 8]);
        g.extend_from_slice(&[0u8; 64]);
        assert!(parse_at(&g, 100).is_none());
        assert!(find(&g).is_none());
    }

    #[test]
    fn damage_and_repair() {
        let mut f: Vec<u8> = (0..300_000u32).map(|x| (x.wrapping_mul(2654435761) >> 13) as u8).collect();
        let orig = f.clone();
        let rec = build(&f, 50);
        f.extend_from_slice(&rec);
        let mut i = find(&f).unwrap();
        assert_eq!(i.plen, orig.len());
        // a burst in the data and one in the parity
        for b in &mut f[1000..3000] {
            *b ^= 0x55;
        }
        let pa = i.parity_at();
        f[pa + 10] ^= 1;
        let r = repair(&mut f, &mut i).unwrap();
        assert!(r.bad_data >= 1 && r.bad_parity == 1);
        assert_eq!(&f[..orig.len()], &orig[..]);
        // tail gone: the header copy is found by search
        let n = f.len();
        f[n - 5] ^= 0xFF;
        assert!(find(&f).is_some());
        // ... also with the first header copy gone
        f[orig.len()] ^= 0xFF;
        assert_eq!(find(&f).unwrap().plen, orig.len());
    }

    /// Bytes inserted or deleted before the record (and the start cut off) are repaired; damage to the record's own
    /// frame is reported.
    #[test]
    fn shifted_bytes_are_repaired() {
        let orig: Vec<u8> = (0..400_000u32).map(|x| (x.wrapping_mul(2654435761) >> 11) as u8).collect();
        let mut whole = orig.clone();
        whole.extend_from_slice(&build(&orig, 50));
        let n = orig.len();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("insert 1", [&whole[..n / 3], &[9u8][..], &whole[n / 3..]].concat()),
            ("delete 1", [&whole[..n / 3], &whole[n / 3 + 1..]].concat()),
            ("insert 3 and delete 1", [&whole[..n / 5], &[1u8, 2, 3][..], &whole[n / 5..n / 2], &whole[n / 2 + 1..]].concat()),
            ("start cut", whole[10..].to_vec()),
            ("insert 2000", [&whole[..n / 2], &vec![0u8; 2000][..], &whole[n / 2..]].concat()),
            ("insert 100, delete 3000 later", [&whole[..n / 5], &[5u8; 100][..], &whole[n / 5..n / 2], &whole[n / 2 + 3000..]].concat()),
        ];
        for (what, mut f) in cases {
            let mut i = find(&f).unwrap_or_else(|| panic!("{what}: record not found"));
            let r = repair(&mut f, &mut i).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(r.shift != 0 && r.bad_data >= 1, "{what}");
            assert_eq!(&f[..n], &orig[..], "{what}");
            assert_eq!(f.len(), whole.len(), "{what}");
        }
        // as many bytes inserted as deleted: nothing moved at the record, the shards in between are found anyway
        {
            let mut f = [&whole[..n / 5], &[1u8, 2][..], &whole[n / 5..n / 2], &whole[n / 2 + 2..]].concat();
            let mut i = find(&f).unwrap();
            let r = repair(&mut f, &mut i).unwrap();
            assert!(r.shift == 0 && r.bad_data >= 1);
            assert_eq!(&f[..n], &orig[..], "net zero");
            assert_eq!(f.len(), whole.len(), "net zero");
        }
        // the second header copy damaged: the data is fine, the frame is not
        let mut f = whole.clone();
        let l = f.len();
        f[l - 20] ^= 1;
        let mut i = find(&f).unwrap();
        let r = repair(&mut f, &mut i).unwrap();
        assert!(r.bad_data == 0 && r.bad_parity == 0 && r.bad_frame);
        let mut f = whole.clone();
        let mut i = find(&f).unwrap();
        assert!(!repair(&mut f, &mut i).unwrap().bad_frame);
    }

    #[test]
    fn a_stored_inner_record_is_not_ours() {
        let mut inner = vec![7u8; 50_000];
        let rec = build(&inner, 30);
        inner.extend_from_slice(&rec);
        // an archive without a record of its own that holds `inner` as it is
        let mut outer = vec![1u8; 100];
        outer.extend_from_slice(&inner);
        outer.extend_from_slice(&[2u8; 200]);
        assert!(find(&outer).is_none());
    }
}
