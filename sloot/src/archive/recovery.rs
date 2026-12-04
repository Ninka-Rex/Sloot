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
//! Damage that shifts bytes (inserted / deleted bytes) is not handled, only bytes that changed.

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
}

impl Info {
    /// Bytes of the whole record.
    pub fn len(&self) -> usize {
        2 * (HLEN + 4 * (self.n + self.m)) + self.m * self.shard + 12
    }
    fn parity_at(&self) -> usize {
        self.plen + HLEN + 4 * (self.n + self.m)
    }
}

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
    let t = f.get(p + HLEN..p + HLEN + 4 * (n + m))?;
    if crc32(t) != u32_at(27) as u32 {
        return None;
    }
    let crcs = t.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    Some(Info { pct_x10, shard, n, m, plen, crcs })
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
    let info = Info { pct_x10, shard, n, m, plen, crcs };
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
                if i.plen == st {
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
            if p == i.plen || p == i.plen + HLEN + 4 * (i.n + i.m) + i.m * i.shard {
                return Some(i);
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

/// Rebuild the protected bytes of `f` in place. Returns what was damaged; an error if it is too much.
pub fn repair(f: &mut [u8], i: &Info) -> Result<Report, String> {
    let (bad_d, bad_p) = check(f, i);
    let rep = Report { bad_data: bad_d.len(), bad_parity: bad_p.len() };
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
    #[test]
    fn damage_and_repair() {
        let mut f: Vec<u8> = (0..300_000u32).map(|x| (x.wrapping_mul(2654435761) >> 13) as u8).collect();
        let orig = f.clone();
        let rec = build(&f, 50);
        f.extend_from_slice(&rec);
        let i = find(&f).unwrap();
        assert_eq!(i.plen, orig.len());
        // a burst in the data and one in the parity
        for b in &mut f[1000..3000] {
            *b ^= 0x55;
        }
        let pa = i.parity_at();
        f[pa + 10] ^= 1;
        let r = repair(&mut f, &i).unwrap();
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
