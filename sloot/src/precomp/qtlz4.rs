//! LZ4 data behind a Qt `QDataStream` header (precomp kind 33): Substance Painter textures and texture caches.
//!
//! A blob starts with a `QVariantMap` (count, then key `QString` (UTF-16 BE) + `QVariant` pairs) that names
//! `compression` = `lz4`, the raw size (`dataSizeRaw` or `bufferSize`) and, for resources, the packed size
//! (`dataSizeLZ4`); texture-cache blobs instead put a big-endian u32 packed size before the block. The block is
//! decoded and kept when the exact LZ4 port (`lz4.rs`) packs it back to the same bytes.
//!
//! Recon: `[33, table variant]`.

/// QVariantMap at `w[0]`: (raw size, packed size if given, end of the map).
fn header(w: &[u8]) -> Option<(usize, Option<usize>, usize)> {
    let be = |p: usize| w.get(p..p + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize);
    let n = be(0)?;
    if !(2..=40).contains(&n) {
        return None;
    }
    let mut p = 4;
    let (mut lz4, mut raw, mut packed) = (false, None, None);
    for _ in 0..n {
        let kl = be(p)?;
        if kl == 0 || kl > 64 || kl % 2 != 0 {
            return None;
        }
        let key: Vec<u16> = w.get(p + 4..p + 4 + kl)?.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        let key = String::from_utf16(&key).ok()?;
        p += 4 + kl;
        let t = be(p)?;
        p += 5; // type + null flag
        let num = match t {
            1 => {
                p += 1;
                None
            }
            2 | 3 => {
                let v = be(p)?;
                p += 4;
                Some(v)
            }
            4 | 5 | 6 => {
                let v = w.get(p..p + 8).map(|b| u64::from_be_bytes(b.try_into().unwrap()))?;
                p += 8;
                usize::try_from(v).ok()
            }
            10 => {
                let l = be(p)?;
                p += 4;
                if l != 0xFFFF_FFFF {
                    if l > 4096 {
                        return None;
                    }
                    if key == "compression" && w.get(p..p + l)? == b"\0l\0z\x004" {
                        lz4 = true;
                    }
                    p += l;
                }
                None
            }
            12 => {
                let l = be(p)?;
                p += 4 + if l == 0xFFFF_FFFF { 0 } else { l };
                None
            }
            _ => return None,
        };
        match key.as_str() {
            "dataSizeRaw" | "bufferSize" => raw = num,
            "dataSizeLZ4" => packed = num,
            _ => {}
        }
    }
    if !lz4 {
        return None;
    }
    Some((raw?, packed, p))
}

/// A Qt LZ4 blob at `w[0]`: (offset of the block, its length, plain, recon).
pub fn analyse(w: &[u8]) -> Option<(usize, usize, Vec<u8>, Vec<u8>)> {
    let (raw, packed, mut p) = header(w)?;
    if raw == 0 || raw > 1 << 30 {
        return None;
    }
    let len = match packed {
        Some(l) => l,
        None => {
            let l = u32::from_be_bytes(w.get(p..p + 4)?.try_into().ok()?) as usize;
            p += 4;
            l
        }
    };
    let block = w.get(p..p.checked_add(len)?)?;
    let plain = crate::precomp::lz4::decompress(block, raw)?;
    for small in [false, true] {
        if crate::precomp::lz4::compress(&plain, small) == block {
            return Some((p, len, plain, vec![33, small as u8]));
        }
    }
    None
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    match recon {
        [33, s] if *s <= 1 => Some(crate::precomp::lz4::compress(plain, *s == 1)),
        _ => None,
    }
}
