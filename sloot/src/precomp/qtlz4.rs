//! LZ4 data behind a Qt `QDataStream` header (precomp kind 33): Substance Painter textures and texture caches.
//!
//! A blob starts with a `QVariantMap` (count, then key `QString` (UTF-16 BE) + `QVariant` pairs) that names
//! `compression` = `lz4`, the raw size (`dataSizeRaw` or `bufferSize`) and, for resources, the packed size
//! (`dataSizeLZ4`); texture-cache blobs instead put a big-endian u32 packed size before the block. The block is
//! decoded and kept when the exact LZ4 port (`lz4.rs`) packs it back to the same bytes.
//!
//! The map also gives the texture's width, height and pixel format (a name such as `RGBA16` in resources, a number
//! in older ones, an OpenGL internal format in texture caches). 8-bit pixels go to the image coders (the segment's
//! raster hint); 16-bit integer pixels become prediction residuals in byte planes (`px16`, exp 350: they were coded
//! as plain bytes, 4 GB of a 15 GB folder of projects).
//!
//! Recon: `[33, encoder variant]`, or `[33, encoder variant, 1, channels, width:var]` for residual planes.

/// What the map says about a blob: raw size, packed size if given, end of the map, and the texture's geometry.
struct Header {
    raw: usize,
    packed: Option<usize>,
    end: usize,
    width: usize,
    height: usize,
    /// the pixel format: a name, or a number (in `num`)
    name: String,
    num: Option<usize>,
}

/// How a texture's pixels are laid out: (bytes per sample, samples per pixel), for the formats the coders take
/// (integer samples; the float formats stay bytes).
fn layout(h: &Header) -> Option<(usize, usize)> {
    let l = match (h.name.as_str(), h.num) {
        ("RGBA16", _) | ("", Some(5)) => (2, 4),
        ("LUM16", _) | ("", Some(4)) => (2, 1),
        // BGRA8, older resources' format 3, and the GL formats SRGB8_ALPHA8 / RGBA8 of texture caches
        ("BGRA8" | "RGBA8", _) | ("", Some(3 | 0x8C43 | 0x8058)) => (1, 4),
        // RG8 (texture caches)
        ("", Some(0x822B)) => (1, 2),
        ("LUM8", _) | ("", Some(1)) => (1, 1),
        _ => return None,
    };
    (h.width > 0 && h.height > 0 && h.width.checked_mul(h.height)?.checked_mul(l.0 * l.1)? == h.raw).then_some(l)
}

/// QVariantMap at `w[0]`, if it names LZ4.
fn header(w: &[u8]) -> Option<Header> {
    let be = |p: usize| w.get(p..p + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize);
    let n = be(0)?;
    if !(2..=40).contains(&n) {
        return None;
    }
    let mut p = 4;
    let (mut lz4, mut raw, mut packed) = (false, None, None);
    let (mut width, mut height, mut name, mut fnum) = (0, 0, String::new(), None);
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
                    if key == "format" && l <= 32 {
                        let u: Vec<u16> = w.get(p..p + l)?.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                        name = String::from_utf16(&u).unwrap_or_default();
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
            "width" => width = num.unwrap_or(0),
            "height" => height = num.unwrap_or(0),
            "format" | "internalFormat" if num.is_some() => fnum = num,
            _ => {}
        }
    }
    if !lz4 {
        return None;
    }
    Some(Header { raw: raw?, packed, end: p, width, height, name, num: fnum })
}

/// A Qt LZ4 blob at `w[0]`: (offset of the block, its length, plain, recon, raster hint).
pub fn analyse(w: &[u8]) -> Option<(usize, usize, Vec<u8>, Vec<u8>, Option<(u32, u8)>)> {
    let h = header(w)?;
    let (raw, mut p) = (h.raw, h.end);
    if raw == 0 || raw > 1 << 30 {
        return None;
    }
    let len = match h.packed {
        Some(l) => l,
        None => {
            let l = u32::from_be_bytes(w.get(p..p + 4)?.try_into().ok()?) as usize;
            p += 4;
            l
        }
    };
    let block = w.get(p..p.checked_add(len)?)?;
    let plain = crate::precomp::lz4::decompress(block, raw)?;
    let v = (0..crate::precomp::lz4::VARIANTS).find(|&v| crate::precomp::lz4::compress(&plain, v) == block)?;
    let mut recon = vec![33, v];
    match layout(&h) {
        Some((1, ch)) => return Some((p, len, plain, recon, Some(((h.width * ch) as u32, ch as u8)))),
        Some((2, ch)) => {
            // (checked: the planes must give these pixels back)
            if let Some(planes) = crate::precomp::px16::forward(&plain, h.width, ch).filter(|q| crate::precomp::px16::inverse(q, h.width, ch).as_deref() == Some(&plain[..])) {
                recon.extend_from_slice(&[1, ch as u8]);
                crate::container::put_var(&mut recon, h.width as u64);
                return Some((p, len, planes, recon, None));
            }
        }
        _ => {}
    }
    Some((p, len, plain, recon, None))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    match recon {
        [33, v] if *v < crate::precomp::lz4::VARIANTS => Some(crate::precomp::lz4::compress(plain, *v)),
        [33, v, 1, ch, rest @ ..] if *v < crate::precomp::lz4::VARIANTS => {
            let width = crate::container::Rd::new(rest).var().ok()? as usize;
            let px = crate::precomp::px16::inverse(plain, width, *ch as usize)?;
            Some(crate::precomp::lz4::compress(&px, *v))
        }
        _ => None,
    }
}
