//! PNG IDAT runs, BMP pixel arrays and PDF raster images: (un)filtering and image geometry hints.

use super::*;

pub(crate) fn paeth(a: i32, b: i32, c: i32) -> i32 {
    let p = a + b - c;
    let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

#[allow(dead_code)]
#[inline(always)]
pub(crate) fn png_pred(f: u8, a: i32, b: i32, c: i32) -> i32 {
    match f {
        0 => 0,
        1 => a,
        2 => b,
        3 => (a + b) / 2,
        _ => paeth(a, b, c),
    }
}

/// PNG scanlines (filter byte + rowbytes each) -> (raw pixels, filter bytes).
pub(crate) fn png_unfilter(d: &[u8], rb: usize, bpp: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    if d.len() % (rb + 1) != 0 {
        return None;
    }
    let h = d.len() / (rb + 1);
    let mut px = vec![0u8; h * rb];
    let mut fl = Vec::with_capacity(h);
    let split = bpp.min(rb);
    for y in 0..h {
        let src = &d[y * (rb + 1) + 1..y * (rb + 1) + 1 + rb];
        let f = d[y * (rb + 1)];
        if f > 4 {
            return None;
        }
        fl.push(f);
        let (prev_rows, cur_rows) = px.split_at_mut(y * rb);
        let dst = &mut cur_rows[..rb];
        let prev = if y > 0 { Some(&prev_rows[(y - 1) * rb..]) } else { None };
        match (f, prev) {
            (0, _) => dst.copy_from_slice(src),
            (1, _) => {
                dst[..split].copy_from_slice(&src[..split]);
                for x in split..rb {
                    dst[x] = src[x].wrapping_add(dst[x - bpp]);
                }
            }
            (2, None) => dst.copy_from_slice(src),
            (2, Some(p)) => {
                for x in 0..rb {
                    dst[x] = src[x].wrapping_add(p[x]);
                }
            }
            (3, None) => {
                dst[..split].copy_from_slice(&src[..split]);
                for x in split..rb {
                    dst[x] = src[x].wrapping_add(dst[x - bpp] >> 1);
                }
            }
            (3, Some(p)) => {
                for x in 0..split {
                    dst[x] = src[x].wrapping_add(p[x] >> 1);
                }
                for x in split..rb {
                    dst[x] = src[x].wrapping_add(((dst[x - bpp] as u32 + p[x] as u32) >> 1) as u8);
                }
            }
            (_, None) => {
                dst[..split].copy_from_slice(&src[..split]);
                for x in split..rb {
                    dst[x] = src[x].wrapping_add(dst[x - bpp]);
                }
            }
            (_, Some(p)) => {
                for x in 0..split {
                    dst[x] = src[x].wrapping_add(p[x]);
                }
                for x in split..rb {
                    let a = dst[x - bpp] as i32;
                    let b = p[x] as i32;
                    let c = p[x - bpp] as i32;
                    dst[x] = src[x].wrapping_add(paeth(a, b, c) as u8);
                }
            }
        }
    }
    Some((px, fl))
}

pub(crate) fn png_refilter(px: &[u8], fl: &[u8], rb: usize, bpp: usize) -> Option<Vec<u8>> {
    let h = px.len() / rb;
    let mut o = vec![0u8; h * (rb + 1)];
    let split = bpp.min(rb);
    for y in 0..h {
        let f = fl[y];
        if f > 4 {
            return None;
        }
        let src = &px[y * rb..(y + 1) * rb];
        let prev = if y > 0 { Some(&px[(y - 1) * rb..y * rb]) } else { None };
        let row = &mut o[y * (rb + 1)..(y + 1) * (rb + 1)];
        row[0] = f;
        let dst = &mut row[1..];
        match (f, prev) {
            (0, _) => dst.copy_from_slice(src),
            (1, _) => {
                dst[..split].copy_from_slice(&src[..split]);
                for x in split..rb {
                    dst[x] = src[x].wrapping_sub(src[x - bpp]);
                }
            }
            (2, None) => dst.copy_from_slice(src),
            (2, Some(p)) => {
                for x in 0..rb {
                    dst[x] = src[x].wrapping_sub(p[x]);
                }
            }
            (3, None) => {
                dst[..split].copy_from_slice(&src[..split]);
                for x in split..rb {
                    dst[x] = src[x].wrapping_sub(src[x - bpp] >> 1);
                }
            }
            (3, Some(p)) => {
                for x in 0..split {
                    dst[x] = src[x].wrapping_sub(p[x] >> 1);
                }
                for x in split..rb {
                    dst[x] = src[x].wrapping_sub(((src[x - bpp] as u32 + p[x] as u32) >> 1) as u8);
                }
            }
            (_, None) => {
                dst[..split].copy_from_slice(&src[..split]);
                for x in split..rb {
                    dst[x] = src[x].wrapping_sub(src[x - bpp]);
                }
            }
            (_, Some(p)) => {
                for x in 0..split {
                    dst[x] = src[x].wrapping_sub(p[x]);
                }
                for x in split..rb {
                    dst[x] = src[x].wrapping_sub(paeth(src[x - bpp] as i32, p[x] as i32, p[x - bpp] as i32) as u8);
                }
            }
        }
    }
    Some(o)
}

/// PNG starting at i: returns the end of the IDAT run handled (or None).
pub(crate) fn try_png(data: &[u8], i: usize, out: &mut Vec<Seg>) -> Option<usize> {
    let mut q = i + 8;
    let rd32 = |q: usize| -> Option<u32> { Some(u32::from_be_bytes(data.get(q..q + 4)?.try_into().ok()?)) };
    // IHDR: width, bit depth, colour type, interlace -> raster geometry for the image model
    let mut geom = None;
    if data.get(q + 4..q + 8) == Some(&b"IHDR"[..]) && q + 8 + 13 <= data.len() {
        let w = rd32(q + 8)? as usize;
        let (depth, ct, il) = (data[q + 16], data[q + 17], data[q + 20]);
        let ch = match ct {
            0 | 3 => 1,
            2 => 3,
            4 => 2,
            6 => 4,
            _ => 0,
        };
        if depth == 8 && il == 0 && ch > 0 && w > 0 && w < 1 << 20 {
            geom = Some((w * ch, ch));
        }
    }
    while q + 12 <= data.len() {
        let len = rd32(q)? as usize;
        let ty = &data[q + 4..q + 8];
        if q + 12 + len > data.len() {
            return None;
        }
        if ty == b"IDAT" {
            let start = q;
            let mut lens = Vec::new();
            let mut z = Vec::new();
            while q + 12 <= data.len() && &data[q + 4..q + 8] == b"IDAT" {
                let l = rd32(q)? as usize;
                if q + 12 + l > data.len() || crc32(&data[q + 4..q + 8 + l]) != rd32(q + 8 + l)? {
                    return None;
                }
                lens.push(l);
                z.extend_from_slice(&data[q + 8..q + 8 + l]);
                q += 12 + l;
            }
            let (used, parsed, rz) = try_zlib_p(&z)?;
            if used != z.len() {
                return None;
            }
            let mut recon = vec![2u8];
            put_var(&mut recon, lens.len() as u64);
            for l in &lens {
                put_var(&mut recon, *l as u64);
            }
            recon.extend_from_slice(&rz);
            if let Some((rb, ch)) = geom {
                if let Some((px, fl)) = png_unfilter(&parsed.plain, rb, ch) {
                    let mut r4 = vec![4u8, ch as u8];
                    put_var(&mut r4, rb as u64);
                    r4.extend_from_slice(&fl);
                    r4.extend_from_slice(&recon);
                    accept_deflate(data, start, q - start, &parsed, px, r4, out, Some((rb as u32, ch as u8)));
                    return Some(q);
                }
            }
            accept_deflate(data, start, q - start, &parsed, parsed.plain.clone(), recon, out, None);
            return Some(q);
        }
        if ty == b"IEND" {
            return Some(q + 12);
        }
        q += 12 + len;
    }
    None
}

/// Uncompressed BMP (24/32-bit, or 8-bit palette): the pixel array becomes an image segment.
pub(crate) fn try_bmp(data: &[u8], i: usize, out: &mut Vec<Seg>) -> Option<usize> {
    let w = &data[i..];
    let u32le = |o: usize| u32::from_le_bytes(w[o..o + 4].try_into().unwrap());
    let off = u32le(10) as usize;
    let hsz = u32le(14);
    if !matches!(hsz, 40 | 108 | 124) || u16::from_le_bytes([w[26], w[27]]) != 1 || u32le(30) != 0 {
        return None;
    }
    let width = u32le(18) as i32;
    let height = (u32le(22) as i32).unsigned_abs() as usize;
    let bpp = u16::from_le_bytes([w[28], w[29]]) as usize;
    if width <= 0 || width > 1 << 16 || height == 0 || !matches!(bpp, 8 | 24 | 32) {
        return None;
    }
    let ch = bpp / 8;
    let stride = (width as usize * ch + 3) & !3;
    let len = stride * height;
    if off < 54 || off + len > w.len() || len < 1024 {
        return None;
    }
    out.push(Seg { pos: i + off, clen: len, plain: w[off..off + len].to_vec(), recon: vec![3], hint: Some((stride as u32, ch as u8)) });
    Some(i + off + len)
}

/// PDF image XObject: `<< /Subtype /Image /Width w /Height h /BitsPerComponent 8 ... >> stream` right before the
/// zlib data. Channels come from the inflated size (w*h*ch), which also covers indirect/ICC colour spaces.
/// Streams with a /Predictor (PNG rows) are left generic.
/// PDF image with a PNG predictor (/DecodeParms /Predictor >= 10, 8 bits per component): rows of 1 filter byte +
/// Columns * Colors bytes. Returns (row bytes without the filter byte, channels).
pub(crate) fn pdf_predictor_geom(before: &[u8], plain_len: usize) -> Option<(usize, usize)> {
    let st = before.windows(6).rposition(|x| x == b"stream")?;
    let ob = before[..st].windows(3).rposition(|x| x == b"obj").unwrap_or(0);
    let dict = &before[ob..st];
    let has = |k: &[u8]| dict.windows(k.len()).any(|x| x == k);
    if !has(b"/Image") {
        return None;
    }
    let num = |k: &[u8]| -> Option<usize> {
        let p = dict.windows(k.len()).position(|x| x == k)? + k.len();
        let s: Vec<u8> = dict[p..].iter().skip_while(|c| c.is_ascii_whitespace()).take_while(|c| c.is_ascii_digit()).copied().collect();
        std::str::from_utf8(&s).ok()?.parse().ok()
    };
    if num(b"/Predictor")? < 10 || num(b"/BitsPerComponent")? != 8 || num(b"/BitsPerComponent ").unwrap_or(8) != 8 {
        return None;
    }
    let ch = num(b"/Colors").unwrap_or(1);
    let cols = num(b"/Columns").unwrap_or(1);
    // (checked: a crafted /Columns wrapped rb + 1 to 0 and the division panicked; external review, exp 180)
    let rb = cols.checked_mul(ch)?;
    if !(1..=4).contains(&ch) || rb < 4 || rb >= plain_len || plain_len % (rb + 1) != 0 || plain_len / (rb + 1) < 2 {
        return None;
    }
    Some((rb, ch))
}

pub(crate) fn pdf_image_hint(before: &[u8], plain_len: usize) -> Option<(u32, u8)> {
    let st = before.windows(6).rposition(|x| x == b"stream")?;
    let dict = &before[before[..st].windows(2).rposition(|x| x == b"<<")?..st];
    let has = |k: &[u8]| dict.windows(k.len()).any(|x| x == k);
    if !(has(b"/Image")) || has(b"/Predictor") {
        return None;
    }
    let num = |k: &[u8]| -> Option<usize> {
        let p = dict.windows(k.len()).position(|x| x == k)? + k.len();
        let s: Vec<u8> = dict[p..].iter().skip_while(|c| c.is_ascii_whitespace()).take_while(|c| c.is_ascii_digit()).copied().collect();
        std::str::from_utf8(&s).ok()?.parse().ok()
    };
    let (w, h, bpc) = (num(b"/Width")?, num(b"/Height")?, num(b"/BitsPerComponent")?);
    let wh = w.checked_mul(h).filter(|&x| x > 0 && x <= plain_len)?;
    if bpc != 8 || plain_len % wh != 0 {
        return None;
    }
    let ch = plain_len / wh;
    if !(1..=4).contains(&ch) {
        return None;
    }
    Some(((w * ch) as u32, ch as u8))
}
