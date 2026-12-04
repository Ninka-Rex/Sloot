//! More containers of raw samples: TGA, PNM, uncompressed TIFF (pixels), AIFF (PCM), ELF (machine code).
//!
//! The pixel formats only locate the raster and pass its geometry on (recon kind 3: the plain is the data itself),
//! so the image model codes it instead of the generic one. AIFF samples are big-endian: they are swapped and take
//! the WAV path (kind 25). ELF code sections get the same branch-target transforms as PE sections.

use super::*;

fn raw_seg(out: &mut Vec<Seg>, data: &[u8], pos: usize, len: usize, stride: usize, ch: usize) {
    out.push(Seg { pos, clen: len, plain: data[pos..pos + len].to_vec(), recon: vec![3], hint: Some((stride as u32, ch as u8)) });
}

/// Truevision TGA, uncompressed true colour or grey (whole file: the format has no magic, so the checks are strict).
pub(crate) fn try_tga(w: &[u8], out: &mut Vec<Seg>) -> Option<usize> {
    if w.len() < 18 + 1024 || w[1] != 0 || !matches!(w[2], 2 | 3) || w[3..8].iter().any(|&b| b != 0) {
        return None;
    }
    let (width, height) = (u16::from_le_bytes([w[12], w[13]]) as usize, u16::from_le_bytes([w[14], w[15]]) as usize);
    let ch = match (w[2], w[16]) {
        (2, 24) => 3,
        (2, 32) => 4,
        (3, 8) => 1,
        _ => return None,
    };
    if width == 0 || height == 0 || w[17] & 0xC0 != 0 || !matches!(w[17] & 15, 0 | 8) {
        return None;
    }
    let (off, len) = (18 + w[0] as usize, width * height * ch);
    if len < 1024 || off + len > w.len() {
        return None;
    }
    // nothing after the pixels, or the version-2 footer
    if off + len != w.len() && !w.ends_with(b"TRUEVISION-XFILE.\0") {
        return None;
    }
    raw_seg(out, w, off, len, width * ch, ch);
    Some(off + len)
}

/// Binary PGM / PPM (P5 / P6) with 8-bit samples.
pub(crate) fn try_pnm(w: &[u8], out: &mut Vec<Seg>) -> Option<usize> {
    if w.len() < 1024 || w[0] != b'P' || !matches!(w[1], b'5' | b'6') {
        return None;
    }
    let ch = if w[1] == b'6' { 3 } else { 1 };
    let mut p = 2;
    let mut nums = [0usize; 3];
    for v in nums.iter_mut() {
        // whitespace and comments, then a number
        loop {
            match *w.get(p)? {
                b' ' | b'\t' | b'\r' | b'\n' => p += 1,
                b'#' => p += w[p..].iter().position(|&b| b == b'\n')?,
                _ => break,
            }
            if p > 256 {
                return None;
            }
        }
        let st = p;
        while w.get(p)?.is_ascii_digit() && p - st < 7 {
            *v = *v * 10 + (w[p] - b'0') as usize;
            p += 1;
        }
        if p == st {
            return None;
        }
    }
    if !w.get(p)?.is_ascii_whitespace() || nums[2] != 255 || nums[0] == 0 || nums[1] == 0 {
        return None;
    }
    p += 1;
    let len = nums[0] * nums[1] * ch;
    if len < 1024 || p + len > w.len() {
        return None;
    }
    raw_seg(out, w, p, len, nums[0] * ch, ch);
    Some(p + len)
}

/// Baseline TIFF: 8-bit samples, no compression, chunky, strips stored one after the other (first directory).
pub(crate) fn try_tiff(w: &[u8], out: &mut Vec<Seg>) -> Option<usize> {
    let le = match w.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let r16 = |p: usize| -> Option<usize> {
        let b: [u8; 2] = w.get(p..p + 2)?.try_into().ok()?;
        Some(if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) } as usize)
    };
    let r32 = |p: usize| -> Option<usize> {
        let b: [u8; 4] = w.get(p..p + 4)?.try_into().ok()?;
        Some(if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) } as usize)
    };
    let ifd = r32(4)?;
    let n = r16(ifd)?;
    // values of a tag: (type 3 short / 4 long, count) inline when they fit in 4 bytes, else at an offset
    let vals = |e: usize| -> Option<Vec<usize>> {
        let (ty, cnt) = (r16(e + 2)?, r32(e + 4)?);
        let sz = match ty {
            3 => 2,
            4 => 4,
            _ => return None,
        };
        if cnt == 0 || cnt > 1 << 20 {
            return None;
        }
        let base = if cnt * sz <= 4 { e + 8 } else { r32(e + 8)? };
        (0..cnt).map(|k| if sz == 2 { r16(base + 2 * k) } else { r32(base + 4 * k) }).collect()
    };
    let (mut width, mut height, mut spp, mut comp, mut planar) = (0, 0, 1, 1, 1);
    let (mut bits, mut offs, mut cnts) = (vec![1usize], Vec::new(), Vec::new());
    for k in 0..n.min(512) {
        let e = ifd + 2 + 12 * k;
        match r16(e)? {
            256 => width = vals(e)?[0],
            257 => height = vals(e)?[0],
            258 => bits = vals(e)?,
            259 => comp = vals(e)?[0],
            273 => offs = vals(e)?,
            277 => spp = vals(e)?[0],
            279 => cnts = vals(e)?,
            284 => planar = vals(e)?[0],
            _ => {}
        }
    }
    if comp != 1 || planar != 1 || !matches!(spp, 1 | 3 | 4) || bits.iter().any(|&b| b != 8) || bits.len() != spp || offs.is_empty() || offs.len() != cnts.len() {
        return None;
    }
    let len = width.checked_mul(height)?.checked_mul(spp)?;
    if cnts.iter().sum::<usize>() != len || offs.windows(2).zip(&cnts).any(|(o, &c)| o[0] + c != o[1]) || len < 1024 || offs[0] + len > w.len() {
        return None;
    }
    raw_seg(out, w, offs[0], len, width * spp, spp);
    Some(offs[0] + len)
}

fn swap_samples(d: &[u8], bps: usize) -> Vec<u8> {
    let mut o = d.to_vec();
    for s in o.chunks_exact_mut(bps) {
        s.reverse();
    }
    o
}

/// AIFF PCM (16 / 24 bit, big-endian): the sound data, byte-swapped, coded like WAV samples (kind 25).
pub(crate) fn try_aiff(data: &[u8], i: usize, out: &mut Vec<Seg>) -> Option<usize> {
    let w = &data[i..];
    if w.len() < 54 || &w[8..12] != b"AIFF" {
        return None;
    }
    let be32 = |p: usize| -> Option<usize> { Some(u32::from_be_bytes(w.get(p..p + 4)?.try_into().ok()?) as usize) };
    let (mut q, mut fmt) = (12usize, None);
    while q + 8 <= w.len() {
        let sz = be32(q + 4)?;
        if &w[q..q + 4] == b"COMM" && sz >= 18 && q + 16 <= w.len() {
            let ch = u16::from_be_bytes([w[q + 8], w[q + 9]]) as usize;
            let bits = u16::from_be_bytes([w[q + 14], w[q + 15]]) as usize;
            if (1..=8).contains(&ch) && (bits == 16 || bits == 24) {
                fmt = Some((ch, bits / 8));
            }
        } else if &w[q..q + 4] == b"SSND" && sz >= 8 {
            let (ch, bps) = fmt?;
            let st = q + 16 + be32(q + 8)?;
            let end = q.checked_add(8).and_then(|x| x.checked_add(sz));
            if i > 0 && end.is_none_or(|e| e > w.len()) {
                return None;
            }
            let mut len = end.map_or(w.len(), |e| e.min(w.len())).checked_sub(st)?;
            len -= len % (ch * bps);
            if len < 4096 {
                return None;
            }
            let src = &w[st..st + len];
            let plain = pcm_lms(&swap_samples(src, bps), ch, bps, true)?;
            let recon = vec![25u8, ch as u8, bps as u8];
            if rebuild(&plain, &recon).ok().as_deref() != Some(src) {
                return None;
            }
            out.push(Seg { pos: i + st, clen: len, plain, recon, hint: Some(((ch << 8 | bps) as u32, 0xA0)) });
            return Some(i + st + len);
        }
        q = q.checked_add(8)?.checked_add(sz)?.checked_add(sz & 1)?;
    }
    None
}

pub(crate) fn aiff_rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let (ch, bps) = (*recon.get(1)? as usize, *recon.get(2)? as usize);
    if !(1..=8).contains(&ch) || !matches!(bps, 2 | 3) {
        return None;
    }
    Some(swap_samples(&pcm_lms(plain, ch, bps, false)?, bps))
}

/// Executable sections of a little-endian ELF file: (file offset, length, address, arch 0 x86 / 1 x64 / 2 arm64).
pub(crate) fn elf_code_ranges(d: &[u8]) -> Vec<(usize, usize, u32, u8)> {
    let mut v = Vec::new();
    let mut f = || -> Option<()> {
        if d.get(..4)? != b"\x7fELF" || *d.get(5)? != 1 {
            return None;
        }
        let r16 = |o: usize| -> Option<usize> { Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?) as usize) };
        let r32 = |o: usize| -> Option<usize> { Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as usize) };
        let r64 = |o: usize| -> Option<usize> { usize::try_from(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?)).ok() };
        let wide = match d[4] {
            1 => false,
            2 => true,
            _ => return None,
        };
        let arch = match r16(18)? {
            3 => 0u8,
            62 => 1,
            183 => 2,
            _ => return None,
        };
        let (shoff, entsz, num) = if wide { (r64(0x28)?, r16(0x3A)?, r16(0x3C)?) } else { (r32(0x20)?, r16(0x2E)?, r16(0x30)?) };
        if entsz < if wide { 64 } else { 40 } {
            return None;
        }
        for k in 0..num.min(4096) {
            let s = shoff.checked_add(entsz * k)?;
            let (ty, flags, addr, off, size) =
                if wide { (r32(s + 4)?, r64(s + 8)?, r64(s + 0x10)?, r64(s + 0x18)?, r64(s + 0x20)?) } else { (r32(s + 4)?, r32(s + 8)?, r32(s + 0xC)?, r32(s + 0x10)?, r32(s + 0x14)?) };
            if ty == 1 && flags & 4 != 0 && size >= 4096 && off.checked_add(size)? <= d.len() {
                v.push((off, size, addr as u32, arch));
            }
        }
        Some(())
    };
    f();
    v.sort();
    v.dedup_by(|a, b| a.0 < b.0 + b.1); // drop overlaps
    v
}
