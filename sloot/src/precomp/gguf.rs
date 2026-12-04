//! GGUF model files (llama.cpp / LM Studio / Ollama weights; precomp kind 30): every tensor rewritten as planes.
//!
//! A tensor is an array of fixed-size blocks: one number for F32 / F16 / BF16, or a quantization block such as
//! Q4_K = `d:f16 dmin:f16 scales[12] qs[128]` (256 weights in 144 bytes). Interleaved, a compressor sees the
//! exponent byte of a float next to a near-random mantissa byte, and scales next to 4-bit weights. Here each block
//! field is gathered over the whole tensor: all Q4_K scales together, all 4-bit weights together, etc. Plain
//! numbers (F32 / F16 / BF16) stay interleaved (split into byte planes they come out worse: the low byte loses
//! its high byte as context).
//!
//! The file keeps its length and layout: the header (metadata, tokenizer vocabulary, tensor table) and the padding
//! stay where they are, only the bytes inside each tensor move. The rebuild reads the tensor table from the
//! untouched header, so the recon is one byte: `[30]`. Unknown tensor types are left as they are.

/// Field layout of one block: (elements, bytes per element), in struct order.
fn layout(t: u32) -> Option<&'static [(usize, usize)]> {
    Some(match t {
        0 => &[(1, 4)],                                 // F32
        1 | 30 => &[(1, 2)],                            // F16, BF16
        2 => &[(1, 2), (16, 1)],                        // Q4_0: d qs
        3 => &[(2, 2), (16, 1)],                        // Q4_1: d m qs
        6 => &[(1, 2), (4, 1), (16, 1)],                // Q5_0: d qh qs
        7 => &[(2, 2), (4, 1), (16, 1)],                // Q5_1: d m qh qs
        8 => &[(1, 2), (32, 1)],                        // Q8_0: d qs
        10 => &[(16, 1), (64, 1), (2, 2)],              // Q2_K: scales qs d dmin
        11 => &[(32, 1), (64, 1), (12, 1), (1, 2)],     // Q3_K: hmask qs scales d
        12 => &[(2, 2), (12, 1), (128, 1)],             // Q4_K: d dmin scales qs
        13 => &[(2, 2), (12, 1), (32, 1), (128, 1)],    // Q5_K: d dmin scales qh qs
        14 => &[(128, 1), (64, 1), (16, 1), (1, 2)],    // Q6_K: ql qh scales d
        15 => &[(1, 4), (256, 1), (16, 2)],             // Q8_K: d qs bsums
        _ => return None,
    })
}

/// Is a tensor of this type rewritten? Plain numbers are not: split into byte planes, the low byte loses its high
/// byte as context (BF16 file: normal 29.9% -> 34.3%).
fn moves(t: u32) -> bool {
    !matches!(t, 0 | 1 | 30)
}

/// Elements per block.
fn per_block(t: u32) -> usize {
    match t {
        0 | 1 | 30 => 1,
        2 | 3 | 6 | 7 | 8 => 32,
        _ => 256,
    }
}

struct Rd<'a> {
    d: &'a [u8],
    p: usize,
}

impl Rd<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.d.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<&[u8]> {
        let n = self.u64()?;
        self.take(usize::try_from(n).ok()?)
    }
    /// Skip one metadata value of type `t`; returns it when it is a small unsigned integer.
    fn value(&mut self, t: u32, depth: u32) -> Option<Option<u64>> {
        let fixed = match t {
            0 | 1 | 7 => 1,
            2 | 3 => 2,
            4 | 5 | 6 => 4,
            10 | 11 | 12 => 8,
            _ => 0,
        };
        if fixed > 0 {
            let b = self.take(fixed)?;
            return Some(match t {
                4 => Some(u32::from_le_bytes(b.try_into().ok()?) as u64),
                10 => Some(u64::from_le_bytes(b.try_into().ok()?)),
                0 => Some(b[0] as u64),
                2 => Some(u16::from_le_bytes(b.try_into().ok()?) as u64),
                _ => None,
            });
        }
        match t {
            8 => {
                self.string()?;
            }
            9 if depth < 4 => {
                let at = self.u32()?;
                let n = self.u64()?;
                if n > self.d.len() as u64 {
                    return None;
                }
                for _ in 0..n {
                    self.value(at, depth + 1)?;
                }
            }
            _ => return None,
        }
        Some(None)
    }
}

/// The tensors of a GGUF file at the start of `d`: (start, bytes, type) in file order, and the end of the data.
fn tensors(d: &[u8]) -> Option<(Vec<(usize, usize, u32)>, usize)> {
    let mut r = Rd { d, p: 0 };
    if r.take(4)? != b"GGUF" || !matches!(r.u32()?, 2 | 3) {
        return None;
    }
    let (nt, nkv) = (r.u64()?, r.u64()?);
    if nt > 1 << 20 || nkv > 1 << 20 {
        return None;
    }
    let mut align = 32u64;
    for _ in 0..nkv {
        let key = r.string()?.to_vec();
        let t = r.u32()?;
        let v = r.value(t, 0)?;
        if key == b"general.alignment" {
            align = v?;
        }
    }
    if align == 0 || align > 1 << 20 {
        return None;
    }
    let mut ts = Vec::with_capacity(nt as usize);
    for _ in 0..nt {
        r.string()?;
        let nd = r.u32()?;
        if nd == 0 || nd > 8 {
            return None;
        }
        let mut n = 1u64;
        for _ in 0..nd {
            n = n.checked_mul(r.u64()?)?;
        }
        let (t, off) = (r.u32()?, r.u64()?);
        ts.push((n, t, off));
    }
    let base = (r.p as u64).div_ceil(align) * align;
    let mut out = Vec::with_capacity(ts.len());
    let mut end = base as usize;
    for (n, t, off) in ts {
        let Some(l) = layout(t) else { continue };
        let pb = per_block(t) as u64;
        if n % pb != 0 {
            return None;
        }
        let bb: usize = l.iter().map(|&(c, w)| c * w).sum();
        let bytes = usize::try_from(n / pb).ok()?.checked_mul(bb)?;
        let at = usize::try_from(base.checked_add(off)?).ok()?;
        if at.checked_add(bytes)? > d.len() {
            return None;
        }
        end = end.max(at + bytes);
        if moves(t) {
            out.push((at, bytes, t));
        }
    }
    out.sort_unstable();
    // overlapping tensors would be moved twice
    if out.windows(2).any(|w| w[0].0 + w[0].1 > w[1].0) {
        return None;
    }
    Some((out, end))
}

/// Byte k of block field f, for every block: (offset of the field in a block, element count, width).
fn planes(t: u32) -> Vec<(usize, usize, usize)> {
    let mut o = Vec::new();
    let mut at = 0;
    for &(c, w) in layout(t).unwrap() {
        o.push((at, c, w));
        at += c * w;
    }
    o
}

/// Interleaved blocks -> planes (`fwd`) or back.
fn shuffle(src: &[u8], dst: &mut [u8], t: u32, fwd: bool) {
    let fields = planes(t);
    let bb: usize = fields.iter().map(|&(_, c, w)| c * w).sum();
    let nb = src.len() / bb;
    let mut q = 0; // position in the planar form
    for &(at, c, w) in &fields {
        // a field of every block, one after another (multi-byte numbers stay whole)
        for b in 0..nb {
            let p = b * bb + at;
            if fwd {
                dst[q..q + c * w].copy_from_slice(&src[p..p + c * w]);
            } else {
                dst[p..p + c * w].copy_from_slice(&src[q..q + c * w]);
            }
            q += c * w;
        }
    }
}

fn transform(d: &[u8], fwd: bool) -> Option<Vec<u8>> {
    // the header is the same in both forms
    let (ts, end) = tensors(d)?;
    if ts.is_empty() {
        return None;
    }
    // straight into the copy, one tensor after another (block copies: memory speed; no second copy of the file)
    let mut o = d[..end].to_vec();
    for &(at, n, t) in &ts {
        shuffle(&d[at..at + n], &mut o[at..at + n], t, fwd);
    }
    Some(o)
}

/// A GGUF file at the start of `w`: (bytes used, plain, recon).
pub fn analyse(w: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    let plain = transform(w, true)?;
    Some((plain.len(), plain, vec![30]))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    if recon != [30] {
        return None;
    }
    transform(plain, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(o: &mut Vec<u8>, t: &str) {
        o.extend_from_slice(&(t.len() as u64).to_le_bytes());
        o.extend_from_slice(t.as_bytes());
    }

    #[test]
    fn round_trip() {
        let mut d = b"GGUF\x03\0\0\0".to_vec();
        d.extend_from_slice(&3u64.to_le_bytes());
        d.extend_from_slice(&2u64.to_le_bytes());
        s(&mut d, "general.alignment");
        d.extend_from_slice(&4u32.to_le_bytes());
        d.extend_from_slice(&32u32.to_le_bytes());
        s(&mut d, "tokenizer.ggml.tokens");
        d.extend_from_slice(&9u32.to_le_bytes());
        d.extend_from_slice(&8u32.to_le_bytes());
        d.extend_from_slice(&2u64.to_le_bytes());
        s(&mut d, "a");
        s(&mut d, "bc");
        // BF16 [8 x 4], Q4_K [256], F32 [5]
        let mut off = 0u64;
        for (name, n, t, bytes) in [("w", 32u64, 30u32, 64u64), ("q", 256, 12, 144), ("b", 5, 0, 20)] {
            s(&mut d, name);
            d.extend_from_slice(&1u32.to_le_bytes());
            d.extend_from_slice(&n.to_le_bytes());
            d.extend_from_slice(&t.to_le_bytes());
            d.extend_from_slice(&off.to_le_bytes());
            off += bytes.div_ceil(32) * 32;
        }
        d.resize(d.len().div_ceil(32) * 32, 0);
        let base = d.len();
        d.resize(base + off as usize, 0);
        for (k, b) in d[base..].iter_mut().enumerate() {
            *b = (k * 37 % 251) as u8;
        }
        let (used, plain, recon) = analyse(&d).unwrap();
        assert_eq!(used, base + 224 + 20);
        assert_eq!(plain[..base], d[..base]);
        // Q4_K (one block here: its layout is the identity); BF16 / F32 stay as they are
        assert_eq!(plain[base..base + 64], d[base..base + 64]);
        assert_eq!(rebuild(&plain, &recon).unwrap(), d[..used]);
    }
}
