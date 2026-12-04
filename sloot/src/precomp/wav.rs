//! WAV PCM: per-channel prediction residuals from the LMS cascade (recon kind 10).

use super::*;

/// PCM <-> LMS-cascade residuals (audio::Chan), residual stored mod 2^bits, most-significant byte first.
/// `fwd`: d = little-endian PCM; else d = residual bytes. Trailing partial frame kept verbatim.
/// Each channel's predictor sees only its own samples, so the channels run side by side (2 to 16 of them, 1 MB and
/// more) and their bytes are interleaved after: the same output, about half the time for stereo (exp 230: this was
/// the one stretch of unwrapping and of unpacking that ran on a single core).
pub fn pcm_lms(d: &[u8], ch: usize, bps: usize, fwd: bool) -> Option<Vec<u8>> {
    if ch == 0 || !(2..=3).contains(&bps) {
        return None;
    }
    let fr = ch * bps;
    let n = d.len() / fr;
    let bits = 8 * bps as u32;
    let mask = (1u32 << bits) - 1;
    let sext = |u: u32| ((u << (32 - bits)) as i32) >> (32 - bits);
    // one channel's bytes (at c * bps in every frame), frame after frame
    let one = |c: usize, mut pr: crate::precomp::lms::Chan| -> Vec<u8> {
        let mut o = Vec::with_capacity(n * bps);
        for f in 0..n {
            let q = f * fr + c * bps;
            let p = pr.predict() as i32 as u32;
            if fwd {
                let mut u = 0u32;
                for k in 0..bps {
                    u |= (d[q + k] as u32) << (8 * k);
                }
                let s = sext(u);
                let rs = sext((s as u32).wrapping_sub(p) & mask);
                let r = ((rs << 1) ^ (rs >> 31)) as u32 & mask; // zigzag: sign in the LSB
                for k in (0..bps).rev() {
                    o.push((r >> (8 * k)) as u8);
                }
                pr.update(s);
            } else {
                let mut z = 0u32;
                for k in 0..bps {
                    z = (z << 8) | d[q + k] as u32;
                }
                let r = ((z >> 1) as i32 ^ -((z & 1) as i32)) as u32 & mask;
                let u = p.wrapping_add(r) & mask;
                for k in 0..bps {
                    o.push((u >> (8 * k)) as u8);
                }
                pr.update(sext(u));
            }
        }
        o
    };
    let chans: Vec<crate::precomp::lms::Chan> = (0..ch).map(|_| crate::precomp::lms::Chan::new(bits)).collect();
    let parts: Vec<Vec<u8>> = if (2..=16).contains(&ch) && d.len() >= 1 << 20 && crate::knobs::threads() > 1 {
        let one = &one;
        std::thread::scope(|sc| {
            let hs: Vec<_> = chans.into_iter().enumerate().map(|(c, pr)| sc.spawn(move || one(c, pr))).collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        })
    } else {
        chans.into_iter().enumerate().map(|(c, pr)| one(c, pr)).collect()
    };
    let mut o = Vec::with_capacity(d.len());
    for f in 0..n {
        for p in &parts {
            o.extend_from_slice(&p[f * bps..(f + 1) * bps]);
        }
    }
    o.extend_from_slice(&d[n * fr..]);
    Some(o)
}

/// RIFF/WAVE PCM (16/24-bit): the data chunk becomes a residual segment coded as a 2D raster (row = 1 frame).
pub(crate) fn try_wav(data: &[u8], i: usize, out: &mut Vec<Seg>) -> Option<usize> {
    let w = &data[i..];
    if w.len() < 44 || &w[8..12] != b"WAVE" {
        return None;
    }
    let riff_sz = u32::from_le_bytes(w[4..8].try_into().ok()?);
    let (mut q, mut fmt) = (12usize, None);
    while q + 8 <= w.len() {
        let id = &w[q..q + 4];
        let sz = u32::from_le_bytes(w[q + 4..q + 8].try_into().ok()?) as usize;
        if id == b"fmt " && sz >= 16 && q + 24 <= w.len() {
            let tag = u16::from_le_bytes([w[q + 8], w[q + 9]]);
            let ch = u16::from_le_bytes([w[q + 10], w[q + 11]]) as usize;
            let bits = u16::from_le_bytes([w[q + 22], w[q + 23]]) as usize;
            if (tag == 1 || tag == 0xFFFE) && (1..=8).contains(&ch) && (bits == 16 || bits == 24) {
                fmt = Some((ch, bits / 8));
            }
        } else if id == b"data" {
            let (ch, bps) = fmt?;
            let st = q + 8;
            // a blanked size (the `sizes` deriver runs first and zeroes it: it runs to the end of the file) means the
            // rest of the data only when at the start of the file; embedded headers with size 0 or past EOF are ignored
            if i > 0 && (sz == 0 || sz > w.len() - st || (riff_sz != 0 && (riff_sz as usize) < (st - 8) + sz)) {
                return None;
            }
            let len = if sz == 0 { w.len() - st } else { sz.min(w.len() - st) };
            if len < 4096 {
                return None;
            }
            let src = &w[st..st + len];
            let plain = pcm_lms(src, ch, bps, true)?;
            out.push(Seg { pos: i + st, clen: len, plain, recon: vec![10, ch as u8, bps as u8], hint: Some(((ch << 8 | bps) as u32, 0xA0)) });
            return Some(i + st + len);
        }
        q = q.checked_add(8)?.checked_add(sz)?.checked_add(sz & 1)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// exp 230: channels coded side by side give back the samples (stereo 16-bit and 3-channel 24-bit, over 1 MB so
    /// the threads are used, with a trailing partial frame).
    #[test]
    fn channels_side_by_side_round_trip() {
        for (ch, bps) in [(2usize, 2usize), (3, 3)] {
            let frames = (1 << 20) / (ch * bps) + 1000;
            let mut d = Vec::with_capacity(frames * ch * bps + 1);
            let mut x = 12345u32;
            for f in 0..frames {
                for c in 0..ch {
                    x = x.wrapping_mul(1103515245).wrapping_add(12345);
                    let s = ((f as f64 * (0.01 + c as f64 * 0.003)).sin() * 9000.0) as i32 + (x >> 28) as i32;
                    for k in 0..bps {
                        d.push((s >> (8 * k)) as u8);
                    }
                }
            }
            d.push(7);
            let r = pcm_lms(&d, ch, bps, true).unwrap();
            assert_eq!(r.len(), d.len());
            assert_eq!(pcm_lms(&r, ch, bps, false).unwrap(), d);
        }
    }
}
