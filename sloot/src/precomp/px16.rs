//! 16-bit pixels as prediction residuals in byte planes (Substance Painter RGBA16 / LUM16 textures, exp 350).
//!
//! Each sample is predicted from its west, north and north-west neighbours of the same channel (the median edge
//! detector of LOCO-I: the smaller of W and N above an edge, the larger below one, W + N - NW elsewhere; the first
//! row from W, the first column from N). The residual, wrapped to 16 bits and zigzagged (0, -1, 1, -2 ...), is
//! split into its high and low bytes: plain = the high bytes of channel 0, 1 ... then the low bytes of each. The
//! high planes are near zero and the low ones small, which the byte coders of every profile take: four 2048 x 2048
//! RGBA16 textures went 22.8 % (LZMA on the pixels) -> 7.1 % of their size. Subtracting the green residual from
//! red and blue (as for 8-bit RGB) made it worse (8.5 %).
//!
//! The pixels are little-endian u16, `ch` samples a pixel, rows of `width` pixels with no padding.

fn predict(n: u16, w: u16, nw: u16) -> u16 {
    let (lo, hi) = if n < w { (n, w) } else { (w, n) };
    if nw >= hi {
        lo
    } else if nw <= lo {
        hi
    } else {
        w.wrapping_add(n).wrapping_sub(nw)
    }
}

fn zig(r: u16) -> u16 {
    let s = r as i16;
    ((s << 1) ^ (s >> 15)) as u16
}

fn unzig(z: u16) -> u16 {
    (z >> 1) ^ (z & 1).wrapping_neg()
}

/// The prediction of sample `i` (of channel `c`, at row `y`, column `x`) from the samples already known.
#[inline(always)]
fn pred_at(s: &[u16], i: usize, x: usize, y: usize, row: usize, ch: usize) -> u16 {
    match (x, y) {
        (0, 0) => 0,
        (_, 0) => s[i - ch],
        (0, _) => s[i - row],
        _ => predict(s[i - row], s[i - ch], s[i - row - ch]),
    }
}

/// Pixels -> residual planes; None if the data is not whole rows of `width` pixels of `ch` samples.
pub fn forward(d: &[u8], width: usize, ch: usize) -> Option<Vec<u8>> {
    let row = width.checked_mul(ch)?;
    if row == 0 || !(1..=4).contains(&ch) || d.len() % (2 * row) != 0 {
        return None;
    }
    let s: Vec<u16> = d.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
    let n = s.len();
    let per = n / ch;
    let mut out = vec![0u8; d.len()];
    let (hi, lo) = out.split_at_mut(n);
    for (i, &v) in s.iter().enumerate() {
        let (c, p) = (i % ch, i / ch);
        let (x, y) = (p % width, p / width);
        let z = zig(v.wrapping_sub(pred_at(&s, i, x, y, row, ch)));
        hi[c * per + p] = (z >> 8) as u8;
        lo[c * per + p] = z as u8;
    }
    Some(out)
}

/// Residual planes -> pixels (the inverse of `forward`).
pub fn inverse(plain: &[u8], width: usize, ch: usize) -> Option<Vec<u8>> {
    let row = width.checked_mul(ch)?;
    if row == 0 || !(1..=4).contains(&ch) || plain.len() % (2 * row) != 0 {
        return None;
    }
    let n = plain.len() / 2;
    let per = n / ch;
    let (hi, lo) = plain.split_at(n);
    let mut s = vec![0u16; n];
    for i in 0..n {
        let (c, p) = (i % ch, i / ch);
        let (x, y) = (p % width, p / width);
        let z = (hi[c * per + p] as u16) << 8 | lo[c * per + p] as u16;
        s[i] = pred_at(&s, i, x, y, row, ch).wrapping_add(unzig(z));
    }
    Some(s.iter().flat_map(|v| v.to_le_bytes()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn residual_planes_give_the_pixels_back() {
        // a gradient with edges, noise and wrap-arounds (0 / 65535 side by side), in 1, 2 and 4 channels
        for ch in [1usize, 2, 4] {
            let (w, h) = (37usize, 11usize);
            let d: Vec<u8> = (0..w * h * ch)
                .flat_map(|i| {
                    let v = match i % 7 {
                        0 => 0u16,
                        1 => 65535,
                        _ => ((i * 977) ^ (i >> 3) * 31) as u16,
                    };
                    v.to_le_bytes()
                })
                .collect();
            let p = forward(&d, w, ch).unwrap();
            assert_eq!(p.len(), d.len());
            assert_eq!(inverse(&p, w, ch).unwrap(), d);
        }
        // a smooth ramp: the high planes are all zero
        let d: Vec<u8> = (0..64u16 * 16).flat_map(|i| (1000 + (i % 64) * 3 + (i / 64) * 5).to_le_bytes()).collect();
        let p = forward(&d, 64, 1).unwrap();
        assert!(p[2..1024].iter().all(|&b| b == 0));
        assert_eq!(inverse(&p, 64, 1).unwrap(), d);
        // not whole rows
        assert!(forward(&d[..d.len() - 2], 64, 1).is_none());
    }
}
