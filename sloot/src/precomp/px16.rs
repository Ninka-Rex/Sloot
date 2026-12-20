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

#[inline(always)]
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

#[inline(always)]
fn zig(r: u16) -> u16 {
    let s = r as i16;
    ((s << 1) ^ (s >> 15)) as u16
}

#[inline(always)]
fn unzig(z: u16) -> u16 {
    (z >> 1) ^ (z & 1).wrapping_neg()
}

fn forward_ch<const CH: usize>(d: &[u8], width: usize, height: usize, out: &mut [u8]) {
    let row = width * CH;
    let n = out.len() / 2;
    let per = n / CH;
    let (hi, lo) = out.split_at_mut(n);
    let mut prev = vec![0u16; row];
    let mut p = 0usize;
    let mut dp = 0usize;
    // row 0: predict from west (0 at x == 0)
    {
        let mut west = [0u16; CH];
        for x in 0..width {
            let base = x * CH;
            for c in 0..CH {
                let v = u16::from_le_bytes([d[dp], d[dp + 1]]);
                dp += 2;
                let z = zig(v.wrapping_sub(west[c]));
                let idx = c * per + p;
                hi[idx] = (z >> 8) as u8;
                lo[idx] = z as u8;
                west[c] = v;
                prev[base + c] = v;
            }
            p += 1;
        }
    }
    // rows 1..height: x == 0 predicts from north, x >= 1 predicts from MED(N, W, NW)
    for _ in 1..height {
        let mut west = [0u16; CH];
        let mut nw = [0u16; CH];
        for c in 0..CH {
            let v = u16::from_le_bytes([d[dp], d[dp + 1]]);
            dp += 2;
            let north = prev[c];
            let z = zig(v.wrapping_sub(north));
            let idx = c * per + p;
            hi[idx] = (z >> 8) as u8;
            lo[idx] = z as u8;
            nw[c] = north;
            west[c] = v;
            prev[c] = v;
        }
        p += 1;
        for x in 1..width {
            let base = x * CH;
            for c in 0..CH {
                let v = u16::from_le_bytes([d[dp], d[dp + 1]]);
                dp += 2;
                let north = prev[base + c];
                let z = zig(v.wrapping_sub(predict(north, west[c], nw[c])));
                let idx = c * per + p;
                hi[idx] = (z >> 8) as u8;
                lo[idx] = z as u8;
                nw[c] = north;
                west[c] = v;
                prev[base + c] = v;
            }
            p += 1;
        }
    }
}

fn inverse_ch<const CH: usize>(plain: &[u8], width: usize, height: usize, out: &mut [u8]) {
    let row = width * CH;
    let n = plain.len() / 2;
    let per = n / CH;
    let (hi, lo) = plain.split_at(n);
    let mut prev = vec![0u16; row];
    let mut p = 0usize;
    let mut op = 0usize;
    // row 0
    {
        let mut west = [0u16; CH];
        for x in 0..width {
            let base = x * CH;
            for c in 0..CH {
                let idx = c * per + p;
                let z = (hi[idx] as u16) << 8 | lo[idx] as u16;
                let v = west[c].wrapping_add(unzig(z));
                out[op..op + 2].copy_from_slice(&v.to_le_bytes());
                op += 2;
                west[c] = v;
                prev[base + c] = v;
            }
            p += 1;
        }
    }
    // rows 1..height
    for _ in 1..height {
        let mut west = [0u16; CH];
        let mut nw = [0u16; CH];
        for c in 0..CH {
            let idx = c * per + p;
            let z = (hi[idx] as u16) << 8 | lo[idx] as u16;
            let north = prev[c];
            let v = north.wrapping_add(unzig(z));
            out[op..op + 2].copy_from_slice(&v.to_le_bytes());
            op += 2;
            nw[c] = north;
            west[c] = v;
            prev[c] = v;
        }
        p += 1;
        for x in 1..width {
            let base = x * CH;
            for c in 0..CH {
                let idx = c * per + p;
                let z = (hi[idx] as u16) << 8 | lo[idx] as u16;
                let north = prev[base + c];
                let v = predict(north, west[c], nw[c]).wrapping_add(unzig(z));
                out[op..op + 2].copy_from_slice(&v.to_le_bytes());
                op += 2;
                nw[c] = north;
                west[c] = v;
                prev[base + c] = v;
            }
            p += 1;
        }
    }
}

/// Pixels -> residual planes; None if the data is not whole rows of `width` pixels of `ch` samples.
pub fn forward(d: &[u8], width: usize, ch: usize) -> Option<Vec<u8>> {
    let row = width.checked_mul(ch)?;
    if row == 0 || !(1..=4).contains(&ch) || d.len() % (2 * row) != 0 {
        return None;
    }
    let height = d.len() / (2 * row);
    let mut out = vec![0u8; d.len()];
    match ch {
        1 => forward_ch::<1>(d, width, height, &mut out),
        2 => forward_ch::<2>(d, width, height, &mut out),
        3 => forward_ch::<3>(d, width, height, &mut out),
        4 => forward_ch::<4>(d, width, height, &mut out),
        _ => return None,
    }
    Some(out)
}

/// Residual planes -> pixels (the inverse of `forward`).
pub fn inverse(plain: &[u8], width: usize, ch: usize) -> Option<Vec<u8>> {
    let row = width.checked_mul(ch)?;
    if row == 0 || !(1..=4).contains(&ch) || plain.len() % (2 * row) != 0 {
        return None;
    }
    let height = plain.len() / (2 * row);
    let mut out = vec![0u8; plain.len()];
    match ch {
        1 => inverse_ch::<1>(plain, width, height, &mut out),
        2 => inverse_ch::<2>(plain, width, height, &mut out),
        3 => inverse_ch::<3>(plain, width, height, &mut out),
        4 => inverse_ch::<4>(plain, width, height, &mut out),
        _ => return None,
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn residual_planes_give_the_pixels_back() {
        // a gradient with edges, noise and wrap-arounds (0 / 65535 side by side), in 1, 2, 3 and 4 channels
        for ch in [1usize, 2, 3, 4] {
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
