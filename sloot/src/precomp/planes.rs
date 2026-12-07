//! Arrays of 32-bit floats as byte planes (precomp kind 39, exp 180).
//!
//! In a little-endian float array the fourth byte of every value (sign and high exponent bits) changes slowly and
//! the first is noise; interleaved, every context mixes the two. Plain = byte 0 of every value, then byte 1, byte 2,
//! byte 3 (and the 0-3 bytes left over); rebuild interleaves them again. Taken only where a 256 KB sample codes
//! at least 1.5 % smaller as planes (fast engine level 1 both ways): a 4.2 MB table of HRTF filter coefficients
//! (Windows sysdata) went 3,127,746 -> 3,061,646 bytes under high (-2.1 %).
//!
//! Recon: `[39]`.

/// Share of 4-byte words in a sample that look like ordinary floats (exponent of magnitude 2^-30..2^30, or 0).
fn floaty(d: &[u8]) -> bool {
    let n = d.len() / 4;
    let step = (n / 16384).max(1);
    let (mut ok, mut all) = (0usize, 0usize);
    for i in (0..n).step_by(step) {
        let w = u32::from_le_bytes(d[4 * i..4 * i + 4].try_into().unwrap());
        let e = (w >> 23) & 0xFF;
        all += 1;
        ok += (w & 0x7FFF_FFFF == 0 || (97..=157).contains(&e)) as usize;
    }
    all > 0 && ok * 100 >= all * 90
}

fn split(d: &[u8]) -> Vec<u8> {
    let n = d.len() / 4 * 4;
    let mut o = Vec::with_capacity(d.len());
    for j in 0..4 {
        o.extend(d[..n].iter().skip(j).step_by(4));
    }
    o.extend_from_slice(&d[n..]);
    o
}

/// Returns (bytes covered, plain, recon) when `d` (whole stream) is a float array that codes smaller as planes.
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if d.len() < 256 << 10 || !floaty(d) {
        return None;
    }
    // a 256 KB sample from the middle, both ways
    let at = (d.len() / 2) / 4 * 4;
    let s = &d[at - (128 << 10)..at + (128 << 10)];
    // constant bytes: split(s) == s, so b == a and the 1.5 % gain test always rejects
    let b0 = s[0];
    if s.iter().all(|&b| b == b0) {
        return None;
    }
    let est = |x: &[u8]| crate::progress::quiet(|| crate::fast::compress(x, 1, None)).1.len();
    let (a, b) = (est(s), est(&split(s)));
    if b * 1000 > a * 985 {
        return None;
    }
    Some((d.len(), split(d), vec![39]))
}

pub fn rebuild(plain: &[u8]) -> Option<Vec<u8>> {
    let n = plain.len() / 4 * 4;
    let q = n / 4;
    let mut o = vec![0u8; plain.len()];
    for j in 0..4 {
        for (k, &b) in plain[j * q..(j + 1) * q].iter().enumerate() {
            o[4 * k + j] = b;
        }
    }
    o[n..].copy_from_slice(&plain[n..]);
    Some(o)
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trip() {
        let mut d = Vec::new();
        for i in 0..200_000u32 {
            d.extend_from_slice(&((i as f32 * 0.001).sin() * 0.7).to_le_bytes());
        }
        d.extend_from_slice(&[1, 2, 3]);
        let p = super::split(&d);
        assert_eq!(super::rebuild(&p).unwrap(), d);
        assert!(super::floaty(&d));
    }
}
