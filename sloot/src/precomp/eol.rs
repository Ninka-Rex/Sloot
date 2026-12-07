//! CRLF text (precomp kind 17).
//!
//! Text with Windows line ends spends a byte per line on the CR and splits every line-crossing context in two
//! (`\r\n` instead of `\n`); coding the text with LF only and putting the CRs back is 0.2-0.5% smaller on Gutenberg
//! texts. Plain = the data with every CR that directly precedes an LF removed. Lone CRs stay as they are; LFs that
//! had no CR before them are listed as exceptions, so the inverse is exact for any mix of line ends.
//!
//! Recon: `[17] exceptions:var (delta of the LF's index among all LFs:var)*`.

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

/// Returns (bytes covered, plain, recon) when `d` (whole stream) is text with mostly CRLF line ends.
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if d.len() < 1024 {
        return None;
    }
    // text only: mostly printable (check the sampled prefix before scanning the whole stream for line ends)
    let step = (d.len() / 65536).max(1);
    let (mut n, mut t) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        t += (b == 9 || b == 10 || b == 13 || (32..127).contains(&b) || b >= 0xC2) as usize;
    }
    if t * 100 < n * 90 {
        return None;
    }
    let (mut lf, mut crlf) = (0usize, 0usize);
    for (i, &b) in d.iter().enumerate() {
        if b == b'\n' {
            lf += 1;
            if i > 0 && d[i - 1] == b'\r' {
                crlf += 1;
            }
        }
    }
    // the saving is ~0.02-0.045 bytes per line end against ~100 bytes of segment overhead: long, consistent files only
    if crlf < 2500 || (lf - crlf) * 100 > lf {
        return None;
    }
    let mut plain = Vec::with_capacity(d.len() - crlf);
    let mut ex = Vec::new();
    let (mut k, mut last, mut nex) = (0u64, 0u64, 0u64);
    for (i, &b) in d.iter().enumerate() {
        if b == b'\r' && d.get(i + 1) == Some(&b'\n') {
            continue;
        }
        if b == b'\n' {
            if i == 0 || d[i - 1] != b'\r' {
                put_var(&mut ex, k - last);
                last = k;
                nex += 1;
            }
            k += 1;
        }
        plain.push(b);
    }
    let mut recon = vec![17u8];
    put_var(&mut recon, nex);
    recon.extend_from_slice(&ex);
    Some((d.len(), plain, recon))
}

/// Inverse of `analyse` (recon without the kind byte).
pub fn rebuild(plain: &[u8], r: &[u8]) -> Option<Vec<u8>> {
    let mut rd = super::Rd { b: r, p: 0 };
    let n = rd.var().ok()?;
    let mut next = if n > 0 { rd.var().ok()? } else { u64::MAX };
    let mut left = n;
    let lfs = plain.iter().filter(|&&b| b == b'\n').count();
    let mut out = Vec::with_capacity(plain.len() + lfs);
    let mut k = 0u64;
    for &b in plain {
        if b == b'\n' {
            if left > 0 && k == next {
                left -= 1;
                next = if left > 0 { next + rd.var().ok()? } else { u64::MAX };
            } else {
                out.push(b'\r');
            }
            k += 1;
        }
        out.push(b);
    }
    (left == 0).then_some(out)
}
