//! PDF content streams with text drawn as outlines (precomp kind 35, a wrapper around another segment's recon).
//!
//! Some PDF writers (cairo "print to PDF", converters that outline fonts) draw every letter as a Bézier path in
//! absolute page coordinates inside its own clip rectangle: `x y w h re W n ... 262.145 168.758 m ... c ... l h`.
//! The same letter occurs thousands of times, but with absolute coordinates every copy is a different string.
//! Here the operands of the path operators (`m l c v y re`) are rewritten relative to the corner of the last
//! rectangle (the rectangle's own corner relative to the previous one), so identical letters become identical
//! strings. Prototype on 30 pages of a 158 MB PDF: xz -80% on the inflated streams.
//!
//! Exactness: numbers are fixed-point with up to 3 decimals, written canonically (no trailing zeros, no `-0`);
//! a stream whose path operands are not all canonical is left alone. Both directions tokenize the same way
//! (whitespace runs kept as they are, numbers replaced in place), so the inverse is exact by construction, and
//! every stream is checked anyway.
//!
//! Recon: `[35] + the recon of the segment it wraps` (the rebuild undoes the coordinates, then rebuilds that).

fn milli(t: &[u8]) -> Option<i64> {
    let (neg, t) = match t.first()? {
        b'-' => (true, &t[1..]),
        _ => (false, t),
    };
    let dot = t.iter().position(|&c| c == b'.');
    let (int, frac) = match dot {
        Some(k) => (&t[..k], &t[k + 1..]),
        None => (t, &t[..0]),
    };
    if int.is_empty() || int.len() > 12 || frac.len() > 3 || !int.iter().chain(frac).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut v: i64 = 0;
    for &c in int {
        v = v * 10 + (c - b'0') as i64;
    }
    let mut f: i64 = 0;
    for k in 0..3 {
        f = f * 10 + frac.get(k).map(|c| (c - b'0') as i64).unwrap_or(0);
    }
    let v = v * 1000 + f;
    Some(if neg { -v } else { v })
}

fn canon(v: i64, o: &mut Vec<u8>) {
    if v < 0 {
        o.push(b'-');
    }
    let a = v.unsigned_abs();
    o.extend_from_slice((a / 1000).to_string().as_bytes());
    let f = a % 1000;
    if f != 0 {
        let s = format!("{:03}", f);
        o.push(b'.');
        o.extend_from_slice(s.trim_end_matches('0').as_bytes());
    }
}

fn is_numlike(t: &[u8]) -> bool {
    !t.is_empty() && t.iter().all(|&c| c.is_ascii_digit() || c == b'.' || c == b'-') && t.iter().any(|c| c.is_ascii_digit())
}

fn arity(t: &[u8]) -> usize {
    match t {
        b"m" | b"l" => 2,
        b"c" => 6,
        b"v" | b"y" | b"re" => 4,
        _ => 0,
    }
}

/// Forward (`fwd`) or back. None: not a stream this applies to (a path operand is not canonical).
fn transform(d: &[u8], fwd: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(d.len());
    let mut pending: Vec<(usize, usize)> = Vec::new(); // number tokens since the last operator
    let (mut ox, mut oy) = (0i64, 0i64);
    let mut copied = 0; // d[..copied] is in out (or replaced)
    let mut i = 0;
    let n = d.len();
    let mut buf = Vec::new();
    while i < n {
        if d[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let s = i;
        while i < n && !d[i].is_ascii_whitespace() {
            i += 1;
        }
        let t = &d[s..i];
        if is_numlike(t) {
            pending.push((s, i));
            continue;
        }
        let k = arity(t);
        if k > 0 && pending.len() >= k {
            let args = &pending[pending.len() - k..];
            let mut vals = [0i64; 6];
            for (j, &(a, b)) in args.iter().enumerate() {
                let v = milli(&d[a..b])?;
                buf.clear();
                canon(v, &mut buf);
                if buf[..] != d[a..b] {
                    return None;
                }
                vals[j] = v;
            }
            // new values
            let mut nv = [0i64; 6];
            if t == b"re" {
                if fwd {
                    nv[0] = vals[0] - ox;
                    nv[1] = vals[1] - oy;
                    ox = vals[0];
                    oy = vals[1];
                } else {
                    nv[0] = vals[0] + ox;
                    nv[1] = vals[1] + oy;
                    ox = nv[0];
                    oy = nv[1];
                }
                nv[2] = vals[2];
                nv[3] = vals[3];
            } else {
                for j in 0..k {
                    let o = if j % 2 == 0 { ox } else { oy };
                    nv[j] = if fwd { vals[j] - o } else { vals[j] + o };
                }
            }
            for (j, &(a, b)) in args.iter().enumerate() {
                out.extend_from_slice(&d[copied..a]);
                canon(nv[j], &mut out);
                copied = b;
            }
        }
        pending.clear();
    }
    out.extend_from_slice(&d[copied..]);
    Some(out)
}

/// Does this inflated stream look like outlined text? (clip rectangles and curves, mostly ASCII)
fn looks(d: &[u8]) -> bool {
    if d.len() < 4096 || d[..512.min(d.len())].iter().any(|&c| c < 9 || (c > 13 && c < 32) || c > 126) {
        return false;
    }
    let mut clips = 0usize;
    let mut i = 6;
    while i < d.len() {
        if d[i] == b'n' && &d[i - 6..=i] == b" re W n" {
            clips += 1;
            i += 7;
        } else {
            i += 1;
        }
    }
    clips >= 16 && clips * 400 > d.len() / 10
}

/// Wrap the segment if it applies: (new plain, new recon).
pub fn wrap(plain: &[u8], recon: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if !looks(plain) {
        return None;
    }
    let p = transform(plain, true)?;
    if transform(&p, false)?[..] != plain[..] {
        return None;
    }
    let mut r = Vec::with_capacity(recon.len() + 1);
    r.push(35);
    r.extend_from_slice(recon);
    Some((p, r))
}

pub fn unwrap(plain: &[u8]) -> Option<Vec<u8>> {
    transform(plain, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyphs() {
        let a = b"q 75.043 22.207 14.188 15.312 re W n 0 0 0 rg 89.23 25.703 m 89.23 23.449 87.469 22.207 84.281 22.207 c h f Q\nq 175.043 22.207 14.188 15.312 re W n 0 0 0 rg 189.23 25.703 m 189.23 23.449 187.469 22.207 184.281\n 22.207 c h f Q";
        let f = transform(a, true).unwrap();
        assert_eq!(transform(&f, false).unwrap(), a.to_vec());
        let s = String::from_utf8(f).unwrap();
        // both glyphs: the same path after their rectangle
        assert!(s.contains("re W n 0 0 0 rg 14.187 3.496 m 14.187 1.242 12.426 0 9.238 0 c"));
        assert!(s.contains("100 0 14.188 15.312 re"));
        assert!(transform(b"1.50 2 m", true).is_none());
    }
}
