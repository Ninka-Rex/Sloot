//! Base64 blocks (precomp kind 24).
//!
//! Mail attachments (MIME), data: URIs in HTML / CSS / SVG / JSON, PEM certificates and keys, embedded resources
//! in XML: binary data spelled with 64 characters, 4 output bytes per 3 input bytes, usually an already compressed
//! file. The plain stream is the decoded binary, which is a quarter smaller and goes through the format scanner
//! again (a JPEG or PNG inside is then coded by its own model).
//!
//! Only canonical runs are taken, so the inverse needs three numbers: the standard alphabet, `=` padding at the
//! end only, zero padding bits, and either one line or lines of one fixed length (a multiple of 4) with one kind
//! of line end. Runs that are plain hexadecimal or too short stay text.
//!
//! Recon: `[24] eol(0 none, 1 LF, 2 CRLF) line_len:var`.

use super::put_var;

const MIN_CHARS: usize = 1024;

#[inline(always)]
fn val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[inline(always)]
pub fn is_char(c: u8) -> bool {
    val(c).is_some()
}

/// A base64 run at the start of `w`: (bytes covered, plain, recon).
pub fn analyse(w: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if w.len() < MIN_CHARS || !w[..64].iter().all(|&c| is_char(c)) {
        return None;
    }
    let first = w.iter().position(|&c| !is_char(c)).unwrap_or(w.len());
    let (eol, el): (u8, usize) = if w[first..].starts_with(b"\r\n") {
        (2, 2)
    } else if w[first..].starts_with(b"\n") {
        (1, 1)
    } else {
        (0, 0)
    };
    // lines of `first` characters while they last; the final one may be shorter and carries the padding
    let mut chars: Vec<u8> = Vec::new();
    let mut p = 0;
    let mut used;
    loop {
        let n = w[p..].iter().take(first).position(|&c| !is_char(c)).unwrap_or(first.min(w.len() - p));
        chars.extend_from_slice(&w[p..p + n]);
        p += n;
        used = p;
        if n < first || eol == 0 || first % 4 != 0 || !w[p..].starts_with(if eol == 2 { b"\r\n" as &[u8] } else { b"\n" }) || !w.get(p + el).is_some_and(|&c| is_char(c)) {
            break;
        }
        p += el;
    }
    // padding
    let pad = (4 - chars.len() % 4) % 4;
    if pad == 3 {
        return None;
    }
    if pad > 0 {
        if w.len() < used + pad || w[used..used + pad].iter().any(|&c| c != b'=') {
            return None;
        }
        // the padding must not overflow the last line
        if eol != 0 && chars.len() % first + pad > first {
            return None;
        }
        used += pad;
    }
    if chars.len() < MIN_CHARS {
        return None;
    }
    // hexadecimal and other narrow alphabets are text, not base64
    let wide = chars.iter().filter(|&&c| !c.is_ascii_hexdigit()).count();
    if wide * 4 < chars.len() {
        return None;
    }
    let mut plain = Vec::with_capacity(chars.len() / 4 * 3 + 3);
    for q in chars.chunks(4) {
        let mut v = 0u32;
        for (k, &c) in q.iter().enumerate() {
            v |= (val(c)? as u32) << (18 - 6 * k);
        }
        let nb = q.len() * 6 / 8;
        if v & ((1 << (24 - 8 * nb)) - 1) != 0 {
            return None; // padding bits set: not canonical
        }
        plain.extend_from_slice(&v.to_be_bytes()[1..1 + nb]);
    }
    let mut recon = vec![24u8, eol];
    put_var(&mut recon, if eol == 0 { 0 } else { first as u64 });
    Some((used, plain, recon))
}

/// Inverse of `analyse` (recon with the kind byte).
pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let eol = *recon.get(1)?;
    let mut r = super::Rd { b: recon, p: 2 };
    let line = r.var().ok()? as usize;
    if eol > 2 || (eol != 0 && line == 0) {
        return None;
    }
    let mut out = Vec::with_capacity(plain.len() / 3 * 4 + plain.len() / 48 + 8);
    let mut col = 0;
    let mut push = |out: &mut Vec<u8>, c: u8| {
        if eol != 0 && col == line {
            out.extend_from_slice(if eol == 2 { b"\r\n" } else { b"\n" });
            col = 0;
        }
        out.push(c);
        col += 1;
    };
    for q in plain.chunks(3) {
        let mut b = [0u8; 3];
        b[..q.len()].copy_from_slice(q);
        let v = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for k in 0..4 {
            if k <= q.len() {
                push(&mut out, A[(v >> (18 - 6 * k) & 63) as usize]);
            } else {
                push(&mut out, b'=');
            }
        }
    }
    Some(out)
}
