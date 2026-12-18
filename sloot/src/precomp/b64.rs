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
//! Recon: `[24] eol(0 none, 1 LF, 2 CRLF, 3 the XML character reference "&#xA;") line_len:var`. The last one is how
//! XMP metadata spells the line ends of its base64 thumbnails (exp 320: PDFs from layout programs carry one per
//! placed image, a JPEG each).

use super::put_var;

const MIN_CHARS: usize = 1024;

/// The line end of each kind (`eol`).
fn eol_bytes(eol: u8) -> &'static [u8] {
    match eol {
        1 => b"\n",
        2 => b"\r\n",
        3 => b"&#xA;",
        _ => b"",
    }
}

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

/// The scan's memory of the last run of lines it turned down. The scan tries again at each later line start of such
/// a run (it follows a line end), and each try walked every line after it: a file of hexadecimal hashes, one per
/// line, cost the square of its line count (hours for 10 MB). Those tries are answered from here, with the answer
/// the walk would give: from a later line start the run ends at the same place, with the same padding and last
/// bits, and only the character count and the share of non-hexadecimal characters change (kept per line).
#[derive(Default)]
pub struct Rejected {
    /// where the run starts in the scanned data, the line step (characters and line end), characters per line
    at: usize,
    step: usize,
    first: usize,
    /// non-hexadecimal characters before each line a later try may start at (all lines but the last)
    wide_before: Vec<u32>,
    chars: usize,
    wide: usize,
    /// turned down for a reason every later start shares (the padding or the last bits)
    always: bool,
}

/// A base64 run at `data[i..]`: (bytes covered, plain, recon). `memo` is the scan's own, used only with the same data.
pub fn analyse_at(data: &[u8], i: usize, memo: &mut Rejected) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if memo.step > 0 && i > memo.at && (i - memo.at) % memo.step == 0 {
        let k = (i - memo.at) / memo.step;
        if k < memo.wide_before.len() {
            if memo.always {
                return None;
            }
            let chars = memo.chars - k * memo.first;
            let wide = memo.wide - memo.wide_before[k] as usize;
            if chars < MIN_CHARS || wide * 4 < chars {
                return None;
            }
        }
    }
    match walk(&data[i..]) {
        Ok(v) => Some(v),
        Err(r) => {
            if let Some(r) = r {
                *memo = Rejected { at: i, ..r };
            }
            None
        }
    }
}

/// A base64 run at the start of `w`: (bytes covered, plain, recon). Turned down after its lines were walked: what the
/// walk saw (its position not set); at once: None.
fn walk(w: &[u8]) -> Result<(usize, Vec<u8>, Vec<u8>), Option<Rejected>> {
    if w.len() < MIN_CHARS || !w[..64].iter().all(|&c| is_char(c)) {
        return Err(None);
    }
    let first = w.iter().position(|&c| !is_char(c)).unwrap_or(w.len());
    let eol = (1..=3).find(|&e| w[first..].starts_with(eol_bytes(e))).unwrap_or(0);
    let el = eol_bytes(eol).len();
    // lines of `first` characters while they last; the final one may be shorter and carries the padding
    let mut chars: Vec<u8> = Vec::new();
    let (mut wide, mut wide_before) = (0usize, Vec::new());
    let mut p = 0;
    let mut used;
    loop {
        let n = w[p..].iter().take(first).position(|&c| !is_char(c)).unwrap_or(first.min(w.len() - p));
        wide_before.push(wide as u32);
        wide += w[p..p + n].iter().filter(|c| !c.is_ascii_hexdigit()).count();
        chars.extend_from_slice(&w[p..p + n]);
        p += n;
        used = p;
        if n < first || eol == 0 || first % 4 != 0 || !w[p..].starts_with(eol_bytes(eol)) || !w.get(p + el).is_some_and(|&c| is_char(c)) {
            break;
        }
        p += el;
    }
    // (a try at the last line walks only that line; counts past 4 G are not kept)
    wide_before.pop();
    if wide > u32::MAX as usize {
        wide_before.clear();
    }
    let seen = |always: bool, wide_before: Vec<u32>| Rejected { at: 0, step: first + el, first, wide_before, chars: chars.len(), wide, always };
    // padding
    let pad = (4 - chars.len() % 4) % 4;
    if pad == 3 {
        return Err(Some(seen(true, wide_before)));
    }
    if pad > 0 {
        if w.len() < used + pad || w[used..used + pad].iter().any(|&c| c != b'=') {
            return Err(Some(seen(true, wide_before)));
        }
        // the padding must not overflow the last line
        if eol != 0 && chars.len() % first + pad > first {
            return Err(Some(seen(true, wide_before)));
        }
        used += pad;
    }
    // too short, or hexadecimal and other narrow alphabets: text, not base64
    if chars.len() < MIN_CHARS || wide * 4 < chars.len() {
        return Err(Some(seen(false, wide_before)));
    }
    let mut plain = Vec::with_capacity(chars.len() / 4 * 3 + 3);
    for q in chars.chunks(4) {
        let mut v = 0u32;
        for (k, &c) in q.iter().enumerate() {
            v |= (val(c).ok_or(None::<Rejected>)? as u32) << (18 - 6 * k);
        }
        let nb = q.len() * 6 / 8;
        if v & ((1 << (24 - 8 * nb)) - 1) != 0 {
            return Err(Some(seen(true, wide_before))); // padding bits set: not canonical
        }
        plain.extend_from_slice(&v.to_be_bytes()[1..1 + nb]);
    }
    let mut recon = vec![24u8, eol];
    put_var(&mut recon, if eol == 0 { 0 } else { first as u64 });
    Ok((used, plain, recon))
}

/// Inverse of `analyse_at` (recon with the kind byte).
pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let eol = *recon.get(1)?;
    let mut r = super::Rd { b: recon, p: 2 };
    let line = r.var().ok()? as usize;
    if eol > 3 || (eol != 0 && line == 0) {
        return None;
    }
    let mut out = Vec::with_capacity(plain.len() / 3 * 4 + plain.len() / 48 + 8);
    let mut col = 0;
    let mut push = |out: &mut Vec<u8>, c: u8| {
        if eol != 0 && col == line {
            out.extend_from_slice(eol_bytes(eol));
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs with each kind of line end (and none) come back from their plain data, padding included.
    #[test]
    fn runs_round_trip() {
        for (eol, line) in [(0u8, 0usize), (1, 76), (2, 64), (3, 76)] {
            for len in [3000usize, 3001, 3002] {
                let plain: Vec<u8> = (0..len as u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
                let mut recon = vec![24u8, eol];
                put_var(&mut recon, line as u64);
                let text = rebuild(&plain, &recon).unwrap();
                assert!(text.iter().all(|&c| is_char(c) || c == b'=' || b"\r\n&#xA;".contains(&c)));
                let mut padded = text.clone();
                padded.extend_from_slice(b"<");
                let (used, p2, r2) = analyse_at(&padded, 0, &mut Rejected::default()).unwrap();
                assert_eq!((used, &p2, &r2), (text.len(), &plain, &recon), "eol {eol} len {len}");
            }
        }
    }
}
