//! Columnar transposition for uniform delimited tables: CSV, TSV, PSV, semicolon (precomp kind 41).
//!
//! Groups identical columns consecutively, separated by `\n` per cell, so date/numeric series, categories, and empty
//! cells line up within each column across fastest through ultra. Quotes (`"..."` with `""` escapes) are respected;
//! CRLF vs LF line endings are preserved bit-exactly.
//!
//! Recon: `[41, 1, sep, crlf(0|1), ncols:var, nrows:var, head_len:var, tail_len:var]`.

use crate::container::{put_var, Rd};

fn is_texty(d: &[u8]) -> bool {
    let step = (d.len() / 16384).max(1);
    let (mut n, mut ok) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        ok += (b == 9 || b == 10 || b == 13 || b >= 0x20) as usize;
    }
    n > 0 && ok * 100 >= n * 98
}

/// Split one single-line CSV row outside `"..."` quotes (handling `""` escapes).
fn split_row<'a>(line: &'a [u8], sep: u8, out: &mut Vec<&'a [u8]>) -> bool {
    out.clear();
    let mut in_q = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < line.len() {
        let b = line[i];
        if b == b'"' {
            if in_q && line.get(i + 1) == Some(&b'"') {
                i += 2;
                continue;
            }
            in_q = !in_q;
        } else if b == sep && !in_q {
            out.push(&line[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if in_q {
        return false;
    }
    out.push(&line[start..]);
    true
}

/// Line boundaries `(start, content_end, full_end, is_crlf)` over `d`.
fn scan_lines(d: &[u8]) -> Vec<(usize, usize, usize, bool)> {
    let mut lines = Vec::new();
    let mut s = 0usize;
    for pos in memchr::memchr_iter(b'\n', d) {
        let crlf = pos > s && d[pos - 1] == b'\r';
        let cend = if crlf { pos - 1 } else { pos };
        if d[s..cend].contains(&b'\r') {
            return Vec::new();
        }
        lines.push((s, cend, pos + 1, crlf));
        s = pos + 1;
    }
    if s < d.len() {
        if d[s..].contains(&b'\r') {
            return Vec::new();
        }
        lines.push((s, d.len(), d.len(), false));
    }
    lines
}

pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if d.len() < (16 << 10) || !is_texty(d) {
        return None;
    }
    let lines = scan_lines(d);
    if lines.len() < 36 {
        return None;
    }
    let full_lines = lines.iter().take_while(|x| x.2 > x.1).count();
    if full_lines < 32 {
        return None;
    }
    let crlf_cnt = lines[..full_lines].iter().filter(|x| x.3).count();
    let crlf = crlf_cnt * 2 >= full_lines;

    let mut cells = Vec::new();
    let mut best: Option<(u8, usize, usize, usize)> = None; // (sep, ncols, r_start, r_end)
    for &sep in &[b',', b'\t', b'|', b';'] {
        // Sample first 24 and middle 24 full lines to find candidate mode column count.
        let mut counts = Vec::with_capacity(48);
        for idx in (0..24.min(full_lines)).chain((full_lines / 2)..(full_lines / 2 + 24).min(full_lines)) {
            let (a, b, _, is_c) = lines[idx];
            if is_c == crlf && split_row(&d[a..b], sep, &mut cells) && cells.len() >= 4 {
                counts.push(cells.len());
            }
        }
        if counts.len() < 24 {
            continue;
        }
        counts.sort_unstable();
        let mode = counts[counts.len() / 2];
        if counts.iter().filter(|&&c| c == mode).count() * 100 < counts.len() * 80 {
            continue;
        }
        // Find longest contiguous run of full lines matching exact `(mode, crlf)`.
        let (mut bs, mut be, mut cur_s) = (0usize, 0usize, 0usize);
        let mut in_run = false;
        for idx in 0..full_lines {
            let (a, b, _, is_c) = lines[idx];
            let ok = is_c == crlf && split_row(&d[a..b], sep, &mut cells) && cells.len() == mode;
            if ok {
                if !in_run {
                    cur_s = idx;
                    in_run = true;
                }
            } else if in_run {
                if idx - cur_s > be - bs {
                    bs = cur_s;
                    be = idx;
                }
                in_run = false;
            }
        }
        if in_run && full_lines - cur_s > be - bs {
            bs = cur_s;
            be = full_lines;
        }
        if be - bs >= 32 {
            let span = lines[be - 1].2 - lines[bs].0;
            if span * 100 >= d.len() * 80 && best.is_none_or(|x| span > lines[x.3 - 1].2 - lines[x.2].0) {
                best = Some((sep, mode, bs, be));
                if span * 100 >= d.len() * 98 {
                    break;
                }
            }
        }
    }
    let (sep, ncols, r_start, r_end) = best?;
    let nrows = r_end - r_start;
    let head_len = lines[r_start].0;
    let body_end = lines[r_end - 1].2;
    let tail_len = d.len() - body_end;

    let mut cols: Vec<Vec<&[u8]>> = vec![Vec::with_capacity(nrows); ncols];
    for &(a, b, _, _) in &lines[r_start..r_end] {
        if !split_row(&d[a..b], sep, &mut cells) || cells.len() != ncols {
            return None;
        }
        for (c, &cell) in cells.iter().enumerate() {
            cols[c].push(cell);
        }
    }

    let mut plain = Vec::with_capacity(d.len() + 32);
    plain.extend_from_slice(&d[..head_len]);
    for col in &cols {
        for &cell in col {
            plain.extend_from_slice(cell);
            plain.push(b'\n');
        }
    }
    plain.extend_from_slice(&d[body_end..]);

    let mut recon = vec![41u8, 1u8, sep, crlf as u8];
    put_var(&mut recon, ncols as u64);
    put_var(&mut recon, nrows as u64);
    put_var(&mut recon, head_len as u64);
    put_var(&mut recon, tail_len as u64);

    Some((d.len(), plain, recon))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    if recon.len() < 4 || recon[0] != 41 || recon[1] != 1 {
        return None;
    }
    let sep = recon[2];
    let crlf = match recon[3] {
        0 => false,
        1 => true,
        _ => return None,
    };
    let mut r = Rd::new(&recon[4..]);
    let ncols = r.var().ok()? as usize;
    let nrows = r.var().ok()? as usize;
    let head_len = r.var().ok()? as usize;
    let tail_len = r.var().ok()? as usize;
    if !r.done() || ncols == 0 || nrows == 0 || head_len.checked_add(tail_len)? > plain.len() {
        return None;
    }
    let body = &plain[head_len..plain.len() - tail_len];
    // (each cell ends with a newline in the body: a count beyond its length is damaged, and is not reserved)
    let ncells = ncols.checked_mul(nrows).filter(|&n| n <= body.len())?;
    let mut cells: Vec<&[u8]> = Vec::with_capacity(ncells);
    let mut s = 0usize;
    for pos in memchr::memchr_iter(b'\n', body) {
        cells.push(&body[s..pos]);
        s = pos + 1;
        if cells.len() > ncells {
            return None;
        }
    }
    if cells.len() != ncells || s != body.len() {
        return None;
    }
    let mut out = Vec::with_capacity(plain.len() + if crlf { nrows } else { 0 });
    out.extend_from_slice(&plain[..head_len]);
    for row in 0..nrows {
        for col in 0..ncols {
            if col > 0 {
                out.push(sep);
            }
            out.extend_from_slice(cells[col * nrows + row]);
        }
        if crlf {
            out.push(b'\r');
        }
        out.push(b'\n');
    }
    out.extend_from_slice(&plain[plain.len() - tail_len..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A damaged cell count is refused before anything is reserved for it.
    #[test]
    fn a_cell_count_beyond_the_body_is_refused() {
        let mut recon = vec![41, 1, b',', 0];
        for v in [1u64 << 31, 1 << 31, 0, 0] {
            crate::container::put_var(&mut recon, v);
        }
        assert!(rebuild(b"a
b
", &recon).is_none());
    }

    #[test]
    fn round_trip_csv() {
        for crlf in [false, true] {
            let nl = if crlf { "\r\n" } else { "\n" };
            let mut raw = format!("# metadata comment line{nl}date,city,temp,lat,lon{nl}");
            for i in 0..420 {
                raw.push_str(&format!("2025-01-{:02},\"Seattle, WA\",{},47.{:04},-122.{:04}{nl}", 1 + (i % 28), 40 + (i % 15), (i * 17) % 10000, (i * 23) % 10000));
            }
            raw.push_str("# footer");
            let d = raw.as_bytes();
            let (used, plain, recon) = analyse(d).expect("should transpose");
            assert_eq!(used, d.len());
            assert_eq!(rebuild(&plain, &recon).as_deref(), Some(d));
        }
    }
}
