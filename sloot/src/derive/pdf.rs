//! PDF: numbers that restate where things are.
//!
//! * **Cross-reference table** (`xref`): for every object a 10-digit file offset. The object is right there in the
//!   file as `<number> <generation> obj`, so the offset is the position of that text.
//! * **`startxref`**: the offset of the cross-reference section (the `xref` keyword, or the last object when the
//!   file uses a cross-reference stream).
//! * **`/Length`** of a stream: the number of bytes between `stream` and `endstream`.
//!
//! A field's extent is found without reading its digits (fixed width, or the run of digit-or-NUL bytes), because
//! a blanked field holds NUL bytes.

use super::Fields;

fn find(d: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
    if from >= d.len() {
        return None;
    }
    let first = pat[0];
    let mut i = from;
    while let Some(k) = d[i..].iter().position(|&b| b == first) {
        let p = i + k;
        if d[p..].starts_with(pat) {
            return Some(p);
        }
        i = p + 1;
    }
    None
}

fn ws(b: u8) -> bool {
    matches!(b, b' ' | b'\r' | b'\n' | b'\t' | 0x0C)
}

/// Run of ASCII digits ending just before `end`; returns (start, value).
fn digits_back(d: &[u8], end: usize) -> Option<(usize, u64)> {
    let mut s = end;
    while s > 0 && d[s - 1].is_ascii_digit() && end - s < 10 {
        s -= 1;
    }
    if s == end {
        return None;
    }
    Some((s, d[s..end].iter().fold(0u64, |a, &b| a * 10 + (b - b'0') as u64)))
}

/// Run of ASCII digits at `at`; returns (end, value).
fn digits_fwd(d: &[u8], at: usize) -> Option<(usize, u64)> {
    let n = d[at..].iter().take(10).take_while(|b| b.is_ascii_digit()).count();
    (n > 0).then(|| (at + n, d[at..at + n].iter().fold(0u64, |a, &b| a * 10 + (b - b'0') as u64)))
}

/// Extent of a number field that may be blanked: the run of digit or NUL bytes at `at` (1..=10 bytes).
fn field_run(d: &[u8], at: usize) -> Option<usize> {
    let n = d[at..].iter().take(11).take_while(|&&b| b.is_ascii_digit() || b == 0).count();
    (1..=10).contains(&n).then_some(n)
}

pub fn run(f: &mut Fields) -> Option<()> {
    let n = f.len();
    let base = find(&f.data()[..n.min(1024)], 0, b"%PDF-")?;
    // every `<num> <gen> obj` in the file: (num, gen, offset)
    let mut objs: Vec<(u64, u64, usize)> = Vec::new();
    {
        let d = f.data();
        let mut i = base;
        while let Some(p) = find(d, i, b" obj") {
            i = p + 4;
            let Some((gs, gen)) = digits_back(d, p) else { continue };
            if gs == 0 || d[gs - 1] != b' ' {
                continue;
            }
            let Some((ns, num)) = digits_back(d, gs - 1) else { continue };
            if ns > 0 && !ws(d[ns - 1]) {
                continue;
            }
            objs.push((num, gen, ns));
        }
    }
    if objs.is_empty() {
        return None;
    }
    let mut by_num = objs.clone();
    by_num.sort();
    // the definition of `num gen` in force at file position `before`: the last one before it, else the first
    let lookup = |num: u64, gen: u64, before: usize| -> Option<usize> {
        let lo = by_num.partition_point(|o| (o.0, o.1) < (num, gen));
        let hi = by_num.partition_point(|o| (o.0, o.1) <= (num, gen));
        let c = &by_num[lo..hi];
        c.iter().rev().find(|o| o.2 < before).or(c.first()).map(|o| o.2)
    };
    // cross-reference tables
    let mut tables: Vec<usize> = Vec::new();
    let mut i = base;
    loop {
        let (p, mut q) = {
            let d = f.data();
            let Some(p) = find(d, i, b"xref") else { break };
            (p, p + 4)
        };
        i = p + 4;
        if p >= 5 && &f.data()[p - 5..p] == b"start" {
            continue;
        }
        tables.push(p);
        loop {
            // subsection header `first count`, then count entries of 20 bytes
            let (first, count, at) = {
                let d = f.data();
                while q < n && ws(d[q]) {
                    q += 1;
                }
                let Some((e1, first)) = digits_fwd(d, q) else { break };
                if e1 >= n || d[e1] != b' ' {
                    break;
                }
                let Some((mut e2, count)) = digits_fwd(d, e1 + 1) else { break };
                while e2 < n && matches!(d[e2], b' ' | b'\r' | b'\n') {
                    e2 += 1;
                }
                (first, count as usize, e2)
            };
            if count == 0 || at + 20 * count > n {
                break;
            }
            // layout check on the bytes that are not the offset
            let ok = {
                let d = f.data();
                (0..count).all(|k| {
                    let e = &d[at + 20 * k..at + 20 * k + 20];
                    e[10] == b' ' && e[11..16].iter().all(|b| b.is_ascii_digit()) && e[16] == b' ' && matches!(e[17], b'n' | b'f')
                })
            };
            if !ok {
                break;
            }
            for k in 0..count {
                let e = at + 20 * k;
                let (used, gen) = {
                    let d = f.data();
                    (d[e + 17] == b'n', d[e + 11..e + 16].iter().fold(0u64, |a, &b| a * 10 + (b - b'0') as u64))
                };
                if used {
                    if let Some(o) = lookup(first + k as u64, gen, p) {
                        f.dec(e, 10, (o - base) as u64);
                    }
                }
            }
            q = at + 20 * count;
            i = q;
        }
    }
    // startxref
    let mut i = base;
    loop {
        let (at, len, pos) = {
            let d = f.data();
            let Some(p) = find(d, i, b"startxref") else { break };
            i = p + 9;
            let mut at = p + 9;
            while at < n && ws(d[at]) {
                at += 1;
            }
            if at >= n {
                break;
            }
            let Some(len) = field_run(d, at) else { continue };
            (at, len, p)
        };
        // the section it points to: the last table before it, or the last object (a cross-reference stream)
        let t = tables.iter().rev().find(|&&t| t < pos).copied();
        let o = objs.iter().rev().find(|o| o.2 < pos).map(|o| o.2);
        let prev_start = {
            let d = f.data();
            d[..pos].windows(9).rposition(|w| w == b"startxref")
        };
        let target = match (t, o) {
            (Some(t), _) if prev_start.is_none_or(|s| t > s) => Some(t),
            (_, Some(o)) => Some(o),
            (Some(t), None) => Some(t),
            _ => None,
        };
        if let Some(t) = target {
            f.dec(at, len, (t - base) as u64);
        }
    }
    // /Length of streams
    let mut i = base;
    loop {
        let (at, len, pred, next) = {
            let d = f.data();
            let Some(p) = find(d, i, b"/Length") else { break };
            i = p + 7;
            let mut at = p + 7;
            while at < n && ws(d[at]) {
                at += 1;
            }
            if at >= n {
                break;
            }
            let Some(len) = field_run(d, at) else { continue };
            // an indirect length (`12 0 R`) is not a field
            let mut q = at + len;
            while q < n && ws(d[q]) {
                q += 1;
            }
            if q >= n || d[q].is_ascii_digit() {
                continue;
            }
            // the stream that follows, within the same object
            let lim = (q + 4096).min(n);
            let Some(s) = find(&d[..lim], q, b"stream") else { continue };
            if find(&d[..s], q, b"endobj").is_some() {
                continue;
            }
            let start = match d.get(s + 6..s + 8) {
                Some(b"\r\n") => s + 8,
                Some(&[b'\n', _]) => s + 7,
                _ => continue,
            };
            let Some(e) = find(d, start, b"endstream") else { continue };
            // the end-of-line before `endstream` is not part of the data
            let body = &d[start..e];
            let trim = if body.ends_with(b"\r\n") {
                2
            } else if body.ends_with(b"\n") || body.ends_with(b"\r") {
                1
            } else {
                0
            };
            (at, len, (e - start - trim) as u64, e + 9)
        };
        f.dec(at, len, pred);
        i = next;
    }
    Some(())
}
