//! Small derivers, one function each: STL normals, PNG chunk checksums, RIFF / BMP sizes, subtitle counters.

use super::Fields;

fn u32le(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// Binary STL (3D meshes): `header:80 count:4 { normal:12 corners:36 attribute:2 }`. A triangle's normal is the
/// normalised cross product of two of its edges. Writers differ in how they round; a normal that does not come out
/// bit-identical is simply kept.
pub fn stl(f: &mut Fields) -> Option<()> {
    let n = f.len();
    let count = u32le(f.data(), 80)?;
    if count == 0 || n != 84 + 50 * count {
        return None;
    }
    for k in 0..count {
        let at = 84 + 50 * k;
        let pred = {
            let d = f.data();
            let v = |i: usize| f32::from_le_bytes(d[at + 12 + 4 * i..at + 16 + 4 * i].try_into().unwrap()) as f64;
            let (a, b) = ([v(3) - v(0), v(4) - v(1), v(5) - v(2)], [v(6) - v(0), v(7) - v(1), v(8) - v(2)]);
            let c = [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
            let len = (c[0] * c[0] + c[1] * c[1] + c[2] * c[2]).sqrt();
            let mut p = [0u8; 12];
            if len > 0.0 && len.is_finite() {
                for i in 0..3 {
                    p[4 * i..4 * i + 4].copy_from_slice(&((c[i] / len) as f32).to_le_bytes());
                }
            }
            p
        };
        f.same(at, &pred);
    }
    Some(())
}

/// PNG: the CRC-32 that ends every chunk (type + data). `IDAT` chunks are left to the PNG unwrapper, which
/// regenerates theirs. PNGs are looked for anywhere in the data (icons inside programs, images inside documents).
pub fn png(f: &mut Fields) -> Option<()> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    let n = f.len();
    let mut found = false;
    let mut p = 0;
    while p + 8 + 12 <= n {
        let at = match memchr::memmem::find(&f.data()[p..], SIG) {
            Some(k) => p + k,
            None => break,
        };
        let mut q = at + 8;
        loop {
            let (len, idat, end, crc) = {
                let d = f.data();
                let Some(h) = d.get(q..q + 8) else { break };
                let len = u32::from_be_bytes(h[..4].try_into().unwrap()) as usize;
                if !h[4..8].iter().all(|b| b.is_ascii_alphabetic()) || len > n || q + 12 + len > n {
                    break;
                }
                (len, &h[4..8] == b"IDAT", &h[4..8] == b"IEND", crate::container::crc32(&d[q + 4..q + 8 + len]))
            };
            if !idat {
                f.be(q + 8 + len, 4, crc as u64);
                found = true;
            }
            q += 12 + len;
            if end {
                break;
            }
        }
        p = q.max(at + 8);
    }
    found.then_some(())
}

/// RIFF files (WAV, AVI, WebP): the size after `RIFF` is the file length minus 8, and a WAV's `data` chunk runs to
/// the end of the file. BMP: the size field is the file length.
pub fn sizes(f: &mut Fields) -> Option<()> {
    let n = f.len();
    let head: [u8; 12] = f.data().get(..12)?.try_into().ok()?;
    if &head[..4] == b"RIFF" && head[8..12].iter().all(|b| b.is_ascii_alphanumeric() || *b == b' ') {
        f.le(4, 4, (n - 8) as u64);
        // WAV: the `data` chunk runs to the end of the file (the chunks before it are walked by their sizes)
        if &head[8..12] == b"WAVE" {
            let mut p = 12;
            while p + 8 <= n {
                if &f.data()[p..p + 4] == b"data" {
                    f.le(p + 4, 4, (n - p - 8) as u64);
                    break;
                }
                let size = u32le(f.data(), p + 4)?;
                p += 8 + size + (size & 1);
            }
        }
        return Some(());
    }
    if &head[..2] == b"BM" && u32le(&head, 6)? == 0 && n >= 54 {
        f.le(2, 4, n as u64);
        return Some(());
    }
    None
}

/// SubRip subtitles (`.srt`): the counter line above every `00:00:00,000 --> 00:00:00,000` line counts 1, 2, 3...
pub fn srt(f: &mut Fields) -> Option<()> {
    let n = f.len();
    if n > 16 << 20 {
        return None;
    }
    let is_time = |l: &[u8]| l.len() >= 29 && &l[12..17] == b" --> " && l[2] == b':' && l[5] == b':' && l[8] == b',' && l[..2].iter().all(|b| b.is_ascii_digit());
    // (start, end) of every line, without its line end
    let mut lines = Vec::new();
    {
        let d = f.data();
        let mut s = if d.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 };
        while s < n {
            let e = d[s..].iter().position(|&b| b == b'\n').map(|k| s + k).unwrap_or(n);
            let t = if e > s && d[e - 1] == b'\r' { e - 1 } else { e };
            lines.push((s, t));
            s = e + 1;
        }
    }
    let mut cues = Vec::new();
    {
        let d = f.data();
        for w in lines.windows(2) {
            let (a, b) = (w[0], w[1]);
            // the counter may be blanked already: digits or NULs
            if is_time(&d[b.0..b.1]) && (1..=7).contains(&(a.1 - a.0)) && d[a.0..a.1].iter().all(|&c| c.is_ascii_digit() || c == 0) {
                cues.push(a);
            }
        }
    }
    if cues.len() < 3 {
        return None;
    }
    for (k, (s, e)) in cues.into_iter().enumerate() {
        f.dec(s, e - s, k as u64 + 1);
    }
    Some(())
}
