//! .NET metadata tables (precomp kind 18).
//!
//! A .NET assembly keeps its type system in the `#~` stream: up to 45 tables of fixed-size rows whose layout follows
//! exactly from the stream header (ECMA-335 II.22: column kinds, heap index sizes from HeapSizes, table index and
//! coded index sizes from the row counts). Many columns are sorted keys or "list start" indices (TypeDef.MethodList,
//! MethodDef.ParamList, Constant.Parent, MethodSemantics.Association, MethodDef.RVA ...): as raw 2-4 byte values they
//! look random to a byte model, as differences from the row above they are mostly tiny. The transform keeps the
//! row-major layout (row-to-row structure is what the CM's record contexts use; transposing columns was worse) and
//! replaces the columns where it pays by the difference from the previous row, mod 2^(8 width). Same length.
//!
//! Columns are chosen by a byte-level estimate (sum over the value's bytes of the entropy of each byte given the same
//! byte of the row above, plus a cost per distinct pair): whole-value entropy picked string-index columns whose raw
//! high bytes a CM predicts well (netstandard +3%).
//!
//! Segment = the whole file, in place (the tables stay in the context of the rest of the assembly); the stream is
//! renamed `#~` -> `#d` in the plain data, so a nested scan does not transform it again and the decoder finds it.
//! Recon: `[18] ncols:var flags:ceil(ncols/8)` (bit set = delta-coded column, in table/column order).

#[derive(Clone, Copy, PartialEq)]
enum C {
    U2,
    U4,
    Str,
    Guid,
    Blob,
    T(u8),          // index into table
    Ci(&'static [u8]), // coded index (255 = unused tag)
}
use C::*;

const TDOR: &[u8] = &[0x02, 0x01, 0x1B];
const HCONST: &[u8] = &[0x04, 0x08, 0x17];
const HCA: &[u8] = &[0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B];
const HFM: &[u8] = &[0x04, 0x08];
const HDS: &[u8] = &[0x02, 0x06, 0x20];
const MRP: &[u8] = &[0x02, 0x01, 0x1A, 0x06, 0x1B];
const HSEM: &[u8] = &[0x14, 0x17];
const MDOR: &[u8] = &[0x06, 0x0A];
const MFWD: &[u8] = &[0x04, 0x06];
const IMPL: &[u8] = &[0x26, 0x23, 0x27];
const CAT: &[u8] = &[255, 255, 0x06, 0x0A, 255];
const RSCOPE: &[u8] = &[0x00, 0x1A, 0x23, 0x01];
const TOMD: &[u8] = &[0x02, 0x06];

fn cols(t: usize) -> Option<&'static [C]> {
    Some(match t {
        0x00 => &[U2, Str, Guid, Guid, Guid],
        0x01 => &[Ci(RSCOPE), Str, Str],
        0x02 => &[U4, Str, Str, Ci(TDOR), T(0x04), T(0x06)],
        0x03 => &[T(0x04)],
        0x04 => &[U2, Str, Blob],
        0x05 => &[T(0x06)],
        0x06 => &[U4, U2, U2, Str, Blob, T(0x08)],
        0x07 => &[T(0x08)],
        0x08 => &[U2, U2, Str],
        0x09 => &[T(0x02), Ci(TDOR)],
        0x0A => &[Ci(MRP), Str, Blob],
        0x0B => &[U2, Ci(HCONST), Blob],
        0x0C => &[Ci(HCA), Ci(CAT), Blob],
        0x0D => &[Ci(HFM), Blob],
        0x0E => &[U2, Ci(HDS), Blob],
        0x0F => &[U2, U4, T(0x02)],
        0x10 => &[U4, T(0x04)],
        0x11 => &[Blob],
        0x12 => &[T(0x02), T(0x14)],
        0x13 => &[T(0x14)],
        0x14 => &[U2, Str, Ci(TDOR)],
        0x15 => &[T(0x02), T(0x17)],
        0x16 => &[T(0x17)],
        0x17 => &[U2, Str, Blob],
        0x18 => &[U2, T(0x06), Ci(HSEM)],
        0x19 => &[T(0x02), Ci(MDOR), Ci(MDOR)],
        0x1A => &[Str],
        0x1B => &[Blob],
        0x1C => &[U2, Ci(MFWD), Str, T(0x1A)],
        0x1D => &[U4, T(0x04)],
        0x1E => &[U4, U4],
        0x1F => &[U4],
        0x20 => &[U4, U2, U2, U2, U2, U4, Blob, Str, Str],
        0x21 => &[U4],
        0x22 => &[U4, U4, U4],
        0x23 => &[U2, U2, U2, U2, U4, Blob, Str, Str, Blob],
        0x24 => &[U4, T(0x23)],
        0x25 => &[U4, U4, U4, T(0x23)],
        0x26 => &[U4, Str, Blob],
        0x27 => &[U4, U4, Str, Str, Ci(IMPL)],
        0x28 => &[U4, U4, Str, Ci(IMPL)],
        0x29 => &[T(0x02), T(0x02)],
        0x2A => &[U2, U2, Ci(TOMD), Str],
        0x2B => &[Ci(MDOR), Blob],
        0x2C => &[T(0x2A), Ci(TDOR)],
        _ => return None,
    })
}

fn rd32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn rd16(d: &[u8], o: usize) -> Option<usize> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
}

/// Schema of a `#~` stream starting at `s[0]`: (offset of the first row, [(rows, column widths)]) and the end of the
/// table data. None when the header is not understood (unknown tables, extra data, sizes out of range).
fn schema(s: &[u8]) -> Option<(usize, Vec<(usize, usize, Vec<usize>)>, usize)> {
    let hs = *s.get(6)?;
    let valid = u64::from_le_bytes(s.get(8..16)?.try_into().ok()?);
    if hs & !0x07 != 0 || valid >> 45 != 0 {
        return None;
    }
    let mut rows = [0usize; 64];
    let mut p = 24;
    for (i, r) in rows.iter_mut().enumerate() {
        if valid >> i & 1 != 0 {
            *r = rd32(s, p)? as usize;
            p += 4;
            if *r >= 1 << 24 {
                return None;
            }
        }
    }
    let heap = |b: u8| if hs & b != 0 { 4 } else { 2 };
    let width = |c: C| -> usize {
        match c {
            U2 => 2,
            U4 => 4,
            Str => heap(1),
            Guid => heap(2),
            Blob => heap(4),
            T(t) => {
                if rows[t as usize] < 65536 {
                    2
                } else {
                    4
                }
            }
            Ci(ts) => {
                let tb = usize::BITS - (ts.len() - 1).leading_zeros();
                let mx = ts.iter().filter(|&&t| t != 255).map(|&t| rows[t as usize]).max().unwrap_or(0);
                if mx < 1 << (16 - tb) {
                    2
                } else {
                    4
                }
            }
        }
    };
    let mut tabs = Vec::new();
    let mut q = p;
    for (t, &n) in rows.iter().enumerate() {
        if valid >> t & 1 == 0 {
            continue;
        }
        let w: Vec<usize> = cols(t)?.iter().map(|&c| width(c)).collect();
        q += n * w.iter().sum::<usize>();
        tabs.push((t, n, w));
    }
    (q <= s.len()).then_some((p, tabs, q))
}

/// PE sections: (virtual address, virtual extent, raw offset).
fn sections(d: &[u8]) -> Option<Vec<(u32, u32, u32)>> {
    let pe = rd32(d, 0x3c)? as usize;
    let nsec = rd16(d, pe + 6)?;
    let opt = rd16(d, pe + 20)?;
    (0..nsec)
        .map(|i| {
            let o = pe + 24 + opt + 40 * i;
            let (vs, va, rs, ra) = (rd32(d, o + 8)?, rd32(d, o + 12)?, rd32(d, o + 16)?, rd32(d, o + 20)?);
            Some((va, vs.max(rs), ra))
        })
        .collect()
}

fn r2o(secs: &[(u32, u32, u32)], r: u32) -> Option<usize> {
    secs.iter().find(|&&(va, sz, _)| va <= r && r - va < sz).map(|&(va, _, ra)| (r - va + ra) as usize)
}

/// RVA just past the IL method body at `rva` (tiny or fat header, code, extra data sections).
fn body_end(d: &[u8], secs: &[(u32, u32, u32)], rva: u32) -> Option<u32> {
    let o = r2o(secs, rva)?;
    let b = *d.get(o)?;
    if b & 3 == 2 {
        return Some(rva + 1 + (b >> 2) as u32);
    }
    if b & 3 != 3 {
        return None;
    }
    let fl = rd16(d, o)? as u32;
    let mut e = rva.checked_add((fl >> 12) * 4)?.checked_add(rd32(d, o + 4)?)?;
    if fl & 8 != 0 {
        for _ in 0..64 {
            e = e.checked_add(3)? & !3;
            let o2 = r2o(secs, e)?;
            let k = *d.get(o2)?;
            let sz = if k & 0x40 != 0 { rd32(d, o2)? >> 8 } else { *d.get(o2 + 1)? as u32 };
            if sz == 0 {
                return None;
            }
            e = e.checked_add(sz)?;
            if k & 0x80 == 0 {
                return Some(e);
            }
        }
        return None;
    }
    Some(e)
}

/// Whether a MethodDef row has an IL body (not abstract, P/Invoke, runtime / native / internal call).
fn has_body(implf: u32, fl: u32) -> bool {
    fl & 0x2400 == 0 && implf & 0x1003 == 0
}

/// Predicted RVA of a method: 0 without an IL body, else the end of the previous body, past the zero padding before
/// a 4-aligned fat header (header bytes are never 0).
fn rva_pred(d: &[u8], secs: &[(u32, u32, u32)], end: Option<u32>, implf: u32, fl: u32) -> u32 {
    if !has_body(implf, fl) {
        return 0;
    }
    let Some(mut e) = end else { return 0 };
    while e % 4 != 0 && r2o(secs, e).and_then(|o| d.get(o)) == Some(&0) {
        e += 1;
    }
    e
}

/// MethodDef.RVA as residuals from `rva_pred` (enc), or back (!enc). Bodies are read from `src` when encoding (the
/// original) and from `dst` when decoding (bodies are outside the tables, untouched). `q` = offset of the rows.
fn rva_pass(src: &[u8], dst: &mut [u8], secs: &[(u32, u32, u32)], q: usize, n: usize, rs: usize, enc: bool) -> Option<()> {
    let mut end = None;
    for r in 0..n {
        let o = q + r * rs;
        let (implf, fl) = (get(dst, o + 4, 2), get(dst, o + 6, 2));
        let rva = if enc {
            let pr = rva_pred(src, secs, end, implf, fl);
            let rva = get(src, o, 4);
            put(dst, o, 4, rva.wrapping_sub(pr));
            rva
        } else {
            let pr = rva_pred(dst, secs, end, implf, fl);
            let rva = get(dst, o, 4).wrapping_add(pr);
            put(dst, o, 4, rva);
            rva
        };
        if has_body(implf, fl) && rva != 0 {
            end = Some(body_end(if enc { src } else { dst }, secs, rva)?);
        }
    }
    Some(())
}

/// Locates the metadata stream `want` of a PE/.NET file: (offset, size, offset of its name).
fn find_tables(d: &[u8], want: &[u8]) -> Option<(usize, usize, usize)> {
    if d.get(..2)? != b"MZ" {
        return None;
    }
    let pe = rd32(d, 0x3c)? as usize;
    if d.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = rd16(d, pe + 6)?;
    let opt = rd16(d, pe + 20)?;
    let magic = rd16(d, pe + 24)?;
    let dd = pe + 24 + if magic == 0x10b { 96 } else { 112 };
    let secs = sections(d)?;
    let r2o = |r: u32| r2o(&secs, r);
    let _ = (nsec, opt);
    let cli = r2o(rd32(d, dd + 14 * 8)?)?;
    let m = r2o(rd32(d, cli + 8)?)?;
    if rd32(d, m)? != 0x424A_5342 {
        return None; // "BSJB"
    }
    let (off, sz, np) = md_stream(&d[m..], want)?;
    Some((m + off, sz, m + np))
}

/// Stream `want` of the metadata block `d` (root at d[0]): (offset, size, offset of its name).
fn md_stream(d: &[u8], want: &[u8]) -> Option<(usize, usize, usize)> {
    if rd32(d, 0)? != 0x424A_5342 {
        return None;
    }
    let vl = rd32(d, 12)? as usize;
    let mut p = 16usize.checked_add(vl)? + 2;
    let ns = rd16(d, p)?;
    p += 2;
    for _ in 0..ns {
        let (off, sz) = (rd32(d, p)? as usize, rd32(d, p + 4)? as usize);
        p += 8;
        let e = p + d.get(p..)?.iter().position(|&b| b == 0)?;
        let (name, np) = (&d[p..e], p);
        p = (e + 4) & !3;
        if name == want {
            return (off.checked_add(sz)? <= d.len()).then_some((off, sz, np));
        }
    }
    None
}

/// File offsets of the IL region start (end of the CLI header), the metadata root and the metadata size.
fn il_layout(d: &[u8]) -> Option<(usize, usize, usize)> {
    let pe = rd32(d, 0x3c)? as usize;
    let magic = rd16(d, pe + 24)?;
    let dd = pe + 24 + if magic == 0x10b { 96 } else { 112 };
    let secs = sections(d)?;
    let cli = r2o(&secs, rd32(d, dd + 14 * 8)?)?;
    let md = r2o(&secs, rd32(d, cli + 8)?)?;
    let sz = rd32(d, cli + 12)? as usize;
    let lo = cli + 72;
    (lo <= md && md.checked_add(sz)? <= d.len()).then_some((lo, md, sz))
}

/// Start of a reordered plain stream (version 1 of kind 18).
pub const MAGIC: &[u8; 4] = b"\0NT\x01";
/// Estimated bytes a transform must save to be used without the reordered layout.
const MIN_GAIN: f64 = 2400.0;

/// Header of a reordered plain stream: (header length, lo, md, metadata size, table recon). None if `p` is not one
/// or is still incomplete.
pub fn layout(p: &[u8]) -> Option<(usize, usize, usize, usize, &[u8])> {
    if p.get(..4)? != MAGIC {
        return None;
    }
    let (lo, md, sz) = (rd32(p, 4)? as usize, rd32(p, 8)? as usize, rd32(p, 12)? as usize);
    let rl = *p.get(52)? as usize;
    let r = p.get(53..53 + rl)?;
    (lo <= md).then_some((53 + rl, lo, md, sz, r))
}

/// Heaps stored in another form, in file order: (offset in the original metadata block, original size, size in the
/// plain stream, kind: 1 = #Strings as a list of names, 2 = #US as UTF-8, 3 = #Blob after its owner tags).
pub fn regions(p: &[u8]) -> Vec<(usize, usize, usize, u8)> {
    let mut v = Vec::new();
    for (k, o) in [(1u8, 16usize), (2, 28), (3, 40)] {
        if let (Some(a), Some(b), Some(c)) = (rd32(p, o), rd32(p, o + 4), rd32(p, o + 8)) {
            if a != 0 {
                v.push((a as usize, b as usize, c as usize, k));
            }
        }
    }
    v.sort();
    v
}

fn put_cu(v: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        v.push(n as u8);
    } else if n < 0x4000 {
        v.extend_from_slice(&[0x80 | (n >> 8) as u8, n as u8]);
    } else {
        v.extend_from_slice(&[0xC0 | (n >> 24) as u8, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
}

/// The #US heap from its strings (UTF-8, each ended by 0xFF): a zero byte, then per string the compressed byte
/// length, the UTF-16LE text and the flag byte (1 when a character needs more than plain 7-bit handling, II.24.2.4).
/// Also returns the offset of every entry and of the end.
fn us_heap(list: &[u8]) -> Option<(Vec<u8>, Vec<u32>)> {
    let mut h = vec![0u8];
    let mut starts = Vec::new();
    if list.last().is_some_and(|&b| b != 0xFF) {
        return None;
    }
    let mut it = list.split(|&b| b == 0xFF).peekable();
    while let Some(piece) = it.next() {
        if it.peek().is_none() {
            break; // after the last terminator
        }
        let st = std::str::from_utf8(piece).ok()?;
        let u: Vec<u16> = st.encode_utf16().collect();
        starts.push(h.len() as u32);
        put_cu(&mut h, u.len() * 2 + 1);
        let mut flag = 0u8;
        for &c in &u {
            h.extend_from_slice(&c.to_le_bytes());
            if c >= 0x80 || matches!(c, 0x01..=0x08 | 0x0E..=0x1F | 0x27 | 0x2D | 0x7F) {
                flag = 1;
            }
        }
        h.push(flag);
    }
    starts.push(h.len() as u32);
    Some((h, starts))
}

/// #US as UTF-8 strings when the heap is exactly what `us_heap` writes: (file offset, size, list).
fn us_enc(d: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let (uo, usz, _) = find_tables(d, b"#US")?;
    let h = &d[uo..uo + usz];
    if h.first() != Some(&0) {
        return None;
    }
    let mut list = Vec::new();
    let mut p = 1;
    while p < h.len() && h[p] != 0 {
        let n = cu(h, &mut p)? as usize;
        if n % 2 == 0 || p + n > h.len() {
            return None;
        }
        let u: Vec<u16> = h[p..p + n - 1].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        list.extend_from_slice(String::from_utf16(&u).ok()?.as_bytes());
        list.push(0xFF);
        p += n;
    }
    let (h2, _) = us_heap(&list)?;
    if h2.len() > usz || h[..h2.len()] != h2[..] || h[h2.len()..].iter().any(|&b| b != 0) {
        return None;
    }
    Some((uo, usz, list))
}

/// Entry offsets of a raw #US heap (and its end).
fn us_starts(h: &[u8]) -> Vec<u32> {
    let mut v = Vec::new();
    let mut p = 1;
    while p < h.len() && h[p] != 0 {
        v.push(p as u32);
        match cu(h, &mut p) {
            Some(n) => p += n as usize,
            None => break,
        }
    }
    v.push(p as u32);
    v
}

/// The #Strings heap as System.Reflection.Metadata (Roslyn, the .NET SDK) lays it out: the strings sorted by their
/// reversed UTF-16 text (longer first on ties), each written NUL-terminated unless it is a suffix of the previous one,
/// which it then shares. Returns the heap (without padding) and the offset of each string.
fn str_heap(strs: &[&[u8]]) -> Option<(Vec<u8>, Vec<u32>)> {
    let mut u: Vec<Vec<u16>> = Vec::with_capacity(strs.len());
    for s in strs {
        u.push(std::str::from_utf8(s).ok()?.encode_utf16().collect());
    }
    let mut idx: Vec<usize> = (0..strs.len()).collect();
    idx.sort_by(|&a, &b| {
        let (x, y) = (&u[a], &u[b]);
        for (cx, cy) in x.iter().rev().zip(y.iter().rev()) {
            if cx != cy {
                return cx.cmp(cy);
            }
        }
        y.len().cmp(&x.len())
    });
    let mut heap = vec![0u8];
    let mut offs = vec![0u32; strs.len()];
    let mut prev: &[u8] = &[];
    for &i in &idx {
        let s = strs[i];
        if prev.ends_with(s) {
            offs[i] = (heap.len() - s.len() - 1) as u32;
        } else {
            offs[i] = heap.len() as u32;
            heap.extend_from_slice(s);
            heap.push(0);
        }
        prev = s;
    }
    Some((heap, offs))
}

/// Splits a string list (NUL-terminated strings) into its strings.
fn str_list(l: &[u8]) -> Option<Vec<&[u8]>> {
    if l.last().is_some_and(|&b| b != 0) {
        return None;
    }
    let mut v: Vec<&[u8]> = l.split(|&b| b == 0).collect();
    v.pop();
    Some(v)
}

/// Offsets of the string-heap index cells of the tables at `q0` (stream order, row-major), with their widths.
fn str_cells(q0: usize, tabs: &[(usize, usize, Vec<usize>)]) -> Vec<(usize, usize)> {
    let mut v = Vec::new();
    let mut q = q0;
    for (t, n, w) in tabs {
        let rs: usize = w.iter().sum();
        let kinds = cols(*t).unwrap_or(&[]);
        for r in 0..*n {
            let mut o = 0;
            for (ci, &cw) in w.iter().enumerate() {
                if kinds.get(ci) == Some(&Str) {
                    v.push((q + r * rs + o, cw));
                }
                o += cw;
            }
        }
        q += n * rs;
    }
    v
}

/// Offsets of the blob-heap index cells (stream order, row-major): (offset, width, number of the blob column).
fn blob_cells(q0: usize, tabs: &[(usize, usize, Vec<usize>)]) -> Vec<(usize, usize, u8)> {
    let mut v = Vec::new();
    let mut q = q0;
    let mut c0 = 0u8;
    for (t, n, w) in tabs {
        let rs: usize = w.iter().sum();
        let kinds = cols(*t).unwrap_or(&[]);
        for r in 0..*n {
            let (mut o, mut c) = (0, c0);
            for (ci, &cw) in w.iter().enumerate() {
                if kinds.get(ci) == Some(&Blob) {
                    v.push((q + r * rs + o, cw, c));
                    c += 1;
                }
                o += cw;
            }
        }
        c0 += kinds.iter().filter(|&&k| k == Blob).count() as u8;
        q += n * rs;
    }
    v
}

/// Entry offsets of a #Blob heap (up to its zero padding); None when it does not parse.
fn blob_starts(h: &[u8]) -> Option<Vec<u32>> {
    let end = h.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let mut v = Vec::new();
    let mut p = 0;
    while p < end {
        v.push(p as u32);
        let n = cu(h, &mut p)? as usize;
        p = p.checked_add(n)?;
    }
    (p <= h.len()).then_some(v)
}

/// Blobs by owner: the compiler writes each blob when it is first needed, so the first uses of one column walk the
/// heap forwards. Each heap entry gets the number of the column that reaches it that way (255 = none), and such a
/// cell becomes 0 = "the next blob of this column"; other cells become offset + 1. Returns (file offset, size, tags).
fn blobs_enc(d: &[u8], plain: &mut [u8], q0: usize, tabs: &[(usize, usize, Vec<usize>)]) -> Option<(usize, usize, Vec<u8>)> {
    let (bo, bs, _) = find_tables(d, b"#Blob")?;
    let starts = blob_starts(&d[bo..bo + bs])?;
    let mut tags = vec![255u8; starts.len()];
    let mut next = [0usize; 256];
    for (o, w, c) in blob_cells(q0, tabs) {
        let v = get(d, o, w);
        let code = match starts.binary_search(&v) {
            Ok(i) if i >= next[c as usize] && tags[i] == 255 && c != 255 => {
                tags[i] = c;
                next[c as usize] = i + 1;
                0
            }
            _ => v.checked_add(1)?,
        };
        if w == 2 && code > 0xffff {
            return None;
        }
        put(plain, o, w, code);
    }
    Some((bo, bs, tags))
}

/// Inverse of `blobs_enc` on the cells of `out`.
fn blobs_dec(out: &mut [u8], q0: usize, tabs: &[(usize, usize, Vec<usize>)], tags: &[u8], heap: &[u8]) -> Option<()> {
    let starts = blob_starts(heap)?;
    if starts.len() != tags.len() {
        return None;
    }
    let mut next = [0usize; 256];
    for (o, w, c) in blob_cells(q0, tabs) {
        let v = match get(out, o, w) {
            0 => {
                let i = next[c as usize] + tags.get(next[c as usize]..)?.iter().position(|&t| t == c)?;
                next[c as usize] = i + 1;
                starts[i]
            }
            k => k - 1,
        };
        put(out, o, w, v);
    }
    Some(())
}

/// Names by first use: when the #Strings heap of `d` is exactly the canonical layout of the strings the tables
/// reference, rewrites every string index in `plain` as the string's ordinal in order of first use (0 = empty) and
/// returns the strings in that order. `q0` = file offset of the first table row.
fn strings_enc(d: &[u8], plain: &mut [u8], q0: usize, tabs: &[(usize, usize, Vec<usize>)]) -> Option<(usize, usize, Vec<u8>)> {
    let (so, ss, _) = find_tables(d, b"#Strings")?;
    let heap = &d[so..so + ss];
    let cells = str_cells(q0, tabs);
    let mut ord = std::collections::HashMap::<u32, u32>::new();
    let mut strs: Vec<&[u8]> = Vec::new();
    let mut offs: Vec<u32> = Vec::new();
    let mut vals = Vec::with_capacity(cells.len());
    for &(o, w) in &cells {
        let v = get(d, o, w);
        // cell codes: 0 = the next new name, 1 = empty, n + 1 = name n again
        let k = if v == 0 {
            1
        } else if let Some(&k) = ord.get(&v) {
            k + 1
        } else {
            let rest = heap.get(v as usize..)?;
            let st = &rest[..rest.iter().position(|&b| b == 0)?];
            if st.is_empty() {
                return None;
            }
            strs.push(st);
            offs.push(v);
            ord.insert(v, strs.len() as u32);
            0
        };
        if w == 2 && k > 0xffff {
            return None;
        }
        vals.push(k);
    }
    let (h2, o2) = str_heap(&strs)?;
    if o2 != offs || h2.len() > ss || heap[..h2.len()] != h2[..] || heap[h2.len()..].iter().any(|&b| b != 0) {
        return None;
    }
    for (&(o, w), &k) in cells.iter().zip(&vals) {
        put(plain, o, w, k);
    }
    let mut list = Vec::new();
    for st in strs {
        list.extend_from_slice(st);
        list.push(0);
    }
    Some((so, ss, list))
}

/// Byte-level cost estimate of a column (bits): per byte position, empirical entropy of each byte given the same byte
/// of the previous row, plus 4 bits per distinct (previous, current) pair.
fn bce(v: &[u32], w: usize) -> f64 {
    let mut tot = 0f64;
    let mut pairs: Vec<u16> = Vec::with_capacity(v.len());
    for k in 0..w {
        pairs.clear();
        pairs.extend(v.windows(2).map(|p| ((p[0] >> (8 * k)) as u16 & 255) << 8 | ((p[1] >> (8 * k)) as u16 & 255)));
        pairs.sort_unstable();
        let mut ctx = [0u32; 256];
        for &p in &pairs {
            ctx[(p >> 8) as usize] += 1;
        }
        let mut i = 0;
        while i < pairs.len() {
            let j = i + pairs[i..].iter().take_while(|&&x| x == pairs[i]).count();
            let c = (j - i) as f64;
            tot -= c * (c / ctx[(pairs[i] >> 8) as usize] as f64).log2();
            tot += 4.0;
            i = j;
        }
    }
    tot
}

fn get(b: &[u8], o: usize, w: usize) -> u32 {
    if w == 2 {
        u16::from_le_bytes([b[o], b[o + 1]]) as u32
    } else {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }
}

fn put(b: &mut [u8], o: usize, w: usize, v: u32) {
    b[o..o + w].copy_from_slice(&v.to_le_bytes()[..w]);
}

/// Applies (enc) or removes (!enc) the column deltas of the table data in `s` (a whole `#~` stream).
fn apply(s: &mut [u8], p: usize, tabs: &[(usize, usize, Vec<usize>)], flags: &[bool], enc: bool) {
    let mut q = p;
    let mut ci = 0;
    for (_, n, w) in tabs {
        let rs: usize = w.iter().sum();
        let mut o = 0;
        for &cw in w {
            if flags[ci] && *n > 1 {
                let mask = if cw == 2 { 0xffff } else { u32::MAX };
                if enc {
                    for r in (1..*n).rev() {
                        let (a, b) = (get(s, q + (r - 1) * rs + o, cw), get(s, q + r * rs + o, cw));
                        put(s, q + r * rs + o, cw, b.wrapping_sub(a) & mask);
                    }
                } else {
                    for r in 1..*n {
                        let (a, b) = (get(s, q + (r - 1) * rs + o, cw), get(s, q + r * rs + o, cw));
                        put(s, q + r * rs + o, cw, b.wrapping_add(a) & mask);
                    }
                }
            }
            o += cw;
            ci += 1;
        }
        q += n * rs;
    }
}

/// Whether `d` is a .NET assembly (metadata tables found, original or transformed by kind 18).
pub fn is_net(d: &[u8]) -> bool {
    d.starts_with(MAGIC) || find_tables(d, b"#~").or_else(|| find_tables(d, b"#d")).is_some()
}

/// Whole .NET file -> (plain, recon).
pub fn analyse(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (off, sz, np) = find_tables(d, b"#~")?;
    let s = &d[off..off + sz];
    let (p, tabs, _) = schema(s)?;
    let mut plain = d.to_vec();
    // MethodDef.RVA from the method body sizes
    let mut rva = false;
    let mut gain = 0f64;
    let mut q = p;
    for (t, n, w) in &tabs {
        let rs: usize = w.iter().sum();
        if *t == 6 && *n > 1 {
            let secs = sections(d)?;
            let mut tmp = plain.clone();
            if rva_pass(d, &mut tmp, &secs, off + q, *n, rs, true).is_some() {
                let v: Vec<u32> = (0..*n).map(|r| get(s, q + r * rs, 4)).collect();
                let dv: Vec<u32> = (0..*n).map(|r| if r == 0 { v[0] } else { v[r].wrapping_sub(v[r - 1]) }).collect();
                let rv: Vec<u32> = (0..*n).map(|r| get(&tmp, off + q + r * rs, 4)).collect();
                let (a, b) = (bce(&v, 4).min(bce(&dv, 4)), bce(&rv, 4));
                if b < a {
                    gain += a - b;
                    rva = true;
                    plain = tmp;
                }
            }
        }
        q += n * rs;
    }
    // metadata before the method bodies (the IL model reads signatures, classes and the string heap from it)
    let mut lay = il_layout(d);
    // names by first use (only in the reordered layout: the list has another size than the heap)
    let strs = if lay.is_some() { strings_enc(d, &mut plain, off + p, &tabs) } else { None };
    if strs.as_ref().is_none_or(|x| x.2.len() < 2048) && lay.is_some_and(|(lo, md, _)| md - lo < 1024) {
        if strs.is_some() {
            return None; // the ordinals are not undone: the caller drops this plain (the RVA pass is not worth it alone)
        }
        lay = None;
    }
    if strs.is_some() {
        gain += 8.0 * MIN_GAIN;
    }
    let blobs = if lay.is_some() { blobs_enc(d, &mut plain, off + p, &tabs) } else { None };
    let s = &plain[off..off + sz];
    let mut flags = Vec::new();
    let mut q = p;
    for (t, n, w) in &tabs {
        let rs: usize = w.iter().sum();
        let mut o = 0;
        for (ci, &cw) in w.iter().enumerate() {
            if rva && *t == 6 && ci == 0 {
                flags.push(false);
                o += cw;
                continue;
            }
            let v: Vec<u32> = (0..*n).map(|r| get(s, q + r * rs + o, cw)).collect();
            let dv: Vec<u32> = (0..*n).map(|r| if r == 0 { v[0] } else { v[r].wrapping_sub(v[r - 1]) & if cw == 2 { 0xffff } else { u32::MAX } }).collect();
            let (a, b) = (bce(&v, cw), bce(&dv, cw));
            flags.push(*n > 1 && b < a * 0.95);
            if *n > 1 && b < a * 0.95 {
                gain += a - b;
            }
            o += cw;
        }
        q += n * rs;
    }
    // the estimate is optimistic; a whole-file segment costs ~60 bytes of container overhead
    if gain < MIN_GAIN && lay.is_none() {
        return None;
    }
    apply(&mut plain[off..off + sz], p, &tabs, &flags, true);
    plain[np + 1] = b'd';
    let mut recon = Vec::new();
    super::put_var(&mut recon, flags.len() as u64);
    for ch in flags.chunks(8) {
        recon.push(ch.iter().enumerate().fold(0u8, |a, (i, &f)| a | (f as u8) << i));
    }
    recon.push(rva as u8);
    match lay {
        Some((lo, md, msz)) if recon.len() < 256 => {
            let mut out = Vec::with_capacity(plain.len() + 53 + recon.len() + 4096);
            out.extend_from_slice(MAGIC);
            // the lists replace the heaps inside the metadata block (later heap first: offsets stay valid)
            let mut meta = plain[md..md + msz].to_vec();
            let mut sh = [0usize; 9];
            let usx = us_enc(d);
            let btag: Option<(usize, usize, Vec<u8>)> = blobs.as_ref().map(|(bo, bs, tags)| {
                let mut l = tags.clone();
                l.extend_from_slice(&d[*bo..bo + bs]);
                (*bo, *bs, l)
            });
            let mut reps: Vec<(usize, usize, &[u8], usize)> = Vec::new();
            if let Some((bo, bs, l)) = &btag {
                reps.push((bo - md, *bs, l, 6));
            }
            if let Some((so, ss, l)) = &strs {
                reps.push((so - md, *ss, l, 0));
            }
            if let Some((uo, usz, l)) = &usx {
                reps.push((uo - md, *usz, l, 3));
            }
            reps.sort_by(|a, b| b.0.cmp(&a.0));
            for (o, sz, l, k) in reps {
                sh[k..k + 3].copy_from_slice(&[o, sz, l.len()]);
                meta.splice(o..o + sz, l.iter().copied());
            }
            for v in [lo, md, meta.len(), sh[0], sh[1], sh[2], sh[3], sh[4], sh[5], sh[6], sh[7], sh[8]] {
                out.extend_from_slice(&(v as u32).to_le_bytes());
            }
            out.push(recon.len() as u8);
            out.extend_from_slice(&recon);
            out.extend_from_slice(&plain[..lo]);
            out.extend_from_slice(&meta);
            out.extend_from_slice(&plain[lo..md]);
            out.extend_from_slice(&plain[md + msz..]);
            Some((out, vec![18, 1]))
        }
        _ => {
            recon.splice(0..0, [18, 0]);
            Some((plain, recon))
        }
    }
}

/// Inverse of `analyse` (recon without the kind byte).
pub fn rebuild(plain: &[u8], r: &[u8]) -> Option<Vec<u8>> {
    match *r.first()? {
        0 => rebuild_tables(plain, &r[1..], None, None),
        1 => {
            let (h, lo, md, msz, rt) = layout(plain)?;
            let b = &plain[h..];
            if md.checked_add(msz)? > b.len() {
                return None;
            }
            let mut ip = Vec::with_capacity(b.len());
            ip.extend_from_slice(&b[..lo]);
            ip.extend_from_slice(&b[lo + msz..md + msz]);
            let mut offs = None;
            let mut btags: Option<(&[u8], usize, usize)> = None; // tags, heap position in ip, heap size
            // the heaps again from the lists
            let meta = &b[lo..lo + msz];
            let base = ip.len();
            let mut pp = 0;
            for (off, osz, psz, kind) in regions(plain) {
                let ps = pp + off.checked_sub(ip.len() - base)?;
                ip.extend_from_slice(meta.get(pp..ps)?);
                let l = meta.get(ps..ps.checked_add(psz)?)?;
                let h2 = if kind == 1 {
                    let (h2, o2) = str_heap(&str_list(l)?)?;
                    offs = Some(o2);
                    h2
                } else if kind == 3 {
                    let nt = psz.checked_sub(osz)?;
                    btags = Some((&l[..nt], ip.len(), osz));
                    l[nt..].to_vec()
                } else {
                    us_heap(l)?.0
                };
                if h2.len() > osz {
                    return None;
                }
                ip.extend_from_slice(&h2);
                ip.resize(ip.len() + osz - h2.len(), 0);
                pp = ps + psz;
            }
            ip.extend_from_slice(meta.get(pp..)?);
            ip.extend_from_slice(&b[md + msz..]);
            rebuild_tables(&ip, rt, offs.as_deref(), btags)
        }
        _ => None,
    }
}

fn table_flags(r: &[u8]) -> Option<(Vec<bool>, bool)> {
    let mut rd = super::Rd { b: r, p: 0 };
    let nc = rd.var().ok()? as usize;
    let bytes = r.get(rd.p..rd.p + nc.div_ceil(8))?;
    let flags: Vec<bool> = (0..nc).map(|i| bytes[i / 8] >> (i % 8) & 1 != 0).collect();
    Some((flags, r.get(rd.p + nc.div_ceil(8)).copied().unwrap_or(0) != 0))
}

fn rebuild_tables(plain: &[u8], r: &[u8], strs: Option<&[u32]>, blobs: Option<(&[u8], usize, usize)>) -> Option<Vec<u8>> {
    let mut rd = super::Rd { b: r, p: 0 };
    let nc = rd.var().ok()? as usize;
    let bytes = r.get(rd.p..rd.p + nc.div_ceil(8))?;
    let flags: Vec<bool> = (0..nc).map(|i| bytes[i / 8] >> (i % 8) & 1 != 0).collect();
    let (off, sz, np) = find_tables(plain, b"#d")?;
    let (p, tabs, _) = schema(&plain[off..off + sz])?;
    if tabs.iter().map(|(_, _, w)| w.len()).sum::<usize>() != nc {
        return None;
    }
    let rva = r.get(rd.p + nc.div_ceil(8)).copied().unwrap_or(0) != 0;
    let mut out = plain.to_vec();
    apply(&mut out[off..off + sz], p, &tabs, &flags, false);
    if let Some((tags, hp, hs)) = blobs {
        blobs_dec(&mut out, off + p, &tabs, tags, plain.get(hp..hp + hs)?)?;
    }
    if let Some(offs) = strs {
        // name ordinals back to heap offsets
        let mut next = 0;
        for (o, w) in str_cells(off + p, &tabs) {
            let v = match get(&out, o, w) as usize {
                0 => {
                    next += 1;
                    *offs.get(next - 1)?
                }
                1 => 0,
                k => *offs.get(k - 2).filter(|_| k - 2 < next)?,
            };
            put(&mut out, o, w, v);
        }
    }
    if rva {
        let secs = sections(plain)?;
        let mut q = p;
        for (t, n, w) in &tabs {
            let rs: usize = w.iter().sum();
            if *t == 6 {
                let src = out.clone();
                rva_pass(&src, &mut out, &secs, off + q, *n, rs, false)?;
            }
            q += n * rs;
        }
    }
    out[np + 1] = b'~';
    Some(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Metadata view for the IL model (model/il.rs): built from the start of a reordered plain stream, once the metadata
// block has been coded and before the method bodies.

/// Type ids: element type codes (ECMA-335 II.23.1.16) for primitives, table << 24 | row for classes, T_HASH | hash
/// for constructed types (arrays, generic instances), T_BYREF | inner.
pub const T_HASH: u32 = 0x2000_0000;
pub const T_BYREF: u32 = 0x4000_0000;
#[derive(Clone)]

pub struct Meta {
    b: Vec<u8>,                                // metadata block, table deltas removed (MethodDef.RVA may hold residuals)
    tabs: Vec<(usize, usize, usize, [u8; 9])>, // per table: offset of the rows in b, rows, row size, column offsets
    wid: Vec<[u8; 9]>,
    us: Vec<u32>, // offsets of the #US entries, then the end
    blob: (usize, usize),
    mlist: Vec<u32>,      // TypeDef.MethodList
    flist: Vec<u32>,      // TypeDef.FieldList
    tspec: Vec<u32>,      // type id of each TypeSpec row
    pub bodies: Vec<u32>, // MethodDef rows with an IL body, in file order
    pub first_body: Option<usize>, // file offset of the first body
}

/// A method signature: has `this`, parameter count, return type id (1 = void), parameter type ids (first 8).
#[derive(Clone, Copy, Default)]
pub struct MSig {
    pub this: bool,
    pub np: u32,
    pub ret: u32,
    pub par: [u32; 8],
}

fn cu(b: &[u8], p: &mut usize) -> Option<u32> {
    let x = *b.get(*p)? as u32;
    if x & 0x80 == 0 {
        *p += 1;
        Some(x)
    } else if x & 0x40 == 0 {
        let v = (x & 0x3f) << 8 | *b.get(*p + 1)? as u32;
        *p += 2;
        Some(v)
    } else {
        let v = (x & 0x1f) << 24 | (*b.get(*p + 1)? as u32) << 16 | (*b.get(*p + 2)? as u32) << 8 | *b.get(*p + 3)? as u32;
        *p += 4;
        Some(v)
    }
}

impl Meta {
    /// `pre` = the plain stream up to the end of the metadata block.
    pub fn new(pre: &[u8]) -> Option<Meta> {
        let (hdr, lo, _md, msz, r) = layout(pre)?;
        let (flags, _rva) = table_flags(r)?;
        let file = pre.get(hdr..)?;
        // lists stand where the heaps were: restore the stream offsets (the heap contents are not needed, only the
        // entry offsets of #US)
        let pm = file.get(lo..lo + msz)?;
        let mut b = Vec::with_capacity(pm.len());
        let mut pp = 0;
        let mut us_list = None;
        let mut btags: Option<(&[u8], usize, usize)> = None;
        for (off, osz, psz, kind) in regions(pre) {
            let ps = pp + off.checked_sub(b.len())?;
            b.extend_from_slice(pm.get(pp..ps)?);
            if kind == 2 {
                us_list = Some(us_heap(pm.get(ps..ps.checked_add(psz)?)?)?.1);
            }
            if kind == 3 {
                let nt = psz.checked_sub(osz)?;
                btags = Some((pm.get(ps..ps + nt)?, b.len(), osz));
                b.extend_from_slice(pm.get(ps + nt..ps + psz)?);
            } else {
                b.resize(b.len() + osz, 0);
            }
            pp = ps.checked_add(psz)?;
        }
        b.extend_from_slice(pm.get(pp..)?);
        let (off, sz, _) = md_stream(&b, b"#d")?;
        let (p, tabs, _) = schema(&b[off..off + sz])?;
        if tabs.iter().map(|(_, _, w)| w.len()).sum::<usize>() != flags.len() {
            return None;
        }
        apply(&mut b[off..off + sz], p, &tabs, &flags, false);
        if let Some((tags, hp, hs)) = btags {
            let heap = b.get(hp..hp + hs)?.to_vec();
            blobs_dec(&mut b, off + p, &tabs, tags, &heap)?;
        }
        let mut tv = vec![(0usize, 0usize, 0usize, [0u8; 9]); 64];
        let mut wid = vec![[0u8; 9]; 64];
        let mut q = off + p;
        for (t, n, w) in &tabs {
            let mut o = 0;
            let mut offs = [0u8; 9];
            for (i, &cw) in w.iter().enumerate() {
                offs[i] = o as u8;
                wid[*t][i] = cw as u8;
                o += cw;
            }
            tv[*t] = (q, *n, o, offs);
            q += n * o;
        }
        let st = |n: &[u8]| md_stream(&b, n).map_or((0, 0), |(o, s, _)| (o, s));
        let (uo, usz) = st(b"#US");
        let us = us_list.unwrap_or_else(|| us_starts(&b[uo..uo + usz]));
        let blob = st(b"#Blob");
        let mut m = Meta { us, blob, b, tabs: tv, wid, mlist: Vec::new(), flist: Vec::new(), tspec: Vec::new(), bodies: Vec::new(), first_body: None };
        m.mlist = (1..=m.rows(2)).map(|r| m.cell(2, r, 5)).collect();
        m.flist = (1..=m.rows(2)).map(|r| m.cell(2, r, 4)).collect();
        m.tspec = vec![0; m.rows(0x1B) + 1];
        for r in 1..=m.rows(0x1B) {
            let mut p = 0;
            let id = m.ty(m.blob(m.cell(0x1B, r, 0)), &mut p, 0).unwrap_or(0);
            m.tspec[r] = id;
        }
        // bodies follow the row order (the RVA column is predicted that way); abstract / extern methods have none
        m.bodies = (1..=m.rows(6) as u32).filter(|&r| has_body(m.cell(6, r as usize, 1), m.cell(6, r as usize, 2))).collect();
        // the first body's RVA is stored as it is (delta or prediction residual of the first row with a body)
        if let (Some(&r), Some(secs)) = (m.bodies.first(), sections(file)) {
            if (1..r as usize).all(|i| m.cell(6, i, 0) == 0) {
                m.first_body = r2o(&secs, m.cell(6, r as usize, 0));
            }
        }
        Some(m)
    }

    pub fn rows(&self, t: usize) -> usize {
        self.tabs[t].1
    }

    /// Column `c` of row `r` (1-based) of table `t`; 0 when out of range.
    pub fn cell(&self, t: usize, r: usize, c: usize) -> u32 {
        let (q, n, rs, offs) = self.tabs[t];
        if r == 0 || r > n {
            return 0;
        }
        let o = q + (r - 1) * rs + offs[c] as usize;
        let w = self.wid[t][c] as usize;
        if w == 0 || o + w > self.b.len() {
            return 0;
        }
        get(&self.b, o, w)
    }

    pub fn blob(&self, i: u32) -> &[u8] {
        let h = &self.b[self.blob.0..self.blob.0 + self.blob.1];
        let mut p = i as usize;
        match cu(h, &mut p) {
            Some(n) => h.get(p..p + n as usize).unwrap_or(&[]),
            None => &[],
        }
    }

    /// Offset of the #US entry after the one at `off`.
    pub fn us_next(&self, off: u32) -> u32 {
        let i = self.us.partition_point(|&s| s <= off);
        self.us.get(i).copied().unwrap_or(off + 1)
    }

    /// TypeDef row owning MethodDef row `r` / Field row `r`.
    pub fn class_of_method(&self, r: u32) -> u32 {
        self.mlist.partition_point(|&m| m <= r) as u32
    }
    pub fn class_of_field(&self, r: u32) -> u32 {
        self.flist.partition_point(|&m| m <= r) as u32
    }
    /// Field rows of TypeDef row `c`: [first, end).
    pub fn fields(&self, c: u32) -> (u32, u32) {
        let c = c as usize;
        if c == 0 || c > self.flist.len() {
            return (0, 0);
        }
        (self.flist[c - 1], self.flist.get(c).copied().unwrap_or(self.rows(4) as u32 + 1))
    }

    fn tdor(&self, v: u32) -> u32 {
        let rid = v >> 2;
        match v & 3 {
            0 => 0x02 << 24 | rid,
            1 => 0x01 << 24 | rid,
            _ => self.tspec.get(rid as usize).copied().unwrap_or(0),
        }
    }

    /// Type id of a type token (TypeDef / TypeRef / TypeSpec).
    pub fn type_of_token(&self, t: u32) -> u32 {
        if t >> 24 == 0x1B {
            self.tspec.get((t & 0xffffff) as usize).copied().unwrap_or(0)
        } else {
            t
        }
    }

    /// Parses one type of a signature blob at `p`; returns its id.
    fn ty(&self, b: &[u8], p: &mut usize, depth: u32) -> Option<u32> {
        if depth > 8 {
            return None;
        }
        let start = *p;
        let e = *b.get(*p)?;
        *p += 1;
        match e {
            0x01..=0x0e | 0x16 | 0x18 | 0x19 | 0x1c => return Some(e as u32),
            0x11 | 0x12 => return Some(self.tdor(cu(b, p)?)),
            0x10 => return Some(T_BYREF | self.ty(b, p, depth + 1)? & 0x3fff_ffff),
            0x45 => return self.ty(b, p, depth + 1), // pinned
            0x1f | 0x20 => {
                cu(b, p)?;
                return self.ty(b, p, depth + 1);
            }
            0x0f | 0x1d => {
                self.ty(b, p, depth + 1)?;
            }
            0x13 | 0x1e => {
                cu(b, p)?;
            }
            0x14 => {
                self.ty(b, p, depth + 1)?;
                cu(b, p)?;
                for _ in 0..2 {
                    for _ in 0..cu(b, p)?.min(64) {
                        cu(b, p)?;
                    }
                }
            }
            0x15 => {
                *p += 1;
                cu(b, p)?;
                for _ in 0..cu(b, p)?.min(64) {
                    self.ty(b, p, depth + 1)?;
                }
            }
            _ => return None,
        }
        let h = b.get(start..*p)?.iter().fold(0x811c_9dc5u32, |h, &x| (h ^ x as u32).wrapping_mul(0x0100_0193));
        Some(T_HASH | (h ^ h >> 15) & 0x1fff_ffff)
    }

    fn msig_blob(&self, b: &[u8]) -> Option<MSig> {
        let cc = *b.first()?;
        if cc & 0x0f > 5 {
            return None; // field, local, property, generic instantiation
        }
        let mut p = 1;
        if cc & 0x10 != 0 {
            cu(b, &mut p)?;
        }
        let np = cu(b, &mut p)?;
        let mut s = MSig { this: cc & 0x20 != 0, np, ret: self.ty(b, &mut p, 0)?, par: [0; 8] };
        for i in 0..np.min(8) as usize {
            if b.get(p) == Some(&0x41) {
                p += 1;
            }
            s.par[i] = self.ty(b, &mut p, 0).unwrap_or(0);
        }
        Some(s)
    }

    /// Signature and declaring type id of a method token (MethodDef, MemberRef, MethodSpec).
    pub fn method(&self, tok: u32) -> Option<(MSig, u32)> {
        let r = (tok & 0xffffff) as usize;
        match tok >> 24 {
            0x06 if r >= 1 && r <= self.rows(6) => Some((self.msig_blob(self.blob(self.cell(6, r, 4)))?, 0x02 << 24 | self.class_of_method(r as u32))),
            0x0A if r >= 1 && r <= self.rows(0x0A) => {
                let c = self.cell(0x0A, r, 0);
                let cls = match c & 7 {
                    0 => 0x02 << 24 | c >> 3,
                    1 => 0x01 << 24 | c >> 3,
                    3 => 0x02 << 24 | self.class_of_method(c >> 3),
                    4 => self.tspec.get((c >> 3) as usize).copied().unwrap_or(0),
                    _ => 0,
                };
                Some((self.msig_blob(self.blob(self.cell(0x0A, r, 2)))?, cls))
            }
            0x2B if r >= 1 && r <= self.rows(0x2B) => {
                let c = self.cell(0x2B, r, 0);
                if c & 1 == 0 {
                    self.method(0x06 << 24 | c >> 1)
                } else {
                    self.method(0x0A << 24 | c >> 1)
                }
            }
            _ => None,
        }
    }

    /// Type id of a field token (Field, MemberRef).
    pub fn field(&self, tok: u32) -> u32 {
        let r = (tok & 0xffffff) as usize;
        let b = match tok >> 24 {
            0x04 => self.blob(self.cell(4, r, 2)),
            0x0A => self.blob(self.cell(0x0A, r, 2)),
            _ => return 0,
        };
        if b.first() != Some(&0x06) {
            return 0;
        }
        let mut p = 1;
        self.ty(b, &mut p, 0).unwrap_or(0)
    }

    /// Local variable types of a StandAloneSig token.
    pub fn locals(&self, tok: u32) -> Vec<u32> {
        let mut v = Vec::new();
        if tok >> 24 != 0x11 {
            return v;
        }
        let b = self.blob(self.cell(0x11, (tok & 0xffffff) as usize, 0));
        if b.first() != Some(&0x07) {
            return v;
        }
        let mut p = 1;
        let n = cu(b, &mut p).unwrap_or(0).min(1024);
        for _ in 0..n {
            match self.ty(b, &mut p, 0) {
                Some(t) => v.push(t),
                None => break,
            }
        }
        v
    }

    /// Whether MethodDef row `r` is static.
    pub fn is_static(&self, r: u32) -> bool {
        self.cell(6, r as usize, 2) & 0x10 != 0
    }
}
