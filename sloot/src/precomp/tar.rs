//! tar archives (precomp kind 36, exp 059): the archive is taken apart into what is information and what follows
//! from it.
//!
//! A tar is `header(512) data padding` per member. Of a header only the name and the size are information; the rest
//! is the same for almost every member (mode, owner, time, magic) or computed (checksum). Here:
//!   * **headers** become a template table (the header with name / size / checksum blanked; a kernel tree has two or
//!     three) and one template number per member. A header that does not come back exactly from its template is
//!     kept whole;
//!   * **sizes** of text members are not stored: their data ends with a zero byte (a text member is one without a
//!     zero byte). The model also sees where a file ends and the next begins. Other members get a size line;
//!   * **names** are text lines, each right in front of its file's data, where the model reads the path before the
//!     content (names of binary and duplicate members: in a column before the data);
//!   * **identical members** are stored once;
//!   * **member order** is kept; the recon says which sort of the names gives it back, if one does;
//!   * zero padding is dropped.
//!
//! plain = meta(n) [splits(n)] templates raw-headers dup-refs names sizes text-region other-region tail
//! Recon: `[36] n tail 2 templates flags order-mode lead [lead-index]` (all var; flags: 14, +1 with a splits column).

use super::put_var;
use super::redeflate::Rd;
use std::collections::HashMap;

const DUP: u8 = 0x40;
const BIN: u8 = 0x80;
const MAXT: usize = 62;

fn size_of(h: &[u8]) -> Option<usize> {
    let f = &h[124..136];
    let mut v = 0usize;
    let mut any = false;
    for &b in f {
        match b {
            b'0'..=b'7' => {
                v = v.checked_mul(8)? + (b - b'0') as usize;
                any = true;
            }
            b' ' | 0 => {
                if any {
                    break;
                }
            }
            _ => return None,
        }
    }
    Some(v)
}

pub(crate) fn valid(h: &[u8]) -> bool {
    if h.len() < 512 || &h[257..262] != b"ustar" {
        return false;
    }
    let sum: u32 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { b as u32 }).sum();
    let mut v = 0u32;
    for &b in &h[148..156] {
        if (b'0'..=b'7').contains(&b) {
            v = v * 8 + (b - b'0') as u32;
        }
    }
    v == sum
}

/// The checksum field as tar writers emit it: six octal digits, NUL, space.
pub(crate) fn canon_sum(h: &[u8]) -> [u8; 8] {
    let sum: u32 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { b as u32 }).sum();
    let mut f = [0u8; 8];
    for k in 0..6 {
        f[k] = b'0' + (sum >> (3 * (5 - k)) & 7) as u8;
    }
    f[7] = b' ';
    f
}

/// Members at the start of `d`: (header offset, data size); returns also the offset after the last member.
pub(crate) fn members(d: &[u8]) -> Option<(Vec<(usize, usize)>, usize)> {
    let mut m = Vec::new();
    let mut p = 0;
    while p + 512 <= d.len() && valid(&d[p..p + 512]) {
        let size = size_of(&d[p..p + 512])?;
        let pad = size.div_ceil(512) * 512;
        if p + 512 + pad > d.len() || d[p + 512 + size..p + 512 + pad].iter().any(|&b| b != 0) {
            break;
        }
        m.push((p, size));
        p += 512 + pad;
    }
    Some((m, p))
}

/// A header field as text: the bytes before the first NUL; None if anything but zeros follows.
fn field(f: &[u8]) -> Option<&[u8]> {
    let n = f.iter().position(|&b| b == 0).unwrap_or(f.len());
    f[n..].iter().all(|&b| b == 0).then_some(&f[..n])
}

fn size_field(size: usize) -> Option<[u8; 12]> {
    if size as u64 >= 1 << 33 {
        return None;
    }
    let mut f = [0u8; 12];
    f[..11].copy_from_slice(format!("{:011o}", size).as_bytes());
    Some(f)
}

fn template(h: &[u8]) -> [u8; 512] {
    let mut t = [0u8; 512];
    t.copy_from_slice(&h[..512]);
    t[..100].fill(0);
    t[124..136].fill(0);
    t[148..156].fill(0);
    t[345..500].fill(0);
    t
}

/// (full name, length of the prefix part or 0) of a header that `build` gives back exactly.
fn regular(h: &[u8], size: usize) -> Option<(Vec<u8>, u8)> {
    let (name, pre) = (field(&h[..100])?, field(&h[345..500])?);
    if name.is_empty() || name.contains(&b'\n') || pre.contains(&b'\n') || h[124..136] != size_field(size)? || h[148..156] != canon_sum(h) {
        return None;
    }
    let mut full = Vec::with_capacity(pre.len() + 1 + name.len());
    if !pre.is_empty() {
        full.extend_from_slice(pre);
        full.push(b'/');
    }
    full.extend_from_slice(name);
    Some((full, pre.len() as u8))
}

fn build(t: &[u8], full: &[u8], split: usize, size: usize) -> Result<[u8; 512], ()> {
    let mut h = [0u8; 512];
    h.copy_from_slice(t);
    let name = if split > 0 {
        if full.get(split) != Some(&b'/') || split > 155 {
            return Err(());
        }
        h[345..345 + split].copy_from_slice(&full[..split]);
        &full[split + 1..]
    } else {
        full
    };
    if name.is_empty() || name.len() > 100 {
        return Err(());
    }
    h[..name.len()].copy_from_slice(name);
    h[124..136].copy_from_slice(&size_field(size).ok_or(())?);
    let c = canon_sum(&h);
    h[148..156].copy_from_slice(&c);
    Ok(h)
}

/// The member's path as its header gives it (lenient: whatever stands before the first NUL of each field).
fn hname(h: &[u8]) -> Vec<u8> {
    let cut = |f: &[u8]| f[..f.iter().position(|&b| b == 0).unwrap_or(f.len())].to_vec();
    let (name, pre) = (cut(&h[..100]), cut(&h[345..500]));
    if pre.is_empty() {
        name
    } else {
        [pre, vec![b'/'], name].concat()
    }
}

/// Sort key for the original order: the path (a long-name record: the path it carries, cut like the header that
/// follows it, and placed in front of that header), compared bytewise (mode 1) or ignoring case (2 upper, 3 lower).
fn okey(h: &[u8], data: &[u8], mode: u64) -> (Vec<u8>, Vec<u8>, u8) {
    let (raw, cls) = if h[156] == b'L' {
        let p = &data[..data.iter().position(|&b| b == 0).unwrap_or(data.len())];
        (p[..p.len().min(100)].to_vec(), 0)
    } else {
        (hname(h), 1)
    };
    let folded = match mode {
        2 => raw.to_ascii_uppercase(),
        3 => raw.to_ascii_lowercase(),
        _ => raw.clone(),
    };
    (folded, raw, cls)
}

/// Stored indices in the order a sort of the names gives (`lead`: stored index of a first member kept in front).
fn sorted_order(hs: &[[u8; 512]], data: &[&[u8]], mode: u64, lead: Option<usize>) -> Vec<usize> {
    let keys: Vec<_> = (0..hs.len()).map(|j| okey(&hs[j], data[j], mode)).collect();
    let mut o: Vec<usize> = (0..hs.len()).filter(|&j| Some(j) != lead).collect();
    o.sort_by(|&a, &b| keys[a].cmp(&keys[b]));
    if let Some(l) = lead {
        o.insert(0, l);
    }
    o
}

pub fn analyse(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if d.len() < 2048 || !valid(&d[..512]) {
        return None;
    }
    let (m, end) = members(d)?;
    let n = m.len();
    if n < 4 {
        return None;
    }
    // members stay in their original (path) order: a directory's sources, headers and build files next to each
    // other beat one run per file type by 1.4 % (exp 059: full linux tar at high, two 60 MB pieces at ultra)
    let hdr = |i: usize| &d[m[i].0..m[i].0 + 512];
    let dat = |i: usize| &d[m[i].0 + 512..m[i].0 + 512 + m[i].1];
    // per member: template, name, class, duplicate
    let mut templates: Vec<[u8; 512]> = Vec::new();
    let mut tix: HashMap<[u8; 512], usize> = HashMap::new();
    let mut first: HashMap<&[u8], usize> = HashMap::new();
    let (mut meta, mut splits, mut names, mut raw, mut dupref) = (vec![0u8; n], vec![0u8; n], vec![Vec::new(); n], Vec::new(), vec![0usize; n]);
    for j in 0..n {
        let (h, x) = (hdr(j), dat(j));
        let mut tid = 0;
        if let Some((full, split)) = regular(h, x.len()) {
            let t = template(h);
            let k = match tix.get(&t) {
                Some(&k) => Some(k),
                None if templates.len() < MAXT => {
                    templates.push(t);
                    tix.insert(t, templates.len() - 1);
                    Some(templates.len() - 1)
                }
                None => None,
            };
            if let Some(k) = k.filter(|&k| build(&templates[k], &full, split as usize, x.len()).map(|b| b[..] == *h).unwrap_or(false)) {
                tid = k + 1;
                names[j] = full;
                splits[j] = split;
            }
        }
        if tid == 0 {
            raw.extend_from_slice(h);
        }
        meta[j] = tid as u8;
        if x.len() >= 32 {
            match first.get(x) {
                Some(&r) => {
                    meta[j] |= DUP;
                    dupref[j] = r;
                }
                None => {
                    first.insert(x, j);
                }
            }
        }
        if memchr::memchr(0, x).is_some() {
            meta[j] |= BIN;
        }
    }
    let any_split = splits.iter().any(|&s| s != 0);
    // how the order comes back: a sort of the names (modes 1-3) if one gives it, else the stored order (mode 0)
    let stored: Vec<[u8; 512]> = (0..n).map(|i| <[u8; 512]>::try_from(hdr(i)).unwrap()).collect();
    let sdata: Vec<&[u8]> = (0..n).map(dat).collect();
    let identity: Vec<usize> = (0..n).collect();
    let mut omode = (0u64, None);
    'f: for mode in 1..=3 {
        for lead in [None, Some(0)] {
            if sorted_order(&stored, &sdata, mode, lead) == identity {
                omode = (mode, lead);
                break 'f;
            }
        }
    }
    // plain
    let mut plain = Vec::with_capacity(d.len());
    plain.extend_from_slice(&meta);
    if any_split {
        plain.extend_from_slice(&splits);
    }
    for t in &templates {
        plain.extend_from_slice(t);
    }
    plain.extend_from_slice(&raw);
    for j in 0..n {
        if meta[j] & DUP != 0 {
            plain.extend_from_slice((j - dupref[j]).to_string().as_bytes());
            plain.push(b'\n');
        }
    }
    let inline = |j: usize| meta[j] & (DUP | BIN) == 0;
    let column = |plain: &mut Vec<u8>| {
        for j in 0..n {
            if !inline(j) {
                plain.extend_from_slice(&names[j]);
                plain.push(b'\n');
            }
        }
    };
    column(&mut plain);
    for j in 0..n {
        if meta[j] & (DUP | BIN) == BIN {
            plain.extend_from_slice(sdata[j].len().to_string().as_bytes());
            plain.push(b'\n');
        }
    }
    for j in 0..n {
        if meta[j] & (DUP | BIN) == 0 {
            plain.extend_from_slice(&names[j]);
            plain.push(b'\n');
            plain.extend_from_slice(sdata[j]);
            plain.push(0);
        }
    }
    for j in 0..n {
        if meta[j] & (DUP | BIN) == BIN {
            plain.extend_from_slice(sdata[j]);
        }
    }
    plain.extend_from_slice(&d[end..]);
    let mut recon = vec![36u8];
    for v in [n, d.len() - end, templates.len(), any_split as usize, omode.0 as usize, omode.1.is_some() as usize] {
        put_var(&mut recon, v as u64);
    }
    if let Some(l) = omode.1 {
        put_var(&mut recon, l as u64);
    }
    Some((plain, recon))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    let mut r = Rd { b: recon, p: 1 };
    let n = r.var()? as usize;
    let tail = r.var()? as usize;
    let nt = r.var()? as usize;
    let any_split = r.var()? != 0;
    let omode = r.var()?;
    let lead = if r.var()? != 0 { Some(r.var()? as usize) } else { None };
    let body = plain.get(..plain.len().checked_sub(tail).ok_or(())?).ok_or(())?;
    let mut p = 0usize;
    let take = |p: &mut usize, l: usize| -> Result<&[u8], ()> {
        let s = body.get(*p..p.checked_add(l).ok_or(())?).ok_or(())?;
        *p += l;
        Ok(s)
    };
    let until = |p: &mut usize, end: u8| -> Result<&[u8], ()> {
        let l = memchr::memchr(end, body.get(*p..).ok_or(())?).ok_or(())?;
        let s = &body[*p..*p + l];
        *p += l + 1;
        Ok(s)
    };
    let num = |s: &[u8]| -> Result<usize, ()> { std::str::from_utf8(s).map_err(|_| ())?.parse::<usize>().map_err(|_| ()) };
    let meta = take(&mut p, n)?;
    let splits = if any_split { Some(take(&mut p, n)?) } else { None };
    let templates = take(&mut p, nt.checked_mul(512).ok_or(())?)?;
    let nraw = meta.iter().filter(|&&b| b & 0x3f == 0).count();
    let raws = take(&mut p, nraw * 512)?;
    let mut dupref = vec![0usize; n];
    for j in 0..n {
        if meta[j] & DUP != 0 {
            let back = num(until(&mut p, b'\n')?)?;
            dupref[j] = j.checked_sub(back).filter(|_| back > 0).ok_or(())?;
        }
    }
    let inline = |j: usize| meta[j] & (DUP | BIN) == 0;
    let mut names: Vec<&[u8]> = vec![&[]; n];
    for j in 0..n {
        if !inline(j) {
            names[j] = until(&mut p, b'\n')?;
        }
    }
    let mut data: Vec<&[u8]> = vec![&[]; n];
    let mut sizes = vec![0usize; n];
    for j in 0..n {
        if meta[j] & (DUP | BIN) == BIN {
            sizes[j] = num(until(&mut p, b'\n')?)?;
        }
    }
    for j in 0..n {
        if meta[j] & (DUP | BIN) == 0 {
            names[j] = until(&mut p, b'\n')?;
            data[j] = until(&mut p, 0)?;
        }
    }
    for j in 0..n {
        if meta[j] & (DUP | BIN) == BIN {
            data[j] = take(&mut p, sizes[j])?;
        }
    }
    if p != body.len() {
        return Err(());
    }
    for j in 0..n {
        if meta[j] & DUP != 0 {
            if meta[dupref[j]] & DUP != 0 {
                return Err(());
            }
            data[j] = data[dupref[j]];
        }
    }
    // headers
    let mut hs: Vec<[u8; 512]> = Vec::with_capacity(n);
    let mut nr = 0;
    for j in 0..n {
        let tid = (meta[j] & 0x3f) as usize;
        if tid == 0 {
            hs.push(<[u8; 512]>::try_from(&raws[nr * 512..(nr + 1) * 512]).map_err(|_| ())?);
            nr += 1;
        } else {
            let t = templates.get((tid - 1) * 512..tid * 512).ok_or(())?;
            hs.push(build(t, names[j], splits.map_or(0, |s| s[j] as usize), data[j].len())?);
        }
    }
    // original order
    let seq: Vec<usize> = if omode == 0 {
        (0..n).collect()
    } else {
        if lead.is_some_and(|l| l >= n) {
            return Err(());
        }
        sorted_order(&hs, &data, omode, lead)
    };
    let mut out = Vec::with_capacity(plain.len() + n * 768);
    for &j in &seq {
        out.extend_from_slice(&hs[j]);
        out.extend_from_slice(data[j]);
        out.resize(out.len() + data[j].len().div_ceil(512) * 512 - data[j].len(), 0);
    }
    out.extend_from_slice(&plain[plain.len() - tail..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, size: usize, tf: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(&size_field(size).unwrap());
        h[136..148].copy_from_slice(b"14000000000\0");
        h[156] = tf;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let c = canon_sum(&h);
        h[148..156].copy_from_slice(&c);
        h
    }

    fn tar(files: &[(&str, Vec<u8>, u8)]) -> Vec<u8> {
        let mut d = Vec::new();
        for (name, data, tf) in files {
            d.extend_from_slice(&header(name, data.len(), *tf));
            d.extend_from_slice(data);
            d.resize(d.len() + data.len().div_ceil(512) * 512 - data.len(), 0);
        }
        d.resize(d.len() + 1024, 0);
        d
    }

    #[test]
    fn round_trip() {
        let c = b"int main(void) { return 0; } /* the same text in two files */\n".to_vec();
        let files = vec![
            ("p/", Vec::new(), b'5'),
            ("p/Makefile", b"obj-y += a.o\n".to_vec(), b'0'),
            ("p/a.c", c.clone(), b'0'),
            ("p/a.h", b"#define A 1\n".to_vec(), b'0'),
            ("p/b.c", c.clone(), b'0'),
            ("p/blob.bin", vec![0u8, 1, 2, 0, 255], b'0'),
            ("p/sub/", Vec::new(), b'5'),
            ("p/sub/Makefile", b"obj-y += c.o\n".to_vec(), b'0'),
            ("p/sub/c.c", b"void c(void) {}\n".to_vec(), b'0'),
        ];
        let d = tar(&files);
        let (plain, recon) = analyse(&d).expect("tar");
        assert_eq!(rebuild(&plain, &recon).unwrap(), d);
        assert!(plain.len() < d.len() / 4, "headers and padding are gone: {} of {}", plain.len(), d.len());
        assert_eq!(recon.len(), 8, "order derived by a sort: no group numbers stored");
        // not sorted: the order is stored, and a header with an unusual checksum is kept whole
        let mut files2 = files.clone();
        files2.swap(2, 8);
        let mut d2 = tar(&files2);
        d2[512 + 148..512 + 156].copy_from_slice(b" 004670\0");
        if let Some((plain, recon)) = analyse(&d2) {
            assert_eq!(rebuild(&plain, &recon).unwrap(), d2);
        }
    }
}
