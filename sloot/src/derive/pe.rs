//! Windows executables (PE / PE32+).
//!
//! * **Function table** (`.pdata`, x64): one `begin, end, unwind` triple of 32-bit addresses per function, sorted.
//!   A function begins where the previous one ended (plus padding) and ends a little after it begins, so each
//!   number is stored as its distance from the one before it: small values instead of three 4-byte addresses.
//! * **Relocation table** (`.reloc`): the list of every place in the image that holds an absolute address. The
//!   places can be found by looking: an 8-byte value (4-byte for 32-bit images) inside the image's own address
//!   range. Per 4 KB page, when that search gives exactly the stored list, the list is blanked.
//! * **Checksum** in the header: the standard sum over the file.

use super::Fields;

fn u16le(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32le(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as usize)
}

struct Pe {
    opt: usize,
    plus: bool,
    machine: usize,
    base: u64,
    image: u64,
    /// (rva, virtual size, file offset, raw size)
    sections: Vec<(usize, usize, usize, usize)>,
    dirs: Vec<(usize, usize)>,
}

impl Pe {
    fn parse(d: &[u8]) -> Option<Pe> {
        if d.get(..2)? != b"MZ" {
            return None;
        }
        let pe = u32le(d, 0x3C)?;
        if d.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let machine = u16le(d, pe + 4)?;
        let nsec = u16le(d, pe + 6)?;
        let optlen = u16le(d, pe + 20)?;
        let opt = pe + 24;
        let plus = match u16le(d, opt)? {
            0x10B => false,
            0x20B => true,
            _ => return None,
        };
        let base = if plus { u64::from_le_bytes(d.get(opt + 24..opt + 32)?.try_into().ok()?) } else { u32le(d, opt + 28)? as u64 };
        let image = u32le(d, opt + 56)? as u64;
        let nd = u32le(d, opt + if plus { 108 } else { 92 })?.min(16);
        let dd = opt + if plus { 112 } else { 96 };
        let mut dirs = Vec::new();
        for k in 0..nd {
            dirs.push((u32le(d, dd + 8 * k)?, u32le(d, dd + 8 * k + 4)?));
        }
        let st = opt + optlen;
        let mut sections = Vec::new();
        for k in 0..nsec.min(96) {
            let s = st + 40 * k;
            let (vs, rva, rs, ro) = (u32le(d, s + 8)?, u32le(d, s + 12)?, u32le(d, s + 16)?, u32le(d, s + 20)?);
            if ro.checked_add(rs)? <= d.len() {
                sections.push((rva, vs, ro, rs));
            }
        }
        Some(Pe { opt, plus, machine, base, image, sections, dirs })
    }

    /// File range of `len` bytes at `rva`, if it lies in one section's stored bytes.
    fn at(&self, rva: usize, len: usize) -> Option<usize> {
        self.sections.iter().find(|s| rva >= s.0 && rva + len <= s.0 + s.3).map(|s| s.2 + (rva - s.0))
    }
}

/// The header checksum: 16-bit one's-complement style sum of the file (checksum field as zero) plus its length.
fn checksum(d: &[u8], field: usize) -> u32 {
    let mut sum = 0u64;
    let mut i = 0;
    while i + 1 < d.len() {
        if i != field && i != field + 2 {
            sum += u16::from_le_bytes([d[i], d[i + 1]]) as u64;
        }
        i += 2;
    }
    if i < d.len() {
        sum += d[i] as u64;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (sum as u32).wrapping_add(d.len() as u32)
}

pub fn run(f: &mut Fields) -> Option<()> {
    let pe = Pe::parse(f.data())?;
    // function table, x64: begin / end / unwind as distances
    if pe.machine == 0x8664 {
        if let Some(&(rva, size)) = pe.dirs.get(3) {
            if let Some(at) = pe.at(rva, size).filter(|_| size >= 12) {
                let (mut prev_end, mut prev_unw) = (0u64, 0u64);
                for k in 0..size / 12 {
                    let p = at + 12 * k;
                    let begin = f.sub_le(p, 4, prev_end);
                    prev_end = f.sub_le(p + 4, 4, begin);
                    prev_unw = f.sub_le(p + 8, 4, prev_unw);
                }
            }
        }
    }
    // relocations: per page, the list found by searching the page for addresses inside the image
    if let Some(&(rva, size)) = pe.dirs.get(5) {
        if let Some(at) = pe.at(rva, size).filter(|_| size >= 8) {
            let (w, kind) = if pe.plus { (8usize, 10u16) } else { (4usize, 3u16) };
            let mut p = at;
            while p + 8 <= at + size {
                let (page, bs) = {
                    let d = f.data();
                    (u32le(d, p)?, u32le(d, p + 4)?)
                };
                if bs < 8 || bs % 4 != 0 || p + bs > at + size {
                    break;
                }
                let mut pred: Vec<u8> = Vec::with_capacity(bs - 8);
                {
                    let d = f.data();
                    // the page's stored bytes (plus what a value starting at its end needs)
                    if let Some(s) = pe.sections.iter().find(|s| page >= s.0 && page < s.0 + s.3) {
                        let lo = s.2 + (page - s.0);
                        let hi = (lo + 0x1000 + w - 1).min(s.2 + s.3);
                        let mut o = 0;
                        while lo + o + w <= hi && o < 0x1000 {
                            let mut b = [0u8; 8];
                            b[..w].copy_from_slice(&d[lo + o..lo + o + w]);
                            let v = u64::from_le_bytes(b);
                            // 64-bit: pointers sit on 8-byte boundaries; 32-bit: anywhere (code operands)
                            if v >= pe.base && v < pe.base + pe.image && (w == 4 || (page + o) % 8 == 0) {
                                pred.extend_from_slice(&(kind << 12 | o as u16).to_le_bytes());
                                o += w;
                            } else {
                                o += if w == 8 { 8 - (page + o) % 8 } else { 1 };
                            }
                        }
                    }
                }
                if pred.len() % 4 != 0 {
                    pred.extend_from_slice(&[0, 0]); // padding entry
                }
                if pred.len() == bs - 8 {
                    f.same(p + 8, &pred);
                }
                p += bs;
            }
        }
    }
    // checksum last: it covers every other field
    let field = pe.opt + 64;
    let c = checksum(f.data(), field);
    f.le(field, 4, c as u64);
    Some(())
}
