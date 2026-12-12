//! ZIP containers (`.zip`, `.epub`, `.docx`, `.xlsx`, `.pptx`, `.jar`, `.apk`, `.odt`):
//!
//! The Central Directory at the end of a ZIP duplicates almost every field of every Local File Header
//! (version needed, flags, method, mtime/mdate, CRC-32, compressed/uncompressed sizes, name/extra lengths,
//! filename, extra field) plus the local header offsets and End of Central Directory counts/sizes.
//! For stored (uncompressed, method 0) entries, the local header CRC-32 and uncompressed size also follow
//! directly from the stored bytes.
//!
//! Blanking those redundant copies leaves all Local File Headers (except stored-entry CRC/usize) and
//! Data Descriptors intact so `archive::unwrap::zip_fields` still blanks deflated entries' CRC/sizes.

use super::Fields;

fn u16le(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32le(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

struct Lfh {
    pos: usize,
    ver: u16,
    flags: u16,
    method: u16,
    mtime: u16,
    mdate: u16,
    crc: u32,
    csize: u32,
    usize_: u32,
    nl: usize,
    el: usize,
    data_pos: usize,
}

pub fn run(f: &mut Fields) -> Option<()> {
    let n = f.len();
    if n < 64 || !f.data().starts_with(b"PK\x03\x04") {
        return None;
    }

    // 1. Walk Local File Headers from offset 0 without reading any field we will blank.
    let mut lfhs: Vec<Lfh> = Vec::new();
    let cd_start = {
        let d = f.data();
        let mut p = 0usize;
        while p + 30 <= n && &d[p..p + 4] == b"PK\x03\x04" {
            let ver = u16le(d, p + 4)?;
            let flags = u16le(d, p + 6)?;
            let method = u16le(d, p + 8)?;
            let mtime = u16le(d, p + 10)?;
            let mdate = u16le(d, p + 12)?;
            let csize_hdr = u32le(d, p + 18)?;
            let nl = u16le(d, p + 26)? as usize;
            let el = u16le(d, p + 28)? as usize;
            let data_pos = p.checked_add(30)?.checked_add(nl)?.checked_add(el)?;
            if data_pos > n || p > u32::MAX as usize {
                return None;
            }
            if flags & 8 == 0 {
                if csize_hdr == u32::MAX {
                    return None; // ZIP64
                }
                let next = data_pos.checked_add(csize_hdr as usize)?;
                if next > n {
                    return None;
                }
                lfhs.push(Lfh {
                    pos: p,
                    ver,
                    flags,
                    method,
                    mtime,
                    mdate,
                    crc: 0,
                    csize: csize_hdr,
                    usize_: 0,
                    nl,
                    el,
                    data_pos,
                });
                p = next;
            } else {
                // Data descriptor (12 bytes, or 16 bytes with optional PK\x07\x08) immediately precedes the next header.
                let mut q = data_pos.checked_add(12)?;
                let mut found = None;
                while q + 4 <= n {
                    let k = memchr::memmem::find(&d[q..], b"PK")?;
                    let idx = q + k;
                    if idx + 4 > n {
                        break;
                    }
                    let sig = &d[idx..idx + 4];
                    if sig == b"PK\x03\x04" || sig == b"PK\x01\x02" {
                        let dd_csz = u32le(d, idx - 8)?;
                        let len12 = idx - 12 - data_pos;
                        let ok12 = dd_csz as usize == len12;
                        let ok16 = idx >= data_pos + 16
                            && &d[idx - 16..idx - 12] == b"PK\x07\x08"
                            && dd_csz as usize == idx - 16 - data_pos;
                        if ok12 || ok16 {
                            let dd_crc = u32le(d, idx - 12)?;
                            let dd_usz = u32le(d, idx - 4)?;
                            found = Some((idx, dd_crc, dd_csz, dd_usz));
                            break;
                        }
                    }
                    q = idx + 2;
                }
                let (next, dd_crc, dd_csz, dd_usz) = found?;
                lfhs.push(Lfh {
                    pos: p,
                    ver,
                    flags,
                    method,
                    mtime,
                    mdate,
                    crc: dd_crc,
                    csize: dd_csz,
                    usize_: dd_usz,
                    nl,
                    el,
                    data_pos,
                });
                p = next;
            }
        }
        p
    };

    if lfhs.is_empty() || cd_start + 46 > n || &f.data()[cd_start..cd_start + 4] != b"PK\x01\x02" {
        return None;
    }

    // 2. For stored (method 0) entries without data descriptors, derive LFH CRC-32 and uncompressed size first
    //    (before the Central Directory loop uses them).
    for lfh in &mut lfhs {
        if lfh.flags & 8 == 0 {
            if lfh.method == 0 && lfh.csize > 0 {
                let crc = crate::container::crc32(&f.data()[lfh.data_pos..lfh.data_pos + lfh.csize as usize]);
                lfh.crc = f.le(lfh.pos + 14, 4, crc as u64) as u32;
                lfh.usize_ = f.le(lfh.pos + 22, 4, lfh.csize as u64) as u32;
            } else {
                lfh.crc = u32le(f.data(), lfh.pos + 14)?;
                lfh.usize_ = u32le(f.data(), lfh.pos + 22)?;
            }
        }
    }

    // 3. Walk the Central Directory and predict each entry from its Local File Header (and previous CD entry).
    let mut c = cd_start;
    let mut prev_vmb = 0u16;
    let mut prev_ext_attr = 0u32;
    let mut cd_count = 0usize;
    for (k, lfh) in lfhs.iter().enumerate() {
        if c + 46 > n || &f.data()[c..c + 4] != b"PK\x01\x02" {
            break;
        }
        if k > 0 {
            prev_vmb = f.le(c + 4, 2, prev_vmb as u64) as u16;
        } else {
            prev_vmb = u16le(f.data(), c + 4)?;
        }
        f.le(c + 6, 2, lfh.ver as u64);
        f.le(c + 8, 2, lfh.flags as u64);
        f.le(c + 10, 2, lfh.method as u64);
        f.le(c + 12, 2, lfh.mtime as u64);
        f.le(c + 14, 2, lfh.mdate as u64);
        f.le(c + 16, 4, lfh.crc as u64);
        f.le(c + 20, 4, lfh.csize as u64);
        f.le(c + 24, 4, lfh.usize_ as u64);
        let cd_nl = f.le(c + 28, 2, lfh.nl as u64) as usize;
        let cd_el = f.le(c + 30, 2, lfh.el as u64) as usize;
        let cd_cl = u16le(f.data(), c + 32)? as usize;
        if k > 0 {
            prev_ext_attr = f.le(c + 38, 4, prev_ext_attr as u64) as u32;
        } else {
            prev_ext_attr = u32le(f.data(), c + 38)?;
        }
        f.le(c + 42, 4, lfh.pos as u64);

        let next_c = c.checked_add(46)?.checked_add(cd_nl)?.checked_add(cd_el)?.checked_add(cd_cl)?;
        if next_c > n {
            return None;
        }
        if cd_nl == lfh.nl && cd_nl > 0 {
            let name = f.data()[lfh.pos + 30..lfh.pos + 30 + lfh.nl].to_vec();
            f.same(c + 46, &name);
        }
        if cd_el == lfh.el && cd_el > 0 {
            let extra = f.data()[lfh.pos + 30 + lfh.nl..lfh.pos + 30 + lfh.nl + lfh.el].to_vec();
            f.same(c + 46 + cd_nl, &extra);
        }
        c = next_c;
        cd_count += 1;
    }

    // 4. End of Central Directory (PK\x05\x06) counts, CD size, and CD offset.
    if cd_count == lfhs.len() && c + 22 <= n && &f.data()[c..c + 4] == b"PK\x05\x06" {
        f.le(c + 8, 2, cd_count as u64);
        f.le(c + 10, 2, cd_count as u64);
        f.le(c + 12, 4, (c - cd_start) as u64);
        f.le(c + 16, 4, cd_start as u64);
    }

    (cd_count > 0).then_some(())
}

#[cfg(test)]
mod tests {
    use crate::derive::{analyse, rebuild};

    fn make_zip(data_desc: bool, dd_sig: bool) -> Vec<u8> {
        let entries: &[(&[u8], &[u8], u16)] = &[
            (b"mimetype", b"application/epub+zip", 0),
            (b"OEBPS/chapter1.xhtml", b"<html><body>Hello world!</body></html>", 8),
            (b"OEBPS/styles/main.css", b"body { margin: 0; padding: 0; }", 0),
        ];
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, body, method) in entries {
            let lfh_pos = out.len() as u32;
            let crc = crate::container::crc32(body);
            let sz = body.len() as u32;
            let flags: u16 = if data_desc { 8 } else { 0 };
            let (h_crc, h_csz, h_usz) = if data_desc { (0, 0, 0) } else { (crc, sz, sz) };

            // Local File Header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // ver needed
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0x5432u16.to_le_bytes()); // mtime
            out.extend_from_slice(&0x5821u16.to_le_bytes()); // mdate
            out.extend_from_slice(&h_crc.to_le_bytes());
            out.extend_from_slice(&h_csz.to_le_bytes());
            out.extend_from_slice(&h_usz.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name);
            out.extend_from_slice(body);
            if data_desc {
                if dd_sig {
                    out.extend_from_slice(b"PK\x07\x08");
                }
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&sz.to_le_bytes());
                out.extend_from_slice(&sz.to_le_bytes());
            }

            // Central Directory Header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&0x031eu16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // ver needed
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0x5432u16.to_le_bytes());
            cd.extend_from_slice(&0x5821u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // int attr
            cd.extend_from_slice(&0x81a40000u32.to_le_bytes()); // ext attr
            cd.extend_from_slice(&lfh_pos.to_le_bytes());
            cd.extend_from_slice(name);
        }

        let cd_start = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zip_deriver_roundtrip() {
        for (dd, sig) in [(false, false), (true, false), (true, true)] {
            let z = make_zip(dd, sig);
            let (plain, recon) = analyse(&z).expect("zip deriver should trigger");
            assert_ne!(plain, z, "zip deriver should blank CD/EOCD fields");
            let back = rebuild(&plain, &recon).expect("zip deriver rebuild should succeed");
            assert_eq!(back, z, "roundtrip mismatch for dd={dd} sig={sig}");
        }
    }
}
