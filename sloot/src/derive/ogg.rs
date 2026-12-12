//! Ogg containers (`.ogg`, `.opus`, `.oga`, `.ogv`, `.spx`, Ogg-FLAC): page checksums and sequence numbers.
//!
//! Every Ogg page starts with `OggS` (version 0) and carries a 4-byte sequence number (counting 0, 1, 2, ... per
//! logical bitstream serial number) and a 4-byte CRC-32 (polynomial `0x04C11DB7`, MSB-first, init 0, no final XOR)
//! over the whole page with the checksum field zeroed. Both follow from the rest of the page; blanking them removes
//! incompressible checksum noise from every ~4 KB page.

use std::collections::HashMap;
use std::sync::OnceLock;

use super::Fields;

fn crc_table() -> &'static [u32; 256] {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut r = (i as u32) << 24;
            for _ in 0..8 {
                r = if r & 0x8000_0000 != 0 { (r << 1) ^ 0x04C1_1DB7 } else { r << 1 };
            }
            *e = r;
        }
        t
    })
}

/// Standard Ogg CRC-32 over `page`, treating bytes `22..26` (the checksum field) as zero.
fn ogg_crc(page: &[u8]) -> u32 {
    let t = crc_table();
    let mut c = 0u32;
    for &b in &page[..22] {
        c = (c << 8) ^ t[((c >> 24) as u8 ^ b) as usize];
    }
    for _ in 0..4 {
        c = (c << 8) ^ t[(c >> 24) as usize];
    }
    for &b in &page[26..] {
        c = (c << 8) ^ t[((c >> 24) as u8 ^ b) as usize];
    }
    c
}

pub fn run(f: &mut Fields) -> Option<()> {
    let n = f.len();
    let mut p = 0usize;
    let mut found = false;
    let mut seqs: HashMap<u32, u32> = HashMap::new();
    while p + 27 <= n {
        let Some(at) = memchr::memmem::find(&f.data()[p..], b"OggS").map(|k| p + k) else { break };
        p = at + 4;
        let (htype, serial, page_len) = {
            let d = f.data();
            if at + 27 > n || d[at + 4] != 0 || d[at + 5] & 0xF8 != 0 {
                continue;
            }
            let nseg = d[at + 26] as usize;
            if at + 27 + nseg > n {
                continue;
            }
            let body: usize = d[at + 27..at + 27 + nseg].iter().map(|&x| x as usize).sum();
            let page_len = 27 + nseg + body;
            if at + page_len > n {
                continue;
            }
            let serial = u32::from_le_bytes(d[at + 14..at + 18].try_into().unwrap());
            (d[at + 5], serial, page_len)
        };
        let expected_seq = if htype & 2 != 0 { 0 } else { seqs.get(&serial).copied().unwrap_or(0) };
        let real_seq = f.le(at + 18, 4, expected_seq as u64) as u32;
        seqs.insert(serial, real_seq.wrapping_add(1));
        let crc = ogg_crc(&f.data()[at..at + page_len]);
        f.le(at + 22, 4, crc as u64);
        found = true;
        p = at + page_len;
    }
    found.then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive::{analyse, rebuild};

    fn make_page(htype: u8, serial: u32, seq: u32, body: &[u8]) -> Vec<u8> {
        let mut segs = Vec::new();
        let mut rem = body.len();
        while rem >= 255 {
            segs.push(255u8);
            rem -= 255;
        }
        segs.push(rem as u8);
        let mut p = Vec::with_capacity(27 + segs.len() + body.len());
        p.extend_from_slice(b"OggS");
        p.push(0); // version
        p.push(htype);
        p.extend_from_slice(&0u64.to_le_bytes()); // granule
        p.extend_from_slice(&serial.to_le_bytes());
        p.extend_from_slice(&seq.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder
        p.push(segs.len() as u8);
        p.extend_from_slice(&segs);
        p.extend_from_slice(body);
        let crc = ogg_crc(&p);
        p[22..26].copy_from_slice(&crc.to_le_bytes());
        p
    }

    #[test]
    fn ogg_round_trip_and_blanks_crc_and_seq() {
        let mut d = Vec::new();
        // two interleaved streams (e.g. audio + video)
        d.extend_from_slice(&make_page(2, 0x11223344, 0, b"OpusHead\x01\x02\x00\x00\x80\xBB\x00\x00"));
        d.extend_from_slice(&make_page(2, 0xAABBCCDD, 0, b"\x80theora\x03\x02\x01"));
        d.extend_from_slice(&make_page(0, 0x11223344, 1, &[0x5A; 300]));
        d.extend_from_slice(&make_page(0, 0xAABBCCDD, 1, &[0xA5; 512]));
        d.extend_from_slice(&make_page(4, 0x11223344, 2, &[0x33; 100]));
        let (plain, recon) = analyse(&d).expect("ogg deriver applied");
        assert_eq!(rebuild(&plain, &recon).unwrap(), d);
        // verify CRCs are blanked on the first page
        assert_eq!(&plain[22..26], &[0, 0, 0, 0]);
        assert!(plain != d);
    }
}
