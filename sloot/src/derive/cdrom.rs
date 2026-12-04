//! Raw CD images (`.bin` / `.img`, 2352-byte sectors): error-detection and error-correction codes.
//!
//! Every raw sector carries, besides 2048 bytes of data, a sync pattern, its own address, a 4-byte checksum (EDC)
//! and 276 bytes of Reed-Solomon parity (ECC P and Q) - all computed from the rest of the sector. That is 12% of
//! the image, and parity bytes look random to any model.
//!
//! * Mode 1: EDC over bytes 0..0x810, then 8 zero bytes, then ECC over 0xC..0x81C (P) and 0xC..0x8C8 (Q).
//! * Mode 2 form 1 (CD-XA): the sub-header is stored twice; EDC over 0x10..0x818; ECC as above with the address
//!   taken as zero.
//! * Mode 2 form 2: EDC over 0x10..0x92C (no ECC).
//! * The address (minute : second : frame, BCD) is the previous sector's plus one.

use super::Fields;
use std::sync::OnceLock;

const SECTOR: usize = 2352;
const SYNC: [u8; 12] = [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0];

struct Luts {
    f: [u8; 256],
    b: [u8; 256],
    edc: [u32; 256],
}

fn luts() -> &'static Luts {
    static L: OnceLock<Luts> = OnceLock::new();
    L.get_or_init(|| {
        let mut l = Luts { f: [0; 256], b: [0; 256], edc: [0; 256] };
        for i in 0..256usize {
            let j = (i << 1) ^ if i & 0x80 != 0 { 0x11D } else { 0 };
            l.f[i] = j as u8;
            l.b[i ^ (j & 0xFF)] = i as u8;
            let mut e = i as u32;
            for _ in 0..8 {
                e = (e >> 1) ^ if e & 1 != 0 { 0xD801_8001 } else { 0 };
            }
            l.edc[i] = e;
        }
        l
    })
}

fn edc(d: &[u8]) -> [u8; 4] {
    let l = luts();
    d.iter().fold(0u32, |e, &b| (e >> 8) ^ l.edc[((e ^ b as u32) & 0xFF) as usize]).to_le_bytes()
}

/// One of the two parity blocks: `major` code words of `minor` bytes each over `src`.
fn ecc(src: &[u8], major: usize, minor: usize, mult: usize, inc: usize) -> Vec<u8> {
    let l = luts();
    let size = major * minor;
    let mut out = vec![0u8; 2 * major];
    for m in 0..major {
        let mut index = (m >> 1) * mult + (m & 1);
        let (mut a, mut b) = (0u8, 0u8);
        for _ in 0..minor {
            let t = src[index];
            index += inc;
            if index >= size {
                index -= size;
            }
            a ^= t;
            b ^= t;
            a = l.f[a as usize];
        }
        a = l.b[(l.f[a as usize] ^ b) as usize];
        out[m] = a;
        out[m + major] = a ^ b;
    }
    out
}

fn bcd_next(a: [u8; 3]) -> [u8; 3] {
    let v = |b: u8| (b >> 4) as u32 * 10 + (b & 15) as u32;
    let b = |v: u32| ((v / 10) << 4 | v % 10) as u8;
    let t = (v(a[0]) * 60 + v(a[1])) * 75 + v(a[2]) + 1;
    [b(t / 75 / 60 % 100), b(t / 75 % 60), b(t % 75)]
}

pub fn run(f: &mut Fields) -> Option<()> {
    let n = f.len();
    if n < 4 * SECTOR || n % SECTOR != 0 || f.data()[..12] != SYNC {
        return None;
    }
    let mut prev: Option<[u8; 3]> = None;
    for o in (0..n).step_by(SECTOR) {
        if f.data()[o..o + 12] != SYNC {
            prev = None;
            continue;
        }
        // address: the previous sector's plus one
        if let Some(p) = prev {
            f.same(o + 12, &bcd_next(p));
        }
        let mut s = [0u8; SECTOR];
        s.copy_from_slice(&f.data()[o..o + SECTOR]);
        prev = Some([s[12], s[13], s[14]]);
        match s[15] {
            1 => {
                f.same(o + 0x810, &edc(&s[..0x810]));
                s.copy_from_slice(&f.data()[o..o + SECTOR]);
                f.same(o + 0x81C, &ecc(&s[0xC..], 86, 24, 2, 86));
                s.copy_from_slice(&f.data()[o..o + SECTOR]);
                f.same(o + 0x8C8, &ecc(&s[0xC..], 52, 43, 86, 88));
            }
            2 => {
                // the sub-header twice
                f.same(o + 0x14, &s[0x10..0x14]);
                s.copy_from_slice(&f.data()[o..o + SECTOR]);
                if s[0x12] & 0x20 == 0 {
                    f.same(o + 0x818, &edc(&s[0x10..0x818]));
                    s.copy_from_slice(&f.data()[o..o + SECTOR]);
                    s[12..16].fill(0);
                    f.same(o + 0x81C, &ecc(&s[0xC..], 86, 24, 2, 86));
                    s[0x81C..0x8C8].copy_from_slice(&f.data()[o + 0x81C..o + 0x8C8]);
                    f.same(o + 0x8C8, &ecc(&s[0xC..], 52, 43, 86, 88));
                } else {
                    f.same(o + 0x92C, &edc(&s[0x10..0x92C]));
                }
            }
            _ => {}
        }
    }
    Some(())
}

/// A mode-1 sector with correct codes (tests).
#[cfg(test)]
pub fn make_mode1(addr: [u8; 3], fill: impl Fn(usize) -> u8) -> Vec<u8> {
    let mut s = vec![0u8; SECTOR];
    s[..12].copy_from_slice(&SYNC);
    s[12..15].copy_from_slice(&addr);
    s[15] = 1;
    for (k, b) in s[16..0x810].iter_mut().enumerate() {
        *b = fill(k);
    }
    let e = edc(&s[..0x810]);
    s[0x810..0x814].copy_from_slice(&e);
    let p = ecc(&s[0xC..], 86, 24, 2, 86);
    s[0x81C..0x8C8].copy_from_slice(&p);
    let q = ecc(&s[0xC..], 52, 43, 86, 88);
    s[0x8C8..].copy_from_slice(&q);
    s
}
