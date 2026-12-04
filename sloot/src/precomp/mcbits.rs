//! Minecraft chunk data (1.16+): bit-packed long arrays -> one byte per entry (precomp kind 28).
//!
//! Inside a chunk's NBT, every 16x16x16 section stores its 4096 blocks as indices into the section's palette,
//! packed `bits` to an entry into 64-bit words (entries never span words; `bits` = 4..=10 here, from the palette
//! size). A byte model cannot follow 5- or 6-bit fields that drift across byte boundaries, so the array is unpacked:
//! one byte per block (two byte planes above 8 bits), in the file's own order (y, z, x) - neighbours in x are 1
//! apart, in z 16, in y 256. The height maps (256 entries of 9 bits in 37 words) get the same treatment.
//!
//! The word count gives the width: 4096 entries at `64 / bits` per word is a different count for every width from 4
//! to 10. Unused high bits and unused entries of the last word must be zero, or the array is left alone.
//!
//! Segment = the words only (the tag header stays in the stream). Recon: `[28, bits, entries_log2]`.

const HEIGHTMAPS: [&[u8]; 6] = [b"MOTION_BLOCKING", b"MOTION_BLOCKING_NO_LEAVES", b"OCEAN_FLOOR", b"WORLD_SURFACE", b"OCEAN_FLOOR_WG", b"WORLD_SURFACE_WG"];

/// A long-array tag at the start of `w` that is a packed array: (header length, words, bits, entries).
fn header(w: &[u8]) -> Option<(usize, usize, u32, usize)> {
    if w.len() < 16 || w[0] != 0x0C || w[1] != 0 {
        return None;
    }
    let nl = w[2] as usize;
    if !(4..=25).contains(&nl) || w.len() < 7 + nl {
        return None;
    }
    let name = &w[3..3 + nl];
    let words = u32::from_be_bytes(w[3 + nl..7 + nl].try_into().ok()?) as usize;
    let (bits, entries) = if name == b"data" {
        (
            match words {
                256 => 4,
                342 => 5,
                410 => 6,
                456 => 7,
                512 => 8,
                586 => 9,
                683 => 10,
                _ => return None,
            },
            4096,
        )
    } else if words == 37 && HEIGHTMAPS.contains(&name) {
        (9, 256)
    } else {
        return None;
    };
    Some((7 + nl, words, bits, entries))
}

/// (offset of the words, their byte length, plain, recon) for a packed array whose tag starts at `w[0]`.
pub fn analyse(w: &[u8]) -> Option<(usize, usize, Vec<u8>, Vec<u8>)> {
    let (hdr, words, bits, entries) = header(w)?;
    let body = w.get(hdr..hdr + 8 * words)?;
    let per = (64 / bits) as usize;
    let mask = (1u64 << bits) - 1;
    let wide = bits > 8;
    let mut plain = vec![0u8; if wide { 2 * entries } else { entries }];
    let mut k = 0;
    for c in body.chunks_exact(8) {
        let mut v = u64::from_be_bytes(c.try_into().ok()?);
        for _ in 0..per {
            if k < entries {
                let e = v & mask;
                plain[k] = e as u8;
                if wide {
                    plain[entries + k] = (e >> 8) as u8;
                }
                k += 1;
            } else if v & mask != 0 {
                return None;
            }
            v >>= bits;
        }
        if v != 0 {
            return None;
        }
    }
    if k != entries {
        return None;
    }
    Some((hdr, 8 * words, plain, vec![28, bits as u8, entries.trailing_zeros() as u8]))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let bits = *recon.get(1)? as u32;
    let entries = 1usize << (*recon.get(2)?).min(16);
    if !(1..=16).contains(&bits) {
        return None;
    }
    let wide = bits > 8;
    if plain.len() != if wide { 2 * entries } else { entries } {
        return None;
    }
    let per = (64 / bits) as usize;
    let mut out = Vec::with_capacity(entries.div_ceil(per) * 8);
    let mut k = 0;
    while k < entries {
        let mut v = 0u64;
        for j in 0..per {
            if k < entries {
                let e = plain[k] as u64 | if wide { (plain[entries + k] as u64) << 8 } else { 0 };
                v |= e << (j as u32 * bits);
                k += 1;
            }
        }
        out.extend_from_slice(&v.to_be_bytes());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for (bits, words) in [(4u32, 256usize), (5, 342), (6, 410), (9, 586)] {
            let per = (64 / bits) as usize;
            let mut w = b"\x0c\x00\x04data".to_vec();
            w.extend_from_slice(&(words as u32).to_be_bytes());
            let mut k = 0u64;
            for _ in 0..words {
                let mut v = 0u64;
                for j in 0..per {
                    if k < 4096 {
                        v |= ((k * 7 + k / 16) % (1 << bits)) << (j as u32 * bits);
                        k += 1;
                    }
                }
                w.extend_from_slice(&v.to_be_bytes());
            }
            w.extend_from_slice(b"tail");
            let (off, len, plain, recon) = analyse(&w).unwrap();
            assert_eq!((off, len), (11, 8 * words));
            assert_eq!(rebuild(&plain, &recon).unwrap(), w[off..off + len]);
        }
    }
}
