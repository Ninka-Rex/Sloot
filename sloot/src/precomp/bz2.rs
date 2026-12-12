//! bzip2 streams (precomp kind 29): replaced by their decompressed data when re-compressing gives the same bytes.
//!
//! bzip2 has one widespread encoder (libbz2; the crate used here is a Rust port that produces identical output),
//! and its only setting that changes the output is the block size, which the stream header names (`BZh1`..`BZh9`).
//! So a stream is decoded, encoded again at that level and compared; if equal, the archive keeps the decoded data
//! (which the stronger models then code) and one byte of recon. Streams from other encoders (7-Zip's, lbzip2's
//! own block splitting) do not compare equal and stay as they are. A multi-stream file (pbzip2) is a sequence of
//! such streams, each found on its own.
//!
//! Recon: `[29, level]`.

use bzip2::{Action, Compress, Compression, Decompress, Status};

/// Streams whose decoded size passes this are left alone (memory: input + output + the check's copy).
const MAX_PLAIN: usize = 1 << 28;

fn encode(plain: &[u8], level: u32) -> Option<Vec<u8>> {
    let mut c = Compress::new(Compression::new(level), 30);
    let mut out = Vec::with_capacity(plain.len() / 3 + 1024);
    loop {
        let before = c.total_in() as usize;
        if out.capacity() - out.len() < 1 << 16 {
            out.reserve(1 << 20);
        }
        match c.compress_vec(&plain[before..], &mut out, Action::Finish).ok()? {
            Status::StreamEnd => return Some(out),
            _ => continue,
        }
    }
}

/// A bzip2 stream at the start of `w`: (bytes used, plain, recon).
pub fn analyse(w: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if w.len() < 32 || &w[..3] != b"BZh" || !(b'1'..=b'9').contains(&w[3]) || w[4..10] != [0x31, 0x41, 0x59, 0x26, 0x53, 0x59] {
        return None;
    }
    let level = (w[3] - b'0') as u32;
    let mut d = Decompress::new(false);
    let mut plain = Vec::with_capacity((w.len() * 4).min(64 << 20));
    loop {
        if plain.capacity() - plain.len() < 1 << 16 {
            plain.reserve(4 << 20);
        }
        let (i0, o0) = (d.total_in(), plain.len());
        match d.decompress_vec(&w[i0 as usize..], &mut plain).ok()? {
            Status::StreamEnd => {
                if plain.len() > MAX_PLAIN || !super::deflate::within_ratio(plain.len(), d.total_in() as usize) {
                    return None;
                }
                break;
            }
            _ => {
                if plain.len() > MAX_PLAIN || !super::deflate::within_ratio_so_far(plain.len(), d.total_in() as usize) || (d.total_in() == i0 && plain.len() == o0 && plain.capacity() > plain.len()) {
                    return None; // too large, or truncated
                }
            }
        }
    }
    let used = d.total_in() as usize;
    if plain.is_empty() || encode(&plain, level)?.as_slice() != &w[..used] {
        return None;
    }
    Some((used, plain, vec![29, level as u8]))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let level = *recon.get(1)? as u32;
    if !(1..=9).contains(&level) {
        return None;
    }
    encode(plain, level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_that_expands_too_much_is_left_packed() {
        // 4 MB of one repeated line: about 1,300 bytes of bzip2, three thousand to one
        let text: Vec<u8> = b"the same line again and again
".iter().copied().cycle().take(4_000_000).collect();
        let z = encode(&text, 9).unwrap();
        assert!(z.len() * super::super::deflate::MAX_RATIO < text.len());
        assert!(analyse(&z).is_none());
    }

    #[test]
    fn round_trip() {
        let text: Vec<u8> = (0..300_000u32).flat_map(|i| format!("line {} of the test, {}\n", i, i * 7919 % 1000).into_bytes()).collect();
        for level in [1, 9] {
            let z = encode(&text, level).unwrap();
            let mut two = z.clone();
            two.extend_from_slice(b"trailing bytes");
            let (used, plain, recon) = analyse(&two).unwrap();
            assert_eq!((used, &plain), (z.len(), &text));
            assert_eq!(rebuild(&plain, &recon).unwrap(), z);
        }
        assert!(analyse(b"BZh91AY&SY not really a stream at all.....").is_none());
    }
}
