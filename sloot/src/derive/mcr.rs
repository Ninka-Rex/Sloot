//! Minecraft region files (`.mcr` / `.mca`): the sector counts of the chunk table.
//!
//! A region file starts with 1024 entries `offset:3 sectors:1` (big-endian, in 4 KB sectors), one per chunk; the
//! chunk itself starts with its byte length. The sector count is that length rounded up to whole sectors.
//! (The chunk payloads - where nearly all of a world's bytes are - are zlib streams and go through the unwrapper.)

use super::Fields;

/// The chunk table of a region file: (position of the sector-count byte, sectors the chunk needs) per chunk; None
/// if `d` is not a region file. Does not read the sector counts.
pub(crate) fn chunks(d: &[u8]) -> Option<Vec<(usize, usize)>> {
    let n = d.len();
    if n < 8192 || n % 4096 != 0 {
        return None;
    }
    let mut chunks = Vec::new();
    {
        for k in 0..1024 {
            let off = (d[4 * k] as usize) << 16 | (d[4 * k + 1] as usize) << 8 | d[4 * k + 2] as usize;
            if off == 0 {
                continue;
            }
            let p = off * 4096;
            if off < 2 || p + 5 > n {
                return None;
            }
            let len = u32::from_be_bytes(d[p..p + 4].try_into().ok()?) as usize;
            // compression type: 1 gzip, 2 zlib, 3 none, 4 LZ4 (bit 7: stored in a side file)
            if len == 0 || p + 4 + len > n || !(1..=4).contains(&(d[p + 4] & 0x7F)) {
                return None;
            }
            chunks.push((4 * k + 3, (len + 4).div_ceil(4096)));
        }
    }
    (chunks.len() >= 2).then_some(chunks)
}

pub fn run(f: &mut Fields) -> Option<()> {
    for (at, sectors) in chunks(f.data())? {
        if sectors < 256 {
            f.be(at, 1, sectors as u64);
        }
    }
    Some(())
}
