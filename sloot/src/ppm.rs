//! PPM for text-like streams of the LZ profiles (method `M_PPM`): PPMd variant H (Shkarin's model as shipped in
//! 7-Zip, pure-Rust port in the `ppmd-rust` crate). It codes whole bytes from the longest context that has seen
//! them and escapes to shorter ones, so predictable text costs one or two table visits a byte: 20 MB of enwik at
//! 23.2% and 12 MB/s on a core, where the LZ engine gives 32% at 11 MB/s and the fast CM engine 20.8% at 1.4 MB/s.
//! Binaries stay with LZ (smaller there, and it has the long-range index).
use std::io::{Read, Write};

/// Stream revision. Rev 1: memory derived from the length (12 x, at most 64 MB). Rev 2 (exp 051): the memory in MB
/// is stored in the params (`[2, order, mb lo, mb hi]`), so the encoder may choose it.
pub const PPM_REV: u8 = 2;
/// Order 8 with room to grow (exp 051): the old memory rule (12x, at most 64 MB) restarted the model, and higher
/// orders only pay with room (128 MB of enwik9: order 6 / 64 MB 29.71 MB, order 8 / 256 MB 28.39 MB; corpus text,
/// source and documents: dev -1.2%, tiny -2.2% against rev 1). A stream cut into many pieces uses `ORDER_SPLIT`.
pub const ORDER: u8 = 8;
/// Order for streams cut into pieces on every core: full enwik9, order 6 / 256 MB 182.4 MB with PPM in 17.8 s,
/// order 8 182.8 MB in 20.2 s (many models at once are memory-bound; the lower order touches less).
pub const ORDER_SPLIT: u8 = 6;

/// The long order the encoder also tries on text (exp 132): logs and markup repeat whole lines.
pub const ORDER_LONG: u8 = 16;
/// Tried where order 16 won (exp 137): JSON lines and markup gain more.
pub const ORDER_LONGER: u8 = 24;

/// Model memory (MB) for a stream of `len` bytes: enough that the model is not restarted on text (32 bytes of model
/// per input byte: with 16 the order 8 / 16 models restarted, exp 137: prose and JSON lines -2.9 %, source -2.1 %,
/// same speed), small for small streams (the allocation is cleared on every stream), at most 256 MB. The memory is
/// stored in the stream.
pub fn mem_mb(len: usize) -> u32 {
    ((len as u64 * 32) >> 20).clamp(1, 256) as u32
}

pub fn compress(data: &[u8], order: u8) -> (Vec<u8>, Vec<u8>) {
    let pg = crate::progress::task(format!("text {}", crate::progress::short(data.len() as u64)), data.len() as u64);
    let mb = mem_mb(data.len());
    let mut e = ppmd_rust::Ppmd7Encoder::new(Vec::with_capacity(data.len() / 3 + 64), order as u32, mb << 20).expect("PPMd parameters");
    let mut done = 0;
    for c in data.chunks(1 << 16) {
        e.write_all(c).expect("writing to memory");
        done += c.len();
        pg.set(done as u64);
    }
    let out = e.finish(false).expect("writing to memory");
    pg.out(data.len() as u64, out.len() as u64);
    (vec![PPM_REV, order, mb as u8, (mb >> 8) as u8], out)
}

pub fn decompress(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let mem = match params {
        [PPM_REV, _, lo, hi] => match u32::from(*lo) | u32::from(*hi) << 8 {
            // (never more than `mem_mb` gives: a crafted record must not ask for gigabytes per piece)
            mb @ 1..=256 => mb << 20,
            _ => return Err("unknown PPM parameters".into()),
        },
        _ => return Err(format!("PPM stream revision {:?} (this build: {PPM_REV}): unpack it with the sloot build that made it", params.first())),
    };
    if !(2..=64).contains(&params[1]) {
        return Err("unknown PPM parameters".into());
    }
    let pg = crate::progress::task(format!("text {}", crate::progress::short(len as u64)), len as u64);
    let mut d = ppmd_rust::Ppmd7Decoder::new(payload, params[1] as u32, mem).map_err(|_| "unknown PPM parameters".to_string())?;
    // grown as it is decoded: a crafted length runs into the end of the data, not into a huge allocation
    let mut out = Vec::with_capacity(crate::container::cap(len as u64));
    let mut buf = [0u8; 1 << 16];
    while out.len() < len {
        let n = (len - out.len()).min(buf.len());
        d.read_exact(&mut buf[..n]).map_err(|_| "damaged PPM stream".to_string())?;
        out.extend_from_slice(&buf[..n]);
        pg.set(out.len() as u64);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record claiming far more than its data holds fails without allocating that much; so does one asking for
    /// more model memory than sloot ever writes.
    #[test]
    fn crafted_sizes_are_refused() {
        let (p, c) = compress(b"some text, some text, some text", 6);
        let t = std::time::Instant::now();
        assert!(decompress(&p, &c, 1 << 40).is_err());
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
        let mut big = p.clone();
        big[2..4].copy_from_slice(&4000u16.to_le_bytes());
        assert!(decompress(&big, &c, 31).is_err());
    }

    #[test]
    fn round_trip() {
        let mut text = Vec::new();
        for i in 0..40_000u32 {
            text.extend_from_slice(format!("line {} of the test: the quick brown fox {}\n", i, i.wrapping_mul(2654435761) % 977).as_bytes());
        }
        let mut noise = vec![0u8; 300_000];
        let mut x = 88172645463325252u64;
        for b in noise.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        for d in [&text[..], &noise[..], &b"a"[..], &[][..]] {
            let (p, c) = compress(d, ORDER);
            assert_eq!(decompress(&p, &c, d.len()).unwrap(), d);
        }
        let (p, c) = compress(&text, ORDER);
        assert!(c.len() < text.len() / 4);
        // damage must not panic or hang: an error or wrong bytes (the container's CRC catches those)
        let mut bad = c.clone();
        bad[c.len() / 2] ^= 0x55;
        let _ = decompress(&p, &bad, text.len());
        assert!(decompress(&p, &c[..c.len() / 2], text.len()).map(|o| o != text).unwrap_or(true));
        assert!(decompress(&[9, 6], &c, text.len()).is_err());
    }
}
