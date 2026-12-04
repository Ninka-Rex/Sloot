//! Binary FBX (Autodesk 3D scenes, version 7.x): node lengths and array sizes.
//!
//! A node record is `end_offset num_props prop_list_len name_len:u8 name props children [null record]` (offsets
//! 32-bit before version 7500, 64-bit from it). Derivable from the structure:
//!   * every array property's `compressed_length`: the length of its zlib stream (encoding 1) or count x element
//!     size (encoding 0);
//!   * `prop_list_len`: where the properties end;
//!   * `end_offset` of a node without children: the end of its properties.
//! A node with children keeps its `end_offset` (the walk needs it to tell a child from the next sibling) - which
//! is also how the walk tells the two cases apart on the way back: a node whose `end_offset` reads zero is one
//! whose offset was derived, so it has no children. A null record (end of a child list) is all zeros, including
//! the name length, which a node never has.
//!
//! On the FBX files tried, 100% of these fields were predicted (107,217 nodes, 34,332 arrays in the largest scene).

use super::Fields;
use flate2::{Decompress, FlushDecompress, Status};

/// Length of the zlib stream at `s[0]`.
fn zlen(s: &[u8]) -> Option<usize> {
    let mut z = Decompress::new(true);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let (i0, o0) = (z.total_in(), z.total_out());
        let st = z.decompress(s.get(i0 as usize..)?, &mut buf, FlushDecompress::None).ok()?;
        if st == Status::StreamEnd {
            return Some(z.total_in() as usize);
        }
        if z.total_in() == i0 && z.total_out() == o0 {
            return None; // no progress: truncated or not zlib
        }
    }
}

struct W {
    w: usize,
}

impl W {
    fn get(&self, d: &[u8], p: usize) -> Option<u64> {
        let b = d.get(p..p + self.w)?;
        Some(if self.w == 8 { u64::from_le_bytes(b.try_into().ok()?) } else { u32::from_le_bytes(b.try_into().ok()?) as u64 })
    }
}

/// One node at `p`; returns the position after it, or None for a null record (at its start) / an error.
fn node(f: &mut Fields, p: usize, w: &W, depth: u32) -> Option<Option<usize>> {
    let n = f.len();
    let wd = w.w;
    if depth > 64 || p + 3 * wd + 1 > n {
        return None;
    }
    let (end_raw, nprops, name_len) = {
        let d = f.data();
        (w.get(d, p)?, w.get(d, p + wd)?, d[p + 3 * wd] as usize)
    };
    if nprops == 0 && name_len == 0 {
        return Some(None); // null record
    }
    if name_len == 0 || nprops > (n as u64) {
        return None;
    }
    let ps = p + 3 * wd + 1 + name_len;
    let mut q = ps;
    for _ in 0..nprops {
        let t = *f.data().get(q)?;
        q += 1;
        let fixed = match t {
            b'Y' => 2,
            b'C' => 1,
            b'I' | b'F' => 4,
            b'D' | b'L' => 8,
            _ => 0,
        };
        if fixed > 0 {
            q += fixed;
            continue;
        }
        match t {
            b'S' | b'R' => {
                let l = u32::from_le_bytes(f.data().get(q..q + 4)?.try_into().ok()?) as usize;
                q = q.checked_add(4 + l)?;
            }
            b'f' | b'd' | b'l' | b'i' | b'b' => {
                let (count, enc) = {
                    let d = f.data();
                    (u32::from_le_bytes(d.get(q..q + 4)?.try_into().ok()?) as usize, u32::from_le_bytes(d.get(q + 4..q + 8)?.try_into().ok()?))
                };
                let el = match t {
                    b'd' | b'l' => 8,
                    b'f' | b'i' => 4,
                    _ => 1,
                };
                let pred = match enc {
                    0 => count.checked_mul(el)?,
                    1 => zlen(f.data().get(q + 12..)?)?,
                    _ => return None,
                };
                let real = f.le(q + 8, 4, pred as u64) as usize;
                q = q.checked_add(12 + real)?;
            }
            _ => return None,
        }
        if q > n {
            return None;
        }
    }
    f.le(p + 2 * wd, wd, (q - ps) as u64);
    // forward: the real end equals the end of the properties; back: a derived end reads zero
    if end_raw == 0 || end_raw == q as u64 {
        f.le(p, wd, q as u64);
        return Some(Some(q));
    }
    let mut c = q;
    loop {
        match node(f, c, w, depth + 1)? {
            Some(e) => c = e,
            None => {
                c += 3 * wd + 1; // null record: 13 or 25 bytes
                break;
            }
        }
    }
    (end_raw == c as u64).then_some(Some(c))
}

pub fn run(f: &mut Fields) -> Option<()> {
    let (ver, wd) = {
        let d = f.data();
        if d.get(..21)? != b"Kaydara FBX Binary  \0" {
            return None;
        }
        let v = u32::from_le_bytes(d.get(23..27)?.try_into().ok()?);
        (v, if v >= 7500 { 8 } else { 4 })
    };
    if !(6000..10000).contains(&ver) {
        return None;
    }
    let w = W { w: wd };
    let mut p = 27;
    let mut any = false;
    while let Some(e) = node(f, p, &w, 0)? {
        p = e;
        any = true;
    }
    any.then_some(())
}
