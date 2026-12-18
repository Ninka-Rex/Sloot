//! Git pack deltas (precomp kind 45, a wrapper around the zlib segment that holds the delta; exp 332).
//!
//! A git pack stores most versions of a file as a delta against another object: two sizes (base, result), then
//! instructions that either copy a range of the base (`1xxxxxxx` and up to 7 offset and size bytes) or insert the
//! next n bytes (`0nnnnnnn`, n 1 to 127). The inserted bytes are new content (code, text, parts of a program); the
//! instructions are numbers. Mixed together each spoils the other's statistics: split, the two parts of a pack's
//! deltas coded 9.8 % smaller (exp 328).
//!
//! The inflated delta becomes its inserted bytes (the segment's plain, which goes on to the model of its content);
//! the instructions, with the inserted bytes left out, go into the recipe, where the instructions of all the
//! deltas of a file share a stream. The merge is exact by construction (an insert of n takes the next n inserted
//! bytes), and every split is checked anyway.
//!
//! Recon: `[45] + var(instruction bytes) + instructions + the recon of the segment it wraps`.

use super::put_var;

/// A LEB128 size at the start of a delta.
fn size(d: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for k in 0..10 {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7F) as u64) << (7 * k);
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Walk a delta: for each instruction, `on(instruction bytes, inserted bytes)`. None unless it is a well-formed
/// delta: the copies inside the base, the result exactly its stated size, the instructions ending at its end.
fn walk<'a>(d: &'a [u8], mut on: impl FnMut(&'a [u8], &'a [u8])) -> Option<()> {
    let mut p = 0;
    let base = size(d, &mut p)?;
    let result = size(d, &mut p)?;
    on(&d[..p], &[]);
    let mut out = 0u64;
    while p < d.len() {
        let st = p;
        let c = d[p];
        p += 1;
        if c & 0x80 != 0 {
            let (mut off, mut len) = (0u64, 0u64);
            for k in 0..4 {
                if c & (1 << k) != 0 {
                    off |= (*d.get(p)? as u64) << (8 * k);
                    p += 1;
                }
            }
            for k in 0..3 {
                if c & (0x10 << k) != 0 {
                    len |= (*d.get(p)? as u64) << (8 * k);
                    p += 1;
                }
            }
            if len == 0 {
                len = 0x10000;
            }
            if off + len > base {
                return None;
            }
            out += len;
            on(&d[st..p], &[]);
        } else if c != 0 {
            let ins = d.get(p..p + c as usize)?;
            p += c as usize;
            out += c as u64;
            on(&d[st..st + 1], ins);
        } else {
            return None;
        }
    }
    (out == result).then_some(())
}

/// A delta split into (inserted bytes, instructions), or None if `d` is not one worth splitting.
pub fn split(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // (a short stream could parse as a delta by chance; a delta of a few instructions gains nothing)
    if d.len() < 64 {
        return None;
    }
    let (mut ins, mut instr, mut n, mut inserts) = (Vec::new(), Vec::new(), 0usize, 0usize);
    walk(d, |i, b| {
        instr.extend_from_slice(i);
        ins.extend_from_slice(b);
        n += 1;
        inserts += !b.is_empty() as usize;
    })?;
    // the header plus at least two instructions, one of them an insert (a delta of copies alone is all numbers:
    // nothing to split)
    if n < 3 || inserts == 0 {
        return None;
    }
    Some((ins, instr))
}

/// The delta from its inserted bytes and instructions.
pub fn join(ins: &[u8], instr: &[u8]) -> Option<Vec<u8>> {
    let mut o = Vec::with_capacity(ins.len() + instr.len());
    let (mut i, mut q) = (0usize, 0usize);
    // the two sizes
    size(instr, &mut i)?;
    size(instr, &mut i)?;
    o.extend_from_slice(&instr[..i]);
    while i < instr.len() {
        let c = instr[i];
        if c & 0x80 != 0 {
            let n = 1 + (c & 0x7F).count_ones() as usize;
            o.extend_from_slice(instr.get(i..i + n)?);
            i += n;
        } else if c != 0 {
            o.push(c);
            o.extend_from_slice(ins.get(q..q + c as usize)?);
            q += c as usize;
            i += 1;
        } else {
            return None;
        }
    }
    (q == ins.len()).then_some(o)
}

/// The segment (`plain`, `recon`: an inflated zlib or deflate stream) as its delta's inserted bytes, if it holds a
/// git delta that splits.
pub fn wrap(plain: &[u8], recon: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if !matches!(recon.first(), Some(0) | Some(1)) {
        return None;
    }
    let (ins, instr) = split(plain)?;
    if join(&ins, &instr)? != plain {
        return None;
    }
    let mut r = Vec::with_capacity(recon.len() + instr.len() + 6);
    r.push(45);
    put_var(&mut r, instr.len() as u64);
    r.extend_from_slice(&instr);
    r.extend_from_slice(recon);
    Some((ins, r))
}

/// The delta from the plain (inserted bytes) and `recon` (after the kind byte), with the length of the instructions
/// read: (delta, the wrapped segment's recon).
pub fn unwrap<'a>(plain: &[u8], recon: &'a [u8]) -> Option<(Vec<u8>, &'a [u8])> {
    let mut p = 0;
    let n = usize::try_from(size(recon, &mut p)?).ok()?;
    let instr = recon.get(p..p.checked_add(n)?)?;
    Some((join(plain, instr)?, &recon[p + n..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(o: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            o.push(v as u8 | 0x80);
            v >>= 7;
        }
        o.push(v as u8);
    }

    /// A delta of `base_len` bytes: copy 100 at 10, insert the text, copy 0x10000 (size 0) at 0, insert 3.
    fn sample() -> Vec<u8> {
        let text = b"fn main() { println!(\"hello, world\"); } // a line of new code inserted here";
        let mut d = Vec::new();
        var(&mut d, 0x20000);
        var(&mut d, 100 + text.len() as u64 + 0x10000 + 3);
        d.extend_from_slice(&[0x80 | 0x01 | 0x10, 10, 100]);
        d.push(text.len() as u8);
        d.extend_from_slice(text);
        d.push(0x80); // offset 0, size 0 = 0x10000
        d.push(3);
        d.extend_from_slice(b"end");
        d
    }

    #[test]
    fn split_and_join() {
        let d = sample();
        let (ins, instr) = split(&d).unwrap();
        assert!(ins.starts_with(b"fn main()") && ins.ends_with(b"end"));
        assert_eq!(instr.len() + ins.len(), d.len());
        assert_eq!(join(&ins, &instr).unwrap(), d);
        let (p, r) = wrap(&d, &[1, 7, 7]).unwrap();
        assert_eq!(r[0], 45);
        let (back, inner) = unwrap(&p, &r[1..]).unwrap();
        assert_eq!(back, d);
        assert_eq!(inner, &[1, 7, 7]);
    }

    #[test]
    fn not_deltas() {
        let mut d = sample();
        // wrong result size
        d[3] ^= 1;
        assert!(split(&d).is_none());
        // a copy past the base
        let mut d = sample();
        d[0] = 50;
        d[1] = 0;
        assert!(split(&d[1..]).is_none() || split(&d).is_none());
        // text is not a delta; nor is a short stream
        assert!(split(&b"plain text that happens to be here, long enough to be looked at as a delta".repeat(2)).is_none());
        assert!(split(&sample()[..40]).is_none());
        // only segments of zlib or deflate streams are wrapped
        assert!(wrap(&sample(), &[8]).is_none());
    }

    #[test]
    fn damaged_recipes_are_refused() {
        let d = sample();
        let (p, r) = wrap(&d, &[1]).unwrap();
        for cut in 0..r.len() {
            let _ = unwrap(&p, &r[1..cut.max(1)]);
        }
        for k in 1..r.len() {
            let mut b = r.clone();
            b[k] ^= 0x55;
            let _ = unwrap(&p, &b[1..]);
        }
        assert!(unwrap(&p[1..], &r[1..]).is_none());
    }
}
