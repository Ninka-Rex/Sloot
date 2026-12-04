//! LLVM bitcode (precomp kind 34): the bit-packed stream turned into byte-aligned values.
//!
//! Rust `.rlib` files built with LTO carry their code as LLVM bitcode (`BC C0 DE`), a stream of fields 1..64 bits
//! wide with no byte alignment, which byte-oriented models code poorly. The stream is self-describing: every
//! record names the abbreviation it was written with, and abbreviations are defined in the stream itself (or in
//! the BLOCKINFO block). So it can be read into values and written back bit for bit: plain = every abbreviation
//! id, operand, array length, char6 as a LEB128 varint, blobs as raw bytes; block lengths (32-bit word counts)
//! are left out and recomputed. The writer is replayed from the values (VBR fields are written minimally, as
//! LLVM does; a stream written otherwise fails the check and stays as it is). Python prototype on two members:
//! bit-exact, xz on the values -29% / -34% against xz on the bitcode.
//!
//! The segment runs from after the magic to the end of the last top-level block. Recon: `[34]`.

use std::collections::HashMap;

#[derive(Clone, Copy)]
enum Op {
    Lit,
    Fixed(u32),
    Vbr(u32),
    Array,
    Char6,
    Blob,
}

struct Br<'a> {
    d: &'a [u8],
    p: usize, // bit position
}

impl Br<'_> {
    fn read(&mut self, w: u32) -> Option<u64> {
        if w == 0 {
            return Some(0);
        }
        if w > 64 || self.p + w as usize > self.d.len() * 8 {
            return None;
        }
        let mut v = 0u64;
        let mut k = 0u32;
        while k < w {
            let byte = self.d[self.p >> 3] as u64;
            let off = (self.p & 7) as u32;
            let take = (8 - off).min(w - k);
            v |= ((byte >> off) & ((1u64 << take) - 1)) << k;
            k += take;
            self.p += take as usize;
        }
        Some(v)
    }
    fn vbr(&mut self, w: u32) -> Option<u64> {
        if !(2..=32).contains(&w) {
            return None;
        }
        let hi = 1u64 << (w - 1);
        let (mut v, mut sh) = (0u64, 0u32);
        loop {
            let c = self.read(w)?;
            if sh >= 64 {
                return None;
            }
            v |= (c & (hi - 1)) << sh;
            sh += w - 1;
            if c & hi == 0 {
                return Some(v);
            }
        }
    }
    /// To the next 32-bit boundary; the skipped bits must be zero.
    fn align(&mut self) -> Option<()> {
        let r = ((32 - (self.p & 31)) & 31) as u32;
        (self.read(r)? == 0).then_some(())
    }
}

struct Bw {
    o: Vec<u8>,
    acc: u64,
    k: u32,
}

impl Bw {
    fn write(&mut self, v: u64, w: u32) {
        let mut v = if w < 64 { v & ((1u64 << w) - 1) } else { v };
        let mut w = w;
        while w > 0 {
            let take = (8 - self.k).min(w);
            self.acc |= (v & ((1u64 << take) - 1)) << self.k;
            self.k += take;
            v = if take < 64 { v >> take } else { 0 };
            w -= take;
            if self.k == 8 {
                self.o.push(self.acc as u8);
                self.acc = 0;
                self.k = 0;
            }
        }
    }
    fn vbr(&mut self, mut v: u64, w: u32) {
        let hi = 1u64 << (w - 1);
        while v >= hi {
            self.write((v & (hi - 1)) | hi, w);
            v >>= w - 1;
        }
        self.write(v, w);
    }
    fn bits(&self) -> usize {
        self.o.len() * 8 + self.k as usize
    }
    fn align(&mut self) {
        let r = ((32 - (self.bits() & 31)) & 31) as u32;
        self.write(0, r);
    }
}

fn put(o: &mut Vec<u8>, mut v: u64) {
    while v >= 128 {
        o.push((v as u8 & 127) | 128);
        v >>= 7;
    }
    o.push(v as u8);
}

struct Vr<'a> {
    v: &'a [u8],
    p: usize,
}

impl Vr<'_> {
    fn var(&mut self) -> Option<u64> {
        let (mut x, mut sh) = (0u64, 0u32);
        loop {
            let b = *self.v.get(self.p)?;
            self.p += 1;
            if sh >= 64 {
                return None;
            }
            x |= ((b & 127) as u64) << sh;
            sh += 7;
            if b < 128 {
                return Some(x);
            }
        }
    }
    fn byte(&mut self) -> Option<u8> {
        let b = *self.v.get(self.p)?;
        self.p += 1;
        Some(b)
    }
}

type Abbrevs = Vec<Vec<Op>>;

/// Reads one block body (after its header) or the top level (`bid` None), appending values to `out`.
fn read_block(r: &mut Br, out: &mut Vec<u8>, width: u32, bid: Option<u64>, info: &mut HashMap<u64, Abbrevs>, depth: u32) -> Option<()> {
    if depth > 64 || width == 0 || width > 32 {
        return None;
    }
    let mut abbrevs: Abbrevs = bid.and_then(|b| info.get(&b).cloned()).unwrap_or_default();
    let mut cur_bid: Option<u64> = None;
    loop {
        if bid.is_none() {
            // top level: blocks only; stop at anything else (or the end)
            let save = r.p;
            if r.read(width) != Some(1) {
                r.p = save;
                return Some(());
            }
            r.p = save;
        }
        let a = r.read(width)?;
        put(out, a);
        match a {
            0 => {
                r.align()?;
                return Some(());
            }
            1 => {
                let nb = r.vbr(8)?;
                let nw = r.vbr(4)?;
                r.align()?;
                let len = r.read(32)? as usize;
                put(out, nb);
                put(out, nw);
                let st = r.p;
                read_block(r, out, nw as u32, Some(nb), info, depth + 1)?;
                if r.p - st != len * 32 {
                    return None;
                }
            }
            2 => {
                let n = r.vbr(5)?;
                put(out, n);
                let mut ops = Vec::with_capacity(n.min(64) as usize);
                for _ in 0..n {
                    let lit = r.read(1)?;
                    out.push(lit as u8);
                    if lit == 1 {
                        let v = r.vbr(8)?;
                        put(out, v);
                        ops.push(Op::Lit);
                    } else {
                        let e = r.read(3)?;
                        out.push(e as u8);
                        ops.push(match e {
                            1 | 2 => {
                                let v = r.vbr(5)?;
                                put(out, v);
                                if v > 64 {
                                    return None;
                                }
                                if e == 1 { Op::Fixed(v as u32) } else { Op::Vbr(v as u32) }
                            }
                            3 => Op::Array,
                            4 => Op::Char6,
                            5 => Op::Blob,
                            _ => return None,
                        });
                    }
                }
                if bid == Some(0) {
                    info.entry(cur_bid?).or_default().push(ops);
                } else {
                    abbrevs.push(ops);
                }
            }
            3 => {
                let code = r.vbr(6)?;
                let n = r.vbr(6)?;
                put(out, code);
                put(out, n);
                let mut first = None;
                for k in 0..n {
                    let v = r.vbr(6)?;
                    put(out, v);
                    if k == 0 {
                        first = Some(v);
                    }
                }
                if bid == Some(0) && code == 1 {
                    cur_bid = first;
                }
            }
            _ => {
                let ops = abbrevs.get(a as usize - 4)?.clone();
                let mut i = 0;
                while i < ops.len() {
                    match ops[i] {
                        Op::Array => {
                            let n = r.vbr(6)?;
                            put(out, n);
                            let el = *ops.get(i + 1)?;
                            // elements of no bits (a literal, a 0-bit field) read and write nothing: a crafted count
                            // of 2^64 of them looped forever (external review, exp 180)
                            if !matches!(el, Op::Lit | Op::Fixed(0)) {
                                for _ in 0..n {
                                    field(r, out, el)?;
                                }
                            }
                            i += 2;
                        }
                        Op::Blob => {
                            let n = r.vbr(6)? as usize;
                            put(out, n as u64);
                            r.align()?;
                            for _ in 0..n {
                                out.push(r.read(8)? as u8);
                            }
                            r.align()?;
                            i += 1;
                        }
                        op => {
                            field(r, out, op)?;
                            i += 1;
                        }
                    }
                }
            }
        }
    }
}

fn field(r: &mut Br, out: &mut Vec<u8>, op: Op) -> Option<()> {
    match op {
        Op::Lit => {}
        Op::Fixed(w) => {
            if w > 0 {
                put(out, r.read(w)?)
            }
        }
        Op::Vbr(w) => put(out, r.vbr(w)?),
        Op::Char6 => out.push(r.read(6)? as u8),
        _ => return None,
    }
    Some(())
}

fn write_block(v: &mut Vr, w: &mut Bw, width: u32, bid: Option<u64>, info: &mut HashMap<u64, Abbrevs>, depth: u32) -> Option<()> {
    if depth > 64 || width == 0 || width > 32 {
        return None;
    }
    let mut abbrevs: Abbrevs = bid.and_then(|b| info.get(&b).cloned()).unwrap_or_default();
    let mut cur_bid: Option<u64> = None;
    loop {
        if bid.is_none() && v.p >= v.v.len() {
            return Some(());
        }
        let a = v.var()?;
        w.write(a, width);
        match a {
            0 => {
                w.align();
                return Some(());
            }
            1 => {
                let nb = v.var()?;
                let nw = v.var()?;
                w.vbr(nb, 8);
                w.vbr(nw, 4);
                w.align();
                let at = w.o.len();
                w.write(0, 32);
                let st = w.bits();
                write_block(v, w, nw as u32, Some(nb), info, depth + 1)?;
                let len = ((w.bits() - st) / 32) as u32;
                w.o[at..at + 4].copy_from_slice(&len.to_le_bytes());
            }
            2 => {
                let n = v.var()?;
                w.vbr(n, 5);
                let mut ops = Vec::new();
                for _ in 0..n {
                    let lit = v.byte()?;
                    w.write(lit as u64, 1);
                    if lit == 1 {
                        let x = v.var()?;
                        w.vbr(x, 8);
                        ops.push(Op::Lit);
                    } else {
                        let e = v.byte()?;
                        w.write(e as u64, 3);
                        ops.push(match e {
                            1 | 2 => {
                                let x = v.var()?;
                                w.vbr(x, 5);
                                if x > 64 {
                                    return None;
                                }
                                if e == 1 { Op::Fixed(x as u32) } else { Op::Vbr(x as u32) }
                            }
                            3 => Op::Array,
                            4 => Op::Char6,
                            5 => Op::Blob,
                            _ => return None,
                        });
                    }
                }
                if bid == Some(0) {
                    info.entry(cur_bid?).or_default().push(ops);
                } else {
                    abbrevs.push(ops);
                }
            }
            3 => {
                let code = v.var()?;
                let n = v.var()?;
                w.vbr(code, 6);
                w.vbr(n, 6);
                for k in 0..n {
                    let x = v.var()?;
                    w.vbr(x, 6);
                    if k == 0 && bid == Some(0) && code == 1 {
                        cur_bid = Some(x);
                    }
                }
            }
            _ => {
                let ops = abbrevs.get(a as usize - 4)?.clone();
                let mut i = 0;
                while i < ops.len() {
                    match ops[i] {
                        Op::Array => {
                            let n = v.var()?;
                            w.vbr(n, 6);
                            let el = *ops.get(i + 1)?;
                            if !matches!(el, Op::Lit | Op::Fixed(0)) {
                                for _ in 0..n {
                                    wfield(v, w, el)?;
                                }
                            }
                            i += 2;
                        }
                        Op::Blob => {
                            let n = v.var()? as usize;
                            w.vbr(n as u64, 6);
                            w.align();
                            for _ in 0..n {
                                w.write(v.byte()? as u64, 8);
                            }
                            w.align();
                            i += 1;
                        }
                        op => {
                            wfield(v, w, op)?;
                            i += 1;
                        }
                    }
                }
            }
        }
    }
}

fn wfield(v: &mut Vr, w: &mut Bw, op: Op) -> Option<()> {
    match op {
        Op::Lit => {}
        Op::Fixed(x) => {
            if x > 0 {
                w.write(v.var()?, x)
            }
        }
        Op::Vbr(x) => w.vbr(v.var()?, x),
        Op::Char6 => w.write(v.byte()? as u64, 6),
        _ => return None,
    }
    Some(())
}

/// Bitcode at `w[0]` (the magic): (offset of the stream after the magic, its length, plain, recon).
pub fn analyse(w: &[u8]) -> Option<(usize, usize, Vec<u8>, Vec<u8>)> {
    if w.get(..4)? != b"BC\xC0\xDE" {
        return None;
    }
    let body = &w[4..];
    let mut r = Br { d: body, p: 0 };
    // (`body` is everything after the magic up to the end of the scanned data, not this stream: a capacity from it
    // reserved up to 512 MB for every bitcode member found, and a segment kept it; a small start grows as needed)
    let mut plain = Vec::with_capacity(body.len().min(1 << 22) * 2);
    read_block(&mut r, &mut plain, 2, None, &mut HashMap::new(), 0)?;
    if r.p % 32 != 0 || r.p == 0 {
        return None;
    }
    let len = r.p / 8;
    let back = rebuild(&plain, &[34])?;
    (back[..] == body[..len]).then_some((4, len, plain, vec![34]))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    if recon != [34] {
        return None;
    }
    let mut v = Vr { v: plain, p: 0 };
    let mut w = Bw { o: Vec::with_capacity(plain.len()), acc: 0, k: 0 };
    write_block(&mut v, &mut w, 2, None, &mut HashMap::new(), 0)?;
    if w.k != 0 {
        return None;
    }
    Some(w.o)
}
