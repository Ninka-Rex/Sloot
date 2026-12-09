//! Python bytecode (marshal streams: `.pyc` payloads, PyInstaller PYZ entries; precomp kind 20).
//!
//! A compiled Python module is one marshalled code object: a typed tree of header integers, bytecode, constants
//! (docstrings, numbers, nested code objects), name tuples and line tables. Roughly 40% of the bytes are prose
//! (docstrings, messages) scattered between binary structure. The transform splits a run of consecutive marshal
//! objects into two streams:
//!   * plain  = the text of every prose string constant (each followed by a NUL), coded by the text model;
//!   * recon  = `[20, version]` + the "skeleton": the marshal bytes with those payloads removed and their type byte
//!     replaced by a code 1..5 (FLAG_REF bit kept) so the decoder knows which strings to pull back. The skeleton is
//!     coded with the bytecode model (model/pyc.rs), which follows the same walker.
//!
//! [`Walk`] is an incremental (byte at a time) marshal parser shared by the transform, its inverse and the model.
//! Code-object layouts: version 0 = Python 3.7, 1 = 3.8-3.10, 2 = 3.11+. The layout is found by trial parse.

pub const KIND: u8 = 20;

// roles of an object (inherited by the members of a container)
pub const R_TOP: u8 = 0;
pub const R_CODE: u8 = 1;
pub const R_CONST: u8 = 2;
pub const R_NAMES: u8 = 3;
pub const R_VARNAMES: u8 = 4; // 3.11+: localsplusnames
pub const R_FREEVARS: u8 = 5;
pub const R_CELLVARS: u8 = 6;
pub const R_FILENAME: u8 = 7;
pub const R_NAME: u8 = 8;
pub const R_LNOTAB: u8 = 9; // 3.11+: linetable
pub const R_QUALNAME: u8 = 10;
pub const R_KINDS: u8 = 11;
pub const R_EXCTAB: u8 = 12;

/// Code object programs: 0x80 | k = header integer k, else an object of that role.
const PROG: [&[u8]; 3] = [
    &[0x80, 0x82, 0x83, 0x84, 0x85, R_CODE, R_CONST, R_NAMES, R_VARNAMES, R_FREEVARS, R_CELLVARS, R_FILENAME, R_NAME, 0x86, R_LNOTAB],
    &[0x80, 0x81, 0x82, 0x83, 0x84, 0x85, R_CODE, R_CONST, R_NAMES, R_VARNAMES, R_FREEVARS, R_CELLVARS, R_FILENAME, R_NAME, 0x86, R_LNOTAB],
    &[0x80, 0x81, 0x82, 0x84, 0x85, R_CODE, R_CONST, R_NAMES, R_VARNAMES, R_KINDS, R_FILENAME, R_NAME, R_QUALNAME, 0x86, R_LNOTAB, R_EXCTAB],
];
// header integer ids: 0 argcount, 1 posonlyargcount, 2 kwonlyargcount, 3 nlocals, 4 stacksize, 5 flags, 6 firstlineno

/// What the next byte of the stream is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum St {
    /// type byte of a new object
    Type,
    /// byte `i` of a little-endian fixed field of `n` bytes; `what`: see F_*
    Fixed { what: u8, i: u8, n: u8 },
    /// payload bytes (`left` to go) of the current object
    Payload,
}

pub const F_INT: u8 = 0; // TYPE_INT value
pub const F_LEN: u8 = 1; // string / bytes length
pub const F_COUNT: u8 = 2; // container size
pub const F_REF: u8 = 3; // reference index
pub const F_HDR: u8 = 4; // code header integer (Walk::hdr = id)
pub const F_LONG: u8 = 5; // digit count of a long

#[derive(Clone, Copy)]
pub struct Fr {
    pub kind: u8, // 0 sequence, 1 dict, 2 code
    pub left: u32,
    pub step: u8,
    pub role: u8,
    pub n: u32, // sequence: size
}

#[derive(Clone)]
pub struct Walk {
    pub ver: u8,
    pub skel: bool,
    pub stack: Vec<Fr>,
    pub st: St,
    pub left: u32,
    pub acc: u32,
    /// value of the last completed fixed field
    pub val: u32,
    /// type character of the current object (flag removed; skeleton codes mapped back), and its raw byte
    pub ty: u8,
    pub raw: u8,
    pub role: u8,
    pub hdr: u8,
    pub nref: u32,
    pub done: bool,
    pub bad: bool,
    /// the current payload was moved out of the skeleton
    pub moved: bool,
    /// set for one step when an object has just been completed
    pub closed: bool,
    /// skeleton: moved strings have no length field (the text stream terminates them)
    pub nolen: bool,
}

impl Walk {
    pub fn new(ver: u8, skel: bool) -> Self {
        Walk { ver, skel, stack: Vec::with_capacity(32), st: St::Type, left: 0, acc: 0, val: 0, ty: 0, raw: 0, role: R_TOP, hdr: 0, nref: 0, done: false, bad: false, moved: false, closed: false, nolen: false }
    }

    /// Start the next top-level object.
    pub fn restart(&mut self) {
        self.stack.clear();
        self.st = St::Type;
        self.role = R_TOP;
        self.nref = 0;
        self.done = false;
        self.moved = false;
    }

    fn fixed(&mut self, what: u8, n: u8) {
        self.acc = 0;
        self.st = St::Fixed { what, i: 0, n };
    }

    fn payload(&mut self, n: u32) {
        if n == 0 || self.moved {
            self.left = if self.moved { n } else { 0 };
            if self.moved {
                // the driver takes `left` bytes from the text stream, then calls `end_moved`
                self.st = St::Payload;
            } else {
                self.end_obj();
            }
        } else {
            self.left = n;
            self.st = St::Payload;
        }
    }

    /// Skeleton walks: the moved payload has been handled by the driver.
    pub fn end_moved(&mut self) {
        self.moved = false;
        self.left = 0;
        self.end_obj();
    }

    /// True when the walker waits for the driver to supply a moved payload (no skeleton byte is consumed).
    pub fn wants_moved(&self) -> bool {
        self.moved && self.st == St::Payload
    }

    fn code_step(&mut self) {
        let fr = *self.stack.last().unwrap();
        let prog = PROG[self.ver as usize];
        if fr.step as usize >= prog.len() {
            self.stack.pop();
            self.end_obj();
            return;
        }
        let it = prog[fr.step as usize];
        self.stack.last_mut().unwrap().step += 1;
        if it & 0x80 != 0 {
            self.hdr = it & 0x7F;
            self.fixed(F_HDR, 4);
        } else {
            self.role = it;
            self.st = St::Type;
        }
    }

    fn end_obj(&mut self) {
        self.closed = true;
        loop {
            let Some(fr) = self.stack.last_mut() else {
                self.done = true;
                self.st = St::Type;
                return;
            };
            match fr.kind {
                0 => {
                    fr.left -= 1;
                    if fr.left > 0 {
                        self.role = fr.role;
                        self.st = St::Type;
                        return;
                    }
                    self.stack.pop();
                }
                1 => {
                    self.role = fr.role;
                    self.st = St::Type;
                    return;
                }
                _ => {
                    self.code_step();
                    return;
                }
            }
        }
    }

    /// Consume one byte.
    pub fn push(&mut self, b: u8) {
        self.closed = false;
        match self.st {
            St::Type => {
                self.raw = b;
                let mut c = b & 0x7F;
                self.moved = false;
                if self.skel && (1..=5).contains(&c) {
                    c = b"uaAzZ"[c as usize - 1];
                    self.moved = true;
                }
                self.ty = c;
                if c == b'0' {
                    // NULL: ends a dict (only valid as a dict key)
                    match self.stack.last() {
                        Some(fr) if fr.kind == 1 => {
                            self.stack.pop();
                            self.end_obj();
                        }
                        _ => self.bad = true,
                    }
                    return;
                }
                if b & 0x80 != 0 {
                    self.nref += 1;
                }
                if self.moved && self.nolen {
                    self.left = 0;
                    self.st = St::Payload;
                    return;
                }
                match c {
                    b'N' | b'F' | b'T' | b'S' | b'.' => self.end_obj(),
                    b'i' => self.fixed(F_INT, 4),
                    b'l' => self.fixed(F_LONG, 4),
                    b'g' => self.payload(8),
                    b'y' => self.payload(16),
                    b'f' | b'z' | b'Z' => self.fixed(F_LEN, 1),
                    b's' | b't' | b'u' | b'a' | b'A' => self.fixed(F_LEN, 4),
                    b'(' | b'[' | b'<' | b'>' => self.fixed(F_COUNT, 4),
                    b')' => self.fixed(F_COUNT, 1),
                    b'{' => {
                        if self.stack.len() >= 120 {
                            self.bad = true;
                            return;
                        }
                        self.stack.push(Fr { kind: 1, left: 0, step: 0, role: self.role, n: 0 });
                        self.st = St::Type;
                    }
                    b'r' => self.fixed(F_REF, 4),
                    b'c' => {
                        if self.stack.len() >= 120 {
                            self.bad = true;
                            return;
                        }
                        self.stack.push(Fr { kind: 2, left: 0, step: 0, role: self.role, n: 0 });
                        self.code_step();
                    }
                    _ => self.bad = true,
                }
            }
            St::Fixed { what, i, n } => {
                self.acc |= (b as u32) << (8 * i);
                if i + 1 < n {
                    self.st = St::Fixed { what, i: i + 1, n };
                    return;
                }
                let v = self.acc;
                self.val = v;
                match what {
                    F_INT => self.end_obj(),
                    F_HDR => self.code_step(),
                    F_REF => {
                        if v >= self.nref {
                            self.bad = true;
                        }
                        self.end_obj();
                    }
                    F_LONG => {
                        let k = (v as i32).unsigned_abs();
                        if k > 1 << 24 {
                            self.bad = true;
                        }
                        self.payload(k * 2);
                    }
                    F_LEN => {
                        if v > 1 << 30 {
                            self.bad = true;
                        }
                        self.payload(v);
                    }
                    _ => {
                        if v > 1 << 28 || self.stack.len() >= 120 {
                            self.bad = true;
                            return;
                        }
                        if v == 0 {
                            self.end_obj();
                        } else {
                            self.stack.push(Fr { kind: 0, left: v, step: 0, role: self.role, n: v });
                            self.st = St::Type;
                        }
                    }
                }
            }
            St::Payload => {
                self.left -= 1;
                if self.left == 0 {
                    self.end_obj();
                }
            }
        }
    }
}

/// Parses one top-level object at the start of `d` with layout `ver`; returns its length.
fn parse_one(d: &[u8], ver: u8) -> Option<usize> {
    let mut w = Walk::new(ver, false);
    let mut i = 0;
    while i < d.len() {
        if w.st == St::Payload {
            // skip payloads in one step
            let n = w.left as usize;
            if n > d.len() - i {
                return None;
            }
            i += n;
            w.left = 1;
            w.push(0);
        } else {
            w.push(d[i]);
            i += 1;
        }
        if w.bad {
            return None;
        }
        if w.done {
            return Some(i);
        }
    }
    None
}

/// Cheap test for the start of a marshalled code object: small header integers, then the bytecode bytes object.
fn plausible(d: &[u8]) -> bool {
    if d.len() < 64 || d[0] & 0x7F != b'c' {
        return false;
    }
    let int = |k: usize| u32::from_le_bytes([d[1 + 4 * k], d[2 + 4 * k], d[3 + 4 * k], d[4 + 4 * k]]);
    (0..4).all(|k| int(k) < 65536) && (d[21] & 0x7F == b's' || d[25] & 0x7F == b's')
}

/// How the strings are moved out (high bits of the recon version byte): NUL terminator, no length in the skeleton.
pub const MODE: u8 = 2;

/// A prose string: worth moving to the text stream.
fn prose(s: &[u8]) -> bool {
    s.len() >= 12 && s.iter().any(|&b| b == b' ' || b == b'\n') && !s.contains(&0)
}

/// The scan's memory of the last sequence of top-level marshal code objects turned down for holding too few bytes or
/// too little prose text: later starts in the same sequence are answered without re-walking the tail.
#[derive(Default)]
pub struct Rejected {
    /// `(offset_in_data, text_len_before)` for each consecutive code object in the sequence.
    objs: Vec<(usize, usize)>,
    ver: u8,
    end: usize,
    total_text: usize,
}

impl Rejected {
    fn fails_from(&self, data: &[u8], i: usize) -> bool {
        let Ok(k) = self.objs.binary_search_by_key(&i, |x| x.0) else {
            return false;
        };
        if k == 0 {
            return false;
        }
        if self.end - i >= 256 && self.total_text - self.objs[k].1 >= 64 {
            return false;
        }
        // Only valid if no earlier version in `[1, 2, 0]` parses `data[i..]` differently.
        let earlier = match self.ver {
            1 => &[][..],
            2 => &[1u8][..],
            _ => &[1u8, 2u8][..],
        };
        !earlier.iter().any(|&v| parse_one(&data[i..], v).is_some())
    }
}

/// Finds a run of marshalled code objects at `data[i..]`, reusing `memo` across calls on the same `data`.
pub fn analyse_at(data: &[u8], i: usize, memo: &mut Rejected) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if memo.fails_from(data, i) {
        return None;
    }
    match walk(&data[i..]) {
        Ok(v) => Some(v),
        Err(Some(mut r)) => {
            r.objs.iter_mut().for_each(|x| x.0 += i);
            r.end += i;
            *memo = r;
            None
        }
        Err(None) => None,
    }
}

/// Finds a run of marshalled code objects at the start of `d`: (bytes used, plain = text, recon = [20, ver] + skeleton).
#[cfg(test)]
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    walk(d).ok()
}

fn walk(d: &[u8]) -> Result<(usize, Vec<u8>, Vec<u8>), Option<Rejected>> {
    if !plausible(d) {
        return Err(None);
    }
    let Some(ver) = [1u8, 2, 0].into_iter().find(|&v| parse_one(d, v).is_some()) else {
        return Err(None);
    };
    let mut objs = Vec::new();
    let mut used = 0;
    while used < d.len() && plausible(&d[used..]) {
        match parse_one(&d[used..], ver) {
            Some(n) => {
                objs.push((used, 0));
                used += n;
            }
            None => break,
        }
    }
    if used < 256 {
        return Err((objs.len() > 1).then_some(Rejected { objs, ver, end: used, total_text: 0 }));
    }
    let mut text = Vec::new();
    let mut skel = vec![KIND, ver | MODE << 4];
    let mut w = Walk::new(ver, false);
    let mut i = 0;
    let mut obj_idx = 0;
    while i < used {
        if w.done {
            w.restart();
            obj_idx += 1;
            if obj_idx < objs.len() {
                objs[obj_idx].1 = text.len();
            }
        }
        if w.st == St::Payload {
            let n = w.left as usize;
            skel.extend_from_slice(&d[i..i + n]);
            i += n;
            w.left = 1;
            w.push(0);
            continue;
        }
        let b = d[i];
        let at_type = w.st == St::Type;
        let was_len = matches!(w.st, St::Fixed { what: F_LEN, .. });
        w.push(b);
        i += 1;
        if at_type {
            skel.push(b);
            continue;
        }
        if was_len && w.st == St::Payload && w.role == R_CONST && matches!(w.ty, b'u' | b'a' | b'A' | b'z' | b'Z') && prose(&d[i..i + w.left as usize]) {
            // the length field has just been completed: retag the type byte, move the payload
            skel.push(b);
            let n = w.left as usize;
            let hl = if matches!(w.ty, b'z' | b'Z') { 1 } else { 4 };
            let tp = skel.len() - hl - 1;
            let code = 1 + b"uaAzZ".iter().position(|&c| c == w.ty).unwrap() as u8;
            skel[tp] = skel[tp] & 0x80 | code;
            skel.truncate(tp + 1);
            text.extend_from_slice(&d[i..i + n]);
            text.push(0);
            i += n;
            w.left = 1;
            w.push(0);
            continue;
        }
        skel.push(b);
    }
    if text.len() < 64 {
        return Err((objs.len() > 1).then_some(Rejected { objs, ver, end: used, total_text: text.len() }));
    }
    Ok((used, text, skel))
}

pub fn rebuild(text: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    let h = *recon.get(1).ok_or(())?;
    let ver = h & 15;
    if ver > 2 || h >> 4 != MODE {
        return Err(());
    }
    let sk = &recon[2..];
    let mut out = Vec::with_capacity(sk.len() + text.len());
    let mut w = Walk::new(ver, true);
    w.nolen = true;
    let mut tp = 0;
    let mut type_at = 0;
    for &b in sk {
        if w.done {
            w.restart();
        }
        if w.st == St::Type {
            type_at = out.len();
        }
        w.push(b);
        if w.bad {
            return Err(());
        }
        out.push(b);
        if w.st != St::Type && type_at + 1 == out.len() && w.moved {
            out[type_at] = b & 0x80 | w.ty;
        }
        if w.wants_moved() {
            let n = text.get(tp..).ok_or(())?.iter().position(|&x| x == 0).ok_or(())?;
            if matches!(w.ty, b'z' | b'Z') {
                if n > 255 {
                    return Err(());
                }
                out.push(n as u8);
            } else {
                out.extend_from_slice(&(n as u32).to_le_bytes());
            }
            let s = text.get(tp..tp + n).ok_or(())?;
            out.extend_from_slice(s);
            tp += n + 1;
            w.end_moved();
        }
    }
    if tp != text.len() || !(w.done || sk.is_empty()) {
        return Err(());
    }
    Ok(out)
}

/// The stream is the skeleton of a kind-20 segment (the recon stream of the container).
pub fn is_skeleton(d: &[u8]) -> bool {
    d.len() >= 32 && d[0] == KIND && d[1] >> 4 == MODE && d[1] & 15 <= 2 && d[2] & 0x7F == b'c'
}
