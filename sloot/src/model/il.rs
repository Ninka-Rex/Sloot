//! .NET IL method-body tracker for modelling contexts (Params.net; a wrong parse only costs compression).
//!
//! The PE / CLI headers come before the method bodies, so the IL region is known before it is reached: it runs from
//! the end of the CLI header to the metadata root (C# / VB / F# compilers emit the bodies there, back to back). Each
//! body is a tiny (1 byte) or fat (12 bytes) header, the code (its size is in the header, so an unknown opcode only
//! makes the rest of that body opaque), and for fat bodies optional 4-aligned extra data sections.
//!
//! IL is a stack bytecode: the next opcode depends on the previous opcodes, not on the operand bytes between them
//! (tokens, branch offsets, constants), which byte-order contexts mix in. The tracker exposes the opcode history, the
//! position inside an instruction and the operand so far, and the last token each opcode used.

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
#[repr(u8)]
pub enum St {
    #[default]
    Off = 0, // outside the IL region (or not found yet)
    Head = 1,  // body header (or padding before one)
    Fat = 2,   // inside a fat header
    Op = 3,    // opcode
    Fe = 4,    // second byte of a 0xFE opcode
    Arg = 5,   // operand byte
    Blind = 6, // rest of a body after an unknown opcode
    Pad = 7,   // padding before an extra data section
    Sect = 8,  // extra data section
}

// operand kinds: 0..=8 = immediate of that size, TOK = metadata token, B1/B4 = branch, SW = switch table, BAD
const TOK: u8 = 16;
const B1: u8 = 17;
const B4: u8 = 18;
const SW: u8 = 19;
const BAD: u8 = 255;

fn kind1(op: u8) -> u8 {
    match op {
        0x00..=0x0D | 0x14..=0x1E | 0x25 | 0x26 | 0x2A | 0x46..=0x6E | 0x76 | 0x7A | 0x82..=0x8B | 0x8E | 0x90..=0xA2 | 0xB3..=0xBA | 0xC3 | 0xD1..=0xDC | 0xDF | 0xE0 => 0,
        0x0E..=0x13 | 0x1F => 1,
        0x20 | 0x22 => 4,
        0x21 | 0x23 => 8,
        0x27..=0x29 | 0x6F..=0x75 | 0x79 | 0x7B..=0x81 | 0x8C | 0x8D | 0x8F | 0xA3..=0xA5 | 0xC2 | 0xC6 | 0xD0 => TOK,
        0x2B..=0x37 | 0xDE => B1,
        0x38..=0x44 | 0xDD => B4,
        0x45 => SW,
        _ => BAD,
    }
}

fn kind2(op: u8) -> u8 {
    match op {
        0x00..=0x05 | 0x0F | 0x11 | 0x13 | 0x14 | 0x17 | 0x18 | 0x1A | 0x1D | 0x1E => 0,
        0x12 | 0x19 => 1,
        0x09..=0x0E => 2,
        0x06 | 0x07 | 0x15 | 0x16 | 0x1C => TOK,
        _ => BAD,
    }
}

/// Expected-byte sources (mixer inputs through adaptive reliability maps).
pub const NSRC: usize = 4;
const MAPN: usize = 64 * 4 * 8;
/// Size of a mixer selector.
pub const SEL: usize = 1 << 13;
#[derive(Clone)]

pub struct Il {
    lo: usize,
    hi: usize,
    found: bool,
    pub st: St,
    hdr: [u8; 12],
    hn: usize,
    left: u32, // code bytes left in the body
    more: bool,
    pub op: u32,   // current opcode (0x100 | x for 0xFE x)
    okind: u8,
    olen: u32,
    pub k: u32,    // operand bytes read
    pub opnd: u32, // operand bytes so far (little-endian)
    pub hist: [u32; 4],
    pub nin: u32, // instructions so far in this body
    pub last_tok: Vec<u32>,
    sect_left: u32,
    sect_kind: u8,
    bpos: u32,        // code offset of the next byte in the body
    pend: Vec<u32>,   // forward branch targets not reached yet (code offsets)
    heads: Vec<u32>,  // code offsets just after a forward unconditional branch (loop bodies start there)
    at_target: bool,  // the next opcode is a known branch target
    ptok: [u32; 2],   // previous tokens in the stream, any opcode
    maxrid: [u32; 256], // highest row id seen per token table (MemberRef, MethodSpec, ... are numbered by first use)
    cand: [u32; NSRC],  // expected next byte | 0x100 per source, 0 = none
    sm: crate::cm::statemap::FlatMaps,
    bit: [u8; NSRC],
    // metadata-aware state (reordered streams: the metadata block comes before the bodies)
    v2: bool,
    meta: Option<Box<Meta>>,
    nbody: usize,     // bodies started
    cls: u32,         // TypeDef row of the current method
    m_static: bool,
    m_void: bool,
    m_np: u32,
    args: Vec<u32>,   // type ids of the arguments (this first)
    locals: Vec<u32>, // type ids of the locals
    stk: Vec<u32>,    // type ids on the evaluation stack
    unk: bool,        // stack unknown (call without a signature)
    dead: bool,       // after an unconditional transfer
    tstk: Vec<(u32, [u32; 4], u8)>, // stack at pending forward branch targets (top 4)
    nasg: u32,        // locals assigned so far (highest index + 1)
    fmax: Vec<u32>,   // highest field row used, per class
    dbg: [u32; 6],
    pos1: usize, // stream offset of the next byte
    shift: usize, // stream offset - file offset of the bodies (sections are 4-aligned in the file)
}

use crate::precomp::net::{Meta, T_BYREF, T_HASH};
const T_NULL: u32 = 0x40;

/// Coarse class of a type id.
fn cat(t: u32) -> u32 {
    match t {
        0 => 0,
        2 => 1,
        3 => 2,
        4..=9 => 3,
        0xA | 0xB => 4,
        0xC | 0xD => 5,
        0xE => 6,
        0x1C => 7,
        0x18 | 0x19 => 8,
        T_NULL => 9,
        _ if t & T_BYREF != 0 => 10,
        _ if t & T_HASH != 0 => 11,
        _ if t >> 24 == 2 => 12,
        _ if t >> 24 == 1 => 13,
        _ => 14,
    }
}

fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}
fn rd16(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize)
}

impl Il {
    pub fn new() -> Self {
        Il {
            lo: usize::MAX,
            hi: 0,
            found: false,
            st: St::Off,
            hdr: [0; 12],
            hn: 0,
            left: 0,
            more: false,
            op: 0,
            okind: 0,
            olen: 0,
            k: 0,
            opnd: 0,
            hist: [0; 4],
            nin: 0,
            last_tok: vec![0; 512],
            sect_left: 0,
            sect_kind: 0,
            bpos: 0,
            pend: Vec::new(),
            heads: Vec::new(),
            at_target: false,
            ptok: [0; 2],
            maxrid: [0; 256],
            cand: [0; NSRC],
            sm: crate::cm::statemap::FlatMaps::new(NSRC, MAPN, 1023, |_| 1 << 31),
            bit: [2; NSRC],
            v2: false,
            meta: None,
            nbody: 0,
            cls: 0,
            m_static: false,
            m_void: false,
            m_np: 0,
            args: Vec::new(),
            locals: Vec::new(),
            stk: Vec::new(),
            unk: false,
            dead: false,
            tstk: Vec::new(),
            nasg: 0,
            fmax: Vec::new(),
            dbg: [0; 6],
            pos1: 0,
            shift: 0,
        }
    }

    /// Tries to locate the IL region from the headers seen so far (`f` = the file bytes so far).
    fn discover(&mut self, f: &[u8]) -> Option<()> {
        if f.len() < 0x40 || &f[..2] != b"MZ" {
            return None;
        }
        let pe = rd32(f, 0x3c)? as usize;
        let nsec = rd16(f, pe + 6)?;
        let opt = rd16(f, pe + 20)?;
        let magic = rd16(f, pe + 24)?;
        let dd = pe + 24 + if magic == 0x10b { 96 } else { 112 };
        let r2o = |r: u32| -> Option<usize> {
            for i in 0..nsec {
                let o = pe + 24 + opt + 40 * i;
                let (vs, va, rs, ra) = (rd32(f, o + 8)?, rd32(f, o + 12)?, rd32(f, o + 16)?, rd32(f, o + 20)?);
                if va <= r && r - va < vs.max(rs) {
                    return Some((r - va + ra) as usize);
                }
            }
            None
        };
        let cli = r2o(rd32(f, dd + 14 * 8)?)?;
        let md = r2o(rd32(f, cli + 8)?)?;
        if md <= cli + 72 {
            return None;
        }
        self.lo = cli + 72;
        self.hi = md;
        self.found = true;
        Some(())
    }

    fn saw_tok(&mut self, t: u32) {
        let m = &mut self.maxrid[(t >> 24) as usize];
        *m = (*m).max(t & 0xffffff);
        if t >> 24 == 4 {
            if let Some(md) = &self.meta {
                let c = md.class_of_field(t & 0xffffff) as usize;
                if let Some(f) = self.fmax.get_mut(c) {
                    *f = (*f).max(t & 0xffffff);
                }
            }
        }
    }

    #[inline]
    fn pop(&mut self) -> u32 {
        self.stk.pop().unwrap_or(0)
    }
    #[inline]
    fn push(&mut self, t: u32) {
        if self.stk.len() < 64 {
            self.stk.push(t);
        }
    }
    #[inline]
    fn top(&self, i: usize) -> u32 {
        let n = self.stk.len();
        if i < n { self.stk[n - 1 - i] } else { 0 }
    }
    /// Stack depth for contexts (7 = unknown).
    #[inline]
    fn depth(&self) -> u32 {
        if self.unk { 7 } else { self.stk.len().min(6) as u32 }
    }

    /// Stack effect of the instruction just completed (`op`, operand `opnd`).
    fn exec(&mut self) {
        let (op, v) = (self.op, self.opnd);
        if op == 0x2A {
            let want = if self.m_void { 0 } else { 1 };
            self.dbg[if self.unk { 2 } else if self.stk.len() == want { 0 } else { 1 }] += 1;
            if self.stk.len() != want && self.dbg[1] <= 12 {
            }
        }
        if matches!(op, 0x28 | 0x6F | 0x73) {
            self.dbg[if self.meta.as_ref().and_then(|m| m.method(v)).is_some() { 3 } else { 4 }] += 1;
        }
        let arg = |s: &Self, i: u32| s.args.get(i as usize).copied().unwrap_or(0);
        let loc = |s: &Self, i: u32| s.locals.get(i as usize).copied().unwrap_or(0);
        let tt = self.meta.as_ref().map_or(0, |m| if self.okind == TOK { m.type_of_token(v) } else { 0 });
        match op {
            0x02..=0x05 => self.push(arg(self, op - 2)),
            0x06..=0x09 => self.push(loc(self, op - 6)),
            0x0A..=0x0D => {
                self.pop();
                self.nasg = self.nasg.max(op - 0x0A + 1);
            }
            0x0E | 0x109 => self.push(arg(self, v)),
            0x0F | 0x10A => self.push(T_BYREF | arg(self, v) & 0x3fff_ffff),
            0x11 | 0x10C => self.push(loc(self, v)),
            0x12 | 0x10D => self.push(T_BYREF | loc(self, v) & 0x3fff_ffff),
            0x13 | 0x10E => {
                self.pop();
                self.nasg = self.nasg.max(v.min(1000) + 1);
            }
            0x14 => self.push(T_NULL),
            0x15..=0x20 | 0x11C => self.push(8),
            0x21 => self.push(0xA),
            0x22 => self.push(0xC),
            0x23 => self.push(0xD),
            0x25 => self.push(self.top(0)),
            0x28 | 0x6F | 0x73 => match self.meta.as_ref().and_then(|m| m.method(v)) {
                Some((sg, cls)) => {
                    for _ in 0..sg.np.min(64) {
                        self.pop();
                    }
                    if op == 0x73 {
                        self.push(cls);
                    } else {
                        if sg.this {
                            self.pop();
                        }
                        if sg.ret != 1 {
                            self.push(sg.ret);
                        }
                    }
                }
                None => {
                    self.stk.clear();
                    self.unk = true;
                }
            },
            0x27 | 0x29 => {
                self.stk.clear();
                self.unk = true;
            }
            0x2A | 0x7A | 0xDC | 0xDD | 0xDE | 0x11A => {
                self.stk.clear();
                self.dead = true;
            }
            0x2B | 0x38 => self.dead = true,
            0x10 | 0x26 | 0x2C | 0x2D | 0x39 | 0x3A | 0x45 | 0x80 | 0x10B | 0x111 | 0x115 => {
                self.pop();
            }
            0x2E..=0x37 | 0x3B..=0x44 | 0x51..=0x57 | 0xDF | 0x70 | 0x7D | 0x81 => {
                self.pop();
                self.pop();
            }
            0x9B..=0xA2 | 0xA4 | 0x117 | 0x118 => {
                self.pop();
                self.pop();
                self.pop();
            }
            0x46..=0x50 => {
                let t = self.pop();
                self.push(match op {
                    0x4C => 0xA,
                    0x4D => 0x18,
                    0x4E => 0xC,
                    0x4F => 0xD,
                    0x50 => if t & T_BYREF != 0 { t & !T_BYREF } else { 0x1C },
                    _ => 8,
                });
            }
            0x58..=0x64 | 0xD6..=0xDB => {
                self.pop();
            }
            0x67..=0x6E | 0x76 | 0x82..=0x8B | 0xB3..=0xBA | 0xD1..=0xD5 | 0xE0 => {
                self.pop();
                self.push(match op {
                    0x6A | 0x6E => 0xA,
                    0x6B => 0xC,
                    0x6C | 0x76 => 0xD,
                    0xD3 | 0xD4 | 0xD5 | 0xE0 => 0x18,
                    _ => 8,
                });
            }
            0x71 | 0x74 | 0x75 | 0x79 | 0xA5 => {
                self.pop();
                self.push(tt);
            }
            0x72 => self.push(0xE),
            0x7B | 0x7C | 0x7E | 0x7F => {
                let ft = self.meta.as_ref().map_or(0, |m| m.field(v));
                if op < 0x7E {
                    self.pop();
                }
                self.push(if op & 1 == 0 && op != 0x7E || op == 0x7F { T_BYREF | ft & 0x3fff_ffff } else { ft });
            }
            0x8C => {
                self.pop();
                self.push(0x1C);
            }
            0x8D => {
                self.pop();
                self.push(T_HASH | tt.wrapping_mul(0x9E37_79B1) >> 3);
            }
            0x8E => {
                self.pop();
                self.push(0x19);
            }
            0x8F | 0xC2 => {
                self.pop();
                if op == 0x8F {
                    self.pop();
                }
                self.push(T_BYREF | tt & 0x3fff_ffff);
            }
            0x90..=0x9A | 0xA3 => {
                self.pop();
                self.pop();
                self.push(match op {
                    0x96 => 0xA,
                    0x97 => 0x18,
                    0x98 => 0xC,
                    0x99 => 0xD,
                    0x9A => 0x1C,
                    0xA3 => tt,
                    _ => 8,
                });
            }
            0xC6 => {
                self.pop();
                self.push(0x16);
            }
            0xD0 => self.push(T_HASH | 1),
            0x100 => self.push(T_HASH | 2),
            0x101..=0x105 => {
                self.pop();
                self.pop();
                self.push(2);
            }
            0x106 => self.push(0x18),
            0x107 | 0x10F | 0x11D => {
                self.pop();
                self.push(0x18);
            }
            _ => {}
        }
    }

    /// A method body starts (its header is complete).
    fn begin_method(&mut self) {
        self.stk.clear();
        self.unk = false;
        self.dead = false;
        self.tstk.clear();
        self.nasg = 0;
        self.args.clear();
        self.locals.clear();
        self.m_np = 0;
        self.m_void = false;
        self.m_static = false;
        if let Some(m) = &self.meta {
            let rid = m.bodies.get(self.nbody).copied().unwrap_or(0);
            self.cls = m.class_of_method(rid);
            self.m_static = m.is_static(rid);
            if let Some((sg, _)) = m.method(0x06 << 24 | rid) {
                self.m_void = sg.ret == 1;
                self.m_np = sg.np;
                if sg.this {
                    self.args.push(0x02 << 24 | self.cls);
                }
                self.args.extend_from_slice(&sg.par[..sg.np.min(8) as usize]);
            }
            if self.st == St::Fat {
                self.locals = m.locals(u32::from_le_bytes([self.hdr[8], self.hdr[9], self.hdr[10], self.hdr[11]]));
            }
        }
        self.nbody += 1;
    }

    /// Next unused token of table `tb`.
    fn fresh(&self, tb: u32) -> u32 {
        tb << 24 | (self.maxrid[tb as usize & 255] + 1) & 0xffffff
    }

    /// (byte k of token `t`, whether the operand so far equals its low bytes)
    fn expect(&self, t: u32, v: u32, k: u32) -> u32 {
        let m = if k == 0 { true } else { (v ^ t) & (u32::MAX >> (32 - 8 * k.min(4))) == 0 };
        if m { 0x100 | (t >> (8 * k.min(3))) & 0xff } else { 0 }
    }

    fn new_body(&mut self) {
        self.bpos = 0;
        self.pend.clear();
        self.heads.clear();
        self.at_target = false;
        self.begin_method();
    }

    /// Branch operand complete: `end` = code offset after the instruction.
    fn branch(&mut self, end: u32) {
        let rel = if self.okind == B1 { self.opnd as u8 as i8 as i32 } else { self.opnd as i32 };
        let t = end.wrapping_add(rel as u32);
        if rel > 0 && self.pend.len() < 64 && !self.pend.contains(&t) {
            self.pend.push(t);
            let mut e = (t, [0u32; 4], self.stk.len().min(4) as u8);
            for i in 0..e.2 as usize {
                e.1[i] = self.top(e.2 as usize - 1 - i);
            }
            self.tstk.push(e);
        }
        if rel > 0 && matches!(self.op, 0x2B | 0x38) {
            if self.heads.len() == 16 {
                self.heads.remove(0);
            }
            self.heads.push(end);
        }
        if rel < 0 {
            // a loop closed: its head is used up
            if let Some(i) = self.heads.iter().rposition(|&h| h == t) {
                self.heads.truncate(i);
            }
        }
    }

    /// Nearest pending forward target at or after code offset `p` (u32::MAX if none).
    fn next_target(&self, p: u32) -> u32 {
        self.pend.iter().copied().filter(|&t| t >= p).min().unwrap_or(u32::MAX)
    }

    fn after_code(&mut self) {
        self.st = if !self.more {
            St::Head
        } else if self.pos1.wrapping_sub(self.shift) % 4 == 0 {
            self.hn = 0;
            St::Sect
        } else {
            St::Pad
        };
    }

    fn start_op(&mut self, op: u32, kind: u8) {
        self.op = op;
        self.hist = [op, self.hist[0], self.hist[1], self.hist[2]];
        self.nin += 1;
        self.k = 0;
        self.opnd = 0;
        self.okind = kind;
        if kind == BAD {
            self.st = St::Blind;
            return;
        }
        self.olen = match kind {
            TOK | B4 | SW => 4,
            B1 => 1,
            n => n as u32,
        };
        self.st = if self.olen == 0 { St::Op } else { St::Arg };
        if self.olen == 0 {
            self.exec();
        }
    }

    /// Byte b at stream position buf.len() - 1 was coded.
    pub fn update(&mut self, buf: &[u8]) {
        self.step(buf);
        self.candidates();
    }

    /// Expected next byte per source.
    fn candidates(&mut self) {
        self.cand = [0; NSRC];
        match self.st {
            St::Arg if self.okind == TOK => {
                let (k, v) = (self.k, self.opnd);
                let lt = self.last_tok[self.op as usize & 511];
                self.cand[0] = self.expect(self.fresh(0x0A), v, k);
                self.cand[1] = self.expect(self.fresh(if lt >> 24 == 0x0A || lt == 0 { 0x2B } else { lt >> 24 }), v, k);
                self.cand[2] = self.expect(lt, v, k);
                self.cand[3] = self.expect(self.ptok[1], v, k);
                if let Some(m) = &self.meta {
                    if self.op == 0x72 {
                        // string literals are numbered in order of first use: the next unused #US entry
                        self.cand[1] = self.expect(0x70 << 24 | m.us_next(self.maxrid[0x70]) & 0xffffff, v, k);
                    } else if (0x7B..=0x80).contains(&self.op) {
                        // the next unused field of the current class
                        let (f0, f1) = m.fields(self.cls);
                        let fm = self.fmax.get(self.cls as usize).copied().unwrap_or(0);
                        let nf = if fm == 0 { f0 } else { fm + 1 };
                        if nf >= f0 && nf < f1 {
                            self.cand[1] = self.expect(0x04 << 24 | nf, v, k);
                        }
                    }
                }
            }
            St::Arg if self.okind == B1 || self.okind == B4 => {
                let end = self.bpos + self.olen.saturating_sub(self.k);
                let t = self.next_target(end + 1);
                if t != u32::MAX {
                    self.cand[0] = self.expect(t - end, self.opnd, self.k);
                }
                if let Some(&h) = self.heads.last() {
                    self.cand[1] = self.expect(h.wrapping_sub(end), self.opnd, self.k);
                }
            }
            St::Fat if self.hn >= 8 => {
                let sig = u32::from_le_bytes([self.hdr[8], self.hdr[9], self.hdr[10], 0]);
                self.cand[0] = self.expect(self.fresh(0x11), sig, self.hn as u32 - 8);
            }
            _ => {}
        }
    }

    fn slot(&self) -> usize {
        (self.st as usize * 8 + (if self.st == St::Arg { (self.okind as usize & 3) * 2 + (self.op == 0x28 || self.op == 0x6F) as usize } else { 0 })) & 63
    }

    /// Mixer selectors: 0 = parser state and operand position; 1 = active sources and the previous opcode.
    pub fn sel(&self, j: usize, bp: u32) -> usize {
        let k = if self.st == St::Fat { self.hn & 3 } else { self.k.min(3) as usize };
        if j == 0 {
            ((self.slot() * 4 + k) * 4 + if self.st == St::Op { self.depth().min(3) as usize } else { (self.at_target as usize) * 2 + (self.nin == 0) as usize }) * 8 + bp as usize
        } else {
            let act = (0..NSRC).fold(0, |a, i| a | ((self.bit[i] != 2) as usize) << i);
            let h = if self.st == St::Arg { self.op } else { self.hist[0] } as usize;
            (act * 64 + (h ^ h >> 6) % 64) * 8 + bp as usize
        }
    }

    /// Mixer inputs: one per source.
    #[inline(always)]
    pub fn inputs(&mut self, m: &mut crate::cm::Mixer, c0: u32, bp: u32) {
        let slot = self.slot();
        let k = if self.st == St::Fat { self.hn as u32 & 3 } else { self.k.min(3) };
        for i in 0..NSRC {
            let e = self.cand[i];
            if e != 0 && e >> (8 - bp) == c0 {
                let bit = ((e >> (7 - bp)) & 1) as u8;
                let st = crate::cm::logistic::stretch(self.sm.p(i, (slot * 4 + k as usize) * 8 + bp as usize));
                self.bit[i] = bit;
                m.add(if bit == 1 { st } else { -st });
            } else {
                self.bit[i] = 2;
                m.add(0);
            }
        }
    }

    #[inline(always)]
    pub fn update_bit(&mut self, y: u32) {
        for i in 0..NSRC {
            if self.bit[i] != 2 {
                self.sm.update(i, (self.bit[i] as u32 == y) as u32);
            }
        }
    }

    fn step(&mut self, buf: &[u8]) {
        let n = buf.len();
        if n == 0 {
            return;
        }
        let pos = n - 1; // file offset of b
        let b = buf[n - 1];
        self.pos1 = pos + 1;
        if !self.found {
            if pos < 1 << 16 {
                let f = buf;
                if let Some((h, lo, md, msz, _)) = crate::precomp::net::layout(f) {
                    self.lo = h + lo + msz;
                    self.hi = h + md + msz;
                    self.found = true;
                    self.v2 = true;
                    self.shift = h + msz;
                } else if !f.starts_with(&crate::precomp::net::MAGIC[..f.len().min(4)]) {
                    let _ = self.discover(f);
                }
            }
            return;
        }
        if pos + 1 == self.lo {
            self.st = St::Head;
            if self.v2 {
                self.meta = Meta::new(buf).map(Box::new);
                if let Some(m) = &self.meta {
                    self.fmax = vec![0; m.rows(2) + 2];
                    if let Some(fb) = m.first_body {
                        let st = fb + self.shift;
                        if st > self.lo && st < self.hi {
                            self.lo = st;
                            self.st = St::Off;
                        }
                    }
                }
            }
            return;
        }
        if pos < self.lo || pos >= self.hi {
            self.st = St::Off;
            return;
        }
        if pos + 1 == self.hi {
            self.st = St::Off;
            return;
        }
        let code = matches!(self.st, St::Op | St::Fe | St::Arg | St::Blind);
        if code {
            self.left = self.left.saturating_sub(1);
            self.bpos += 1;
        }
        match self.st {
            St::Head if self.meta.as_ref().is_some_and(|m| self.nbody >= m.bodies.len()) => {
                // past the last method body: field initial values, resources
                self.st = St::Off;
                self.lo = usize::MAX;
            }
            St::Head => {
                if b & 3 == 2 {
                    self.left = (b >> 2) as u32;
                    self.more = false;
                    self.nin = 0;
                    self.hist = [0x1ff; 4];
                    self.new_body();
                    self.st = if self.left > 0 { St::Op } else { St::Head };
                } else if b & 3 == 3 {
                    self.hdr[0] = b;
                    self.hn = 1;
                    self.st = St::Fat;
                }
            }
            St::Fat => {
                self.hdr[self.hn] = b;
                self.hn += 1;
                if self.hn == 12 {
                    let fl = u16::from_le_bytes([self.hdr[0], self.hdr[1]]);
                    self.left = u32::from_le_bytes([self.hdr[4], self.hdr[5], self.hdr[6], self.hdr[7]]);
                    self.more = fl & 8 != 0;
                    self.nin = 0;
                    self.hist = [0x1fe; 4];
                    self.new_body();
                    self.saw_tok(u32::from_le_bytes([self.hdr[8], self.hdr[9], self.hdr[10], self.hdr[11]]));
                    if fl >> 12 != 3 || self.left as usize > self.hi - pos {
                        self.st = St::Head;
                    } else if self.left > 0 {
                        self.st = St::Op;
                    } else {
                        self.after_code();
                    }
                }
            }
            St::Op => {
                if b == 0xFE {
                    self.st = St::Fe;
                } else {
                    self.start_op(b as u32, kind1(b));
                }
            }
            St::Fe => self.start_op(0x100 | b as u32, kind2(b)),
            St::Arg => {
                if self.k < 4 {
                    self.opnd |= (b as u32) << (8 * self.k);
                }
                self.k += 1;
                if self.okind == SW && self.k == 4 {
                    self.olen = 4u32.saturating_add(self.opnd.min(1 << 20) * 4);
                }
                if self.k >= self.olen {
                    if self.okind != SW {
                        self.exec();
                    } else {
                        self.pop();
                    }
                    if self.okind == TOK {
                        self.last_tok[self.op as usize & 511] = self.opnd;
                        self.ptok = [self.opnd, self.ptok[0]];
                        self.saw_tok(self.opnd);
                    } else if self.okind == B1 || self.okind == B4 {
                        self.branch(self.bpos);
                    }
                    self.st = St::Op;
                }
            }
            St::Blind => {}
            St::Pad => {
                if (pos + 1).wrapping_sub(self.shift) % 4 == 0 {
                    self.st = St::Sect;
                    self.hn = 0;
                }
            }
            St::Sect => {
                if self.hn < 4 {
                    self.hdr[self.hn] = b;
                    self.hn += 1;
                    if self.hn == 4 {
                        self.sect_kind = self.hdr[0];
                        let sz = if self.sect_kind & 0x40 != 0 {
                            u32::from_le_bytes([self.hdr[1], self.hdr[2], self.hdr[3], 0])
                        } else {
                            self.hdr[1] as u32
                        };
                        self.sect_left = sz.saturating_sub(4);
                        if self.sect_left == 0 {
                            self.more = self.sect_kind & 0x80 != 0;
                            self.after_code();
                        }
                    }
                } else {
                    self.sect_left = self.sect_left.saturating_sub(1);
                    if self.sect_left == 0 {
                        self.more = self.sect_kind & 0x80 != 0;
                        self.after_code();
                    }
                }
            }
            St::Off => {}
        }
        if self.st == St::Op {
            let p = self.bpos;
            self.at_target = self.pend.contains(&p);
            if self.dead {
                self.stk.clear();
                if let Some(e) = self.tstk.iter().find(|e| e.0 == p) {
                    self.stk.extend_from_slice(&e.1[..e.2 as usize]);
                }
                self.dead = false;
                self.unk = false;
            }
            self.pend.retain(|&t| t > p);
            self.tstk.retain(|e| e.0 > p);
        }
        if code && self.left == 0 && matches!(self.st, St::Op | St::Fe | St::Arg | St::Blind) {
            self.after_code();
        }
    }

    /// Context pairs for the next byte (contexts 158-163).
    pub fn ctx(&self, j: usize, c4: u32) -> (u32, u32) {
        let st = self.st as u32;
        let (h0, h1, h2, h3) = (self.hist[0], self.hist[1], self.hist[2], self.hist[3]);
        let arg = self.st == St::Arg;
        let op = if arg || self.st == St::Fe { self.op } else { 0x3ff };
        let k = if arg { self.k.min(7) } else { 0 };
        let pos = st | k << 4 | op << 8;
        let br = arg && (self.okind == B1 || self.okind == B4);
        // code offset after the current instruction (operands only)
        let end = self.bpos + self.olen.saturating_sub(self.k);
        let (exp_fwd, exp_back) = if br {
            (self.next_target(end + 1).wrapping_sub(end).min(0xffff), self.heads.last().map_or(0xffff, |&h| end.wrapping_sub(h).min(0xfffe)))
        } else {
            (0, 0)
        };
        let gap = if arg { 0 } else { self.next_target(self.bpos).wrapping_sub(self.bpos).min(7) };
        let uncond = matches!(h0, 0x2A | 0x2B | 0x38 | 0x7A | 0xDD | 0xDE | 0xDC | 0x11A) as u32;
        if self.st == St::Fat {
            // fat header: flags, max stack, code size, local signature token (StandAloneSig rows are numbered in order)
            let hn = self.hn as u32;
            let h = |i: usize| self.hdr[i] as u32;
            let sig = u32::from_le_bytes([self.hdr[8], self.hdr[9], self.hdr[10], 0]);
            let e = if hn >= 8 { self.expect(self.fresh(0x11), sig, hn - 8) } else { 0 };
            return match j {
                0 => (st | hn << 4 | 0x158 << 20, e),
                1 => (st | hn << 4 | 0x159 << 20, e | h(self.hn - 1) << 9),
                2 => (st | hn << 4 | 0x15a << 20, h(0) | h(1) << 8 | if hn >= 4 { h(2) << 16 } else { 0 }),
                3 => (st | hn << 4 | 0x15b << 20, if hn >= 5 { h(4) | h(5) << 8 | h(6) << 16 } else { c4 & 0xffff }),
                _ => (st | hn << 4 | (0x15c + j as u32) << 20, c4 & 0xff),
            };
        }
        let (t0, t1) = (self.top(0), self.top(1));
        let d = self.depth();
        let tok = arg && self.okind == TOK;
        let hm = |x: u32| x.wrapping_mul(0x9E37_79B1);
        match j {
            // stack shape
            9 => {
                if tok {
                    (pos | 0x161 << 20, hm(t0) ^ self.opnd.rotate_left(13))
                } else {
                    (pos | 0x161 << 20, d | cat(t0) << 3 | cat(t1) << 7 | (if arg { self.opnd & 0xffff } else { h0 }) << 11)
                }
            }
            10 => {
                if tok {
                    (pos | 0x162 << 20, hm(t0) ^ hm(t1).rotate_left(9) ^ self.opnd.rotate_left(13))
                } else {
                    (pos | 0x162 << 20, hm(t0) ^ (if arg { self.opnd & 0xffff } else { h0 }))
                }
            }
            // the method: static, void, parameters; tokens: the class
            11 => {
                if tok {
                    (pos | 0x163 << 20, hm(self.cls) ^ self.opnd.rotate_left(13))
                } else if arg {
                    (pos | 0x163 << 20, (self.locals.len().min(63) as u32) | self.nasg.min(63) << 6 | (self.args.len().min(15) as u32) << 12 | (self.opnd & 0xff) << 16)
                } else {
                    (pos | 0x163 << 20, self.m_static as u32 | (self.m_void as u32) << 1 | self.m_np.min(3) << 2 | d << 4 | h0 << 7 | (h1 & 0xff) << 16)
                }
            }
            // locals: which of the first four have the type on top of the stack, how many are assigned
            12 => {
                if tok {
                    (pos | 0x164 << 20, hm(self.stk.first().copied().unwrap_or(0)) ^ d ^ self.opnd.rotate_left(13))
                } else {
                    let mut mk = 0;
                    for i in 0..4 {
                        mk |= ((t0 != 0 && self.locals.get(i) == Some(&t0)) as u32) << i;
                    }
                    (pos | 0x164 << 20, mk | self.nasg.min(7) << 4 | d.min(3) << 7 | (if arg { self.opnd & 0xff } else { h0 }) << 9 | (self.locals.len().min(7) as u32) << 18)
                }
            }
            13 => {
                if tok {
                    (pos | 0x165 << 20, hm(self.cls) ^ self.ptok[0].rotate_left(7) ^ self.opnd.rotate_left(13))
                } else {
                    (pos | 0x165 << 20, hm(self.cls) ^ h0 ^ h1 << 9)
                }
            }
            14 => {
                if tok {
                    (pos | 0x166 << 20, hm(t1) ^ d ^ self.opnd.rotate_left(13))
                } else {
                    (pos | 0x166 << 20, hm(t1) ^ cat(t0) ^ d << 4 ^ h0 << 7)
                }
            }
            8 => {
                // first uses: MemberRef / MethodSpec / TypeSpec rows are numbered in order of first use
                if arg && self.okind == TOK {
                    let lt = self.last_tok[self.op as usize & 511] >> 24;
                    let a = self.expect(self.fresh(0x0A), self.opnd, k);
                    let b = self.expect(self.fresh(if lt == 0x0A || lt == 0 { 0x2B } else { lt }), self.opnd, k);
                    (pos | 0x160 << 20, a | b << 9)
                } else {
                    (pos | 0x160 << 20, h0 | h1 << 9 | (self.nin.min(15)) << 18)
                }
            }
            // operand so far, by opcode and byte index (first operand byte: the opcode alone)
            0 => (pos | 0x158 << 20, self.opnd & 0xffffff),
            // control flow: at a branch target / distance to the next one; branch operands: the offset to the nearest
            // pending target (if / else chains share targets)
            1 => {
                if br {
                    (pos | 0x159 << 20, exp_fwd ^ self.opnd.rotate_left(11))
                } else {
                    (pos | 0x159 << 20, h0 | (if arg { self.opnd & 0xff } else { h1 }) << 9 | (self.at_target as u32) << 18 | gap << 19 | uncond << 22)
                }
            }
            // tokens: the previous token in the stream; opcodes: after the last token (void calls end statements);
            // branch operands: the offset back to an open loop head
            6 => {
                if br {
                    (pos | 0x15e << 20, exp_back ^ self.opnd.rotate_left(11))
                } else if arg {
                    (pos | 0x15e << 20, self.ptok[0] ^ self.opnd.rotate_left(13))
                } else {
                    (pos | 0x15e << 20, self.ptok[0].wrapping_mul(0x9E3779B1) ^ h0)
                }
            }
            7 => {
                if br {
                    (pos | 0x15f << 20, exp_fwd ^ exp_back.rotate_left(16) ^ self.opnd.rotate_left(11))
                } else if arg {
                    (pos | 0x15f << 20, self.ptok[0] ^ self.ptok[1].rotate_left(7) ^ self.opnd.rotate_left(13))
                } else {
                    (pos | 0x15f << 20, h0 | h1 << 9 | h2 << 18 | (self.at_target as u32) << 27 | gap << 28)
                }
            }
            // opcode history, order 4
            2 => (pos | 0x15a << 20, (if arg { h1 } else { h0 }) | h1 << 9 | h2 << 18 | (h3 & 0x1f) << 27),
            // token operand: the last token this opcode used
            3 => (pos | 0x15b << 20, if arg { self.last_tok[self.op as usize & 511] ^ self.opnd.rotate_left(13) } else { h0 }),
            // position in the body (prologue patterns) and previous opcode
            4 => (pos | (self.nin.min(7)) << 18 | 0x15c << 22, if arg { h1 | (self.opnd & 0xffff) << 9 } else { h0 | h1 << 9 }),
            // byte context inside IL (order 2) with the instruction position
            _ => (pos | 0x15d << 20, c4 & 0xffff),
        }
    }
}

impl crate::cm::snap::Snap for Il {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        let mut st = self.st as u8;
        let Il { lo, hi, found, hdr, hn, left, more, op, okind, olen, k, opnd, hist, nin, last_tok, sect_left, sect_kind, bpos, pend, heads, at_target, ptok, maxrid, cand, sm, bit, .. } = self;
        lo.snap(s);
        hi.snap(s);
        found.snap(s);
        st.snap(s);
        hdr.snap(s);
        hn.snap(s);
        left.snap(s);
        more.snap(s);
        op.snap(s);
        okind.snap(s);
        olen.snap(s);
        k.snap(s);
        opnd.snap(s);
        hist.snap(s);
        nin.snap(s);
        last_tok.snap(s);
        sect_left.snap(s);
        sect_kind.snap(s);
        bpos.snap(s);
        pend.snap(s);
        heads.snap(s);
        at_target.snap(s);
        ptok.snap(s);
        maxrid.snap(s);
        cand.snap(s);
        sm.snap(s);
        bit.snap(s);
        self.st = match st {
            1 => St::Head,
            2 => St::Fat,
            3 => St::Op,
            4 => St::Fe,
            5 => St::Arg,
            6 => St::Blind,
            7 => St::Pad,
            8 => St::Sect,
            _ => St::Off,
        };
    }
}
