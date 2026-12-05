//! Python bytecode model: follows the skeleton of a kind-20 stream (precomp/pym.rs) with the marshal walker and
//! gives the predictor contexts from the object structure (contexts 158-172, shared with the .NET IL model: a
//! stream is never both) plus expected-byte inputs for values that follow from what was already coded.

use crate::precomp::pym::*;

/// Expected-byte sources (mixer inputs through adaptive reliability maps).
pub const NSRC: usize = 4;
/// Size of a mixer selector.

// operand classes
const C_NONE: u8 = 0;
const C_NAME: u8 = 1;
const C_CONST: u8 = 2;
const C_LOCAL: u8 = 3;
const C_FREE: u8 = 4;
const C_JREL: u8 = 5;
const C_JABS: u8 = 6;
const C_OTHER: u8 = 7;
const EXTENDED_ARG: u8 = 144;

/// Operand class of an opcode (Python 3.6-3.10 numbering; 3.11+ renumbered, treated as unknown).
fn class(ver: u8, op: u8) -> u8 {
    if op < 90 {
        return C_NONE;
    }
    if ver == 2 {
        return C_OTHER;
    }
    match op {
        90 | 91 | 95 | 96 | 97 | 98 | 101 | 106 | 108 | 109 | 116 | 160 => C_NAME,
        100 => C_CONST,
        124..=126 => C_LOCAL,
        135..=138 | 148 => C_FREE,
        93 | 110 | 120 | 122 | 143 | 154 | 162 => C_JREL,
        111..=115 | 119 | 121 => C_JABS,
        _ => C_OTHER,
    }
}

const PT: u32 = 18;

fn hmix(a: u32, b: u32) -> u32 {
    (a ^ b.rotate_left(15)).wrapping_mul(0x9E37_79B1) ^ (a >> 15)
}

fn shash(b: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &x in b {
        h = (h ^ x as u32).wrapping_mul(0x0100_0193);
    }
    (h ^ h >> 15) | 1
}

/// Stack effect of an instruction (Python 3.6-3.10 numbering, fall-through path; approximate for rare opcodes).
fn effect(op: u8, n: u32) -> i32 {
    let n = n as i32;
    match op {
        1 => -1,
        4 => 1,
        5 => 2,
        16 | 17 | 19 | 20 | 22..=29 | 55..=59 | 62..=67 | 75..=79 => -1,
        48 => -3,
        49 | 51 | 52 => 1,
        54 => -7,
        60 => -3,
        61 => -2,
        70 | 72 | 83 | 84 => -1,
        71 | 74 => 1,
        89 => -3,
        90 | 97 | 125 | 137 => -1,
        92 => n - 1,
        93 => 1,
        94 => (n & 0xff) + (n >> 8),
        95 => -2,
        96 => -1,
        100 | 101 | 116 | 124 | 135 | 136 | 148 | 109 | 160 | 143 | 154 => 1,
        102 | 103 | 104 | 157 => 1 - n,
        105 => 1 - 2 * n,
        107 | 108 | 111 | 112 | 114 | 115 | 117 | 118 => -1,
        121 => -2,
        130 | 131 | 156 => -n,
        132 => -1 - (n & 15).count_ones() as i32,
        133 => if n == 3 { -2 } else { -1 },
        141 | 161 => -n - 1,
        142 => -1 - (n & 1),
        145 | 146 | 162..=165 => -1,
        147 => -2,
        155 => if n & 4 != 0 { -1 } else { 0 },
        _ => 0,
    }
}

/// One open code object.
#[derive(Clone)]
struct Code {
    hdr: [u32; 7],
    code: Vec<u8>,
    ext: u32,          // EXTENDED_ARG prefix of the current instruction
    cnt: [u32; 8],     // per class: items numbered so far (highest index + 1)
    last: [[u32; 2]; 8], // per class: previous two operands
    pend: Vec<u32>,    // forward jump targets not reached yet
    heads: Vec<(u32, u32)>, // open FOR_ITER loops: (offset of the FOR_ITER, end)
    back: u32,         // most recent backward jump target
    at_target: bool,   // the next instruction is a known jump target
    pair: Vec<u16>,    // (previous instruction, opcode) -> operand + 1, this code object
    pop: u8,           // previous instruction
    parg: u32,
    ints: [u32; 2],    // previous integer constants
    depth: i32,        // evaluation stack depth (simulated)
    tdepth: Vec<(u32, i32)>, // depth at pending jump targets
    stmt: u32,         // hash of the opcodes since the stack was last empty
    nstmt: u32,        // instructions in the current statement
    names_l: Vec<u8>,  // identifier lengths: names, locals
    locals_l: Vec<u8>,
    cfirsts: Vec<u32>, // per constant: offset of its first use
    after_child: bool, // the previous constant was a code object
    qpre: Vec<u8>,     // qualified-name prefix of the nested code objects
    qraw: u8,
    open_last: u32,    // last line known when the object was opened
    end_line: u32,
    mkpos: Vec<u32>,   // offsets of the MAKE_FUNCTION instructions
    child_line: Vec<u32>, // first line of each nested code object
    firsts: Vec<(u8, u32, u32, u32)>, // per name, at its first use: opcode, previous name operand, child index + 1 if it names a child
    lfirsts: Vec<u32>, // per local (by first store): child index + 1
    names_h: Vec<u32>, // values of the names read so far
    children: Vec<u32>, // names of the nested code objects, in order
    name_h: u32,
    var0: u32,
    mk: u32,           // MAKE_FUNCTION count
    mk_fresh: bool,    // a function / class was made since the last store
}

impl Default for Code {
    fn default() -> Self {
        Code { hdr: [0; 7], code: Vec::new(), ext: 0, cnt: [0; 8], last: [[0; 2]; 8], pend: Vec::new(), heads: Vec::new(), back: u32::MAX, at_target: false, pair: vec![0; 1024], pop: 0, parg: 0, ints: [0; 2], depth: 0, tdepth: Vec::new(), stmt: 0, nstmt: 0, names_l: Vec::new(), locals_l: Vec::new(), cfirsts: Vec::new(), after_child: false, qpre: Vec::new(), qraw: 0xDA, open_last: 0, end_line: 0, mkpos: Vec::new(), child_line: Vec::new(), firsts: Vec::new(), lfirsts: Vec::new(), names_h: Vec::new(), children: Vec::new(), name_h: 0, var0: 0, mk: 0, mk_fresh: false }
    }
}

fn pair_slot(pop: u8, parg: u32, op: u8) -> usize {
    ((pop as u32).wrapping_mul(0x9E37) ^ parg.wrapping_mul(0x85EB_CA6B) ^ (op as u32).wrapping_mul(0xC2B2_AE35)).wrapping_mul(0x2545_F491) as usize >> 22
}

impl Code {
    /// An instruction (opcode at `pos`, full operand `arg`) was completed.
    fn instr(&mut self, ver: u8, jx2: bool, pos: u32, op: u8, arg: u32) {
        let cl = class(ver, op) as usize;
        if op == EXTENDED_ARG && ver != 2 {
            self.ext = arg << 8;
            return;
        }
        self.ext = 0;
        let mul = if jx2 { 2 } else { 1 };
        if ver != 2 {
            if op == 132 {
                self.mkpos.push(pos);
                self.mk += 1;
                self.mk_fresh = true;
            }
            let store = matches!(op, 90 | 97 | 125 | 137 | 95);
            if cl as u8 == C_NAME && arg == self.cnt[cl] && self.firsts.len() < 1 << 16 {
                self.firsts.push((op, if self.last[cl][0] < arg && self.cnt[cl] > 0 { self.last[cl][0] } else { u32::MAX }, if store && self.mk_fresh { self.mk } else { 0 }, pos));
            }
            if cl as u8 == C_CONST && arg == self.cnt[cl] && self.cfirsts.len() < 1 << 16 {
                self.cfirsts.push(pos);
            }
            if cl as u8 == C_LOCAL && op == 125 && arg >= self.cnt[cl].max(self.hdr[0] + self.hdr[2]) && self.lfirsts.len() < 1 << 16 {
                self.lfirsts.push(if self.mk_fresh { self.mk } else { 0 });
            }
            if store {
                self.mk_fresh = false;
            }
        }
        match cl as u8 {
            C_NAME | C_CONST | C_FREE | C_LOCAL => self.cnt[cl] = self.cnt[cl].max(arg.saturating_add(1)),
            C_JREL => {
                let t = pos.saturating_add(2).saturating_add(arg.saturating_mul(mul));
                self.pend.push(t);
                if op == 93 {
                    self.heads.push((pos, t));
                }
            }
            C_JABS => {
                let t = arg.saturating_mul(mul);
                if t > pos {
                    self.pend.push(t);
                } else {
                    self.back = t;
                }
            }
            _ => {}
        }
        if cl != 0 {
            self.last[cl] = [arg, self.last[cl][0]];
            let sl = pair_slot(self.pop, self.parg, op);
            self.pair[sl] = (arg.min(0xfffe) + 1) as u16;
        }
        let next = pos + 2;
        if ver != 2 {
            let before = self.depth;
            self.depth = (self.depth + effect(op, arg)).clamp(0, 255);
            match cl as u8 {
                C_JREL => self.tdepth.push((pos.saturating_add(2).saturating_add(arg.saturating_mul(mul)), if op == 93 { before - 1 } else if op == 122 { before + 6 } else { self.depth })),
                C_JABS if arg.saturating_mul(mul) > pos => self.tdepth.push((arg.saturating_mul(mul), if op == 111 || op == 112 { before } else { self.depth })),
                _ => {}
            }
            if matches!(op, 110 | 113 | 83 | 130 | 48) {
                // no fall-through: the depth comes from a jump to the next instruction, else the stack is empty
                self.depth = 0;
            }
            if let Some(i) = self.tdepth.iter().position(|t| t.0 == next) {
                if matches!(op, 110 | 113 | 83 | 130 | 48) {
                    self.depth = self.tdepth[i].1.clamp(0, 255);
                }
                self.tdepth.retain(|t| t.0 != next);
            }
            if self.tdepth.len() > 64 {
                self.tdepth.retain(|t| t.0 > next);
            }
            if self.depth == 0 {
                self.stmt = 0;
                self.nstmt = 0;
            } else {
                self.stmt = hmix(self.stmt, op as u32 + 1);
                self.nstmt += 1;
            }
        }
        self.pop = op;
        self.parg = if cl == 0 { 0 } else { arg };
        self.at_target = self.pend.contains(&next);
        if self.at_target {
            self.pend.retain(|&t| t != next);
        }
        if self.pend.len() > 64 {
            self.pend.retain(|&t| t > next);
        }
        while self.heads.last().is_some_and(|h| h.1 <= next) {
            self.heads.pop();
        }
    }

    /// Nearest pending forward targets after `pos`.
    fn targets(&self, pos: u32) -> (u32, u32) {
        let (mut a, mut b) = (u32::MAX, u32::MAX);
        for &t in &self.pend {
            if t > pos {
                if t < a {
                    b = a;
                    a = t;
                } else if t < b && t != a {
                    b = t;
                }
            }
        }
        (a, b)
    }
}
#[derive(Clone)]

pub struct Pyc {
    n: usize,    // skeleton bytes seen
    w: Walk,
    on: bool,
    codes: Vec<Code>,
    /// field of the next byte
    fld: u32,
    /// index of the next byte inside its field (payload offset, fixed-field byte)
    k: u32,
    /// type characters of the previous objects (same container level)
    tprev: [u8; 4],
    /// previous opcodes of the current bytecode
    ops: [u8; 4],
    jx2: bool, // jump operands count instructions (3.10) instead of bytes
    // object prediction: strings are values (content hashes); a module-local table maps values to reference indices
    store: std::collections::HashMap<u32, (u32, u32, u8)>, // value -> (arena offset, length, raw type byte)
    arena: Vec<u8>,
    modmap: std::collections::HashMap<u32, u32>, // value -> reference index in this module
    refs: Vec<u32>,     // value per reference index
    ptab: Vec<u32>,     // context -> value
    pctx: [usize; 4],
    exp: [Vec<u8>; 4],  // expected serialisation of the predicted value per source
    alive: [bool; 4],
    q: usize,           // bytes of the current object so far
    cur: Vec<u8>,       // payload of the current string
    cur_ref: usize,     // reference slot of the current object + 1
    // line table: (bytecode offset step, line step) pairs; steps land on statement starts
    ln_addr: u32,
    ln_line: u32,
    ln_prev: [u8; 3],   // previous line steps, previous offset step
    ln_b: [u32; 2],     // predicted statement starts after ln_addr
    bnd: Vec<(u16, u16)>, // (opcode before, opcode at) -> (starts a line, does not)
    pvalid: bool,
    py: u32,            // usage context of the current constant
    qexp: bool,         // the current constant should be a qualified name
    lastline: u32,      // last line number known in the module
    loc: Loc,
    oh: [u32; 2],       // previous values
    cand: [u32; NSRC],
    sm: crate::cm::statemap::FlatMaps,
    bit: [u8; NSRC],
}

impl Pyc {
    pub fn new() -> Self {
        Pyc {
            n: 0,
            w: Walk::new(1, true),
            on: false,
            codes: Vec::new(),
            fld: 0,
            k: 0,
            tprev: [0; 4],
            ops: [0; 4],
            jx2: false,
            store: Default::default(),
            arena: Vec::new(),
            modmap: Default::default(),
            refs: Vec::new(),
            ptab: vec![0; 8 << PT],
            pctx: [0; 4],
            exp: Default::default(),
            alive: [false; 4],
            q: 0,
            cur: Vec::new(),
            cur_ref: 0,
            ln_addr: 0,
            ln_line: 0,
            ln_prev: [0; 3],
            ln_b: [0; 2],
            bnd: vec![(0, 0); 65536],
            pvalid: false,
            py: 0,
            qexp: false,
            lastline: 0,
            loc: Loc::new(),
            oh: [0; 2],
            cand: [0; NSRC],
            sm: crate::cm::statemap::FlatMaps::new(NSRC, 64 * 4 * 8, 1023, |_| 1 << 31),
            bit: [2; NSRC],
        }
    }

    fn in_code_obj(&self) -> bool {
        self.w.stack.last().is_some_and(|f| f.kind == 2)
    }

    /// Byte at stream position buf.len() - 1 was coded.
    pub fn update(&mut self, buf: &[u8]) {
        let n = buf.len();
        if n == 0 {
            return;
        }
        let b = buf[n - 1];
        self.n += 1;
        if self.n == 1 {
            return;
        }
        if self.n == 2 {
            self.w = Walk::new((b & 15).min(2), true);
            self.w.nolen = true;
            self.on = true;
            self.describe();
            return;
        }
        if !self.on {
            return;
        }
        if self.w.done {
            if b == KIND {
                // the skeleton of another segment follows (recon streams are concatenated)
                self.n = 1;
                self.on = false;
                self.fld = 0;
                return;
            }
            self.w.restart();
            self.codes.clear();
            self.modmap.clear();
            self.refs.clear();
        }
        let st = self.w.st;
        let depth = self.w.stack.len();
        let role0 = self.w.role;
        let hdr0 = (self.w.hdr as usize).min(6);
        let left0 = self.w.left;
        // element index inside its tuple
        let idx0 = self.w.stack.last().map_or(0, |f| if f.kind == 0 { f.n - f.left } else { 0 });
        for i in 0..4 {
            if self.alive[i] && self.exp[i].get(self.q) != Some(&b) {
                self.alive[i] = false;
            }
        }
        self.q += 1;
        let was_code = self.in_code_obj();
        self.w.push(b);
        if self.w.bad {
            self.on = false;
            self.fld = 0;
            return;
        }
        match st {
            St::Type => {
                self.cur.clear();
                self.cur_ref = 0;
                if b & 0x80 != 0 && self.w.ty != b'0' {
                    self.refs.push(0);
                    self.cur_ref = self.refs.len();
                }
                self.tprev = [b, self.tprev[0], self.tprev[1], self.tprev[2]];
                if let Some(c) = self.codes.last_mut() {
                    c.after_child = false;
                }
                if self.w.ty == b'c' {
                    self.codes.push(Code { open_last: self.lastline, ..Default::default() });
                }
            }
            St::Fixed { what: F_HDR, i: 3, .. } => {
                if let Some(c) = self.codes.last_mut() {
                    c.hdr[hdr0] = self.w.val;
                }
            }
            St::Fixed { what: F_INT, i: 3, .. } => {
                if let Some(c) = self.codes.last_mut() {
                    c.ints = [self.w.val, c.ints[0]];
                }
            }
            _ => {}
        }
        let _ = was_code;
        if st == St::Payload && role0 == R_LNOTAB && self.w.ver != 2 {
            self.ln_step(b);
        }
        if st == St::Payload && role0 == R_LNOTAB && self.w.ver == 2 && self.w.ty == b's' {
            self.loc_step(b);
        }
        // values of completed strings and references
        let stringy = matches!(self.w.ty, b'u' | b'a' | b'A' | b'z' | b'Z' | b't');
        let mut done: Option<u32> = None;
        match st {
            St::Payload if stringy && role0 != R_CODE => {
                self.cur.push(b);
                if left0 == 1 {
                    done = Some(self.intern());
                }
            }
            St::Fixed { what: F_LEN, i, n } if stringy && i + 1 == n && self.w.val == 0 => done = Some(self.intern()),
            St::Fixed { what: F_REF, i: 3, .. } => done = Some(self.refs.get(self.w.val as usize).copied().unwrap_or(0)),
            St::Fixed { what: F_COUNT, i, n } if i + 1 == n => self.oh = [0xC0 + role0 as u32, 0],
            _ => {}
        }
        if self.w.wants_moved() {
            done = Some(0);
        }
        if let Some(h) = done {
            if self.pvalid {
                for i in 0..4 {
                    let a = self.pctx[i] * 2;
                    if self.ptab[a] != h {
                        self.ptab[a + 1] = self.ptab[a];
                        self.ptab[a] = h;
                    }
                }
                self.pvalid = false;
            }
            self.oh = [h, self.oh[0]];
            if self.qexp && role0 == R_CONST {
                self.qexp = false;
                let val = self.store.get(&h).map(|&(off, len, raw)| (self.arena[off as usize..(off + len) as usize].to_vec(), raw));
                let raw_now = self.w.raw;
                if let (Some((v, raw)), Some(c)) = (val, self.codes.last_mut()) {
                    if let Some(&(off, len, _)) = c.children.last().and_then(|x| self.store.get(x)) {
                        let nm = &self.arena[off as usize..(off + len) as usize];
                        if v.ends_with(nm) {
                            c.qpre = v[..v.len() - nm.len()].to_vec();
                            if raw_now & 0x7F != b'r' {
                                c.qraw = raw;
                            }
                        }
                    }
                }
            }
            let slen = if self.w.raw & 0x7F == b'r' { self.store.get(&h).map_or(0, |e| e.1) } else { self.cur.len() as u32 }.min(255) as u8;
            if let Some(c) = self.codes.last_mut() {
                match role0 {
                    R_NAMES => c.names_l.push(slen),
                    R_VARNAMES => c.locals_l.push(slen),
                    _ => {}
                }
                match role0 {
                    R_NAMES => c.names_h.push(h),
                    R_VARNAMES if idx0 == 0 => c.var0 = h,
                    R_NAME => c.name_h = h,
                    _ => {}
                }
            }
        }
        if st == St::Payload && self.fld / 1000 == 3 && (self.fld / 10) % 100 == R_CODE as u32 {
            let (ver, mut jx2) = (self.w.ver, self.jx2);
            if let Some(c) = self.codes.last_mut() {
                c.code.push(b);
                let n = c.code.len();
                if n & 1 == 1 {
                    self.ops = [b, self.ops[0], self.ops[1], self.ops[2]];
                } else {
                    let op = c.code[n - 2];
                    let arg = c.ext | b as u32;
                    if class(ver, op) == C_JABS && arg & 1 == 1 {
                        jx2 = true;
                    }
                    c.instr(ver, jx2, n as u32 - 2, op, arg);
                }
            }
            self.jx2 = jx2;
        }
        if self.w.wants_moved() {
            self.w.end_moved();
        }
        // a code object was closed
        while self.codes.len() > self.w.stack.iter().filter(|f| f.kind == 2).count() {
            let c = self.codes.pop().unwrap();
            self.lastline = c.end_line.max(c.hdr[6]);
            if let Some(p) = self.codes.last_mut() {
                p.children.push(c.name_h);
                p.child_line.push(c.hdr[6]);
                p.after_child = true;
            }
        }
        if self.w.st == St::Type && !self.w.done {
            self.predict_object();
        }
        let _ = depth;
        self.describe();
    }

    /// Field id and in-field index of the next byte.
    fn describe(&mut self) {
        let w = &self.w;
        let (fld, cont) = match w.st {
            St::Type => (1000 + w.role as u32, false),
            St::Fixed { what, i, .. } => (2000 + what as u32 * 100 + if what == F_HDR { w.hdr as u32 } else { w.role as u32 } + 0 * i as u32, i > 0),
            St::Payload => (3000 + w.role as u32 * 10 + if w.role == R_CODE { 0 } else { (w.ty == b's') as u32 }, self.fld / 1000 == 3),
        };
        self.k = if cont && fld == self.fld { self.k + 1 } else { 0 };
        self.fld = fld;
        if w.done {
            self.fld = 1000;
        }
        self.cand = [0; NSRC];
        if self.w.st == St::Payload && self.w.role == R_LNOTAB && self.w.ver == 2 && self.w.ty == b's' {
            if self.k == 0 {
                let line = self.codes.last().map_or(0, |c| c.hdr[6]);
                self.loc.reset(line);
            }
            if self.loc.phase == 0 {
                self.loc_predict();
            }
            let lc = &self.loc;
            for i in 0..4 {
                if lc.alive[i] && lc.q < lc.elen[i] as usize {
                    self.cand[i] = 0x100 | lc.exp[i][lc.q] as u32;
                }
            }
            return;
        }
        self.candidates();
    }

    /// The current string is complete: store it, return its value.
    fn intern(&mut self) -> u32 {
        let h = shash(&self.cur);
        if self.cur.len() <= 64 && self.arena.len() < 64 << 20 {
            let raw = self.w.raw;
            match self.store.get_mut(&h) {
                Some(e) => e.2 = raw,
                None => {
                    self.store.insert(h, (self.arena.len() as u32, self.cur.len() as u32, raw));
                    self.arena.extend_from_slice(&self.cur);
                }
            }
        }
        if self.cur_ref != 0 {
            self.refs[self.cur_ref - 1] = h;
            self.modmap.entry(h).or_insert(self.cur_ref as u32 - 1);
        }
        h
    }

    /// At the type byte of an object: predicted values from three contexts and their expected bytes.
    fn predict_object(&mut self) {
        self.q = 0;
        self.alive = [false; 4];
        self.pvalid = false;
        self.py = 0;
        self.qexp = false;
        let role = self.w.role;
        if !matches!(role, R_CONST | R_NAMES | R_VARNAMES | R_FREEVARS | R_CELLVARS | R_FILENAME | R_NAME | R_QUALNAME) {
            return;
        }
        let Some(c) = self.codes.last() else { return };
        let fr = self.w.stack.last();
        let direct = fr.is_some_and(|f| f.kind == 0) && self.w.stack.len() >= 2 && self.w.stack[self.w.stack.len() - 2].kind == 2;
        let k = fr.map_or(0, |f| if f.kind == 0 { f.n - f.left } else { 0 });
        let r = role as u32;
        let mut forced = 0;
        let mut y = 0x99;
        let x = match role {
            R_NAMES if direct => match c.firsts.get(k as usize) {
                Some(&(op, pn, ch, pos)) => {
                    // how the name is used: the instructions after its first use (operands of plain instructions only)
                    let ver = self.w.ver;
                    y = op as u32;
                    for t in 1..3usize {
                        let q = pos as usize + 2 * t;
                        if let (Some(&o), Some(&a)) = (c.code.get(q), c.code.get(q + 1)) {
                            y = hmix(y, o as u32 | if matches!(class(ver, o), C_OTHER | C_LOCAL) { (a as u32) << 8 } else { 0 });
                        }
                    }
                    if pos >= 2 {
                        y = hmix(y, c.code.get(pos as usize - 2).copied().unwrap_or(0) as u32);
                    }
                    if ch != 0 {
                        forced = c.children.get(ch as usize - 1).copied().unwrap_or(0);
                    }
                    hmix(op as u32, c.names_h.get(pn as usize).copied().unwrap_or(0x55))
                }
                None => 0x77,
            },
            R_VARNAMES if direct => {
                let a = c.hdr[0] + c.hdr[2];
                if k >= a {
                    if let Some(&ch) = c.lfirsts.get((k - a) as usize) {
                        if ch != 0 {
                            forced = c.children.get(ch as usize - 1).copied().unwrap_or(0);
                        }
                    }
                }
                hmix(k.min(a + 1), hmix(a, c.hdr[5] & 0xff))
            }
            R_NAME => hmix(c.var0, c.names_h.first().copied().unwrap_or(0)),
            R_CONST => hmix(k.min(3), c.names_h.len() as u32 * 0 + (self.tprev[0] as u32)),
            _ => 0x33,
        };
        if role != R_NAMES && !(role == R_CONST && direct) {
            y = hmix(hmix(c.name_h, k), self.oh[0]);
        }
        // the constant after a nested code object is its qualified name: prefix of the previous one + the child's name
        let mut synth: Vec<u8> = Vec::new();
        if role == R_CONST && direct && c.after_child {
            self.qexp = true;
            if let Some(&(off, len, _)) = c.children.last().and_then(|h| self.store.get(h)) {
                let mut sname = c.qpre.clone();
                sname.extend_from_slice(&self.arena[off as usize..(off + len) as usize]);
                let h = shash(&sname);
                if self.modmap.contains_key(&h) || self.store.contains_key(&h) {
                    forced = h;
                } else if sname.len() < 256 {
                    synth.push(c.qraw);
                    if matches!(c.qraw & 0x7F, b'z' | b'Z') {
                        synth.push(sname.len() as u8);
                    } else {
                        synth.extend_from_slice(&(sname.len() as u32).to_le_bytes());
                    }
                    synth.extend_from_slice(&sname);
                }
            }
        }
        if role == R_CONST && direct {
            // how the constant is used: the instructions around its first use
            if let Some(&pos) = c.cfirsts.get(k as usize) {
                let g = |q: usize| c.code.get(q).copied().unwrap_or(0) as u32;
                let p = pos as usize;
                y = hmix(g(p + 2) | g(p + 4) << 8 | g(p + 3) << 16, if p >= 2 { g(p - 2) } else { 0x1ff });
                self.py = y | 1;
            } else {
                self.py = 2;
            }
        }
        self.pvalid = true;
        let ctx = [hmix(hmix(r, self.oh[0]), self.oh[1]), hmix(r | 0x100, self.oh[0]), hmix(r | 0x200, x), hmix(r | 0x300, y)];
        for i in 0..4 {
            self.pctx[i] = (i << PT) + (ctx[i].wrapping_mul(0x9E37_79B1) >> (32 - PT)) as usize;
            let a = self.pctx[i] * 2;
            let mut h = self.ptab[a];
            if role == R_NAMES && direct && h != 0 && c.names_h.contains(&h) {
                // a name is listed once per code object
                h = self.ptab[a + 1];
                if c.names_h.contains(&h) {
                    h = 0;
                }
            }
            if i == 2 && forced != 0 {
                h = forced;
            }
            let e = &mut self.exp[i];
            e.clear();
            if i == 2 && !synth.is_empty() {
                e.extend_from_slice(&synth);
                self.alive[i] = true;
                continue;
            }
            if h == 0 {
                continue;
            }
            if let Some(&ri) = self.modmap.get(&h) {
                e.push(b'r');
                e.extend_from_slice(&ri.to_le_bytes());
            } else if let Some(&(off, len, raw)) = self.store.get(&h) {
                e.push(raw);
                if matches!(raw & 0x7F, b'z' | b'Z') {
                    e.push(len as u8);
                } else {
                    e.extend_from_slice(&len.to_le_bytes());
                }
                e.extend_from_slice(&self.arena[off as usize..(off + len) as usize]);
            } else {
                continue;
            }
            self.alive[i] = true;
        }
    }

    fn bslot(c: &Code, p: u32) -> usize {
        let at = c.code.get(p as usize).copied().unwrap_or(0) as usize;
        // (p may lie past the code: in Python 3.8 to 3.10 files a function whose bytecode equals an earlier one's
        // holds a reference to it, so its code here is empty while its line table still counts offsets)
        let before = if p >= 2 { c.code.get(p as usize - 2).copied().unwrap_or(0) } else { 0 } as usize;
        before << 8 | at
    }

    /// Line table byte `b` (index self.k) was coded.
    fn ln_step(&mut self, b: u8) {
        let Some(c) = self.codes.last() else { return };
        if self.k == 0 {
            self.ln_addr = 0;
            self.ln_line = c.hdr[6];
            self.ln_prev = [0; 3];
        }
        if self.k & 1 == 0 {
            // offset step: the skipped instruction starts were not line starts
            let end = self.ln_addr + b as u32;
            let mut p = self.ln_addr + 2;
            let mut n = 0;
            while p <= end && (p as usize) < c.code.len() && n < 128 {
                let e = &mut self.bnd[Self::bslot(c, p)];
                if p == end {
                    e.0 += 1;
                } else {
                    e.1 += 1;
                }
                if e.0 as u32 + e.1 as u32 > 4000 {
                    *e = (e.0 / 2, e.1 / 2);
                }
                p += 2;
                n += 1;
            }
            self.ln_addr = end;
            self.ln_prev[2] = b;
        } else {
            self.ln_line = self.ln_line.wrapping_add(b as i8 as u32);
            self.ln_prev = [b, self.ln_prev[0], self.ln_prev[2]];
            let l = self.ln_line;
            if let Some(c) = self.codes.last_mut() {
                c.end_line = l;
            }
        }
    }

    /// Next line-table byte: expected offset step (the next likely statement starts) or line step.
    fn ln_candidates(&mut self) {
        let Some(c) = self.codes.last() else { return };
        // describe() runs before k is advanced for the first byte: recompute the position
        let first = self.k == 0;
        let (addr, line) = if first { (0, c.hdr[6]) } else { (self.ln_addr, self.ln_line) };
        if self.k & 1 == 0 {
            self.ln_b = [0; 2];
            let mut found = 0;
            let mut p = addr + 2;
            let mut n = 0;
            while (p as usize) < c.code.len() && n < 200 && found < 2 {
                let e = self.bnd[Self::bslot(c, p)];
                if e.0 > e.1 {
                    self.ln_b[found] = p - addr;
                    found += 1;
                }
                p += 2;
                n += 1;
            }
            for i in 0..2 {
                if self.ln_b[i] != 0 && self.ln_b[i] < 256 {
                    self.cand[i] = 0x100 | self.ln_b[i];
                }
            }
        } else {
            // a nested function / class defined by this statement starts on this line
            let i = c.mkpos.partition_point(|&q| q < addr);
            if let Some(&l) = c.child_line.get(i) {
                let d = l.wrapping_sub(line);
                if d < 128 {
                    self.cand[0] = 0x100 | d;
                }
            }
            if let Some(&l) = c.child_line.get(i + 1) {
                let d = l.wrapping_sub(line);
                if d < 128 {
                    self.cand[1] = 0x100 | d;
                }
            }
        }
    }

    fn ln_ctx(&self, j: usize, f: u32) -> (u32, u32) {
        let Some(c) = self.codes.last() else { return (0, 0x9e00 + j as u32) };
        let par = self.k & 1;
        let first = (self.k < 2) as u32;
        let addr = if self.k == 0 { 0 } else { self.ln_addr };
        let pv = self.ln_prev;
        let tag = f | par << 12 | first << 13;
        if par == 0 {
            let s0 = Self::bslot(c, addr + self.ln_b[0]) as u32;
            match j {
                6 => (tag, self.ln_b[0].min(255) | self.ln_b[1].min(255) << 8 | 0xa6 << 16),
                7 => (tag, s0 | (pv[0] as u32) << 16 | 0xa7 << 24),
                _ => (tag, self.ln_b[0].min(255) | (pv[2] as u32) << 8 | (pv[0] as u32) << 16 | 0xa8 << 24),
            }
        } else {
            let s0 = Self::bslot(c, addr) as u32;
            match j {
                6 => (tag, s0 | 0xa9 << 16),
                7 => (tag, self.cand[0] | (pv[0] as u32) << 9 | 0xaa << 24),
                _ => (tag, s0 | (pv[0] as u32) << 16 | (self.cand[0] & 0xff) << 24),
            }
        }
    }

    fn is_code(&self) -> bool {
        self.fld / 1000 == 3 && (self.fld / 10) % 100 == R_CODE as u32
    }

    /// Expected next byte per source.
    fn candidates(&mut self) {
        if !self.is_code() {
            for i in 0..4 {
                if self.alive[i] {
                    if let Some(&e) = self.exp[i].get(self.q) {
                        self.cand[i] = 0x100 | e as u32;
                    }
                }
            }
        }
        let Some(c) = self.codes.last() else { return };
        let ver = self.w.ver;
        let lo = |v: u32, ext: u32| if v != u32::MAX && v >> 8 == ext >> 8 { 0x100 | v & 0xff } else { 0 };
        if self.is_code() && self.k & 1 == 1 && !c.code.is_empty() {
            let n = c.code.len() as u32;
            let op = c.code[n as usize - 1];
            let cl = class(ver, op);
            let div = if self.jx2 { 2 } else { 1 };
            let (t0, t1) = c.targets(n - 1);
            match cl {
                C_NAME | C_CONST => self.cand[0] = lo(c.cnt[cl as usize], c.ext),
                C_LOCAL => self.cand[0] = lo(c.cnt[cl as usize].max(c.hdr[0] + c.hdr[2]), c.ext),
                C_JREL => {
                    self.cand[0] = if t0 != u32::MAX { lo((t0 - n - 1) / div, c.ext) } else { 0 };
                    self.cand[2] = if t1 != u32::MAX { lo((t1 - n - 1) / div, c.ext) } else { 0 };
                }
                C_JABS => {
                    self.cand[0] = if t0 != u32::MAX { lo(t0 / div, c.ext) } else { 0 };
                    self.cand[2] = if op == 113 {
                        match c.heads.last() {
                            Some(h) => lo(h.0 / div, c.ext),
                            None if c.back != u32::MAX => lo(c.back / div, c.ext),
                            None => 0,
                        }
                    } else if t1 != u32::MAX {
                        lo(t1 / div, c.ext)
                    } else {
                        0
                    };
                }
                _ => {}
            }
            let pv = c.pair[pair_slot(c.pop, c.parg, op)] as u32;
            if pv != 0 {
                self.cand[1] = lo(pv - 1, c.ext);
            }
            return;
        }
        match self.w.st {
            // container sizes follow from the bytecode: names / constants are numbered by first use
            St::Fixed { what: F_COUNT, i, .. } => {
                let v = match self.w.role {
                    R_NAMES => c.cnt[C_NAME as usize],
                    R_CONST if self.w.stack.last().is_some_and(|f| f.kind == 2) => c.cnt[C_CONST as usize],
                    R_VARNAMES => c.hdr[3],
                    _ => return,
                };
                self.cand[3] = 0x100 | (v >> (8 * i)) & 0xff;
            }
            St::Payload if self.w.role == R_LNOTAB && ver != 2 => self.ln_candidates(),
            // first line: just before the first nested object, or a few lines after the last line seen
            St::Fixed { what: F_HDR, i, .. } if self.w.hdr == 6 => {
                let acc = self.w.acc;
                let m = if i == 0 { 0 } else { (1u32 << (8 * i)) - 1 };
                let l = c.open_last;
                let v = match c.child_line.first() {
                    Some(&f) => [f.wrapping_sub(1), f.wrapping_sub(2), f.wrapping_sub(3), l + 2],
                    None => [l + 2, l + 1, l + 3, l + 4],
                };
                for (j, e) in v.into_iter().enumerate() {
                    if e & m == acc & m {
                        self.cand[j] = 0x100 | (e >> (8 * i)) & 0xff;
                    }
                }
            }
            St::Fixed { what: F_INT, i, .. } => {
                let acc = self.w.acc;
                let m = if i == 0 { 0 } else { (1u32 << (8 * i)) - 1 };
                let e = c.ints[0].wrapping_add(c.ints[0].wrapping_sub(c.ints[1]));
                if e & m == acc & m {
                    self.cand[3] = 0x100 | (e >> (8 * i)) & 0xff;
                }
            }
            _ => {}
        }
    }

    fn slot(&self) -> usize {
        if self.is_code() {
            // operands by class, opcodes apart
            return if self.k & 1 == 1 { class(self.w.ver, self.ops[0]) as usize } else { 8 };
        }
        ((self.fld / 1000) as usize * 16 + (self.w.role as usize & 15)) & 63
    }

    fn kx(&self) -> (usize, usize) {
        if self.is_code() {
            let c = self.codes.last();
            let d = c.map_or(0, |c| c.depth.min(3) as usize);
            let t = c.map_or(0, |c| c.at_target as usize | ((c.ext != 0) as usize) << 1);
            return (d, t);
        }
        (self.k.min(3) as usize, self.w.ty as usize & 3)
    }

    pub fn sel(&self, j: usize, bp: u32) -> usize {
        if j == 0 {
            let (k, x) = self.kx();
            ((self.slot() * 4 + k) * 4 + x) * 8 + bp as usize
        } else {
            let act = (0..NSRC).fold(0, |a, i| a | ((self.bit[i] != 2) as usize) << i);
            let h = if self.w.ver == 2 && self.w.role == R_LNOTAB && self.w.st == St::Payload { self.codes.last().and_then(|c| c.code.get(2 * self.loc.unit as usize)).copied().unwrap_or(0) } else if self.fld / 1000 == 3 { self.ops[0] } else { self.tprev[0] } as usize;
            (act * 64 + (h ^ h >> 6) % 64) * 8 + bp as usize
        }
    }

    #[inline(always)]
    pub fn inputs(&mut self, m: &mut crate::cm::Mixer, c0: u32, bp: u32) {
        let slot = self.slot();
        let k = self.kx().0;
        for i in 0..NSRC {
            let e = self.cand[i];
            if e != 0 && e >> (8 - bp) == c0 {
                let bit = ((e >> (7 - bp)) & 1) as u8;
                let st = crate::cm::logistic::stretch(self.sm.p(i, (slot * 4 + k) * 8 + bp as usize));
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

    /// Context pairs for the next byte (contexts 158-172).
    pub fn ctx(&self, j: usize, c4: u32) -> (u32, u32) {
        if !self.on {
            return (0, 0x9e00 + j as u32);
        }
        let f = self.fld;
        let k = self.k.min(255);
        let pos = f | k.min(15) << 12;
        let code = f / 1000 == 3 && (f / 10) % 100 == R_CODE as u32;
        let (o0, o1, o2) = (self.ops[0] as u32, self.ops[1] as u32, self.ops[2] as u32);
        if code {
            let Some(c) = self.codes.last() else { return (0, 0x9e00 + j as u32) };
            let par = self.k & 1;
            if par == 1 {
                let cl = class(self.w.ver, o0 as u8) as usize;
                let cnt = c.cnt[cl].min(255);
                let n = c.code.len() as u32;
                let (t0, _) = c.targets(n.saturating_sub(1));
                let dist = if t0 == u32::MAX { 255 } else { (t0 - n).min(254) };
                let prev = (c.pop as u32) << 8 | c.parg.min(255);
                let jump = cl as u8 == C_JREL || cl as u8 == C_JABS;
                let e = c.ext >> 8;
                return match j {
                    0 => (o0 | cnt << 8 | (cl as u32) << 16, 0x1c0 | e << 12),
                    1 => (o0 | prev << 8, 0x1c1),
                    2 => (o0 | prev << 8, o2 | 0x1c2 << 8),
                    3 => (o0 | c.last[cl][0].min(0xffff) << 8, 0x1c3),
                    4 => (o0 | c.last[cl][0].min(0xfff) << 8 | c.last[cl][1].min(0xfff) << 20, 0x1c4),
                    5 => (o0 | o1 << 8 | o2 << 16 | (self.ops[3] as u32) << 24, 0x1c5),
                    6 => (o0 | if jump { dist << 8 | 1 << 16 } else { c.cnt[cl].saturating_sub(c.last[cl][0]).min(255) << 8 }, 0x1c6 | (c.at_target as u32) << 12),
                    7 => (o0 | o1 << 8, cnt | 0x1c7 << 8),
                    8 => (o0, (n & 0xff) | if jump { (n >> 8 & 0xff) << 8 } else { 0 } | 0x1c8 << 16),
                    9 => (o0 | (c.depth as u32) << 8, 0x1c9),
                    10 => (o0 | (c.depth as u32) << 8, c.stmt),
                    11 => (o0 | 0xcb << 8, c.stmt ^ prev << 8),
                    12 => (o0 | (c.depth as u32) << 8 | o1 << 16, c.nstmt.min(15) | 0x1cc << 8),
                    _ => (0, 0x9e00 + j as u32),
                };
            }
            let par = par | (c.at_target as u32) << 1 | ((c.ext != 0) as u32) << 2;
            return match j {
                0 => (par | o0 << 8, 0x1a0),
                1 => (par | o0 << 8 | o1 << 16, c4 & 0xff | 0x1a1 << 8),
                2 => (par | o0 << 8 | o1 << 16 | o2 << 24, 0x1a2),
                3 => (par | o0 << 8, c4 & 0xffff | 0x1a3 << 16),
                4 => (par | o0 << 8 | o1 << 16, c4 & 0xffffff),
                5 => (par | o0 << 8 | o1 << 16 | o2 << 24, c4),
                6 => (par | o0 << 8 | (self.ops[3] as u32) << 16, o1 | o2 << 8 | 0x1a6 << 16),
                7 => (par | o0 << 8, self.w.left.min(8) | 0x1a7 << 8),
                8 => (par | (class(self.w.ver, o0 as u8) as u32) << 8 | c.cnt[class(self.w.ver, o0 as u8) as usize].saturating_sub(c.parg).min(3) << 12, o0 | o1 << 8 | 0x1a8 << 16),
                9 => (par | (c.depth as u32) << 8 | o0 << 16, 0x1a9),
                10 => (par | (c.depth as u32) << 8, c.stmt),
                11 => (par | 0xab << 8, c.stmt ^ (c4 & 0xff) << 12),
                12 => (par | (c.depth as u32) << 8 | o0 << 16 | o1 << 24, c.nstmt.min(15) | 0x1ac << 8),
                _ => (0, 0x9e00 + j as u32),
            };
        }
        let t = self.tprev;
        if let (St::Fixed { what: F_INT, .. }, Some(c)) = (self.w.st, self.codes.last()) {
            let d = c.ints[0].wrapping_sub(c.ints[1]);
            match j {
                6 => return (pos, c.ints[0]),
                7 => return (pos | 1 << 20, d),
                8 => return (pos | 2 << 20, c.ints[0] >> 8 & 0xffff | (c4 & 0xff) << 16),
                _ => {}
            }
        }
        let al = self.alive[0] as u32 | (self.alive[1] as u32) << 1 | (self.alive[2] as u32) << 2 | (self.alive[3] as u32) << 3;
        match j {
            13 => return (f | self.q.min(15) as u32 * 0x10000, self.py ^ if self.q > 0 { (self.tprev[0] as u32) << 24 } else { 0 }),
            14 => {
                let (d, kids) = (self.codes.len().min(7) as u32, self.codes.last().map_or(0, |c| c.child_line.len().min(3) as u32));
                return (pos, d | kids << 4 | (self.qexp as u32) << 8 | (self.alive[2] as u32) << 9 | 0xbe << 16);
            }
            9 => return (pos, self.cand[0] | self.cand[1] << 9 | self.cand[2] << 18 | 0xb9 << 27),
            10 => return (f | (self.q.min(63) as u32) << 12 | al << 20, self.oh[0]),
            11 => return (f | (self.q.min(63) as u32) << 12, hmix(self.oh[0], self.oh[1]) ^ c4 & 0xff),
            12 => return (pos, self.cand[2] | self.cand[3] << 9 | al << 18 | 0xbc << 24),
            6..=8 if self.w.st == St::Payload && self.w.role == R_LNOTAB && self.w.ver == 2 => return self.loc_ctx(j, f),
            6..=8 if self.w.st == St::Payload && self.w.role == R_LNOTAB => return self.ln_ctx(j, f),
            _ => {}
        }
        match j {
            0 => (pos, 0x1b0),
            1 => (pos, c4 & 0xff | 0x1b1 << 8),
            2 => (pos, c4 & 0xffff | 0x1b2 << 16),
            3 => (pos, t[0] as u32 | (t[1] as u32) << 8 | 0x1b3 << 16),
            4 => (pos, u32::from_le_bytes(t)),
            5 => (pos | (self.w.ty as u32) << 16, c4 & 0xffffff),
            _ => (0, 0x9e00 + j as u32),
        }
    }
}


// ---------------------------------------------------------------------------------------------------------------
// Python 3.11+ location table (co_linetable): one entry per run of instructions with the same source span:
// first byte 0x80 | form << 3 | (code units - 1); forms 0-9 short (same line, start column = form * 8 + high
// nibble, width in the low nibble), 10-12 one line (line step 0-2, start and end column bytes), 13 line only,
// 14 long (varints), 15 none. Source spans nest like the expression tree, so the spans already decoded form a
// stack: an instruction's span starts where the span of its deepest operand starts. Which operand that is (how
// many stack items an opcode consumes, as a function of its operand) and how wide a name load is are learned
// online per opcode, so no per-version opcode table is needed.

const NH: usize = 10; // depth hypotheses: 0..=5, operand + 0..=3
const NW: usize = 4; // width hypotheses: names / locals table, operand or operand >> 1

fn depth_hyp(h: usize, arg: u32) -> u32 {
    if h < 6 { h as u32 } else { arg + (h as u32 - 6) }
}

#[derive(Clone, Copy, Default)]
struct Span {
    line: i32,
    s: u32,
    e: u32,
}
#[derive(Clone)]

struct Loc {
    phase: u8, // 0 first byte, 1 short second byte, 2/3 one-line columns, 4..=7 long varints, 8 line-only varint
    form: u8,
    len: u32,
    vacc: u32,
    vshift: u32,
    f: [u32; 4],
    unit: u32,
    line: i32,
    stack: Vec<Span>,
    prev: Option<Span>,
    prev_op: u8,
    line_first: u32,
    exp: [[u8; 6]; 4],
    elen: [u8; 4],
    alive: [bool; 4],
    q: usize,
    dhat: u8,
    // learned per opcode
    drule: Vec<[i16; NH]>,
    wrule: Vec<[i16; NW]>,
    arule: Vec<[i16; NW]>,
    eps: Vec<u8>,
    dlt: Vec<[i8; 2]>, // (previous opcode, opcode) -> start - previous end, two most recent values
    ind: Vec<[i8; 2]>, // opcode -> start - first column of the previous line
    dl: Vec<u8>,       // opcode -> last line step at a line start
}

impl Loc {
    fn new() -> Self {
        Loc {
            phase: 0,
            form: 0,
            len: 0,
            vacc: 0,
            vshift: 0,
            f: [0; 4],
            unit: 0,
            line: 0,
            stack: Vec::new(),
            prev: None,
            prev_op: 0,
            line_first: 0,
            exp: [[0; 6]; 4],
            elen: [0; 4],
            alive: [false; 4],
            q: 0,
            dhat: 0,
            drule: vec![[0; NH]; 256],
            wrule: vec![[0; NW]; 256],
            arule: vec![[0; NW]; 256],
            eps: vec![0; 256],
            dlt: vec![[1, 2]; 65536],
            ind: vec![[0, 4]; 256],
            dl: vec![1; 256],
        }
    }

    fn reset(&mut self, line: u32) {
        self.phase = 0;
        self.unit = 0;
        self.line = line as i32;
        self.stack.clear();
        self.prev = None;
        self.prev_op = 0;
        self.line_first = 0;
        self.alive = [false; 4];
    }
}

fn best<const N: usize>(r: &[i16; N]) -> Option<usize> {
    let mut b = 0;
    for i in 1..N {
        if r[i] > r[b] {
            b = i;
        }
    }
    if r[b] > 0 { Some(b) } else { None }
}

fn vote(x: &mut i16, ok: bool) {
    *x = if ok { (*x + 2).min(4000) } else { (*x - 1).max(-4000) };
}

/// Length of the identifier an operand names under width hypothesis `h`.
fn name_len(c: &Code, h: usize, arg: u32) -> Option<u32> {
    let t = if h < 2 { &c.names_l } else { &c.locals_l };
    t.get((arg >> (h & 1)) as usize).map(|&l| l as u32)
}

/// Instruction at code unit `u`: (opcode, operand, size in units with its inline cache entries).
fn instr_at(c: &Code, u: u32) -> Option<(u8, u32, u32)> {
    let i = 2 * u as usize;
    let op = *c.code.get(i)?;
    let arg = c.code.get(i + 1).copied().unwrap_or(0) as u32;
    let mut n = 1;
    while c.code.get(i + 2 * n as usize) == Some(&0) && n < 16 {
        n += 1;
    }
    Some((op, arg, n))
}

fn put_exp(dst: &mut [u8; 6], dl: i32, s: u32, e: Option<u32>, len: u32) -> u8 {
    let l = (len.clamp(1, 8) - 1) as u8;
    match e {
        Some(e) if dl == 0 && s < 80 && e >= s && e - s < 16 => {
            dst[0] = 0x80 | ((s / 8) as u8) << 3 | l;
            dst[1] = ((s & 7) as u8) << 4 | (e - s) as u8;
            2
        }
        Some(e) if (0..3).contains(&dl) && s < 128 && e < 128 => {
            dst[0] = 0x80 | (10 + dl as u8) << 3 | l;
            dst[1] = s as u8;
            dst[2] = e as u8;
            3
        }
        None if dl == 0 && s < 80 => {
            dst[0] = 0x80 | ((s / 8) as u8) << 3 | l;
            1
        }
        None if (0..3).contains(&dl) && s < 128 => {
            dst[0] = 0x80 | (10 + dl as u8) << 3 | l;
            dst[1] = s as u8;
            2
        }
        _ => 0,
    }
}

impl Pyc {
    /// At the first byte of a location entry: up to four hypotheses for its bytes.
    fn loc_predict(&mut self) {
        let Some(c) = self.codes.last() else { return };
        let lc = &mut self.loc;
        lc.q = 0;
        lc.alive = [false; 4];
        lc.elen = [0; 4];
        lc.dhat = 0;
        let Some((op, arg, n1)) = instr_at(c, lc.unit) else { return };
        if op == 0 {
            // rest of an instruction longer than 8 units: same span
            if let Some(p) = lc.prev {
                let mut n = 1;
                while c.code.get(2 * (lc.unit + n) as usize) == Some(&0) && n < 8 {
                    n += 1;
                }
                lc.elen[0] = put_exp(&mut lc.exp[0], 0, p.s, Some(p.e), n);
                lc.alive[0] = lc.elen[0] > 0;
            }
            return;
        }
        let n2 = instr_at(c, lc.unit + n1).map_or(0, |x| x.2);
        let o = op as usize;
        let width = best(&lc.wrule[o]).and_then(|h| name_len(c, h, arg));
        let top = lc.stack.last().copied();
        // operand chain
        let mut chain: Option<(i32, u32, Option<u32>)> = None;
        if let Some(h) = best(&lc.drule[o]) {
            let d = depth_hyp(h, arg) as usize;
            lc.dhat = d.min(15) as u8;
            if d >= 1 && d <= lc.stack.len() {
                let it = lc.stack[lc.stack.len() - d];
                let t = top.unwrap();
                let e = match best(&lc.arule[o]).and_then(|h| name_len(c, h, arg)) {
                    Some(l) => t.e + 1 + l,
                    None => t.e + lc.eps[o] as u32,
                };
                chain = Some((0, it.s, Some(e)));
            }
        }
        // a new leaf on the same line, and one starting a line
        let pe = lc.prev.map_or(0, |p| p.e);
        let dk = (lc.prev_op as usize) << 8 | o;
        let leaf = |k: usize| {
            let st = (pe as i32 + lc.dlt[dk][k] as i32).max(0) as u32;
            (0, st, width.map(|w| st + w))
        };
        let nl = {
            let st = (lc.line_first as i32 + lc.ind[o][0] as i32).max(0) as u32;
            (lc.dl[o].min(2) as i32, st, width.map(|w| st + w))
        };
        let hyps: [(i32, u32, Option<u32>, u32); 4] = match chain {
            Some(ch) => [(ch.0, ch.1, ch.2, n1), (ch.0, ch.1, ch.2, n1 + n2), { let l = leaf(0); (l.0, l.1, l.2, n1) }, (nl.0, nl.1, nl.2, n1)],
            None => [{ let l = leaf(0); (l.0, l.1, l.2, n1) }, { let l = leaf(0); (l.0, l.1, l.2, n1 + n2) }, { let l = leaf(1); (l.0, l.1, l.2, n1) }, (nl.0, nl.1, nl.2, n1)],
        };
        for (i, h) in hyps.into_iter().enumerate() {
            if lc.prev.is_none() && h.0 == 0 && i < 3 && chain.is_none() {
                continue;
            }
            lc.elen[i] = put_exp(&mut lc.exp[i], h.0, h.1, h.2, h.3);
            lc.alive[i] = lc.elen[i] > 0;
        }
    }

    /// Location table byte `b` was coded.
    fn loc_step(&mut self, b: u8) {
        if self.k == 0 {
            let line = self.codes.last().map_or(0, |c| c.hdr[6]);
            self.loc.reset(line);
        }
        let lc = &mut self.loc;
        for i in 0..4 {
            if lc.alive[i] && !(lc.q < lc.elen[i] as usize && lc.exp[i][lc.q] == b) {
                lc.alive[i] = false;
            }
        }
        lc.q += 1;
        let mut fin = false;
        match lc.phase {
            0 => {
                lc.form = b >> 3 & 15;
                lc.len = (b & 7) as u32 + 1;
                lc.f = [0; 4];
                lc.vacc = 0;
                lc.vshift = 0;
                lc.phase = match lc.form {
                    0..=9 => 1,
                    10..=12 => 2,
                    13 => 8,
                    14 => 4,
                    _ => {
                        fin = true;
                        0
                    }
                };
            }
            1 => {
                lc.f = [lc.form as u32 * 8 + (b as u32 >> 4 & 7), 0, 0, 0];
                lc.f[1] = lc.f[0] + (b as u32 & 15);
                fin = true;
            }
            2 => {
                lc.f[0] = b as u32;
                lc.phase = 3;
            }
            3 => {
                lc.f[1] = b as u32;
                fin = true;
            }
            _ => {
                lc.vacc |= ((b & 63) as u32) << lc.vshift.min(26);
                lc.vshift += 6;
                if b & 64 == 0 {
                    let i = if lc.phase == 8 { 0 } else { lc.phase as usize - 4 };
                    lc.f[i] = lc.vacc;
                    lc.vacc = 0;
                    lc.vshift = 0;
                    if lc.phase == 8 || lc.phase == 7 {
                        fin = true;
                    } else {
                        lc.phase += 1;
                    }
                }
            }
        }
        if fin {
            self.loc_entry();
        }
    }

    /// A location entry is complete: learn from it, update the span stack.
    fn loc_entry(&mut self) {
        let Some(c) = self.codes.last() else { return };
        let lc = &mut self.loc;
        let sv = |v: u32| if v & 1 != 0 { -((v >> 1) as i32) } else { (v >> 1) as i32 };
        let (dl, span) = match lc.form {
            0..=9 => (0, Some((lc.f[0], lc.f[1]))),
            10..=12 => (lc.form as i32 - 10, Some((lc.f[0], lc.f[1]))),
            13 => (sv(lc.f[0]), None),
            14 => (sv(lc.f[0]), if lc.f[1] == 0 && lc.f[2] > 0 && lc.f[3] > 0 { Some((lc.f[2] - 1, lc.f[3] - 1)) } else { None }),
            _ => (0, None),
        };
        lc.phase = 0;
        let unit0 = lc.unit;
        lc.unit += lc.len;
        lc.line += dl;
        let Some((s, e)) = span else {
            if lc.form != 15 {
                lc.prev = None;
            }
            return;
        };
        let line = lc.line;
        // every instruction of the run has this span
        let mut u = unit0;
        let mut first = true;
        while u < unit0 + lc.len {
            let Some((op, arg, n)) = instr_at(c, u) else { break };
            u += n;
            if op == 0 {
                continue;
            }
            let o = op as usize;
            // operand chain depth: the nearest stack item that starts where this span starts
            let mut d = 0;
            for j in 1..=lc.stack.len().min(8) {
                let it = lc.stack[lc.stack.len() - j];
                if it.s == s && it.line == line && it.e <= e {
                    d = j;
                    break;
                }
                if it.line != line || it.s < s {
                    break;
                }
            }
            for h in 0..NH {
                vote(&mut lc.drule[o][h], depth_hyp(h, arg) == d as u32);
            }
            if d == 0 {
                if first {
                    if dl == 0 {
                        if let Some(p) = lc.prev {
                            let dv = (s as i32 - p.e as i32).clamp(-128, 127) as i8;
                            let t = &mut lc.dlt[(lc.prev_op as usize) << 8 | o];
                            if t[0] != dv {
                                *t = [dv, t[0]];
                            }
                        }
                    } else {
                        let dv = (s as i32 - lc.line_first as i32).clamp(-128, 127) as i8;
                        let t = &mut lc.ind[o];
                        if t[0] != dv {
                            *t = [dv, t[0]];
                        }
                        lc.dl[o] = dl.clamp(0, 255) as u8;
                    }
                }
                for h in 0..NW {
                    if let Some(l) = name_len(c, h, arg) {
                        vote(&mut lc.wrule[o][h], l == e - s);
                    }
                }
            } else {
                let t = lc.stack[lc.stack.len() - 1];
                let ep = e.saturating_sub(t.e);
                for h in 0..NW {
                    if let Some(l) = name_len(c, h, arg) {
                        vote(&mut lc.arule[o][h], l + 1 == ep);
                    }
                }
                lc.eps[o] = ep.min(255) as u8;
                let keep = lc.stack.len() - d;
                lc.stack.truncate(keep);
            }
            if lc.stack.len() >= 48 {
                lc.stack.drain(..16);
            }
            lc.stack.push(Span { line, s, e });
            lc.prev_op = op;
            first = false;
        }
        if dl != 0 {
            lc.line_first = s;
        }
        lc.prev = Some(Span { line, s, e });
    }

    fn loc_ctx(&self, j: usize, f: u32) -> (u32, u32) {
        let lc = &self.loc;
        let op = self.codes.last().and_then(|c| c.code.get(2 * lc.unit as usize)).copied().unwrap_or(0) as u32;
        let e = |i: usize| if lc.alive[i] && lc.q < lc.elen[i] as usize { 0x100 | lc.exp[i][lc.q] as u32 } else { 0 };
        let ph = lc.phase as u32 | (lc.form as u32) << 4;
        match j {
            6 => (f | ph << 12, op | e(0) << 8 | 0xd6 << 24),
            7 => (f | ph << 12, op | (lc.prev_op as u32) << 8 | (lc.dhat as u32) << 16 | 0xd7 << 24),
            _ => (f | ph << 12, e(0) | e(2) << 9 | e(3) << 18 | 0xd8 << 27),
        }
    }
}

impl crate::cm::snap::Snap for Pyc {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        self.sm.snap(s);
    }
}

#[cfg(test)]
mod tests {
    /// Marshal data of a small module compiled by Python 3.12 (two functions, a class, a comprehension).
    const MODULE: &[u8] = &[
        0xe3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf3, 0x24, 0x00,
        0x00, 0x00, 0x97, 0x00, 0x64, 0x00, 0x5a, 0x00, 0x64, 0x05, 0x64, 0x01, 0x84, 0x01, 0x5a, 0x01, 0x02, 0x00, 0x47, 0x00, 0x64, 0x02, 0x84, 0x00,
        0x64, 0x03, 0xab, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x02, 0x79, 0x04, 0x29, 0x06, 0x7a, 0x41, 0x41, 0x20, 0x73, 0x6d, 0x61, 0x6c,
        0x6c, 0x20, 0x6d, 0x6f, 0x64, 0x75, 0x6c, 0x65, 0x20, 0x75, 0x73, 0x65, 0x64, 0x20, 0x74, 0x6f, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x74, 0x68,
        0x65, 0x20, 0x62, 0x79, 0x74, 0x65, 0x63, 0x6f, 0x64, 0x65, 0x20, 0x6d, 0x6f, 0x64, 0x65, 0x6c, 0x20, 0x6f, 0x66, 0x20, 0x74, 0x68, 0x65, 0x20,
        0x63, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x6f, 0x72, 0x2e, 0x63, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xf3, 0x4a, 0x00, 0x00, 0x00, 0x97, 0x00, 0x7c, 0x00, 0x72, 0x05, 0x7c, 0x00, 0x7c, 0x01, 0x7a,
        0x00, 0x00, 0x00, 0x53, 0x00, 0x74, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x01, 0xab, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x44, 0x00, 0x5d, 0x0e, 0x00, 0x00, 0x7d, 0x02, 0x74, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x02, 0x7c, 0x02, 0xab,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x8c, 0x10, 0x04, 0x00, 0x79, 0x00, 0x29, 0x03, 0x4e, 0xe9, 0x03, 0x00, 0x00, 0x00, 0x7a,
        0x22, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x69, 0x6e, 0x67, 0x20, 0x74, 0x68, 0x65, 0x20, 0x6e, 0x75, 0x6d, 0x62, 0x65, 0x72, 0x73, 0x20, 0x6f, 0x6e,
        0x65, 0x20, 0x61, 0x74, 0x20, 0x61, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x29, 0x02, 0xda, 0x05, 0x72, 0x61, 0x6e, 0x67, 0x65, 0xda, 0x05, 0x70, 0x72,
        0x69, 0x6e, 0x74, 0x29, 0x03, 0xda, 0x01, 0x61, 0xda, 0x01, 0x62, 0xda, 0x01, 0x69, 0x73, 0x03, 0x00, 0x00, 0x00, 0x20, 0x20, 0x20, 0xfa, 0x04,
        0x6d, 0x2e, 0x70, 0x79, 0xda, 0x01, 0x66, 0x72, 0x0a, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x73, 0x2a, 0x00, 0x00, 0x00, 0x80, 0x00, 0xd9,
        0x07, 0x08, 0xd8, 0x0f, 0x10, 0x90, 0x31, 0x89, 0x75, 0x88, 0x0c, 0xdc, 0x0d, 0x12, 0x90, 0x31, 0x8e, 0x58, 0x88, 0x01, 0xdc, 0x08, 0x0d, 0xd0,
        0x0e, 0x32, 0xb0, 0x41, 0xd5, 0x08, 0x36, 0xf0, 0x03, 0x00, 0x0e, 0x16, 0xe0, 0x0b, 0x0f, 0xf3, 0x00, 0x00, 0x00, 0x00, 0x63, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf3, 0x12, 0x00, 0x00, 0x00, 0x97, 0x00,
        0x65, 0x00, 0x5a, 0x01, 0x64, 0x00, 0x5a, 0x02, 0x64, 0x01, 0x84, 0x00, 0x5a, 0x03, 0x79, 0x02, 0x29, 0x03, 0xda, 0x01, 0x43, 0x63, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xf3, 0x44, 0x00, 0x00, 0x00, 0x97,
        0x00, 0x74, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x01, 0xab, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x00, 0x8f,
        0x01, 0x63, 0x02, 0x67, 0x00, 0x63, 0x02, 0x5d, 0x07, 0x00, 0x00, 0x7d, 0x01, 0x7c, 0x01, 0x64, 0x02, 0x7a, 0x05, 0x00, 0x00, 0x91, 0x02, 0x8c,
        0x09, 0x04, 0x00, 0x63, 0x02, 0x7d, 0x01, 0x53, 0x00, 0x63, 0x02, 0x01, 0x00, 0x63, 0x02, 0x7d, 0x01, 0x77, 0x00, 0x29, 0x03, 0x7a, 0x39, 0x52,
        0x65, 0x74, 0x75, 0x72, 0x6e, 0x20, 0x74, 0x68, 0x65, 0x20, 0x66, 0x69, 0x72, 0x73, 0x74, 0x20, 0x66, 0x69, 0x76, 0x65, 0x20, 0x65, 0x76, 0x65,
        0x6e, 0x20, 0x6e, 0x75, 0x6d, 0x62, 0x65, 0x72, 0x73, 0x2c, 0x20, 0x64, 0x6f, 0x75, 0x62, 0x6c, 0x65, 0x64, 0x20, 0x66, 0x72, 0x6f, 0x6d, 0x20,
        0x61, 0x20, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x2e, 0xe9, 0x05, 0x00, 0x00, 0x00, 0xe9, 0x02, 0x00, 0x00, 0x00, 0x29, 0x01, 0x72, 0x04, 0x00, 0x00,
        0x00, 0x29, 0x02, 0xda, 0x04, 0x73, 0x65, 0x6c, 0x66, 0xda, 0x01, 0x78, 0x73, 0x02, 0x00, 0x00, 0x00, 0x20, 0x20, 0x72, 0x09, 0x00, 0x00, 0x00,
        0xda, 0x01, 0x67, 0x7a, 0x03, 0x43, 0x2e, 0x67, 0x0c, 0x00, 0x00, 0x00, 0x73, 0x22, 0x00, 0x00, 0x00, 0x80, 0x00, 0xe4, 0x1f, 0x24, 0xa0, 0x51,
        0x9c, 0x78, 0xd3, 0x0f, 0x28, 0x99, 0x78, 0x98, 0x21, 0x90, 0x01, 0x90, 0x41, 0x93, 0x05, 0x98, 0x78, 0xd1, 0x0f, 0x28, 0xd0, 0x08, 0x28, 0xf9,
        0xd2, 0x0f, 0x28, 0x73, 0x04, 0x00, 0x00, 0x00, 0x8e, 0x0c, 0x1d, 0x04, 0x4e, 0x29, 0x04, 0xda, 0x08, 0x5f, 0x5f, 0x6e, 0x61, 0x6d, 0x65, 0x5f,
        0x5f, 0xda, 0x0a, 0x5f, 0x5f, 0x6d, 0x6f, 0x64, 0x75, 0x6c, 0x65, 0x5f, 0x5f, 0xda, 0x0c, 0x5f, 0x5f, 0x71, 0x75, 0x61, 0x6c, 0x6e, 0x61, 0x6d,
        0x65, 0x5f, 0x5f, 0x72, 0x13, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x72, 0x0b, 0x00, 0x00, 0x00, 0x72, 0x09, 0x00, 0x00, 0x00, 0x72, 0x0d, 0x00, 0x00,
        0x00, 0x72, 0x0d, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x73, 0x07, 0x00, 0x00, 0x00, 0x84, 0x00, 0xf3, 0x02, 0x02, 0x05, 0x29, 0x72, 0x0b,
        0x00, 0x00, 0x00, 0x72, 0x0d, 0x00, 0x00, 0x00, 0x4e, 0x29, 0x01, 0x72, 0x10, 0x00, 0x00, 0x00, 0x29, 0x03, 0xda, 0x07, 0x5f, 0x5f, 0x64, 0x6f,
        0x63, 0x5f, 0x5f, 0x72, 0x0a, 0x00, 0x00, 0x00, 0x72, 0x0d, 0x00, 0x00, 0x00, 0x72, 0x17, 0x00, 0x00, 0x00, 0x72, 0x0b, 0x00, 0x00, 0x00, 0x72,
        0x09, 0x00, 0x00, 0x00, 0xfa, 0x08, 0x3c, 0x6d, 0x6f, 0x64, 0x75, 0x6c, 0x65, 0x3e, 0x72, 0x19, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x73,
        0x17, 0x00, 0x00, 0x00, 0xf0, 0x03, 0x01, 0x01, 0x01, 0xe1, 0x00, 0x47, 0xf3, 0x04, 0x05, 0x01, 0x10, 0xf7, 0x0e, 0x03, 0x01, 0x29, 0xf2, 0x00,
        0x03, 0x01, 0x29, 0x72, 0x0b, 0x00, 0x00, 0x00,
    ];

    /// A code object whose bytecode is a reference to an earlier one (marshal stores equal bytecode once), so the
    /// model holds no code for it, while its Python 3.8 to 3.10 line table counts offsets: this panicked.
    #[test]
    fn line_table_without_code() {
        let mut p = super::Pyc::new();
        p.codes.push(super::Code::default());
        for (k, addr, b0) in [(0, 0, 6), (1, 4, 0), (2, 4, 2), (3, 6, 0)] {
            p.k = k;
            p.ln_addr = addr;
            p.ln_b = [b0, 0];
            for j in 6..9 {
                let _ = p.ln_ctx(j, 0);
            }
        }
        p.k = 0;
        p.ln_step(6);
        p.ln_candidates();
    }

    /// Damaged or unusual skeletons must not panic the model: it only predicts, so any input is allowed. Each run
    /// changes a few bytes of a real skeleton.
    #[test]
    fn odd_skeletons_do_not_panic() {
        let (_, _, skel) = crate::precomp::pym::analyse(MODULE).expect("a module");
        assert!(crate::precomp::pym::is_skeleton(&skel));
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for run in 0..3000 {
            let mut buf = skel.clone();
            if run > 0 {
                for _ in 0..1 + rnd() % 4 {
                    let i = 3 + (rnd() % (buf.len() as u64 - 3)) as usize;
                    let r = rnd();
                    buf[i] = match r & 3 {
                        0 => 0,
                        1 => (r >> 8) as u8,
                        2 => buf[i].wrapping_add(1 + (r >> 8) as u8 % 4),
                        _ => buf[i].wrapping_sub(1 + (r >> 8) as u8 % 4),
                    };
                }
            }
            let mut p = super::Pyc::new();
            for n in 1..=buf.len() {
                p.update(&buf[..n]);
                for j in 0..2 {
                    let _ = p.sel(j, 0);
                }
                for j in 0..15 {
                    let _ = p.ctx(j, 0);
                }
            }
        }
    }
}
