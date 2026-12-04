//! Code structure model (contexts 144-155, code-like text). Language-agnostic: nothing here knows a
//! particular language; it tracks structure that almost every programming language shares.
//!
//! - Lexical state: code / line comment / block comment / string / triple-quoted string, from the delimiters most
//!   languages use (`//` `/* */` `#` quotes backticks `"""`). `#` is a comment when followed by a space-like byte and
//!   a directive (C preprocessor, Rust attribute) when followed by a letter; single quotes stop opening strings when
//!   most of them run to the end of the line (Rust lifetimes, Lisp quotes).
//! - Layout: per finished line its start, indent and first token; the newest line at every indent level ("sibling"),
//!   the stack of enclosing (less indented) lines, and the current top-level unit.
//! - Brackets: a frame per open bracket with its callee (the token before it), argument index and tokens in the argument.
//! - Candidate pointers: four sources each point at a place in the history that should continue like the current
//!   text, anchored by structure instead of by a byte-suffix match:
//!     0 sibling: the newest line with the same indent, token-aligned (at each token end of the current line the
//!       pointer re-anchors after token k of that line); at a newline the line that followed the finished line's
//!       sibling (case A: / body / case B: -> body)
//!     1 above: the previous line, token-aligned the same way
//!     2 call argument: the same callee, argument index and token index in the argument, last time
//!     3 token trigram: what followed the same two tokens and the gap between them (whitespace-free)
//!   Pointers advance while their byte comes true, tolerate extra or missing spaces/tabs, die on a mismatch and
//!   re-anchor at the next structural event. Their expected bytes are mixer inputs (via adaptive maps by source,
//!   length and agreement) and hashed contexts.

use crate::cm::hash3;
use crate::cm::statemap::FlatMaps;

pub const NSRC: usize = 4;
/// Size of the line-state selector (times 8 bit positions).
pub const LS_SEL: usize = 11 * 3 * 4 * 3;
const CB: u32 = 18;
const TB: u32 = 18;
const MAPN: usize = 8 * 8 * 2 * 3; // len bucket x bit position x agreement x lexical class

#[inline(always)]
fn is_tok(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

#[inline(always)]
fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r'
}

#[derive(Clone)]
pub(crate) struct CodeX {
    pub lex: u32, // 0 code, 1 line comment, 2 block comment, 3 "string, 4 'string, 5 `string, 6 triple-quoted
    tq: u32,
    esc: bool,
    hashpend: bool,
    sq: [u32; 2], // single-quote strings closed on their line / cut by the newline
    // tokens
    pub in_tok: bool,
    pub th: [u32; 3],
    pub gh: u32,
    gh1: u32,
    tend: Vec<u32>,
    // lines
    lines: Vec<[u32; 3]>, // finished non-blank lines: start, indent, index of the first token in tend
    lstart: u32,
    pub indent: u32,
    in_ind: bool,
    blank: bool,
    ftok: u32,
    pub ltok: u32,
    last_at: [u32; 64],
    pstack: [[u32; 3]; 32], // enclosing lines: indent, 1 + line index, first-token hash
    np: usize,
    pub parent: u32,
    pub scope: u32,
    pub lf: [u32; 2],  // first tokens of the previous two non-blank lines
    pub plast: u32,    // last non-blank byte of the previous non-blank line
    lastnb: u32,       // last non-blank byte of the current line
    pub pind: u32,     // indent of the previous non-blank line
    tlen: u32, // bytes of the current token

    // brackets
    fr: [[u32; 4]; 32], // callee, argument index, tokens in the argument, opener
    nf: usize,
    ca: Vec<u32>,
    tri: Vec<u32>,
    // candidates
    pub ptr: [u32; NSRC],
    pub len: [u32; NSRC],
    sm: FlatMaps,
    bit: [u8; NSRC], // expected bit of the current prediction, 2 = no input
    pub agree: u32,
}

impl CodeX {
    pub fn new() -> Self {
        CodeX {
            lex: 0,
            tq: 0,
            esc: false,
            hashpend: false,
            sq: [0; 2],
            in_tok: false,
            th: [0; 3],
            gh: 0,
            gh1: 0,
            tend: Vec::new(),
            lines: Vec::new(),
            lstart: 0,
            indent: 0,
            in_ind: true,
            blank: true,
            ftok: 0,
            ltok: 0,
            last_at: [0; 64],
            pstack: [[0; 3]; 32],
            np: 0,
            parent: 0,
            scope: 0,
            lf: [0; 2],
            plast: 0,
            lastnb: 0,
            pind: 0,
            tlen: 0,

            fr: [[0; 4]; 32],
            nf: 0,
            ca: vec![0; 1 << CB],
            tri: vec![0; 1 << TB],
            ptr: [0; NSRC],
            len: [0; NSRC],
            sm: FlatMaps::new(NSRC, MAPN, 1023, |_| 1 << 31),
            bit: [2; NSRC],
            agree: 0,
        }
    }

    /// Bytes of the current token.
    #[inline(always)]
    pub fn toklen(&self) -> u32 {
        self.tlen
    }

    /// Tokens on the current line so far.
    #[inline(always)]
    pub fn k(&self) -> u32 {
        self.tend.len() as u32 - self.ftok
    }

    /// Top bracket frame (callee, argument, tokens in argument, opener), zeros outside brackets.
    #[inline(always)]
    pub fn frame(&self) -> [u32; 4] {
        if self.nf > 0 { self.fr[(self.nf - 1) & 31] } else { [0; 4] }
    }

    /// Length bucket 0-7 of source i.
    #[inline(always)]
    pub fn lb(&self, i: usize) -> u32 {
        match self.len[i] {
            0 => 0,
            1 => 1,
            2 => 2,
            3..=4 => 3,
            5..=8 => 4,
            9..=16 => 5,
            17..=32 => 6,
            _ => 7,
        }
    }

    /// Expected next byte of source i | 0x100 marker, or 0 when the source has no candidate.
    #[inline(always)]
    pub fn exp(&self, i: usize, buf: &[u8]) -> u32 {
        if self.ptr[i] != 0 { buf[self.ptr[i] as usize] as u32 | 0x100 } else { 0 }
    }

    /// Line-state selector: class of the previous line's last byte x indent change sign x tokens on this line (0-3)
    /// x lexical class.
    #[inline(always)]
    pub fn ls_sel(&self) -> usize {
        let pl = match self.plast as u8 {
            b'{' | b'(' | b'[' => 0,
            b';' => 1,
            b':' => 2,
            b',' => 3,
            b'}' | b')' | b']' => 4,
            b'/' | b'*' => 5,
            0 => 6,
            c if c.is_ascii_alphanumeric() => 7,
            b'.' | b'!' | b'?' => 9,
            b'"' | b'\'' => 10,
            _ => 8,
        };
        let ds = ((self.indent as i32 - self.pind as i32).signum() + 1) as usize;
        ((pl * 3 + ds) * 4 + self.k().min(3) as usize) * 3 + self.lclass() as usize
    }

    #[inline(always)]
    pub fn lclass(&self) -> u32 {
        match self.lex {
            0 => 0,
            1 | 2 => 1,
            _ => 2,
        }
    }

    /// Byte k of the token-aligned position in line l: the position after its k-th token (1-based).
    fn tok_after(&self, l: usize, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        let first = self.lines[l][2];
        let end = if l + 1 < self.lines.len() { self.lines[l + 1][2] } else { self.ftok };
        let j = first + k - 1;
        if k >= 1 && j < end { self.tend[j as usize] } else { 0 }
    }

    #[inline(always)]
    fn set(&mut self, i: usize, p: u32) {
        if p != 0 {
            self.ptr[i] = p;
            self.len[i] = 0;
        }
    }

    #[inline(always)]
    fn ca_key(f: &[u32; 4]) -> usize {
        (hash3(f[0], f[1] << 8 | f[2].min(255), 0xca) >> (32 - CB)) as usize
    }

    /// After byte b was appended to buf.
    pub fn update(&mut self, b: u8, buf: &[u8]) {
        let pos = buf.len() as u32; // b is at pos - 1
        let t = is_tok(b);
        let code = self.lex == 0;
        // 1. a token just ended (b is the first byte after it): record it and anchor dead candidates after the
        //    corresponding token of the reference, before b is checked against them
        if !t && self.in_tok {
            self.tend.push(pos - 1);
            let k = self.k();
            if k == 1 {
                self.ltok = self.th[0];
            }
            let key = (hash3(self.th[1] ^ self.gh1.rotate_left(3), self.th[0], 0x7a1) >> (32 - TB)) as usize;
            if self.ptr[3] == 0 {
                self.set(3, self.tri[key]);
            }
            self.tri[key] = pos - 1;
            if self.ptr[0] == 0 {
                let s = self.last_at[self.indent.min(63) as usize];
                if s > 0 {
                    let p = self.tok_after(s as usize - 1, k);
                    self.set(0, p);
                }
            }
            if self.ptr[1] == 0 && !self.lines.is_empty() {
                let p = self.tok_after(self.lines.len() - 1, k);
                self.set(1, p);
            }
            if code && self.nf > 0 {
                let f = &mut self.fr[(self.nf - 1) & 31];
                f[2] += 1;
                let key = Self::ca_key(f);
                if self.ptr[2] == 0 {
                    self.set(2, self.ca[key]);
                }
                self.ca[key] = pos - 1;
            }
        }
        // 2. advance the candidates over b (spaces / tabs on either side are skipped)
        for i in 0..NSRC {
            let mut p = self.ptr[i];
            if p == 0 {
                continue;
            }
            let e = buf[p as usize];
            if e == b {
                p += 1;
                self.len[i] += 1;
            } else if is_ws(b) {
                // extra whitespace here: hold
            } else if is_ws(e) {
                while p < pos - 1 && is_ws(buf[p as usize]) {
                    p += 1;
                }
                if buf[p as usize] == b {
                    p += 1;
                    self.len[i] += 1;
                } else {
                    p = 0;
                }
            } else {
                p = 0;
            }
            if p >= pos {
                p = 0;
            }
            self.ptr[i] = p;
            if p == 0 {
                self.len[i] = 0;
            }
        }
        // 3. lexical state
        let prev = if pos >= 2 { buf[pos as usize - 2] } else { 0 };
        let prev2 = if pos >= 3 { buf[pos as usize - 3] } else { 0 };
        match self.lex {
            0 => {
                if self.hashpend {
                    self.hashpend = false;
                    if matches!(b, b' ' | b'\t' | b'#' | b'!' | b'-' | b'=' | b'*' | b'/') || b >= 0x80 {
                        self.lex = 1;
                    }
                }
                if self.lex == 0 {
                    match b {
                        b'#' => self.hashpend = true,
                        b'/' if prev == b'/' => self.lex = 1,
                        b'*' if prev == b'/' => self.lex = 2,
                        b'"' | b'\'' if prev == b && prev2 == b => {
                            self.lex = 6;
                            self.tq = b as u32;
                        }
                        b'"' => self.lex = 3,
                        b'\'' if self.sq[1] * 2 <= self.sq[0] + 8 => self.lex = 4,
                        b'`' => self.lex = 5,
                        _ => {}
                    }
                    self.esc = false;
                }
            }
            1 => {
                if b == b'\n' {
                    self.lex = 0;
                }
            }
            2 => {
                if b == b'/' && prev == b'*' {
                    self.lex = 0;
                }
            }
            6 => {
                if b as u32 == self.tq && prev == b && prev2 == b && !self.esc {
                    self.lex = 0;
                }
                self.esc = b == b'\\' && !self.esc;
            }
            l => {
                let q = [b'"', b'\'', b'`'][(l - 3) as usize];
                if self.esc {
                    self.esc = false;
                } else if b == b'\\' {
                    self.esc = true;
                } else if b == q {
                    self.lex = 0;
                    if l == 4 {
                        self.sq[0] += 1;
                    }
                } else if b == b'\n' && l != 5 {
                    self.lex = 0;
                    if l == 4 {
                        self.sq[1] += 1;
                    }
                }
            }
        }
        // 4. tokens
        if t {
            if !self.in_tok {
                self.th = [0, self.th[0], self.th[1]];
                self.tlen = 0;
                self.gh1 = self.gh;
                self.gh = 0;
                self.in_tok = true;
            }
            self.th[0] = (self.th[0] ^ b as u32).wrapping_mul(0x2C9E_D3A5).rotate_left(5) | 1;
            self.tlen += 1;
        } else {
            self.in_tok = false;
        }
        // 5. brackets (code only)
        if code && self.lex == 0 {
            match b {
                b'(' | b'[' | b'{' => {
                    let callee = if self.gh == 0 { self.th[0] } else { self.gh ^ 0x5bd1 } ^ (b as u32) << 24;
                    self.fr[self.nf & 31] = [callee, 0, 0, b as u32];
                    self.nf += 1;
                    let key = Self::ca_key(&self.fr[(self.nf - 1) & 31]);
                    self.set(2, self.ca[key]);
                    self.ca[key] = pos;
                }
                b',' if self.nf > 0 => {
                    let f = &mut self.fr[(self.nf - 1) & 31];
                    f[1] += 1;
                    f[2] = 0;
                    let key = Self::ca_key(f);
                    self.set(2, self.ca[key]);
                    self.ca[key] = pos;
                }
                b')' | b']' | b'}' => self.nf = self.nf.saturating_sub(1),
                _ => {}
            }
        }
        if !is_ws(b) && b != b'\n' {
            self.lastnb = b as u32;
        }
        if !t && !is_ws(b) && b != b'\n' {
            self.gh = (self.gh ^ b as u32).wrapping_mul(0x1B87_3593).rotate_left(9) | 1;
        }
        // 6. lines
        if b == b'\n' {
            if !self.blank {
                let li = self.lines.len() as u32;
                let ind = self.indent.min(63) as usize;
                let s = self.last_at[ind];
                self.lines.push([self.lstart, self.indent, self.ftok]);
                self.last_at[ind] = li + 1;
                while self.np > 0 && self.pstack[self.np - 1][0] >= self.indent {
                    self.np -= 1;
                }
                if self.np < 32 {
                    self.pstack[self.np] = [self.indent, li + 1, self.ltok];
                    self.np += 1;
                }
                // the line that followed the finished line's sibling predicts the next line
                if s > 0 && self.ptr[0] == 0 {
                    let p = self.lines[s as usize][0];
                    self.set(0, p);
                }
                if self.ptr[1] == 0 {
                    self.set(1, self.lstart);
                }
            }
            if !self.blank {
                self.lf = [self.ltok, self.lf[0]];
                self.plast = self.lastnb;
                self.pind = self.indent;
            }
            self.lastnb = 0;
            self.lstart = pos;
            self.indent = 0;
            self.in_ind = true;
            self.blank = true;
            self.ftok = self.tend.len() as u32;
            self.ltok = 0;
        } else if self.in_ind && (b == b' ' || b == b'\t') {
            self.indent += 1;
        } else if self.in_ind {
            // first content byte of the line
            self.in_ind = false;
            self.blank = b == b'\r';
            let mut j = self.np;
            while j > 0 && self.pstack[j - 1][0] >= self.indent {
                j -= 1;
            }
            self.parent = if j > 0 { self.pstack[j - 1][2] ^ (self.indent - self.pstack[j - 1][0]).min(15) << 28 } else { 0 };
            if self.indent == 0 && t {
                self.scope = hash3(self.lstart, 0, 0x5c0);
            }
            if self.ptr[0] == 0 {
                let s = self.last_at[self.indent.min(63) as usize];
                if s > 0 {
                    let l = self.lines[s as usize - 1];
                    let p = l[0] + l[1];
                    if p + 1 < pos && buf[p as usize] == b {
                        self.set(0, p + 1);
                        self.len[0] = 1;
                    }
                }
            }
        }
        // agreement pattern of the live candidates (which sources expect the same byte as the first live one)
        let mut a = 0u32;
        let mut first = 0u32;
        for i in 0..NSRC {
            let e = self.exp(i, buf);
            if e != 0 {
                if first == 0 {
                    first = e;
                }
                a |= ((e == first) as u32) << i;
            }
        }
        self.agree = a;
    }

    /// Mixer inputs: one per source (signed stretch of the source's learned reliability).
    #[inline(always)]
    pub fn inputs(&mut self, m: &mut crate::cm::Mixer, buf: &[u8], c0: u32, bp: u32) {
        let lc = self.lclass() as usize;
        let multi = self.agree.count_ones() >= 2;
        for i in 0..NSRC {
            let e = self.exp(i, buf);
            if e != 0 && e >> (8 - bp) == c0 {
                let bit = ((e >> (7 - bp)) & 1) as u8;
                let ag = (multi && self.agree >> i & 1 != 0) as usize;
                let idx = ((self.lb(i) as usize * 8 + bp as usize) * 2 + ag) * 3 + lc;
                let st = crate::cm::logistic::stretch(self.sm.p(i, idx));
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
}

impl crate::cm::snap::Snap for CodeX {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, lex, tq, esc, hashpend, sq, in_tok, th, gh, gh1, tend, lines, lstart, indent, in_ind,
            blank, ftok, ltok, last_at, pstack, np, parent, scope, lf, plast, lastnb, pind, tlen, fr, nf, ca, tri, ptr, len, sm, bit, agree);
    }
}
