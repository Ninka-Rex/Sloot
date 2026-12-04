//! Numeric model for structured text (CSV, logs, JSON; Params.num): numbers are predicted by arithmetic.
//!
//! A context-mixing model sees digits as characters: it can copy the number above, but it cannot count. In tables,
//! logs and coordinate lists most of the bits go to digits (67-98% measured), and most numbers are close to
//! "the previous number in the same place plus the previous step" (timestamps, ids, cumulative counts, paths).
//!
//! The model tracks decimal numbers (`digits[.digits]`) and files each under three notions of "the same place":
//! the k-th number of the line, the position after the last column delimiter, and the text just before it (a key).
//! For each place it keeps the last two values and the format. Before a number starts it writes out the expected
//! text of the next value - linear extrapolation and plain repeat (or +1) - and feeds the expected next byte of
//! each still-matching guess to the mixer through reliability maps, and to the context tables (contexts 184-186).

pub const NSRC: usize = 8;
const NCOL: usize = 128;
const NOFF: usize = 6;
const P10: [f64; 19] = [1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18];
const KEYS: usize = 1 << 14;

#[derive(Clone, Copy, Default)]
struct Ent {
    v1: i64,
    v2: i64,
    dec: u8,   // digits after the point
    width: u8, // total digits when zero-padded, else 0
    pre: u8,   // byte before the number
    term: u8,  // byte after it
    n: u8,     // values seen (0..2)
}

#[derive(Clone)]
pub struct Num {
    n: usize,
    // line state
    kth: usize,    // numbers so far in this line
    delim: usize,  // column delimiters so far
    since: usize,  // numbers since the last delimiter
    kh: u32,       // last non-number bytes
    last: u8,
    // current number
    in_num: bool,
    dot: bool,     // a '.' was seen (pending or inside the fraction)
    pend: bool,    // the last byte was the '.'
    mant: i64,
    digits: u32,
    dec: u32,
    lead0: bool,
    neg: bool,
    over: bool,
    pre: u8,
    slots: [usize; 3],
    h1: Vec<Ent>,
    h2: Vec<Ent>,
    h3: Vec<Ent>,
    // guesses
    buf: [[u8; 28]; NSRC],
    len: [u8; NSRC],
    alive: [bool; NSRC],
    q: usize,
    dm: u32,
    sm: crate::cm::statemap::FlatMaps,
    bit: [u8; NSRC],
    // the text of the current number, for the printed-double rule
    txt: [u8; 28],
    tl: usize,
    fp_done: bool,
    // relations between the columns of a row: value = f(an earlier number of this row, the previous row)
    cur: Vec<f64>,
    curok: Vec<bool>,
    prev: Vec<f64>,
    prevok: Vec<bool>,
    score: Vec<i16>, // column x offset x relation
    ccol: usize,
}

/// Relation r between column c and an earlier column p of the same row.
#[inline(always)]
fn relate(r: usize, curp: f64, prevp: f64, prevc: f64) -> Option<f64> {
    match r {
        0 if prevp != 0.0 => Some(curp * prevc / prevp), // proportional (per-capita columns)
        0 => None,
        1 => Some(curp - prevp),                         // the step of the other column (new = total - last total)
        _ => Some(prevc + curp),                         // running sum (total = last total + new)
    }
}

fn fmt(dst: &mut [u8; 28], m: i64, dec: usize, width: usize, term: u8) -> u8 {
    let mut d = [0u8; 20];
    let mut k = 0;
    let mut v = m.unsigned_abs();
    while v > 0 {
        d[k] = b'0' + (v % 10) as u8;
        v /= 10;
        k += 1;
    }
    let nd = k.max(dec + 1).max(width);
    if nd + 2 > 28 || nd > 20 {
        return 0;
    }
    let mut o = 0;
    for i in (0..nd).rev() {
        dst[o] = if i < k { d[i] } else { b'0' };
        o += 1;
        if i == dec && dec > 0 {
            dst[o] = b'.';
            o += 1;
        }
    }
    dst[o] = term;
    (o + 1) as u8
}

impl Num {
    pub fn new() -> Self {
        Num {
            n: 0,
            kth: 0,
            delim: 0,
            since: 0,
            kh: 0,
            last: 0,
            in_num: false,
            dot: false,
            pend: false,
            mant: 0,
            digits: 0,
            dec: 0,
            lead0: false,
            neg: false,
            over: false,
            pre: 0,
            slots: [0; 3],
            h1: vec![Ent::default(); 256],
            h2: vec![Ent::default(); 4096],
            h3: vec![Ent::default(); KEYS],
            buf: [[0; 28]; NSRC],
            len: [0; NSRC],
            alive: [false; NSRC],
            q: 0,
            dm: 0,
            sm: crate::cm::statemap::FlatMaps::new(NSRC, 64 * 8, 1023, |_| 1 << 31),
            bit: [2; NSRC],
            txt: [0; 28],
            tl: 0,
            fp_done: false,
            cur: vec![0.0; NCOL],
            curok: vec![false; NCOL],
            prev: vec![0.0; NCOL],
            prevok: vec![false; NCOL],
            score: vec![0; NCOL * NOFF * 3],
            ccol: 0,
        }
    }

    fn place(&self) -> [usize; 3] {
        [self.kth.min(255), (self.delim.min(1023) * 4 + self.since.min(3)) & 4095, (self.kh.wrapping_mul(0x9E37_79B1) >> 18) as usize & (KEYS - 1)]
    }

    /// The number that just ended (terminator `term`) is filed under its three places.
    fn colid(&self) -> usize {
        self.delim.min(63) * 2 + self.since.min(1)
    }

    fn store(&mut self, term: u8) {
        let v = if self.neg { -self.mant } else { self.mant };
        if !self.over {
            let c = self.ccol;
            let f = v as f64 / P10[(self.dec as usize).min(18)];
            let tol = 0.51 / P10[(self.dec as usize).min(18)] + f.abs() * 1e-12;
            if self.prevok[c] {
                for o in 1..=NOFF.min(c) {
                    let p = c - o;
                    if !(self.curok[p] && self.prevok[p]) {
                        continue;
                    }
                    for r in 0..3 {
                        if let Some(x) = relate(r, self.cur[p], self.prev[p], self.prev[c]) {
                            let s = &mut self.score[(c * NOFF + o - 1) * 3 + r];
                            *s = if (x - f).abs() <= tol { (*s + 2).min(60) } else { (*s - 1).max(-60) };
                        }
                    }
                }
            }
            self.cur[c] = f;
            self.curok[c] = true;
        }
        let (dec, width) = (self.dec as u8, if self.lead0 { self.digits as u8 } else { 0 });
        let over = self.over;
        let pre = self.pre;
        let s = self.slots;
        for (t, i) in [(&mut self.h1, s[0]), (&mut self.h2, s[1]), (&mut self.h3, s[2])] {
            let e = &mut t[i];
            if over {
                e.n = 0;
                continue;
            }
            let same = e.n > 0 && e.dec == dec;
            *e = Ent { v1: v, v2: if same { e.v1 } else { v }, dec, width, pre, term, n: if same { 2 } else { 1 } };
        }
    }

    /// Guesses for a number that may start at the next byte.
    fn guess(&mut self) {
        self.q = 0;
        self.dm = 0;
        self.slots = self.place();
        let s = self.slots;
        self.ccol = self.colid();
        self.alive[6] = false;
        self.alive[7] = false;
        let e = self.h2[s[1]];
        let c = self.ccol;
        if e.n > 0 && e.pre == self.last && self.prevok[c] {
            // the two best relations of this column
            let mut best = [(0i16, 0usize, 0usize); 2];
            for o in 1..=NOFF.min(c) {
                if !(self.curok[c - o] && self.prevok[c - o]) {
                    continue;
                }
                for r in 0..3 {
                    let sc = self.score[(c * NOFF + o - 1) * 3 + r];
                    if sc > best[0].0 {
                        best[1] = best[0];
                        best[0] = (sc, o, r);
                    } else if sc > best[1].0 {
                        best[1] = (sc, o, r);
                    }
                }
            }
            for (k, (sc, o, r)) in best.into_iter().enumerate() {
                if sc <= 0 {
                    continue;
                }
                if let Some(x) = relate(r, self.cur[c - o], self.prev[c - o], self.prev[c]) {
                    let m = (x * P10[(e.dec as usize).min(18)]).round();
                    if m.abs() < 9e17 && (m < 0.0) == (e.v1 < 0) {
                        self.len[6 + k] = fmt(&mut self.buf[6 + k], m as i64, e.dec as usize, e.width as usize, e.term);
                        self.alive[6 + k] = self.len[6 + k] > 0;
                    }
                }
            }
        }
        for (j, e) in [self.h1[s[0]], self.h2[s[1]], self.h3[s[2]]].into_iter().enumerate() {
            for k in 0..2 {
                let i = j * 2 + k;
                self.alive[i] = false;
                self.len[i] = 0;
                if e.n == 0 || e.pre != self.last {
                    continue;
                }
                let d = e.v1.wrapping_sub(e.v2);
                let unit = if e.v1 < 0 { -1 } else { 1 };
                let v = match (k, e.n >= 2 && d != 0) {
                    (0, true) => e.v1.wrapping_add(d),
                    (0, false) => e.v1,
                    (1, true) => e.v1,
                    _ => e.v1.wrapping_add(unit),
                };
                if (v < 0) != (e.v1 < 0) && v != 0 {
                    continue;
                }
                self.len[i] = fmt(&mut self.buf[i], v, e.dec as usize, e.width as usize, e.term);
                self.alive[i] = self.len[i] > 0;
            }
        }
    }

    /// Byte `b` was coded.
    pub fn update(&mut self, b: u8) {
        self.n += 1;
        if self.n == 0 {
            return;
        }
        // guesses follow the text
        let mut any = false;
        for i in 0..NSRC {
            if self.alive[i] {
                if self.q < self.len[i] as usize && self.buf[i][self.q] == b {
                    any = true;
                } else {
                    if self.dm == 0 && self.q < self.len[i] as usize && b.is_ascii_digit() && self.buf[i][self.q].is_ascii_digit() {
                        self.dm = (b as i32 - self.buf[i][self.q] as i32).clamp(-2, 2) as u32 as u32 & 7 | 8;
                    }
                    self.alive[i] = false;
                }
            }
        }
        let _ = any;
        self.q += 1;
        let dig = b.is_ascii_digit();
        if self.in_num {
            if dig {
                if self.pend {
                    self.pend = false;
                }
                if self.dot {
                    self.dec += 1;
                }
                if self.digits >= 18 {
                    self.over = true;
                } else {
                    self.mant = self.mant * 10 + (b - b'0') as i64;
                }
                self.digits += 1;
                self.last = b;
                if self.tl < 28 {
                    self.txt[self.tl] = b;
                }
                self.tl += 1;
                self.printed_double();
                return;
            }
            if b == b'.' && !self.dot {
                self.dot = true;
                self.pend = true;
                self.last = b;
                if self.tl < 28 {
                    self.txt[self.tl] = b;
                }
                self.tl += 1;
                return;
            }
            // the number ended (a pending '.' was not part of it)
            let term = if self.pend { b'.' } else { b };
            self.store(term);
            self.in_num = false;
            self.kth += 1;
            self.since += 1;
            if self.pend {
                self.kh = self.kh << 8 | b'.' as u32;
            }
        }
        if dig {
            self.in_num = true;
            self.dot = false;
            self.pend = false;
            self.mant = (b - b'0') as i64;
            self.digits = 1;
            self.dec = 0;
            self.lead0 = b == b'0';
            self.over = false;
            self.txt[0] = b;
            self.tl = 1;
            self.fp_done = false;
            self.ccol = self.colid();
            self.neg = self.last == b'-';
            self.pre = self.last;
            if self.q != 1 {
                // no guess was made for this position
                self.slots = self.place();
                self.alive = [false; NSRC];
            }
            self.last = b;
            return;
        }
        match b {
            b'\n' => {
                std::mem::swap(&mut self.prev, &mut self.cur);
                std::mem::swap(&mut self.prevok, &mut self.curok);
                self.curok.iter_mut().for_each(|x| *x = false);
                self.kth = 0;
                self.delim = 0;
                self.since = 0;
            }
            b',' | b'\t' | b';' | b'|' => {
                self.delim += 1;
                self.since = 0;
            }
            _ => {}
        }
        self.kh = self.kh << 8 | b as u32;
        self.last = b;
        self.guess();
    }

    /// A double printed with 17 (or 16 / 15) significant digits: "65.613616999999977" is the double nearest to
    /// 65.613617. After two 9s or 0s in the fraction, take the short decimal before the run, convert it the way a
    /// program would, print it again: if the text so far agrees, the remaining digits are known.
    fn printed_double(&mut self) {
        if self.fp_done || self.over || !self.dot || self.dec < 4 || self.tl > 20 || self.q != self.tl {
            return;
        }
        let t = &self.txt[..self.tl];
        let (a, b) = (t[self.tl - 1], t[self.tl - 2]);
        if a != b || !(a == b'9' || a == b'0') {
            return;
        }
        let mut m = self.mant / 100;
        if a == b'9' {
            m += 1;
        }
        let x = m as f64 / P10[(self.dec - 2) as usize];
        let ni = (self.digits - self.dec) as usize;
        if x < 1.0 {
            return;
        }
        for sig in [17usize, 16, 15] {
            if sig <= ni || sig - ni <= self.dec as usize {
                continue;
            }
            let s = format!("{:.*}", sig - ni, x);
            let sb = s.as_bytes();
            if sb.len() < 27 && sb.len() > self.tl && sb.starts_with(t) {
                let i = 5;
                self.buf[i][..sb.len()].copy_from_slice(sb);
                let term = self.h2[self.slots[1]].term;
                self.buf[i][sb.len()] = term;
                self.len[i] = (sb.len() + (term != 0) as usize) as u8;
                self.alive[i] = true;
                self.fp_done = true;
                return;
            }
        }
    }

    #[inline(always)]
    fn exp(&self, i: usize) -> u32 {
        if self.alive[i] && self.q < self.len[i] as usize { 0x100 | self.buf[i][self.q] as u32 } else { 0 }
    }

    #[inline(always)]
    pub fn inputs(&mut self, m: &mut crate::cm::Mixer, c0: u32, bp: u32) {
        for i in 0..NSRC {
            let e = self.exp(i);
            if e != 0 && e >> (8 - bp) == c0 {
                let bit = ((e >> (7 - bp)) & 1) as u8;
                let rem = (self.len[i] as usize - self.q).min(7);
                let st = crate::cm::logistic::stretch(self.sm.p(i, (self.q.min(7) * 8 + rem) * 8 + bp as usize));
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

    /// Context pairs for the next byte (contexts 184-186).
    pub fn ctx(&self, j: usize, c4: u32) -> (u32, u32) {
        let qk = self.q.min(15) as u32 | self.dm << 4 | (self.in_num as u32) << 8 | (self.dot as u32) << 9;
        let (a, b) = (self.exp(2 * j), self.exp(2 * j + 1));
        let a = if j == 1 && self.exp(6) != 0 { self.exp(6) | 0x400 } else { a };
        if a == 0 && b == 0 && !self.in_num {
            return (0x184 + j as u32, c4 & 0xff);
        }
        match j {
            0 => (a | b << 11 | qk << 21, 0x1840 | (self.kth.min(255) as u32) << 16),
            1 => (a | b << 11 | qk << 21, 0x1850 | (self.slots[1] as u32) << 16),
            _ => (a | b << 11 | qk << 21, self.kh),
        }
    }
}

impl crate::cm::snap::Snap for Box<Num> {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        self.n.snap(s);
    }
}
