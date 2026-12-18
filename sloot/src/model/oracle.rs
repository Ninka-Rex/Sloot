//! Rule model (exp 058): text rules that know what probably comes next, as one more opinion for the mixer.
//!
//! A match model finds repeats by the bytes *before* them. Some repeats follow from the structure of the text and
//! have different bytes before them, so the match model cannot find them:
//!   * rule 1, link label: in `[[Mercury (planet)|Mercury]]` the label after `|` is usually the target again - whole,
//!     with a lower-case first letter, without the bracketed part, or the part after a `:` / `#`;
//!   * rule 2, language links: in `[[de:Anarchismus]]` / `[[es:Anarquismo]]` the name usually starts like the name in
//!     the language link before it.
//!   * rules 3-10, arithmetic: numbers that follow from numbers a few lines back, in the wording of
//!     the bot-written US census articles (35,000 of them in enwik9): square miles from square kilometres, water =
//!     total - land, percent water, density = people / land, the household count said twice. The expected digits
//!     are computed, not copied.
//! A rule points at the bytes it expects (earlier in the history) and the model predicts them bit by bit while the
//! text agrees. Nothing is derived strictly: a wrong guess costs a little, a right one saves most of the bytes, and
//! there are no exception lists (the reason this is a model and not a transform).

use super::*;

pub(crate) const NIN: usize = 6;
#[derive(Clone)]

pub(crate) struct Oracle {
    on: bool,
    kind: usize,  // 1 link label, 2 language link, 3.. computed numbers (see `Census`)
    ps: [u8; 24], // computed rules: the expected text
    pn: usize,
    pi: usize,
    census: Census,
    ptr: usize,   // next expected byte in the history
    end: usize,   // end of the source
    len: usize,   // bytes followed so far
    tail: u8,     // closing brackets predicted so far (source used up)
    in_tail: bool,
    exp: u32,     // expected byte
    flip: bool,   // rule 1, first byte: the case of the letter may differ
    // structure of the wikitext being read
    stage: u8,    // 0 text, 1 link target, 2 link label, 3 language link name
    lk: usize,    // start of the current link target
    iw_cur: usize,
    iw_prev: (usize, usize),
    iw_at: usize, // where the previous language link ended
    pub(crate) active: bool,
    bit: u32,
    used: bool,
    sm: StateMap,  // [kind][length][case state][bit position][bit]
    sm2: StateMap, // [kind][expected byte][bit position]
    // the label may also stop here (`[[George W. Bush|George]]`): a second guess, the closing bracket
    alt: bool,
    cls: usize, // what the source continues with: 0 end, 1 ` (`, 2 comma, 3 space, 4 lower, 5 upper, 6 digit, 7 other
    used3: bool,
    sm3: StateMap, // [kind][cls][length][bit position]
}

impl Oracle {
    pub(crate) fn new() -> Self {
        Oracle {
            on: false,
            kind: 0,
            ps: [0; 24],
            pn: 0,
            pi: 0,
            census: Census::default(),
            ptr: 0,
            end: 0,
            len: 0,
            tail: 0,
            in_tail: false,
            exp: 0,
            flip: false,
            stage: 0,
            lk: 0,
            iw_cur: 0,
            iw_prev: (0, 0),
            iw_at: 0,
            active: false,
            bit: 0,
            used: false,
            sm: StateMap::new(16 * 16 * 2 * 8 * 2, 1023),
            sm2: StateMap::new(16 * 256 * 8, 1023),
            alt: false,
            cls: 0,
            used3: false,
            sm3: StateMap::new(16 * 8 * 16 * 8, 1023),
        }
    }

    fn start(&mut self, kind: usize, ptr: usize, end: usize) {
        self.on = ptr < end;
        self.kind = kind;
        self.ptr = ptr;
        self.end = end;
        self.len = 0;
        self.tail = 0;
        self.in_tail = false;
    }

    fn advance(&mut self) {
        self.len += 1;
        if self.in_tail {
            self.tail += 1;
            if self.tail >= 2 {
                self.on = false;
            }
        } else {
            self.ptr += 1;
        }
    }

    pub(crate) fn byte_update(&mut self, buf: &[u8]) {
        let pos = buf.len();
        if pos < 3 {
            return;
        }
        let (b, prev) = (buf[pos - 1], buf[pos - 2]);
        if self.on && (3..=10).contains(&self.kind) {
            if b == self.exp as u8 && self.pi + 1 < self.pn {
                self.pi += 1;
                self.len += 1;
            } else {
                self.on = false;
            }
        }
        if let Some((kind, n)) = self.census.feed(buf, &mut self.ps) {
            self.on = true;
            self.kind = kind;
            self.pn = n;
            self.pi = 0;
            self.len = 0;
            self.in_tail = false;
        }
        if self.on && (3..=10).contains(&self.kind) {
            self.exp = self.ps[self.pi] as u32;
            self.flip = false;
            self.alt = false;
            return;
        }
        if self.on {
            let e = self.exp as u8;
            // (a link's first letter may differ in case: `[[foo]]` is the page Foo)
            if b == e || (self.len == 0 && self.kind == 1 && (b ^ e) == 0x20 && b.is_ascii_alphabetic()) {
                self.advance();
            } else if self.len == 0 && self.kind == 1 {
                // the label may start after a namespace or at a section name: `[[Wikipedia:Foo|Foo]]`, `[[A#B|B]]`
                self.on = false;
                let mut q = self.lk;
                while q + 1 < self.end {
                    if (buf[q] == b':' || buf[q] == b'#') && buf[q + 1].eq_ignore_ascii_case(&b) {
                        self.on = true;
                        self.ptr = q + 2;
                        self.len = 1;
                        break;
                    }
                    q += 1;
                }
            } else if b == b']' && self.kind <= 2 && self.len > 0 && !self.in_tail {
                // the label stopped before the source did
                self.in_tail = true;
                self.tail = 1;
                self.len += 1;
            } else {
                self.on = false;
            }
        }
        if b == b'[' && prev == b'[' {
            self.lk = pos;
            self.stage = 1;
            self.on = false;
        } else if (b == b']' && prev == b']') || b == b'\n' {
            if self.stage == 3 && b == b']' {
                self.iw_prev = (self.iw_cur, pos - 2);
                self.iw_at = pos;
            }
            self.stage = 0;
            self.on = false;
        } else if self.stage == 1 {
            let t = &buf[self.lk..pos - 1];
            if b == b'|' {
                self.stage = 2;
                if !t.is_empty() && !t.starts_with(b"Category:") && !t.starts_with(b"Image:") && !t.starts_with(b"Media:") {
                    self.start(1, self.lk, pos - 1);
                }
            } else if b == b':' && (2..=12).contains(&t.len()) && t.iter().all(|c| c.is_ascii_lowercase() || *c == b'-') {
                self.stage = 3;
                self.iw_cur = pos;
                if self.iw_prev.1 > self.iw_prev.0 && pos - self.iw_at < 24 {
                    self.start(2, self.iw_prev.0, self.iw_prev.1);
                }
            }
        }
        if self.on {
            if self.ptr >= self.end {
                self.in_tail = true;
            }
            self.exp = if self.in_tail { b']' as u32 } else { buf[self.ptr] as u32 };
            self.flip = self.kind == 1 && self.len == 0 && (self.exp as u8).is_ascii_alphabetic();
            self.alt = self.kind <= 2 && !self.in_tail && self.len > 0;
            let c = self.exp as u8;
            self.cls = match c {
                b' ' if self.ptr + 1 < self.end && buf[self.ptr + 1] == b'(' => 1,
                b',' => 2,
                b' ' => 3,
                b'a'..=b'z' => 4,
                b'A'..=b'Z' => 5,
                b'0'..=b'9' => 6,
                _ => 7,
            };
        }
    }

    pub(crate) fn predict(&mut self, m: &mut Mixer, c0: u32, bp: u32) {
        self.active = false;
        self.used = false;
        self.used3 = false;
        let mut done = false;
        if self.on {
            let e = self.exp | 256;
            let x = (e >> (8 - bp)) ^ c0;
            let flipped = x != 0;
            if x == 0 || (self.flip && bp >= 3 && x == 1 << (bp - 3)) {
                self.active = true;
                self.used = true;
                self.bit = (e >> (7 - bp)) & 1;
                let lb = self.len.min(15);
                let i = ((((self.kind << 4 | lb) << 1 | flipped as usize) << 3 | bp as usize) << 1) | self.bit as usize;
                let p = self.sm.p(i);
                let p2 = self.sm2.p((self.kind << 8 | self.exp as usize) << 3 | bp as usize);
                let (s1, s2) = (stretch(p), stretch(p2));
                m.add(s1);
                m.add((p - 2048) >> 2);
                m.add(s2);
                m.add((p2 - 2048) >> 2);
                done = true;
            }
        }
        if !done {
            m.add(0);
            m.add(0);
            m.add(0);
            m.add(0);
        }
        if self.on && self.alt && ((b']' as u32 | 256) >> (8 - bp)) == c0 {
            self.used3 = true;
            let p = self.sm3.p((((self.kind << 3 | self.cls) << 4 | self.len.min(15)) << 3) | bp as usize);
            m.add(stretch(p));
            m.add((p - 2048) >> 2);
        } else {
            m.add(0);
            m.add(0);
        }
    }

    pub(crate) fn update(&mut self, y: u32) {
        if self.used {
            self.sm.update(y);
            self.sm2.update(y);
        }
        if self.used3 {
            self.sm3.update(y);
        }
    }
}

/// Numbers in the wording of the bot-written US census articles. Values are integers scaled by 10^decimals.
#[derive(Clone, Default)]
pub(crate) struct Census {
    in_num: bool,
    v: i64,
    dec: u32,
    dot: bool,
    digs: u32,
    pend: u8, // a `,` or `.` seen inside a number: part of it only if a digit follows
    last: (i64, u32),
    km: (i64, u32), // the last number that was followed by ` km`
    next_a: bool,
    a: Option<(i64, u32)>,
    l: Option<(i64, u32)>,
    w: Option<(i64, u32)>,
    pop: i64,
    hh: i64,
    fam: i64,
    // exp 184 (`ext`, only the fast engine sets it; ultra's stored behaviour is unchanged): general rules only (the
    // last share of a list of percentages), none of the census wording
    pub(crate) ext: bool,
    psum: i64, // percentages in the current sentence, in 1/100 %
    pn: u32,
    pdec: u32,
}

/// round(n / d), halves up; n, d >= 0.
fn rdiv(n: i128, d: i128) -> Option<i64> {
    (d > 0 && n >= 0).then(|| ((2 * n + d) / (2 * d)) as i64)
}

/// `v` (scaled by 10^dec) as text with thousands commas: 15976, 1 -> `1,597.6`.
fn fmt(v: i64, dec: u32, o: &mut [u8; 24]) -> usize {
    let p = 10i64.pow(dec);
    let (ip, fp) = (v / p, v % p);
    let s = ip.to_string();
    let mut n = 0;
    for (i, c) in s.bytes().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            o[n] = b',';
            n += 1;
        }
        o[n] = c;
        n += 1;
    }
    if dec > 0 {
        o[n] = b'.';
        n += 1;
        let f = format!("{:0w$}", fp, w = dec as usize);
        for c in f.bytes() {
            o[n] = c;
            n += 1;
        }
    }
    n
}

impl Census {
    pub(crate) fn feed(&mut self, buf: &[u8], o: &mut [u8; 24]) -> Option<(usize, usize)> {
        let pos = buf.len();
        if pos < 2 {
            return None;
        }
        let b = buf[pos - 1];
        // the number being read
        if b.is_ascii_digit() {
            if self.pend != 0 {
                if self.pend == b'.' {
                    self.dot = true;
                }
                self.pend = 0;
            } else if !self.in_num {
                // a digit glued to a word (`sup2`) is not a number
                if buf[pos - 2].is_ascii_alphabetic() {
                    return None;
                }
                self.in_num = true;
                self.v = 0;
                self.dec = 0;
                self.dot = false;
                self.digs = 0;
            }
            if self.in_num {
                self.digs += 1;
                if self.digs > 15 {
                    self.in_num = false;
                    return None;
                }
                self.v = self.v * 10 + (b - b'0') as i64;
                if self.dot {
                    self.dec += 1;
                }
            }
            return None;
        }
        if self.in_num {
            if self.pend == 0 && (b == b',' || (b == b'.' && !self.dot)) {
                self.pend = b;
                return None;
            }
            self.in_num = false;
            self.pend = 0;
            self.last = (self.v, self.dec);
        }
        let ends = |t: &[u8]| buf.ends_with(t);
        let out = |k: usize, v: Option<i64>, dec: u32, o: &mut [u8; 24]| v.filter(|v| *v < 1_000_000_000_000).map(|v| (k, fmt(v, dec, o)));
        let p10 = |d: u32| 10i128.pow(d);
        if self.ext {
            // exp 184, the fast engine (general text, no wording of particular articles): a list of percentages
            // that splits a whole adds up to 100 %, so at ", and " the last share is what is left, at the finest
            // precision seen; a new sentence starts a new list
            match b {
                b'%' => {
                    let (v, d) = self.last;
                    if d <= 2 {
                        self.psum += v * 10i64.pow(2 - d);
                        self.pn += 1;
                        self.pdec = self.pdec.max(d);
                    }
                }
                b' ' if pos >= 2 && buf[pos - 2] == b'.' => (self.psum, self.pn, self.pdec) = (0, 0, 0),
                b' ' if self.pn >= 2 && self.psum < 10000 && (ends(b", and ") || ends(b"]], and ")) => {
                    let d = self.pdec;
                    let sc = 10i64.pow(2 - d);
                    let v = (10000 - self.psum + sc / 2) / sc;
                    (self.psum, self.pn, self.pdec) = (0, 0, 0);
                    return out(12, Some(v), d, o);
                }
                _ => {}
            }
            return None;
        }
        match b {
            b' ' => {
                if ends(b"total area of ") {
                    self.next_a = true;
                    (self.a, self.l, self.w) = (None, None, None);
                    (self.pop, self.hh, self.fam) = (0, 0, 0);
                } else if ends(b" people, ") {
                    self.pop = self.last.0;
                } else if ends(b" households, and ") {
                    self.hh = self.last.0;
                } else if ends(b" of it is land and ") {
                    if let (Some(a), Some(l)) = (self.a, self.l) {
                        if a.1 == l.1 && a.0 >= l.0 {
                            return out(5, Some(a.0 - l.0), a.1, o);
                        }
                    }
                } else if ends(b"The total area is ") {
                    if let (Some(a), Some(w)) = (self.a, self.w) {
                        return out(6, rdiv(w.0 as i128 * 10000 * p10(a.1), a.0 as i128 * p10(w.1)), 2, o);
                    }
                } else if ends(b"density]] is ") || ends(b"population density is ") {
                    if let Some(l) = self.l.filter(|_| self.pop > 0) {
                        return out(7, rdiv(self.pop as i128 * 10 * p10(l.1), l.0 as i128), 1, o);
                    }
                } else if ends(b" housing units at an average density of ") {
                    if let Some(l) = self.l.filter(|_| self.last.1 == 0) {
                        return out(8, rdiv(self.last.0 as i128 * 10 * p10(l.1), l.0 as i128), 1, o);
                    }
                } else if ends(b".\n\nThere are ") {
                    if self.hh > 0 {
                        return out(9, Some(self.hh), 0, o);
                    }
                } else if ends(b"no husband present, and ") {
                    if self.hh > 0 && self.fam > 0 && self.fam <= self.hh {
                        return out(10, rdiv((self.hh - self.fam) as i128 * 1000, self.hh as i128), 1, o);
                    }
                }
            }
            b'm' => {
                if ends(b" km") || ends(b"|km") || ends(b"/km") {
                    self.km = self.last;
                }
            }
            b'g' => {
                if ends(b" families residing") {
                    self.fam = self.last.0;
                }
            }
            b'd' => {
                if ends(b" of it is land") {
                    self.l = Some(self.km);
                }
            }
            b'r' => {
                if ends(b" of it is water") {
                    self.w = Some(self.km);
                }
            }
            b'(' => {
                if ends(b"sup2; (") || ends(b"sup2;]] (") {
                    let t = &buf[pos.saturating_sub(40)..pos];
                    let km = self.km;
                    if memchr::memmem::find(t, b"/km&").is_some() {
                        return out(4, rdiv(km.0 as i128 * 2_589_988, 1_000_000), km.1, o);
                    }
                    if memchr::memmem::find(t, b" km&").is_some() || memchr::memmem::find(t, b"|km&").is_some() {
                        if self.next_a {
                            self.next_a = false;
                            self.a = Some(km);
                        }
                        return out(3, rdiv(km.0 as i128 * 386_102, 1_000_000), km.1, o);
                    }
                }
            }
            _ => {}
        }
        None
    }
}
