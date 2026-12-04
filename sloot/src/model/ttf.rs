//! TrueType / OpenType (sfnt) structure tracker for modelling contexts. Fed one byte at a time, it follows the table
//! directory and parses `glyf` glyph records (contours, instructions, flags, coordinates) so the model knows which field
//! the next byte belongs to and what the related values were. A wrong parse only costs compression, never correctness.

const F_DIR: u32 = 0;
const F_NCONT: u32 = 1;
const F_BBOX: u32 = 2;
const F_ENDPT: u32 = 3;
const F_ILEN: u32 = 4;
const F_INSTR: u32 = 5;
const F_FLAG: u32 = 6;
const F_REP: u32 = 7;
const F_X: u32 = 8;
const F_Y: u32 = 9;
const F_COMP: u32 = 10;
const F_PAD: u32 = 11;
const F_TABLE: u32 = 12;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum G {
    #[default]
    Idle,
    Hdr,
    EndPts,
    ILen,
    Instr,
    Flags,
    Rep,
    X,
    Y,
    Comp,
}

#[derive(Default, Clone)]
pub struct Ttf {
    buf: Vec<u8>,
    dir_off: usize,
    ntab: usize,
    tables: Vec<(u32, usize, usize)>, // tag, offset, length (sorted by offset once the directory is complete)
    dir_done: bool,
    glyf: (usize, usize),
    loca: (usize, usize),
    head: usize,
    // derived tables: hdmx widths from hmtx advances, glyph xMin from hmtx left side bearings
    hmtx: (usize, usize),
    hhea: usize,
    hdmx: (usize, usize),
    // glyph parser
    g: G,
    gstart: usize,
    gi: usize,
    i: usize,    // byte index inside the current field group
    left: usize, // bytes / items left in the current state
    ncont: i32,
    npts: usize,
    flags: Vec<u8>,
    nflags: usize,
    rep_flag: u8,
    pt: usize,  // point index for coordinates
    bi: usize,  // byte index inside a coordinate
    val: i32,   // current multi-byte value being assembled
    xs: Vec<i32>,
    ys: Vec<i32>,
    endpts: Vec<usize>,
    last_endpt: i32,
    comp_flags: u16,
    comp_more: bool,
    comp_instr: bool,
    comp_len: usize,
    prev_instr: u32,
    // TrueType bytecode parser (glyph instructions): what the next byte is
    is_state: u8,  // 0 opcode, 1 NPUSH count, 2 pushed byte, 3 pushed word high byte, 4 pushed word low byte
    is_left: u32,  // items left in the current push
    is_n: u32,     // items in the current push
    is_op: u32,    // current push opcode
    is_ops: u32,   // last three non-push opcodes
    is_vals: [u32; 2], // last two pushed values
    is_cur: u32,
    // exposed
    pub field: u32,
    pub sub: u32,
    pub tag: u32,
    pub pred: u32, // predicted next byte | 0x100 when a derived table predicts it, else 0
}

fn rd16(b: &[u8], p: usize) -> usize {
    (b[p] as usize) << 8 | b[p + 1] as usize
}
fn rd32(b: &[u8], p: usize) -> usize {
    rd16(b, p) << 16 | rd16(b, p + 2)
}

fn sfnt_at(d: &[u8], off: usize) -> bool {
    let Some(s) = d.get(off..) else { return false };
    if s.len() < 12 + 16 || !(s.starts_with(&[0, 1, 0, 0]) || s.starts_with(b"true") || s.starts_with(b"OTTO")) {
        return false;
    }
    let n = rd16(s, 4);
    (1..=64).contains(&n) && s.len() >= 12 + 16 * n && (0..n).all(|i| rd32(s, 12 + 16 * i + 8) <= d.len() + 4)
}

/// Is this the start of an sfnt font (or TrueType collection) we can track?
pub fn is_sfnt(d: &[u8]) -> bool {
    if d.len() >= 16 && d.starts_with(b"ttcf") {
        let ver = rd32(d, 4);
        let nf = rd32(d, 8);
        return (ver == 0x0001_0000 || ver == 0x0002_0000)
            && (1..=64).contains(&nf)
            && d.len() >= 12 + 4 * nf + 12 + 16
            && sfnt_at(d, rd32(d, 12));
    }
    sfnt_at(d, 0)
}

fn bucket(v: i32) -> u32 {
    let a = v.unsigned_abs();
    let m = if a < 8 { a } else { 8 + (32 - a.leading_zeros()).min(15) };
    m << 1 | (v < 0) as u32
}

impl Ttf {
    /// Length of the font being tracked (end of its last table, 4-byte aligned) once the table directory is read.
    pub fn end(&self) -> Option<usize> {
        if !self.dir_done {
            return None;
        }
        self.tables.iter().map(|&(_, o, l)| (o + l + 3) & !3).max()
    }

    fn loca_entry(&self, i: usize) -> Option<usize> {
        let (lo, ll) = self.loca;
        if lo == 0 || self.head == 0 || lo + ll > self.glyf.0 || self.head + 54 > self.buf.len() {
            return None;
        }
        let long = rd16(&self.buf, self.head + 50) == 1;
        if long {
            if (i + 1) * 4 > ll {
                return None;
            }
            Some(rd32(&self.buf, lo + 4 * i))
        } else {
            if (i + 1) * 2 > ll {
                return None;
            }
            Some(rd16(&self.buf, lo + 2 * i) * 2)
        }
    }

    /// Absolute offset of the next non-empty glyph after glyph `gi`, or None at the end of glyf.
    fn next_glyph(&mut self, end: usize) -> Option<usize> {
        let (go, gl) = self.glyf;
        if let (Some(_), Some(_)) = (self.loca_entry(self.gi), self.loca_entry(self.gi + 1)) {
            let mut j = self.gi + 1;
            while let (Some(a), Some(b)) = (self.loca_entry(j), self.loca_entry(j + 1)) {
                if b > a {
                    self.gi = j;
                    return if a < gl { Some(go + a) } else { None };
                }
                j += 1;
            }
            return None;
        }
        self.gi += 1;
        let n = (end + 1) & !1;
        if n + 10 <= go + gl { Some(n) } else { None }
    }

    fn begin_glyph(&mut self) {
        self.g = G::Hdr;
        self.i = 0;
        self.ncont = 0;
        self.npts = 0;
        self.flags.clear();
        self.xs.clear();
        self.ys.clear();
        self.endpts.clear();
        self.last_endpt = -1;
        self.prev_instr = 0;
        self.is_state = 0;
        self.is_left = 0;
    }

    /// Advance the bytecode parser past byte b.
    fn instr_byte(&mut self, b: u8) {
        let b = b as u32;
        match self.is_state {
            0 => match b {
                0x40 | 0x41 => {
                    self.is_op = b;
                    self.is_state = 1;
                }
                0xB0..=0xBF => {
                    self.is_op = b;
                    self.is_n = (b & 7) + 1;
                    self.is_left = self.is_n;
                    self.is_state = if b >= 0xB8 { 3 } else { 2 };
                }
                _ => self.is_ops = self.is_ops << 8 | b,
            },
            1 => {
                self.is_n = b;
                self.is_left = b;
                self.is_state = if b == 0 { 0 } else if self.is_op == 0x41 { 3 } else { 2 };
            }
            2 => {
                self.is_vals = [b, self.is_vals[0]];
                self.is_left -= 1;
                if self.is_left == 0 {
                    self.is_state = 0;
                }
            }
            3 => {
                self.is_cur = b << 8;
                self.is_state = 4;
            }
            _ => {
                self.is_vals = [self.is_cur | b, self.is_vals[0]];
                self.is_left -= 1;
                self.is_state = if self.is_left == 0 { 0 } else { 3 };
            }
        }
    }

    fn end_glyph(&mut self) {
        let end = self.buf.len();
        self.g = G::Idle;
        if let Some(s) = self.next_glyph(end) {
            self.gstart = s;
        } else {
            self.gstart = usize::MAX;
        }
    }

    fn coord_size(&self, p: usize, y: bool) -> usize {
        let f = self.flags[p];
        let (short, same) = if y { (4, 32) } else { (2, 16) };
        if f & short != 0 {
            1
        } else if f & same != 0 {
            0
        } else {
            2
        }
    }

    /// Advance to the first point with a non-empty coordinate on the current axis, switching X -> Y -> end.
    fn seek_coord(&mut self) {
        loop {
            let y = self.g == G::Y;
            while self.pt < self.npts && self.coord_size(self.pt, y) == 0 {
                let prev = if y { &mut self.ys } else { &mut self.xs };
                prev.push(0);
                self.pt += 1;
            }
            if self.pt < self.npts {
                self.bi = 0;
                self.val = 0;
                return;
            }
            if y {
                self.end_glyph();
                return;
            }
            self.g = G::Y;
            self.pt = 0;
        }
    }

    fn after_instr(&mut self) {
        if self.ncont < 0 {
            self.end_glyph();
        } else if self.npts == 0 {
            self.end_glyph();
        } else {
            self.g = G::Flags;
            self.nflags = 0;
        }
    }

    fn comp_header_len(f: u16) -> usize {
        4 + if f & 1 != 0 { 4 } else { 2 } + if f & 8 != 0 { 2 } else if f & 0x40 != 0 { 4 } else if f & 0x80 != 0 { 8 } else { 0 }
    }

    pub fn update(&mut self, b: u8) {
        self.buf.push(b);
        let pos = self.buf.len(); // position of the next byte
        if !self.dir_done {
            if self.dir_off == 0 && pos == 16 && self.buf.starts_with(b"ttcf") {
                let off = rd32(&self.buf, 12);
                if off >= 16 && off <= (1 << 20) {
                    self.dir_off = off;
                }
            }
            let d0 = self.dir_off;
            if pos == d0 + 6 {
                self.ntab = rd16(&self.buf, d0 + 4).min(64);
            }
            if self.ntab > 0 && pos == d0 + 12 + 16 * self.ntab {
                for i in 0..self.ntab {
                    let e = d0 + 12 + 16 * i;
                    let t = (rd32(&self.buf, e) as u32, rd32(&self.buf, e + 8), rd32(&self.buf, e + 12));
                    match &t.0.to_be_bytes() {
                        b"glyf" => self.glyf = (t.1, t.2),
                        b"loca" => self.loca = (t.1, t.2),
                        b"head" => self.head = t.1,
                        b"hmtx" => self.hmtx = (t.1, t.2),
                        b"hhea" => self.hhea = t.1,
                        b"hdmx" => self.hdmx = (t.1, t.2),
                        _ => {}
                    }
                    self.tables.push(t);
                }
                self.tables.sort_by_key(|t| t.1);
                self.dir_done = true;
                self.gstart = if self.glyf.1 >= 10 { self.glyf.0 } else { usize::MAX };
                self.gi = 0;
                if let (Some(a), Some(c)) = (self.loca_entry(0), self.loca_entry(1)) {
                    if c == a {
                        self.gi = 0;
                        self.gstart = self.next_glyph(self.glyf.0).unwrap_or(usize::MAX);
                    }
                }
            }
            self.expose(pos);
            return;
        }
        if pos - 1 >= self.glyf.0 && pos - 1 < self.glyf.0 + self.glyf.1 {
            self.glyph_byte(b);
        }
        // a glyph starting exactly at the next position
        if self.g == G::Idle && pos == self.gstart {
            self.begin_glyph();
        }
        self.expose(pos);
    }

    fn glyph_byte(&mut self, b: u8) {
        match self.g {
            G::Idle => {}
            G::Hdr => {
                self.i += 1;
                if self.i == 2 {
                    self.ncont = rd16(&self.buf, self.buf.len() - 2) as i16 as i32;
                }
                if self.i == 10 {
                    if self.ncont > 0 {
                        self.g = G::EndPts;
                        self.left = self.ncont.min(4096) as usize;
                        self.i = 0;
                    } else if self.ncont < 0 {
                        self.g = G::Comp;
                        self.i = 0;
                        self.comp_instr = false;
                        self.comp_len = 4;
                    } else {
                        self.end_glyph();
                    }
                }
            }
            G::EndPts => {
                self.i += 1;
                if self.i == 2 {
                    self.i = 0;
                    let e = rd16(&self.buf, self.buf.len() - 2) as i32;
                    self.endpts.push(e as usize);
                    self.last_endpt = e;
                    self.left -= 1;
                    if self.left == 0 {
                        self.npts = (e + 1).clamp(0, 65536) as usize;
                        self.g = G::ILen;
                    }
                }
            }
            G::ILen => {
                self.i += 1;
                if self.i == 2 {
                    self.i = 0;
                    self.left = rd16(&self.buf, self.buf.len() - 2);
                    if self.left == 0 {
                        self.after_instr();
                    } else {
                        self.g = G::Instr;
                    }
                }
            }
            G::Instr => {
                self.prev_instr = self.prev_instr << 8 | b as u32;
                self.instr_byte(b);
                self.left -= 1;
                if self.left == 0 {
                    self.after_instr();
                }
            }
            G::Flags => {
                self.flags.push(b);
                if b & 8 != 0 {
                    self.rep_flag = b;
                    self.g = G::Rep;
                } else {
                    self.flags_done_check();
                }
            }
            G::Rep => {
                for _ in 0..b {
                    if self.flags.len() < self.npts {
                        self.flags.push(self.rep_flag);
                    }
                }
                self.g = G::Flags;
                self.flags_done_check();
            }
            G::X | G::Y => {
                let y = self.g == G::Y;
                let sz = self.coord_size(self.pt, y);
                self.val = self.val << 8 | b as i32;
                self.bi += 1;
                if self.bi == sz {
                    let f = self.flags[self.pt];
                    let v = if sz == 1 {
                        if f & if y { 32 } else { 16 } != 0 { self.val } else { -self.val }
                    } else {
                        self.val as i16 as i32
                    };
                    if y { self.ys.push(v) } else { self.xs.push(v) }
                    self.pt += 1;
                    self.seek_coord();
                }
            }
            G::Comp => {
                self.i += 1;
                if self.i == 2 {
                    self.comp_flags = rd16(&self.buf, self.buf.len() - 2) as u16;
                    self.comp_len = Self::comp_header_len(self.comp_flags);
                    self.comp_more = self.comp_flags & 0x20 != 0;
                    self.comp_instr |= self.comp_flags & 0x100 != 0;
                }
                if self.i >= self.comp_len {
                    self.i = 0;
                    if !self.comp_more {
                        if self.comp_instr {
                            self.g = G::ILen;
                        } else {
                            self.end_glyph();
                        }
                    }
                }
            }
        }
    }

    fn flags_done_check(&mut self) {
        if self.flags.len() >= self.npts {
            self.flags.truncate(self.npts);
            self.g = G::X;
            self.pt = 0;
            self.seek_coord();
        }
    }

    /// hmtx entry for glyph g: (advance width, left side bearing), if hmtx and hhea are already in the buffer.
    fn hmetric(&self, g: usize) -> Option<(i32, i32)> {
        let (ho, hl) = self.hmtx;
        if ho == 0 || self.hhea == 0 || self.hhea + 36 > self.buf.len() || ho + hl > self.buf.len() {
            return None;
        }
        let nhm = rd16(&self.buf, self.hhea + 34).max(1);
        if g < nhm {
            (ho + 4 * g + 4 <= ho + hl).then(|| (rd16(&self.buf, ho + 4 * g) as i32, rd16(&self.buf, ho + 4 * g + 2) as i16 as i32))
        } else {
            let adv = rd16(&self.buf, ho + 4 * (nhm - 1)) as i32;
            let p = ho + 4 * nhm + 2 * (g - nhm);
            (p + 2 <= ho + hl).then(|| (adv, rd16(&self.buf, p) as i16 as i32))
        }
    }

    /// Derived-table prediction of the byte at pos (0 = none).
    fn predict(&self, pos: usize) -> u32 {
        if self.head == 0 || self.head + 20 > self.buf.len() {
            return 0;
        }
        let upem = rd16(&self.buf, self.head + 18).max(16) as i32;
        let (xo, xl) = self.hdmx;
        if xo > 0 && pos >= xo + 8 && pos < xo + xl && xo + 8 <= self.buf.len() {
            let size = rd32(&self.buf, xo + 4);
            if size >= 3 && size < 1 << 20 {
                let r = (pos - xo - 8) / size;
                let j = (pos - xo - 8) % size;
                let rs = xo + 8 + r * size;
                if j >= 2 && rs < self.buf.len() {
                    let ppem = self.buf[rs] as i32;
                    if let Some((adv, _)) = self.hmetric(j - 2) {
                        let w = (adv * ppem + upem / 2) / upem;
                        return 0x100 | w.clamp(0, 255) as u32;
                    }
                }
            }
            return 0;
        }
        // glyph header: xMin (bytes 2-3) = the glyph's left side bearing
        if self.g == G::Hdr && (self.i == 2 || self.i == 3) {
            if let Some((_, lsb)) = self.hmetric(self.gi) {
                let v = lsb as u16;
                return 0x100 | if self.i == 2 { (v >> 8) as u32 } else { (v & 0xff) as u32 };
            }
        }
        0
    }

    fn expose(&mut self, pos: usize) {
        self.pred = if self.dir_done { self.predict(pos) } else { 0 };
        if !self.dir_done {
            self.field = F_DIR;
            self.sub = if pos >= 12 { ((pos - 12) & 15) as u32 } else { 16 + pos as u32 };
            self.tag = 0;
            return;
        }
        let in_glyf = pos >= self.glyf.0 && pos < self.glyf.0 + self.glyf.1;
        if in_glyf {
            self.tag = 0x676c7966;
            let (f, s) = match self.g {
                G::Idle => (F_PAD, 0),
                G::Hdr => (if self.i < 2 { F_NCONT } else { F_BBOX }, self.i as u32),
                G::EndPts => (F_ENDPT, self.i as u32 | (self.endpts.len().min(7) as u32) << 1),
                G::ILen => (F_ILEN, self.i as u32),
                G::Instr => (F_INSTR, self.is_state as u32 | (self.is_n - self.is_left).min(7) << 3),
                G::Flags => (F_FLAG, 0),
                G::Rep => (F_REP, 0),
                G::X | G::Y => {
                    let y = self.g == G::Y;
                    let f = self.flags.get(self.pt).copied().unwrap_or(0);
                    let fb = if y { (f >> 2 & 1) | (f >> 4 & 2) } else { (f >> 1 & 1) | (f >> 3 & 2) };
                    (if y { F_Y } else { F_X }, fb as u32 | (self.bi as u32) << 2 | (f as u32 & 1) << 3)
                }
                G::Comp => (F_COMP, self.i.min(15) as u32),
            };
            self.field = f;
            self.sub = s;
            return;
        }
        // other tables: tag + offset inside the table
        let t = self.tables.iter().rev().find(|t| t.1 <= pos && pos < t.1 + t.2);
        match t {
            Some(&(tag, off, _)) => {
                self.field = F_TABLE;
                self.tag = tag;
                self.sub = (pos - off).min(0xffff) as u32;
            }
            None => {
                self.field = F_PAD;
                self.tag = 1;
                self.sub = (pos & 3) as u32;
            }
        }
    }

    /// Context pair for slot k (0..6).
    pub fn ctx(&self, k: usize, c4: u32) -> (u32, u32) {
        let fs = self.field | self.sub << 4;
        let c1 = c4 & 0xff;
        if self.field == F_TABLE {
            let off = self.sub;
            if self.pred != 0 {
                // derived table: the predicted byte, alone and with the byte one record back / the last byte
                match k {
                    3 => return (self.tag ^ 0x700, self.pred),
                    5 => return (self.tag ^ 0x800, self.pred | c1 << 9),
                    _ => {}
                }
            }
            return match k {
                0 => (self.tag, off & 3 | c1 << 8),
                1 => (self.tag ^ 0x100, off % 6 | (c4 & 0xffff) << 8),
                2 => (self.tag ^ 0x200, off & 1 | (c4 & 0xff00ff) << 4),
                3 => (self.tag ^ 0x300, off.min(64) | c1 << 8),
                4 => (self.tag ^ 0x400, off & 7 | (c4 & 0xffffff) << 3),
                _ => (self.tag ^ 0x500, off % 6 | (c4 & 0xff00ff00) >> 4),
            };
        }
        let cur = |v: &Vec<i32>, back: usize| -> i32 { if back > 0 && v.len() >= back { v[v.len() - back] } else { 0 } };
        let (pa, pb, pc) = match self.g {
            G::X => (bucket(cur(&self.xs, 1)), bucket(cur(&self.xs, 2)), bucket(cur(&self.xs, 3))),
            G::Y => {
                let xp = self.xs.get(self.pt).copied().unwrap_or(0);
                (bucket(cur(&self.ys, 1)), bucket(cur(&self.ys, 2)), bucket(xp))
            }
            G::Flags | G::Rep => {
                let n = self.flags.len();
                let f1 = if n >= 1 { self.flags[n - 1] } else { 0 } as u32;
                let f2 = if n >= 2 { self.flags[n - 2] } else { 0 } as u32;
                let start = self.endpts.iter().any(|&e| e + 1 == n) as u32;
                (f1, f2, start | ((self.npts - n.min(self.npts)).min(15) as u32) << 1)
            }
            G::Instr => (self.prev_instr & 0xff, self.prev_instr >> 8 & 0xff, self.prev_instr >> 16 & 0xff),
            G::EndPts => {
                let n = self.endpts.len();
                let d = if n >= 2 { self.endpts[n - 1] as i32 - self.endpts[n - 2] as i32 } else { self.last_endpt + 1 };
                (bucket(d), self.ncont.clamp(0, 31) as u32, 0)
            }
            _ => (0, 0, self.ncont.clamp(-1, 31) as u32 & 63),
        };
        // point position inside its contour (first point / last point)
        let pp = if matches!(self.g, G::X | G::Y) {
            let st = self.endpts.iter().any(|&e| e + 1 == self.pt) || self.pt == 0;
            let en = self.endpts.contains(&self.pt);
            st as u32 | (en as u32) << 1
        } else {
            0
        };
        if self.g == G::Instr {
            // bytecode: opcodes from the opcode history; pushed data from the push opcode, position, previous values,
            // and the glyph's point count (pushed point numbers are below it)
            let st = self.is_state as u32;
            let idx = (self.is_n - self.is_left).min(15);
            let (v1, v2) = (self.is_vals[0], self.is_vals[1]);
            let np = self.npts.min(255) as u32;
            return if st == 0 {
                match k {
                    0 => (0xA100, self.is_ops & 0xff),
                    1 => (0xA200, self.is_ops & 0xffff),
                    2 => (0xA300, self.is_ops & 0xff_ffff),
                    3 => (0xA400, (self.is_ops & 0xff) | (self.is_op << 8) | (v1 & 0xff) << 16),
                    4 => (0xA500, (c4 & 0xffff) | (self.ncont.clamp(0, 31) as u32) << 16),
                    _ => (0xA600, (self.is_ops & 0xffff) | np << 16),
                }
            } else {
                let w = (st >= 3) as u32 | (st == 4) as u32 * 2;
                match k {
                    0 => (0xB100 | st, self.is_op | idx << 8 | self.is_left.min(15) << 12),
                    1 => (0xB200 | st, v1 | w << 16),
                    2 => (0xB300 | st, v1 | v2 << 16),
                    3 => (0xB400 | st, np | (v1.min(255)) << 8 | (self.is_ops & 0xff) << 16),
                    4 => (0xB500 | st, (c4 & 0xffff) | idx << 16),
                    _ => (0xB600 | st, self.is_op | (v1 as i32 - v2 as i32).clamp(-64, 63) as u32 & 127 << 8 | np << 15),
                }
            };
        }
        if self.pred != 0 && (k == 1 || k == 3) {
            return (fs | 0x9000 | (k as u32) << 16, self.pred | (c1 << 9) * (self.i == 3) as u32);
        }
        match k {
            0 => (fs | 0x1000, c1 << 8 | pp),
            1 => (fs | 0x2000, pa | pb << 6 | pp << 12),
            2 => (fs | 0x3000, pa | c1 << 8),
            3 => (fs | 0x4000, pa | pc << 6 | pp << 12),
            4 => (fs | 0x5000, (c4 & 0xffff) | pa << 16),
            _ => (fs | 0x6000, pa | pb << 6 | pc << 12 | (c1 & 0xf0) << 14),
        }
    }
}
