//! Text extension (contexts 80-99): line structure (the line above, its match
//! with the current line, line hashes, first character), word recurrence distance, word morphology, nibble history,
//! and the bytes that followed the current token prefix last time. Ideas from paq8px's word/line model, own code.

use crate::cm::hash3;

#[derive(Clone)]
pub(crate) struct TextX {
    pub nl: [usize; 4],  // start of the current line and the three before it
    pub lh0: u32,        // hash of the current line so far
    pub lh1: u32,        // hash of the previous line
    pub lmatch: i32,     // bytes of the current line equal to the line above at the same column (-1 = broken)
    pub first: u32,      // character group of the first byte of the line
    pub text0: u64,      // last 5 alphanumeric bytes, lower case
    pub w: u32,          // current alphanumeric word (case-folded hash), 0 = none
    pub wlen: u32,
    pub wpos: Vec<u32>,  // last end position of each word (hashed), with a 16-bit check
    pub wchk: Vec<u16>,
    pub dist: u32,       // log distance since the current word last occurred (0 = new)
    pub f4: u32,         // high nibbles of the last 8 bytes (space -> 0)
    pub mask2: u32,      // character types of the current word / gap, one byte each
    pub itok: Vec<u16>,  // [hash(token prefix)] -> last two bytes that followed it
    pub cur: u32,        // current token prefix (word or gap)
    pub cur_i: usize,    // cached index into `itok` for `cur`
    pub htok: u32,       // itok[cur]
}

const WB: u32 = 16;
const TB: u32 = 20;

pub(crate) fn group(b: u8) -> u32 {
    match b {
        b'a'..=b'z' => 1,
        b'A'..=b'Z' => 2,
        b'0'..=b'9' => 3,
        b' ' => 4,
        b'\n' => 5,
        0x80..=0xff => 6,
        b'(' | b'[' | b'{' | b'<' => 7,
        b')' | b']' | b'}' | b'>' => 8,
        b'.' | b',' | b';' | b':' => 9,
        b'"' | b'\'' | b'`' => 10,
        b'\t' | b'\r' => 11,
        _ => 12 + (b as u32 & 3),
    }
}

impl TextX {
    pub fn new() -> Self {
        TextX {
            nl: [0; 4],
            lh0: 0,
            lh1: 0,
            lmatch: -1,
            first: 0,
            text0: 0,
            w: 0,
            wlen: 0,
            wpos: vec![0; 1 << WB],
            wchk: vec![0; 1 << WB],
            dist: 0,
            f4: 0,
            mask2: 0,
            itok: vec![0; 1 << TB],
            cur: 0,
            cur_i: (hash3(0, 0x7e, 0) >> (32 - TB)) as usize,
            htok: 0,
        }
    }

    /// After byte b was appended to buf (tok0 / gap0 / in_tok: the predictor's token state after b).
    pub fn update(&mut self, b: u8, buf: &[u8], tok0: u32, gap0: u32, in_tok: bool) {
        let pos = buf.len();
        // indirect: the byte that followed the previous token prefix
        let i = self.cur_i;
        self.itok[i] = self.itok[i] << 8 | b as u16;
        self.cur = if in_tok { tok0 } else { gap0 ^ 0x5555 };
        let ni = (hash3(self.cur, 0x7e, 0) >> (32 - TB)) as usize;
        self.cur_i = ni;
        self.htok = self.itok[ni] as u32;
        // lines
        if b == b'\n' {
            self.nl = [pos, self.nl[0], self.nl[1], self.nl[2]];
            self.lh1 = self.lh0;
            self.lh0 = 0;
            self.first = 0;
            self.lmatch = if self.nl[1] > 0 { 0 } else { -1 };
        } else {
            self.lh0 = hash3(self.lh0, b as u32, 0x11);
            let col = pos - self.nl[0];
            if col == 1 {
                self.first = group(b);
            }
            // the byte above b (same column of the previous line)
            let above = if self.nl[0] > 0 && self.nl[1] + col - 1 < self.nl[0] - 1 { Some(buf[self.nl[1] + col - 1]) } else { None };
            self.lmatch = if self.lmatch >= 0 && above == Some(b) { (self.lmatch + 1).min(15) } else { -1 };
        }
        // words
        let lc = b.to_ascii_lowercase();
        if lc.is_ascii_alphanumeric() || b >= 0x80 {
            if self.wlen == 0 {
                self.mask2 = 0;
            }
            self.w = (self.w ^ lc as u32).wrapping_mul(0x2F0F_3A6D).rotate_left(9) | 1;
            self.wlen += 1;
            self.text0 = (self.text0 << 8 | lc as u64) & 0xff_ffff_ffff;
            let t = match lc {
                b'e' => b'e',
                b'a' | b'i' | b'o' | b'u' => b'a',
                b'y' => b'y',
                b'b'..=b'z' => b'b',
                b'0' => b'0',
                b'1'..=b'9' => b'1',
                _ => 0x80,
            };
            self.mask2 = self.mask2 << 8 | t as u32;
        } else {
            if self.wlen > 0 {
                let h = hash3(self.w, 0x3d, 0);
                let j = (h >> (32 - WB)) as usize;
                self.wpos[j] = pos as u32;
                self.wchk[j] = h as u16;
                self.w = 0;
                self.wlen = 0;
                self.mask2 = 0;
            }
            self.mask2 = self.mask2 << 8 | b as u32;
        }
        self.dist = if self.wlen > 0 {
            let h = hash3(self.w, 0x3d, 0);
            let j = (h >> (32 - WB)) as usize;
            if self.wchk[j] == h as u16 && self.wpos[j] > 0 { (pos as u32 - self.wpos[j] + 120).ilog2().min(20) } else { 0 }
        } else {
            0
        };
        self.f4 = self.f4 << 4 | if b == b' ' { 0 } else { b as u32 >> 4 };
    }
}

impl crate::cm::snap::Snap for TextX {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, nl, lh0, lh1, lmatch, first, text0, w, wlen, wpos, wchk, dist, f4, mask2, itok, cur, cur_i, htok);
    }
}
