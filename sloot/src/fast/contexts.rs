//! What the fast engine predicts from: context hashes for every kind of data, and the small trackers they use.

use super::*;

/// Audio residual tracker (kind 0xA0, exp 180): the LMS residuals of precomp WAV / FLAC (zigzag, most significant
/// byte first, `bps` bytes per sample, channels interleaved). Contexts as the main model's `audio_contexts`: byte
/// position x running residual magnitude x already-coded high bytes x the channel's last residuals.
#[derive(Clone)]
pub(super) struct Aud {
    pub(super) ch: usize,
    pub(super) bps: usize,
    j: usize,
    c: usize,
    pub(super) avg: [u32; 16],
    pub(super) hist: [[u32; 4]; 16],
}

/// Contexts of the audio kind.
pub(super) const AUDN: usize = 12;

impl Aud {
    pub(super) fn new(st: usize) -> Aud {
        Aud { ch: (st >> 8).clamp(1, 16), bps: (st & 0xFF).clamp(1, 4), j: 0, c: 0, avg: [256; 16], hist: [[0; 4]; 16] }
    }
    /// Contexts for the next byte; returns the mixer selector (< 16).
    pub(super) fn contexts(&self, buf: &[u8], cx: &mut [u64]) -> usize {
        let bps = self.bps;
        let i = buf.len();
        let j = self.j;
        let c = self.c;
        let mut hi = 0u32;
        for k in 0..j {
            hi = hi << 8 | buf[i - j + k] as u32;
        }
        let nb = |v: u32| 32 - v.leading_zeros();
        let a = self.avg[c];
        let k = if a == 0 { 0 } else { let l = a.ilog2(); l * 4 + ((a << 2 >> l) & 3) };
        let h = &self.hist[c];
        let (u1, u2, u3) = (h[0], h[1], h[2]);
        let (l1, l2, l3) = (nb(u1), nb(u2), nb(u3));
        let pb = (u1 >> (8 * (bps - 1 - j) as u32)) & 0xff;
        let jj = (j as u64) | (c.min(3) as u64) << 2;
        let hk = (hi.min(0xfffff) as u64) << 4 | jj;
        let (k, l1, l2, l3, u1, u2) = (k as u64, l1 as u64, l2 as u64, l3 as u64, u1 as u64, u2 as u64);
        let v = [
            (jj, k),
            (hk, k),
            (hk, l1),
            (hk, l2 | l1 << 6),
            (jj, k | l1 << 8),
            (jj | (pb as u64) << 4, k),
            (hk, k | (u1 & 1) << 8 | (u2 & 1) << 9),
            (jj, l1 | l2 << 5 | l3 << 10),
            (hk, l1 | l2 << 5 | l3 << 10),
            (hk, k | l1 << 8 | l2 << 13),
            (hk, (u1 & 0x3f) | (k >> 2) << 6),
            (hk, nb(h[0].max(h[1]).max(h[2])) as u64),
        ];
        for (n, &(x, y)) in v.iter().enumerate() {
            cx[n] = hash(90 + n as u64, x << 32 | y);
        }
        (j.min(1) << 3) | (l1 as usize >> 2).min(7)
    }
    pub(super) fn push(&mut self, buf: &[u8]) {
        self.j += 1;
        if self.j == self.bps {
            self.j = 0;
            let n = buf.len();
            let c = self.c;
            let mut u = 0u32;
            for k in 0..self.bps {
                u = u << 8 | buf[n - self.bps + k] as u32;
            }
            self.avg[c] = self.avg[c] - (self.avg[c] >> 4) + u.min(1 << 26);
            let h = &mut self.hist[c];
            *h = [u, h[0], h[1], h[2]];
            self.c = if c + 1 == self.ch { 0 } else { c + 1 };
        }
    }
}

/// Wiki link label expected from its target: in
/// `[[target|label]]` the label usually repeats the target, so from the `|` on, the target's next byte is expected
/// (in word-dictionary text the codes are the same on both sides; a case flag byte of the target may be left out).
/// The match model only finds the repeat after several bytes. While on, the expected byte is a context.
#[derive(Clone, Default)]
pub(super) struct LinkRule {
    pub(super) tgt: bool,
    pub(super) ts: usize,
    pub(super) on: bool,
    pub(super) ptr: usize,
    pub(super) end: usize,
    pub(super) len: u32,
}

impl LinkRule {
    pub(super) fn byte(&mut self, buf: &[u8]) {
        let n = buf.len();
        let c = buf[n - 1];
        if self.on {
            if self.ptr < self.end {
                let e = buf[self.ptr];
                if c == e {
                    self.ptr += 1;
                    self.len += 1;
                } else if (e == 1 || e == 2) && self.ptr + 1 < self.end && c == buf[self.ptr + 1] {
                    self.ptr += 2;
                    self.len += 1;
                } else {
                    self.on = false;
                }
            } else {
                self.on = false;
            }
        }
        let prev = if n >= 2 { buf[n - 2] } else { 0 };
        if c == b'[' && prev == b'[' {
            self.tgt = true;
            self.ts = n;
        } else if self.tgt && c == b'|' {
            self.tgt = false;
            if n - 1 > self.ts && n - 1 - self.ts < 256 {
                self.on = true;
                self.ptr = self.ts;
                self.end = n - 1;
                self.len = 0;
            }
        } else if c == b']' || c == b'\n' {
            self.tgt = false;
        }
    }

    #[inline(always)]
    pub(super) fn ctx(&self, buf: &[u8]) -> u64 {
        if !self.on {
            return hash(54, 1 << 62);
        }
        let l = (self.len.min(15) as u64) << 16;
        if self.ptr < self.end {
            let e = buf[self.ptr];
            let alt = if (e == 1 || e == 2) && self.ptr + 1 < self.end { buf[self.ptr + 1] } else { 0 };
            hash(54, e as u64 | (alt as u64) << 8 | l)
        } else {
            hash(54, b']' as u64 | 1 << 20 | l)
        }
    }
}

/// Contexts of a PDF page's text (kind 0x50).
pub(super) const PSN: usize = 3;

/// The text of a PDF page as its strings (exp 319): kerned text is drawn as `[(I s)-5.5(w)2.5(ung m)8.1(y)]TJ`, so
/// the bytes before a letter are often a number. This follows the letters inside `( )` alone: the word so far and the
/// one before it, and, between strings, the last two letters with the number being written. A string longer than 200
/// bytes is taken for binary data that happened to hold a `(` (fonts and images share the stream): outside again.
///
/// `hex` (exp 323, fast rev 14): strings of glyph numbers, `[<2B0816>10<03>1<2506>]TJ` (subset fonts), are followed as
/// the bytes they write: the last glyphs and where the next digit falls in a glyph, and words of glyphs, the most
/// frequent glyph being taken for the space; between strings the last two glyphs stand for the letters.
#[derive(Clone, Default)]
pub(super) struct PdfStr {
    depth: u8,
    esc: bool,
    slen: u32,
    w: u64,
    w1: u64,
    l2: u32,
    l4: u32,
    oh: u64,
    hex: bool,
    wide: bool, // rev 15: 2-byte glyph numbers (`<00440045>`) are followed as glyphs
    zc: u16,    // how often the first byte of a byte pair was 0 lately (of 4096)
    ph: u8,     // the first byte of the glyph being written
    hx: u8,  // hex strings: 0 outside, 1 after a `<`, 2 inside
    nk: u16, // hex digits so far in this string
    hi: u8,  // the first digit of the byte being written
    g: u32,  // the last 4 glyph bytes of hex strings
    gh: u64, // a hash of the last 6
    gw: u64, // the glyph word so far (glyphs since the most frequent one, taken for the space)
    gw1: u64,
    sp: u8,
    gn: u32,
    freq: Option<Box<[u16; 256]>>,
}

impl PdfStr {
    pub(super) fn new(hex: bool, wide: bool) -> PdfStr {
        PdfStr { hex, wide, ..Default::default() }
    }

    pub(super) fn byte(&mut self, c: u8) {
        if self.depth > 0 {
            self.slen += 1;
            if self.slen > 200 {
                self.depth = 0;
                self.esc = false;
                self.brk();
                return;
            }
            if self.esc {
                self.esc = false;
                self.ch(c);
                return;
            }
            match c {
                b'\\' => self.esc = true,
                b'(' => {
                    self.depth = self.depth.saturating_add(1);
                    self.ch(c);
                }
                b')' => {
                    self.depth -= 1;
                    if self.depth == 0 {
                        self.oh = 0;
                    } else {
                        self.ch(c);
                    }
                }
                _ => self.ch(c),
            }
        } else if self.hx == 2 {
            let v = match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'A'..=b'F' => Some(c - b'A' + 10),
                b'a'..=b'f' => Some(c - b'a' + 10),
                _ => None,
            };
            match v {
                Some(v) if self.nk < if self.wide { 4095 } else { 255 } => {
                    if self.nk & 1 == 1 {
                        let mut b = self.hi << 4 | v;
                        let first = self.nk & 2 == 0; // the first byte of a pair
                        let mut whole = true;
                        if self.wide {
                            let two = self.zc > 3584;
                            if first {
                                self.zc = self.zc - (self.zc >> 4) + if b == 0 { 256 } else { 0 };
                            }
                            if two {
                                // glyphs of 2 bytes, mostly 00xx: the pair is one glyph
                                if first {
                                    self.ph = b;
                                    whole = false;
                                } else {
                                    b ^= self.ph.wrapping_mul(0x9D);
                                }
                            }
                        }
                        if whole {
                            self.glyph(b);
                            self.g = self.g << 8 | b as u32;
                            self.l2 = (self.l2 << 8 | b as u32) & 0xFFFF;
                            self.l4 = self.l4 << 8 | b as u32;
                            self.gh = (self.gh ^ b as u64).wrapping_mul(0x2127_599B_F432_5C37).rotate_left(11) & 0xFFFF_FFFF_FFFF;
                        }
                    } else {
                        self.hi = v;
                    }
                    self.nk += 1;
                }
                _ if c == b' ' || c == b'\n' || c == b'\r' => {}
                _ => {
                    self.hx = 0;
                    self.oh = if c == b'>' { 0 } else { (self.oh ^ c as u64).wrapping_mul(0x100_0000_01B3) };
                }
            }
        } else if self.hx == 1 && c.is_ascii_hexdigit() {
            self.hx = 2;
            self.nk = 0;
            self.byte(c);
        } else if c == b'(' {
            self.hx = 0;
            self.depth = 1;
            self.slen = 0;
        } else {
            self.hx = (self.hex && c == b'<' && self.hx == 0) as u8;
            self.oh = (self.oh ^ c as u64).wrapping_mul(0x100_0000_01B3);
        }
    }

    fn glyph(&mut self, b: u8) {
        let f = self.freq.get_or_insert_with(|| Box::new([0; 256]));
        f[b as usize] += 1;
        if f[b as usize] == u16::MAX {
            f.iter_mut().for_each(|x| *x >>= 1);
        }
        self.gn += 1;
        if self.gn % 64 == 0 {
            // the space: the most frequent glyph byte (the first of the highest count)
            let mut best = 0;
            for i in 1..256 {
                if f[i] > f[best] {
                    best = i;
                }
            }
            self.sp = best as u8;
        }
        if b == self.sp {
            if self.gw != 0 {
                self.gw1 = self.gw;
                self.gw = 0;
            }
        } else {
            self.gw = (self.gw ^ b as u64).wrapping_mul(0x2127_599B_F432_5C37).rotate_left(7);
        }
    }

    fn ch(&mut self, c: u8) {
        self.l2 = (self.l2 << 8 | c as u32) & 0xFFFF;
        self.l4 = self.l4 << 8 | c as u32;
        if c.is_ascii_alphabetic() || c >= 0x80 || c == b'\'' {
            self.w = (self.w ^ c as u64).wrapping_mul(0x2127_599B_F432_5C37).rotate_left(7);
        } else {
            self.brk();
        }
    }

    fn brk(&mut self) {
        if self.w != 0 {
            self.w1 = self.w;
            self.w = 0;
        }
    }

    pub(super) fn ctx(&self) -> [u64; PSN] {
        if self.hx == 2 {
            let nib = ((self.nk & 3) as u64) << 4 | if self.nk & 1 == 1 { self.hi as u64 } else { 0 };
            [
                hash(136, ((self.g & 0xFF_FFFF) as u64) << 8 | nib),
                hash(137, self.gw << 8 | nib),
                hash(138, (self.gw1.rotate_left(17) ^ self.gw) << 8 | nib),
            ]
        } else if self.depth > 0 {
            [hash(130, self.w ^ ((self.l2 & 0xFF) as u64) << 56), hash(132, self.w1.rotate_left(17) ^ self.w ^ 1), hash(134, self.l4 as u64)]
        } else {
            [hash(131, (self.l2 as u64) << 40 ^ self.oh), hash(133, self.oh ^ (self.w ^ self.gw).rotate_left(9)), hash(135, (self.l4 as u64) << 32 ^ self.oh)]
        }
    }
}

/// 2D neighbourhood match (image v2, exp 176; the main model's `imt`): at each pixel start, where this pixel's
/// neighbourhood (W, WW, N, NW, NE pixels) was last seen; while it keeps predicting, its next pixel's bytes are the
/// expected ones.
#[derive(Clone)]
pub(super) struct ImMatch {
    pub(super) t: Vec<u32>,
    pub(super) pos: usize,
    pub(super) len: u32,
}

/// Second match model (exp 176): keyed by a rolling hash of the last `min` bytes, so
/// it finds long repeats far back that the short model's table has lost.
#[derive(Clone)]
pub(super) struct Mm2 {
    pub(super) min: usize,
    pub(super) t: Vec<u32>,
    pub(super) mask: usize,
    pub(super) h: u64,
    pub(super) ml: u64, // HM^min (to drop the byte leaving the window)
    pub(super) len: usize,
    pub(super) ptr: usize,
    pub(super) exp: u32,
    pub(super) sm: Sm,
    pub(super) base: usize, // first of its two mixer inputs
    pub(super) act: bool,
    pub(super) sel: usize,
}
pub(super) const HM: u64 = 0x100_0000_01B3;

/// NLMS pixel predictor (image model v2, exp 176; the main model's, `model::image`): 8 neighbour inputs, one weight
/// set per channel, learns each byte's residual. Integer arithmetic (same result on every CPU).
#[derive(Clone, Default)]
pub(super) struct Nlms {
    pub(super) w: [[i64; 8]; 4],
    pub(super) x: [i64; 8],
    pub(super) pred: i64,
    pub(super) err: [i32; 4],
    pub(super) c: usize,
    pub(super) pending: bool,
}

impl Model {
    /// Context hashes for the next byte.
    pub(super) fn contexts(&mut self) {
        let c4 = self.c4;
        let b = |k: u32| (c4 >> (8 * k)) & 0xFF;
        let mut cx = [0u64; MAXC];
        if let Some(j) = &self.jp {
            let mut o = [0u64; 10];
            self.jsel = j.fast_contexts(&mut o);
            cx[..10].copy_from_slice(&o);
        } else if let Some(a) = &self.au {
            self.jsel = a.contexts(&self.buf, &mut cx);
        } else if let Some(m) = &self.m3 {
            let mut o = [(0u32, 0u32); 12];
            let (sel, _) = m.contexts(c4 as u32, &mut o);
            self.jsel = (sel >> 3) & 15;
            for i in 0..12 {
                cx[i] = (o[i].0 as u64) << 32 | o[i].1 as u64;
            }
        } else if let (true, Some((st, ch))) = (self.iv2, self.img) {
            self.img_v2(st, ch, &mut cx);
        } else if let Some((st, ch)) = self.img {
            let p = self.buf.len();
            let px = |back: usize| if p >= back { self.buf[p - back] as u64 } else { 0 };
            let (w, nn, nw, ne) = (px(ch), px(st), px(st + ch), px(st.saturating_sub(ch).max(1)));
            let grad = (w + nn).wrapping_sub(nw) & 0x1FF;
            cx[0] = 1 << 56 | b(0);
            cx[1] = 2 << 56 | w << 8 | nn;
            cx[2] = 3 << 56 | grad;
            cx[3] = 4 << 56 | nn << 8 | ne;
            cx[4] = 5 << 56 | (w + nn) >> 1 << 8 | (p % ch) as u64;
            cx[5] = 6 << 56 | w << 16 | nn << 8 | nw;
            cx[6] = 7 << 56 | (w.wrapping_sub(nw) & 0x1FF) << 9 | (nn.wrapping_sub(nw) & 0x1FF);
            cx[7] = 8 << 56 | b(0) << 8 | nn;
        } else {
            // order 2, 3, 4, 6, word; level 2: + 5, sparse, word bigram, 8, column contexts
            cx[0] = 1 << 56 | (c4 & 0xFFFF);
            cx[1] = 2 << 56 | (c4 & 0xFF_FFFF);
            cx[2] = 3 << 56 | (c4 & 0xFFFF_FFFF);
            cx[3] = hash(4, c4 & 0xFFFF_FFFF_FFFF);
            cx[4] = hash(5, self.word ^ b(0) << 40);
            let mut k = 5;
            if self.lvl == 2 {
                cx[5] = hash(6, c4 & 0xFF_FFFF_FFFF);
                cx[6] = hash(7, (c4 & 0xFFFF_0000) | 1);
                cx[7] = hash(8, self.word1 ^ self.word.rotate_left(17));
                cx[8] = hash(9, c4);
                cx[9] = hash(10, (self.col as u64) << 8 | b(0));
                cx[10] = hash(11, (c4 & 0xFFFF_0000) | (self.col as u64) << 32);
                k = 11;
            }
            {
                if self.ext & 1 != 0 {
                    let i1 = self.ind1[b(0) as usize] as u64;
                    let i2 = self.ind2[(c4 & 0xFFFF) as usize] as u64;
                    cx[k] = hash(12, b(0) | i1 << 8);
                    cx[k + 1] = hash(13, (c4 & 0xFFFF) | i2 << 16);
                    k += 2;
                }
                if self.ext & 2 != 0 {
                    let p = self.buf.len();
                    let r = self.rlen;
                    let up = |m: usize| if r > 0 && p >= m * r { self.buf[p - m * r] as u64 } else { 0 };
                    cx[k] = hash(14, (r as u64) << 16 | up(1) << 8 | up(2));
                    cx[k + 1] = hash(15, (r as u64) << 16 | up(1) << 8 | b(0));
                    k += 2;
                }
                if self.ext & 4 != 0 {
                    cx[k] = hash(16, (self.cls & 0xFF_FFFF) << 8 | b(0));
                    k += 1;
                }
                if self.ext & 8 != 0 {
                    // markup: the tag being read or last opened (+ inside a tag?), the attribute being written
                    cx[k] = hash(17, self.tag ^ (self.in_tag as u64) << 63 ^ b(0) << 40);
                    cx[k + 1] = hash(18, self.attr ^ (self.in_tag as u64) << 63 ^ (c4 & 0xFFFF) << 40);
                    k += 2;
                }
                if self.ext & 16 != 0 {
                    // sparse: bytes 1 and 3 back, bytes 2 and 4 back (structures, interleaved 16-bit data)
                    cx[k] = hash(19, (c4 & 0xFF) | (c4 >> 16 & 0xFF) << 8);
                    cx[k + 1] = hash(24, (c4 >> 8 & 0xFF) | (c4 >> 24 & 0xFF) << 8);
                    k += 2;
                }
                if self.ext & 32 != 0 {
                    // code / tables: the bytes above in the previous line (same column)
                    let col = self.buf.len() - self.lstart;
                    let at = |i: usize| if i < self.lstart { self.buf[i] as u64 } else { 0 };
                    let (a0, a1) = (at(self.pstart + col), at(self.pstart + col + 1));
                    cx[k] = hash(25, a0 << 8 | b(0));
                    cx[k + 1] = hash(26, a0 << 24 | a1 << 16 | (c4 & 0xFFFF));
                    k += 2;
                }
                if self.ext & 64 != 0 {
                    // code: indentation of this line and bracket depth, with the last byte / the current word
                    cx[k] = hash(27, self.indent.min(63) << 16 | self.depth.min(63) << 8 | b(0));
                    cx[k + 1] = hash(28, self.word ^ (self.indent.min(63) << 50) ^ (self.depth.min(31) << 44));
                    k += 2;
                }
                if self.ext & 512 != 0 {
                    // exp 182: local vocabulary: the word being coded within a window of 2^ftop bytes (what the
                    // current article keeps saying; a cache model through the ordinary context machinery)
                    let blk = (self.buf.len() >> self.topsh) as u64;
                    cx[k] = hash(31, blk << 40 ^ self.word);
                    k += 1;
                }
                if let Some(r) = &self.lnk {
                    cx[k] = r.ctx(&self.buf);
                    k += 1;
                }
                if self.ext & 1024 != 0 {
                    // exp 182: a second window, half a window later (the first one's edges start cold)
                    let blk = ((self.buf.len() + (1 << (self.topsh - 1))) >> self.topsh) as u64;
                    cx[k] = hash(33, blk << 40 ^ self.word);
                    k += 1;
                }
                if let Some(x) = &self.cdx {
                    // code structure (the main model's contexts 144, 145, 147, 148, 150, 151)
                    let buf = &self.buf;
                    let e = |i: usize| x.exp(i, buf) as u64;
                    let cur = if x.in_tok { x.th[0] } else { x.gh ^ 0x5555 } as u64;
                    let kt = x.k().min(15) as u64;
                    let lb = |i: usize| x.lb(i) as u64;
                    let lex = x.lex as u64;
                    cx[k] = hash(80, e(0) | lb(0) << 9 | kt << 12 | lex << 16);
                    cx[k + 1] = hash(83, (x.scope as u64) << 32 | cur);
                    cx[k + 2] = hash(84, lex | (c4 & 0xffff) << 4);
                    cx[k + 3] = hash(85, ((x.parent ^ x.ltok.rotate_left(7)) as u64) << 32 | (cur ^ kt << 27));
                    // line state: the previous line's last byte, the change of indent, the token index and the lexical
                    // state, with the line's first token and the word / the last two bytes (the main model's 153 to 155)
                    let dl = ((x.indent as i32 - x.pind as i32).clamp(-8, 8) as u32 & 31) as u64;
                    let ls = x.plast as u64 | dl << 8 | kt << 13 | lex << 17;
                    cx[k + 4] = hash(120, ls << 40 ^ (x.ltok as u64) << 8 ^ (cur.rotate_left(3) & 0xffff_ffff));
                    cx[k + 5] = hash(121, ls << 40 ^ self.word);
                    cx[k + 6] = hash(122, (x.plast as u64 | dl << 8 | lex << 13) << 32 | (c4 & 0xffff));
                    // the candidates of the second and third source, the bracket frame (callee, argument index, tokens
                    // in the argument) with them and with the last byte (the main model's 145, 146, 149)
                    let f = x.frame();
                    let (f0, f1, f2) = (f[0] as u64, f[1] as u64, f[2] as u64);
                    cx[k + 7] = hash(123, (e(1) | lb(1) << 9 | e(0) << 12) << 32 | (e(2) | lb(2) << 9));
                    cx[k + 8] = hash(124, f0 << 32 | f1.min(15) | f2.min(15) << 4 | e(2) << 8 | lb(2) << 17);
                    // the last punctuation byte within 64 bytes and how far back, and the last two (the main model's
                    // searched features 16 and 23), tracked in O(1) inside `byte_done`
                    let n = self.buf.len();
                    let (p1, d1, p2) = if self.punc_pos[0] > 0 && n - self.punc_pos[0] < 64 {
                        let d1 = (n - self.punc_pos[0] + 1).min(15) as u64;
                        let p2 = if self.punc_pos[1] > 0 && n - self.punc_pos[1] < 64 { self.punc_byte[1] as u64 } else { 0 };
                        (self.punc_byte[0] as u64, d1, p2)
                    } else {
                        (0u64, 0u64, 0u64)
                    };
                    cx[k + 10] = hash(126, p1 | d1 << 8 | (c4 & 0xff) << 16);
                    cx[k + 11] = hash(127, p1 | p2 << 8 | self.word << 16);
                    cx[k + 9] = hash(125, (f0 ^ 0x149) << 32 | f1.min(255) | f2.min(255) << 8 | (c4 & 0xff) << 16 | (x.in_tok as u64) << 24);
                }
            }
        }
        if self.cdrop != 0 {
            // text kinds: leave out the generic contexts that do not pay there (the tails below go after the rest)
            let mut j = 0;
            for i in 0..MAXC {
                if self.cdrop >> i & 1 == 0 {
                    cx[j] = cx[i];
                    j += 1;
                }
            }
        }
        if self.o0 {
            // order 0: one context for everything (the last place)
            cx[self.n - 1] = 0x0F0F;
        }
        if let Some(ps) = &self.ps {
            // a PDF page's strings (in the places before the line contexts)
            let k = self.n - self.o0 as usize - TXN - if self.num.is_some() { 3 } else { 0 } - PSN;
            cx[k..k + PSN].copy_from_slice(&ps.ctx());
        }
        if let Some(t) = &self.tx {
            // line structure and token prefixes (the main model's textx contexts 81-83, 86, 95, 96)
            let k = self.n - self.o0 as usize - TXN - if self.num.is_some() { 3 } else { 0 };
            let pos = self.buf.len();
            let col = pos - t.nl[0];
            let c1 = (c4 & 0xff) as u32;
            let ab = |j: usize, cc: usize| -> u32 {
                if t.nl[j - 1] > 0 && t.nl[j] + cc < t.nl[j - 1] - 1 { self.buf[t.nl[j] + cc] as u32 } else { 0x100 }
            };
            let nn = ab(1, col);
            let nw = if col > 0 { ab(1, col - 1) } else { 0x100 };
            let actx = nn << 1 | (col > 0 && nw == c1) as u32;
            let colm = col.min(4095) as u32;
            let pair = |a: u32, b: u32| (a as u64) << 32 | b as u64;
            // (exp 176 ablation: 3 of 6 kept; line hashes and the line-match length were worth nothing here)
            cx[k] = hash(102, pair(actx << 8 | c1, colm));
            cx[k + 1] = hash(104, pair(t.htok | t.wlen.min(6) << 16, 0x95));
            cx[k + 2] = hash(105, pair(t.htok & 0xff | c1 << 8, 0x96));
        }
        if let Some(nm) = &self.num {
            // numbers predicted by arithmetic (the main model's contexts 184-186), in the first places after the rest
            let k = self.n - self.o0 as usize - 3 - if self.tt.is_some() { TTFN } else { 0 } - if self.x86.is_some() { 4 + X86X } else { 0 };
            for j in 0..3 {
                let (a, b) = nm.ctx(j, c4 as u32);
                cx[k + j] = hash(90 + j as u64, (a as u64) << 32 | b as u64);
            }
        }
        if let Some(t) = &self.tt {
            // font structure (the main model's sfnt tracker): field-aware contexts in the last places
            let k = self.n - self.o0 as usize - TTFN;
            for i in 0..TTFN {
                let (a, b) = t.ctx(i, c4 as u32);
                cx[k + i] = hash(70 + i as u64, (a as u64) << 32 | b as u64);
            }
        }
        if let Some((x, _)) = &self.x86 {
            // instruction-aware contexts in the last four places
            let xn = if self.x86x { 4 + X86X } else { 4 };
            let k = self.n - self.o0 as usize - xn;
            let (sid, op, pop, mrm) = (x.state_id() as u64, x.op as u64, x.prev_op as u64, x.modrm as u64);
            cx[k] = hash(20, sid << 16 | op);
            cx[k + 1] = hash(21, op << 32 | pop << 12 | sid);
            cx[k + 2] = hash(22, sid << 16 | b(0) << 8 | (x.pos as u64).min(15));
            cx[k + 3] = hash(23, op << 32 | mrm << 8 | b(0));
            if xn > 4 {
                // rev 5 (exp 176): more of the main model's instruction contexts
                let st = sid | (x.pos as u64).min(15) << 4;
                let (p2, p3) = (x.prev2_op as u64, x.prev3_op as u64);
                // (of the main model's six, opcode history and modrm + previous opcode pay)
                cx[k + 4] = hash(61, (op ^ pop.rotate_left(10)) << 32 | p2 | p3 << 12);
                cx[k + 5] = hash(64, (op | mrm << 12) << 32 | pop | st << 12);
            }
        }
        if let Some(h) = &self.arm {
            // ARM64 (the main model's contexts 51-63): byte k of the current little-endian word, the opcode in
            // byte 3; earlier bytes predicted from the previous instructions' opcode / registers / same byte
            let k = self.n - self.o0 as usize - ARMN;
            let kb = (self.buf.len() & 3) as u64;
            let part = if kb == 0 { 0 } else { c4 & ((1u64 << (8 * kb)) - 1) } | kb << 24;
            let op = |w: u32| (w >> 21) as u64;
            let (w1, w2) = (h[0], h[1]);
            let byte = |w: u32| ((w >> (24 - 8 * kb)) & 0xff) as u64;
            cx[k] = hash(110, (op(w1) | kb << 12) << 32 | part);
            cx[k + 1] = hash(111, (op(w1) | op(w2) << 11) << 32 | part);
            cx[k + 2] = hash(112, ((w1 & 0x3ff) as u64 | kb << 10 | (op(w1) >> 3) << 12) << 32 | part);
            cx[k + 3] = hash(113, (byte(w1) | byte(w2) << 8 | kb << 16) << 32 | (part & 0xffff | kb << 24));
            cx[k + 4] = hash(114, (w1 as u64) << 32 ^ (w2 as u64) << 3 ^ kb << 1 ^ part << 40);
            cx[k + 5] = hash(115, (((w1 >> 5 & 0x1f) | (w1 & 0x1f) << 5 | (w2 & 0x1f) << 10) as u64 | kb << 15) << 32 | part);
        }
        if self.tdrop != 0 {
            let mut k = 0;
            for i in 0..MAXC {
                if self.tdrop >> i & 1 == 0 && k < self.n {
                    cx[k] = cx[i];
                    k += 1;
                }
            }
        }
        for i in 0..self.n {
            self.cx[i] = hash(cx[i], i as u64);
        }
    }

    /// Exact integer division `((err * x) << 13) / e2` (truncating toward zero) using a precomputed reciprocal
    /// `inv = (1u64 << 34) / e2`. Mathematically exact for `|err| <= 255`, `|x| <= 512`, `4096 <= e2 <= (1 << 20)`:
    /// `a = |err * x| << 13 < 2^31`, so `a * inv < 2^53 < 2^64` and `a / e2 - ((a * inv) >> 34) < 1 + 1/8`.
    #[inline(always)]
    fn nlms_step(err: i64, x: i64, e2: u64, inv: u64) -> i64 {
        let p = err * x;
        let a = p.unsigned_abs() << 13;
        let mut q = (a * inv) >> 34;
        q += (a - q * e2 >= e2) as u64;
        if p >= 0 { q as i64 } else { -(q as i64) }
    }

    /// Image model v2 (exp 176): predictions of the next byte (same channel) from its neighbours, corrected by how
    /// the previous channel of this pixel missed its own prediction (colour channels move together), and the local
    /// error energy (flat or busy region) as a selector.
    pub(super) fn img_v2(&mut self, st: usize, ch: usize, cx: &mut [u64; MAXC]) {
        let p = self.buf.len();
        let buf = self.buf.as_slice();
        let k = match ch {
            1 => 0,
            2 => p & 1,
            4 => p & 3,
            _ => p % ch,
        } as usize;
        let ku = k as u64;
        let interior = st >= 2 * ch && p >= 2 * st + 2 * ch;
        let (w, n, nw, ne, ww, nn, nne) = if interior {
            // SAFETY: p >= 2 * st + 2 * ch and st > ch, so all offsets below are in 0..p <= buf.len()
            unsafe {
                (
                    *buf.get_unchecked(p - ch) as i32,
                    *buf.get_unchecked(p - st) as i32,
                    *buf.get_unchecked(p - st - ch) as i32,
                    *buf.get_unchecked(p - st + ch) as i32,
                    *buf.get_unchecked(p - 2 * ch) as i32,
                    *buf.get_unchecked(p - 2 * st) as i32,
                    *buf.get_unchecked(p - 2 * st + ch) as i32,
                )
            }
        } else {
            let px = |back: usize| if back > 0 && p >= back { buf[p - back] as i32 } else { 0 };
            let (w, n, nw) = (px(ch), px(st), px(st + ch));
            let ne = if st > ch { px(st - ch) } else { n };
            let (ww, nn) = (px(2 * ch), px(2 * st));
            let nne = if 2 * st > ch { px(2 * st - ch) } else { 0 };
            (w, n, nw, ne, ww, nn, nne)
        };
        let cl = |v: i32| v.clamp(0, 255);
        let grad = cl(w + n - nw);
        let med = crate::pix::median_edge(w, n, nw);
        // the previous channel of this pixel: how far it was from its own gradient prediction, and its deltas
        let (p1, p2, rc, dh, dv) = if k > 0 {
            let (c, cw, cn, cnw) = if interior {
                unsafe {
                    (
                        *buf.get_unchecked(p - 1) as i32,
                        *buf.get_unchecked(p - 1 - ch) as i32,
                        *buf.get_unchecked(p - 1 - st) as i32,
                        *buf.get_unchecked(p - 1 - st - ch) as i32,
                    )
                }
            } else {
                let px = |back: usize| if back > 0 && p >= back { buf[p - back] as i32 } else { 0 };
                (px(1), px(1 + ch), px(1 + st), px(1 + st + ch))
            };
            let p2 = if k >= 2 {
                if interior {
                    unsafe { *buf.get_unchecked(p - 2) as i32 }
                } else {
                    buf[p - 2] as i32
                }
            } else {
                0
            };
            (c, p2, c - cl(cw + cn - cnw), c - cw, c - cn)
        } else {
            (0, 0, 0, 0, 0)
        };
        let e = (w - nw).abs() + (n - nw).abs() + (n - ne).abs() + (w - ww).abs() / 2 + (n - nn).abs() / 2;
        let eq = if e == 0 { 0 } else { (32 - (e as u32).leading_zeros()).min(15) as usize };
        self.eq = eq;
        self.ipred = med as u32;
        let u = |v: i32| (v & 0x3FF) as u64;
        // NLMS: learn the previous byte's residual, then predict this one (APM context)
        let nl = &mut self.nl;
        if nl.pending && p > 0 {
            let err = buf[p - 1] as i64 - 128 - nl.pred;
            nl.err[nl.c] = err as i32;
            if err != 0 {
                let e2: i64 = nl.x.iter().map(|&v| v * v).sum::<i64>() + 4096;
                let c = nl.c;
                let e2u = e2 as u64;
                let fast_ok = e2u <= (1 << 20) && err.unsigned_abs() <= 255;
                if fast_ok {
                    let inv = (1u64 << 34) / e2u;
                    for j in 0..8 {
                        let x = nl.x[j];
                        if x != 0 {
                            debug_assert!(x.unsigned_abs() <= 512);
                            nl.w[c][j] += Self::nlms_step(err, x, e2u, inv);
                        }
                    }
                } else {
                    for j in 0..8 {
                        let x = nl.x[j];
                        if x != 0 {
                            nl.w[c][j] += ((err * x) << 13) / e2;
                        }
                    }
                }
            }
        }
        let ic = if k > 0 {
            (w + p1 - (if interior { unsafe { *buf.get_unchecked(p - 1 - ch) as i32 } } else if p > ch { buf[p - 1 - ch] as i32 } else { 0 }) - 128) as i64
        } else {
            (n + ne - nne - 128) as i64
        };
        let (wi, ni, nwi, nei) = (w as i64 - 128, n as i64 - 128, nw as i64 - 128, ne as i64 - 128);
        nl.x = [wi, ni, nwi, nei, ww as i64 - 128, nn as i64 - 128, wi + ni - nwi, ic];
        let cu = k & 3;
        let pr: i64 = nl.w[cu].iter().zip(&nl.x).map(|(&a, &x)| a * x).sum::<i64>() >> 16;
        nl.pred = pr.clamp(-128, 127);
        nl.c = cu;
        nl.pending = true;
        self.ilp = (nl.pred + 128) as u32;
        // inter-channel deltas (exp 176 ablation: the strongest image contexts): a neighbour's value with (this
        // pixel's coded channels - the same channels of that neighbour)
        const ZERO_DLT: u64 = (256u64 << 9) | 256u64;
        let (d_w, d_n, d_nw, d_ne, d_ww, d_nn) = if k == 0 {
            (ZERO_DLT, ZERO_DLT, ZERO_DLT, if st > ch { ZERO_DLT } else { 0 }, ZERO_DLT, ZERO_DLT)
        } else if interior {
            let dlt = |off: usize| -> u64 {
                // SAFETY: interior guarantees p >= 2 * st + 2 * ch and off <= 2 * st; k >= 1 and off + k <= 2 * st + ch + 3
                let d1 = p1 - unsafe { *buf.get_unchecked(p - off - 1) as i32 };
                let d2 = if k >= 2 { p2 - unsafe { *buf.get_unchecked(p - off - 2) as i32 } } else { 0 };
                ((d1 + 256) as u64) << 9 | (d2 + 256) as u64
            };
            (dlt(ch), dlt(st), dlt(st + ch), dlt(st - ch), dlt(2 * ch), dlt(2 * st))
        } else {
            let px = |back: usize| if back > 0 && p >= back { buf[p - back] as i32 } else { 0 };
            let dlt = |off: usize| -> u64 {
                let d1 = p1 - px(off + 1);
                let d2 = if k >= 2 { p2 - px(off + 2) } else { 0 };
                ((d1 + 256) as u64) << 9 | (d2 + 256) as u64
            };
            (dlt(ch), dlt(st), dlt(st + ch), if st > ch { dlt(st - ch) } else { 0 }, dlt(2 * ch), dlt(2 * st))
        };
        let s0 = p - k;
        let (wp, cur) = if ch == 4 && interior {
            let wp = unsafe { u32::from_be_bytes(*buf.as_ptr().add(s0 - 4).cast::<[u8; 4]>()) as u64 };
            let cur = match k {
                0 => 0u64,
                1 => p1 as u64,
                2 => ((unsafe { *buf.get_unchecked(s0) } as u64) << 8) | p1 as u64,
                _ => ((unsafe { *buf.get_unchecked(s0) } as u64) << 16) | ((unsafe { *buf.get_unchecked(s0 + 1) } as u64) << 8) | p1 as u64,
            };
            (wp, cur)
        } else {
            let mut wp = 0u64;
            if s0 >= ch {
                for j in 0..ch.min(4) {
                    wp = wp << 8 | buf[s0 - ch + j] as u64;
                }
            }
            let mut cur = 0u64;
            for j in 0..k.min(4) {
                cur = cur << 8 | buf[s0 + j] as u64;
            }
            (wp, cur)
        };
        cx[0] = hash(34, ku << 16 | u(cl(grad + rc)));
        cx[1] = hash(35, ku << 20 | u((w + ne) >> 1) << 4 | eq as u64);
        cx[2] = hash(39, ku << 16 | u(cl(n + dv)));
        cx[3] = hash(42, ku << 16 | u(med) << 8 | (self.c4 & 0xFF));
        cx[4] = hash(46, ku << 40 | u(w) << 20 | d_w);
        cx[5] = hash(47, ku << 40 | u(n) << 20 | d_n);
        cx[6] = hash(48, wp << 32 | cur << 4 | ku);
        cx[7] = hash(52, ku << 20 | u(cl(w + dh)) << 10 | u(cl(n + dv)));
        cx[8] = hash(53, ku << 40 | u(nw) << 20 | d_nw);
        cx[9] = hash(54, ku << 40 | u(ne) << 20 | d_ne);
        cx[10] = hash(57, ku << 40 | u(ww) << 20 | d_ww);
        cx[11] = hash(58, ku << 40 | u(nn) << 20 | d_nn);
        if let Some(m) = &mut self.im {
            let np = if ch == 4 && interior {
                unsafe { u32::from_be_bytes(*buf.as_ptr().add(s0 - st).cast::<[u8; 4]>()) as u64 }
            } else if s0 >= st {
                let mut v = 0u64;
                for j in 0..ch.min(4) {
                    v = v << 8 | buf[s0 - st + j] as u64;
                }
                v
            } else {
                0
            };
            if k == 0 {
                let (nwp, wwp, nep) = if ch == 4 && interior {
                    unsafe {
                        (
                            u32::from_be_bytes(*buf.as_ptr().add(s0 - st - 4).cast::<[u8; 4]>()) as u64,
                            u32::from_be_bytes(*buf.as_ptr().add(s0 - 8).cast::<[u8; 4]>()) as u64,
                            u32::from_be_bytes(*buf.as_ptr().add(s0 - st + 4).cast::<[u8; 4]>()) as u64,
                        )
                    }
                } else {
                    let pix = |off: usize| -> u64 {
                        let mut v = 0u64;
                        if s0 >= off {
                            for j in 0..ch.min(4) {
                                v = v << 8 | buf[s0 - off + j] as u64;
                            }
                        }
                        v
                    };
                    (pix(st + ch), pix(2 * ch), if st > ch { pix(st - ch) } else { 0 })
                };
                let h = (hash(wp ^ wwp.rotate_left(9), np ^ nwp.rotate_left(5) ^ nep.rotate_left(17)) as usize) & (m.t.len() - 1);
                let prev = m.t[h] as usize;
                let ok = m.pos > 0
                    && m.pos + ch <= p
                    && if ch == 4 {
                        unsafe {
                            u32::from_ne_bytes(*buf.as_ptr().add(m.pos).cast::<[u8; 4]>())
                                == u32::from_ne_bytes(*buf.as_ptr().add(p - 4).cast::<[u8; 4]>())
                        }
                    } else {
                        (0..ch).all(|j| buf[m.pos + j] == buf[p - ch + j])
                    };
                if ok {
                    m.len = (m.len + 1).min(65535);
                    m.pos += ch;
                } else {
                    m.len = 0;
                    m.pos = prev;
                }
                if m.pos == 0 || m.pos >= p {
                    m.pos = prev;
                    m.len = 0;
                }
                m.t[h] = p as u32;
            }
            let (eb, okb) = if m.pos > 0 && m.pos + k < p { (buf[m.pos + k] as u64, 1u64) } else { (0, 0) };
            let lb = if m.len == 0 { 0 } else { (32 - m.len.leading_zeros()).min(15) as u64 };
            // (exp 176 ablation: the match context is worth 3 %, N pixel 0.3 %; W+N pixel and match + W pixel ~0)
            cx[12] = hash(66, np << 32 | cur << 4 | ku);
            cx[13] = hash(68, (eb | okb << 8) << 40 | cur << 4 | lb << 36 | ku);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nlms_step_matches_exact_division() {
        let errs = [-255i64, -254, -129, -128, -1, 1, 127, 128, 254, 255];
        let xs = [-512i64, -383, -256, -128, -1, 1, 127, 255, 383, 512];
        let e2s = [4096u64, 4097, 4200, 16384, 65535, 65536, 395794, 1 << 20];
        for &e2 in &e2s {
            let inv = (1u64 << 34) / e2;
            for &err in &errs {
                for &x in &xs {
                    let want = ((err * x) << 13) / (e2 as i64);
                    let got = Model::nlms_step(err, x, e2, inv);
                    assert_eq!(got, want, "mismatch for err={err} x={x} e2={e2}");
                }
            }
        }
        // Dense sweep near division boundaries for worst-case minimum e2=4096 and maximum err/x
        for e2 in [4096u64, 4097, 4099, 8191, 8193, 12345, 395794] {
            let inv = (1u64 << 34) / e2;
            for err in (-255i64..=255).step_by(3) {
                for x in [-383i64, -128, -1, 1, 127, 383] {
                    assert_eq!(Model::nlms_step(err, x, e2, inv), ((err * x) << 13) / (e2 as i64));
                }
            }
        }
    }
}
