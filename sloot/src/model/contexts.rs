//! Context hashes: the per-byte context list, field / wiki / structure contexts, byte statistics.

use super::*;

impl Predictor {
    /// Hashes of context i for the byte about to be coded; prefetches its slot and its run / history entries.
    /// Reads the predictor only (`f16`, `f20`: the caller's caches of last punctuation and wiki markup state).
    #[allow(clippy::too_many_lines)]
    pub(super) fn ctx_hash(&self, i: usize, ic: &[(u32, u32); NCMAX], f16: &mut Option<u32>, f20: &mut Option<u32>) -> (u32, u32) {
        let (c4, c8) = (self.c4, self.c8);
        let k = self.ctxs[i];
        let (a, b) = if self.img.is_some() || self.jp.is_some() || self.m3.is_some() { ic[k] } else { match k {
                0 => (c4 & 0xff, 0),
                1 => (c4 & 0xffff, 0),
                2 => (c4 & 0xff_ffff, 0),
                3 => (c4, 0),
                4 => (c4, c8 & 0xff),
                7 => (self.word0, 0),
                8 => (self.word0, self.word1),
                9 => (c4 & 0xff00, 0),
                10 => (c4 & 0xffff00, 0),
                11 => (c4 & 0xffff0000, 0),
                12 => (c4 & 0xff00ff, 0),
                13 => (self.word0, c4 & 0xff),
                14 => (c4 & 0xff00ff00, 0),
                15 => (self.above(1) | (c4 & 0xff) << 8, self.rlen as u32),
                17 => {
                    let col = self.buf.len() - self.line0;
                    let ab = if self.line1 + col < self.line0 { self.buf[self.line1 + col] as u32 } else { 0 };
                    (ab | (col.min(255) as u32) << 8, c4 & 0xff)
                }
                18 => {
                    let c1 = (c4 & 0xff) as usize;
                    (self.ind2[(c4 & 0xffff) as usize] as u32 | (c1 as u32) << 16, self.ind1[c1] & 0xffff)
                }
                19 => (self.word0, self.word2),
                20 => (self.word0 ^ self.word1.rotate_left(9), self.word2),
                21 => ((self.buf.len() & 3) as u32 | (c4 & 0xffff) << 8, 0),
                23 => (self.indent.min(255) | (c4 & 0xffff) << 8, self.in_indent as u32),
                24 => (self.depth.min(255) | (c4 & 0xff) << 8, self.word0),
                25 => (self.mask & 0xfff, 0),
                26 => (self.mask & 0x3fff_ffff, c4 & 0xff),
                27 => (self.mask & 0x3ffff, c4 & 0xffff00),
                28 => (self.groups, 0),
                29 => (self.groups & 0xffff, c4 & 0xffff),
                30 => (self.tok[0], self.in_tok as u32),
                33 => (self.tok[0], self.gap[0]),
                35 => (self.tok[1], self.gap[0] ^ self.gap[1].rotate_left(7)),
                36 => {
                    let col = (self.buf.len() - self.line0).min(255) as u32;
                    (self.ltok, col)
                }
                37 => {
                    let col = self.buf.len() - self.line0;
                    let ab = |k: usize| if self.line1 + col + k < self.line0 { self.buf[self.line1 + col + k] as u32 } else { 0 };
                    (ab(0) | ab(1) << 8 | ab(2) << 16, c4 & 0xff)
                }
                39 => ((self.buf.len() - self.line0).min(255) as u32, self.mask & 0x1ff),
                40 => (self.ltok, self.tok[0]),
                41 => (self.para, 0),
                42 => (self.para, c4 & 0xff),
                43 => (self.keyword, self.gap[0]),
                44 => (self.tok[0], self.keyword ^ (c4 & 0xff) << 24),
                48 => (self.top_open(), self.tok[0]),
                49 => (self.top_open() | (self.mask & 0x1ff) << 8, c4 & 0xff),
                // the match model's predicted byte as context: what follows when the prediction holds or fails
                64 => (self.mm.expected_byte() | (self.mm.len_bucket().min(31) as u32 >> 2) << 9, 0x4d0),
                65 => (self.mm.expected_byte() | (c4 & 0xff) << 9, 0x4d1),
                // fixed-length records (length rlen from repeating byte distances): the bytes at the same column of the
                // previous records, and the column itself
                72 | 74 => {
                    let (pos, r) = (self.buf.len(), self.rlen);
                    let at = |d: usize| if r > 0 && d > 0 && pos >= d { self.buf[pos - d] as u32 } else { 0x100 };
                    if k == 72 {
                        (at(r) | at(2 * r) << 9 | at(3 * r) << 18, 0x72)
                    } else {
                        let col = if r > 0 { (pos % r).min(4095) as u32 } else { 0x1fff };
                        (col | at(r) << 13, r as u32)
                    }
                }
                // searched feature contexts
                187..=198 => {
                    let m = FC_DEF[k - 187];
                    if m >> 20 & 1 != 0 && f20.is_none() {
                        *f20 = Some(self.wiki_state());
                    }
                    self.fctx(m, k as u32, *f16, *f20)
                }
                184..=186 => self.num.as_ref().unwrap().ctx(k - 184, c4),
                // lead bytes (word classes of the dictionary) of the previous words
                173..=180 => {
                    let w0 = self.word0 ^ (c4 & 0xff) << 24;
                    let l = self.leads;
                    let (l1, l2, l3) = (l & 0xff, l >> 8 & 0xff, l >> 16 & 0xff);
                    match k {
                        173 => (w0, l1 | 0x7300),
                        174 => (w0, l1 | l2 << 8 | 0x74 << 16),
                        175 => (w0, l1 | l2 << 8 | l3 << 16 | 0x75 << 24),
                        176 => (w0 ^ self.word1.rotate_left(9), l2 | 0x7600),
                        177 => (w0 ^ self.word1.rotate_left(9), l2 | l3 << 8 | 0x77 << 16),
                        178 => (w0, l2 | 0x7800),
                        179 => (w0 ^ self.word2.rotate_left(11), l1 | 0x7900),
                        _ => (w0 ^ self.gap[0].rotate_left(3), l1 | l2 << 8 | 0x7A << 16),
                    }
                }
                // sparse binary contexts
                112..=123 => {
                    let pos = self.buf.len();
                    let b = |k: usize| -> u32 { if pos >= k { self.buf[pos - k] as u32 } else { 0 } };
                    let sx = self.sxr;
                    match k {
                        112 => (sx & 0xffff, 0x112),
                        113 => (b(1) | b(6) << 8, 0x113),
                        115 => (b(1) | b(3) << 8 | b(5) << 16, 0x115),
                        117 => (c4 & 0xffe0_0000 | (sx & 0xff), 0x117),
                        118 => (b(5), 0x118),
                        119 => (b(6), 0x119),
                        120 => (b(7), 0x120),
                        121 => (b(8), 0x121),
                        122 => (b(5) << 8 | b(4), 0x122),
                        _ => (b(6) << 8 | b(5), 0x123),
                    }
                }
                80..=99 if self.tx.is_some() => {
                    let t = self.tx.as_ref().unwrap();
                    let pos = self.buf.len();
                    let col = pos - t.nl[0];
                    let c1 = c4 & 0xff;
                    let ab = |j: usize, cc: usize| -> u32 {
                        if t.nl[j - 1] > 0 && t.nl[j] + cc < t.nl[j - 1] - 1 { self.buf[t.nl[j] + cc] as u32 } else { 0x100 }
                    };
                    let n = ab(1, col);
                    let colm = col.min(4095) as u32;
                    let g1 = textx::group(c1 as u8);
                    match k {
                        80 => (t.text0 as u32, (t.text0 >> 32) as u32 | 0x8000),
                        81 => (t.lh0, 0x81),
                        82 => (if t.lmatch >= 0 { n | (t.lmatch as u32) << 9 } else { 0xffff }, 0x82),
                        85 => (n | ab(2, col) << 9 | ab(3, col) << 18, self.groups & 0xffff),
                        88 => (colm << 8 | t.first, g1),
                        89 => (self.tok[0], t.dist | 0x8900),
                        90 => (self.tok[1] ^ self.gap[0].rotate_left(5), t.dist | 0x9000),
                        91 => (t.wlen.min(6) << 2 | ((t.dist != 0) as u32) << 1, t.mask2),
                        93 => (self.gap[0] ^ c1 << 24, self.tok[1] ^ 0x93),
                        94 => (self.gap[0] ^ self.tok[1].rotate_left(7), self.gap[1] ^ self.tok[2].rotate_left(13)),
                        95 => (t.htok | t.wlen.min(6) << 16, 0x95),
                        96 => (t.htok & 0xff | c1 << 8, 0x96),
                        97 => (t.htok & 0xff, c4 & 0xffff | 0x97 << 16),
                        98 => (t.f4 & 0xfff, 0x98),
                        _ => (t.f4, 0x99),
                    }
                }
                158..=172 if self.net_il.is_some() => self.net_il.as_ref().unwrap().ctx(k - 158, c4),
                158..=172 if self.pyc.is_some() => self.pyc.as_ref().unwrap().ctx(k - 158, c4),
                144..=157 if self.cx.is_some() => {
                    let x = self.cx.as_ref().unwrap();
                    let buf = &self.buf;
                    let e = |i: usize| x.exp(i, buf);
                    let c1 = c4 & 0xff;
                    let f = x.frame();
                    let cur = if x.in_tok { x.th[0] } else { x.gh ^ 0x5555 };
                    let kt = x.k().min(15);
                    match k {
                        144 => (e(0) | x.lb(0) << 9 | kt << 12 | x.lex << 16, 0x144),
                        145 => (e(1) | x.lb(1) << 9 | e(0) << 12, e(2) | x.lb(2) << 9 | 0x145 << 12),
                        146 => (f[0], f[1].min(15) | f[2].min(15) << 4 | e(2) << 8 | x.lb(2) << 17),
                        148 => (x.scope, cur),
                        149 => (f[0] ^ 0x149, f[1].min(255) | f[2].min(255) << 8 | c1 << 16 | (x.in_tok as u32) << 24),
                        150 => (x.lex | (c4 & 0xffff) << 4, 0x150),
                        151 => (x.parent ^ x.ltok.rotate_left(7), cur ^ kt << 27),
                        153 => {
                            let dl = (x.indent as i32 - x.pind as i32).clamp(-8, 8) as u32 & 31;
                            (x.plast | dl << 8 | kt << 13 | x.lex << 17, x.ltok ^ cur.rotate_left(3))
                        }
                        // line state (previous line's last byte, indent change, token index, lexical state) with the
                        // word / order-2 contexts
                        154 => {
                            let dl = (x.indent as i32 - x.pind as i32).clamp(-8, 8) as u32 & 31;
                            (x.plast | dl << 8 | kt << 13 | x.lex << 17, word0h(self.word0, c4))
                        }
                        _ => {
                            let dl = (x.indent as i32 - x.pind as i32).clamp(-8, 8) as u32 & 31;
                            (x.plast | dl << 8 | x.lex << 13, c4 & 0xffff | 0x155 << 16)
                        }
                    }
                }
                // ARM64: byte k of the current little-endian word; the opcode is in byte 3, so the earlier bytes are
                // predicted from the previous instructions (opcode bits 21-31, registers Rd 0-4 / Rn 5-9, same byte)
                51..=63 if self.arm.is_some() => {
                    let h = self.arm.unwrap();
                    let kb = (self.buf.len() & 3) as u32;
                    let part = if kb == 0 { 0 } else { c4 & ((1u32 << (8 * kb)) - 1) } | kb << 24;
                    let op = |w: u32| w >> 21;
                    let (w1, w2, w3) = (h[0], h[1], h[2]);
                    let byte = |w: u32| (w >> (24 - 8 * kb)) & 0xff;
                    match k {
                        51 => (op(w1) | kb << 12, part),
                        52 => (op(w1) | op(w2) << 11, part),
                        53 => (hash3(w1, kb, 0xa1), part),
                        54 => ((w1 & 0x3ff) | kb << 10 | (op(w1) >> 3) << 12, part),
                        55 => (op(w1) | kb << 12 | byte(w1) << 14, part),
                        56 => (byte(w1) | byte(w2) << 8 | kb << 16, part & 0xffff | kb << 24),
                        57 => (op(w1) | op(w2) << 11 | (op(w3) >> 3) << 22, part),
                        58 => (hash3(w1, w2, kb), part),
                        59 => ((w1 >> 24) | (w2 >> 24) << 8 | (w3 >> 24) << 16 | kb << 24, part),
                        60 => ((w1 >> 5 & 0x1f) | (w1 & 0x1f) << 5 | (w2 & 0x1f) << 10 | kb << 15, part),
                        61 => (op(w1) | kb << 12, (part & 0xff) | (w1 & 0x1f) << 8 | kb << 24),
                        62 => (kb, part),
                        _ => (op(w1) | kb << 12, byte(w2) | byte(w3) << 8 | (part & 0xff) << 16),
                    }
                }
                // UTF-16 text: previous characters' low bytes (every other byte), with and without the high byte
                57 => (c4 & 0xff00ff00, c8 & 0xff00ff00),
                58 => (c4 & 0xff00ff00 | 0x5a, c8 & 0xff000000),
                59 => (c4 & 0xff00ffff, c8 & 0xff00ff00 | 1),
                60..=63 => {
                    let x = &self.x86.as_ref().unwrap().0;
                    let st = x.state_id() | x.pos.min(15) << 4;
                    match k {
                        60 => (st | x.modrm << 8, c4 & 0xffff),
                        61 => (x.op | st << 12, x.opnd & 0xffffff),
                        62 => (st | (x.zmask & 0xfff) << 8, c4 & 0xff),
                        _ => (x.op | x.modrm << 12, x.prev_op | st << 12),
                    }
                }
                51..=56 if self.ttf.is_some() => self.ttf.as_ref().unwrap().ctx(k - 51, c4),
                // generic text: predicted next word (from what followed the last word / last two words last time),
                // combined with the part of the current word typed so far -> a word-level match model
                51..=56 if self.x86.is_none() => match k {
                    51 => (self.wpred[0], self.word0),
                    52 => (self.wpred[1], self.word0),
                    // field-aligned contexts: the same field of the previous line, at the same offset in the field
                    // (alignment by delimiters, not by character column, so variable-width fields line up)
                    _ => {
                        let f = self.nfcur - 1;
                        let pos = self.buf.len() as u32;
                        let o = pos - self.fcur[f];
                        let (pb0, pb1, plen) = if f < self.nfprev {
                            let s = self.fprev[f];
                            let e = if f + 1 < self.nfprev { self.fprev[f + 1] } else { self.prev_end + 1 };
                            let g = |i: u32| if i < e { self.buf[i as usize] as u32 } else { 0x100 };
                            (g(s + o), g(s + o + 1), (e - s).min(255))
                        } else {
                            (0x200, 0x200, 0)
                        };
                        let fk = f as u32 | 0x5e00;
                        match k {
                            53 => (fk, pb0 | pb1 << 10),
                            54 => (pb0 | (c4 & 0xff) << 10 | 0x1 << 20, fk),
                            55 => (fk | o.min(31) << 6, plen | (pb0 << 8)),
                            _ => (pb0 | 0x3 << 20, c4 & 0xffff),
                        }
                    }
                },
                51..=56 => {
                    let x = &self.x86.as_ref().unwrap().0;
                    let (op, st) = (x.op | x.state_id() << 12, x.state_id());
                    match k {
                        51 => (op, x.pos.min(15)),
                        52 => (op, x.modrm),
                        53 => (op, x.prev_op | x.prev2_op << 12),
                        54 => (st | x.pos.min(15) << 4 | x.modrm << 8, c4 & 0xff),
                        55 => (x.prev_op | st << 12, c4 & 0xffff),
                        _ => (op, c4 & 0xff),
                    }
                }
                _ => (c4 ^ self.c12.rotate_left(16), c8),
            } };
        let h = hash3(a, b, k as u32 + 1);
        let x = if self.big { hash3(b ^ 0x5851_F42D, a, k as u32 + 0x4D) } else { 0 };
        (h, x)
    }

    pub(super) fn byte_context(&mut self) {
        let c4 = self.c4;
        let nc = self.ctxs.len();
        let mut nh = [0u32; NCMAX];
        let mut nx = [0u32; NCMAX];
        let mut nri = [0usize; NCMAX];
        let mut ic = [(0u32, 0u32); NCMAX];
        let mut f16: Option<u32> = None; // last punctuation within 64 bytes
        let mut f20: Option<u32> = None; // wiki markup state, shared by the feature contexts that use it
        if self.aud.is_some() {
            self.audio_contexts(&mut ic);
        } else if self.img.is_some() {
            self.image_contexts(&mut ic);
        }
        if self.jp.is_some() {
            self.jpeg_contexts(&mut ic);
        }
        if let Some(s) = &self.m3 {
            let (sel, ap) = s.contexts(c4, &mut ic[..NC_MP3]);
            self.isel = sel;
            self.ipred = ap;
        }
        let gang = self.ht.is_gang();
        let rmask = self.rmask;
        let rhp = self.rh.as_ptr();
        let has_buf = !self.buf.is_empty();
        // Prefetch old rh[ori] entries before ctx_hash so DRAM latency overlaps hashing
        if has_buf {
            for i in 0..nc {
                let ori = (self.hctx[i] as usize ^ (self.hx[i] as usize) << 20) & rmask;
                prefetch(rhp.wrapping_add(ori) as *const u8);
            }
        }
        for i in 0..nc {
            (nh[i], nx[i]) = self.ctx_hash(i, &ic, &mut f16, &mut f20);
            self.ht.prefetch(nh[i], nx[i]);
            let ri = (nh[i] as usize ^ (nx[i] as usize) << 20) & rmask;
            nri[i] = ri;
            prefetch(rhp.wrapping_add(ri) as *const u8);
            if !gang {
                self.ht.prefetch_pend(i);
            }
        }
        // remember the byte just seen in each previous context (run model)
        if has_buf {
            let b = c4 & 0xff;
            debug_assert!(rmask < self.rh.len());
            for i in 0..nc {
                let h = self.hctx[i];
                let ri = (h as usize ^ (self.hx[i] as usize) << 20) & rmask;
                // SAFETY: ri <= rmask < self.rh.len()
                let cell = unsafe { self.rh.get_unchecked_mut(ri) };
                let pair = *cell;
                let e = pair as u32;
                let mut hv = (pair >> 32) as u32;
                let chk = h >> 16;
                if e >> 16 != chk {
                    hv = 0;
                } else if e & 0xff != b {
                    hv = ((hv >> 16) + 1).min(2) << 16 | (hv & 0xff) << 8 | (e & 0xff);
                }
                let cnt = if e >> 16 == chk && e & 0xff == b { ((e >> 8) & 0xff).min(254) + 1 } else { 1 };
                let ne = chk << 16 | cnt << 8 | b;
                *cell = ne as u64 | (hv as u64) << 32;
            }
        }
        for i in 0..nc {
            let h = nh[i];
            self.hctx[i] = h;
            self.hx[i] = nx[i];
            self.slot[i] = self.ht.find_i(h, nx[i], i);
            let ri = nri[i];
            // SAFETY: ri <= rmask < self.rh.len()
            let pair = unsafe { *self.rh.get_unchecked(ri) };
            let e = pair as u32;
            if e >> 16 == h >> 16 {
                self.run[i] = e & 0xffff;
                self.hb[i] = (pair >> 32) as u32;
            } else {
                self.run[i] = 0;
                self.hb[i] = 0;
            }
        }
    }

    #[inline(always)]
    pub(super) fn top_open(&self) -> u32 {
        if self.nopen > 0 { self.opened[(self.nopen - 1) & 15] as u32 | (self.nopen.min(15) as u32) << 8 } else { 0 }
    }

    /// Searched feature context (exp 043): hash of the features selected by `mask` (bit i = feature i).
    pub(super) fn fctx(&self, mask: u64, k: u32, _f16: Option<u32>, f20: Option<u32>) -> (u32, u32) {
        let c4 = self.c4;
        let n = self.buf.len();
        const FCLS_LUT: [u8; 256] = {
            let mut t = [7u8; 256];
            let mut i = 0usize;
            while i < 256 {
                t[i] = match i as u8 {
                    b'a'..=b'z' => 0,
                    b'A'..=b'Z' => 1,
                    b'0'..=b'9' => 2,
                    b' ' => 3,
                    10 | 13 | 9 => 4,
                    0x80..=0xff => 5,
                    b'.' | b',' | b';' | b':' | b'!' | b'?' => 6,
                    _ => 7,
                };
                i += 1;
            }
            t
        };
        let cls = |c: u32| -> u32 { FCLS_LUT[(c & 0xff) as usize] as u32 };
        let mut h = k.wrapping_mul(0x9E37_79B1);
        let mut rem = mask as u32;
        while rem != 0 {
            let i = rem.trailing_zeros();
            rem &= rem - 1;
            let v = match i {
                0 => c4 & 0xff,
                5 => self.word0,
                8 => cls(c4) | cls(c4 >> 8) << 3 | cls(c4 >> 16) << 6 | cls(c4 >> 24) << 9,
                12 => self.depth.min(15) | self.indent.min(31) << 4,
                15 => if self.line0 < n { self.buf[self.line0] as u32 } else { 256 },
                16 => {
                    if self.punc_pos[0] > 0 {
                        let j = n - self.punc_pos[0] + 1;
                        if j <= 64 {
                            self.punc_byte[0] as u32 | (j.min(15) as u32) << 8
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                }
                17 => (c4 & 0xff) >> 4 | ((c4 >> 8) & 0xff) >> 4 << 4,
                18 => self.top_open(),
                20 => f20.unwrap_or_else(|| self.wiki_state()),
                21 => {
                    // words since the sentence start (., !, ?, newline) within 256 bytes
                    if n - self.sent_pos < 256 || (self.sent_pos == 0 && n <= 256) {
                        self.sent_sp.min(15)
                    } else {
                        let mut c = 0u32;
                        for j in 1..=n.min(256) {
                            let b = self.buf[n - j];
                            if matches!(b, b'.' | b'!' | b'?' | b'\n') {
                                break;
                            }
                            c += (b == b' ') as u32;
                        }
                        c.min(15)
                    }
                }
                23 => {
                    if self.punc_pos[0] > 0 && n - self.punc_pos[0] + 1 <= 128 {
                        let mut v = self.punc_byte[0] as u32;
                        if self.punc_pos[1] > 0 && n - self.punc_pos[1] + 1 <= 128 {
                            v = (v << 8) | self.punc_byte[1] as u32;
                        }
                        v
                    } else {
                        0
                    }
                }
                27 => self.para0,
                29 => self.gap0,
                31 => self.gcur,
                _ => unreachable!("feature {i} is in no FC_DEF mask"),
            };
            h = crate::cm::hash3(h, v, i + 1);
        }
        (h, k)
    }

    /// Wiki markup state from the last 160 bytes: inside [[ ]], {{ }}, < >, '' '' (one pass; a pattern counts when it
    /// lies wholly inside the window, the later of open / close decides).
    pub(super) fn wiki_state(&self) -> u32 {
        let n = self.buf.len();
        if self.wiki_pos == 0 || n - self.wiki_pos >= 160 {
            return 0;
        }
        let w = &self.buf[n.saturating_sub(160)..];
        let mut last = [-1i64; 6]; // [[ ]] {{ }} < >
        let mut q = 0u32;
        for i in 0..w.len() {
            let b = w[i];
            if b == b'<' {
                last[4] = i as i64;
            } else if b == b'>' {
                last[5] = i as i64;
            }
            if i + 1 < w.len() && w[i + 1] == b {
                match b {
                    b'[' => last[0] = i as i64,
                    b']' => last[1] = i as i64,
                    b'{' => last[2] = i as i64,
                    b'}' => last[3] = i as i64,
                    b'\'' => q += 1,
                    _ => {}
                }
            }
        }
        (last[0] > last[1]) as u32 | ((last[2] > last[3]) as u32) << 1 | ((last[4] > last[5]) as u32) << 2 | (q & 1) << 3
    }

    /// Byte k records above the current position (0 when no record length is known).
    #[inline(always)]
    pub(super) fn above(&self, k: usize) -> u32 {
        let d = self.rlen * k;
        if self.rlen > 0 && self.buf.len() >= d { self.buf[self.buf.len() - d] as u32 } else { 0 }
    }

    /// Update record-length detection, line starts and indirect tables after byte b at position pos.
    pub(super) fn byte_stats(&mut self, b: u8) {
        let pb = ((self.c4 >> 8) & 0xff) as u8;
        if b.is_ascii_alphabetic() && !pb.is_ascii_alphabetic() {
            self.fletter = b.to_ascii_lowercase() as u32;
        }
        let isl = |x: u8| x.is_ascii_alphanumeric() || x >= 0x80;
        if isl(b) {
            if !isl(pb) {
                self.gap0 = self.gcur;
                self.gcur = 0;
            }
        } else {
            self.gcur = (self.gcur ^ b as u32).wrapping_mul(0x0100_0193) | 1;
        }
        if b == b'\n' && pb == b'\n' {
            self.para0 = self.buf.len() as u32;
        }
        let pos = self.buf.len() as u32; // position after b
        let cp = &mut self.cpos[b as usize];
        let r = pos.wrapping_sub(cp[0]) as usize;
        if cp[3] > 0 && r > 1 && r <= 65536 && r == (cp[0] - cp[1]) as usize && r == (cp[1] - cp[2]) as usize && (r > 32 || r == (cp[2] - cp[3]) as usize) {
            if r == self.rcand {
                self.rcount += 1;
                if self.rcount >= 8 {
                    self.rlen = r;
                }
            } else {
                self.rcand = r;
                self.rcount = 1;
            }
        }
        *cp = [pos, cp[0], cp[1], cp[2]];
        if b == b'\n' {
            self.line1 = self.line0;
            self.line0 = pos as usize;
        }
        let c2 = (self.c4 >> 8) & 0xffff; // bigram before b
        self.ind2[c2 as usize] = (self.ind2[c2 as usize] << 8) | b as u16;
        let c1 = ((self.c4 >> 8) & 0xff) as usize;
        self.ind1[c1] = (self.ind1[c1] << 8) | b as u32;
    }
}
