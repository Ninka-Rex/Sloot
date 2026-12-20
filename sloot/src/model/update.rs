//! Learning from the coded bit: slot states, mixers, APMs, nets; advancing to the next bit / byte.

use super::*;

impl Predictor {
    pub(super) fn cruise_update(&mut self, y: u32) {
        let e = &mut self.cr_t[self.cr_idx];
        let n = *e & 1023;
        let p = (*e >> 10) as i64;
        // DT[n] = 2^17 / (2n + 3) (n <= CR_LIM = 1023): a table read instead of a division on every bit
        let np = p + ((((y as i64) << 22) - p) * crate::cm::statemap::DT[n as usize] as i64 >> 16);
        *e = ((np.clamp(0, (1 << 22) - 1) as u32) << 10) | (n + (n < CR_LIM) as u32);
        self.mm.update_len(y);
    }

    /// Pack `data` into `enc` with AVX2 dispatched once per chunk instead of per bit.
    pub fn enc_bytes(&mut self, enc: &mut crate::cm::coder::Encoder, data: &[u8]) {
        enc_bytes_d(self, enc, data);
    }

    /// Decode `n` bytes from `dec` into `out` with AVX2 dispatched once per chunk instead of per bit.
    pub fn dec_bytes(&mut self, dec: &mut crate::cm::coder::Decoder, out: &mut Vec<u8>, n: usize) {
        dec_bytes_d(self, dec, out, n);
    }

    /// One coded bit. Dispatched once per bit (`isa`): the per-bit work below is inlined into an AVX2 copy.
    pub fn update(&mut self, y: u32) {
        update_d(self, y);
    }

    #[inline(always)]
    fn update_body<const V: bool>(&mut self, y: u32) {
        let pa = if y == 1 { self.pr } else { 65536 - self.pr };
        self.byte_ok &= pa >= 65536 - CR_THR;
        if self.bp == 7 {
            if let Some(px) = &mut self.ppmx {
                px.end_byte(((self.c0 << 1 | y) & 0xFF) as u8);
            }
        }
        self.misses = self.misses << 1 | (pa < 32768) as u32;
        if self.cruise {
            self.cruise_update(y);
        } else {
            self.update_full::<V>(y);
        }
        self.advance::<V>(y);
    }

    #[inline(always)]
    pub(super) fn update_full<const V: bool>(&mut self, y: u32) {
        let nseq = self.ctxs.len();
        let nib = self.nib;
        {
            let ht = self.ht.raw_mut();
            let slots = &self.slot[..nseq];
            debug_assert!(nib < 16);
            for &sl in slots {
                debug_assert!(sl < ht.len());
                let s = unsafe { ht.get_unchecked_mut(sl).get_unchecked_mut(nib) };
                *s = next(*s, y);
            }
        }
        self.sm.update_all(nseq, y);
        self.rsm.update_all_opt(nseq, y);
        self.bsm.update_all(self.bhn.min(nseq), y);
        self.o0.update(y);
        self.d1f.update(y);
        self.d1s.update(y);
        self.d2f.update(y);
        self.d2s.update(y);
        self.mm.update(y);
        if let Some(x) = &mut self.cx {
            x.update_bit(y);
        }
        if let Some(x) = &mut self.net_il {
            x.update_bit(y);
        }
        if let Some(x) = &mut self.pyc {
            x.update_bit(y);
        }
        if let Some(x) = &mut self.num {
            x.update_bit(y);
        }
        for d in self.dmc.iter_mut() {
            d.update(y);
        }
        if let Some(x) = &mut self.mm2 {
            x.update(y);
        }
        if let Some(x) = &mut self.orc {
            x.update(y);
        }
        self.m1.update_k::<V>(y);
        if self.mx3 {
            self.mid.update_k::<V>(y);
            self.comb.update_k::<V>(y);
        } else {
            self.m2.update_k::<V>(y);
        }
        self.a1.update(y);
        self.a2.update(y);
        self.a3.update(y);
        self.a4.update(y);
        self.a5.update(y);
        if let Some(a) = &mut self.a9 {
            a.update(y);
        }
        if let Some(a) = &mut self.a10 {
            a.update(y);
        }
        self.fm.update_k::<V>(y);
    }

    #[inline(always)]
    pub(super) fn advance<const V: bool>(&mut self, y: u32) {
        self.c0 = (self.c0 << 1) | y;
        self.bp += 1;
        self.nib = (self.nib << 1) | y as usize;
        if self.bp == 8 {
            self.advance_byte((self.c0 & 255) as u8);
        } else if self.bp == 4 && !self.cruise {
            self.advance_nibble();
        }
        if self.cruise {
            self.cruise_predict();
        } else {
            self.predict_k::<V>();
        }
    }

    #[inline(never)]
    fn advance_byte(&mut self, b: u8) {
        self.buf.push(b);
        {
            let n = self.buf.len();
            if b.is_ascii_punctuation() {
                self.punc_pos[1] = self.punc_pos[0];
                self.punc_byte[1] = self.punc_byte[0];
                self.punc_pos[0] = n;
                self.punc_byte[0] = b;
            }
            if matches!(b, b'.' | b'!' | b'?' | b'\n') {
                self.sent_pos = n;
                self.sent_sp = 0;
            } else if b == b' ' {
                self.sent_sp += 1;
            }
            if matches!(b, b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'\'') {
                self.wiki_pos = n;
            }
        }
        if self.rsw > 0 {
            // recency of (the word before this byte, this byte): word0 is updated later in this byte step
            let n = self.buf.len() as u32;
            let h = hash3(self.word0, b as u32, 0x3c4) as usize & 0xffff;
            let last = self.wpos[h];
            self.wdist = if last == 0 { 0 } else { n - last };
            self.wpos[h] = n;
        }
        self.c8 = (self.c8 << 8) | (self.c4 >> 24);
        self.c4 = (self.c4 << 8) | b as u32;
        let lc = b.to_ascii_lowercase();
        {
            let pos = self.buf.len() as u32;
            if b == 10 {
                self.fprev[..self.nfcur].copy_from_slice(&self.fcur[..self.nfcur]);
                self.nfprev = self.nfcur;
                self.prev_end = pos - 1;
                self.nfcur = 1;
                self.fcur[0] = pos;
            } else if self.nfcur < 64
                && matches!(b, b',' | b'\t' | b';' | b'|' | b' ' | b':' | b'"' | b'=' | b'[' | b']' | b'{' | b'}') {
                self.fcur[self.nfcur] = pos;
                self.nfcur += 1;
            }
        }
        let lead = self.wdm && (0x80..0xC0).contains(&b);
        if (lc.is_ascii_lowercase() || b >= 128) && !(lead && self.word0 != 0) {
            if self.word0 == 0 {
                self.lead0 = if lead { b as u32 } else { 0x7f };
            }
            self.word0 = (self.word0 ^ lc as u32).wrapping_mul(0x01F3_5A27).rotate_left(7);
        } else if self.word0 != 0 {
            self.leads = self.leads << 8 | self.lead0;
            self.word3 = self.word2;
            self.word2 = self.word1;
            self.word1 = self.word0;
            self.word0 = 0;
            if !self.wnext.is_empty() {
                // word-level successor prediction: remember which word followed the previous word (and pair)
                let n = self.wnext.len() >> 1;
                let h1 = (self.word2.wrapping_mul(0x9E37_79B1) >> 14) as usize & (n - 1);
                let h2 = ((self.word3 ^ self.word2.rotate_left(13)).wrapping_mul(0x85EB_CA6B) >> 14) as usize & (n - 1);
                self.wnext[h1] = self.word1;
                self.wnext[n + h2] = self.word1;
                let g1 = (self.word1.wrapping_mul(0x9E37_79B1) >> 14) as usize & (n - 1);
                let g2 = ((self.word2 ^ self.word1.rotate_left(13)).wrapping_mul(0x85EB_CA6B) >> 14) as usize & (n - 1);
                self.wpred = [self.wnext[g1], self.wnext[n + g2]];
            }
        }
        if lead && self.word0 == 0 {
            // a word code right after another token
            self.lead0 = b as u32;
            self.word0 = (b as u32).wrapping_mul(0x01F3_5A27).rotate_left(7);
        }
        self.c12 = (self.c12 << 8) | (self.c8 >> 24);
        match b {
            10 => {
                self.indent = 0;
                self.in_indent = true;
            }
            32 | 9 if self.in_indent => self.indent += 1,
            _ => self.in_indent = false,
        }
        // character classes / tokens / gaps
        let cls3 = match b {
            b' ' => 0,
            b'a'..=b'z' => 1,
            b'A'..=b'Z' => 2,
            b'0'..=b'9' => 3,
            10 | 13 => 4,
            0x80..=0xff => 5,
            b'.' | b',' | b';' | b':' => 6,
            _ => 7,
        };
        self.mask = (self.mask << 3) | cls3;
        let cls2 = match cls3 {
            1 | 2 | 5 => 1,
            3 => 2,
            0 | 4 => 0,
            _ => 3,
        };
        self.groups = (self.groups << 2) | cls2;
        let is_tok = b.is_ascii_alphanumeric() || b == b'_' || b >= 128;
        if is_tok {
            if !self.in_tok {
                self.tok[2] = self.tok[1];
                self.tok[1] = self.tok[0];
                self.tok[0] = 0;
                self.in_tok = true;
            }
            self.tok[0] = (self.tok[0] ^ b as u32).wrapping_mul(0x2C9E_D3A5).rotate_left(5) | 1;
        } else {
            if self.in_tok {
                self.gap[1] = self.gap[0];
                self.gap[0] = 0;
                self.in_tok = false;
                if !self.ltok_set {
                    self.ltok = self.tok[0];
                    self.ltok_set = true;
                }
            }
            if b != b' ' && b != b'\t' {
                self.gap[0] = (self.gap[0] ^ b as u32).wrapping_mul(0x1B87_3593).rotate_left(9) | 1;
            }
        }
        if b == 10 {
            self.ltok_set = false;
            self.ltok = 0;
            if (self.c4 >> 8) & 0xff == 10 || (self.c4 >> 8) & 0xffff == 0x0a0d {
                self.para = hash3(self.buf.len() as u32, 0, 0x9A);
            }
        }
        if (b == b':' || b == b'=') && (self.c4 >> 8) & 0xff != b as u32 && self.tok[0] != 0 {
            self.keyword = self.tok[0];
        }
        match b {
            b'(' | b'[' | b'{' | b'<' => {
                self.opened[self.nopen & 15] = b;
                self.nopen += 1;
            }
            b')' | b']' | b'}' | b'>' => self.nopen = self.nopen.saturating_sub(1),
            _ => {}
        }
        match b {
            b'(' | b'[' | b'{' => self.depth += 1,
            b')' | b']' | b'}' => self.depth = self.depth.saturating_sub(1),
            _ => {}
        }
        self.c0 = 1;
        self.bp = 0;
        self.nib = 1;
        if self.img.is_none() {
            self.byte_stats(b);
        }
        if let Some(t) = &mut self.tx {
            t.update(b, &self.buf, self.tok[0], self.gap[0], self.in_tok);
        }
        if let Some(x) = &mut self.cx {
            x.update(b, &self.buf);
        }
        {
            let n = self.buf.len();
            let b5 = if n >= 6 { self.buf[n - 6] } else { 0 };
            self.sxr = (self.sxr << 2) | ((b == b5) as u32) << 1 | (b == 0) as u32;
        }
        if let Some(x) = &mut self.net_il {
            x.update(&self.buf);
        }
        if let Some(x) = &mut self.pyc {
            x.update(&self.buf);
        }
        if let Some(x) = &mut self.tpm {
            x.update(b);
        }
        if let Some(x) = &mut self.num {
            x.update(b);
        }
        if let Some((x, x64)) = &mut self.x86 {
            x.update(b, *x64);
        }
        if let Some(h) = &mut self.arm {
            if self.buf.len() & 3 == 0 {
                h.rotate_right(1);
                h[0] = self.c4; // instruction word value
            }
        }
        if let Some(j) = &mut self.jp {
            j.push(b);
        }
        if let Some(s) = &mut self.m3 {
            s.push(b);
        }
        if let Some(t) = &mut self.ttf {
            t.update(b);
        }
        if let Some((ch, bps)) = self.aud {
            let n = self.buf.len();
            if n % bps == 0 {
                let c = (n / bps - 1) % ch;
                let mut u = 0u32;
                for k in 0..bps {
                    u = u << 8 | self.buf[n - bps + k] as u32;
                }
                self.aavg[c] = self.aavg[c] - (self.aavg[c] >> 4) + u.min(1 << 26);
                let h = &mut self.ahist[c];
                *h = [u, h[0], h[1], h[2]];
            }
        }
        self.mm.byte_update(&self.buf);
        if let Some(x) = &mut self.mm2 {
            x.byte_update(&self.buf);
        }
        if let Some(x) = &mut self.orc {
            x.byte_update(&self.buf);
        }
        self.streak = if self.byte_ok { self.streak + 1 } else { 0 };
        self.byte_ok = true;
        self.cruise = self.cr_on && self.streak >= CR_K && self.mm.length() >= CR_LEN;
        if !self.cruise {
            self.byte_context();
        }
    }

    #[inline(never)]
    fn advance_nibble(&mut self) {
        self.nib = 1;
        let nc = self.ctxs.len();
        let mut nh = [0u32; NCMAX];
        let mut nx = [0u32; NCMAX];
        let gang = self.ht.is_gang();
        for i in 0..nc {
            (nh[i], nx[i]) = self.nib_hash(i, self.c0);
            self.ht.prefetch(nh[i], nx[i]);
            if !gang {
                self.ht.prefetch_pend(i);
            }
        }
        for i in 0..nc {
            self.slot[i] = self.ht.find_i(nh[i], nx[i], i);
        }
    }

    /// Slot hash of context i's second nibble.
    #[inline(always)]
    pub(super) fn nib_hash(&self, i: usize, c0: u32) -> (u32, u32) {
        (hash3(self.hctx[i], c0, 0xA5), if self.big { hash3(self.hx[i], c0, 0x3C) } else { 0 })
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,bmi1,bmi2,lzcnt,popcnt")]
#[inline(never)]
unsafe fn update_v3(p: &mut Predictor, y: u32) {
    p.update_body::<true>(y)
}

#[inline(never)]
fn update_sc(p: &mut Predictor, y: u32) {
    p.update_body::<false>(y)
}

v3fn!(fn update_d(p: &mut Predictor, y: u32) => update_f);
#[inline(always)]
fn update_f<const V: bool>(p: &mut Predictor, y: u32) {
    #[cfg(target_arch = "x86_64")]
    if V {
        unsafe { update_v3(p, y) };
        return;
    }
    update_sc(p, y)
}

v3fn_chunk!(fn enc_bytes_d(p: &mut Predictor, enc: &mut crate::cm::coder::Encoder, data: &[u8]) => enc_bytes_f);
#[inline(always)]
fn enc_bytes_f<const V: bool>(p: &mut Predictor, enc: &mut crate::cm::coder::Encoder, data: &[u8]) {
    for &c in data {
        for i in (0..8).rev() {
            let bit = ((c >> i) & 1) as u32;
            enc.encode(bit, p.pr as u32);
            #[cfg(target_arch = "x86_64")]
            if V {
                unsafe { update_v3(p, bit) };
                continue;
            }
            update_sc(p, bit);
        }
    }
}

v3fn_chunk!(fn dec_bytes_d(p: &mut Predictor, dec: &mut crate::cm::coder::Decoder, out: &mut Vec<u8>, n: usize) => dec_bytes_f);
#[inline(always)]
fn dec_bytes_f<const V: bool>(p: &mut Predictor, dec: &mut crate::cm::coder::Decoder, out: &mut Vec<u8>, n: usize) {
    out.reserve(n);
    for _ in 0..n {
        let mut c = 0u32;
        for _ in 0..8 {
            let bit = dec.decode(p.pr as u32);
            #[cfg(target_arch = "x86_64")]
            if V {
                unsafe { update_v3(p, bit) };
                c = (c << 1) | bit;
                continue;
            }
            update_sc(p, bit);
            c = (c << 1) | bit;
        }
        out.push(c as u8);
    }
}
