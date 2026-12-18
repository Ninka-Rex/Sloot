//! One bit's prediction: slot lookups, sub-model inputs, mixer, APM chain.

use super::*;

/// Recency bucket (exp 081): 0 = never seen, else 1 + log2 of the distance, at most 15.
#[inline(always)]
fn rq(d: u32) -> usize {
    if d == 0 { 0 } else { (d.ilog2() as usize + 1).min(15) }
}

impl Predictor {
    #[inline(always)]
    pub(super) fn predict(&mut self) {
        self.predict_k::<false>();
    }

    #[inline(always)]
    pub(super) fn predict_k<const V: bool>(&mut self) {
        self.predict_pre::<V>();
        self.predict_post::<V>();
    }

    /// The first half of `predict` (selectors, context and order-0 inputs).
    #[inline(always)]
    fn predict_pre<const V: bool>(&mut self) {
        let nseq = self.ctxs.len();
        let m = &mut self.m1;
        let (c0, bp) = (self.c0, self.bp);
        // selectors first: their weight rows are prefetched while the inputs are computed
        // (selectors 3, 8, 11 depend on slot states and are set right after ctxin reads them once)
        let c1 = (self.c4 & 0xff) as usize;
        let img = self.img.is_some() || self.jp.is_some() || self.m3.is_some();
        m.select(0, self.mm.len_bucket());
        m.select(1, self.c0 as usize);
        m.select(2, if img { self.isel | self.bp as usize } else { c1 });
        // after the general selectors: the code model's four, the word predictor's, the two of the IL / bytecode model
        let nil = if self.pyc.is_some() || self.net_il.is_some() { 2 } else { 0 } + self.tpm.is_some() as usize;
        let nsel_g = self.m2_inputs - nil - if self.cx.is_some() { 4 } else { 0 };
        if bp == 0 {
            const CLS_LUT: [u8; 256] = {
                let mut t = [7u8; 256];
                let mut i = 0usize;
                while i < 256 {
                    t[i] = match i as u8 {
                        b'a'..=b'z' => 0,
                        b'A'..=b'Z' => 1,
                        b'0'..=b'9' => 2,
                        b' ' => 3,
                        10 | 13 | 9 => 4,
                        0 => 5,
                        0x80..=0xff => 6,
                        _ => 7,
                    };
                    i += 1;
                }
                t
            };
            let c2 = ((self.c4 >> 8) & 0xff) as usize;
            self.bc_cl = (CLS_LUT[c1] as usize * 8 + CLS_LUT[c2] as usize) * 8;
            self.bc_sel7 = hash3(self.c4 & 0xffff, 0, 99) as usize & 0xff00;
            self.bc_col63 = (self.buf.len() - self.line0).min(63) * 8;
            self.bc_rc = if self.rlen > 0 { ((self.buf.len() % self.rlen).min(127) + 1) * 8 } else { 0 };
            self.bc_a3 = hash3(self.c4 & 0xff_ffff, 0, 77) as usize & 0xff00;
            self.bc_a5 = hash3(self.c4 & 0xffff, 0, 91) as usize & 0xff00;
            if let Some(x) = &self.cx {
                let fr = x.frame();
                self.bc_a10 = hash3(fr[0], fr[1].min(15) | x.lex << 4 | (x.in_tok as u32) << 8, 0x99) as usize & 0xff00;
            }
        }
        if nsel_g > 4 {
            let c2 = ((self.c4 >> 8) & 0xff) as usize;
            let bp = self.bp as usize;
            m.select(4, (self.bc_cl + bp) * 4 + (self.rlen > 0) as usize * 2 + (self.mm.len_bucket() > 0) as usize);
            m.select(5, c2 * 4 + (bp >> 1));
            m.select(6, c1 * 8 + bp);
            m.select(7, self.bc_sel7 | self.c0 as usize);
            m.select(9, (self.word0 as usize & 0x1ff) * 8 + bp);
            m.select(10, ((self.c4 >> 16) & 0xff) as usize * 8 + bp);
            m.select(12, self.bc_col63 + bp);
            m.select(13, (self.mm.expected_byte() as usize & 0x1ff) * 8 + bp);
            m.select(14, ((self.depth.min(7) * 8 + self.indent.min(7)) as usize) * 8 + bp);
            m.select(15, self.bc_rc + bp);
            {
                // bit position x top bits of c1 and c2 x top bits of the partial byte
                let (c2, c3) = (((self.c4 >> 8) & 0xff) as usize, ((self.c4 >> 16) & 0xff) as usize);
                let v = if bp == 0 {
                    c3 >> 7 | (c2 >> 6) << 2 | (c1 & 0xf0)
                } else {
                    let c = (self.c0 as usize) << (8 - bp);
                    bp.min(5) << 8 | c1 >> 5 | (c2 >> 5) << 3 | (c & 192)
                };
                m.select(16, v.min(1535));
            }
            m.select(17, (self.mask as usize & 0x1ff) * 8 + bp);
            // 4-byte structures: position mod 4 x (byte == byte 5 back, byte == 0) of the last 4 bytes
            m.select(18, (self.buf.len() & 3) << 8 | (self.sxr & 0xff) as usize);
        }
        if let Some(x) = &self.cx {
            m.select(nsel_g, ((x.agree as usize & 15) * 3 + x.lclass() as usize) * 8 + self.bp as usize);
            m.select(nsel_g + 1, x.ls_sel() * 8 + self.bp as usize);
            let fr = x.frame();
            let op = match fr[3] as u8 { b'(' => 1, b'[' => 2, b'{' => 3, _ => 0 };
            m.select(nsel_g + 2, (((op * 4 + fr[1].min(3) as usize) * 2 + x.in_tok as usize) * 3 + x.lclass() as usize) * 8 + self.bp as usize);
            let tl = if x.in_tok { (self.c4 & 0xff != 0) as usize + x.toklen().min(6) as usize } else { 0 };
            let cl = (self.mask & 7) as usize;
            m.select(nsel_g + 3, ((tl * 8 + cl) * 3 + x.lclass() as usize) * 8 + self.bp as usize);
        }
        let mut j = self.m2_inputs - nil;
        if let Some(x) = &self.tpm {
            m.select(j, x.sel(self.bp));
            j += 1;
        }
        if let Some(x) = &self.pyc {
            m.select(j, x.sel(0, self.bp));
            m.select(j + 1, x.sel(1, self.bp));
        }
        if let Some(x) = &self.net_il {
            m.select(j, x.sel(0, self.bp));
            m.select(j + 1, x.sel(1, self.bp));
        }
        let i2 = (((self.c4 & 0xffff) as usize) << 8 | c0 as usize) & 0x3f_ffff;
        self.d2f.prefetch(i2);
        self.d2s.prefetch(i2);
        self.mm.prefetch(c0, bp, self.c4 & 0xff);
        if let Some(x) = &self.mm2 {
            x.prefetch(c0, bp, self.c4 & 0xff);
        }
        let (known, nz8) = if nseq > 0 {
            let nb = self.bhn.min(nseq);
            let xs = m.tail(ctxin::count(nseq, nb));
            let src = ctxin::Src { slots: self.ht.bytes(), slot: &self.slot, nib: self.nib, run: &self.run, hb: &self.hb, n: nseq, nb, bp, c0 };
            let (t, stride, cx) = self.sm.parts();
            let mut sm = ctxin::Map { t, stride, cx };
            let (t, stride, cx) = self.rsm.parts();
            let mut rsm = ctxin::Map { t, stride, cx };
            let (t, stride, cx) = self.bsm.parts();
            let mut bsm = ctxin::Map { t, stride, cx };
            // the AVX2 gathers take i32 byte offsets into the slot table: a table of 2^31 bytes or more (over 2^24
            // buckets, tbmax 25+) wrapped them negative and read outside it (exp 136: Max round-trip failures)
            #[cfg(target_arch = "x86_64")]
            if V {
                unsafe { ctxin::avx2(&src, &mut sm, &mut rsm, &mut bsm, xs) }
            } else {
                ctxin::scalar(&src, &mut sm, &mut rsm, &mut bsm, xs)
            }
            #[cfg(not(target_arch = "x86_64"))]
            ctxin::scalar(&src, &mut sm, &mut rsm, &mut bsm, xs)
        } else {
            (0, 0)
        };
        m.select(3, known * 8 + self.bp as usize);
        if nsel_g > 4 {
            let kb = (nz8 & 0x3f) as usize;
            m.select(8, kb * 16 + self.bp as usize * 2 + (self.mm.len_bucket() > 0) as usize);
            let ord = (nz8 & self.ord_mask).count_ones() as usize;
            m.select(11, (ord.min(8) * 4 + (c1 >> 6)) * 8 + self.bp as usize);
        }
        let st0 = stretch(self.o0.p(self.c0 as usize));
        m.add(st0);
        let i1 = ((self.c4 & 0xff) as usize) << 8 | c0 as usize;
        let i2 = ((self.c4 & 0xffff) as usize) << 8 | c0 as usize;
        for p in [self.d1f.p(i1), self.d1s.p(i1), self.d2f.p(i2 & 0x3f_ffff), self.d2s.p(i2 & 0x3f_ffff)] {
            m.add(stretch(p));
        }
    }

    #[inline(always)]
    fn predict_post<const V: bool>(&mut self) {
        let m = &mut self.m1;
        let (c0, bp) = (self.c0, self.bp);
        if let Some(px) = &mut self.ppmx {
            let p = px.p12(c0, bp);
            let st = stretch(p);
            m.add(st);
            m.add((p - 2048) >> 2);
            // the same, only where PPM found a long context (high order: usually deterministic)
            m.add(if px.top_ord() >= 5 { st } else { 0 });
        }
        self.mm.predict(m, self.c0, self.bp, self.c4 & 0xff);
        for d in self.dmc.iter_mut() {
            let (p, conf) = d.predict_conf();
            let st = stretch(p);
            m.add(st);
            m.add((st * conf) >> 3);
        }
        if let Some(x) = &mut self.mm2 {
            x.predict(m, self.c0, self.bp, self.c4 & 0xff);
        }
        if let Some(x) = &mut self.orc {
            x.predict(m, self.c0, self.bp);
        }
        if let Some(x) = &mut self.cx {
            x.inputs(m, &self.buf, self.c0, self.bp);
        }
        if let Some(x) = &mut self.net_il {
            x.inputs(m, self.c0, self.bp);
        }
        if let Some(x) = &mut self.pyc {
            x.inputs(m, self.c0, self.bp);
        }
        if let Some(x) = &mut self.tpm {
            x.inputs(m, self.c0, self.bp);
        }
        if let Some(x) = &mut self.num {
            x.inputs(m, self.c0, self.bp);
        }
        m.add(256);
        let c1 = (self.c4 & 0xff) as usize;
        let img = self.img.is_some() || self.jp.is_some() || self.m3.is_some();
        if self.rsw > 0 {
            m.select(self.rsw, rq(self.wdist) << 8 | self.c0 as usize);
        }
        // Precompute APM contexts and prefetch their rows so L3/DRAM latency overlaps with m1/mid/comb mixing
        let c0u = self.c0 as usize;
        let a2c = c0u | if img { self.ipred as usize } else { c1 } << 8;
        let a3c = if img { (self.isel << 8) | c0u } else { self.bc_a3 | c0u };
        let mst = if self.mm.active { (self.mm.len_bucket().min(31) * 2 + self.mm.bit as usize) + 1 } else { 0 };
        let a4c = mst << 8 | c0u;
        let a5c = self.bc_a5 | c0u;
        self.a2.prefetch(a2c);
        self.a3.prefetch(a3c);
        self.a4.prefetch(a4c);
        self.a5.prefetch(a5c);
        let (a9c, a10c) = if let Some(x) = &self.cx {
            let c9 = x.ls_sel() << 8 | c0u;
            let c10 = self.bc_a10 | c0u;
            if let Some(a) = &self.a9 {
                a.prefetch(c9);
            }
            if let Some(a) = &self.a10 {
                a.prefetch(c10);
            }
            (c9, c10)
        } else {
            (0, 0)
        };
        let nsel = self.m2_inputs;
        if self.mx3 {
            for i in 0..nsel {
                self.mid.select(i, self.m1.sel[i]);
            }
        }
        self.m1.mix_k::<V>();
        let pm = if self.mx3 {
            for i in 0..nsel {
                self.mid.add(self.m1.out[i]);
            }
            self.mid.mix_k::<V>();
            for i in 0..nsel {
                self.comb.add(self.mid.out[i]);
            }
            for i in 0..nsel {
                self.comb.add(self.m1.out[i]);
            }
            self.comb.add(256);
            self.comb.select(0, self.bp as usize);
            self.comb.mix_k::<V>();
            squash16(self.comb.out[0])
        } else {
            for i in 0..nsel {
                self.m2.add(self.m1.out[i]);
            }
            self.m2.select(0, self.bp as usize);
            self.m2.mix_k::<V>();
            squash16(self.m2.out[0])
        };
        let s_apm = stretch(pm >> 4) + 2048;
        let (lo, w) = ((s_apm >> 7) as usize, s_apm & 127);
        let p1 = self.a1.p_lw(lo, w, c0u);
        let p2 = self.a2.p_lw(lo, w, a2c);
        let p3 = self.a3.p_lw(lo, w, a3c);
        // match-state SSE and order-2 SSE, then a small learned mixer over all refined estimates
        let p4 = self.a4.p_lw(lo, w, a4c);
        let p5 = self.a5.p_lw(lo, w, a5c);
        let st = |p: i32| stretch((p >> 4).clamp(1, 4095));
        for p in [pm, p1, p2, p3, p4, p5] {
            self.fm.add(st(p));
        }
        if self.cx.is_some() {
            if let Some(a) = &mut self.a9 {
                let p9 = a.p_lw(lo, w, a9c);
                self.fm.add(st(p9));
            }
            if let Some(a) = &mut self.a10 {
                let p10 = a.p_lw(lo, w, a10c);
                self.fm.add(st(p10));
            }
        }
        let f = &mut self.fm;
        f.add(256);
        f.select(0, c0u);
        f.select(1, mst.min(63) * 2 + (self.bp as usize > 3) as usize);
        // code: a third final weight set by line state
        let mixed = if let Some(x) = &self.cx {
            f.select(2, x.ls_sel() * 2 + (self.bp as usize > 3) as usize);
            f.mix_k::<V>();
            (f.out[0] + f.out[1] + f.out[2]) / 3
        } else {
            f.mix_k::<V>();
            (f.out[0] + f.out[1]) / 2
        };
        self.pr = squash16(mixed).clamp(1, 65535);
    }

    pub(super) fn cruise_predict(&mut self) {
        self.cr_idx = if self.mm.peek(self.c0, self.bp) {
            512 + (self.mm.len_bucket().min(31) * 8 + self.bp as usize) * 2 + self.mm.bit as usize
        } else {
            self.c0 as usize
        };
        self.pr = ((self.cr_t[self.cr_idx] >> 16) as i32).clamp(1, 65535);
    }
}
