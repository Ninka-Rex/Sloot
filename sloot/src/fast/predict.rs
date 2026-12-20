//! One bit: predict, update, and the per-byte state.

use super::*;

impl Model {
    /// Prepare byte-level state at `bpos == 0` (record column, image channel, cruise decision).
    #[inline(always)]
    pub(super) fn begin_byte(&mut self) {
        self.rcol = if self.rlen > 1 { (self.buf.len() % self.rlen) & 7 } else { 0 };
        self.icol = if self.iv2 {
            let p = self.buf.len();
            match self.img.map_or(1, |i| i.1) {
                1 => 0,
                2 => p & 1,
                4 => p & 3,
                c => (p % c) & 3,
            }
        } else {
            0
        };
        if self.cr_len > 0 {
            self.cr = self.mlen >= self.cr_len && self.streak >= self.cr_k && (self.cr_p == 0 || {
                let e = (self.mexp >> 7) & 1;
                let lb = (self.mlen.min(31)) * 2 + e as usize;
                let q = self.mm.p(lb);
                (if e == 1 { q } else { 4095 - q }) >= self.cr_p
            });
        }
    }

    /// Encode one whole byte in cruise mode (bit-exact with 8 `p_cruise`/`update_cruise` steps).
    #[inline(always)]
    pub(super) fn enc_cruise_byte(&mut self, e: &mut Encoder, c: u8) {
        let c1_base = ((self.c4 & 0xFF) as usize) << 8;
        let mexp = self.mexp as u8;
        let mlen_base = self.mlen.min(31) * 2;
        let mut c0 = 1u32;
        let mut matching = self.mlen > 0;
        let mut o2 = self.o2.as_mut();
        let o2_base = self.o2_base;
        if matching && c == mexp {
            for k in (0..8).rev() {
                let y = (c >> k) as u32 & 1;
                let lb = mlen_base + y as usize;
                let p = ((self.mm.p(lb) << 4).clamp(32, 65535 - 32)) as u32;
                e.encode(y, p);
                self.o1.up(c1_base | c0 as usize, y);
                if let Some(o2) = o2.as_deref_mut() {
                    o2.up(o2_base | c0 as usize, y);
                }
                self.mm.up(lb, y);
                c0 = c0 << 1 | y;
            }
            self.mact = true;
            self.sel2 = mlen_base + (c as usize & 1);
        } else {
            for k in (0..8).rev() {
                let y = (c >> k) as u32 & 1;
                let mact = matching && (((mexp as u32 | 0x100) >> k) >> 1 == c0);
                let (p12, lb) = if mact {
                    let ev = (mexp >> k) as usize & 1;
                    let lb = mlen_base + ev;
                    (self.mm.p(lb), lb)
                } else {
                    matching = false;
                    (self.o1.p(c1_base | c0 as usize), 0)
                };
                let p = ((p12 << 4).clamp(32, 65535 - 32)) as u32;
                e.encode(y, p);
                self.o1.up(c1_base | c0 as usize, y);
                if let Some(o2) = o2.as_deref_mut() {
                    o2.up(o2_base | c0 as usize, y);
                }
                if mact {
                    self.mm.up(lb, y);
                    self.sel2 = lb;
                }
                self.mact = mact;
                c0 = c0 << 1 | y;
            }
            if !matching {
                self.mlen = 0;
            }
        }
        self.c0 = c0;
        self.bpos = 8;
        self.byte_done();
    }

    /// Decode one whole byte in cruise mode (bit-exact with 8 `p_cruise`/`update_cruise` steps).
    #[inline(always)]
    pub(super) fn dec_cruise_byte(&mut self, d: &mut Decoder) -> u8 {
        let c1_base = ((self.c4 & 0xFF) as usize) << 8;
        let mexp = self.mexp as u8;
        let mlen_base = self.mlen.min(31) * 2;
        let mut c0 = 1u32;
        let mut matching = self.mlen > 0;
        let mut o2 = self.o2.as_mut();
        let o2_base = self.o2_base;
        let mut mact = false;
        let mut sel2 = 0;
        for k in (0..8).rev() {
            let (p12, lb) = if matching {
                let ev = (mexp >> k) as usize & 1;
                let lb = mlen_base + ev;
                mact = true;
                sel2 = lb;
                (self.mm.p(lb), lb)
            } else {
                mact = false;
                (self.o1.p(c1_base | c0 as usize), 0)
            };
            let p = ((p12 << 4).clamp(32, 65535 - 32)) as u32;
            let y = d.decode(p);
            self.o1.up(c1_base | c0 as usize, y);
            if let Some(o2) = o2.as_deref_mut() {
                o2.up(o2_base | c0 as usize, y);
            }
            if mact {
                self.mm.up(lb, y);
                if y != (mexp >> k) as u32 & 1 {
                    matching = false;
                }
            }
            c0 = c0 << 1 | y;
        }
        if !matching {
            self.mlen = 0;
        }
        self.mact = mact;
        self.sel2 = sel2;
        self.c0 = c0;
        self.bpos = 8;
        self.byte_done();
        (c0 & 0xFF) as u8
    }

    #[inline(always)]
    pub(super) fn p_k_body<const V: bool>(&mut self) -> u32 {
        if self.cr {
            return self.p_cruise();
        }
        let ti = self.tree();
        {
            let n = self.n;
            let t = &self.t[..];
            let sm = &self.sm.t[..];
            debug_assert!(sm.len() >= n * 256 && self.tmask < t.len());
            let slot = &self.slot[..n];
            let x = &mut self.x[..n];
            for i in 0..n {
                // SAFETY: slot[i] <= tmask < t.len(), ti in 1..=15; sm[i*256 + 0] is never updated and
                // stays 1<<31 (p12=2048, stretch(2048)==0), so the branchless lookup is bit-exact.
                let s = unsafe { *t.get_unchecked(*slot.get_unchecked(i)).get_unchecked(ti) };
                // SAFETY: i < n, s < 256: below n * 256 <= sm.len()
                x[i] = stretch((unsafe { *sm.get_unchecked(i * 256 + s as usize) } >> 20) as i32);
            }
        }
        let c1 = (self.c4 & 0xFF) as usize;
        // Prefetch a2 / a3 and mx2 / mx3 weight rows before the mixer dot products so L2/L3 latency overlaps,
        // and reuse the computed APM / mixer selectors below instead of recomputing them.
        let mut a2c_pre = 0usize;
        let mut a3c_pre = 0usize;
        let mut sel2_pre = 0usize;
        let mut sel3_pre = 0usize;
        if self.rev >= 13 {
            a2c_pre = if self.iv2 { (self.ilp as usize) << 8 | self.c0 as usize } else { c1 << 8 | self.c0 as usize };
            let p2 = self.a2.t.as_ptr().wrapping_add(a2c_pre * 33);
            crate::cm::prefetch(p2 as *const u8);
            crate::cm::prefetch(p2.wrapping_add(16) as *const u8);
            if let Some(a3) = &self.a3 {
                a3c_pre = if self.iv2 { (self.ipred as usize) << 8 | self.c0 as usize } else { self.a3_base | self.c0 as usize };
                let p3 = a3.t.as_ptr().wrapping_add(a3c_pre * 33);
                crate::cm::prefetch(p3 as *const u8);
                crate::cm::prefetch(p3.wrapping_add(16) as *const u8);
            }
            let ml_pre = if self.mlen == 0 { 0 } else if self.mlen < 16 { 1 } else if self.mlen < 32 { 2 } else { 3 };
            let s1_pre = (if self.jp.is_some() || self.m3.is_some() || self.au.is_some() {
                self.jsel
            } else if self.iv2 {
                self.eq
            } else {
                ml_pre * 4 + (c1 >> 6)
            }) * 256 + self.c0 as usize;
            let pw1 = self.mx.w.as_ptr().wrapping_add(s1_pre * self.mx.n) as *const u8;
            crate::cm::prefetch(pw1);
            if self.mx.n > 16 {
                crate::cm::prefetch(pw1.wrapping_add(64));
            }
            if let Some(m3) = &self.mx3 {
                let c2 = (self.c4 >> 8 & 0xFF) as usize;
                sel3_pre = (if self.iv2 { (self.ipred as usize) >> 4 } else { c2 >> 4 }) * 256 + self.c0 as usize;
                let pw3 = m3.w.as_ptr().wrapping_add(sel3_pre * m3.n) as *const u8;
                crate::cm::prefetch(pw3);
                if m3.n > 16 {
                    crate::cm::prefetch(pw3.wrapping_add(64));
                }
            }
            if let Some(m2) = &self.mx2 {
                if self.arm.is_none() {
                    sel2_pre = (if self.iv2 {
                        self.icol * 2 + (self.eq > 4) as usize
                    } else if self.ext & 4 != 0 {
                        (self.cls as usize) & 7
                    } else if self.rlen > 1 {
                        self.rcol
                    } else {
                        c1 >> 5
                    }) * 256 + self.c0 as usize;
                    let pw2 = m2.w.as_ptr().wrapping_add(sel2_pre * m2.n) as *const u8;
                    crate::cm::prefetch(pw2);
                    if m2.n > 16 {
                        crate::cm::prefetch(pw2.wrapping_add(64));
                    }
                }
            }
        }
        self.x[self.n] = stretch(self.o1.p(c1 << 8 | self.c0 as usize));
        // match
        let mut lb = 0;
        if self.mlen > 0 {
            let pb = (self.mexp | 0x100) >> (7 - self.bpos);
            if pb >> 1 == self.c0 {
                let e = pb & 1;
                lb = (self.mlen.min(31)) * 2 + e as usize;
                let st = stretch(self.mm.p(lb));
                self.x[self.n + 1] = st;
                self.x[self.n + 2] = if e == 1 { (self.mlen.min(32) as i32) << 5 } else { -((self.mlen.min(32) as i32) << 5) };
            } else {
                self.mlen = 0;
                self.x[self.n + 1] = 0;
                self.x[self.n + 2] = 0;
            }
        } else {
            self.x[self.n + 1] = 0;
            self.x[self.n + 2] = 0;
        }
        self.sel2 = lb;
        self.mact = lb > 0;
        if let Some(m) = &mut self.m2 {
            m.act = false;
            let (mut a, mut b) = (0, 0);
            if m.len > 0 {
                let pb = (m.exp | 0x100) >> (7 - self.bpos);
                if pb >> 1 == self.c0 {
                    let e = (pb & 1) as usize;
                    let lq = (usize::BITS - (m.len / m.min).leading_zeros()).min(15) as usize;
                    m.sel = lq * 2 + e;
                    m.act = true;
                    a = stretch(m.sm.p(m.sel));
                    b = if e == 1 { (lq as i32) << 7 } else { -((lq as i32) << 7) };
                } else {
                    m.len = 0;
                }
            }
            self.x[m.base] = a;
            self.x[m.base + 1] = b;
        }
        if let Some(o2) = &self.o2 {
            self.x[self.nx - 2] = stretch(o2.p(self.o2_base | self.c0 as usize));
        }
        if self.rev >= 13 {
            self.x[self.nx - 1] = 256;
        }
        let ml = if self.mlen == 0 { 0 } else if self.mlen < 16 { 1 } else if self.mlen < 32 { 2 } else { 3 };
        let sel = if self.jp.is_some() || self.m3.is_some() || self.au.is_some() {
            self.jsel
        } else if self.iv2 {
            self.eq
        } else if self.rev >= 13 {
            ml * 4 + (c1 >> 6)
        } else {
            ml
        };
        let s;
        let sel1 = sel * 256 + self.c0 as usize;
        // the second mixer's weight set: channel and flatness (images), byte position (ARM64),
        // byte class (text/code), record column (structured), else the last byte
        let sel2 = if self.rev >= 13 && self.mx2.is_some() && self.arm.is_none() {
            sel2_pre
        } else {
            (if self.iv2 {
                self.icol * 2 + (self.eq > 4) as usize
            } else if self.arm.is_some() {
                (self.buf.len() & 3) * 2 + (ml > 0) as usize
            } else if self.rev >= 13 && self.ext & 4 != 0 {
                (self.cls as usize) & 7
            } else if self.rev >= 13 && self.rlen > 1 {
                self.rcol
            } else {
                c1 >> 5
            }) * 256
                + self.c0 as usize
        };
        if let (Some(m2), Some(m3), Some(fm)) = (&mut self.mx2, &mut self.mx3, &mut self.fm) {
            let sel3 = if self.rev >= 13 {
                sel3_pre
            } else {
                ((self.c4 >> 8 & 0xFF) as usize >> 4) * 256 + self.c0 as usize
            };
            let n = self.mx.n;
            #[cfg(target_arch = "x86_64")]
            let fused = V && n >= 8 && m2.n == n && m3.n == n;
            #[cfg(not(target_arch = "x86_64"))]
            let fused = false;
            if fused {
                #[cfg(target_arch = "x86_64")]
                {
                    self.mx.sel_idx = sel1;
                    m2.sel_idx = sel2;
                    m3.sel_idx = sel3;
                    self.mx.sel = sel1 * n;
                    m2.sel = sel2 * n;
                    m3.sel = sel3 * n;
                    let g = (&self.mx.g[..n], &m2.g[..n], &m3.g[..n]);
                    let (d1, d2, d3) = unsafe { mx_dot3_k(&self.x[..n], &self.mx.w[self.mx.sel..self.mx.sel + n], &m2.w[m2.sel..m2.sel + n], &m3.w[m3.sel..m3.sel + n], g) };
                    let s1 = (d1 >> 4).clamp(-2047, 2047);
                    let s2 = (d2 >> 4).clamp(-2047, 2047);
                    let s3 = (d3 >> 4).clamp(-2047, 2047);
                    self.mx.pr = squash16(s1) >> 4;
                    m2.pr = squash16(s2) >> 4;
                    m3.pr = squash16(s3) >> 4;
                    self.sx[..3].copy_from_slice(&[s1, s2, s3]);
                }
            } else {
                let s1 = self.mx.mix_k::<V>(&self.x, sel1);
                let s2 = m2.mix_k::<V>(&self.x, sel2);
                let s3 = m3.mix_k::<V>(&self.x, sel3);
                self.sx[..3].copy_from_slice(&[s1, s2, s3]);
            }
            let nf = if let Some(t) = &mut self.ens {
                self.sx[3] = stretch((t.p() >> 4) as i32);
                4
            } else {
                3
            };
            // (the final mixer has four groups of 256 sets: lexical state on code, match-length bucket elsewhere)
            let fsel = if let Some(x) = self.cdx.as_ref() {
                match x.lex { 0 => 0, 1 | 2 => 1, _ => 2 }
            } else if self.rev >= 13 {
                ml
            } else {
                0
            } * 256 + self.c0 as usize;
            s = fm.mix_k::<V>(&self.sx[..nf], fsel);
        } else if let Some(m2) = &mut self.mx2 {
            let n = self.mx.n;
            #[cfg(target_arch = "x86_64")]
            let fused = V && n >= 8 && m2.n == n;
            #[cfg(not(target_arch = "x86_64"))]
            let fused = false;
            if fused {
                #[cfg(target_arch = "x86_64")]
                {
                    self.mx.sel_idx = sel1;
                    m2.sel_idx = sel2;
                    self.mx.sel = sel1 * n;
                    m2.sel = sel2 * n;
                    let (d1, d2) = unsafe { mx_dot2_k(&self.x[..n], &self.mx.w[self.mx.sel..self.mx.sel + n], &m2.w[m2.sel..m2.sel + n], &self.mx.g[..n], &m2.g[..n]) };
                    let s1 = (d1 >> 4).clamp(-2047, 2047);
                    let s2 = (d2 >> 4).clamp(-2047, 2047);
                    self.mx.pr = squash16(s1) >> 4;
                    m2.pr = squash16(s2) >> 4;
                    s = (s1 + s2) >> 1;
                }
            } else {
                let s1 = self.mx.mix_k::<V>(&self.x, sel1);
                let s2 = m2.mix_k::<V>(&self.x, sel2);
                s = (s1 + s2) >> 1;
            }
        } else {
            s = self.mx.mix_k::<V>(&self.x, sel1);
        }
        let p16 = squash16(s);
        let s_apm = stretch(p16 >> 4) + 2048;
        let (lo, w) = ((s_apm >> 7) as usize, s_apm & 127);
        let a1c = if self.mact {
            // match state: length bucket and predicted bit, with the partial byte (mlen >= 5 => slots 11..=32)
            let e = (self.x[self.n + 2] > 0) as usize;
            256 + ((self.mlen.min(15) * 2 + e) << 8 | self.c0 as usize)
        } else if self.rev >= 13 {
            // slots 0..8 are disjoint from mlen >= 5 (slots 11..=32): give non-match bits an 8-way context
            let g = if self.iv2 {
                self.eq.min(7)
            } else if self.ext & 4 != 0 {
                (self.cls as usize) & 7
            } else if self.rlen > 1 {
                self.rcol
            } else {
                ((self.c4 >> 8 & 0xFF) as usize) >> 5
            };
            (g << 8) | self.c0 as usize
        } else {
            self.c0 as usize
        };
        let pa = self.a1.p_lw(lo, w, a1c);
        let p = if self.rev >= 13 {
            let pb = self.a2.p_lw(lo, w, a2c_pre);
            let st = |q: i32| stretch(q >> 4);
            if let Some(a3) = &mut self.a3 {
                let pc = a3.p_lw(lo, w, a3c_pre);
                squash16((s + st(pa) + 2 * st(pb) + 2 * st(pc)) / 6)
            } else {
                squash16((s + st(pa) + 2 * st(pb)) >> 2)
            }
        } else {
            let h2 = ((c1 << 8 | self.c0 as usize) ^ ((self.c4 >> 8 & 0xFF) as usize) << 4) & 0xFFFF;
            let h2 = if self.iv2 { (self.ilp as usize) << 8 | self.c0 as usize } else { h2 };
            let a2c = if self.lvl == 2 { h2 } else { c1 << 8 | self.c0 as usize };
            let pb = self.a2.p_lw(lo, w, a2c);
            (p16 + pa + 2 * pb) >> 2
        };
        self.pr = p;
        (p.clamp(32, 65535 - 32)) as u32
    }

    /// Cruise: the match model's map alone while the match holds, then order 1 for the rest of the byte.
    pub(super) fn p_cruise(&mut self) -> u32 {
        let c1 = (self.c4 & 0xFF) as usize;
        self.mact = false;
        let p12 = if self.mlen > 0 && ((self.mexp | 0x100) >> (7 - self.bpos)) >> 1 == self.c0 {
            let e = ((self.mexp | 0x100) >> (7 - self.bpos)) & 1;
            let lb = (self.mlen.min(31)) * 2 + e as usize;
            self.sel2 = lb;
            self.mact = true;
            self.mm.p(lb)
        } else {
            self.mlen = 0;
            self.o1.p(c1 << 8 | self.c0 as usize)
        };
        let p = p12 << 4;
        self.pr = p;
        (p.clamp(32, 65535 - 32)) as u32
    }

    pub(super) fn update_cruise(&mut self, y: u32) {
        let c1 = (self.c4 & 0xFF) as usize;
        self.o1.up(c1 << 8 | self.c0 as usize, y);
        if let Some(o2) = &mut self.o2 {
            o2.up(self.o2_base | self.c0 as usize, y);
        }
        if self.mact {
            self.mm.up(self.sel2, y);
        }
        self.c0 = self.c0 << 1 | y;
        self.bpos += 1;
        if self.bpos == 8 {
            self.byte_done();
        }
    }

    #[inline(always)]
    pub(super) fn tree(&self) -> usize {
        // index 1..15 inside the nibble bucket
        let bits = self.bpos & 3;
        ((1u32 << bits) | (self.c0 & ((1 << bits) - 1))) as usize
    }

    #[inline(always)]
    pub(super) fn update_k<const V: bool>(&mut self, y: u32) {
        if self.cr {
            return self.update_cruise(y);
        }
        // the ensemble's helper starts on the next bit while this model learns
        if let Some(t) = &mut self.ens {
            t.update(y);
        }
        let ti = self.tree();
        // exp 186: the same loop with the slices hoisted and the bounds checked once (slots are table indices, sm
        // rows are 256 per context): ~17 cycles per context before
        {
            let n = self.n;
            let t = &mut self.t[..];
            let sm = &mut self.sm.t[..];
            let lim = self.sm.limit;
            let yv = (y as i64) << 22;
            debug_assert!(sm.len() >= n * 256 && self.tmask < t.len());
            let slot = &self.slot[..n];
            for i in 0..n {
                // SAFETY: slot[i] <= tmask < t.len(), ti in 1..=15
                let cell = unsafe { t.get_unchecked_mut(*slot.get_unchecked(i)).get_unchecked_mut(ti) };
                let s = *cell;
                if s != 0 {
                    // SAFETY: i < n and s < 256, so the index is below n * 256 <= sm.len()
                    let e = unsafe { sm.get_unchecked_mut(i * 256 + s as usize) };
                    let c = *e & 1023;
                    let q = (*e >> 10) as i64;
                    let np = q + ((yv - q) * unsafe { *DT.get_unchecked(c as usize) } as i64 >> 16);
                    *e = ((np as u32) << 10) | (c + (c < lim) as u32);
                }
                *cell = next(s, y);
            }
        }
        let c1 = (self.c4 & 0xFF) as usize;
        self.o1.up(c1 << 8 | self.c0 as usize, y);
        if let Some(o2) = &mut self.o2 {
            o2.up(self.o2_base | self.c0 as usize, y);
        }
        if self.mact {
            self.mm.up(self.sel2, y);
        }
        if let Some(m) = &mut self.m2 {
            if m.act {
                m.sm.up(m.sel, y);
            }
        }
        if let (Some(m2), Some(m3), Some(fm)) = (&mut self.mx2, &mut self.mx3, &mut self.fm) {
            let n = self.mx.n;
            #[cfg(target_arch = "x86_64")]
            let fused = V && n >= 8 && m2.n == n && m3.n == n;
            #[cfg(not(target_arch = "x86_64"))]
            let fused = false;
            if fused {
                #[cfg(target_arch = "x86_64")]
                {
                    let yi = (y as i32) << 12;
                    let e1 = self.mx.scaled_err(y);
                    let e2 = m2.scaled_err(y);
                    let e3 = m3.scaled_err(y);
                    let (g1, g2, g3) = (yi - self.mx.pr, yi - m2.pr, yi - m3.pr);
                    unsafe {
                        mx_upd3_wg_k(
                            &self.x[..n],
                            &mut self.mx.w[self.mx.sel..self.mx.sel + n],
                            &mut self.mx.g[..n],
                            &mut m2.w[m2.sel..m2.sel + n],
                            &mut m2.g[..n],
                            &mut m3.w[m3.sel..m3.sel + n],
                            &mut m3.g[..n],
                            (e1, e2, e3),
                            (g1, g2, g3),
                        );
                    }
                }
            } else {
                self.mx.up_k::<V>(&self.x, y);
                m2.up_k::<V>(&self.x, y);
                m3.up_k::<V>(&self.x, y);
            }
            let nf = 3 + self.ens.is_some() as usize;
            fm.up_k::<V>(&self.sx[..nf], y);
        } else if let Some(m2) = &mut self.mx2 {
            let n = self.mx.n;
            #[cfg(target_arch = "x86_64")]
            let fused = V && n >= 8 && m2.n == n;
            #[cfg(not(target_arch = "x86_64"))]
            let fused = false;
            if fused {
                #[cfg(target_arch = "x86_64")]
                {
                    let yi = (y as i32) << 12;
                    let e1 = self.mx.scaled_err(y);
                    let e2 = m2.scaled_err(y);
                    let (ge1, ge2) = (yi - self.mx.pr, yi - m2.pr);
                    unsafe {
                        mx_upd2_wg_k(
                            &self.x[..n],
                            &mut self.mx.w[self.mx.sel..self.mx.sel + n],
                            &mut self.mx.g[..n],
                            &mut m2.w[m2.sel..m2.sel + n],
                            &mut m2.g[..n],
                            e1,
                            ge1,
                            e2,
                            ge2,
                        );
                    }
                }
            } else {
                self.mx.up_k::<V>(&self.x, y);
                m2.up_k::<V>(&self.x, y);
            }
        } else {
            self.mx.up_k::<V>(&self.x, y);
        }
        self.a1.up(y);
        self.a2.up(y);
        if let Some(a3) = &mut self.a3 {
            a3.up(y);
        }
        self.end_bit(y)
    }

    /// The bit is learned: move on in the byte (the second nibble's buckets at bit 4, the next byte's after bit 7).
    #[inline(always)]
    pub(super) fn end_bit(&mut self, y: u32) {
        self.c0 = self.c0 << 1 | y;
        self.bpos += 1;
        if self.bpos == 8 {
            self.byte_done();
        } else if self.bpos >= 4 {
            if let Some(o2) = &self.o2 {
                crate::cm::prefetch(o2.t.as_ptr().wrapping_add(self.o2_base | self.c0 as usize) as *const u8);
            }
            if self.bpos == 4 {
                self.find_slots();
            }
        }
    }

    pub(super) fn byte_done(&mut self) {
        let c = (self.c0 & 0xFF) as u8;
        if self.ext & 1 != 0 {
            let (o1, o2) = ((self.c4 & 0xFF) as usize, (self.c4 & 0xFFFF) as usize);
            self.ind1[o1] = self.ind1[o1] << 8 | c as u16;
            self.ind2[o2] = self.ind2[o2] << 8 | c as u16;
        }
        if self.ext & 2 != 0 {
            // record length: the same distance between two occurrences of a byte, seen repeatedly
            let p = self.buf.len() as u32;
            let d = p.wrapping_sub(self.lastpos[c as usize]);
            if d > 1 && d < 4096 && d == self.lastd[c as usize] {
                if d as usize == self.rcand {
                    self.rcount += 1;
                    if self.rcount >= 3 {
                        self.rlen = d as usize;
                    }
                } else {
                    self.rcand = d as usize;
                    self.rcount = 0;
                }
            }
            self.lastd[c as usize] = d;
            self.lastpos[c as usize] = p;
        }
        if self.ext & 4 != 0 {
            let k = match c {
                b'a'..=b'z' => 0,
                b'A'..=b'Z' => 1,
                b'0'..=b'9' => 2,
                b' ' | 9 => 3,
                10 | 13 => 4,
                b'.' | b',' | b';' | b':' | b'!' | b'?' => 5,
                0x80.. => 6,
                _ => 7,
            };
            self.cls = self.cls << 3 | k;
        }
        if self.ext & 8 != 0 {
            match c {
                b'<' => {
                    self.in_tag = true;
                    self.tname = true;
                    self.tag = 0;
                    self.attr = 0;
                }
                b'>' => {
                    self.in_tag = false;
                    self.tname = false;
                }
                b' ' | 9 | 10 | 13 if self.in_tag => {
                    self.tname = false;
                    self.attr = 0;
                }
                b'=' if self.in_tag => {}
                _ if self.tname => self.tag = hash(self.tag, c as u64),
                _ if self.in_tag && (c.is_ascii_alphanumeric() || c == b':' || c == b'-') => self.attr = hash(self.attr, c as u64),
                _ => {}
            }
        }
        if let Some(ps) = &mut self.ps {
            ps.byte(c);
        }
        self.buf.push(c);
        if self.cdx.is_some() && c.is_ascii_punctuation() {
            self.punc_pos[1] = self.punc_pos[0];
            self.punc_byte[1] = self.punc_byte[0];
            self.punc_pos[0] = self.buf.len();
            self.punc_byte[0] = c;
        }
        if let Some(r) = &mut self.lnk {
            r.byte(&self.buf);
        }
        if self.ext & 96 != 0 {
            match c {
                b'\n' => {
                    self.pstart = self.lstart;
                    self.lstart = self.buf.len();
                    self.indent = 0;
                    self.in_ind = true;
                }
                b' ' | b'\t' if self.in_ind => self.indent += 1,
                _ => self.in_ind = false,
            }
            match c {
                b'(' | b'[' | b'{' => self.depth += 1,
                b')' | b']' | b'}' => self.depth = self.depth.saturating_sub(1),
                _ => {}
            }
        }
        if let Some(j) = &mut self.jp {
            j.push(c);
        }
        if let Some(m) = &mut self.m3 {
            m.push(c);
        }
        if let Some(a) = &mut self.au {
            a.push(&self.buf);
        }
        if let Some((x, w)) = &mut self.x86 {
            x.update(c, *w);
        }
        if let Some(h) = &mut self.arm {
            if self.buf.len() & 3 == 0 {
                h.rotate_right(1);
                let n = self.buf.len();
                let b4 = [self.buf[n - 4], self.buf[n - 3], self.buf[n - 2], self.buf[n - 1]];
                // words arrive big-endian (opcode byte first)
                h[0] = u32::from_be_bytes(b4);
            }
        }
        if let Some(x) = &mut self.cdx {
            x.update(c, &self.buf);
        }
        if let Some(nm) = &mut self.num {
            nm.update(c);
        }
        if let Some(t) = &mut self.tx {
            // token / gap hashes as the main model keeps them
            if c.is_ascii_alphanumeric() || c == b'_' || c >= 128 {
                if !self.in_tok {
                    self.tok0 = 0;
                    self.in_tok = true;
                }
                self.tok0 = (self.tok0 ^ c as u32).wrapping_mul(0x2C9E_D3A5).rotate_left(5) | 1;
            } else {
                if self.in_tok {
                    self.gap0 = 0;
                    self.in_tok = false;
                }
                if c != b' ' && c != 9 {
                    self.gap0 = (self.gap0 ^ c as u32).wrapping_mul(0x1B87_3593).rotate_left(9) | 1;
                }
            }
            t.update(c, &self.buf, self.tok0, self.gap0, self.in_tok);
        }
        if let Some(t) = &mut self.tt {
            t.update(c);
            // the end of this font: start over for the next one (a block of small files holds several)
            if t.end().is_some_and(|e| self.buf.len() - self.tstart >= e) {
                **t = Default::default();
                self.tstart = self.buf.len();
            }
        }
        self.c0 = 1;
        self.bpos = 0;
        self.c4 = self.c4 << 8 | c as u64;
        if self.o2.is_some() || self.a3.is_some() {
            let h = ((self.c4 & 0xFFFF) as u32).wrapping_mul(0x9E37_79B1);
            let sh = if self.lvl == 2 { 20 } else { 22 };
            self.o2_base = ((h >> sh) as usize) << 8;
            self.a3_base = ((h >> 24) as usize) << 8;
            if let Some(o2) = &self.o2 {
                crate::cm::prefetch(o2.t.as_ptr().wrapping_add(self.o2_base) as *const u8);
            }
        }
        // a finished word shifts into the word history
        if self.wdt && (0x80..0xC0).contains(&c) {
            // a dictionary code's lead byte: a new word (codes follow each other with an implied space)
            if self.word != 0 {
                self.word1 = self.word;
            }
            self.word = hash(0x57, c as u64);
        } else if c.is_ascii_alphabetic() || c >= 0x80 {
            self.word = hash(self.word, c.to_ascii_lowercase() as u64);
        } else if self.word != 0 {
            self.word1 = self.word;
            self.word = 0;
        }
        self.col = if c == b'\n' { 0 } else { self.col.saturating_add(1) };
        // match model: extend, else look up the last MINLEN bytes
        let p = self.buf.len();
        self.streak = if self.mlen > 0 && self.mexp as u8 == c { self.streak.saturating_add(1) } else { 0 };
        if self.mlen > 0 && self.mexp as u8 == c {
            self.mlen += 1;
            self.mptr += 1;
        } else {
            self.mlen = 0;
        }
        // the table is keyed by the MINLEN bytes before the newest one (known a byte early, so its line is
        // prefetched); an entry is the position of the byte that followed them
        if p > MINLEN {
            let h = self.mkey;
            if self.mlen == 0 {
                let cand = self.mt[h] as usize;
                if cand > 0 && self.buf[cand] == c {
                    let mut l = 1;
                    while l < 32 && l <= cand && self.buf[cand - l] == self.buf[p - 1 - l] {
                        l += 1;
                    }
                    if l > MINLEN {
                        self.mlen = l;
                        self.mptr = cand + 1;
                    }
                }
            }
            // nothing in the own history: look in the other fork members' text, the same way
            if self.mlen == 0 && !self.foreign().ft.is_empty() {
                let f = self.foreign();
                let cand = f.ft[h] as usize;
                if cand > 0 && f.fb[cand] == c {
                    let mut l = 1;
                    while l < 32 && l <= cand && l < p && f.fb[cand - l] == self.buf[p - 1 - l] {
                        l += 1;
                    }
                    if l > MINLEN {
                        self.mlen = l;
                        self.mptr = FOREIGN | (cand + 1);
                    }
                }
            }
            self.mt[h] = (p - 1) as u32;
        }
        self.mkey = (hash(self.c4 & ((1u64 << (8 * MINLEN)) - 1), 77) as usize) & self.mmask;
        crate::cm::prefetch(self.mt.as_ptr().wrapping_add(self.mkey) as *const u8);
        if !self.foreign().ft.is_empty() {
            crate::cm::prefetch(self.foreign().ft.as_ptr().wrapping_add(self.mkey) as *const u8);
        }
        if self.mlen > 0 && self.mptr < p {
            self.mexp = self.buf[self.mptr] as u32;
        } else if self.mlen > 0 && self.mptr & FOREIGN != 0 && (self.mptr ^ FOREIGN) < self.foreign().fb.len() {
            self.mexp = self.foreign().fb[self.mptr ^ FOREIGN] as u32;
        } else {
            self.mlen = 0;
        }
        if let Some(m) = &mut self.m2 {
            // rolling hash of the last `min` bytes
            m.h = m.h.wrapping_mul(HM).wrapping_add(c as u64 + 1);
            if p > m.min {
                m.h = m.h.wrapping_sub((self.buf[p - 1 - m.min] as u64 + 1).wrapping_mul(m.ml));
            }
            if m.len > 0 && m.exp as u8 == c && m.ptr + 1 < p {
                m.len += 1;
                m.ptr += 1;
            } else {
                m.len = 0;
            }
            if p >= m.min {
                let i = (hash(m.h, 99) as usize) & m.mask;
                if m.len == 0 {
                    let cand = m.t[i] as usize;
                    if cand >= m.min && cand < p && self.buf[cand - m.min..cand] == self.buf[p - m.min..p] {
                        m.len = m.min;
                        m.ptr = cand;
                    }
                }
                m.t[i] = p as u32;
            }
            m.exp = if m.len > 0 { self.buf[m.ptr] as u32 } else { 0 };
        }
        self.contexts();
        self.find_slots();
        // speculative prefetch (exp 176): the second nibble's buckets are looked up at bit 4, right before use; when
        // the match model predicts this byte, fetch the buckets of its high nibble now (only a cache hint: the output
        // does not change). Skip while cruising: `p_cruise` does not read hashed contexts.
        if self.mlen > 0 && !(self.cr_len > 0 && self.mlen >= self.cr_len && self.streak >= self.cr_k) {
            let c0 = 0x10 | (self.mexp >> 4) as u64;
            for i in 0..self.n {
                let h = hash(self.cx[i], c0);
                self.prefetch_h(h);
            }
        }
    }
}
