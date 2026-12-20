//! Image mode contexts: neighbourhood values, gradients, whole-pixel hashes, 2D match, inter-channel deltas,
//! NLMS pixel predictor, wide neighbourhoods and column position.

use super::*;

impl Predictor {
    /// 2D contexts for an interleaved 8-bit raster: neighbours W, N, NW, NE, WW, NN of the same channel,
    /// linear predictors, and inter-channel deltas (colour correlation).
    pub(super) fn image_contexts(&mut self, out: &mut [(u32, u32); NCMAX]) {
        let (stride, ch) = self.img.unwrap();
        let i = self.buf.len();
        let b = self.buf.as_slice();
        let row_off = i % stride;
        let cc = match ch {
            1 => 0,
            2 => row_off & 1,
            4 => row_off & 3,
            _ => row_off % ch,
        };
        let c = cc as u32;
        let interior = stride >= 3 * ch && i >= 2 * stride + 3 * ch;
        let (w, ww, n, nn, nw, ne, nne) = if interior {
            // SAFETY: stride >= 3 * ch and i >= 2 * stride + 3 * ch
            unsafe {
                (
                    *b.get_unchecked(i - ch) as i32,
                    *b.get_unchecked(i - 2 * ch) as i32,
                    *b.get_unchecked(i - stride) as i32,
                    *b.get_unchecked(i - 2 * stride) as i32,
                    *b.get_unchecked(i - stride - ch) as i32,
                    *b.get_unchecked(i - stride + ch) as i32,
                    *b.get_unchecked(i - 2 * stride + ch) as i32,
                )
            }
        } else {
            let px = |k: usize| -> i32 { if i >= k { b[i - k] as i32 } else { 0 } };
            (
                px(ch),
                px(2 * ch),
                px(stride),
                px(2 * stride),
                px(stride + ch),
                px(stride.saturating_sub(ch).max(1)),
                px((2 * stride).saturating_sub(ch).max(1)),
            )
        };
        let (p, pw, pn) = if c > 0 {
            if interior {
                unsafe { (*b.get_unchecked(i - 1) as i32, *b.get_unchecked(i - 1 - ch) as i32, *b.get_unchecked(i - 1 - stride) as i32) }
            } else {
                let px = |k: usize| -> i32 { if i >= k { b[i - k] as i32 } else { 0 } };
                (px(1), px(1 + ch), px(1 + stride))
            }
        } else {
            (0, 0, 0)
        };
        let pw_ch = pw;
        let cl = |v: i32| v.clamp(0, 255) as u32;
        let grad = cl(w + n - nw);
        let avg = ((w + n) / 2) as u32;
        let pa = (n - nw).abs();
        let pb = (w - nw).abs();
        let pc = (w + n - 2 * nw).abs();
        let paeth = if pa <= pb && pa <= pc { w } else if pb <= pc { n } else { nw } as u32;
        let icw = if c > 0 { cl(w + p - pw) } else { w as u32 };
        let icn = if c > 0 { cl(n + p - pn) } else { n as u32 };
        let (w, n, nw, ne) = (w as u32, n as u32, nw as u32, ne as u32);
        out[0] = (w, c);
        out[1] = (n, c);
        out[2] = (w | n << 8, c);
        out[3] = (grad, c);
        out[4] = (avg, c);
        out[5] = (n | ne << 8, c);
        out[6] = (w | nw << 8, c);
        out[7] = (icw, c | 0x100);
        out[8] = (icn, c | 0x200);
        out[9] = ((w >> 2) | (n >> 2) << 6 | (ne >> 2) << 12, c);
        out[10] = (p as u32 | w << 8, c);
        out[11] = (cl(n as i32 + ne as i32 - nne), c);
        out[12] = (cl(2 * w as i32 - ww), c);
        out[13] = (cl(2 * n as i32 - nn), c);
        out[14] = ((w + ne) / 2, c);
        out[15] = (paeth, c);
        out[16] = (icw | icn << 8, c);
        out[17] = (grad >> 2 | ((w as i32 - n as i32).unsigned_abs().min(255) >> 3) << 6 | (p as u32 >> 4) << 11, c);
        // whole-pixel contexts (all channels): synthetic images repeat exact colours
        let s = i - cc;
        let pw = ch.min(4);
        let pix = |off: usize| -> u32 {
            if ch == 4 && interior && off <= 2 * stride + 3 * ch {
                return unsafe { u32::from_be_bytes(*b.as_ptr().add(s - off).cast::<[u8; 4]>()) };
            }
            if s < off {
                return 0;
            }
            let mut v = 0u32;
            for k in 0..pw {
                v = v << 8 | b[s - off + k] as u32;
            }
            v
        };
        let mut cur = 0u32;
        for k in 0..cc.min(4) {
            cur = cur << 8 | b[s + k] as u32;
        }
        let cur = cur | (cc as u32) << 28;
        let (wp, np, nwp) = (pix(ch), pix(stride), pix(stride + ch));
        let nep = if stride > ch { pix(stride - ch) } else { 0 };
        let mut run = 0u32;
        while run < 15 && s >= ch * (run as usize + 2) && pix(ch * (run as usize + 2)) == wp {
            run += 1;
        }
        out[18] = (hash3(wp, cur, 1), c);
        out[19] = (hash3(np, cur, 2), c);
        out[20] = (hash3(wp, np, cur), c | 0x300);
        out[21] = (hash3(wp ^ nep.rotate_left(7), np ^ nwp.rotate_left(13), cur), c | 0x400);
        out[22] = (hash3(nwp, np ^ nep.rotate_left(11), cur), c | 0x500);
        out[23] = (hash3(wp, cur, run | 0x80), c | 0x600);
        {
            // wide exact neighbourhoods (synthetic images: repeated glyphs / widgets)
            let wwp = pix(2 * ch);
            let nnp = if s >= 2 * stride { pix(2 * stride) } else { 0 };
            let nnep = if stride > ch && s >= 2 * stride - ch { pix(2 * stride - ch) } else { 0 };
            out[38] = (hash3(hash3(wp, wwp, nwp), hash3(np, nep, nnp), cur), c | 0xf00);
            out[39] = (hash3(hash3(np, nnp, nnep), hash3(nwp, nep, wp), cur ^ 0x55), c | 0xf10);
            let www = pix(3 * ch);
            let nep2 = if stride > 2 * ch && s >= stride - 2 * ch { pix(stride - 2 * ch) } else { 0 };
            let nwwp = pix(stride + 2 * ch);
            out[40] = (hash3(hash3(wp, wwp, www), hash3(nwwp, nwp, np) ^ hash3(nep, nep2, 7), cur), c | 0xf20);
            out[41] = (hash3(hash3(np, nep, nep2), nwp ^ nwwp.rotate_left(9), cur ^ 0xaa), c | 0xf30);
            // column position: UI elements and text lines align vertically
            let col = (row_off / ch) as u32;
            out[42] = (hash3(col, np, cur), c | 0xf40);
            out[43] = (hash3(col, wp ^ nwp.rotate_left(11), cur), c | 0xf50);
        }
        // inter-channel deltas: neighbour value of this channel paired with (p1 - X.p1, p2 - X.p2), where p1/p2 are the
        // current pixel's already-coded channels and X.p1/X.p2 the same channels of neighbour X
        {
            const ZERO_DLT: u32 = (256u32 << 9) | 256u32;
            let (p1, p2) = if cc >= 1 {
                (p, if cc >= 2 { b[i - 2] as i32 } else { 0 })
            } else {
                (0, 0)
            };
            let (wv, wd, nv, nd, nwv, nwd, nev, ned) = if cc == 0 {
                (w as i32, ZERO_DLT, n as i32, ZERO_DLT, nw as i32, ZERO_DLT, if stride > ch { ne as i32 } else { 0 }, if stride > ch { ZERO_DLT } else { 0 })
            } else if interior {
                let d = |off: usize, v: i32| -> (i32, u32) {
                    let d1 = p1 - unsafe { *b.get_unchecked(i - off - 1) as i32 };
                    let d2 = if cc >= 2 { p2 - unsafe { *b.get_unchecked(i - off - 2) as i32 } } else { 0 };
                    (v, ((d1 + 256) as u32) << 9 | (d2 + 256) as u32)
                };
                let (wv, wd) = d(ch, w as i32);
                let (nv, nd) = d(stride, n as i32);
                let (nwv, nwd) = d(stride + ch, nw as i32);
                let (nev, ned) = d(stride - ch, ne as i32);
                (wv, wd, nv, nd, nwv, nwd, nev, ned)
            } else {
                let at = |k: usize| -> i32 { if i >= k { b[i - k] as i32 } else { 0 } };
                let d = |off: usize| -> (i32, u32) {
                    let v = at(off);
                    let d1 = p1 - at(off + 1);
                    let d2 = if cc >= 2 { p2 - at(off + 2) } else { 0 };
                    (v, ((d1 + 256) as u32) << 9 | (d2 + 256) as u32)
                };
                let (wv, wd) = d(ch);
                let (nv, nd) = d(stride);
                let (nwv, nwd) = d(stride + ch);
                let (nev, ned) = if stride > ch { d(stride - ch) } else { (0, 0) };
                (wv, wd, nv, nd, nwv, nwd, nev, ned)
            };
            let dq = |a: i32, bb: i32| -> u32 {
                let x = bb - a;
                let s = (x < 0) as u32;
                let m = x.unsigned_abs();
                (if m == 0 { 0 } else { (m.ilog2() + 1).min(8) }) << 1 | s
            };
            out[28] = (hash3(wv as u32, wd, 0x51), c);
            out[29] = (hash3(nv as u32, nd, 0x52), c);
            out[30] = (hash3(nwv as u32, nwd, 0x53), c);
            out[31] = (hash3(nev as u32, ned, 0x54), c);
            out[32] = (hash3(((wv + nv + 4) >> 3) as u32, (p1 >> 4) as u32 | ((p2 >> 4) as u32) << 4, 0x55), c);
            out[33] = (hash3((wv >> 2) as u32, dq(wv, p1) | dq(wv, p2) << 5 | dq(nv, p1) << 10, 0x56), c);
        }
        // NLMS pixel predictor: learn the previous byte's residual, then predict this one
        let cu = c as usize & 3;
        if self.il_pending && i > 0 {
            let actual = b[i - 1] as i64 - 128;
            let err = actual - self.il_pred;
            self.il_err[self.il_c] = err as i32;
            if err != 0 {
                let e2: i64 = self.il_x.iter().map(|&v| v * v).sum::<i64>() + 4096;
                let wv = &mut self.il_w[self.il_c];
                let e2u = e2 as u64;
                if e2u <= (1 << 20) && err.unsigned_abs() <= 255 {
                    let inv = (1u64 << 34) / e2u;
                    for k in 0..8 {
                        let x = self.il_x[k];
                        if x != 0 {
                            let prod = err * x;
                            let a = prod.unsigned_abs() << 13;
                            let mut q = (a * inv) >> 34;
                            q += (a - q * e2u >= e2u) as u64;
                            wv[k] += if prod >= 0 { q as i64 } else { -(q as i64) };
                        }
                    }
                } else {
                    for k in 0..8 {
                        let x = self.il_x[k];
                        if x != 0 {
                            wv[k] += ((err * x) << 13) / e2;
                        }
                    }
                }
            }
        }
        let (wi, ni, nwi, nei) = (w as i64 - 128, n as i64 - 128, nw as i64 - 128, ne as i64 - 128);
        let ic = if c > 0 { w as i64 + p as i64 - pw_ch as i64 - 128 } else { n as i64 + ne as i64 - nne as i64 - 128 };
        self.il_x = [wi, ni, nwi, nei, ww as i64 - 128, nn as i64 - 128, wi + ni - nwi, ic];
        let pr: i64 = self.il_w[cu].iter().zip(&self.il_x).map(|(&a, &x)| a * x).sum::<i64>() >> 16;
        self.il_pred = pr.clamp(-128, 127);
        self.il_c = cu;
        self.il_pending = true;
        let lp = (self.il_pred + 128) as u32;
        let le = self.il_err[cu];
        let leq = (le.clamp(-31, 31) + 32) as u32;
        out[34] = (lp, c | 0xb00);
        out[35] = (lp | (((lp as i32 - grad as i32).clamp(-15, 15) + 16) as u32) << 8, c | 0xc00);
        out[36] = (lp >> 1 | leq << 7, c | 0xd00);
        out[37] = (hash3(lp >> 2, (p as u32) >> 3, le.unsigned_abs().min(63)), c | 0xe00);
        // neighbourhood match: at each pixel start, look up where this neighbourhood was last seen
        if !self.imt.is_empty() {
            if cc == 0 {
                let wwp = pix(2 * ch);
                let h = hash3(wp ^ wwp.rotate_left(9), np ^ nwp.rotate_left(5) ^ nep.rotate_left(17), 0x1d) as usize & (self.imt.len() - 1);
                let prev = self.imt[h] as usize;
                // verify the remembered position still predicts: track a run of correct pixels
                let pred_ok = self.im_pos > 0 && self.im_pos + ch <= i && (0..ch).all(|k| b[self.im_pos + k] == b[i - ch + k]);
                if pred_ok {
                    self.im_len = (self.im_len + 1).min(65535);
                    self.im_pos += ch;
                } else {
                    self.im_len = 0;
                    self.im_pos = prev;
                }
                if self.im_pos == 0 || self.im_pos >= i {
                    self.im_pos = prev;
                    self.im_len = 0;
                }
                self.imt[h] = i as u32;
            }
            let (eb, ok) = if self.im_pos > 0 && self.im_pos + cc < i { (b[self.im_pos + cc] as u32, 1u32) } else { (0, 0) };
            let lb = if self.im_len == 0 { 0 } else { (self.im_len.ilog2() + 1).min(15) };
            out[24] = (hash3(eb | ok << 8, cur, lb), c | 0x700);
            out[25] = (hash3(eb | ok << 8, wp, 0x33), c | 0x800);
            out[26] = (hash3(eb | ok << 8 | lb << 9, np, 0x34), c | 0x900);
            out[27] = (eb | ok << 8 | lb << 9, c | 0xa00);
        }
        let act = ((w as i32 - nw as i32).unsigned_abs() + (n as i32 - nw as i32).unsigned_abs() + (n as i32 - ne as i32).unsigned_abs()).min(255);
        let q = if act == 0 { 0 } else { (act.ilog2() + 1).min(7) } as usize;
        self.isel = ((c as usize).min(3) << 6 | q << 3) & 255;
        self.ipred = grad;
    }
}
