//! JPEG mode: decoder-side view of the coefficient stream (layout v3) and its contexts.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum JPart {
    #[default]
    Nz,
    Int,
    Row,
    Col,
    Dc,
}

/// Decoder-side view of a JPEG coefficient stream (layout of jpeg::serialize v2), rebuilt from coded bytes.
#[derive(Default, Clone)]
pub(crate) struct JState {
    hdr: Vec<u8>,
    ready: bool,
    nc: usize,
    bw: [usize; 4],
    bh: [usize; 4],
    q: Vec<[u16; 64]>,
    coef: Vec<Vec<i16>>,   // per component, natural order per block
    nzs: Vec<Vec<u8>>,     // per component, per block: interior nonzero count
    dcr: Vec<Vec<u16>>,    // per component, per block: |DC residual|
    c: usize,
    b: usize,
    part: JPart,
    i: usize,              // index inside the part (interior position / edge index / DC byte)
    nz: usize,
    seen: usize,
    esc: u8,
    esc_sign: bool,
    esc_lo: u8,
    dc_hi: u8,
    sumabs: u32,
    run: u32,
    epred: [i32; 7],       // quantised boundary predictions for the current edge
}

#[inline(always)]
pub(crate) fn qc(v: i32) -> u32 {
    let a = v.unsigned_abs();
    let m = match a {
        0 => 0,
        1 => 1,
        2 => 2,
        3 | 4 => 3,
        5..=8 => 4,
        9..=16 => 5,
        _ => 6,
    };
    m * 2 + (v < 0) as u32
}

impl JState {
    pub(crate) fn push(&mut self, byte: u8) {
        if !self.ready {
            self.hdr.push(byte);
            let nc = self.hdr[0] as usize;
            if nc == 0 || nc > 4 {
                self.ready = true; // malformed: stay in a harmless state
                self.nc = 0;
                return;
            }
            if self.hdr.len() == 1 + 132 * nc {
                self.nc = nc;
                self.q = vec![[1u16; 64]; nc];
                for i in 0..nc {
                    let h = &self.hdr[1 + 132 * i..];
                    self.bw[i] = u16::from_le_bytes([h[0], h[1]]).max(1) as usize;
                    self.bh[i] = u16::from_le_bytes([h[2], h[3]]).max(1) as usize;
                    for k in 0..64 {
                        self.q[i][k] = u16::from_le_bytes([h[4 + 2 * k], h[5 + 2 * k]]).max(1);
                    }
                }
                let nb = |i: usize| (self.bw[i] * self.bh[i]).min(1 << 24);
                self.coef = (0..nc).map(|i| vec![0i16; nb(i) * 64]).collect();
                self.nzs = (0..nc).map(|i| vec![0u8; nb(i)]).collect();
                self.dcr = (0..nc).map(|i| vec![0u16; nb(i)]).collect();
                self.ready = true;
                self.part = JPart::Nz;
            }
            return;
        }
        if self.c >= self.nc {
            return;
        }
        let base = self.b * 64;
        match self.part {
            JPart::Nz => {
                self.nz = (byte as usize).min(63); // last AC zigzag index
                self.nzs[self.c][self.b] = self.nz as u8;
                self.seen = 0;
                self.i = 1;
                self.sumabs = 0;
                self.run = 0;
                if self.nz == 0 {
                    self.part = JPart::Dc;
                    self.i = 0;
                } else {
                    self.part = JPart::Int;
                }
            }
            JPart::Dc => {
                if self.i == 0 {
                    self.dc_hi = byte;
                    self.i = 1;
                } else {
                    let z = u16::from_be_bytes([self.dc_hi, byte]);
                    self.dcr[self.c][self.b] = z >> 1;
                    let co = &self.coef[self.c];
                    let pred = crate::precomp::jpeg::dc_pred(co, &self.q[self.c], self.b, self.bw[self.c]);
                    let r = ((z >> 1) as i16) ^ -((z & 1) as i16);
                    self.coef[self.c][base] = (pred as i16).wrapping_add(r);
                    self.next_block();
                }
            }
            _ => {
                let v: i32;
                if self.esc == 2 {
                    self.esc_lo = byte;
                    self.esc = 1;
                    return;
                } else if self.esc == 1 {
                    let a = u16::from_le_bytes([self.esc_lo, byte]) as i32 + 127;
                    v = if self.esc_sign { -a } else { a };
                    self.esc = 0;
                } else if byte >= 0xFE {
                    self.esc = 2;
                    self.esc_sign = byte & 1 == 1;
                    return;
                } else {
                    let a = (byte >> 1) as i32;
                    v = if byte & 1 == 1 { -a } else { a };
                }
                let n = self.cur_n();
                self.coef[self.c][base + n] = v as i16;
                match self.part {
                    JPart::Int => {
                        if v != 0 {
                            self.seen += 1;
                            self.run = 0;
                        } else {
                            self.run += 1;
                        }
                        self.sumabs += v.unsigned_abs();
                        self.i += 1;
                        if self.i > self.nz {
                            self.part = JPart::Dc;
                            self.i = 0;
                        }
                    }
                    JPart::Row => {
                        self.i += 1;
                        if self.i == 7 {
                            self.start_edge(JPart::Col);
                        }
                    }
                    _ => {
                        self.i += 1;
                        if self.i == 7 {
                            self.part = JPart::Dc;
                            self.i = 0;
                        }
                    }
                }
            }
        }
    }

    /// Natural index of the coefficient the next byte belongs to.
    fn cur_n(&self) -> usize {
        match self.part {
            JPart::Int => crate::precomp::jpeg::ZZ[self.i.min(63)],
            JPart::Row => 1 + self.i.min(6),
            JPart::Col => 8 * (1 + self.i.min(6)),
            _ => 0,
        }
    }

    fn start_edge(&mut self, part: JPart) {
        self.part = part;
        self.i = 0;
        let (c, b) = (self.c, self.b);
        for e in 0..7 {
            self.epred[e] = crate::precomp::jpeg::edge_pred(&self.coef[c], &self.q[c], b, self.bw[c], part == JPart::Row, e + 1)
                .map(|x| x.clamp(-1023, 1023) as i32)
                .unwrap_or(i32::MIN);
        }
    }

    fn next_block(&mut self) {
        self.part = JPart::Nz;
        self.i = 0;
        self.b += 1;
        // the same cap as the tables (`nb` above): a crafted header with more blocks indexed past them (external
        // review, exp 180); real JPEGs have at most 2^20 blocks (precomp::jpeg caps the pixels)
        if self.b >= (self.bw[self.c] * self.bh[self.c]).min(1 << 24) {
            self.b = 0;
            self.c += 1;
        }
    }
}

impl Predictor {
    pub(super) fn jpeg_contexts(&mut self, out: &mut [(u32, u32); NCMAX]) {
        let j = self.jp.as_ref().unwrap();
        if !j.ready || j.c >= j.nc {
            let t = 0xF000_0000 | j.hdr.len().min(0xffff) as u32;
            for (i, o) in out.iter_mut().enumerate().take(NC_JPG) {
                *o = (t, i as u32);
            }
            self.isel = 255;
            self.ipred = 0;
            return;
        }
        let (c, b) = (j.c, j.b);
        let bw = j.bw[c];
        let (bx, by) = (b % bw, b / bw);
        let co = &j.coef[c];
        let lb = if bx > 0 { Some(b - 1) } else { None };
        let ab = if by > 0 { Some(b - bw) } else { None };
        // co-located luma block for chroma
        let yb = if c > 0 && j.nc > 1 {
            let (rx, ry) = ((j.bw[0] / bw).max(1), (j.bh[0] / j.bh[c]).max(1));
            let yb = (by * ry) * j.bw[0] + bx * rx;
            if yb < j.bw[0] * j.bh[0] { Some(yb) } else { None }
        } else {
            None
        };
        let nzl = lb.map(|x| j.nzs[c][x] as u32).unwrap_or(0);
        let nza = ab.map(|x| j.nzs[c][x] as u32).unwrap_or(0);
        let nzy = yb.map(|x| j.nzs[0][x] as u32).unwrap_or(0);
        let bk = |v: u32| if v == 0 { 0 } else { v.ilog2() + 1 };
        match j.part {
            JPart::Nz => {
                let t = 0xEB00_0000 | c as u32;
                out[0] = (t, 0);
                out[1] = (t, nzl | nza << 8);
                out[2] = (t, (nzl >> 2) | (nza >> 2) << 4 | (nzy >> 3) << 8);
                out[3] = (t, ((nzl + nza) >> 1) | 0x1000);
                out[4] = (t, nzy | (nzl >> 3) << 8 | 0x2000);
                out[5] = (t, (nzl.max(nza) >> 1) | 0x3000);
                let dl = lb.map(|x| j.dcr[c][x] as u32).unwrap_or(0);
                let da = ab.map(|x| j.dcr[c][x] as u32).unwrap_or(0);
                for (i, o) in out.iter_mut().enumerate().take(NC_JPG).skip(6) {
                    *o = (t | 0x80_0000 | (i as u32) << 8, match i % 3 {
                        0 => (nzl >> 1) | (nza >> 1) << 8,
                        1 => nzy | bk(dl + da) << 8,
                        _ => (nzl + nza + nzy) >> 2,
                    });
                }
                self.isel = 252 | c.min(3);
                self.ipred = (nzl + nza) >> 1;
            }
            JPart::Dc => {
                let dl = lb.map(|x| j.dcr[c][x] as u32).unwrap_or(0);
                let da = ab.map(|x| j.dcr[c][x] as u32).unwrap_or(0);
                let dy = yb.map(|x| j.dcr[0][x] as u32).unwrap_or(0);
                let hi = if j.i == 1 { j.dc_hi as u32 | 0x100 } else { 0 };
                // disagreement of the two boundary estimates = uncertainty of the DC prediction
                let et = crate::precomp::jpeg::edge_pred(co, &j.q[c], b, bw, true, 0);
                let el = crate::precomp::jpeg::edge_pred(co, &j.q[c], b, bw, false, 0);
                let dis = match (et, el) {
                    (Some(x), Some(y)) => bk((x - y).unsigned_abs().min(1 << 20) as u32) + 1,
                    _ => 0,
                };
                let t = 0xDC00_0000 | c as u32 | (j.i as u32) << 4;
                let e = j.sumabs.min(1 << 16);
                out[0] = (t, hi);
                out[1] = (t, hi | bk(dl) << 9 | bk(da) << 13);
                out[2] = (t, hi | (j.nz as u32 >> 2) << 9);
                out[3] = (t, hi | bk(dl.max(da)) << 9 | bk(dy) << 13);
                out[4] = (t, hi | bk(e) << 9);
                out[5] = (t, hi | bk((dl + da) / 2) << 9);
                out[6] = (t | 0x600, hi | dis << 9);
                out[7] = (t | 0x700, hi | dis << 9 | bk(dl + da) << 14);
                out[8] = (t | 0x800, hi | dis << 9 | bk(e) << 14);
                for (i, o) in out.iter_mut().enumerate().take(NC_JPG).skip(9) {
                    *o = (t | (i as u32) << 8, hi | bk(dl + da + dy) << 9 | (i as u32 % 4) << 14);
                }
                self.isel = 248 | j.i.min(1) << 1 | (c > 0) as usize;
                self.ipred = hi & 0xff;
            }
            _ => {
                let n = j.cur_n();
                let (r, col) = (n / 8, n % 8);
                let at = |blk: usize, nn: usize| co[blk * 64 + nn] as i32;
                let l = lb.map(|x| at(x, n)).unwrap_or(0);
                let a = ab.map(|x| at(x, n)).unwrap_or(0);
                let al = match (lb, ab) {
                    (Some(_), Some(_)) => at(b - bw - 1, n),
                    _ => 0,
                };
                let y = yb.map(|x| j.coef[0][x * 64 + n] as i32).unwrap_or(0);
                if j.esc > 0 {
                    let ck = (n as u32) << 2 | c as u32;
                    for (i, o) in out.iter_mut().enumerate().take(NC_JPG) {
                        *o = (0xE000_0000 | ck << 4 | j.esc as u32, i as u32 | (j.esc_sign as u32) << 8);
                    }
                    self.isel = 254;
                    self.ipred = 1;
                    return;
                }
                if j.part == JPart::Int {
                    let k = j.i.min(63);
                    let rem = (j.nz - k.min(j.nz)).min(15) as u32;
                    let ck = (k as u32) << 2 | c as u32 | rem << 8;
                    // in-block neighbours (earlier in zigzag order, so already known)
                    let up = if r >= 1 { at(b, n - 8) } else { 0 };
                    let lf = if col >= 1 { at(b, n - 1) } else { 0 };
                    // boundary-continuity estimate for first-row / first-column coefficients (partial: the
                    // block's not-yet-coded coefficients count as zero)
                    let ep = if r == 0 || col == 0 {
                        crate::precomp::jpeg::edge_pred(co, &j.q[c], b, bw, r == 0, if r == 0 { col } else { r })
                            .map(|x| x.clamp(-1023, 1023) as i32)
                    } else {
                        None
                    };
                    let ept = match ep {
                        Some(p) => (p.clamp(-15, 15) + 16) as u32 | 0x40,
                        None => 0,
                    };
                    let lnz = nzl;
                    let anz = nza;
                    let nz = j.seen.min(15) as u32;
                    let sa = bk(j.sumabs);
                    let kc = (n as u32) << 2 | c as u32 | 0x4000;
                    let mag = up.unsigned_abs() + lf.unsigned_abs() + l.unsigned_abs() + a.unsigned_abs();
                    out[0] = (ck, 0);
                    out[1] = (ck, qc(l) | qc(a) << 4);
                    out[2] = (ck, qc(up) | qc(lf) << 4 | 0x100);
                    out[3] = (ck, nz | qc(l) << 4);
                    out[4] = (ck, (l.clamp(-15, 15) + 16) as u32 | ((a.clamp(-15, 15) + 16) as u32) << 8);
                    out[5] = (ck, sa | qc(a + l) << 4);
                    out[6] = (ck, lnz.min(63) >> 1 | (anz.min(63) >> 1) << 8);
                    out[7] = (ck, bk(mag) | (j.nz as u32) << 4 | 0x10000);
                    out[8] = (ck, j.run.min(15) | qc(a) << 4);
                    out[9] = (ck, qc(y) | qc(up) << 4 | (nz.min(7)) << 8);
                    out[10] = (ck, qc(lf) | qc(a) << 4 | qc(l) << 8);
                    out[11] = (ck, qc(y) | qc(l) << 4 | qc(a) << 8 | 0x20000);
                    out[12] = (ck, (al.clamp(-7, 7) + 8) as u32 | qc(l) << 4 | qc(a) << 8);
                    out[13] = (ck, sa | nz << 4 | j.run.min(15) << 8);
                    let pnz = (lnz + anz + 1) / 2;
                    out[14] = (ck, bk(pnz) | nz << 4 | 0x30000);
                    out[15] = (ck, (nzy >> 2) | (j.nz as u32) << 4 | 0x40000);
                    out[16] = (ck, qc(a + l - al) | qc(up) << 4 | 0x50000);
                    out[17] = (ck, (up.clamp(-3, 3) + 4) as u32 | ((l.clamp(-3, 3) + 4) as u32) << 3 | ((a.clamp(-3, 3) + 4) as u32) << 6 | (nz.min(3)) << 9);
                    out[18] = (ck, qc(up) | qc(lf) << 4 | qc(l) << 8 | qc(a) << 12);
                    out[19] = (ck, bk(mag) | nz << 4 | 0x60000);
                    out[20] = (kc, qc(l) | qc(a) << 4 | qc(up) << 8 | qc(lf) << 12);
                    out[21] = (kc, rem | sa << 4 | bk(mag) << 8);
                    out[22] = (kc, qc(y) | qc(up) << 4 | qc(lf) << 8 | ept << 12);
                    out[23] = (ck, ept | qc(l) << 7 | qc(a) << 11);
                    self.isel = (k << 2 | c.min(3)) & 255;
                    self.ipred = qc(l) << 4 | qc(a);
                } else {
                    let row = j.part == JPart::Row;
                    let e = j.i.min(6);
                    let pr = j.epred[e];
                    let has = pr != i32::MIN;
                    let p = if has { pr } else { 0 };
                    let ce = 0xED00_0000 | (row as u32) << 12 | (e as u32) << 8 | c as u32 | (has as u32) << 4;
                    let prev = if e > 0 { at(b, if row { e } else { e * 8 }) } else { 0 };
                    let pc = (p.clamp(-31, 31) + 32) as u32;
                    let nzb = (j.nz as u32).min(48) >> 2;
                    let sa = bk(j.sumabs);
                    // the neighbour across the predicted edge carries the same coefficient
                    let nbr = if row { a } else { l };
                    let oth = if row { l } else { a };
                    out[0] = (ce, pc);
                    out[1] = (ce, qc(p) | qc(nbr) << 4 | qc(oth) << 8);
                    out[2] = (ce, (p.clamp(-7, 7) + 8) as u32 | nzb << 4 | 0x1000);
                    out[3] = (ce, qc(p) | qc(prev) << 4 | 0x2000);
                    out[4] = (ce, qc(p) | qc(y) << 4 | 0x3000);
                    out[5] = (ce, (p.clamp(-127, 127) + 128) as u32 | 0x4000);
                    out[6] = (ce, qc(p) | sa << 4 | 0x5000);
                    out[7] = (ce, pc | qc(nbr) << 8);
                    out[8] = (ce, (p.clamp(-3, 3) + 4) as u32 | ((nbr.clamp(-3, 3) + 4) as u32) << 3 | ((prev.clamp(-3, 3) + 4) as u32) << 6 | 0x6000);
                    out[9] = (ce, qc(nbr) | qc(oth) << 4 | qc(y) << 8 | 0x7000);
                    out[10] = (ce, nzb | qc(nbr) << 4 | 0x8000);
                    out[11] = (ce, (p.clamp(-15, 15) + 16) as u32 | qc(prev) << 5 | 0x9000);
                    for (i, o) in out.iter_mut().enumerate().take(NC_JPG).skip(12) {
                        *o = (ce | (i as u32) << 16, match i % 4 {
                            0 => qc(p) | (nzl.max(nza) >> 2) << 4,
                            1 => pc | (nzy >> 3) << 6,
                            2 => qc(p) | qc(nbr) << 4 | nzb << 8,
                            _ => (p.clamp(-63, 63) + 64) as u32 | (sa.min(7)) << 7,
                        });
                    }
                    self.isel = 200 + if row { 0 } else { 7 } + e * 2 + (c > 0) as usize;
                    self.ipred = qc(p) | qc(nbr) << 4;
                }
            }
        }
    }
}

impl JState {
    /// For the fast engine (`fast.rs`): 10 context values and a selector (0..15) for the next byte of the
    /// coefficient stream; a cut-down `jpeg_contexts` (no LMS prediction, fewer contexts).
    pub(crate) fn fast_contexts(&self, out: &mut [u64; 10]) -> usize {
        let j = self;
        if !j.ready || j.c >= j.nc {
            let t = 0xF000_0000u64 | j.hdr.len().min(0xffff) as u64;
            for (i, o) in out.iter_mut().enumerate() {
                *o = t | (i as u64) << 32;
            }
            return 0;
        }
        let (c, b) = (j.c, j.b);
        let bw = j.bw[c];
        let (bx, by) = (b % bw, b / bw);
        let co = &j.coef[c];
        let lb = if bx > 0 { Some(b - 1) } else { None };
        let ab = if by > 0 { Some(b - bw) } else { None };
        let yb = if c > 0 && j.nc > 1 {
            let (rx, ry) = ((j.bw[0] / bw).max(1), (j.bh[0] / j.bh[c]).max(1));
            let yb = (by * ry) * j.bw[0] + bx * rx;
            if yb < j.bw[0] * j.bh[0] { Some(yb) } else { None }
        } else {
            None
        };
        let nzl = lb.map(|x| j.nzs[c][x] as u64).unwrap_or(0);
        let nza = ab.map(|x| j.nzs[c][x] as u64).unwrap_or(0);
        let nzy = yb.map(|x| j.nzs[0][x] as u64).unwrap_or(0);
        let bk = |v: u64| if v == 0 { 0 } else { v.ilog2() as u64 + 1 };
        let q = |v: i32| qc(v) as u64;
        match j.part {
            JPart::Nz => {
                let t = 0xEB00_0000u64 | c as u64;
                let dl = lb.map(|x| j.dcr[c][x] as u64).unwrap_or(0);
                let da = ab.map(|x| j.dcr[c][x] as u64).unwrap_or(0);
                let v = [
                    0,
                    nzl | nza << 8,
                    (nzl >> 2) | (nza >> 2) << 4 | (nzy >> 3) << 8,
                    ((nzl + nza) >> 1) | 1 << 12,
                    nzy | (nzl >> 3) << 8 | 2 << 12,
                    (nzl.max(nza) >> 1) | 3 << 12,
                    nzy | bk(dl + da) << 8 | 4 << 12,
                    (nzl + nza + nzy) >> 2 | 5 << 12,
                    6 << 12,
                    7 << 12,
                ];
                for i in 0..10 {
                    out[i] = t << 32 | v[i];
                }
                1 + c.min(1)
            }
            JPart::Dc => {
                let dl = lb.map(|x| j.dcr[c][x] as u64).unwrap_or(0);
                let da = ab.map(|x| j.dcr[c][x] as u64).unwrap_or(0);
                let dy = yb.map(|x| j.dcr[0][x] as u64).unwrap_or(0);
                let hi = if j.i == 1 { j.dc_hi as u64 | 0x100 } else { 0 };
                let et = crate::precomp::jpeg::edge_pred(co, &j.q[c], b, bw, true, 0);
                let el = crate::precomp::jpeg::edge_pred(co, &j.q[c], b, bw, false, 0);
                let dis = match (et, el) {
                    (Some(x), Some(y)) => bk((x - y).unsigned_abs().min(1 << 20)) + 1,
                    _ => 0,
                };
                let t = 0xDC00_0000u64 | c as u64 | (j.i as u64) << 4;
                let e = (j.sumabs as u64).min(1 << 16);
                let v = [
                    hi,
                    hi | bk(dl) << 9 | bk(da) << 13,
                    hi | (j.nz as u64 >> 2) << 9,
                    hi | bk(dl.max(da)) << 9 | bk(dy) << 13,
                    hi | bk(e) << 9,
                    hi | bk((dl + da) / 2) << 9,
                    hi | dis << 9 | 1 << 20,
                    hi | dis << 9 | bk(dl + da) << 14 | 2 << 20,
                    hi | dis << 9 | bk(e) << 14 | 3 << 20,
                    hi | bk(dl + da + dy) << 9 | 4 << 20,
                ];
                for i in 0..10 {
                    out[i] = t << 32 | v[i];
                }
                3 + j.i.min(1)
            }
            _ => {
                let n = j.cur_n();
                let (r, col) = (n / 8, n % 8);
                let at = |blk: usize, nn: usize| co[blk * 64 + nn] as i32;
                let l = lb.map(|x| at(x, n)).unwrap_or(0);
                let a = ab.map(|x| at(x, n)).unwrap_or(0);
                let al = match (lb, ab) {
                    (Some(_), Some(_)) => at(b - bw - 1, n),
                    _ => 0,
                };
                let y = yb.map(|x| j.coef[0][x * 64 + n] as i32).unwrap_or(0);
                if j.esc > 0 {
                    let ck = (n as u64) << 2 | c as u64;
                    for (i, o) in out.iter_mut().enumerate() {
                        *o = (0xE000_0000u64 | ck << 4 | j.esc as u64) << 32 | i as u64 | (j.esc_sign as u64) << 8;
                    }
                    return 5;
                }
                if j.part == JPart::Int {
                    let k = j.i.min(63);
                    let rem = (j.nz - k.min(j.nz)).min(15) as u64;
                    let ck = ((k as u64) << 2 | c as u64 | rem << 8) << 32;
                    let up = if r >= 1 { at(b, n - 8) } else { 0 };
                    let lf = if col >= 1 { at(b, n - 1) } else { 0 };
                    let ep = if r == 0 || col == 0 {
                        crate::precomp::jpeg::edge_pred(co, &j.q[c], b, bw, r == 0, if r == 0 { col } else { r }).map(|x| x.clamp(-1023, 1023) as i32)
                    } else {
                        None
                    };
                    let ept = match ep {
                        Some(p) => (p.clamp(-15, 15) + 16) as u64 | 0x40,
                        None => 0,
                    };
                    let nz = j.seen.min(15) as u64;
                    let sa = bk(j.sumabs as u64);
                    let mag = (up.unsigned_abs() + lf.unsigned_abs() + l.unsigned_abs() + a.unsigned_abs()) as u64;
                    let kc = ((n as u64) << 2 | c as u64 | 0x4000) << 32;
                    out[0] = ck;
                    out[1] = ck | q(l) | q(a) << 4 | 1 << 24;
                    out[2] = ck | q(up) | q(lf) << 4 | 2 << 24;
                    out[3] = ck | nz | q(l) << 4 | 3 << 24;
                    out[4] = ck | (l.clamp(-15, 15) + 16) as u64 | ((a.clamp(-15, 15) + 16) as u64) << 8 | 4 << 24;
                    out[5] = ck | sa | q(a + l) << 4 | 5 << 24;
                    out[6] = ck | bk(mag) | (j.nz as u64) << 4 | 6 << 24;
                    out[7] = ck | q(y) | q(up) << 4 | nz.min(7) << 8 | 7 << 24;
                    out[8] = kc | q(l) | q(a) << 4 | q(up) << 8 | q(lf) << 12;
                    out[9] = ck | ept | q(l) << 7 | q(a) << 11 | 9 << 24 | ((al.clamp(-7, 7) + 8) as u64) << 15;
                    6 + (k > 0) as usize + (k > 5) as usize + (k > 20) as usize
                } else {
                    let row = j.part == JPart::Row;
                    let e = j.i.min(6);
                    let pr = j.epred[e];
                    let has = pr != i32::MIN;
                    let p = if has { pr } else { 0 };
                    let ce = (0xED00_0000u64 | (row as u64) << 12 | (e as u64) << 8 | c as u64 | (has as u64) << 4) << 32;
                    let prev = if e > 0 { at(b, if row { e } else { e * 8 }) } else { 0 };
                    let pc = (p.clamp(-31, 31) + 32) as u64;
                    let nzb = (j.nz as u64).min(48) >> 2;
                    let sa = bk(j.sumabs as u64);
                    let nbr = if row { a } else { l };
                    let oth = if row { l } else { a };
                    out[0] = ce | pc;
                    out[1] = ce | q(p) | q(nbr) << 4 | q(oth) << 8 | 1 << 24;
                    out[2] = ce | (p.clamp(-7, 7) + 8) as u64 | nzb << 4 | 2 << 24;
                    out[3] = ce | q(p) | q(prev) << 4 | 3 << 24;
                    out[4] = ce | q(p) | q(y) << 4 | 4 << 24;
                    out[5] = ce | (p.clamp(-127, 127) + 128) as u64 | 5 << 24;
                    out[6] = ce | q(p) | sa << 4 | 6 << 24;
                    out[7] = ce | pc | q(nbr) << 8 | 7 << 24;
                    out[8] = ce | (p.clamp(-3, 3) + 4) as u64 | ((nbr.clamp(-3, 3) + 4) as u64) << 3 | ((prev.clamp(-3, 3) + 4) as u64) << 6 | 8 << 24;
                    out[9] = ce | q(nbr) | q(oth) << 4 | q(y) << 8 | 9 << 24;
                    10 + row as usize * 2 + (c > 0) as usize
                }
            }
        }
    }
}
