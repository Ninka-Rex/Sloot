//! MP3 mode: follow the plain layout byte by byte so the CM model knows which field the next byte belongs to
//! (layout of precomp::mp3::analyse_at), and its contexts.

use crate::precomp::mp3::{header, parse_side, regions, sf_widths, side_len, Gr, Hdr, Side, SFB_L};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Ph {
    Head,
    Blk,
    PreLen,
    Pre,
    Sf,
    Val,
    Nq,
    Quad,
    LeftLen,
    Left,
    StuffLen,
    Stuff,
    Done,
}

#[derive(Clone)]
pub struct Mp3St {
    ph: Ph,
    tmp: Vec<u8>, // bytes of the current multi-byte field / header block
    nf: usize,
    k: usize,
    sides: Vec<(Hdr, Side)>,
    prev_blk: Vec<u8>,
    rem: usize, // bytes left in Pre / Left / Stuff
    f: usize,
    gr: usize,
    ch: usize,
    i: usize,  // value index within the granule
    n: usize,  // values (or scalefactors) left in the current run
    esc: u8,   // 0 = first byte of a value, 1..2 = escape bytes
    escv: [u8; 3],
    widths: Vec<u8>,
    cur: [[i32; 576]; 2],
    prev: [[i32; 576]; 2],
    sf: [[u8; 40]; 2],
    psf: [[u8; 40]; 2],
    nq_prev: [u8; 2],
    gg_prev: [u32; 2],
    sfmap: Vec<u8>, // band (long blocks) of each transmitted scalefactor
}

impl Default for Mp3St {
    fn default() -> Self {
        Mp3St {
            ph: Ph::Head,
            tmp: Vec::new(),
            nf: 0,
            k: 0,
            sides: Vec::new(),
            prev_blk: Vec::new(),
            rem: 0,
            f: 0,
            gr: 0,
            ch: 0,
            i: 0,
            n: 0,
            esc: 0,
            escv: [0; 3],
            widths: Vec::new(),
            cur: [[0; 576]; 2],
            prev: [[0; 576]; 2],
            sf: [[0; 40]; 2],
            psf: [[0; 40]; 2],
            nq_prev: [0; 2],
            gg_prev: [0; 2],
            sfmap: Vec::new(),
        }
    }
}

fn bq(v: i32) -> u32 {
    match v.unsigned_abs() {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4..=5 => 4,
        6..=8 => 5,
        9..=15 => 6,
        _ => 7,
    }
}

impl Mp3St {
    fn gran(&self) -> Option<&Gr> {
        self.sides.get(self.f).map(|(_, s)| &s.g[self.gr][self.ch])
    }

    /// Enter the current granule / channel.
    fn start_granule(&mut self) {
        let Some((_, s)) = self.sides.get(self.f) else {
            self.ph = Ph::Done;
            return;
        };
        let x = s.g[self.gr][self.ch];
        self.widths = sf_widths(&x, self.gr, &s.scfsi[self.ch]);
        self.i = 0;
        self.cur[self.ch] = [0; 576];
        // long blocks: scalefactors are stored by band; bands reused through scfsi keep the previous granule's values
        let long = !(x.ws && x.bt == 2);
        self.sf[self.ch] = if long { self.psf[self.ch] } else { [0; 40] };
        self.sfmap.clear();
        if long {
            for (grp, (st, n)) in [(0u8, 6u8), (6, 5), (11, 5), (16, 5)].iter().enumerate() {
                if self.gr == 0 || !s.scfsi[self.ch][grp] {
                    self.sfmap.extend(*st..*st + *n);
                }
            }
        } else {
            self.sfmap.extend(0..self.widths.len() as u8);
        }
        if !self.widths.is_empty() {
            self.ph = Ph::Sf;
            self.n = self.widths.len();
        } else {
            self.begin_vals();
        }
    }

    fn begin_vals(&mut self) {
        let bv = self.gran().map(|x| x.bv as usize).unwrap_or(0);
        self.i = 0;
        self.esc = 0;
        if bv > 0 {
            self.ph = Ph::Val;
            self.n = bv * 2;
        } else {
            self.ph = Ph::Nq;
        }
    }

    fn end_granule(&mut self) {
        let c = self.ch;
        self.prev[c] = self.cur[c];
        self.psf[c] = self.sf[c];
        self.gg_prev[c] = self.gran().map(|x| x.gg).unwrap_or(0);
        let nch = self.sides.get(self.f).map(|(h, _)| h.nch).unwrap_or(1);
        if self.ch + 1 < nch {
            self.ch += 1;
        } else if self.gr == 0 {
            self.gr = 1;
            self.ch = 0;
        } else {
            self.ph = Ph::StuffLen;
            self.tmp.clear();
            return;
        }
        self.start_granule();
    }

    fn next_frame(&mut self) {
        self.f += 1;
        self.gr = 0;
        self.ch = 0;
        if self.f >= self.nf {
            self.ph = Ph::Done;
        } else {
            self.start_granule();
        }
    }

    pub fn push(&mut self, b: u8) {
        match self.ph {
            Ph::Head => {
                self.tmp.push(b);
                if self.tmp.len() == 8 {
                    self.nf = u32::from_le_bytes(self.tmp[0..4].try_into().unwrap()) as usize;
                    self.k = u32::from_le_bytes(self.tmp[4..8].try_into().unwrap()) as usize;
                    self.tmp.clear();
                    self.ph = if self.nf > 0 && self.nf < 1 << 24 { Ph::Blk } else { Ph::Done };
                }
            }
            Ph::Blk => {
                self.tmp.push(b);
                if self.tmp.len() < 4 {
                    return;
                }
                let Some(h) = header(&self.tmp) else {
                    self.ph = Ph::Done;
                    return;
                };
                let sl = side_len(h.nch);
                let tot = 4 + 2 * h.crc as usize + sl;
                if self.tmp.len() == tot {
                    match parse_side(&self.tmp[tot - sl..], h.nch) {
                        Some(s) => self.sides.push((h, s)),
                        None => {
                            self.ph = Ph::Done;
                            return;
                        }
                    }
                    self.prev_blk = std::mem::take(&mut self.tmp);
                    if self.sides.len() == self.nf {
                        self.ph = Ph::PreLen;
                    }
                }
            }
            Ph::PreLen | Ph::StuffLen | Ph::LeftLen => {
                self.tmp.push(b);
                let need = if self.ph == Ph::LeftLen { 2 } else { 4 };
                if self.tmp.len() == need {
                    let v = if need == 2 { u16::from_le_bytes([self.tmp[0], self.tmp[1]]) as usize } else { u32::from_le_bytes(self.tmp[..4].try_into().unwrap()) as usize };
                    self.tmp.clear();
                    let ph = self.ph;
                    let nb = if ph == Ph::PreLen { v } else { v.div_ceil(8) };
                    self.rem = nb;
                    self.ph = match ph {
                        Ph::PreLen => Ph::Pre,
                        Ph::LeftLen => Ph::Left,
                        _ => Ph::Stuff,
                    };
                    if nb == 0 {
                        self.after_raw(ph);
                    }
                }
            }
            Ph::Pre | Ph::Left | Ph::Stuff => {
                self.rem -= 1;
                if self.rem == 0 {
                    let of = match self.ph {
                        Ph::Pre => Ph::PreLen,
                        Ph::Left => Ph::LeftLen,
                        _ => Ph::StuffLen,
                    };
                    self.after_raw(of);
                }
            }
            Ph::Sf => {
                let j = self.widths.len() - self.n;
                let band = self.sfmap.get(j).copied().unwrap_or(39) as usize;
                if band < 40 {
                    self.sf[self.ch][band] = b;
                }
                self.n -= 1;
                if self.n == 0 {
                    self.begin_vals();
                }
            }
            Ph::Val | Ph::Quad => {
                self.escv[self.esc as usize] = b;
                if self.esc == 0 && b >= 0xFE {
                    self.esc = 1;
                    return;
                }
                if self.esc == 1 {
                    self.esc = 2;
                    return;
                }
                let (m, s) = if self.esc == 2 { (u16::from_be_bytes([self.escv[1], self.escv[2]]) as i32, self.escv[0] & 1) } else { ((b >> 1) as i32, b & 1) };
                self.esc = 0;
                if self.i < 576 {
                    self.cur[self.ch][self.i] = if s == 1 { -m } else { m };
                }
                self.i += 1;
                self.n -= 1;
                if self.n == 0 {
                    if self.ph == Ph::Val {
                        self.ph = Ph::Nq;
                    } else {
                        self.ph = Ph::LeftLen;
                        self.tmp.clear();
                    }
                }
            }
            Ph::Nq => {
                self.nq_prev[self.ch] = b;
                if b > 0 {
                    self.ph = Ph::Quad;
                    self.n = b as usize * 4;
                    self.esc = 0;
                } else {
                    self.ph = Ph::LeftLen;
                    self.tmp.clear();
                }
            }
            Ph::Done => {}
        }
    }

    /// A raw run (or a length field announcing 0 bytes) is complete; `of` is the length phase it belonged to.
    fn after_raw(&mut self, of: Ph) {
        match of {
            Ph::PreLen => {
                self.f = self.k;
                self.gr = 0;
                self.ch = 0;
                if self.f >= self.nf {
                    self.ph = Ph::Done;
                } else {
                    self.start_granule();
                }
            }
            Ph::LeftLen => self.end_granule(),
            _ => self.next_frame(),
        }
    }

    /// Contexts for the next byte; returns (mixer selector with low 3 bits clear, APM context < 256).
    pub fn contexts(&self, c4: u32, out: &mut [(u32, u32)]) -> (usize, u32) {
        let fid = (self.ph as u32) << 24 | (self.esc as u32) << 28;
        let fill = |out: &mut [(u32, u32)], ctx: &[(u32, u32)]| {
            for (k, o) in out.iter_mut().enumerate() {
                *o = ctx[k % ctx.len()];
                o.0 ^= ((k / ctx.len()) as u32) << 21;
            }
        };
        match self.ph {
            Ph::Val | Ph::Quad => {
                let c = self.ch;
                let i = self.i.min(575);
                let x = self.gran().copied().unwrap_or_default();
                let sri = self.sides.get(self.f).map(|(h, _)| h.sri).unwrap_or(0);
                let (ra, rb) = regions(&x, sri);
                let tn = if self.ph == Ph::Quad { 32 + x.c1t } else { x.tab[if i < ra { 0 } else if i < rb { 1 } else { 2 }] };
                let at = |k: usize| -> i32 { if i >= k { self.cur[c][i - k] } else { 0 } };
                let (a1, a2) = (at(1).abs(), at(2).abs());
                let pv = self.prev[c][i].abs();
                let pv1 = if i + 1 < 576 { self.prev[c][i + 1].abs() } else { 0 };
                let pvm = if i > 0 { self.prev[c][i - 1].abs() } else { 0 };
                let oc = if c == 1 { self.cur[0][i].abs() } else { 0 };
                let ocf = (c == 1) as u32;
                let bt = if x.ws { x.bt } else { 0 } | (x.mixed as u32) << 2;
                let m = |v: i32, l: i32| v.min(l) as u32;
                let half = (i & 1) as u32;
                let fi = fid | (i as u32) << 8 | half << 20;
                let sum = (a1 + a2 + pv + pv1 + pvm + oc).min(255) as u32;
                // scalefactor band of index i (long blocks) and its scalefactor; global gain change vs the previous granule
                let sfb = if bt == 0 { SFB_L[sri].iter().position(|&e| e as usize > i).unwrap_or(22).saturating_sub(1) as u32 } else { 31 };
                let sfv = if bt == 0 { self.sf[c][sfb as usize] as u32 } else { 0 };
                let dg = x.gg as i32 - self.gg_prev[c] as i32;
                let hb = if self.esc > 0 { self.escv[0] as u32 | (self.escv[1] as u32) << 8 } else { 0 };
                let ctx = [
                    (fi, hb),
                    (fi, m(a1, 15) | m(a2, 15) << 4 | hb << 8),
                    (fi, m(pv, 15) | m(pv1, 15) << 4 | m(pvm, 15) << 8),
                    (fi | ocf << 21, m(oc, 15) | bq(a1) << 5),
                    (fid | tn << 8 | half << 16, m(a1, 31) | m(pv, 31) << 5 | hb << 10),
                    (fid | (i as u32 >> 2) << 8 | tn << 16, bq(a1) | bq(a2) << 3 | bq(pv) << 6 | bq(oc) << 9 | ocf << 12),
                    (fi, bq(a1) | bq(pv) << 3 | bq(oc) << 6 | bt << 9),
                    (fid | (i as u32 >> 3) << 8 | half << 16, sum),
                    (fid | half << 8, m(a1, 63) | m(a2, 63) << 6 | hb << 12),
                    (fid | (x.gg >> 2) << 8 | (i as u32 >> 4) << 16, bq(a1) | bq(pv) << 3),
                    (fid | bt << 8 | (i as u32 >> 1) << 12, tn | bq(a1) << 6),
                    (fi | (c as u32) << 22, m(pvm + pv + pv1, 31) | m(a1, 7) << 5),
                    (fid | sfb << 8 | ((bt > 0) as u32) << 13 | 0x4000, sfv | bq(a1) << 4 | bq(pv) << 7),
                    (fid | (i as u32 >> 2) << 8 | 0x8000, bq(pv) | ((dg.clamp(-8, 7) + 8) as u32) << 3 | bq(a1) << 7),
                    (fi, (x.gg >> 1) | bq(a1) << 8),
                    (fid | m(a1, 15) << 8 | m(oc, 15) << 12 | ocf << 16, m(pv, 15) | m(a2, 15) << 4),
                ];
                fill(out, &ctx);
                let isel = (if self.ph == Ph::Quad { 7 } else { (i >> 6).min(6) }) << 3 | (bq(a1).min(3) as usize) << 6;
                (isel & 0xf8, m(a1, 15) | m(pv, 15) << 4)
            }
            Ph::Sf => {
                let j = self.sfmap.get(self.widths.len() - self.n).copied().unwrap_or(39).min(39) as usize;
                let c = self.ch;
                let w = self.widths.get(self.widths.len() - self.n).copied().unwrap_or(0) as u32;
                let last = if j > 0 { self.sf[c][j - 1] as u32 } else { 0 };
                let oc = if c == 1 { self.sf[0][j] as u32 | 0x100 } else { 0 };
                let ps = self.psf[c][j] as u32;
                let ctx = [
                    (fid | (j as u32) << 8, ps | w << 8),
                    (fid | (j as u32) << 8, last | w << 8),
                    (fid | (j as u32) << 8, oc | w << 9),
                    (fid | w << 8, last | ps << 8),
                    (fid | (j as u32) << 8, last | ps << 8 | oc << 16),
                ];
                fill(out, &ctx);
                (0xc0, ps & 0xff)
            }
            Ph::Blk => {
                let j = self.tmp.len() as u32;
                let pb = self.prev_blk.get(j as usize).copied().unwrap_or(0) as u32;
                let ctx = [(fid | j << 8, pb), (fid | j << 8, pb | (c4 & 0xff) << 8), (fid | j << 8, 0), (fid | j << 8, c4 & 0xffff)];
                fill(out, &ctx);
                (0xf0, pb & 0xff)
            }
            Ph::Nq => {
                let x = self.gran().copied().unwrap_or_default();
                let ctx = [(fid, self.nq_prev[self.ch] as u32), (fid | 1 << 8, x.bv), (fid | 2 << 8, x.p23 >> 4)];
                fill(out, &ctx);
                (0xe8, 0)
            }
            _ => {
                let ctx = [(fid, 0), (fid | 1 << 8, c4 & 0xff), (fid | 2 << 8, c4 & 0xffff), (fid | 3 << 8, c4 & 0xff_ffff)];
                fill(out, &ctx);
                (0xe0, c4 & 0xff)
            }
        }
    }
}
