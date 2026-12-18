//! JBIG2 generic regions (exp 316): scanned books in PDFs (`/JBIG2Decode`) are often one immediate lossless generic
//! region per page, arithmetic coded (MQ coder, ITU T.88 6.2 / Annex E). Its coded bytes barely shrink under any
//! general model (97 % under `high`), but the page behind them is a bilevel bitmap that a model of its own codes far
//! smaller (`crate::bilevel`).
//!
//! The scan only marks a region segment (`region_len`: header, region information, generic region flags and AT
//! pixels, then the coded data) as a unit of its own; its coder (`bilevel::compress_jbig2`) decodes the MQ code to the
//! bitmap here (`analyse`) and codes it again with the standard MQ encoder. The encoders found in PDFs end the code
//! differently (flush and marker bytes), so the original's bytes from the first one that differs are kept (a few).
//! A segment whose re-encoding differs anywhere before its last bytes is refused, and the unit is coded as bytes.
//!
//! Bitmap: rows of `(w + 7) / 8` bytes, most significant bit first, 1 = set, padding bits 0.
//! Recon: `[1][var header length][header][var bytes of the new code kept][var tail length][tail]`.

/// MQ coder probability states (T.88 Table E.1): Qe, next state after an MPS, after an LPS, MPS switch.
const QE: [(u32, u8, u8, bool); 47] = [
    (0x5601, 1, 1, true),
    (0x3401, 2, 6, false),
    (0x1801, 3, 9, false),
    (0x0AC1, 4, 12, false),
    (0x0521, 5, 29, false),
    (0x0221, 38, 33, false),
    (0x5601, 7, 6, true),
    (0x5401, 8, 14, false),
    (0x4801, 9, 14, false),
    (0x3801, 10, 14, false),
    (0x3001, 11, 17, false),
    (0x2401, 12, 18, false),
    (0x1C01, 13, 20, false),
    (0x1601, 29, 21, false),
    (0x5601, 15, 14, true),
    (0x5401, 16, 14, false),
    (0x5101, 17, 15, false),
    (0x4801, 18, 16, false),
    (0x3801, 19, 17, false),
    (0x3401, 20, 18, false),
    (0x3001, 21, 19, false),
    (0x2801, 22, 19, false),
    (0x2401, 23, 20, false),
    (0x2201, 24, 21, false),
    (0x1C01, 25, 22, false),
    (0x1801, 26, 23, false),
    (0x1601, 27, 24, false),
    (0x1401, 28, 25, false),
    (0x1201, 29, 26, false),
    (0x1101, 30, 27, false),
    (0x0AC1, 31, 28, false),
    (0x09C1, 32, 29, false),
    (0x08A1, 33, 30, false),
    (0x0521, 34, 31, false),
    (0x0441, 35, 32, false),
    (0x02A1, 36, 33, false),
    (0x0221, 37, 34, false),
    (0x0141, 38, 35, false),
    (0x0111, 39, 36, false),
    (0x0085, 40, 37, false),
    (0x0049, 41, 38, false),
    (0x0025, 42, 39, false),
    (0x0015, 43, 40, false),
    (0x0009, 44, 41, false),
    (0x0005, 45, 42, false),
    (0x0001, 45, 43, false),
    (0x5601, 46, 46, false),
];

/// A context's state: index << 1 | MPS.
type Cx = u8;

/// MQ decoder (T.88 Annex E.3); bytes past the end read as 0xFF.
struct MqDec<'a> {
    d: &'a [u8],
    bp: usize,
    c: u32,
    a: u32,
    ct: u32,
}

impl<'a> MqDec<'a> {
    fn new(d: &'a [u8]) -> Self {
        let mut m = MqDec { d, bp: 0, c: (Self::at(d, 0) as u32) << 16, a: 0x8000, ct: 0 };
        m.bytein();
        m.c <<= 7;
        m.ct -= 7;
        m
    }
    #[inline(always)]
    fn at(d: &[u8], i: usize) -> u8 {
        *d.get(i).unwrap_or(&0xFF)
    }
    #[inline(always)]
    fn bytein(&mut self) {
        if Self::at(self.d, self.bp) == 0xFF {
            let b1 = Self::at(self.d, self.bp + 1);
            if b1 > 0x8F {
                self.c = self.c.wrapping_add(0xFF00);
                self.ct = 8;
            } else {
                self.bp += 1;
                self.c = self.c.wrapping_add((b1 as u32) << 9);
                self.ct = 7;
            }
        } else {
            self.bp += 1;
            self.c = self.c.wrapping_add((Self::at(self.d, self.bp) as u32) << 8);
            self.ct = 8;
        }
    }
    #[inline(always)]
    fn decode(&mut self, cx: &mut Cx) -> u32 {
        let (qe, nmps, nlps, sw) = QE[(*cx >> 1) as usize];
        let mut mps = (*cx & 1) as u32;
        let a = self.a.wrapping_sub(qe);
        let d;
        let next;
        if (self.c >> 16) < qe {
            // LPS sub-interval
            if a < qe {
                d = mps;
                next = nmps;
            } else {
                d = 1 ^ mps;
                if sw {
                    mps = d;
                }
                next = nlps;
            }
            self.a = qe;
        } else {
            self.c = self.c.wrapping_sub(qe << 16);
            if a & 0x8000 != 0 {
                self.a = a;
                return mps;
            }
            if a < qe {
                d = 1 ^ mps;
                if sw {
                    mps = d;
                }
                next = nlps;
            } else {
                d = mps;
                next = nmps;
            }
            self.a = a;
        }
        loop {
            if self.ct == 0 {
                self.bytein();
            }
            self.a <<= 1;
            self.c <<= 1;
            self.ct -= 1;
            if self.a & 0x8000 != 0 {
                break;
            }
        }
        *cx = next << 1 | mps as u8;
        d
    }
}

/// MQ encoder (T.88 Annex E.2) with the common flush (SETBITS and two BYTEOUTs).
struct MqEnc {
    a: u32,
    c: u32,
    ct: u32,
    b: u8,
    have_b: bool, // B is a real byte (the first one stands before the start and is never written)
    out: Vec<u8>,
}

impl MqEnc {
    fn new(cap: usize) -> Self {
        MqEnc { a: 0x8000, c: 0, ct: 12, b: 0, have_b: false, out: Vec::with_capacity(cap) }
    }
    #[inline(always)]
    fn emit(&mut self) {
        if self.have_b {
            self.out.push(self.b);
        }
        self.have_b = true;
    }
    #[inline(always)]
    fn byteout(&mut self) {
        if self.b == 0xFF {
            self.emit();
            self.b = (self.c >> 20) as u8;
            self.c &= 0xFFFFF;
            self.ct = 7;
        } else if self.c < 0x8000000 {
            self.emit();
            self.b = (self.c >> 19) as u8;
            self.c &= 0x7FFFF;
            self.ct = 8;
        } else {
            self.b = self.b.wrapping_add(1);
            if self.b == 0xFF {
                self.c &= 0x7FFFFFF;
                self.emit();
                self.b = (self.c >> 20) as u8;
                self.c &= 0xFFFFF;
                self.ct = 7;
            } else {
                self.emit();
                self.b = (self.c >> 19) as u8;
                self.c &= 0x7FFFF;
                self.ct = 8;
            }
        }
    }
    #[inline(always)]
    fn renorm(&mut self) {
        loop {
            self.a <<= 1;
            self.c <<= 1;
            self.ct -= 1;
            if self.ct == 0 {
                self.byteout();
            }
            if self.a & 0x8000 != 0 {
                break;
            }
        }
    }
    #[inline(always)]
    fn encode(&mut self, cx: &mut Cx, d: u32) {
        let (qe, nmps, nlps, sw) = QE[(*cx >> 1) as usize];
        let mps = (*cx & 1) as u32;
        if d == mps {
            self.a -= qe;
            if self.a & 0x8000 == 0 {
                if self.a < qe {
                    self.a = qe;
                } else {
                    self.c += qe;
                }
                *cx = nmps << 1 | mps as u8;
                self.renorm();
            } else {
                self.c += qe;
            }
        } else {
            self.a -= qe;
            if self.a < qe {
                self.c += qe;
            } else {
                self.a = qe;
            }
            *cx = nlps << 1 | (if sw { 1 ^ mps } else { mps }) as u8;
            self.renorm();
        }
    }
    fn finish(mut self) -> Vec<u8> {
        let t = self.c + self.a;
        self.c |= 0xFFFF;
        if self.c >= t {
            self.c -= 0x8000;
        }
        self.c <<= self.ct;
        self.byteout();
        self.c <<= self.ct;
        self.byteout();
        self.emit();
        self.out
    }
}

/// What the region's generic coding uses.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Gen {
    pub(crate) w: usize,
    pub(crate) h: usize,
    template: u8,
    tpgdon: bool,
    at: [(i8, i8); 4],
}

impl Gen {
    pub(crate) fn stride(&self) -> usize {
        self.w.div_ceil(8)
    }
    fn default_at(&self) -> bool {
        match self.template {
            0 => self.at == [(3, -1), (-3, -1), (2, -2), (-2, -2)],
            1 => self.at[0] == (3, -1),
            _ => self.at[0] == (2, -1),
        }
    }
}

/// The context pixels of each template in the standard's bit order (bit 0 first); `None` = the next AT pixel.
fn template_px(t: u8) -> &'static [Option<(i8, i8)>] {
    const T0: [Option<(i8, i8)>; 16] = [
        Some((-1, 0)), Some((-2, 0)), Some((-3, 0)), Some((-4, 0)), None, Some((2, -1)), Some((1, -1)), Some((0, -1)),
        Some((-1, -1)), Some((-2, -1)), None, None, Some((1, -2)), Some((0, -2)), Some((-1, -2)), None,
    ];
    const T1: [Option<(i8, i8)>; 13] = [
        Some((-1, 0)), Some((-2, 0)), Some((-3, 0)), None, Some((2, -1)), Some((1, -1)), Some((0, -1)), Some((-1, -1)),
        Some((-2, -1)), Some((2, -2)), Some((1, -2)), Some((0, -2)), Some((-1, -2)),
    ];
    const T2: [Option<(i8, i8)>; 10] =
        [Some((-1, 0)), Some((-2, 0)), None, Some((1, -1)), Some((0, -1)), Some((-1, -1)), Some((-2, -1)), Some((1, -2)), Some((0, -2)), Some((-1, -2))];
    const T3: [Option<(i8, i8)>; 10] =
        [Some((-1, 0)), Some((-2, 0)), Some((-3, 0)), Some((-4, 0)), None, Some((1, -1)), Some((0, -1)), Some((-1, -1)), Some((-2, -1)), Some((-3, -1))];
    match t {
        0 => &T0,
        1 => &T1,
        2 => &T2,
        _ => &T3,
    }
}

/// The typical-prediction pseudo pixel's context (T.88 6.2.5.7).
const SLTP: [usize; 4] = [0x9B25, 0x0795, 0x00E5, 0x0195];

/// A bitmap being decoded or encoded.
struct Bits<'a> {
    b: &'a [u8],
    st: usize,
    w: usize,
}

impl Bits<'_> {
    #[inline(always)]
    fn px(&self, x: isize, y: isize) -> u32 {
        if x < 0 || y < 0 || x as usize >= self.w {
            return 0;
        }
        (self.b[y as usize * self.st + (x as usize >> 3)] >> (7 - (x as usize & 7))) as u32 & 1
    }
}

/// The context of pixel (x, y) the slow way (any template and AT pixels).
fn ctx_slow(g: &Gen, bm: &Bits, x: usize, y: usize) -> usize {
    let mut c = 0usize;
    let mut a = 0;
    for (bit, p) in template_px(g.template).iter().enumerate() {
        let (dx, dy) = match p {
            Some(d) => *d,
            None => {
                a += 1;
                g.at[a - 1]
            }
        };
        c |= (bm.px(x as isize + dx as isize, y as isize + dy as isize) as usize) << bit;
    }
    c
}

/// Row windows for template 0 with its default AT pixels: bit j of `r1` = pixel x + 3 - j of the row above, of `r2`
/// = pixel x + 2 - j two rows up, of `r0` = pixel x - 1 - j of this row; the context is then the standard's.
#[inline(always)]
fn row_bit(row: &[u8], x: usize, w: usize) -> u32 {
    if x >= w {
        0
    } else {
        (row[x >> 3] >> (7 - (x & 7))) as u32 & 1
    }
}

/// Decode the region's pixels from `code`. Returns the bitmap.
fn decode(g: &Gen, code: &[u8]) -> Vec<u8> {
    let st = g.stride();
    let mut bm = vec![0u8; st * g.h];
    let mut cx = vec![0 as Cx; 1 << 16];
    let mut dec = MqDec::new(code);
    let mut ltp = false;
    let fast = g.template == 0 && g.default_at();
    for y in 0..g.h {
        if g.tpgdon {
            ltp ^= dec.decode(&mut cx[SLTP[g.template as usize]]) == 1;
            if ltp {
                if y > 0 {
                    bm.copy_within((y - 1) * st..y * st, y * st);
                }
                continue;
            }
        }
        if fast {
            let (above, cur) = bm.split_at_mut(y * st);
            let cur = &mut cur[..st];
            let zero = [0u8; 0];
            let r1row: &[u8] = if y >= 1 { &above[(y - 1) * st..y * st] } else { &zero };
            let r2row: &[u8] = if y >= 2 { &above[(y - 2) * st..(y - 1) * st] } else { &zero };
            let w = g.w;
            let get1 = |x: usize| if y >= 1 { row_bit(r1row, x, w) } else { 0 };
            let get2 = |x: usize| if y >= 2 { row_bit(r2row, x, w) } else { 0 };
            // windows at x = 0: r1 holds pixels 3..-3 (bits 0..6), r2 pixels 2..-2
            let mut r1 = get1(0) << 3 | get1(1) << 2 | get1(2) << 1 | get1(3);
            let mut r2 = get2(0) << 2 | get2(1) << 1 | get2(2);
            let mut r0 = 0u32;
            let mut byte = 0u8;
            for x in 0..w {
                let c = ((r2 & 0x1F) << 11 | (r1 & 0x7F) << 4 | (r0 & 0xF)) as usize;
                let v = dec.decode(&mut cx[c]);
                byte |= (v as u8) << (7 - (x & 7));
                if x & 7 == 7 {
                    cur[x >> 3] = byte;
                    byte = 0;
                }
                r0 = r0 << 1 | v;
                r1 = r1 << 1 | get1(x + 4);
                r2 = r2 << 1 | get2(x + 3);
            }
            if w & 7 != 0 {
                cur[w >> 3] = byte;
            }
        } else {
            for x in 0..g.w {
                let c = ctx_slow(g, &Bits { b: &bm, st, w: g.w }, x, y);
                if dec.decode(&mut cx[c]) == 1 {
                    bm[y * st + (x >> 3)] |= 0x80 >> (x & 7);
                }
            }
        }
    }
    bm
}

/// Code the bitmap again (the standard encoder; ends with SETBITS and two BYTEOUTs, no marker).
fn encode(g: &Gen, bm: &[u8]) -> Vec<u8> {
    let st = g.stride();
    let mut cx = vec![0 as Cx; 1 << 16];
    let mut enc = MqEnc::new(bm.len() / 8 + 64);
    let mut ltp = false;
    let fast = g.template == 0 && g.default_at();
    let w = g.w;
    for y in 0..g.h {
        let cur = &bm[y * st..(y + 1) * st];
        if g.tpgdon {
            let same = if y == 0 { cur.iter().all(|&b| b == 0) } else { cur == &bm[(y - 1) * st..y * st] };
            enc.encode(&mut cx[SLTP[g.template as usize]], (same != ltp) as u32);
            ltp = same;
            if ltp {
                continue;
            }
        }
        if fast {
            let zero = [0u8; 0];
            let r1row: &[u8] = if y >= 1 { &bm[(y - 1) * st..y * st] } else { &zero };
            let r2row: &[u8] = if y >= 2 { &bm[(y - 2) * st..(y - 1) * st] } else { &zero };
            let get1 = |x: usize| if y >= 1 { row_bit(r1row, x, w) } else { 0 };
            let get2 = |x: usize| if y >= 2 { row_bit(r2row, x, w) } else { 0 };
            let mut r1 = get1(0) << 3 | get1(1) << 2 | get1(2) << 1 | get1(3);
            let mut r2 = get2(0) << 2 | get2(1) << 1 | get2(2);
            let mut r0 = 0u32;
            for x in 0..w {
                let c = ((r2 & 0x1F) << 11 | (r1 & 0x7F) << 4 | (r0 & 0xF)) as usize;
                let v = row_bit(cur, x, w);
                enc.encode(&mut cx[c], v);
                r0 = r0 << 1 | v;
                r1 = r1 << 1 | get1(x + 4);
                r2 = r2 << 1 | get2(x + 3);
            }
        } else {
            for x in 0..w {
                let bits = Bits { b: bm, st, w };
                let c = ctx_slow(g, &bits, x, y);
                enc.encode(&mut cx[c], bits.px(x as isize, y as isize));
            }
        }
    }
    enc.finish()
}

/// A region segment's header at the start of `w`: (header length, region, coded length).
fn parse(w: &[u8]) -> Option<(usize, Gen, usize)> {
    parse_as(w, true)
}

/// `parse`, with `whole`: the coded data must be in `w` too.
fn parse_as(w: &[u8], whole: bool) -> Option<(usize, Gen, usize)> {
    if w.len() < 11 {
        return None;
    }
    let fl = w[4];
    if fl & 0x80 != 0 || !matches!(fl & 0x3F, 38 | 39) {
        return None;
    }
    // referred-to segments: none (a short form count of 0, retain bits 0)
    if w[5] != 0 {
        return None;
    }
    let mut p = 6 + if fl & 0x40 != 0 { 4 } else { 1 };
    let len = u32::from_be_bytes(w.get(p..p + 4)?.try_into().ok()?) as usize;
    p += 4;
    let be = |at: usize| -> Option<u32> { Some(u32::from_be_bytes(w.get(at..at + 4)?.try_into().ok()?)) };
    let (rw, rh) = (be(p)? as usize, be(p + 4)? as usize);
    let comb = *w.get(p + 16)?;
    let gf = *w.get(p + 17)?;
    if comb & 0xF8 != 0 || gf & 0xF1 != 0 || rw == 0 || rh == 0 || rw > 1 << 16 || rh > 1 << 17 || rw.div_ceil(8) * rh > 64 << 20 {
        return None;
    }
    let template = (gf >> 1) & 3;
    let nat = if template == 0 { 4 } else { 1 };
    let a = w.get(p + 18..p + 18 + 2 * nat)?;
    let mut at = [(0i8, 0i8); 4];
    for k in 0..nat {
        at[k] = (a[2 * k] as i8, a[2 * k + 1] as i8);
        // AT pixels lie above, or left on this row (T.88 6.2.5.4)
        if at[k].1 > 0 || (at[k].1 == 0 && at[k].0 >= 0) || at[k].1 < -128 {
            return None;
        }
    }
    let hl = p + 18 + 2 * nat;
    let dl = len.checked_sub(18 + 2 * nat)?;
    if dl < 2 || (whole && hl + dl > w.len()) || len == 0xFFFF_FFFF {
        return None;
    }
    Some((hl, Gen { w: rw, h: rh, template, tpgdon: gf & 8 != 0, at }, dl))
}

/// Whether a region of `w` x `h` pixels can come from `dl` coded bytes. The bound is far above real pages (a blank
/// scanned page: 165,000 pixels a byte); it keeps a header that claims a huge page for a few bytes from costing a
/// full decode, here and in the bilevel decoder (rev 4 on).
pub fn plausible(w: usize, h: usize, dl: usize) -> bool {
    (w as u64) * (h as u64) <= ((dl as u64) + 64) << 18
}

/// The longest tail of the original code kept in a recipe: more means the encoder that made it is not the standard's.
const MAX_TAIL: usize = 64;

/// The length of a generic region segment at the start of `w` whose coding this module handles (the header only is read).
pub fn region_len(w: &[u8]) -> Option<usize> {
    parse(w).map(|(hl, _, dl)| hl + dl)
}

/// A generic region segment at the start of `w`: (bytes used, bitmap, recon, width), when coding the bitmap again
/// gives the segment back.
pub fn analyse(w: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>, usize)> {
    let (hl, g, dl) = parse(w)?;
    if !plausible(g.w, g.h, dl) {
        return None;
    }
    let code = &w[hl..hl + dl];
    let bm = decode(&g, code);
    let again = encode(&g, &bm);
    let keep = again.iter().zip(code).take_while(|(a, b)| a == b).count().min(dl);
    let tail = &code[keep..];
    if tail.len() > MAX_TAIL {
        return None;
    }
    let mut recon = vec![1u8];
    put_var(&mut recon, hl as u64);
    recon.extend_from_slice(&w[..hl]);
    put_var(&mut recon, keep as u64);
    put_var(&mut recon, tail.len() as u64);
    recon.extend_from_slice(tail);
    Some((hl + dl, bm, recon, g.w))
}

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

fn get_var(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for s in 0..10 {
        let x = *b.get(*p)?;
        *p += 1;
        v |= ((x & 0x7F) as u64) << (7 * s);
        if x < 0x80 {
            return Some(v);
        }
    }
    None
}

/// A recipe's region size: (width, height).
pub fn geometry(recon: &[u8]) -> Option<(usize, usize, usize)> {
    if recon.first() != Some(&1) {
        return None;
    }
    let mut p = 1;
    let hl = get_var(recon, &mut p)? as usize;
    let (_, g, dl) = parse_hdr(recon.get(p..p.checked_add(hl)?)?)?;
    Some((g.w, g.h, dl))
}

/// The segment from its bitmap and recipe.
pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    if recon.first() != Some(&1) {
        return None;
    }
    let mut p = 1;
    let hl = get_var(recon, &mut p)? as usize;
    let hdr = recon.get(p..p.checked_add(hl)?)?;
    p += hl;
    let keep = get_var(recon, &mut p)? as usize;
    let tl = get_var(recon, &mut p)? as usize;
    let tail = recon.get(p..p.checked_add(tl)?)?;
    // (the header is parsed against a buffer long enough for its stated data length)
    let (hl2, g, dl) = parse_hdr(hdr)?;
    if hl2 != hl || plain.len() != g.stride() * g.h || keep.checked_add(tl)? != dl {
        return None;
    }
    let again = encode(&g, plain);
    // (keep is checked against the coded bytes before anything is sized by it: dl comes from the header)
    let kept = again.get(..keep)?;
    let mut out = Vec::with_capacity(hl + keep + tl);
    out.extend_from_slice(hdr);
    out.extend_from_slice(kept);
    out.extend_from_slice(tail);
    Some(out)
}

/// `parse` of a header alone (its data length is not checked against a buffer).
fn parse_hdr(h: &[u8]) -> Option<(usize, Gen, usize)> {
    parse_as(h, false)
}

/// A generic region segment of a bitmap (template 0, TPGDON, the default AT pixels), for tests elsewhere.
#[cfg(test)]
pub fn test_segment(w: usize, h: usize, bm: &[u8]) -> Vec<u8> {
    let g = Gen { w, h, template: 0, tpgdon: true, at: [(3, -1), (-3, -1), (2, -2), (-2, -2)] };
    let code = encode(&g, bm);
    let mut s = vec![0, 0, 0, 1, 38, 0, 1];
    s.extend_from_slice(&((26 + code.len()) as u32).to_be_bytes());
    s.extend_from_slice(&(w as u32).to_be_bytes());
    s.extend_from_slice(&(h as u32).to_be_bytes());
    s.extend_from_slice(&[0; 8]);
    s.push(0);
    s.push(8);
    for (x, y) in g.at {
        s.push(x as u8);
        s.push(y as u8);
    }
    s.extend_from_slice(&code);
    s
}

/// Quick test of a position: a generic region segment's flags (type 38 / 39, not deferred) and no referred-to segments.
#[inline(always)]
pub fn maybe(w: &[u8]) -> bool {
    w.len() > 40 && w[4] & 0xBE == 0x26 && w[5] == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(g: &Gen, bm: &[u8], marker: bool) -> Vec<u8> {
        let mut code = encode(g, bm);
        if marker {
            code.extend_from_slice(&[0xFF, 0xAC]);
        }
        let nat = if g.template == 0 { 4 } else { 1 };
        let mut s = vec![0, 0, 0, 1, 38, 0, 1];
        s.extend_from_slice(&((18 + 2 * nat + code.len()) as u32).to_be_bytes());
        s.extend_from_slice(&(g.w as u32).to_be_bytes());
        s.extend_from_slice(&(g.h as u32).to_be_bytes());
        s.extend_from_slice(&[0; 8]);
        s.push(0);
        s.push(g.template << 1 | (g.tpgdon as u8) << 3);
        for k in 0..nat {
            s.push(g.at[k].0 as u8);
            s.push(g.at[k].1 as u8);
        }
        s.extend_from_slice(&code);
        s
    }

    fn page(w: usize, h: usize, seed: u64) -> Vec<u8> {
        let st = w.div_ceil(8);
        let mut bm = vec![0u8; st * h];
        let mut r = seed;
        for y in 0..h {
            for x in 0..w {
                r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                // blobs: letters-ish rectangles plus noise
                let ink = ((x / 7 + y / 11) % 3 == 0 && (y % 40) < 25) as u64;
                if (r >> 60) < 1 + 12 * ink {
                    bm[y * st + x / 8] |= 0x80 >> (x & 7);
                }
            }
        }
        // a few repeated rows (typical prediction)
        for y in (10..h).step_by(17) {
            let (a, b) = bm.split_at_mut(y * st);
            b[..st].copy_from_slice(&a[(y - 1) * st..y * st]);
        }
        bm
    }

    #[test]
    fn generic_regions_round_trip() {
        let ats = [[(3i8, -1i8), (-3, -1), (2, -2), (-2, -2)], [(4, -2), (-3, -1), (1, -2), (-5, 0)], [(2, -1), (0, 0), (0, 0), (0, 0)]];
        for template in 0..4u8 {
            for tp in [false, true] {
                for (ai, at) in ats.iter().enumerate() {
                    if (template > 0 && ai == 1) || (template == 0 && ai == 2) {
                        continue;
                    }
                    let g = Gen { w: 203, h: 61, template, tpgdon: tp, at: *at };
                    let bm = page(g.w, g.h, template as u64 * 7 + ai as u64);
                    for marker in [false, true] {
                        let s = seg(&g, &bm, marker);
                        assert!(parse(&s).is_some(), "parse t{template} tp{tp} at{ai}");
                        let (used, plain, recon, w) = analyse(&s).expect("analyse");
                        assert_eq!((used, w), (s.len(), g.w));
                        assert_eq!(plain, bm, "t{template} tp{tp} at{ai}");
                        assert_eq!(rebuild(&plain, &recon).unwrap(), s);
                        assert_eq!(geometry(&recon).map(|(w, h, _)| (w, h)), Some((g.w, g.h)));
                    }
                }
            }
        }
    }

    /// Sizes stated in a header are not trusted: a recipe keeping a 4 GB data length, and a 65536 x 8192 page behind
    /// a few coded bytes, are refused before anything is sized or decoded by them.
    #[test]
    fn huge_stated_sizes() {
        let (w, h) = (16, 4);
        let bm = vec![0u8; 2 * h];
        let s = test_segment(w, h, &bm);
        let hl = 37;
        let mut hdr = s[..hl].to_vec();
        hdr[7..11].copy_from_slice(&0xFFFF_FFFEu32.to_be_bytes());
        let mut recon = vec![1u8];
        put_var(&mut recon, hl as u64);
        recon.extend_from_slice(&hdr);
        put_var(&mut recon, 0xFFFF_FFFE - 26);
        put_var(&mut recon, 0);
        assert!(rebuild(&bm, &recon).is_none());
        let mut big = s.clone();
        big[11..15].copy_from_slice(&65536u32.to_be_bytes());
        big[15..19].copy_from_slice(&8192u32.to_be_bytes());
        assert!(parse(&big).is_some() && analyse(&big).is_none());
        assert!(analyse(&s).is_some());
    }

    /// Damaged segments and recipes: nothing panics, and a segment that is taken comes back exactly.
    #[test]
    fn damaged_input() {
        let g = Gen { w: 120, h: 40, template: 0, tpgdon: true, at: [(3, -1), (-3, -1), (2, -2), (-2, -2)] };
        let bm = page(g.w, g.h, 5);
        let s = seg(&g, &bm, false);
        let (_, plain, recon, _) = analyse(&s).unwrap();
        let mut r = 7u64;
        let mut next = || {
            r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            r >> 33
        };
        for it in 0..4000 {
            let (mut a, mut b) = (s.clone(), recon.clone());
            for _ in 0..1 + it % 4 {
                let k = next() as usize % a.len();
                a[k] ^= next() as u8 | 1;
                let k = next() as usize % b.len();
                b[k] ^= next() as u8 | 1;
            }
            if it % 7 == 0 {
                a.truncate(next() as usize % a.len());
            }
            let _ = region_len(&a);
            let _ = geometry(&b);
            let _ = rebuild(&plain, &b);
            // (regions up to 64 KB of pixels here, to keep the test short)
            if parse(&a).is_some_and(|(_, g, _)| g.stride() * g.h <= 1 << 16) {
                if let Some((used, p, rc, _)) = analyse(&a) {
                    assert_eq!(rebuild(&p, &rc).unwrap(), a[..used]);
                }
            }
        }
    }

    /// Dumps the pages of `JB2_FILE` as PBM files to `JB2_DUMP` (pages JB2_SKIP.. , JB2_PAGES of them), with their sizes.
    #[test]
    #[ignore]
    fn jbig2_dump_pages() {
        let (Ok(f), Ok(out)) = (std::env::var("JB2_FILE"), std::env::var("JB2_DUMP")) else { return };
        let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
        let (skip, lim) = (env("JB2_SKIP", 0), env("JB2_PAGES", 8));
        let d = std::fs::read(f).unwrap();
        let (mut i, mut k) = (0, 0);
        while i + 64 < d.len() && k < skip + lim {
            if maybe(&d[i..]) {
                if let Some((used, p, r, w)) = analyse(&d[i..]) {
                    if k >= skip {
                        let (_, h, _) = geometry(&r).unwrap();
                        let mut o = format!("P4\n{w} {h}\n").into_bytes();
                        o.extend_from_slice(&p);
                        std::fs::write(format!("{out}/p{k:04}.pbm"), o).unwrap();
                        eprintln!("page {k}: {w}x{h}, jbig2 {used} B");
                    }
                    k += 1;
                    i += used;
                    continue;
                }
            }
            i += 1;
        }
    }

    /// Exp 316: every generic region of a PDF (`JB2_FILE`) found, decoded and rebuilt; prints counts and timings.
    #[test]
    #[ignore]
    fn jbig2_pdf_scan() {
        let Ok(f) = std::env::var("JB2_FILE") else { return };
        let d = std::fs::read(f).unwrap();
        let t = std::time::Instant::now();
        let (mut n, mut coded, mut plain_b, mut fail, mut tails) = (0, 0, 0, 0, 0);
        let mut i = 0;
        while i + 64 < d.len() {
            if maybe(&d[i..]) {
                if let Some((hl, g, dl)) = parse(&d[i..]) {
                    match analyse(&d[i..]) {
                        Some((used, p, r, _)) => {
                            assert_eq!(rebuild(&p, &r).unwrap(), d[i..i + used]);
                            n += 1;
                            coded += used;
                            plain_b += p.len();
                            tails += r.len();
                            i += used;
                            continue;
                        }
                        None => {
                            fail += 1;
                            eprintln!("fail at {i}: {g:?} hl {hl} dl {dl}");
                        }
                    }
                }
            }
            i += 1;
        }
        eprintln!("{n} regions, {coded} coded bytes -> {plain_b} bitmap bytes, recon {tails} B, {fail} failed, {:.2?}", t.elapsed());
    }
}
