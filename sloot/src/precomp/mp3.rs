//! MPEG-1 Layer III recompression (precomp kind 11): the Huffman layer of a run of MP3 frames is decoded to its
//! quantized values (scalefactors, big values, count1 quadruples), which the CM model codes far better than the
//! bit-packed Huffman stream. Rebuild re-encodes the values with the same tables, so it is exact; every segment is
//! verified before it is accepted. Handles the bit reservoir (main_data_begin): frames whose data starts before
//! the first frame of the run (a clip cut mid-stream) keep their reservoir bytes raw.

use super::mp3tab::{PAIR, QUAD_A};

const BITRATE: [u32; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
const SRATE: [u32; 3] = [44100, 48000, 32000];
const SLEN: [[u8; 2]; 16] = [[0, 0], [0, 1], [0, 2], [0, 3], [3, 0], [1, 1], [1, 2], [1, 3], [2, 1], [2, 2], [2, 3], [3, 1], [3, 2], [3, 3], [4, 2], [4, 3]];
pub(crate) const SFB_L: [[u16; 23]; 3] = [
    [0, 4, 8, 12, 16, 20, 24, 30, 36, 44, 52, 62, 74, 90, 110, 134, 162, 196, 238, 288, 342, 418, 576],
    [0, 4, 8, 12, 16, 20, 24, 30, 36, 42, 50, 60, 72, 88, 106, 128, 156, 190, 230, 276, 330, 384, 576],
    [0, 4, 8, 12, 16, 20, 24, 30, 36, 44, 54, 66, 82, 102, 126, 156, 194, 240, 296, 364, 448, 550, 576],
];
const MIN_FRAMES: usize = 8;

/// Header of one MPEG-1 Layer III frame (only what the Huffman layer needs).
#[derive(Clone, Copy)]
pub(crate) struct Hdr {
    pub(crate) len: usize,  // whole frame in bytes
    pub(crate) crc: bool,   // 16-bit CRC after the header
    pub(crate) nch: usize,  // 1 or 2
    pub(crate) sri: usize,  // sample-rate index
}

pub(crate) fn header(h: &[u8]) -> Option<Hdr> {
    if h.len() < 4 || h[0] != 0xFF || h[1] & 0xFE != 0xFA {
        return None; // MPEG-1 Layer III only
    }
    let bri = (h[2] >> 4) as usize;
    let sri = ((h[2] >> 2) & 3) as usize;
    if bri == 0 || bri == 15 || sri == 3 || h[3] & 3 == 2 {
        return None; // free format, bad index, reserved emphasis
    }
    let pad = ((h[2] >> 1) & 1) as u32;
    let len = (144_000 * BITRATE[bri] / SRATE[sri] + pad) as usize;
    Some(Hdr { len, crc: h[1] & 1 == 0, nch: if h[3] >> 6 == 3 { 1 } else { 2 }, sri })
}

pub(crate) fn side_len(nch: usize) -> usize {
    if nch == 1 { 17 } else { 32 }
}

struct BitR<'a> {
    b: &'a [u8],
    p: usize, // bit position
}

impl BitR<'_> {
    fn bit(&mut self) -> Option<u32> {
        let v = (*self.b.get(self.p >> 3)? >> (7 - (self.p & 7))) & 1;
        self.p += 1;
        Some(v as u32)
    }
    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v = 0;
        for _ in 0..n {
            v = v << 1 | self.bit()?;
        }
        Some(v)
    }
}

#[derive(Default)]
struct BitW {
    b: Vec<u8>,
    n: usize, // bits written
}

impl BitW {
    fn put(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            if self.n & 7 == 0 {
                self.b.push(0);
            }
            if (v >> i) & 1 != 0 {
                *self.b.last_mut().unwrap() |= 0x80 >> (self.n & 7);
            }
            self.n += 1;
        }
    }
}

/// Side information of one granule / channel.
#[derive(Clone, Copy, Default)]
pub(crate) struct Gr {
    pub(crate) p23: u32,
    pub(crate) bv: u32,
    pub(crate) gg: u32,
    pub(crate) sfc: u32,
    pub(crate) ws: bool,
    pub(crate) bt: u32,
    pub(crate) mixed: bool,
    pub(crate) tab: [u32; 3],
    pub(crate) r0: u32,
    pub(crate) r1: u32,
    pub(crate) c1t: u32,
}

#[derive(Clone)]
pub(crate) struct Side {
    pub(crate) mdb: usize,
    pub(crate) scfsi: [[bool; 4]; 2],
    pub(crate) g: [[Gr; 2]; 2],
}

pub(crate) fn parse_side(s: &[u8], nch: usize) -> Option<Side> {
    let mut r = BitR { b: s, p: 0 };
    let mdb = r.bits(9)? as usize;
    r.bits(if nch == 1 { 5 } else { 3 })?;
    let mut scfsi = [[false; 4]; 2];
    for c in scfsi.iter_mut().take(nch) {
        for b in c.iter_mut() {
            *b = r.bit()? == 1;
        }
    }
    let mut g = [[Gr::default(); 2]; 2];
    for gr in 0..2 {
        for ch in 0..nch {
            let x = &mut g[gr][ch];
            x.p23 = r.bits(12)?;
            x.bv = r.bits(9)?;
            x.gg = r.bits(8)?;
            x.sfc = r.bits(4)?;
            x.ws = r.bit()? == 1;
            if x.ws {
                x.bt = r.bits(2)?;
                x.mixed = r.bit()? == 1;
                x.tab[0] = r.bits(5)?;
                x.tab[1] = r.bits(5)?;
                r.bits(9)?; // subblock gains
                if x.bt == 0 {
                    return None; // forbidden
                }
            } else {
                x.tab = [r.bits(5)?, r.bits(5)?, r.bits(5)?];
                x.r0 = r.bits(4)?;
                x.r1 = r.bits(3)?;
            }
            r.bits(2)?; // preflag, scalefac_scale
            x.c1t = r.bit()?;
            if x.bv > 288 {
                return None;
            }
        }
    }
    Some(Side { mdb, scfsi, g })
}

/// Scalefactor field widths (bits) for one granule / channel, in transmission order.
pub(crate) fn sf_widths(x: &Gr, gr: usize, scfsi: &[bool; 4]) -> Vec<u8> {
    let [s1, s2] = SLEN[x.sfc as usize];
    let mut w = Vec::new();
    if x.ws && x.bt == 2 {
        if x.mixed {
            w.extend(std::iter::repeat(s1).take(8 + 9));
        } else {
            w.extend(std::iter::repeat(s1).take(18));
        }
        w.extend(std::iter::repeat(s2).take(18));
    } else {
        for (band, n) in [6usize, 5, 5, 5].iter().enumerate() {
            if gr == 0 || !scfsi[band] {
                w.extend(std::iter::repeat(if band < 2 { s1 } else { s2 }).take(*n));
            }
        }
    }
    w
}

/// Region table selection for value index i (big-values region).
pub(crate) fn regions(x: &Gr, sri: usize) -> (usize, usize) {
    if x.ws {
        (36, 576)
    } else {
        let a = SFB_L[sri][(x.r0 as usize + 1).min(22)] as usize;
        let b = SFB_L[sri][(x.r0 as usize + x.r1 as usize + 2).min(22)] as usize;
        (a, b)
    }
}

/// Decoding trees built from the code tables: node = [child0, child1]; leaf = 0x8000 | value.
struct Trees {
    pair: Vec<Vec<[u16; 2]>>,
    quad: Vec<[u16; 2]>,
}

fn build_tree(codes: &[(u32, u8)]) -> Vec<[u16; 2]> {
    let mut t: Vec<[u16; 2]> = vec![[0, 0]];
    for (v, &(c, l)) in codes.iter().enumerate() {
        if l == 0 {
            continue;
        }
        let mut n = 0usize;
        for i in (0..l).rev() {
            let b = ((c >> i) & 1) as usize;
            if i == 0 {
                t[n][b] = 0x8000 | v as u16;
            } else {
                if t[n][b] == 0 {
                    t.push([0, 0]);
                    t[n][b] = (t.len() - 1) as u16;
                }
                n = t[n][b] as usize;
            }
        }
    }
    t
}

fn trees() -> &'static Trees {
    static T: std::sync::OnceLock<Trees> = std::sync::OnceLock::new();
    T.get_or_init(|| Trees {
        pair: PAIR.iter().map(|p| p.as_ref().map(|p| build_tree(&p.codes)).unwrap_or_default()).collect(),
        quad: build_tree(&QUAD_A),
    })
}

fn tree_dec(t: &[[u16; 2]], r: &mut BitR) -> Option<usize> {
    let mut n = 0usize;
    for _ in 0..24 {
        let c = t.get(n)?[r.bit()? as usize];
        if c & 0x8000 != 0 {
            return Some((c & 0x7fff) as usize);
        }
        if c == 0 {
            return None;
        }
        n = c as usize;
    }
    None
}

fn put_val(o: &mut Vec<u8>, v: i32) {
    let (m, s) = (v.unsigned_abs(), (v < 0) as u8);
    if m < 127 {
        o.push((m as u8) << 1 | s);
    } else {
        o.push(0xFE | s);
        o.extend_from_slice(&(m as u16).to_be_bytes());
    }
}

fn get_val(p: &[u8], q: &mut usize) -> Option<i32> {
    let b = *p.get(*q)?;
    *q += 1;
    let (m, s) = if b >= 0xFE {
        let m = u16::from_be_bytes([*p.get(*q)?, *p.get(*q + 1)?]) as i32;
        *q += 2;
        (m, b & 1)
    } else {
        ((b >> 1) as i32, b & 1)
    };
    Some(if s == 1 { -m } else { m })
}

/// Decode one granule / channel starting at bit r.p; appends its plain form. Returns false on invalid data.
fn dec_granule(r: &mut BitR, x: &Gr, gr: usize, scfsi: &[bool; 4], sri: usize, o: &mut Vec<u8>) -> Option<()> {
    let end = r.p + x.p23 as usize;
    for w in sf_widths(x, gr, scfsi) {
        o.push(r.bits(w as u32)? as u8);
    }
    let t = trees();
    let (ra, rb) = regions(x, sri);
    let nbig = x.bv as usize * 2;
    let mut i = 0;
    while i < nbig {
        let tn = x.tab[if i < ra { 0 } else if i < rb { 1 } else { 2 }] as usize;
        if tn == 0 {
            put_val(o, 0);
            put_val(o, 0);
            i += 2;
            continue;
        }
        let pt = PAIR[tn].as_ref()?;
        let v = tree_dec(&t.pair[tn], r)?;
        let (mut xv, mut yv) = ((v >> 4) as i32, (v & 15) as i32);
        let lb = pt.linbits as u32;
        if lb > 0 && xv == 15 {
            xv += r.bits(lb)? as i32;
        }
        if xv != 0 && r.bit()? == 1 {
            xv = -xv;
        }
        if lb > 0 && yv == 15 {
            yv += r.bits(lb)? as i32;
        }
        if yv != 0 && r.bit()? == 1 {
            yv = -yv;
        }
        put_val(o, xv);
        put_val(o, yv);
        i += 2;
    }
    if r.p > end {
        return None;
    }
    // count1 region: quadruples while they fit completely before the end of part2_3
    let mut quads = Vec::new();
    while i + 4 <= 576 && r.p < end {
        let save = r.p;
        let v = if x.c1t == 0 { tree_dec(&t.quad, r)? } else { 15 - r.bits(4)? as usize };
        let mut q = [((v >> 3) & 1) as i32, ((v >> 2) & 1) as i32, ((v >> 1) & 1) as i32, (v & 1) as i32];
        for e in q.iter_mut() {
            if *e != 0 && r.bit()? == 1 {
                *e = -1;
            }
        }
        if r.p > end {
            r.p = save;
            break;
        }
        quads.push(q);
        i += 4;
    }
    o.push(quads.len() as u8);
    for q in &quads {
        for &e in q {
            put_val(o, e);
        }
    }
    // leftover bits of part2_3 (stuffing), stored raw with an explicit bit count
    let n = end - r.p;
    o.extend_from_slice(&(n as u16).to_le_bytes());
    let mut w = BitW::default();
    for _ in 0..n {
        w.put(r.bit()?, 1);
    }
    o.extend_from_slice(&w.b);
    Some(())
}

/// Inverse of dec_granule: reads the plain form at *q, writes part2_3 bits.
fn enc_granule(p: &[u8], q: &mut usize, w: &mut BitW, x: &Gr, gr: usize, scfsi: &[bool; 4], sri: usize) -> Option<()> {
    let start = w.n;
    for sw in sf_widths(x, gr, scfsi) {
        let v = *p.get(*q)? as u32;
        *q += 1;
        if sw < 8 && v >> sw != 0 {
            return None;
        }
        w.put(v, sw as u32);
    }
    let (ra, rb) = regions(x, sri);
    let nbig = x.bv as usize * 2;
    let mut i = 0;
    while i < nbig {
        let tn = x.tab[if i < ra { 0 } else if i < rb { 1 } else { 2 }] as usize;
        let xv = get_val(p, q)?;
        let yv = get_val(p, q)?;
        i += 2;
        if tn == 0 {
            continue;
        }
        let pt = PAIR[tn].as_ref()?;
        let lb = pt.linbits as u32;
        let cap = |v: u32| if lb > 0 { v.min(15) } else { v };
        let (ax, ay) = (xv.unsigned_abs(), yv.unsigned_abs());
        let (cx, cy) = (cap(ax), cap(ay));
        if cx > 15 || cy > 15 {
            return None;
        }
        let (c, l) = pt.codes[(cx * 16 + cy) as usize];
        if l == 0 {
            return None;
        }
        w.put(c, l as u32);
        if lb > 0 && cx == 15 {
            w.put(ax - 15, lb);
        }
        if ax != 0 {
            w.put((xv < 0) as u32, 1);
        }
        if lb > 0 && cy == 15 {
            w.put(ay - 15, lb);
        }
        if ay != 0 {
            w.put((yv < 0) as u32, 1);
        }
    }
    let nq = *p.get(*q)? as usize;
    *q += 1;
    for _ in 0..nq {
        let e = [get_val(p, q)?, get_val(p, q)?, get_val(p, q)?, get_val(p, q)?];
        if e.iter().any(|v| v.unsigned_abs() > 1) {
            return None;
        }
        let v = e.iter().fold(0usize, |a, &v| a << 1 | (v != 0) as usize);
        if x.c1t == 0 {
            let (c, l) = QUAD_A[v];
            w.put(c, l as u32);
        } else {
            w.put(15 - v as u32, 4);
        }
        for &v in &e {
            if v != 0 {
                w.put((v < 0) as u32, 1);
            }
        }
    }
    let used = w.n - start;
    let n = u16::from_le_bytes([*p.get(*q)?, *p.get(*q + 1)?]) as usize;
    *q += 2;
    if used + n != x.p23 as usize {
        return None;
    }
    let nb = n.div_ceil(8);
    let raw = p.get(*q..*q + nb)?;
    *q += nb;
    let mut r = BitR { b: raw, p: 0 };
    for _ in 0..n {
        w.put(r.bit()?, 1);
    }
    Some(())
}

/// Frame table of a run: (offset in run, header) for every frame.
fn frames(d: &[u8]) -> Vec<(usize, Hdr)> {
    let mut v = Vec::new();
    let mut p = 0;
    let mut sri = None;
    while let Some(h) = header(&d[p..]) {
        if p + h.len > d.len() || *sri.get_or_insert(h.sri) != h.sri || h.len < 4 + 2 * h.crc as usize + side_len(h.nch) {
            break;
        }
        v.push((p, h));
        p += h.len;
    }
    v
}

/// Plain (self-describing, so the model can follow it): [u32 frames][u32 k = first decodable frame]
/// [frame headers + CRC + side info, all frames][u32 n][reservoir prefix, n bytes]
/// [per frame f >= k: per granule/channel (scalefactors, 2*big_values values, u8 quads, 4*quads values,
///  u16 leftover bits + bytes), then u32 bits + bytes up to the next frame's data start].
/// Values: |v| < 127 -> byte |v|<<1|sign, else 0xFE|sign + u16 BE. Recon: [11]. Returns (bytes used, plain, recon).
/// `memo` is the scan's own, used only with the same data.
pub fn analyse_at(data: &[u8], i: usize, memo: &mut Rejected) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if let Ok(a) = memo.at.binary_search(&i) {
        if a > 0 && memo.fails_from(a) {
            return None;
        }
    }
    match walk(&data[i..]) {
        Ok(v) => Some(v),
        Err(r) => {
            if let Some(mut r) = r {
                r.at.iter_mut().for_each(|p| *p += i);
                *memo = r;
            }
            None
        }
    }
}

/// The scan's memory of the last run of frames it turned down. The scan tries again at every later frame header, and
/// each try decoded every frame after it: one frame that does not decode near the end of a 3 MB file cost 43 s instead
/// of 1. A frame decodes the same whatever frame the run started at (its side information and the bytes it points
/// to), so the later tries that reach the frame that failed fail there too; they are answered from here.
#[derive(Default)]
pub struct Rejected {
    /// where each frame of the run starts in the scanned data
    at: Vec<usize>,
    /// per frame: its main data's offset from the run's start, and how far back its data begins (`main_data_begin`)
    off: Vec<usize>,
    mdb: Vec<usize>,
    why: Failed,
}

#[derive(Default, Clone, Copy)]
enum Failed {
    /// no frame's data is inside the run: from a later start, with less data before each frame, neither
    #[default]
    NoStart,
    /// this frame's side information did not parse
    Side(usize),
    /// this frame did not decode (or its data or the next one's begins before the run)
    Frame(usize),
}

impl Rejected {
    /// A try at frame `a` of the run turns out the same: rejected.
    fn fails_from(&self, a: usize) -> bool {
        if self.at.len() - a < MIN_FRAMES {
            return true;
        }
        match self.why {
            Failed::NoStart => true,
            Failed::Side(g) => a <= g,
            // (its first decoded frame: the first whose data is inside the run from `a`)
            Failed::Frame(f) => (a..self.at.len()).find(|&g| self.off[g] - self.off[a] >= self.mdb[g]).is_none_or(|k| k <= f),
        }
    }
}

fn walk(d: &[u8]) -> Result<(usize, Vec<u8>, Vec<u8>), Option<Rejected>> {
    let fr = frames(d);
    if fr.len() < MIN_FRAMES {
        return Err(None);
    }
    let at = || fr.iter().map(|f| f.0).collect::<Vec<usize>>();
    let used = fr.last().map(|(p, h)| p + h.len).ok_or(None::<Rejected>)?;
    let mut plain = Vec::with_capacity(used * 5 / 2);
    plain.extend_from_slice(&(fr.len() as u32).to_le_bytes());
    plain.extend_from_slice(&[0; 4]); // k, filled in below
    let mut md = Vec::with_capacity(used); // main data stream
    let mut info = Vec::with_capacity(fr.len()); // (side, md offset)
    for &(p, h) in &fr {
        let hl = 4 + 2 * h.crc as usize;
        let sl = side_len(h.nch);
        plain.extend_from_slice(&d[p..p + hl + sl]);
        let Some(side) = parse_side(&d[p + hl..p + hl + sl], h.nch) else {
            return Err(Some(Rejected { at: at(), off: Vec::new(), mdb: Vec::new(), why: Failed::Side(info.len()) }));
        };
        info.push((side, md.len()));
        md.extend_from_slice(&d[p + hl + sl..p + h.len]);
    }
    let seen = |why: Failed| Rejected { at: at(), off: info.iter().map(|x| x.1).collect(), mdb: info.iter().map(|x| x.0.mdb).collect(), why };
    // first frame whose reservoir data is inside the run
    let Some(k) = info.iter().position(|(s, off)| *off >= s.mdb) else {
        return Err(Some(seen(Failed::NoStart)));
    };
    plain[4..8].copy_from_slice(&(k as u32).to_le_bytes());
    let st = |f: usize| -> Option<usize> { info[f].1.checked_sub(info[f].0.mdb) };
    let s0 = st(k).ok_or(None::<Rejected>)?;
    plain.extend_from_slice(&(s0 as u32).to_le_bytes());
    plain.extend_from_slice(&md[..s0]);
    let mut r = BitR { b: &md, p: s0 * 8 };
    for f in k..fr.len() {
        let frame = |plain: &mut Vec<u8>, r: &mut BitR| -> Option<()> {
            if r.p != st(f)? * 8 {
                return None;
            }
            let h = fr[f].1;
            let s = &info[f].0;
            for gr in 0..2 {
                for ch in 0..h.nch {
                    dec_granule(r, &s.g[gr][ch], gr, &s.scfsi[ch], h.sri, plain)?;
                }
            }
            let next = if f + 1 < fr.len() { st(f + 1)? * 8 } else { md.len() * 8 };
            if next < r.p {
                return None;
            }
            let mut w = BitW::default();
            plain.extend_from_slice(&((next - r.p) as u32).to_le_bytes());
            while r.p < next {
                w.put(r.bit()?, 1);
            }
            plain.extend_from_slice(&w.b);
            Some(())
        };
        if frame(&mut plain, &mut r).is_none() {
            return Err(Some(seen(Failed::Frame(f))));
        }
    }
    let recon = vec![11u8];
    if rebuild(&plain).is_none_or(|back| back != d[..used]) {
        return Err(None);
    }
    Ok((used, plain, recon))
}

/// Rebuild the original frames from plain (its first 8 bytes say how many frames and the first decodable one; the
/// recon is only its kind byte).
pub fn rebuild(p: &[u8]) -> Option<Vec<u8>> {
    let u32at = |q: usize| -> Option<usize> { Some(u32::from_le_bytes(p.get(q..q + 4)?.try_into().ok()?) as usize) };
    let nf = u32at(0)?;
    let k = u32at(4)?;
    if k >= nf || nf > p.len() {
        return None;
    }
    let mut q = 8;
    let mut hs = Vec::with_capacity(nf); // (hdr, plain offset of header, header+side length, side, md offset, md len)
    let mut mdlen = 0usize;
    for _ in 0..nf {
        let h = header(p.get(q..)?)?;
        let hl = 4 + 2 * h.crc as usize;
        let sl = side_len(h.nch);
        let side = parse_side(p.get(q + hl..q + hl + sl)?, h.nch)?;
        let ml = h.len.checked_sub(hl + sl)?;
        hs.push((h, q, hl + sl, side, mdlen, ml));
        mdlen += ml;
        q += hl + sl;
    }
    let st = |f: usize| -> Option<usize> { hs[f].4.checked_sub(hs[f].3.mdb) };
    let s0 = st(k)?;
    if u32at(q)? != s0 {
        return None;
    }
    q += 4;
    let mut w = BitW { b: p.get(q..q + s0)?.to_vec(), n: s0 * 8 };
    q += s0;
    for f in k..nf {
        if w.n != st(f)? * 8 {
            return None;
        }
        let (h, _, _, side, _, _) = &hs[f];
        for gr in 0..2 {
            for ch in 0..h.nch {
                enc_granule(p, &mut q, &mut w, &side.g[gr][ch], gr, &side.scfsi[ch], h.sri)?;
            }
        }
        let next = if f + 1 < nf { st(f + 1)? * 8 } else { mdlen * 8 };
        let n = next.checked_sub(w.n)?;
        if u32at(q)? != n {
            return None;
        }
        q += 4;
        let nb = n.div_ceil(8);
        let raw = p.get(q..q + nb)?;
        q += nb;
        let mut r = BitR { b: raw, p: 0 };
        for _ in 0..n {
            w.put(r.bit()?, 1);
        }
    }
    if q != p.len() || w.n != mdlen * 8 {
        return None;
    }
    let mut out = Vec::with_capacity(mdlen + nf * 36);
    for (_, hq, hsl, _, mo, ml) in &hs {
        out.extend_from_slice(&p[*hq..*hq + *hsl]);
        out.extend_from_slice(&w.b[*mo..*mo + *ml]);
    }
    Some(out)
}
