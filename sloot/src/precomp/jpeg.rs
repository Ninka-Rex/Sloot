//! JPEG (baseline + progressive, Huffman, 8-bit) recompression: decode every scan to quantized DCT coefficients,
//! then rebuild each scan's entropy-coded bytes bit-exactly by mirroring libjpeg's encoders (jchuff / jcphuff:
//! EOB runs, correction-bit buffering, 1-padding, restart markers). Files that do not rebuild exactly are left alone.
//!
//! Segment layout: plain = coefficient stream (see `serialize`), recon = all non-entropy bytes of the file (markers,
//! tables, headers) with the scan data cut out, plus per-scan info.

pub const ZZ: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47,
    55, 62, 63,
];

#[derive(Clone)]
struct HuffTab {
    // decoding
    maxcode: [i32; 18],
    valptr: [i32; 17],
    mincode: [i32; 17],
    vals: Vec<u8>,
    // encoding
    ecode: [u32; 256],
    esize: [u8; 256],
}

impl Default for HuffTab {
    fn default() -> Self {
        HuffTab { maxcode: [0; 18], valptr: [0; 17], mincode: [0; 17], vals: Vec::new(), ecode: [0; 256], esize: [0; 256] }
    }
}

impl HuffTab {
    fn new(bits: &[u8; 16], vals: &[u8]) -> Option<Self> {
        let mut t = HuffTab { vals: vals.to_vec(), ..Default::default() };
        let mut code = 0u32;
        let mut k = 0usize;
        for l in 1..=16 {
            let n = bits[l - 1] as usize;
            t.valptr[l] = k as i32;
            t.mincode[l] = code as i32;
            for _ in 0..n {
                let v = *vals.get(k)? as usize;
                t.ecode[v] = code;
                t.esize[v] = l as u8;
                code += 1;
                k += 1;
            }
            t.maxcode[l] = if n > 0 { code as i32 - 1 } else { -1 };
            if code > (1 << l) {
                return None;
            }
            code <<= 1;
        }
        t.maxcode[17] = i32::MAX;
        Some(t)
    }
}

#[derive(Clone, Copy, Default)]
struct Comp {
    id: u8,
    tq: usize,
    h: usize,
    v: usize,
    bw: usize, // blocks per row (padded to MCU grid)
    bh: usize,
    cw: usize, // real blocks per row / column (non-interleaved scans)
    ch: usize,
}

#[derive(Clone)]
struct Scan {
    comps: Vec<usize>,
    td: Vec<usize>,
    ta: Vec<usize>,
    ss: usize,
    se: usize,
    ah: u32,
    al: u32,
}

// ------------------------------------------------------------------------------------------------- bit I/O

struct BitIn<'a> {
    d: &'a [u8],
    p: usize,
    acc: u32,
    n: u32,
    marker_hit: bool,
}

impl<'a> BitIn<'a> {
    fn bit(&mut self) -> Option<u32> {
        if self.n == 0 {
            if self.marker_hit || self.p >= self.d.len() {
                // libjpeg feeds zeros past a marker; we refuse instead (corrupt or truncated data)
                return None;
            }
            let b = self.d[self.p];
            if b == 0xFF {
                let nx = *self.d.get(self.p + 1)?;
                if nx == 0 {
                    self.p += 2;
                } else {
                    self.marker_hit = true;
                    return None;
                }
            } else {
                self.p += 1;
            }
            self.acc = b as u32;
            self.n = 8;
        }
        self.n -= 1;
        Some((self.acc >> self.n) & 1)
    }
    fn bits(&mut self, k: u32) -> Option<u32> {
        let mut v = 0;
        for _ in 0..k {
            v = (v << 1) | self.bit()?;
        }
        Some(v)
    }
    fn huff(&mut self, t: &HuffTab) -> Option<u8> {
        let mut code = self.bit()? as i32;
        let mut l = 1;
        while code > t.maxcode[l] {
            code = (code << 1) | self.bit()? as i32;
            l += 1;
            if l > 16 {
                return None;
            }
        }
        t.vals.get((t.valptr[l] + code - t.mincode[l]) as usize).copied()
    }
    /// Remaining bits in the current byte (the encoder's padding).
    fn pad(&mut self) -> (u32, u32) {
        let n = self.n;
        let v = self.acc & ((1 << n) - 1);
        self.n = 0;
        (v, n)
    }
}

struct BitOut {
    o: Vec<u8>,
    acc: u32,
    n: u32,
}

impl BitOut {
    fn put(&mut self, v: u32, k: u32) {
        for i in (0..k).rev() {
            self.acc = (self.acc << 1) | ((v >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                let b = self.acc as u8;
                self.o.push(b);
                if b == 0xFF {
                    self.o.push(0);
                }
                self.acc = 0;
                self.n = 0;
            }
        }
    }
    fn sym(&mut self, t: &HuffTab, s: u8) -> Option<()> {
        let sz = t.esize[s as usize];
        if sz == 0 {
            return None;
        }
        self.put(t.ecode[s as usize], sz as u32);
        Some(())
    }
}

fn nbits(v: i32) -> u32 {
    32 - (v.unsigned_abs()).leading_zeros()
}

fn extend(v: u32, s: u32) -> i32 {
    if s == 0 {
        0
    } else if v < (1 << (s - 1)) {
        v as i32 - (1 << s) + 1
    } else {
        v as i32
    }
}

// ------------------------------------------------------------------------------------------------- the image

pub struct Jpeg {
    comps: Vec<Comp>,
    q: Vec<[u16; 64]>, // per component quantisation table, natural order (for predictions only)
    coef: Vec<Vec<i16>>, // per component: bw*bh blocks x 64 (natural order)
    mcux: usize,
    mcuy: usize,
    hmax: usize,
    vmax: usize,
    progressive: bool,
}

impl Jpeg {
    /// Blocks visited by an MCU-ordered pass over `sc` (interleaved or not): calls f(comp, block index).
    fn walk(&self, sc: &Scan, restart: usize, mut f: impl FnMut(usize, usize, bool) -> Option<()>) -> Option<()> {
        let mut mcu = 0usize;
        if sc.comps.len() == 1 {
            let c = &self.comps[sc.comps[0]];
            for by in 0..c.ch {
                for bx in 0..c.cw {
                    let rst = restart > 0 && mcu > 0 && mcu % restart == 0;
                    f(sc.comps[0], by * c.bw + bx, rst)?;
                    mcu += 1;
                }
            }
        } else {
            for my in 0..self.mcuy {
                for mx in 0..self.mcux {
                    let mut first = restart > 0 && mcu > 0 && mcu % restart == 0;
                    for &ci in &sc.comps {
                        let c = &self.comps[ci];
                        for y in 0..c.v {
                            for x in 0..c.h {
                                f(ci, (my * c.v + y) * c.bw + mx * c.h + x, first)?;
                                first = false;
                            }
                        }
                    }
                    mcu += 1;
                }
            }
        }
        Some(())
    }
}

/// Per-scan decode state shared by decoder and encoder.
struct ScanState {
    dc_pred: [i32; 4],
    eobrun: u32,
}

fn decode_scan(j: &mut Jpeg, sc: &Scan, dc: &[Option<HuffTab>; 4], ac: &[Option<HuffTab>; 4], restart: usize, data: &[u8]) -> Option<(usize, Vec<(u32, u32)>)> {
    let mut r = BitIn { d: data, p: 0, acc: 0, n: 0, marker_hit: false };
    let mut st = ScanState { dc_pred: [0; 4], eobrun: 0 };
    let mut pads = Vec::new();
    let comps = sc.comps.clone();
    let prog = j.progressive;
    // collect block order first (walk borrows j immutably)
    let mut order = Vec::new();
    j.walk(sc, restart, |ci, b, rst| {
        order.push((ci, b, rst));
        Some(())
    })?;
    let mut rst_idx = 0u32;
    for (ci, b, rst) in order {
        if rst {
            pads.push(r.pad());
            // expect RSTn marker
            if r.d.get(r.p)? != &0xFF || r.d.get(r.p + 1)? != &(0xD0 + (rst_idx & 7) as u8) {
                return None;
            }
            r.p += 2;
            r.marker_hit = false;
            rst_idx += 1;
            st = ScanState { dc_pred: [0; 4], eobrun: 0 };
        }
        let slot = comps.iter().position(|&x| x == ci)?;
        let blk = &mut j.coef[ci][b * 64..b * 64 + 64];
        if !prog {
            let t = dc[sc.td[slot]].as_ref()?;
            let s = r.huff(t)? as u32;
            if s > 15 {
                return None;
            }
            let diff = extend(r.bits(s)?, s);
            st.dc_pred[slot] = st.dc_pred[slot].wrapping_add(diff);
            blk[0] = st.dc_pred[slot] as i16;
            let t = ac[sc.ta[slot]].as_ref()?;
            let mut k = 1;
            while k < 64 {
                let rs = r.huff(t)? as u32;
                let (rr, s) = (rs >> 4, rs & 15);
                if s == 0 {
                    if rr == 15 {
                        k += 16;
                        continue;
                    }
                    break;
                }
                k += rr as usize;
                if k > 63 {
                    return None;
                }
                blk[ZZ[k]] = extend(r.bits(s)?, s) as i16;
                k += 1;
            }
            continue;
        }
        if sc.ss == 0 {
            if sc.ah == 0 {
                let t = dc[sc.td[slot]].as_ref()?;
                let s = r.huff(t)? as u32;
                if s > 15 {
                    return None;
                }
                let diff = extend(r.bits(s)?, s);
                st.dc_pred[slot] = st.dc_pred[slot].wrapping_add(diff);
                blk[0] = (st.dc_pred[slot] << sc.al) as i16;
            } else if r.bit()? == 1 {
                blk[0] |= (1 << sc.al) as i16;
            }
            continue;
        }
        let t = ac[sc.ta[slot]].as_ref()?;
        if sc.ah == 0 {
            if st.eobrun > 0 {
                st.eobrun -= 1;
                continue;
            }
            let mut k = sc.ss;
            while k <= sc.se {
                let rs = r.huff(t)? as u32;
                let (rr, s) = (rs >> 4, rs & 15);
                if s == 0 {
                    if rr < 15 {
                        st.eobrun = (1 << rr) - 1;
                        if rr > 0 {
                            st.eobrun += r.bits(rr)?;
                        }
                        break;
                    }
                    k += 16;
                    continue;
                }
                k += rr as usize;
                if k > 63 {
                    return None;
                }
                blk[ZZ[k]] = (extend(r.bits(s)?, s) << sc.al) as i16;
                k += 1;
            }
        } else {
            // AC refinement (jdphuff decode_mcu_AC_refine)
            let p1 = 1i16 << sc.al;
            let m1 = -1i16 << sc.al;
            let mut k = sc.ss;
            if st.eobrun == 0 {
                while k <= sc.se {
                    let rs = r.huff(t)? as u32;
                    let (mut rr, s) = ((rs >> 4) as i32, rs & 15);
                    let mut val = 0i16;
                    if s != 0 {
                        if s != 1 {
                            return None;
                        }
                        val = if r.bit()? == 1 { p1 } else { m1 };
                    } else if rr != 15 {
                        st.eobrun = 1 << rr;
                        if rr > 0 {
                            st.eobrun += r.bits(rr as u32)?;
                        }
                        break;
                    }
                    while k <= sc.se {
                        let z = ZZ[k];
                        if blk[z] != 0 {
                            if r.bit()? == 1 && (blk[z] & p1) == 0 {
                                blk[z] += if blk[z] >= 0 { p1 } else { m1 };
                            }
                        } else {
                            if rr == 0 {
                                if val != 0 {
                                    blk[z] = val;
                                }
                                k += 1;
                                break;
                            }
                            rr -= 1;
                        }
                        k += 1;
                    }
                }
            }
            if st.eobrun > 0 {
                while k <= sc.se {
                    let z = ZZ[k];
                    if blk[z] != 0 && r.bit()? == 1 && (blk[z] & p1) == 0 {
                        blk[z] += if blk[z] >= 0 { p1 } else { m1 };
                    }
                    k += 1;
                }
                st.eobrun -= 1;
            }
        }
    }
    pads.push(r.pad());
    Some((r.p, pads))
}

// ------------------------------------------------------------------------------------------------- encoder

struct Enc<'a> {
    w: BitOut,
    eobrun: u32,
    be: Vec<u8>, // buffered correction bits (refinement)
    act: Option<&'a HuffTab>,
}

impl<'a> Enc<'a> {
    fn emit_eobrun(&mut self) -> Option<()> {
        if self.eobrun > 0 {
            let n = 31 - self.eobrun.leading_zeros();
            self.w.sym(self.act?, (n << 4) as u8)?;
            if n > 0 {
                self.w.put(self.eobrun, n);
            }
            self.eobrun = 0;
            for i in 0..self.be.len() {
                let b = self.be[i];
                self.w.put(b as u32, 1);
            }
            self.be.clear();
        }
        Some(())
    }
}

/// Fewest coefficients in a JPEG for its scans to be encoded on several threads (exp 254).
const PAR_COEFS: usize = 1 << 20;

thread_local! {
    /// `PAR_COEFS`, or another value for a test on this thread.
    static PAR_AT: std::cell::Cell<usize> = const { std::cell::Cell::new(PAR_COEFS) };
}

/// Encode the scans of a rebuild and put each one's bytes at its place in `out` (places in increasing order). Every
/// scan is encoded from the final coefficients alone, so they can be encoded in any order or at once (exp 254: a
/// 10 MB progressive JPEG's rebuild took 1.7 s on one core); the bytes are the same either way.
fn encode_scans(j: &Jpeg, pads: &[Vec<(u32, u32)>], jobs: Vec<(usize, Scan, [Option<HuffTab>; 4], [Option<HuffTab>; 4], usize, usize)>, out: &mut Vec<u8>) -> Option<()> {
    let par_coefs = PAR_AT.with(|p| p.get());
    let one = |job: &(usize, Scan, [Option<HuffTab>; 4], [Option<HuffTab>; 4], usize, usize)| {
        encode_scan(j, &job.1, &job.2, &job.3, job.4, pads.get(job.5)?)
    };
    let coefs: usize = j.coef.iter().map(|c| c.len()).sum();
    let threads = crate::knobs::threads().min(jobs.len());
    let bytes: Vec<Option<Vec<u8>>> = if threads < 2 || coefs < par_coefs {
        jobs.iter().map(one).collect()
    } else {
        // jobs taken in turn from a shared counter (scans differ a lot in size)
        let next = std::sync::atomic::AtomicUsize::new(0);
        let mut got: Vec<(usize, Option<Vec<u8>>)> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..threads)
                .map(|_| {
                    sc.spawn(|| {
                        let mut mine = Vec::new();
                        loop {
                            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(job) = jobs.get(k) else { break };
                            mine.push((k, one(job)));
                        }
                        mine
                    })
                })
                .collect();
            hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        got.sort_by_key(|g| g.0);
        got.into_iter().map(|g| g.1).collect()
    };
    let total = out.len() + bytes.iter().map(|b| b.as_ref().map_or(0, |b| b.len())).sum::<usize>();
    let mut all = Vec::with_capacity(total);
    let mut from = 0;
    for (job, b) in jobs.iter().zip(bytes) {
        all.extend_from_slice(&out[from..job.0]);
        all.extend_from_slice(&b?);
        from = job.0;
    }
    all.extend_from_slice(&out[from..]);
    *out = all;
    Some(())
}

fn encode_scan(j: &Jpeg, sc: &Scan, dc: &[Option<HuffTab>; 4], ac: &[Option<HuffTab>; 4], restart: usize, pads: &[(u32, u32)]) -> Option<Vec<u8>> {
    let act = if sc.ss > 0 { ac[sc.ta[0]].as_ref() } else { None };
    let mut e = Enc { w: BitOut { o: Vec::new(), acc: 0, n: 0 }, eobrun: 0, be: Vec::new(), act };
    let mut dc_pred = [0i32; 4];
    let mut pad_i = 0usize;
    let mut rst_idx = 0u32;
    let prog = j.progressive;
    let mut res = Some(());
    j.walk(sc, restart, |ci, b, rst| {
        if rst {
            e.emit_eobrun()?;
            let (pv, pn) = *pads.get(pad_i)?;
            pad_i += 1;
            if pn != e.w.n.wrapping_neg() & 7 && !(pn == 0 && e.w.n == 0) {
                return None;
            }
            if e.w.n > 0 {
                e.w.put(pv, pn);
            }
            e.w.o.push(0xFF);
            e.w.o.push(0xD0 + (rst_idx & 7) as u8);
            rst_idx += 1;
            dc_pred = [0; 4];
        }
        let slot = sc.comps.iter().position(|&x| x == ci)?;
        let blk = &j.coef[ci][b * 64..b * 64 + 64];
        if !prog {
            let t = dc[sc.td[slot]].as_ref()?;
            let v = blk[0] as i32;
            let diff = v - dc_pred[slot];
            dc_pred[slot] = v;
            let s = nbits(diff);
            e.w.sym(t, s as u8)?;
            e.w.put(if diff < 0 { (diff - 1) as u32 } else { diff as u32 } & ((1 << s) - 1), s);
            let t = ac[sc.ta[slot]].as_ref()?;
            let mut r = 0u32;
            for k in 1..64 {
                let v = blk[ZZ[k]] as i32;
                if v == 0 {
                    r += 1;
                    continue;
                }
                while r > 15 {
                    e.w.sym(t, 0xF0)?;
                    r -= 16;
                }
                let s = nbits(v);
                e.w.sym(t, ((r << 4) | s) as u8)?;
                e.w.put(if v < 0 { (v - 1) as u32 } else { v as u32 } & ((1 << s) - 1), s);
                r = 0;
            }
            if r > 0 {
                e.w.sym(t, 0)?;
            }
            return Some(());
        }
        if sc.ss == 0 {
            if sc.ah == 0 {
                let t = dc[sc.td[slot]].as_ref()?;
                let v = (blk[0] as i32) >> sc.al;
                let diff = v - dc_pred[slot];
                dc_pred[slot] = v;
                let s = nbits(diff);
                e.w.sym(t, s as u8)?;
                e.w.put(if diff < 0 { (diff - 1) as u32 } else { diff as u32 } & ((1 << s) - 1), s);
            } else {
                e.w.put(((blk[0] as i32 >> sc.al) & 1) as u32, 1);
            }
            return Some(());
        }
        let t = e.act?;
        if sc.ah == 0 {
            // jcphuff encode_mcu_AC_first
            let mut r = 0u32;
            for k in sc.ss..=sc.se {
                let v = blk[ZZ[k]] as i32;
                if v == 0 {
                    r += 1;
                    continue;
                }
                let (a, t2) = if v < 0 {
                    let a = (-v) >> sc.al;
                    (a, !a)
                } else {
                    let a = v >> sc.al;
                    (a, a)
                };
                if a == 0 {
                    r += 1;
                    continue;
                }
                e.emit_eobrun()?;
                while r > 15 {
                    e.w.sym(t, 0xF0)?;
                    r -= 16;
                }
                let s = nbits(a);
                e.w.sym(t, ((r << 4) | s) as u8)?;
                e.w.put(t2 as u32 & ((1 << s) - 1), s);
                r = 0;
            }
            if r > 0 {
                e.eobrun += 1;
                if e.eobrun == 0x7FFF {
                    e.emit_eobrun()?;
                }
            }
        } else {
            // jcphuff encode_mcu_AC_refine
            let mut absv = [0i32; 64];
            let mut eob = 0;
            for k in sc.ss..=sc.se {
                let a = (blk[ZZ[k]] as i32).abs() >> sc.al;
                absv[k] = a;
                if a == 1 {
                    eob = k;
                }
            }
            let mut r = 0u32;
            let mut br: Vec<u8> = Vec::new();
            for k in sc.ss..=sc.se {
                let a = absv[k];
                if a == 0 {
                    r += 1;
                    continue;
                }
                while r > 15 && k <= eob {
                    e.emit_eobrun()?;
                    e.w.sym(t, 0xF0)?;
                    r -= 16;
                    for &bb in &br {
                        e.w.put(bb as u32, 1);
                    }
                    br.clear();
                }
                if a > 1 {
                    br.push((a & 1) as u8);
                    continue;
                }
                e.emit_eobrun()?;
                e.w.sym(t, ((r << 4) | 1) as u8)?;
                e.w.put(if blk[ZZ[k]] < 0 { 0 } else { 1 }, 1);
                for &bb in &br {
                    e.w.put(bb as u32, 1);
                }
                br.clear();
                r = 0;
            }
            if r > 0 || !br.is_empty() {
                e.eobrun += 1;
                e.be.extend_from_slice(&br);
                if e.eobrun == 0x7FFF || e.be.len() > 1000 - 64 + 1 {
                    e.emit_eobrun()?;
                }
            }
        }
        Some(())
    })
    .or_else(|| {
        res = None;
        Some(())
    });
    res?;
    e.emit_eobrun()?;
    let (pv, pn) = *pads.get(pad_i)?;
    if e.w.n > 0 {
        if pn != 8 - e.w.n {
            return None;
        }
        e.w.put(pv, pn);
    } else if pn != 0 {
        return None;
    }
    Some(e.w.o)
}

// ------------------------------------------------------------------------------------------------- file level

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

/// Walk a JPEG file. In `decode` mode, entropy data is parsed into coefficients and recorded scan lengths/pads go
/// into `recon`. In rebuild mode (`plain` given), scan data is regenerated from the coefficients.
/// Returns (bytes consumed, header bytes without scan data, pads per scan).
struct Parsed {
    used: usize,
    hdr: Vec<u8>,
    pads: Vec<Vec<(u32, u32)>>,
    j: Jpeg,
}

#[derive(Default)]
struct ParseTrace {
    markers: Vec<usize>,
    first_state: usize,
    sof_pos: Option<usize>,
    dup_sof: bool,
}

fn parse(d: &[u8], rebuild: Option<(&Jpeg, &[Vec<(u32, u32)>])>, out: &mut Vec<u8>) -> Option<Parsed> {
    parse_traced(d, rebuild, out, None)
}

fn parse_traced(d: &[u8], rebuild: Option<(&Jpeg, &[Vec<(u32, u32)>])>, out: &mut Vec<u8>, mut trace: Option<&mut ParseTrace>) -> Option<Parsed> {
    if d.get(0..2)? != [0xFF, 0xD8] {
        return None;
    }
    let mut p = 2usize;
    let mut hdr = if rebuild.is_none() { vec![0xFF, 0xD8] } else { Vec::new() };
    if rebuild.is_some() {
        out.extend_from_slice(&[0xFF, 0xD8]);
    }
    let mut dc: [Option<HuffTab>; 4] = Default::default();
    let mut ac: [Option<HuffTab>; 4] = Default::default();
    let mut restart = 0usize;
    let mut qt = [[1u16; 64]; 4];
    let mut j: Option<Jpeg> = None;
    let mut pads = Vec::new();
    let mut scan_no = 0usize;
    let mut seen_sos = false;
    // rebuild: the scans to encode, each with the place its bytes go in `out` (encoded at the end, in parallel)
    let mut jobs: Vec<(usize, Scan, [Option<HuffTab>; 4], [Option<HuffTab>; 4], usize, usize)> = Vec::new();
    loop {
        // marker (allow fill bytes FF FF ... only in the header stream, recorded verbatim)
        if *d.get(p)? != 0xFF {
            return None;
        }
        if !seen_sos {
            if let Some(t) = trace.as_deref_mut() {
                t.markers.push(p);
            }
        }
        let m = *d.get(p + 1)?;
        if m == 0xD9 {
            if rebuild.is_none() {
                hdr.extend_from_slice(&[0xFF, 0xD9]);
            } else {
                out.extend_from_slice(&[0xFF, 0xD9]);
            }
            p += 2;
            if let Some((jj, pd)) = rebuild {
                encode_scans(jj, pd, jobs, out)?;
            }
            let jj = match rebuild {
                Some(_) => Jpeg { comps: vec![], q: vec![], coef: vec![], mcux: 0, mcuy: 0, hmax: 1, vmax: 1, progressive: false },
                None => {
                    let mut jj = j?;
                    jj.q = jj.comps.iter().map(|c| qt[c.tq & 3]).collect();
                    jj
                }
            };
            return Some(Parsed { used: p, hdr, pads, j: jj });
        }
        if !(0xC0..=0xFE).contains(&m) || m == 0xD8 {
            return None;
        }
        if !seen_sos && matches!(m, 0xC0..=0xC2 | 0xC4 | 0xDB | 0xDD | 0xDA) {
            if let Some(t) = trace.as_deref_mut() {
                if t.first_state == usize::MAX {
                    t.first_state = p;
                }
            }
        }
        let len = u16::from_be_bytes([*d.get(p + 2)?, *d.get(p + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        let seg = d.get(p..p + 2 + len)?;
        let body = &seg[4..];
        if rebuild.is_none() {
            hdr.extend_from_slice(seg);
        } else {
            out.extend_from_slice(seg);
        }
        let m_pos = p;
        p += 2 + len;
        match m {
            0xC4 => {
                let mut q = 0;
                while q < body.len() {
                    let tc = body[q] >> 4;
                    let th = (body[q] & 15) as usize;
                    let bits: [u8; 16] = body.get(q + 1..q + 17)?.try_into().ok()?;
                    let n: usize = bits.iter().map(|&b| b as usize).sum();
                    let vals = body.get(q + 17..q + 17 + n)?;
                    if th > 3 {
                        return None;
                    }
                    let t = HuffTab::new(&bits, vals)?;
                    if tc == 0 {
                        dc[th] = Some(t);
                    } else {
                        ac[th] = Some(t);
                    }
                    q += 17 + n;
                }
            }
            0xDD => restart = u16::from_be_bytes([*body.first()?, *body.get(1)?]) as usize,
            0xDB => {
                let mut q = 0;
                while q < body.len() {
                    let (pq, tq) = (body[q] >> 4, (body[q] & 3) as usize);
                    let w = if pq == 0 { 1 } else { 2 };
                    let vals = body.get(q + 1..q + 1 + 64 * w)?;
                    for k in 0..64 {
                        qt[tq][ZZ[k]] = if w == 1 { vals[k] as u16 } else { u16::from_be_bytes([vals[2 * k], vals[2 * k + 1]]) }.max(1);
                    }
                    q += 1 + 64 * w;
                }
            }
            0xC0 | 0xC1 | 0xC2 if rebuild.is_none() => {
                if j.is_some() {
                    if let Some(t) = trace.as_deref_mut() {
                        t.dup_sof = true;
                    }
                    return None;
                }
                if let Some(t) = trace.as_deref_mut() {
                    t.sof_pos = Some(m_pos);
                }
                if body.len() < 6 || body[0] != 8 {
                    return None;
                }
                let hgt = u16::from_be_bytes([body[1], body[2]]) as usize;
                let wid = u16::from_be_bytes([body[3], body[4]]) as usize;
                let nc = body[5] as usize;
                if wid == 0 || hgt == 0 || !(1..=4).contains(&nc) || wid * hgt > 1 << 26 {
                    return None;
                }
                let mut comps = Vec::new();
                for k in 0..nc {
                    let b = body.get(6 + 3 * k..9 + 3 * k)?;
                    let (h, v) = ((b[1] >> 4) as usize, (b[1] & 15) as usize);
                    if !(1..=4).contains(&h) || !(1..=4).contains(&v) {
                        return None;
                    }
                    comps.push(Comp { id: b[0], h, v, tq: b[2] as usize & 3, ..Default::default() });
                }
                let hmax = comps.iter().map(|c| c.h).max()?;
                let vmax = comps.iter().map(|c| c.v).max()?;
                let mcux = wid.div_ceil(8 * hmax);
                let mcuy = hgt.div_ceil(8 * vmax);
                for c in comps.iter_mut() {
                    c.bw = mcux * c.h;
                    c.bh = mcuy * c.v;
                    c.cw = (wid * c.h).div_ceil(hmax).div_ceil(8);
                    c.ch = (hgt * c.v).div_ceil(vmax).div_ceil(8);
                }
                let coef = comps.iter().map(|c| vec![0i16; c.bw * c.bh * 64]).collect();
                j = Some(Jpeg { comps, q: vec![], coef, mcux, mcuy, hmax, vmax, progressive: m == 0xC2 });
            }
            0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return None, // lossless / hierarchical / arithmetic
            0xDA => {
                seen_sos = true;
                let ns = *body.first()? as usize;
                let mut sc = Scan { comps: vec![], td: vec![], ta: vec![], ss: 0, se: 0, ah: 0, al: 0 };
                let src: &Jpeg = match rebuild {
                    Some((jj, _)) => jj,
                    None => j.as_ref()?,
                };
                for k in 0..ns {
                    let id = *body.get(1 + 2 * k)?;
                    let t = *body.get(2 + 2 * k)?;
                    sc.comps.push(src.comps.iter().position(|c| c.id == id)?);
                    sc.td.push((t >> 4) as usize & 3);
                    sc.ta.push((t & 15) as usize & 3);
                }
                let q = 1 + 2 * ns;
                sc.ss = *body.get(q)? as usize;
                sc.se = *body.get(q + 1)? as usize;
                sc.ah = (*body.get(q + 2)? >> 4) as u32;
                sc.al = (*body.get(q + 2)? & 15) as u32;
                if sc.se > 63 || sc.ss > sc.se || (sc.ss > 0 && ns != 1) {
                    return None;
                }
                match rebuild {
                    None => {
                        let jj = j.as_mut()?;
                        let (used, pd) = decode_scan(jj, &sc, &dc, &ac, restart, &d[p..])?;
                        p += used;
                        pads.push(pd);
                    }
                    Some(_) => jobs.push((out.len(), sc, dc.clone(), ac.clone(), restart, scan_no)),
                }
                scan_no += 1;
            }
            _ => {}
        }
    }
}

/// Fixed-point 1D IDCT basis: COSI[y][u] = round(4096 * c_u * cos((2y+1) u pi / 16)), c_0 = 1/sqrt(2).
pub const COSI: [[i64; 8]; 8] = [
    [2896, 4017, 3784, 3406, 2896, 2276, 1567, 799],
    [2896, 3406, 1567, -799, -2896, -4017, -3784, -2276],
    [2896, 2276, -1567, -4017, -2896, 799, 3784, 3406],
    [2896, 799, -3784, -2276, 2896, 3406, -1567, -4017],
    [2896, -799, -3784, 2276, 2896, -3406, -1567, 4017],
    [2896, -2276, -1567, 4017, -2896, -799, 3784, -3406],
    [2896, -3406, 1567, 799, -2896, 4017, -3784, 2276],
    [2896, -4017, 3784, -3406, 2896, -2276, 1567, -799],
];

#[inline]
fn div_round(a: i64, b: i64) -> i64 {
    if a >= 0 { (a + b / 2) / b } else { -((-a + b / 2) / b) }
}

/// Boundary-continuity estimate of one edge coefficient (dequantised units x 4096 x n_estimates is avoided by
/// returning the quantised value). `top`: coefficient (0, v) from the block above, else (u, 0) from the block to the
/// left; `f` = index along the edge (0 = DC). `co` is the component's coefficient array (natural order per block),
/// `b` the current block; the current block's coefficients off the edge must already be known.
pub fn edge_pred(co: &[i16], q: &[u16; 64], b: usize, bw: usize, top: bool, f: usize) -> Option<i64> {
    let (bx, by) = (b % bw, b / bw);
    let nb = if top {
        if by == 0 {
            return None;
        }
        b - bw
    } else {
        if bx == 0 {
            return None;
        }
        b - 1
    };
    // index of coefficient (along-edge f, across-edge t)
    let idx = |t: usize| if top { t * 8 + f } else { f * 8 + t };
    let (mut n7, mut x0) = (0i64, 0i64);
    for t in 0..8 {
        let n = idx(t);
        n7 += COSI[7][t] * co[nb * 64 + n] as i64 * q[n] as i64;
        if t > 0 {
            x0 += COSI[0][t] * co[b * 64 + n] as i64 * q[n] as i64;
        }
    }
    let n0 = idx(0);
    Some(div_round(n7 - x0, COSI[0][0] * q[n0] as i64))
}

/// DC prediction from both neighbours (average of the available edge estimates), else the previous DC.
pub fn dc_pred(co: &[i16], q: &[u16; 64], b: usize, bw: usize) -> i32 {
    let a = edge_pred(co, q, b, bw, true, 0);
    let l = edge_pred(co, q, b, bw, false, 0);
    let p = match (a, l) {
        (Some(x), Some(y)) => div_round(x + y, 2),
        (Some(x), None) | (None, Some(x)) => x,
        (None, None) => {
            if b > 0 {
                co[(b - 1) * 64] as i64
            } else {
                0
            }
        }
    };
    p.clamp(-2047, 2047) as i32
}

fn put_coef(o: &mut Vec<u8>, v: i32) {
    let a = v.unsigned_abs();
    let s = (v < 0) as u32;
    if a <= 126 {
        o.push(if a == 0 { 0 } else { (a << 1 | s) as u8 });
    } else {
        o.push((0xFE | s) as u8);
        o.extend_from_slice(&((a - 127) as u16).to_le_bytes());
    }
}

fn get_coef(d: &[u8], p: &mut usize) -> Option<i32> {
    let b = *d.get(*p)? as u32;
    *p += 1;
    Some(if b >= 0xFE {
        let a = u16::from_le_bytes([*d.get(*p)?, *d.get(*p + 1)?]) as i32 + 127;
        *p += 2;
        if b & 1 == 1 { -a } else { a }
    } else if b == 0 {
        0
    } else {
        let a = (b >> 1) as i32;
        if b & 1 == 1 { -a } else { a }
    })
}

/// Coefficient stream (v3): [ncomp], per component [bw u16][bh u16][quant table 64 x u16 LE, natural order], then per
/// component, per block (raster order): `last` = zigzag index (1..63) of the last nonzero AC coefficient, 0 if none;
/// AC coefficients k = 1..=last in zigzag order; the DC as a 16-bit zigzag residual against `dc_pred` (which uses
/// the block's AC and both neighbours), big-endian.
/// Coefficient bytes: 0 = zero, |v|<<1|sign for |v| <= 126, else 0xFE|sign + u16 LE (|v| - 127).
pub fn serialize(j: &Jpeg) -> Vec<u8> {
    let mut o = vec![j.comps.len() as u8];
    for (ci, c) in j.comps.iter().enumerate() {
        o.extend_from_slice(&(c.bw as u16).to_le_bytes());
        o.extend_from_slice(&(c.bh as u16).to_le_bytes());
        for &v in &j.q[ci] {
            o.extend_from_slice(&v.to_le_bytes());
        }
    }
    for (ci, c) in j.comps.iter().enumerate() {
        let co = &j.coef[ci];
        for b in 0..c.bw * c.bh {
            let blk = &co[b * 64..b * 64 + 64];
            let last = (1..64).rev().find(|&k| blk[ZZ[k]] != 0).unwrap_or(0);
            o.push(last as u8);
            for k in 1..=last {
                put_coef(&mut o, blk[ZZ[k]] as i32);
            }
            let pred = dc_pred(co, &j.q[ci], b, c.bw);
            let r = blk[0].wrapping_sub(pred as i16);
            let z = ((r << 1) ^ (r >> 15)) as u16;
            o.extend_from_slice(&z.to_be_bytes());
        }
    }
    o
}

fn deserialize(d: &[u8], shape: &Jpeg) -> Option<Jpeg> {
    let nc = *d.first()? as usize;
    if nc != shape.comps.len() {
        return None;
    }
    let mut q = Vec::with_capacity(nc);
    for ci in 0..nc {
        let base = 1 + ci * 132 + 4;
        let mut t = [1u16; 64];
        for (k, v) in t.iter_mut().enumerate() {
            *v = u16::from_le_bytes([*d.get(base + 2 * k)?, *d.get(base + 2 * k + 1)?]);
        }
        // the encoder writes steps of 1 or more; a 0 (crafted) divided by zero later (external review, exp 180)
        if t.contains(&0) {
            return None;
        }
        q.push(t);
    }
    let mut p = 1 + 132 * nc;
    let mut coef = Vec::new();
    for (ci, c) in shape.comps.iter().enumerate() {
        let mut co = vec![0i16; c.bw * c.bh * 64];
        for b in 0..c.bw * c.bh {
            let last = *d.get(p)? as usize;
            p += 1;
            if last > 63 {
                return None;
            }
            for k in 1..=last {
                co[b * 64 + ZZ[k]] = get_coef(d, &mut p)? as i16;
            }
            let pred = dc_pred(&co, &q[ci], b, c.bw);
            let z = u16::from_be_bytes([*d.get(p)?, *d.get(p + 1)?]);
            p += 2;
            let r = ((z >> 1) as i16) ^ -((z & 1) as i16);
            co[b * 64] = (pred as i16).wrapping_add(r);
        }
        coef.push(co);
    }
    Some(Jpeg { comps: shape.comps.clone(), q, coef, mcux: shape.mcux, mcuy: shape.mcuy, hmax: shape.hmax, vmax: shape.vmax, progressive: shape.progressive })
}

/// The scan's memory of the last marker chain `parse` turned down, so embedded `FF D8 FF` starts inside a rejected
/// chain do not walk the remaining markers again.
#[derive(Default)]
pub struct Rejected {
    markers: Vec<usize>,
    first_state: usize,
    after_sof: Option<usize>,
}

impl Rejected {
    fn fails_from(&self, j: usize) -> bool {
        let p = j + 2;
        match self.markers.binary_search(&p) {
            Ok(idx) if idx > 0 => p <= self.first_state || self.after_sof.is_some_and(|sof| p > sof),
            _ => false,
        }
    }
}

/// Try to recompress a JPEG starting at `data[i..]`, reusing `memo` across calls on the same `data`.
pub fn analyse_at(data: &[u8], i: usize, memo: &mut Rejected) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    if memo.fails_from(i) {
        return None;
    }
    let mut trace = ParseTrace { markers: Vec::new(), first_state: usize::MAX, sof_pos: None, dup_sof: false };
    let mut sink = Vec::new();
    let Some(pr) = parse_traced(&data[i..], None, &mut sink, Some(&mut trace)) else {
        if trace.markers.len() > 1 {
            trace.markers.iter_mut().for_each(|p| *p += i);
            let first_state = if trace.first_state == usize::MAX { usize::MAX } else { i + trace.first_state };
            let after_sof = if trace.dup_sof { None } else { Some(i + trace.sof_pos.unwrap_or(0)) };
            *memo = Rejected { markers: trace.markers, first_state, after_sof };
        }
        return None;
    };
    finish_analyse(&data[i..], pr)
}

/// Try to recompress a JPEG starting at d[0]: returns (bytes used, plain, recon).
#[cfg(test)]
pub fn analyse(d: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    let mut sink = Vec::new();
    let pr = parse(d, None, &mut sink)?;
    finish_analyse(d, pr)
}

fn finish_analyse(d: &[u8], pr: Parsed) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    let plain = serialize(&pr.j);
    // recon: header bytes (scan data removed) + pads per scan
    let mut recon = Vec::new();
    put_var(&mut recon, pr.hdr.len() as u64);
    recon.extend_from_slice(&pr.hdr);
    put_var(&mut recon, pr.pads.len() as u64);
    for sp in &pr.pads {
        put_var(&mut recon, sp.len() as u64);
        for &(v, n) in sp {
            recon.push((n << 4 | (v & 15)) as u8);
            recon.push(v as u8);
        }
    }
    let rebuilt = rebuild(&plain, &recon)?;
    if rebuilt != d[..pr.used] {
        return None;
    }
    Some((pr.used, plain, recon))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let mut r = crate::precomp::redeflate::Rd { b: recon, p: 0 };
    let hl = r.var().ok()? as usize;
    let hdr = r.bytes(hl).ok()?;
    let ns = r.var().ok()? as usize;
    let mut pads = Vec::with_capacity(ns.min(4096));
    for _ in 0..ns {
        let k = r.var().ok()? as usize;
        let mut v = Vec::with_capacity(k.min(1 << 16));
        for _ in 0..k {
            let a = r.u8().ok()?;
            let b = r.u8().ok()?;
            v.push((b as u32, (a >> 4) as u32));
        }
        pads.push(v);
    }
    // shape from the header, coefficients from plain
    let mut sink: Vec<u8> = Vec::new();
    let shape = parse_shape(hdr)?;
    let j = deserialize(plain, &shape)?;
    let mut out = Vec::new();
    parse(hdr, Some((&j, &pads)), &mut out)?;
    let _ = &mut sink;
    Some(out)
}

/// Frame geometry from header bytes (no scan data needed).
fn parse_shape(h: &[u8]) -> Option<Jpeg> {
    let mut p = 2;
    while p + 4 <= h.len() {
        let m = h[p + 1];
        if m == 0xD9 {
            break;
        }
        let len = u16::from_be_bytes([h[p + 2], h[p + 3]]) as usize;
        if len < 2 {
            return None;
        }
        if matches!(m, 0xC0 | 0xC1 | 0xC2) {
            let mut sink = Vec::new();
            // build a minimal file SOI + SOF + EOI and reuse the parser's SOF logic
            let mut f = vec![0xFF, 0xD8];
            f.extend_from_slice(h.get(p..p + 2 + len)?);
            f.extend_from_slice(&[0xFF, 0xD9]);
            return parse(&f, None, &mut sink).map(|x| x.j);
        }
        p += 2 + len;
    }
    None
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    /// Scans encoded at once give the same bytes as one after another, and the file back (exp 254). Uses the
    /// development corpus' JPEGs (progressive, 4:2:0 and others); skipped where it is not present.
    #[test]
    fn scans_at_once_rebuild_the_same() {
        let mut n = 0;
        for dir in ["../corpus/tiny/images", "../corpus/dev/images"] {
            let Ok(rd) = std::fs::read_dir(dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if !p.extension().is_some_and(|x| x.eq_ignore_ascii_case("jpg")) {
                    continue;
                }
                let d = std::fs::read(&p).unwrap();
                let Some((used, plain, recon)) = analyse(&d) else { continue };
                PAR_AT.with(|c| c.set(0));
                let at_once = rebuild(&plain, &recon);
                PAR_AT.with(|c| c.set(usize::MAX));
                let in_turn = rebuild(&plain, &recon);
                PAR_AT.with(|c| c.set(PAR_COEFS));
                assert!(at_once.as_deref() == Some(&d[..used]), "{}", p.display());
                assert!(at_once == in_turn, "{}", p.display());
                n += 1;
            }
        }
        eprintln!("{n} JPEGs");
    }
}
