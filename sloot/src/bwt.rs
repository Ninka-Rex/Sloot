//! BWT engine (method `M_BWT`, exp 051): Burrows-Wheeler transform (suffix sorting by `libsais-rs`, a Rust port of
//! libsais) + a small context-mixing coder made for BWT output, for big text in the speed profiles.
//!
//! After the transform, bytes that followed similar contexts sit together: long runs of one byte and a few
//! alternatives in between. The coder codes each byte bit by bit from five inputs mixed in the logistic domain:
//! - order 0 and order 1, each with a slow and a fast counter (direct tables over the partial byte);
//! - run: the byte two back conditioned on the length of the current run of equal bytes, while the bits so far match
//!   the previous byte (afterwards: "run broken");
//! - bias.
//! The mixer's weights are selected by run length and bit position; an APM on order 1 refines the output.
//! Everything is direct-indexed (no hashing), so the tables stay in cache far better than PPMd's model.
//!
//! Params: `[BWT_REV]`; payload: see `compress`.

use crate::cm::coder::{Decoder, Encoder};
use crate::cm::logistic::{squash16, stretch};
use crate::container::put_var;

pub const BWT_REV: u8 = 1;

/// Adaptive probability, entry = 22-bit p << 10 | count; the rate falls from 1/1.5 to 1/(limit + 1.5).
struct Ctr {
    t: Vec<u32>,
    limit: u32,
}

static DT: [u32; 1024] = {
    let mut t = [0u32; 1024];
    let mut i = 0;
    while i < 1024 {
        t[i] = (1 << 17) / (2 * i as u32 + 3);
        i += 1;
    }
    t
};

impl Ctr {
    fn new(n: usize, limit: u32) -> Ctr {
        Ctr { t: vec![1u32 << 31; n], limit }
    }
    #[inline(always)]
    fn p(&self, i: usize) -> i32 {
        debug_assert!(i < self.t.len());
        (unsafe { *self.t.get_unchecked(i) } >> 20) as i32
    }
    #[inline(always)]
    fn up(&mut self, i: usize, y: u32) {
        debug_assert!(i < self.t.len());
        let cell = unsafe { self.t.get_unchecked_mut(i) };
        let e = *cell;
        let n = e & 1023;
        let p = (e >> 10) as i64;
        let np = p + ((((y as i64) << 22) - p) * DT[n as usize] as i64 >> 16);
        *cell = ((np.clamp(64, (1 << 22) - 64) as u32) << 10) | (n + (n < self.limit) as u32);
    }
}

/// Interpolating SSE over 33 buckets of the stretched probability.
struct Apm {
    t: Vec<u16>,
    idx: usize,
    rate: i32,
}

impl Apm {
    fn new(n: usize, rate: i32) -> Apm {
        let mut t = vec![0u16; n * 33];
        for i in 0..n {
            for j in 0..33 {
                t[i * 33 + j] = squash16((j as i32 - 16) * 128).clamp(16, 65520) as u16;
            }
        }
        Apm { t, idx: 0, rate }
    }
    #[inline(always)]
    fn p(&mut self, st: i32, cx: usize) -> i32 {
        let s = st.clamp(-2047, 2047) + 2048;
        self.p_lw((s >> 7) as usize, s & 127, cx)
    }
    #[inline(always)]
    fn p_lw(&mut self, lo: usize, w: i32, cx: usize) -> i32 {
        let base = cx * 33 + lo;
        self.idx = base + (w >> 6) as usize;
        debug_assert!(base + 1 < self.t.len());
        let (a, b) = unsafe { (*self.t.get_unchecked(base), *self.t.get_unchecked(base + 1)) };
        (a as i32 * (128 - w) + b as i32 * w) >> 7
    }
    #[inline(always)]
    fn up(&mut self, y: u32) {
        let g = ((y as i32) << 16) + ((y as i32) << self.rate) - 2 * y as i32;
        debug_assert!(self.idx < self.t.len());
        let cell = unsafe { self.t.get_unchecked_mut(self.idx) };
        let v = *cell as i32;
        *cell = (v + ((g - v) >> self.rate)).clamp(16, 65520) as u16;
    }
}

const NI: usize = 6;
const RQ: usize = 17; // run buckets: 0 = run broken in this byte, 1..16 = run length classes

#[inline(always)]
fn runq(r: u32) -> usize {
    match r {
        0 => 1,
        1..=4 => r as usize,
        5..=6 => 5,
        7..=8 => 6,
        9..=12 => 7,
        13..=16 => 8,
        17..=24 => 9,
        25..=32 => 10,
        33..=48 => 11,
        49..=64 => 12,
        65..=128 => 13,
        129..=256 => 14,
        257..=1024 => 15,
        _ => 16,
    }
}

struct Model {
    o0: Ctr,
    o0f: Ctr,
    o1: Ctr,
    o1f: Ctr,
    run2: Ctr,
    w: Vec<i32>,
    w2: Vec<i32>,
    x: [i32; NI],
    a1: Apm,
    a2: Apm,
    // state
    c0: usize, // partial byte with a leading 1
    c1: usize,
    c2: usize,
    bit: usize,
    run_len: u32,
    rq: usize, // current run bucket, 0 once the byte differs from c1
    i1: usize,
    ir2: usize,
    sel: usize,
    sel2: usize,
    pm: i32,
    pm2: i32,
    // run flag: "this byte = the previous one" coded first, in one decision
    fa: Ctr,
    fb: Ctr,
    ff: Ctr,
    fh: Ctr,
    fw: Vec<i32>,
    fx: [i32; 5],
    fi: [usize; 4],
    fsel: usize,
    fpm: i32,
    fa2: Apm,
    fhist: usize,
}

impl Model {
    fn new() -> Model {
        Model {
            o0: Ctr::new(256, 255),
            o0f: Ctr::new(256, 6),
            o1: Ctr::new(1 << 16, 255),
            o1f: Ctr::new(1 << 16, 10),
            run2: Ctr::new(RQ << 8 << 8, 1023),
            w: vec![(1 << 16) / NI as i32; RQ * 8 * NI],
            w2: vec![(1 << 16) / NI as i32; 256 * NI],
            x: [0; NI],
            a1: Apm::new(1 << 16, 7),
            a2: Apm::new(RQ << 8, 7),
            c0: 1,
            c1: 0,
            c2: 0,
            bit: 0,
            run_len: 0,
            rq: 1,
            i1: 0,
            ir2: 0,
            sel: 0,
            sel2: 0,
            pm: 2048,
            pm2: 2048,
            fa: Ctr::new(RQ << 8, 1023),
            fb: Ctr::new(RQ << 16, 1023),
            ff: Ctr::new(256, 6),
            fh: Ctr::new(256 << 5, 1023),
            fw: vec![(1 << 16) / 5; RQ * 5],
            fx: [0; 5],
            fi: [0; 4],
            fsel: 0,
            fpm: 2048,
            fa2: Apm::new(256, 7),
            fhist: 0,
        }
    }

    /// P(next bit = 1) * 65536.
    #[inline(always)]
    fn p(&mut self) -> u32 {
        let c0 = self.c0;
        self.i1 = self.c1 << 8 | c0;
        // run length with the byte two back: runs that alternate between two bytes
        self.ir2 = (self.rq << 8 | self.c2) << 8 | c0;
        self.x[0] = stretch(self.o0.p(c0));
        self.x[1] = stretch(self.o0f.p(c0));
        self.x[2] = stretch(self.o1.p(self.i1));
        self.x[3] = stretch(self.o1f.p(self.i1));
        self.x[4] = stretch(self.run2.p(self.ir2));
        self.x[5] = 256;
        self.sel = (self.rq * 8 + self.bit) * NI;
        self.sel2 = self.c1 * NI;
        let (mut d1, mut d2) = (0i64, 0i64);
        let w1 = &self.w[self.sel..self.sel + NI];
        let w2 = &self.w2[self.sel2..self.sel2 + NI];
        for i in 0..NI {
            let xi = self.x[i] as i64;
            d1 += xi * w1[i] as i64;
            d2 += xi * w2[i] as i64;
        }
        let s1 = ((d1 >> 16) as i32).clamp(-2047, 2047);
        let s2 = ((d2 >> 16) as i32).clamp(-2047, 2047);
        self.pm = squash16(s1) >> 4;
        self.pm2 = squash16(s2) >> 4;
        let s = (s1 + s2) >> 1;
        let sa = s + 2048;
        let (lo, w) = ((sa >> 7) as usize, sa & 127);
        let p1 = self.a1.p_lw(lo, w, self.i1);
        let p2 = self.a2.p_lw(lo, w, self.rq << 8 | c0);
        let p = (squash16(s) * 2 + p1 + p2) >> 2;
        p.clamp(32, 65535 - 32) as u32
    }

    #[inline(always)]
    fn update(&mut self, y: u32) {
        let err = ((y as i32) << 12) - self.pm;
        let err2 = ((y as i32) << 12) - self.pm2;
        let w1 = &mut self.w[self.sel..self.sel + NI];
        let w2 = &mut self.w2[self.sel2..self.sel2 + NI];
        for i in 0..NI {
            w1[i] += (self.x[i] * err) >> 10;
            w2[i] += (self.x[i] * err2) >> 10;
        }
        let c0 = self.c0;
        self.o0.up(c0, y);
        self.o0f.up(c0, y);
        self.o1.up(self.i1, y);
        self.o1f.up(self.i1, y);
        self.run2.up(self.ir2, y);
        self.a1.up(y);
        self.a2.up(y);
        self.advance(y);
    }

    /// Next bit known without coding: state only.
    #[inline(always)]
    fn advance(&mut self, y: u32) {
        // still the previous byte?
        if self.rq != 0 && ((self.c1 >> (7 - self.bit)) & 1) as u32 != y {
            self.rq = 0;
        }
        self.c0 = self.c0 << 1 | y as usize;
        self.bit += 1;
        if self.bit == 8 {
            self.end_byte(self.c0 & 255);
        }
    }

    #[inline(always)]
    fn end_byte(&mut self, c: usize) {
        self.run_len = if c == self.c1 { self.run_len + 1 } else { 1 };
        self.c2 = self.c1;
        self.c1 = c;
        self.c0 = 1;
        self.bit = 0;
        self.rq = runq(self.run_len);
        self.fhist = (self.fhist << 1 | (self.run_len > 1) as usize) & 255;
        let fb_idx = (self.rq << 8 | self.c1) << 8 | self.c2;
        crate::cm::prefetch(self.fb.t.as_ptr().wrapping_add(fb_idx) as *const u8);
    }

    /// The last bit of a byte known to differ from c1 whose first 7 bits equal c1's: it is the other one.
    #[inline(always)]
    fn forced(&self) -> Option<u32> {
        (self.bit == 7 && self.rq != 0).then(|| (self.c1 as u32 & 1) ^ 1)
    }

    /// P(byte = c1) * 65536.
    #[inline(always)]
    fn pf(&mut self) -> u32 {
        let (rq, c1, c2) = (self.rq, self.c1, self.c2);
        self.fi = [rq << 8 | c1, (rq << 8 | c1) << 8 | c2, c1, self.fhist << 5 | rq];
        self.fx[0] = stretch(self.fa.p(self.fi[0]));
        self.fx[1] = stretch(self.fb.p(self.fi[1]));
        self.fx[2] = stretch(self.ff.p(self.fi[2]));
        self.fx[3] = stretch(self.fh.p(self.fi[3]));
        self.fx[4] = 256;
        self.fsel = rq * 5;
        let mut d = 0i64;
        for i in 0..5 {
            d += self.fx[i] as i64 * self.fw[self.fsel + i] as i64;
        }
        let s = ((d >> 16) as i32).clamp(-2047, 2047);
        self.fpm = squash16(s) >> 4;
        let pa = self.fa2.p(s, c1);
        ((squash16(s) + pa * 3) >> 2).clamp(32, 65535 - 32) as u32
    }

    #[inline(always)]
    fn uf(&mut self, y: u32) {
        let err = ((y as i32) << 12) - self.fpm;
        for i in 0..5 {
            self.fw[self.fsel + i] += (self.fx[i] * err) >> 10;
        }
        self.fa.up(self.fi[0], y);
        self.fb.up(self.fi[1], y);
        self.ff.up(self.fi[2], y);
        self.fh.up(self.fi[3], y);
        self.fa2.up(y);
    }
}

fn code(data: &[u8]) -> Vec<u8> {
    let mut m = Model::new();
    let mut e = Encoder::new();
    let pg = crate::progress::task(format!("bwt {}", crate::progress::short(data.len() as u64)), data.len() as u64);
    for (i, &c) in data.iter().enumerate() {
        if i & 0xffff == 0 {
            pg.set(i as u64);
        }
        let same = (c as usize == m.c1) as u32;
        e.encode(same, m.pf());
        m.uf(same);
        if same == 1 {
            m.end_byte(c as usize);
            continue;
        }
        for k in (0..8).rev() {
            let y = (c >> k) as u32 & 1;
            if let Some(f) = m.forced() {
                debug_assert_eq!(f, y);
                m.advance(f);
                continue;
            }
            e.encode(y, m.p());
            m.update(y);
        }
    }
    let out = e.finish();
    pg.out(data.len() as u64, out.len() as u64);
    out
}

fn uncode(payload: &[u8], n: usize) -> Vec<u8> {
    let mut m = Model::new();
    let mut d = Decoder::new(payload);
    let mut out = vec![0u8; n];
    let pg = crate::progress::task(format!("bwt {}", crate::progress::short(n as u64)), n as u64);
    for (i, o) in out.iter_mut().enumerate() {
        if i & 0xffff == 0 {
            pg.set(i as u64);
            if d.overrun() {
                break; // damaged: the rest stays zero and the checksum fails
            }
        }
        let same = d.decode(m.pf());
        m.uf(same);
        if same == 1 {
            *o = m.c1 as u8;
            m.end_byte(m.c1);
            continue;
        }
        let mut c = 0u32;
        for _ in 0..8 {
            let y = match m.forced() {
                Some(f) => {
                    m.advance(f);
                    f
                }
                None => {
                    let y = d.decode(m.p());
                    m.update(y);
                    y
                }
            };
            c = c << 1 | y;
        }
        *o = c as u8;
    }
    out
}

/// A block's transform: the BWT string without its end-marker row, the marker's row (`idx`), and the rows of the
/// suffixes at every `r`-th text position (`samples[k]` = row of suffix k*r, so `samples[0] == idx`): the decoder
/// rebuilds the text from every sample at once.
pub struct Bw {
    pub u: Vec<u8>,
    pub idx: u32,
    pub r: usize,
    pub samples: Vec<u32>,
}

/// Distance between samples: power of two, about 64 per block, at least 64 KB.
fn sample_rate(n: usize) -> usize {
    (n / 64).clamp(1 << 16, 1 << 24).next_power_of_two().min(1 << 24)
}

/// Suffix array (libsais), then the BWT of text + end marker: row 0 is the marker's suffix (preceded by the last
/// byte), rows 1..=n follow the suffix array; the row of suffix 0 holds the marker and is left out of `u`.
pub fn transform(t: &[u8]) -> Bw {
    let n = t.len();
    assert!(n >= 2 && n < i32::MAX as usize);
    let mut sa = vec![0i32; n];
    let rc = libsais_rs::libsais(t, &mut sa, 0, None);
    assert!(rc == 0, "libsais failed: {rc}");
    let r = sample_rate(n);
    let r_mask = r - 1;
    let r_shift = r.trailing_zeros();
    let mut samples = vec![0u32; (n - 1) / r + 1];
    let mut u = vec![0u8; n];
    u[0] = t[n - 1];
    let (mut o, mut idx) = (1usize, 0u32);
    for (i, &s) in sa.iter().enumerate() {
        let s = s as usize;
        if s & r_mask == 0 {
            samples[s >> r_shift] = (i + 1) as u32;
        }
        if s == 0 {
            idx = (i + 1) as u32;
        } else {
            u[o] = t[s - 1];
            o += 1;
        }
    }
    Bw { u, idx, r, samples }
}

/// Inverse: the LF mapping built on every core (per-chunk byte counts), then every sample walks back to the one
/// before it on its own thread.
pub fn untransform(u: &[u8], idx: u32, r: usize, samples: &[u32]) -> Result<Vec<u8>, String> {
    let n = u.len();
    let p = idx as usize;
    if n < 2 || p == 0 || p > n || r == 0 || samples.len() != (n - 1) / r + 1 || samples[0] != idx || samples.iter().any(|&x| x as usize > n) {
        return Err("damaged BWT block".into());
    }
    // L(row): rows 0..p-1 -> u[row], row p = marker, rows p+1..=n -> u[row-1]
    let l = |row: usize| if row < p { u[row] } else { u[row - 1] };
    let rows = n + 1;
    let t = crate::knobs::threads().max(1);
    let per = rows.div_ceil(t);
    let chunks: Vec<(usize, usize)> = (0..t).map(|k| (k * per, ((k + 1) * per).min(rows))).filter(|c| c.0 < c.1).collect();
    let hist: Vec<[u32; 256]> = crate::archive::par_map(chunks.len(), t, |k| {
        let mut h = [0u32; 256];
        for row in chunks[k].0..chunks[k].1 {
            if row != p {
                h[l(row) as usize] += 1;
            }
        }
        h
    });
    // C[c] = 1 (the marker) + bytes below c; start[k][c] = C[c] + c's in chunks before k
    let mut c = [0u32; 256];
    let mut acc = 1u32;
    for b in 0..256 {
        c[b] = acc;
        acc += hist.iter().map(|h| h[b]).sum::<u32>();
    }
    let mut starts = Vec::with_capacity(chunks.len());
    let mut run = c;
    for h in &hist {
        starts.push(run);
        for b in 0..256 {
            run[b] += h[b];
        }
    }
    let mut lf = vec![0u32; rows];
    {
        let mut rest: &mut [u32] = &mut lf;
        let mut parts = Vec::with_capacity(chunks.len());
        for &(a, b) in &chunks {
            let (x, y) = rest.split_at_mut(b - a);
            parts.push((a, x));
            rest = y;
        }
        std::thread::scope(|sc| {
            for ((a, part), st) in parts.into_iter().zip(starts) {
                sc.spawn(move || {
                    let mut st = st;
                    for (k, v) in part.iter_mut().enumerate() {
                        let row = a + k;
                        if row != p {
                            let ch = l(row) as usize;
                            *v = st[ch];
                            st[ch] += 1;
                        }
                    }
                });
            }
        });
    }
    // segment k = text [k*r, min((k+1)*r, n)): walk 4 segments in lockstep per worker to expose DRAM MLP
    let ns = samples.len();
    let lf = &lf;
    let groups = ns.div_ceil(4);
    let seg_groups: Vec<Result<Vec<u8>, String>> = crate::archive::par_map(groups, t, |g| {
        let k0 = g * 4;
        let cnt = (ns - k0).min(4);
        let mut a = [0usize; 4];
        let mut e = [0usize; 4];
        let mut row = [0usize; 4];
        let mut rem = [0usize; 4];
        let mut tot = 0usize;
        for m in 0..cnt {
            let k = k0 + m;
            a[m] = k * r;
            e[m] = ((k + 1) * r).min(n);
            rem[m] = e[m] - a[m];
            tot += rem[m];
            row[m] = if e[m] < n { samples[k + 1] as usize } else { 0 };
        }
        let mut out = vec![0u8; tot];
        let mut off = [0usize; 4];
        for m in 1..cnt {
            off[m] = off[m - 1] + rem[m - 1];
        }
        if cnt == 4 && rem[0] == rem[1] && rem[1] == rem[2] && rem[2] == rem[3] {
            let len = rem[0];
            let (mut r0, mut r1, mut r2, mut r3) = (row[0], row[1], row[2], row[3]);
            let (o0, o1, o2, o3) = (off[0], off[1], off[2], off[3]);
            for j in (0..len).rev() {
                if r0 == p || r1 == p || r2 == p || r3 == p {
                    return Err("damaged BWT block".to_string());
                }
                out[o0 + j] = l(r0);
                out[o1 + j] = l(r1);
                out[o2 + j] = l(r2);
                out[o3 + j] = l(r3);
                r0 = unsafe { *lf.get_unchecked(r0) } as usize;
                r1 = unsafe { *lf.get_unchecked(r1) } as usize;
                r2 = unsafe { *lf.get_unchecked(r2) } as usize;
                r3 = unsafe { *lf.get_unchecked(r3) } as usize;
            }
            row = [r0, r1, r2, r3];
        } else {
            for m in 0..cnt {
                let mut r_cur = row[m];
                let om = off[m];
                for j in (0..rem[m]).rev() {
                    if r_cur == p {
                        return Err("damaged BWT block".to_string());
                    }
                    out[om + j] = l(r_cur);
                    r_cur = unsafe { *lf.get_unchecked(r_cur) } as usize;
                }
                row[m] = r_cur;
            }
        }
        for m in 0..cnt {
            if row[m] != samples[k0 + m] as usize {
                return Err("damaged BWT block".to_string());
            }
        }
        Ok(out)
    });
    let mut out = Vec::with_capacity(n);
    for s in seg_groups {
        out.extend_from_slice(&s?);
    }
    Ok(out)
}

/// Block size (`bwt_block_mb`, at most half the `tables` setting: a block takes 6 bytes a byte to sort, so the memory
/// setting bounds it too; the default, 2 GB, leaves 1 GB blocks): the transform's reach. Blocks are sorted side by
/// side. The decoder reads each block's length, so this is the packer's choice alone.
pub(crate) fn block_mb() -> usize {
    block_mb_of(crate::knobs::cfg())
}

/// `block_mb` for settings `s`.
pub(crate) fn block_mb_of(s: &crate::knobs::Settings) -> usize {
    s.bwt_block_mb.min(s.tables_mb / 2).max(16)
}

fn block_len(len: usize) -> usize {
    let bmax = block_mb() << 20;
    len.div_ceil(len.div_ceil(bmax).max(1))
}

/// A block's BWT string is coded in segments of this size on every core, each with a fresh model (128 MB of enwik9:
/// 4 MB segments 26.86 MB, the whole block in one 26.79 MB).
const SEG_LEN: usize = 4 << 20;

/// Whole stream -> (params, payload). Payload: blocks:var, per block: len:var, marker row:var, sample distance:var,
/// rows of the samples after the first (one per sample distance, (len-1)/r of them):var, segments:var, per segment:
/// raw length:var, coded length:var, coded bytes.
pub fn compress(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let bl = block_len(data.len().max(1));
    let blocks: Vec<&[u8]> = data.chunks(bl).collect();
    let weights: Vec<u64> = blocks.iter().map(|b| b.len() as u64 * 6 + (1 << 20)).collect();
    let bw: Vec<Bw> = crate::archive::par_map_mem(&weights, |k| {
        if blocks[k].len() < 2 {
            Bw { u: blocks[k].to_vec(), idx: 0, r: 0, samples: Vec::new() }
        } else {
            transform(blocks[k])
        }
    });
    let sl = SEG_LEN;
    let segs: Vec<(usize, &[u8])> = bw.iter().enumerate().flat_map(|(k, b)| b.u.chunks(sl).map(move |c| (k, c))).collect();
    let coded: Vec<Vec<u8>> = crate::archive::par_map(segs.len(), crate::archive::light_jobs(), |i| code(segs[i].1));
    let mut payload = Vec::with_capacity(coded.iter().map(|c| c.len() + 8).sum::<usize>() + 16);
    put_var(&mut payload, blocks.len() as u64);
    let mut i = 0;
    for (k, b) in bw.iter().enumerate() {
        put_var(&mut payload, b.u.len() as u64);
        put_var(&mut payload, b.idx as u64);
        put_var(&mut payload, b.r as u64);
        for &x in b.samples.iter().skip(1) {
            put_var(&mut payload, x as u64);
        }
        let n = segs.iter().filter(|s| s.0 == k).count();
        put_var(&mut payload, n as u64);
        for _ in 0..n {
            put_var(&mut payload, segs[i].1.len() as u64);
            put_var(&mut payload, coded[i].len() as u64);
            payload.extend_from_slice(&coded[i]);
            i += 1;
        }
    }
    (vec![BWT_REV], payload)
}

pub fn decompress(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    if params.first() != Some(&BWT_REV) {
        return Err(format!("BWT stream revision {:?} (this build: {BWT_REV}): unpack it with the sloot build that made it", params.first()));
    }
    let mut r = crate::container::Rd::new(payload);
    let nb = r.var()? as usize;
    if nb > len.max(1) {
        return Err("damaged BWT stream".into());
    }
    let mut blocks = Vec::with_capacity(nb.min(1 << 16));
    let mut segs: Vec<(usize, usize, &[u8])> = Vec::new();
    let mut total = 0usize;
    for k in 0..nb {
        let bl = r.var()? as usize;
        let idx = r.var()? as usize;
        let rate = r.var()? as usize;
        if idx > bl || bl > len - total || (bl >= 2 && rate == 0) {
            return Err("damaged BWT stream".into());
        }
        let mut samples = vec![idx as u32];
        if bl >= 2 {
            for _ in 0..(bl - 1) / rate {
                samples.push(r.var()?.min(u32::MAX as u64) as u32);
            }
        }
        let ns = r.var()? as usize;
        if ns > bl {
            return Err("damaged BWT stream".into());
        }
        let mut sum = 0usize;
        for _ in 0..ns {
            let raw = r.var()? as usize;
            let cl = r.var()? as usize;
            // (within what its own data can hold, as `decode_stream` checks the whole stream: `uncode` makes its
            // output at full size at once)
            if raw as u64 > (cl as u64 + 64) << 22 {
                return Err("damaged BWT stream".into());
            }
            sum = sum.checked_add(raw).ok_or("damaged BWT stream")?;
            segs.push((k, raw, r.bytes(cl)?));
        }
        if sum != bl {
            return Err("damaged BWT stream".into());
        }
        total += bl;
        blocks.push((bl, idx as u32, rate, samples));
    }
    if total != len || !r.done() {
        return Err("damaged BWT stream".into());
    }
    let un: Vec<Vec<u8>> = crate::archive::par_map(segs.len(), crate::archive::light_jobs(), |i| uncode(segs[i].2, segs[i].1));
    let mut strs: Vec<Vec<u8>> = blocks.iter().map(|b| Vec::with_capacity(b.0)).collect();
    for (s, u) in segs.iter().zip(un) {
        strs[s.0].extend_from_slice(&u);
    }
    let weights: Vec<u64> = blocks.iter().map(|b| b.0 as u64 * 6 + (1 << 20)).collect();
    let parts: Vec<Result<Vec<u8>, String>> = crate::archive::par_map_mem(&weights, |k| {
        if blocks[k].0 < 2 {
            Ok(strs[k].clone())
        } else {
            untransform(&strs[k], blocks[k].1, blocks[k].2, &blocks[k].3)
        }
    });
    let mut out = Vec::with_capacity(crate::container::cap(len as u64));
    for p in parts {
        out.extend_from_slice(&p?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    /// A damaged segment that claims far more than its data can hold is an error, not an allocation of that size.
    #[test]
    fn a_segment_too_long_for_its_data_is_refused() {
        let big = 1u64 << 40;
        let mut p = Vec::new();
        // one block of `big` bytes, index 0, one sample rate as long as the block (no samples), one segment of
        // `big` bytes from one byte
        for v in [1, big, 0, big, 1, big, 1] {
            crate::container::put_var(&mut p, v);
        }
        p.push(0);
        let e = super::decompress(&[super::BWT_REV], &p, big as usize).unwrap_err();
        assert!(e.contains("damaged"), "{e}");
    }

    #[test]
    fn round_trip() {
        let mut text = Vec::new();
        for i in 0..60_000u32 {
            text.extend_from_slice(format!("line {} of the test: the quick brown fox {}
", i, i.wrapping_mul(2654435761) % 977).as_bytes());
        }
        let mut x = 88172645463325252u64;
        let noise: Vec<u8> = (0..200_000).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect();
        for d in [text.clone(), noise, vec![7u8; 100_000], b"ab".to_vec(), b"a".to_vec(), Vec::new()] {
            let (p, c) = super::compress(&d);
            assert_eq!(super::decompress(&p, &c, d.len()).unwrap(), d);
        }
        let (_, c) = super::compress(&text);
        assert!(c.len() * 5 < text.len());
    }
}
