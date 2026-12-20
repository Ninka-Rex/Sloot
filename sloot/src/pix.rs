//! Quick coder for typed samples (exp 224): the fastest profile's image pixels and audio residuals, which brotli and
//! LZMA2 hardly shrink and the fast engine codes at a few MB/s. A fixed predictor (images: the median edge detector
//! of LOCO-I on each channel) and one adaptive binary tree per small context, coded with the main arithmetic coder.
//! The stream is cut into bands of whole rows / samples, coded on every core.
//!
//! Params: [PIX_REV, kind (0 image, 1 audio), a: u32 LE, b, mode]: image a = row stride, b = bytes per pixel (1..=4);
//! audio a = channels (1..=16), b = bytes per sample (1..=4). Payload: band size:var, band count:var, then each band's
//! length:var and bytes.

use crate::cm::coder::{Decoder, Encoder};
use crate::container::{put_var, Rd};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub const PIX_REV: u8 = 2;
const MIN_PIX_REV: u8 = 1;
const PARAMS: usize = 8;
/// Bytes per band (rounded down to whole rows / samples): enough for the models to learn, small enough for every core.
const IMAGE_BAND: usize = 1 << 20;
const AUDIO_BAND: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Image { rev: u8, st: usize, bpp: usize, mode: u8 },
    Audio { ch: usize, bps: usize },
}

/// Whether this coder takes a typed stream in the profile in use: everything it can code in fastest; audio residuals
/// in the other LZ profiles whose fast engine has no audio contexts (fast, exp 227: slightly smaller than the fast
/// engine there, the audio folder of dev packed in 4.7 s instead of 11.4 s and unpacked in 1.7 s instead of 9.4 s).
/// Pixels stay with the fast engine there: it is 4-10 % smaller on them.
pub fn takes(hint: Option<(u32, u8)>) -> bool {
    let s = crate::knobs::cfg();
    match s.lz {
        Some(l) if l.brotli.is_some() => true,
        Some(_) => !s.light.audio && matches!(hint, Some((_, 0xA0))),
        None => false,
    }
}

/// Params for a typed stream this coder takes: images with 1 to 4 bytes per pixel, audio residuals (kind 0xA0).
pub fn params_for(hint: Option<(u32, u8)>, len: usize) -> Option<Vec<u8>> {
    let (a, b, k) = match hint? {
        (st, b @ 1..=4) if st as usize >= b as usize && len >= 2 * st as usize => (st, b, 0u8),
        (x, 0xA0) => ((x >> 8).clamp(1, 16), (x & 0xFF).clamp(1, 4) as u8, 1u8),
        _ => return None,
    };
    let mut p = vec![PIX_REV, k];
    p.extend_from_slice(&a.to_le_bytes());
    p.push(b);
    // images: channels after the first also take the first channel's error (RGB moves together), when there are 3+
    // (bit 0); a match model (bit 1); the third channel takes the mean of the first two's errors, and the error size
    // context counts the north-east neighbour too (bit 2, exp 239)
    p.push(if k == 0 { u8::from(b >= 3) | 2 | 4 } else { 0 });
    Some(p)
}

/// The params for the unwrapping estimate (`precomp`): without the match model. With it the estimate chose to unwrap
/// 26 MB more of dev for 0.05 % less, at 2 s of the 9 (exp 223); without it the estimate is the earlier coder's.
pub fn for_estimate(mut p: Vec<u8>) -> Vec<u8> {
    if p.len() == PARAMS && p[1] == 0 {
        p[7] &= !2;
    }
    p
}

fn kind(params: &[u8]) -> Result<Kind, String> {
    if params.len() != PARAMS || !(MIN_PIX_REV..=PIX_REV).contains(&params[0]) {
        return Err("unknown sample-coder parameters".into());
    }
    let rev = params[0];
    let a = u32::from_le_bytes(params[2..6].try_into().unwrap()) as usize;
    let b = params[6] as usize;
    match (params[1], params[7]) {
        (0, m @ 0..=7) if (1..=4).contains(&b) && a >= b && a <= 1 << 30 => Ok(Kind::Image { rev, st: a, bpp: b, mode: m }),
        (1, 0) if (1..=16).contains(&a) && (1..=4).contains(&b) => Ok(Kind::Audio { ch: a, bps: b }),
        _ => Err("unknown sample-coder parameters".into()),
    }
}

fn band_size(k: Kind) -> usize {
    let (unit, band) = match k {
        Kind::Image { st, .. } => (st, IMAGE_BAND),
        Kind::Audio { ch, bps } => (ch * bps, AUDIO_BAND),
    };
    (band / unit).max(1) * unit
}

/// One adaptive bit: P(1) in 16 bits, and how often it was seen (the rate falls from 1/2 to 1/LIMIT).
#[derive(Clone, Copy)]
struct Node {
    p: u16,
    n: u16,
}

const LIMIT: usize = 60;
const NEW: Node = Node { p: 32768, n: 0 };

static RATE: [i32; LIMIT + 1] = {
    let mut r = [0i32; LIMIT + 1];
    let mut i = 0;
    while i <= LIMIT {
        r[i] = 65536 * 2 / (2 * i as i32 + 3);
        i += 1;
    }
    r
};

/// The arithmetic coder, either way: `bit` gives the coded bit (the encoder's own, the decoder's read).
trait Io {
    fn bit(&mut self, bit: u32, p1: u32) -> u32;
}

impl Io for Encoder {
    #[inline(always)]
    fn bit(&mut self, bit: u32, p1: u32) -> u32 {
        self.encode(bit, p1);
        bit
    }
}

impl Io for Decoder<'_> {
    #[inline(always)]
    fn bit(&mut self, _: u32, p1: u32) -> u32 {
        self.decode(p1)
    }
}

/// Code byte `z` (ignored when decoding) through the 255-node tree `t`; returns the byte.
#[inline(always)]
fn code_byte<I: Io>(io: &mut I, t: &mut [Node], z: u8) -> u8 {
    let mut n = 1usize;
    for k in (0..8).rev() {
        let nd = &mut t[n];
        let p = (nd.p as u32).clamp(32, 65504);
        let bit = io.bit((z as u32 >> k) & 1, p);
        let target = if bit == 1 { 65535 } else { 0 };
        let r = RATE[nd.n as usize];
        nd.p = (nd.p as i32 + (((target - nd.p as i32) * r) >> 16)) as u16;
        if (nd.n as usize) < LIMIT {
            nd.n += 1;
        }
        n = 2 * n + bit as usize;
    }
    n as u8
}

#[inline(always)]
fn zig(r: u8) -> u8 {
    let r = r as i8;
    ((r << 1) ^ (r >> 7)) as u8
}

#[inline(always)]
fn unzig(z: u8) -> u8 {
    ((z >> 1) as i8 ^ -((z & 1) as i8)) as u8
}

#[inline(always)]
fn lg(v: u32) -> usize {
    (32 - v.leading_zeros()) as usize
}

/// Code one band in place: `buf` holds the data (encoding) or zeros that get the data (decoding).
fn band<I: Io>(io: &mut I, k: Kind, buf: &mut [u8]) {
    match k {
        Kind::Image { rev: 1, st, bpp, mode } => image(io, st, bpp, mode, buf),
        Kind::Image { st, bpp, mode, .. } => image_v2(io, st, bpp, mode, buf),
        Kind::Audio { ch, bps } => audio(io, ch, bps, buf),
    }
}

/// Pixels of context the match model hashes.
const MATCH_PIXELS: usize = 3;
const MATCH_BITS: u32 = 16;

/// The `span` (1..=16) bytes before `i` (at least 16), as two words.
#[inline(always)]
fn match_key(buf: &[u8], i: usize, span: usize) -> (u64, u64) {
    let a = u64::from_le_bytes(buf[i - 8..i].try_into().unwrap());
    let b = u64::from_le_bytes(buf[i - 16..i - 8].try_into().unwrap());
    if span <= 8 {
        (a >> (8 * (8 - span)), 0)
    } else {
        (a, b >> (8 * (16 - span)))
    }
}

/// Advance the position in the row `x` and the channel `c` by one byte (kept as counters: a division per byte cost
/// more than the rest of the loop). Both start at (usize::MAX, 0).
#[inline(always)]
fn step(x: &mut usize, c: &mut usize, st: usize, bpp: usize) {
    *x = x.wrapping_add(1);
    *c += 1;
    if *x == st {
        *x = 0;
    }
    if *x == 0 || *c == bpp {
        *c = 0;
    }
}

/// The match model at the start of pixel `i`: a finished run forgets its match, then the pixels before `i` are looked
/// up (only a real repeat counts, not a hash collision) and `i` takes their entry.
#[inline(always)]
fn match_probe(buf: &[u8], i: usize, span: usize, table: &mut [u32], mp: &mut usize, ml: usize) {
    if ml == 0 {
        *mp = 0;
    }
    if i >= 16 {
        let k = match_key(buf, i, span);
        let h = ((k.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ k.1.wrapping_mul(0xC2B2_AE3D_27D4_EB4F)) >> (64 - MATCH_BITS)) as usize;
        let cand = table[h] as usize;
        if *mp == 0 && cand >= 16 && match_key(buf, cand, span) == k {
            *mp = cand;
        }
        table[h] = i as u32;
    }
}

/// The west, north, north-west and north-east neighbours of byte `i` (`x` its position in the row); a missing one
/// stands in as the nearest that exists.
#[inline(always)]
fn neighbours(buf: &[u8], i: usize, x: usize, st: usize, bpp: usize) -> (i32, i32, i32, i32) {
    let has_w = x >= bpp;
    let has_n = i >= st;
    let w = if has_w { buf[i - bpp] as i32 } else if has_n { buf[i - st] as i32 } else { 0 };
    let n = if has_n { buf[i - st] as i32 } else { w };
    let nw = if has_n && has_w { buf[i - st - bpp] as i32 } else { n };
    let ne = if has_n && x + bpp < st { buf[i - st + bpp] as i32 } else { n };
    (w, n, nw, ne)
}

/// The median edge predictor (LOCO-I): the smaller of west and north above an edge, the larger below one, else the
/// plane through the three.
#[inline(always)]
pub(crate) fn median_edge(w: i32, n: i32, nw: i32) -> i32 {
    if nw >= w.max(n) {
        w.min(n)
    } else if nw <= w.min(n) {
        w.max(n)
    } else {
        w + n - nw
    }
}

/// How busy the neighbourhood is: the sum of the three differences around the north-west neighbour.
#[inline(always)]
fn grad(w: i32, n: i32, nw: i32, ne: i32) -> u32 {
    (w - nw).unsigned_abs() + (n - nw).unsigned_abs() + (n - ne).unsigned_abs()
}

struct Scratch {
    t: Vec<Node>,
    gen: Vec<u32>,
    epoch: u32,
    res: Vec<u8>,
    table: Vec<u32>,
    hit: Vec<Node>,
}

thread_local! {
    static PIX_SCRATCH: std::cell::RefCell<Scratch> = const {
        std::cell::RefCell::new(Scratch { t: Vec::new(), gen: Vec::new(), epoch: 1, res: Vec::new(), table: Vec::new(), hit: Vec::new() })
    };
}

/// Contexts of an image byte: the channel x the local gradient (10 levels) x the first channel's error in this pixel
/// (4 levels) x the errors west and north (10 levels; exp 224: -0.7 % on dev images).
/// Mode bit 1, a match model (exp 223): at each pixel the last place the previous few pixels were seen predicts this
/// pixel (the match is verified: a hash collision is not followed). Where it differs from the predictor, one adaptive
/// bit (contexts: channel, bytes right in a row, nearby errors, size of the correction) says whether it is right;
/// otherwise, or when it is wrong, the byte is coded as usual. Exp 223: -3.1 % on the dev PNG and BMP files.
fn image<I: Io>(io: &mut I, st: usize, bpp: usize, mode: u8, buf: &mut [u8]) {
    let wide = mode & 4 != 0;
    let matching = mode & 2 != 0;
    let blocks_t = bpp * 10 * 4 * 16;
    let need_t = blocks_t * 256;
    let need_hit = if matching { 4 * 16 * 16 } else { 0 };
    let need_table = if matching { 1 << MATCH_BITS } else { 0 };
    PIX_SCRATCH.with(|cell| {
        let mut sc = cell.borrow_mut();
        sc.t.resize(need_t, NEW);
        if sc.gen.len() < blocks_t {
            sc.gen.resize(blocks_t, 0);
        }
        sc.epoch = sc.epoch.wrapping_add(1);
        if sc.epoch == 0 {
            sc.gen.fill(0);
            sc.epoch = 1;
        }
        let epoch = sc.epoch;
        sc.res.resize(buf.len(), 0);
        if matching {
            sc.table.resize(need_table, 0);
            sc.table[..need_table].fill(0);
            sc.hit.resize(need_hit, NEW);
            sc.hit[..need_hit].fill(NEW);
        }
        let Scratch { t, gen, res, table, hit, .. } = &mut *sc;
        let t = &mut t[..need_t];
        let gen = &mut gen[..blocks_t];
        let res = &mut res[..buf.len()];
        let table = &mut table[..need_table];
        let hit = &mut hit[..need_hit];
        let mut e0 = 0i32; // first channel's error in the current pixel
        let mut e1 = 0i32; // second channel's (before the first's was added to its prediction)
        let mut mp = 0usize; // predicted pixel's start (0: none)
        let mut ml = 0usize; // bytes predicted right in a row
        let span = MATCH_PIXELS * bpp;
        let (mut x, mut c) = (usize::MAX, 0usize);
        for i in 0..buf.len() {
            step(&mut x, &mut c, st, bpp);
            if matching && c == 0 && x + bpp <= st {
                match_probe(buf, i, span, table, &mut mp, ml);
            }
            let (w, n, nw, ne) = neighbours(buf, i, x, st, bpp);
            let (has_w, has_n) = (x >= bpp, i >= st);
            let mut pred = median_edge(w, n, nw);
            let q = lg(grad(w, n, nw, ne)).min(9);
            let qe = if c == 0 { 0 } else { lg(e0.unsigned_abs()).min(3) };
            if mode & 1 != 0 && c > 0 && c < 3 {
                // (exp 239: dev photos 59.6 -> 58.6 %; green's error alone 59.4, three parts green 58.9)
                let e = if wide && c == 2 { (e0 + e1) / 2 } else { e0 };
                pred = (pred + e).clamp(0, 255);
            }
            // the size of the errors next to it (west and north, same channel)
            let rw = if has_w { res[i - bpp] as u32 } else { 0 };
            let rn = if has_n { res[i - st] as u32 } else { 0 };
            let rne = if wide && has_n && x + bpp < st { res[i - st + bpp] as u32 } else { 0 };
            let qx = lg(rw + rn + rne).min(15);
            let blk = (((c * 10 + q) * 4 + qe) * 16 + qx) as usize;
            let ctx = blk * 256;
            let init_ctx = |t: &mut [Node], gen: &mut [u32]| {
                if gen[blk] != epoch {
                    gen[blk] = epoch;
                    t[ctx..ctx + 256].fill(NEW);
                }
            };
            let z = zig(buf[i].wrapping_sub(pred as u8));
            // (mp + c < i: mp is an earlier pixel's start)
            let zm = if mp != 0 { zig(buf[mp + c].wrapping_sub(pred as u8)) } else { 0 };
            let z = if mp != 0 && zm == 0 {
                // where the match says what the predictor says, it adds nothing (exp 223: a flag there cost 2 % on photos)
                init_ctx(t, gen);
                let z = code_byte(io, &mut t[ctx..ctx + 256], z);
                ml = if z == zm { ml + 1 } else { 0 };
                z
            } else if mp != 0 {
                let nd = &mut hit[((c * 16 + ml.min(15)) * 4 + qx.min(3)) * 4 + lg(zm as u32).min(4) - 1];
                let p = (nd.p as u32).clamp(32, 65504);
                let yes = io.bit(u32::from(z == zm), p);
                let target = if yes == 1 { 65535 } else { 0 };
                nd.p = (nd.p as i32 + (((target - nd.p as i32) * RATE[nd.n as usize]) >> 16)) as u16;
                if (nd.n as usize) < LIMIT {
                    nd.n += 1;
                }
                if yes == 1 {
                    ml += 1;
                    zm
                } else {
                    ml = 0;
                    init_ctx(t, gen);
                    code_byte(io, &mut t[ctx..ctx + 256], z)
                }
            } else {
                init_ctx(t, gen);
                code_byte(io, &mut t[ctx..ctx + 256], z)
            };
            let v = (pred as u8).wrapping_add(unzig(z));
            buf[i] = v;
            res[i] = z;
            if c == 0 {
                e0 = v as i32 - pred;
            } else if c == 1 {
                e1 = v as i32 - pred + e0;
            }
            if mp != 0 && c + 1 == bpp {
                // next pixel: follow the match while it holds (a miss ends it at the next pixel's start)
                mp = if ml > 0 { mp + bpp } else { 0 };
            }
        }
        if sc.res.capacity() > (2 << 20) {
            sc.res = Vec::new();
        }
    });
}

#[inline(always)]
fn code_bit<I: Io>(io: &mut I, nd: &mut Node, bit: u32) -> u32 {
    let p = (nd.p as u32).clamp(32, 65504);
    let b = io.bit(bit, p);
    let target = if b == 1 { 65535 } else { 0 };
    nd.p = (nd.p as i32 + (((target - nd.p as i32) * RATE[nd.n as usize]) >> 16)) as u16;
    if (nd.n as usize) < LIMIT {
        nd.n += 1;
    }
    b
}

/// Code signed residual `r` (-128..=127) via magnitude class (unary 0..=8) + sign + mantissa.
#[inline(always)]
fn code_res_v2<I: Io>(io: &mut I, cls_nodes: &mut [Node], sign_node: &mut Node, mant_nodes: &mut [[Node; 3]; 8], r: i8) -> i8 {
    let mag = (r as i32).unsigned_abs();
    let cls = if mag == 0 { 0 } else { (32 - mag.leading_zeros()) as usize };
    let mut dcls = 0usize;
    while dcls < 8 {
        if code_bit(io, &mut cls_nodes[dcls], u32::from(cls > dcls)) == 0 {
            break;
        }
        dcls += 1;
    }
    if dcls == 0 {
        return 0;
    }
    if dcls == 8 {
        return -128;
    }
    let neg = code_bit(io, sign_node, u32::from(r < 0));
    let eb = dcls - 1;
    let mut dmag = 1u32 << eb;
    let orig_m = mag & ((1u32 << eb) - 1);
    for k in (0..eb).rev() {
        let b = (orig_m >> k) & 1;
        let idx = eb - 1 - k;
        let db = if idx < 3 { code_bit(io, &mut mant_nodes[dcls][idx], b) } else { io.bit(b, 32768) };
        dmag |= db << k;
    }
    if neg != 0 { -(dmag as i32) as i8 } else { dmag as i8 }
}

struct Scratch2 {
    cls_t: Vec<Node>,
    res: Vec<i8>,
    table: Vec<u32>,
    hit: Vec<Node>,
}

thread_local! {
    static PIX2_SCRATCH: std::cell::RefCell<Scratch2> = const {
        std::cell::RefCell::new(Scratch2 { cls_t: Vec::new(), res: Vec::new(), table: Vec::new(), hit: Vec::new() })
    };
}

/// Rev 2 image coder: compact L2-resident magnitude-class/sign/mantissa trees (50 KB vs 2 MB) + smooth adaptive
/// cross-channel weights (`w1`, `w20`, `w21`) + JPEG-LS bias cancellation + 3-pixel match model.
fn image_v2<I: Io>(io: &mut I, st: usize, bpp: usize, mode: u8, buf: &mut [u8]) {
    let wide = mode & 4 != 0;
    let matching = mode & 2 != 0;
    let cross = mode & 1 != 0 && bpp >= 3;
    // 4 channels x 12 error levels x 8 gradient levels x 4 e0 levels = 1536 contexts x 8 nodes = 48 KB
    let need_cls = bpp * 12 * 8 * 4 * 8;
    let need_table = if matching { 1 << MATCH_BITS } else { 0 };
    let need_hit = if matching { 4 * 16 * 16 } else { 0 };
    PIX2_SCRATCH.with(|cell| {
        let mut sc = cell.borrow_mut();
        sc.cls_t.resize(need_cls, NEW);
        sc.cls_t[..need_cls].fill(NEW);
        sc.res.resize(buf.len(), 0);
        if matching {
            sc.table.resize(need_table, 0);
            sc.table[..need_table].fill(0);
            sc.hit.resize(need_hit, NEW);
            sc.hit[..need_hit].fill(NEW);
        }
        let Scratch2 { cls_t, res, table, hit } = &mut *sc;
        let cls_t = &mut cls_t[..need_cls];
        let res = &mut res[..buf.len()];
        let table = &mut table[..need_table];
        let hit = &mut hit[..need_hit];
        let mut sign_t = [NEW; 4 * 9];
        let mut mant_t = [[[[NEW; 3]; 8]; 6]; 4];
        let mut e0 = 0i32;
        let mut e1 = 0i32;
        let mut w1 = 224i32; // smooth 8-bit adaptive cross-channel weight for channel 1 (0..=256)
        let mut w20 = 112i32; // smooth 8-bit adaptive cross-channel weights for channel 2 (0..=256)
        let mut w21 = 112i32;
        let mut mp = 0usize;
        let mut ml = 0usize;
        let span = MATCH_PIXELS * bpp;
        let (mut x, mut c) = (usize::MAX, 0usize);
        for i in 0..buf.len() {
            step(&mut x, &mut c, st, bpp);
            if matching && c == 0 && x + bpp <= st {
                match_probe(buf, i, span, table, &mut mp, ml);
            }
            let (w, n, nw, ne, rw_s, rn_s, rne_s) = if i >= st && x >= bpp && x + bpp < st {
                // SAFETY: i >= st, x >= bpp, x + bpp < st => i - bpp, i - st, i - st - bpp, i - st + bpp are all in 0..i
                unsafe {
                    (
                        *buf.get_unchecked(i - bpp) as i32,
                        *buf.get_unchecked(i - st) as i32,
                        *buf.get_unchecked(i - st - bpp) as i32,
                        *buf.get_unchecked(i - st + bpp) as i32,
                        *res.get_unchecked(i - bpp),
                        *res.get_unchecked(i - st),
                        if wide { *res.get_unchecked(i - st + bpp) } else { 0 },
                    )
                }
            } else {
                let (w, n, nw, ne) = neighbours(buf, i, x, st, bpp);
                let (has_w, has_n) = (x >= bpp, i >= st);
                (
                    w,
                    n,
                    nw,
                    ne,
                    if has_w { res[i - bpp] } else { 0 },
                    if has_n { res[i - st] } else { 0 },
                    if wide && has_n && x + bpp < st { res[i - st + bpp] } else { 0 },
                )
            };
            let med = median_edge(w, n, nw);
            let qg = lg(grad(w, n, nw, ne)).min(7);
            let qe = if c == 0 { 0 } else { lg(e0.unsigned_abs()).min(3) };
            let mut pred = med;
            if cross && c > 0 && c < 3 {
                let off = if c == 1 {
                    (w1 * e0 + 128) >> 8
                } else if wide {
                    (w20 * e0 + w21 * e1 + 128) >> 8
                } else {
                    (w1 * e0 + 128) >> 8
                };
                pred = (pred + off).clamp(0, 255);
            }
            let qx = lg(rw_s.unsigned_abs() as u32 + rn_s.unsigned_abs() as u32 + rne_s.unsigned_abs() as u32).min(11);
            let mq = (qx >> 1).min(5);
            let ctx = ((((c * 12 + qx) * 8 + qg) * 4 + qe) as usize) * 8;
            let sw = if rw_s > 0 { 1 } else if rw_s < 0 { 2 } else { 0 };
            let sn = if rn_s > 0 { 1 } else if rn_s < 0 { 2 } else { 0 };
            let sctx = c * 9 + sw * 3 + sn;
            let r_in = buf[i].wrapping_sub(pred as u8) as i8;
            let rm = if mp != 0 { buf[mp + c].wrapping_sub(pred as u8) as i8 } else { 0 };
            let r = if mp != 0 && rm == 0 {
                let r = code_res_v2(io, &mut cls_t[ctx..ctx + 8], &mut sign_t[sctx], &mut mant_t[c][mq], r_in);
                ml = if r == 0 { ml + 1 } else { 0 };
                r
            } else if mp != 0 {
                let zm_mag = (rm as i32).unsigned_abs();
                let hidx = ((c * 16 + ml.min(15)) * 4 + qx.min(3)) * 4 + lg(zm_mag).min(4) - 1;
                let yes = code_bit(io, &mut hit[hidx], u32::from(r_in == rm));
                if yes == 1 {
                    ml += 1;
                    rm
                } else {
                    ml = 0;
                    code_res_v2(io, &mut cls_t[ctx..ctx + 8], &mut sign_t[sctx], &mut mant_t[c][mq], r_in)
                }
            } else {
                code_res_v2(io, &mut cls_t[ctx..ctx + 8], &mut sign_t[sctx], &mut mant_t[c][mq], r_in)
            };
            let v = (pred as u8).wrapping_add(r as u8);
            buf[i] = v;
            res[i] = r;
            let err = v as i32 - pred;
            if c == 0 {
                e0 = v as i32 - med;
            } else if c == 1 {
                e1 = v as i32 - med;
                if cross && e0 != 0 && err != 0 {
                    w1 = (w1 + if (err > 0) == (e0 > 0) { 4 } else { -4 }).clamp(0, 256);
                }
            } else if c == 2 && cross && wide && err != 0 {
                if e0 != 0 {
                    w20 = (w20 + if (err > 0) == (e0 > 0) { 4 } else { -4 }).clamp(0, 256);
                }
                if e1 != 0 {
                    w21 = (w21 + if (err > 0) == (e1 > 0) { 4 } else { -4 }).clamp(0, 256);
                }
            }
            if mp != 0 && c + 1 == bpp {
                mp = if ml > 0 { mp + bpp } else { 0 };
            }
        }
        if sc.res.capacity() > (2 << 20) {
            sc.res = Vec::new();
        }
    });
}

/// Contexts of an audio residual byte (zigzag, most significant first): channel x byte position x the channel's
/// running magnitude (48 levels) x the bytes above (4 levels).
fn audio<I: Io>(io: &mut I, ch: usize, bps: usize, buf: &mut [u8]) {
    let mut t = vec![NEW; 4 * 4 * 48 * 4 * 256];
    let mut avg = [256u32; 16];
    let mut z = 0u32; // the current sample's bytes so far
    let (mut j, mut c) = (bps - 1, ch - 1);
    for i in 0..buf.len() {
        j += 1;
        if j == bps {
            j = 0;
            c += 1;
            if c == ch {
                c = 0;
            }
        }
        let a = avg[c];
        let l = lg(a);
        let k = if l < 2 { l } else { (l * 2 + ((a >> (l - 2)) & 1) as usize).min(47) };
        let hq = if j == 0 { 0 } else { (z as usize).min(3) };
        let ctx = (((c.min(3) * 4 + j) * 48 + k) * 4 + hq) * 256;
        let b = code_byte(io, &mut t[ctx..ctx + 256], buf[i]);
        buf[i] = b;
        z = if j == 0 { b as u32 } else { z << 8 | b as u32 };
        if j == bps - 1 {
            avg[c] = avg[c] - (avg[c] >> 4) + z.min(1 << 24);
            z = 0;
        }
    }
}

/// Code `data` (a typed stream; `params` from `params_for`).
pub fn compress(params: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let k = kind(params)?;
    let bs = band_size(k);
    let parts: Vec<&[u8]> = data.chunks(bs).collect();
    let pg = crate::progress::task(format!("samples {}", crate::progress::short(data.len() as u64)), data.len() as u64);
    let done = AtomicU64::new(0);
    let coded = crate::archive::par_map_work(parts.len(), crate::archive::light_jobs(), |i| {
        let mut buf = parts[i].to_vec();
        let mut e = Encoder::new();
        band(&mut e, k, &mut buf);
        pg.set(done.fetch_add(parts[i].len() as u64, Relaxed) + parts[i].len() as u64);
        e.finish()
    });
    let mut out = Vec::new();
    put_var(&mut out, bs as u64);
    put_var(&mut out, coded.len() as u64);
    for c in &coded {
        put_var(&mut out, c.len() as u64);
        out.extend_from_slice(c);
    }
    pg.out(data.len() as u64, out.len() as u64);
    Ok(out)
}

/// Inverse of `compress`; `len` is the stream's length as stored.
pub fn decompress(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let k = kind(params)?;
    let mut r = Rd::new(payload);
    let bs = r.var()? as usize;
    let n = r.var()? as usize;
    if bs != band_size(k) || n != len.div_ceil(bs) {
        return Err("sample coder: bands do not match the length".into());
    }
    // (each band takes at least a byte: a crafted length cannot reserve more than the stream holds)
    if n > r.rest() {
        return Err("truncated archive".into());
    }
    let mut bodies = Vec::with_capacity(n);
    for _ in 0..n {
        let l = r.var()? as usize;
        bodies.push(r.bytes(l)?);
    }
    if !r.done() {
        return Err("sample coder: bytes after the last band".into());
    }
    let pg = crate::progress::task(format!("samples {}", crate::progress::short(len as u64)), len as u64);
    let done = AtomicU64::new(0);
    let parts = crate::archive::par_map_work(n, crate::archive::light_jobs(), |i| {
        let mut buf = vec![0u8; bs.min(len - i * bs)];
        let mut d = Decoder::new(bodies[i]);
        band(&mut d, k, &mut buf);
        pg.set(done.fetch_add(buf.len() as u64, Relaxed) + buf.len() as u64);
        buf
    });
    Ok(parts.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(hint: (u32, u8), data: &[u8]) -> usize {
        let p = params_for(Some(hint), data.len()).unwrap();
        let c = compress(&p, data).unwrap();
        assert_eq!(decompress(&p, &c, data.len()).unwrap(), data);
        c.len()
    }

    /// A crafted length (2^52 bytes, 2^32 bands) in a 10-byte stream fails cleanly instead of reserving 64 GB.
    #[test]
    fn crafted_lengths_are_refused() {
        let p = params_for(Some((300, 3)), 900).unwrap();
        let bs = band_size(kind(&p).unwrap());
        let len = 1usize << 52;
        let mut c = Vec::new();
        crate::container::put_var(&mut c, bs as u64);
        crate::container::put_var(&mut c, len.div_ceil(bs) as u64);
        assert!(decompress(&p, &c, len).is_err());
    }

    #[test]
    fn images_and_audio_round_trip() {
        // a smooth RGB gradient with noise, an odd stride and a partial last row
        let (w, h) = (301usize, 97usize);
        let mut img = Vec::new();
        let mut s = 1u32;
        for y in 0..h {
            for x in 0..w {
                for c in 0..3 {
                    s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                    img.push(((x + y * 2 + c * 40) as u32 + (s >> 29)) as u8);
                }
            }
        }
        img.truncate(img.len() - 17);
        let n = round((w as u32 * 3, 3), &img);
        assert!(n < img.len() * 3 / 5, "{n}"); // 3 bits of noise a byte
        // verify legacy PIX_REV = 1 still decodes
        let mut p1 = params_for(Some((w as u32 * 3, 3)), img.len()).unwrap();
        p1[0] = 1;
        let c1 = compress(&p1, &img).unwrap();
        assert_eq!(decompress(&p1, &c1, img.len()).unwrap(), img);
        // verify PIX_REV = 2 round-trips extreme residuals (-128..=127)
        let ext: Vec<u8> = (0..1024usize).map(|i| ((i * 131) ^ (i >> 2)) as u8).collect();
        round((32, 1), &ext);
        round((w as u32 * 4, 4), &img[..w * 4 * 50]);
        round((w as u32, 1), &img);
        // every image mode (archives made before mode bit 2 still decode): each round trips
        for m in 0..8u8 {
            let mut p = params_for(Some((w as u32 * 3, 3)), img.len()).unwrap();
            p[7] = m;
            let c = compress(&p, &img).unwrap();
            assert_eq!(decompress(&p, &c, img.len()).unwrap(), img, "mode {m}");
        }
        // larger than a band
        let big: Vec<u8> = (0..3_000_000u32).map(|i| ((i % 1000) / 7 + (i / 1000) % 3) as u8).collect();
        round((1000, 1), &big);
        // audio: 2 channels, 2 bytes per sample, small residuals; and every byte width
        let mut au = Vec::new();
        for i in 0..200_000u32 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let z = (s >> 24) % (1 + i % 700);
            au.extend_from_slice(&(z as u16).to_be_bytes());
        }
        let n = round((2 << 8 | 2, 0xA0), &au);
        assert!(n < au.len() * 3 / 4, "{n}");
        for bps in 1..=4u32 {
            round((3 << 8 | bps, 0xA0), &au[..au.len() - 5]);
        }
        round((1 << 8 | 2, 0xA0), &[]);
    }

    #[test]
    fn repeats_are_found() {
        // a screenshot's text: noise that repeats every 37 pixels and 11 rows; rows padded by 2 bytes
        let (w, h, bpp) = (200usize, 120usize, 3usize);
        let st = w * bpp + 2;
        let mut s = 7u32;
        let cell: Vec<u8> = (0..37 * 11 * bpp)
            .map(|_| {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                (s >> 24) as u8
            })
            .collect();
        let mut img = vec![0u8; st * h];
        for y in 0..h {
            for x in 0..w * bpp {
                img[y * st + x] = cell[(y % 11) * 37 * bpp + (x / bpp % 37) * bpp + x % bpp];
            }
        }
        let p = params_for(Some((st as u32, bpp as u8)), img.len()).unwrap();
        let with = compress(&p, &img).unwrap();
        assert_eq!(decompress(&p, &with, img.len()).unwrap(), img);
        let q = for_estimate(p.clone());
        let without = compress(&q, &img).unwrap();
        assert_eq!(decompress(&q, &without, img.len()).unwrap(), img);
        assert!(with.len() * 3 < without.len(), "{} vs {}", with.len(), without.len());
        // every byte width, and a stride that is no multiple of the pixel
        for b in 1..=4u32 {
            round((st as u32 - 1, b as u8), &img);
        }
    }

    #[test]
    fn bad_input_is_an_error_not_a_crash() {
        let p = params_for(Some((300, 3)), 1000).unwrap();
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let c = compress(&p, &data).unwrap();
        // wrong length, truncated payload, flipped bytes: errors or other bytes, never a panic
        assert!(decompress(&p, &c, 5_000_000).is_err());
        let _ = decompress(&p, &c[..c.len() / 2], 1000);
        for i in 0..c.len() {
            let mut d = c.clone();
            d[i] ^= 0x55;
            let _ = decompress(&p, &d, 1000);
        }
        let mut q = p.clone();
        q[6] = 9;
        assert!(decompress(&q, &c, 1000).is_err());
        assert!(params_for(Some((2, 3)), 1000).is_none());
        assert!(params_for(Some((0, 0x43)), 1000).is_none());
    }
}
