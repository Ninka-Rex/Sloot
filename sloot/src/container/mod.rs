//! .sloot container, format version 1.
//!
//! ```text
//! "SLT" ver:u8                                   magic + format version
//! nfiles  { name  size  mtime_ms  attrs  stream }  per file (data = next `size` bytes of its stream)
//! nstreams { method  params  raw_len  comp_len  crc32(raw):u32le }
//! stream payloads, in order
//! crc32(everything above):u32le
//! ```
//! Integers are LEB128 varints; strings are varint length + UTF-8. Methods are identified by id + a params blob,
//! so new methods can be added without touching old ones. A CM method's params start with the model revision;
//! a decoder refuses revisions it does not implement instead of producing garbage.

use crate::archive::part;
use crate::cm;
use crate::model::{Params, MODEL_REV};

pub const MAGIC: &[u8; 3] = b"SLT";
pub const FORMAT_VERSION: u8 = 1;

pub const M_STORED: u64 = 0;
pub const M_CM: u64 = 1;
pub const M_DEFL: u64 = 2;
pub const M_FAST: u64 = 3; // fast engine (fast.rs), speed profiles // deflate streams replaced by inflated data + reconstruction info (precomp/)
/// A long stream cut into pieces that are coded independently, on all cores (speed profiles). The fast engine's
/// tables are sized for a few MB: one 500 MB stream overflowed them (50% where pieces reach 17%) on one core.
pub const M_SPLIT: u64 = 4;
pub const M_LZ: u64 = 5; // LZ engine (lz.rs): the fastest profiles
/// LZ pieces coded in parallel against one long-range index over the whole stream (`lz::Far`): each piece may copy
/// from anything before it, so they decode one after the other. Payload: count, then per piece length, params, payload.
pub const M_LZFAR: u64 = 6;
/// PPMd (ppm.rs): text-like streams of the LZ profiles. Long streams are `M_SPLIT` pieces of it.
pub const M_PPM: u64 = 7;
/// Derived fields blanked (derive/): payload = recon_len:var recon stream(the blanked data).
pub const M_DERIVE: u64 = 8;
/// Image rows equal to the row above left out (exp 050): payload = stride, row count, run lengths, inner stream.
pub const M_ROWS: u64 = 9;
/// BWT engine (bwt.rs, exp 051): big text of the speed profiles, blocks sorted side by side, coded in segments.
pub const M_BWT: u64 = 10;
/// Main model, pieces coded in lock step on one shared slot table (`cm::compress_gang`, exp 052). Params as `M_CM`.
pub const M_GANG: u64 = 11;
/// Brotli (exp 105): the fastest profile's engine. Params: [quality]; payload: one brotli
/// stream. Long streams are `M_SPLIT` pieces of it, coded on every core.
pub const M_BROT: u64 = 12;
/// LZMA2 (exp 105): binary / machine-code streams of the fastest profile.
/// Params: [preset, log2 dictionary]; payload: raw LZMA2 (lzma-rust2, pure Rust). Long streams are `M_SPLIT` pieces.
pub const M_LZMA: u64 = 13;
/// Fast-engine staggered fork (exp 182, `fast::stag_compress`): a big text stream coded by members that start from
/// copies of one model taken as it codes the first piece. Params / payload: see `fast::stag_compress`.
pub const M_FSTAG: u64 = 16;
/// Quick sample coder (exp 224, `pix.rs`): image pixels and audio residuals of the fastest profile.
/// Params / payload: see `pix.rs`.
pub const M_PIX: u64 = 17;
/// Bilevel image coder (exp 316, `bilevel.rs`): JBIG2 generic regions of scanned PDFs (`precomp::jbig2`) as their
/// one-bit pages. Params / payload: see `bilevel.rs`.
pub const M_BILEVEL: u64 = 18;
mod decode;
pub use decode::{current_name, decode_retry, decode_stream, leaves};

/// Flag in a depth argument: the data went through the derivers already (the archive does that per file).
pub(crate) const DERIVED: u32 = 0x100;
const DEFL_REV: u8 = 3; // 3: the segment table is itself a coded stream
pub(crate) const MAX_DEPTH: u32 = 3;
/// Piece of a long stream: fast engine and LZ (at most), PPMd.
const FAST_PIECE: usize = 16 << 20;
const PPM_PIECE: usize = 16 << 20;
/// Text for PPMd: from `BWT_MIN` bytes the BWT engine is tried too, above `BWT_ALONE` it is used without a trial.
const BWT_MIN: usize = 1 << 20;
const BWT_ALONE: usize = 16 << 20;

/// A capacity hint from a size read from an archive, capped at 1 GB: the vector still grows to the real size, but a
/// crafted size can no longer ask for terabytes up front (external review, exp 180).
pub(crate) fn cap(n: u64) -> usize {
    n.min(1 << 30) as usize
}

pub struct FileEntry {
    pub name: String,
    pub size: u64,
    pub mtime_ms: u64,
    pub attrs: u64,
    pub stream: u64,
}

pub struct Stream {
    pub method: u64,
    pub params: Vec<u8>,
    pub raw_len: u64,
    pub crc: u32,
    pub payload: Vec<u8>,
}

pub(crate) fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

pub struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0 }
    }
    pub(crate) fn done(&self) -> bool {
        self.p == self.b.len()
    }
    pub(crate) fn rest(&self) -> usize {
        self.b.len() - self.p
    }
    pub(crate) fn var(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        for sh in (0..64).step_by(7) {
            let c = *self.b.get(self.p).ok_or("truncated archive")?;
            self.p += 1;
            v |= ((c & 0x7f) as u64) << sh;
            if c < 0x80 {
                return Ok(v);
            }
        }
        Err("bad varint".into())
    }
    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.b.len() - self.p {
            return Err("truncated archive".into());
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    pub(crate) fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
}

#[cfg(test)]
const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
#[cfg(test)]
static CRC: [u32; 256] = crc_table();

/// CRC-32 (IEEE). crc32fast (SIMD) since exp 051: the byte-at-a-time loop ran at ~0.5 GB/s and every stream, plain
/// and piece is checked both ways (enwik9: seconds per pass). Same values.
pub fn crc32(d: &[u8]) -> u32 {
    crc32fast::hash(d)
}

#[cfg(test)]
pub fn crc32_slow(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in d {
        c = CRC[((c ^ b as u32) & 255) as usize] ^ (c >> 8);
    }
    !c
}

/// Compress one stream with the best method (deflate expansion, CM, or stored).
pub fn encode_stream(data: &[u8]) -> Stream {
    encode_stream_d(data, 0)
}

fn encode_stream_d(data: &[u8], depth: u32) -> Stream {
    encode_stream_h(data, depth, None)
}

/// Compressed fractions of four 32 KB samples (at 1/8, 3/8, 5/8, 7/8) under the LZ engine, lowest first: near 1 =
/// already compressed. (Not the start: a header often compresses where the body does not.)
pub(crate) fn lz_probe(data: &[u8]) -> [f64; 4] {
    let mut r = [1, 3, 5, 7].map(|k| {
        let at = data.len() / 8 * k;
        let d = &data[at..(at + (32 << 10)).min(data.len())];
        crate::progress::quiet(|| crate::lz::compress(d, 0)).1.len() as f64 / d.len().max(1) as f64
    });
    r.sort_by(|a, b| a.total_cmp(b));
    r
}

/// Order-0 entropy of `w` in bits a byte (8: every byte value as likely).
fn bits_per_byte(w: &[u8]) -> f64 {
    let mut c = [0u32; 256];
    for &b in w {
        c[b as usize] += 1;
    }
    let n = w.len().max(1) as f64;
    c.iter().filter(|&&k| k > 0).map(|&k| { let p = k as f64 / n; -p * p.log2() }).sum()
}

/// True if an order-0 coder would save at least `limit` bytes on the clearly compressible 64 KB windows of `data`
/// (under 7.9 bits a byte; packed data, JPEG and video stay above). Stops on the first window that crosses `limit`
/// so compressible files do not scan the whole stream.
fn order0_saves_at_least(data: &[u8], limit: usize) -> bool {
    let mut sum = 0usize;
    for w in data.chunks(64 << 10) {
        let h = bits_per_byte(w);
        if h < 7.9 {
            sum += ((8.0 - h) / 8.0 * w.len() as f64) as usize;
            if sum >= limit {
                return true;
            }
        }
    }
    sum >= limit
}

/// Smallest piece of a stream cut for the main model's threads.
pub(crate) const MP_MIN: usize = 8192 << 10;

/// Main model, `split`: a long stream is cut into one piece per allowed thread (not below `MP_MIN`), each
/// with its own model, as many at once as fit in memory. The model is serial by nature (every bit's prediction
/// needs the bit before), so this is the only way a single big file fills the machine; it costs ratio (each piece
/// learns from nothing), which is why one thread (`threads=1`) keeps the stream whole. Text is cut before the
/// format scan, at line ends, so every piece gets the text transforms; other data after it. Images stay whole: bands
/// lose the long-range repeats (15 MB screenshot: 8 MB bands +1.8%, 2 MB +8.2%).
/// Whether `split` cuts a stream of `len` bytes (untyped / text) into independent pieces.
fn mpar_cuts(len: usize) -> bool {
    let s = crate::knobs::cfg();
    let threads = crate::knobs::threads();
    if !s.split || threads < 2 || s.light_coders() {
        return false;
    }
    let piece = (len / threads).max(MP_MIN);
    len > piece + piece / 2
}

/// Gang coding for a stream of `len` bytes: text where `split` would cut the stream into independent pieces (or a
/// widened group), and large generic streams (`mpar_cuts`). The gang codes the pieces on one shared table + shared
/// match model, smaller AND using far less memory than independent `M_SPLIT` pieces (enwik8 under ultra: 17,604,833 B
/// / 730 s -> 16,761,433 B / 504 s; 24 MiB non-text git pack slice with chunk=1024: 4,604,860 B -> 4,390,086 B,
/// -4.66 %). `threads=1` keeps every stream whole.
pub(crate) fn gang_wanted(len: usize, text: bool) -> bool {
    if text {
        mpar_cuts(len) || gang_alone(len)
    } else {
        mpar_cuts(len)
    }
}

/// Text >= 4 MB is ganged when it runs alone (`share == 0`), when a widened group (exp 330) exceeds twice a core's
/// share, or when a standalone >= 6 MB block (e.g. a 12-22 MB file shrunk below `mpar_cuts`'s 12 MB by `wdict`)
/// exceeds twice a core's share. An 8.3 MB .NFO block ran 90 s on one core, 31 s ganged; a 15 MB text file
/// (9.1 MB post-`wdict`) ran 150.5 s on one core, 47.6 s ganged. Not non-text: a 6 MB code block grew 2.7%.
fn gang_alone(len: usize) -> bool {
    let s = crate::knobs::cfg();
    if !s.split || crate::knobs::threads() < 2 || s.light_coders() || len < 4 << 20 {
        return false;
    }
    let share = crate::archive::batch_share() as usize;
    share == 0 || (len > 2 * share && (crate::archive::wide_block() || len >= 6 << 20))
}

/// Text for the gang's purposes: a word-dictionary stream (its codes and case flags are not "printable") or texty.
fn text_stream(d: &[u8]) -> bool {
    d.starts_with(crate::precomp::wdict::MAGIC) || texty(d)
}

fn main_pieces(data: &[u8], depth: u32, text: bool, hint: Option<(u32, u8)>) -> Option<Stream> {
    let threads = crate::knobs::threads();
    if !crate::knobs::cfg().split || threads < 2 || crate::knobs::cfg().light_coders() {
        return None;
    }
    // gang: the stream stays whole, its pieces share one table (cm::compress_gang).
    // (skip for typed hints, and for pyc/.NET/sfnt streams which do not use the gang below)
    if (text || (hint.is_none() && !crate::model::ttf::is_sfnt(data) && !crate::precomp::pym::is_skeleton(data) && !crate::precomp::net::is_net(data)))
        && gang_wanted(data.len(), text || (hint.is_none() && text_stream(data)))
    {
        return None;
    }
    // x86 / x64 code (exp 050): cut like untyped data, every piece keeps the code model (its instruction tracker
    // resyncs within a few bytes); a 200 MB program used to run on one core. Other typed streams stay whole.
    let code = matches!(hint, Some((_, 0xE0..=0xE2)));
    if hint.is_some() && !code {
        return None;
    }
    // (no shorter than a core's share of the blocks coded beside it either, `archive::batch_share`: several big
    // files keep the cores busy with fewer, longer pieces; capped so a huge slow block is never stranded on 1 core
    // when compressed with few threads or inside a large batch, exp 336)
    const MAIN_SHARE_CAP: usize = 16 << 20;
    const MAIN_MAX_PIECE: usize = 32 << 20;
    let piece = (data.len() / threads).max(MP_MIN).max((crate::archive::batch_share() as usize).min(MAIN_SHARE_CAP)).min(MAIN_MAX_PIECE);
    if data.len() <= piece + piece / 2 {
        return None;
    }
    let mut cuts = vec![0usize];
    while data.len() - cuts[cuts.len() - 1] > piece + piece / 2 {
        let mut at = cuts[cuts.len() - 1] + piece;
        if text {
            // the next line end within 64 KB, if there is one
            if let Some(k) = data[at..(at + (64 << 10)).min(data.len())].iter().position(|&b| b == b'\n') {
                at += k + 1;
            }
        }
        cuts.push(at.min(data.len()));
    }
    cuts.push(data.len());
    let parts: Vec<&[u8]> = cuts.windows(2).map(|w| &data[w[0]..w[1]]).filter(|p| !p.is_empty()).collect();
    let weights: Vec<u64> = parts.iter().map(|p| crate::archive::block_mem(p.len() as u64)).collect();
    let coded = crate::archive::par_map_mem(&weights, |k| encode_stream_h(parts[k], if text { depth } else { MAX_DEPTH }, hint));
    let mut payload = Vec::new();
    put_var(&mut payload, coded.len() as u64);
    for s in &coded {
        ser_stream(&mut payload, s);
    }
    Some(Stream { method: M_SPLIT, params: vec![], raw_len: data.len() as u64, crc: crc32(data), payload })
}

/// Image rows that repeat the row above (used when 5 % of the rows repeat). Screenshots repeat 30-65% of their rows (flat backgrounds), photos ~0%. The CM models code such a
/// row at near-zero cost but at full time per bit; here it is left out and only the run lengths are stored. The
/// rows that stay keep exact 2D contexts: the row above a kept row is always the previous kept row, because every
/// dropped row equals the one before it. LZ profiles too since exp 142: their matches were
/// cheap already, -0.26 % on tiny images + documents under Normal, a little faster.
fn rows_dedup(data: &[u8], depth: u32, hint: Option<(u32, u8)>, crc: u32) -> Option<Stream> {
    let st = img_stride(hint);
    if st == 0 || data.len() < 64 << 10 || data.len() / st < 4 {
        return None;
    }
    let rows = data.len() / st;
    let row = |i: usize| &data[i * st..(i + 1) * st];
    let dup: Vec<bool> = (0..rows).map(|i| i > 0 && row(i) == row(i - 1)).collect();
    let nd = dup.iter().filter(|&&d| d).count();
    if nd == 0 || nd * 20 < rows {
        return None;
    }
    // runs alternate kept / repeated, starting with kept (row 0 is always kept)
    let mut runs = Vec::new();
    let mut i = 0;
    while i < rows {
        let d = dup[i];
        let j = (i..rows).find(|&k| dup[k] != d).unwrap_or(rows);
        runs.push((j - i) as u64);
        i = j;
    }
    let mut kept = Vec::with_capacity(data.len() - nd * st);
    for (i, &d) in dup.iter().enumerate() {
        if !d {
            kept.extend_from_slice(row(i));
        }
    }
    kept.extend_from_slice(&data[rows * st..]);
    crate::progress::credit((nd * st) as u64);
    let inner = encode_stream_h(&kept, depth, hint);
    let mut payload = Vec::new();
    put_var(&mut payload, st as u64);
    put_var(&mut payload, rows as u64);
    put_var(&mut payload, runs.len() as u64);
    for r in &runs {
        put_var(&mut payload, *r);
    }
    ser_stream(&mut payload, &inner);
    Some(Stream { method: M_ROWS, params: vec![], raw_len: data.len() as u64, crc, payload })
}

fn rows_rebuild(s: &Stream) -> Result<Vec<u8>, String> {
    let mut r = Rd::new(&s.payload);
    let st = r.var()? as usize;
    let rows = r.var()? as usize;
    let nr = r.var()? as usize;
    if st == 0 || rows.checked_mul(st).is_none_or(|n| n > s.raw_len as usize) || nr > rows {
        return Err("bad row layout".into());
    }
    let runs = (0..nr).map(|_| r.var().map(|v| v as usize)).collect::<Result<Vec<_>, _>>()?;
    let inner = de_stream(&mut r)?;
    // the repeated rows are copied, not decoded (the encoder credits them the same way)
    crate::progress::credit(s.raw_len.saturating_sub(inner.raw_len));
    let kept = decode_stream(&inner)?;
    let mut out = Vec::with_capacity(cap(s.raw_len));
    let mut k = 0;
    for (n, &len) in runs.iter().enumerate() {
        if n % 2 == 0 {
            let b = len.checked_mul(st).filter(|&b| k + b <= kept.len()).ok_or("rows: kept rows short")?;
            out.extend_from_slice(&kept[k..k + b]);
            k += b;
        } else {
            if out.len() < st {
                return Err("rows: repeat before the first row".into());
            }
            // (no more rows than the layout has, before they are copied: a damaged count must not fill the memory)
            if len.checked_mul(st).and_then(|b| b.checked_add(out.len())).is_none_or(|e| e > rows * st) {
                return Err("rows: more rows than the layout has".into());
            }
            let start = out.len() - st;
            for _ in 0..len {
                out.extend_from_within(start..start + st);
            }
        }
    }
    if out.len() != rows * st {
        return Err("rows: run lengths do not add up".into());
    }
    out.extend_from_slice(&kept[k..]);
    Ok(out)
}

/// Nearly incompressible stretches inside a leaf stream (exp 180): the video of an MP4 after its header, a packed
/// archive inside a database, noise after a table. 64 KB windows whose order-0 entropy is at least 7.95 bits per
/// byte, in runs of 1 MB or more, are coded by the fast engine's level 1 (generic) - or stored when a 256 KB sample
/// from the run's middle saves under 0.5 % - and the parts around them as usual. Before, such a stream was modelled
/// whole by the stream's own engine when either probe sample (start / middle) compressed: a 6.3 MB MP4 took 18 s
/// per thread at high (text kind, level 2) for 6,182,112 bytes; level 1 takes 6.7 s for 6,186,430, stored would be
/// 6,291,456; ultra took ~80 s. The result is an ordinary `M_SPLIT`.
fn split_holes(data: &[u8], crc: u32, hint: Option<(u32, u8)>) -> Option<Stream> {
    const W: usize = 64 << 10;
    const RUN: usize = 16;
    if data.len() < 2 * RUN * W {
        return None;
    }
    let hot: Vec<bool> = data
        .chunks(W)
        .map(|w| {
            if w.len() < W {
                return false;
            }
            bits_per_byte(w) >= 7.95
        })
        .collect();
    // runs of hot windows (window index ranges), confirmed by a sample from the middle of each
    let mut runs = Vec::new();
    let mut i = 0;
    while i < hot.len() {
        if !hot[i] {
            i += 1;
            continue;
        }
        let j = (i..hot.len()).find(|&k| !hot[k]).unwrap_or(hot.len());
        if j - i >= RUN {
            let mid = (i + j) / 2 * W;
            let d = &data[mid - 2 * W..mid + 2 * W];
            let r = crate::progress::quiet(|| crate::fast::compress(d, 1, None)).1.len() as f64 / d.len() as f64;
            runs.push((i * W, (j * W).min(data.len()), r > 0.995));
        }
        i = j;
    }
    if runs.is_empty() {
        return None;
    }
    let mut segs = Vec::new(); // (start, end, 0 as usual / 1 level 1 / 2 stored)
    let mut at = 0;
    for &(a, b, flat) in &runs {
        if a > at {
            segs.push((at, a, 0));
        }
        segs.push((a, b, if flat { 2 } else { 1 }));
        at = b;
    }
    if at < data.len() {
        segs.push((at, data.len(), 0));
    }
    let one = |k: usize| -> Stream {
        let (a, b, how) = segs[k];
        let d = &data[a..b];
        if how == 1 {
            let (params, payload) = crate::fast::compress(d, 1, None);
            if payload.len() < d.len() {
                return Stream { method: M_FAST, params, raw_len: d.len() as u64, crc: crc32(d), payload };
            }
        }
        if how >= 1 {
            crate::progress::credit(d.len() as u64);
            return Stream { method: M_STORED, params: vec![], raw_len: d.len() as u64, crc: crc32(d), payload: d.to_vec() };
        }
        encode_stream_h(d, MAX_DEPTH, hint)
    };
    let coded = if crate::knobs::cfg().light_coders() {
        // the fast engine counts its models' memory itself (`fast::coder_slot`)
        crate::archive::par_map_work(segs.len(), segs.len().min(crate::archive::light_jobs()), one)
    } else {
        // the main model's segments need its memory each, as unpacking reserves it (`decode_stream`, M_SPLIT): all at
        // once, on one thread each, an SQLite database full of compressed blobs ran 11 models under one block's
        // reservation (Ultra, `memory=8000`: 20 GB held, 7.8 GB reserved). The other segments go to the fast engine.
        let weights: Vec<u64> = segs.iter().map(|&(a, b, how)| if how == 0 { crate::archive::block_mem((b - a) as u64) } else { 0 }).collect();
        crate::archive::par_map_mem(&weights, one)
    };
    let mut payload = Vec::new();
    put_var(&mut payload, coded.len() as u64);
    for s in &coded {
        ser_stream(&mut payload, s);
    }
    Some(Stream { method: M_SPLIT, params: vec![], raw_len: data.len() as u64, crc, payload })
}

/// Main model: an untyped stream whose two samples both stay above 98.5 % of their size under the fast engine at level 1
/// (already-compressed data: FLAC, 7z) is not worth the main model's time.
/// It goes to the fast engine at level 2 instead (pieces of 16 MB on every core), or is stored. 1 MB FLAC under
/// ultra: 26 s -> 3 s each way and 166 B smaller; on the tiny tier only that FLAC and one 7z cross the line (the
/// next stream samples at 0.28).
fn main_packed(data: &[u8], crc: u32) -> Option<Stream> {
    if crate::knobs::cfg().light_coders() {
        return None;
    }
    // two 256 KB samples at 1/4 and 3/4 (not the start: headers compress where the body does not)
    let n = data.len();
    let probe = |q: usize| {
        let at = (n / 4 * q).min(n - (256 << 10));
        let d = &data[at..at + (256 << 10)];
        crate::progress::quiet(|| crate::fast::compress(d, 1, None)).1.len() as f64 / d.len() as f64
    };
    // compressible stretches between the samples (`order0_saves_at_least`): checked first so compressible streams skip
    // both 256 KB fast-engine probes (FLAC and 7z find nothing there and keep the shortcut)
    if order0_saves_at_least(data, n / 100) {
        return None;
    }
    let lim = 0.985;
    // the second sample only when the first one looks packed
    let p1 = probe(1);
    let p3 = if p1 > lim { probe(3) } else { 0.0 };
    if p1 <= lim || p3 <= lim {
        return None;
    }
    let piece = 16usize << 20;
    let parts: Vec<&[u8]> = data.chunks(piece).collect();
    let coded = crate::archive::par_map_work(parts.len(), crate::archive::light_jobs(), |i| {
        let (params, payload) = crate::fast::compress(parts[i], 2, None);
        if payload.len() < parts[i].len() {
            Stream { method: M_FAST, params, raw_len: parts[i].len() as u64, crc: crc32(parts[i]), payload }
        } else {
            Stream { method: M_STORED, params: vec![], raw_len: parts[i].len() as u64, crc: crc32(parts[i]), payload: parts[i].to_vec() }
        }
    });
    if coded.len() == 1 {
        let mut s = coded.into_iter().next().unwrap();
        s.crc = crc;
        return Some(s);
    }
    let mut payload = Vec::new();
    put_var(&mut payload, coded.len() as u64);
    for s in &coded {
        ser_stream(&mut payload, s);
    }
    if payload.len() < n {
        return Some(Stream { method: M_SPLIT, params: vec![], raw_len: n as u64, crc, payload });
    }
    Some(Stream { method: M_STORED, params: vec![], raw_len: n as u64, crc, payload: data.to_vec() })
}

/// Row stride of an 8-bit raster hint (1-4 channels), else 0.
fn img_stride(hint: Option<(u32, u8)>) -> usize {
    match hint {
        Some((st, ch)) if (1..=4).contains(&ch) && st > 0 => st as usize,
        _ => 0,
    }
}

pub(crate) fn encode_stream_h(data: &[u8], depth: u32, hint: Option<(u32, u8)>) -> Stream {
    let s = encode_stream_any(data, depth, hint);
    // Every coder below keeps its result only if the payload is smaller than the data, but its parameters are written
    // too: a 144-byte file took 156 bytes with the fast engine where storing it took 154. The whole stream as written
    // is weighed here, for every coder and every nested part.
    if s.method != M_STORED && written_len(&s) >= written_len_stored(data.len()) {
        return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc: s.crc, payload: data.to_vec() };
    }
    s
}

/// Bytes `ser_stream` writes for `s`.
fn written_len(s: &Stream) -> usize {
    var_len(s.method) + var_len(s.params.len() as u64) + s.params.len() + var_len(s.raw_len) + 4 + var_len(s.payload.len() as u64) + s.payload.len()
}

/// Bytes `ser_stream` writes for `len` bytes stored.
fn written_len_stored(len: usize) -> usize {
    var_len(M_STORED) + var_len(0) + var_len(len as u64) + 4 + var_len(len as u64) + len
}

/// Bytes of `put_var(v)`: seven bits a byte.
fn var_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

fn encode_stream_any(data: &[u8], depth: u32, hint: Option<(u32, u8)>) -> Stream {
    let derived = depth & DERIVED != 0;
    let depth = depth & !DERIVED;
    // derivable fields (checksums, offset tables, ...) are blanked first; everything below sees the blanked copy
    if !derived && hint.is_none() && depth < MAX_DEPTH {
        let dv = crate::derive::analyse(data);
        if let Some((plain, recon)) = dv {
            crate::progress::resized(data.len() as u64, plain.len() as u64);
            let inner = encode_stream_h(&plain, depth | DERIVED, None);
            let mut payload = Vec::new();
            put_var(&mut payload, recon.len() as u64);
            payload.extend_from_slice(&recon);
            ser_stream(&mut payload, &inner);
            return Stream { method: M_DERIVE, params: vec![], raw_len: data.len() as u64, crc: crc32(data), payload };
        }
    }
    let crc = crc32(data);
    if let Some(s) = rows_dedup(data, depth, hint, crc) {
        return s;
    }
    // text is cut before the scan, except where the scan applies a whole-file transform (MediaWiki dump, tar): a
    // piece has no `<mediawiki` / tar header, so cutting first lost the transform (exp 051: enwik9 under ultra came
    // out larger than under high); the transformed plain is cut one level down
    let whole_first = data.starts_with(b"<mediawiki")
        || data.starts_with(b"<page>\n")
        || (data.len() >= 2048 && crate::precomp::tar::valid(&data[..512]));
    if hint.is_none() && depth < MAX_DEPTH && !whole_first && crate::knobs::cfg().split && data.len() > 1 << 20 && plain_text(data) {
        if let Some(s) = main_pieces(data, depth, true, None) {
            return s;
        }
    }
    // (knob `unpack` off: the folder archive left the files packed, and so does this second look at its streams)
    if depth < MAX_DEPTH && data.len() >= 64 && crate::knobs::cfg().unpack {
        if depth == 0 {
            crate::progress::phase_stream("scanning formats");
        }
        let (mut segs, mut precoded) = if crate::knobs::cfg().light_coders() && data.len() >= 16 << 20 {
            crate::precomp::find_streaming(data)
        } else {
            (crate::precomp::find(data), std::collections::HashMap::new())
        };
        if depth == 0 {
            crate::progress::phase_stream(&format!("{} embedded streams", segs.len()));
        }
        if !segs.is_empty() {
            let main_cap = data.len().saturating_sub(segs.iter().map(|s| s.clen).sum::<usize>());
            let n_plains = segs.iter().filter(|s| s.hint.is_none()).count();
            let plains_cap: usize = if n_plains > 1 { segs.iter().filter(|s| s.hint.is_none()).map(|s| s.plain.len()).sum() } else { 0 };
            let recons_cap: usize = segs.iter().map(|s| s.recon.len()).sum();
            let (mut main, mut plains, mut recons, mut hdr) = (Vec::with_capacity(main_cap), Vec::with_capacity(plains_cap), Vec::with_capacity(recons_cap), Vec::new());
            put_var(&mut hdr, segs.len() as u64);
            let mut last = 0;
            // each segment's plain is moved (an image) or freed once copied (the rest): they stayed beside the streams
            // made of them, twice the unwrapped data while it was coded (exp 350: a 1.2 GB Substance project's 16 GB)
            enum ImgWork {
                Raw(Vec<u8>, (u32, u8)),
                Done(Stream),
            }
            let mut imgs: Vec<ImgWork> = Vec::new();
            for s in segs.iter_mut() {
                main.extend_from_slice(&data[last..s.pos]);
                put_var(&mut hdr, (s.pos - last) as u64);
                let pre = precoded.remove(&s.pos);
                let plen = pre.as_ref().map_or(s.plain.len(), |c| c.raw_len as usize);
                put_var(&mut hdr, plen as u64);
                put_var(&mut hdr, s.recon.len() as u64);
                match s.hint {
                    Some((stride, ch)) => {
                        hdr.push(1);
                        hdr.push(ch);
                        put_var(&mut hdr, stride as u64);
                        imgs.push(match pre {
                            Some(c) => ImgWork::Done(c),
                            None => ImgWork::Raw(std::mem::take(&mut s.plain), (stride, ch)),
                        });
                    }
                    None => {
                        hdr.push(0);
                        if n_plains == 1 {
                            plains = std::mem::take(&mut s.plain);
                        } else {
                            plains.extend_from_slice(&s.plain);
                            s.plain = Vec::new();
                        }
                    }
                }
                recons.extend_from_slice(&s.recon);
                last = s.pos + s.clen;
            }
            main.extend_from_slice(&data[last..]);
            drop(segs);
            drop(precoded);
            // the coders now see these streams instead of `data` (pre-coded images already reported their resized bytes)
            let raw_img_bytes: usize = imgs.iter().map(|i| match i { ImgWork::Raw(d, _) => d.len(), ImgWork::Done(_) => 0 }).sum();
            let unwrapped = (main.len() + plains.len() + recons.len() + raw_img_bytes) as u64;
            crate::progress::resized(data.len() as u64, unwrapped);
            // the largest part keeps its share of the block's memory reservation: the small ones would start first and
            // take part of it (exp 269). Parts: 0 main, 1 plains, 2 recons, 3.. images
            let sizes: Vec<usize> = [main.len(), plains.len(), recons.len()]
                .into_iter()
                .chain(imgs.iter().map(|i| match i { ImgWork::Raw(d, _) => d.len(), ImgWork::Done(_) => 0 }))
                .collect();
            let big = (0..sizes.len()).max_by_key(|&i| (sizes[i], std::cmp::Reverse(i))).unwrap_or(0);
            crate::archive::release_held_part();
            let hold = if sizes[big] >= 1 << 20 { Some(crate::archive::hold_for(crate::archive::block_mem(sizes[big] as u64))) } else { None };
            let held = hold.as_ref().is_some_and(|h| h.is_set());
            let on = |i: usize| held && i == big;
            // Move each unwrapped buffer into its task so it is freed as soon as it finishes coding, and run remaining
            // raw images through a bounded worker pool largest-first.
            let n_imgs = imgs.len();
            let mut img_order: Vec<usize> = (0..n_imgs).collect();
            img_order.sort_by_key(|&k| std::cmp::Reverse(match &imgs[k] { ImgWork::Raw(d, _) => d.len(), ImgWork::Done(_) => 0 }));
            let img_slots: Vec<std::sync::Mutex<Option<ImgWork>>> = imgs.into_iter().map(|x| std::sync::Mutex::new(Some(x))).collect();
            let (a, b, c, ims) = std::thread::scope(|sc| {
                let ha = crate::knobs::paced(sc.spawn(crate::progress::carry(part(move || {
                    let s = crate::archive::as_held_part(on(0), || encode_stream_d(&main, MAX_DEPTH));
                    drop(main);
                    s
                }))));
                let hc = crate::knobs::paced(sc.spawn(crate::progress::carry(part(move || {
                    let s = crate::archive::as_held_part(on(2), || encode_stream_d(&recons, MAX_DEPTH));
                    drop(recons);
                    s
                }))));
                let hi = (n_imgs > 0).then(|| {
                    let slots = &img_slots;
                    let order = &img_order;
                    crate::knobs::paced(sc.spawn(crate::progress::carry(part(move || {
                        let jobs = crate::archive::light_jobs().min(n_imgs).max(1);
                        let coded_o = crate::archive::par_map_work(n_imgs, jobs, |idx| {
                            let k = order[idx];
                            let s = match slots[k].lock().unwrap().take().unwrap() {
                                ImgWork::Done(s) => s,
                                ImgWork::Raw(d, h) => {
                                    let s = crate::archive::as_held_part(on(3 + k), || encode_stream_h(&d, MAX_DEPTH, Some(h)));
                                    drop(d);
                                    s
                                }
                            };
                            (k, s)
                        });
                        let mut out: Vec<Option<Stream>> = (0..n_imgs).map(|_| None).collect();
                        for (k, s) in coded_o {
                            out[k] = Some(s);
                        }
                        out.into_iter().map(|s| s.unwrap()).collect::<Vec<_>>()
                    }))))
                });
                let b = crate::archive::as_held_part(on(1), || encode_stream_d(&plains, depth + 1));
                drop(plains);
                let _lent = crate::archive::lend_work_slot();
                (ha.join().unwrap(), b, hc.join().unwrap(), hi.map_or_else(Vec::new, |h| h.join().unwrap()))
            });
            drop(hold);
            drop(img_slots);
            // the segment table (gaps, lengths, hints) is coded like any other stream: with hundreds of embedded
            // streams (zip / docx / PDF) it was ~2 KB of raw varints
            let mut payload = Vec::new();
            ser_stream(&mut payload, &encode_stream_d(&hdr, MAX_DEPTH));
            for s in [&a, &b, &c].into_iter().chain(ims.iter()) {
                ser_stream(&mut payload, s);
            }
            // LZ profiles: an unwrap that does not pay is dropped (the estimate that chose it is made with the
            // CM model: a photo PNG came out 1.5% larger than the file)
            if payload.len() < data.len() || crate::knobs::cfg().lz.is_none() {
                return Stream { method: M_DEFL, params: vec![DEFL_REV], raw_len: data.len() as u64, crc, payload };
            }
            // dropped: `data` is coded as it is below (unwrapped already ran its own tasks)
            crate::progress::resized(0, data.len() as u64);
        }
    }
    // JBIG2 pages (exp 316): their bitmaps through the bilevel coder in every profile (nothing else models them); a
    // segment that does not come back from its bitmap leaves the unit to the coders below, as bytes
    if let Some((_, crate::bilevel::JBIG2)) = hint {
        if let Some((params, payload)) = crate::bilevel::compress_jbig2(data, 2) {
            if payload.len() < data.len() {
                return Stream { method: M_BILEVEL, params, raw_len: data.len() as u64, crc, payload };
            }
        }
    }
    let s = crate::knobs::cfg();
    let fast = s.fast;
    // the LZ profiles: untyped data and, with `x86`, machine code go to the LZ engine; under fastest every typed
    // stream but JPEG and MP3 values, which go to the fast engine's models for them as in the other LZ profiles (only
    // there when the knob `jpeg` or `mp3` is set: LZMA2 packed a 3.1 MB MP3's values into 3.3 MB, bigger than the file)
    let lz = s.lz.map_or(0, |l| l.level);
    let brotli = s.lz.and_then(|l| l.brotli);
    let lz_here = s.lz.is_some_and(|l| {
        !data.is_empty() && (hint.is_none() || matches!(hint, Some((_, 0xE0..=0xE2))) && l.x86 || l.brotli.is_some() && !matches!(hint, Some((_, 0xA3 | 0xD0))))
    });
    let mut piece = FAST_PIECE;
    // already-compressed data: four 32 KB samples that do not shrink, and no compressible stretch between them
    // (`order0_saving`), mean the stream is stored (not with brotli: it is quick on packed data and its four samples
    // could all land in packed files of a mixed block, storing the parts that would shrink)
    if lz_here && data.len() > 1 << 20 && brotli.is_none() {
        let pr = lz_probe(data);
        if pr[0] > 0.985 && !order0_saves_at_least(data, data.len() / 100) {
            crate::progress::credit(data.len() as u64);
            return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
        }
        // nearly incompressible (video, packed data that still gives a few percent): nothing repeats, so a window
        // is no use and coding is all literals, the slow path - small pieces put it on every core
        if pr[1] > 0.9 {
            piece = piece.min(2 << 20);
        }
    }
    // `ppm`: text-like streams go to PPMd where it beats LZ (text, PDF page contents: 20-30% smaller at about the
    // same speed; binaries stay). Up to 768 KB both are run and the smaller kept; above, three 256 KB samples decide,
    // and the stream is coded in pieces of `PPM_PIECE` on every core.
    if lz_here && hint.is_none() && s.lz.is_some_and(|l| l.ppm) && data.len() >= 64 {
        let order = crate::ppm::ORDER;
        let stream = |params: Vec<u8>, payload: Vec<u8>, d: &[u8], method: u64| Stream { method, params, raw_len: d.len() as u64, crc: crc32(d), payload };
        // Binary streams up to 768 KB that suit LZMA2 include LZMA2 alongside the PPMd / LZ candidates.
        let lzma_pre = s.lzma_binary.filter(|_| brotli.is_none() && data.len() >= 64 << 10 && lzma_suits(data));
        if data.len() <= 768 << 10 {
            // small texts: order 6, 8, 16 or 24 (books of 100-600 KB differ by up to 6% either way; logs and markup
            // like the long orders, exp 132 / 137). Every candidate and the LZ coding run at once (exp 143: the
            // trials one after another made Normal 45 % slower on small streams); the choice is the same as before:
            // 6 vs 8, then 16 only where 8 won, then 24 only where 16 won.
            let q = |o: u8| crate::progress::quiet(|| crate::ppm::compress(data, o));
            let (main, alt, long, longer, (lp, lc), lzm) = std::thread::scope(|sc| {
                let alt = sc.spawn(part(move || q(if order == 6 { 8 } else { 6 })));
                let long = sc.spawn(part(move || q(crate::ppm::ORDER_LONG)));
                let longer = sc.spawn(part(move || q(crate::ppm::ORDER_LONGER)));
                let lzh = sc.spawn(part(|| crate::progress::quiet(|| crate::lz::compress(data, lz as u8))));
                let lzmh = lzma_pre.map(|preset| sc.spawn(part(move || crate::progress::quiet(|| lzma_pack(data, preset)))));
                let main = crate::ppm::compress(data, order);
                let _lent = crate::archive::lend_work_slot();
                (main, alt.join().unwrap(), long.join().unwrap(), longer.join().unwrap(), lzh.join().unwrap(), lzmh.map(|h| h.join().unwrap()))
            });
            let (mut pp, mut pc) = main;
            if alt.1.len() < pc.len() {
                (pp, pc) = alt;
            }
            if pp[1] == 8 && long.1.len() < pc.len() {
                (pp, pc) = long;
            }
            if pp[1] == crate::ppm::ORDER_LONG && longer.1.len() < pc.len() {
                (pp, pc) = longer;
            }
            let (mut bm, mut bp, mut bc) = if pc.len() < lc.len() { (M_PPM, pp, pc) } else { (M_LZ, lp, lc) };
            if let Some((mp, mc)) = lzm {
                if mc.len() < bc.len() {
                    (bm, bp, bc) = (M_LZMA, mp, mc);
                }
            }
            if bc.len() >= data.len() {
                return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
            }
            return stream(bp, bc, data, bm);
        }
        // three 256 KB samples: run the base PPMd order and LZ first (all at once); only run the long orders (16, 24)
        // when the base order is competitive with LZ (skips 6 wasted PPMd trials on clearly binary / compressed streams)
        let sample = |k: usize| {
            let at = data.len() / 6 * k;
            &data[at..(at + (256 << 10)).min(data.len())]
        };
        let run_orders = |orders: &[u8]| -> Vec<((usize, u8), usize)> {
            let jobs: Vec<(usize, u8)> = [1usize, 3, 5].iter().flat_map(|&k| orders.iter().map(move |&o| (k, o))).collect();
            let sizes: Vec<usize> = std::thread::scope(|sc| {
                let hs: Vec<_> = jobs
                    .iter()
                    .map(|&(k, o)| {
                        sc.spawn(part(move || crate::progress::quiet(|| if o == 0 { crate::lz::compress(sample(k), 0).1.len() } else { crate::ppm::compress(sample(k), o).1.len() })))
                    })
                    .collect();
                let _lent = crate::archive::lend_work_slot();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            jobs.into_iter().zip(sizes).collect()
        };
        let base_res = run_orders(&[order, 0]);
        let sum_in = |res: &[((usize, u8), usize)], o: u8| res.iter().filter(|((_, jo), _)| *jo == o).map(|(_, s)| *s).sum::<usize>();
        let (mut p, l) = (sum_in(&base_res, order), sum_in(&base_res, 0));
        let bw_on = data.len() >= BWT_MIN && s.bwt_block_mb >= 16;
        // logs and markup: the long order where the samples say so (exp 132: OpenStack log -5.7 %, wiki XML -3.5 %);
        // skip when BWT is already guaranteed to run without a trial (> BWT_ALONE and base order beat LZ by > 8 %)
        let mut order = order;
        if !(bw_on && data.len() > BWT_ALONE && (p as f64) < l as f64 * 0.92)
            && order != crate::ppm::ORDER_LONG
            && order != crate::ppm::ORDER_LONGER
            && (p as u64) * 100 < (l as u64) * 110
        {
            let long_res = run_orders(&[crate::ppm::ORDER_LONG, crate::ppm::ORDER_LONGER]);
            let pl = sum_in(&long_res, crate::ppm::ORDER_LONG);
            if pl < p {
                (p, order) = (pl, crate::ppm::ORDER_LONG);
                let px = sum_in(&long_res, crate::ppm::ORDER_LONGER);
                if px < p {
                    (p, order) = (px, crate::ppm::ORDER_LONGER);
                }
            }
        }
        if (p as f64) < l as f64 * 0.92 {
            // big text: the BWT engine (from `BWT_MIN`): enwik9 128 MB -5.9% against PPMd and
            // faster, because a block's reach is 128 MB where a PPMd piece has 16 MB
            // From `BWT_MIN` to `BWT_ALONE` both are run in parallel and the smaller kept (1-8 MB
            // corpus files: BWT -40..+9% against PPMd order 8: kernel sources and some prose prefer PPMd); above,
            // BWT alone (the block's reach decides).
            if bw_on {
                if data.len() > BWT_ALONE {
                    let (params, payload) = crate::bwt::compress(data);
                    return Stream { method: M_BWT, params, raw_len: data.len() as u64, crc, payload };
                }
                if data.len() <= PPM_PIECE + PPM_PIECE / 2 {
                    let ((bp, bpl), (pp, ppl)) = std::thread::scope(|sc| {
                        let hp = sc.spawn(part(|| crate::progress::quiet(|| crate::ppm::compress(data, order))));
                        let bw = crate::bwt::compress(data);
                        let _lent = crate::archive::lend_work_slot();
                        (bw, hp.join().unwrap())
                    });
                    if ppl.len() < bpl.len() {
                        return stream(pp, ppl, data, M_PPM);
                    }
                    return Stream { method: M_BWT, params: bp, raw_len: data.len() as u64, crc, payload: bpl };
                }
                let (params, payload) = crate::bwt::compress(data);
                return Stream { method: M_BWT, params, raw_len: data.len() as u64, crc, payload };
            }
            // 16 MB pieces (exp 051; 8 MB until then): order 8 needs the longer reach (enwik9 128 MB -2.4% with the
            // larger model memory of PPM rev 2)
            if data.len() <= PPM_PIECE + PPM_PIECE / 2 {
                let (params, payload) = crate::ppm::compress(data, order);
                return stream(params, payload, data, M_PPM);
            }
            // whole waves: the piece count rounded down to a multiple of the threads
            // (fewer, larger pieces: enwik9 34 pieces on 20 threads took two waves; 20 pieces: smaller and faster)
            let t = crate::knobs::threads().max(1);
            let mut np = data.len().div_ceil(PPM_PIECE);
            if np > t {
                np = np / t * t;
            }
            let parts: Vec<&[u8]> = data.chunks(data.len().div_ceil(np)).collect();
            // each piece holds its model memory (up to 256 MB): scheduled by memory like the main model's pieces
            let weights: Vec<u64> = parts.iter().map(|p| ((crate::ppm::mem_mb(p.len()) as u64) << 20) + p.len() as u64 * 2).collect();
            let order = crate::ppm::ORDER_SPLIT;
            let coded = crate::archive::par_map_mem(&weights, |k| {
                let (params, payload) = crate::ppm::compress(parts[k], order);
                stream(params, payload, parts[k], M_PPM)
            });
            let mut payload = Vec::new();
            put_var(&mut payload, coded.len() as u64);
            for s in &coded {
                ser_stream(&mut payload, s);
            }
            return Stream { method: M_SPLIT, params: vec![], raw_len: data.len() as u64, crc, payload };
        }
    }
// `lzma_binary` (exp 108): binary streams of the fast-engine and LZ profiles (not fastest's brotli path) go to
    // LZMA2 instead: 57 MB of executables 14.28 MB / 10.6 s -> 13.89 MB / 3.4 s. Only streams of 64 KB or more (on
    // small binaries the fast engine wins: tiny executables +3 % with LZMA).
    if let Some(preset) = s.lzma_binary.filter(|&preset| {
        (!lz_here || brotli.is_none())
            && data.len() >= 64 << 10
            && matches!(hint, None | Some((_, 0xE0..=0xE2)))
            && !data.starts_with(crate::precomp::wdict::MAGIC)
            && lzma_suits(data)
            && (lz_here || lzma_beats_fast(data, preset))
    }) {
        let pp = s.lzma_piece_mb << 20;
        let one = |d: &[u8]| -> Stream {
            let (params, payload) = lzma_pack(d, preset);
            if payload.len() < d.len() {
                Stream { method: M_LZMA, params, raw_len: d.len() as u64, crc: crc32(d), payload }
            } else {
                Stream { method: M_STORED, params: vec![], raw_len: d.len() as u64, crc: crc32(d), payload: d.to_vec() }
            }
        };
        if data.len() <= pp + pp / 2 {
            return one(data);
        }
        let parts: Vec<&[u8]> = data.chunks(pp).collect();
        let coded = crate::archive::par_map_work(parts.len(), crate::archive::light_jobs(), |k| one(parts[k]));
        let mut payload = Vec::new();
        put_var(&mut payload, coded.len() as u64);
        for s in &coded {
            ser_stream(&mut payload, s);
        }
        return Stream { method: M_SPLIT, params: vec![], raw_len: data.len() as u64, crc, payload };
    }
// brotli instead of sloot's LZ (fastest, exp 105; window 16 MB, pieces of 4 MB coded on every core)
    // fastest: pixels and audio residuals to the sample coder, other typed streams to brotli / LZMA2 below; fast:
    // audio residuals (`pix::takes`)
    if let (true, Some(p)) = (crate::pix::takes(hint), crate::pix::params_for(hint, data.len())) {
        // fastest: drawn images (screenshots, diagrams: flat areas and repeats) are also coded by LZMA2 at the same
        // time, and the smaller kept (exp 235: screenshots 78.5 -> 75 %, dev -0.24 points, same total time)
        // (up to 32 MB: LZMA2 runs on one core)
        let drawn = p[1] == 0 && brotli.is_some() && data.len() <= 32 << 20 && drawn_image(data, p[6] as usize);
        let (px, lzm) = std::thread::scope(|sc| {
            let h = drawn.then(|| sc.spawn(part(|| crate::progress::quiet(|| lzma_pack(data, 5)))));
            let px = crate::pix::compress(&p, data);
            let _lent = crate::archive::lend_work_slot();
            (px, h.map(|h| h.join().unwrap()))
        });
        if let Some((lp, lb)) = lzm {
            if lb.len() < data.len() && px.as_ref().map_or(true, |x| lb.len() < x.len()) {
                return Stream { method: M_LZMA, params: lp, raw_len: data.len() as u64, crc, payload: lb };
            }
        }
        if let Ok(payload) = px {
            if payload.len() < data.len() {
                return Stream { method: M_PIX, params: p, raw_len: data.len() as u64, crc, payload };
            }
        }
        return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
    }
    if let (true, Some(bq)) = (lz_here, brotli) {
        let is_wd = hint.is_none() && data.starts_with(crate::precomp::wdict::MAGIC);
        if is_wd {
            if data.len() >= BWT_MIN && s.bwt_block_mb >= 16 {
                let (params, payload) = crate::bwt::compress(data);
                if payload.len() < data.len() {
                    return Stream { method: M_BWT, params, raw_len: data.len() as u64, crc, payload };
                }
                return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
            }
            let (params, payload) = crate::ppm::compress(data, FASTEST_PPM_ORDER);
            if payload.len() < data.len() {
                return Stream { method: M_PPM, params, raw_len: data.len() as u64, crc, payload };
            }
            return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
        }
        let pp = 4 << 20;
        let lzma_preset = s.lz.and_then(|l| l.lzma_code);
        let whole_lzma = lzma_preset.is_some() && lzma_suits(data);
        let one = |d: &[u8]| -> Stream {
            // text goes to PPMd (exp 234: dev -1.0 points, pack +0.5 s, unpack +0.9 s); binary to LZMA2; rest to brotli
            let (method, params, payload) = if let Some(preset) = lzma_preset.filter(|_| lzma_suits(d)) {
                let (p, b) = lzma_pack(d, preset);
                (M_LZMA, p, b)
            } else if hint.is_none() && text_like(d) {
                let (p, b) = crate::ppm::compress(d, FASTEST_PPM_ORDER);
                (M_PPM, p, b)
            } else {
                (M_BROT, vec![bq as u8], brotli_pack(d, bq))
            };
            if payload.len() < d.len() {
                Stream { method, params, raw_len: d.len() as u64, crc: crc32(d), payload }
            } else {
                Stream { method: M_STORED, params: vec![], raw_len: d.len() as u64, crc: crc32(d), payload: d.to_vec() }
            }
        };
        // LZMA2 is slower than brotli 6: its pieces are 2 MB so a binary stream uses every core (exp 233: 1 MB
        // pieces lost 0.15 points on dev, 4 MB took 0.7 s more for 0.2)
        let pp = if whole_lzma { 2 << 20 } else { pp };
        if data.len() <= pp + pp / 2 {
            return one(data);
        }
        let parts: Vec<&[u8]> = data.chunks(pp).collect();
        let coded = crate::archive::par_map_work(parts.len(), crate::archive::light_jobs(), |k| one(parts[k]));
        let mut payload = Vec::new();
        put_var(&mut payload, coded.len() as u64);
        for s in &coded {
            ser_stream(&mut payload, s);
        }
        return Stream { method: M_SPLIT, params: vec![], raw_len: data.len() as u64, crc, payload };
    }
    // long-range mode: from 6 MB on a stream is cut into pieces for every core (one 24 MB video on one core took
    // 16 s); what the pieces lose in reach the shared index gives back
    let far_on = lz_here && s.lz.is_some_and(|l| l.long_range) && data.len() > 6 << 20 && data.len() < u32::MAX as usize;
    if far_on {
        let threads = crate::archive::light_jobs();
        let piece = (data.len() / threads).clamp(2 << 20, piece.max(2 << 20));
        let mut payload = Vec::new();
        let coded = crate::lz::compress_far(data, lz, piece, threads);
        put_var(&mut payload, coded.len() as u64);
        for (len, params, body) in &coded {
            put_var(&mut payload, *len as u64);
            put_var(&mut payload, params.len() as u64);
            payload.extend_from_slice(params);
            put_var(&mut payload, body.len() as u64);
            payload.extend_from_slice(body);
        }
        if payload.len() < data.len() {
            return Stream { method: M_LZFAR, params: vec![], raw_len: data.len() as u64, crc, payload };
        }
        return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
    }
    if lz_here && !far_on && data.len() <= piece + piece / 2 {
        let (params, payload) = crate::lz::compress(data, lz as u8);
        if payload.len() < data.len() {
            return Stream { method: M_LZ, params, raw_len: data.len() as u64, crc, payload };
        }
        return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
    }
    // typed streams (pixels, JPEG / MP3 symbols) of an LZ-only profile: the fast engine, which has models for them
    let fast = if lz > 0 && fast == 0 { 1 } else { fast };
    if (1..=2).contains(&fast) && !data.is_empty() {
// big text (`bwt_from_kb`): the BWT engine instead of fast-engine pieces (exp 051: enwik9 one block 16.11%
        // in 47 s / 15 s where high's pieces gave 16.17% in 249 s / 215 s)
        let fbw = s.bwt_from_kb;
        // BWT only wins on natural language at scale; on source code (Linux tar, exp 059) it lost 19-30 %. Four 4 MB
        // samples spread over the stream are coded both ways (one sample from the middle of the tar hit generated
        // register headers, where BWT won); BWT is kept if it comes within 115 % of the fast engine
        // ( samples understate BWT, enwik9 1.05 on a sample = 0.96 whole; tar 1.27 / 1.44)
        let bwt_ok = |data: &[u8]| {
            const SAMPLE: usize = 1 << 20;
            if data.len() < 8 * SAMPLE {
                return true;
            }
            let ss: Vec<&[u8]> = (0..4).map(|k| &data[(data.len() - SAMPLE) * (2 * k + 1) / 8..][..SAMPLE]).collect();
            let (b, c) = crate::progress::quiet(|| {
                let v = crate::archive::par_map_work(8, crate::archive::light_jobs(), |k| {
                    let s = ss[k / 2];
                    if k % 2 == 0 { crate::bwt::compress(s).1.len() } else { encode_stream_h(s, MAX_DEPTH, None).payload.len() }
                });
                (v.iter().step_by(2).sum::<usize>(), v.iter().skip(1).step_by(2).sum::<usize>())
            });
            b * 100 <= c * 115
        };
        if !lz_here && hint.is_none() && fbw > 0 && data.len() >= fbw << 10 && (data.starts_with(crate::precomp::wdict::MAGIC) || plain_text(data)) && bwt_ok(data) {
            let (params, payload) = crate::bwt::compress(data);
            return Stream { method: M_BWT, params, raw_len: data.len() as u64, crc, payload };
        }
        // long untyped streams: pieces coded in parallel, each with its own model: no shorter than a core's share of
        // the stream, or of the blocks coded beside it if that is more (`archive::batch_share`), and at least
        // `FAST_PIECE` (the block chosen is what a model should see; cutting it finer than the cores need only cost
        // context: a 1 GB block went in 64 pieces of 16 MB on 12 cores, and on one thread too). Each piece keeps its
        // length, so unpacking is the same.
        // (a piece is not cut again: it is coded as it is, `fast::in_piece`)
        // Cap batch_share so a single huge slow block (e.g. 178 MB text inside a 4 GB unwrapped batch) is not
        // forced onto one core as a long-tail straggler after every other block finishes (exp 312).
        const SHARE_CAP: usize = 32 << 20;
        const STAG_SHARE_CAP: usize = 24 << 20;
        let mut stag_piece = piece;
        if !lz_here {
            let per_core = data.len().div_ceil(crate::archive::light_jobs().max(1));
            let bs = crate::archive::batch_share() as usize;
            piece = piece.max(per_core).max(bs.min(SHARE_CAP));
            stag_piece = stag_piece.max(per_core).max(bs.min(STAG_SHARE_CAP));
            if crate::fast::in_piece() {
                piece = piece.max(data.len());
                stag_piece = stag_piece.max(data.len());
            }
        }
        // x86 / x64 code (exp 050): pieces too, each with the code model (one 200 MB program ran on one core: 105 s
        // each way under medium; +1.3% on that program for 4.4x; one thread keeps code whole)
        let code = !lz_here && matches!(hint, Some((_, 0xE0..=0xE2))) && crate::knobs::threads() > 1;
        // audio LMS residuals (`0xA0`): cut into frame-aligned pieces so a few huge audio files still use every core
        let aud = !lz_here && crate::knobs::threads() > 1 && matches!(hint, Some((s, 0xA0)) if s > 0) && crate::fast::lv_on(fast, crate::fast::Extra::Audio);
        let aud_piece = if aud {
            let s = hint.unwrap().0;
            let frame = ((s >> 8) as usize).max(1) * ((s & 0xFF) as usize).max(1);
            piece.div_ceil(frame) * frame
        } else {
            piece
        };
        // Drawn / flat-area images (PSD layers, UI screenshots, UV masks) on fast / normal / medium: when >= 50 % of
        // adjacent pixels repeat, probe two 128 KB row-aligned bands with LZMA2 vs the light image model and route to
        // LZMA2 when it wins (up to 3x smaller and 10-30x faster on flat PSD / Substance layers; photos fail
        // `drawn_image` in <0.1 ms).
        if let (false, Some(preset), Some((st, ch))) = (lz_here, s.lzma_binary, hint) {
            if (1..=4).contains(&ch) && st > 0 && !crate::fast::in_piece() && data.len() >= 128 << 10 && drawn_image(data, ch as usize) {
                let stu = st as usize;
                let rows = data.len() / stu;
                let sr = (128usize << 10).div_ceil(stu).max(4).min(rows);
                let lz_wins = if 2 * sr >= rows {
                    let ((lp, lb), (cp, cb)) = std::thread::scope(|sc| {
                        let h = sc.spawn(part(|| crate::progress::quiet(|| lzma_pack(data, preset))));
                        let c = crate::fast::compress(data, fast as u8, Some((stu, ch as usize)));
                        let _lent = crate::archive::lend_work_slot();
                        (h.join().unwrap(), c)
                    });
                    if lb.len() < cb.len() && lb.len() < data.len() {
                        return Stream { method: M_LZMA, params: lp, raw_len: data.len() as u64, crc, payload: lb };
                    }
                    if cb.len() < data.len() {
                        return Stream { method: M_FAST, params: cp, raw_len: data.len() as u64, crc, payload: cb };
                    }
                    return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
                } else {
                    let r1 = (rows / 4).min(rows - sr);
                    let r3 = (rows * 3 / 4).min(rows - sr);
                    let s1 = &data[r1 * stu..(r1 + sr) * stu];
                    let s2 = &data[r3 * stu..(r3 + sr) * stu];
                    let (lz_s, cm_s) = crate::progress::quiet(|| {
                        std::thread::scope(|sc| {
                            let h1 = sc.spawn(part(|| lzma_pack(s1, preset).1.len()));
                            let h2 = sc.spawn(part(|| lzma_pack(s2, preset).1.len()));
                            let h3 = sc.spawn(part(|| crate::fast::compress(s1, fast as u8, Some((stu, ch as usize))).1.len()));
                            let c2 = crate::fast::compress(s2, fast as u8, Some((stu, ch as usize))).1.len();
                            let _lent = crate::archive::lend_work_slot();
                            (h1.join().unwrap() + h2.join().unwrap(), h3.join().unwrap() + c2)
                        })
                    });
                    lz_s < cm_s
                };
                if lz_wins {
                    let pp = (s.lzma_piece_mb << 20).max(16 << 20);
                    let one = |d: &[u8]| -> Stream {
                        let (params, payload) = lzma_pack(d, preset);
                        if payload.len() < d.len() {
                            Stream { method: M_LZMA, params, raw_len: d.len() as u64, crc: crc32(d), payload }
                        } else {
                            Stream { method: M_STORED, params: vec![], raw_len: d.len() as u64, crc: crc32(d), payload: d.to_vec() }
                        }
                    };
                    if data.len() <= pp + pp / 2 {
                        return one(data);
                    }
                    let parts: Vec<&[u8]> = data.chunks(pp).collect();
                    let coded = crate::archive::par_map_work(parts.len(), crate::archive::light_jobs(), |k| one(parts[k]));
                    let mut payload = Vec::new();
                    put_var(&mut payload, coded.len() as u64);
                    for s in &coded {
                        ser_stream(&mut payload, s);
                    }
                    return Stream { method: M_SPLIT, params: vec![], raw_len: data.len() as u64, crc, payload };
                }
            }
        }
        // large images (`ch` in 1..=4, `st` = row stride): cut into row-aligned horizontal bands of at least 32 MB
        // (> 48 MB total) so giant textures do not straggle alone on one core without hurting normal-sized images
        let img_split = !lz_here && crate::knobs::threads() > 1 && matches!(hint, Some((st, ch)) if (1..=4).contains(&ch) && st > 0) && !crate::fast::in_piece();
        // The LZ profiles code pixels with the light image model, ~2.5 MB/s on a core: there bands of 16 MB from 24 MB
        // (exp 350: a Substance project's 32 MB textures ran one per core, the last ones alone; normal 19 -> 13 s,
        // +1 KB. Bands of 8 MB: 11 s, but dev under fast +63 KB)
        let (band, img_split) = match crate::knobs::cfg().lz {
            Some(_) => (16 << 20, img_split && data.len() > 24 << 20),
            None => (piece.max(32 << 20), img_split),
        };
        let (piece, h2) = if img_split {
            let st = hint.unwrap().0 as usize;
            (band.div_ceil(st) * st, hint)
        } else if code || aud {
            (aud_piece, hint)
        } else {
            (piece, None)
        };
        // word-dictionary text (exp 176): its pieces keep the kind, so the fast engine finds word boundaries in codes
        let h2 = if h2.is_none() && !lz_here && hint.is_none() && crate::fast::lv_on(fast, crate::fast::Extra::Dictionary) && data.starts_with(crate::precomp::wdict::MAGIC) { Some((0, 0x57)) } else { h2 };
        // big text (exp 182): staggered fork, members that start from copies of one model (`fast::stag_members`;
        // enwik8 under high: 4 independent pieces 18.47 MB in 57 s, 4 staggered members 17.77 MB in 61 s, 2 members
        // with 2 GB tables and the local-vocabulary contexts 17.43 MB in 116 s)
        let is_wd = !lz_here && hint.is_none() && fast == 2 && crate::fast::lv_on(fast, crate::fast::Extra::Dictionary) && data.starts_with(crate::precomp::wdict::MAGIC);
        let stag_n = if data.len() > stag_piece + stag_piece / 2 { crate::fast::stag_members_for(data.len(), is_wd) } else { 0 };
        if !lz_here && hint.is_none() && fast == 2 && stag_n >= 2 && data.len() > stag_piece + stag_piece / 2 {
            let kind = if is_wd { 0x57 } else if crate::fast::lv_on(fast, crate::fast::Extra::Text) && texty(data) { if pdf_text(data) { 0x50 } else { 0x43 } } else { 0 };
            if kind > 0 {
                let n = stag_n;
                let shape = crate::fast::STAG_SHAPE;
                let (params, payload) = crate::archive::with_extra(crate::fast::stag_mem_for(data.len(), n, is_wd), || crate::fast::stag_compress(data, fast as u8, kind, n, shape));
                if payload.len() < data.len() {
                    return Stream { method: M_FSTAG, params, raw_len: data.len() as u64, crc, payload };
                }
            }
        }
        if (hint.is_none() || lz_here || code || aud || img_split) && data.len() > piece + piece / 2 {
            let parts: Vec<&[u8]> = data.chunks(piece).collect();
            let coded = crate::archive::par_map_work(parts.len(), crate::archive::light_jobs(), |k| crate::fast::without_helper(|| encode_stream_h(parts[k], MAX_DEPTH, h2)));
            let mut payload = Vec::new();
            put_var(&mut payload, coded.len() as u64);
            for s in &coded {
                ser_stream(&mut payload, s);
            }
            if payload.len() < data.len() {
                return Stream { method: M_SPLIT, params: vec![], raw_len: data.len() as u64, crc, payload };
            }
            return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
        }
        // speed profiles: the fast engine for every leaf stream (images keep their geometry)
        let img = match hint {
            Some((st, ch)) if (1..=4).contains(&ch) && st > 0 => Some((st as usize, ch as usize)),
            Some((_, 0xD0)) => Some((0, 0xD0)), // JPEG coefficients
            Some((_, 0xA3)) => Some((0, 0xA3)), // MP3 Huffman values
            // audio LMS residuals (WAV / FLAC; ch << 8 | bytes per sample): own contexts (exp 180)
            Some((s, 0xA0)) if crate::fast::lv_on(fast, crate::fast::Extra::Audio) => Some((s as usize, 0xA0)),
            Some((_, k)) if k == 0xE0 || k == 0xE1 => Some((0, k as usize)), // x86 / x64 code
            // ARM64 code: the main model's instruction contexts (exp 180)
            Some((_, 0xE2)) if crate::fast::lv_on(fast, crate::fast::Extra::X86) => Some((0, 0xE2)),
            Some((_, 0x57)) => Some((0, 0x57)), // word-dictionary text (a piece of it)
            None if crate::fast::lv_on(fast, crate::fast::Extra::Dictionary) && data.starts_with(crate::precomp::wdict::MAGIC) => Some((0, 0x57)),
            // text and source code: + the code-structure tracker (fast engine rev 5, exp 176)
            // a PDF page's text: + its strings' letters (exp 319)
            None if crate::fast::lv_on(fast, crate::fast::Extra::Text) && texty(data) && pdf_text(data) => Some((0, 0x50)),
            None if crate::fast::lv_on(fast, crate::fast::Extra::Text) && texty(data) && numy(data) => Some((0, 0x4E)),
            None if crate::fast::lv_on(fast, crate::fast::Extra::Text) && texty(data) => Some((0, 0x43)),
            // fonts: the sfnt tracker (fast engine rev 5, level 2; exp 176)
            None if crate::fast::lv_on(fast, crate::fast::Extra::Fonts) && crate::model::ttf::is_sfnt(data) => Some((0, 0xF0)),
            _ => None,
        };
        // already-compressed data (7z, zip members that stayed packed, video...): two 256 KB samples that do not
        // shrink by 1.5% mean the whole stream is stored without being modelled
        // (text kinds too: `texty` passes random bytes, ~62 % of them are printable or >= 0xC2; exp 176)
        if matches!(img, None | Some((_, 0x43 | 0x4E | 0x50))) {
            if let Some(s) = split_holes(data, crc, hint) {
                return s;
            }
        }
        if data.len() > 1 << 20 && matches!(img, None | Some((_, 0x43 | 0x4E | 0x50))) {
            // Check order-0 saving first (exits on the first compressible 64 KB chunk), then probe 1/4 and 3/4 rather
            // than offset 0 (MP4 / MKV / archive headers compress even when the body is incompressible video).
            if !order0_saves_at_least(data, data.len() / 100) {
                let n = data.len();
                let probe = |q: usize| {
                    let at = (n / 4 * q).min(n.saturating_sub(256 << 10));
                    let d = &data[at..(at + (256 << 10)).min(n)];
                    crate::progress::quiet(|| crate::fast::compress(d, 1, None)).1.len() as f64 / d.len() as f64
                };
                if probe(1) > 0.985 && probe(3) > 0.985 {
                    crate::progress::credit(n as u64);
                    return Stream { method: M_STORED, params: vec![], raw_len: n as u64, crc, payload: data.to_vec() };
                }
            }
        }
        let (params, payload) = crate::fast::compress(data, fast as u8, img);
        if payload.len() < data.len() {
            return Stream { method: M_FAST, params, raw_len: data.len() as u64, crc, payload };
        }
        return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
    }
    if hint.is_none() && data.len() >= 256 << 10 {
        if let Some(s) = split_holes(data, crc, hint) {
            return s;
        }
        if let Some(s) = main_packed(data, crc) {
            return s;
        }
    }
    if hint.is_none() || img_stride(hint) > 0 || matches!(hint, Some((_, 0xE0..=0xE2))) {
        if let Some(s) = main_pieces(data, depth, false, hint) {
            return s;
        }
    }
    let mut prm = Params::for_len(data.len());
    match hint {
        Some((_, k)) if (0xE0..=0xE1).contains(&k) => prm.x86 = Some(k == 0xE1),
        Some((_, 0xD0)) => prm.jpeg = true,
        Some((_, 0xA3)) => prm.mp3 = true,
        Some((_, 0xE2)) => prm.arm = true,
        Some((s, 0xA0)) => prm.audio = Some(((s >> 8) as u8, s as u8)),
        None if crate::model::ttf::is_sfnt(data) => prm.ttf = true,
        h => prm.img = h,
    }
    if !data.is_empty() {
        let generic = prm.img.is_none() && prm.x86.is_none() && !prm.arm && !prm.jpeg && !prm.mp3 && !prm.ttf && prm.audio.is_none();
        prm.net = generic && crate::precomp::net::is_net(data);
        prm.num = generic && numy(data);
        prm.pyc = generic && crate::precomp::pym::is_skeleton(data);
        // text keeps the text configuration (contexts for words, code structure, the word dictionary)
        if generic && (texty(data) || data.starts_with(&crate::precomp::wdict::MAGIC[..3])) && !prm.pyc {
            prm.text = true;
            prm.wd = data.starts_with(crate::precomp::wdict::MAGIC);
            prm.code = !prm.wd && codey(data);
            // the text configuration has no marker for the .NET IL model: a text-like assembly (a resources DLL)
            // coded with it would be decoded without it
            prm.net = false;
        }
        // gang (exp 052): text / untyped streams on every thread, one shared table
        // images (exp 180; rasters from 4 MB on): a big raster ran on one core (tiny under ultra:
        // a 17 MB screenshot took 214 s of a 225 s pack; dev/documents: a 51.5 MB PDF page took 658 s, the whole
        // pack); a gang shares its rows out like text (one chunk is one row, pieces start on rows) and reserves its
        // members' memory (cm::image_gang_mem). Ultra: tiny 225 -> ~182 s (+0.06 %), dev/images 426 -> 393 s
        // (+0.17 %), dev/documents 691 -> 470 s (+0.16 %), peak memory not higher.
        let img_rows = match prm.img {
            Some((st, ch)) if (1..=4).contains(&ch) && st > 0 && (st as usize) <= 1 << 20 => {
                let len = data.len();
                if crate::knobs::cfg().split && crate::knobs::threads() >= 2 && len >= 4 << 20 && len >= 8 * st as usize * 4 {
                    st as usize
                } else {
                    0
                }
            }
            _ => 0,
        };
        let gang_n = if (generic || img_rows > 0) && !prm.pyc && !prm.net && (img_rows > 0 || gang_wanted(data.len(), text_stream(data))) {
            let per = 256 << 10; // smallest piece of a member
            // pieces: hyperthreads and efficiency cores add nothing to this memory-bound work (12700K: 8 pieces 47 s,
            // 12 pieces 45 s, 20 pieces 55 s on 10 MB) and every piece costs ratio (8: +1.1%, 12: +1.5%, 20: +1.7% with a larger head): `pieces`, 6
            // (no more members than threads: on fewer threads they only cost ratio)
            let n = crate::knobs::cfg().pieces.min(crate::knobs::threads()).min(data.len() / per).max(1);
            // memory (exp 055): every member has its own model next to the shared slot table (Max on 23 MB with
            // 8 members: 12.9 GB); as many as fit in half of the machine (fixed per machine, not "free now"), the
            // gang's own memory counted at most half of it (exp 170); exact sizes since exp 184 (`gang_members`)
            crate::archive::gang_members(data.len() as u64, n).min(n)
        } else {
            1
        };
        prm.ppmx = prm.text && gang_n == 1 && crate::knobs::cfg().ppm_mixer;
        let chunk = if img_rows > 0 { img_rows } else if prm.text { 256 } else { 1024 };
        let gang = |p: Params| cm::compress_gang(data, p, gang_n, chunk, img_rows > 0);
        let payload = if gang_n > 1 { gang(prm) } else { cm::compress(data, prm) };
        if payload.len() < data.len() {
            let mut params = vec![MODEL_REV, prm.tbits, prm.mmbits | (prm.num as u8) << 7 | (prm.ppmx as u8) << 6];
            if let Some((ch, bps)) = prm.audio {
                params.extend_from_slice(&[0xA0, ch, bps]);
            } else if prm.jpeg {
                params.push(0xD0);
            } else if prm.mp3 {
                params.push(0xA3);
            } else if prm.arm {
                params.push(0xE2);
            } else if prm.ttf {
                params.push(0xF0);
            } else if let Some(x64) = prm.x86 {
                params.push(if x64 { 0xE1 } else { 0xE0 });
            } else if prm.pyc {
                params.push(0xBA);
            } else if prm.net {
                params.push(0xB7);
            } else if prm.wd {
                params.push(0xB8);
            } else if prm.code {
                params.push(0xB5);
            } else if prm.text {
                params.push(0xB0);
            } else if let Some((stride, ch)) = hint {
                params.push(ch);
                params.extend_from_slice(&stride.to_le_bytes());
            }
            // the decoder runs the model these params describe: if that is not the one the stream was coded with
            // (a setting the params cannot express), code it again with the decoder's reading
            let mut payload = payload;
            match decode::cm_params(&params) {
                Ok(back) if back == prm => {}
                Ok(back) => {
                    payload = if gang_n > 1 { gang(back) } else { cm::compress(data, back) };
                    if payload.len() >= data.len() {
                        return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() };
                    }
                }
                Err(_) => return Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() },
            }
            return Stream { method: if gang_n > 1 { M_GANG } else { M_CM }, params, raw_len: data.len() as u64, crc, payload };
        }
    }
    Stream { method: M_STORED, params: vec![], raw_len: data.len() as u64, crc, payload: data.to_vec() }
}

/// Text for engine choice: `texty` and (almost) no control bytes (`texty` alone also accepts compressed data).
pub(crate) fn plain_text(d: &[u8]) -> bool {
    if d.len() < 64 {
        return false;
    }
    let step = (d.len() / 65536).max(1);
    let (mut n, mut ctl) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        ctl += (b < 9 || (b > 13 && b < 32) || b == 127) as usize;
    }
    ctl * 200 <= n && (texty(d) || d.starts_with(&crate::precomp::wdict::MAGIC[..3]))
}

/// Text that is not natural-language prose (source code, markup, JSON, logs): the code structure model helps there
/// and costs ~0.1-0.2% on prose. Prose has few code symbols ({}();=[]_ under 15 per 1000 bytes, sampled).
pub fn codey(d: &[u8]) -> bool {
    let step = (d.len() / 262144).max(1);
    let (mut n, mut k) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        k += matches!(b, b'{' | b'}' | b'(' | b')' | b';' | b'=' | b'[' | b']' | b'_') as usize;
    }
    k * 1000 >= n * 15
}

/// A PDF page's text (sampled, exp 319): show-text operators (`TJ`, `Tj`) at least once per 2 KB.
fn pdf_text(d: &[u8]) -> bool {
    if d.len() < 4096 {
        return false;
    }
    // up to 16 pieces of 64 KB across the data
    let (piece, k) = (64usize << 10, 16usize);
    let step = (d.len() / k).max(piece);
    let (mut n, mut ops) = (0usize, 0usize);
    let mut at = 0;
    while at < d.len() {
        let s = &d[at..(at + piece).min(d.len())];
        n += s.len();
        ops += s.windows(2).filter(|w| w[0] == b'T' && (w[1] == b'J' || w[1] == b'j')).count();
        at += step;
    }
    ops * 2048 >= n
}

/// Text with many digits (sampled): tables, logs, coordinate lists - the numeric model pays there.
fn numy(d: &[u8]) -> bool {
    if d.len() < 4096 || !texty(d) {
        return false;
    }
    let step = (d.len() / 65536).max(1);
    let (mut n, mut k) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        k += b.is_ascii_digit() as usize;
    }
    k * 100 >= n * 10
}

/// Mostly printable text (sampled): treated as text.
pub(crate) fn texty(d: &[u8]) -> bool {
    if d.len() < 256 {
        return false;
    }
    let step = (d.len() / 65536).max(1);
    let (mut n, mut t) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        t += (b == 9 || b == 10 || b == 13 || (32..127).contains(&b) || b >= 0xC2) as usize;
    }
    t * 100 >= n * 60
}

pub(crate) fn ser_stream(o: &mut Vec<u8>, s: &Stream) {
    put_var(o, s.method);
    put_var(o, s.params.len() as u64);
    o.extend_from_slice(&s.params);
    put_var(o, s.raw_len);
    o.extend_from_slice(&s.crc.to_le_bytes());
    put_var(o, s.payload.len() as u64);
    o.extend_from_slice(&s.payload);
}

pub(crate) fn de_stream(r: &mut Rd) -> Result<Stream, String> {
    let method = r.var()?;
    let pl = r.var()? as usize;
    let params = r.bytes(pl)?.to_vec();
    let raw_len = r.var()?;
    let crc = r.u32()?;
    let n = r.var()? as usize;
    let payload = r.bytes(n)?.to_vec();
    Ok(Stream { method, params, raw_len, crc, payload })
}

pub fn write(files: &[FileEntry], streams: &[Stream]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(MAGIC);
    o.push(FORMAT_VERSION);
    put_var(&mut o, files.len() as u64);
    for f in files {
        put_var(&mut o, f.name.len() as u64);
        o.extend_from_slice(f.name.as_bytes());
        put_var(&mut o, f.size);
        put_var(&mut o, f.mtime_ms);
        put_var(&mut o, f.attrs);
        put_var(&mut o, f.stream);
    }
    put_var(&mut o, streams.len() as u64);
    for s in streams {
        put_var(&mut o, s.method);
        put_var(&mut o, s.params.len() as u64);
        o.extend_from_slice(&s.params);
        put_var(&mut o, s.raw_len);
        put_var(&mut o, s.payload.len() as u64);
        o.extend_from_slice(&s.crc.to_le_bytes());
    }
    for s in streams {
        o.extend_from_slice(&s.payload);
    }
    let c = crc32(&o);
    o.extend_from_slice(&c.to_le_bytes());
    o
}

pub fn read(b: &[u8]) -> Result<(Vec<FileEntry>, Vec<Stream>), String> {
    if b.len() < 8 || &b[..3] != MAGIC {
        return Err("not a sloot archive".into());
    }
    if b[3] != FORMAT_VERSION {
        return Err(format!("unsupported format version {}", b[3]));
    }
    let body = &b[..b.len() - 4];
    if crc32(body) != u32::from_le_bytes(b[b.len() - 4..].try_into().unwrap()) {
        return Err("archive checksum mismatch".into());
    }
    let mut r = Rd { b: body, p: 4 };
    let nf = r.var()? as usize;
    let mut files = Vec::with_capacity(nf.min(1 << 20));
    for _ in 0..nf {
        let nl = r.var()? as usize;
        let name = String::from_utf8(r.bytes(nl)?.to_vec()).map_err(|_| "bad file name")?;
        files.push(FileEntry { name, size: r.var()?, mtime_ms: r.var()?, attrs: r.var()?, stream: r.var()? });
    }
    let ns = r.var()? as usize;
    let mut hdr = Vec::with_capacity(ns.min(1 << 20));
    for _ in 0..ns {
        let method = r.var()?;
        let pl = r.var()? as usize;
        let params = r.bytes(pl)?.to_vec();
        let raw_len = r.var()?;
        let comp_len = r.var()? as usize;
        let crc = r.u32()?;
        hdr.push((method, params, raw_len, comp_len, crc));
    }
    let mut streams = Vec::with_capacity(ns);
    for (method, params, raw_len, comp_len, crc) in hdr {
        let payload = r.bytes(comp_len)?.to_vec();
        streams.push(Stream { method, params, raw_len, crc, payload });
    }
    if r.p != body.len() {
        return Err("trailing data in archive".into());
    }
    Ok((files, streams))
}

#[cfg(test)]
mod crc_tests {
    #[test]
    fn crc32_matches_bytewise() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for n in [0usize, 1, 3, 15, 16, 17, 255, 4096, 100_003] {
            let d: Vec<u8> = (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect();
            assert_eq!(super::crc32(&d), super::crc32_slow(&d), "length {n}");
        }
        assert_eq!(super::crc32(b"123456789"), 0xCBF4_3926);
    }
}

/// One brotli stream of `d` at quality q (window 16 MB, or the data's size if smaller).
pub fn brotli_pack(d: &[u8], q: u32) -> Vec<u8> {
    use std::io::Write;
    let lgwin = (d.len().max(1 << 16).next_power_of_two().trailing_zeros()).clamp(16, 24);
    let mut out = Vec::with_capacity(d.len() / 3 + 64);
    let pg = crate::progress::task(format!("brotli {}", crate::progress::short(d.len() as u64)), d.len() as u64);
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 1 << 16, q, lgwin);
        w.write_all(d).expect("brotli into memory");
    }
    pg.out(d.len() as u64, out.len() as u64);
    out
}

/// Inverse of `brotli_pack`; the length must come out as stored.
pub fn brotli_unpack(payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    struct ProgWrite<'a> {
        out: &'a mut Vec<u8>,
        max: usize,
        pg: &'a crate::progress::Handle,
    }
    impl std::io::Write for ProgWrite<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.out.len().checked_add(buf.len()).is_none_or(|n| n > self.max) {
                return Err(std::io::Error::other("brotli: stream longer than declared"));
            }
            self.out.extend_from_slice(buf);
            self.pg.set(self.out.len() as u64);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let pg = crate::progress::task(format!("brotli {}", crate::progress::short(len as u64)), len as u64);
    let mut out = Vec::with_capacity(cap(len as u64));
    brotli::BrotliDecompress(&mut &payload[..], &mut ProgWrite { out: &mut out, max: len, pg: &pg }).map_err(|e| format!("brotli: {e}"))?;
    if out.len() != len {
        return Err("brotli: wrong length".into());
    }
    Ok(out)
}

/// LZMA2 at `preset` (pure-Rust lzma-rust2; dictionary up to 16 MB, at least the data's size rounded up to a power of
/// two): returns (params = [preset, log2 dictionary], raw LZMA2 payload).
pub fn lzma_pack(d: &[u8], preset: u32) -> (Vec<u8>, Vec<u8>) {
    use std::io::Write;
    let dl = (d.len().max(1 << 16).next_power_of_two().trailing_zeros()).min(24);
    let mut o = lzma_rust2::Lzma2Options::with_preset(preset.min(9));
    o.lzma_options.dict_size = 1 << dl;
    let pg = crate::progress::task(format!("lzma {}", crate::progress::short(d.len() as u64)), d.len() as u64);
    let mut w = lzma_rust2::Lzma2Writer::new(Vec::with_capacity(d.len() / 3 + 64), o);
    for (i, ch) in d.chunks(1 << 16).enumerate() {
        pg.set((i << 16) as u64);
        w.write_all(ch).expect("lzma into memory");
    }
    let out = w.finish().expect("lzma finish");
    pg.out(d.len() as u64, out.len() as u64);
    (vec![preset.min(9) as u8, dl as u8], out)
}

/// Inverse of `lzma_pack`; the length must come out as stored.
pub fn lzma_unpack(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let dl = *params.get(1).ok_or("lzma: no dictionary size")? as u32;
    if dl > 30 {
        return Err("lzma: bad dictionary size".into());
    }
    let pg = crate::progress::task(format!("lzma {}", crate::progress::short(len as u64)), len as u64);
    let mut out = Vec::with_capacity(cap(len as u64));
    let mut r = lzma_rust2::Lzma2Reader::new(payload, 1 << dl, None);
    let mut buf = [0u8; 1 << 16];
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("lzma: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().checked_add(n).is_none_or(|t| t > len) {
            return Err("lzma: wrong length".into());
        }
        out.extend_from_slice(&buf[..n]);
        pg.set(out.len() as u64);
    }
    if out.len() != len {
        return Err("lzma: wrong length".into());
    }
    Ok(out)
}

/// An image (`bpp` bytes a pixel) where half the pixels or more equal the one before: drawn, not photographed (exp
/// 235, dev: photos 3-44 %, screenshots 42-97 %).
fn drawn_image(d: &[u8], bpp: usize) -> bool {
    let bpp = bpp.max(1);
    let n = d.len() / bpp;
    if n < 2 {
        return false;
    }
    let pairs = n - 1;
    let step = (pairs / 65536).max(1);
    let (mut checked, mut same) = (0usize, 0usize);
    let mut i = 0;
    while i < pairs {
        let p = i * bpp;
        checked += 1;
        same += usize::from(d[p..p + bpp] == d[p + bpp..p + 2 * bpp]);
        i += step;
    }
    checked > 0 && same * 2 >= checked
}

/// PPMd order of fastest's text pieces (exp 234, dev: order 6 53.28 %, 8 52.98 %, 10 52.83 %, 12 52.76 % but
/// +0.4 s).
const FASTEST_PPM_ORDER: u8 = 12;

/// Up to five 64 KB samples of `d`, spread from its start to its end (all of it when it is no longer).
fn spread_samples(d: &[u8]) -> impl Iterator<Item = &[u8]> {
    const W: usize = 65536;
    let starts: Vec<usize> = if d.len() <= W { vec![0] } else { (0..5).map(|i| i * (d.len() - W) / 4).collect() };
    starts.into_iter().map(move |p| &d[p..(p + W).min(d.len())])
}

fn count_printable_utf8(w: &[u8]) -> u64 {
    let mut pr = 0u64;
    let mut i = 0;
    while i < w.len() {
        let b = w[i];
        if (32..127).contains(&b) || b == 10 || b == 13 || b == 9 {
            pr += 1;
            i += 1;
        } else if (0xC2..=0xDF).contains(&b) && i + 1 < w.len() && (w[i + 1] & 0xC0) == 0x80 {
            pr += 2;
            i += 2;
        } else if (0xE0..=0xEF).contains(&b)
            && i + 2 < w.len()
            && (w[i + 1] & 0xC0) == 0x80
            && (w[i + 2] & 0xC0) == 0x80
        {
            pr += 3;
            i += 3;
        } else if (0xF0..=0xF4).contains(&b)
            && i + 3 < w.len()
            && (w[i + 1] & 0xC0) == 0x80
            && (w[i + 2] & 0xC0) == 0x80
            && (w[i + 3] & 0xC0) == 0x80
        {
            pr += 4;
            i += 4;
        } else {
            i += 1;
        }
    }
    pr
}

/// A piece that reads as text: 85% of the bytes of its samples (`spread_samples`) are printable ASCII, tabs,
/// line ends or valid UTF-8 multibyte sequences. (Pieces of packed or binary data that pass to PPMd made fastest
/// 40 % slower, exp 234. The first 64 KB alone decided a 4 MB piece: text in front of packed data sent all of it to
/// PPMd, a binary header in front of text sent the text to brotli.)
fn text_like(d: &[u8]) -> bool {
    let (mut n, mut all) = (0u64, 0u64);
    for w in spread_samples(d) {
        n += count_printable_utf8(w);
        all += w.len() as u64;
    }
    all > 0 && n * 100 >= all * 85
}

/// Fastest profile, exp 105: binary data LZMA2 models better than brotli. Up to four 64 KB samples: under 85 %
/// printable (text, source and tars of them go to PPMd or brotli) and order-0 entropy under 7.7 bits (raised from 7.2
/// in exp 276; packed data - JPEG, deflate, FLAC - gains next to nothing from LZMA and is its slow path; exp 236 tried
/// other limits).
fn lzma_suits(d: &[u8]) -> bool {
    let (mut h, mut n, mut pr) = ([0u64; 256], 0u64, 0u64);
    for w in spread_samples(d) {
        pr += count_printable_utf8(w);
        for &b in w {
            h[b as usize] += 1;
        }
        n += w.len() as u64;
    }
    if n == 0 {
        return false;
    }
    let e: f64 = h.iter().filter(|&&c| c > 0).map(|&c| { let q = c as f64 / n as f64; -q * q.log2() }).sum();
    (pr * 1000) < n * 850 && e * 1000.0 < 7700.0
}

/// Fast-engine profiles, exp 108: LZMA2 only where it clearly beats the fast engine on two 256 KB samples (at 1/3 and
/// 2/3). Executables: about even, LZMA much faster; structured binary data (silesia mozilla / sao / x-ray / osdb): the
/// fast engine wins by 10 %+ and keeps them.
fn lzma_beats_fast(d: &[u8], preset: u32) -> bool {
    const W: usize = 256 << 10;
    let starts = [1, 2].map(|k| (d.len() / 3 * k).min(d.len().saturating_sub(W)));
    // up to 384 KB both samples are the same bytes: coded once (both sums halve, the comparison is the same)
    let n = if starts[0] == starts[1] { 1 } else { 2 };
    let (l, f) = std::thread::scope(|sc| {
        let hs: Vec<_> = starts[..n]
            .iter()
            .flat_map(|&at| {
                let s = &d[at..(at + W).min(d.len())];
                [
                    sc.spawn(part(move || crate::progress::quiet(|| (true, lzma_pack(s, preset).1.len())))),
                    sc.spawn(part(move || crate::progress::quiet(|| (false, crate::fast::compress(s, 1, None).1.len())))),
                ]
            })
            .collect();
        let _lent = crate::archive::lend_work_slot();
        hs.into_iter().map(|h| h.join().unwrap()).fold((0usize, 0usize), |(l, f), (is_l, v)| if is_l { (l + v, f) } else { (l, f + v) })
    });
    l < f
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_stream_is_never_written_bigger_than_stored() {
        for v in [0u64, 1, 127, 128, 16383, 16384, 1 << 35, u64::MAX] {
            let mut o = Vec::new();
            super::put_var(&mut o, v);
            assert_eq!(super::var_len(v), o.len(), "{v}");
        }
        // short streams, where the parameters of a coder are as big as what it saves
        let mut x = 0x9E37_79B9u32;
        for n in [1usize, 16, 144, 600] {
            let d: Vec<u8> = (0..n).map(|i| if i % 3 == 0 { (i / 3) as u8 } else { x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223); (x >> 24) as u8 }).collect();
            let s = super::encode_stream(&d);
            let mut w = Vec::new();
            super::ser_stream(&mut w, &s);
            assert_eq!(w.len(), super::written_len(&s));
            assert!(w.len() <= super::written_len_stored(n), "{n} bytes written as {}", w.len());
            assert_eq!(super::decode_stream(&s).unwrap(), d);
        }
    }

    /// A damaged repeat count in a row stream is an error before the rows are copied, not a copy until the memory
    /// runs out.
    #[test]
    fn a_repeat_beyond_the_layout_is_refused() {
        use super::{crc32, put_var, rows_rebuild, ser_stream, Stream, M_ROWS, M_STORED};
        let inner = Stream { method: M_STORED, params: vec![], raw_len: 1, crc: crc32(b"x"), payload: b"x".to_vec() };
        let mut p = Vec::new();
        // rows of 1 byte, 4 rows, 2 runs: 1 kept row, then a repeat far beyond the 3 left
        for v in [1, 4, 2, 1, 1 << 40] {
            put_var(&mut p, v);
        }
        ser_stream(&mut p, &inner);
        let s = Stream { method: M_ROWS, params: vec![], raw_len: 4, crc: 0, payload: p };
        let t = std::time::Instant::now();
        assert!(rows_rebuild(&s).unwrap_err().contains("more rows"));
        assert!(t.elapsed().as_secs() < 5);
    }

    #[test]
    fn drawn_images_are_told_from_photos() {
        let flat: Vec<u8> = (0..30000u32).flat_map(|i| { let c = (i / 100) as u8; [c, c, c] }).collect();
        assert!(super::drawn_image(&flat, 3));
        let noisy: Vec<u8> = (0..90000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
        assert!(!super::drawn_image(&noisy, 3));
        assert!(!super::drawn_image(&[], 3));
    }

    #[test]
    fn text_is_told_from_binary() {
        assert!(super::text_like("A line of plain text.\r\n\tAnd another: déjà vu.\n".repeat(100).as_bytes()));
        let bin: Vec<u8> = (0..70000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
        assert!(!super::text_like(&bin));
        assert!(!super::text_like(&[]));
        // a 4 MB piece is judged over its length, not by its first 64 KB
        let text = "A line of plain text.\r\n\tAnd another: déjà vu.\n".repeat(90_000).into_bytes();
        let noise: Vec<u8> = (0..4u32 << 20).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
        let text_first = [&text[..128 << 10], &noise[..]].concat();
        assert!(!super::text_like(&text_first), "128 KB of text in front of 4 MB of packed data");
        let binary_first = [&noise[..96 << 10], &text[..]].concat();
        assert!(super::text_like(&binary_first), "96 KB of binary in front of 4 MB of text");
        // non-Latin UTF-8 text (Cyrillic, CJK) must classify as text and not go to lzma_suits
        let utf8 = "Привет мир! 日本語のテキストです。Ελληνικά.\n".repeat(2000).into_bytes();
        assert!(super::text_like(&utf8), "multibyte UTF-8 text");
        assert!(!super::lzma_suits(&utf8), "multibyte UTF-8 text must not trigger lzma_suits");
    }
}
