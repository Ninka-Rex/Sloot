//! Find deflate streams (zlib/PDF, zip entries, gzip, PNG IDAT runs) and replace them by their inflated data
//! plus reconstruction info. Every segment is verified (rebuilt and compared) before it is accepted.

pub mod sqlite;
pub mod nls;
pub mod mp4;
pub mod b64;
pub mod csvcol;
pub mod eol;
pub mod gif;
pub mod raster;
pub mod utf16;
pub mod net;
pub mod wdict;
pub mod pym;
pub mod bz2;
pub mod gguf;
pub mod lz4;
pub mod hdf5;
pub mod px16;
pub mod qtlz4;
pub mod bitcode;
pub mod pdfpath;
pub mod psd;
pub mod xzenc;
pub mod sevenenc;
pub mod mcbits;
pub mod tar;
pub mod relzma;
pub mod sevenz;
pub mod wiki;
pub mod deflate;
pub mod exe;
pub mod jpeg;
pub mod lms;
pub mod mp3;
pub mod mp3tab;
pub mod planes;
pub mod png;
pub mod redeflate;
pub mod type1;
pub mod wav;
pub mod flac;
pub mod zstd;
pub mod jbig2;
pub mod palmdoc;
pub mod gitdelta;

pub use exe::{arm64_bl, x86_rel};
use exe::{pe_code_ranges, swap_words};

/// Fixed bits of the x86 recon flags byte (bit 0 = 64-bit code).
const X86_FLAGS: u8 = 6;
use png::*;
use type1::*;
use wav::*;

use crate::container::crc32;
use redeflate::Rd;

pub struct Seg {
    pub pos: usize,
    pub clen: usize,
    pub plain: Vec<u8>,
    pub recon: Vec<u8>,
    pub hint: Option<(u32, u8)>,      // plain is an 8-bit raster: (bytes per row, channels)
}

const MAX_OUT: usize = 1 << 28;
thread_local!(static LAST: std::cell::Cell<(usize, usize, u8, u8)> = const { std::cell::Cell::new((0, 0, 0, 0)) });
const MIN_CLEN: usize = 24;

fn adler32(d: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for ch in d.chunks(5552) {
        for &x in ch {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

thread_local! {
    /// Set while scanning a file whose streams are worth inflating whatever they expand to (Minecraft region files:
    /// every chunk is a zlib stream of sparse block arrays, 20-30x).
    static NOCAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What the buffer being scanned does with its small `.xz` streams (`small_xz`).
    static SMALL_XZ: std::cell::Cell<SmallXz> = const { std::cell::Cell::new(SmallXz::Judge) };
    /// When set by `find_streaming`, image segments >= 1 MB are encoded as they are discovered and their raw pixel
    /// buffers dropped immediately, keeping peak RAM bounded on huge Substance / texture containers.
    static STREAM_CODED: std::cell::RefCell<Option<std::collections::HashMap<usize, crate::container::Stream>>> = const { std::cell::RefCell::new(None) };
}

fn stream_img(seg: &mut Seg) {
    let Some(h) = seg.hint else { return };
    if seg.plain.len() < 1 << 20 {
        return;
    }
    let active = STREAM_CODED.with(|c| c.borrow().is_some());
    if !active {
        return;
    }
    let raw = std::mem::take(&mut seg.plain);
    crate::progress::resized(0, raw.len() as u64);
    let saved = STREAM_CODED.with(|c| c.borrow_mut().take());
    let coded = crate::container::encode_stream_h(&raw, crate::container::MAX_DEPTH, Some(h));
    drop(raw);
    STREAM_CODED.with(|c| {
        let mut m = saved.unwrap();
        m.insert(seg.pos, coded);
        *c.borrow_mut() = Some(m);
    });
}

/// A buffer holding at least this many `.xz` streams is a container of small blocks (a squashfs filesystem has tens
/// of thousands) ...
const XZ_MANY: usize = 64;
/// ... and its streams under this size are not judged one by one: each trial codes a block alone with a cold model,
/// which cannot see what the blocks give together, and refused 1,167 of 1,169 on slices of a Linux install image
/// (~97 % of the scan's time). `high` takes them all (15 to 50 % smaller than leaving them, exp 242); the quicker
/// profiles leave them packed (0.4 % larger on a 120 MB slice than the trials gave, in a seventieth of the time).
const XZ_SMALL: usize = 1 << 20;

/// What to do with the small `.xz` streams of a buffer.
#[derive(Clone, Copy, PartialEq)]
enum SmallXz {
    /// Few of them: each is judged like any stream.
    Judge,
    /// fast and normal: they stay packed.
    Leave,
    /// medium: only those that liblzma's encoder made (their plain data gives them back, exp 243).
    Exact,
    /// high: all of them.
    Take,
}

/// The rule for `data`: `Judge` unless it holds many `.xz` streams (and always under `ultra`).
fn small_xz(data: &[u8]) -> SmallXz {
    let k = crate::knobs::cfg();
    let many = || data.iter().enumerate().filter(|&(i, &b)| b == 0xfd && data[i..].starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])).take(XZ_MANY).count() == XZ_MANY;
    if (k.fast == 0 && k.lz.is_none()) || !many() {
        SmallXz::Judge
    } else if k.fast == 2 && k.lz.is_none() {
        SmallXz::Take
    } else if k.fast == 1 && k.lz.is_none() {
        SmallXz::Exact
    } else {
        SmallXz::Leave
    }
}

/// Speed profiles (knob dxmax): a deflate stream that expands more than dxmax times is left compressed. Highly
/// compressible streams (screenshots: 100x) cost the most to re-deflate exactly and to model after inflating.
/// Text-like inflated data (XML, HTML, PDF content) models far better than pixels and is not capped: Office XML
/// often expands 20-50x.
fn expansion_ok(used: usize, plain: &[u8]) -> bool {
let m = crate::knobs::cfg().unpack_limit;
    if m == 0 || NOCAP.with(|c| c.get()) || plain.len() <= used.saturating_mul(m) {
        return true;
    }
    let step = (plain.len() / 4096).max(1);
    let (mut n, mut txt) = (0usize, 0usize);
    for &b in plain.iter().step_by(step) {
        n += 1;
        txt += (b == 9 || b == 10 || b == 13 || (32..127).contains(&b)) as usize;
    }
// text is never capped
    txt * 100 >= n * 95
}

// ---- the scan's memory: zip bombs ----
//
// Every stream a scan opens keeps its unpacked data until the scan is done. `deflate::MAX_RATIO` stops the streams that
// expand the most, but many streams just under it still add up: 400 entries of 100 MB make 40 GB. So the scan counts
// what it holds, across all its workers, and past `scan_cap` it stops opening streams: the rest of the data stays
// packed, which is always correct. (A file that comes near the cap is not a normal one; with it, which streams are
// opened can depend on how the workers happened to run. The archive is valid either way.)
//
// The count belongs to one outermost scan (one file, with the scans of the files found inside it): files unwrapped
// side by side each have their own. (It was one count for the whole process, cleared only when no scan was running:
// with four files always in progress it added up over the whole batch, and 30 PDFs of 20 MB of text each kept 9 MB
// packed under threads=1, +4.9 %.)

/// Unpacked bytes held by the scan this thread works for, over all its workers (`ScanGuard`).
type Held = std::sync::Arc<std::sync::atomic::AtomicU64>;

thread_local! {
    static HELD: std::cell::RefCell<Option<Held>> = const { std::cell::RefCell::new(None) };
}
/// The cap's message is given once per run.
static CAP_TOLD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A scan in progress on this thread: the outermost one starts a count of its own; a scan inside it (of the contents
/// of a file found in the file) adds to the same count.
struct ScanGuard {
    held: Held,
    outer: bool,
}

impl ScanGuard {
    fn enter() -> Self {
        HELD.with(|h| {
            let mut h = h.borrow_mut();
            match &*h {
                Some(held) => ScanGuard { held: held.clone(), outer: false },
                None => {
                    let held = Held::default();
                    *h = Some(held.clone());
                    ScanGuard { held, outer: true }
                }
            }
        })
    }

    /// Run `f` (on a worker thread) as part of this scan: what it finds counts here.
    fn work<R>(&self, f: impl FnOnce() -> R) -> R {
        let before = HELD.with(|h| h.borrow_mut().replace(self.held.clone()));
        let r = f();
        HELD.with(|h| *h.borrow_mut() = before);
        r
    }
}

impl Drop for ScanGuard {
    fn drop(&mut self) {
        if self.outer {
            HELD.with(|h| *h.borrow_mut() = None);
        }
    }
}

/// The most unpacked data a scan of `len` bytes holds: 16 times the data (a whole file that unpacks to more than that
/// is not an ordinary one: Office files and PDFs reach 5 to 10, game worlds 20 to 30 for their chunks only), 512 MB at
/// least, and never more than a quarter of the memory budget (the blocks made of it are copied, and then coded).
fn scan_cap(len: usize) -> u64 {
    let wanted = (len as u64).saturating_mul(16).max(512 << 20);
    let floor = (512 << 20).min(crate::archive::mem_cap() / 4).max(16 << 20);
    wanted.min((crate::archive::mem_budget() / 4).max(floor))
}

/// Add what a scan worker has found since the last call, and say whether the scan holds more than `cap` now
/// (`scan_cap`, taken once per scan: this runs at every byte, on every worker). Nothing found since: the shared
/// figure is only read. (Each call took the live memory budget's lock and added to the shared figure: 20 workers
/// scanning 47 MB took 9 s where one took 2.)
fn held_too_much(held: &Held, out: &[Seg], counted: &mut usize, cap: u64) -> bool {
    use std::sync::atomic::Ordering::{Relaxed, SeqCst};
    let held = if *counted == out.len() {
        held.load(Relaxed)
    } else {
        let new: u64 = out[*counted..].iter().map(|s| s.plain.len() as u64).sum();
        *counted = out.len();
        held.fetch_add(new, SeqCst) + new
    };
    let over = held > cap;
    if over && !CAP_TOLD.swap(true, SeqCst) {
        eprintln!("sloot: this data unpacks to more than {} MB, so the rest of it is kept packed", cap >> 20);
    }
    over
}

fn zlib_hdr_ok(a: u8, b: u8) -> bool {
    a & 0x0f == 8 && a >> 4 <= 7 && ((a as u32) << 8 | b as u32) % 31 == 0 && b & 0x20 == 0
}

/// Scan memory of the last rejected `try_zlib_p` block chain, so false starts that land on an already-walked
/// byte-aligned block start do not re-inflate the tail.
#[derive(Default)]
struct ZlibRejected {
    blocks: Vec<(usize, usize)>,
    why: ZlibFail,
}

#[derive(Default)]
enum ZlibFail {
    #[default]
    None,
    InflateErr,
    Adler { expected: u32, suffix_adler: Vec<u32> },
}

fn adler32_suffixes(plain: &[u8], blocks: &[(usize, usize)]) -> Vec<u32> {
    let mut out = vec![0u32; blocks.len()];
    let mut bi = blocks.len();
    while bi > 0 && blocks[bi - 1].1 == plain.len() {
        bi -= 1;
        out[bi] = 1;
    }
    let (mut sum, mut wsum, mut m) = (0u64, 0u64, 0u64);
    for t in (0..plain.len()).rev() {
        m += 1;
        let x = plain[t] as u64;
        sum = (sum + x) % 65521;
        wsum = (wsum + m * x) % 65521;
        while bi > 0 && blocks[bi - 1].1 == t {
            bi -= 1;
            let a = (1 + sum) % 65521;
            let b = (m + wsum) % 65521;
            out[bi] = ((b << 16) | a) as u32;
        }
    }
    out
}

/// Parse a zlib stream at `data[i..]`, reusing `memo` across calls on the same `data`.
fn try_zlib_p_at(data: &[u8], i: usize, memo: &mut ZlibRejected) -> Option<(usize, deflate::Parsed, Vec<u8>)> {
    let z = &data[i..];
    if z.len() < 8 || !zlib_hdr_ok(z[0], z[1]) {
        return None;
    }
    if let Ok(k) = memo.blocks.binary_search_by_key(&(i + 2), |b| b.0) {
        if k > 0 {
            match &memo.why {
                ZlibFail::None => {}
                ZlibFail::InflateErr => return None,
                ZlibFail::Adler { expected, suffix_adler } if suffix_adler[k] != *expected => return None,
                ZlibFail::Adler { .. } => {}
            }
        }
    }
    let (p, mut trace) = match deflate::inflate_traced(&z[2..], MAX_OUT) {
        Ok(v) => v,
        Err(mut trace) => {
            if !trace.hit_cap && trace.block_bytes.len() > 1 {
                trace.block_bytes.iter_mut().for_each(|b| b.0 += i + 2);
                *memo = ZlibRejected { blocks: trace.block_bytes, why: ZlibFail::InflateErr };
            }
            return None;
        }
    };
    let end = 2 + p.used;
    if end + 4 > z.len() {
        if !trace.hit_cap && trace.block_bytes.len() > 1 {
            trace.block_bytes.iter_mut().for_each(|b| b.0 += i + 2);
            *memo = ZlibRejected { blocks: trace.block_bytes, why: ZlibFail::InflateErr };
        }
        return None;
    }
    let ad = u32::from_be_bytes(z[end..end + 4].try_into().unwrap());
    if ad != adler32(&p.plain) {
        if !trace.hit_cap && trace.block_bytes.len() > 1 {
            let suffix_adler = adler32_suffixes(&p.plain, &trace.block_bytes);
            trace.block_bytes.iter_mut().for_each(|b| b.0 += i + 2);
            *memo = ZlibRejected { blocks: trace.block_bytes, why: ZlibFail::Adler { expected: ad, suffix_adler } };
        }
        return None; // not a real zlib stream (or damaged): leave it alone
    }
    if !expansion_ok(p.used, &p.plain) {
        return None;
    }
    let (d, st) = redeflate::describe(&p, (z[0] >> 4) + 8);
    LAST.with(|l| l.set((st.toks, st.misses, st.cfg.level, st.cfg.mem)));
    let mut r = vec![z[0], z[1]];
    r.extend_from_slice(&d);
    Some((end + 4, p, r))
}

/// Parse a zlib stream at z; returns (bytes used, parsed deflate stream, recon-without-kind).
fn try_zlib_p(z: &[u8]) -> Option<(usize, deflate::Parsed, Vec<u8>)> {
    try_zlib_p_at(z, 0, &mut ZlibRejected::default())
}

fn try_raw_p(z: &[u8]) -> Option<(usize, deflate::Parsed, Vec<u8>)> {
    let p = deflate::inflate(z, MAX_OUT).ok()?;
    if !expansion_ok(p.used, &p.plain) {
        return None;
    }
    let (d, st) = redeflate::describe(&p, 15);
    LAST.with(|l| l.set((st.toks, st.misses, st.cfg.level, st.cfg.mem)));
    Some((p.used, p, d))
}

/// Rebuild many segments (plain, recon) on all cores; results in order. Re-deflating is the slow part of unpacking
/// a PDF or zip with hundreds of streams, and the segments are independent.
pub fn rebuild_all(items: &[(&[u8], &[u8])]) -> Vec<Result<Vec<u8>, ()>> {
    let n = items.len();
    let threads = crate::knobs::threads().min(n);
    if threads <= 1 || items.iter().map(|(p, _)| p.len()).sum::<usize>() < 1 << 16 {
        return items.iter().map(|(p, r)| rebuild(p, r)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = std::sync::Mutex::new((0..n).map(|_| Err(())).collect::<Vec<Result<Vec<u8>, ()>>>());
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= n {
                    break;
                }
                let v = rebuild(items[i].0, items[i].1);
                out.lock().unwrap()[i] = v;
            });
        }
    });
    out.into_inner().unwrap()
}

/// Rebuilds already done while packing (exp 228): the hash of a segment's plain and recon bytes -> the hash and length
/// of what they rebuilt. A stream is rebuilt when it is found (to accept it) and again in the whole-file check after
/// unwrapping; the check looks its streams up here and compares the remembered hash with the file's own bytes at that
/// spot (`implode_check`), and rebuilds only where that fails. Rebuilding is a fixed function of plain and recon, so
/// this is the same check without doing the work twice (about 1 s of 9 for fastest on dev). Off while unpacking.
static REBUILT: std::sync::Mutex<Option<std::collections::HashMap<[u8; 32], ([u8; 16], usize)>>> = std::sync::Mutex::new(None);
static REBUILT_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Remember rebuilds from now on (packing).
pub fn remember_rebuilds() {
    REBUILT.lock().unwrap().get_or_insert_with(Default::default);
    REBUILT_ON.store(true, std::sync::atomic::Ordering::Release);
}

fn rebuilt_key(plain: &[u8], recon: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update((plain.len() as u64).to_le_bytes());
    h.update(plain);
    h.update(recon);
    h.finalize().into()
}

/// SHA-256 cut to 128 bits: data cannot be built to match a different rebuild.
pub fn rebuilt_hash(d: &[u8]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    Sha256::digest(d)[..16].try_into().unwrap()
}

/// What `plain` and `recon` rebuilt before (its hash and length), if they were rebuilt while packing.
pub fn rebuilt_before(plain: &[u8], recon: &[u8]) -> Option<([u8; 16], usize)> {
    if !REBUILT_ON.load(std::sync::atomic::Ordering::Acquire) {
        return None;
    }
    let k = rebuilt_key(plain, recon);
    REBUILT.lock().unwrap().as_ref().and_then(|m| m.get(&k).copied())
}

fn record_rebuilt(plain: &[u8], recon: &[u8], out: &[u8]) {
    if REBUILT_ON.load(std::sync::atomic::Ordering::Acquire) {
        let (k, h) = (rebuilt_key(plain, recon), rebuilt_hash(out));
        if let Some(m) = REBUILT.lock().unwrap().as_mut() {
            if m.len() >= 1 << 20 {
                m.clear(); // (a bound on memory: only a lookup is lost)
            }
            m.insert(k, (h, out.len()));
        }
    }
}

/// Rebuild the original bytes of one segment.
pub fn rebuild(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    let out = rebuild_once(plain, recon)?;
    record_rebuilt(plain, recon, &out);
    Ok(out)
}

fn wrap_png_idat(z: &[u8], lens: &[usize]) -> Result<Vec<u8>, ()> {
    if lens.iter().sum::<usize>() != z.len() {
        return Err(());
    }
    let mut o = Vec::with_capacity(z.len() + 12 * lens.len());
    let mut q = 0;
    for &l in lens {
        o.extend_from_slice(&(l as u32).to_be_bytes());
        let st = o.len();
        o.extend_from_slice(b"IDAT");
        o.extend_from_slice(&z[q..q + l]);
        let c = crc32(&o[st..]);
        o.extend_from_slice(&c.to_be_bytes());
        q += l;
    }
    Ok(o)
}

fn read_png_lens(r: &mut Rd) -> Result<Vec<usize>, ()> {
    let n = r.var()? as usize;
    let mut lens = Vec::with_capacity(n.min(1 << 16));
    for _ in 0..n {
        lens.push(r.var()? as usize);
    }
    Ok(lens)
}

fn rebuild_once(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    let kind = *recon.first().ok_or(())?;
    match kind {
        // outlined-text content stream: coordinates back to absolute, then the wrapped segment's own rebuild (never
        // another 35: `pdfpath::wrap` wraps a segment once. Kinds that hold another recipe (35, 4) refuse their own
        // kind inside, so a crafted chain cannot recurse until the stack runs out)
        35 if recon.get(1) == Some(&35) => Err(()),
        35 => rebuild(&crate::precomp::pdfpath::unwrap(plain).ok_or(())?, &recon[1..]),
        // git pack delta (exp 332): the delta from its instructions and inserted bytes, then the zlib or deflate
        // stream it wraps (only those: never another wrapper)
        45 => {
            let (delta, inner) = crate::precomp::gitdelta::unwrap(plain, &recon[1..]).ok_or(())?;
            if !matches!(inner.first(), Some(0) | Some(1)) {
                return Err(());
            }
            rebuild(&delta, inner)
        }
        0 => redeflate::rebuild(plain, &recon[1..]),
        1 => rebuild_zlib(plain, &recon[1..]),
        2 => {
            let mut r = Rd { b: recon, p: 1 };
            let lens = read_png_lens(&mut r)?;
            let z = rebuild_zlib(plain, &recon[r.p..])?;
            wrap_png_idat(&z, &lens)
        }
        3 => Ok(plain.to_vec()),
        8 => crate::precomp::jpeg::rebuild(plain, &recon[1..]).ok_or(()),
        11 => crate::precomp::mp3::rebuild(plain).ok_or(()),
        14 => crate::precomp::sqlite::rebuild(plain, &recon[1..]).ok_or(()),
        15 => crate::precomp::nls::rebuild(plain, &recon[1..]).ok_or(()),
        16 => crate::precomp::mp4::rebuild(plain, &recon[1..]).ok_or(()),
        42 => crate::precomp::mp4::rebuild_v2(plain, &recon[1..]).ok_or(()),
        17 => crate::precomp::eol::rebuild(plain, &recon[1..]).ok_or(()),
        18 => crate::precomp::net::rebuild(plain, &recon[1..]).ok_or(()),
        19 => crate::precomp::wdict::rebuild(plain, &recon[1..]).ok_or(()),
        20 => crate::precomp::pym::rebuild(plain, recon),
        36 => crate::precomp::tar::rebuild(plain, recon),
        22 => crate::precomp::wiki::rebuild(plain, recon),
        23 => crate::precomp::utf16::rebuild(plain, recon).ok_or(()),
        24 => crate::precomp::b64::rebuild(plain, recon).ok_or(()),
        37 => crate::precomp::flac::inverse(plain, recon).ok_or(()),
        39 => crate::precomp::planes::rebuild(plain).ok_or(()),
        40 => crate::precomp::relzma::rebuild(plain, recon),
        41 => crate::precomp::csvcol::rebuild(plain, recon).ok_or(()),
        43 => crate::precomp::zstd::rebuild(plain, recon),
        44 => crate::precomp::palmdoc::rebuild(plain, recon).ok_or(()),
        25 => crate::precomp::raster::aiff_rebuild(plain, recon).ok_or(()),
        26 => crate::precomp::gif::rebuild(plain, recon).ok_or(()),
        28 => crate::precomp::mcbits::rebuild(plain, recon).ok_or(()),
        29 => crate::precomp::bz2::rebuild(plain, recon).ok_or(()),
        30 => crate::precomp::gguf::rebuild(plain, recon).ok_or(()),
        31 => crate::precomp::psd::rebuild(plain, recon).ok_or(()),
        32 => crate::precomp::hdf5::rebuild(plain, recon).ok_or(()),
        33 => crate::precomp::qtlz4::rebuild(plain, recon).ok_or(()),
        34 => crate::precomp::bitcode::rebuild(plain, recon).ok_or(()),
        9 => {
            let mut d = plain.to_vec();
            t1_charstrings(&mut d, true);
            t1_crypt(&mut d, 55665, true);
            Ok(d)
        }
        12 => {
            let mut r = Rd { b: recon, p: 1 };
            let rva = r.var()? as u32;
            let mut d = plain.to_vec();
            swap_words(&mut d);
            arm64_bl(&mut d, rva, false);
            Ok(d)
        }
        10 => {
            let (ch, bps) = (*recon.get(1).ok_or(())? as usize, *recon.get(2).ok_or(())? as usize);
            pcm_lms(plain, ch, bps, false).ok_or(())
        }
        13 => {
            // x86 code section: CALL / JMP / Jcc and RIP-relative operands made absolute: [13][rva varint][flags],
            // flags: 1 = 64-bit code, plus X86_FLAGS
            let mut r = Rd { b: recon, p: 1 };
            let rva = r.var()? as u32;
            let mut d = plain.to_vec();
            let fl = *recon.get(r.p).ok_or(())?;
            if fl & !1 != X86_FLAGS {
                return Err(());
            }
            x86_rel(&mut d, rva, fl & 1 == 1, false);
            Ok(d)
        }
        4 => {
            // [4][bpp][rowbytes varint][filter byte per row][kind-2 recon]; plain = unfiltered pixels
            let mut r = Rd { b: recon, p: 1 };
            let bpp = r.u8()? as usize;
            let rb = r.var()? as usize;
            if rb == 0 || plain.len() % rb != 0 {
                return Err(());
            }
            let h = plain.len() / rb;
            let f = r.bytes(h)?;
            // (the wrapped recipe is a zlib or PNG stream's, never another 4 or a 35)
            if matches!(recon.get(r.p), Some(&4 | &35)) {
                return Err(());
            }
            let filtered = png_refilter(plain, f, rb, bpp).ok_or(())?;
            rebuild(&filtered, &recon[r.p..])
        }
        _ => Err(()),
    }
}

fn rebuild_zlib(plain: &[u8], r: &[u8]) -> Result<Vec<u8>, ()> {
    if r.len() < 2 {
        return Err(());
    }
    let mut o = vec![r[0], r[1]];
    o.extend_from_slice(&redeflate::rebuild(plain, &r[2..])?);
    o.extend_from_slice(&adler32(plain).to_be_bytes());
    Ok(o)
}

fn accept(data: &[u8], pos: usize, clen: usize, plain: Vec<u8>, recon: Vec<u8>, out: &mut Vec<Seg>) -> bool {
    accept_h(data, pos, clen, plain, recon, out, None)
}

fn wrap_zlib_from_raw(plain: &[u8], raw_deflate: &[u8], r: &[u8]) -> Result<Vec<u8>, ()> {
    if r.len() < 2 {
        return Err(());
    }
    let mut o = Vec::with_capacity(2 + raw_deflate.len() + 4);
    o.extend_from_slice(&r[..2]);
    o.extend_from_slice(raw_deflate);
    o.extend_from_slice(&adler32(plain).to_be_bytes());
    Ok(o)
}

fn verify_deflate_recon(raw_deflate: &[u8], filtered_plain: &[u8], plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    match *recon.first().ok_or(())? {
        0 => Ok(raw_deflate.to_vec()),
        1 => wrap_zlib_from_raw(filtered_plain, raw_deflate, &recon[1..]),
        2 => {
            let mut r = Rd { b: recon, p: 1 };
            let lens = read_png_lens(&mut r)?;
            let z = wrap_zlib_from_raw(filtered_plain, raw_deflate, &recon[r.p..])?;
            wrap_png_idat(&z, &lens)
        }
        4 => {
            let mut r = Rd { b: recon, p: 1 };
            let bpp = r.u8()? as usize;
            let rb = r.var()? as usize;
            if rb == 0 || plain.len() % rb != 0 {
                return Err(());
            }
            let h = plain.len() / rb;
            let f = r.bytes(h)?;
            let refiltered = png_refilter(plain, f, rb, bpp).ok_or(())?;
            if refiltered != filtered_plain {
                return Err(());
            }
            verify_deflate_recon(raw_deflate, filtered_plain, &refiltered, &recon[r.p..])
        }
        _ => Err(()),
    }
}

/// Fast accept for a deflate/zlib/PNG segment whose `Parsed` tokens were just obtained by inflating & describing:
/// encodes from `parsed` directly instead of running `redeflate::Emu` a second time.
fn accept_deflate(data: &[u8], pos: usize, clen: usize, parsed: &deflate::Parsed, plain: Vec<u8>, recon: Vec<u8>, out: &mut Vec<Seg>, hint: Option<(u32, u8)>) -> bool {
    if clen < MIN_CLEN {
        return false;
    }
    crate::precomp::relzma::clear_last_chunks();
    let (toks, misses, ..) = LAST.with(|l| l.get());
    if misses * 200 > toks && !worth_expanding(&data[pos..pos + clen], &plain, &recon, hint) {
        return false;
    }
    let Ok(raw_deflate) = deflate::encode_parts(&parsed.plain, &parsed.toks, &parsed.blocks, parsed.pad, parsed.pad_bits) else {
        return false;
    };
    let Ok(built) = verify_deflate_recon(&raw_deflate, &parsed.plain, &plain, &recon) else {
        return false;
    };
    if built == data[pos..pos + clen] {
        debug_assert_eq!(rebuild(&plain, &recon).as_deref(), Ok(&data[pos..pos + clen]));
        record_rebuilt(&plain, &recon, &built);
        out.push(Seg { pos, clen, plain, recon, hint });
        true
    } else {
        false
    }
}

fn accept_h(data: &[u8], pos: usize, clen: usize, plain: Vec<u8>, recon: Vec<u8>, out: &mut Vec<Seg>, hint: Option<(u32, u8)>) -> bool {
    if clen < MIN_CLEN {
        return false;
    }
    let (toks, misses, ..) = LAST.with(|l| l.get());
    if misses * 200 > toks && !worth_expanding(&data[pos..pos + clen], &plain, &recon, hint) {
        return false;
    }
    let rb = rebuild(&plain, &recon);
    match rb {
        Ok(b) if b == data[pos..pos + clen] => {
            out.push(Seg { pos, clen, plain, recon, hint });
            true
        }
        _ => false,
    }
}

/// For streams the zlib emulator predicts poorly: is CM(plain) + CM(recon) smaller than CM(raw deflate bytes)?
/// Estimated on a contiguous prefix (up to 1 MB of plain and the same fraction of raw and recon) with the small `lite`
/// model on both sides: the exact answer needed full model passes over e.g. 15-30 MB of inflated PNG/PDF pixels.
/// Only the choice to expand depends on it, never correctness.
fn worth_expanding(raw: &[u8], plain: &[u8], recon: &[u8], hint: Option<(u32, u8)>) -> bool {
    // exp 180: after three equal answers for streams of the same shape (unpacked size and geometry) in one scan,
    // the answer is reused: an animated PNG's 23 alike frames each cost a 1 MB main-model estimate under ultra
    // (16 s on one core while the others idled). The memo is cleared at the start of every scan (`memo_clear`),
    // so a choice depends only on the data scanned, not on which thread ran it.
    // only in data scanned in one pass whatever the thread count (under 512 KB: `scan_all` cuts at least two 256 KB
    // chunks), so a choice never depends on how the scan was split (external review, exp 180)
    let key = (hint, plain.len());
    if !MEMO_ON.with(|m| m.get()) {
        return worth_expanding_est(raw, plain, recon, hint);
    }
    if let Some(v) = MEMO.with(|m| m.borrow().iter().find(|e| e.0 == key && e.2 >= 3).map(|e| e.1)) {
        return v;
    }
    let v = worth_expanding_est(raw, plain, recon, hint);
    MEMO.with(|m| {
        let mut m = m.borrow_mut();
        match m.iter_mut().find(|e| e.0 == key) {
            Some(e) if e.1 == v => e.2 += 1,
            Some(e) => *e = (key, v, 1),
            None => m.push((key, v, 1)),
        }
    });
    v
}

thread_local! {
    /// The memo is used in this scan (the data scanned is under 512 KB).
    static MEMO_ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// (shape, answer, times in a row) of `worth_expanding` in the current scan.
    static MEMO: std::cell::RefCell<Vec<((Option<(u32, u8)>, usize), bool, u32)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn memo_clear() {
    MEMO.with(|m| m.borrow_mut().clear());
}

fn worth_expanding_est(raw: &[u8], plain: &[u8], recon: &[u8], hint: Option<(u32, u8)>) -> bool {
    use crate::model::Params;
    let fast = crate::knobs::cfg().fast;
    // (the LZ profiles can look at more: their estimate runs at tens of MB/s. Pixels for the sample coder are judged
    // on 1 MB, not 256 KB (exp 231): the top rows of a screenshot (a title bar) said a 16 MB image was not worth
    // unpacking, and fastest left PNGs as they were that fast codes to a third; dev 54.99 -> 54.88 %, same time.
    // Pixels for the fast engine (fast, normal) stay at 256 KB: 1 MB was -0.09 points for 6 % more time.)
    let lz = crate::knobs::cfg().lz.map_or(0, |l| l.level);
    let cap: usize = match () {
        _ if fast > 0 => 256 << 10,
        _ if lz > 0 && hint.is_none() => 16 << 20,
        _ if lz > 0 && !crate::pix::takes(hint) => 256 << 10,
        _ => 1 << 20,
    };
    let f = (cap as f64 / plain.len().max(1) as f64).min(1.0);
    let unit = hint.map(|(s, _)| s.max(1) as usize).unwrap_or(1);
    let pl = ((plain.len() as f64 * f) as usize / unit * unit).max(unit.min(plain.len()));
    let raw_prefix = if pl < plain.len() { crate::precomp::relzma::last_prefix_raw(pl) } else { None };
    let (rw, rc) = (raw_prefix.unwrap_or_else(|| ((raw.len() as f64 * f) as usize).max(1)).min(raw.len()), ((recon.len() as f64 * f) as usize).min(recon.len()));
    // trial codings only: kept out of the progress totals and the live ratio (`quiet`); counted, 256 KB samples of
    // pixels coding to ~2 KB showed in the GUI as compression ratios far over 100 % at the start of a job
    let c_est = |d: &[u8], img: Option<(u32, u8)>| -> f64 {
        if d.is_empty() {
            return 0.0;
        }
        // what goes to the sample coder (tens of MB/s) is estimated by it too
        if let Some(p) = crate::pix::params_for(img, d.len()).filter(|_| crate::pix::takes(img)) {
            if let Ok(v) = crate::pix::compress(&crate::pix::for_estimate(p), d) {
                return v.len() as f64 * 8.0;
            }
        }
        if fast > 0 || lz > 0 {
            // speed / LZ profiles: estimated by the engine that will code it (pixels go to the fast engine in both)
            let im = img.filter(|&(st, ch)| st > 0 && (1..=4).contains(&ch)).map(|(st, ch)| (st as usize, ch as usize));
            if fast == 0 && im.is_none() {
                return crate::lz::compress(d, 0).1.len() as f64 * 8.0;
            }
            // pixels at the level that will code them (exp 176: image model v2 exists at level 2 only; level 1
            // underrated unwrapping photos by ~30 %)
            let lv = if im.is_some() { fast.clamp(1, 2) } else { 1 };
            return crate::fast::compress(d, lv, im).1.len() as f64 * 8.0;
        }
        let mut p = Params::for_len(d.len());
        p.img = img;
        p.lite = true;
        crate::cm::code_length(d, p)
    };
    // preparing a batch, the trials do not wait for the coders' slots either (`archive::unslotted`); the flag is per
    // thread, so the trials run on a second thread below take it from here. Inside a block's coding they count with
    // the coders as before
    let un = crate::archive::in_unslotted();
    let free = |g: &dyn Fn() -> f64| -> f64 { if un { crate::archive::unslotted(g) } else { g() } };
    let c = |d: &[u8], img: Option<(u32, u8)>| -> f64 { crate::progress::quiet(|| free(&|| c_est(d, img))) };
    // Fast prefilter for the main model: only invoke the expensive single-threaded lite CM estimator in the
    // 0.85..=1.15 borderline ratio band so large PDF/compressed expansions do not stall at 1 core.
    if fast == 0 && lz == 0 && plain.len() >= (16 << 10) {
        let f_est = |d: &[u8], img: Option<(u32, u8)>| -> usize {
            if d.is_empty() {
                return 0;
            }
            let im = img.filter(|&(st, ch)| st > 0 && (1..=4).contains(&ch)).map(|(st, ch)| (st as usize, ch as usize));
            crate::progress::quiet(|| free(&|| crate::fast::compress(d, 1, im).1.len() as f64)) as usize
        };
        let (fa, fb) = std::thread::scope(|sc| {
            let h = crate::knobs::paced(sc.spawn(|| f_est(&raw[..rw], None)));
            (f_est(&plain[..pl], hint) + f_est(&recon[..rc], None), h.join().unwrap())
        });
        if fb > 0 && fa * 100 < fb * 85 {
            return true;
        }
        if fb > 0 && fa * 100 > fb * 115 {
            return false;
        }
    }
    let (a, b) = std::thread::scope(|sc| {
        let h = crate::knobs::paced(sc.spawn(|| c(&raw[..rw], None)));
        (c(&plain[..pl], hint) + c(&recon[..rc], None), h.join().unwrap())
    });
    a < b * 0.98
}

pub fn find(data: &[u8]) -> Vec<Seg> {
    find_r(data, false)
}

/// Like `find`, but encodes image segments (>= 1 MB) as they are discovered and drops their raw pixel buffers
/// immediately, returning `(segs, precoded_by_pos)` so multi-GB texture containers never hold all raw pixels at once.
pub fn find_streaming(data: &[u8]) -> (Vec<Seg>, std::collections::HashMap<usize, crate::container::Stream>) {
    find_inner(data, false, true)
}

/// Does `data` start like a sloot archive or stream (settings header, packed settings or the bare format)?
pub(crate) fn is_sloot(data: &[u8]) -> bool {
    data.starts_with(b"SLR") || data.starts_with(b"SLZ") || data.starts_with(b"SLT\x02")
}

/// `report`: scanned bytes go to the progress line (the unwrapping stage of a folder archive).
pub fn find_r(data: &[u8], report: bool) -> Vec<Seg> {
    find_inner(data, report, false).0
}

fn find_inner(data: &[u8], report: bool, stream_imgs: bool) -> (Vec<Seg>, std::collections::HashMap<usize, crate::container::Stream>) {
    // a sloot archive is left as it is: what it holds is compressed (or encrypted) by sloot already
    if is_sloot(data) {
        if report {
            crate::progress::scanned(data.len() as u64);
        }
        return (Vec::new(), std::collections::HashMap::new());
    }
    memo_clear();
    MEMO_ON.with(|m| m.set(data.len() < 512 << 10));
    let n = data.len();
    let whole = |v: Vec<Seg>| {
        if report {
            crate::progress::scanned(n as u64);
        }
        (v, std::collections::HashMap::new())
    };
    // transforms of the whole file; the nested scan of the plain does the rest: MediaWiki dump (kind 22), tar
    // archive (36), class-coded word dictionary (19, large texts; knob dictionary), .NET metadata tables (18, in place)
    type Whole = fn(&[u8]) -> Option<(Vec<u8>, Vec<u8>)>;
    let wdict: Whole = crate::precomp::wdict::analyse;
    let forms: [Option<Whole>; 4] = [
        Some(crate::precomp::wiki::analyse),
        Some(crate::precomp::tar::analyse),
        crate::knobs::cfg().dictionary.then_some(wdict),
        Some(crate::precomp::net::analyse),
    ];
    for f in forms.into_iter().flatten() {
        if let Some((plain, recon)) = f(data) {
            if rebuild(&plain, &recon).map(|b| b == data).unwrap_or(false) {
                return whole(vec![Seg { pos: 0, clen: n, plain, recon, hint: None }]);
            }
        }
    }
    let mut code = pe_code_ranges(data);
    if code.is_empty() {
        code = crate::precomp::raster::elf_code_ranges(data);
    }
    let (mut segs, precoded) = scan_all(data, &code, report, stream_imgs);
    // PDF content streams with outlined text: glyph coordinates made relative (kind 35 wraps the segment)
    let cands: Vec<usize> = (0..segs.len()).filter(|&k| segs[k].hint.is_none() && segs[k].plain.len() >= 4096).collect();
    if !cands.is_empty() {
        let wrapped: Vec<Option<(Vec<u8>, Vec<u8>)>> =
            crate::archive::par_map_work(cands.len(), crate::knobs::threads(), |j| {
                let s = &segs[cands[j]];
                crate::precomp::pdfpath::wrap(&s.plain, &s.recon)
            });
        for (k, w) in cands.into_iter().zip(wrapped) {
            if let Some((p, r)) = w {
                segs[k].plain = p;
                segs[k].recon = r;
            }
        }
    }
    // git pack deltas: instructions to the recipe, inserted bytes to the plain (kind 45 wraps the segment, exp 332)
    for s in segs.iter_mut().filter(|s| s.hint.is_none()) {
        if let Some((p, r)) = crate::precomp::gitdelta::wrap(&s.plain, &s.recon) {
            s.plain = p;
            s.recon = r;
        }
    }
    (segs, precoded)
}

/// The scan in parallel: workers scan 4 MB chunks, then the pieces are joined exactly as one pass would have made
/// them. A scan position's outcome depends only on the position (not on what came before), so wherever the joined
/// result arrives at a position a worker also visited, that worker's segments from there on are the same ones.
#[allow(non_snake_case)]
fn scan_all(data: &[u8], code: &[(usize, usize, u32, u8)], report: bool, stream_imgs: bool) -> (Vec<Seg>, std::collections::HashMap<usize, crate::container::Stream>) {
    let threads = crate::knobs::threads();
    // chunk size (exp 111): fixed 4 MB gave a 7.7 MB block of unwrapped PDF / zip contents two workers, and that
    // block's nested scan ran alone at the end of corpus/dev (14 s): n / (threads x 4), at least 256 KB. At most
    // 4 MB (exp 243): a 3 GB disk image gave chunks of 64 MB, about a minute each when they hold thousands of .xz
    // streams, and the last few ran alone. The join below gives the same segments for any chunk size.
    scan_chunks_s(data, code, report, (data.len() / (threads * 4)).clamp(256 << 10, 4 << 20), stream_imgs)
}

/// `scan_all` with the chunk size given (kept for tests).
#[allow(non_snake_case)]
#[cfg(test)]
fn scan_chunks(data: &[u8], code: &[(usize, usize, u32, u8)], report: bool, CH: usize) -> Vec<Seg> {
    scan_chunks_s(data, code, report, CH, false).0
}

#[allow(non_snake_case)]
fn scan_chunks_s(data: &[u8], code: &[(usize, usize, u32, u8)], report: bool, CH: usize, stream_imgs: bool) -> (Vec<Seg>, std::collections::HashMap<usize, crate::container::Stream>) {
    let guard = ScanGuard::enter();
    let n = data.len();
    let threads = crate::knobs::threads();
    let mut out = Vec::new();
    let mut coded_all = std::collections::HashMap::new();
    let nocap = crate::knobs::cfg().unpack_limit > 0 && crate::derive::mcr::chunks(data).is_some();
    let xz = small_xz(data);
    let run_scan = |start: usize, stop: usize, o: &mut Vec<Seg>, rep: bool| -> (usize, std::collections::HashMap<usize, crate::container::Stream>) {
        if stream_imgs {
            STREAM_CODED.with(|c| *c.borrow_mut() = Some(std::collections::HashMap::new()));
        }
        let e = scan(data, code, start, stop, o, rep, (nocap, xz));
        let map = if stream_imgs { STREAM_CODED.with(|c| c.borrow_mut().take()).unwrap_or_default() } else { std::collections::HashMap::new() };
        (e, map)
    };
    if n < 2 * CH || threads < 2 {
        let (_, map) = run_scan(0, n, &mut out, report);
        return (out, map);
    }
    // Check offset 0 first: whole-file formats (multi-frame zstd / .blend, sqlite, mp4, flac, tiff, standalone .lzma,
    // utf16, eol) cover all or nearly all of `data`. Handling `0..1` before fanning out prevents parallel chunk workers
    // from scanning inside that segment (e.g. 189 inner zstd frames + CM trials in a 155 MB .blend) only to discard
    // all of their work.
    let (head, map0) = guard.work(|| run_scan(0, 1, &mut out, report));
    coded_all.extend(map0);
    if head + 8 > n {
        return (out, coded_all);
    }
    let rem = n - head;
    if rem < 2 * CH {
        let (_, map1) = guard.work(|| run_scan(head, n, &mut out, report));
        coded_all.extend(map1);
        return (out, coded_all);
    }
    let chunks = rem.div_ceil(CH);
    let mut res: Vec<(Vec<Seg>, usize, std::collections::HashMap<usize, crate::container::Stream>)> = crate::archive::par_map_work(chunks, threads, |k| {
        let mut o = Vec::new();
        let s = head + k * CH;
        let (e, map) = guard.work(|| run_scan(s, (s + CH).min(n), &mut o, report));
        (o, e, map)
    });
    let mut i = head;
    while i + 8 <= n {
        let j = (i - head) / CH;
        let visited = i < res[j].1 && !res[j].0.iter().any(|s| s.pos < i && i < s.pos + s.clen);
        if visited {
            let (segs, end, mut map) = std::mem::take(&mut res[j]);
            for s in segs {
                if s.pos >= i {
                    if let Some(c) = map.remove(&s.pos) {
                        coded_all.insert(s.pos, c);
                    }
                    out.push(s);
                }
            }
            i = end;
        } else {
            // inside something a worker started mid-way took for a segment: step on until the two agree again
            let (next_i, map) = run_scan(i, i + 1, &mut out, false);
            coded_all.extend(map);
            i = next_i;
        }
    }
    (out, coded_all)
}

/// One pass over data[start..], until the position reaches `stop` (a segment may end beyond it). Returns the end
/// position. Segments are appended to `out`.
fn scan(data: &[u8], ranges: &[(usize, usize, u32, u8)], start: usize, stop: usize, out: &mut Vec<Seg>, report: bool, (nocap, xz): (bool, SmallXz)) -> usize {
    memo_clear();
    MEMO_ON.with(|m| m.set(data.len() < 512 << 10));
    NOCAP.with(|c| c.set(nocap));
    SMALL_XZ.with(|c| c.set(xz));
    let before = out.len();
    let e = scan_capped(data, ranges, start, stop, out, report);
    NOCAP.with(|c| c.set(false));
    SMALL_XZ.with(|c| c.set(SmallXz::Judge));
    // a segment's buffers keep only what they hold: a reader that sized one from the data after it would otherwise
    // keep that reservation for as long as the segment lives (sloot-lab: ~450 MB per bitcode member, 180 GB)
    for s in &mut out[before..] {
        stream_img(s);
        if s.plain.capacity() > s.plain.len() + (s.plain.len() >> 3) + 4096 {
            s.plain.shrink_to_fit();
        }
        if s.recon.capacity() > s.recon.len() + (s.recon.len() >> 3) + 4096 {
            s.recon.shrink_to_fit();
        }
    }
    e
}

const FIRST_BYTE: [bool; 256] = {
    let mut t = [false; 256];
    let exact = [0x00u8, 0x0C, 0x1F, 0x37, 0x89, 0xE3, 0xFD, 0xFF, b'8', b'B', b'F', b'G', b'P', b'R', b'e', b'+', b'/'];
    let mut i = 0;
    while i < exact.len() {
        t[exact[i] as usize] = true;
        i += 1;
    }
    // zlib_hdr_ok: a & 0x0f == 8 && a >> 4 <= 7
    let mut c = 0x08usize;
    while c <= 0x78 {
        t[c] = true;
        c += 0x10;
    }
    // b64::is_char remaining ASCII ranges
    let mut b = b'0';
    while b <= b'9' {
        t[b as usize] = true;
        b += 1;
    }
    let mut b = b'A';
    while b <= b'Z' {
        t[b as usize] = true;
        b += 1;
    }
    let mut b = b'a';
    while b <= b'z' {
        t[b as usize] = true;
        b += 1;
    }
    t
};

fn scan_capped(data: &[u8], ranges: &[(usize, usize, u32, u8)], start: usize, stop: usize, out: &mut Vec<Seg>, report: bool) -> usize {
    let n = data.len();
    let mut i = start;
    let mut code: Vec<(usize, usize, u32, u8)> = ranges.iter().rev().copied().filter(|r| r.0 >= start).collect();
    let mut told = start;
    let cfg = crate::knobs::cfg();
    let (want_jpeg, want_mp3, slow) = (cfg.jpeg, cfg.mp3, cfg.slow_formats);
    let mut pending_lzma: Vec<crate::precomp::sevenz::LzmaSeg> = Vec::new();
    let mut counted = out.len();
    let cap = scan_cap(n);
    // (a scan without a `ScanGuard` around it, which `scan_chunks` always puts there, counts for itself)
    let held = HELD.with(|h| h.borrow().clone()).unwrap_or_default();
    let mut b64_rejected = crate::precomp::b64::Rejected::default();
    let mut mp3_rejected = crate::precomp::mp3::Rejected::default();
    let mut jpeg_rejected = crate::precomp::jpeg::Rejected::default();
    let mut pym_rejected = crate::precomp::pym::Rejected::default();
    let mut zlib_rejected = ZlibRejected::default();
    while i + 8 <= n && (i < stop || !pending_lzma.is_empty()) {
        if held_too_much(&held, out, &mut counted, cap) {
            return n;
        }
        if i >= stop {
            let next_off = pending_lzma.last().unwrap().off;
            if next_off > i {
                i = next_off;
                continue;
            }
        }
        while pending_lzma.last().is_some_and(|s| s.off < i) {
            pending_lzma.pop();
        }
        if let Some(&seg) = pending_lzma.last() {
            if i == seg.off {
                pending_lzma.pop();
                if out.last().is_none_or(|p| p.pos + p.clen <= i) && i + seg.clen <= n {
                    // a small stream among many is taken where liblzma's encoder made it (its plain data alone gives
                    // it back), and by the quicker profiles only then
                    let small = seg.clen < XZ_SMALL;
                    let mode = SMALL_XZ.with(|c| c.get());
                    if let Some((plain, recon)) = crate::precomp::relzma::describe_with(&data[i..i + seg.clen], seg.spec, small && mode == SmallXz::Exact) {
                        if crate::precomp::relzma::last_was_exact() {
                            // (made again from `plain` and found equal while describing)
                            out.push(Seg { pos: i, clen: seg.clen, plain, recon, hint: None });
                            i += seg.clen;
                            continue;
                        }
                        // (misses 0: no trial, see `small_xz`; the rebuild is still compared)
                        let take = small && mode == SmallXz::Take;
                        LAST.with(|l| l.set((1, !take as _, 0, 0)));
                        if accept(data, i, seg.clen, plain, recon, out) {
                            i += seg.clen;
                            continue;
                        }
                    }
                }
            }
        }
        if i >= stop {
            break;
        }
        if report && i - told >= 1 << 16 {
            crate::progress::scanned((i - told) as u64);
            told = i;
        }
        while code.last().is_some_and(|r| r.0 < i) {
            code.pop();
        }
        if let Some(&(off, len, rva, arch)) = code.last() {
            if i >= off {
                code.pop();
                if i == off {
                    let mut plain = data[off..off + len].to_vec();
                    let mut recon = vec![if arch == 2 { 12u8 } else { 13u8 }];
                    if arch == 2 {
                        arm64_bl(&mut plain, rva, true);
                        swap_words(&mut plain);
                    } else {
                        x86_rel(&mut plain, rva, arch == 1, true);
                    }
                    put_var(&mut recon, rva as u64);
                    if arch != 2 {
                        recon.push((arch == 1) as u8 | X86_FLAGS);
                    }
                    let hint = Some((0, match arch {
                        0 => 0xE0,
                        1 => 0xE1,
                        _ => 0xE2,
                    }));
                    if rebuild(&plain, &recon).map(|b| b == data[off..off + len]).unwrap_or(false) {
                        out.push(Seg { pos: off, clen: len, plain, recon, hint });
                        i = off + len;
                        continue;
                    }
                }
            }
        }
        if i > 0 {
            let next_pending = pending_lzma.last().map_or(usize::MAX, |s| s.off);
            let next_code = code.last().map_or(usize::MAX, |r| r.0);
            let lim = stop.min(next_pending).min(next_code).min(n - 7);
            if data[i] == 0 && i + 8 <= lim && data[i..i + 8] == [0u8; 8] {
                let mut p = i + 8;
                while p + 8 <= lim && data[p..p + 8] == [0u8; 8] {
                    p += 8;
                }
                i = p - 3;
                continue;
            }
            if !FIRST_BYTE[data[i] as usize] {
                i += 1;
                continue;
            }
        }
        let w = &data[i..];
        // Standalone .lzma at offset 0 (kind 40)
        if i == 0 && slow {
            if let Some(seg) = crate::precomp::sevenz::scan_lzma_whole(data) {
                if let Some((plain, recon)) = crate::precomp::relzma::describe(&data[seg.off..seg.off + seg.clen], seg.spec) {
                    LAST.with(|l| l.set((1, 1, 0, 0)));
                    if accept(data, seg.off, seg.clen, plain, recon, out) {
                        i = seg.off + seg.clen;
                        continue;
                    }
                }
            }
        }
        // 7z archive or .xz stream (kind 40): queue each inner LZMA1/LZMA2 payload so container framing stays in main
        if slow && ((w[0] == 0x37 && w[1] == 0x7a && w[2] == 0xbc && w[3] == 0xaf && w[4] == 0x27 && w[5] == 0x1c) || (w[0] == 0xfd && w[1] == 0x37 && w[2] == 0x7a && w[3] == 0x58 && w[4] == 0x5a && w[5] == 0x00)) {
            let found = if w[0] == 0x37 { crate::precomp::sevenz::scan_7z(w) } else { crate::precomp::sevenz::scan_xz(w) };
            // (a small one among many stays packed under fast and normal; the position still moves on by 6, as the join
            // of the parallel scan needs the same steps from every start)
            let left = |used: usize| w[0] == 0xfd && used < XZ_SMALL && SMALL_XZ.with(|c| c.get()) == SmallXz::Leave;
            if let Some((_, segs)) = found.filter(|f| !left(f.0)) {
                for seg in segs {
                    let abs_off = i + seg.off;
                    if abs_off + seg.clen <= n {
                        let mut shifted = seg;
                        shifted.off = abs_off;
                        pending_lzma.push(shifted);
                    }
                }
                pending_lzma.sort_by_key(|s| std::cmp::Reverse(s.off));
                i += 6;
                continue;
            }
        }
        // bzip2 stream from the reference encoder (kind 29): the analysis re-encodes and compares
        if slow && w[0] == b'B' && w[1] == b'Z' && w[2] == b'h' {
            if let Some((used, plain, recon)) = crate::precomp::bz2::analyse(w) {
                record_rebuilt(&plain, &recon, &w[..used]);
                out.push(Seg { pos: i, clen: used, plain, recon, hint: None });
                i += used;
                continue;
            }
        }
        // JBIG2 generic region (exp 316): a unit of its own (copied as it is), for the bilevel coder
        // (not under the LZ profiles: decoding and checking a page costs ~0.1 s per 10 Mpx)
        if crate::precomp::jbig2::maybe(w) && crate::knobs::cfg().lz.is_none() {
            if let Some(used) = crate::precomp::jbig2::region_len(w) {
                out.push(Seg { pos: i, clen: used, plain: w[..used].to_vec(), recon: vec![3], hint: Some((0, crate::bilevel::JBIG2)) });
                i += used;
                continue;
            }
        }
        // Zstandard frame(s) (kind 43): bit-exact decode + columnar sequence recon
        if w[0] == 0x28 && w[1] == 0xB5 && w[2] == 0x2F && w[3] == 0xFD {
            if let Some((used, plain, recon)) = crate::precomp::zstd::analyse(w, i == 0) {
                if used >= MIN_CLEN && worth_expanding(&data[i..i + used], &plain, &recon, None) {
                    if rebuild(&plain, &recon).map(|b| b == data[i..i + used]).unwrap_or(false) {
                        out.push(Seg { pos: i, clen: used, plain, recon, hint: None });
                        i += used;
                        continue;
                    }
                }
            }
        }
        // HDF5 (Substance Painter projects): chunked datasets gathered (kind 32)
        if w[0] == 0x89 && w[1..8] == *b"HDF\r\n\x1a\n" {
            if let Some((plain, recon)) = crate::precomp::hdf5::analyse(w) {
                if crate::precomp::hdf5::verify(w, &plain, &recon) {
                    out.push(Seg { pos: i, clen: w.len(), plain, recon, hint: None });
                    i = n;
                    continue;
                }
            }
        }
        // LLVM bitcode (Rust LTO rlibs): bit-packed records -> byte-aligned values (kind 34)
        if w[0] == b'B' && w[1] == b'C' && w[2] == 0xC0 && w[3] == 0xDE {
            if let Some((off, len, plain, recon)) = crate::precomp::bitcode::analyse(w) {
                record_rebuilt(&plain, &recon, &w[off..off + len]);
                out.push(Seg { pos: i + off, clen: len, plain, recon, hint: None });
                i += off + len;
                continue;
            }
        }
        // LZ4 behind a Qt QVariantMap header (Substance textures, kind 33)
        if w[0] == 0 && w[1] == 0 && w[2] == 0 && (2..=40).contains(&w[3]) && w[4] == 0 && w[5] == 0 && w[6] == 0 && w.len() > 9 && w[8] == 0 {
            if let Some((off, len, plain, recon, hint)) = crate::precomp::qtlz4::analyse(w) {
                record_rebuilt(&plain, &recon, &w[off..off + len]);
                out.push(Seg { pos: i + off, clen: len, plain, recon, hint });
                stream_img(out.last_mut().unwrap());
                i += off + len;
                continue;
            }
        }
        // Mobipocket / PalmDOC e-book: its text records as their text (kind 44, exp 317)
        if w.len() > 86 && (w[60..68] == *b"BOOKMOBI" || w[60..68] == *b"TEXtREAd") {
            if let Some((off, len, plain, recon)) = crate::precomp::palmdoc::analyse(w) {
                if len >= MIN_CLEN {
                    out.push(Seg { pos: i + off, clen: len, plain, recon, hint: None });
                    i += off + len;
                    continue;
                }
            }
        }
        // Photoshop: PackBits channels -> raw rows (kind 31), one segment per channel block
        if w[..4] == *b"8BPS" {
            let segs = crate::precomp::psd::analyse(w);
            if !segs.is_empty() {
                let mut end = i;
                for mut s in segs {
                    if s.recon.first() == Some(&31) {
                        record_rebuilt(&s.plain, &s.recon, &w[s.pos..s.pos + s.clen]);
                    }
                    s.pos += i;
                    end = s.pos + s.clen;
                    out.push(s);
                }
                i = end;
                continue;
            }
        }
        // GGUF model weights: tensors as planes (kind 30)
        if w[..4] == *b"GGUF" {
            if let Some((used, plain, recon)) = crate::precomp::gguf::analyse(w) {
                out.push(Seg { pos: i, clen: used, plain, recon, hint: None });
                i += used;
                continue;
            }
        }
        // Minecraft: bit-packed block / height arrays -> bytes (kind 28)
        if w[0] == 0x0C && w[1] == 0 {
            if let Some((off, len, plain, recon)) = crate::precomp::mcbits::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[i + off..i + off + len]).unwrap_or(false) {
                    out.push(Seg { pos: i + off, clen: len, plain, recon, hint: None });
                    i += off + len;
                    continue;
                }
            }
        }
        if w[0] & 0x7F == b'c' {
            if let Some((used, plain, recon)) = crate::precomp::pym::analyse_at(data, i, &mut pym_rejected) {
                if rebuild(&plain, &recon).map(|b| b == data[i..i + used]).unwrap_or(false) {
                    out.push(Seg { pos: i, clen: used, plain, recon, hint: None });
                    i += used;
                    continue;
                }
            }
        }
        if i == 0 && w.len() >= 16 && &w[4..8] == b"ftyp" {
            if let Some((used, plain, recon)) = crate::precomp::mp4::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[..used]).unwrap_or(false) {
                    out.push(Seg { pos: 0, clen: used, plain, recon, hint: None });
                    i = used;
                    continue;
                }
            }
        }
        if i == 0 {
            if let Some((used, plain, recon)) = crate::precomp::nls::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[..used]).unwrap_or(false) {
                    out.push(Seg { pos: 0, clen: used, plain, recon, hint: None });
                    i = used;
                    continue;
                }
            }
        }
        if i == 0 {
            if let Some((used, plain, recon)) = crate::precomp::sqlite::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[..used]).unwrap_or(false) {
                    out.push(Seg { pos: 0, clen: used, plain, recon, hint: None });
                    i = used;
                    continue;
                }
            }
        }
        if i == 0 {
            if let Some((used, plain, recon)) = crate::precomp::utf16::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[..used]).unwrap_or(false) {
                    out.push(Seg { pos: 0, clen: used, plain, recon, hint: None });
                    i = used;
                    continue;
                }
            }
        }
        if crate::precomp::b64::is_char(w[0]) && (i == 0 || !crate::precomp::b64::is_char(data[i - 1])) {
            if let Some((used, plain, recon)) = crate::precomp::b64::analyse_at(data, i, &mut b64_rejected) {
                if rebuild(&plain, &recon).map(|b| b == data[i..i + used]).unwrap_or(false) {
                    out.push(Seg { pos: i, clen: used, plain, recon, hint: None });
                    i += used;
                    continue;
                }
            }
        }
        // float arrays as byte planes (exp 180; runtime knob noplanes)
        if i == 0 {
            if let Some((used, plain, recon)) = crate::precomp::planes::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[..used]).unwrap_or(false) {
                    out.push(Seg { pos: 0, clen: used, plain, recon, hint: None });
                    i = used;
                    continue;
                }
            }
        }
        if i == 0 {
            if let Some((used, plain, recon)) = crate::precomp::csvcol::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[..used]).unwrap_or(false) {
                    out.push(Seg { pos: 0, clen: used, plain, recon, hint: None });
                    i = used;
                    continue;
                }
            }
        }
        if i == 0 {
            if let Some((used, plain, recon)) = crate::precomp::eol::analyse(w) {
                if rebuild(&plain, &recon).map(|b| b == data[..used]).unwrap_or(false) {
                    out.push(Seg { pos: 0, clen: used, plain, recon, hint: None });
                    i = used;
                    continue;
                }
            }
        }
        // knobs nojpg / nomp3 (profile `fast`): leave JPEG / MP3 packed - their symbol models cost ~30x the LZ time
        if w.starts_with(&[0xFF, 0xD8, 0xFF]) && want_jpeg {
            if let Some((used, plain, jr)) = crate::precomp::jpeg::analyse_at(data, i, &mut jpeg_rejected) {
                let mut recon = vec![8u8];
                recon.extend_from_slice(&jr);
                // `analyse` rebuilt it and compared: the check after unwrapping need not do it again (exp 253)
                record_rebuilt(&plain, &recon, &w[..used]);
                out.push(Seg { pos: i, clen: used, plain, recon, hint: Some((0, 0xD0)) });
                i += used;
                continue;
            }
        }
        if w[0] == 0xFF && w[1] & 0xFE == 0xFA && want_mp3 {
            if let Some((used, plain, recon)) = crate::precomp::mp3::analyse_at(data, i, &mut mp3_rejected) {
                record_rebuilt(&plain, &recon, &w[..used]); // (rebuilt and compared there, as for JPEG)
                out.push(Seg { pos: i, clen: used, plain, recon, hint: Some((0, 0xA3)) });
                i += used;
                continue;
            }
        }
        if w.starts_with(b"eexec") {
            if let Some(e) = try_type1(data, i, out) {
                i = e;
                continue;
            }
        }
        if i == 0 && w.starts_with(b"fLaC") && crate::knobs::cfg().slow_formats {
            if let Some(e) = crate::precomp::flac::try_flac(data, i, out) {
                i = e;
                continue;
            }
        }
        if w.starts_with(b"RIFF") {
            if let Some(e) = try_wav(data, i, out) {
                i = e;
                continue;
            }
        }
        if i == 0 {
            let r = crate::precomp::raster::try_tiff(w, out).or_else(|| crate::precomp::raster::try_pnm(w, out)).or_else(|| crate::precomp::raster::try_tga(w, out));
            if let Some(e) = r {
                i = e;
                continue;
            }
        }
        if w.starts_with(b"GIF8") {
            if let Some(e) = crate::precomp::gif::try_gif(data, i, out) {
                i = e;
                continue;
            }
        }
        if w.starts_with(b"FORM") {
            if let Some(e) = crate::precomp::raster::try_aiff(data, i, out) {
                i = e;
                continue;
            }
        }
        if w.starts_with(b"BM") && w.len() >= 54 {
            if let Some(e) = try_bmp(data, i, out) {
                i = e;
                continue;
            }
        }
        if w.starts_with(b"\x89PNG\r\n\x1a\n") {
            if let Some(e) = try_png(data, i, out) {
                i = e;
                continue;
            }
        } else if w.starts_with(b"PK\x03\x04") && w.len() >= 30 && u16::from_le_bytes([w[8], w[9]]) == 8 {
            let nl = u16::from_le_bytes([w[26], w[27]]) as usize;
            let el = u16::from_le_bytes([w[28], w[29]]) as usize;
            let st = i + 30 + nl + el;
            if st < n {
                if let Some((used, parsed, d)) = try_raw_p(&data[st..]) {
                    let mut recon = vec![0u8];
                    recon.extend_from_slice(&d);
                    if accept_deflate(data, st, used, &parsed, parsed.plain.clone(), recon, out, None) {
                        i = st + used;
                        continue;
                    }
                }
            }
        } else if w[0] == 0x1f && w[1] == 0x8b && w[2] == 8 && w.len() > 18 {
            let flg = w[3];
            let mut st = 10;
            if flg & 4 != 0 {
                st += 2 + u16::from_le_bytes([w[10], w[11]]) as usize;
            }
            for bit in [8u8, 16] {
                if flg & bit != 0 {
                    while st < w.len() && w[st] != 0 {
                        st += 1;
                    }
                    st += 1;
                }
            }
            if flg & 2 != 0 {
                st += 2;
            }
            if st < w.len() && flg & 0xe0 == 0 {
                if let Some((used, parsed, d)) = try_raw_p(&w[st..]) {
                    let mut recon = vec![0u8];
                    recon.extend_from_slice(&d);
                    if accept_deflate(data, i + st, used, &parsed, parsed.plain.clone(), recon, out, None) {
                        i = i + st + used;
                        continue;
                    }
                }
            }
        } else if zlib_hdr_ok(w[0], w[1]) {
            if let Some((used, parsed, rz)) = try_zlib_p_at(data, i, &mut zlib_rejected) {
                let mut recon = vec![1u8];
                recon.extend_from_slice(&rz);
                let before = &data[i.saturating_sub(1024)..i];
                if let Some((rb, ch)) = pdf_predictor_geom(before, parsed.plain.len()) {
                    if let Some((px, fl)) = png_unfilter(&parsed.plain, rb, ch) {
                        let mut r4 = vec![4u8, ch as u8];
                        put_var(&mut r4, rb as u64);
                        r4.extend_from_slice(&fl);
                        r4.extend_from_slice(&recon);
                        if accept_deflate(data, i, used, &parsed, px, r4, out, Some((rb as u32, ch as u8))) {
                            i += used;
                            continue;
                        }
                    }
                }
                let hint = pdf_image_hint(before, parsed.plain.len());
                if accept_deflate(data, i, used, &parsed, parsed.plain.clone(), recon, out, hint) {
                    i += used;
                    continue;
                }
            }
        }
        i += 1;
    }
    if report {
        crate::progress::scanned((i.min(n) - told.min(i.min(n))) as u64);
    }
    i
}

#[cfg(test)]
mod chunk_tests {
    /// The parallel scan gives the same segments whatever the chunk size. Real data: the first `SLOOT_SCAN_MB`
    /// megabytes of the file `SLOOT_SCAN_FILE` (a piece of a disk image full of .xz streams), when both are set.
    #[test]
    fn chunk_size_does_not_change_the_segments() {
        let (Ok(path), Ok(mb)) = (std::env::var("SLOOT_SCAN_FILE"), std::env::var("SLOOT_SCAN_MB")) else { return };
        let mut d = std::fs::read(path).unwrap();
        d.truncate(mb.parse::<usize>().unwrap() << 20);
        let key = |v: &[super::Seg]| v.iter().map(|s| (s.pos, s.clen, s.hint, s.recon.clone(), crate::precomp::rebuilt_hash(&s.plain))).collect::<Vec<_>>();
        let t = std::time::Instant::now();
        let want = key(&super::scan_chunks(&d, &[], false, 1 << 30));
        let serial = t.elapsed();
        assert!(!want.is_empty());
        let mut times = Vec::new();
        for ch in [256 << 10, 1 << 20, 4 << 20, 16 << 20] {
            let t = std::time::Instant::now();
            let got = key(&super::scan_chunks(&d, &[], false, ch));
            times.push((ch >> 10, t.elapsed().as_secs_f64()));
            assert!(got == want, "chunk {ch} differs");
        }
        println!("SCAN {} segments identical for every chunk size; serial {:.1} s; (KB, s) {:?}", want.len(), serial.as_secs_f64(), times);
    }
}

#[cfg(test)]
mod bomb_tests {
    use super::*;

    /// Recipes that hold another recipe refuse a chain of themselves: a crafted archive cannot make the rebuild
    /// recurse until the stack runs out (which would end sloot, not give an error).
    #[test]
    fn nested_recipes_cannot_recurse_without_end() {
        let chain = vec![35u8; 200_000];
        assert!(rebuild(b"0 0 m 1 1 l S", &chain).is_err());
        // [4][bpp 1][row of 1 byte][its filter 0] wrapping another 4
        let mut r = Vec::new();
        for _ in 0..50_000 {
            r.extend_from_slice(&[4, 1, 1, 0]);
        }
        assert!(rebuild(b"x", &r).is_err());
    }

    #[test]
    fn the_scan_cap_has_a_floor_and_follows_the_input() {
        assert_eq!(scan_cap(0), 512 << 20);
        assert_eq!(scan_cap(1 << 20), 512 << 20);
        assert!(scan_cap(1 << 30) >= scan_cap(64 << 20));
        assert!(scan_cap(usize::MAX) <= (crate::archive::mem_budget() / 4).max(512 << 20));
    }

    #[test]
    fn the_guard_counts_what_workers_found_once() {
        use std::sync::atomic::Ordering::SeqCst;
        let seg = |n: usize| Seg { pos: 0, clen: 30, plain: vec![0; n], recon: Vec::new(), hint: None };
        let g = ScanGuard::enter();
        let out = vec![seg(1000), seg(2000)];
        let mut counted = 0;
        assert!(!held_too_much(&g.held, &out, &mut counted, scan_cap(1 << 20)));
        assert_eq!(counted, 2);
        assert_eq!(g.held.load(SeqCst), 3000);
        assert!(!held_too_much(&g.held, &out, &mut counted, scan_cap(1 << 20)));
        assert_eq!(g.held.load(SeqCst), 3000, "nothing new, nothing added");
        // a scan inside it, and a worker of it on another thread, add to the same count
        {
            let inner = ScanGuard::enter();
            assert!(!inner.outer && std::sync::Arc::ptr_eq(&inner.held, &g.held));
        }
        let worker = std::thread::scope(|s| s.spawn(|| g.work(|| HELD.with(|h| h.borrow().clone()))).join().unwrap());
        assert!(worker.is_some_and(|h| std::sync::Arc::ptr_eq(&h, &g.held)));
    }

    /// Scans side by side (files unwrapped at the same time) do not add to each other's count.
    #[test]
    fn scans_on_other_threads_have_their_own_count() {
        use std::sync::atomic::Ordering::SeqCst;
        let g = ScanGuard::enter();
        g.held.store(1 << 40, SeqCst);
        let other = std::thread::scope(|s| s.spawn(|| ScanGuard::enter().held.load(SeqCst)).join().unwrap());
        assert_eq!(other, 0);
        drop(g);
        assert!(HELD.with(|h| h.borrow().is_none()), "the outermost guard leaves nothing behind");
    }
}

#[cfg(test)]
mod memo_tests {
    use super::*;

    #[test]
    fn zlib_memo_matches_fresh_scan_and_finds_inner_stream() {
        let plain: Vec<u8> = (0..500u32).map(|i| (i * 37 % 251) as u8).collect();
        let blocks = [(0usize, 0usize), (10, 0), (20, 123), (30, 500)];
        let got = adler32_suffixes(&plain, &blocks);
        let want: Vec<u32> = blocks.iter().map(|&(_, s)| adler32(&plain[s..])).collect();
        assert_eq!(got, want);

        // Build a chain of 2-byte stored blocks where every 7 bytes holds `78 9C` + stored block header
        // ending with a valid final stored block + the Adler-32 of the tail starting at the 4th entry.
        let mut d = Vec::new();
        let prefix_unit = b"\x00\x02\x00\xFD\xFF\x78\x9C";
        for _ in 0..8 {
            d.extend_from_slice(prefix_unit);
        }
        // Final stored block (last=1) of 32 bytes of plain data, starting right after the 8th `78 9C`
        let inner_payload: Vec<u8> = b"hello zlib suffix inside stored!!".to_vec();
        d.push(0x01);
        d.extend_from_slice(&(inner_payload.len() as u16).to_le_bytes());
        d.extend_from_slice(&(!(inner_payload.len() as u16)).to_le_bytes());
        d.extend_from_slice(&inner_payload);
        // Adler-32 only matches starting from the 4th `78 9C` (5 units * 2 bytes + inner_payload)
        let mut suffix_plain = Vec::new();
        for _ in 0..4 {
            suffix_plain.extend_from_slice(b"\x78\x9C");
        }
        suffix_plain.extend_from_slice(&inner_payload);
        d.extend_from_slice(&adler32(&suffix_plain).to_be_bytes());

        let mut memo = ZlibRejected::default();
        let mut with_memo = Vec::new();
        let mut fresh = Vec::new();
        for i in 0..d.len() {
            with_memo.push(try_zlib_p_at(&d, i, &mut memo).map(|x| (x.0, x.1.plain)));
            fresh.push(try_zlib_p(&d[i..]).map(|x| (x.0, x.1.plain)));
        }
        assert_eq!(with_memo, fresh);
        // Verify the inner stream at the 4th `78 9C` (offset 5 + 3*7 = 26) actually matched!
        assert!(fresh[26].is_some());
    }

    #[test]
    fn jpeg_memo_matches_fresh_analyse() {
        let mut d = Vec::new();
        for k in 0..40u16 {
            d.extend_from_slice(b"\xFF\xD8\xFF\xFE\x00\x06");
            d.extend_from_slice(&k.to_le_bytes());
        }
        // Insert a duplicate-SOF sequence at the end to verify `dup_sof` doesn't suppress valid checks
        let sof = [0xFF, 0xC0, 0x00, 0x0B, 8, 0, 8, 0, 8, 1, 1, 0x11, 0];
        let mut d2 = Vec::new();
        d2.extend_from_slice(b"\xFF\xD8\xFF\xFE\x00\x06\x00\x00\xFF\xD8\xFF\xFE\x00\x02");
        d2.extend_from_slice(&sof);
        d2.extend_from_slice(&sof);
        for buf in [&d, &d2] {
            let mut memo = crate::precomp::jpeg::Rejected::default();
            for i in 0..buf.len() {
                assert_eq!(
                    crate::precomp::jpeg::analyse_at(buf, i, &mut memo),
                    crate::precomp::jpeg::analyse(&buf[i..]),
                    "at {i}"
                );
            }
        }
    }

    #[test]
    fn pym_memo_matches_fresh_analyse() {
        let make_leaf = |extra: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.push(b'c' | 0x80);
            v.extend_from_slice(&[0u8; 16]); // 4 header ints = 0
            v.extend_from_slice(&1u32.to_le_bytes()); // stacksize
            v.extend_from_slice(b"s\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"); // R_CODE
            if extra.is_empty() {
                v.extend_from_slice(b")\x00");
            } else {
                v.extend_from_slice(b")\x01u");
                v.extend_from_slice(&(extra.len() as u32).to_le_bytes());
                v.extend_from_slice(extra);
            }
            v.extend_from_slice(b")\x00)\x00s\x00\x00\x00\x00z\x01xz\x01xz\x01x");
            v.extend_from_slice(&1u32.to_le_bytes());
            v.extend_from_slice(b"s\x00\x00\x00\x00");
            v
        };
        let mut d = Vec::new();
        for _ in 0..12 {
            d.extend_from_slice(&make_leaf(b""));
        }
        // Trailing objects with enough prose (>= 64 bytes) so later starts succeed
        let prose = b"this is a sufficiently long prose string constant inside marshal";
        d.extend_from_slice(&make_leaf(prose));
        d.extend_from_slice(&make_leaf(prose));

        let mut memo = crate::precomp::pym::Rejected::default();
        for i in 0..d.len() {
            assert_eq!(
                crate::precomp::pym::analyse_at(&d, i, &mut memo),
                crate::precomp::pym::analyse(&d[i..]),
                "at {i}"
            );
        }
    }
}
