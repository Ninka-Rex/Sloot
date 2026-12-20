//! Fast engine (method 3): a small context-mixing coder for the speed profiles.
//!
//! The main model (`model/`) runs ~70 KB/s per thread; the speed profiles need MB/s. This engine keeps the parts of
//! CM that carry most of the ratio and drops the rest:
//! - hashed contexts in nibble buckets (one 16-byte bucket serves 4 bits of a context: check + 15 bit-history
//!   states from `cm::state`), mapped to probabilities by an adaptive StateMap per context; all buckets of a
//!   nibble are hashed and prefetched together (the lookups miss the cache; issued together they overlap);
//! - a direct order-1 table and a match model (6-byte key, looked up a byte early so its line is prefetched);
//! - level 1: orders 2, 3, 4, 6 + word; level 2: + orders 5 and 8, sparse, word bigram, column, record (table-row)
//!   and indirect contexts, character-class history, two more mixers and a final mixer over the three;
//! - typed data: images (W, N, NW, NE, gradient), JPEG coefficients (`model::jpeg::JState::fast_contexts`), MP3
//!   values (`model::mp3::Mp3St::contexts`), x86 / x64 code (`model::x86::X86` instruction tracker).
//! Two APMs on the mixer output. Settings marked "knob" in `Model::new` are research knobs (defaults tuned in
//! experiments/045-speed-profiles).
//!
//! Parallelism comes from the caller: archive blocks are coded on all cores (a stream is never split).
//!
//! Params of a stream: `[FAST_REV, level, tbits, kind, stride:u32le]`; kind 0 generic, 1-4 image channels (with
//! the row stride), 0xD0 JPEG, 0xA3 MP3, 0xE0 / 0xE1 x86 / x64. Unknown kinds are refused.

mod contexts;
mod fork;
mod helper;
mod mixer;
mod model;
mod predict;
mod word;

use contexts::*;
use fork::*;
use mixer::*;
pub use fork::{stag_compress, stag_decompress, stag_mem, stag_mem_for, stag_mem_params, stag_members, stag_members_for, STAG_SHAPE};
pub use helper::{ens_tbits, in_piece, without_helper};
use helper::*;

use crate::cm::coder::{Decoder, Encoder};
use crate::cm::logistic::{squash16, stretch};
use crate::cm::state::{next, priority};

/// Format revision. The model's defaults (contexts, rates, extras) are part of the format: any change to them
/// bumps this, and streams of other revisions are refused (rev 12 is still decoded for older 0.1.5 archives).
/// Rev 14 (exp 323): the PDF text kind (0x50) also follows hex strings. Rev 15 (exp 325): and 2-byte glyph numbers.
pub const FAST_REV: u8 = 15;
const MIN_FAST_REV: u8 = 12;

/// The features of `knobs::Light`.
#[derive(Clone, Copy)]
pub(crate) enum Extra {
    Order0,
    LongMatch,
    Fonts,
    X86,
    /// Text and number kinds.
    Text,
    /// Word-dictionary text.
    Dictionary,
    /// Image model v2.
    Image,
    Audio,
}

/// A feature at this level: level 2 always has it, level 1 (medium and the LZ profiles' typed data) when the
/// profile's `light` says so. (Level 1 never takes the text kinds: +35 % time there.)
pub(crate) fn lv_on(lvl: u8, x: Extra) -> bool {
    let l = &crate::knobs::cfg().light;
    lvl == 2
        || lvl == 1
            && match x {
                Extra::Order0 => l.order0,
                Extra::LongMatch => l.long_match,
                Extra::Fonts => l.fonts,
                Extra::X86 => l.x86,
                Extra::Text | Extra::Dictionary => false,
                Extra::Image => l.image,
                Extra::Audio => l.audio,
            }
}
/// Contexts of image model v2.
const IV2N: usize = 12;
/// ARM64 instruction contexts (kind 0xE2, exp 180): the main model's ARM64 contexts, over the last four words.
const ARMN: usize = 6;
/// x86 contexts added in rev 5 (level 2).
const X86X: usize = 2;
/// Font contexts (kind 0xF0, rev 5).
const TTFN: usize = 6;
/// Code-structure contexts (ext bit 256).
const CDXN: usize = 12;
/// Line / token-prefix contexts (text kinds 0x43 / 0x4E / 0x57).
const TXN: usize = 3;
/// The match model's key length.
const MINLEN: usize = 6;
/// A stream of at least this many bytes may get the ensemble helper.
pub(crate) const ENS_MIN: usize = 8 << 20;
/// Merge rounds of a copy-on-write fork.
const MERGE_ROUNDS: usize = 255;
/// `ext` bit: the expected next byte of a wiki link label (`LinkRule`).
const EXT_LINK: u32 = 1 << 28;
// bits of `Model::ext`: which extra context groups a stream has
const EXT_INDIRECT: u32 = 1;
const EXT_RECORD: u32 = 2;
const EXT_CLASS: u32 = 4;
const EXT_MARKUP: u32 = 8;
const EXT_SPARSE: u32 = 16;
const EXT_LINE_ABOVE: u32 = 32;
const EXT_INDENT: u32 = 64;
const EXT_CODE: u32 = 256;
const EXT_VOCAB: u32 = 512;
const EXT_VOCAB2: u32 = 1024;
/// The groups of a level 2 stream, without and with `all_contexts` (`EXT_CODE` is added by kind).
const BASIC_EXT: u32 = EXT_INDIRECT | EXT_RECORD | EXT_CLASS | EXT_MARKUP | EXT_SPARSE;
const FULL_EXT: u32 = EXT_INDIRECT | EXT_RECORD | EXT_CLASS | EXT_MARKUP | EXT_SPARSE | EXT_LINE_ABOVE | EXT_INDENT | EXT_VOCAB | EXT_VOCAB2 | EXT_LINK;
/// Generic contexts left out on text kinds at level 2 (orders 2, 5, 6, sparse c4 & 0xFFFF0000, column + last byte,
/// sparse 1+3 / 2+4): exp 176 ablation, together within 0.1 % on Linux / source / XML / text / logs / JSON.
/// Same for word-dictionary text (kernel source and enwik8 as coded by the dictionary; exp 176 ablation with the
/// order-0 context present): orders 2, 6, 8, column + c2c3, record x2, markup attribute, code-layout byte above.
const WD_DROP: u32 = 1 | 1 << 3 | 1 << 8 | 1 << 10 | 1 << 13 | 1 << 14 | 1 << 17 | 1 << 20 | 1 << 9;
/// Same for x86 / x64 code (exp 176 ablation on a 2.8 MB code section, order 0 present): 15 of 24 worth <= 0.03 %.
const X86_DROP: u32 = 1 << 2 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 8 | 1 << 9 | 1 << 10 | 1 << 13 | 1 << 14 | 1 << 17 | 1 << 18 | 1 << 20 | 1 << 21 | 1 << 22 | 1 << 23;
/// Same for untyped data (exp 176 ablation on DLL data + SQLite, order 0 present): orders 2, 5, 6, markup x2,
/// sparse 1+3, code layout x2.
/// (none now, exp 245: tiny total 6,932,736 -> 6,927,988 bytes; executables +0.6 %, nothing worse, same time)
const GEN_DROP: u32 = 0;
/// Same for text and code kinds: none now (exp 245: with the code tracker's contexts the ones dropped before pay,
/// tiny total 2.689 -> 2.695, documents +0.8 %, source +0.5 %, text +0.4 %).
const CT_DROP: u32 = 0;
const MAXC: usize = 50; // most contexts of any kind: x86 (6) + level 2 (11) + extras (16 + 2 + 6) = 41, with room

#[inline(always)]
fn hash(a: u64, b: u64) -> u64 {
    let h = (a ^ b.rotate_left(29)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^ (h >> 29)
}

#[derive(Clone)]
pub struct Model {
    lvl: u8,
    rev: u8,
    n: usize,                 // hashed contexts
    tdrop: u32,               // MP3 contexts left out (`mp3_drop`, a bit per context)
    t: Vec<[u8; 16]>,         // nibble buckets: [check, 15 states]
    tmask: usize,
    slot: [usize; MAXC],      // bucket per context for the current nibble
    cx: [u64; MAXC],          // context hashes (byte boundary)
    sm: Sm,                   // states -> p, one 256 block per context
    o1: Sm,                   // direct order 1: c1 << 8 | c0
    o2: Option<Sm>,           // rev 13, level 2: direct order 2 (1 << 20 = 4 MB)
    o2_base: usize,           // cached ((hash(c4 & 0xFFFF) >> 20) << 8) updated in byte_done
    a3_base: usize,           // cached ((hash(c4 & 0xFFFF) >> 24) << 8) updated in byte_done
    // match model
    mt: Vec<u32>,
    mmask: usize,
    mptr: usize,
    mlen: usize,
    mkey: usize,
    mexp: u32, // predicted byte (valid while mlen > 0)
    mm: Sm,
    // mixing
    x: [i32; 2 * MAXC + 8],
    nx: usize,
    mx: Mixer,
    mx2: Option<Mixer>,
    a1: Apm,
    a2: Apm,
    a3: Option<Apm>, // rev 13, level 2: clean order-2 / MED-image APM
    pr: i32,
    // history
    buf: Vec<u8>,
    c0: u32,
    c4: u64, // last 8 bytes
    bpos: u32,
    word: u64,
    word1: u64,
    col: u32,
    img: Option<(usize, usize)>, // stride, channels
    jp: Option<Box<crate::model::jpeg::JState>>, // JPEG coefficient stream (precomp jpeg layout)
    jsel: usize,
    m3: Option<Box<crate::model::mp3::Mp3St>>, // MP3 Huffman values (precomp mp3 layout)
    au: Option<Box<Aud>>, // audio residuals (precomp WAV / FLAC LMS layout, kind 0xA0; exp 180)
    x86: Option<(Box<crate::model::x86::X86>, bool)>, // x86 / x64 code (tracker, 64-bit)
    arm: Option<[u32; 4]>, // ARM64 code (kind 0xE2): the last four complete instruction words, newest first
    sel2: usize,
    // extra context groups
    ext: u32,        // bit 0 indirect, 1 record, 2 char classes, 3 markup, 4 sparse, 5 line above, 6 indent / depth,
                     // 8 code structure, 9 / 10 local vocabulary, 28 link label;
    ind1: Vec<u16>,  // the two bytes that followed each byte
    ind2: Vec<u16>,  // ... each 2-byte context
    lastpos: Vec<u32>,
    lastd: Vec<u32>,
    rlen: usize,
    rcand: usize,
    rcount: u32,
    cls: u64,
    tag: u64,     // hash of the current / last opened tag name
    attr: u64,    // hash of the attribute name being written
    in_tag: bool, // between '<' and '>'
    tname: bool,  // still reading the tag name
    mx3: Option<Mixer>,
    fm: Option<Mixer>,
    sx: [i32; 8],
    mact: bool, // the match model predicts this bit (its map is updated)
    // cruise (exp 114, params[10..12]): inside a long match that has held for `cr_k` bytes, a whole byte is coded
    // with the match model's map alone (order 1 if the byte leaves the match): no context maps, no mixers
    // code layout (ext bits 32 / 64): line starts, indentation of the current line, bracket depth
    lstart: usize,
    pstart: usize,
    indent: u64,
    in_ind: bool,
    depth: u64,
    cr_len: usize,
    cr_k: u32,
    cr_p: i32, // fcrp: the match map's probability for the byte's first bit must reach this (of 4095)
    cr: bool,
    mq: MergeQ, // this overlay's changes of the merge round, by trunk region
    shared_hist: Option<std::sync::Arc<SharedHist>>, // the one history of all fork members' text
    streak: u32,
    cow: Option<Box<Cow>>, // copy-on-write fork member: `t` is a private overlay of a frozen trunk table
    lnk: Option<Box<LinkRule>>, // wiki link label expected from its target
    iv2: bool, // image model v2
    eq: usize, // image v2: error-energy bucket of the current byte (mixer selector)
    ipred: u32, // image v2: MED prediction of the current byte (APM context)
    nl: Box<Nlms>, // image v2: NLMS pixel predictor
    ilp: u32, // image v2: NLMS prediction of the current byte (APM context)
    m2: Option<Box<Mm2>>, // long match model
    cdrop: u32, // text kinds at level 2: generic contexts left out (exp 176 ablation)
    o0: bool, // order-0 context
    x86x: bool, // the larger set of x86 contexts
    tt: Option<Box<crate::model::ttf::Ttf>>, // font structure tracker (kind 0xF0)
    tstart: usize, // where the tracked font started (fonts of a solid block follow each other)
    im: Option<Box<ImMatch>>, // image v2: 2D neighbourhood match
    wdt: bool, // word-dictionary text (kind 0x57): a code's lead byte 0x80..0xBF starts a word
    cdx: Option<Box<crate::model::codex::CodeX>>, // ext bit 8: the main model's code structure tracker
    num: Option<Box<crate::model::num::Num>>, // kind 0x4E: the main model's number predictor (3 contexts)
    tx: Option<Box<crate::model::textx::TextX>>, // text kinds: line / token-prefix contexts
    ps: Option<Box<PdfStr>>, // kind 0x50: the letters of a PDF page's strings (exp 319)
    tok0: u32,
    gap0: u32,
    in_tok: bool,
    topsh: u32, // ext bits 512 / 1024: log2 of the local-vocabulary window (`vocabulary_bits`)
    ens: Option<Helper>, // exp 183: a second engine whose p feeds the final mixer (`word_helper`)
    // Byte-constant caches updated once at bpos == 0 (avoiding up to 16 hardware divisions per byte)
    rcol: usize,
    icol: usize,
    // Last two ASCII punctuation bytes and their 1-based buf positions (O(1) lookup for `cdx`)
    punc_pos: [usize; 2],
    punc_byte: [u8; 2],
}

pub(crate) fn tbits_for(lvl: u8, len: usize) -> u8 {
    // bucket table: 16 bytes per bucket, about 2 buckets per input byte (capped per level)
    let cap = if lvl == 1 { 22 } else { 24 };
    ((len * 2).max(1 << 12).next_power_of_two().trailing_zeros() as u8).clamp(12, cap)
}

/// Table bits of a whole fast-engine stream (stored in its params, so the decoder never recomputes it): text and
/// untyped data at level 2 get 8 buckets per byte up to 2^26 (12 contexts x 2 nibble buckets touch up to 24 buckets a
/// byte), level 1 (medium) 2 per byte up to 2^24. Not pieces of a long stream (`without_helper`: coded side by side
/// outside the memory pool) and not other kinds (not measured). `tbits_for` stays as it is: the main model sizes a
/// fast sub-model with it and stores nothing.
pub(crate) fn tbits_stream(lvl: u8, len: usize, img: Option<(usize, usize)>) -> u8 {
    tbits_stream_for(crate::knobs::cfg(), lvl, len, img)
}

pub(crate) fn tbits_stream_for(s: &crate::knobs::Settings, lvl: u8, len: usize, img: Option<(usize, usize)>) -> u8 {
    // A `tables` setting above the default (2 GB) is used as it is: the table is that size (16 bytes a bucket, so
    // 4 GB = 2^28 buckets, 8 GB = 2^29), whatever the stream. Pieces of a long stream (`without_helper`) too: the
    // memory pool holds them back when the machine has less.
    if s.tables_mb > 2048 {
        return s.fast_table_bits() as u8;
    }
    let kind_ok = matches!(img, None | Some((_, 0x43 | 0x4E | 0x50 | 0x57)));
    if !kind_ok || NO_ENS.with(|f| f.get()) {
        return tbits_for(lvl, len);
    }
    let (want, cap) = if lvl == 1 { (len * 2, 24) } else { (len << 3, 26) };
    // (and no more than the `tables` setting allows: the default, 2 GB = 2^27 buckets, is above both caps)
    let cap = cap.min(s.fast_table_bits());
    want.max(1 << 12).next_power_of_two().trailing_zeros().clamp(12, cap) as u8
}

/// What a fast-engine stream holds, for the status line ("15 blocks: 9 text, 4 image, 2 x86"; exp 179).
fn kind_word(img: Option<(usize, usize)>) -> &'static str {
    match img {
        Some((_, 1..=4)) => "image",
        Some((_, 0xD0)) => "jpeg",
        Some((_, 0xA3)) => "mp3",
        Some((_, 0xA0)) => "audio",
        Some((_, 0xE0 | 0xE1)) => "x86",
        Some((_, 0xE2)) => "arm64",
        Some((_, 0xF0)) => "font",
        Some((_, 0x43 | 0x50 | 0x57)) => "text",
        Some((_, 0x4E)) => "numbers",
        _ => "data",
    }
}

/// The coding loops, compiled twice (exp 176): the AVX2 copy runs when the CPU has it (`isa::v3fn!`); the mixers
/// and maps are integer code, so both copies give the same bits.
#[inline(always)]
fn enc_k<const V: bool>(m: &mut Model, e: &mut Encoder, d: &[u8]) {
    for &c in d {
        m.begin_byte();
        if m.cr_len > 0 && m.cr {
            m.enc_cruise_byte(e, c);
            continue;
        }
        for k in (0..8).rev() {
            let y = (c >> k) as u32 & 1;
            let p = m.p_k_body::<V>();
            e.encode(y, p);
            m.update_k::<V>(y);
        }
    }
}

v3fn_chunk!(fn enc_loop(m: &mut Model, e: &mut Encoder, d: &[u8]) => enc_k);

#[inline(always)]
fn dec_k<const V: bool>(m: &mut Model, d: &mut Decoder, out: &mut Vec<u8>, n: usize) {
    if d.overrun() {
        // (damaged: the length stays right for the callers that count it, the checksum fails later)
        out.resize(out.len() + n, 0);
        return;
    }
    out.reserve(n);
    for _ in 0..n {
        m.begin_byte();
        if m.cr_len > 0 && m.cr {
            out.push(m.dec_cruise_byte(d));
            continue;
        }
        for _ in 0..8 {
            let y = d.decode(m.p_k_body::<V>());
            m.update_k::<V>(y);
        }
        out.push((m.c4 & 0xFF) as u8);
    }
}
v3fn_chunk!(fn dec_loop(m: &mut Model, d: &mut Decoder, out: &mut Vec<u8>, n: usize) => dec_k);

/// Models coding at once (exp 217): every block of a folder archive may cut its stream into pieces coded on
/// `light_jobs()` threads, and many blocks run side by side, so 8 blocks made 64 models (a table of up to 256 MB
/// each, plus buffers) while the memory plan counted 8: sloot-lab with `ablk=256` reached 28 GB in 26 s (and,
/// with the bitcode bug, 180 GB). A coder takes a slot for the length of its model, never while it waits for
/// others, so the count of live models stays at the core count and nothing can deadlock. The output is unchanged.
/// The models' memory is counted too: High's take over 2 GB each on big streams, and one per core could ask a 16 GB
/// machine for more than it has, so packing or unpacking ran out of memory. A model that does not fit
/// (`archive::light_budget`, less what the memory pool holds) waits for another to finish; one alone always runs.
static SLOTS: (std::sync::Mutex<(usize, u64)>, std::sync::Condvar) = (std::sync::Mutex::new((0, 0)), std::sync::Condvar::new());

/// What the fast engine's live models hold (for the memory pool, which counts them too). Kept apart from `SLOTS`
/// and read without its lock: the pool asks with its own lock held, and `coder_slot` asks the pool with this one
/// held, so taking both would let each wait for the other for ever.
static HELD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Models alive now (as `SLOTS` counts them, read without its lock: `helper::helper_slot`).
static CODERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Models of `SLOTS` coding right now. (A staggered fork's members are not counted: with threads=2, High on 48 MB
/// of text was 76 s with a helper thread beside each member and 82 s with them in line, same bytes.)
pub(super) fn coders() -> usize {
    CODERS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn held() -> u64 {
    HELD.load(std::sync::atomic::Ordering::Relaxed)
}

/// One live model's share of `SLOTS`: its bytes (and false: not counted, `archive::unslotted`).
struct CoderSlot(u64, bool);

fn coder_slot(mem: u64) -> CoderSlot {
    // preparing a batch (`archive::unslotted`): not held back by the coders of the blocks, nor counted with them
    if crate::archive::in_unslotted() {
        return CoderSlot(mem, false);
    }
    let _lent = crate::archive::lend_work_slot();
    let cap = crate::archive::light_jobs().max(1);
    let mut g = SLOTS.0.lock().unwrap();
    // (waits only while another coder is alive: that one never waits, so it ends and wakes this one; the budget is
    // read afresh every half second, as memory other programs free or take changes it)
    while g.0 >= cap || (g.0 > 0 && g.1 + mem > crate::archive::light_budget().saturating_sub(crate::archive::pool_used())) {
        g = SLOTS.1.wait_timeout(g, std::time::Duration::from_millis(500)).unwrap().0;
    }
    g.0 += 1;
    g.1 += mem;
    HELD.store(g.1, std::sync::atomic::Ordering::Relaxed);
    CODERS.store(g.0, std::sync::atomic::Ordering::Relaxed);
    CoderSlot(mem, true)
}

impl Drop for CoderSlot {
    fn drop(&mut self) {
        if !self.1 {
            return;
        }
        let mut g = SLOTS.0.lock().unwrap();
        g.0 -= 1;
        g.1 -= self.0;
        HELD.store(g.1, std::sync::atomic::Ordering::Relaxed);
        CODERS.store(g.0, std::sync::atomic::Ordering::Relaxed);
        drop(g);
        // (all: waiting coders differ in size)
        SLOTS.1.notify_all();
    }
}

/// Rough memory of one model of level `lvl` with 2^`tb` buckets on `len` bytes: bucket table, match table, history,
/// maps and mixers, and the ensemble helper's table where one runs.
pub fn model_mem(lvl: u8, tb: u8, len: usize) -> u64 {
    model_mem_for(crate::knobs::cfg(), lvl, tb, len)
}

pub(crate) fn model_mem_for(s: &crate::knobs::Settings, lvl: u8, tb: u8, len: usize) -> u64 {
    // (the helper: its table, its match table (at most 64 MB) and its own copy of the stream, `word::WordModel::new`)
    let ens = if lvl == 2 && s.word_helper && len >= ENS_MIN { (16u64 << tb.min(27)) + (64 << 20) + len as u64 } else { 0 };
    (16u64 << tb) + (4u64 << (tb as u64).saturating_sub(1).clamp(16, 24)) + len as u64 + (256 << 20) + ens
}

/// Bytes of a stream's params: `[FAST_REV, level, table bits, kind, stride: u32le, cruise length, cruise hold,
/// cruise bound, 1 = coded without the ensemble helper]`.
const PARAMS: usize = 12;

pub fn compress(data: &[u8], lvl: u8, img: Option<(usize, usize)>) -> (Vec<u8>, Vec<u8>) {
    let tb = tbits_stream(lvl, data.len(), img);
    let _slot = coder_slot(model_mem(lvl, tb, data.len()));
    let mut m = Model::new(lvl, tb, img, data.len());
    m.contexts();
    m.find_slots();
    // cruise (exp 114); certainty in 16ths above 4095 - 256: 0 off, 240 = 4079
    let crate::knobs::Cruise { length: crl, held: crk, certainty: crp } = crate::knobs::cfg().cruise;
    m.cr_len = crl as usize;
    m.cr_k = crk as u32;
    m.cr_p = if crp > 0 { 4095 - 256 + crp as i32 } else { 0 };
    let mut e = Encoder::new();
    let pg = crate::progress::task(format!("{} {}", kind_word(img), crate::progress::short(data.len() as u64)), data.len() as u64);
    for (i, part) in data.chunks(1 << 14).enumerate() {
        if crate::knobs::profile_changed() {
            return (Vec::new(), Vec::new());
        }
        pg.set((i << 14) as u64);
        pg.out((i << 14) as u64, e.out.len() as u64);
        enc_loop(&mut m, &mut e, part);
    }
    let (st, ch) = img.unwrap_or((0, 0));
    let mut params = vec![FAST_REV, lvl, tb, ch as u8];
    params.extend_from_slice(&(st as u32).to_le_bytes());
    params.extend_from_slice(&[crl, crk, crp, NO_ENS.with(|f| f.get()) as u8]);
    let out = e.finish();
    pg.out(data.len() as u64, out.len() as u64);
    (params, out)
}

pub fn decompress(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    if params.len() != PARAMS || !(MIN_FAST_REV..=FAST_REV).contains(&params[0]) || !(1..=2).contains(&params[1]) || !(12..=29).contains(&params[2]) || params[11] > 1 {
        return Err("unknown fast-engine parameters".into());
    }
    let rev = params[0];
    let ch = params[3] as usize;
    if !matches!(ch, 0..=4 | 0xA0 | 0xA3 | 0xD0 | 0xE0 | 0xE1 | 0xE2 | 0xF0 | 0x43 | 0x4E | 0x50 | 0x57) {
        return Err(format!("unknown fast-engine stream kind {ch:#x}"));
    }
    // (the decoder's pieces count as coders too)
    let _slot = coder_slot(model_mem(params[1], params[2], len));
    let st = u32::from_le_bytes(params[4..8].try_into().unwrap()) as usize;
    let img = if ch == 0xA0 { Some((st, ch)) } else if ch > 4 { Some((0, ch)) } else if ch > 0 && st > 0 { Some((st, ch)) } else { None };
    let new = || Model::new_rev(rev, params[1], params[2], img, len);
    let mut m = if params[11] == 1 { without_helper(new) } else { new() };
    m.contexts();
    m.find_slots();
    m.cr_len = params[8] as usize;
    m.cr_k = params[9] as u32;
    m.cr_p = if params[10] > 0 { 4095 - 256 + params[10] as i32 } else { 0 };
    let mut d = Decoder::new(payload);
    let mut out = Vec::with_capacity(crate::container::cap(len as u64));
    let pg = crate::progress::task(format!("{} {}", kind_word(img), crate::progress::short(len as u64)), len as u64);
    let mut i = 0;
    while i < len {
        pg.set(i as u64);
        let n = (len - i).min(1 << 14);
        dec_loop(&mut m, &mut d, &mut out, n);
        i += n;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exp 322: a plan cut by coding time is a layout the decoder takes (lengths add up, fork points rise and lie in
    /// the first piece), whatever the mix of repeats and new bytes; repeats make pieces longer.
    #[test]
    fn cost_plans_are_valid_layouts() {
        let mut r = 9u64;
        let mut rnd = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    (r >> 56) as u8
                })
                .collect()
        };
        let noise = rnd(3 << 20);
        let unit = rnd(5000);
        let mut mixed = rnd(1 << 20);
        while mixed.len() < 4 << 20 {
            mixed.extend_from_slice(&unit);
        }
        mixed.extend(rnd(1 << 20));
        for data in [&noise, &mixed] {
            for n in [2, 3, 6, 12] {
                let (forks, lens) = fork::stag_plan_cost(data, n, 2.0);
                assert_eq!(lens.len(), n);
                assert_eq!(lens.iter().sum::<usize>(), data.len());
                assert!(forks.windows(2).all(|w| w[0] <= w[1]) && forks[0] == 0 && forks[n - 1] <= lens[0]);
            }
        }
        // the cost of noise is even: the plan is the byte plan's (within a chunk's rounding)
        let (_, a) = fork::stag_plan_cost(&noise, 4, 2.0);
        let (_, b) = stag_plan(noise.len(), 4, 2.0);
        assert!(a.iter().zip(&b).all(|(x, y)| x.abs_diff(*y) < 1 << 16), "{a:?} {b:?}");
        // the repeats in the middle are cheap: the piece over them is longer than the byte plan's
        let (_, m) = fork::stag_plan_cost(&mixed, 3, 2.0);
        let (_, u) = stag_plan(mixed.len(), 3, 2.0);
        assert!(m[1] > u[1], "{m:?} {u:?}");
    }

    /// A damaged fork member that claims far more than its data can hold is an error, not an allocation of that size.
    #[test]
    fn a_fork_member_too_long_for_its_data_is_refused() {
        let len = u32::MAX as usize;
        // one member, level 2, 20-bit tables, generic, no cruise; its length; then its coded length (1) and 1 byte
        let mut params = vec![FAST_REV, 2, 20, 0, 0, 0, 0, 1];
        params.extend_from_slice(&(len as u32).to_le_bytes());
        let e = stag_decompress(&params, &[1, 0], len).unwrap_err();
        assert!(e.contains("corrupt"), "{e}");
    }

    /// Fast models starting while the memory pool takes and gives (as the BWT or PPMd pieces do beside them) never
    /// wait for each other for ever: each side reads the other's count without holding its own lock and the other's.
    #[test]
    fn slots_and_the_pool_do_not_wait_on_each_other() {
        let (tx, rx) = std::sync::mpsc::channel();
        for t in 0..8 {
            let tx = tx.clone();
            std::thread::spawn(move || {
                for _ in 0..2000 {
                    if t % 2 == 0 {
                        // a model is alive while the pool is asked, and the pool reads what the models hold (one slot at a
                        // time: a thread that asked for a second while holding the first would wait for itself when
                        // the slots are fewer than the threads, as on a two-core machine, and keep the others' too)
                        let a = coder_slot(1 << 20);
                        crate::archive::par_map_mem(&[1 << 20], |k| k);
                        drop(a);
                    } else {
                        crate::archive::par_map_mem(&[1 << 20, 1 << 20], |k| k);
                    }
                }
                tx.send(()).unwrap();
            });
        }
        for _ in 0..8 {
            rx.recv_timeout(std::time::Duration::from_secs(60)).expect("slots and pool waited on each other");
        }
    }
    #[test]
    fn staggered_fork_round_trip() {
        let mut d = Vec::new();
        for i in 0..40000u32 {
            d.extend_from_slice(format!("line {} of [[text]] with {} words
", i % 331, i % 17).as_bytes());
        }
        for &(n, kind) in &[(1usize, 0x43u8), (3, 0x43), (5, 0x57)] {
            let (p, c) = stag_compress(&d, 2, kind, n, 0.5);
            assert!(c.len() < d.len() / 4);
            assert_eq!(stag_decompress(&p, &c, d.len()).unwrap(), d, "n {n}");
        }
    }

    #[test]
    fn round_trip_levels_and_kinds() {
        // text, a table of records, noise, an image-like ramp
        let mut d = Vec::new();
        for i in 0..3000u32 {
            d.extend_from_slice(format!("line {i} the quick brown fox {}\n", i * 7 % 13).as_bytes());
        }
        for i in 0..2000u32 {
            d.extend_from_slice(&(i * 3).to_le_bytes());
            d.extend_from_slice(&[1, 2, (i % 5) as u8, 0]);
        }
        let mut x = 12345u32;
        for _ in 0..5000 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            d.push((x >> 16) as u8);
        }
        for lvl in 1..=2u8 {
            for img in [None, Some((64usize, 1usize)), Some((0, 0xE1)), Some((0, 0xD0)), Some((0, 0xA3)), Some((0x102, 0xA0)), Some((0, 0xE2))] {
                let (p, c) = compress(&d, lvl, img);
                let back = decompress(&p, &c, d.len()).unwrap();
                assert!(back == d, "level {lvl} kind {img:?}");
            }
        }
    }

    #[test]
    fn image_v2_rgb_round_trip() {
        // a smooth RGB gradient with noise, 3 channels (image model v2 at level 2)
        let (wd, ht) = (97usize, 61usize);
        let mut d = Vec::new();
        let mut x = 7u32;
        for y in 0..ht {
            for c in 0..wd {
                x = x.wrapping_mul(1103515245).wrapping_add(12345);
                let nz = (x >> 28) as usize;
                d.extend_from_slice(&[((c * 2 + nz) % 256) as u8, ((y * 3 + c + nz) % 256) as u8, ((c + y + nz / 2) % 256) as u8]);
            }
        }
        for lvl in 1..=2u8 {
            let (p, c) = compress(&d, lvl, Some((wd * 3, 3)));
            assert_eq!(p[0], FAST_REV);
            assert!(decompress(&p, &c, d.len()).unwrap() == d, "level {lvl}");
        }
    }

    #[test]
    fn apm_inv_matches_division() {
        for d in 1usize..=256 {
            let inv = (1u64 << 32).div_ceil(d as u64);
            for v in [0i32, 1, 16, 127, 255, 1024, 32768, 65520, 65535] {
                assert_eq!((((65536 - v) as u64 * inv) >> 32) as i32, (65536 - v) / d as i32, "y=1 v={v} d={d}");
                assert_eq!(-(((v as u64 * inv) >> 32) as i32), (-v) / d as i32, "y=0 v={v} d={d}");
            }
        }
    }
}
