//! CM predictor v0: hashed order-1..8 + word contexts (bit histories), order-0, match model,
//! 2-layer gated mixer, APM chain. Deterministic integer arithmetic only.

mod audio;
pub mod codex;
pub mod il;
pub mod num;
pub mod pyc;
pub(crate) mod tokpm;
mod image;
pub(crate) mod jpeg;
mod matcher;
pub(crate) mod oracle;
pub mod mp3;
pub mod textx;
pub mod ttf;
pub mod x86;
mod build;
mod contexts;
mod predict;
mod ctxin;
mod update;
mod share;

use jpeg::JState;
use matcher::MatchModel;

use crate::cm::{hash3, prefetch, Apm, Mixer, SlotTable, StateMap};
use crate::cm::logistic::{squash16, stretch};
use crate::cm::state::next;

/// Bumped whenever the model's predictions change (archives record it; mismatches are refused).
pub const MODEL_REV: u8 = 34;
/// Oldest CM model revision this build still decodes (rev 33 = 0.1.5 without `ppmx` bit).
pub const MIN_MODEL_REV: u8 = 33;

/// Searched feature contexts (exp 043): contexts 187-198, each a hash of the features whose bits are set (`fctx`):
/// class string x last punctuation; high nibbles x open bracket; first byte of line x last punctuation x high nibbles;
/// class string x last punctuation x open bracket; word0 x depth/indent x open bracket; ...
const FC_DEF: [u64; 12] = [65792, 393216, 229376, 327936, 266272, 8388864, 9437184, 9437185, 2359296, 134217760, 2148564992, 2685435904];
/// Upper bound of the context ids. 0-63: general (by mask: 0-50, then 51-63 shared by predicted-word / field, x86,
/// ARM64, font and UTF-16 contexts), 64-65 match byte, 72-74 records, 80-99 text extension, 112-123 sparse binary,
/// 144-155 code structure, 158-172 .NET IL / Python bytecode, 173-180 word classes, 184-186 numbers, 187-198 features.
pub(crate) const NCMAX: usize = 199;
const NC_IMG: usize = 44;
const NC_AUD: usize = 18;
const NC_JPG: usize = 24;
const NC_MP3: usize = 16;

const MINLEN: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Params {
    pub tbits: u8,  // log2(buckets) of the slot table
    pub mmbits: u8, // log2(entries) of the match-model table
    pub img: Option<(u32, u8)>, // 8-bit interleaved raster: (bytes per row, channels)
    pub x86: Option<bool>,      // x86 machine code (Some(true) = x64)
    pub arm: bool,              // ARM64 machine code (32-bit little-endian instruction words)
    pub jpeg: bool,             // JPEG coefficient stream (jpeg::serialize layout)
    pub mp3: bool,              // MP3 Huffman-decoded values (mp3::analyse_at layout)
    pub ttf: bool,              // sfnt font (TrueType / OpenType)
    pub audio: Option<(u8, u8)>, // zigzag PCM residuals, MSB first: (channels, bytes per sample)
    pub text: bool,             // the text configuration (marker 0xB0; 0xB5 and 0xB8 are text too)
    pub net: bool,              // .NET assembly: IL method-body contexts 158-163 (marker 0xB7)
    pub pyc: bool,              // Python bytecode skeleton (precomp kind 20 recon stream; marker 0xBA)
    pub num: bool,              // numeric model (model/num.rs; bit 7 of the match-table size byte)
    pub wd: bool,               // class-coded word dictionary stream (precomp kind 19, marker 0xB8)
    pub code: bool,             // code structure model (text that is not prose; marker 0xB5)
    pub ppmx: bool,             // PPM-II byte model inside the mixer (bit 6 of params[2], rev 34+)
    pub lite: bool,             // small fast model for estimates (never used for archives)
}

/// First-layer mixer selector sizes (all of them; the lite model uses the first 4).
fn sel_sizes(nc: usize) -> [usize; 19] {
    [32, 256, 256, (nc + 1) * 8, 2048, 1024, 2048, 65536, 1024, 4096, 2048, 288, 512, 4096, 512, 1032, 1536, 4096, 1024]
}

impl Params {
    pub fn for_len(len: usize) -> Self {
        let lg = (usize::BITS - len.max(1).leading_zeros()) as u8; // ~log2(len)+1
        Params { tbits: (lg as i64 + 1).clamp(12, crate::knobs::cfg().model_table_bits()) as u8, mmbits: lg.clamp(12, 24), img: None, x86: None, arm: false, jpeg: false, mp3: false, ttf: false, audio: None, text: false, code: false, net: false, pyc: false, wd: false, num: false, ppmx: false, lite: false }
    }
}

#[derive(Clone)]
pub struct Predictor {
    buf: Vec<u8>,
    c0: u32,
    bp: u32,
    nib: usize,
    c4: u32,
    c8: u32,
    word0: u32,
    word1: u32,
    word2: u32,
    c12: u32,
    indent: u32,    // leading spaces/tabs of the current line
    in_indent: bool,
    depth: u32,     // ( [ { nesting depth
    // text/code model state
    mask: u32,   // 3-bit character classes of the last 10 bytes
    groups: u32, // 2-bit coarse classes of the last 16 bytes
    tok: [u32; 3],  // identifier/number tokens [A-Za-z0-9_]+ (case-sensitive), tok[0] = current
    gap: [u32; 2],  // punctuation runs between tokens
    in_tok: bool,
    ltok: u32,      // first token of the current line
    ltok_set: bool,
    para: u32,        // hash of the current paragraph's start position
    keyword: u32,     // token that introduced the current "keyword:" / "keyword=" section
    word3: u32,
    wnext: Vec<u32>, // word successor tables: [h(prev word)] -> next word, [h(prev 2 words)] -> next word
    wpred: [u32; 2], // predicted next word (bigram, trigram)
    // field alignment: start positions of the delimiter-separated fields of the current and previous line
    fcur: [u32; 64],
    nfcur: usize,
    fprev: [u32; 64],
    nfprev: usize,
    prev_end: u32, // position of the previous line's newline
    opened: [u8; 16], // stack of unmatched ( [ { <
    nopen: usize,
    // O(1) incremental trackers for searched feature contexts (f16, f21, f23, wiki_state): bit-exact
    punc_pos: [usize; 2],
    punc_byte: [u8; 2],
    sent_pos: usize,
    sent_sp: u32,
    wiki_pos: usize,
    x86: Option<(crate::model::x86::X86, bool)>,
    arm: Option<[u32; 4]>, // ARM64: last four complete instruction words (newest first; they arrive big-endian)
    jp: Option<Box<JState>>,
    m3: Option<Box<crate::model::mp3::Mp3St>>,
    ttf: Option<Box<crate::model::ttf::Ttf>>,
    num: Option<Box<num::Num>>, // numeric model for structured text (Params.num; contexts 184-186)
    tpm: Option<Box<tokpm::TokPm>>, // word-level predictor for class-coded text
    wdm: bool,   // dictionary-coded text: bytes 0x80..0xBF start a word code, 0xC0..0xFF continue it
    leads: u32,  // class (lead byte) of the last word tokens, newest in the low byte; 0x7f = spelled word
    lead0: u32,
    tx: Option<textx::TextX>, // text extension (contexts 80-99)
    pyc: Option<pyc::Pyc>,    // Python bytecode skeleton tracker (contexts 158-172, Params.pyc)
    net_il: Option<il::Il>,   // .NET IL tracker (contexts 158-163)
    cx: Option<codex::CodeX>, // code structure model (contexts 144-155, mixer inputs, selectors)
    aud: Option<(usize, usize)>,
    aavg: [u32; 16],
    ahist: [[u32; 4]; 16],
    ht: SlotTable,
    ctxs: Vec<usize>, // enabled context kinds
    ord_mask: u8,     // bit i (i < 8): i < ctxs.len() && ctxs[i] <= 6
    hctx: [u32; NCMAX],
    hx: [u32; NCMAX], // second hash word per context (tables over 2^24 buckets), else 0
    big: bool,
    slot: [usize; NCMAX],
    sm: crate::cm::statemap::FlatMaps,  // per context: bit-history state -> probability
    // interleaved per-context run (low 32: chk16 | count8 | byte8) and byte history (high 32: n | b3 | b2):
    // one cache line and one TLB entry per context instead of two separate tables
    rh: Vec<u64>,
    rmask: usize,
    run: [u32; NCMAX + 8], // (count << 8 | byte) for the current byte's contexts, 0 = none (padded for AVX2 loads)
    rsm: crate::cm::statemap::FlatMaps, // per context: run / previous-byte input
    hb: [u32; NCMAX + 8],
    bsm: crate::cm::statemap::FlatMaps,
    bhn: usize,
    a4: Apm,
    // 2D neighbourhood match for images: hash of (WW, W, NW, N, NE) pixels -> last pixel start with that neighbourhood
    imt: Vec<u32>,
    im_pos: usize, // predicted pixel start (0 = none)
    im_len: u32,   // consecutive pixels predicted correctly
    // NLMS pixel predictor per channel (integer, 16.16 weights over 8 neighbourhood features)
    il_w: [[i64; 8]; 4],
    il_x: [i64; 8],
    il_pred: i64,
    il_c: usize,
    il_pending: bool,
    il_err: [i32; 4], // last residual per channel
    a5: Apm,
    a9: Option<Apm>,  // code-structure SSE: line state x partial byte
    a10: Option<Apm>, // bracket frame, lexical state, in-token x partial byte
    misses: u32,
    fletter: u32,
    para0: u32, // paragraph start (exp 043 features)
    gap0: u32,  // last complete gap token between words (hash)
    gcur: u32,  // current gap token
    fm: Mixer,
    img: Option<(usize, usize)>,
    // record model: fixed-length records detected from repeating byte distances
    cpos: Vec<[u32; 4]>, // last 4 positions of each byte value
    rlen: usize,
    rcand: usize,
    rcount: u32,
    // text columns
    line0: usize, // start of current line
    line1: usize, // start of previous line
    // indirect: byte that followed each bigram / each byte last times
    ind2: Vec<u16>,
    ind1: Vec<u32>,
    sxr: u32, // 2 bits per byte: (byte == byte 5 back, byte == 0), for 4-byte structures and zero runs
    m2_inputs: usize, // first-layer selectors
    // word recency (exp 081, replaces first-layer selector `rsw`, 0 = off): log2 distance since the current word was
    // last followed by the last byte, x partial byte
    rsw: usize,
    wpos: Vec<u32>,
    wdist: u32,
    // a second, differently built model: the fast engine at level `fxm`; its p is a mixer input
    // exp 221, knob `ppm_mixer`: the PPM-Mix engine as a model inside the mixer (single streams only)
    ppmx: Option<Box<crate::ppmi::PpmIn>>,
    isel: usize, // image: mixer selector context (channel + local activity)
    ipred: u32,  // image: main gradient prediction (APM context)
    o0: StateMap,
    // direct maps: order-1 [c1][c0] and order-2 [hash(c2,c1)][c0], each with a fast and a slow rate
    d1f: StateMap,
    d1s: StateMap,
    d2f: StateMap,
    d2s: StateMap,
    mm: MatchModel,
    mm2: Option<MatchModel>,
    orc: Option<oracle::Oracle>, // rule model (exp 058)
    dmc: Vec<crate::cm::Dmc>,
    m1: Mixer,
    m2: Mixer,
    // 3-layer mixing (all but the lite model): a middle layer re-mixes the first layer's outputs with a weight vector
    // per selector context (the same contexts that chose the first-layer sets), and a combining layer mixes the
    // middle outputs plus skip connections from the first layer
    mx3: bool,
    mid: Mixer,
    comb: Mixer,
    a1: Apm,
    a2: Apm,
    a3: Apm,
    pr: i32, // final 16-bit probability of a 1
    // Cruise mode: after `CR_K` bytes in a row where every bit was predicted with p >= 1 - CR_THR/65536, inside a
    // match of at least `CR_LEN` bytes, the next byte is coded by a small match-only predictor (cr_t) and the full
    // model is neither evaluated nor updated. The first doubtful bit ends the streak and the full model resumes at the
    // next byte boundary.
    cr_on: bool,
    cruise: bool,
    streak: u32,
    byte_ok: bool,
    cr_t: Vec<u32>, // 22-bit probability << 10 | count: [1..256) order-0 within the byte, [512..1024) match (len, bp, bit)
    cr_idx: usize,
    // Byte-constant caches updated once at bp == 0 (avoiding per-bit division and hash3 recomputation)
    bc_cl: usize,
    bc_sel7: usize,
    bc_col63: usize,
    bc_rc: usize,
    bc_a3: usize,
    bc_a5: usize,
    bc_a10: usize,
}

const CR_LEN: usize = 64;
const CR_K: u32 = 32;
const CR_THR: i32 = 64;
const CR_LIM: u32 = 1023;

#[inline(always)]
fn word0h(w: u32, c4: u32) -> u32 {
    w ^ (c4 & 0xff) << 24
}

impl crate::cm::snap::Snap for Predictor {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        use crate::cm::snap::snap_each;
        s.check(self.snappable() as usize);
        crate::snap_fields!(self, s, buf, c0, bp, nib, c4, c8, word0, word1, word2, c12, indent, in_indent, depth, mask, misses, fletter, para0, gap0, gcur,
            groups, tok, gap, in_tok, ltok, ltok_set, para, keyword, word3, wnext, wpred, fcur, nfcur, fprev, nfprev,
            prev_end, opened, nopen, punc_pos, punc_byte, sent_pos, sent_sp, wiki_pos, x86, net_il, pyc, tpm, num, wdm, leads, lead0, tx, cx, arm, aud, aavg, ahist, ht, ctxs, ord_mask,
            hctx, hx, big, slot);
        crate::snap_fields!(self, s, sm);
        crate::snap_fields!(self, s, rh, rmask, run);
        crate::snap_fields!(self, s, rsm);
        crate::snap_fields!(self, s, hb, bhn, bsm);
        crate::snap_fields!(self, s, a4, imt, im_pos, im_len, il_w, il_x, il_pred, il_c, il_pending, il_err, a5, a9, a10, fm, img, cpos, rlen, rcand, rcount,
            line0, line1, ind2, ind1, sxr, m2_inputs, rsw, wpos, wdist, isel, ipred, o0, d1f, d1s, d2f, d2s, mm, mm2);
        snap_each(&mut self.dmc, s);
        crate::snap_fields!(self, s, m1, m2, mx3, mid, comb, a1, a2, a3, pr, cr_on, cruise, streak, byte_ok, cr_t, cr_idx);
        // the byte-constant caches set at bp == 0 (predict.rs): a copy taken at a byte boundary must carry them, or
        // bits 1..7 of the copy's first byte would read the copy's own stale values
        crate::snap_fields!(self, s, bc_cl, bc_sel7, bc_col63, bc_rc, bc_a3, bc_a5, bc_a10);
    }
}
