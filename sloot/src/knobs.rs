//! What each profile does, and the knobs that change it.
//!
//! A profile is a `Settings` value, written out below. A few of its choices are knobs a user may set
//! (`SLOOT_KNOBS="name=value,..."`), listed in `header.rs`. An archive stores its profile and the knobs it was made
//! with, so it unpacks without any environment.

use std::sync::OnceLock;

pub use crate::header::{BUILD_REV, PROFILES};
use crate::header::{self, RUNTIME, STORED};

/// Brotli / LZ / PPMd / BWT coding (fastest, fast, normal).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Lz {
    /// 1: fastest, 2: fast and normal.
    pub level: u8,
    /// Use brotli at this quality instead of sloot's LZ.
    pub brotli: Option<u32>,
    /// Machine code goes to LZMA2 at this preset (with brotli).
    pub lzma_code: Option<u32>,
    /// Machine code goes to the LZ coder (otherwise to the fast engine).
    pub x86: bool,
    /// Text goes to PPMd or BWT where that beats LZ.
    pub ppm: bool,
    /// Find repeats anywhere earlier in a block.
    pub long_range: bool,
    /// Whole files share large blocks, sorted by extension and name.
    pub solid_by_name: bool,
}

/// Which extra contexts the light fast engine (level 1) uses.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Light {
    pub order0: bool,
    pub long_match: bool,
    pub fonts: bool,
    pub x86: bool,
    pub image: bool,
    pub audio: bool,
    /// Contexts for line layout in code and tables.
    pub code_layout: bool,
}

const NO_LIGHT: Light = Light { order0: false, long_match: false, fonts: false, x86: false, image: false, audio: false, code_layout: false };

/// The fast engine ends a long, certain match early ("cruise"): the match length that starts it, how long the match
/// must have held, and the certainty needed. All 0 = off.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Cruise {
    pub length: u8,
    pub held: u8,
    pub certainty: u8,
}

const CRUISE: Cruise = Cruise { length: 16, held: 4, certainty: 255 };
const NO_CRUISE: Cruise = Cruise { length: 0, held: 8, certainty: 0 };

#[derive(Clone, Debug)]
pub struct Settings {
    /// Set for the profiles coded by LZ / PPMd / BWT.
    pub lz: Option<Lz>,
    /// Level of the fast context-mixing engine: 0 = not used, 1 = light (medium), 3 = all contexts (high).
    pub fast: u8,

    // files and blocks
    /// Unpack zip, PNG, PDF and the like, and compress what is inside (knob `unpack`).
    pub unpack: bool,
    /// Small files share blocks (knob `solid=0` turns it off).
    pub solid: bool,
    /// Blocks are shared by kind of content, not by extension.
    pub group_by_kind: bool,
    /// Largest shared block (knob `solid`, MB).
    pub block_mb: usize,
    /// A file this big gets a block of its own.
    pub alone_kb: usize,
    /// Recompress JPEG photos (knob `jpeg`) and MP3 audio (knob `mp3`).
    pub jpeg: bool,
    pub mp3: bool,
    /// Turn big text into word codes first (knob `dictionary`).
    pub dictionary: bool,
    /// Smallest text the word dictionary is used on.
    pub dictionary_from: usize,
    /// Most text the word dictionary studies (0 = all).
    pub dictionary_sample_mb: usize,
    /// Leave a compressed part packed when it would grow more than this many times (0 = no limit; text exempt).
    pub unpack_limit: usize,
    /// A second prediction stage for audio samples.
    pub audio_refine: bool,
    /// Unwrap formats that cost much time to re-create for little gain: LZMA (7z, xz, .lzma), bzip2, FLAC. Off in
    /// fastest (exp 224: a 9 MB 7z took 5 s on one core and saved nothing; FLAC 0.14 MB of 19 MB for 1 s).
    pub slow_formats: bool,
    /// Audio predictor stages (precomp/lms.rs): 0 all three (2048, 256 and 16 taps), 1 without the 2048-tap one.
    pub audio_taps: u8,

    // other coders
    /// Binary data goes to LZMA2 at this preset where that suits it, in pieces of `lzma_piece_mb`.
    pub lzma_binary: Option<u32>,
    pub lzma_piece_mb: usize,
    /// Natural-language text from this size on goes to BWT instead of the fast engine (0 = never).
    pub bwt_from_kb: usize,
    /// Reach of the BWT.
    pub bwt_block_mb: usize,

    // fast engine
    pub light: Light,
    /// Level 2 streams take every context group, not just the basic ones (high; elsewhere only a few streams run at
    /// level 2).
    pub all_contexts: bool,
    pub cruise: Cruise,
    /// A second, word-based model helps on large streams.
    pub word_helper: bool,
    /// Window of the local vocabulary contexts, as a power of two in bytes.
    pub vocabulary_bits: u32,
    /// MP3 contexts left out (one bit each).
    pub mp3_drop: u32,

    // memory
    /// Largest model table, MB (knob `tables`); powers of two.
    pub tables_mb: usize,
    /// Memory ceiling for parallel work, MB; 0 = none (knob `memory_limit`).
    pub memory_limit_mb: usize,
    /// Memory budget to assume instead of what the PC has, MB; 0 = measure (knob `memory`).
    pub memory_mb: usize,
    /// Worker threads; 0 = every core (knob `threads`).
    pub threads: usize,

    // full model (ultra)
    /// A long stream is coded by several workers (knob `split`).
    pub split: bool,
    /// How many workers share one text stream (knob `pieces`). Fewer is smaller and slower.
    pub pieces: usize,
    /// A middle mixer layer (knob `mixer_layer`): about 0.7 % smaller, 15 % slower.
    pub mixer_layer: bool,
    /// A PPM byte model inside the mixer (knob `ppm_mixer`): about 0.2 % smaller, 8 % slower.
    pub ppm_mixer: bool,
}

const NORMAL_LZ: Lz = Lz { level: 2, brotli: None, lzma_code: None, x86: false, ppm: true, long_range: true, solid_by_name: true };

impl Settings {
    pub fn profile(index: usize) -> Settings {
        // what most profiles share
        let base = Settings {
            lz: None,
            fast: 0,
            unpack: true,
            solid: true,
            group_by_kind: true,
            block_mb: 4,
            alone_kb: 2048,
            jpeg: true,
            mp3: true,
            dictionary: true,
            dictionary_from: 1 << 20,
            dictionary_sample_mb: 0,
            unpack_limit: 0,
            audio_refine: true,
            slow_formats: true,
            audio_taps: 0,
            lzma_binary: None,
            lzma_piece_mb: 16,
            bwt_from_kb: 0,
            bwt_block_mb: 128,
            light: NO_LIGHT,
            all_contexts: false,
            cruise: NO_CRUISE,
            word_helper: false,
            vocabulary_bits: 14,
            mp3_drop: 0,
            tables_mb: 2048,
            memory_limit_mb: 0,
            memory_mb: 0,
            threads: 0,
            split: false,
            pieces: 6,
            mixer_layer: false,
            ppm_mixer: true,
        };
        // fast and normal
        let lz = Settings {
            lz: Some(NORMAL_LZ),
            group_by_kind: false,
            block_mb: 1024,
            alone_kb: 128,
            dictionary_sample_mb: 256,
            lzma_binary: Some(6),
            lzma_piece_mb: 4,
            ..base.clone()
        };
        match PROFILES[index] {
            // PPMd for text (exp 234), brotli for the rest, LZMA2 (preset 5, exp 233) for binary data, pixels and
            // audio to the sample coder (pix.rs), in pieces on every core. Files are unpacked (exp 224: dev 62.5 % -> 55.4 %, 3 s -> 9 s), except
            // the formats that are slow to re-create for little gain; JPEG and MP3 stay as they are.
            "fastest" => Settings {
                lz: Some(Lz { level: 1, brotli: Some(6), lzma_code: Some(5), x86: true, ppm: false, long_range: false, solid_by_name: false }),
                jpeg: false,
                mp3: false,
                block_mb: 1024,
                dictionary_sample_mb: 256,
                audio_refine: false,
                slow_formats: false,
                audio_taps: 1,
                ..base
            },
            // normal without JPEG and MP3 recompression (most of its time for a few percent of its size)
            "fast" => Settings {
                jpeg: false,
                mp3: false,
                audio_refine: false,
                light: Light { x86: true, image: true, ..NO_LIGHT },
                cruise: CRUISE,
                ..lz
            },
            // formats unwrapped, LZ for binary data and pixels, PPMd or BWT for text
            "normal" => Settings { light: Light { x86: true, image: true, audio: true, ..NO_LIGHT }, cruise: CRUISE, mp3_drop: 0x3fc, ..lz },
            // light context mixing on every core
            "medium" => Settings {
                fast: 1,
                unpack_limit: 128,
                lzma_binary: Some(6),
                bwt_from_kb: 32 << 10,
                bwt_block_mb: 1024,
                light: Light { order0: true, long_match: true, fonts: true, x86: true, image: true, audio: true, code_layout: true },
                cruise: CRUISE,
                ..base
            },
            // the fast engine with all its contexts, a second word model on large streams
            "high" => Settings {
                fast: 2,
                bwt_from_kb: 512 << 10,
                bwt_block_mb: 1024,
                light: Light { code_layout: true, ..NO_LIGHT },
                cruise: CRUISE,
                all_contexts: true,
                word_helper: true,
                vocabulary_bits: 12,
                ..base
            },
            // the full context-mixing model (dictionary_from=1M matches fastest..high: faster + smaller on 1-8 MB text)
            _ => Settings { split: true, dictionary_from: 1 << 20, ..base },
        }
    }

    /// Apply one knob (a name from `header::STORED` or `header::RUNTIME`).
    fn apply(&mut self, name: &str, v: i64) {
        let n = v.max(0) as usize;
        match name {
            "tables" => self.tables_mb = n.clamp(1, 8192),
            "split" => self.split = v != 0,
            "pieces" => self.pieces = n.clamp(1, 64),
            "mixer_layer" => self.mixer_layer = v != 0,
            "ppm_mixer" => self.ppm_mixer = v != 0,
            "jpeg" => self.jpeg = v != 0,
            "mp3" => self.mp3 = v != 0,
            "dictionary" => self.dictionary = v != 0,
            "unpack" => self.unpack = v != 0,
            "memory_limit" => self.memory_limit_mb = n,
            "solid" if n == 0 => {
                self.solid = false;
                if let Some(l) = &mut self.lz {
                    l.solid_by_name = false;
                }
            }
            "solid" => {
                self.block_mb = n.min(1 << 16);
                // a chosen size also bundles files up to that size
                if self.lz.is_none_or(|l| !l.solid_by_name) {
                    self.alone_kb = self.block_mb << 10;
                }
            }
            "threads" => self.threads = n,
            "memory" => self.memory_mb = n,
            _ => {}
        }
    }

    /// Coded by the fast engine or LZ: one block per core, whatever its size.
    pub fn light_coders(&self) -> bool {
        self.fast > 0 || self.lz.is_some()
    }

    /// log2 of `tables_mb`.
    fn table_log(&self) -> u32 {
        self.tables_mb.max(1).ilog2()
    }

    /// Full model: log2 of the most 64-byte slots in its table.
    pub fn model_table_bits(&self) -> i64 {
        (self.table_log() as i64 + 14).clamp(12, 27)
    }

    /// Fast engine: log2 of the most 16-byte buckets in a table.
    pub fn fast_table_bits(&self) -> u32 {
        (self.table_log() + 16).clamp(16, 29)
    }

    /// Auto-fit solid block, BWT block and table sizes so a single coder stays inside `memory_limit` (when set).
    fn fit_memory_limit(&mut self) {
        if self.memory_limit_mb == 0 {
            return;
        }
        let avail = crate::archive::mem_cap_for(self.memory_limit_mb);
        // BWT uses ~7x its block size plus 1 MB; clamp or disable if even 16 MB (~113 MB) does not fit
        let max_bwt = ((avail.saturating_sub(1 << 20) / 7) >> 20) as usize;
        if max_bwt < 16 {
            self.bwt_block_mb = 0;
            self.bwt_from_kb = 0;
        } else {
            self.bwt_block_mb = self.bwt_block_mb.min(max_bwt);
        }
        if let Some(mut l) = self.lz {
            let lz_need = |mb: usize, long_range: bool| -> u64 {
                let b = (mb as u64) << 20;
                let far = if long_range { crate::lz::far_mem(b as usize) } else { 0 };
                3 * b + far + (256 << 20)
            };
            if lz_need(self.block_mb, l.long_range) > avail {
                let fit = |long_range: bool, hi: usize| -> usize {
                    let (mut lo, mut hi, mut best) = (1usize, hi.max(1), 0usize);
                    while lo <= hi {
                        let mid = lo + (hi - lo) / 2;
                        if lz_need(mid, long_range) <= avail {
                            best = mid;
                            lo = mid + 1;
                        } else {
                            if mid == 0 { break; }
                            hi = mid - 1;
                        }
                    }
                    best
                };
                let b = fit(l.long_range, self.block_mb);
                if b > 0 {
                    self.block_mb = b;
                } else {
                    l.long_range = false;
                    self.lz = Some(l);
                    self.block_mb = fit(false, self.block_mb).max(1);
                }
            }
            self.alone_kb = self.alone_kb.min(self.block_mb << 10);
            return;
        }
        if self.fast > 0 {
            let fast_need = |s: &Settings| -> u64 {
                let stream = (s.block_mb << 20).max(24 << 20);
                let tb = crate::fast::tbits_stream_for(s, s.fast, 1 << 30, None);
                crate::fast::model_mem_for(s, s.fast, tb, stream) + stream as u64
            };
            if fast_need(self) > avail && self.block_mb > 24 {
                let (mut lo, mut hi, mut best) = (24usize, self.block_mb, 24usize);
                while lo <= hi {
                    let mid = lo + (hi - lo) / 2;
                    let mut probe = self.clone();
                    probe.block_mb = mid;
                    if fast_need(&probe) <= avail {
                        best = mid;
                        lo = mid + 1;
                    } else {
                        hi = mid - 1;
                    }
                }
                self.block_mb = best;
            }
            while fast_need(self) > avail {
                if self.word_helper && self.tables_mb <= 256 {
                    self.word_helper = false;
                } else if self.tables_mb > 1 {
                    self.tables_mb = (self.tables_mb / 2).max(1);
                } else if self.word_helper {
                    self.word_helper = false;
                } else if self.block_mb > 1 {
                    self.block_mb = (self.block_mb / 2).max(1);
                } else {
                    break;
                }
            }
            self.alone_kb = self.alone_kb.min(self.block_mb << 10);
            return;
        }
        let cm_need = |s: &Settings| -> u64 {
            let blk = (1u64 << (s.model_table_bits() - 1)).max((s.block_mb as u64) << 20);
            crate::archive::block_mem_for(s, blk) + blk
        };
        if cm_need(self) > avail {
            // First fit `block_mb` down to the profile's natural slot-table size (16 MB at default 2 GB), then shrink
            // `tables_mb` and `block_mb` together if still above `avail`.
            let cap_blk = (1usize << (self.model_table_bits() - 1)) >> 20;
            if self.block_mb > cap_blk.max(4) {
                let (mut lo, mut hi, mut best) = (4usize, self.block_mb, 4usize);
                while lo <= hi {
                    let mid = lo + (hi - lo) / 2;
                    let mut probe = self.clone();
                    probe.block_mb = mid;
                    if cm_need(&probe) <= avail {
                        best = mid;
                        lo = mid + 1;
                    } else {
                        hi = mid - 1;
                    }
                }
                self.block_mb = best;
            }
            while cm_need(self) > avail {
                if self.tables_mb > 1 {
                    self.tables_mb = (self.tables_mb / 2).max(1);
                } else if self.block_mb > 1 {
                    self.block_mb = (self.block_mb / 2).max(1);
                } else {
                    break;
                }
            }
        }
        self.alone_kb = self.alone_kb.min(self.block_mb << 10);
    }
}

/// The settings in effect in this process.
pub struct Config {
    pub profile: usize,
    /// The stored knobs, as the header holds them.
    pub knobs: String,
    pub s: Settings,
}

static CONFIG: OnceLock<Config> = OnceLock::new();
/// Live profile override requested via `SLOOT_CONTROL` (`profile=<name>`): `usize::MAX` = use `CONFIG.profile`.
static LIVE_PROFILE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
/// Monotonic generation bumped on every live profile switch so in-flight slow blocks can abort and restart.
static PROFILE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// Lazily built `Settings` for each profile index (keeping this run's knobs), returned as `&'static Settings`.
static LIVE_CACHE: [OnceLock<Settings>; 6] = [const { OnceLock::new() }; 6];

thread_local! {
    /// Per-block pinned `Settings` so a live profile switch never changes settings mid-block.
    static PINNED: std::cell::Cell<Option<&'static Settings>> = const { std::cell::Cell::new(None) };
    /// `PROFILE_GEN` when this block started (0 = not inside a restartable block).
    static PINNED_GEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// `knobs`, split into (what an archive stores, what only this run uses), later repeats of a name dropped.
fn split_knobs(knobs: &str) -> Result<(String, Vec<(String, i64)>), String> {
    let mut seen: Vec<(String, i64)> = Vec::new();
    for (k, v) in header::parse(knobs)? {
        if !seen.iter().any(|(n, _)| *n == k) {
            seen.push((k, v));
        }
    }
    // stored knobs in the order of `STORED`, so equal settings make equal headers
    let stored: Vec<String> = STORED.iter().filter_map(|n| seen.iter().find(|(k, _)| k == n).map(|(k, v)| format!("{k}={v}"))).collect();
    let run = seen.into_iter().filter(|(k, _)| RUNTIME.contains(&k.as_str())).collect();
    Ok((stored.join(","), run))
}

/// The stored part of a knob string.
pub fn stored_form(knobs: &str) -> Result<String, String> {
    Ok(split_knobs(knobs)?.0)
}

/// The knob string of the environment.
pub fn env() -> String {
    std::env::var("SLOOT_KNOBS").unwrap_or_default()
}

pub(crate) fn config(profile: usize, knobs: &str) -> Result<Config, String> {
    let (stored, mut run) = split_knobs(knobs)?;
    // runtime knobs also come from the environment (a decoder passes the archive's stored knobs only)
    for (k, v) in split_knobs(&env()).map(|e| e.1).unwrap_or_default() {
        if !run.iter().any(|(n, _)| *n == k) {
            run.push((k, v));
        }
    }
    let mut s = Settings::profile(profile);
    for (k, v) in header::parse(&stored)?.into_iter().chain(run) {
        s.apply(&k, v);
    }
    s.fit_memory_limit();
    Ok(Config { profile, knobs: stored, s })
}

/// Fix this process's settings: a profile and knobs (the first copy of a name wins; runtime knobs of SLOOT_KNOBS are
/// added). Must come before the first `cfg` call; an error if other settings are already in effect.
pub fn set(profile: usize, knobs: &str) -> Result<(), String> {
    let c = config(profile, knobs)?;
    let (p, k) = (c.profile, c.knobs.clone());
    let have = CONFIG.get_or_init(|| in_effect(c));
    if have.profile == p && have.knobs == k { Ok(()) } else { Err("internal error: settings read too late".into()) }
}

/// Settings taking effect: a thread count keeps the process to that many processors (`cpu::limit_threads`).
fn in_effect(c: Config) -> Config {
    crate::cpu::limit_threads(c.s.threads);
    c
}

/// `set` by profile name.
pub fn set_named(profile: &str, knobs: &str) -> Result<(), String> {
    set(index(profile)?, knobs)
}

pub fn index(profile: &str) -> Result<usize, String> {
    PROFILES.iter().position(|p| *p == profile).ok_or_else(|| format!("unknown profile {profile} (have: {})", PROFILES.join(", ")))
}

pub const DEFAULT_PROFILE: &str = "high";

/// The settings in effect. Nothing chosen yet: the default profile with the environment's knobs.
pub fn config_now() -> &'static Config {
    CONFIG.get_or_init(|| {
        let p = index(DEFAULT_PROFILE).unwrap_or(0);
        in_effect(config(p, &env()).or_else(|_| config(p, "")).expect("the default profile"))
    })
}

pub fn cfg() -> &'static Settings {
    PINNED.with(|p| p.get()).unwrap_or_else(|| &config_now().s)
}

/// Request a live profile change (from `SLOOT_CONTROL`); takes effect on the next block that starts coding
/// and wakes memory-pool waiters so queued blocks re-evaluate their memory weight immediately.
pub fn set_live_profile(name: &str) {
    if let Ok(idx) = index(name) {
        let base = config_now().profile;
        let prev = LIVE_PROFILE.load(std::sync::atomic::Ordering::Relaxed);
        let cur = if prev < PROFILES.len() { prev } else { base };
        if cur != idx {
            LIVE_PROFILE.store(idx, std::sync::atomic::Ordering::Relaxed);
            PROFILE_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::archive::wake_pool();
        }
    }
}

/// True once a live profile change has been requested via `SLOOT_CONTROL`.
pub(crate) fn live_overridden() -> bool {
    LIVE_PROFILE.load(std::sync::atomic::Ordering::Relaxed) < PROFILES.len()
}

/// Current live-profile generation counter.
#[inline(always)]
pub(crate) fn profile_gen() -> u64 {
    PROFILE_GEN.load(std::sync::atomic::Ordering::Relaxed)
}

/// True inside a restartable block when the live profile was changed after this block started coding.
#[inline(always)]
pub(crate) fn profile_changed() -> bool {
    let g = PINNED_GEN.with(|c| c.get());
    g != 0 && profile_gen() != g
}

/// The `Settings` for the currently requested live profile (preserving this run's knobs).
pub fn live_cfg() -> &'static Settings {
    let base = config_now();
    let idx = LIVE_PROFILE.load(std::sync::atomic::Ordering::Relaxed);
    if idx < PROFILES.len() && idx != base.profile {
        LIVE_CACHE[idx].get_or_init(|| config(idx, &base.knobs).map(|c| c.s).unwrap_or_else(|_| Settings::profile(idx)))
    } else {
        &base.s
    }
}

/// This thread's pinned `(Settings, generation)` (carried to helper threads by `progress::carry`).
pub(crate) fn pinned() -> (Option<&'static Settings>, u64) {
    (PINNED.with(|p| p.get()), PINNED_GEN.with(|g| g.get()))
}

pub(crate) fn set_pinned(s: (Option<&'static Settings>, u64)) {
    PINNED.with(|p| p.set(s.0));
    PINNED_GEN.with(|g| g.set(s.1));
}

/// Run `f` with the current live profile pinned to this thread (and any helper threads it forks via `carry`),
/// so a subsequent live profile change never alters settings mid-block (and slow coders can abort & restart).
pub(crate) fn with_live_profile<T>(f: impl FnOnce() -> T) -> T {
    let gen = PROFILE_GEN.load(std::sync::atomic::Ordering::Relaxed);
    let prev = pinned();
    set_pinned((Some(live_cfg()), gen));
    let out = f();
    set_pinned(prev);
    out
}

/// Worker threads this process may use (knob `threads`, default: every core). Caps the block / piece workers and the
/// format scan. The main model's output does not depend on it; the LZ profiles cut a block into one
/// piece per thread, so their archives differ slightly with the count (any build unpacks them). With 1, the few fixed
/// forks (a stream's parts) run one after the other.
pub fn threads() -> usize {
    match cfg().threads {
        0 => crate::cpu::cap().unwrap_or_else(|| {
            static AVAIL: OnceLock<usize> = OnceLock::new();
            *AVAIL.get_or_init(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4))
        }),
        t => t.min(256),
    }
}

/// A forked part of a job: with one thread allowed, wait for it before going on.
pub fn paced<'s, T>(h: std::thread::ScopedJoinHandle<'s, T>) -> std::thread::ScopedJoinHandle<'s, T> {
    if threads() == 1 {
        // the job may need the one CPU worker slot, which this thread holds: lend it while waiting (without, a PDF
        // whose main part runs `par_map_work` waited forever)
        let _lent = crate::archive::lend_work_slot();
        while !h.is_finished() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    h
}

/// The header written in front of an archive.
pub fn prefix() -> Vec<u8> {
    let c = config_now();
    header::write(c.profile, &c.knobs)
}

/// Split the header off an archive.
pub fn strip(b: &[u8]) -> Result<(Option<header::Settings<'_>>, &[u8]), String> {
    header::read(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::OLDEST_REV;

    #[test]
    fn archives_this_build_cannot_read_are_refused_by_name() {
        assert!(strip(&[b'S', b'L', b'R', OLDEST_REV - 1, 0, 0]).unwrap_err().contains("older"));
        assert!(strip(&[b'S', b'L', b'R', BUILD_REV + 1, 0, 0]).unwrap_err().contains("newer"));
        assert!(strip(&[b'S', b'L', b'R', BUILD_REV, 0, 0]).is_ok());
        assert!(strip(&[b'S', b'L', b'R', BUILD_REV, 99, 0]).is_err());
        assert!(strip(&[b'S', b'L', b'R', BUILD_REV, 0, 5, b'a']).is_err());
    }

    #[test]
    fn header_round_trip() {
        let h = header::write(5, "tables=1024,pieces=4");
        let mut b = h.clone();
        b.extend_from_slice(b"body");
        let (s, rest) = strip(&b).unwrap();
        assert_eq!(s, Some((5, "tables=1024,pieces=4")));
        assert_eq!(rest, b"body");
    }

    #[test]
    fn knobs_split_and_checked() {
        let (stored, run) = split_knobs("threads=2,pieces=4,tables=512,pieces=9").unwrap();
        assert_eq!(stored, "tables=512,pieces=4");
        assert_eq!(run, vec![("threads".to_string(), 2)]);
        assert!(split_knobs("tbmax=25").is_err());
        assert!(split_knobs("tables").is_err());
    }

    #[test]
    fn knobs_change_the_profile() {
        let ultra = config(5, "").unwrap().s;
        assert_eq!((ultra.model_table_bits(), ultra.fast_table_bits()), (25, 27));
        assert!(ultra.split && !ultra.mixer_layer);
        let c = config(5, "tables=1024,mixer_layer=1,split=0").unwrap().s;
        assert_eq!(c.model_table_bits(), 24);
        assert!(!c.split && c.mixer_layer);
        // fastest looks inside files (exp 224), and the knob turns it off
        assert!(config(0, "").unwrap().s.unpack && !config(0, "unpack=0").unwrap().s.unpack);
        assert_eq!(config(4, "solid=64").unwrap().s.alone_kb, 64 << 10);
    }

    #[test]
    fn live_profile_pins_per_block() {
        let prev = LIVE_PROFILE.load(std::sync::atomic::Ordering::Relaxed);
        set_live_profile("fast");
        with_live_profile(|| {
            assert!(cfg().lz.is_some());
            // switching live profile mid-block does not alter the pinned block's settings
            set_live_profile("ultra");
            assert!(cfg().lz.is_some());
        });
        // next block sees ultra
        with_live_profile(|| {
            assert!(cfg().lz.is_none() && cfg().fast == 0);
        });
        LIVE_PROFILE.store(prev, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn set_live_profile_same_profile_is_noop() {
        let prev_l = LIVE_PROFILE.load(std::sync::atomic::Ordering::Relaxed);
        let prev_g = profile_gen();
        LIVE_PROFILE.store(usize::MAX, std::sync::atomic::Ordering::Relaxed);
        let base_name = PROFILES[config_now().profile];
        set_live_profile(base_name);
        assert_eq!(profile_gen(), prev_g);
        assert_eq!(LIVE_PROFILE.load(std::sync::atomic::Ordering::Relaxed), usize::MAX);
        LIVE_PROFILE.store(prev_l, std::sync::atomic::Ordering::Relaxed);
    }
}
