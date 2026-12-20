//! Console status for interactive use: one live line on stderr (phase, active streams with their method and progress,
//! overall percent, speed of the last 10 s, live compression ratio, ETA) refreshed by a reporter thread. On only when
//! stderr is a terminal (or SLOOT_PROGRESS=1; SLOOT_PROGRESS=0 turns it off), so benchmarks and pipes see no extra
//! output. SLOOT_STATUS=<file or folder> writes the line to a file instead / as well (see `status_file`).
//! The ratio counts the coders that report their output (`Handle::out`): CM, gang, fast, LZ, PPMd, BWT (stored parts are left out); it is
//! extrapolated to the whole job (the user's bytes over the output so far scaled to the coded share).

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct Task {
    label: String,
    total: u64,
    done: Arc<AtomicU64>,
    live: Arc<AtomicBool>,
    /// false: shown in the activity list but not part of the byte totals (work on something other than the user's data)
    counted: bool,
    /// input bytes coded / output bytes written so far, as last reported by the coder (`Handle::out`; 0 / 0 = the
    /// coder does not report): the live compression ratio. Kept after the task ends.
    inb: Arc<AtomicU64>,
    outb: Arc<AtomicU64>,
    /// the archive block the task codes part of (0 = none known): see `begin_block`
    block: u32,
    /// a forked stream still in its warm-up: the number of workers that split off after it (0 = not warming up)
    warm: Arc<AtomicU32>,
}

struct State {
    tasks: Vec<Task>,
    phase: String,
    /// per archive block (id - 1): (bytes of the user's files it holds, its bytes as coded)
    blocks: Vec<(u64, u64)>,
    /// per archive block (id - 1): cumulative `resized()` delta so an aborted attempt rolls back cleanly
    block_deltas: Vec<i64>,
    /// cumulative block counts across overlapping pipelined batches (so the status line stays monotonic)
    blocks_queued: usize,
    blocks_done: usize,
    blocks_more: bool,
}

static ON: OnceLock<bool> = OnceLock::new();
/// Input bytes the whole job is expected to code (0 = unknown): the total shown until the tasks add up to more.
static EXPECT: AtomicU64 = AtomicU64::new(0);
/// Cumulative raw bytes of parts committed to coding so far (before per-stream `resized` deltas).
static PARTS: AtomicU64 = AtomicU64::new(0);
static EXP_LOCK: Mutex<()> = Mutex::new(());
/// Cumulative `resized(from, to)` byte delta across active/finished parts.
static RESIZE: AtomicI64 = AtomicI64::new(0);
/// Bumped when an aborted block attempt rolls back its progress tasks/deltas so the reporter resets `done_max`.
static RESET_GEN: AtomicU64 = AtomicU64::new(0);
static ST: Mutex<State> = Mutex::new(State {
    tasks: Vec::new(),
    phase: String::new(),
    blocks: Vec::new(),
    block_deltas: Vec::new(),
    blocks_queued: 0,
    blocks_done: 0,
    blocks_more: false,
});

pub fn enabled() -> bool {
    *ON.get_or_init(|| match std::env::var("SLOOT_PROGRESS") {
        Ok(v) => v != "0",
        Err(_) => std::io::stderr().is_terminal() || status_file().is_some(),
    })
}

/// The running tasks for the status line: each one while there are few, else one summary per kind (the label's
/// first word), e.g. `28 blocks: 20 fast, 8 cm, 12-96%` (a list of 30 "fast 16.78MB 71%" filled the GUI window).
fn activity(act: &[(String, u64)]) -> String {
    if act.len() <= 3 {
        return act.iter().map(|(l, p)| format!("{l} {p}%")).collect::<Vec<_>>().join(", ");
    }
    let mut kinds: Vec<(&str, usize)> = Vec::new();
    for (l, _) in act {
        let k = l.split_whitespace().next().unwrap_or("");
        match kinds.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 += 1,
            None => kinds.push((k, 1)),
        }
    }
    kinds.sort_by(|a, b| b.1.cmp(&a.1));
    let lo = act.iter().map(|a| a.1).min().unwrap_or(0);
    let hi = act.iter().map(|a| a.1).max().unwrap_or(0);
    let k: Vec<String> = kinds.iter().map(|(k, n)| format!("{n} {k}")).collect();
    format!("{} active: {}, {lo}-{hi}%", act.len(), k.join(", "))
}

/// `SLOOT_STATUS=<file>`: the status line is also written to that file (overwritten every second), so a job running
/// without a terminal (a benchmark, a background run) can be watched: `cat <file>`. A folder gets one file per
/// process (`sloot-<pid>.txt`, removed when the job ends), for several jobs at once.
fn status_file() -> Option<std::path::PathBuf> {
    static F: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();
    F.get_or_init(|| {
        let p: std::path::PathBuf = std::env::var_os("SLOOT_STATUS").filter(|v| !v.is_empty())?.into();
        Some(if p.is_dir() { p.join(format!("sloot-{}.txt", std::process::id())) } else { p })
    })
    .clone()
}

/// Progress handle of one coding task (a CM stream, for example). Dropping it marks the task finished.
pub struct Handle {
    done: Option<Arc<AtomicU64>>,
    live: Option<Arc<AtomicBool>>,
    io: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    warm: Option<Arc<AtomicU32>>,
}

impl Handle {
    /// `workers` > 0: the stream is in its warm-up (one thread codes its start, then that many workers split off);
    /// 0: the warm-up is over. Shown in the status line.
    pub fn warm(&self, workers: u32) {
        if let Some(w) = &self.warm {
            w.store(workers, Relaxed);
        }
    }

    #[inline(always)]
    pub fn set(&self, n: u64) {
        if let Some(d) = &self.done {
            d.store(n, Relaxed);
        }
    }

    /// `inb` input bytes of this task are coded into `outb` output bytes so far (the live ratio). Call it with the
    /// progress updates and once at the end with the whole input and the final output.
    #[inline(always)]
    pub fn out(&self, inb: u64, outb: u64) {
        if let Some((i, o)) = &self.io {
            o.store(outb, Relaxed);
            i.store(inb, Relaxed);
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(l) = &self.live {
            l.store(false, Relaxed);
        }
    }
}

pub fn task(label: String, total: u64) -> Handle {
    add(label, total, true)
}

/// Tell the reporter how many bytes the job will code, so the percentage is of the whole job from the start
/// (streams register as they begin; without this the total would grow while the job runs).
pub fn expect(total: u64) {
    let _g = EXP_LOCK.lock().unwrap();
    PARTS.store(0, Relaxed);
    RESIZE.store(0, Relaxed);
    EXPECT.store(total, Relaxed);
    SHOWN.store(total, Relaxed);
}

/// Size of the job as the user knows it (the files' bytes). The model codes unwrapped data, which can be several
/// times larger (a PNG or zip member expanded); the line shows the percentage applied to this size instead.
static SHOWN: AtomicU64 = AtomicU64::new(0);

/// Bytes of the job that come after the part being coded now (later batches of a big folder).
static REST: AtomicU64 = AtomicU64::new(0);
thread_local! {
    /// The archive block this thread codes (0 = none): set by `begin_block`, passed on to helper threads by `carry`.
    static BLOCK: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Set while this thread runs a second coding of data that is already counted (see `quiet`).
    static QUIET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn rest(n: u64) {
    let _g = EXP_LOCK.lock().unwrap();
    REST.store(n, Relaxed);
}

/// `expect_part` paired with setting `REST` atomically under `EXP_LOCK` (pipelined batches).
pub fn expect_part_rest(n: u64, rest_bytes: u64) {
    if enabled() {
        let _g = EXP_LOCK.lock().unwrap();
        REST.store(rest_bytes, Relaxed);
        let p = PARTS.fetch_add(n, Relaxed) + n;
        let dz = RESIZE.load(Relaxed);
        EXPECT.store((p as i128 + dz as i128).max(0) as u64 + rest_bytes, Relaxed);
    }
}

/// The part about to be coded is `n` bytes (known exactly once formats are unwrapped and duplicates dropped):
/// expected total = parts committed so far + `n` + resize deltas + the later parts.
pub fn expect_part(n: u64) {
    if enabled() {
        let _g = EXP_LOCK.lock().unwrap();
        let p = PARTS.fetch_add(n, Relaxed) + n;
        let dz = RESIZE.load(Relaxed);
        EXPECT.store((p as i128 + dz as i128).max(0) as u64 + REST.load(Relaxed), Relaxed);
    }
}

/// This thread starts coding an archive block of `raw` bytes that hold `user` bytes of the files as the user knows
/// them (blocks are built from unwrapped files: a block of PNGs as pixels is far larger than the PNGs). The live
/// ratio scales each block's coded bytes by its own share instead of the job-wide one, which read "over 100 %"
/// while pixel blocks (unwrapped a lot, coded very small) were being coded.
pub fn begin_block(user: u64, raw: u64) {
    if enabled() {
        let mut st = ST.lock().unwrap();
        st.blocks.push((user, raw));
        st.block_deltas.push(0);
        let id = st.blocks.len() as u32;
        BLOCK.with(|b| b.set(id));
    }
}

/// Discard the tasks and `resized` deltas recorded by the current thread's aborted archive block attempt
/// (on a live profile restart), so its aborted bytes are neither double-counted as finished nor double-shrunk.
pub fn abort_block() {
    if !enabled() {
        return;
    }
    let b = BLOCK.with(|b| b.get());
    if b == 0 {
        return;
    }
    let _g = EXP_LOCK.lock().unwrap();
    let mut st = ST.lock().unwrap();
    for t in &mut st.tasks {
        if t.block == b {
            t.counted = false;
            t.outb.store(0, Relaxed);
            t.inb.store(0, Relaxed);
        }
    }
    let idx = b as usize - 1;
    let dz = st.block_deltas.get_mut(idx).map_or(0, |d| std::mem::replace(d, 0));
    if dz != 0 {
        RESIZE.fetch_sub(dz, Relaxed);
        EXPECT.store((EXPECT.load(Relaxed) as i128 - dz as i128).max(0) as u64, Relaxed);
    }
    if let Some(blk) = st.blocks.get_mut(idx) {
        *blk = (0, 0);
    }
    drop(st);
    BLOCK.with(|x| x.set(0));
    RESET_GEN.fetch_add(1, Relaxed);
}

/// `f` to run on another thread, carrying this thread's archive block, quiet flag, pool lease, batch share and
/// whether it waits for the coders' slots (`archive::unslotted`).
pub fn carry<T>(f: impl FnOnce() -> T) -> impl FnOnce() -> T {
    let b = BLOCK.with(|b| b.get());
    let q = QUIET.with(|q| q.get());
    // ... and the memory reservation of the task it works for (`archive::pool::Lease`)
    let l = crate::archive::lease();
    let share = crate::archive::batch_share();
    let wide = crate::archive::wide_block();
    let unslotted = crate::archive::in_unslotted();
    let prof = crate::knobs::pinned();
    move || {
        crate::archive::set_wide_block(wide);
        crate::knobs::set_pinned(prof);
        BLOCK.with(|x| x.set(b));
        QUIET.with(|x| x.set(q));
        crate::archive::set_lease(l);
        crate::archive::set_batch_share(share);
        let v = if unslotted {
            crate::archive::unslotted(f)
        } else {
            f()
        };
        crate::knobs::set_pinned((None, 0));
        v
    }
}

/// A transform turned `from` bytes into `to` bytes for the coders (a MediaWiki dump unwrapped, the word dictionary
/// applied, derivable fields cut): the expected total moves by the difference, so the job still ends at 100%
/// (enwik8 under Max codes ~52 MB of its 100 MB: the bar stopped near half way).
pub fn resized(from: u64, to: u64) {
    if enabled() && !QUIET.with(|q| q.get()) && from != to {
        let _g = EXP_LOCK.lock().unwrap();
        let delta = to as i64 - from as i64;
        RESIZE.fetch_add(delta, Relaxed);
        // (every writer of EXPECT holds EXP_LOCK)
        EXPECT.store((EXPECT.load(Relaxed) as i128 + delta as i128).max(0) as u64, Relaxed);
        let b = BLOCK.with(|b| b.get());
        if b > 0 {
            let mut st = ST.lock().unwrap();
            if let Some(blk) = st.blocks.get_mut(b as usize - 1) {
                blk.1 = (blk.1 as i128 + delta as i128).max(0) as u64;
            }
            if let Some(bd) = st.block_deltas.get_mut(b as usize - 1) {
                *bd += delta;
            }
        }
    }
}

static SCAN_TOT: AtomicU64 = AtomicU64::new(0);
static SCAN_DONE: AtomicU64 = AtomicU64::new(0);

/// The unwrapping stage (formats searched and unpacked before any coding) will go through `n` bytes.
pub fn scan_total(n: u64) {
    SCAN_DONE.store(0, Relaxed);
    SCAN_TOT.store(n, Relaxed);
}

pub fn scanned(n: u64) {
    SCAN_DONE.fetch_add(n, Relaxed);
}

/// `n` bytes were dealt with without a coding task (stored as they are): count them as done.
pub fn credit(n: u64) {
    if enabled() && !QUIET.with(|q| q.get()) {
        let t = Task { label: String::new(), total: n, done: Arc::new(AtomicU64::new(0)), live: Arc::new(AtomicBool::new(false)), counted: true,
                       inb: Arc::new(AtomicU64::new(0)), outb: Arc::new(AtomicU64::new(0)), block: 0, warm: Arc::new(AtomicU32::new(0)) };
        ST.lock().unwrap().tasks.push(t);
    }
}

/// Run a trial coding (the same bytes are coded a second time elsewhere, or only sampled): its tasks are listed
/// but stay out of the totals, so the bytes are not counted twice.
pub fn quiet<T>(f: impl FnOnce() -> T) -> T {
    let was = QUIET.with(|q| q.replace(true));
    let out = f();
    QUIET.with(|q| q.set(was));
    out
}

fn add(label: String, total: u64, counted: bool) -> Handle {
    if !enabled() {
        return Handle { done: None, live: None, io: None, warm: None };
    }
    let counted = counted && !QUIET.with(|q| q.get());
    let (done, live) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(true)));
    let (inb, outb) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let block = BLOCK.with(|b| b.get());
    let warm = Arc::new(AtomicU32::new(0));
    ST.lock().unwrap().tasks.push(Task { label, total, done: done.clone(), live: live.clone(), counted, inb: inb.clone(), outb: outb.clone(), block, warm: warm.clone() });
    Handle { done: Some(done), live: Some(live), io: Some((inb, outb)), warm: Some(warm) }
}

fn set_coding_phase(st: &mut State) {
    st.phase = if st.blocks_more {
        format!("coding: {} blocks done", st.blocks_done)
    } else if st.blocks_queued <= 1 {
        "coding".to_string()
    } else {
        format!("coding: {} of {} blocks done", st.blocks_done, st.blocks_queued)
    };
}

/// A batch of `n` archive blocks entered coding (`more`: more unprepared batches follow later).
pub fn batch_queued(n: usize, more: bool) {
    if enabled() {
        let mut st = ST.lock().unwrap();
        st.blocks_queued += n;
        st.blocks_more = more;
        set_coding_phase(&mut st);
        drop(st);
        PH_TOT.store(0, Relaxed);
        PH_DONE.store(0, Relaxed);
        ITEM.lock().unwrap().clear();
    }
}

/// One archive block finished coding.
pub fn block_finished() {
    if enabled() {
        let mut st = ST.lock().unwrap();
        st.blocks_done += 1;
        // Do not clobber an active background batch-prep phase ("unwrapping formats", "finding duplicates")
        // while all previously queued blocks are already finishing.
        if st.phase.is_empty() || st.phase.starts_with("coding") {
            set_coding_phase(&mut st);
            drop(st);
            PH_TOT.store(0, Relaxed);
            PH_DONE.store(0, Relaxed);
            ITEM.lock().unwrap().clear();
        }
    }
}

pub fn phase(p: &str) {
    if enabled() {
        ST.lock().unwrap().phase = p.to_string();
        PH_TOT.store(0, Relaxed);
        PH_DONE.store(0, Relaxed);
        ITEM.lock().unwrap().clear();
    }
}

/// A stream-level phase ("scanning formats", "3 embedded streams"): shown outside an archive block or when there is
/// only a single block (so single-block jobs like enwik9 do not sit silently on "coding 1 blocks"), and suppressed when
/// several blocks are coded at once so it does not flicker against the block count.
pub fn phase_stream(p: &str) {
    let single = BLOCK.with(|b| b.get()) == 0 || ST.lock().unwrap().blocks.len() <= 1;
    if single {
        phase(p);
    }
}

/// Count of the current phase (exp 179): `n` files (`files`) or bytes to get through; `phase_add` as they are done.
/// The status line then reads "reading files: 4,210 of 11,700" / "finding duplicates: 1.20 GB of 3.00 GB".
static PH_TOT: AtomicU64 = AtomicU64::new(0);
static PH_DONE: AtomicU64 = AtomicU64::new(0);
static PH_FILES: AtomicBool = AtomicBool::new(false);
/// The file the current phase is working on (the one started last).
static ITEM: Mutex<String> = Mutex::new(String::new());
/// What the unwrapping found: (kind, files, unwrapped bytes).
static FOUND: Mutex<Vec<(String, u64, u64)>> = Mutex::new(Vec::new());

pub fn phase_total(n: u64, files: bool) {
    PH_FILES.store(files, Relaxed);
    PH_DONE.store(0, Relaxed);
    PH_TOT.store(n, Relaxed);
}

pub fn phase_add(n: u64) {
    PH_DONE.fetch_add(n, Relaxed);
}

/// The phase works on this file now (shown after the count).
pub fn item(name: &str) {
    if enabled() {
        let mut i = ITEM.lock().unwrap();
        i.clear();
        i.push_str(name);
    }
}

/// Files being worked on right now (id, name, size, start): the one running longest is shown once it has taken a
/// few seconds ("still unpacking big.tar (1.70 GB, 1:20)"), so a single slow file does not look like a hang.
static ACTIVE: Mutex<Vec<(u64, String, u64, Instant)>> = Mutex::new(Vec::new());
static NEXT_ITEM: AtomicU64 = AtomicU64::new(1);

pub struct ItemGuard(u64);

impl Drop for ItemGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            ACTIVE.lock().unwrap().retain(|x| x.0 != self.0);
        }
    }
}

/// This thread works on `name` (`size` bytes) until the guard is dropped; also the current item (`item`).
pub fn item_active(name: &str, size: u64) -> ItemGuard {
    if !enabled() {
        return ItemGuard(0);
    }
    item(name);
    let id = NEXT_ITEM.fetch_add(1, Relaxed);
    ACTIVE.lock().unwrap().push((id, name.to_string(), size, Instant::now()));
    ItemGuard(id)
}

/// The unwrapping took a file of this kind (its extension) apart into `bytes` of contents.
pub fn found(kind: &str, bytes: u64) {
    if enabled() {
        let k = if kind.is_empty() { "other" } else { kind };
        let mut f = FOUND.lock().unwrap();
        match f.iter_mut().find(|x| x.0 == k) {
            Some(x) => {
                x.1 += 1;
                x.2 += bytes;
            }
            None => f.push((k.to_string(), 1, bytes)),
        }
    }
}

/// "4,210" (thousands separated).
fn fmt_count(n: u64) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}

/// The phase text with its count, then "; " + the current file and "; " + findings (no double spaces: the front end
/// splits the line on those; it shows the part after the first "; " on a second line).
fn phase_text(p: &str) -> String {
    let mut o = p.to_string();
    let (t, d) = (PH_TOT.load(Relaxed), PH_DONE.load(Relaxed));
    let (st, sd) = (SCAN_TOT.load(Relaxed), SCAN_DONE.load(Relaxed));
    if st > 0 && p.starts_with("unwrapping") {
        o += &format!(": {} of {}", fmt_bytes(sd.min(st) as f64), fmt_bytes(st as f64));
    } else if t > 0 {
        o += &if PH_FILES.load(Relaxed) { format!(": {} of {}", fmt_count(d.min(t)), fmt_count(t)) } else { format!(": {} of {}", fmt_bytes(d.min(t) as f64), fmt_bytes(t as f64)) };
    }
    let shorten = |it: &str| -> String {
        let n = it.chars().count();
        let s: String = if n > 48 { "...".to_string() + &it.chars().skip(n - 45).collect::<String>() } else { it.to_string() };
        // (a name from the archive: no control characters on the one status line, `printable`)
        crate::printable(&s, &[]).replace("  ", " ")
    };
    let slow = ACTIVE.lock().unwrap().iter().min_by_key(|x| x.3).filter(|x| x.3.elapsed().as_secs_f64() >= 3.0).map(|x| (x.1.clone(), x.2, x.3.elapsed().as_secs_f64()));
    if let Some((name, size, secs)) = slow {
        o += &format!("; still on {} ({}, {})", shorten(&name), fmt_bytes(size as f64), fmt_time(secs));
    } else {
        let it = ITEM.lock().unwrap().clone();
        if !it.is_empty() {
            o += &format!("; {}", shorten(&it));
        }
    }
    if p.starts_with("unwrapping") || p.starts_with("finding") {
        let mut f = FOUND.lock().unwrap().clone();
        if !f.is_empty() {
            f.sort_by(|a, b| b.1.cmp(&a.1));
            let kinds: Vec<String> = f.iter().take(4).map(|(k, n, _)| format!("{} {k}", fmt_count(*n))).collect();
            let bytes: u64 = f.iter().map(|x| x.2).sum();
            o += &format!("; unpacked {}{} ({} inside)", kinds.join(", "), if f.len() > 4 { ", ..." } else { "" }, fmt_bytes(bytes as f64));
        }
    }
    o
}

/// Share of each stage before coding (exp 247): reading the files, unwrapping formats, finding duplicates. Measured
/// on a 3.8 GB folder of 37,000 files (high, files in the disk cache): 4 s, 9 s, 2 s.
const PREP_W: [f64; 3] = [0.25, 0.6, 0.15];

/// How far the stages before coding are (0 to 1), from the phase and its counts; None in any other phase.
/// Unwrapping counts half by the bytes scanned and half by the files finished: the scan reaches the end while the
/// last big files are still being taken apart and checked.
fn prep_done(p: &str) -> Option<f64> {
    let f = |d: u64, t: u64| if t > 0 { d.min(t) as f64 / t as f64 } else { 0.0 };
    let ph = f(PH_DONE.load(Relaxed), PH_TOT.load(Relaxed));
    if p.starts_with("reading files") {
        Some(PREP_W[0] * ph)
    } else if p.starts_with("unwrapping") {
        let scan = f(SCAN_DONE.load(Relaxed), SCAN_TOT.load(Relaxed));
        Some(PREP_W[0] + PREP_W[1] * (0.5 * scan + 0.5 * ph))
    } else if p.starts_with("finding duplicates") || p.starts_with("checking against") {
        Some(PREP_W[0] + PREP_W[1] + PREP_W[2] * ph)
    } else {
        None
    }
}

/// Coding speed per worker thread assumed before any coding was measured (bytes/s), by profile (`PROFILES` order):
/// from timed runs of the `tiny` set. Only the progress shown before coding starts depends on it.
const NOMINAL_SPEED: [f64; 6] = [2.0e6, 0.32e6, 0.2e6, 0.12e6, 0.06e6, 0.007e6];

/// File bytes prepared so far and how many of them were duplicates (never coded): `prepared`.
static PREP_RAW: AtomicU64 = AtomicU64::new(0);
static PREP_DUP: AtomicU64 = AtomicU64::new(0);

/// A batch of `raw` file bytes was prepared, `dup` of them duplicates of data already in the archive or the batch.
pub fn prepared(raw: u64, dup: u64) {
    PREP_RAW.fetch_add(raw, Relaxed);
    PREP_DUP.fetch_add(dup.min(raw), Relaxed);
}

/// Seconds the coding of `bytes` is assumed to take before it has begun: less the share found to be duplicates
/// so far (a folder that was 70 % copies was guessed at 53 minutes and took 7).
fn code_secs_guess(bytes: u64) -> f64 {
    let p = crate::knobs::config_now().profile.min(NOMINAL_SPEED.len() - 1);
    let (raw, dup) = (PREP_RAW.load(Relaxed), PREP_DUP.load(Relaxed));
    let unique = if raw > 0 { 1.0 - dup as f64 / raw as f64 } else { 1.0 };
    bytes as f64 * unique / (NOMINAL_SPEED[p] * crate::knobs::threads().max(1) as f64)
}

/// One bar for the whole job (exp 247). Before coding, the stages that prepare the files move it: their share is
/// their time against the time coding is assumed to take (`code_secs_guess`), so a folder that takes minutes to
/// unwrap shows real progress and a time left. Once coding starts, the coded share fills what is left of the bar
/// from where the stages stopped: it never fills up and then starts again at 0, and never moves back.
/// The most of the bar the stages before coding may take.
const PREP_BAR_MAX: f64 = 0.9;

#[derive(Default)]
struct Overall {
    bar: f64,
    prep_max: f64,
    at_code: Option<f64>,
}

impl Overall {
    /// `prep`: `prep_done` of the current phase; `coded`: share of the coding done (0 to 1), `coding`: coding has
    /// begun; `el`: seconds since the start; `code_secs`: assumed time of the coding. Gives the bar (0 to 1) and,
    /// before coding, an estimate of the time left.
    fn step(&mut self, prep: Option<f64>, coded: f64, coding: bool, el: f64, code_secs: f64) -> (f64, Option<f64>) {
        if coding {
            let b0 = *self.at_code.get_or_insert(self.bar);
            self.bar = self.bar.max((b0 + (1.0 - b0) * coded.clamp(0.0, 1.0)).min(1.0));
            return (self.bar, None);
        }
        if let Some(p) = prep {
            self.prep_max = self.prep_max.max(p.clamp(0.0, 1.0));
        }
        if self.prep_max < 0.01 || el < 2.0 {
            return (self.bar, None);
        }
        let total = el / self.prep_max + code_secs;
        // (never full before coding: a guess of no coding left would hold it at 100 % for the whole coding)
        self.bar = self.bar.max((el / total).min(PREP_BAR_MAX));
        (self.bar, Some(total - el))
    }
}

fn fmt_bytes(n: f64) -> String {
    if n >= 1e9 {
        format!("{:.2} GB", n / 1e9)
    } else if n >= 1e6 {
        format!("{:.2} MB", n / 1e6)
    } else if n >= 1e3 {
        format!("{:.1} KB", n / 1e3)
    } else {
        format!("{n:.0} B")
    }
}

fn fmt_time(s: f64) -> String {
    let s = s.max(0.0).round() as u64;
    if s >= 3600 { format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60) } else { format!("{}:{:02}", s / 60, s % 60) }
}

/// True while `hold` has the status line off the terminal (and the lock that keeps the line from being drawn halfway).
static LINE: Mutex<bool> = Mutex::new(false);

/// Run `f` (a question put to the person at the terminal) with the status line cleared and not redrawn, so the
/// question is not written over. The line comes back when `f` ends.
pub fn hold<T>(f: impl FnOnce() -> T) -> T {
    if std::io::stderr().is_terminal() {
        let mut held = LINE.lock().unwrap_or_else(|e| e.into_inner());
        *held = true;
        let mut e = std::io::stderr().lock();
        let _ = write!(e, "\r\x1b[2K");
        let _ = e.flush();
    }
    let out = f();
    *LINE.lock().unwrap_or_else(|e| e.into_inner()) = false;
    out
}

/// Starts the reporter thread; `stop` it to clear the line.
pub struct Reporter {
    stop: Arc<AtomicBool>,
    th: Option<std::thread::JoinHandle<()>>,
}

pub fn start(verb: &'static str, name: String) -> Reporter {
    let stop = Arc::new(AtomicBool::new(false));
    if !enabled() {
        return Reporter { stop, th: None };
    }
    let s2 = stop.clone();
    let th = std::thread::spawn(move || {
        let t0 = Instant::now();
        let spin = ['|', '/', '-', '\\'];
        let mut k = 0;
        let term = std::io::stderr().is_terminal();
        let (file, tty) = (status_file(), term || std::env::var("SLOOT_PROGRESS").is_ok_and(|v| v != "0"));
        // (seconds, bytes done) of the last ~10 s: the speed shown is the recent one
        let mut hist: std::collections::VecDeque<(f64, u64, f64, u64)> = std::collections::VecDeque::new();
        // 30 s sliding window + per-task live rate tracker for straggler-aware adaptive ETA
        let mut hist30: std::collections::VecDeque<(f64, u64)> = std::collections::VecDeque::new();
        let mut task_rate: std::collections::HashMap<usize, (f64, u64, f64)> = std::collections::HashMap::new();
        let mut code_t0: Option<f64> = None;
        let mut eta_s: Option<f64> = None;
        let mut last_el = 0f64;
        let mut done_max = 0u64;
        let mut last_rg = RESET_GEN.load(Relaxed);
        let mut overall = Overall::default();
        let mut emit = |k: usize| {
            let st = ST.lock().unwrap();
            let rg = RESET_GEN.load(Relaxed);
            if rg != last_rg {
                last_rg = rg;
                done_max = 0;
                overall.bar = 0.0;
                overall.at_code = None;
                code_t0 = None;
                eta_s = None;
                hist.clear();
                hist30.clear();
                task_rate.clear();
            }
            let el = t0.elapsed().as_secs_f64();
            let dt = el - last_el;
            last_el = el;
            let (mut tot, mut done, mut outb) = (0u64, 0u64, 0u64);
            // input coded so far: in the user's bytes (tasks of a known block) and in coded bytes (the rest)
            let (mut inb_user, mut inb_raw) = (0f64, 0u64);
            let mut act = Vec::new();
            // the whole line says "warming up" while nothing else is coding (a folder's other blocks keep the stage)
            let (mut warm_n, mut other_live) = (0u32, false);
            let mut straggler_eta = 0f64;
            // a block's size as its coders count it: its bytes, or its tasks' sizes if larger (JPEG coefficients ...)
            let mut btot = vec![0u64; st.blocks.len()];
            for t in st.tasks.iter().filter(|t| t.counted && t.block > 0) {
                btot[t.block as usize - 1] += t.total;
            }
            for (ti, t) in st.tasks.iter().enumerate() {
                let is_live = t.live.load(Relaxed);
                let d = if is_live { t.done.load(Relaxed).min(t.total) } else { t.total };
                if t.counted {
                    tot += t.total;
                    done += d;
                    let o = t.outb.load(Relaxed);
                    if o > 0 {
                        let i = t.inb.load(Relaxed);
                        let b = (t.block as usize).wrapping_sub(1);
                        match st.blocks.get(b) {
                            Some(&(user, raw)) if raw.max(btot[b]) > 0 => inb_user += i as f64 * user as f64 / raw.max(btot[b]) as f64,
                            _ => inb_raw += i,
                        }
                        outb += o;
                    }
                    if is_live {
                        let entry = task_rate.entry(ti).or_insert((el, d, 0.0));
                        if dt > 0.05 && d >= entry.1 {
                            let inst = (d - entry.1) as f64 / dt;
                            entry.2 = if entry.2 <= 0.0 { inst } else { 0.7 * entry.2 + 0.3 * inst };
                            entry.1 = d;
                        }
                        let age = el - entry.0;
                        if age >= 2.0 && d > 0 && t.total > d {
                            let avg_r = d as f64 / age;
                            let r = if entry.2 > 0.0 { 0.5 * avg_r + 0.5 * entry.2 } else { avg_r };
                            if r > 1.0 {
                                straggler_eta = straggler_eta.max((t.total - d) as f64 / r);
                            }
                        }
                    } else {
                        task_rate.remove(&ti);
                    }
                }
                if is_live {
                    let w = t.warm.load(Relaxed);
                    if w > 0 {
                        warm_n = w;
                    } else if t.counted {
                        other_live = true;
                    }
                    let label = if w > 0 { format!("{} warming up", t.label) } else { t.label.clone() };
                    act.push((label, if t.total > 0 { d * 100 / t.total } else { 0 }));
                }
            }
            let raw_done = done;
            let tot = tot.max(EXPECT.load(Relaxed));
            let pct = if tot > 0 { raw_done as f64 * 100.0 / tot as f64 } else { 0.0 };
            let shown = SHOWN.load(Relaxed);
            // ratio and bpb use user-scaled input bytes (blocks track resize deltas; unblocked streams use shown/tot)
            let scale = if shown > 0 && tot > 0 { shown as f64 / tot as f64 } else { 1.0 };
            let coded_in = inb_user + inb_raw as f64 * scale;
            let ratio = if outb > 0 && coded_in >= (1u64 << 20) as f64 {
                format!("ratio {:.3}  ", coded_in / outb as f64)
            } else {
                String::new()
            };
            let (tot, done) = if shown > 0 { (shown, (pct / 100.0 * shown as f64) as u64) } else { (tot, raw_done) };
            done_max = done_max.max(done);
            if tot > 0 {
                done_max = done_max.min(tot);
            }
            let done = done_max;
            if done > 0 && code_t0.is_none() {
                code_t0 = Some(el);
            }
            let ce = code_t0.map_or(0.0, |c| el - c);
            let speed = done as f64 / ce.max(1e-3);
            hist30.push_back((el, raw_done));
            while hist30.len() > 2 && hist30[0].0 < el - 30.0 {
                hist30.pop_front();
            }
            let coding = code_t0.is_some();
            let prep = if coding { None } else { prep_done(&st.phase) };
            let (bar, prep_eta) = overall.step(prep, pct / 100.0, coding, el, code_secs_guess(tot));
            if let Some(e) = prep_eta {
                // before coding: the stages' pace plus the assumed coding time, moved 10 % of the way per second
                eta_s = Some(match eta_s {
                    None => e,
                    Some(o) => {
                        let o = (o - dt).max(0.0);
                        o + (e - o) * (0.1 * dt).min(1.0)
                    }
                });
            } else if done > 0 && tot > done && ce >= 3.0 && (pct >= 0.2 || done >= (256 << 10)) {
                let (t30, rd30) = hist30[0];
                let v_win = if el - t30 >= 4.0 && raw_done > rd30 { (raw_done - rd30) as f64 * scale / (el - t30) } else { speed };
                let f = (done as f64 / tot as f64).clamp(0.0, 1.0);
                let w_win = if ce < 10.0 { 0.25 } else { 0.35 + 0.35 * f };
                let v_eff = ((1.0 - w_win) * speed + w_win * v_win).max(1.0);
                let mut est = (tot - done) as f64 / v_eff;
                // Early Bayesian shrinkage toward profile prior so a brief burst does not overshoot
                if ce < 15.0 {
                    let g = code_secs_guess(tot - done);
                    let w_obs = (ce / 15.0).clamp(0.0, 1.0);
                    est = w_obs * est + (1.0 - w_obs) * g;
                }
                let raw = est.max(straggler_eta);
                eta_s = Some(match eta_s {
                    None => raw,
                    Some(e) => {
                        let e = (e - dt).max(0.0);
                        let rate = if raw < e { 0.15 } else if raw > 1.3 * e { 0.18 } else { 0.06 };
                        e + (raw - e) * (rate * dt).min(1.0)
                    }
                });
            } else if tot <= done {
                eta_s = None;
            } else if let Some(e) = eta_s {
                let e = (e - dt).max(0.0);
                let g = code_secs_guess(tot.saturating_sub(done));
                eta_s = Some(e + (g - e) * (0.1 * dt).min(1.0));
            }
            let pct = bar * 100.0;
            let eta = eta_s.map_or("-".to_string(), fmt_time);
            hist.push_back((el, raw_done, coded_in, outb));
            while hist.len() > 2 && hist[0].0 < el - 10.0 {
                hist.pop_front();
            }
            let (t1, rd1, i1, o1) = hist[0];
            let now = if el - t1 >= 2.0 { raw_done.saturating_sub(rd1) as f64 * scale / (el - t1) } else { speed };
            // bits per input byte of the coded part: over the last ~10 s and overall
            let bpb = if outb > 0 && coded_in >= (1u64 << 20) as f64 {
                let avg = outb as f64 * 8.0 / coded_in;
                let (di, dout) = (coded_in - i1, outb.saturating_sub(o1) as f64);
                let cur = if di >= (256u64 << 10) as f64 { dout * 8.0 / di } else { avg };
                format!("bpb {cur:.2} avg {avg:.2}  ")
            } else {
                String::new()
            };
            let avg_s = if ce >= 5.0 { format!("avg {}/s  ", fmt_bytes(speed)) } else { String::new() };
            let mut line = format!(
                "{} {verb} {name}  {}  {pct:5.1}%  {}/{}  {}/s  {avg_s}{bpb}{ratio}{} elapsed, ETA {eta}  | {}",
                spin[k % 4],
                match st.phase.as_str() {
                    _ if warm_n > 0 && !other_live => format!("warming up (1 thread, then {warm_n})"),
                    "" => "coding".to_string(),
                    p => phase_text(p),
                },
                fmt_bytes(done as f64),
                fmt_bytes(tot as f64),
                fmt_bytes(now),
                fmt_time(el),
                activity(&act)
            );
            drop(st);
            if let Some(f) = file.as_ref().filter(|_| k % 4 == 0) {
                let _ = std::fs::write(f, format!("{line}\n"));
            }
            // a console line is kept to one row; a front end reading the pipe (SLOOT_PROGRESS=1, sloot-gui) gets it
            // whole, since a long archive name used to leave room for only a word or two of the activity
            let width = 150;
            if term && line.chars().count() > width {
                line = line.chars().take(width - 1).collect::<String>() + "…";
            }
            if tty {
                // (not while a question is on the screen: see `hold`)
                let held = LINE.lock().unwrap_or_else(|e| e.into_inner());
                if !*held {
                    let mut e = std::io::stderr().lock();
                    let _ = write!(e, "\r\x1b[2K{line}");
                    let _ = e.flush();
                }
            }
        };
        while !s2.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(250));
            emit(k);
            k += 1;
        }
        emit(k);
        if tty {
            let mut e = std::io::stderr().lock();
            let _ = write!(e, "\r\x1b[2K");
            let _ = e.flush();
        }
        if let Some(f) = &file {
            if std::env::var_os("SLOOT_STATUS").is_some_and(|v| std::path::Path::new(&v).is_dir()) {
                let _ = std::fs::remove_file(f);
            } else {
                let _ = std::fs::write(f, format!("done {verb} {name}, {}\n", fmt_time(t0.elapsed().as_secs_f64())));
            }
        }
    });
    Reporter { stop, th: Some(th) }
}

impl Reporter {
    /// Stop the live line and clear it (idempotent; also done on drop).
    pub fn stop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Reporter {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Compact size for task labels.
pub fn short(n: u64) -> String {
    fmt_bytes(n as f64).replace(' ', "")
}

#[cfg(test)]
mod tests {
    use super::Overall;

    /// The bar moves during the stages before coding, then coding fills the rest from there: it never goes back
    /// and reaches 100 % only at the end (exp 247).
    #[test]
    fn one_bar_for_the_whole_job() {
        let mut o = Overall::default();
        let mut last = 0.0;
        let mut eta_seen = false;
        for k in 0..=100 {
            let (b, eta) = o.step(Some(k as f64 / 100.0), 0.0, false, 2.0 + k as f64, 600.0);
            assert!(b >= last && b < 0.5, "{k}: {b}");
            eta_seen |= eta.is_some_and(|e| e > 500.0);
            last = b;
        }
        assert!(eta_seen && last > 0.1, "{last}");
        // a phase the stages do not know (prep None), or a lower count, does not move it back
        assert_eq!(o.step(None, 0.0, false, 103.0, 600.0).0, o.step(Some(0.1), 0.0, false, 103.0, 600.0).0);
        let b0 = o.step(Some(1.0), 0.0, true, 104.0, 600.0).0;
        assert!(b0 >= last && b0 < 0.5);
        for k in 0..=100 {
            let (b, eta) = o.step(None, k as f64 / 100.0, true, 105.0 + k as f64, 600.0);
            assert!(b >= last && eta.is_none());
            last = b;
        }
        assert!((last - 1.0).abs() < 1e-9);
    }

    /// A guess of no coding time left (everything taken for duplicates) does not fill the bar before coding.
    #[test]
    fn stages_never_fill_the_bar() {
        let mut o = Overall::default();
        for k in 1..=10 {
            let b = o.step(Some(k as f64 / 10.0), 0.0, false, 2.0 + k as f64, 0.0).0;
            assert!(b <= super::PREP_BAR_MAX + 1e-9, "{k}: {b}");
        }
        assert!(o.step(None, 0.0, true, 20.0, 0.0).0 < 0.95);
        assert!((o.step(None, 1.0, true, 30.0, 0.0).0 - 1.0).abs() < 1e-9);
    }

    /// A job with no stages before coding (one file) reads the coded share, as before.
    #[test]
    fn without_stages_the_bar_is_the_coded_share() {
        let mut o = Overall::default();
        assert_eq!(o.step(None, 0.0, false, 5.0, 100.0), (0.0, None));
        assert!((o.step(None, 0.4, true, 6.0, 100.0).0 - 0.4).abs() < 1e-9);
    }
}
