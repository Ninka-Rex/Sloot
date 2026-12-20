//! Stream coding with the CM predictor.

pub mod apm;
pub mod coder;
pub mod dmc;
pub mod logistic;
pub mod mixer;
pub mod simd;
pub mod snap;
pub mod slots;
pub mod state;
pub mod statemap;

pub use apm::Apm;
pub use dmc::Dmc;
pub use mixer::Mixer;
pub use slots::{hash3, prefetch, SlotTable};
pub use statemap::StateMap;

use coder::{Decoder, Encoder};
use crate::model::{Params, Predictor};

/// Short name of the model mode for status output.
pub fn mode_name(prm: &Params) -> &'static str {
    if prm.img.is_some() {
        "image"
    } else if prm.jpeg {
        "jpeg"
    } else if prm.mp3 {
        "mp3"
    } else if prm.audio.is_some() {
        "audio"
    } else if prm.x86.is_some() {
        "x86"
    } else if prm.arm {
        "arm64"
    } else if prm.ttf {
        "font"
    } else if prm.text {
        "text"
    } else {
        "generic"
    }
}

pub fn compress(data: &[u8], prm: Params) -> Vec<u8> {
    crate::archive::with_model_mem(data.len() as u64, 0, || compress_held(data, prm))
}

fn compress_held(data: &[u8], prm: Params) -> Vec<u8> {
    let mut p = Predictor::new(data.len(), prm);
    let mut enc = Encoder::new();
    let pg = crate::progress::task(format!("{} {}", mode_name(&prm), crate::progress::short(data.len() as u64)), data.len() as u64);
    for (k, part) in data.chunks(0x4000).enumerate() {
        if crate::knobs::profile_changed() {
            return Vec::new();
        }
        let off = k << 14;
        pg.set(off as u64);
        pg.out(off as u64, enc.out.len() as u64);
        p.enc_bytes(&mut enc, part);
    }
    let out = enc.finish();
    pg.out(data.len() as u64, out.len() as u64);
    out
}

pub fn decompress(src: &[u8], len: usize, prm: Params) -> Vec<u8> {
    crate::archive::with_model_mem(len as u64, 0, || decompress_held(src, len, prm))
}

fn decompress_held(src: &[u8], len: usize, prm: Params) -> Vec<u8> {
    let mut p = Predictor::new(len, prm);
    let mut dec = Decoder::new(src);
    let mut out = Vec::with_capacity(crate::container::cap(len as u64));
    let pg = crate::progress::task(format!("{} {}", mode_name(&prm), crate::progress::short(len as u64)), len as u64);
    let mut k = 0usize;
    while k < len {
        pg.set(k as u64);
        if dec.overrun() {
            break; // damaged: the output is too short, which the caller refuses
        }
        let n = (len - k).min(0x4000);
        p.dec_bytes(&mut dec, &mut out, n);
        k += n;
    }
    out
}

/// Gang coding (exp 052, stream method `M_GANG`): the stream is cut into `n` equal pieces, each with its own
/// predictor, all coded in lock step (`chunk` bytes per round) and all sharing ONE slot table (see `slots::Gang`).
/// A piece therefore learns from what every other piece has coded up to the last round, instead of starting from
/// nothing as an independent piece does.
///
/// A round has two phases. Coding: every member codes its next chunk (the shared table is read-only, changes go to
/// the member's overlay). Merge: the changed slots go back into the table, one region at a time. Members and
/// regions are tasks that any free thread takes, so the result does not depend on the number of threads (also 1)
/// and fast cores simply do more of them.
/// Consensus (exp 052): a learned array of a gang member (mixer weights, SSE table) seen as rows of `row`
/// elements. ty: 0 = i16, 1 = u16 probability (16..65520), 2 = i32, 3 = u8 count.
#[derive(Clone, Copy)]
pub struct ConsView {
    pub ptr: usize,
    pub len: usize,
    pub row: usize,
    pub ty: u8,
}

impl ConsView {
    fn esize(&self) -> usize {
        [2, 2, 4, 1, 4][self.ty as usize]
    }
}

struct ConsScratch {
    acc: Vec<i64>,
    acc_n: Vec<i64>,
    changed: Vec<usize>,
    ch_t: Vec<usize>,
    ch_n: Vec<usize>,
}

thread_local! {
    static CONS_SCRATCH: std::cell::RefCell<ConsScratch> = const {
        std::cell::RefCell::new(ConsScratch {
            acc: Vec::new(),
            acc_n: Vec::new(),
            changed: Vec::new(),
            ch_t: Vec::new(),
            ch_n: Vec::new(),
        })
    };
}

/// K-way merge of already-sorted ascending `u32` row lists into ascending `(row, member_mask)` pairs (no `sort_unstable`).
fn merge_dirty_lists(lists: &[&[u32]]) -> Vec<(u32, u64)> {
    let n = lists.len();
    if n == 0 {
        return Vec::new();
    }
    let cap: usize = lists.iter().map(|l| l.len()).sum();
    let mut out: Vec<(u32, u64)> = Vec::with_capacity(cap);
    let mut pos = [0usize; 64];
    if n <= 64 {
        loop {
            let mut min_r = u32::MAX;
            let mut found = false;
            for k in 0..n {
                let p = pos[k];
                if p < lists[k].len() {
                    let r = lists[k][p];
                    if !found || r < min_r {
                        min_r = r;
                        found = true;
                    }
                }
            }
            if !found {
                break;
            }
            let mut mask = 0u64;
            for k in 0..n {
                let p = pos[k];
                if p < lists[k].len() && lists[k][p] == min_r {
                    mask |= 1u64 << k;
                    pos[k] = p + 1;
                }
            }
            out.push((min_r, mask));
        }
        return out;
    }
    // Fallback for > 64 members
    let mut pg: Vec<(u32, u64)> = Vec::with_capacity(cap);
    for (k, &l) in lists.iter().enumerate() {
        let bit = if k < 64 { 1u64 << k } else { 0 };
        pg.extend(l.iter().map(|&r| (r, bit)));
    }
    pg.sort_unstable();
    for (row, b) in pg {
        match out.last_mut() {
            Some(l) if l.0 == row => l.1 |= b,
            _ => out.push((row, b)),
        }
    }
    out
}

/// `cons_rows`: merge listed rows of one array across the members: every member starts a period from the same values
/// (`base`), so a row's new value is base + the mean change of the members that changed it (counts are summed).
/// The result goes to every member and to base. Members outside `mask` must hold the base row.
/// Safety: the members are parked; no two threads take the same rows.
unsafe fn cons_rows(views: &[ConsView], base: *mut u8, rows: impl Iterator<Item = (usize, u64)>) {
    let v0 = views[0];
    let (rl, es) = (v0.row, v0.esize());
    let rb = rl * es;
    CONS_SCRATCH.with(|cell| {
        let mut sc = cell.borrow_mut();
        sc.acc.resize(rl, 0);
        sc.changed.clear();
        let ConsScratch { acc, acc_n, changed, ch_t, ch_n } = &mut *sc;
        macro_rules! go {
            ($t:ty, $lo:expr, $hi:expr) => {{
                for (r, mask) in rows {
                    let b = std::slice::from_raw_parts_mut(base.add(r * rb) as *mut $t, rl);
                    let bb = std::slice::from_raw_parts(base.add(r * rb), rb);
                    changed.clear();
                    if views.len() <= 64 {
                        let mut mm = mask;
                        while mm != 0 {
                            let i = mm.trailing_zeros() as usize;
                            mm &= mm - 1;
                            if i >= views.len() {
                                break;
                            }
                            if std::slice::from_raw_parts((views[i].ptr as *const u8).add(r * rb), rb) != bb {
                                changed.push(i);
                            }
                        }
                    } else {
                        for (i, v) in views.iter().enumerate() {
                            if i < 64 && mask >> i & 1 == 0 {
                                continue;
                            }
                            if std::slice::from_raw_parts((v.ptr as *const u8).add(r * rb), rb) != bb {
                                changed.push(i);
                            }
                        }
                    }
                    let k = changed.len();
                    if k == 0 {
                        continue;
                    }
                    if k == 1 {
                        // one member changed the row: its row is the result (skip copying back to itself)
                        let ci = changed[0];
                        let src = std::slice::from_raw_parts((views[ci].ptr as *const $t).add(r * rl), rl);
                        b.copy_from_slice(src);
                        for (vi, v) in views.iter().enumerate() {
                            if vi != ci {
                                std::slice::from_raw_parts_mut((v.ptr as *mut $t).add(r * rl), rl).copy_from_slice(b);
                            }
                        }
                        continue;
                    }
                    let m0 = std::slice::from_raw_parts((views[changed[0]].ptr as *const $t).add(r * rl), rl);
                    for j in 0..rl {
                        acc[j] = m0[j] as i64 - b[j] as i64;
                    }
                    for &i in &changed[1..] {
                        let m = std::slice::from_raw_parts((views[i].ptr as *const $t).add(r * rl), rl);
                        for j in 0..rl {
                            acc[j] += m[j] as i64 - b[j] as i64;
                        }
                    }
                    if v0.ty == 3 {
                        for j in 0..rl {
                            b[j] = (b[j] as i64 + acc[j]).clamp($lo, $hi) as $t;
                        }
                    } else {
                        let s: i64 = 65536 / k as i64;
                        for j in 0..rl {
                            b[j] = (b[j] as i64 + ((acc[j] * s + 32768) >> 16)).clamp($lo, $hi) as $t;
                        }
                    }
                    for v in views {
                        std::slice::from_raw_parts_mut((v.ptr as *mut $t).add(r * rl), rl).copy_from_slice(b);
                    }
                }
            }};
        }
        match v0.ty {
            0 => go!(i16, -32768, 32767),
            1 => go!(u16, 16, 65520),
            2 => go!(i32, i32::MIN as i64, i32::MAX as i64),
            4 => {
                // packed Apm: (p: u16) << 8 | (cnt: u8), merged bit-identically to separate ty=1 (p) and ty=3 (cnt)
                acc_n.resize(rl, 0);
                for (r, mask) in rows {
                    let b = std::slice::from_raw_parts_mut(base.add(r * rb) as *mut u32, rl);
                    ch_t.clear();
                    ch_n.clear();
                    if views.len() <= 64 {
                        let mut mm = mask;
                        while mm != 0 {
                            let i = mm.trailing_zeros() as usize;
                            mm &= mm - 1;
                            if i >= views.len() {
                                break;
                            }
                            let m = std::slice::from_raw_parts((views[i].ptr as *const u32).add(r * rl), rl);
                            let (mut td, mut nd) = (false, false);
                            for j in 0..rl {
                                let d = m[j] ^ b[j];
                                if d != 0 {
                                    td |= (d & 0xFFFF_FF00) != 0;
                                    nd |= (d & 0xFF) != 0;
                                    if td && nd {
                                        break;
                                    }
                                }
                            }
                            if td {
                                ch_t.push(i);
                            }
                            if nd {
                                ch_n.push(i);
                            }
                        }
                    } else {
                        for (i, v) in views.iter().enumerate() {
                            if i < 64 && mask >> i & 1 == 0 {
                                continue;
                            }
                            let m = std::slice::from_raw_parts((v.ptr as *const u32).add(r * rl), rl);
                            let (mut td, mut nd) = (false, false);
                            for j in 0..rl {
                                let d = m[j] ^ b[j];
                                if d != 0 {
                                    td |= (d & 0xFFFF_FF00) != 0;
                                    nd |= (d & 0xFF) != 0;
                                    if td && nd {
                                        break;
                                    }
                                }
                            }
                            if td {
                                ch_t.push(i);
                            }
                            if nd {
                                ch_n.push(i);
                            }
                        }
                    }
                    if ch_t.is_empty() && ch_n.is_empty() {
                        continue;
                    }
                    if ch_t.len() == 1 && ch_n.len() == 1 && ch_t[0] == ch_n[0] {
                        let ci = ch_t[0];
                        let src = std::slice::from_raw_parts((views[ci].ptr as *const u32).add(r * rl), rl);
                        b.copy_from_slice(src);
                        for (vi, v) in views.iter().enumerate() {
                            if vi != ci {
                                std::slice::from_raw_parts_mut((v.ptr as *mut u32).add(r * rl), rl).copy_from_slice(b);
                            }
                        }
                        continue;
                    }
                    if ch_t.len() == 1 {
                        let src = std::slice::from_raw_parts((views[ch_t[0]].ptr as *const u32).add(r * rl), rl);
                        for j in 0..rl {
                            b[j] = (src[j] & 0xFFFF_FF00) | (b[j] & 0xFF);
                        }
                    } else if ch_t.len() > 1 {
                        let s = 65536 / ch_t.len() as i64;
                        let m0 = std::slice::from_raw_parts((views[ch_t[0]].ptr as *const u32).add(r * rl), rl);
                        for j in 0..rl {
                            acc[j] = (m0[j] >> 8) as i64 - (b[j] >> 8) as i64;
                        }
                        for &i in &ch_t[1..] {
                            let m = std::slice::from_raw_parts((views[i].ptr as *const u32).add(r * rl), rl);
                            for j in 0..rl {
                                acc[j] += (m[j] >> 8) as i64 - (b[j] >> 8) as i64;
                            }
                        }
                        for j in 0..rl {
                            let p = (((b[j] >> 8) as i64 + ((acc[j] * s + 32768) >> 16)).clamp(16, 65520)) as u32;
                            b[j] = (p << 8) | (b[j] & 0xFF);
                        }
                    }
                    if ch_n.len() == 1 {
                        let src = std::slice::from_raw_parts((views[ch_n[0]].ptr as *const u32).add(r * rl), rl);
                        for j in 0..rl {
                            b[j] = (b[j] & 0xFFFF_FF00) | (src[j] & 0xFF);
                        }
                    } else if ch_n.len() > 1 {
                        let m0 = std::slice::from_raw_parts((views[ch_n[0]].ptr as *const u32).add(r * rl), rl);
                        for j in 0..rl {
                            acc_n[j] = (m0[j] & 0xFF) as i64 - (b[j] & 0xFF) as i64;
                        }
                        for &i in &ch_n[1..] {
                            let m = std::slice::from_raw_parts((views[i].ptr as *const u32).add(r * rl), rl);
                            for j in 0..rl {
                                acc_n[j] += (m[j] & 0xFF) as i64 - (b[j] & 0xFF) as i64;
                            }
                        }
                        for j in 0..rl {
                            let c = (((b[j] & 0xFF) as i64 + acc_n[j]).clamp(0, 255)) as u32;
                            b[j] = (b[j] & 0xFFFF_FF00) | c;
                        }
                    }
                    for v in views {
                        std::slice::from_raw_parts_mut((v.ptr as *mut u32).add(r * rl), rl).copy_from_slice(b);
                    }
                }
            }
            _ => go!(u8, 0, 255),
        }
    });
}

struct GangCell<T>(std::cell::UnsafeCell<T>);
unsafe impl<T> Sync for GangCell<T> {}

fn gang_run<S: Send, R: Send>(
    len: usize,
    prm: Params,
    share: bool,
    n: usize,
    chunk: usize,
    rounds: usize,
    head_rounds: usize,
    mk: impl Fn(usize) -> S + Sync,
    step: impl Fn(usize, usize, &mut Predictor, &mut S) + Sync,
    fin: impl Fn(usize, S) -> R,
) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    if crate::knobs::profile_changed() {
        return Vec::new();
    }
    let start_gen = crate::knobs::pinned().1;
    let bits = prm.tbits as u32;
    let mut table = vec![[0u8; 16]; 4usize << bits];
    let sh = table.as_mut_ptr() as usize;
    let piece = len / n + 1;
    let max_t = crate::archive::light_jobs().min(n).max(1);
    let in_slot = crate::archive::in_work_slot();
    let want_extra = if in_slot { max_t.saturating_sub(1) } else { max_t };
    let mut gang_slots = crate::archive::GangSlots::try_acquire(want_extra);
    let threads = if in_slot { 1 + gang_slots.count() } else { gang_slots.count().max(1) };
    // members: private tables sized for one piece; only the slot table is shared (full size)
    let mut q = prm;
    let pp = Params::for_len(piece);
    q.tbits = pp.tbits.min(prm.tbits);
    q.mmbits = pp.mmbits.min(prm.mmbits);
    let members: Vec<GangCell<(Box<Predictor>, S)>> = crate::archive::par_map(n, threads, |k| {
        let mut p = Box::new(Predictor::new_gang_member(piece, q));
        p.gang_attach(sh as *mut [u8; 16], bits, chunk, n, piece);
        GangCell(std::cell::UnsafeCell::new((p, mk(k))))
    });
    let ptrs: Vec<usize> = members.iter().map(|m| unsafe { (*m.0.get()).0.ht() as *mut SlotTable as usize }).collect();
    // Warm start: member 0 codes the head of the stream alone (step index n), then every other member takes a copy
    // of its whole state, so no piece starts with untrained mixers / maps.
    let mut head_out = None;
    let mut snapped = false;
    if head_rounds > 0 {
        let mut hs = mk(n);
        let m0 = unsafe { &mut *members[0].0.get() };
        let one = [ptrs[0] as *const SlotTable];
        for r in 0..head_rounds {
            if crate::knobs::profile_changed() {
                break;
            }
            m0.0.ht().gang_reset();
            step(n, r, &mut m0.0, &mut hs);
            m0.0.ht().gang_bin();
            for g in 0..n {
                unsafe { SlotTable::gang_merge(&one, g) };
            }
        }
        m0.0.ht().gang_reset();
        head_out = Some(hs);
        if m0.0.snappable() {
            snapped = true;
            let mut w = snap::Snapper::W(Vec::new());
            snap::Snap::snap(&mut *m0.0, &mut w);
            let snap::Snapper::W(body) = w else { unreachable!() };
            let ok = crate::archive::par_map(n - 1, threads, |k| {
                let m = unsafe { &mut *members[k + 1].0.get() };
                let mut rd = snap::Snapper::R { b: &body, p: 0, ok: true };
                snap::Snap::snap(&mut *m.0, &mut rd);
                rd.ok()
            });
            assert!(ok.iter().all(|&x| x), "gang: state copy failed");
        }
    }
    // exp 200: the members' match models search each other's text up to the last round
    let shared_texts = if share && n > 1 {
        let st = unsafe { (*members[0].0.get()).0.new_shared_texts() };
        for m in &members {
            unsafe { (*m.0.get()).0.set_shared_texts(&st) };
        }
        // Per-table cursor per member so st[0] (mm) and st[1] (mm2) can be updated in parallel on separate threads
        let from: Vec<Vec<std::sync::atomic::AtomicUsize>> = (0..st.len())
            .map(|_| members.iter().map(|m| std::sync::atomic::AtomicUsize::new(unsafe { (*m.0.get()).0.history().len() })).collect())
            .collect();
        Some((st, from))
    } else {
        None
    };
    let nh: Vec<AtomicUsize> = (0..rounds).map(|_| AtomicUsize::new(0)).collect();
    let (na, nm): (Vec<AtomicUsize>, Vec<AtomicUsize>) = (0..rounds).map(|_| (AtomicUsize::new(0), AtomicUsize::new(0))).unzip();
    // consensus: every GSYNC rounds the members' mixer weights and SSE tables are merged (see `cons_merge`)
    const GSYNC: usize = 64;
    let views: Vec<Vec<ConsView>> = members.iter().map(|m| unsafe { (*m.0.get()).0.cons_views() }).collect();
    let nviews = views.first().map_or(0, |v| v.len());
    let views_t: Vec<Vec<ConsView>> = (0..nviews).map(|i| views.iter().map(|v| v[i]).collect()).collect();
    let bases: Vec<GangCell<Vec<u8>>> = (0..nviews)
        .map(|i| {
            let v = views[0][i];
            GangCell(std::cell::UnsafeCell::new(unsafe { std::slice::from_raw_parts(v.ptr as *const u8, v.len * v.esize()) }.to_vec()))
        })
        .collect();
    type Dirty = (Vec<Vec<(u32, u64)>>, Vec<usize>); // per group: (row, members); per view: first task
    // Dirty-row consensus for APM tables (`GSYNC` rounds): only rows updated since the last sync are merged
    // instead of scanning all ~258 MiB of APM tables across members every 64 rounds.
    let dirty_apms: Vec<GangCell<Vec<Vec<u32>>>> = (0..n).map(|_| GangCell(std::cell::UnsafeCell::new(Vec::new()))).collect();
    let dirty_rows: Vec<GangCell<Vec<Vec<u32>>>> = (0..n).map(|_| GangCell(std::cell::UnsafeCell::new(Vec::new()))).collect();
    let aset = std::sync::Mutex::new((usize::MAX, std::sync::Arc::<Dirty>::new((Vec::new(), Vec::new()))));
    let ncs: Vec<[AtomicUsize; 2]> = (0..rounds).map(|_| [AtomicUsize::new(0), AtomicUsize::new(0)]).collect();
    // dirty-row consensus: the mixers' weight sets and the SSE tables merged every `gsm` rounds,
    // but only in the rows that some member changed since the last merge (per group of views that share a row
    // numbering: the union of the members' lists, ascending, with the members that listed each row; built by the
    // first thread that gets there, under `dset`). Tasks: (view, block of `RB` listed rows).
    const RB: usize = 64;
    let rviews: Vec<Vec<(usize, ConsView)>> = members.iter().map(|m| unsafe { (*m.0.get()).0.row_views() }).collect();
    let nrv = rviews.first().map_or(0, |v| v.len());
    let rviews_t: Vec<Vec<ConsView>> = (0..nrv).map(|i| rviews.iter().map(|v| v[i].1).collect()).collect();
    // changed rows of the mixers / SSE stages: their own period (`SYNC_ROUNDS`; 8 rounds: every 2 rounds cost
    // +28 % time for -0.38 %; 8: +10 % for -0.20 %)
    const SYNC_ROUNDS: usize = 32;
    let gsm = SYNC_ROUNDS;
    let rbases: Vec<GangCell<Vec<u8>>> = (0..nrv)
        .map(|i| {
            let v = rviews[0][i].1;
            GangCell(std::cell::UnsafeCell::new(unsafe { std::slice::from_raw_parts(v.ptr as *const u8, v.len * v.esize()) }.to_vec()))
        })
        .collect();
    let dset = std::sync::Mutex::new((usize::MAX, std::sync::Arc::<Dirty>::new((Vec::new(), Vec::new()))));
    // Run in batches of 64 rounds while below `max_t` so a gang that started when all cores were busy dynamically
    // claims newly freed worker slots within ~0.5 s instead of staying on 1 core at the tail; once at `max_t`,
    // the entire remainder runs in one scope.
    let mut r0 = 0;
    while r0 < rounds && !(start_gen != 0 && crate::knobs::profile_gen() != start_gen) {
        if r0 > 0 {
            gang_slots.try_grow(want_extra);
        }
        let cur_t = if in_slot { 1 + gang_slots.count() } else { gang_slots.count().max(1) };
        let r_end = if cur_t >= max_t { rounds } else { (r0 + 64).min(rounds) };
        let abort = std::sync::atomic::AtomicBool::new(false);
        let run_range = |barrier: Option<&std::sync::Barrier>| {
            let ptrs: Vec<*const SlotTable> = ptrs.iter().map(|&p| p as *const SlotTable).collect();
            for r in r0..r_end {
                if abort.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                loop {
                    let k = na[r].fetch_add(1, Relaxed);
                    if k >= n {
                        break;
                    }
                    // one thread per member in this phase
                    let m = unsafe { &mut *members[k].0.get() };
                    m.0.ht().gang_reset();
                    step(k, r, &mut m.0, &mut m.1);
                    m.0.ht().gang_bin();
                    if nviews > 0 && (r + 1) % GSYNC == 0 {
                        // Drain & sort this member's dirty APM lists in parallel before the barrier
                        unsafe { *dirty_apms[k].0.get() = m.0.take_dirty_apms() };
                    }
                    if nrv > 0 && (r + 1) % gsm == 0 {
                        // Drain & sort this member's dirty mixer lists in parallel before the barrier
                        unsafe { *dirty_rows[k].0.get() = m.0.take_dirty() };
                    }
                }
                if let Some(b) = barrier {
                    b.wait();
                }
                // exp 200: each shared match table is appended on its own thread in parallel with gang_merge
                if let Some((st, from)) = &shared_texts {
                    loop {
                        let ti = nh[r].fetch_add(1, Relaxed);
                        if ti >= st.len() {
                            break;
                        }
                        let t = &st[ti];
                        let ft = &from[ti];
                        for (k, m) in members.iter().enumerate() {
                            // SAFETY: read-only use of a parked member's history; only this thread updates st[ti]
                            let h = unsafe { (*m.0.get()).0.history() };
                            let a = ft[k].swap(h.len(), Relaxed);
                            unsafe { t.add(&h[a..]) };
                        }
                    }
                }
                loop {
                    let g = nm[r].fetch_add(1, Relaxed);
                    if g >= n {
                        break;
                    }
                    unsafe { SlotTable::gang_merge(&ptrs, g) };
                }
                {
                    if nviews > 0 && (r + 1) % GSYNC == 0 {
                        let rows = {
                            let mut d = aset.lock().unwrap();
                            if d.0 != r {
                                // When head_rounds ran without snap(), members 1..n start at initial APM values while
                                // bases holds member 0's post-head values: sync all rows once on the first GSYNC.
                                let full_first = head_rounds > 0 && !snapped && r == GSYNC - 1;
                                let mut us = Vec::with_capacity(nviews);
                                if full_first {
                                    for i in 0..nviews {
                                        let v = views[0][i];
                                        let nrows = v.len.div_ceil(v.row);
                                        us.push((0..nrows as u32).map(|row| (row, u64::MAX)).collect());
                                    }
                                } else {
                                    let all_da: Vec<&Vec<Vec<u32>>> = dirty_apms.iter().map(|c| unsafe { &*c.0.get() }).collect();
                                    let mut ls: Vec<&[u32]> = Vec::with_capacity(n);
                                    for g in 0..nviews {
                                        ls.clear();
                                        for da in &all_da {
                                            ls.push(da.get(g).map_or(&[][..], |v| v.as_slice()));
                                        }
                                        us.push(merge_dirty_lists(&ls));
                                    }
                                }
                                let mut first = vec![0usize; nviews + 1];
                                for i in 0..nviews {
                                    first[i + 1] = first[i] + us[i].len().div_ceil(RB);
                                }
                                *d = (r, std::sync::Arc::new((us, first)));
                            }
                            d.1.clone()
                        };
                        let (us, first) = (&rows.0, &rows.1);
                        loop {
                            let c = ncs[r][0].fetch_add(1, Relaxed);
                            if c >= first[nviews] {
                                break;
                            }
                            let i = first.partition_point(|&x| x <= c) - 1;
                            let b = c - first[i];
                            let u = &us[i];
                            let part = &u[b * RB..((b + 1) * RB).min(u.len())];
                            unsafe { cons_rows(&views_t[i], (*bases[i].0.get()).as_mut_ptr(), part.iter().map(|&(x, b)| (x as usize, b))) };
                        }
                    }
                    if nrv > 0 && (r + 1) % gsm == 0 {
                        let rows = {
                            let mut d = dset.lock().unwrap();
                            if d.0 != r {
                                let all_dr: Vec<&Vec<Vec<u32>>> = dirty_rows.iter().map(|c| unsafe { &*c.0.get() }).collect();
                                let ng = all_dr.iter().map(|d| d.len()).max().unwrap_or(0);
                                let mut us = Vec::with_capacity(ng);
                                let mut ls: Vec<&[u32]> = Vec::with_capacity(n);
                                for g in 0..ng {
                                    ls.clear();
                                    for dr in &all_dr {
                                        ls.push(dr.get(g).map_or(&[][..], |v| v.as_slice()));
                                    }
                                    us.push(merge_dirty_lists(&ls));
                                }
                                let mut first = vec![0usize; nrv + 1];
                                for (i, &(g, _)) in rviews[0].iter().enumerate() {
                                    first[i + 1] = first[i] + us.get(g).map_or(0, |u| u.len().div_ceil(RB));
                                }
                                *d = (r, std::sync::Arc::new((us, first)));
                            }
                            d.1.clone()
                        };
                        let (us, first) = (&rows.0, &rows.1);
                        loop {
                            let c = ncs[r][1].fetch_add(1, Relaxed);
                            if c >= first[nrv] {
                                break;
                            }
                            let i = first.partition_point(|&x| x <= c) - 1;
                            let (g, b) = (rviews[0][i].0, c - first[i]);
                            let u = &us[g];
                            let part = &u[b * RB..((b + 1) * RB).min(u.len())];
                            unsafe { cons_rows(&rviews_t[i], (*rbases[i].0.get()).as_mut_ptr(), part.iter().map(|&(x, b)| (x as usize, b))) };
                        }
                    }
                }
                if start_gen != 0 && crate::knobs::profile_gen() != start_gen {
                    abort.store(true, std::sync::atomic::Ordering::Release);
                }
                if let Some(b) = barrier {
                    b.wait();
                }
            }
        };
        if cur_t <= 1 {
            run_range(None);
        } else {
            let barrier = std::sync::Barrier::new(cur_t);
            std::thread::scope(|sc| {
                for _ in 0..cur_t {
                    sc.spawn(|| run_range(Some(&barrier)));
                }
            });
        }
        if abort.load(Relaxed) {
            break;
        }
        r0 = r_end;
    }
    drop(gang_slots);
    let mut out: Vec<R> = members.into_iter().enumerate().map(|(k, m)| fin(k, m.0.into_inner().1)).collect();
    if let Some(hs) = head_out {
        out.push(fin(n, hs));
    }
    drop(table);
    out
}

/// Piece k of n over [head, len); k == n is the head [0, head). `al` > 1: cuts on multiples of `al` (image rows,
/// exp 180), so every member's own column count stays right.
fn gang_piece(len: usize, head: usize, n: usize, k: usize, al: usize) -> (usize, usize) {
    if k == n {
        return (0, head);
    }
    let cut = |k: usize| if k == n { len } else { head + (k as u64 * (len - head) as u64 / n as u64) as usize / al * al };
    (cut(k), cut(k + 1))
}

fn gang_rounds(len: usize, head: usize, n: usize, chunk: usize, al: usize) -> usize {
    (0..n).map(|k| gang_piece(len, head, n, k, al)).map(|(a, b)| b - a).max().unwrap_or(0).div_ceil(chunk)
}

/// Stored with the member count: the pieces are cut on whole chunks (images: one chunk is one row).
const GANG_ALIGNED: usize = 1 << 16;
/// Stored with the member count (build 82, exp 200): the members' match models search each other's text up to the
/// last round (`matcher::SharedText`). Builds before 82 refuse such a stream (their member count check).
const GANG_SHARED: usize = 1 << 17;

/// `rows`: an image whose chunk is one row: pieces start on rows and the head is whole rows (exp 180).
pub fn compress_gang(data: &[u8], prm: Params, n: usize, chunk: usize, rows: bool) -> Vec<u8> {
    let al = if rows { chunk } else { 1 };
    let len = data.len();
    // head: len / 16 within 64 KB..1 MB, at most a quarter, whole chunks
    let head = (len / 16).clamp(64 << 10, 1 << 20).min(len / 4) / chunk * chunk;
    let pg = crate::progress::task(format!("{} {} x{n}", mode_name(&prm), crate::progress::short(len as u64)), len as u64);
    if head > 0 && n > 1 {
        pg.warm(n as u32);
    }
    // text gangs share their members' text with each other's match models
    let share = !rows && n > 1;
    let parts = gang_mem(len, n, || gang_run(
        len,
        prm,
        share,
        n,
        chunk,
        gang_rounds(len, head, n, chunk, al),
        head / chunk,
        |_| Encoder::new(),
        |k, j, p, enc| {
            let (a, b) = gang_piece(len, head, n, k, al);
            let d = &data[a..b];
            let (a, b) = ((j * chunk).min(d.len()), ((j + 1) * chunk).min(d.len()));
            p.enc_bytes(enc, &d[a..b]);
            if k == n {
                // the head, coded alone before the pieces start: its own progress
                pg.set(b as u64);
                pg.out(b as u64, enc.out.len() as u64);
            } else if k == 0 && b > 0 {
                if j == 0 {
                    pg.warm(0);
                    crate::progress::phase_stream("coding");
                }
                let done = head + b * n;
                pg.set(done as u64);
                // member 0's share stands for the whole gang (the members code alike parts of one stream)
                pg.out(done as u64, (enc.out.len() as u64).saturating_mul(done as u64) / b as u64);
            }
        },
        |_, enc| enc.finish(),
    ));
    let mut out = Vec::new();
    crate::container::put_var(&mut out, (n | if rows { GANG_ALIGNED } else { 0 } | if share { GANG_SHARED } else { 0 }) as u64);
    crate::container::put_var(&mut out, chunk as u64);
    crate::container::put_var(&mut out, head as u64);
    for p in &parts {
        crate::container::put_var(&mut out, p.len() as u64);
        out.extend_from_slice(p);
    }
    pg.out(len as u64, out.len() as u64);
    out
}

/// A gang's members have their own models beside the shared table (about 1 GB each): reserved in the memory pool on
/// both sides, so gangs in several blocks wait for memory instead of overshooting it. (Only image gangs did until
/// build 89: a folder of PDFs unpacks into several large text and data blocks, whose gangs all ran at once and
/// filled a 32 GB machine.)
fn gang_mem<T: Default>(len: usize, n: usize, f: impl FnOnce() -> T) -> T {
    crate::archive::with_gang_mem(len as u64, n, f)
}

pub fn decompress_gang(src: &[u8], len: usize, prm: Params) -> Result<Vec<u8>, String> {
    let mut r = crate::container::Rd::new(src);
    let (n, chunk, head) = (r.var()? as usize, r.var()? as usize, r.var()? as usize);
    let share = n & GANG_SHARED != 0;
    let n = n & !GANG_SHARED;
    let (n, al) = if n & GANG_ALIGNED != 0 { (n & !GANG_ALIGNED, chunk) } else { (n, 1) };
    if n == 0 || n > 4096 || chunk == 0 || chunk > 1 << 20 || head > len || head % chunk != 0 {
        return Err("bad gang parameters".into());
    }
    let mut parts = Vec::new();
    for _ in 0..n + (head > 0) as usize {
        let l = r.var()? as usize;
        parts.push(r.bytes(l)?);
    }
    let pg = crate::progress::task(format!("{} {} x{n}", mode_name(&prm), crate::progress::short(len as u64)), len as u64);
    let done = gang_mem(len, n, || gang_run(
        len,
        prm,
        share,
        n,
        chunk,
        gang_rounds(len, head, n, chunk, al),
        head / chunk,
        |k| (Decoder::new(parts[k]), Vec::with_capacity(crate::container::cap((gang_piece(len, head, n, k, al).1 - gang_piece(len, head, n, k, al).0) as u64))),
        |k, j, p, (dec, out)| {
            let dl = gang_piece(len, head, n, k, al).1 - gang_piece(len, head, n, k, al).0;
            let (a, b) = ((j * chunk).min(dl), ((j + 1) * chunk).min(dl));
            if dec.overrun() {
                return; // damaged: the piece stays short and the whole is refused
            }
            p.dec_bytes(dec, out, b - a);
            if k == n {
                pg.set(b as u64); // the head, decoded alone first
            } else if k == 0 {
                pg.set((head + b * n) as u64);
            }
        },
        |_, (_, out)| out,
    ));
    // the head is the last part, and the first bytes of the stream
    let mut done = done;
    if head > 0 {
        let h = done.pop().unwrap();
        done.insert(0, h);
    }
    Ok(done.concat())
}

/// Ideal code length of `data` in bits under the model that would code it: what the format scan compares an
/// unwrapped stream against its wrapped form with. (f64 is fine here: nothing is coded.)
pub fn code_length(data: &[u8], mut prm: Params) -> f64 {
    prm.code = prm.text && crate::container::codey(data);
    let plain = prm.img.is_none() && prm.x86.is_none();
    prm.net = plain && crate::precomp::net::is_net(data);
    prm.pyc = plain && crate::precomp::pym::is_skeleton(data);
    let mut p = Predictor::new(data.len(), prm);
    let mut total = 0f64;
    for &b in data {
        let mut bits = 0f64;
        for i in (0..8).rev() {
            let bit = ((b >> i) & 1) as u32;
            let p1 = p.p() as f64 / 65536.0;
            bits -= if bit == 1 { p1.log2() } else { (1.0 - p1).log2() };
            p.update(bit);
        }
        total += bits as f32 as f64;
    }
    total
}
