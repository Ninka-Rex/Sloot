//! Big text streams on several cores: staggered forks of one model, copy-on-write tables and merging.

use super::*;

// An overlay set is one 64-byte line: slot 0 holds the tags of slots 1..3 (bytes 4w..4w+4 = trunk index + 1,
// 0 = empty).

/// The trunk bucket overlay slot o holds (u32::MAX = none).
#[inline(always)]
pub(crate) fn cow_key(t: &[[u8; 16]], o: usize) -> u32 {
    if o & 3 == 0 {
        u32::MAX
    } else {
        let at = 4 * (o & 3);
        u32::from_le_bytes(t[o & !3][at..at + 4].try_into().unwrap()).wrapping_sub(1)
    }
}

/// Copy-on-write lookup of hash h: the trunk's 3-probe search, each probe read from the overlay when the overlay holds
/// that bucket; the bucket found (or a fresh one in the trunk's replacement choice) is placed in the overlay's set
/// (evicting its least used bucket) and its overlay index returned.
#[inline(always)]
pub(crate) fn cow_find(sh: &[[u8; 16]], t: &mut [[u8; 16]], dirty: &mut [u64], pmask: usize, tmask: usize, h: u64) -> usize {
    let chk = (h >> 56) as u8 | 1;
    let base = (h as usize) & tmask;
    let set = cow_set(base, pmask);
    debug_assert!(set + 4 <= t.len() && tmask < sh.len() && tmask >= 3);
    let line: &mut [[u8; 16]; 4] = unsafe { &mut *(t.as_mut_ptr().add(set) as *mut [[u8; 16]; 4]) };
    #[cfg(target_arch = "x86_64")]
    let tags_v = unsafe {
        use std::arch::x86_64::*;
        _mm_loadu_si128(line[0].as_ptr() as *const __m128i)
    };
    #[cfg(not(target_arch = "x86_64"))]
    let tags_arr = {
        let mut a = [0u32; 4];
        for w in 0..4 {
            a[w] = u32::from_le_bytes(line[0][4 * w..4 * w + 4].try_into().unwrap());
        }
        a
    };
    #[cfg(target_arch = "x86_64")]
    let ways = |v: u32| -> u32 {
        // SAFETY: SSE2 is part of x86-64
        unsafe {
            use std::arch::x86_64::*;
            (_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(tags_v, _mm_set1_epi32(v as i32)))) as u32) & 0b1110
        }
    };
    #[cfg(not(target_arch = "x86_64"))]
    let ways = |v: u32| -> u32 { cow_ways(&tags_arr, v) & 0b1110 };
    let mut best = base;
    let mut best_m = 0u32;
    let mut bp = u32::MAX;
    let mut found = None;
    for k in 0..3 {
        // base <= tmask and tmask = (1<<tb)-1 >= 3, so base ^ k <= tmask without remasking
        let j = base ^ k;
        let m = ways(j as u32 + 1);
        let s: &[u8; 16] = if m != 0 {
            let lane = (m.trailing_zeros() & 3) as usize;
            let cand = unsafe { line.get_unchecked(lane) };
            if cand[0] == chk {
                let at = set + lane;
                let w = unsafe { dirty.get_unchecked_mut(at >> 6) };
                let bit = 1u64 << (at & 63);
                if *w & bit == 0 {
                    *w |= bit;
                }
                return at;
            }
            cand
        } else {
            let cand = unsafe { sh.get_unchecked(j) };
            if cand[0] == chk {
                found = Some(j);
                break;
            }
            cand
        };
        let pr = priority(s[1]);
        if pr < bp {
            bp = pr;
            best = j;
            best_m = m;
        }
    }
    let (j, m) = match found {
        Some(fj) => (fj, 0),
        None => (best, best_m),
    };
    let w = if m != 0 {
        (m.trailing_zeros() & 3) as usize
    } else {
        #[cfg(target_arch = "x86_64")]
        let tags_arr = unsafe {
            use std::arch::x86_64::*;
            let mut a = [0u32; 4];
            _mm_storeu_si128(a.as_mut_ptr() as *mut __m128i, tags_v);
            a
        };
        let mut o = 1;
        let mut op = u32::MAX;
        for q in 1..4 {
            let pr = if tags_arr[q] == 0 { 0 } else { priority(line[q][1]) + 1 };
            if pr < op {
                op = pr;
                o = q;
            }
        }
        o
    };
    line[0][4 * w..4 * w + 4].copy_from_slice(&(j as u32 + 1).to_le_bytes());
    match found {
        Some(j) => line[w] = unsafe { *sh.get_unchecked(j) },
        None => {
            line[w] = [0u8; 16];
            line[w][0] = chk;
        }
    }
    let o = set + w;
    let dw = unsafe { dirty.get_unchecked_mut(o >> 6) };
    let bit = 1u64 << (o & 63);
    if *dw & bit == 0 {
        *dw |= bit;
    }
    o
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
pub(super) fn cow_ways(keys: &[u32; 4], v: u32) -> u32 {
    (0..4).fold(0, |m, w| m | ((keys[w] == v) as u32) << w)
}

/// A match pointer into the other fork members' text instead of the own history.
pub(super) const FOREIGN: usize = 1 << 62;
/// Text the other members have coded, and its match table (`ft[hash] = position in fb`, as the match model's).
#[derive(Default)]
pub(super) struct Hist {
    pub(super) fb: Vec<u8>,
    pub(super) ft: Vec<u32>,
}

impl Hist {
    /// Append `chunk` and index it.
    pub(super) fn add(&mut self, chunk: &[u8], mmask: usize) {
        if self.ft.is_empty() {
            self.ft = vec![0u32; mmask + 1];
        }
        let kmask = (1u64 << (8 * MINLEN)) - 1;
        let from = self.fb.len();
        self.fb.extend_from_slice(chunk);
        // c4 over the bytes before position i; batch 16 hashes + prefetch ft to hide DRAM latency
        let mut c4 = self.fb[from.saturating_sub(8)..from].iter().fold(0u64, |a, &b| a << 8 | b as u64);
        let end = self.fb.len();
        let mut i = from;
        let mut hs = [0usize; 16];
        while i < end {
            let mut k = 0usize;
            let start_i = i;
            while k < 16 && i < end {
                if i >= MINLEN {
                    let h = (hash(c4 & kmask, 77) as usize) & mmask;
                    hs[k] = h;
                    crate::cm::prefetch(self.ft.as_ptr().wrapping_add(h) as *const u8);
                } else {
                    hs[k] = usize::MAX;
                }
                c4 = c4 << 8 | unsafe { *self.fb.get_unchecked(i) } as u64;
                i += 1;
                k += 1;
            }
            for j in 0..k {
                let h = hs[j];
                if h != usize::MAX {
                    unsafe { *self.ft.get_unchecked_mut(h) = (start_i + j) as u32 };
                }
            }
        }
    }
}

/// The shared history: written by one member while all are parked at a merge, read by all while coding.
pub(super) struct SharedHist(std::cell::UnsafeCell<Hist>);
// SAFETY: see above; the merge barriers order the one writer before and after every reader
unsafe impl Sync for SharedHist {}
// SAFETY: as above
unsafe impl Send for SharedHist {}

/// One merge round's changes of one overlay, sorted by trunk region: `lists[p]` = (trunk index, overlay slot)
/// pairs of region p in the overlay's order (8 bytes each: the bucket itself is copied from the parked overlay;
/// a copy per entry cost ~1.5 GB on enwik9).
#[derive(Default, Clone)]
pub(crate) struct MergeQ {
    pub(crate) lists: Vec<Vec<(u32, u32)>>,
}

impl MergeQ {
    pub(crate) fn reset(&mut self, parts: usize) {
        self.lists.resize_with(parts, Vec::new);
        self.lists.iter_mut().for_each(|l| l.clear());
    }

    /// Write region `part`'s changes into the trunk, each target line fetched a few writes ahead (the targets are
    /// scattered over a table of up to 4 GB).
    ///
    /// # Safety
    /// Every index is below the trunk's length, only this thread writes that region now, and the overlay `t` the
    /// slots refer to is unchanged since they were collected.
    pub(crate) unsafe fn apply(&self, part: usize, sh: *mut [u8; 16], t: &[[u8; 16]]) {
        let l = &self.lists[part];
        for (i, &(k, o)) in l.iter().enumerate() {
            if let Some(&(ahead, _)) = l.get(i + 24) {
                crate::cm::prefetch(sh.wrapping_add(ahead as usize) as *const u8);
            }
            unsafe { *sh.add(k as usize) = t[o as usize] };
        }
    }
}

/// Exp 184: overlay set of trunk bucket j (sets of 4 buckets; all 3 probes of a lookup share j's line, so one set).
#[inline(always)]
pub(crate) fn cow_set(j: usize, pmask: usize) -> usize {
    ((((j >> 2) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 20) as usize) & pmask & !3
}

/// Exp 184: copy-on-write fork. At the fork the trunk's bucket table is frozen and shared (no copies); each member
/// reads it through a direct-mapped private overlay that takes a bucket over the first time the member touches it
/// (so an overlay bucket that gets evicted falls back to the trunk's knowledge instead of to nothing).
#[derive(Clone)]
pub(super) struct Cow {
    pub(super) sh: std::sync::Arc<Vec<[u8; 16]>>,
    pub(super) pmask: usize,
    pub(super) dirty: Vec<u64>, // overlay buckets touched since the last merge (merge rounds)
}

impl Cow {
    /// Freeze the bucket table `t` as a shared trunk; `t` becomes an empty private overlay of 2^pb buckets.
    pub(super) fn freeze(t: &mut Vec<[u8; 16]>, pb: u8) -> Box<Cow> {
        let trunk = std::mem::replace(t, vec![[0u8; 16]; 1 << pb]);
        Box::new(Cow { sh: std::sync::Arc::new(trunk), pmask: (1 << pb) - 1, dirty: vec![0; ((1usize << pb) / 64).max(1)] })
    }

    /// Exp 198: sort the changed buckets of the overlay `t` by the trunk region they go to.
    pub(super) fn collect(&self, t: &[[u8; 16]], mq: &mut MergeQ, parts: usize) {
        mq.reset(parts);
        let sh = self.sh.len().trailing_zeros();
        debug_assert!(self.sh.len().is_power_of_two());
        for (w, &bits) in self.dirty.iter().enumerate() {
            let mut b = bits;
            while b != 0 {
                let o = w * 64 + b.trailing_zeros() as usize;
                b &= b - 1;
                let key = cow_key(t, o);
                if key != u32::MAX {
                    mq.lists[((key as u64 * parts as u64) >> sh) as usize].push((key, o as u32));
                }
            }
        }
    }

    /// After a merge: nothing is dirty but the buckets `held` right now.
    pub(super) fn clear(&mut self, held: &[usize]) {
        self.dirty.iter_mut().for_each(|w| *w = 0);
        for &o in held {
            self.dirty[o >> 6] |= 1 << (o & 63);
        }
    }
}

impl Model {
    /// Exp 184: freeze the bucket table as a shared trunk; from here on this model (and its clones) write into a
    /// private overlay of 2^pb buckets.
    pub(super) fn freeze(&mut self, pb: u8) {
        self.cow = Some(Cow::freeze(&mut self.t, pb));
        self.find_slots();
        if let Some(h) = &mut self.ens {
            h.freeze(pb);
        }
    }

    /// Exp 184 / 198 (merge rounds), step 1: sort this member's overlay changes (and its helper's) by the trunk
    /// region they go to. Only this member is touched.
    pub(super) fn cow_collect(&mut self, parts: usize) {
        if let Some(c) = &self.cow {
            c.collect(&self.t, &mut self.mq, parts);
        }
        if let Some(h) = &self.ens {
            h.collect(parts);
        }
    }

    /// Step 2: write region `part` of this member's changes (and its helper's) into the shared trunks. Called for
    /// every member in member order by the region's thread, after all members collected (barrier).
    ///
    /// # Safety
    /// All members are parked; only the calling thread writes region `part` of the trunks.
    pub(super) unsafe fn cow_apply(&self, part: usize) {
        if let Some(c) = &self.cow {
            // SAFETY: as the caller's contract; indices were taken from this trunk's overlay
            unsafe { self.mq.apply(part, c.sh.as_ptr() as *mut [u8; 16], &self.t) };
        }
        if let Some(h) = &self.ens {
            // SAFETY: as above
            unsafe { h.apply(part) };
        }
    }

    /// After a merge: nothing is dirty but the buckets this member holds right now (and its helper's).
    pub(super) fn cow_clear(&mut self) {
        if let Some(c) = &mut self.cow {
            c.clear(&self.slot[..self.n]);
        }
        if let Some(h) = &self.ens {
            h.clear();
        }
    }

    /// The searchable text of the other fork members (empty outside a merged fork).
    #[inline(always)]
    pub(super) fn foreign(&self) -> &Hist {
        static NONE: Hist = Hist { fb: Vec::new(), ft: Vec::new() };
        match &self.shared_hist {
            // SAFETY: only read while coding; written between the merge barriers, when nobody codes
            Some(h) => unsafe { &*h.0.get() },
            None => &NONE,
        }
    }

    /// The helper has published its p for the current bit (it reads nothing until the next bit).
    pub(super) fn settle(&self) {
        if let Some(h) = &self.ens {
            h.settle();
        }
    }

    /// `find_slot` of a copy-on-write member: the trunk's probe and replacement, through the private overlay.
    #[inline(always)]
    pub(super) fn cow_slot(&mut self, i: usize, h: u64) {
        let c = self.cow.as_mut().unwrap();
        self.slot[i] = cow_find(&c.sh, &mut self.t, &mut c.dirty, c.pmask, self.tmask, h);
    }
}

/// Staggered fork (exp 182, stream method `M_FSTAG`): one model codes piece 0 = [0, L0) and, on reaching fork point
/// f_k, hands a copy of itself (tables, maps, mixers, history) to member k, which codes piece k (the bytes after
/// pieces 0..k-1) on its own thread. Every piece starts from a model that has seen f_k bytes, instead of from
/// nothing (independent pieces) or from a lossy merged table (gang); the decoder forks at the same points, so both
/// sides run n threads. Pieces are sized so all members finish together: L_k = L0 - f_k. enwik8's word-dictionary
/// stream under high: 4 independent pieces 18.44 MB in 57 s, 4 staggered members 17.77 MB in 61 s, whole 17.47 MB
/// in 141 s.
/// Params: `[FAST_REV, lvl, tb, kind, crl, crk, crp, n]`, then per member k >= 1 `f_k:u32le`, then per member its
/// length `u32le`; payload: per member `var(coded length)`, then the members' coded bytes.
pub fn stag_plan(len: usize, n: usize, shape: f64) -> (Vec<usize>, Vec<usize>) {
    let n = n.clamp(1, 64);
    let frac: Vec<f64> = (0..n).map(|k| (k as f64 / n as f64).powf(shape)).collect();
    let tot: f64 = frac.iter().map(|f| 1.0 - f).sum();
    let l0 = (((len as f64) / tot).ceil() as usize).min(len);
    let forks: Vec<usize> = frac.iter().map(|f| ((l0 as f64) * f) as usize).collect();
    let mut lens = vec![l0];
    let mut at = l0;
    for k in 1..n {
        let l = (l0 - forks[k]).min(len - at);
        lens.push(l);
        at += l;
    }
    *lens.last_mut().unwrap() += len - at;
    (forks, lens)
}

/// Exp 322: `stag_plan` laid out on the estimated coding time instead of the bytes, so members whose pieces are slow to
/// code (new text) and those whose pieces are quick (long repeats, where the model cruises) finish together. A byte
/// inside a repeat of 20 bytes or more weighs 2, any other 11: on a PDF stream of page text and metadata the members
/// took 0.81 against 4.5 s per MB of them (fitted over the 6 members, each within 10 %).
pub fn stag_plan_cost(data: &[u8], n: usize, shape: f64) -> (Vec<usize>, Vec<usize>) {
    const CH: usize = 1 << 16;
    let cum = cost_prefix(data, CH);
    let total = *cum.last().unwrap();
    let (cf, cl) = stag_plan(total as usize, n, shape);
    // the byte at cost offset c (linear within a chunk)
    let at = |c: usize| -> usize {
        let c = c as u64;
        let i = cum.partition_point(|&x| x <= c).saturating_sub(1).min(cum.len() - 2);
        let (lo, hi) = (cum[i], cum[i + 1]);
        let b0 = i * CH;
        let w = (data.len() - b0).min(CH) as u64;
        (b0 + (((c.min(hi) - lo) * w) / (hi - lo).max(1)) as usize).min(data.len())
    };
    let forks: Vec<usize> = cf.iter().map(|&f| at(f)).collect();
    let mut starts = Vec::with_capacity(cl.len());
    let mut c = 0;
    for &l in &cl {
        starts.push(at(c));
        c += l;
    }
    let mut lens: Vec<usize> = starts.windows(2).map(|w| w[1] - w[0]).collect();
    lens.push(data.len() - starts[starts.len() - 1]);
    (forks, lens)
}

/// Split `data` into `weights.len()` slices whose estimated coding costs (`cost_prefix`) are proportional to `weights`.
fn split_by_cost(data: &[u8], weights: &[usize]) -> Vec<usize> {
    let n = weights.len();
    if n <= 1 || data.len() < (1 << 16) {
        let sw: usize = weights.iter().sum::<usize>().max(1);
        let mut lens: Vec<usize> = weights.iter().map(|&w| data.len() * w / sw).collect();
        let tot: usize = lens.iter().sum();
        if let Some(last) = lens.last_mut() {
            *last += data.len() - tot;
        }
        return lens;
    }
    const CH: usize = 1 << 16;
    let cum = cost_prefix(data, CH);
    let total = *cum.last().unwrap();
    let sw = weights.iter().sum::<usize>().max(1) as u64;
    let at = |c: u64| -> usize {
        let i = cum.partition_point(|&x| x <= c).saturating_sub(1).min(cum.len() - 2);
        let (lo, hi) = (cum[i], cum[i + 1]);
        let b0 = i * CH;
        let w = (data.len() - b0).min(CH) as u64;
        (b0 + (((c.min(hi) - lo) * w) / (hi - lo).max(1)) as usize).min(data.len())
    };
    let mut starts = Vec::with_capacity(n + 1);
    starts.push(0);
    let mut cw = 0u64;
    for &w in &weights[..n - 1] {
        cw += w as u64;
        starts.push(at((total as u128 * cw as u128 / sw as u128) as u64));
    }
    starts.push(data.len());
    starts.windows(2).map(|w| w[1].saturating_sub(w[0])).collect()
}

/// Estimated coding cost of `data[..k * ch]` for every k (and of all of it, last): 11 a byte, 2 a byte that continues a
/// repeat already 20 long (a match model of the last 12 bytes' hash).
fn cost_prefix(data: &[u8], ch: usize) -> Vec<u64> {
    const K: usize = 12;
    const TB: u32 = 22;
    let mut tab = vec![0u32; 1 << TB];
    let mut cum = vec![0u64];
    let (mut cur, mut ln) = (0usize, 0u32);
    let mut c = 0u64;
    for (i, &b) in data.iter().enumerate() {
        if cur > 0 && data[cur] == b {
            cur += 1;
            ln += 1;
        } else {
            cur = 0;
            ln = 0;
        }
        if i >= K {
            let h = (u64::from_le_bytes(data[i - K..i - K + 8].try_into().unwrap()) ^ (u32::from_le_bytes(data[i - 4..i].try_into().unwrap()) as u64).rotate_left(29))
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                >> (64 - TB);
            if cur == 0 {
                let p = tab[h as usize] as usize;
                if p > 0 && data[p] == b {
                    cur = p + 1;
                    ln = 1;
                }
            }
            tab[h as usize] = i as u32;
        }
        c += if ln >= 20 { 2 } else { 11 };
        if (i + 1) % ch == 0 {
            cum.push(c);
        }
    }
    if data.len() % ch != 0 || data.is_empty() {
        cum.push(c);
    }
    cum
}

/// Bucket table of a staggered stream: about 2 buckets per byte up to the `tables` limit, less while
/// the members' copies would take more than a quarter of the machine (half of `mem_half`).
pub fn stag_tbits(len: usize, n: usize) -> u8 {
    let mut t = ((len * 2).max(1 << 12).next_power_of_two().trailing_zeros()).clamp(12, stag_cap());
    // (the ensemble helpers' tables are at most as big: counted twice when they run)
    let w = if crate::knobs::cfg().word_helper { 2 } else { 1 };
    while t > 20 && (n as u64) * w * (16u64 << t) > crate::archive::mem_half() / 2 {
        t -= 1;
    }
    t as u8
}

pub(super) fn stag_cap() -> u32 {
    crate::knobs::cfg().fast_table_bits()
}

/// A staggered member's fork point: f_k = L0 (k / n)^STAG_SHAPE.
pub const STAG_SHAPE: f64 = 0.7;
/// Copy-on-write overlays: 2^22 buckets, up to 2^24 where the memory allows.
pub(super) const OVERLAY_BITS: (u32, u32) = (22, 24);
/// The most members of a merged fork whose members are not short of table.
pub(super) const MERGE_MAX: usize = 4;
/// The most members of a copy-on-write fork that is short of memory.
pub(super) const COW_MEMBERS: usize = 8;

/// Memory of a staggered stream's members (tables, match tables, histories, maps / mixers).
pub fn stag_mem_tb(len: usize, n: usize, tb: u8) -> u64 {
    let mb = (tb as u64 - 1).clamp(16, 24);
    // per member: its bucket table, match table, history (members copy at most the first piece, ~2 len / n) and
    // maps / mixers; the ensemble helper's table is at most the member's (exp 183: enwik9 in 12 members ~14.5 GB)
    let ens = if crate::knobs::cfg().word_helper { (16u64 << tb) + (64 << 20) } else { 0 };
    n as u64 * ((16u64 << tb) + (4u64 << mb) + 2 * len as u64 / n.max(1) as u64 + (64 << 20) + ens) + len as u64
}

pub fn stag_mem_for(len: usize, n: usize, wdict: bool) -> u64 {
    match cow_plan_for(len, n, wdict) {
        Some((pb, tt)) => cow_mem(len, n, tt, pb),
        None => stag_mem_tb(len, n, stag_tbits(len, n)),
    }
}

pub fn stag_mem(len: usize, n: usize) -> u64 {
    stag_mem_for(len, n, false)
}

/// Copy-on-write fork of a staggered stream: (overlay bits, trunk bits), or None for plain staggered copies. All members
/// share a frozen trunk table and write into private overlays, merged into the trunks in `MERGE_ROUNDS` rounds. Used
/// when the members' own table copies would be starved (a member's table < 12x the bytes it sees: enwik9-sized text
/// or low-RAM machines) OR for word-dictionary (`wdict`) streams (`force_wdict`), where COW merging + `shared_hist`
/// recovers -1.24% on enwik8 high (vs exp 314's plain staggered fork). Non-wdict non-starved streams stay plain to
/// keep exp 314's PDF speedup.
pub fn cow_plan_for(len: usize, n: usize, force_wdict: bool) -> Option<(u8, u8)> {
    if n < 2 {
        return None;
    }
    let tb = stag_tbits(len, n) as u32;
    let l0 = stag_plan(len, n, STAG_SHAPE).1[0];
    let (lo, hi) = OVERLAY_BITS;
    if !force_wdict && (16u64 << tb) >= 12 * l0 as u64 {
        return None;
    }
    let ens = crate::knobs::cfg().word_helper;
    let budget = crate::archive::mem_half() / 2;
    let tw = |t: u32| (16u64 << t) + if ens { 16u64 << t.min(27) } else { 0 };
    let w = if ens { 2 } else { 1 };
    let ow = |pb: u32| n as u64 * w * 20 * (1u64 << pb);
    // the trunk first, next to small overlays; then the overlays grow into what is left
    let mut pb = lo;
    while pb > 16 && ow(pb) > budget / 2 {
        pb -= 1;
    }
    let mut t = 28u32;
    while t > tb && tw(t) + ow(pb) > budget {
        t -= 1;
    }
    while pb < hi && tw(t) + ow(pb + 1) <= budget {
        pb += 1;
    }
    Some((pb as u8, t as u8))
}

/// Memory of a copy-on-write fork: the trunks, and per member its overlays, match table, history and maps / mixers,
/// plus the shared history of every member's text with its match table.
pub fn cow_mem(len: usize, n: usize, tt: u8, pb: u8) -> u64 {
    let ens = crate::knobs::cfg().word_helper;
    let mb = (tt as u64 - 1).clamp(16, 24);
    let w = if ens { 2 } else { 1 };
    let trunk = (16u64 << tt) + if ens { 16u64 << tt.min(27) } else { 0 };
    // an overlay slot: 16 bytes, plus 8 for the merge lists (`MergeQ`)
    let slot = 24;
    let bits = pb.min(28);
    let shared = len as u64 + (4u64 << mb);
    trunk + n as u64 * (w * slot * (1u64 << bits) + (4u64 << mb) + 2 * len as u64 / n.max(1) as u64 + (64 << 20) * w) + len as u64 + shared
}

/// Memory to unpack an M_FSTAG stream (its parameters say whether it is a copy-on-write fork).
pub fn stag_mem_params(params: &[u8], len: usize) -> u64 {
    let (tb, n) = (params.get(2).copied().unwrap_or(12).clamp(12, 29), params.get(7).copied().unwrap_or(1).max(1) as usize);
    let base = 8 + 4 * (n - 1) + 4 * n;
    if params.len() > base {
        cow_mem(len, n, tb, params[base])
    } else {
        stag_mem_tb(len, n, tb)
    }
}

pub(super) fn stag_model(lvl: u8, tb: u8, kind: Option<(usize, usize)>, len: usize, cr: (u8, u8, u8)) -> Model {
    stag_model_rev(FAST_REV, lvl, tb, kind, len, cr)
}

pub(super) fn stag_model_rev(rev: u8, lvl: u8, tb: u8, kind: Option<(usize, usize)>, len: usize, cr: (u8, u8, u8)) -> Model {
    let mut m = Model::new_rev(rev, lvl, tb, kind, len);
    m.contexts();
    m.find_slots();
    m.cr_len = cr.0 as usize;
    m.cr_k = cr.1 as u32;
    m.cr_p = if cr.2 > 0 { 4095 - 256 + cr.2 as i32 } else { 0 };
    m
}

/// Members for a staggered stream of `len` bytes: the fewest whose first piece (the serial part) is at most 44 MB;
/// streams over 1 GB are not forked (their many members' tables would not fit; independent pieces instead). 0 = no fork.
pub fn stag_members_for(len: usize, wdict: bool) -> usize {
    let t = crate::knobs::threads();
    // (fork points and piece lengths are stored as u32)
    if t < 2 || len > 1024 << 20 {
        return 0;
    }
    // at most one member per physical core (more members than cores only queue)
    let most = crate::cpu::physical().unwrap_or(t).min(t).clamp(2, 16);
    let n = (2..=most).find(|&n| stag_plan(len, n, STAG_SHAPE).1[0] <= 44 << 20).unwrap_or(most);
    let mut m = if n == 2 && most >= MERGE_MAX && cow_plan_for(len, MERGE_MAX, wdict).is_some() {
        MERGE_MAX
    } else if cow_plan_for(len, n, wdict).is_some() {
        // a copy-on-write fork has the memory for fewer, longer members
        let m = COW_MEMBERS.min(n);
        if cow_plan_for(len, m, wdict).is_some() { m } else { n }
    } else {
        n
    };
    if crate::knobs::cfg().memory_limit_mb > 0 {
        let cap = crate::archive::mem_cap();
        while m >= 2 && stag_mem_for(len, m, wdict) + len as u64 > cap {
            m -= 1;
        }
        if m < 2 {
            return 0;
        }
    }
    m
}

pub fn stag_members(len: usize) -> usize {
    stag_members_for(len, false)
}

/// Bulk-synchronous merging of a copy-on-write fork: after the trunk every member codes its piece in `MERGE_ROUNDS`
/// equal steps; after each step all members wait at a barrier and every member's overlay buckets are written into the
/// shared trunks (fast engine and helper, members in order), so from the next step on each member reads what the others
/// learned for every bucket it has not touched itself. The decoder runs the same steps and merges in the same order.
pub(super) struct SyncPtrs(Vec<std::sync::atomic::AtomicUsize>);

/// Every member thread merges its own region of the trunks, from all members in member order (deterministic: the
/// regions are disjoint, the order within one is fixed).
pub(super) fn merge_all(p: &SyncPtrs, part: usize) {
    for a in &p.0 {
        let m = a.load(std::sync::atomic::Ordering::Acquire) as *const Model;
        // SAFETY: every member collected before the barrier and is parked; this thread alone writes region `part`
        unsafe { (*m).cow_apply(part) };
    }
    cons_avg(p, part);
}

/// Consensus at a merge: the members' mixer weights and SSE tables are replaced by their average (integer, member
/// order; each member thread averages its own slice of every array).
pub(super) fn cons_avg(p: &SyncPtrs, part: usize) {
    let n = p.0.len();
    // SAFETY: every member is between the barriers; each thread writes only its own slice of each array
    let ms: Vec<*mut Model> = p.0.iter().map(|a| a.load(std::sync::atomic::Ordering::Acquire) as *mut Model).collect();
    let i32s = |m: *mut Model| -> Vec<(*mut i32, usize)> {
        let m = unsafe { &mut *m };
        let mut v: Vec<(*mut i32, usize)> = Vec::new();
        for x in [Some(&mut m.mx), m.mx2.as_mut(), m.mx3.as_mut(), m.fm.as_mut()].into_iter().flatten() {
            v.push((x.w.as_mut_ptr(), x.w.len()));
            v.push((x.g.as_mut_ptr(), x.g.len()));
        }
        v
    };
    let u32s = |m: *mut Model| -> Vec<(*mut u32, usize)> {
        let m = unsafe { &mut *m };
        vec![(m.a1.t.as_mut_ptr(), m.a1.t.len()), (m.a2.t.as_mut_ptr(), m.a2.t.len())]
    };
    let vi: Vec<Vec<(*mut i32, usize)>> = ms.iter().map(|&m| i32s(m)).collect();
    for a in 0..vi[0].len() {
        let len = vi[0][a].1;
        for i in len * part / n..len * (part + 1) / n {
            let mut sum = 0i64;
            for v in &vi {
                sum += unsafe { *v[a].0.add(i) } as i64;
            }
            let avg = sum.div_euclid(n as i64) as i32;
            for v in &vi {
                unsafe { *v[a].0.add(i) = avg };
            }
        }
    }
    let vu: Vec<Vec<(*mut u32, usize)>> = ms.iter().map(|&m| u32s(m)).collect();
    for a in 0..vu[0].len() {
        let len = vu[0][a].1;
        for i in len * part / n..len * (part + 1) / n {
            let mut sum = 0u64;
            for v in &vu {
                sum += (unsafe { *v[a].0.add(i) } >> 8) as u64;
            }
            let avg = ((sum / n as u64) as u32) << 8;
            for v in &vu {
                unsafe {
                    let p = v[a].0.add(i);
                    *p = avg | (*p & 0xFF);
                }
            }
        }
    }
}

/// The coding side of a merged fork: each member codes its piece, merging after every round.
pub(super) fn merge_enc(models: Vec<Model>, e0: Encoder, pieces: Vec<&[u8]>, rounds: usize, tick: &(dyn Fn(usize, usize) + Sync)) -> Vec<Vec<u8>> {
    let n = models.len();
    let bar = std::sync::Barrier::new(n);
    let ptrs = SyncPtrs((0..n).map(|_| std::sync::atomic::AtomicUsize::new(0)).collect());
    let mut e0 = Some(e0);
    let all_pieces: Vec<&[u8]> = pieces.clone();
    let one_hist = std::sync::Arc::new(SharedHist(Default::default()));
    let mut models = models;
    for m in &mut models {
        m.shared_hist = Some(one_hist.clone());
    }
    let abort = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|sc| {
        let all_pieces = &all_pieces;
        let abort = &abort;
        let hs: Vec<_> = models
            .into_iter()
            .zip(pieces)
            .enumerate()
            .map(|(k, (mut m, part))| {
                let e = if k == 0 { e0.take().unwrap() } else { Encoder::new() };
                let (bar, ptrs) = (&bar, &ptrs);
                sc.spawn(crate::progress::carry(move || {
                    let mut e = e;
                    ptrs.0[k].store(&m as *const Model as usize, std::sync::atomic::Ordering::Release);
                    bar.wait();
                    let l = part.len();
                    for r in 0..rounds {
                        if abort.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        let c = &part[l * r / rounds..l * (r + 1) / rounds];
                        for s in c.chunks(1 << 16) {
                            if crate::knobs::profile_changed() {
                                abort.store(true, std::sync::atomic::Ordering::Release);
                                break;
                            }
                            let o = e.out.len();
                            enc_loop(&mut m, &mut e, s);
                            tick(s.len(), e.out.len() - o);
                        }
                        m.settle();
                        bar.wait();
                        if abort.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        if r + 1 < rounds {
                            m.cow_collect(n);
                        }
                        bar.wait();
                        if r + 1 < rounds {
                            if k == 0 {
                                if let Some(h) = &m.shared_hist {
                                    // SAFETY: every member is parked between the barriers; only member 0 writes
                                    let h = unsafe { &mut *h.0.get() };
                                    for pj in all_pieces.iter() {
                                        let lj = pj.len();
                                        h.add(&pj[lj * r / rounds..lj * (r + 1) / rounds], m.mmask);
                                    }
                                }
                            }
                            merge_all(ptrs, k);
                        }
                        bar.wait();
                        if r + 1 < rounds {
                            m.cow_clear();
                        }
                    }
                    let out = e.finish();
                    drop(m);
                    out
                }))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

/// The decoding side of a merged fork: the same steps and merges.
pub(super) fn merge_dec(models: Vec<Model>, d0: (Decoder<'_>, Vec<u8>), srcs: Vec<&[u8]>, lens: Vec<usize>, rounds: usize, tick: &(dyn Fn(usize) + Sync)) -> Vec<Vec<u8>> {
    let n = models.len();
    let bar = std::sync::Barrier::new(n);
    let ptrs = SyncPtrs((0..n).map(|_| std::sync::atomic::AtomicUsize::new(0)).collect());
    let mut d0 = Some(d0);
    // (address, length) of each member's bytes of the current round, valid while all are parked
    let rchunks: Vec<(std::sync::atomic::AtomicUsize, std::sync::atomic::AtomicUsize)> = (0..n).map(|_| (std::sync::atomic::AtomicUsize::new(0), std::sync::atomic::AtomicUsize::new(0))).collect();
    let one_hist = std::sync::Arc::new(SharedHist(Default::default()));
    let mut models = models;
    for m in &mut models {
        m.shared_hist = Some(one_hist.clone());
    }
    std::thread::scope(|sc| {
        let rchunks = &rchunks;
        let hs: Vec<_> = models
            .into_iter()
            .zip(srcs.into_iter().zip(lens))
            .enumerate()
            .map(|(k, (mut m, (src, l)))| {
                let (d, o) = if k == 0 { d0.take().unwrap() } else { (Decoder::new(src), Vec::with_capacity(l)) };
                let (bar, ptrs) = (&bar, &ptrs);
                sc.spawn(crate::progress::carry(move || {
                    let (mut d, mut o) = (d, o);
                    let base = o.len();
                    ptrs.0[k].store(&m as *const Model as usize, std::sync::atomic::Ordering::Release);
                    bar.wait();
                    for r in 0..rounds {
                        let from = o.len();
                        let to = base + l * (r + 1) / rounds;
                        while o.len() < to {
                            let b = (to - o.len()).min(1 << 16);
                            dec_loop(&mut m, &mut d, &mut o, b);
                            tick(b);
                        }
                        m.settle();
                        rchunks[k].0.store(o[from..].as_ptr() as usize, std::sync::atomic::Ordering::Release);
                        rchunks[k].1.store(o.len() - from, std::sync::atomic::Ordering::Release);
                        bar.wait();
                        if r + 1 < rounds {
                            m.cow_collect(n);
                        }
                        bar.wait();
                        if r + 1 < rounds {
                            if k == 0 {
                                if let Some(h) = &m.shared_hist {
                                    // SAFETY: every member is parked between the barriers; only member 0 writes
                                    let h = unsafe { &mut *h.0.get() };
                                    for c in rchunks.iter() {
                                        let (at, len) = (c.0.load(std::sync::atomic::Ordering::Acquire), c.1.load(std::sync::atomic::Ordering::Acquire));
                                        // SAFETY: published before the first barrier, untouched until the second
                                        h.add(unsafe { std::slice::from_raw_parts(at as *const u8, len) }, m.mmask);
                                    }
                                }
                            }
                            merge_all(ptrs, k);
                        }
                        bar.wait();
                        if r + 1 < rounds {
                            m.cow_clear();
                        }
                    }
                    drop(m);
                    o
                }))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

pub fn stag_compress(data: &[u8], lvl: u8, kind: u8, n: usize, shape: f64) -> (Vec<u8>, Vec<u8>) {
    let crate::knobs::Cruise { length: crl, held: crk, certainty: crp } = crate::knobs::cfg().cruise;
    let len = data.len();
    let cow = cow_plan_for(len, n, kind == 0x57);
    // plain staggered forks (non-COW) fork earlier (shape >= 2.0) to shorten the warm-up tail; COW keeps `shape`
    let (forks, lens) = if cow.is_none() && len >= 1 << 20 && n > 1 {
        stag_plan_cost(data, n, shape.max(2.0))
    } else {
        stag_plan(len, n, if cow.is_none() { shape.max(2.0) } else { shape })
    };
    let n = lens.len();
    let tb = stag_tbits(len, n);
    // exp 184: copy-on-write fork (`cow_plan`): all members fork at one point T from a frozen shared trunk (same
    // finishing time as the staggered plan: T + L = L0, T + n L = len)
    let (forks, mut lens, tb) = match cow {
        Some((_, ttb)) => {
            let l0 = lens[0];
            let t = (n * l0).saturating_sub(len) / (n - 1);
            let l = (len - t) / n;
            let mut lens = vec![t + l];
            lens.extend(std::iter::repeat_n(l, n - 1));
            *lens.last_mut().unwrap() += len - (t + n * l);
            (vec![0].into_iter().chain(std::iter::repeat_n(t, n - 1)).collect::<Vec<usize>>(), lens, ttb)
        }
        None => (forks, lens, tb),
    };
    let img = if kind > 0 { Some((0usize, kind as usize)) } else { None };
    let mut m = stag_model(lvl, tb, img, len, (crl, crk, crp));
    // exp 184: copy-on-write members all run at once; those whose helper gets no thread of its own (at most physical / 2
    // helper threads, `helper::helper_cap`) code slower, so they get shorter pieces (70 % of the others'). Split
    // `data[t..]` by estimated coding cost (`split_by_cost`) so a slow high-entropy region (e.g. an image inside a
    // mixed file) is balanced across all members instead of straggling on one thread at the end.
    if cow.is_some() {
        let w: Vec<usize> = if m.ens.as_ref().is_some_and(|h| h.th) {
            let cap = super::helper::helper_cap();
            let thr = 1 + cap.saturating_sub(HELPERS.load(std::sync::atomic::Ordering::Acquire)).min(n - 1);
            (0..n).map(|k| if k < thr { 100 } else { 70 }).collect()
        } else {
            vec![100; n]
        };
        let t = forks[1];
        lens = split_by_cost(&data[t..], &w);
        lens[0] += t;
    }
    let starts: Vec<usize> = lens.iter().scan(0, |a, &l| { let s = *a; *a += l; Some(s) }).collect();
    let pg = crate::progress::task(format!("text {}", crate::progress::short(len as u64)), len as u64);
    let done = std::sync::atomic::AtomicU64::new(0);
    // (input bytes, output bytes) coded so far: the live ratio / bits per byte of the progress line
    let outb = std::sync::atomic::AtomicU64::new(0);
    let tick = |b: usize, o: usize| {
        let d = done.fetch_add(b as u64, std::sync::atomic::Ordering::Relaxed) + b as u64;
        let ob = outb.fetch_add(o as u64, std::sync::atomic::Ordering::Relaxed) + o as u64;
        pg.set(d);
        pg.out(d, ob);
    };
    let outs: Vec<Vec<u8>> = if let Some((pb, _)) = cow {
        let t = forks[1];
        let mut e = Encoder::new();
        pg.warm(n as u32);
        for c in data[..t].chunks(1 << 16) {
            if crate::knobs::profile_changed() {
                return (Vec::new(), Vec::new());
            }
            let o = e.out.len();
            enc_loop(&mut m, &mut e, c);
            tick(c.len(), e.out.len() - o);
        }
        pg.warm(0);
        m.freeze(pb);
        let mut models: Vec<Model> = (1..n).map(|_| m.clone()).collect();
        models.insert(0, m);
        let mut pieces = vec![&data[t..lens[0]]];
        pieces.extend((1..n).map(|k| &data[starts[k]..starts[k] + lens[k]]));
        merge_enc(models, e, pieces, MERGE_ROUNDS, &tick)
    } else { std::thread::scope(|sc| {
        let mut hs = Vec::new();
        let mut e = Encoder::new();
        let mut pos = 0;
        if n > 1 {
            pg.warm(n as u32);
        }
        for k in 1..=n {
            if k == 2 {
                pg.warm(0);
            }
            let to = if k < n { forks[k] } else { lens[0] };
            while pos < to {
                if crate::knobs::profile_changed() {
                    break;
                }
                let b = (to - pos).min(1 << 16);
                let o = e.out.len();
                enc_loop(&mut m, &mut e, &data[pos..pos + b]);
                pos += b;
                tick(b, e.out.len() - o);
            }
            if crate::knobs::profile_changed() {
                break;
            }
            if k < n {
                let mut mk = m.clone();
                let part = &data[starts[k]..starts[k] + lens[k]];
                let tick = &tick;
                hs.push(sc.spawn(crate::progress::carry(move || {
                    let mut e = Encoder::new();
                    for c in part.chunks(1 << 16) {
                        if crate::knobs::profile_changed() {
                            break;
                        }
                        let o = e.out.len();
                        enc_loop(&mut mk, &mut e, c);
                        tick(c.len(), e.out.len() - o);
                    }
                    e.finish()
                })));
            }
        }
        let mut v = vec![e.finish()];
        v.extend(hs.into_iter().map(|h| h.join().unwrap()));
        v
    }) };
    let mut params = vec![FAST_REV, lvl, tb, kind, crl, crk, crp, n as u8];
    for k in 1..n {
        params.extend_from_slice(&(forks[k] as u32).to_le_bytes());
    }
    for &l in &lens {
        params.extend_from_slice(&(l as u32).to_le_bytes());
    }
    if let Some((pb, _)) = cow {
        params.push(pb);
    }
    let mut payload = Vec::new();
    for o in &outs {
        crate::container::put_var(&mut payload, o.len() as u64);
    }
    for o in &outs {
        payload.extend_from_slice(o);
    }
    pg.out(len as u64, payload.len() as u64);
    (params, payload)
}

pub fn stag_decompress(params: &[u8], payload: &[u8], len: usize) -> Result<Vec<u8>, String> {
    const BAD: &str = "unknown fast staggered parameters";
    if params.len() < 8 || !(MIN_FAST_REV..=FAST_REV).contains(&params[0]) {
        return Err(BAD.into());
    }
    let rev = params[0];
    let (lvl, tb, kind, n) = (params[1], params[2], params[3], params[7] as usize);
    let base = 8 + 4 * (n.max(1) - 1) + 4 * n;
    // a merged copy-on-write fork has one more byte: its overlay bits
    let cow = if params.len() == base + 1 { Some(params[base]) } else { None };
    if !(1..=2).contains(&lvl) || !(12..=29).contains(&tb) || n == 0 || (params.len() != base && cow.is_none()) || !matches!(kind, 0 | 0x43 | 0x4E | 0x50 | 0x57) {
        return Err(BAD.into());
    }
    if cow.is_some_and(|pb| !(12..=28).contains(&pb)) {
        return Err(BAD.into());
    }
    let u32at = |i: usize| u32::from_le_bytes(params[i..i + 4].try_into().unwrap()) as usize;
    let mut forks = vec![0usize];
    forks.extend((1..n).map(|k| u32at(8 + 4 * (k - 1))));
    let lens: Vec<usize> = (0..n).map(|k| u32at(8 + 4 * (n - 1) + 4 * k)).collect();
    if lens.iter().sum::<usize>() != len || forks.windows(2).any(|w| w[0] > w[1]) || forks[n - 1] > lens[0] {
        return Err("corrupt fast staggered layout".into());
    }
    let mut rd = crate::container::Rd::new(payload);
    let mut clens = Vec::with_capacity(n);
    for _ in 0..n {
        clens.push(rd.var()? as usize);
    }
    let mut at = payload.len() - rd.rest();
    let mut parts = Vec::with_capacity(n);
    for (k, &l) in clens.iter().enumerate() {
        parts.push(at.checked_add(l).and_then(|e| payload.get(at..e)).ok_or("truncated fast staggered stream")?);
        at += l;
        // each member's length within what its own data can hold (as `decode_stream` does for the whole stream):
        // its output is reserved up front
        if lens[k] as u64 > (l as u64 + 64) << 22 {
            return Err("corrupt fast staggered layout".into());
        }
    }
    let img = if kind > 0 { Some((0usize, kind as usize)) } else { None };
    let mut m = stag_model_rev(rev, lvl, tb, img, len, (params[4], params[5], params[6]));
    let pg = crate::progress::task(format!("text {}", crate::progress::short(len as u64)), len as u64);
    let done = std::sync::atomic::AtomicU64::new(0);
    let tick = |b: usize| pg.set(done.fetch_add(b as u64, std::sync::atomic::Ordering::Relaxed) + b as u64);
    let outs: Vec<Vec<u8>> = if let Some(pb) = cow {
        let t = forks[1];
        let mut d = Decoder::new(parts[0]);
        let mut out = Vec::with_capacity(lens[0]);
        pg.warm(n as u32);
        while out.len() < t {
            let b = (t - out.len()).min(1 << 16);
            dec_loop(&mut m, &mut d, &mut out, b);
            tick(b);
        }
        pg.warm(0);
        m.freeze(pb);
        let mut models: Vec<Model> = (1..n).map(|_| m.clone()).collect();
        models.insert(0, m);
        let mut ls = vec![lens[0] - t];
        ls.extend((1..n).map(|k| lens[k]));
        merge_dec(models, (d, out), parts.clone(), ls, MERGE_ROUNDS, &tick)
    } else { std::thread::scope(|sc| {
        let mut hs = Vec::new();
        let mut d = Decoder::new(parts[0]);
        let mut out = Vec::with_capacity(lens[0]);
        if n > 1 {
            pg.warm(n as u32);
        }
        for k in 1..=n {
            if k == 2 {
                pg.warm(0);
            }
            let to = if k < n { forks[k] } else { lens[0] };
            while out.len() < to {
                let b = (to - out.len()).min(1 << 16);
                dec_loop(&mut m, &mut d, &mut out, b);
                tick(b);
            }
            if k < n {
                let mut mk = m.clone();
                let (src, l) = (parts[k], lens[k]);
                let tick = &tick;
                hs.push(sc.spawn(crate::progress::carry(move || {
                    let mut d = Decoder::new(src);
                    let mut o = Vec::with_capacity(l);
                    while o.len() < l {
                        let b = (l - o.len()).min(1 << 16);
                        dec_loop(&mut mk, &mut d, &mut o, b);
                        tick(b);
                    }
                    o
                })));
            }
        }
        let mut v = vec![out];
        v.extend(hs.into_iter().map(|h| h.join().unwrap()));
        v
    }) };
    let mut out = Vec::with_capacity(crate::container::cap(len as u64));
    for o in outs {
        out.extend_from_slice(&o);
    }
    Ok(out)
}
