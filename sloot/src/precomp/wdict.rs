//! Class-coded word dictionary (precomp kind 19), for large texts in any language.
//!
//! The words of the text are replaced by 1-3 byte codes from a dictionary built from the text itself (it is stored in
//! front of the coded text). Unlike frequency-ranked dictionaries, the codes carry meaning: words are clustered by the
//! company they keep (k-means over the distributions of the word before and the word after), and the first byte of a
//! code is the cluster. The model then predicts "what kind of word comes next" before "which word", and what it
//! learns after one word of a cluster transfers to the others (class-based language modelling by construction).
//!
//! Coded text:
//! - 0x80..0xBF  lead byte = class (64 classes); alone = the class's most frequent word
//! - 0xC0..0xFF  continuation: lead + 1 = the next 64 words of the class, lead + 2 = the next 4096
//! - 0x01 / 0x02 before a code: Capitalized / UPPER CASE
//! - 0x03 x      literal byte x (for 0x01..0x03 and bytes >= 0x80 outside codes)
//! - a single space between two dictionary words is implied
//!
//! Words are maximal runs of ASCII letters and bytes >= 0x80 (UTF-8 letters), so two words never touch.
//! Plain = MAGIC, the dictionary (per class: words joined by '\n', then 0), the coded text. Recon = [19].

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let v = u64::from_le_bytes(c.try_into().unwrap());
            h = (h.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        for &b in chunks.remainder() {
            h = (h.rotate_left(5) ^ b as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

#[inline]
fn fx_bytes(s: &[u8]) -> u64 {
    let mut h = FxHasher(0);
    h.write(s);
    h.0
}

pub const MAGIC: &[u8; 4] = b"\0WD\x01";
const K: usize = 64;
pub const T2: usize = 1 + 64 + 4096; // words per class with codes of up to 3 bytes
const PER: usize = T2 + (1 << 18);
const MAXW: usize = 48;
/// Occurrences a word needs to enter the dictionary.
const MIN_COUNT: u32 = 20;
#[inline(always)]
fn is_word(b: u8) -> bool {
    b.is_ascii_alphabetic() || b >= 0x80
}

/// Single-pass case classification + lower-casing (zero-copy when already lowercase).
/// Returns `(form, lower_slice)` for `form` in `0..=2`, or `None` for mixed-case (`form == 3`).
#[inline(always)]
fn form_and_lower<'a>(w: &'a [u8], buf: &'a mut [u8; MAXW]) -> Option<(u8, &'a [u8])> {
    let mut up = 0usize;
    let mut alpha = 0usize;
    let first_up = !w.is_empty() && w[0].is_ascii_uppercase();
    for &b in w {
        if b.is_ascii_uppercase() {
            up += 1;
            alpha += 1;
        } else if b.is_ascii_lowercase() {
            alpha += 1;
        }
    }
    if up == 0 {
        Some((0, w))
    } else if up == 1 && first_up {
        let l = &mut buf[..w.len()];
        l.copy_from_slice(w);
        l[0] = l[0].to_ascii_lowercase();
        Some((1, l))
    } else if w.len() > 1 && up == alpha {
        let l = &mut buf[..w.len()];
        l.copy_from_slice(w);
        l.make_ascii_lowercase();
        Some((2, l))
    } else {
        None
    }
}

/// Writes the lower-case word `w` in form f.
fn render(w: &mut [u8], f: u8) {
    match f {
        1 => w[0] = w[0].to_ascii_uppercase(),
        2 => w.make_ascii_uppercase(),
        _ => w.make_ascii_lowercase(),
    }
}

/// Calls f(start, end) for every word of d.
fn words(d: &[u8], mut f: impl FnMut(usize, usize)) {
    let mut i = 0;
    let n = d.len();
    while i < n {
        if is_word(d[i]) {
            let a = i;
            while i < n && is_word(d[i]) {
                i += 1;
            }
            f(a, i);
        } else {
            i += 1;
        }
    }
}

fn code(k: usize, j: usize, out: &mut Vec<u8>) {
    out.push(0x80 + k as u8);
    if j >= T2 {
        let j3 = j - T2;
        out.push(0xC0 + (j3 >> 12) as u8);
        out.push(0xC0 + (j3 >> 6 & 63) as u8);
        out.push(0xC0 + (j3 & 63) as u8);
    } else if j >= 65 {
        let j2 = j - 65;
        out.push(0xC0 + (j2 >> 6) as u8);
        out.push(0xC0 + (j2 & 63) as u8);
    } else if j >= 1 {
        out.push(0xC0 + (j - 1) as u8);
    }
}

/// Cuts for the parallel passes: `t` ranges, each starting right after a line end (no cut where no line
/// end is near).
fn line_chunks(d: &[u8], t: usize) -> Vec<(usize, usize)> {
    let mut cuts = vec![0usize];
    if t > 1 && d.len() >= 4 << 20 {
        for k in 1..t {
            let at = (d.len() / t * k).max(cuts[cuts.len() - 1]);
            if let Some(j) = d[at..(at + (1 << 20)).min(d.len())].iter().position(|&b| b == 10) {
                cuts.push(at + j + 1);
            }
        }
    }
    cuts.push(d.len());
    cuts.dedup();
    cuts.windows(2).map(|w| (w[0], w[1])).collect()
}

/// `f` over 0..n in contiguous ranges on every allowed thread; results in index order (same values as a serial
/// loop: each item is computed alone).
fn par_items<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    crate::archive::par_map_work(n, crate::knobs::threads().min(n.max(1)), f)
}

#[inline(always)]
fn dot_scalar(a: &[f32], b: &[f32]) -> f32 {
    let mut s = [0.0f32; 8];
    let (ac, bc) = (a.chunks_exact(8), b.chunks_exact(8));
    let (ar, br) = (ac.remainder(), bc.remainder());
    for (x, y) in ac.zip(bc) {
        for j in 0..8 {
            s[j] += x[j] * y[j];
        }
    }
    let mut t = (s[0] + s[1]) + (s[2] + s[3]) + ((s[4] + s[5]) + (s[6] + s[7]));
    for (&x, &y) in ar.iter().zip(br) {
        t += x * y;
    }
    t
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn dot_avx2(a: &[f32], b: &[f32]) -> f32 {
    use std::arch::x86_64::*;
    let n = a.len().min(b.len());
    let mut acc0 = _mm256_setzero_ps();
    let mut acc1 = _mm256_setzero_ps();
    let mut i = 0usize;
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    while i + 16 <= n {
        unsafe {
            let a0 = _mm256_loadu_ps(ap.add(i));
            let b0 = _mm256_loadu_ps(bp.add(i));
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(a0, b0));
            let a1 = _mm256_loadu_ps(ap.add(i + 8));
            let b1 = _mm256_loadu_ps(bp.add(i + 8));
            acc1 = _mm256_add_ps(acc1, _mm256_mul_ps(a1, b1));
        }
        i += 16;
    }
    let sum = _mm256_add_ps(acc0, acc1);
    let hi = _mm256_extractf128_ps(sum, 1);
    let lo = _mm256_castps256_ps128(sum);
    let s4 = _mm_add_ps(lo, hi);
    let s2 = _mm_add_ps(s4, _mm_movehl_ps(s4, s4));
    let s1 = _mm_add_ss(s2, _mm_shuffle_ps(s2, s2, 1));
    let mut t = _mm_cvtss_f32(s1);
    while i < n {
        t += a[i] * b[i];
        i += 1;
    }
    t
}

#[inline(always)]
fn dot_f32(a: &[f32], b: &[f32], avx2: bool) -> f32 {
    #[cfg(target_arch = "x86_64")]
    if avx2 {
        return unsafe { dot_avx2(a, b) };
    }
    let _ = avx2;
    dot_scalar(a, b)
}

/// Orders the classes in `ids` (rows of c) by recursive bisection: sort by the projection on the principal axis of
/// the group (power iteration), split in halves, recurse.
fn bisect(c: &[f32], dim: usize, ids: &mut [usize], iters: usize, avx2: bool) {
    let n = ids.len();
    if n < 2 {
        return;
    }
    let mut mean = vec![0f32; dim];
    for &i in ids.iter() {
        for (m, x) in mean.iter_mut().zip(&c[i * dim..(i + 1) * dim]) {
            *m += x / n as f32;
        }
    }
    let mut v: Vec<f32> = (0..dim).map(|j| ((j * 2654435761usize >> 7) % 17) as f32 - 8.0).collect();
    let mut centered = vec![0f32; dim];
    for _ in 0..iters {
        let mut nv = vec![0f32; dim];
        for &i in ids.iter() {
            let r = &c[i * dim..(i + 1) * dim];
            for ((dst, &x), &m) in centered.iter_mut().zip(r).zip(&mean) {
                *dst = x - m;
            }
            let p = dot_f32(&centered, &v, avx2);
            for (t, &cm) in nv.iter_mut().zip(&centered) {
                *t += p * cm;
            }
        }
        let s = dot_f32(&nv, &nv, avx2).sqrt();
        if s == 0.0 {
            break;
        }
        for (a, b) in v.iter_mut().zip(&nv) {
            *a = b / s;
        }
    }
    let proj = |i: usize| -> f32 { dot_f32(&c[i * dim..(i + 1) * dim], &v, avx2) };
    ids.sort_by(|&a, &b| proj(a).partial_cmp(&proj(b)).unwrap_or(std::cmp::Ordering::Equal).then(a.cmp(&b)));
    let (l, r) = ids.split_at_mut(n / 2);
    bisect(c, dim, l, iters, avx2);
    bisect(c, dim, r, iters, avx2);
}

/// Clusters the vocabulary (ids by falling frequency) into K classes; returns the word ids of each class, most
/// frequent first. `seq` yields the dictionary id of every word token in order (u32::MAX = not in the dictionary).
fn cluster(v: usize, freq: &[u32], seq: &dyn Fn(&mut dyn FnMut(u32))) -> Vec<Vec<u32>> {
    const F: usize = 255; // neighbour features: the F most frequent words + "other"
    let dim = 2 * (F + 1);
    let vc = v.min(20_000);
    let mut m = vec![0f32; vc * dim];
    let mut prev = u32::MAX;
    seq(&mut |i: u32| {
        if i != u32::MAX && prev != u32::MAX {
            if (i as usize) < vc {
                m[i as usize * dim + (prev as usize).min(F)] += 1.0;
            }
            if (prev as usize) < vc {
                m[prev as usize * dim + F + 1 + (i as usize).min(F)] += 1.0;
            }
        }
        prev = i;
    });
    for r in m.chunks_mut(dim) {
        let mut s = 0f32;
        for x in r.iter_mut() {
            *x = x.sqrt();
            s += *x * *x;
        }
        let s = s.sqrt() + 1e-9;
        for x in r.iter_mut() {
            *x /= s;
        }
    }
    let k = K.min(vc.max(1));
    let mut c: Vec<f32> = m[..k * dim].to_vec();
    c.resize(K * dim, 0.0);
    let avx2 = {
        #[cfg(target_arch = "x86_64")]
        { is_x86_feature_detected!("avx2") }
        #[cfg(not(target_arch = "x86_64"))]
        { false }
    };
    let dot = |a: &[f32], b: &[f32]| dot_f32(a, b, avx2);
    let mut prev_asg: Vec<usize> = Vec::new();
    let mut asg: Vec<usize>;
    for _ in 0..20 {
        asg = par_items(vc, |i| {
            let r = &m[i * dim..(i + 1) * dim];
            let mut best = (f32::MIN, 0);
            for q in 0..K {
                let s = dot(r, &c[q * dim..(q + 1) * dim]);
                if s > best.0 {
                    best = (s, q);
                }
            }
            best.1
        });
        if asg == prev_asg {
            break;
        }
        prev_asg.clear();
        prev_asg.extend_from_slice(&asg);
        let mut nc = vec![0f32; K * dim];
        for i in 0..vc {
            let w = (freq[i] as f32).sqrt();
            let (r, t) = (&m[i * dim..(i + 1) * dim], &mut nc[asg[i] * dim..(asg[i] + 1) * dim]);
            for (x, y) in t.iter_mut().zip(r) {
                *x += w * y;
            }
        }
        for q in 0..K {
            let t = &mut nc[q * dim..(q + 1) * dim];
            let s = dot(t, t).sqrt();
            if s > 0.0 {
                for x in t.iter_mut() {
                    *x /= s;
                }
                c[q * dim..(q + 1) * dim].copy_from_slice(t);
            }
        }
    }
    // similar classes get similar numbers: recursive bisection of the centroids along their main axis, so the bits
    // of a lead byte go from coarse to fine (the model predicts them in that order)
    let mut perm: Vec<usize> = (0..K).collect();
    bisect(&c, dim, &mut perm, 30, avx2);
    let mut nc = vec![0f32; K * dim];
    for (new, &old) in perm.iter().enumerate() {
        nc[new * dim..(new + 1) * dim].copy_from_slice(&c[old * dim..(old + 1) * dim]);
    }
    c = nc;
    // scores of every word against every class: clustered words by their vectors, the rest by accumulating the
    // centroid components of their neighbours
    let mut score = vec![0f32; v * K];
    {
        let nt = crate::knobs::threads().max(1).min(vc.max(1));
        let per = vc.div_ceil(nt);
        let parts: Vec<Vec<f32>> = par_items(nt, |tid| {
            let a = tid * per;
            let b = ((tid + 1) * per).min(vc);
            let mut part = vec![0f32; b.saturating_sub(a) * K];
            for (local, i) in (a..b).enumerate() {
                let r = &m[i * dim..(i + 1) * dim];
                let out = &mut part[local * K..(local + 1) * K];
                for q in 0..K {
                    out[q] = dot_f32(r, &c[q * dim..(q + 1) * dim], avx2);
                }
            }
            part
        });
        let mut off = 0usize;
        for part in parts {
            score[off..off + part.len()].copy_from_slice(&part);
            off += part.len();
        }
    }
    if v > vc {
        let mut prev = u32::MAX;
        seq(&mut |i: u32| {
            if i != u32::MAX && prev != u32::MAX {
                if i as usize >= vc {
                    let f = (prev as usize).min(F);
                    for q in 0..K {
                        score[i as usize * K + q] += c[q * dim + f];
                    }
                }
                if prev as usize >= vc {
                    let f = F + 1 + (i as usize).min(F);
                    for q in 0..K {
                        score[prev as usize * K + q] += c[q * dim + f];
                    }
                }
            }
            prev = i;
        });
    }
    let mut cls: Vec<Vec<u32>> = vec![Vec::new(); K];
    let mut ord: Vec<usize> = (0..K).collect();
    for i in 0..v {
        let s = &score[i * K..(i + 1) * K];
        let mut best_q = 0usize;
        let mut best_s = s[0];
        for q in 1..K {
            if s[q] > best_s {
                best_s = s[q];
                best_q = q;
            }
        }
        if cls[best_q].len() < PER {
            cls[best_q].push(i as u32);
            continue;
        }
        ord.sort_by(|&a, &b| s[b].partial_cmp(&s[a]).unwrap_or(std::cmp::Ordering::Equal).then(a.cmp(&b)));
        for &q in &ord {
            if cls[q].len() < PER {
                cls[q].push(i as u32);
                break;
            }
        }
    }
    // words inside a class by meaning too: the 64 two-byte words are ordered by recursive bisection of their
    // neighbour vectors, so continuation bytes refine the kind of word coarse to fine
    cls = par_items(K, |q| {
        let mut c = cls[q].clone();
        let e = c.len().min(65);
        if e > 2 {
            let mut with: Vec<usize> = c[1..e].iter().filter(|&&i| (i as usize) < vc).map(|&i| i as usize).collect();
            let rest: Vec<u32> = c[1..e].iter().filter(|&&i| i as usize >= vc).copied().collect();
            bisect(&m, dim, &mut with, 6, avx2);
            for (q, x) in with.iter().map(|&i| i as u32).chain(rest).enumerate() {
                c[1 + q] = x;
            }
        }
        c
    });
    cls
}

/// Text that is not a dictionary code: control bytes of the coding and bytes >= 0x80 are escaped.
fn literal(out: &mut Vec<u8>, s: &[u8]) {
    for &b in s {
        if (1..=3).contains(&b) || b >= 0x80 {
            out.push(3);
        }
        out.push(b);
    }
}

/// Whole text -> (plain, recon), or None when it does not pay.
pub fn analyse(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if d.len() < crate::knobs::cfg().dictionary_from || d.starts_with(&MAGIC[..3]) || crate::precomp::net::is_net(d) {
        return None;
    }
    analyse_inner(d, true).map(|(o, _)| (o, vec![19]))
}

fn analyse_inner(d: &[u8], gate: bool) -> Option<(Vec<u8>, usize)> {
    // text only: mostly letters and spaces
    let step = (d.len() / 65536).max(1);
    let (mut n, mut t) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        t += (b.is_ascii_alphabetic() || b == b' ') as usize;
    }
    if gate && t * 100 < n * 55 {
        return None;
    }
    if d.len() >= 1 << 20 {
        crate::progress::phase_stream("building word dictionary");
    }
    let vocab = {
    // 1. count the words (lower-cased)
    // per chunk on every core, each chunk's counts split into PARTS flat open-addressed tables backed by one arena;
    // the parts are merged on every core and only the words that make the vocabulary leave them. Sorted below.
    const PARTS: usize = 64;
    struct Part {
        entries: Vec<(u64, u64, u8, u32)>,
        slots: Vec<u32>,
    }
    let count = |d: &[u8]| -> (Vec<u8>, Vec<Part>) {
        let mut arena = Vec::with_capacity((d.len() / 8).min(2 << 20));
        let mut cnt: Vec<Part> = (0..PARTS).map(|_| Part { entries: Vec::new(), slots: vec![0; 64] }).collect();
        let mut buf = [0u8; MAXW];
        words(d, |a, b| {
            let w = &d[a..b];
            if w.len() <= MAXW {
                if let Some((_, l)) = form_and_lower(w, &mut buf) {
                    let h = fx_bytes(l);
                    let pt = &mut cnt[(h as usize) & (PARTS - 1)];
                if pt.entries.len() * 2 >= pt.slots.len() {
                    let ncap = pt.slots.len() * 2;
                    let mut ns = vec![0u32; ncap];
                    let nmask = ncap - 1;
                    for (idx, &(eh, _, _, _)) in pt.entries.iter().enumerate() {
                        let mut p = ((eh >> 6) as usize) & nmask;
                        while ns[p] != 0 {
                            p = (p + 1) & nmask;
                        }
                        ns[p] = idx as u32 + 1;
                    }
                    pt.slots = ns;
                }
                let mask = pt.slots.len() - 1;
                let mut p = ((h >> 6) as usize) & mask;
                loop {
                    let slot = pt.slots[p];
                    if slot == 0 {
                        let off = arena.len() as u64;
                        arena.extend_from_slice(l);
                        pt.entries.push((h, off, l.len() as u8, 1));
                        pt.slots[p] = pt.entries.len() as u32;
                        break;
                    }
                    let e = &mut pt.entries[slot as usize - 1];
                    if e.0 == h && &arena[e.1 as usize..e.1 as usize + e.2 as usize] == l {
                        e.3 += 1;
                        break;
                    }
                    p = (p + 1) & mask;
                }
                }
            }
        });
        (arena, cnt)
    };
    let ch = line_chunks(d, crate::knobs::threads());
    let parts = par_items(ch.len(), |k| count(&d[ch[k].0..ch[k].1]));
    // words that save more than their dictionary entry costs (seen at least MIN_COUNT times)
    let keep = |w: &[u8], t: u32| t >= MIN_COUNT && t as usize * (w.len() + 1) > w.len() + 6;
    let merged: Vec<Vec<(Box<[u8]>, u32)>> = par_items(PARTS, |q| {
        let mut m: FastMap<&[u8], u32> = FastMap::default();
        for (arena, cnt) in &parts {
            for &(_, off, len, c) in &cnt[q].entries {
                let w = &arena[off as usize..off as usize + len as usize];
                *m.entry(w).or_insert(0) += c;
            }
        }
        m.into_iter().filter(|(w, c)| keep(w, *c)).map(|(w, c)| (w.to_vec().into_boxed_slice(), c)).collect()
    });
    drop(parts);
    // 2. vocabulary, by falling count
    let mut vocab: Vec<(Box<[u8]>, u32)> = merged.into_iter().flatten().collect();
    vocab.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    vocab.truncate(K * PER);
    vocab
    };
    let v = vocab.len();
    if v < K {
        return None;
    }
    let ids: FastMap<&[u8], u32> = vocab.iter().enumerate().map(|(i, (w, _))| (&**w, i as u32)).collect();
    let freq: Vec<u32> = vocab.iter().map(|x| x.1).collect();
    let lookup = |w: &[u8], buf: &mut [u8; MAXW]| -> (u8, u32) {
        if w.len() > MAXW {
            return (3, u32::MAX);
        }
        let Some((f, l)) = form_and_lower(w, buf) else {
            return (3, u32::MAX);
        };
        (f, ids.get(l).copied().unwrap_or(u32::MAX))
    };
    // 3. classes
    // the word ids in text order: looked up on every core in waves of 4 MB line-aligned pieces (one per thread), then
    // fed in order, so the sequence is the one a single pass gives
    let mut pieces = line_chunks(d, d.len() / (4 << 20));
    // `dictionary_sample_mb` (0 = all; the LZ / BWT profiles set 256): the clustering sees at most that much text, in
    // evenly spread pieces (exp 051: enwik9's 951 MB took 3.3 s in two single-threaded passes; sampled 256 MB:
    // +0.09% after BWT, 2.8 s faster); a word pair is never formed across a gap (u32::MAX in between)
    let cap = crate::knobs::cfg().dictionary_sample_mb << 20;
    if cap > 0 && d.len() > cap && pieces.len() > 1 {
        let keep = (cap >> 22).max(1).min(pieces.len());
        pieces = (0..keep).map(|j| pieces[j * pieces.len() / keep]).collect();
    }
    let seq = |f: &mut dyn FnMut(u32)| {
        for wave in pieces.chunks(crate::knobs::threads().max(1)) {
            let ids = par_items(wave.len(), |k| {
                let c = &d[wave[k].0..wave[k].1];
                let mut buf = [0u8; MAXW];
                let mut v = Vec::with_capacity(c.len() / 5);
                words(c, |a, b| v.push(lookup(&c[a..b], &mut buf).1));
                v
            });
            for v in ids {
                v.into_iter().for_each(&mut *f);
                f(u32::MAX);
            }
        }
    };
    let mut cls = cluster(v, &freq, &seq);
    // the words with 3-byte codes in alphabetical order: the dictionary compresses better, and words with the same
    // stem share the leading bits of their codes
    for c in cls.iter_mut() {
        if c.len() > 65 {
            let e = c.len().min(T2);
            c[65..e].sort_by(|&a, &b| vocab[a as usize].0.cmp(&vocab[b as usize].0));
            c[e..].sort_by(|&a, &b| vocab[a as usize].0.cmp(&vocab[b as usize].0));
        }
    }
    let mut codes = vec![(0u8, 0u32); v];
    for (k, c) in cls.iter().enumerate() {
        for (j, &i) in c.iter().enumerate() {
            codes[i as usize] = (k as u8, j as u32);
        }
    }
    // 4. dictionary + coded text
    let mut out = Vec::with_capacity(d.len() / 2 + (1 << 20));
    out.extend_from_slice(MAGIC);
    for c in &cls {
        for (j, &i) in c.iter().enumerate() {
            if j > 0 {
                out.push(b'\n');
            }
            out.extend_from_slice(&vocab[i as usize].0);
        }
        out.push(0);
    }
    let hdr = out.len();
    let enc = |d: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(d.len() / 2 + 64);
        let mut pos = 0;
        let mut last_code = false;
        let mut buf = [0u8; MAXW];
        words(d, |a, b| {
            let w = &d[a..b];
            let (f, id) = lookup(w, &mut buf);
            let sep = &d[pos..a];
            // a single space between two dictionary words is implied
            if !(id != u32::MAX && last_code && sep == b" ") {
                literal(&mut out, sep);
            }
            if id != u32::MAX {
                if f != 0 {
                    out.push(f); // 1 = Capitalized, 2 = UPPER
                }
                let (k, j) = codes[id as usize];
                code(k as usize, j as usize, &mut out);
                last_code = true;
            } else {
                literal(&mut out, w);
                last_code = false;
            }
            pos = b;
        });
        literal(&mut out, &d[pos..]);
        out
    };
    // newline-aligned chunks on every core: a chunk starts after a line end, so the implied space between two codes
    // (only when the separator is exactly one space) is decided the same way as in one pass; output identical
    let ch = line_chunks(d, crate::knobs::threads());
    for part in par_items(ch.len(), |k| enc(&d[ch[k].0..ch[k].1])) {
        out.extend_from_slice(&part);
    }
    // exp 184: below 8 MB (reachable with a lower `wdmin`, high uses 1 MB) a stricter gate, 70 %: source text at
    // 66 % and a book at 62 % gain ~2 %, a JavaScript tar at 75 % lost 0.3 %
    let gp = if d.len() < 8 << 20 { 70 } else { 80 };
    if gate && out.len() * 100 > d.len() * gp {
        return None;
    }
    Some((out, hdr))
}

pub fn rebuild(p: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    if !recon.is_empty() || !p.starts_with(MAGIC) {
        return None;
    }
    let mut cls: Vec<Vec<&[u8]>> = Vec::with_capacity(K);
    let mut i = 4;
    for _ in 0..K {
        let e = i + p.get(i..)?.iter().position(|&b| b == 0)?;
        cls.push(if e == i { Vec::new() } else { p[i..e].split(|&b| b == b'\n').collect() });
        i = e + 1;
    }
    // the coded text on every core: a 0x0A not right after the escape byte 3 is a line end of the text, and the
    // decoder's state (implied space, case flag) is reset there, so pieces that start at one decode the same alone
    let n = p.len();
    let t = crate::knobs::threads();
    let mut cuts = vec![i];
    if t > 1 && n - i >= 4 << 20 {
        for k in 1..t {
            let mut at = (i + (n - i) / t * k).max(cuts[cuts.len() - 1] + 1);
            while at < n && !(p[at] == 10 && p[at - 1] != 3) {
                at += 1;
            }
            if at < n {
                cuts.push(at);
            }
        }
    }
    cuts.push(n);
    cuts.dedup();
    let parts = par_items(cuts.len() - 1, |k| decode_text(&p[cuts[k]..cuts[k + 1]], &cls));
    let mut out = Vec::with_capacity(parts.iter().map(|x| x.as_ref().map_or(0, Vec::len)).sum());
    for x in parts {
        out.extend_from_slice(&x?);
    }
    Some(out)
}

/// One piece of coded text (starting at the stream start or at a line end) -> text.
fn decode_text(p: &[u8], cls: &[Vec<&[u8]>]) -> Option<Vec<u8>> {
    let mut i = 0;
    let mut out = Vec::with_capacity(p.len() * 2);
    let n = p.len();
    let mut last_code = false;
    let mut f = 0u8;
    while i < n {
        let b = p[i];
        i += 1;
        match b {
            1 | 2 if p.get(i).is_some_and(|x| (0x80..0xC0).contains(x)) => f = b,
            3 => {
                out.push(*p.get(i)?);
                i += 1;
                last_code = false;
            }
            0x80..=0xBF => {
                let k = (b - 0x80) as usize;
                let mut j = 0usize;
                let c = |x: Option<&u8>| x.filter(|&&x| x >= 0xC0).map(|&x| (x - 0xC0) as usize);
                if let Some(c1) = c(p.get(i)) {
                    i += 1;
                    if let Some(c2) = c(p.get(i)) {
                        i += 1;
                        if let Some(c3) = c(p.get(i)) {
                            i += 1;
                            j = T2 + (c1 << 12 | c2 << 6 | c3);
                        } else {
                            j = 65 + (c1 << 6 | c2);
                        }
                    } else {
                        j = 1 + c1;
                    }
                }
                let w = *cls[k].get(j)?;
                if last_code {
                    out.push(b' ');
                }
                let at = out.len();
                out.extend_from_slice(w);
                if f != 0 {
                    render(&mut out[at..], f);
                }
                f = 0;
                last_code = true;
            }
            _ => {
                out.push(b);
                last_code = false;
            }
        }
    }
    Some(out)
}
