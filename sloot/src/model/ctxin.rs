//! The per-context mixer inputs of one bit (exp 079): state -> statemap -> stretch inputs, the run input and, for
//! the first `nb` contexts, the byte-history input. `scalar` is the reference; `avx2` does 8 contexts per step with
//! gathers and gives the same values in the same order (integer arithmetic only), checked by the test below.

use crate::cm::logistic::{stretch, STRETCH32};
use crate::cm::state::{FLAGS, FLAGS32};

/// One statemap set: table, row stride, remembered index per context.
pub(super) struct Map<'a> {
    pub t: &'a [u32],
    pub stride: usize,
    pub cx: &'a mut [u32],
}

/// Everything the inputs read.
pub(super) struct Src<'a> {
    pub slots: &'a [u8], // the slot table as bytes, slot k at 16 k
    pub slot: &'a [usize],
    pub nib: usize,
    pub run: &'a [u32],
    pub hb: &'a [u32],
    pub n: usize,
    pub nb: usize,
    pub bp: u32,
    pub c0: u32,
}

/// Inputs per context: 3, plus 1 for the first `nb`.
pub(super) fn count(n: usize, nb: usize) -> usize {
    3 * n + nb.min(n)
}

#[inline(always)]
fn run_idx(r: u32, hb: u32, bp: u32, c0: u32) -> (usize, usize) {
    let b2ok = r != 0 && hb >> 16 >= 1;
    let unc = (b2ok && (hb & 0xff) != (r & 0xff)) as usize;
    let idx = if r != 0 && ((r & 0xff) | 256) >> (8 - bp) == c0 {
        let n = (r >> 8) as usize;
        let q = if n < 16 { n } else { 16 + (n.ilog2() as usize - 4) * 4 }.min(31);
        1 + ((q * 8 + bp as usize) * 2 + unc) * 2 + ((r >> (7 - bp)) & 1) as usize
    } else if b2ok && ((hb & 0xff) | 256) >> (8 - bp) == c0 {
        1025 + bp as usize * 2 + ((hb >> (7 - bp)) & 1) as usize
    } else {
        0
    };
    (idx, unc)
}

#[inline(always)]
fn bh_input(i: usize, s: &Src, bsm: &mut Map) -> i32 {
    let (bp, c0) = (s.bp, s.c0);
    let code = |v: u32, ok: bool| -> usize {
        if !ok { 0 } else if ((v & 0xff) | 256) >> (8 - bp) != c0 { 1 } else { 2 + ((v >> (7 - bp)) & 1) as usize }
    };
    unsafe {
        let (r, hb) = (*s.run.get_unchecked(i), *s.hb.get_unchecked(i));
        let n = hb >> 16;
        let idx = code(r, r != 0) | code(hb, r != 0 && n >= 1) << 2 | code(hb >> 8, r != 0 && n >= 2) << 4 | (bp as usize) << 6;
        let a = i * bsm.stride + idx;
        *bsm.cx.get_unchecked_mut(i) = a as u32;
        stretch((*bsm.t.get_unchecked(a) >> 20) as i32)
    }
}

/// Reference: the loop as it was in predict.rs. Returns (number of contexts with a nonzero state, 8-bit mask of nonzero
/// states in the first 8 contexts).
pub(super) fn scalar(s: &Src, sm: &mut Map, rsm: &mut Map, bsm: &mut Map, xs: &mut [i32]) -> (usize, u8) {
    let mut known = 0;
    let mut nz8 = 0u8;
    let mut k = 0;
    for i in 0..s.n {
        let st8 = s.slots[s.slot[i] * 16 + s.nib];
        let nz = st8 != 0;
        known += nz as usize;
        if i < 8 && nz {
            nz8 |= 1 << i;
        }
        let a = i * sm.stride + st8 as usize;
        sm.cx[i] = a as u32;
        let p = (sm.t[a] >> 20) as i32;
        let st = stretch(p);
        let fl = FLAGS[st8 as usize];
        xs[k] = if fl & 1 != 0 { st >> 1 } else { st };
        xs[k + 1] = ((if fl & 4 != 0 { p } else { 0 }) - (if fl & 2 != 0 { 4095 - p } else { 0 })) >> 2;
        let (idx, unc) = run_idx(s.run[i], s.hb[i], s.bp, s.c0);
        if idx == 0 {
            rsm.cx[i] = u32::MAX;
            xs[k + 2] = 0;
        } else {
            let a = i * rsm.stride + idx;
            rsm.cx[i] = a as u32;
            let p = (rsm.t[a] >> 20) as i32;
            xs[k + 2] = stretch(p) >> unc;
        }
        k += 3;
        if i < s.nb {
            xs[k] = bh_input(i, s, bsm);
            k += 1;
        }
    }
    (known, nz8)
}

const MAXN: usize = super::NCMAX + 8;

/// 8 contexts per step. Same results as `scalar`. Only when `isa::v3()`.
/// Caller must ensure `s.run`, `s.hb`, `sm.cx`, and `rsm.cx` have length >= `s.n.div_ceil(8) * 8`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,bmi1,bmi2,lzcnt,popcnt")]
pub(super) unsafe fn avx2(s: &Src, sm: &mut Map, rsm: &mut Map, bsm: &mut Map, xs: &mut [i32]) -> (usize, u8) {
    use std::arch::x86_64::*;
    let n = s.n;
    let nb = s.nb.min(n);
    let mut x0 = [0i32; MAXN];
    let mut x1 = [0i32; MAXN];
    let mut x2 = [0i32; MAXN];
    let mut x3 = [0i32; MAXN];
    let mut known = 0usize;
    let mut nz8 = 0u8;
    let (bp, c0) = (s.bp as i32, s.c0 as i32);
    let nib4 = (s.nib & !3) as i32;
    unsafe {
        let shb = _mm_cvtsi32_si128(((s.nib & 3) * 8) as i32); // byte within the aligned dword
        let shc = _mm_cvtsi32_si128(8 - bp); // ((v & 0xff) | 256) >> (8 - bp)
        let shr = _mm_cvtsi32_si128(7 - bp); // (v >> (7 - bp)) & 1
        let (one, two, ff, k256, k4095) = (_mm256_set1_epi32(1), _mm256_set1_epi32(2), _mm256_set1_epi32(0xff), _mm256_set1_epi32(256), _mm256_set1_epi32(4095));
        let (zero, c0v, bpv, bp6) = (_mm256_setzero_si256(), _mm256_set1_epi32(c0), _mm256_set1_epi32(bp), _mm256_set1_epi32(bp << 6));
        let (sms, rss, bss) = (_mm256_set1_epi32(sm.stride as i32), _mm256_set1_epi32(rsm.stride as i32), _mm256_set1_epi32(bsm.stride as i32));
        let lane = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
        let (pslots, psm, prs, pbsm) = (s.slots.as_ptr() as *const i32, sm.t.as_ptr() as *const i32, rsm.t.as_ptr() as *const i32, bsm.t.as_ptr() as *const i32);
        let (pst, pfl) = (STRETCH32.as_ptr(), FLAGS32.as_ptr());
        let (prun, phb) = (s.run.as_ptr(), s.hb.as_ptr());
        let (psmcx, prsmcx, pbsmcx) = (sm.cx.as_mut_ptr(), rsm.cx.as_mut_ptr(), bsm.cx.as_mut_ptr());
        let mut j = 0;
        while j < n {
            let m = (n - j).min(8);
            // lanes past n read context 0's entries (in range) and are dropped; pack straight into YMM to avoid
            // 8x scalar store -> 256-bit load store-forwarding stalls
            let w = if m == 8 {
                let s0 = (pslots as *const u8).add(*s.slot.get_unchecked(j) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                let s1 = (pslots as *const u8).add(*s.slot.get_unchecked(j + 1) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                let s2 = (pslots as *const u8).add(*s.slot.get_unchecked(j + 2) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                let s3 = (pslots as *const u8).add(*s.slot.get_unchecked(j + 3) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                let s4 = (pslots as *const u8).add(*s.slot.get_unchecked(j + 4) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                let s5 = (pslots as *const u8).add(*s.slot.get_unchecked(j + 5) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                let s6 = (pslots as *const u8).add(*s.slot.get_unchecked(j + 6) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                let s7 = (pslots as *const u8).add(*s.slot.get_unchecked(j + 7) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                _mm256_setr_epi32(s0, s1, s2, s3, s4, s5, s6, s7)
            } else {
                let mut wv = [0i32; 8];
                for l in 0..m {
                    // usize offset: slot tables can exceed 2 GB (i32 gather wrapped, exp 136)
                    wv[l] = (pslots as *const u8).add(*s.slot.get_unchecked(j + l) * 16 + nib4 as usize).cast::<i32>().read_unaligned();
                }
                _mm256_loadu_si256(wv.as_ptr() as *const __m256i)
            };
            let valid = _mm256_cmpgt_epi32(_mm256_set1_epi32(m as i32), lane);
            let iv = _mm256_and_si256(_mm256_add_epi32(_mm256_set1_epi32(j as i32), lane), valid);
            // state byte
            let st8 = _mm256_and_si256(_mm256_srl_epi32(w, shb), ff);
            let nz = _mm256_andnot_si256(_mm256_cmpeq_epi32(st8, zero), valid);
            let nzmask = _mm256_movemask_ps(_mm256_castsi256_ps(nz)) as u32;
            if j == 0 {
                nz8 = nzmask as u8;
            }
            known += nzmask.count_ones() as usize;
            let a = _mm256_add_epi32(_mm256_mullo_epi32(iv, sms), st8);
            _mm256_storeu_si256(psmcx.add(j) as *mut __m256i, a);
            let p = _mm256_srli_epi32::<20>(_mm256_i32gather_epi32::<4>(psm, a));
            let st = _mm256_i32gather_epi32::<4>(pst, p);
            let fl = _mm256_i32gather_epi32::<4>(pfl, st8);
            let young = _mm256_cmpeq_epi32(_mm256_and_si256(fl, one), one);
            let v0 = _mm256_blendv_epi8(st, _mm256_srai_epi32::<1>(st), young);
            let f4 = _mm256_cmpeq_epi32(_mm256_and_si256(fl, _mm256_set1_epi32(4)), zero);
            let f2 = _mm256_cmpeq_epi32(_mm256_and_si256(fl, two), zero);
            let pp = _mm256_andnot_si256(f4, p);
            let mm = _mm256_andnot_si256(f2, _mm256_sub_epi32(k4095, p));
            let v1 = _mm256_srai_epi32::<2>(_mm256_sub_epi32(pp, mm));
            _mm256_storeu_si256(x0.as_mut_ptr().add(j) as *mut __m256i, v0);
            _mm256_storeu_si256(x1.as_mut_ptr().add(j) as *mut __m256i, v1);
            // run input
            let r = _mm256_and_si256(_mm256_loadu_si256(prun.add(j) as *const __m256i), valid);
            let hb = _mm256_and_si256(_mm256_loadu_si256(phb.add(j) as *const __m256i), valid);
            let rnz = _mm256_xor_si256(_mm256_cmpeq_epi32(r, zero), _mm256_set1_epi32(-1));
            let hn = _mm256_srli_epi32::<16>(hb);
            let b2ok = _mm256_andnot_si256(_mm256_cmpeq_epi32(hn, zero), rnz);
            let diff = _mm256_xor_si256(_mm256_cmpeq_epi32(_mm256_and_si256(hb, ff), _mm256_and_si256(r, ff)), _mm256_set1_epi32(-1));
            let unc = _mm256_and_si256(_mm256_and_si256(b2ok, diff), one);
            let top = |v: __m256i| _mm256_cmpeq_epi32(_mm256_srl_epi32(_mm256_or_si256(_mm256_and_si256(v, ff), k256), shc), c0v);
            let cond1 = _mm256_and_si256(rnz, top(r));
            let cond2 = _mm256_and_si256(b2ok, top(hb));
            let cnt = _mm256_srli_epi32::<8>(r);
            // ilog2 through the float exponent (exact: cnt < 2^24)
            let lg = _mm256_sub_epi32(_mm256_srli_epi32::<23>(_mm256_castps_si256(_mm256_cvtepi32_ps(cnt))), _mm256_set1_epi32(127));
            let qb = _mm256_min_epi32(_mm256_add_epi32(_mm256_set1_epi32(16), _mm256_slli_epi32::<2>(_mm256_sub_epi32(lg, _mm256_set1_epi32(4)))), _mm256_set1_epi32(31));
            let small = _mm256_cmpgt_epi32(_mm256_set1_epi32(16), cnt);
            let q = _mm256_blendv_epi8(qb, cnt, small);
            let rbit = _mm256_and_si256(_mm256_srl_epi32(r, shr), one);
            let hbit = _mm256_and_si256(_mm256_srl_epi32(hb, shr), one);
            // 1 + ((q * 8 + bp) * 2 + unc) * 2 + bit
            let i1 = _mm256_add_epi32(_mm256_add_epi32(one, _mm256_slli_epi32::<1>(_mm256_add_epi32(_mm256_slli_epi32::<1>(_mm256_add_epi32(_mm256_slli_epi32::<3>(q), bpv)), unc))), rbit);
            let i2 = _mm256_add_epi32(_mm256_set1_epi32(1025 + bp * 2), hbit);
            let idx = _mm256_blendv_epi8(_mm256_and_si256(i2, cond2), i1, cond1);
            let idx0 = _mm256_cmpeq_epi32(idx, zero);
            let ri = _mm256_add_epi32(_mm256_mullo_epi32(iv, rss), idx);
            // idx == 0 is unused (output is 0), so store u32::MAX to skip its update
            _mm256_storeu_si256(prsmcx.add(j) as *mut __m256i, _mm256_or_si256(ri, idx0));
            let v2 = if _mm256_movemask_ps(_mm256_castsi256_ps(idx0)) == 0xff {
                zero
            } else {
                let rp = _mm256_srli_epi32::<20>(_mm256_i32gather_epi32::<4>(prs, ri));
                let rst = _mm256_srav_epi32(_mm256_i32gather_epi32::<4>(pst, rp), unc);
                _mm256_andnot_si256(idx0, rst)
            };
            _mm256_storeu_si256(x2.as_mut_ptr().add(j) as *mut __m256i, v2);
            // byte-history input for the first nb contexts (reusing r, hb, rnz, b2ok, cond1, cond2, rbit, hbit)
            if j < nb {
                let bm = (nb - j).min(8);
                let bvalid = _mm256_cmpgt_epi32(_mm256_set1_epi32(bm as i32), lane);
                let code0 = _mm256_and_si256(_mm256_blendv_epi8(one, _mm256_or_si256(two, rbit), cond1), rnz);
                let code1 = _mm256_and_si256(_mm256_blendv_epi8(one, _mm256_or_si256(two, hbit), cond2), b2ok);
                let b3ok = _mm256_and_si256(rnz, _mm256_cmpgt_epi32(hn, one));
                let hb1 = _mm256_srli_epi32::<8>(hb);
                let cond3 = _mm256_and_si256(b3ok, top(hb1));
                let hb1bit = _mm256_and_si256(_mm256_srl_epi32(hb1, shr), one);
                let code2 = _mm256_and_si256(_mm256_blendv_epi8(one, _mm256_or_si256(two, hb1bit), cond3), b3ok);
                let bidx = _mm256_or_si256(
                    _mm256_or_si256(code0, _mm256_slli_epi32::<2>(code1)),
                    _mm256_or_si256(_mm256_slli_epi32::<4>(code2), bp6),
                );
                let biv = _mm256_and_si256(iv, bvalid);
                let ba = _mm256_add_epi32(_mm256_mullo_epi32(biv, bss), bidx);
                _mm256_maskstore_epi32(pbsmcx.add(j) as *mut i32, bvalid, ba);
                let bpv_p = _mm256_srli_epi32::<20>(_mm256_i32gather_epi32::<4>(pbsm, ba));
                let v3 = _mm256_i32gather_epi32::<4>(pst, bpv_p);
                _mm256_storeu_si256(x3.as_mut_ptr().add(j) as *mut __m256i, v3);
            }
            j += 8;
        }
    }
    debug_assert!(xs.len() >= 3 * n + nb);
    let xp = xs.as_mut_ptr();
    let mut k = 0;
    for i in 0..nb {
        unsafe {
            *xp.add(k) = *x0.get_unchecked(i);
            *xp.add(k + 1) = *x1.get_unchecked(i);
            *xp.add(k + 2) = *x2.get_unchecked(i);
            *xp.add(k + 3) = *x3.get_unchecked(i);
        }
        k += 4;
    }
    for i in nb..n {
        unsafe {
            *xp.add(k) = *x0.get_unchecked(i);
            *xp.add(k + 1) = *x1.get_unchecked(i);
            *xp.add(k + 2) = *x2.get_unchecked(i);
        }
        k += 3;
    }
    (known, nz8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn avx2_matches_scalar() {
        if !crate::isa::v3() {
            return;
        }
        let mut x = 0x9e37_79b9u32;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        let nslots = 64;
        for trial in 0..3000 {
            let n = 1 + (rnd() as usize % 70);
            let nb = rnd() as usize % 16;
            let bp = rnd() % 8;
            let c0 = (1 << bp) | (rnd() & ((1 << bp) - 1));
            let nib = 1 + rnd() as usize % 15;
            let slots: Vec<u8> = (0..nslots * 16).map(|_| if rnd() % 4 == 0 { 0 } else { rnd() as u8 }).collect();
            let slot: Vec<usize> = (0..n).map(|_| rnd() as usize % nslots).collect();
            // run / byte history: often matching the partial byte, counts of every size
            let mk = |v: u32, cb: u32, r: u32| -> u32 {
                let b = if r % 2 == 0 { ((cb << (8 - bp)) | (v & ((1 << (8 - bp)) - 1))) & 0xff } else { v & 0xff };
                b
            };
            let mut run: Vec<u32> = (0..n)
                .map(|_| {
                    let z = rnd();
                    if z % 5 == 0 { 0 } else { (z >> 8 >> (rnd() % 24)) << 8 | mk(rnd(), c0 & ((1 << bp) - 1), rnd()) }
                })
                .collect();
            run.resize(n + 8, 0);
            let mut hb: Vec<u32> = (0..n).map(|_| (rnd() % 3) << 16 | mk(rnd(), c0 & ((1 << bp) - 1), rnd()) << 8 | mk(rnd(), c0 & ((1 << bp) - 1), rnd())).collect();
            hb.resize(n + 8, 0);
            let src = Src { slots: &slots, slot: &slot, nib, run: &run, hb: &hb, n, nb, bp, c0 };
            let (sst, rst, bst) = (256, 1041, 512);
            let smt: Vec<u32> = (0..n * sst).map(|_| rnd()).collect();
            let rsmt: Vec<u32> = (0..n * rst).map(|_| rnd()).collect();
            let bsmt: Vec<u32> = (0..n * bst).map(|_| rnd()).collect();
            let run_one = |f: fn(&Src, &mut Map, &mut Map, &mut Map, &mut [i32]) -> (usize, u8)| {
                let (mut c1, mut c2, mut c3) = (vec![0u32; n + 8], vec![0u32; n + 8], vec![0u32; n + 8]);
                let mut xs = vec![0i32; count(n, nb)];
                let k = f(&src, &mut Map { t: &smt, stride: sst, cx: &mut c1 }, &mut Map { t: &rsmt, stride: rst, cx: &mut c2 }, &mut Map { t: &bsmt, stride: bst, cx: &mut c3 }, &mut xs);
                c1.truncate(n);
                c2.truncate(n);
                c3.truncate(n);
                (k, xs, c1, c2, c3)
            };
            assert_eq!(run_one(scalar), run_one(|a, b, c, d, e| unsafe { avx2(a, b, c, d, e) }), "trial {trial} n {n} bp {bp}");
        }
    }
}
