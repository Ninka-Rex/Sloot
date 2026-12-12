//! 16-bit mixer kernels. AVX2 versions and scalar fallbacks compute bit-identical results: the dot product is a
//! wrapping i32 sum (associative, so lane order does not matter) and training is a rounded high multiply
//! ((x*e + 2^14) >> 15, as `vpmulhrsw`) followed by a saturating add (as `vpaddsw`). Slices are multiples of 16.

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

#[inline(always)]
pub(crate) fn dot16_k<const V: bool>(x: &[i16], w: &[i16]) -> i32 {
    debug_assert!(x.len() == w.len() && x.len() % 16 == 0);
    #[cfg(target_arch = "x86_64")]
    if V {
        return unsafe {
        let n = x.len();
        let (px, pw) = (x.as_ptr() as *const __m256i, w.as_ptr() as *const __m256i);
        let mut a0 = _mm256_setzero_si256();
        let mut a1 = _mm256_setzero_si256();
        let mut i = 0;
        while i + 2 <= n / 16 {
            a0 = _mm256_add_epi32(a0, _mm256_madd_epi16(_mm256_loadu_si256(px.add(i)), _mm256_loadu_si256(pw.add(i))));
            a1 = _mm256_add_epi32(a1, _mm256_madd_epi16(_mm256_loadu_si256(px.add(i + 1)), _mm256_loadu_si256(pw.add(i + 1))));
            i += 2;
        }
        if i < n / 16 {
            a0 = _mm256_add_epi32(a0, _mm256_madd_epi16(_mm256_loadu_si256(px.add(i)), _mm256_loadu_si256(pw.add(i))));
        }
        let a = _mm256_add_epi32(a0, a1);
        let s = _mm_add_epi32(_mm256_castsi256_si128(a), _mm256_extracti128_si256(a, 1));
        let s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0b01_00_11_10));
        let s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0b10_11_00_01));
        _mm_cvtsi128_si32(s)
        };
    }
    x.iter().zip(w).fold(0i32, |acc, (&a, &b)| acc.wrapping_add(a as i32 * b as i32))
}

/// 4-row 16-bit dot product: loads `x` once for 4 weight rows (bit-identical to 4 calls of `dot16_k`).
#[inline(always)]
pub(crate) fn dot16x4_k<const V: bool>(x: &[i16], w0: &[i16], w1: &[i16], w2: &[i16], w3: &[i16]) -> [i32; 4] {
    debug_assert!(x.len() % 16 == 0 && w0.len() == x.len() && w1.len() == x.len() && w2.len() == x.len() && w3.len() == x.len());
    #[cfg(target_arch = "x86_64")]
    if V {
        return unsafe {
            let n = x.len() / 16;
            let px = x.as_ptr() as *const __m256i;
            let p0 = w0.as_ptr() as *const __m256i;
            let p1 = w1.as_ptr() as *const __m256i;
            let p2 = w2.as_ptr() as *const __m256i;
            let p3 = w3.as_ptr() as *const __m256i;
            let mut a0 = _mm256_setzero_si256();
            let mut a1 = _mm256_setzero_si256();
            let mut a2 = _mm256_setzero_si256();
            let mut a3 = _mm256_setzero_si256();
            for i in 0..n {
                let xv = _mm256_loadu_si256(px.add(i));
                a0 = _mm256_add_epi32(a0, _mm256_madd_epi16(xv, _mm256_loadu_si256(p0.add(i))));
                a1 = _mm256_add_epi32(a1, _mm256_madd_epi16(xv, _mm256_loadu_si256(p1.add(i))));
                a2 = _mm256_add_epi32(a2, _mm256_madd_epi16(xv, _mm256_loadu_si256(p2.add(i))));
                a3 = _mm256_add_epi32(a3, _mm256_madd_epi16(xv, _mm256_loadu_si256(p3.add(i))));
            }
            // horizontal sum of 4 __m256i accumulators into 4 i32s
            let h01 = _mm256_hadd_epi32(a0, a1);
            let h23 = _mm256_hadd_epi32(a2, a3);
            let h = _mm256_hadd_epi32(h01, h23);
            let s = _mm_add_epi32(_mm256_castsi256_si128(h), _mm256_extracti128_si256(h, 1));
            let mut out = [0i32; 4];
            _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, s);
            out
        };
    }
    [dot16_k::<false>(x, w0), dot16_k::<false>(x, w1), dot16_k::<false>(x, w2), dot16_k::<false>(x, w3)]
}

/// Clamp `x[..nx]` to `i16` into `x16[..nx]` and return the exact `i64` sum of squares of `x[..nx]`.
#[inline(always)]
pub(crate) fn pack_energy16_k<const V: bool>(x: &[i32], x16: &mut [i16]) -> i64 {
    let nx = x.len();
    debug_assert!(x16.len() >= nx);
    #[cfg(target_arch = "x86_64")]
    if V {
        return unsafe {
            let px = x.as_ptr();
            let pd = x16.as_mut_ptr();
            let mut acc = _mm256_setzero_si256();
            let mut i = 0;
            while i + 16 <= nx {
                let v0 = _mm256_loadu_si256(px.add(i) as *const __m256i);
                let v1 = _mm256_loadu_si256(px.add(i + 8) as *const __m256i);
                // pack 16 x i32 -> 16 x i16 with signed saturation
                let p = _mm256_permute4x64_epi64::<0xD8>(_mm256_packs_epi32(v0, v1));
                _mm256_storeu_si256(pd.add(i) as *mut __m256i, p);
                // exact i64 sum of squares of v0 and v1
                let e0 = _mm256_mul_epi32(v0, v0);
                let o0 = _mm256_mul_epi32(_mm256_srli_epi64::<32>(v0), _mm256_srli_epi64::<32>(v0));
                let e1 = _mm256_mul_epi32(v1, v1);
                let o1 = _mm256_mul_epi32(_mm256_srli_epi64::<32>(v1), _mm256_srli_epi64::<32>(v1));
                acc = _mm256_add_epi64(acc, _mm256_add_epi64(_mm256_add_epi64(e0, o0), _mm256_add_epi64(e1, o1)));
                i += 16;
            }
            let mut t = [0i64; 4];
            _mm256_storeu_si256(t.as_mut_ptr() as *mut __m256i, acc);
            let mut s = t[0].wrapping_add(t[1]).wrapping_add(t[2]).wrapping_add(t[3]);
            while i < nx {
                let a = *px.add(i);
                *pd.add(i) = a.clamp(-32768, 32767) as i16;
                s = s.wrapping_add(a as i64 * a as i64);
                i += 1;
            }
            s
        };
    }
    let mut s = 0i64;
    for (d, &a) in x16[..nx].iter_mut().zip(x) {
        *d = a.clamp(-32768, 32767) as i16;
        s = s.wrapping_add(a as i64 * a as i64);
    }
    s
}

/// 4-row 16-bit weight training: loads `x` once for 4 weight rows (bit-identical to 4 calls of `train16_k`).
#[inline(always)]
pub(crate) unsafe fn train16x4_k<const V: bool>(x: &[i16], w0: *mut i16, e0: i16, w1: *mut i16, e1: i16, w2: *mut i16, e2: i16, w3: *mut i16, e3: i16) {
    let n = x.len();
    debug_assert!(n % 16 == 0);
    #[cfg(target_arch = "x86_64")]
    if V {
        let nv = n / 16;
        let px = x.as_ptr() as *const __m256i;
        let p0 = w0 as *mut __m256i;
        let p1 = w1 as *mut __m256i;
        let p2 = w2 as *mut __m256i;
        let p3 = w3 as *mut __m256i;
        let ev0 = _mm256_set1_epi16(e0);
        let ev1 = _mm256_set1_epi16(e1);
        let ev2 = _mm256_set1_epi16(e2);
        let ev3 = _mm256_set1_epi16(e3);
        for i in 0..nv {
            let xv = _mm256_loadu_si256(px.add(i));
            _mm256_storeu_si256(p0.add(i), _mm256_adds_epi16(_mm256_loadu_si256(p0.add(i)), _mm256_mulhrs_epi16(xv, ev0)));
            _mm256_storeu_si256(p1.add(i), _mm256_adds_epi16(_mm256_loadu_si256(p1.add(i)), _mm256_mulhrs_epi16(xv, ev1)));
            _mm256_storeu_si256(p2.add(i), _mm256_adds_epi16(_mm256_loadu_si256(p2.add(i)), _mm256_mulhrs_epi16(xv, ev2)));
            _mm256_storeu_si256(p3.add(i), _mm256_adds_epi16(_mm256_loadu_si256(p3.add(i)), _mm256_mulhrs_epi16(xv, ev3)));
        }
        return;
    }
    train16_k::<false>(std::slice::from_raw_parts_mut(w0, n), x, e0);
    train16_k::<false>(std::slice::from_raw_parts_mut(w1, n), x, e1);
    train16_k::<false>(std::slice::from_raw_parts_mut(w2, n), x, e2);
    train16_k::<false>(std::slice::from_raw_parts_mut(w3, n), x, e3);
}

#[inline(always)]
pub(crate) fn dot_i32_i64_k<const V: bool>(x: &[i32], w: &[i32]) -> i64 {
    #[cfg(target_arch = "x86_64")]
    if V {
        let n = x.len().min(w.len());
        return unsafe {
        let (px, pw) = (x.as_ptr(), w.as_ptr());
        let mut acc = _mm256_setzero_si256();
        let mut i = 0;
        while i + 8 <= n {
            let xv = _mm256_loadu_si256(px.add(i) as *const __m256i);
            let wv = _mm256_loadu_si256(pw.add(i) as *const __m256i);
            // mul_epi32 multiplies the signed low dword of each 64-bit lane: even elements, then odd ones
            let pe = _mm256_mul_epi32(xv, wv);
            let po = _mm256_mul_epi32(_mm256_srli_epi64(xv, 32), _mm256_srli_epi64(wv, 32));
            acc = _mm256_add_epi64(acc, _mm256_add_epi64(pe, po));
            i += 8;
        }
        let mut t = [0i64; 4];
        _mm256_storeu_si256(t.as_mut_ptr() as *mut __m256i, acc);
        let mut s = t[0].wrapping_add(t[1]).wrapping_add(t[2]).wrapping_add(t[3]);
        while i < n {
            s = s.wrapping_add(x[i] as i64 * w[i] as i64);
            i += 1;
        }
        s
        };
    }
    x.iter().zip(w).fold(0i64, |acc, (&a, &b)| acc.wrapping_add(a as i64 * b as i64))
}

/// 2-row i32->i64 dot product: loads `x` and shifts `x >> 32` once for 2 rows (8 YMM regs, zero spills).
#[inline(always)]
pub(crate) fn dot_i32_i64x2_k<const V: bool>(x: &[i32], w0: &[i32], w1: &[i32]) -> [i64; 2] {
    #[cfg(target_arch = "x86_64")]
    if V {
        let n = x.len().min(w0.len()).min(w1.len());
        return unsafe {
            let (px, p0, p1) = (x.as_ptr(), w0.as_ptr(), w1.as_ptr());
            let (mut a0, mut a1) = (_mm256_setzero_si256(), _mm256_setzero_si256());
            let mut i = 0;
            while i + 8 <= n {
                let xv = _mm256_loadu_si256(px.add(i) as *const __m256i);
                let xh = _mm256_srli_epi64::<32>(xv);
                let wv0 = _mm256_loadu_si256(p0.add(i) as *const __m256i);
                let wv1 = _mm256_loadu_si256(p1.add(i) as *const __m256i);
                a0 = _mm256_add_epi64(a0, _mm256_add_epi64(_mm256_mul_epi32(xv, wv0), _mm256_mul_epi32(xh, _mm256_srli_epi64::<32>(wv0))));
                a1 = _mm256_add_epi64(a1, _mm256_add_epi64(_mm256_mul_epi32(xv, wv1), _mm256_mul_epi32(xh, _mm256_srli_epi64::<32>(wv1))));
                i += 8;
            }
            let (mut t0, mut t1) = ([0i64; 4], [0i64; 4]);
            _mm256_storeu_si256(t0.as_mut_ptr() as *mut __m256i, a0);
            _mm256_storeu_si256(t1.as_mut_ptr() as *mut __m256i, a1);
            let mut s0 = t0[0].wrapping_add(t0[1]).wrapping_add(t0[2]).wrapping_add(t0[3]);
            let mut s1 = t1[0].wrapping_add(t1[1]).wrapping_add(t1[2]).wrapping_add(t1[3]);
            while i < n {
                let xi = *px.add(i) as i64;
                s0 = s0.wrapping_add(xi * *p0.add(i) as i64);
                s1 = s1.wrapping_add(xi * *p1.add(i) as i64);
                i += 1;
            }
            [s0, s1]
        };
    }
    [dot_i32_i64_k::<false>(x, w0), dot_i32_i64_k::<false>(x, w1)]
}

/// 2-row i32 weight training: loads `x` and shifts `x >> 32` once for 2 rows (bit-identical to 2 calls of `train_i32_k`).
#[inline(always)]
pub(crate) unsafe fn train_i32x2_k<const V: bool>(x: &[i32], w0: *mut i32, e0: i64, w1: *mut i32, e1: i64) {
    let n = x.len();
    #[cfg(target_arch = "x86_64")]
    if V {
        let ev0 = _mm256_set1_epi32(e0 as i32);
        let ev1 = _mm256_set1_epi32(e1 as i32);
        let rnd = _mm256_set1_epi64x(0x8000);
        let px = x.as_ptr();
        let mut i = 0;
        while i + 8 <= n {
            let xv = _mm256_loadu_si256(px.add(i) as *const __m256i);
            let xh = _mm256_srli_epi64::<32>(xv);
            let pe0 = _mm256_srli_epi64::<16>(_mm256_add_epi64(_mm256_mul_epi32(xv, ev0), rnd));
            let po0 = _mm256_slli_epi64::<32>(_mm256_srli_epi64::<16>(_mm256_add_epi64(_mm256_mul_epi32(xh, ev0), rnd)));
            let d0 = _mm256_blend_epi32::<0b1010_1010>(pe0, po0);
            let p0 = w0.add(i) as *mut __m256i;
            _mm256_storeu_si256(p0, _mm256_add_epi32(_mm256_loadu_si256(p0), d0));
            let pe1 = _mm256_srli_epi64::<16>(_mm256_add_epi64(_mm256_mul_epi32(xv, ev1), rnd));
            let po1 = _mm256_slli_epi64::<32>(_mm256_srli_epi64::<16>(_mm256_add_epi64(_mm256_mul_epi32(xh, ev1), rnd)));
            let d1 = _mm256_blend_epi32::<0b1010_1010>(pe1, po1);
            let p1 = w1.add(i) as *mut __m256i;
            _mm256_storeu_si256(p1, _mm256_add_epi32(_mm256_loadu_si256(p1), d1));
            i += 8;
        }
        while i < n {
            let xi = *px.add(i) as i64;
            *w0.add(i) = (*w0.add(i)).wrapping_add(((xi * e0 + 0x8000) >> 16) as i32);
            *w1.add(i) = (*w1.add(i)).wrapping_add(((xi * e1 + 0x8000) >> 16) as i32);
            i += 1;
        }
        return;
    }
    train_i32_k::<false>(std::slice::from_raw_parts_mut(w0, n), x, e0);
    train_i32_k::<false>(std::slice::from_raw_parts_mut(w1, n), x, e1);
}

#[inline(always)]
pub(crate) fn train_i32_k<const V: bool>(w: &mut [i32], x: &[i32], e: i64) {
    debug_assert!(e >= i32::MIN as i64 && e <= i32::MAX as i64);
    #[cfg(target_arch = "x86_64")]
    if V {
        let n = x.len().min(w.len());
        unsafe {
        let ev = _mm256_set1_epi32(e as i32);
        let rnd = _mm256_set1_epi64x(0x8000);
        let (px, pw) = (x.as_ptr(), w.as_mut_ptr());
        let mut i = 0;
        while i + 8 <= n {
            let xv = _mm256_loadu_si256(px.add(i) as *const __m256i);
            let wv = _mm256_loadu_si256(pw.add(i) as *const __m256i);
            let pe = _mm256_add_epi64(_mm256_mul_epi32(xv, ev), rnd);
            let po = _mm256_add_epi64(_mm256_mul_epi32(_mm256_srli_epi64(xv, 32), ev), rnd);
            // bits 16..47 of each 64-bit product are the arithmetic (>> 16) result truncated to 32 bits
            let pe = _mm256_srli_epi64(pe, 16);
            let po = _mm256_slli_epi64(_mm256_srli_epi64(po, 16), 32);
            let d = _mm256_blend_epi32(pe, po, 0b1010_1010);
            _mm256_storeu_si256(pw.add(i) as *mut __m256i, _mm256_add_epi32(wv, d));
            i += 8;
        }
        while i < n {
            *pw.add(i) = (*pw.add(i)).wrapping_add(((x[i] as i64 * e + 0x8000) >> 16) as i32);
            i += 1;
        }
        }
        return;
    }
    for (wj, &xj) in w.iter_mut().zip(x) {
        *wj = wj.wrapping_add(((xj as i64 * e + 0x8000) >> 16) as i32);
    }
}

#[inline(always)]
pub(crate) fn train16_k<const V: bool>(w: &mut [i16], x: &[i16], e: i16) {
    debug_assert!(x.len() == w.len() && x.len() % 16 == 0);
    #[cfg(target_arch = "x86_64")]
    if V {
        unsafe {
        let n = x.len() / 16;
        let (px, pw) = (x.as_ptr() as *const __m256i, w.as_mut_ptr() as *mut __m256i);
        let ev = _mm256_set1_epi16(e);
        for i in 0..n {
            let d = _mm256_mulhrs_epi16(_mm256_loadu_si256(px.add(i)), ev);
            _mm256_storeu_si256(pw.add(i), _mm256_adds_epi16(_mm256_loadu_si256(pw.add(i)), d));
        }
        }
        return;
    }
    for (wj, &xj) in w.iter_mut().zip(x) {
        let d = ((xj as i32 * e as i32 + 0x4000) >> 15) as i16;
        *wj = wj.saturating_add(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The AVX2 kernels give the plain ones' results bit for bit (only where the CPU has AVX2).
    #[test]
    fn kernels_match_scalar() {
        let mut s: u32 = 12345;
        let mut r = || {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
            s >> 8
        };
        let x: Vec<i16> = (0..64).map(|_| r() as i16).collect();
        let w: Vec<i16> = (0..64).map(|_| r() as i16).collect();
        let xi: Vec<i32> = (0..61).map(|_| r() as i32 - (1 << 23)).collect();
        let wi: Vec<i32> = (0..61).map(|_| r() as i32 - (1 << 23)).collect();
        let e = x.iter().zip(&w).fold(0i32, |a, (&p, &q)| a.wrapping_add(p as i32 * q as i32));
        assert_eq!(dot16_k::<false>(&x, &w), e);
        let ei = xi.iter().zip(&wi).map(|(&p, &q)| p as i64 * q as i64).sum::<i64>();
        assert_eq!(dot_i32_i64_k::<false>(&xi, &wi), ei);
        let w1: Vec<i16> = (0..64).map(|_| r() as i16).collect();
        let w2: Vec<i16> = (0..64).map(|_| r() as i16).collect();
        let w3: Vec<i16> = (0..64).map(|_| r() as i16).collect();
        let e4 = [dot16_k::<false>(&x, &w), dot16_k::<false>(&x, &w1), dot16_k::<false>(&x, &w2), dot16_k::<false>(&x, &w3)];
        assert_eq!(dot16x4_k::<false>(&x, &w, &w1, &w2, &w3), e4);
        let mut pe_s = vec![0i16; xi.len()];
        let en_s = pack_energy16_k::<false>(&xi, &mut pe_s);
        if !crate::isa::v3() {
            return;
        }
        #[target_feature(enable = "avx2,fma,bmi1,bmi2,lzcnt,popcnt")]
        unsafe fn v3_extra(x: &[i16], w0: &[i16], w1: &[i16], w2: &[i16], w3: &[i16], xi: &[i32]) -> ([i32; 4], i64, Vec<i16>, [Vec<i16>; 4]) {
            let d4 = dot16x4_k::<true>(x, w0, w1, w2, w3);
            let mut pe = vec![0i16; xi.len()];
            let en = pack_energy16_k::<true>(xi, &mut pe);
            let (mut a0, mut a1, mut a2, mut a3) = (w0.to_vec(), w1.to_vec(), w2.to_vec(), w3.to_vec());
            train16x4_k::<true>(x, a0.as_mut_ptr(), -123, a1.as_mut_ptr(), 7, a2.as_mut_ptr(), 32767, a3.as_mut_ptr(), -32768);
            (d4, en, pe, [a0, a1, a2, a3])
        }
        let (d4, en_v, pe_v, tr_v) = unsafe { v3_extra(&x, &w, &w1, &w2, &w3, &xi) };
        assert_eq!(d4, e4);
        assert_eq!((en_v, pe_v), (en_s, pe_s));
        for (got, (orig, ev)) in tr_v.into_iter().zip([(&w, -123i16), (&w1, 7), (&w2, 32767), (&w3, -32768)]) {
            let mut exp = orig.clone();
            train16_k::<false>(&mut exp, &x, ev);
            assert_eq!(got, exp);
        }
        #[target_feature(enable = "avx2,fma,bmi1,bmi2,lzcnt,popcnt")]
        unsafe fn v3(x: &[i16], w: &[i16], xi: &[i32], wi: &[i32], ev: i16) -> (i32, i64, Vec<i16>, Vec<i32>) {
            let mut w1 = w.to_vec();
            train16_k::<true>(&mut w1, x, ev);
            let mut w2 = wi.to_vec();
            train_i32_k::<true>(&mut w2, xi, ev as i64);
            (dot16_k::<true>(x, w), dot_i32_i64_k::<true>(xi, wi), w1, w2)
        }
        for ev in [-32768i16, -5, 0, 7, 32767] {
            let (d, di, w1, w2) = unsafe { v3(&x, &w, &xi, &wi, ev) };
            assert_eq!((d, di), (e, ei));
            let mut p1 = w.clone();
            train16_k::<false>(&mut p1, &x, ev);
            let mut p2 = wi.clone();
            train_i32_k::<false>(&mut p2, &xi, ev as i64);
            assert_eq!((w1, w2), (p1, p2), "{ev}");
        }
    }
}
