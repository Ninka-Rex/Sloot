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
        if !crate::isa::v3() {
            return;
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
