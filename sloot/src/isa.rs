//! Runtime choice of the SIMD kernels. The build targets baseline x86-64; each kernel has an AVX2 + FMA version
//! compiled with `#[target_feature]` that runs when the CPU has those (x86-64-v3: Haswell, Zen and newer), and a
//! scalar version otherwise. Both versions do the same integer and IEEE operations in the same order, so archives
//! are byte-identical either way (`tools/crossbuild.py`). `SLOOT_NOAVX2=1` forces the scalar kernels (tests).

/// True when the AVX2 kernels may run. Cached after the first call.
#[inline(always)]
pub fn v3() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        use std::sync::atomic::{AtomicU8, Ordering};
        static V: AtomicU8 = AtomicU8::new(0);
        match V.load(Ordering::Relaxed) {
            0 => {
                let on = std::is_x86_feature_detected!("avx2")
                    && std::is_x86_feature_detected!("fma")
                    && std::is_x86_feature_detected!("bmi1")
                    && std::is_x86_feature_detected!("bmi2")
                    && std::is_x86_feature_detected!("lzcnt")
                    && std::is_x86_feature_detected!("popcnt")
                    && std::env::var_os("SLOOT_NOAVX2").is_none_or(|v| v.is_empty() || v == "0");
                V.store(if on { 2 } else { 1 }, Ordering::Relaxed);
                on
            }
            v => v == 2,
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    false
}

/// `v3fn!(pub fn name(a: A, b: B) -> R => body);` defines `name`, which calls `body::<true>` inside a function
/// compiled for x86-64-v3 when `v3()` holds, else `body::<false>`. `body` is `#[inline(always)]` and puts its
/// intrinsics under `if V`, so the AVX2 code is inlined into the v3 copy only.
macro_rules! v3fn {
    ($(#[$m:meta])* $vis:vis unsafe fn $name:ident($($a:ident: $t:ty),* $(,)?) $(-> $r:ty)? => $body:ident) => {
        $(#[$m])*
        #[inline(always)]
        $vis unsafe fn $name($($a: $t),*) $(-> $r)? {
            #[cfg(target_arch = "x86_64")]
            if $crate::isa::v3() {
                #[target_feature(enable = "avx2,fma,bmi1,bmi2,lzcnt,popcnt")]
                unsafe fn __v3($($a: $t),*) $(-> $r)? { unsafe { $body::<true>($($a),*) } }
                return unsafe { __v3($($a),*) };
            }
            unsafe { $body::<false>($($a),*) }
        }
    };
    ($(#[$m:meta])* $vis:vis fn $name:ident($($a:ident: $t:ty),* $(,)?) $(-> $r:ty)? => $body:ident) => {
        $(#[$m])*
        #[inline(always)]
        $vis fn $name($($a: $t),*) $(-> $r)? {
            #[cfg(target_arch = "x86_64")]
            if $crate::isa::v3() {
                #[target_feature(enable = "avx2,fma,bmi1,bmi2,lzcnt,popcnt")]
                unsafe fn __v3($($a: $t),*) $(-> $r)? { $body::<true>($($a),*) }
                return unsafe { __v3($($a),*) };
            }
            $body::<false>($($a),*)
        }
    };
}

/// Like `v3fn!`, for chunk-level loops called once per slice rather than once per bit/byte. The outer dispatcher is
/// `#[inline(never)]` so callers never duplicate the scalar fallback into every closure/call site; both copies stay
/// compiled once per binary with runtime AVX2/scalar dispatch.
macro_rules! v3fn_chunk {
    ($(#[$m:meta])* $vis:vis fn $name:ident($($a:ident: $t:ty),* $(,)?) $(-> $r:ty)? => $body:ident) => {
        $(#[$m])*
        #[inline(never)]
        $vis fn $name($($a: $t),*) $(-> $r)? {
            #[cfg(target_arch = "x86_64")]
            if $crate::isa::v3() {
                #[target_feature(enable = "avx2,fma,bmi1,bmi2,lzcnt,popcnt")]
                #[inline(never)]
                unsafe fn __v3($($a: $t),*) $(-> $r)? { $body::<true>($($a),*) }
                return unsafe { __v3($($a),*) };
            }
            $body::<false>($($a),*)
        }
    };
}
