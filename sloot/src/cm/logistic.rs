//! stretch(p) = ln(p/(1-p)) and squash(x) = 1/(1+e^-x), fixed point, as compile-time tables.
//! Domain: x in [-2047, 2047] = logit * 256; squash -> 16-bit probability; stretch takes a 12-bit probability.
//! Tables are evaluated by the compiler (const fn, IEEE basic ops only), so they are identical on every platform.

const fn exp_det(x: f64) -> f64 {
    // exp(x) = exp(x/16)^16, Taylor series for |x/16| <= 0.5. Only + - * /, so the result is reproducible.
    let y = x / 16.0;
    let mut term = 1.0;
    let mut sum = 1.0;
    let mut i = 1;
    while i < 30 {
        term = term * y / (i as f64);
        sum += term;
        i += 1;
    }
    let mut k = 0;
    while k < 4 {
        sum = sum * sum;
        k += 1;
    }
    sum
}

const fn build_squash() -> [u16; 4096] {
    let mut t = [0u16; 4096];
    let mut i = 0;
    while i < 4096 {
        let x = (i as f64 - 2048.0) / 256.0;
        let v = 65536.0 / (1.0 + exp_det(-x));
        let mut r = (v + 0.5) as i64;
        if r < 1 {
            r = 1;
        }
        if r > 65535 {
            r = 65535;
        }
        t[i] = r as u16;
        i += 1;
    }
    t
}

pub static SQUASH16: [u16; 4096] = build_squash();

const fn build_stretch() -> [i16; 4096] {
    let sq = build_squash();
    let mut t = [0i16; 4096];
    let mut pi: usize = 0;
    let mut x: i32 = -2047;
    while x <= 2047 {
        let mut v = (sq[(x + 2048) as usize] as usize) >> 4;
        if v > 4095 {
            v = 4095;
        }
        let mut j = pi;
        while j <= v {
            t[j] = x as i16;
            j += 1;
        }
        if v + 1 > pi {
            pi = v + 1;
        }
        x += 1;
    }
    while pi < 4096 {
        t[pi] = 2047;
        pi += 1;
    }
    t
}

pub static STRETCH: [i16; 4096] = build_stretch();

/// `STRETCH` widened for AVX2 gathers (model/ctxin.rs).
pub static STRETCH32: [i32; 4096] = {
    let s = build_stretch();
    let mut o = [0i32; 4096];
    let mut i = 0;
    while i < 4096 {
        o[i] = s[i] as i32;
        i += 1;
    }
    o
};

/// x (logit*256, clamped to +-2047) -> 16-bit probability of a 1.
#[inline(always)]
pub fn squash16(x: i32) -> i32 {
    SQUASH16[(x.clamp(-2047, 2047) + 2048) as usize] as i32
}

/// x -> 12-bit probability.
#[inline(always)]
pub fn squash(x: i32) -> i32 {
    squash16(x) >> 4
}

/// 12-bit probability -> logit*256.
#[inline(always)]
pub fn stretch(p12: i32) -> i32 {
    STRETCH[p12 as usize & 4095] as i32
}
