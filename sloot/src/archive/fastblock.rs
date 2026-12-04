//! Fast Twofish-256 and Serpent-256 block encryption (exp 202). GCM (which `crypt` runs them in) only ever
//! encrypts blocks, so only that direction is here. The RustCrypto crates compute Twofish's key-dependent S-boxes
//! and finite-field products for every block (~3 MB/s) and apply Serpent's S-boxes one bit at a time (~6 MB/s);
//! these versions are the standard fast forms. The tests below check them against those crates on thousands of
//! random keys and blocks.
//!
//! Twofish constants and key schedule follow the RustCrypto `twofish` crate (MIT OR Apache-2.0), Serpent's S-box
//! table, key schedule and linear transform the `serpent` crate (MIT OR Apache-2.0). Serpent's S-boxes are applied
//! to 32 blocks of bits at once through their algebraic normal forms, computed from the table at compile time, so
//! no formulas are transcribed by hand and there are no secret-indexed table lookups.

use cipher::consts::{U1, U16};
use cipher::inout::InOut;
use cipher::{Block, BlockBackend, BlockCipher, BlockClosure, BlockEncrypt, BlockSizeUser, ParBlocksSizeUser};

/// `BlockEncrypt` for a type with `fn encrypt16(&self, &mut [u8; 16])`.
macro_rules! block_encrypt {
    ($t:ty, $backend:ident) => {
        impl BlockSizeUser for $t {
            type BlockSize = U16;
        }
        impl BlockCipher for $t {}
        pub(crate) struct $backend<'a>(&'a $t);
        impl BlockSizeUser for $backend<'_> {
            type BlockSize = U16;
        }
        impl ParBlocksSizeUser for $backend<'_> {
            type ParBlocksSize = U1;
        }
        impl BlockBackend for $backend<'_> {
            #[inline(always)]
            fn proc_block(&mut self, mut block: InOut<'_, '_, Block<Self>>) {
                let mut b: [u8; 16] = block.clone_in().into();
                self.0.encrypt16(&mut b);
                *block.get_out() = b.into();
            }
        }
        impl BlockEncrypt for $t {
            fn encrypt_with_backend(&self, f: impl BlockClosure<BlockSize = U16>) {
                f.call(&mut $backend(self))
            }
        }
    };
}

fn words(b: &[u8; 16]) -> [u32; 4] {
    std::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

// ---- Twofish ----

const QORD: [[usize; 5]; 4] = [[1, 1, 0, 0, 1], [0, 1, 1, 0, 0], [0, 0, 0, 1, 1], [1, 0, 1, 1, 0]];

#[rustfmt::skip]
const QBOX: [[[u8; 16]; 4]; 2] = [
    [
        [0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
        [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
        [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
        [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA],
    ],
    [
        [0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
        [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
        [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
        [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA],
    ],
];

const RS: [[u8; 8]; 4] = [
    [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
    [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
    [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
    [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
];

const MDS_POLY: u8 = 0x69;
const RS_POLY: u8 = 0x4d;

fn gf_mult(mut a: u8, mut b: u8, p: u8) -> u8 {
    let mut result = 0;
    while a > 0 {
        if a & 1 == 1 {
            result ^= b;
        }
        a >>= 1;
        if b & 0x80 == 0x80 {
            b = (b << 1) ^ p;
        } else {
            b <<= 1;
        }
    }
    result
}

/// The fixed 8-bit q permutation `i`.
fn q(i: usize, x: u8) -> u8 {
    let (a0, b0) = (x >> 4 & 15, x & 15);
    let a1 = a0 ^ b0;
    let b1 = (a0 ^ ((b0 << 3) | (b0 >> 1)) ^ (a0 << 3)) & 15;
    let (a2, b2) = (QBOX[i][0][a1 as usize], QBOX[i][1][b1 as usize]);
    let a3 = a2 ^ b2;
    let b3 = (a2 ^ ((b2 << 3) | (b2 >> 1)) ^ (a2 << 3)) & 15;
    let (a4, b4) = (QBOX[i][2][a3 as usize], QBOX[i][3][b3 as usize]);
    (b4 << 4) + a4
}

fn mds_column(x: u8, column: usize) -> u32 {
    let x5b = gf_mult(x, 0x5b, MDS_POLY);
    let xef = gf_mult(x, 0xef, MDS_POLY);
    let v = match column {
        0 => [x, x5b, xef, xef],
        1 => [xef, xef, x5b, x],
        2 => [x5b, xef, x, xef],
        _ => [x5b, x, xef, x5b],
    };
    u32::from_le_bytes(v)
}

/// The key schedule's h function for a 256-bit key.
fn h256(x: u32, m: &[u8; 32], offset: usize) -> u32 {
    let mut y = x.to_le_bytes();
    y[0] = q(1, y[0]) ^ m[4 * (6 + offset)];
    y[1] = q(0, y[1]) ^ m[4 * (6 + offset) + 1];
    y[2] = q(0, y[2]) ^ m[4 * (6 + offset) + 2];
    y[3] = q(1, y[3]) ^ m[4 * (6 + offset) + 3];
    y[0] = q(1, y[0]) ^ m[4 * (4 + offset)];
    y[1] = q(1, y[1]) ^ m[4 * (4 + offset) + 1];
    y[2] = q(0, y[2]) ^ m[4 * (4 + offset) + 2];
    y[3] = q(0, y[3]) ^ m[4 * (4 + offset) + 3];
    let a = 4 * (2 + offset);
    let b = 4 * offset;
    y[0] = q(1, q(0, q(0, y[0]) ^ m[a]) ^ m[b]);
    y[1] = q(0, q(0, q(1, y[1]) ^ m[a + 1]) ^ m[b + 1]);
    y[2] = q(1, q(1, q(0, y[2]) ^ m[a + 2]) ^ m[b + 2]);
    y[3] = q(0, q(1, q(1, y[3]) ^ m[a + 3]) ^ m[b + 3]);
    (0..4).fold(0, |z, i| z ^ mds_column(y[i], i))
}

/// Twofish with a 256-bit key, "full keying": the g function as four key-dependent 256-entry tables.
pub(crate) struct Twofish256 {
    k: [u32; 40],
    t: Box<[[u32; 256]; 4]>,
}

impl Twofish256 {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let mut k = [0u32; 40];
        let rho: u32 = 0x0101_0101;
        for x in 0..20u32 {
            let a = h256(rho * (2 * x), key, 0);
            let b = h256(rho * (2 * x + 1), key, 1).rotate_left(8);
            let v = a.wrapping_add(b);
            k[2 * x as usize] = v;
            k[2 * x as usize + 1] = v.wrapping_add(b).rotate_left(9);
        }
        let mut s = [0u8; 16];
        for i in 0..4 {
            for r in 0..4 {
                s[4 * i + r] = (0..8).fold(0, |acc, j| acc ^ gf_mult(key[8 * i + j], RS[r][j], RS_POLY));
            }
        }
        let mut t = Box::new([[0u32; 256]; 4]);
        for y in 0..4 {
            for v in 0..256 {
                let mut g = q(QORD[y][0], v as u8);
                for z in 1..5 {
                    g ^= s[4 * (z - 1) + y];
                    g = q(QORD[y][z], g);
                }
                t[y][v] = mds_column(g, y);
            }
        }
        for b in s.iter_mut() {
            // SAFETY: a plain store into an initialized byte
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        Twofish256 { k, t }
    }

    #[inline(always)]
    fn g(&self, x: u32) -> u32 {
        let b = x.to_le_bytes();
        self.t[0][b[0] as usize] ^ self.t[1][b[1] as usize] ^ self.t[2][b[2] as usize] ^ self.t[3][b[3] as usize]
    }

    #[inline(always)]
    fn encrypt16(&self, block: &mut [u8; 16]) {
        let mut p = words(block);
        for i in 0..4 {
            p[i] ^= self.k[i];
        }
        for r in 0..8 {
            let k = 4 * r + 8;
            let t1 = self.g(p[1].rotate_left(8));
            let t0 = self.g(p[0]).wrapping_add(t1);
            p[2] = (p[2] ^ t0.wrapping_add(self.k[k])).rotate_right(1);
            let t2 = t1.wrapping_add(t0).wrapping_add(self.k[k + 1]);
            p[3] = p[3].rotate_left(1) ^ t2;
            let t1 = self.g(p[3].rotate_left(8));
            let t0 = self.g(p[2]).wrapping_add(t1);
            p[0] = (p[0] ^ t0.wrapping_add(self.k[k + 2])).rotate_right(1);
            let t2 = t1.wrapping_add(t0).wrapping_add(self.k[k + 3]);
            p[1] = p[1].rotate_left(1) ^ t2;
        }
        let out = [p[2] ^ self.k[4], p[3] ^ self.k[5], p[0] ^ self.k[6], p[1] ^ self.k[7]];
        for i in 0..4 {
            block[4 * i..4 * i + 4].copy_from_slice(&out[i].to_le_bytes());
        }
    }
}

impl Drop for Twofish256 {
    fn drop(&mut self) {
        for w in self.k.iter_mut().chain(self.t.iter_mut().flatten()) {
            // SAFETY: a plain store into an initialized word
            unsafe { std::ptr::write_volatile(w, 0) };
        }
    }
}

block_encrypt!(Twofish256, TwofishBackend);

// ---- Serpent ----

const SBOX: [[u8; 16]; 8] = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
];

/// The algebraic normal form of S-box `s`: for output bit l, bit m of `[l]` says whether the product of the input
/// bits in mask m is a term of the XOR (Moebius transform of the truth table).
const fn anf(s: usize) -> [u16; 4] {
    let mut out = [0u16; 4];
    let mut l = 0;
    while l < 4 {
        let mut c = [0u8; 16];
        let mut x = 0;
        while x < 16 {
            c[x] = (SBOX[s][x] >> l) & 1;
            x += 1;
        }
        let mut i = 0;
        while i < 4 {
            let mut x = 0;
            while x < 16 {
                if x & (1 << i) != 0 {
                    c[x] ^= c[x ^ (1 << i)];
                }
                x += 1;
            }
            i += 1;
        }
        let mut m = 0;
        while m < 16 {
            if c[m] != 0 {
                out[l] |= 1 << m;
            }
            m += 1;
        }
        l += 1;
    }
    out
}

/// S-box `S` applied to 32 four-bit values at once (bit j of word i = bit i of value j).
#[inline(always)]
fn sbox<const S: usize>(x: [u32; 4]) -> [u32; 4] {
    let [a, b, c, d] = x;
    let ab = a & b;
    let cd = c & d;
    // the product of the input bits in mask m
    let mono = [!0u32, a, b, ab, c, a & c, b & c, ab & c, d, a & d, b & d, ab & d, cd, a & cd, b & cd, ab & cd];
    let terms = const { anf(S) };
    let mut out = [0u32; 4];
    for l in 0..4 {
        let mut v = 0;
        for (m, &p) in mono.iter().enumerate() {
            if terms[l] >> m & 1 != 0 {
                v ^= p;
            }
        }
        out[l] = v;
    }
    out
}

fn sbox_any(i: usize, x: [u32; 4]) -> [u32; 4] {
    match i % 8 {
        0 => sbox::<0>(x),
        1 => sbox::<1>(x),
        2 => sbox::<2>(x),
        3 => sbox::<3>(x),
        4 => sbox::<4>(x),
        5 => sbox::<5>(x),
        6 => sbox::<6>(x),
        _ => sbox::<7>(x),
    }
}

#[inline(always)]
fn linear(w: [u32; 4]) -> [u32; 4] {
    let [mut a, mut b, mut c, mut d] = w;
    a = a.rotate_left(13);
    c = c.rotate_left(3);
    b ^= a ^ c;
    d = d ^ c ^ (a << 3);
    b = b.rotate_left(1);
    d = d.rotate_left(7);
    a ^= b ^ d;
    c = c ^ d ^ (b << 7);
    a = a.rotate_left(5);
    c = c.rotate_left(22);
    [a, b, c, d]
}

#[inline(always)]
fn xor4(a: [u32; 4], b: [u32; 4]) -> [u32; 4] {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

/// Serpent with a 256-bit key: 33 round keys.
pub(crate) struct Serpent256 {
    k: [[u32; 4]; 33],
}

impl Serpent256 {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 140];
        for i in 0..8 {
            w[i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 0..132 {
            let s = i + 8;
            w[s] = (w[s - 8] ^ w[s - 5] ^ w[s - 3] ^ w[s - 1] ^ 0x9e37_79b9 ^ i as u32).rotate_left(11);
        }
        let mut k = [[0u32; 4]; 33];
        for (i, rk) in k.iter_mut().enumerate() {
            let p = 8 + 4 * i;
            *rk = sbox_any((32 + 3 - i) % 32, [w[p], w[p + 1], w[p + 2], w[p + 3]]);
        }
        for x in w.iter_mut() {
            // SAFETY: a plain store into an initialized word
            unsafe { std::ptr::write_volatile(x, 0) };
        }
        Serpent256 { k }
    }

    #[inline(always)]
    fn encrypt16(&self, block: &mut [u8; 16]) {
        let mut x = words(block);
        for g in 0..4 {
            macro_rules! round {
                ($s:literal) => {
                    x = sbox::<$s>(xor4(x, self.k[8 * g + $s]));
                    // (the last round, 31, mixes in the extra key instead of the linear transform)
                    if !(g == 3 && $s == 7) {
                        x = linear(x);
                    }
                };
            }
            round!(0);
            round!(1);
            round!(2);
            round!(3);
            round!(4);
            round!(5);
            round!(6);
            round!(7);
        }
        x = xor4(x, self.k[32]);
        for i in 0..4 {
            block[4 * i..4 * i + 4].copy_from_slice(&x[i].to_le_bytes());
        }
    }
}

impl Drop for Serpent256 {
    fn drop(&mut self) {
        for w in self.k.iter_mut().flatten() {
            // SAFETY: a plain store into an initialized word
            unsafe { std::ptr::write_volatile(w, 0) };
        }
    }
}

block_encrypt!(Serpent256, SerpentBackend);

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::generic_array::GenericArray;
    use cipher::KeyInit;

    fn one(c: &impl BlockEncrypt<BlockSize = U16>, b: [u8; 16]) -> [u8; 16] {
        let mut g = GenericArray::clone_from_slice(&b);
        c.encrypt_block(&mut g);
        g.into()
    }

    /// Both fast ciphers equal the RustCrypto reference ciphers on random 256-bit keys and blocks (and on chains
    /// where each output is the next input, which walks through many more internal values).
    #[test]
    fn equal_to_reference_ciphers() {
        let mut seed = 0x5EED_u64;
        let mut rnd = move || {
            seed = seed.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F);
            (seed >> 33) as u8
        };
        for key_no in 0..1500 {
            let mut key: [u8; 32] = std::array::from_fn(|_| rnd());
            match key_no {
                0 => key = [0; 32],
                1 => key = [0xFF; 32],
                _ => {}
            }
            let (tf, tr) = (Twofish256::new(&key), twofish::Twofish::new_from_slice(&key).unwrap());
            let (sf, sr) = (Serpent256::new(&key), serpent::Serpent::new_from_slice(&key).unwrap());
            let mut b: [u8; 16] = std::array::from_fn(|_| rnd());
            let reference = |c: &dyn Fn(&mut GenericArray<u8, U16>), b: [u8; 16]| -> [u8; 16] {
                let mut g = GenericArray::clone_from_slice(&b);
                c(&mut g);
                g.into()
            };
            for _ in 0..6 {
                let t = reference(&|g| tr.encrypt_block(g), b);
                assert_eq!(one(&tf, b), t, "twofish, key {key_no}");
                let s = reference(&|g| sr.encrypt_block(g), b);
                assert_eq!(one(&sf, b), s, "serpent, key {key_no}");
                b = std::array::from_fn(|i| t[i] ^ s[(i + 5) % 16]);
            }
        }
    }
}
