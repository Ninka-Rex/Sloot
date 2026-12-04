//! Archive encryption: a password -> Argon2id -> keys; every record (data block, index) is sealed with an AEAD.
//!
//! Ciphers (all authenticated, a wrong password or a changed byte is detected before anything is decoded):
//! - `aes256`    AES-256-GCM (default)
//! - `chacha`    XChaCha20-Poly1305 (256-bit key, 192-bit random nonces; fast without AES hardware)
//! - `twofish`   Twofish-256-GCM
//! - `serpent`   Serpent-256-GCM
//! - `camellia`  Camellia-256-GCM
//! - `threefish` Threefish-512 in counter mode, then HMAC-SHA-512 (encrypt-then-MAC, 256-bit tag): Threefish has
//!   512-bit blocks, so GCM (128-bit blocks only) does not apply
//! - `cascade`   AES-256-GCM inside XChaCha20-Poly1305 with independent keys: the archive stays safe if either
//!   cipher is ever broken.
//!
//! Post-quantum note: a quantum computer (Grover) halves the effective strength of a symmetric key, so the 256-bit
//! ciphers keep ~128-bit security against it, Threefish-512 more, and `cascade` needs both broken.
//! With a password the password itself is the weak link: Argon2id makes each guess cost memory and time.
//!
//! Key derivation: Argon2id(password, 16-byte random salt, m KiB, t passes, p lanes) -> 64 bytes = k1 | k2.
//! The GCM ciphers use k1, XChaCha k2; Threefish derives its 512-bit cipher key and its MAC key from all 64 bytes
//! with SHA-512 under separate labels. The salt and parameters are stored in clear in every index envelope; later
//! additions to the archive reuse them (the same password gives the same keys).
//!
//! Sealed record: `nonce | ciphertext | tag` (nonce 12 bytes for GCM, 24 for XChaCha, 32 for Threefish; tag 16
//! bytes, 32 for Threefish; cascade: outer nonce | outer(inner nonce | inner ct | inner tag) | outer tag).
//! Nonces are random. The associated data separates data blocks from indexes; for a data block it is the block's
//! random id from the index (so records cannot change places), for an index it covers the clear header (parameters,
//! the visible file list), so none of it can be changed unnoticed.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, AesGcm};
use chacha20poly1305::XChaCha20Poly1305;
use cipher::consts::{U12, U16};
use cipher::generic_array::GenericArray;
use cipher::{BlockEncrypt, BlockSizeUser};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};

use super::fastblock::{Serpent256, Twofish256};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    Aes256 = 2,
    XChaCha = 3,
    Cascade = 4,
    Twofish = 5,
    Serpent = 6,
    Camellia = 7,
    Threefish = 8,
}

/// All ciphers, in the order they are listed to the user.
pub const ALL: [Cipher; 7] = [Cipher::Aes256, Cipher::XChaCha, Cipher::Twofish, Cipher::Serpent, Cipher::Camellia, Cipher::Threefish, Cipher::Cascade];

impl Cipher {
    pub fn parse(s: &str) -> Option<Cipher> {
        Some(match s.to_ascii_lowercase().as_str() {
            "aes256" | "aes-256" | "aes" => Cipher::Aes256,
            "chacha" | "xchacha" | "chacha20" | "xchacha20" => Cipher::XChaCha,
            "cascade" | "aes+chacha" => Cipher::Cascade,
            "twofish" => Cipher::Twofish,
            "serpent" => Cipher::Serpent,
            "camellia" => Cipher::Camellia,
            "threefish" => Cipher::Threefish,
            _ => return None,
        })
    }
    /// The name `-e=` takes.
    pub fn id(self) -> &'static str {
        match self {
            Cipher::Aes256 => "aes256",
            Cipher::XChaCha => "chacha",
            Cipher::Cascade => "cascade",
            Cipher::Twofish => "twofish",
            Cipher::Serpent => "serpent",
            Cipher::Camellia => "camellia",
            Cipher::Threefish => "threefish",
        }
    }
    fn from_u8(b: u8) -> Option<Cipher> {
        ALL.into_iter().find(|c| *c as u8 == b)
    }
    pub fn name(self) -> &'static str {
        // (no commas: the front end splits the listing's `encrypted: ...` line at commas)
        match self {
            Cipher::Aes256 => "AES-256-GCM",
            Cipher::XChaCha => "XChaCha20-Poly1305",
            Cipher::Cascade => "AES-256-GCM + XChaCha20-Poly1305",
            Cipher::Twofish => "Twofish-256-GCM",
            Cipher::Serpent => "Serpent-256-GCM",
            Cipher::Camellia => "Camellia-256-GCM",
            Cipher::Threefish => "Threefish-512-CTR + HMAC-SHA-512",
        }
    }
}

/// What is stored in clear: cipher, Argon2id cost, salt, whether file names are readable without the password.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Params {
    pub cipher: Cipher,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: [u8; 16],
    pub names_visible: bool,
}

/// Argon2id cost presets: (memory KiB, passes).
pub fn kdf_preset(s: &str) -> Option<(u32, u32)> {
    Some(match s {
        "fast" => (64 << 10, 2),
        "normal" => (256 << 10, 3),
        "strong" => (1 << 20, 4),
        _ => return None,
    })
}

impl Params {
    pub fn new(cipher: Cipher, (m_kib, t): (u32, u32), names_visible: bool) -> Params {
        let mut salt = [0u8; 16];
        random(&mut salt);
        Params { cipher, m_kib, t, p: 1, salt, names_visible }
    }
    pub fn ser(&self, o: &mut Vec<u8>) {
        o.extend_from_slice(b"SLC1");
        o.push(self.cipher as u8);
        crate::container::put_var(o, self.m_kib as u64);
        crate::container::put_var(o, self.t as u64);
        crate::container::put_var(o, self.p as u64);
        o.extend_from_slice(&self.salt);
        o.push(self.names_visible as u8);
    }
    pub fn de(r: &mut crate::container::Rd) -> Result<Params, String> {
        if r.bytes(4)? != b"SLC1" {
            return Err("unknown encryption header".into());
        }
        let id = r.bytes(1)?[0];
        let cipher = Cipher::from_u8(id).ok_or("unknown cipher")?;
        let (m_kib, t, p) = (r.var()?, r.var()?, r.var()?);
        // at most 4 GiB (sloot writes up to 1 GiB, `--kdf=strong`): a crafted header asked up to 16 GiB just to be
        // opened (external review, exp 180)
        if !(8..=1 << 22).contains(&m_kib) || !(1..=64).contains(&t) || !(1..=64).contains(&p) {
            return Err("bad key-derivation parameters".into());
        }
        let salt: [u8; 16] = r.bytes(16)?.try_into().unwrap();
        let names_visible = r.bytes(1)?[0] & 1 != 0;
        Ok(Params { cipher, m_kib: m_kib as u32, t: t as u32, p: p as u32, salt, names_visible })
    }
}

pub fn random(buf: &mut [u8]) {
    getrandom::getrandom(buf).expect("no system random source");
}

/// Derived keys; wiped when dropped.
pub struct Key {
    pub params: Params,
    k: [u8; 64],
}

fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: a plain store into an initialized byte
        unsafe { std::ptr::write_volatile(x, 0) };
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        wipe(&mut self.k);
    }
}

/// What a data block's record is sealed with.
pub fn block_aad(id: &[u8; 8]) -> [u8; 19] {
    let mut a = [0u8; 19];
    a[..11].copy_from_slice(b"sloot block");
    a[11..].copy_from_slice(id);
    a
}

/// The 256-bit block ciphers run in GCM, each built with a full 32-byte key first and then wrapped.
/// (Twofish and Serpent: the fast versions in `fastblock`, tested against the RustCrypto crates.)
fn twofish256(k: &[u8]) -> Twofish256 {
    Twofish256::new(k[..32].try_into().expect("32-byte key"))
}
fn serpent256(k: &[u8]) -> Serpent256 {
    Serpent256::new(k[..32].try_into().expect("32-byte key"))
}
fn camellia256(k: &[u8]) -> camellia::Camellia256 {
    camellia::Camellia256::new_from_slice(&k[..32]).expect("32-byte key")
}

/// GCM (96-bit nonce, 128-bit tag) over a block cipher with 128-bit blocks.
fn gcm<C: cipher::BlockCipher + BlockSizeUser<BlockSize = U16> + BlockEncrypt>(c: C, nonce: &[u8], msg: &[u8], aad: &[u8], enc: bool) -> Option<Vec<u8>> {
    let c = AesGcm::<C, U12>::from(c);
    let n = GenericArray::from_slice(nonce);
    let pl = Payload { msg, aad };
    if enc { c.encrypt(n, pl).ok() } else { c.decrypt(n, pl).ok() }
}

/// The primitive that seals one layer.
#[derive(Clone, Copy)]
enum Layer {
    Aes256,
    XChaCha,
    Twofish,
    Serpent,
    Camellia,
    Threefish,
}

impl Layer {
    fn nonce_len(self) -> usize {
        match self {
            Layer::XChaCha => 24,
            Layer::Threefish => 32,
            _ => 12,
        }
    }
    fn tag_len(self) -> usize {
        match self {
            Layer::Threefish => 32,
            _ => 16,
        }
    }
}

/// Threefish-512 in counter mode over `data` (block i = E(nonce | i as u64 little-endian | 0...), tweak 0).
fn threefish_ctr(key: &[u8; 64], nonce: &[u8], data: &mut [u8]) {
    let c = threefish::Threefish512::new_with_tweak(key, &[0u8; 16]);
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&nonce[..32]);
        b[32..40].copy_from_slice(&(i as u64).to_le_bytes());
        c.encrypt_block(GenericArray::from_mut_slice(&mut b));
        for (d, k) in chunk.iter_mut().zip(b) {
            *d ^= k;
        }
        wipe(&mut b);
    }
}

fn sha512_labelled(label: &[u8], k: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(label);
    h.update(k);
    let mut o = [0u8; 64];
    o.copy_from_slice(&h.finalize());
    o
}

impl Key {
    pub fn derive(params: &Params, password: &[u8]) -> Result<Key, String> {
        let ap = argon2::Params::new(params.m_kib, params.t, params.p, Some(64)).map_err(|e| format!("key derivation: {e}"))?;
        let mut k = [0u8; 64];
        // the working memory is ours, so that it can be wiped: it holds what the password was turned into
        let mut blocks = vec![argon2::Block::default(); ap.block_count()];
        let r = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, ap).hash_password_into_with_memory(password, &params.salt, &mut k, &mut blocks);
        blocks.iter_mut().for_each(zeroize::Zeroize::zeroize);
        r.map_err(|e| format!("key derivation: {e}"))?;
        Ok(Key { params: params.clone(), k })
    }

    /// The HMAC over what a Threefish record authenticates: the associated data (length first, so the boundary is
    /// fixed), the nonce and the ciphertext.
    fn threefish_mac(&self, aad: &[u8], nonce: &[u8], ct: &[u8]) -> Hmac<Sha512> {
        let mut mk = sha512_labelled(b"sloot threefish-512 mac key", &self.k);
        let mut m = <Hmac<Sha512> as Mac>::new_from_slice(&mk).expect("any key length");
        wipe(&mut mk);
        m.update(&(aad.len() as u64).to_le_bytes());
        m.update(aad);
        m.update(nonce);
        m.update(ct);
        m
    }

    /// Encrypt (`enc`) or check-and-decrypt one layer's `msg`; with `enc` the result is ciphertext | tag, else
    /// `msg` is ciphertext | tag and the result is the plaintext (None: wrong key or changed data).
    fn layer(&self, l: Layer, nonce: &[u8], msg: &[u8], aad: &[u8], enc: bool) -> Option<Vec<u8>> {
        match l {
            Layer::Aes256 => {
                let c = Aes256Gcm::new_from_slice(&self.k[..32]).ok()?;
                let n = GenericArray::from_slice(nonce);
                let pl = Payload { msg, aad };
                if enc { c.encrypt(n, pl).ok() } else { c.decrypt(n, pl).ok() }
            }
            Layer::XChaCha => {
                let c = XChaCha20Poly1305::new_from_slice(&self.k[32..]).ok()?;
                let n = chacha20poly1305::XNonce::from_slice(nonce);
                let pl = Payload { msg, aad };
                if enc { c.encrypt(n, pl).ok() } else { c.decrypt(n, pl).ok() }
            }
            Layer::Twofish => gcm(twofish256(&self.k), nonce, msg, aad, enc),
            Layer::Serpent => gcm(serpent256(&self.k), nonce, msg, aad, enc),
            Layer::Camellia => gcm(camellia256(&self.k), nonce, msg, aad, enc),
            Layer::Threefish => {
                let mut ek = sha512_labelled(b"sloot threefish-512 cipher key", &self.k);
                let r = if enc {
                    let mut ct = msg.to_vec();
                    threefish_ctr(&ek, nonce, &mut ct);
                    let tag = self.threefish_mac(aad, nonce, &ct).finalize().into_bytes();
                    ct.extend_from_slice(&tag[..32]);
                    Some(ct)
                } else {
                    let (ct, tag) = msg.split_at(msg.len().checked_sub(32)?);
                    // the tag is checked (in constant time) before anything is decrypted
                    self.threefish_mac(aad, nonce, ct).verify_truncated_left(tag).ok().map(|()| {
                        let mut pt = ct.to_vec();
                        threefish_ctr(&ek, nonce, &mut pt);
                        pt
                    })
                };
                wipe(&mut ek);
                r
            }
        }
    }

    fn seal_one(&self, l: Layer, plain: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 32];
        let nl = l.nonce_len();
        random(&mut nonce[..nl]);
        let ct = self.layer(l, &nonce[..nl], plain, aad, true).expect("encryption failed");
        let mut o = Vec::with_capacity(nl + ct.len());
        o.extend_from_slice(&nonce[..nl]);
        o.extend_from_slice(&ct);
        o
    }

    fn open_one(&self, l: Layer, sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let nl = l.nonce_len();
        if sealed.len() < nl + l.tag_len() {
            return None;
        }
        let (n, ct) = sealed.split_at(nl);
        self.layer(l, n, ct, aad, false)
    }

    pub fn seal(&self, plain: &[u8], aad: &[u8]) -> Vec<u8> {
        match self.params.cipher {
            Cipher::Aes256 => self.seal_one(Layer::Aes256, plain, aad),
            Cipher::XChaCha => self.seal_one(Layer::XChaCha, plain, aad),
            Cipher::Twofish => self.seal_one(Layer::Twofish, plain, aad),
            Cipher::Serpent => self.seal_one(Layer::Serpent, plain, aad),
            Cipher::Camellia => self.seal_one(Layer::Camellia, plain, aad),
            Cipher::Threefish => self.seal_one(Layer::Threefish, plain, aad),
            Cipher::Cascade => self.seal_one(Layer::XChaCha, &self.seal_one(Layer::Aes256, plain, aad), aad),
        }
    }

    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let r = match self.params.cipher {
            Cipher::Aes256 => self.open_one(Layer::Aes256, sealed, aad),
            Cipher::XChaCha => self.open_one(Layer::XChaCha, sealed, aad),
            Cipher::Twofish => self.open_one(Layer::Twofish, sealed, aad),
            Cipher::Serpent => self.open_one(Layer::Serpent, sealed, aad),
            Cipher::Camellia => self.open_one(Layer::Camellia, sealed, aad),
            Cipher::Threefish => self.open_one(Layer::Threefish, sealed, aad),
            Cipher::Cascade => self.open_one(Layer::XChaCha, sealed, aad).and_then(|i| self.open_one(Layer::Aes256, &i, aad)),
        };
        r.ok_or_else(|| "wrong password, or the archive is damaged".to_string())
    }
}

/// `sloot cryptbench [MiB]`: how fast each cipher seals and opens a record of that size on this machine, on one core
/// and in memory (the work an archive record gets; key derivation is not part of it). One line per cipher, as soon as
/// it is measured: id, name, bytes per second encrypting, bytes per second decrypting (tab separated).
pub fn bench_cli(mib: usize) -> Result<(), String> {
    use std::io::Write;
    use std::time::Instant;
    let mib = mib.clamp(1, 1024);
    let mut data = vec![0u8; mib << 20];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i.wrapping_mul(2654435761) >> 13) as u8;
    }
    // each direction is repeated for about this long (at least once) and the fastest pass counts
    const SECS: f64 = 0.4;
    let fastest = |f: &mut dyn FnMut()| -> f64 {
        let (t0, mut best) = (Instant::now(), f64::MAX);
        loop {
            let t = Instant::now();
            f();
            best = best.min(t.elapsed().as_secs_f64());
            if t0.elapsed().as_secs_f64() >= SECS {
                return (mib << 20) as f64 / best.max(1e-9);
            }
        }
    };
    for cipher in ALL {
        let mut k = [0u8; 64];
        random(&mut k);
        let key = Key { params: Params { cipher, m_kib: 8, t: 1, p: 1, salt: [0; 16], names_visible: false }, k };
        let mut sealed = Vec::new();
        let enc = fastest(&mut || sealed = key.seal(&data, &block_aad(&[0; 8])));
        let mut good = true;
        let dec = fastest(&mut || good &= key.open(&sealed, &block_aad(&[0; 8])).is_ok_and(|p| p.len() == data.len()));
        if !good || key.open(&sealed, &block_aad(&[0; 8])).ok().as_deref() != Some(&data[..]) {
            return Err(format!("{}: what was decrypted differs from what was encrypted", cipher.name()));
        }
        println!("{}	{}	{enc:.0}	{dec:.0}", cipher.id(), cipher.name());
        std::io::stdout().flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// One block through the cipher built exactly as `sloot` builds it (published known answers).
    fn kat<C: BlockEncrypt + BlockSizeUser<BlockSize = U16>>(c: C, pt: &str, ct: &str) {
        let mut b = hex(pt);
        c.encrypt_block(GenericArray::from_mut_slice(&mut b));
        assert_eq!(b, hex(ct));
    }

    #[test]
    fn known_answers() {
        // Twofish paper, 256-bit key
        kat(twofish256(&hex("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF")), "00000000000000000000000000000000", "37527BE0052334B89F0CFCCAE87CFA20");
        // RFC 3713, Camellia-256
        kat(camellia256(&hex("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff")), "0123456789abcdeffedcba9876543210", "9acc237dff16d76c20ef7c919e3a7509");
        // NESSIE Serpent-256, set 1 vector 0 (also in the serpent crate's test data)
        let mut k = [0u8; 32];
        k[0] = 0x80;
        kat(serpent256(&k), "00000000000000000000000000000000", "A223AA1288463C0E2BE38EBD825616C0");
        // Threefish-512, zero key / tweak / block (Skein reference): the first keystream block with a zero nonce
        let mut ks = [0u8; 64];
        threefish_ctr(&[0u8; 64], &[0u8; 32], &mut ks);
        assert_eq!(ks.to_vec(), hex("B1A2BBC6EF6025BC 40EB3822161F36E3 75D1BB0AEE3186FB D19E47C5D479947B 7BC2F8586E35F0CF F7E7F03084B0B7B1 F1AB3961A580A3E9 7EB41EA14A6D7BBE"));
    }

    /// GCM over a 256-bit cipher uses the whole key: changing any of the last 16 key bytes changes the output (a
    /// 128-bit key schedule would not).
    #[test]
    fn full_key_used() {
        for c in [Cipher::Aes256, Cipher::Twofish, Cipher::Serpent, Cipher::Camellia, Cipher::Threefish, Cipher::XChaCha] {
            let p = Params::new(c, (64, 1), false);
            let k = Key::derive(&p, b"pw").unwrap();
            let s = k.seal(b"some secret bytes", b"a");
            for i in 16..32 {
                let mut k2 = Key { params: p.clone(), k: k.k };
                let j = if c == Cipher::XChaCha { 32 + i } else { i };
                k2.k[j] ^= 1;
                assert!(k2.open(&s, b"a").is_err(), "{c:?}: key byte {j} unused");
            }
        }
    }

    #[test]
    fn round_trip_all_ciphers() {
        let long: Vec<u8> = (0..100_003u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
        for c in ALL {
            let p = Params::new(c, (64, 1), false);
            let k = Key::derive(&p, b"pw").unwrap();
            for msg in [&b""[..], b"hello world", &long] {
                let s = k.seal(msg, b"a");
                assert_eq!(k.open(&s, b"a").unwrap(), msg);
                assert!(k.open(&s, b"b").is_err());
                // any changed byte (first, middle, last) and a truncation are refused
                for at in [0, s.len() / 2, s.len() - 1] {
                    let mut t = s.clone();
                    t[at] ^= 0x40;
                    assert!(k.open(&t, b"a").is_err(), "{c:?} byte {at}");
                }
                assert!(k.open(&s[..s.len() - 1], b"a").is_err());
                assert!(k.open(&[], b"a").is_err());
                // fresh nonces: sealing twice gives different bytes
                assert_ne!(k.seal(msg, b"a"), s);
            }
            let k2 = Key::derive(&p, b"pX").unwrap();
            assert!(k2.open(&k.seal(b"hello world", b"a"), b"a").is_err());
            let mut o = Vec::new();
            p.ser(&mut o);
            assert_eq!(Params::de(&mut crate::container::Rd::new(&o)).unwrap(), p);
            assert_eq!(Cipher::parse(c.id()), Some(c));
            assert!(!c.name().contains(','));
        }
        assert_eq!(Cipher::parse("aes128"), None);
    }
}
