//! Match model: follows the last occurrence of the current context (hash of the last `minlen` bytes) and
//! predicts the next bit from it, with a confidence by match length.

use super::*;
/// Exp 200: a match pointer into the other gang members' text.
const FOREIGN: usize = 1 << 62;
/// Stencil: the shortest match that, on a mismatch inside a variable field (number / word), tries to skip the field.
const STENCIL_MIN: usize = 4;

/// Exp 200: every gang member's text up to the last round with one match table (the match model's own hash).
pub(crate) struct SharedText {
    d: std::cell::UnsafeCell<(Vec<u8>, Vec<u32>)>,
    minlen: usize,
    mask: usize,
}
// SAFETY: written by one thread during a gang merge phase (all members parked), read only while coding
unsafe impl Sync for SharedText {}
// SAFETY: as above
unsafe impl Send for SharedText {}

impl SharedText {
    #[inline(always)]
    fn get(&self) -> &(Vec<u8>, Vec<u32>) {
        // SAFETY: see the type
        unsafe { &*self.d.get() }
    }

    /// Append `chunk` and index every position after `minlen` bytes (as `byte_update` indexes its own).
    ///
    /// # Safety
    /// No member codes (reads) while this runs, and only one thread runs it.
    pub(crate) unsafe fn add(&self, chunk: &[u8]) {
        // SAFETY: the caller's contract
        let (fb, ft) = unsafe { &mut *self.d.get() };
        let from = fb.len();
        fb.extend_from_slice(chunk);
        let start = (from + 1).max(self.minlen);
        let last = fb.len();
        if start > last {
            return;
        }
        let minlen = self.minlen;
        let mask = self.mask;
        let fbp = fb.as_ptr();
        let ftp = ft.as_mut_ptr();
        // Batch-hash 16 positions at a time and prefetch ft[h] so DRAM write-allocate misses overlap
        let mut hs = [0usize; 16];
        let mut end = start;
        while end <= last {
            let cnt = (last - end + 1).min(16);
            for j in 0..cnt {
                let e = end + j;
                let mut h: u32 = 0;
                for k in (e - minlen)..e {
                    h = (h ^ (*fbp.add(k) as u32)).wrapping_mul(0x2F0F_3A6D).rotate_left(11);
                }
                let idx = (hash3(h, 0x51, 0) as usize) & mask;
                hs[j] = idx;
                crate::cm::prefetch(ftp.add(idx) as *const u8);
            }
            for j in 0..cnt {
                *ftp.add(hs[j]) = (end + j) as u32;
            }
            end += cnt;
        }
    }
}
#[derive(Clone)]
pub(crate) struct MatchModel {
    minlen: usize,
    saved: usize,
    recd: bool, // following a recovered match (own probability map)
    ht: Vec<u32>,
    mask: usize,
    ptr: usize,
    len: usize,
    expected: u32,
    pub(crate) bit: u32,
    pub(crate) active: bool,
    sm: StateMap,
    // extended inputs: the predicted byte as context for its own reliability, and after a mismatch inside a byte,
    // for the remaining bits (which byte comes instead of the predicted one)
    sm2: StateMap, // [expected byte][bit position][previous byte]
    sm3: StateMap, // [expected byte][partial byte c0], after a mismatch in this byte
    dexp: u32,     // expected byte | 256 after a mismatch in the current byte, else 0
    u2: bool,
    u3: bool,
    // Stencil: on a mismatch inside a variable field (number / word) skip the rest of the field in the old text,
    // wait for the field to end in the new text, and resume if both continue with the same delimiter.
    smiss: bool,
    gap: bool,
    gkind: u8,
    gq: usize,
    glen: usize,
    foreign: Option<std::sync::Arc<SharedText>>, // exp 200: the other gang members' text
}

#[inline(always)]
fn kind(c: u8) -> u8 {
    match c {
        b'0'..=b'9' | b',' => 1,
        b'a'..=b'z' | b'A'..=b'Z' | 0x80..=0xff => 2,
        _ => 0,
    }
}

impl MatchModel {
    pub(crate) fn new(bits: u8) -> Self {
        Self::with_min(bits, MINLEN)
    }

    pub(crate) fn with_min(bits: u8, minlen: usize) -> Self {
        MatchModel {
            minlen,
            saved: 0,
            recd: false,
            ht: vec![0; 1 << bits],
            mask: (1 << bits) - 1,
            ptr: 0,
            len: 0,
            expected: 0,
            bit: 0,
            active: false,
            sm: StateMap::new(64 * 4, 1023),
            sm2: StateMap::new(256 * 8 * 256, 1023),
            sm3: StateMap::new(256 * 256, 1023),
            dexp: 0,
            u2: false,
            u3: false,
            smiss: false,
            gap: false,
            gkind: 0,
            gq: 0,
            glen: 0,
            foreign: None,
        }
    }

    /// Exp 200: a shared text for gang members built like this one.
    pub(crate) fn new_shared(&self) -> std::sync::Arc<SharedText> {
        std::sync::Arc::new(SharedText { d: std::cell::UnsafeCell::new((Vec::new(), vec![0; self.mask + 1])), minlen: self.minlen, mask: self.mask })
    }

    pub(crate) fn set_shared(&mut self, s: std::sync::Arc<SharedText>) {
        self.foreign = Some(s);
    }

    /// The byte at match pointer `i` (own history or the shared text).
    #[inline(always)]
    fn at(&self, buf: &[u8], i: usize) -> u8 {
        if i & FOREIGN != 0 { self.foreign.as_ref().unwrap().get().0[i ^ FOREIGN] } else { buf[i] }
    }

    pub(crate) fn byte_update(&mut self, buf: &[u8]) {
        self.dexp = 0;
        let pos = buf.len();
        if self.smiss {
            self.smiss = false;
            let a = buf[pos - 1];
            let (ko, ka) = (kind(buf[self.ptr]), kind(a));
            let mut q = self.ptr;
            if ko != 0 {
                while q < pos - 1 && kind(buf[q]) == ko {
                    q += 1;
                }
            }
            if ka != 0 {
                if ko == 0 || ko == ka {
                    self.gap = true;
                    self.gkind = ka;
                    self.gq = q;
                    self.glen = 0;
                }
            } else if ko != 0 && q < pos - 1 && buf[q] == a {
                self.ptr = q + 1;
                self.len = (self.saved >> 1).max(1);
                self.recd = true;
            }
        } else if self.gap {
            let a = buf[pos - 1];
            if kind(a) == self.gkind {
                self.glen += 1;
                if self.glen > 24 {
                    self.gap = false;
                }
            } else {
                self.gap = false;
                if self.gq < pos - 1 && buf[self.gq] == a {
                    self.ptr = self.gq + 1;
                    self.len = (self.saved >> 1).max(1);
                    self.recd = true;
                }
            }
        } else if self.len > 0 {
            if self.at(buf, self.ptr) == buf[pos - 1] {
                self.len += 1;
                self.ptr += 1;
                if self.ptr & FOREIGN != 0 && self.ptr ^ FOREIGN >= self.foreign.as_ref().unwrap().get().0.len() {
                    self.len = 0;
                }
            } else {
                self.len = 0;
            }
        }
        if pos >= self.minlen {
            let mut h: u32 = 0;
            for &b in &buf[pos - self.minlen..pos] {
                h = (h ^ b as u32).wrapping_mul(0x2F0F_3A6D).rotate_left(11);
            }
            let h = (hash3(h, 0x51, 0) as usize) & self.mask;
            if self.len == 0 {
                let cand = unsafe { *self.ht.get_unchecked(h) } as usize;
                if cand > 0 {
                    let lim = 65535usize.min(cand);
                    let mut l = 0usize;
                    let bp = buf.as_ptr();
                    unsafe {
                        while l + 8 <= lim {
                            let a = (bp.add(cand - l - 8) as *const u64).read_unaligned().to_le();
                            let b = (bp.add(pos - l - 8) as *const u64).read_unaligned().to_le();
                            let x = a ^ b;
                            if x != 0 {
                                l += (x.leading_zeros() >> 3) as usize;
                                break;
                            }
                            l += 8;
                        }
                        while l < lim && *bp.add(cand - 1 - l) == *bp.add(pos - 1 - l) {
                            l += 1;
                        }
                    }
                    if l >= self.minlen {
                        self.gap = false;
                        self.len = l;
                        self.ptr = cand;
                        self.recd = false;
                    }
                }
            }
            // exp 200: nothing in the own history: the other members' text, the same way
            if self.len == 0 {
                if let Some(s) = &self.foreign {
                    let (fb, ft) = s.get();
                    let cand = unsafe { *ft.get_unchecked(h) } as usize;
                    if cand > 0 && cand < fb.len() {
                        let lim = 65535usize.min(cand).min(pos);
                        let mut l = 0usize;
                        let fp = fb.as_ptr();
                        let bp = buf.as_ptr();
                        unsafe {
                            while l + 8 <= lim {
                                let a = (fp.add(cand - l - 8) as *const u64).read_unaligned().to_le();
                                let b = (bp.add(pos - l - 8) as *const u64).read_unaligned().to_le();
                                let x = a ^ b;
                                if x != 0 {
                                    l += (x.leading_zeros() >> 3) as usize;
                                    break;
                                }
                                l += 8;
                            }
                            while l < lim && *fp.add(cand - 1 - l) == *bp.add(pos - 1 - l) {
                                l += 1;
                            }
                        }
                        if l >= self.minlen {
                            self.gap = false;
                            self.len = l;
                            self.ptr = FOREIGN | cand;
                            self.recd = false;
                        }
                    }
                }
            }
            unsafe { *self.ht.get_unchecked_mut(h) = pos as u32 };
        }
        if self.len > 0 {
            self.expected = self.at(buf, self.ptr) as u32 | 256;
        }
    }

    pub(crate) fn len_bucket(&self) -> usize {
        match self.len {
            0 => 0,
            l if l < 16 => l,
            l if l < 32 => 16 + ((l - 16) >> 2),
            l if l < 64 => 20 + ((l - 32) >> 3),
            l if l < 512 => 24 + ((l - 64) >> 6).min(6),
            _ => 31,
        }
    }

    /// Prefetch `sm2` (2 MiB) / `sm3` (256 KiB) ahead of `predict()` so L3 latency overlaps with `ctxin`.
    #[inline(always)]
    pub(crate) fn prefetch(&self, c0: u32, bp: u32, c1: u32) {
        if self.len > 0 && (self.expected >> (8 - bp)) == c0 {
            self.sm2.prefetch(((self.expected & 0xff) as usize) << 11 | (bp as usize) << 8 | (c1 & 0xff) as usize);
        }
        if self.dexp != 0 {
            self.sm3.prefetch(((self.dexp & 0xff) as usize) << 8 | c0 as usize);
        }
    }

    /// Inputs for the next bit: c0 = partial byte with leading 1, bp = bits done.
    pub(crate) fn predict(&mut self, m: &mut Mixer, c0: u32, bp: u32, c1: u32) {
        self.active = self.len > 0 && (self.expected >> (8 - bp)) == c0;
        if self.active {
            self.bit = (self.expected >> (7 - bp)) & 1;
            let p = self.sm.p(self.len_bucket() * 2 + self.bit as usize + self.recd as usize * 128);
            let st = stretch(p);
            m.add(st);
            let conf = (self.len.min(32) as i32) * 32;
            m.add(if self.bit == 1 { conf } else { -conf });
        } else {
            self.sm.p(0);
            m.add(0);
            m.add(0);
        }
        self.u2 = self.active;
        if self.active {
            let p = self.sm2.p(((self.expected & 0xff) as usize) << 11 | (bp as usize) << 8 | (c1 & 0xff) as usize);
            m.add(stretch(p));
            m.add((p - 2048) >> 3);
            let ll = ((self.len as u32 + 1).ilog2() as i32) << 6;
            m.add(if self.bit == 1 { ll } else { -ll });
        } else {
            m.add(0);
            m.add(0);
            m.add(0);
        }
        self.u3 = self.dexp != 0;
        if self.u3 {
            let p = self.sm3.p(((self.dexp & 0xff) as usize) << 8 | c0 as usize);
            m.add(stretch(p));
            m.add((p - 2048) >> 3);
        } else {
            m.add(0);
            m.add(0);
        }
    }

    /// Predicted next byte | 256 while a match is active, else 0.
    pub(crate) fn expected_byte(&self) -> u32 {
        if self.len > 0 { self.expected & 0x1ff } else { 0 }
    }

    /// Match length so far (bytes).
    pub(crate) fn length(&self) -> usize {
        self.len
    }

    /// Cruise mode: sets `active` / `bit` for the next bit like `predict`, without the mixer inputs.
    pub(crate) fn peek(&mut self, c0: u32, bp: u32) -> bool {
        self.active = self.len > 0 && (self.expected >> (8 - bp)) == c0;
        if self.active {
            self.bit = (self.expected >> (7 - bp)) & 1;
        }
        self.active
    }

    pub(crate) fn update(&mut self, y: u32) {
        self.sm.update(y);
        if self.u2 {
            self.sm2.update(y);
        }
        if self.u3 {
            self.sm3.update(y);
        }
        self.update_len(y);
    }

    /// Match bookkeeping after bit y (no probability update).
    pub(crate) fn update_len(&mut self, y: u32) {
        if self.active && self.bit != y {
            self.dexp = self.expected | 256;
            if self.ptr & FOREIGN == 0 && self.len >= STENCIL_MIN {
                self.smiss = true;
                self.saved = self.len;
            }
            self.len = 0;
        }
    }
}

impl crate::cm::snap::Snap for MatchModel {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        crate::snap_fields!(self, s, minlen, saved, recd, smiss, gap, gkind, gq, glen, ht, mask, ptr, len, expected, bit, active, sm, sm2, sm3, dexp, u2, u3);
    }
}
