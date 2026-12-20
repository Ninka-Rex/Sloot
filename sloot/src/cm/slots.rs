//! Hashed slot table holding bit-history states per context, plus the hash and prefetch helpers.

use super::state::{next, priority};

/// Hash table of 16-byte slots: [checksum, 15 bit-history states for one nibble], 4 slots per bucket.
#[derive(Clone)]
pub struct SlotTable {
    t: Vec<[u8; 16]>,
    mask: usize,
    /// Thin tier: contexts that have only ever seen one nibble live in 2-byte entries
    /// [check 8 | nibble 4 | count 4], 8 per bucket; they move to a 16-byte slot when a second nibble shows up or
    /// the count passes 15. A thin context is expanded into a per-context scratch slot for the nibble being coded.
    thin: Vec<u16>,
    tmask: usize,
    pend: Vec<Pend>,
    exp_lut: Box<[[[u8; 16]; 17]; 16]>,
    sbase: usize,
    /// Gang mode (exp 052): `t` is this member's private overlay, the real table is shared.
    gang: Option<Box<Gang>>,
}

/// Gang mode: several predictors code pieces of one stream in lock step and share one slot table. During a chunk
/// the shared table is read-only: a slot is copied into the member's overlay at its first lookup and updated there.
/// Between chunks (all members parked) the changed slots are merged back, each table region by one thread, the
/// members' entries in member order, so the result does not depend on timing.
#[derive(Clone)]
struct Gang {
    sh: usize, // *mut [u8; 16]: the shared table
    base: Vec<[u8; 16]>, // the slot as it was copied (the merge writes only the states that changed)
    key: Vec<u32>,       // bucket number of each overlay entry
    map: Vec<u32>,       // open-addressed (bucket, check) -> overlay entry + 1
    mpos: Vec<u32>,
    mbits: u32,
    n: usize,
    bins: Vec<Vec<u32>>, // changed entries per table region
    bbits: u32,
}

#[derive(Clone, Copy, Default)]
struct Pend {
    active: bool,
    known: bool,
    tix: usize,
    tchk: u16,
    nib: u8,
    cnt: u8,
    h: u32,
    x: u32,
    pre: [u8; 16],
}

const NSCR: usize = 256;
/// Count bits of a thin entry (its check is the other 12 - CB), and the count cap. A thin context at the cap stays thin.
const CB: u32 = 3;
const CM: u16 = (1 << CB) - 1;

#[inline(always)]
fn expand(run: &[[u8; 17]; 2], nib: u8, cnt: u8) -> [u8; 16] {
    let mut s = [0u8; 16];
    let mut idx = 1usize;
    for d in 0..4 {
        let b = (nib >> (3 - d) & 1) as usize;
        s[idx] = run[b][cnt as usize];
        idx = idx * 2 + b;
    }
    s
}

impl SlotTable {
    pub fn new(bucket_bits: u32) -> Self {
        // thin slots: 2^(bucket_bits + THIN) of them, a quarter of the table again
        const THIN: u32 = 3;
        let mut run = [[0u8; 17]; 2];
        for b in 0..2 {
            for n in 1..17 {
                run[b][n] = next(run[b][n - 1], b as u32);
            }
        }
        let mut exp_lut = Box::new([[[0u8; 16]; 17]; 16]);
        for nib in 0..16 {
            for cnt in 0..17 {
                exp_lut[nib][cnt] = expand(&run, nib as u8, cnt as u8);
            }
        }
        let thin = vec![0u16; 1usize << (bucket_bits + THIN)];
        let tmask = thin.len().wrapping_sub(1);
        SlotTable { t: vec![[0u8; 16]; (4 << bucket_bits) + NSCR], mask: (1 << bucket_bits) - 1, thin, tmask, pend: vec![Pend::default(); NSCR], exp_lut, sbase: 4 << bucket_bits, gang: None }
    }

    /// A gang member's view of the shared table `sh` (2^bucket_bits buckets): `cap` overlay entries (the most
    /// lookups of one chunk), `regions` merge regions.
    pub fn gang_new(sh: *mut [u8; 16], bucket_bits: u32, cap: usize, regions: usize) -> Self {
        let mbits = (usize::BITS - (cap * 2).leading_zeros()).max(8);
        let g = Gang { sh: sh as usize, base: vec![[0u8; 16]; cap], key: vec![0; cap], map: vec![0; 1 << mbits], mpos: vec![0; cap], mbits, n: 0, bins: vec![Vec::new(); regions], bbits: bucket_bits };
        SlotTable { t: vec![[0u8; 16]; cap], mask: (1 << bucket_bits) - 1, thin: Vec::new(), tmask: 0, pend: Vec::new(), exp_lut: Box::new([[[0u8; 16]; 17]; 16]), sbase: 0, gang: Some(Box::new(g)) }
    }

    #[inline(always)]
    fn gang_find(&mut self, h: u32, x: u32) -> usize {
        let chk = (h >> 24) as u8;
        let b = self.bucket(h, x);
        let g = self.gang.as_mut().unwrap();
        let key = (b >> 2) as u32;
        let mm = (1usize << g.mbits) - 1;
        let mut pos = ((key ^ (chk as u32) << 24).wrapping_mul(0x9E37_79B1) >> (32 - g.mbits)) as usize;
        let tag = (chk as u32) << 24;
        loop {
            // SAFETY: pos is masked by mm = g.map.len() - 1
            let e = unsafe { *g.map.get_unchecked(pos) };
            if e == 0 {
                break;
            }
            if (e & 0xFF00_0000) == tag {
                let i = (e & 0x00FF_FFFF) as usize - 1;
                if unsafe { *g.key.get_unchecked(i) } == key {
                    return i;
                }
            }
            pos = (pos + 1) & mm;
        }
        // overlay full (cannot happen with cap = lookups per chunk): the last entry is reused
        let idx = g.n.min(self.t.len() - 1);
        let mut s = [0u8; 16];
        s[0] = chk;
        unsafe {
            let p = (g.sh as *const [u8; 16]).add(b);
            for j in 0..4 {
                if (*p.add(j))[0] == chk {
                    s = *p.add(j);
                    break;
                }
            }
            *self.t.get_unchecked_mut(idx) = s;
            *g.base.get_unchecked_mut(idx) = s;
            *g.key.get_unchecked_mut(idx) = key;
        }
        if g.n < self.t.len() && g.n < 0x00FF_FFFE {
            unsafe {
                *g.map.get_unchecked_mut(pos) = tag | (idx as u32 + 1);
                *g.mpos.get_unchecked_mut(idx) = pos as u32;
            }
            g.n += 1;
        }
        idx
    }

    /// End of a chunk: the changed overlay entries are sorted into the table regions.
    pub fn gang_bin(&mut self) {
        let g = self.gang.as_mut().unwrap();
        let regions = g.bins.len();
        let bbits = g.bbits;
        let t = &self.t;
        let base = &g.base;
        let key = &g.key;
        for i in 0..g.n {
            // SAFETY: i < g.n <= t.len() == base.len() == key.len()
            let (ti, bi) = unsafe { (*t.get_unchecked(i), *base.get_unchecked(i)) };
            if u128::from_ne_bytes(ti) != u128::from_ne_bytes(bi) {
                let r = (unsafe { *key.get_unchecked(i) } as usize * regions) >> bbits;
                g.bins[r].push(i as u32);
            }
        }
    }

    /// Merge every member's entries of region `r` into the shared table.
    /// Safety: all members are parked after `gang_bin`; no two threads merge the same region.
    pub unsafe fn gang_merge(members: &[*const SlotTable], r: usize) {
        #[cfg(target_arch = "x86_64")]
        let keep0 = std::arch::x86_64::_mm_setr_epi8(-1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        for &m in members {
            let m = &*m;
            let g = m.gang.as_ref().unwrap();
            let sh = g.sh as *mut [u8; 16];
            let bin = &g.bins[r];
            let bp = bin.as_ptr();
            let blen = bin.len();
            let kp = g.key.as_ptr();
            let tp = m.t.as_ptr();
            let basep = g.base.as_ptr();
            for k in 0..blen {
                if k + 32 < blen {
                    let j = *bp.add(k + 32) as usize;
                    prefetch(kp.add(j) as *const u8);
                    prefetch(tp.add(j) as *const u8);
                    prefetch(basep.add(j) as *const u8);
                }
                if k + 16 < blen {
                    let j = *bp.add(k + 16) as usize;
                    prefetch(sh.add((*kp.add(j) as usize) << 2) as *const u8);
                }
                let i = *bp.add(k) as usize;
                let (e, bs) = (*tp.add(i), *basep.add(i));
                let p = sh.add((*kp.add(i) as usize) << 2);
                let chk = e[0];
                let at = if (*p)[0] == chk {
                    0
                } else if (*p.add(1))[0] == chk {
                    1
                } else if (*p.add(2))[0] == chk {
                    2
                } else if (*p.add(3))[0] == chk {
                    3
                } else {
                    4
                };
                if at < 4 {
                    let d = &mut *p.add(at);
                    #[cfg(target_arch = "x86_64")]
                    {
                        use std::arch::x86_64::*;
                        let ve = _mm_loadu_si128(e.as_ptr() as *const __m128i);
                        let vbs = _mm_loadu_si128(bs.as_ptr() as *const __m128i);
                        let vd = _mm_loadu_si128(d.as_ptr() as *const __m128i);
                        // keep byte 0 from d; for bytes 1..15 take e where e != bs else d
                        let eq = _mm_or_si128(_mm_cmpeq_epi8(ve, vbs), keep0);
                        let merged = _mm_or_si128(_mm_and_si128(eq, vd), _mm_andnot_si128(eq, ve));
                        _mm_storeu_si128(d.as_mut_ptr() as *mut __m128i, merged);
                    }
                    #[cfg(not(target_arch = "x86_64"))]
                    for q in 1..16 {
                        if e[q] != bs[q] {
                            d[q] = e[q];
                        }
                    }
                } else {
                    let p0 = priority((*p)[1]);
                    let p1 = priority((*p.add(1))[1]);
                    let p2 = priority((*p.add(2))[1]);
                    let p3 = priority((*p.add(3))[1]);
                    let (mut best, mut bpv) = (0, p0);
                    if p1 < bpv { bpv = p1; best = 1; }
                    if p2 < bpv { bpv = p2; best = 2; }
                    if p3 < bpv { best = 3; }
                    *p.add(best) = e;
                }
            }
        }
    }

    /// Start of the next chunk: the overlay is emptied.
    pub fn gang_reset(&mut self) {
        let g = self.gang.as_mut().unwrap();
        for i in 0..g.n {
            g.map[g.mpos[i] as usize] = 0;
        }
        g.n = 0;
        for b in g.bins.iter_mut() {
            b.clear();
        }
    }

    #[inline(always)]
    pub fn is_gang(&self) -> bool {
        self.thin.is_empty()
    }

    /// Lookup for context number i (one live slot per context): the fat table first, then the thin tier.
    #[inline(always)]
    pub fn find_i(&mut self, h: u32, x: u32, i: usize) -> usize {
        if self.thin.is_empty() || i >= NSCR {
            return self.find(h, x);
        }
        self.commit(i);
        let chk = (h >> 24) as u8;
        let b = self.bucket(h, x);
        // SAFETY: b + 3 < 4 << bucket_bits <= self.t.len()
        unsafe {
            let tp = self.t.as_ptr().add(b);
            if (*tp)[0] == chk {
                return b;
            }
            if (*tp.add(1))[0] == chk {
                return b + 1;
            }
            if (*tp.add(2))[0] == chk {
                return b + 2;
            }
            if (*tp.add(3))[0] == chk {
                return b + 3;
            }
        }
        let th = hash3(h, x, 0x7f1);
        let tb = (th as usize & self.tmask) & !7;
        let tchk = (th >> 20) as u16 >> CB;
        let sidx = self.sbase + i;
        let mut p = Pend { active: true, known: false, tix: tb, tchk, nib: 0, cnt: 0, h, x, pre: [0u8; 16] };
        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::x86_64::*;
            unsafe {
                let v = _mm_loadu_si128(self.thin.as_ptr().add(tb) as *const __m128i);
                let nz = _mm_andnot_si128(_mm_cmpeq_epi16(v, _mm_setzero_si128()), _mm_cmpeq_epi16(_mm_srli_epi16::<7>(v), _mm_set1_epi16(tchk as i16)));
                let m = _mm_movemask_epi8(nz) as u32;
                if m != 0 {
                    let k = (m.trailing_zeros() >> 1) as usize;
                    let e = *self.thin.get_unchecked(tb + k);
                    p.known = true;
                    p.tix = tb + k;
                    p.nib = (e >> CB & 15) as u8;
                    p.cnt = (e & CM) as u8;
                }
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        for k in 0..8 {
            let e = self.thin[tb + k];
            if e != 0 && e >> (4 + CB) == tchk {
                p.known = true;
                p.tix = tb + k;
                p.nib = (e >> CB & 15) as u8;
                p.cnt = (e & CM) as u8;
                break;
            }
        }
        if p.known {
            p.pre = self.exp_lut[p.nib as usize][p.cnt as usize];
        }
        unsafe {
            *self.t.get_unchecked_mut(sidx) = p.pre;
            *self.pend.get_unchecked_mut(i) = p;
        }
        sidx
    }

    /// Write context i's scratch slot back: bump the thin count, create a thin entry, or promote to a fat slot.
    #[inline(always)]
    fn commit(&mut self, i: usize) {
        let p = unsafe { *self.pend.get_unchecked(i) };
        if !p.active {
            return;
        }
        unsafe { self.pend.get_unchecked_mut(i).active = false };
        let s = unsafe { *self.t.get_unchecked(self.sbase + i) };
        let su = u128::from_ne_bytes(s);
        if p.known && unsafe { *self.thin.get_unchecked(p.tix) } == (p.tchk << (4 + CB) | (p.nib as u16) << CB | p.cnt as u16) {
            if su == u128::from_ne_bytes(p.pre) {
                return;
            }
            if su == u128::from_ne_bytes(self.exp_lut[p.nib as usize][p.cnt as usize + 1]) {
                if (p.cnt as u16) < CM {
                    unsafe { *self.thin.get_unchecked_mut(p.tix) += 1 };
                }
                return;
            }
            unsafe { *self.thin.get_unchecked_mut(p.tix) = 0 };
        } else {
            if s[1] == 0 {
                return;
            }
            // which nibble was coded: follow the nodes that were touched
            let (mut idx, mut nib) = (1usize, 0u8);
            for _ in 0..4 {
                let b = (super::state::STATES.n1[s[idx] as usize] > 0) as usize;
                nib = nib << 1 | b as u8;
                idx = idx * 2 + b;
            }
            if su == u128::from_ne_bytes(self.exp_lut[nib as usize][1]) {
                let tb = p.tix & !7;
                let (mut best, mut bc) = (tb, 99u16);
                for k in 0..8 {
                    let e = unsafe { *self.thin.get_unchecked(tb + k) };
                    let c = if e == 0 { 0 } else { e & CM };
                    if c < bc {
                        bc = c;
                        best = tb + k;
                    }
                }
                unsafe { *self.thin.get_unchecked_mut(best) = p.tchk << (4 + CB) | (nib as u16) << CB | 1 };
                return;
            }
        }
        let f = self.find(p.h, p.x);
        let chk = self.t[f][0];
        self.t[f] = s;
        self.t[f][0] = chk;
    }

    /// Find or allocate the slot for hash h; returns its index.
    #[inline(always)]
    pub fn find(&mut self, h: u32, x: u32) -> usize {
        if self.gang.is_some() {
            return self.gang_find(h, x);
        }
        let chk = (h >> 24) as u8;
        let b = self.bucket(h, x);
        // SAFETY: b + 3 < 4 << bucket_bits <= self.t.len()
        unsafe {
            let tp = self.t.as_mut_ptr().add(b);
            if (*tp)[0] == chk {
                return b;
            }
            if (*tp.add(1))[0] == chk {
                return b + 1;
            }
            if (*tp.add(2))[0] == chk {
                return b + 2;
            }
            if (*tp.add(3))[0] == chk {
                return b + 3;
            }
            let mut best = 0usize;
            let mut bp = priority((*tp)[1]);
            for i in 1..4 {
                let p = priority((*tp.add(i))[1]);
                if p < bp {
                    bp = p;
                    best = i;
                }
            }
            let dst = &mut *tp.add(best);
            *dst = [0u8; 16];
            dst[0] = chk;
            b + best
        }
    }

    /// First slot of the bucket of hash h; tables over 2^24 buckets take the higher index bits from the second hash
    /// word x (the top 8 bits of h are the slot checksum), smaller ones ignore it.
    #[inline(always)]
    fn bucket(&self, h: u32, x: u32) -> usize {
        ((h as usize & 0xFF_FFFF | (x as usize) << 24) & self.mask) * 4
    }

    #[inline(always)]
    pub fn prefetch(&self, h: u32, x: u32) {
        let b = self.bucket(h, x);
        if let Some(g) = &self.gang {
            let chk = h >> 24;
            let key = (b >> 2) as u32;
            let pos = ((key ^ (chk << 24)).wrapping_mul(0x9E37_79B1) >> (32 - g.mbits)) as usize;
            prefetch(unsafe { g.map.as_ptr().add(pos) } as *const u8);
            prefetch(unsafe { (g.sh as *const [u8; 16]).add(b) } as *const u8);
            return;
        }
        prefetch(self.t[b..].as_ptr() as *const u8);
        if !self.thin.is_empty() {
            let th = hash3(h, x, 0x7f1);
            prefetch(self.thin[(th as usize & self.tmask) & !7..].as_ptr() as *const u8);
        }
    }

    #[inline(always)]
    pub fn prefetch_pend(&self, i: usize) {
        if let Some(p) = self.pend.get(i) {
            if p.active {
                prefetch(self.thin[p.tix..].as_ptr() as *const u8);
            }
        }
    }

    /// The slots as bytes (slot k at 16 k), for gathers.
    #[inline(always)]
    pub fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.t.as_ptr() as *const u8, self.t.len() * 16) }
    }

    #[inline(always)]
    pub fn raw_mut(&mut self) -> &mut [[u8; 16]] {
        &mut self.t
    }
}

#[inline(always)]
pub fn prefetch(p: *const u8) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::x86_64::_mm_prefetch(p as *const i8, std::arch::x86_64::_MM_HINT_T0);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = p;
}

/// Finalizer-quality 32-bit hash of up to three words.
#[inline(always)]
pub fn hash3(a: u32, b: u32, c: u32) -> u32 {
    let mut h = a.wrapping_mul(0x9E37_79B1) ^ b.wrapping_mul(0x85EB_CA77).rotate_left(13) ^ c.wrapping_mul(0xC2B2_AE3D).rotate_left(23);
    h ^= h >> 16;
    h = h.wrapping_mul(0x7FEB_352D);
    h ^= h >> 15;
    h = h.wrapping_mul(0x846C_A68B);
    h ^ (h >> 16)
}

impl crate::cm::snap::Snap for SlotTable {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        // contexts in flight (expanded into scratch slots) are part of the state
        for p in self.pend.iter_mut() {
            let mut a: [u64; 8] = [p.active as u64, p.known as u64, p.tix as u64, p.tchk as u64, p.nib as u64, p.cnt as u64, p.h as u64, p.x as u64];
            crate::cm::snap::Snap::snap(&mut a, s);
            crate::cm::snap::Snap::snap(&mut p.pre, s);
            *p = Pend { active: a[0] != 0, known: a[1] != 0, tix: a[2] as usize, tchk: a[3] as u16, nib: a[4] as u8, cnt: a[5] as u8, h: a[6] as u32, x: a[7] as u32, pre: p.pre };
        }
        crate::snap_fields!(self, s, t, mask, thin);
    }
}
