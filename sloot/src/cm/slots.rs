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
    run: [[u8; 17]; 2],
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
let thin = vec![0u16; 1usize << (bucket_bits + THIN)];
        let tmask = thin.len().wrapping_sub(1);
        SlotTable { t: vec![[0u8; 16]; (4 << bucket_bits) + NSCR], mask: (1 << bucket_bits) - 1, thin, tmask, pend: vec![Pend::default(); NSCR], run, sbase: 4 << bucket_bits, gang: None }
    }

    /// A gang member's view of the shared table `sh` (2^bucket_bits buckets): `cap` overlay entries (the most
    /// lookups of one chunk), `regions` merge regions.
    pub fn gang_new(sh: *mut [u8; 16], bucket_bits: u32, cap: usize, regions: usize) -> Self {
        let mbits = (usize::BITS - (cap * 2).leading_zeros()).max(8);
        let g = Gang { sh: sh as usize, base: vec![[0u8; 16]; cap], key: vec![0; cap], map: vec![0; 1 << mbits], mpos: vec![0; cap], mbits, n: 0, bins: vec![Vec::new(); regions], bbits: bucket_bits };
        SlotTable { t: vec![[0u8; 16]; cap], mask: (1 << bucket_bits) - 1, thin: Vec::new(), tmask: 0, pend: Vec::new(), run: [[0u8; 17]; 2], sbase: 0, gang: Some(Box::new(g)) }
    }

    #[inline(always)]
    fn gang_find(&mut self, h: u32, x: u32) -> usize {
        let chk = (h >> 24) as u8;
        let b = self.bucket(h, x);
        let g = self.gang.as_mut().unwrap();
        let key = (b >> 2) as u32;
        let mm = (1usize << g.mbits) - 1;
        let mut pos = ((key ^ (chk as u32) << 24).wrapping_mul(0x9E37_79B1) >> (32 - g.mbits)) as usize;
        loop {
            let e = g.map[pos];
            if e == 0 {
                break;
            }
            let i = e as usize - 1;
            if g.key[i] == key && self.t[i][0] == chk {
                return i;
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
        }
        self.t[idx] = s;
        g.base[idx] = s;
        g.key[idx] = key;
        if g.n < self.t.len() {
            g.map[pos] = idx as u32 + 1;
            g.mpos[idx] = pos as u32;
            g.n += 1;
        }
        idx
    }

    /// End of a chunk: the changed overlay entries are sorted into the table regions.
    pub fn gang_bin(&mut self) {
        let g = self.gang.as_mut().unwrap();
        let regions = g.bins.len();
        for i in 0..g.n {
            if self.t[i] != g.base[i] {
                let r = (g.key[i] as usize * regions) >> g.bbits;
                g.bins[r].push(i as u32);
            }
        }
    }

    /// Merge every member's entries of region `r` into the shared table.
    /// Safety: all members are parked after `gang_bin`; no two threads merge the same region.
    pub unsafe fn gang_merge(members: &[*const SlotTable], r: usize) {
        for &m in members {
            let m = &*m;
            let g = m.gang.as_ref().unwrap();
            let sh = g.sh as *mut [u8; 16];
            let bin = &g.bins[r];
            for (k, &i) in bin.iter().enumerate() {
                if let Some(&j) = bin.get(k + 8) {
                    prefetch(sh.add((g.key[j as usize] as usize) << 2) as *const u8);
                }
                let i = i as usize;
                let (e, bs) = (m.t[i], g.base[i]);
                let p = sh.add((g.key[i] as usize) << 2);
                let mut at = 4;
                for j in 0..4 {
                    if (*p.add(j))[0] == e[0] {
                        at = j;
                        break;
                    }
                }
                if at < 4 {
                    let d = &mut *p.add(at);
                    for q in 1..16 {
                        if e[q] != bs[q] {
                            d[q] = e[q];
                        }
                    }
                } else {
                    let (mut best, mut bp) = (0, u32::MAX);
                    for j in 0..4 {
                        let pr = priority((*p.add(j))[1]);
                        if pr < bp {
                            bp = pr;
                            best = j;
                        }
                    }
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

    /// Lookup for context number i (one live slot per context): the fat table first, then the thin tier.
    #[inline(always)]
    pub fn find_i(&mut self, h: u32, x: u32, i: usize) -> usize {
        if self.thin.is_empty() || i >= NSCR {
            return self.find(h, x);
        }
        self.commit(i);
        let chk = (h >> 24) as u8;
        let b = self.bucket(h, x);
        for k in 0..4 {
            if self.t[b + k][0] == chk {
                return b + k;
            }
        }
        let th = hash3(h, x, 0x7f1);
        let tb = (th as usize & self.tmask) & !7;
        let tchk = (th >> 20) as u16 >> CB;
        let sidx = self.sbase + i;
        let mut p = Pend { active: true, known: false, tix: tb, tchk, nib: 0, cnt: 0, h, x, pre: [0u8; 16] };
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
            p.pre = expand(&self.run, p.nib, p.cnt);
        }
        self.t[sidx] = p.pre;
        self.pend[i] = p;
        sidx
    }

    /// Write context i's scratch slot back: bump the thin count, create a thin entry, or promote to a fat slot.
    #[inline(always)]
    fn commit(&mut self, i: usize) {
        let p = self.pend[i];
        if !p.active {
            return;
        }
        self.pend[i].active = false;
        let s = self.t[self.sbase + i];
        if p.known && self.thin[p.tix] == (p.tchk << (4 + CB) | (p.nib as u16) << CB | p.cnt as u16) {
            if s == expand(&self.run, p.nib, p.cnt) {
                return;
            }
            if s == expand(&self.run, p.nib, p.cnt + 1) {
                if (p.cnt as u16) < CM {
                    self.thin[p.tix] += 1;
                }
                return;
            }
            self.thin[p.tix] = 0;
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
            if s == expand(&self.run, nib, 1) {
                let tb = p.tix & !7;
                let (mut best, mut bc) = (tb, 99u16);
                for k in 0..8 {
                    let e = self.thin[tb + k];
                    let c = if e == 0 { 0 } else { e & CM };
                    if c < bc {
                        bc = c;
                        best = tb + k;
                    }
                }
                self.thin[best] = p.tchk << (4 + CB) | (nib as u16) << CB | 1;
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
        for i in 0..4 {
            if self.t[b + i][0] == chk {
                return b + i;
            }
        }
        let mut best = b;
        let mut bp = u32::MAX;
        for i in 0..4 {
            let p = priority(self.t[b + i][1]);
            if p < bp {
                bp = p;
                best = b + i;
            }
        }
        self.t[best] = [0u8; 16];
        self.t[best][0] = chk;
        best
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
            prefetch(unsafe { (g.sh as *const [u8; 16]).add(b) } as *const u8);
            return;
        }
        prefetch(self.t[b..].as_ptr() as *const u8);
        if !self.thin.is_empty() {
            let th = hash3(h, x, 0x7f1);
            prefetch(self.thin[(th as usize & self.tmask) & !7..].as_ptr() as *const u8);
        }
    }

    /// The slots as bytes (slot k at 16 k), for gathers.
    #[inline(always)]
    pub fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.t.as_ptr() as *const u8, self.t.len() * 16) }
    }

    #[inline(always)]
    pub fn get(&mut self, slot: usize, i: usize) -> &mut u8 {
        &mut self.t[slot][i]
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
