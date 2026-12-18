//! The PPM byte model inside Ultra's mixer (knob `ppm_mixer`, `PpmIn`): Shkarin-style PPM-II (orders 1..14, information
//! inheritance, binary and secondary escape estimation, full update exclusion) mixed with sparse multi-context
//! predictors (long match, word bigram / trigram / skip, skip byte, document cache). Integer only.


const MAX_ORD: usize = 16;
const NONE: u32 = u32::MAX;
const LEAF_BIT: u32 = 0x8000_0000;
const PPM_BASE_SCALE: u32 = 1 << 18; // 262144: floor=1 wastes <0.1% total mass

/// Precomputed `floor(2^32 / d)` for `d in 1..2048`: bit-exact reciprocal for `num < 2^32`.
static INV32: [u64; 2048] = {
    let mut t = [0u64; 2048];
    let mut d = 1usize;
    while d < 2048 {
        t[d] = (1u64 << 32) / d as u64;
        d += 1;
    }
    t
};

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn ord0_scale_avx2(ord0_freq: &[u32; 256], k0: u32, probs: &mut [u32; 256]) -> u32 {
    use std::arch::x86_64::*;
    let k0v = _mm256_set1_epi32(k0 as i32);
    let one = _mm256_set1_epi32(1);
    let mut totv = _mm256_setzero_si256();
    let mut i = 0usize;
    while i < 256 {
        let f = _mm256_loadu_si256(ord0_freq.as_ptr().add(i) as *const __m256i);
        let pe = _mm256_srli_epi64::<12>(_mm256_mul_epu32(f, k0v));
        let fo = _mm256_srli_epi64::<32>(f);
        let po = _mm256_srli_epi64::<12>(_mm256_mul_epu32(fo, k0v));
        let v = _mm256_max_epu32(_mm256_blend_epi32::<0xAA>(pe, _mm256_slli_epi64::<32>(po)), one);
        _mm256_storeu_si256(probs.as_mut_ptr().add(i) as *mut __m256i, v);
        totv = _mm256_add_epi32(totv, v);
        i += 8;
    }
    let hi = _mm256_extracti128_si256::<1>(totv);
    let lo = _mm256_castsi256_si128(totv);
    let s4 = _mm_add_epi32(lo, hi);
    let s2 = _mm_add_epi32(s4, _mm_srli_si128::<8>(s4));
    let s1 = _mm_add_epi32(s2, _mm_srli_si128::<4>(s2));
    _mm_cvtsi128_si32(s1) as u32
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn prefix_sum_avx2(probs: &[u32; 256], cum: &mut [u32; 257]) {
    use std::arch::x86_64::*;
    cum[0] = 0;
    let mut carry = _mm256_setzero_si256();
    let zero128 = _mm_setzero_si128();
    let mut i = 0usize;
    while i < 256 {
        let v = _mm256_loadu_si256(probs.as_ptr().add(i) as *const __m256i);
        let s1 = _mm256_add_epi32(v, _mm256_slli_si256::<4>(v));
        let s2 = _mm256_add_epi32(s1, _mm256_slli_si256::<8>(s1));
        let lo_sum = _mm_shuffle_epi32::<0xFF>(_mm256_castsi256_si128(s2));
        let hi_add = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(zero128), lo_sum);
        let p = _mm256_add_epi32(_mm256_add_epi32(s2, hi_add), carry);
        _mm256_storeu_si256(cum.as_mut_ptr().add(i + 1) as *mut __m256i, p);
        let p_hi = _mm256_extracti128_si256::<1>(p);
        let last = _mm_shuffle_epi32::<0xFF>(p_hi);
        carry = _mm256_broadcastd_epi32(last);
        i += 8;
    }
}


// ---------------------------------------------------------------------------
// Q8 Fixed-Point Log/Exp LUTs for 100% Deterministic Log-Linear Mixing
// ---------------------------------------------------------------------------

/// `EXP2_Q12[x]` for x in 0..2048 representing `[0.0 .. +8.0)` in steps of `1/256`, scaled by `1 << 12`.
/// Wait: we want negative and positive shifts in Q8 steps `delta` in `[-1024..+1536]` -> factor in Q10 (`1 << 10 = 1024`).
fn init_exp2_lut() -> &'static [u32] {
    static LUT: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();
    LUT.get_or_init(|| {
        (0..=2560)
            .map(|i| {
                let d = (i - 1024) as f64 / 256.0;
                (2.0f64.powf(d) * 1024.0).round().clamp(1.0, 65536.0) as u32
            })
            .collect()
    })
}

// ---------------------------------------------------------------------------
// Compact PPM-II Trie (`Ctx` = 16 B, `State` = 8 B)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
#[repr(C)]
struct Ctx {
    suffix: u32,
    stats_or_succ: u32, // when num_m1 == 0: succ ctx id; else offset in slab
    summ_freq: u16,
    num_m1: u8,   // num_stats - 1 (0 => 1 symbol stored inline)
    one_sym: u8,  // symbol when num_m1 == 0
    one_freq: u8, // freq when num_m1 == 0 (clamped <= 124)
    ord: u8,      // 1..=MAX_ORD
    esc_bias: u8, // escape bias tracker
    cap_cls: u8,  // slab size-class index when num_m1 >= 1
}

#[derive(Clone, Copy)]
#[repr(C)]
struct State {
    sym: u8,
    flags: u8,
    freq: u16,
    succ: u32,
}

const SLAB_SIZES: [usize; 15] = [2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256];

#[inline(always)]
fn size_class(n: usize) -> usize {
    for (i, &s) in SLAB_SIZES.iter().enumerate() {
        if n <= s {
            return i;
        }
    }
    SLAB_SIZES.len() - 1
}

#[derive(Clone)]
struct PpmTrie {
    ctxs: Vec<Ctx>,
    slab: Vec<State>,
    free_lists: [Vec<u32>; 15],
    max_ctxs: usize,
    max_states: usize,
    ord1: [u32; 256],
    ord0_freq: [u32; 256],
    ord0_total: u32,
    // BinSumm: [freq_bucket 0..64][prev_ctx 0..64], Q14 in 1..16383
    bin_summ: [[u16; 64]; 64],
    // Multi-symbol SEE2 escape multiplier `see_mult` (Q8: 256 = 1.0x PPM-C/D baseline esc)
    see_mult: Vec<u16>,
    seen: [u32; 256],
    tick: u32,
    vals: [u32; 256],
    touched: [u8; 256],
    ntouched: usize,
    max_ord: usize,
}

impl PpmTrie {
    fn new(mem_mb: usize, max_ord: usize) -> Self {
        let total_bytes = mem_mb.max(16) << 20;
        let max_ctxs = (total_bytes * 42 / 100 / std::mem::size_of::<Ctx>()).max(65536);
        let max_states = (total_bytes * 58 / 100 / std::mem::size_of::<State>()).max(131072);
        let mut ctxs = Vec::with_capacity(max_ctxs.min(1 << 20));
        let mut ord1 = [0u32; 256];
        for sym in 0..=255u8 {
            let id = ctxs.len() as u32;
            ord1[sym as usize] = id;
            ctxs.push(Ctx {
                suffix: NONE,
                stats_or_succ: NONE,
                summ_freq: 0,
                num_m1: 0,
                one_sym: sym,
                one_freq: 0,
                ord: 1,
                esc_bias: 0,
                cap_cls: 0,
            });
        }
        let mut bin_summ = [[8192u16; 64]; 64];
        for r in 0..64 {
            let init_p = ((12500usize * (r + 2)) / (r + 4) + 2500).min(15800) as u16;
            bin_summ[r].fill(init_p);
        }
        let see_mult = vec![384u16; 1024]; // 1.50 * unmasked_cnt (~0.5 of +3 hit weight per new symbol!)
        Self {
            ctxs,
            slab: Vec::with_capacity(max_states.min(1 << 20)),
            free_lists: std::array::from_fn(|_| Vec::new()),
            max_ctxs,
            max_states,
            ord1,
            ord0_freq: [1u32; 256],
            ord0_total: 256,
            bin_summ,
            see_mult,
            seen: [0u32; 256],
            tick: 1,
            vals: [0u32; 256],
            touched: [0u8; 256],
            ntouched: 0,
            max_ord: max_ord.clamp(2, MAX_ORD),
        }
    }

    #[inline(always)]
    fn alloc_slab(&mut self, cls: usize) -> Option<u32> {
        if let Some(off) = self.free_lists[cls].pop() {
            return Some(off);
        }
        let sz = SLAB_SIZES[cls];
        if self.slab.len() + sz > self.max_states {
            return None;
        }
        let off = self.slab.len() as u32;
        self.slab.resize(
            self.slab.len() + sz,
            State { sym: 0, flags: 0, freq: 0, succ: NONE },
        );
        Some(off)
    }

    #[inline(always)]
    fn free_slab(&mut self, cls: usize, off: u32) {
        self.free_lists[cls].push(off);
    }

    #[inline(always)]
    fn alloc_ctx(&mut self, c: Ctx) -> Option<u32> {
        if self.ctxs.len() >= self.max_ctxs {
            return None;
        }
        let id = self.ctxs.len() as u32;
        self.ctxs.push(c);
        Some(id)
    }

    #[inline(always)]
    fn bin_idx(c: &Ctx, prev_sym: u8) -> (usize, usize) {
        let fb = ((c.one_freq as usize).saturating_sub(1)).min(63);
        let ctx_b = (((c.ord as usize).min(7)) << 3) | ((prev_sym >> 5) as usize);
        (fb, ctx_b)
    }

    #[inline(always)]
    fn see_idx(c: &Ctx, prev_sym: u8) -> usize {
        let nsb = (c.num_m1 as usize).min(31) >> 1; // 0..15 (4 bits)
        let ob = (c.ord as usize).saturating_sub(1).min(3); // 2 bits
        let pb = (prev_sym >> 6) as usize; // 2 bits
        let fb = ((c.summ_freq > ((c.num_m1 as u16 + 1) * 5)) as usize) << 9;
        let esc_b = ((c.esc_bias > 2) as usize) << 4;
        fb | (nsb << 5) | esc_b | (ob << 2) | pb
    }

    #[inline(always)]
    fn ctx_lookup_succ(&self, c_id: u32, sym: u8) -> u32 {
        let c = self.ctxs[c_id as usize];
        if c.num_m1 == 0 {
            if c.one_freq > 0 && c.one_sym == sym { c.stats_or_succ } else { NONE }
        } else {
            let n = c.num_m1 as usize + 1;
            let off = c.stats_or_succ as usize;
            for st in &self.slab[off..off + n] {
                if st.sym == sym {
                    return st.succ;
                }
            }
            NONE
        }
    }

    #[inline(always)]
    fn ctx_set_succ(&mut self, c_id: u32, sym: u8, succ: u32) {
        let c = self.ctxs[c_id as usize];
        if c.num_m1 == 0 {
            self.ctxs[c_id as usize].stats_or_succ = succ;
        } else {
            let n = c.num_m1 as usize + 1;
            let off = c.stats_or_succ as usize;
            for st in &mut self.slab[off..off + n] {
                if st.sym == sym {
                    st.succ = succ;
                    break;
                }
            }
        }
    }

    /// Materialize one real `1-state` context at `child_ord` when stepping onto a `LEAF_BIT` pointer,
    /// OR return existing real context (`succ < LEAF_BIT`). Ensures strict `suffix.ord < ord` invariant.
    fn realize_succ_buf(&mut self, parent_id: u32, sym: u8, raw_succ: u32, buf: &[u8], base_ord1: u32) -> u32 {
        if raw_succ != NONE && (raw_succ & LEAF_BIT) == 0 {
            return raw_succ;
        }
        let parent_ord = self.ctxs[parent_id as usize].ord;
        if (parent_ord as usize) >= self.max_ord {
            let mut s = self.ctxs[parent_id as usize].suffix;
            while s != NONE {
                let ss = self.ctx_lookup_succ(s, sym);
                if ss != NONE && (ss & LEAF_BIT) == 0 {
                    return ss;
                }
                s = self.ctxs[s as usize].suffix;
            }
            return base_ord1;
        }
        let target_ord = parent_ord + 1;
        let mut suffix_id = base_ord1;
        let mut s_id = self.ctxs[parent_id as usize].suffix;
        while s_id != NONE {
            let ss = self.ctx_lookup_succ(s_id, sym);
            if ss != NONE && (ss & LEAF_BIT) == 0 && self.ctxs[ss as usize].ord < target_ord {
                suffix_id = ss;
                break;
            }
            s_id = self.ctxs[s_id as usize].suffix;
        }
        if suffix_id == NONE || self.ctxs[suffix_id as usize].ord >= target_ord {
            suffix_id = base_ord1;
        }
        let (one_sym, one_freq, child_succ) = if raw_succ != NONE && (raw_succ & LEAF_BIT) != 0 {
            let lp = (raw_succ & !LEAF_BIT) as usize;
            if lp < buf.len() {
                (buf[lp], 1u8, LEAF_BIT | ((lp + 1) as u32))
            } else {
                (0u8, 0u8, NONE)
            }
        } else {
            (0u8, 0u8, NONE)
        };
        let Some(nid) = self.alloc_ctx(Ctx {
            suffix: suffix_id,
            stats_or_succ: child_succ,
            summ_freq: one_freq as u16,
            num_m1: 0,
            one_sym,
            one_freq,
            ord: target_ord,
            esc_bias: 0,
            cap_cls: 0,
        }) else {
            return suffix_id;
        };
        self.ctx_set_succ(parent_id, sym, nid);
        nid
    }

    /// Fill `probs[0..256]` (total ~ `PPM_BASE_SCALE`) from active `min_ctx` chain.
    fn collect(&mut self, min_ctx: u32, prev_sym: u8, probs: &mut [u32; 256]) -> (u8, u32) {
        self.tick = self.tick.wrapping_add(1);
        if self.tick == 0 {
            self.seen.fill(0);
            self.tick = 1;
        }
        let tick = self.tick;
        self.ntouched = 0;

        let mut rem: u32 = PPM_BASE_SCALE;
        let mut top_ord = 0u8;
        let mut c_id = min_ctx;

        while c_id != NONE && rem > 16 {
            let c = unsafe { *self.ctxs.get_unchecked(c_id as usize) };
            if c.suffix != NONE {
                crate::cm::prefetch(unsafe { self.ctxs.as_ptr().add(c.suffix as usize) } as *const u8);
            }
            if c.num_m1 == 0 {
                if c.one_freq == 0 {
                    c_id = c.suffix;
                    continue;
                }
                let sym = c.one_sym as usize;
                if unsafe { *self.seen.get_unchecked(sym) } != tick {
                    if top_ord == 0 {
                        top_ord = c.ord;
                    }
                    let (fb, cb) = Self::bin_idx(&c, prev_sym);
                    let p_hit = unsafe { *self.bin_summ.get_unchecked(fb).get_unchecked(cb) } as u32;
                    let mass = ((rem as u64 * p_hit as u64) >> 14) as u32;
                    unsafe {
                        *self.seen.get_unchecked_mut(sym) = tick;
                        *self.vals.get_unchecked_mut(sym) = mass;
                        *self.touched.get_unchecked_mut(self.ntouched) = sym as u8;
                    }
                    self.ntouched += 1;
                    rem = rem.saturating_sub(mass);
                }
            } else {
                let n = c.num_m1 as usize + 1;
                let off = c.stats_or_succ as usize;
                let mut unmasked_sum = 0u32;
                let mut unmasked_cnt = 0u32;
                let states = unsafe { self.slab.get_unchecked(off..off + n) };
                for st in states {
                    if unsafe { *self.seen.get_unchecked(st.sym as usize) } != tick {
                        unmasked_sum += st.freq as u32;
                        unmasked_cnt += 1;
                    }
                }
                if unmasked_cnt > 0 && unmasked_sum > 0 {
                    if top_ord == 0 {
                        top_ord = c.ord;
                    }
                    let si = Self::see_idx(&c, prev_sym);
                    let mult = unsafe { *self.see_mult.get_unchecked(si) } as u32; // Q8 (384 = 1.5 out of +3 hit => 0.5 hit per new symbol)
                    let esc_num = (unmasked_cnt * mult).max(32);
                    let denom = (unmasked_sum << 8) + esc_num;
                    let esc_share = ((rem as u64 * esc_num as u64) / denom as u64) as u32;
                    let sym_budget = rem.saturating_sub(esc_share);
                    let mut allocated = 0u32;
                    if unmasked_cnt == 1 {
                        for st in states {
                            let s = st.sym as usize;
                            if unsafe { *self.seen.get_unchecked(s) } != tick {
                                unsafe {
                                    *self.seen.get_unchecked_mut(s) = tick;
                                    *self.vals.get_unchecked_mut(s) = sym_budget;
                                    *self.touched.get_unchecked_mut(self.ntouched) = s as u8;
                                }
                                self.ntouched += 1;
                                allocated = sym_budget;
                                break;
                            }
                        }
                    } else {
                        let d = unmasked_sum as u64;
                        let inv = if d < INV32.len() as u64 {
                            unsafe { *INV32.get_unchecked(d as usize) }
                        } else {
                            (1u64 << 32) / d
                        };
                        for st in states {
                            let s = st.sym as usize;
                            if unsafe { *self.seen.get_unchecked(s) } != tick {
                                let num = sym_budget as u64 * st.freq as u64;
                                let q = (num * inv) >> 32;
                                let m = (q + u64::from(num.wrapping_sub(q.wrapping_mul(d)) >= d)) as u32;
                                unsafe {
                                    *self.seen.get_unchecked_mut(s) = tick;
                                    *self.vals.get_unchecked_mut(s) = m;
                                    *self.touched.get_unchecked_mut(self.ntouched) = s as u8;
                                }
                                self.ntouched += 1;
                                allocated += m;
                            }
                        }
                    }
                    rem = rem.saturating_sub(allocated);
                }
            }
            c_id = c.suffix;
        }

        // Order 0 distribution over remaining mass `rem`
        let mut unseen_ord0_sum = self.ord0_total;
        for idx in 0..self.ntouched {
            unseen_ord0_sum -= unsafe { *self.ord0_freq.get_unchecked(*self.touched.get_unchecked(idx) as usize) };
        }
        let k0 = if unseen_ord0_sum > 0 {
            ((rem as u64) << 12) / (unseen_ord0_sum as u64)
        } else {
            0
        };
        #[cfg(target_arch = "x86_64")]
        let mut total = if crate::isa::v3() {
            unsafe { ord0_scale_avx2(&self.ord0_freq, k0 as u32, probs) }
        } else {
            let mut t = 0u32;
            for i in 0..256 {
                let v = (((self.ord0_freq[i] as u64 * k0) >> 12) as u32).max(1);
                probs[i] = v;
                t += v;
            }
            t
        };
        #[cfg(not(target_arch = "x86_64"))]
        let mut total = {
            let mut t = 0u32;
            for i in 0..256 {
                let v = (((self.ord0_freq[i] as u64 * k0) >> 12) as u32).max(1);
                probs[i] = v;
                t += v;
            }
            t
        };
        for idx in 0..self.ntouched {
            let s = unsafe { *self.touched.get_unchecked(idx) } as usize;
            let nv = unsafe { *self.vals.get_unchecked(s) }.max(1);
            unsafe {
                let ps = probs.get_unchecked_mut(s);
                total = total - *ps + nv;
                *ps = nv;
                *self.vals.get_unchecked_mut(s) = 0;
            }
        }
        (top_ord, total)
    }

    fn rescale_ctx(&mut self, c_id: u32) {
        let c = self.ctxs[c_id as usize];
        if c.num_m1 == 0 {
            self.ctxs[c_id as usize].one_freq = ((c.one_freq + 1) >> 1).max(1);
            return;
        }
        let n = c.num_m1 as usize + 1;
        let off = c.stats_or_succ as usize;
        let mut sum = 0u16;
        for st in &mut self.slab[off..off + n] {
            st.freq = ((st.freq + 1) >> 1).max(1);
            sum += st.freq;
        }
        self.ctxs[c_id as usize].summ_freq = sum;
    }

    /// Update PPM-II trie after observing `sym`, returning the next `min_ctx` for position `pos + 1`.
    fn update(&mut self, min_ctx: u32, prev_sym: u8, sym: u8, sym_p_q14: u32, buf: &[u8]) -> u32 {
        let cur_pos = buf.len();
        self.ord0_freq[sym as usize] += 1;
        self.ord0_total += 1;
        if self.ord0_total > 65000 {
            let mut tot = 0u32;
            for f in &mut self.ord0_freq {
                *f = ((*f + 1) >> 1).max(1);
                tot += *f;
            }
            self.ord0_total = tot;
        }

        let mut stack: [u32; MAX_ORD + 2] = [NONE; MAX_ORD + 2];
        let mut sp = 0usize;
        let mut cur = min_ctx;
        let mut found_id = NONE;
        let mut found_succ = NONE;

        while cur != NONE {
            let c = unsafe { *self.ctxs.get_unchecked(cur as usize) };
            if c.suffix != NONE {
                crate::cm::prefetch(unsafe { self.ctxs.as_ptr().add(c.suffix as usize) } as *const u8);
            }
            if c.num_m1 == 0 {
                if c.one_freq > 0 && c.one_sym == sym {
                    found_id = cur;
                    let (fb, cb) = Self::bin_idx(&c, prev_sym);
                    let cur_p = self.bin_summ[fb][cb];
                    self.bin_summ[fb][cb] = cur_p + ((16384 - cur_p) >> 6);
                    if self.ctxs[cur as usize].one_freq < 60 {
                        self.ctxs[cur as usize].one_freq += 1;
                    }
                    found_succ = self.ctxs[cur as usize].stats_or_succ;
                    break;
                } else if c.one_freq > 0 {
                    let (fb, cb) = Self::bin_idx(&c, prev_sym);
                    let cur_p = self.bin_summ[fb][cb];
                    self.bin_summ[fb][cb] = cur_p.saturating_sub((cur_p >> 6) + 1).max(64);
                }
            } else {
                let n = c.num_m1 as usize + 1;
                let off = c.stats_or_succ as usize;
                let mut hit_idx = usize::MAX;
                for (j, st) in self.slab[off..off + n].iter().enumerate() {
                    if st.sym == sym {
                        hit_idx = j;
                        break;
                    }
                }
                let si = Self::see_idx(&c, prev_sym);
                let cur_m = self.see_mult[si];
                if hit_idx != usize::MAX {
                    found_id = cur;
                    self.see_mult[si] = cur_m.saturating_sub((cur_m >> 5) + 1).max(48);
                    self.ctxs[cur as usize].esc_bias = self.ctxs[cur as usize].esc_bias.saturating_sub(1);
                    let new_f = self.slab[off + hit_idx].freq + 3;
                    self.slab[off + hit_idx].freq = new_f;
                    self.ctxs[cur as usize].summ_freq += 3;
                    if hit_idx > 0 && new_f > self.slab[off + hit_idx - 1].freq {
                        self.slab.swap(off + hit_idx, off + hit_idx - 1);
                        hit_idx -= 1;
                    }
                    found_succ = self.slab[off + hit_idx].succ;
                    if new_f > 200 || self.ctxs[cur as usize].summ_freq > 16000 {
                        self.rescale_ctx(cur);
                    }
                    break;
                } else {
                    self.see_mult[si] = (cur_m + ((1024u16.saturating_sub(cur_m)) >> 5) + 1).min(1024);
                    self.ctxs[cur as usize].esc_bias = self.ctxs[cur as usize].esc_bias.saturating_add(1);
                }
            }
            if sp < stack.len() {
                stack[sp] = cur;
                sp += 1;
            }
            cur = c.suffix;
        }

        let base_ord1 = self.ord1[sym as usize];
        let mut next_min_ctx = if found_id != NONE {
            self.realize_succ_buf(found_id, sym, found_succ, buf, base_ord1)
        } else {
            base_ord1
        };

        // Add `sym` to missed contexts above `found_id` with Information Inheritance + LEAF_BIT pointers
        let leaf_tag = LEAF_BIT | ((cur_pos + 1) as u32);
        let mut child_succ = next_min_ctx;
        for idx in (0..sp).rev() {
            let cid = stack[idx];
            let c = self.ctxs[cid as usize];
            if c.num_m1 == 0 && c.one_freq == 0 {
                self.ctxs[cid as usize].one_sym = sym;
                self.ctxs[cid as usize].one_freq = 1;
                self.ctxs[cid as usize].stats_or_succ = leaf_tag;
                continue;
            }
            // Scaled so 1 real occurrence = +3, inherited prior = 1..2 (never outweighs a real hit!)
            let init_f = (((sym_p_q14 as u64) * 2 + 8192) >> 14).clamp(1, 2) as u16;
            if c.num_m1 == 0 {
                let Some(off) = self.alloc_slab(0) else { break };
                let f0 = ((c.one_freq as u16) * 3).min(200);
                self.slab[off as usize] = State { sym: c.one_sym, flags: 0, freq: f0, succ: c.stats_or_succ };
                self.slab[off as usize + 1] = State { sym, flags: 0, freq: init_f, succ: leaf_tag };
                self.ctxs[cid as usize].num_m1 = 1;
                self.ctxs[cid as usize].stats_or_succ = off;
                self.ctxs[cid as usize].summ_freq = f0 + init_f;
                self.ctxs[cid as usize].cap_cls = 0;
            } else {
                let n = c.num_m1 as usize + 1;
                if n >= 256 {
                    continue;
                }
                let cls = c.cap_cls as usize;
                let cap = SLAB_SIZES[cls];
                let old_off = c.stats_or_succ;
                if n < cap {
                    self.slab[old_off as usize + n] = State { sym, flags: 0, freq: init_f, succ: leaf_tag };
                } else {
                    let ncls = size_class(n + 1);
                    let Some(new_off) = self.alloc_slab(ncls) else { break };
                    for j in 0..n {
                        self.slab[new_off as usize + j] = self.slab[old_off as usize + j];
                    }
                    self.slab[new_off as usize + n] = State { sym, flags: 0, freq: init_f, succ: leaf_tag };
                    self.free_slab(cls, old_off);
                    self.ctxs[cid as usize].stats_or_succ = new_off;
                    self.ctxs[cid as usize].cap_cls = ncls as u8;
                }
                self.ctxs[cid as usize].num_m1 = n as u8;
                self.ctxs[cid as usize].summ_freq += init_f;
            }
            // Spawn real successors along missed levels cleanly up to `max_ord` when found context >= ord 2 (or ord <= 6)
            if (c.ord as usize) < self.max_ord && (c.ord < 6 || idx < 3) && child_succ != NONE {
                if let Some(up_id) = self.alloc_ctx(Ctx {
                    suffix: child_succ,
                    stats_or_succ: NONE,
                    summ_freq: 0,
                    num_m1: 0,
                    one_sym: 0,
                    one_freq: 0,
                    ord: c.ord + 1,
                    esc_bias: 0,
                    cap_cls: 0,
                }) {
                    self.ctx_set_succ(cid, sym, up_id);
                    child_succ = up_id;
                    if idx == 0 {
                        next_min_ctx = up_id;
                    }
                }
            }
        }
        next_min_ctx
    }
}

// ---------------------------------------------------------------------------
// Sparse Tagged 2-Candidate Hash Predictor (`8 bytes/slot`, L3-friendly)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Slot2 {
    tag: u32,
    s0: u8,
    c0: u8,
    s1: u8,
    c1: u8,
}

#[derive(Clone)]
struct Hash2Tab {
    slots: Vec<Slot2>,
    mask: usize,
}

impl Hash2Tab {
    fn new(pow2: usize) -> Self {
        let len = 1usize << pow2;
        Self { slots: vec![Slot2::default(); len], mask: len - 1 }
    }

    #[inline(always)]
    fn prefetch(&self, h: u64) {
        crate::cm::prefetch(unsafe { self.slots.as_ptr().add((h as usize) & self.mask) } as *const u8);
    }

    #[inline(always)]
    fn query(&self, h: u64) -> Option<(u8, u8, u8, u8)> {
        let sl = self.slots[(h as usize) & self.mask];
        let tag = ((h >> 32) as u32) | 1;
        if sl.tag == tag && sl.c0 > 0 {
            Some((sl.s0, sl.c0, sl.s1, sl.c1))
        } else {
            None
        }
    }

    #[inline(always)]
    fn update(&mut self, h: u64, sym: u8) {
        let idx = (h as usize) & self.mask;
        let sl = &mut self.slots[idx];
        let tag = ((h >> 32) as u32) | 1;
        if sl.tag != tag {
            *sl = Slot2 { tag, s0: sym, c0: 2, s1: 0, c1: 0 };
            return;
        }
        if sl.s0 == sym {
            if sl.c0 < 250 {
                sl.c0 += 2;
            } else {
                sl.c0 >>= 1;
                sl.c1 >>= 1;
            }
        } else if sl.s1 == sym {
            sl.c1 = sl.c1.saturating_add(2);
            if sl.c1 > sl.c0 {
                std::mem::swap(&mut sl.s0, &mut sl.s1);
                std::mem::swap(&mut sl.c0, &mut sl.c1);
            }
            if sl.c0 > 240 {
                sl.c0 >>= 1;
                sl.c1 >>= 1;
            }
        } else if sl.c1 <= 4 {
            sl.s1 = sym;
            sl.c1 = 2;
        } else {
            sl.c1 -= 1;
        }
    }
}

#[inline(always)]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ceb9fe1a85ec53);
    x ^ (x >> 33)
}

// ---------------------------------------------------------------------------
// Unified PPM-Mix Engine (shared identically between Encoder & Decoder!)
// ---------------------------------------------------------------------------

const N_AUX: usize = 6; // [Match, WordBi, WordTri, WordSkip, Skip1, DocCache]

#[derive(Clone)]
struct Engine {
    ppm: PpmTrie,
    // Auxiliary predictors
    ht5: Vec<u32>,
    ht9: Vec<u32>,
    ht_mask: usize,
    mpos: usize,
    mlen: usize,
    wbi: Hash2Tab,
    wtri: Hash2Tab,
    wskip: Hash2Tab,
    skip1: Hash2Tab,
    doc_tab: Vec<Slot2>,
    doc_ver: u16,
    // Word / context state
    buf: Vec<u8>,
    c4: u32,
    wcur: u32,
    w1: u32,
    w2: u32,
    w_len: u8,
    in_wdict: bool,
    min_ctx: u32,
    // 8 context rows x 6 Q8 log-linear weights (256 = 1.0)
    weights: [[i32; N_AUX]; 8],
    probs: [u32; 256],
    exp2_lut: &'static [u32],
}

impl Engine {
    fn new(len: usize) -> Self {
        let mem_mb = (len / 120000).clamp(32, 420);
        Self::with_params(len, mem_mb, 14)
    }

    fn with_params(len: usize, mem_mb: usize, max_ord: usize) -> Self {
        let ht_pow = if len >= 32 << 20 { 21 } else if len >= 8 << 20 { 19 } else { 17 };
        let w_pow = if len >= 32 << 20 { 20 } else if len >= 8 << 20 { 18 } else { 16 };
        let sk_pow = if len >= 32 << 20 { 19 } else { 17 };

        // Q8 initial priors (~[1.8, 0.8, 1.0, 0.6, 0.4, 0.9]), tuned immediately by integer SGD
        let weights = [[461i32, 205, 256, 154, 102, 230]; 8];

        Self {
            ppm: PpmTrie::new(mem_mb, max_ord),
            ht5: vec![NONE; 1 << ht_pow],
            ht9: vec![NONE; 1 << ht_pow],
            ht_mask: (1 << ht_pow) - 1,
            mpos: NONE as usize,
            mlen: 0,
            wbi: Hash2Tab::new(w_pow),
            wtri: Hash2Tab::new(w_pow),
            wskip: Hash2Tab::new(w_pow.saturating_sub(1).max(16)),
            skip1: Hash2Tab::new(sk_pow),
            doc_tab: vec![Slot2::default(); 1 << 16],
            doc_ver: 1,
            buf: Vec::with_capacity(len.min(1 << 26)),
            c4: 0,
            wcur: 0x811c_9dc5,
            w1: 0,
            w2: 0,
            w_len: 0,
            in_wdict: false,
            min_ctx: NONE,
            weights,
            probs: [1u32; 256],
            exp2_lut: init_exp2_lut(),
        }
    }

    #[inline(always)]
    fn doc_query(&self, k: u32) -> Option<(u8, u8)> {
        let sl = self.doc_tab[(k as usize) & 0xFFFF];
        let tag = ((self.doc_ver as u32) << 16) | (k >> 16);
        if sl.tag == tag && sl.c0 > 0 { Some((sl.s0, sl.c0)) } else { None }
    }

    #[inline(always)]
    fn doc_update(&mut self, k: u32, sym: u8) {
        let sl = &mut self.doc_tab[(k as usize) & 0xFFFF];
        let tag = ((self.doc_ver as u32) << 16) | (k >> 16);
        if sl.tag != tag {
            *sl = Slot2 { tag, s0: sym, c0: 2, s1: 0, c1: 0 };
        } else if sl.s0 == sym {
            sl.c0 = sl.c0.saturating_add(2);
        } else {
            *sl = Slot2 { tag, s0: sym, c0: 2, s1: sl.s0, c1: sl.c0 };
        }
    }

    fn update_all(&mut self, sym: u8, sym_p_q14: u32, total: u32, ctx_row: usize, cands: &[(u8, [i32; N_AUX]); 14], nc: usize, aux_keys: (u64, u64, u64, u32)) {
        // 1. Deterministic integer SGD update for Q8 log-linear weights: lr * sum f * (y - p)
        let tot = (total as i64).max(1);
        let w = &mut self.weights[ctx_row];
        for i in 0..nc {
            let (c_sym, f) = cands[i];
            let target_q12: i64 = if c_sym == sym { 4096 } else { 0 };
            let p_q12: i64 = ((self.probs[c_sym as usize] as i64) << 12) / tot;
            let err_q12 = target_q12 - p_q12;
            for k in 0..N_AUX {
                if f[k] != 0 {
                    let dw = ((36 * err_q12 * f[k] as i64) >> 20) as i32;
                    w[k] = (w[k] + dw).clamp(-256, 2048);
                }
            }
        }

        // 2. Aux tables update BEFORE rolling c4/word state (keys reused from predict_with_cached_probs)
        let prev = (self.c4 & 0xFF) as u8;
        let (k_wbi, k_wtri, k_wskip, k_doc) = aux_keys;

        self.wbi.update(k_wbi, sym);
        self.wtri.update(k_wtri, sym);
        self.wskip.update(k_wskip, sym);
        self.doc_update(k_doc, sym);

        // 3. PPM-II trie update (II seed from true multi-order PPM probability before aux mix!)
        self.min_ctx = self.ppm.update(self.min_ctx, prev, sym, sym_p_q14, &self.buf);

        // 4. Advance byte & match buffers
        let pos = self.buf.len();
        self.buf.push(sym);
        if self.mlen > 0 && self.mpos < pos && self.buf[self.mpos] == sym {
            self.mpos += 1;
            self.mlen += 1;
        } else {
            self.mlen = 0;
            self.mpos = NONE as usize;
        }
        let h5_opt = if pos >= 5 {
            let s = &self.buf[pos - 4..=pos];
            let v = (s[0] as u64) | ((s[1] as u64) << 8) | ((s[2] as u64) << 16) | ((s[3] as u64) << 24) | ((s[4] as u64) << 32);
            let h5 = mix64(v) as usize & self.ht_mask;
            crate::cm::prefetch(unsafe { self.ht5.as_ptr().add(h5) } as *const u8);
            Some(h5)
        } else {
            None
        };
        let h9_opt = if pos >= 9 {
            let a = u64::from_le_bytes(self.buf[pos - 8..pos].try_into().unwrap());
            let h9 = mix64(a ^ ((sym as u64) * 0x9E37_79B9)) as usize & self.ht_mask;
            crate::cm::prefetch(unsafe { self.ht9.as_ptr().add(h9) } as *const u8);
            Some(h9)
        } else {
            None
        };
        if let Some(h5) = h5_opt {
            if self.mlen < 5 {
                let cand = self.ht5[h5];
                if cand != NONE && (cand as usize) < pos && pos - (cand as usize) >= 5 {
                    let cp = cand as usize;
                    if cp >= 4 && self.buf[cp - 4..=cp] == self.buf[pos - 4..=pos] {
                        self.mpos = cp + 1;
                        self.mlen = 5;
                    }
                }
            }
            self.ht5[h5] = pos as u32;
        }
        if let Some(h9) = h9_opt {
            if self.mlen < 9 {
                let cand = self.ht9[h9];
                if cand != NONE && (cand as usize) >= 8 && (cand as usize) < pos {
                    let cp = cand as usize;
                    if self.buf[cp - 8..=cp] == self.buf[pos - 8..=pos] {
                        self.mpos = cp + 1;
                        self.mlen = 9;
                    }
                }
            }
            self.ht9[h9] = pos as u32;
        }

        // 5. Update rolling word token tracker (aware of `wdict` codes 0x80..0xFF and ASCII words)
        if (0x80..=0xBF).contains(&sym) {
            // New wdict word starts! Flush previous partial word if any
            if self.w_len > 0 {
                self.w2 = self.w1;
                self.w1 = self.wcur;
            }
            self.in_wdict = true;
            self.wcur = 0x811c_9dc5u32.wrapping_mul(0x0100_0193) ^ sym as u32;
            self.w_len = 1;
        } else if self.in_wdict && sym >= 0xC0 {
            self.wcur = self.wcur.wrapping_mul(0x0100_0193) ^ sym as u32;
            self.w_len = self.w_len.saturating_add(1);
        } else {
            if self.in_wdict {
                self.w2 = self.w1;
                self.w1 = self.wcur;
                self.wcur = 0x811c_9dc5;
                self.w_len = 0;
                self.in_wdict = false;
            }
            if sym.is_ascii_alphabetic() {
                self.wcur = self.wcur.wrapping_mul(0x0100_0193) ^ sym.to_ascii_lowercase() as u32;
                self.w_len = self.w_len.saturating_add(1);
            } else if self.w_len > 0 {
                self.w2 = self.w1;
                self.w1 = self.wcur;
                self.wcur = 0x811c_9dc5;
                self.w_len = 0;
            }
        }

        // 6. Article boundary check for DocCache refresh (`</text>` or `<page>`)
        self.c4 = (self.c4 << 8) | sym as u32;
        if self.c4 == u32::from_be_bytes(*b"age>") || self.c4 == u32::from_be_bytes(*b"ext>") {
            self.doc_ver = self.doc_ver.wrapping_add(1);
            if self.doc_ver == 0 {
                self.doc_tab.fill(Slot2::default());
                self.doc_ver = 1;
            }
        }
    }
}

/// Wait: ensure `k_skip1` uses the exact same key on `predict` and `update_all`!
/// Notice `skip1` does NOT depend on `top_ord` if we store `last_skip_key` on `Engine` cleanly.
impl Engine {
    fn step_skip_update(&mut self, key: u64, sym: u8) {
        self.skip1.update(key, sym);
    }
    #[inline(always)]
    fn skip_key(&self, top_ord: u8) -> u64 {
        let b2 = ((self.c4 >> 8) & 0xFF) as u64;
        let b3 = ((self.c4 >> 16) & 0xFF) as u64;
        let b4 = ((self.c4 >> 24) & 0xFF) as u64;
        mix64((b2 << 16) | (b3 << 8) | b4 ^ ((top_ord as u64) << 32))
    }
}

impl Engine {
    fn predict_with_cached_probs(&mut self, sk_key: u64, mut total: u32) -> (u32, usize, [(u8, [i32; N_AUX]); 14], usize, (u64, u64, u64, u32)) {
        let prev = (self.c4 & 0xFF) as u8;
        let step_tag = if self.in_wdict { (self.w_len as u64).min(7) } else { 0 };
        let k_wbi = mix64((self.w1 as u64) | (step_tag << 32) | ((self.wcur as u64 & 0xFFFF) << 40));
        let k_wtri = mix64(((self.w2 as u64) << 32) ^ (self.w1 as u64) ^ (step_tag << 48) ^ ((self.wcur as u64 & 0xFF) << 56));
        let k_wskip = mix64((self.w2 as u64) ^ ((step_tag + 17) << 32) ^ ((prev as u64) << 40));
        let k_doc = self.w1 ^ ((prev as u32) << 24);
        // Prefetch all 5 auxiliary hash tables in parallel before querying them
        self.wbi.prefetch(k_wbi);
        self.wtri.prefetch(k_wtri);
        self.wskip.prefetch(k_wskip);
        self.skip1.prefetch(sk_key);
        crate::cm::prefetch(unsafe { self.doc_tab.as_ptr().add((k_doc as usize) & 0xFFFF) } as *const u8);

        let after_ws = matches!(prev, b' ' | b'\n' | b'\t' | b'.' | b',' | b'[' | b']' | b'{' | b'}' | 0x80..=0xFF);
        let ctx_row = ((self.in_wdict as usize) << 2) | ((after_ws as usize) << 1) | ((self.mlen >= 6) as usize);

        let mut cands: [(u8, [i32; N_AUX]); 14] = [(0, [0; N_AUX]); 14];
        let mut nc = 0usize;

        let mut push_feat = |sym: u8, feat_idx: usize, val: i32| {
            for i in 0..nc {
                if cands[i].0 == sym {
                    if val > cands[i].1[feat_idx] {
                        cands[i].1[feat_idx] = val;
                    }
                    return;
                }
            }
            if nc < cands.len() {
                let mut f = [0i32; N_AUX];
                f[feat_idx] = val;
                cands[nc] = (sym, f);
                nc += 1;
            }
        };

        if self.mlen >= 5 && self.mpos < self.buf.len() {
            let mb = self.buf[self.mpos];
            let s = if self.mlen >= 24 { 512 } else { 102 + (self.mlen.min(24) as i32) * 17 };
            push_feat(mb, 0, s);
        }

        let mut add_slot2 = |q: Option<(u8, u8, u8, u8)>, fidx: usize| {
            if let Some((s0, c0, s1, c1)) = q {
                let tot = c0 as i32 + c1 as i32 + 2;
                let conf0 = (c0 as i32 * 256 / tot) * (c0 as i32).min(24) / 10;
                push_feat(s0, fidx, conf0);
                if c1 > 2 {
                    let conf1 = (c1 as i32 * 256 / tot) * (c1 as i32).min(16) / 14;
                    push_feat(s1, fidx, conf1);
                }
            }
        };

        add_slot2(self.wbi.query(k_wbi), 1);
        add_slot2(self.wtri.query(k_wtri), 2);
        add_slot2(self.wskip.query(k_wskip), 3);
        add_slot2(self.skip1.query(sk_key), 4);
        if let Some((s0, c0)) = self.doc_query(k_doc) {
            push_feat(s0, 5, (c0 as i32).min(12) * 36);
        }

        if nc > 0 {
            let w = &self.weights[ctx_row];
            for i in 0..nc {
                let (sym, f) = cands[i];
                let mut d = 0i32;
                for k in 0..N_AUX {
                    d += w[k] * f[k];
                }
                let q8 = d >> 8;
                if q8 != 0 {
                    let mul = self.exp2_lut[(q8 + 1024).clamp(0, 2560) as usize];
                    let old = self.probs[sym as usize];
                    let nv = (((old as u64 * mul as u64) >> 10) as u32).clamp(1, 1 << 20);
                    total = total - old + nv;
                    self.probs[sym as usize] = nv;
                }
            }
        }

        if total > (1 << 19) {
            let mut sh = 1u32;
            while (total >> sh) > (1 << 19) {
                sh += 1;
            }
            total = 0;
            for p in &mut self.probs {
                *p = (*p >> sh).max(1);
                total += *p;
            }
        }
        (total, ctx_row, cands, nc, (k_wbi, k_wtri, k_wskip, k_doc))
    }
}

/// Exp 221 / 294 (knob `ppm_mixer`): this engine as one more model inside the main model's mixer. At each byte it
/// builds the 256-way distribution once; each bit's probability is a ratio of two sums of it (running sums).
#[derive(Clone)]
pub struct PpmIn {
    eng: Engine,
    cum: [u32; 257],
    sk_key: u64,
    aux_keys: (u64, u64, u64, u32),
    total: u32,
    ctx_row: usize,
    cands: [(u8, [i32; N_AUX]); 14],
    nc: usize,
    top_ord: u8,
    ready: bool,
}

impl PpmIn {
    pub fn new(len: usize) -> Self {
        Self { eng: Engine::new(len), cum: [0; 257], sk_key: 0, aux_keys: (0, 0, 0, 0), total: 1, ctx_row: 0, cands: [(0, [0; N_AUX]); 14], nc: 0, top_ord: 0, ready: false }
    }

    fn begin_byte(&mut self) {
        let prev = (self.eng.c4 & 0xFF) as u8;
        let (top_ord, base_total) = self.eng.ppm.collect(self.eng.min_ctx, prev, &mut self.eng.probs);
        self.top_ord = top_ord;
        self.sk_key = self.eng.skip_key(self.top_ord);
        let (total, ctx_row, cands, nc, aux_keys) = self.eng.predict_with_cached_probs(self.sk_key, base_total);
        self.total = total;
        self.ctx_row = ctx_row;
        self.cands = cands;
        self.nc = nc;
        self.aux_keys = aux_keys;
        #[cfg(target_arch = "x86_64")]
        if crate::isa::v3() {
            unsafe { prefix_sum_avx2(&self.eng.probs, &mut self.cum) };
            self.ready = true;
            return;
        }
        let mut a = 0u32;
        for i in 0..256 {
            self.cum[i] = a;
            a += self.eng.probs[i];
        }
        self.cum[256] = a;
        self.ready = true;
    }

    /// 12-bit probability that the next bit is a 1: `c0` is the partial byte with its leading 1, `bp` the bit position.
    #[inline(always)]
    pub fn p12(&mut self, c0: u32, bp: u32) -> i32 {
        if !self.ready {
            self.begin_byte();
        }
        let w = 256usize >> bp;
        let lo = ((c0 as usize) & ((1usize << bp) - 1)) * w;
        let half = w >> 1;
        let (c_hi, c_mid, c_lo) = unsafe {
            (*self.cum.get_unchecked(lo + w), *self.cum.get_unchecked(lo + half), *self.cum.get_unchecked(lo))
        };
        let m1 = c_hi - c_mid;
        let tot = c_hi - c_lo;
        let q = if tot < (1u32 << 20) {
            (m1 << 12) / tot.max(1)
        } else {
            ((m1 as u64 * 4096) / tot as u64) as u32
        };
        (q as i32).clamp(1, 4095)
    }

    /// Order of the highest context that had symbols for this byte (0 if none): large = a long, usually deterministic match.
    pub fn top_ord(&self) -> u8 {
        self.top_ord
    }

    pub fn end_byte(&mut self, sym: u8) {
        if !self.ready {
            self.begin_byte();
        }
        let sym_p_q14 = (self.eng.probs[sym as usize] >> 4).clamp(1, 16383);
        self.eng.step_skip_update(self.sk_key, sym);
        self.eng.update_all(sym, sym_p_q14, self.total, self.ctx_row, &self.cands, self.nc, self.aux_keys);
        self.ready = false;
    }
}
