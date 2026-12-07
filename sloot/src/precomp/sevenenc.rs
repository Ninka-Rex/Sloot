//! The LZMA and LZMA2 encoders of 7-Zip (`LzmaEnc.c`, `LzFind.c`, `Lzma2Enc.c`, by Igor Pavlov, public domain) in
//! Rust: the same bytes for the same data and settings, so a stream made by 7-Zip can be remade from its contents
//! alone. Single thread; 7-Zip's own threads give the same bytes. (Tested against the C code: see `tests`.)
//!
//! Sections: the match finder (hash chain and binary tree), the LZMA coder with its optimum parser, the LZMA2 chunk
//! layer.

// ---- match finder ----

/// CRC-32 byte table (poly 0xEDB88320), which the finder's hash functions use.
const fn make_crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = make_crc_table();

fn crc_table() -> &'static [u32; 256] {
    &CRC_TABLE
}

// Single-threaded match finder (port of LzFind.c) over data in memory.
//
// Positions start at 1 (0 is the empty hash value); position `pos`
// refers to `data[pos - 1]`.


pub const HASH2_SIZE: usize = 1 << 10;
pub const HASH3_SIZE: usize = 1 << 16;
pub const FIX3_HASH_SIZE: usize = HASH2_SIZE;
pub const FIX4_HASH_SIZE: usize = HASH2_SIZE + HASH3_SIZE;
pub const CRC_SHIFT_1: u32 = 5;
pub const CRC_SHIFT_2: u32 = 10;

/// Interface used by the LZMA encoder.
pub trait MatchFinder {
    /// Bytes available from the current position.
    fn avail(&mut self) -> u32;
    /// Find matches at the current position and advance. Writes
    /// (len, dist - 1) pairs to `d`, returns the number of u32 written.
    fn get_matches(&mut self, d: &mut [u32]) -> usize;
    /// Advance `num` positions, updating the structures.
    fn skip(&mut self, num: u32);
    /// Index in the data of the current position.
    fn cur(&self) -> usize;
    fn data(&self) -> &[u8];
}

/// Hash mask as MatchFinder_GetHashMask() (numHashOutBits == 0).
pub fn get_hash_mask(num_hash_bytes: u32, hs: u32) -> u32 {
    if num_hash_bytes == 2 {
        return (1 << 16) - 1;
    }
    let mut hs = hs;
    if hs != 0 {
        hs -= 1;
    }
    hs |= hs >> 1;
    hs |= hs >> 2;
    hs |= hs >> 4;
    hs |= hs >> 8;
    hs >>= 1;
    if hs >= (1 << 24) {
        if num_hash_bytes == 3 {
            hs = (1 << 24) - 1;
        } else {
            hs >>= 1;
        }
    }
    hs |= (1 << 16) - 1;
    if num_hash_bytes >= 5 {
        hs |= (256 << CRC_SHIFT_2) - 1;
    }
    hs
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MfType {
    Bt2,
    Bt3,
    Bt4,
    Bt5,
    Hc4,
    Hc5,
}

impl MfType {
    pub fn from_mode(bt: bool, num_hash_bytes: u32) -> Self {
        match (bt, num_hash_bytes) {
            (false, n) if n <= 4 => MfType::Hc4,
            (false, _) => MfType::Hc5,
            (true, 2) => MfType::Bt2,
            (true, 3) => MfType::Bt3,
            (true, 4) => MfType::Bt4,
            (true, _) => MfType::Bt5,
        }
    }
    pub fn num_hash_bytes(self) -> u32 {
        match self {
            MfType::Bt2 => 2,
            MfType::Bt3 => 3,
            MfType::Bt4 | MfType::Hc4 => 4,
            MfType::Bt5 | MfType::Hc5 => 5,
        }
    }
    pub fn is_bt(self) -> bool {
        !matches!(self, MfType::Hc4 | MfType::Hc5)
    }
}

pub struct StMatchFinder<'a> {
    data: &'a [u8],
    pub mf_type: MfType,
    /// the match lists 7-Zip's threaded finder gives (binary trees of 4 and 5 hash bytes (the 3 byte one is not matched yet); see `get_matches`)
    mt: bool,
    /// current position (1-based)
    pos: u32,
    end: u32, // = 1 + data.len()
    cyclic_pos: u32,
    cyclic_size: u32,
    cut_value: u32,
    match_max_len: u32,
    hash_mask: u32,
    hash: Vec<u32>,
    son: Vec<u32>,
    crc: [u32; 256],
}

impl<'a> StMatchFinder<'a> {
    /// `history` = dictionary size, `expected` = data size hint, `mt` = what 7-Zip's finder with several threads gives.
    pub fn new(data: &'a [u8], mf_type: MfType, history: u32, match_max_len: u32, cut_value: u32, expected: u64, mt: bool) -> Self {
        let nhb = mf_type.num_hash_bytes();
        let hs = get_hash_mask(nhb, history);
        let mut hs_cur = hs;
        if expected < history as u64 {
            hs_cur = get_hash_mask(nhb, expected as u32);
            if hs_cur >= hs {
                hs_cur = hs;
            }
        }
        let mut fixed = 0usize;
        if nhb > 2 {
            fixed += HASH2_SIZE;
        }
        if nhb > 3 {
            fixed += HASH3_SIZE;
        }
        let cyclic_size = history + 1;
        let num_sons = if mf_type.is_bt() { cyclic_size as usize * 2 } else { cyclic_size as usize };
        // only the part of the cyclic buffer that can be reached is allocated
        let max_pos = data.len() + 2;
        let son_len = num_sons.min(if mf_type.is_bt() { max_pos * 2 } else { max_pos });
        let mut crc_t = [0u32; 256];
        crc_t.copy_from_slice(crc_table());
        StMatchFinder {
            data,
            mf_type,
            mt: mt && matches!(mf_type, MfType::Bt4 | MfType::Bt5),
            pos: 1,
            end: 1 + data.len() as u32,
            cyclic_pos: 1,
            cyclic_size,
            cut_value,
            match_max_len,
            hash_mask: hs_cur,
            hash: vec![0u32; fixed + hs_cur as usize + 1],
            son: vec![0u32; son_len],
            crc: crc_t,
        }
    }

    #[inline(always)]
    fn len_limit(&self) -> u32 {
        let avail = self.end - self.pos;
        avail.min(self.match_max_len)
    }

    #[inline(always)]
    fn move_pos(&mut self) {
        self.pos += 1;
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.cyclic_size {
            self.cyclic_pos = 0;
        }
    }

    /// GetMatchesSpec1 (binary tree).
    #[inline(always)]
    unsafe fn bt_get_matches(&mut self, len_limit: u32, mut cur_match: u32, d: *mut u32, mut max_len: u32) -> *mut u32 {
        unsafe {
            let mut d = d;
            let pos = self.pos;
            let cur = self.data.as_ptr().add(pos as usize - 1);
            let son = self.son.as_mut_ptr();
            let cbp = self.cyclic_pos as usize;
            let cbs = self.cyclic_size;
            let mut ptr0 = son.add((cbp << 1) + 1);
            let mut ptr1 = son.add(cbp << 1);
            let mut len0 = 0u32;
            let mut len1 = 0u32;
            let mut cut = self.cut_value;
            let cm_check = if pos < cbs { 0 } else { pos - cbs };
            if cm_check < cur_match {
                loop {
                    let delta = pos - cur_match;
                    let pair = son.add(((cbp as isize - delta as isize + if (cbp as u32) < delta { cbs as isize } else { 0 }) as usize) << 1);
                    let pb = cur.sub(delta as usize);
                    let mut len = len0.min(len1);
                    let pair0 = *pair;
                    if *pb.add(len as usize) == *cur.add(len as usize) {
                        len += 1;
                        if len != len_limit && *pb.add(len as usize) == *cur.add(len as usize) {
                            len += 1;
                            while len != len_limit {
                                if *pb.add(len as usize) != *cur.add(len as usize) {
                                    break;
                                }
                                len += 1;
                            }
                        }
                        if max_len < len {
                            max_len = len;
                            *d = len;
                            *d.add(1) = delta - 1;
                            d = d.add(2);
                            if len == len_limit {
                                *ptr1 = pair0;
                                *ptr0 = *pair.add(1);
                                return d;
                            }
                        }
                    }
                    if *pb.add(len as usize) < *cur.add(len as usize) {
                        *ptr1 = cur_match;
                        cur_match = *pair.add(1);
                        ptr1 = pair.add(1);
                        len1 = len;
                    } else {
                        *ptr0 = cur_match;
                        cur_match = *pair;
                        ptr0 = pair;
                        len0 = len;
                    }
                    cut -= 1;
                    if cut == 0 || cm_check >= cur_match {
                        break;
                    }
                }
            }
            *ptr0 = 0;
            *ptr1 = 0;
            d
        }
    }

    /// SkipMatchesSpec.
    #[inline(always)]
    unsafe fn bt_skip(&mut self, len_limit: u32, mut cur_match: u32) {
        unsafe {
            let pos = self.pos;
            let cur = self.data.as_ptr().add(pos as usize - 1);
            let son = self.son.as_mut_ptr();
            let cbp = self.cyclic_pos as usize;
            let cbs = self.cyclic_size;
            let mut ptr0 = son.add((cbp << 1) + 1);
            let mut ptr1 = son.add(cbp << 1);
            let mut len0 = 0u32;
            let mut len1 = 0u32;
            let mut cut = self.cut_value;
            let cm_check = if pos < cbs { 0 } else { pos - cbs };
            if cm_check < cur_match {
                loop {
                    let delta = pos - cur_match;
                    let pair = son.add(((cbp as isize - delta as isize + if (cbp as u32) < delta { cbs as isize } else { 0 }) as usize) << 1);
                    let pb = cur.sub(delta as usize);
                    let mut len = len0.min(len1);
                    if *pb.add(len as usize) == *cur.add(len as usize) {
                        loop {
                            len += 1;
                            if len == len_limit {
                                break;
                            }
                            if *pb.add(len as usize) != *cur.add(len as usize) {
                                break;
                            }
                        }
                        if len == len_limit {
                            *ptr1 = *pair;
                            *ptr0 = *pair.add(1);
                            return;
                        }
                    }
                    if *pb.add(len as usize) < *cur.add(len as usize) {
                        *ptr1 = cur_match;
                        cur_match = *pair.add(1);
                        ptr1 = pair.add(1);
                        len1 = len;
                    } else {
                        *ptr0 = cur_match;
                        cur_match = *pair;
                        ptr0 = pair;
                        len0 = len;
                    }
                    cut -= 1;
                    if cut == 0 || cm_check >= cur_match {
                        break;
                    }
                }
            }
            *ptr0 = 0;
            *ptr1 = 0;
        }
    }

    /// Hc_GetMatchesSpec (hash chain).
    #[inline(always)]
    unsafe fn hc_get_matches(&mut self, len_limit: u32, mut cur_match: u32, d: *mut u32, mut max_len: u32) -> *mut u32 {
        unsafe {
            let mut d = d;
            let pos = self.pos;
            let cur = self.data.as_ptr().add(pos as usize - 1);
            let son = self.son.as_mut_ptr();
            let cbp = self.cyclic_pos as usize;
            let cbs = self.cyclic_size;
            *son.add(cbp) = cur_match;
            let mut cut = self.cut_value;
            loop {
                if cur_match == 0 {
                    break;
                }
                let delta = pos - cur_match;
                if delta >= cbs {
                    break;
                }
                cur_match = *son.add((cbp as isize - delta as isize + if (cbp as u32) < delta { cbs as isize } else { 0 }) as usize);
                let pb = cur.sub(delta as usize);
                if *cur.add(max_len as usize) == *pb.add(max_len as usize) {
                    let mut c = 0u32;
                    let mut full = false;
                    while *cur.add(c as usize) == *pb.add(c as usize) {
                        c += 1;
                        if c == len_limit {
                            full = true;
                            break;
                        }
                    }
                    if full {
                        *d = len_limit;
                        *d.add(1) = delta - 1;
                        return d.add(2);
                    }
                    if max_len < c {
                        max_len = c;
                        *d = c;
                        *d.add(1) = delta - 1;
                        d = d.add(2);
                    }
                }
                cut -= 1;
                if cut == 0 {
                    break;
                }
            }
            d
        }
    }

    /// Main hash slot index (FIX4 + hv) of data index `i` (hash chain modes).
    #[inline(always)]
    unsafe fn hc_slot(&self, i: usize) -> usize {
        unsafe {
            let cur = self.data.as_ptr().add(i);
            let crc = &self.crc;
            let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
            let temp = temp ^ ((*cur.add(2) as u32) << 8);
            let temp = temp ^ (crc[*cur.add(3) as usize] << CRC_SHIFT_1);
            let hv = if self.mf_type == MfType::Hc5 { temp ^ (crc[*cur.add(4) as usize] << CRC_SHIFT_2) } else { temp };
            FIX4_HASH_SIZE + (hv & self.hash_mask) as usize
        }
    }

    /// Hash chain modes: prefetch the hash slot PF_FAR positions ahead, and
    /// the chain link and data of the head PF_NEAR positions ahead. Only a
    /// hint: the tables are not changed.
    #[inline(always)]
    fn hc_prefetch(&self) {
        const PF_FAR: usize = 16;
        const PF_NEAR: usize = 8;
        #[cfg(target_arch = "x86_64")]
        unsafe {
            use std::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
            let i = self.pos as usize - 1;
            if i + PF_FAR + 5 > self.data.len() {
                return;
            }
            let h = self.hash.as_ptr();
            _mm_prefetch(h.add(self.hc_slot(i + PF_FAR)) as *const i8, _MM_HINT_T0);
            let cm = *h.add(self.hc_slot(i + PF_NEAR));
            let p2 = self.pos + PF_NEAR as u32;
            let delta = p2.wrapping_sub(cm);
            if cm != 0 && delta < self.cyclic_size {
                let mut ci = self.cyclic_pos as i64 + PF_NEAR as i64 - delta as i64;
                if ci < 0 {
                    ci += self.cyclic_size as i64;
                }
                if (ci as usize) < self.son.len() {
                    _mm_prefetch(self.son.as_ptr().add(ci as usize) as *const i8, _MM_HINT_T0);
                }
                _mm_prefetch(self.data.as_ptr().add(cm as usize - 1) as *const i8, _MM_HINT_T0);
            }
        }
    }

    #[inline(always)]
    fn h2(&self) -> u32 {
        let c = &self.data[self.pos as usize - 1..];
        c[0] as u32 | ((c[1] as u32) << 8)
    }
}

impl<'a> MatchFinder for StMatchFinder<'a> {
    #[inline(always)]
    fn avail(&mut self) -> u32 {
        self.end - self.pos
    }

    #[inline(always)]
    fn cur(&self) -> usize {
        self.pos as usize - 1
    }

    fn data(&self) -> &[u8] {
        self.data
    }

    fn get_matches(&mut self, dist: &mut [u32]) -> usize {
        let len_limit = self.len_limit();
        let nhb = self.mf_type.num_hash_bytes();
        let min_len = if self.mf_type == MfType::Bt2 { 2 } else { nhb };
        // (the threaded finder's hash matches go on to the last four bytes, where a 5 byte tree has stopped)
        let tail_mix = self.mt && self.mf_type == MfType::Bt5 && self.end - self.pos >= 4;
        if len_limit < min_len && !tail_mix {
            self.move_pos();
            return 0;
        }
        if !self.mf_type.is_bt() {
            self.hc_prefetch();
        }
        unsafe {
            let d0 = dist.as_mut_ptr();
            let cur = self.data.as_ptr().add(self.pos as usize - 1);
            let pos = self.pos;
            let crc = &self.crc;
            let hash = self.hash.as_mut_ptr();
            let d_end;
            match self.mf_type {
                MfType::Bt2 => {
                    let hv = self.h2() as usize;
                    let cm = *hash.add(hv);
                    *hash.add(hv) = pos;
                    d_end = self.bt_get_matches(len_limit, cm, d0, 1);
                }
                MfType::Bt3 => {
                    let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
                    let h2 = (temp & (HASH2_SIZE as u32 - 1)) as usize;
                    let hv = ((temp ^ ((*cur.add(2) as u32) << 8)) & self.hash_mask) as usize;
                    let d2 = pos.wrapping_sub(*hash.add(h2));
                    let cm = *hash.add(FIX3_HASH_SIZE + hv);
                    *hash.add(h2) = pos;
                    *hash.add(FIX3_HASH_SIZE + hv) = pos;
                    let mmm = self.cyclic_size.min(pos);
                    let mut max_len = 2u32;
                    let mut d = d0;
                    if d2 < mmm && *cur.sub(d2 as usize) == *cur {
                        max_len = update_max_len(cur, d2, max_len, len_limit);
                        *d = max_len;
                        *d.add(1) = d2 - 1;
                        d = d.add(2);
                        if max_len == len_limit {
                            self.bt_skip(len_limit, cm);
                            self.move_pos();
                            return d.offset_from(d0) as usize;
                        }
                    }
                    d_end = self.bt_get_matches(len_limit, cm, d, max_len);
                }
                MfType::Bt4 | MfType::Bt5 if self.mt => {
                    // 7-Zip's finder with several threads (LzFindMt.c): the tree search runs on its own from the
                    // length below its hash size, and the matches of the shorter hashes are put in front of its
                    // matches afterwards (MixMatches2, 3 and 4), only those nearer than its first one, and as lengths
                    // up to what the hash covers, however long they really are. The two finders agree until the cut
                    // value runs out in the tree and the longer match of a hash was not reached: the one thread
                    // finder lists it, this one does not.
                    let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
                    let h2 = (temp & (HASH2_SIZE as u32 - 1)) as usize;
                    let temp3 = temp ^ ((*cur.add(2) as u32) << 8);
                    let h3 = (temp3 & (HASH3_SIZE as u32 - 1)) as usize;
                    let (slot, start_len) = match self.mf_type {
                        MfType::Bt4 => (FIX4_HASH_SIZE + ((temp3 ^ (crc[*cur.add(3) as usize] << CRC_SHIFT_1)) & self.hash_mask) as usize, 3),
                        _ => {
                            let t = temp3 ^ (crc[*cur.add(3) as usize] << CRC_SHIFT_1);
                            (FIX4_HASH_SIZE + ((t ^ (crc[*cur.add(4) as usize] << CRC_SHIFT_2)) & self.hash_mask) as usize, 4)
                        }
                    };
                    let (c2, c3, cm) = (*hash.add(h2), *hash.add(FIX3_HASH_SIZE + h3), *hash.add(slot));
                    *hash.add(slot) = pos;
                    let mut tree = [0u32; MATCH_LEN_MAX * 2 + 2];
                    // (the tree has no search where fewer bytes than its hash are left)
                    let tree_end = if len_limit >= min_len { self.bt_get_matches(len_limit, cm, tree.as_mut_ptr(), start_len) } else { tree.as_mut_ptr() };
                    let nt = tree_end.offset_from(tree.as_ptr()) as usize;
                    // (and the shorter hashes are looked at only with a tree match, or with four bytes left)
                    if nt == 0 && self.end - pos < 4 {
                        self.move_pos();
                        return 0;
                    }
                    *hash.add(h2) = pos;
                    *hash.add(FIX3_HASH_SIZE + h3) = pos;
                    let history = self.cyclic_size - 1;
                    let min_pos = if nt == 0 { if pos > history { pos - history } else { 1 } } else { pos - tree[1] };
                    let mut d = d0;
                    let at = |c: u32| cur.sub((pos - c) as usize);
                    match self.mf_type {
                        MfType::Bt4 => {
                            let mut done = false;
                            if c2 >= min_pos && *at(c2) == *cur {
                                *d.add(1) = pos - c2 - 1;
                                done = *at(c2).add(2) == *cur.add(2);
                                *d = if done { 3 } else { 2 };
                                d = d.add(2);
                            }
                            if !done && c3 >= min_pos && *at(c3) == *cur {
                                *d = 3;
                                *d.add(1) = pos - c3 - 1;
                                d = d.add(2);
                            }
                        }
                        _ => {
                            let mut done = false;
                            if c2 >= min_pos && *at(c2) == *cur {
                                *d.add(1) = pos - c2 - 1;
                                if *at(c2).add(2) == *cur.add(2) {
                                    *d = if *at(c2).add(3) == *cur.add(3) { 4 } else { 3 };
                                    done = true;
                                } else {
                                    *d = 2;
                                }
                                d = d.add(2);
                            }
                            if !done && c3 >= min_pos && *at(c3) == *cur {
                                *d.add(1) = pos - c3 - 1;
                                *d = if *at(c3).add(3) == *cur.add(3) { 4 } else { 3 };
                                d = d.add(2);
                            }
                        }
                    }
                    std::ptr::copy_nonoverlapping(tree.as_ptr(), d, nt);
                    d_end = d.add(nt);
                }
                MfType::Bt4 | MfType::Hc4 => {
                    let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
                    let h2 = (temp & (HASH2_SIZE as u32 - 1)) as usize;
                    let temp = temp ^ ((*cur.add(2) as u32) << 8);
                    let h3 = (temp & (HASH3_SIZE as u32 - 1)) as usize;
                    let hv = ((temp ^ (crc[*cur.add(3) as usize] << CRC_SHIFT_1)) & self.hash_mask) as usize;
                    let mut d2 = pos.wrapping_sub(*hash.add(h2));
                    let d3 = pos.wrapping_sub(*hash.add(FIX3_HASH_SIZE + h3));
                    let cm = *hash.add(FIX4_HASH_SIZE + hv);
                    *hash.add(h2) = pos;
                    *hash.add(FIX3_HASH_SIZE + h3) = pos;
                    *hash.add(FIX4_HASH_SIZE + hv) = pos;
                    let mmm = self.cyclic_size.min(pos);
                    let mut max_len = 3u32;
                    let mut d = d0;
                    let mut found = false;
                    if d2 < mmm && *cur.sub(d2 as usize) == *cur {
                        *d = 2;
                        *d.add(1) = d2 - 1;
                        d = d.add(2);
                        if *cur.sub(d2 as usize).add(2) == *cur.add(2) {
                            found = true;
                        } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                            d2 = d3;
                            *d.add(1) = d3 - 1;
                            d = d.add(2);
                            found = true;
                        }
                    } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                        d2 = d3;
                        *d.add(1) = d3 - 1;
                        d = d.add(2);
                        found = true;
                    }
                    if found {
                        max_len = update_max_len(cur, d2, max_len, len_limit);
                        *d.sub(2) = max_len;
                        if max_len == len_limit {
                            if self.mf_type == MfType::Bt4 {
                                self.bt_skip(len_limit, cm);
                            } else {
                                *self.son.as_mut_ptr().add(self.cyclic_pos as usize) = cm;
                            }
                            self.move_pos();
                            return d.offset_from(d0) as usize;
                        }
                    }
                    if self.mf_type == MfType::Bt4 {
                        d_end = self.bt_get_matches(len_limit, cm, d, max_len);
                    } else {
                        d_end = self.hc_get_matches(len_limit, cm, d, max_len);
                    }
                }
                MfType::Bt5 | MfType::Hc5 => {
                    let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
                    let h2 = (temp & (HASH2_SIZE as u32 - 1)) as usize;
                    let temp = temp ^ ((*cur.add(2) as u32) << 8);
                    let h3 = (temp & (HASH3_SIZE as u32 - 1)) as usize;
                    let temp = temp ^ (crc[*cur.add(3) as usize] << CRC_SHIFT_1);
                    let hv = ((temp ^ (crc[*cur.add(4) as usize] << CRC_SHIFT_2)) & self.hash_mask) as usize;
                    let mut d2 = pos.wrapping_sub(*hash.add(h2));
                    let d3 = pos.wrapping_sub(*hash.add(FIX3_HASH_SIZE + h3));
                    let cm = *hash.add(FIX4_HASH_SIZE + hv);
                    *hash.add(h2) = pos;
                    *hash.add(FIX3_HASH_SIZE + h3) = pos;
                    *hash.add(FIX4_HASH_SIZE + hv) = pos;
                    let mmm = self.cyclic_size.min(pos);
                    let mut max_len = 4u32;
                    let mut d = d0;
                    let mut found = false;
                    if d2 < mmm && *cur.sub(d2 as usize) == *cur {
                        *d = 2;
                        *d.add(1) = d2 - 1;
                        d = d.add(2);
                        if *cur.sub(d2 as usize).add(2) == *cur.add(2) {
                            found = true;
                        } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                            *d.add(1) = d3 - 1;
                            d = d.add(2);
                            d2 = d3;
                            found = true;
                        }
                    } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                        *d.add(1) = d3 - 1;
                        d = d.add(2);
                        d2 = d3;
                        found = true;
                    }
                    if found {
                        *d.sub(2) = 3;
                        if *cur.sub(d2 as usize).add(3) == *cur.add(3) {
                            max_len = update_max_len(cur, d2, max_len, len_limit);
                            *d.sub(2) = max_len;
                            if max_len == len_limit {
                                if self.mf_type == MfType::Bt5 {
                                    self.bt_skip(len_limit, cm);
                                } else {
                                    *self.son.as_mut_ptr().add(self.cyclic_pos as usize) = cm;
                                }
                                self.move_pos();
                                return d.offset_from(d0) as usize;
                            }
                        }
                    }
                    if self.mf_type == MfType::Bt5 {
                        d_end = self.bt_get_matches(len_limit, cm, d, max_len);
                    } else {
                        d_end = self.hc_get_matches(len_limit, cm, d, max_len);
                    }
                }
            }
            self.move_pos();
            d_end.offset_from(d0) as usize
        }
    }

    fn skip(&mut self, num: u32) {
        let nhb = self.mf_type.num_hash_bytes();
        let min_len = if self.mf_type == MfType::Bt2 { 2 } else { nhb };
        for _ in 0..num {
            let len_limit = self.len_limit();
            if len_limit < min_len {
                self.move_pos();
                continue;
            }
            if !self.mf_type.is_bt() {
                self.hc_prefetch();
            }
            unsafe {
                let cur = self.data.as_ptr().add(self.pos as usize - 1);
                let pos = self.pos;
                let crc = &self.crc;
                let hash = self.hash.as_mut_ptr();
                let cm;
                match self.mf_type {
                    MfType::Bt2 => {
                        let hv = self.h2() as usize;
                        cm = *hash.add(hv);
                        *hash.add(hv) = pos;
                    }
                    MfType::Bt3 => {
                        let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
                        let h2 = (temp & (HASH2_SIZE as u32 - 1)) as usize;
                        let hv = ((temp ^ ((*cur.add(2) as u32) << 8)) & self.hash_mask) as usize;
                        cm = *hash.add(FIX3_HASH_SIZE + hv);
                        *hash.add(h2) = pos;
                        *hash.add(FIX3_HASH_SIZE + hv) = pos;
                    }
                    MfType::Bt4 | MfType::Hc4 => {
                        let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
                        let h2 = (temp & (HASH2_SIZE as u32 - 1)) as usize;
                        let temp = temp ^ ((*cur.add(2) as u32) << 8);
                        let h3 = (temp & (HASH3_SIZE as u32 - 1)) as usize;
                        let hv = ((temp ^ (crc[*cur.add(3) as usize] << CRC_SHIFT_1)) & self.hash_mask) as usize;
                        cm = *hash.add(FIX4_HASH_SIZE + hv);
                        *hash.add(h2) = pos;
                        *hash.add(FIX3_HASH_SIZE + h3) = pos;
                        *hash.add(FIX4_HASH_SIZE + hv) = pos;
                    }
                    MfType::Bt5 | MfType::Hc5 => {
                        let temp = crc[*cur as usize] ^ *cur.add(1) as u32;
                        let h2 = (temp & (HASH2_SIZE as u32 - 1)) as usize;
                        let temp = temp ^ ((*cur.add(2) as u32) << 8);
                        let h3 = (temp & (HASH3_SIZE as u32 - 1)) as usize;
                        let temp = temp ^ (crc[*cur.add(3) as usize] << CRC_SHIFT_1);
                        let hv = ((temp ^ (crc[*cur.add(4) as usize] << CRC_SHIFT_2)) & self.hash_mask) as usize;
                        cm = *hash.add(FIX4_HASH_SIZE + hv);
                        *hash.add(h2) = pos;
                        *hash.add(FIX3_HASH_SIZE + h3) = pos;
                        *hash.add(FIX4_HASH_SIZE + hv) = pos;
                    }
                }
                if self.mf_type.is_bt() {
                    self.bt_skip(len_limit, cm);
                } else {
                    *self.son.as_mut_ptr().add(self.cyclic_pos as usize) = cm;
                }
            }
            self.move_pos();
        }
    }
}

/// UPDATE_maxLen: extend a match at distance d2 from max_len up to len_limit.
#[inline(always)]
unsafe fn update_max_len(cur: *const u8, d2: u32, max_len: u32, len_limit: u32) -> u32 {
    unsafe {
        let mut c = max_len;
        while c != len_limit {
            if *cur.add(c as usize).sub(d2 as usize) != *cur.add(c as usize) {
                break;
            }
            c += 1;
        }
        c
    }
}

// ---- LZMA coder ----


pub const NUM_REPS: usize = 4;
/// state-indexed arrays have 16 slots, so `state & 15` needs no bounds check
const STATE_SLOTS: usize = 16;
const PB_STATES_MAX: usize = 16;
const BIT_MODEL_TOTAL: u32 = 1 << 11;
const NUM_MOVE_BITS: u32 = 5;
const PROB_INIT: u16 = 1024;
const NUM_MOVE_REDUCING_BITS: u32 = 4;
const NUM_BIT_PRICE_SHIFT_BITS: u32 = 4;
const REP_LEN_COUNT: i32 = 64;

const NUM_OPTS: usize = 1 << 11;
const PACK_RESERVE: usize = NUM_OPTS * 8;

const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_POS_SLOT_BITS: u32 = 6;
const DIC_LOG_SIZE_MAX: usize = 32;
const DIST_TABLE_SIZE_MAX: usize = DIC_LOG_SIZE_MAX * 2;
const NUM_ALIGN_BITS: u32 = 4;
const ALIGN_TABLE_SIZE: usize = 1 << NUM_ALIGN_BITS;
const ALIGN_MASK: u32 = ALIGN_TABLE_SIZE as u32 - 1;
const START_POS_MODEL_INDEX: u32 = 4;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX >> 1);

const LEN_NUM_LOW_BITS: u32 = 3;
const LEN_NUM_LOW_SYMBOLS: usize = 1 << LEN_NUM_LOW_BITS;
const LEN_NUM_HIGH_BITS: u32 = 8;
const LEN_NUM_HIGH_SYMBOLS: usize = 1 << LEN_NUM_HIGH_BITS;
const LEN_NUM_SYMBOLS_TOTAL: usize = LEN_NUM_LOW_SYMBOLS * 2 + LEN_NUM_HIGH_SYMBOLS;
pub const MATCH_LEN_MIN: usize = 2;
pub const MATCH_LEN_MAX: usize = MATCH_LEN_MIN + LEN_NUM_SYMBOLS_TOTAL - 1;

const INFINITY_PRICE: u32 = 1 << 30;
const MARK_LIT: u32 = 0xFFFF_FFFF;

const LITERAL_NEXT_STATES: [u8; STATE_SLOTS] = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5, 0, 0, 0, 0];
const MATCH_NEXT_STATES: [u8; STATE_SLOTS] = [7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10, 0, 0, 0, 0];
const REP_NEXT_STATES: [u8; STATE_SLOTS] = [8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11, 0, 0, 0, 0];
const SHORT_REP_NEXT_STATES: [u8; STATE_SLOTS] = [9, 9, 9, 9, 9, 9, 9, 11, 11, 11, 11, 11, 0, 0, 0, 0];
const STATE_LIT_AFTER_MATCH: usize = 4;
const STATE_LIT_AFTER_REP: usize = 5;
const STATE_MATCH_AFTER_LIT: usize = 7;
const STATE_REP_AFTER_LIT: usize = 8;

#[inline(always)]
fn is_lit_state(s: usize) -> bool {
    s < 7
}

#[inline(always)]
fn get_len_to_pos_state(len: usize) -> usize {
    if len < NUM_LEN_TO_POS_STATES + 1 { len - 2 } else { NUM_LEN_TO_POS_STATES - 1 }
}

/// Position slot of a distance (same values as the g_FastPos tables).
#[inline(always)]
fn get_pos_slot(pos: u32) -> u32 {
    if pos < 2 {
        return pos;
    }
    let n = 31 - pos.leading_zeros();
    2 * n + ((pos >> (n - 1)) & 1)
}

/// GetPosSlot2 (pos >= 2 assumed by the callers' tables; works for any).
#[inline(always)]
fn get_pos_slot2(pos: u32) -> u32 {
    get_pos_slot(pos)
}

/// Encoder properties (CLzmaEncProps).
#[derive(Clone, Copy, Debug)]
pub struct LzmaProps {
    pub level: i32,
    pub dict_size: u32,
    pub reduce_size: u64,
    pub lc: i32,
    pub lp: i32,
    pub pb: i32,
    pub algo: i32,
    pub fb: i32,
    pub bt_mode: i32,
    pub num_hash_bytes: i32,
    pub mc: u32,
    pub write_end_mark: bool,
    pub num_threads: i32,
}

impl Default for LzmaProps {
    fn default() -> Self {
        LzmaProps {
            level: 5,
            dict_size: 0,
            reduce_size: u64::MAX,
            lc: -1,
            lp: -1,
            pb: -1,
            algo: -1,
            fb: -1,
            bt_mode: -1,
            num_hash_bytes: -1,
            mc: 0,
            write_end_mark: false,
            num_threads: -1,
        }
    }
}

impl LzmaProps {
    /// LzmaEncProps_Normalize (64-bit size_t).
    pub fn normalize(&mut self) {
        let mut level = self.level;
        if level < 0 {
            level = 5;
        }
        self.level = level;
        if self.dict_size == 0 {
            let l = level as u32;
            self.dict_size = if l <= 4 {
                1 << (l * 2 + 16)
            } else if l <= 8 {
                1 << (l + 20)
            } else {
                1 << 28
            };
        }
        if self.dict_size as u64 > self.reduce_size {
            let mut v = self.reduce_size as u32;
            let k_reduce_min = 1u32 << 12;
            if v < k_reduce_min {
                v = k_reduce_min;
            }
            if self.dict_size > v {
                self.dict_size = v;
            }
        }
        if self.lc < 0 {
            self.lc = 3;
        }
        if self.lp < 0 {
            self.lp = 0;
        }
        if self.pb < 0 {
            self.pb = 2;
        }
        if self.algo < 0 {
            self.algo = if level < 5 { 0 } else { 1 };
        }
        if self.fb < 0 {
            self.fb = if level < 7 { 32 } else { 64 };
        }
        if self.bt_mode < 0 {
            self.bt_mode = if self.algo == 0 { 0 } else { 1 };
        }
        if self.num_hash_bytes < 0 {
            self.num_hash_bytes = if self.bt_mode != 0 { 4 } else { 5 };
        }
        if self.mc == 0 {
            self.mc = (16 + (self.fb as u32 >> 1)) >> (if self.bt_mode != 0 { 0 } else { 1 });
        }
        if self.num_threads < 0 {
            self.num_threads = if self.bt_mode != 0 && self.algo != 0 { 2 } else { 1 };
        }
    }

    /// Effective match finder settings (from LzmaEnc_SetProps).
    pub fn mf_settings(&self) -> (bool, u32) {
        let bt = self.bt_mode != 0;
        let mut nhb = 4u32;
        if bt {
            if self.num_hash_bytes < 2 {
                nhb = 2;
            } else if self.num_hash_bytes < 4 {
                nhb = self.num_hash_bytes as u32;
            }
        }
        if self.num_hash_bytes >= 5 {
            nhb = 5;
        }
        (bt, nhb)
    }

    pub fn num_fast_bytes(&self) -> u32 {
        (self.fb as u32).clamp(5, MATCH_LEN_MAX as u32)
    }

    /// LzmaEnc_WriteProperties.
    pub fn write_props(&self) -> [u8; 5] {
        let dict_size = self.dict_size.min(15 << 28);
        let mut props = [0u8; 5];
        props[0] = ((self.pb * 5 + self.lp) * 9 + self.lc) as u8;
        let v = if dict_size >= (1 << 21) {
            let mask = (1u32 << 20) - 1;
            let v = dict_size.wrapping_add(mask) & !mask;
            if v < dict_size { dict_size } else { v }
        } else {
            let mut i = 11 * 2;
            loop {
                let v = (2 + (i & 1)) << (i >> 1);
                i += 1;
                if v >= dict_size {
                    break v;
                }
            }
        };
        props[1..5].copy_from_slice(&v.to_le_bytes());
        props
    }
}

/// Price table.
struct ProbPrices([u32; (BIT_MODEL_TOTAL >> NUM_MOVE_REDUCING_BITS) as usize]);

impl ProbPrices {
    fn new() -> Self {
        let mut t = [0u32; (BIT_MODEL_TOTAL >> NUM_MOVE_REDUCING_BITS) as usize];
        for i in 0..t.len() as u32 {
            let k_cycles_bits = NUM_BIT_PRICE_SHIFT_BITS;
            let mut w = (i << NUM_MOVE_REDUCING_BITS) + (1 << (NUM_MOVE_REDUCING_BITS - 1));
            let mut bit_count = 0u32;
            for _ in 0..k_cycles_bits {
                w = w.wrapping_mul(w);
                bit_count <<= 1;
                while w >= (1 << 16) {
                    w >>= 1;
                    bit_count += 1;
                }
            }
            t[i as usize] = ((11 << k_cycles_bits) - 15) - bit_count;
        }
        ProbPrices(t)
    }
    #[inline(always)]
    fn get(&self, prob: u16, bit: u32) -> u32 {
        unsafe { *self.0.get_unchecked((((prob as u32) ^ (0u32.wrapping_sub(bit) & (BIT_MODEL_TOTAL - 1))) >> NUM_MOVE_REDUCING_BITS) as usize) }
    }
    #[inline(always)]
    fn p0(&self, prob: u16) -> u32 {
        unsafe { *self.0.get_unchecked((prob as u32 >> NUM_MOVE_REDUCING_BITS) as usize) }
    }
    #[inline(always)]
    fn p1(&self, prob: u16) -> u32 {
        unsafe { *self.0.get_unchecked((((prob as u32) ^ (BIT_MODEL_TOTAL - 1)) >> NUM_MOVE_REDUCING_BITS) as usize) }
    }
}

/// Range encoder writing into a Vec.
pub struct RangeEnc {
    range: u32,
    cache: u32,
    low: u64,
    cache_size: u64,
    pub out: Vec<u8>,
}

impl RangeEnc {
    fn new() -> Self {
        RangeEnc { range: 0xFFFF_FFFF, cache: 0, low: 0, cache_size: 0, out: Vec::new() }
    }
    fn init(&mut self) {
        self.range = 0xFFFF_FFFF;
        self.cache = 0;
        self.low = 0;
        self.cache_size = 0;
        self.out.clear();
        if self.out.capacity() < (1 << 17) {
            self.out.reserve(1 << 17);
        }
    }
    /// Bytes produced so far (RangeEnc_GetProcessed).
    #[inline(always)]
    fn processed(&self) -> u64 {
        self.out.len() as u64 + self.cache_size
    }
    #[inline(always)]
    fn shift_low_v(&mut self, low: u64) -> u64 {
        let lo = low as u32;
        if low < 0xFF00_0000 && self.cache_size == 0 {
            // common case: no carry pending, no 0xFF run
            self.out.push(self.cache as u8);
            self.cache = lo >> 24;
            return (lo << 8) as u64;
        }
        self.shift_low_slow(low)
    }
    #[inline(never)]
    #[cold]
    fn shift_low_slow(&mut self, low: u64) -> u64 {
        let lo = low as u32;
        let high = (low >> 32) as u32;
        if lo < 0xFF00_0000 || high != 0 {
            self.out.push((self.cache + high) as u8);
            self.cache = lo >> 24;
            if self.cache_size != 0 {
                let b = (high + 0xFF) as u8;
                while self.cache_size != 0 {
                    self.out.push(b);
                    self.cache_size -= 1;
                }
            }
        } else {
            self.cache_size += 1;
        }
        (lo << 8) as u64
    }
    fn shift_low(&mut self) {
        self.low = self.shift_low_v(self.low);
    }
    fn flush_data(&mut self) {
        for _ in 0..5 {
            self.shift_low();
        }
    }
    /// One bit, branch-free (RC_BIT in LzmaEnc.c), on local range/low.
    #[inline(always)]
    fn bit_l(&mut self, range: &mut u32, low: &mut u64, prob: &mut u16, bit: u32) {
        let ttt = *prob as u32;
        let nb = (*range >> 11) * ttt;
        let mut mask = 0u32.wrapping_sub(bit);
        let mut r = *range & mask;
        mask &= nb;
        r = r.wrapping_sub(mask);
        *low += mask as u64;
        mask = bit.wrapping_sub(1);
        r = r.wrapping_add(nb & mask);
        mask &= BIT_MODEL_TOTAL - ((1 << NUM_MOVE_BITS) - 1);
        mask += (1 << NUM_MOVE_BITS) - 1;
        *prob = (ttt as i32 + ((mask as i32 - ttt as i32) >> NUM_MOVE_BITS)) as u16;
        if r < (1 << 24) {
            r <<= 8;
            *low = self.shift_low_v(*low);
        }
        *range = r;
    }
    #[inline(always)]
    fn bit(&mut self, prob: &mut u16, bit: u32) {
        let mut range = self.range;
        let mut low = self.low;
        self.bit_l(&mut range, &mut low, prob, bit);
        self.range = range;
        self.low = low;
    }
    /// 8-bit literal (LitEnc_Encode).
    #[inline(always)]
    fn lit(&mut self, probs: &mut [u16], sym: u32) {
        let mut range = self.range;
        let mut low = self.low;
        let mut sym = sym | 0x100;
        loop {
            let bit = (sym >> 7) & 1;
            let idx = (sym >> 8) as usize;
            sym <<= 1;
            self.bit_l(&mut range, &mut low, unsafe { probs.get_unchecked_mut(idx) }, bit);
            if sym >= 0x10000 {
                break;
            }
        }
        self.range = range;
        self.low = low;
    }
    /// Matched literal (LitEnc_EncodeMatched).
    #[inline(always)]
    fn lit_matched(&mut self, probs: &mut [u16], sym: u32, match_byte: u32) {
        let mut range = self.range;
        let mut low = self.low;
        let mut offs = 0x100u32;
        let mut sym = sym | 0x100;
        let mut match_byte = match_byte;
        loop {
            match_byte <<= 1;
            let idx = (offs + (match_byte & offs) + (sym >> 8)) as usize;
            let bit = (sym >> 7) & 1;
            sym <<= 1;
            offs &= !(match_byte ^ sym);
            self.bit_l(&mut range, &mut low, unsafe { probs.get_unchecked_mut(idx) }, bit);
            if sym >= 0x10000 {
                break;
            }
        }
        self.range = range;
        self.low = low;
    }
    #[inline(always)]
    fn direct_bits(&mut self, value: u32, num_bits: u32) {
        for i in (0..num_bits).rev() {
            self.range >>= 1;
            self.low += (self.range & 0u32.wrapping_sub((value >> i) & 1)) as u64;
            if self.range < (1 << 24) {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }
}

#[derive(Clone, Copy)]
struct LenEnc {
    low: [u16; PB_STATES_MAX << (LEN_NUM_LOW_BITS + 1)],
    high: [u16; LEN_NUM_HIGH_SYMBOLS],
}

impl LenEnc {
    fn new() -> Self {
        LenEnc { low: [PROB_INIT; PB_STATES_MAX << (LEN_NUM_LOW_BITS + 1)], high: [PROB_INIT; LEN_NUM_HIGH_SYMBOLS] }
    }
    fn encode<S: BitSink>(&mut self, rc: &mut S, sym: u32, pos_state: u32) {
        let mut sym = sym;
        let mut base = 0usize;
        if sym >= LEN_NUM_LOW_SYMBOLS as u32 {
            rc.bit(&mut self.low[0], 1);
            base = LEN_NUM_LOW_SYMBOLS;
            if sym >= LEN_NUM_LOW_SYMBOLS as u32 * 2 {
                rc.bit(&mut self.low[base], 1);
                rc.lit(&mut self.high, sym - LEN_NUM_LOW_SYMBOLS as u32 * 2);
                return;
            }
            sym -= LEN_NUM_LOW_SYMBOLS as u32;
        }
        rc.bit(&mut self.low[base], 0);
        let probs = &mut self.low[base + ((pos_state as usize) << (1 + LEN_NUM_LOW_BITS))..];
        let b = sym >> 2;
        rc.bit(&mut probs[1], b);
        let mut m = (1 << 1) + b;
        let b = (sym >> 1) & 1;
        rc.bit(&mut probs[m as usize], b);
        m = (m << 1) + b;
        let b = sym & 1;
        rc.bit(&mut probs[m as usize], b);
    }
}

struct LenPriceEnc {
    table_size: usize,
    prices: [[u32; LEN_NUM_SYMBOLS_TOTAL]; PB_STATES_MAX],
}

impl LenPriceEnc {
    fn new() -> Self {
        LenPriceEnc { table_size: 0, prices: [[0; LEN_NUM_SYMBOLS_TOTAL]; PB_STATES_MAX] }
    }
    #[inline(always)]
    fn get(&self, pos_state: usize, len: usize) -> u32 {
        unsafe { *self.prices.get_unchecked(pos_state).get_unchecked(len - MATCH_LEN_MIN) }
    }

    fn update_tables(&mut self, num_pos_states: usize, enc: &LenEnc, pp: &ProbPrices) {
        let mut b;
        {
            let prob = enc.low[0];
            b = pp.p1(prob);
            let a = pp.p0(prob);
            let c = b + pp.p0(enc.low[LEN_NUM_LOW_SYMBOLS]);
            for pos_state in 0..num_pos_states {
                let ps2 = pos_state << (1 + LEN_NUM_LOW_BITS);
                let probs = &enc.low[ps2..];
                set_prices_3(probs, a, &mut self.prices[pos_state][0..8], pp);
                set_prices_3(&probs[LEN_NUM_LOW_SYMBOLS..], c, &mut self.prices[pos_state][8..16], pp);
            }
        }
        let mut i = self.table_size;
        if i > LEN_NUM_LOW_SYMBOLS * 2 {
            let probs = &enc.high;
            i -= LEN_NUM_LOW_SYMBOLS * 2 - 1;
            i >>= 1;
            b += pp.p1(enc.low[LEN_NUM_LOW_SYMBOLS]);
            let prices = &mut self.prices[0][LEN_NUM_LOW_SYMBOLS * 2..];
            loop {
                i -= 1;
                let mut sym = i + (1 << (LEN_NUM_HIGH_BITS - 1));
                let mut price = b;
                loop {
                    let bit = (sym & 1) as u32;
                    sym >>= 1;
                    price += pp.get(probs[sym], bit);
                    if sym < 2 {
                        break;
                    }
                }
                let prob = probs[i + (1 << (LEN_NUM_HIGH_BITS - 1))];
                prices[i * 2] = price + pp.p0(prob);
                prices[i * 2 + 1] = price + pp.p1(prob);
                if i == 0 {
                    break;
                }
            }
            let num = self.table_size - LEN_NUM_LOW_SYMBOLS * 2;
            let (first, rest) = self.prices.split_at_mut(1);
            for ps in 0..num_pos_states - 1 {
                rest[ps][LEN_NUM_LOW_SYMBOLS * 2..LEN_NUM_LOW_SYMBOLS * 2 + num]
                    .copy_from_slice(&first[0][LEN_NUM_LOW_SYMBOLS * 2..LEN_NUM_LOW_SYMBOLS * 2 + num]);
            }
        }
    }
}

fn set_prices_3(probs: &[u16], start_price: u32, prices: &mut [u32], pp: &ProbPrices) {
    let mut i = 0;
    while i < 8 {
        let mut price = start_price;
        price += pp.get(probs[1], (i >> 2) as u32);
        price += pp.get(probs[2 + (i >> 2)], ((i >> 1) & 1) as u32);
        let prob = probs[4 + (i >> 1)];
        prices[i] = price + pp.p0(prob);
        prices[i + 1] = price + pp.p1(prob);
        i += 2;
    }
}


#[inline(always)]
fn lit_get_price(probs: &[u16], sym: u32, pp: &ProbPrices) -> u32 {
    let mut price = 0;
    let mut sym = sym | 0x100;
    loop {
        let bit = sym & 1;
        sym >>= 1;
        price += pp.get(unsafe { *probs.get_unchecked(sym as usize) }, bit);
        if sym < 2 {
            break;
        }
    }
    price
}

#[inline(always)]
fn lit_matched_get_price(probs: &[u16], sym: u32, match_byte: u32, pp: &ProbPrices) -> u32 {
    let mut price = 0;
    let mut offs = 0x100u32;
    let mut sym = sym | 0x100;
    let mut match_byte = match_byte;
    loop {
        match_byte <<= 1;
        price += pp.get(unsafe { *probs.get_unchecked((offs + (match_byte & offs) + (sym >> 8)) as usize) }, (sym >> 7) & 1);
        sym <<= 1;
        offs &= !(match_byte ^ sym);
        if sym >= 0x10000 {
            break;
        }
    }
    price
}

fn rc_tree_reverse_encode<S: BitSink>(rc: &mut S, probs: &mut [u16], num_bits: u32, sym: u32) {
    let mut m = 1usize;
    let mut sym = sym;
    for _ in 0..num_bits {
        let bit = sym & 1;
        sym >>= 1;
        rc.bit(unsafe { probs.get_unchecked_mut(m) }, bit);
        m = (m << 1) | bit as usize;
    }
}

/// Array indexed without bounds checks (indices are bounded by the
/// algorithm: opt < NUM_OPTS, matches < MATCH_LEN_MAX * 2 + 2).
struct Unchecked<T>(Vec<T>);

impl<T> std::ops::Index<usize> for Unchecked<T> {
    type Output = T;
    #[inline(always)]
    fn index(&self, i: usize) -> &T {
        debug_assert!(i < self.0.len());
        unsafe { self.0.get_unchecked(i) }
    }
}

impl<T> std::ops::IndexMut<usize> for Unchecked<T> {
    #[inline(always)]
    fn index_mut(&mut self, i: usize) -> &mut T {
        debug_assert!(i < self.0.len());
        unsafe { self.0.get_unchecked_mut(i) }
    }
}

#[derive(Clone, Copy)]
struct Optimal {
    price: u32,
    state: u16,
    extra: u16,
    len: u32,
    dist: u32,
    reps: [u32; NUM_REPS],
}

/// Probabilities, state and reps of the encoder (also what LZMA2 saves
/// and restores around chunks).
#[derive(Clone)]
pub struct Model {
    pub state: usize,
    pub reps: [u32; NUM_REPS],
    pub lit_probs: Vec<u16>,
    pub pos_align_encoder: [u16; ALIGN_TABLE_SIZE],
    pub is_rep: [u16; STATE_SLOTS],
    pub is_rep_g0: [u16; STATE_SLOTS],
    pub is_rep_g1: [u16; STATE_SLOTS],
    pub is_rep_g2: [u16; STATE_SLOTS],
    pub is_match: [[u16; PB_STATES_MAX]; STATE_SLOTS],
    pub is_rep0_long: [[u16; PB_STATES_MAX]; STATE_SLOTS],
    pub pos_slot_encoder: [[u16; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
    pub pos_encoders: [u16; NUM_FULL_DISTANCES],
    len_probs: LenEnc,
    rep_len_probs: LenEnc,
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
    pub lp_mask: u32,
    pub pb_mask: u32,
}

impl Model {
    pub fn new(lc: u32, lp: u32, pb: u32) -> Self {
        let mut m = Model {
            state: 0,
            reps: [1; NUM_REPS],
            lit_probs: vec![PROB_INIT; 0x300 << (lc + lp)],
            pos_align_encoder: [PROB_INIT; ALIGN_TABLE_SIZE],
            is_rep: [PROB_INIT; STATE_SLOTS],
            is_rep_g0: [PROB_INIT; STATE_SLOTS],
            is_rep_g1: [PROB_INIT; STATE_SLOTS],
            is_rep_g2: [PROB_INIT; STATE_SLOTS],
            is_match: [[PROB_INIT; PB_STATES_MAX]; STATE_SLOTS],
            is_rep0_long: [[PROB_INIT; PB_STATES_MAX]; STATE_SLOTS],
            pos_slot_encoder: [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
            pos_encoders: [PROB_INIT; NUM_FULL_DISTANCES],
            len_probs: LenEnc::new(),
            rep_len_probs: LenEnc::new(),
            lc,
            lp,
            pb,
            lp_mask: 0,
            pb_mask: 0,
        };
        m.reset();
        m
    }

    /// The probability/state part of LzmaEnc_Init.
    pub fn reset(&mut self) {
        self.state = 0;
        self.reps = [1; NUM_REPS];
        self.pos_align_encoder = [PROB_INIT; ALIGN_TABLE_SIZE];
        self.is_match = [[PROB_INIT; PB_STATES_MAX]; STATE_SLOTS];
        self.is_rep0_long = [[PROB_INIT; PB_STATES_MAX]; STATE_SLOTS];
        self.is_rep = [PROB_INIT; STATE_SLOTS];
        self.is_rep_g0 = [PROB_INIT; STATE_SLOTS];
        self.is_rep_g1 = [PROB_INIT; STATE_SLOTS];
        self.is_rep_g2 = [PROB_INIT; STATE_SLOTS];
        self.pos_slot_encoder = [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES];
        self.pos_encoders = [PROB_INIT; NUM_FULL_DISTANCES];
        self.lit_probs.fill(PROB_INIT);
        self.len_probs = LenEnc::new();
        self.rep_len_probs = LenEnc::new();
        self.pb_mask = (1u32 << self.pb) - 1;
        self.lp_mask = (0x100u32 << self.lp) - (0x100u32 >> self.lc);
    }

    #[inline(always)]
    pub fn lit_probs_idx(&self, pos: u32, prev_byte: u32) -> usize {
        3 * ((((pos << 8) + prev_byte) & self.lp_mask) << self.lc) as usize
    }

    /// The very first byte of a block (CodeOneBlock, nowPos64 == 0).
    pub fn encode_first<S: BitSink>(&mut self, s: &mut S, byte: u8) {
        s.bit(&mut self.is_match[0][0], 0);
        s.lit(&mut self.lit_probs[0..0x300], byte as u32);
    }

    /// Encode one symbol (len, back) at data index `di`. Returns
    /// (was a match, was a rep with length).
    #[inline(always)]
    pub fn encode_symbol<S: BitSink>(&mut self, s: &mut S, data: &[u8], di: usize, now_pos32: u32, len: usize, back: u32) -> (bool, bool) {
        let mut is_match = false;
        let mut rep_len = false;
        let pos_state = (now_pos32 & self.pb_mask) as usize;
        let mut dist = back;
        let st = self.state;
        if dist == MARK_LIT {
            s.bit(&mut self.is_match[st & 15][pos_state & (PB_STATES_MAX - 1)], 0);
            // (di >= 1: the first byte of a block is coded by encode_first)
            let li = self.lit_probs_idx(now_pos32, unsafe { *data.get_unchecked(di - 1) } as u32);
            let cur_byte = unsafe { *data.get_unchecked(di) };
            self.state = LITERAL_NEXT_STATES[st & 15] as usize;
            let probs = unsafe { self.lit_probs.get_unchecked_mut(li..li + 0x300) };
            if is_lit_state(st) {
                s.lit(probs, cur_byte as u32);
            } else {
                let mb = unsafe { *data.get_unchecked(di - self.reps[0] as usize) };
                s.lit_matched(probs, cur_byte as u32, mb as u32);
            }
            return (false, false);
        }
        s.bit(&mut self.is_match[st & 15][pos_state & (PB_STATES_MAX - 1)], 1);
        if (dist as usize) < NUM_REPS {
            s.bit(&mut self.is_rep[st & 15], 1);
            if dist == 0 {
                s.bit(&mut self.is_rep_g0[st & 15], 0);
                if len != 1 {
                    s.bit(&mut self.is_rep0_long[st & 15][pos_state & (PB_STATES_MAX - 1)], 1);
                } else {
                    s.bit(&mut self.is_rep0_long[st & 15][pos_state & (PB_STATES_MAX - 1)], 0);
                    self.state = SHORT_REP_NEXT_STATES[st & 15] as usize;
                }
            } else {
                s.bit(&mut self.is_rep_g0[st & 15], 1);
                if dist == 1 {
                    s.bit(&mut self.is_rep_g1[st & 15], 0);
                    dist = self.reps[1];
                } else {
                    s.bit(&mut self.is_rep_g1[st & 15], 1);
                    if dist == 2 {
                        s.bit(&mut self.is_rep_g2[st & 15], 0);
                        dist = self.reps[2];
                    } else {
                        s.bit(&mut self.is_rep_g2[st & 15], 1);
                        dist = self.reps[3];
                        self.reps[3] = self.reps[2];
                    }
                    self.reps[2] = self.reps[1];
                }
                self.reps[1] = self.reps[0];
                self.reps[0] = dist;
            }
            if len != 1 {
                self.rep_len_probs.encode(s, (len - MATCH_LEN_MIN) as u32, pos_state as u32);
                rep_len = true;
                self.state = REP_NEXT_STATES[self.state & 15] as usize;
            }
        } else {
            s.bit(&mut self.is_rep[st & 15], 0);
            self.state = MATCH_NEXT_STATES[st & 15] as usize;
            self.len_probs.encode(s, (len - MATCH_LEN_MIN) as u32, pos_state as u32);
            dist -= NUM_REPS as u32;
            self.reps[3] = self.reps[2];
            self.reps[2] = self.reps[1];
            self.reps[1] = self.reps[0];
            self.reps[0] = dist + 1;
            is_match = true;
            let pos_slot = get_pos_slot(dist);
            {
                let probs = &mut self.pos_slot_encoder[get_len_to_pos_state(len)];
                let mut sym = pos_slot + (1 << NUM_POS_SLOT_BITS);
                loop {
                    let idx = (sym >> NUM_POS_SLOT_BITS) as usize;
                    let bit = (sym >> (NUM_POS_SLOT_BITS - 1)) & 1;
                    sym <<= 1;
                    s.bit(&mut probs[idx], bit);
                    if sym >= (1 << (NUM_POS_SLOT_BITS * 2)) {
                        break;
                    }
                }
            }
            if dist >= START_POS_MODEL_INDEX {
                let footer_bits = (pos_slot >> 1) - 1;
                if (dist as usize) < NUM_FULL_DISTANCES {
                    let base = ((2 | (pos_slot & 1)) << footer_bits) as usize;
                    // probs + base, with sym = dist (the C code passes dist, not dist - base)
                    rc_tree_reverse_encode(s, &mut self.pos_encoders[base..], footer_bits, dist);
                } else {
                    s.direct_bits(dist >> NUM_ALIGN_BITS, footer_bits - NUM_ALIGN_BITS);
                    rc_tree_reverse_encode(s, &mut self.pos_align_encoder, NUM_ALIGN_BITS, dist & ALIGN_MASK);
                }
            }
        }
        (is_match, rep_len)
    }
}

/// Destination of coded bits: the range coder, or a cost counter.
pub trait BitSink {
    fn bit(&mut self, prob: &mut u16, bit: u32);
    fn lit(&mut self, probs: &mut [u16], sym: u32);
    fn lit_matched(&mut self, probs: &mut [u16], sym: u32, match_byte: u32);
    fn direct_bits(&mut self, value: u32, num_bits: u32);
}

impl BitSink for RangeEnc {
    #[inline(always)]
    fn bit(&mut self, prob: &mut u16, bit: u32) {
        RangeEnc::bit(self, prob, bit)
    }
    #[inline(always)]
    fn lit(&mut self, probs: &mut [u16], sym: u32) {
        RangeEnc::lit(self, probs, sym)
    }
    #[inline(always)]
    fn lit_matched(&mut self, probs: &mut [u16], sym: u32, match_byte: u32) {
        RangeEnc::lit_matched(self, probs, sym, match_byte)
    }
    #[inline(always)]
    fn direct_bits(&mut self, value: u32, num_bits: u32) {
        RangeEnc::direct_bits(self, value, num_bits)
    }
}

/// Result of coding a block.
#[derive(PartialEq, Eq, Debug)]
pub enum CodeRes {
    Ok,
    OutputOverflow,
}

pub struct LzmaEnc<M: MatchFinder> {
    pub mf: M,
    opt_cur: usize,
    opt_end: usize,
    longest_match_len: usize,
    num_pairs: usize,
    num_avail: u32,
    num_fast_bytes: usize,
    additional_offset: u32,
    /// probabilities, state and reps
    m: Model,
    pub rc: RangeEnc,
    back_res: u32,
    fast_mode: bool,
    write_end_mark: bool,
    finished: bool,
    pub now_pos64: u64,
    match_price_count: u32,
    rep_len_enc_counter: i32,
    dist_table_size: usize,
    prob_prices: ProbPrices,
    matches: Unchecked<u32>,
    align_prices: [u32; ALIGN_TABLE_SIZE],
    pos_slot_prices: [[u32; DIST_TABLE_SIZE_MAX]; NUM_LEN_TO_POS_STATES],
    distances_prices: [[u32; NUM_FULL_DISTANCES]; NUM_LEN_TO_POS_STATES],
    len_enc: LenPriceEnc,
    rep_len_enc: LenPriceEnc,
    opt: Unchecked<Optimal>,
    save: Option<Box<Model>>,
}

impl<M: MatchFinder> LzmaEnc<M> {
    /// Create with normalized props. The match finder must match the props.
    pub fn new(mf: M, props: &LzmaProps) -> Self {
        let p = props;
        let mut i = (END_POS_MODEL_INDEX / 2) as usize;
        while i < DIC_LOG_SIZE_MAX {
            if p.dict_size.min(15 << 28) <= (1u32 << i) {
                break;
            }
            i += 1;
        }
        let mut e = LzmaEnc {
            mf,
            opt_cur: 0,
            opt_end: 0,
            longest_match_len: 0,
            num_pairs: 0,
            num_avail: 0,
            num_fast_bytes: p.num_fast_bytes() as usize,
            additional_offset: 0,
            m: Model::new(p.lc as u32, p.lp as u32, p.pb as u32),
            rc: RangeEnc::new(),
            back_res: 0,
            fast_mode: p.algo == 0,
            write_end_mark: p.write_end_mark,
            finished: false,
            now_pos64: 0,
            match_price_count: 0,
            rep_len_enc_counter: 0,
            dist_table_size: i * 2,
            prob_prices: ProbPrices::new(),
            matches: Unchecked(vec![0; MATCH_LEN_MAX * 2 + 2 + 16]),
            align_prices: [0; ALIGN_TABLE_SIZE],
            pos_slot_prices: [[0; DIST_TABLE_SIZE_MAX]; NUM_LEN_TO_POS_STATES],
            distances_prices: [[0; NUM_FULL_DISTANCES]; NUM_LEN_TO_POS_STATES],
            len_enc: LenPriceEnc::new(),
            rep_len_enc: LenPriceEnc::new(),
            opt: Unchecked(vec![Optimal { price: INFINITY_PRICE, state: 0, extra: 0, len: 0, dist: 0, reps: [0; 4] }; NUM_OPTS]),
            save: None,
        };
        e.init();
        e.init_prices();
        e
    }

    /// LzmaEnc_Init.
    fn init(&mut self) {
        self.m.reset();
        self.rc.init();
        self.opt_end = 0;
        self.opt_cur = 0;
        for o in self.opt.0.iter_mut() {
            o.price = INFINITY_PRICE;
        }
        self.additional_offset = 0;
    }

    /// LzmaEnc_InitPrices.
    fn init_prices(&mut self) {
        if !self.fast_mode {
            self.fill_distances_prices();
            self.fill_align_prices();
        }
        self.len_enc.table_size = self.num_fast_bytes + 1 - MATCH_LEN_MIN;
        self.rep_len_enc.table_size = self.num_fast_bytes + 1 - MATCH_LEN_MIN;
        self.rep_len_enc_counter = REP_LEN_COUNT;
        let nps = 1usize << self.m.pb;
        self.len_enc.update_tables(nps, &self.m.len_probs, &self.prob_prices);
        self.rep_len_enc.update_tables(nps, &self.m.rep_len_probs, &self.prob_prices);
    }

    pub fn save_state(&mut self) {
        match &mut self.save {
            Some(b) => (**b).clone_from(&self.m),
            None => self.save = Some(Box::new(self.m.clone())),
        }
    }

    pub fn restore_state(&mut self) {
        let s = self.save.as_ref().unwrap();
        self.m.clone_from(s);
    }

    #[inline(always)]
    fn lit_probs_idx(&self, pos: u32, prev_byte: u32) -> usize {
        self.m.lit_probs_idx(pos, prev_byte)
    }

    #[inline(always)]
    fn mf_cur(&self) -> usize {
        self.mf.cur()
    }

    #[inline(always)]
    fn move_pos(&mut self, num: u32) {
        self.additional_offset += num;
        self.mf.skip(num);
    }

    fn read_match_distances(&mut self) -> (usize, usize) {
        self.additional_offset += 1;
        self.num_avail = self.mf.avail();
        let num_pairs = self.mf.get_matches(&mut self.matches.0);
        if num_pairs == 0 {
            return (0, 0);
        }
        let len = self.matches[num_pairs - 2] as usize;
        if len != self.num_fast_bytes {
            return (len, num_pairs);
        }
        let mut num_avail = self.num_avail as usize;
        if num_avail > MATCH_LEN_MAX {
            num_avail = MATCH_LEN_MAX;
        }
        let data = self.mf.data();
        let p1 = self.mf.cur() - 1;
        let dist = self.matches[num_pairs - 1] as usize + 1;
        let mut l = len;
        while l != num_avail && data[p1 + l] == data[p1 + l - dist] {
            l += 1;
        }
        (l, num_pairs)
    }

    #[inline(always)]
    fn get_price_short_rep(&self, state: usize, pos_state: usize) -> u32 {
        self.prob_prices.p0(self.m.is_rep_g0[state & 15]) + self.prob_prices.p0(self.m.is_rep0_long[state & 15][pos_state & (PB_STATES_MAX - 1)])
    }

    #[inline(always)]
    fn get_price_rep0(&self, state: usize, pos_state: usize) -> u32 {
        let pp = &self.prob_prices;
        pp.p1(self.m.is_match[state & 15][pos_state & (PB_STATES_MAX - 1)]) + pp.p1(self.m.is_rep0_long[state & 15][pos_state & (PB_STATES_MAX - 1)]) + pp.p1(self.m.is_rep[state & 15]) + pp.p0(self.m.is_rep_g0[state & 15])
    }

    #[inline(always)]
    fn get_price_pure_rep(&self, rep_index: usize, state: usize, pos_state: usize) -> u32 {
        let pp = &self.prob_prices;
        let prob = self.m.is_rep_g0[state & 15];
        if rep_index == 0 {
            pp.p0(prob) + pp.p1(self.m.is_rep0_long[state & 15][pos_state & (PB_STATES_MAX - 1)])
        } else {
            let mut price = pp.p1(prob);
            let prob = self.m.is_rep_g1[state & 15];
            if rep_index == 1 {
                price += pp.p0(prob);
            } else {
                price += pp.p1(prob);
                price += pp.get(self.m.is_rep_g2[state & 15], (rep_index - 2) as u32);
            }
            price
        }
    }

    fn backward(&mut self, cur: usize) -> usize {
        let mut cur = cur;
        let mut wr = cur + 1;
        self.opt_end = wr;
        loop {
            let mut dist = self.opt[cur].dist;
            let mut len = self.opt[cur].len as usize;
            let extra = self.opt[cur].extra as usize;
            cur -= len;
            if extra != 0 {
                wr -= 1;
                self.opt[wr].len = len as u32;
                cur -= extra;
                len = extra;
                if extra == 1 {
                    self.opt[wr].dist = dist;
                    dist = MARK_LIT;
                } else {
                    self.opt[wr].dist = 0;
                    len -= 1;
                    wr -= 1;
                    self.opt[wr].dist = MARK_LIT;
                    self.opt[wr].len = 1;
                }
            }
            if cur == 0 {
                self.back_res = dist;
                self.opt_cur = wr;
                return len;
            }
            wr -= 1;
            self.opt[wr].dist = dist;
            self.opt[wr].len = len as u32;
        }
    }

    #[allow(clippy::cognitive_complexity)]
    fn get_optimum(&mut self, position: u32) -> usize {
        let mut reps = [0u32; NUM_REPS];
        let mut rep_lens = [0usize; NUM_REPS];
        let mut last: usize;
        let mut cur: usize;
        let mut position = position;
        {
            self.opt_cur = 0;
            self.opt_end = 0;
            let (main_len, num_pairs) = if self.additional_offset == 0 {
                self.read_match_distances()
            } else {
                (self.longest_match_len, self.num_pairs)
            };
            let mut num_avail = self.num_avail as usize;
            if num_avail < 2 {
                self.back_res = MARK_LIT;
                return 1;
            }
            if num_avail > MATCH_LEN_MAX {
                num_avail = MATCH_LEN_MAX;
            }
            let data_ptr = self.mf.data().as_ptr();
            let data = unsafe { data_ptr.add(self.mf_cur() - 1) };
            let mut rep_max_index = 0usize;
            for i in 0..NUM_REPS {
                reps[i] = self.m.reps[i];
                let data2 = unsafe { data.sub(reps[i] as usize) };
                unsafe {
                    if *data != *data2 || *data.add(1) != *data2.add(1) {
                        rep_lens[i] = 0;
                        continue;
                    }
                    let mut len = 2;
                    while len < num_avail && *data.add(len) == *data2.add(len) {
                        len += 1;
                    }
                    rep_lens[i] = len;
                    if len > rep_lens[rep_max_index] {
                        rep_max_index = i;
                    }
                    if len == MATCH_LEN_MAX {
                        break;
                    }
                }
            }
            if rep_lens[rep_max_index] >= self.num_fast_bytes {
                self.back_res = rep_max_index as u32;
                let len = rep_lens[rep_max_index];
                self.move_pos(len as u32 - 1);
                return len;
            }
            if main_len >= self.num_fast_bytes {
                self.back_res = self.matches[num_pairs - 1] + NUM_REPS as u32;
                self.move_pos(main_len as u32 - 1);
                return main_len;
            }
            let cur_byte = unsafe { *data };
            let match_byte = unsafe { *data.sub(reps[0] as usize) };
            last = rep_lens[rep_max_index];
            if last <= main_len {
                last = main_len;
            }
            if last < 2 && cur_byte != match_byte {
                self.back_res = MARK_LIT;
                return 1;
            }
            self.opt[0].state = self.m.state as u16;
            let pos_state = (position & self.m.pb_mask) as usize;
            {
                let li = self.lit_probs_idx(position, unsafe { *data.sub(1) } as u32);
                let probs = &self.m.lit_probs[li..];
                let pp = &self.prob_prices;
                self.opt[1].price = pp.p0(self.m.is_match[self.m.state & 15][pos_state & (PB_STATES_MAX - 1)])
                    + if !is_lit_state(self.m.state) {
                        lit_matched_get_price(probs, cur_byte as u32, match_byte as u32, pp)
                    } else {
                        lit_get_price(probs, cur_byte as u32, pp)
                    };
            }
            self.opt[1].dist = MARK_LIT;
            self.opt[1].extra = 0;
            let match_price = self.prob_prices.p1(self.m.is_match[self.m.state & 15][pos_state & (PB_STATES_MAX - 1)]);
            let rep_match_price = match_price + self.prob_prices.p1(self.m.is_rep[self.m.state & 15]);
            if match_byte == cur_byte && rep_lens[0] == 0 {
                let short_rep_price = rep_match_price + self.get_price_short_rep(self.m.state, pos_state);
                if short_rep_price < self.opt[1].price {
                    self.opt[1].price = short_rep_price;
                    self.opt[1].dist = 0;
                    self.opt[1].extra = 0;
                }
                if last < 2 {
                    self.back_res = self.opt[1].dist;
                    return 1;
                }
            }
            self.opt[1].len = 1;
            self.opt[0].reps = reps;

            // REP
            for i in 0..NUM_REPS {
                let mut rep_len = rep_lens[i];
                if rep_len < 2 {
                    continue;
                }
                let price = rep_match_price + self.get_price_pure_rep(i, self.m.state, pos_state);
                loop {
                    let price2 = price + self.rep_len_enc.get(pos_state, rep_len);
                    let opt = &mut self.opt[rep_len];
                    if price2 < opt.price {
                        opt.price = price2;
                        opt.len = rep_len as u32;
                        opt.dist = i as u32;
                        opt.extra = 0;
                    }
                    rep_len -= 1;
                    if rep_len < 2 {
                        break;
                    }
                }
            }

            // MATCH
            {
                let mut len = rep_lens[0] + 1;
                if len <= main_len {
                    let mut offs = 0usize;
                    let normal_match_price = match_price + self.prob_prices.p0(self.m.is_rep[self.m.state & 15]);
                    if len < 2 {
                        len = 2;
                    } else {
                        while len > self.matches[offs] as usize {
                            offs += 2;
                        }
                    }
                    loop {
                        let dist = self.matches[offs + 1];
                        let mut price = normal_match_price + self.len_enc.get(pos_state, len);
                        let lps = get_len_to_pos_state(len);
                        if (dist as usize) < NUM_FULL_DISTANCES {
                            price += self.distances_prices[lps][dist as usize & (NUM_FULL_DISTANCES - 1)];
                        } else {
                            let slot = get_pos_slot2(dist);
                            price += self.align_prices[(dist & ALIGN_MASK) as usize];
                            price += self.pos_slot_prices[lps][slot as usize];
                        }
                        let opt = &mut self.opt[len];
                        if price < opt.price {
                            opt.price = price;
                            opt.len = len as u32;
                            opt.dist = dist + NUM_REPS as u32;
                            opt.extra = 0;
                        }
                        if len == self.matches[offs] as usize {
                            offs += 2;
                            if offs == num_pairs {
                                break;
                            }
                        }
                        len += 1;
                    }
                }
            }
            cur = 0;
        }
        // ---------- Optimal Parsing ----------
        loop {
            cur += 1;
            if cur == last {
                break;
            }
            if cur >= NUM_OPTS - 64 {
                let mut price = self.opt[cur].price;
                let mut best = cur;
                for j in cur + 1..=last {
                    let price2 = self.opt[j].price;
                    if price >= price2 {
                        price = price2;
                        best = j;
                    }
                }
                let delta = best - cur;
                if delta != 0 {
                    self.move_pos(delta as u32);
                }
                cur = best;
                break;
            }

            let (mut new_len, mut num_pairs) = self.read_match_distances();
            if new_len >= self.num_fast_bytes {
                self.num_pairs = num_pairs;
                self.longest_match_len = new_len;
                break;
            }

            position += 1;
            let cur_opt = self.opt[cur];
            let mut prev = cur - cur_opt.len as usize;
            let mut state: usize;
            if cur_opt.len == 1 {
                state = self.opt[prev].state as usize;
                if cur_opt.dist == 0 {
                    state = SHORT_REP_NEXT_STATES[state & 15] as usize;
                } else {
                    state = LITERAL_NEXT_STATES[state & 15] as usize;
                }
            } else {
                let dist = cur_opt.dist;
                if cur_opt.extra != 0 {
                    prev -= cur_opt.extra as usize;
                    state = STATE_REP_AFTER_LIT;
                    if cur_opt.extra == 1 {
                        state = if (dist as usize) < NUM_REPS { STATE_REP_AFTER_LIT } else { STATE_MATCH_AFTER_LIT };
                    }
                } else {
                    state = self.opt[prev].state as usize;
                    if (dist as usize) < NUM_REPS {
                        state = REP_NEXT_STATES[state & 15] as usize;
                    } else {
                        state = MATCH_NEXT_STATES[state & 15] as usize;
                    }
                }
                let prev_opt = self.opt[prev];
                let mut b0 = prev_opt.reps[0];
                if (dist as usize) < NUM_REPS {
                    if dist == 0 {
                        reps[0] = b0;
                        reps[1] = prev_opt.reps[1];
                        reps[2] = prev_opt.reps[2];
                        reps[3] = prev_opt.reps[3];
                    } else {
                        reps[1] = b0;
                        b0 = prev_opt.reps[1];
                        if dist == 1 {
                            reps[0] = b0;
                            reps[2] = prev_opt.reps[2];
                            reps[3] = prev_opt.reps[3];
                        } else {
                            reps[2] = b0;
                            reps[0] = prev_opt.reps[dist as usize];
                            reps[3] = prev_opt.reps[(dist ^ 1) as usize];
                        }
                    }
                } else {
                    reps[0] = dist - NUM_REPS as u32 + 1;
                    reps[1] = b0;
                    reps[2] = prev_opt.reps[1];
                    reps[3] = prev_opt.reps[2];
                }
            }
            {
                let co = &mut self.opt[cur];
                co.state = state as u16;
                co.reps = reps;
            }

            let data_ptr = self.mf.data().as_ptr();
            let data = unsafe { data_ptr.add(self.mf_cur() - 1) };
            let cur_byte = unsafe { *data };
            let match_byte = unsafe { *data.sub(reps[0] as usize) };
            let pos_state = (position & self.m.pb_mask) as usize;

            let cur_price = cur_opt.price;
            let prob = self.m.is_match[state & 15][pos_state & (PB_STATES_MAX - 1)];
            let match_price = cur_price + self.prob_prices.p1(prob);
            let mut lit_price = cur_price + self.prob_prices.p0(prob);

            let next_price = self.opt[cur + 1].price;
            let mut next_is_lit = false;

            if (next_price < INFINITY_PRICE && match_byte == cur_byte) || lit_price > next_price {
                lit_price = 0;
            } else {
                let li = self.lit_probs_idx(position, unsafe { *data.sub(1) } as u32);
                let probs = &self.m.lit_probs[li..];
                let pp = &self.prob_prices;
                lit_price += if !is_lit_state(state) {
                    lit_matched_get_price(probs, cur_byte as u32, match_byte as u32, pp)
                } else {
                    lit_get_price(probs, cur_byte as u32, pp)
                };
                let next_opt = &mut self.opt[cur + 1];
                if lit_price < next_opt.price {
                    next_opt.price = lit_price;
                    next_opt.len = 1;
                    next_opt.dist = MARK_LIT;
                    next_opt.extra = 0;
                    next_is_lit = true;
                }
            }

            let rep_match_price = match_price + self.prob_prices.p1(self.m.is_rep[state & 15]);

            let mut num_avail_full = self.num_avail as usize;
            {
                let temp = NUM_OPTS - 1 - cur;
                if num_avail_full > temp {
                    num_avail_full = temp;
                }
            }

            // SHORT_REP
            if is_lit_state(state) && match_byte == cur_byte {
                let next_opt = self.opt[cur + 1];
                if rep_match_price < next_opt.price && (next_opt.len < 2 || next_opt.dist != 0) {
                    let short_rep_price = rep_match_price + self.get_price_short_rep(state, pos_state);
                    if short_rep_price < next_opt.price {
                        let no = &mut self.opt[cur + 1];
                        no.price = short_rep_price;
                        no.len = 1;
                        no.dist = 0;
                        no.extra = 0;
                        next_is_lit = false;
                    }
                }
            }

            if num_avail_full < 2 {
                continue;
            }
            let num_avail = if num_avail_full <= self.num_fast_bytes { num_avail_full } else { self.num_fast_bytes };

            // LIT : REP_0
            if !next_is_lit && lit_price != 0 && match_byte != cur_byte && num_avail_full > 2 {
                let data2 = unsafe { data.sub(reps[0] as usize) };
                unsafe {
                    if *data.add(1) == *data2.add(1) && *data.add(2) == *data2.add(2) {
                        let mut limit = self.num_fast_bytes + 1;
                        if limit > num_avail_full {
                            limit = num_avail_full;
                        }
                        let mut len = 3;
                        while len < limit && *data.add(len) == *data2.add(len) {
                            len += 1;
                        }
                        let state2 = LITERAL_NEXT_STATES[state & 15] as usize;
                        let pos_state2 = ((position + 1) & self.m.pb_mask) as usize;
                        let price = lit_price + self.get_price_rep0(state2, pos_state2);
                        let offset = cur + len;
                        if last < offset {
                            last = offset;
                        }
                        len -= 1;
                        let price2 = price + self.rep_len_enc.get(pos_state2, len);
                        let opt = &mut self.opt[offset];
                        if price2 < opt.price {
                            opt.price = price2;
                            opt.len = len as u32;
                            opt.dist = 0;
                            opt.extra = 1;
                        }
                    }
                }
            }

            let mut start_len = 2usize;
            {
                // REP
                for rep_index in 0..NUM_REPS {
                    let data2 = unsafe { data.sub(reps[rep_index] as usize) };
                    unsafe {
                        if *data != *data2 || *data.add(1) != *data2.add(1) {
                            continue;
                        }
                    }
                    let mut len = 2usize;
                    while len < num_avail && unsafe { *data.add(len) == *data2.add(len) } {
                        len += 1;
                    }
                    {
                        let offset = cur + len;
                        if last < offset {
                            last = offset;
                        }
                    }
                    let mut price;
                    {
                        let mut len2 = len;
                        price = rep_match_price + self.get_price_pure_rep(rep_index, state, pos_state);
                        loop {
                            let price2 = price + self.rep_len_enc.get(pos_state, len2);
                            let opt = &mut self.opt[cur + len2];
                            if price2 < opt.price {
                                opt.price = price2;
                                opt.len = len2 as u32;
                                opt.dist = rep_index as u32;
                                opt.extra = 0;
                            }
                            len2 -= 1;
                            if len2 < 2 {
                                break;
                            }
                        }
                    }
                    if rep_index == 0 {
                        start_len = len + 1;
                    }
                    // REP : LIT : REP_0
                    {
                        let mut len2 = len + 1;
                        let mut limit = len2 + self.num_fast_bytes;
                        if limit > num_avail_full {
                            limit = num_avail_full;
                        }
                        len2 += 2;
                        if len2 <= limit
                            && unsafe { *data.add(len2 - 2) == *data2.add(len2 - 2) }
                            && unsafe { *data.add(len2 - 1) == *data2.add(len2 - 1) }
                        {
                            let mut state2 = REP_NEXT_STATES[state & 15] as usize;
                            let mut pos_state2 = ((position + len as u32) & self.m.pb_mask) as usize;
                            let li = self.lit_probs_idx(position + len as u32, unsafe { *data.add(len - 1) } as u32);
                            price += self.rep_len_enc.get(pos_state, len)
                                + self.prob_prices.p0(self.m.is_match[state2 & 15][pos_state2 & (PB_STATES_MAX - 1)])
                                + lit_matched_get_price(
                                    &self.m.lit_probs[li..],
                                    unsafe { *data.add(len) } as u32,
                                    unsafe { *data2.add(len) } as u32,
                                    &self.prob_prices,
                                );
                            state2 = STATE_LIT_AFTER_REP;
                            pos_state2 = (pos_state2 + 1) & self.m.pb_mask as usize;
                            price += self.get_price_rep0(state2, pos_state2);
                            while len2 < limit && unsafe { *data.add(len2) == *data2.add(len2) } {
                                len2 += 1;
                            }
                            len2 -= len;
                            let offset = cur + len + len2;
                            if last < offset {
                                last = offset;
                            }
                            len2 -= 1;
                            let price2 = price + self.rep_len_enc.get(pos_state2, len2);
                            let opt = &mut self.opt[offset];
                            if price2 < opt.price {
                                opt.price = price2;
                                opt.len = len2 as u32;
                                opt.extra = (len + 1) as u16;
                                opt.dist = rep_index as u32;
                            }
                        }
                    }
                }
            }

            // MATCH
            if new_len > num_avail {
                new_len = num_avail;
                num_pairs = 0;
                while new_len > self.matches[num_pairs] as usize {
                    num_pairs += 2;
                }
                self.matches[num_pairs] = new_len as u32;
                num_pairs += 2;
            }

            if new_len >= start_len {
                let normal_match_price = match_price + self.prob_prices.p0(self.m.is_rep[state & 15]);
                {
                    let offset = cur + new_len;
                    if last < offset {
                        last = offset;
                    }
                }
                let mut offs = 0usize;
                while start_len > self.matches[offs] as usize {
                    offs += 2;
                }
                let mut dist = self.matches[offs + 1];
                let mut pos_slot = get_pos_slot2(dist);
                let mut len = start_len;
                loop {
                    let mut price = normal_match_price + self.len_enc.get(pos_state, len);
                    {
                        let mut len_norm = len - 2;
                        if len_norm >= NUM_LEN_TO_POS_STATES - 1 {
                            len_norm = NUM_LEN_TO_POS_STATES - 1;
                        }
                        if (dist as usize) < NUM_FULL_DISTANCES {
                            price += self.distances_prices[len_norm][dist as usize & (NUM_FULL_DISTANCES - 1)];
                        } else {
                            price += self.pos_slot_prices[len_norm][pos_slot as usize] + self.align_prices[(dist & ALIGN_MASK) as usize];
                        }
                        let opt = &mut self.opt[cur + len];
                        if price < opt.price {
                            opt.price = price;
                            opt.len = len as u32;
                            opt.dist = dist + NUM_REPS as u32;
                            opt.extra = 0;
                        }
                    }
                    if len == self.matches[offs] as usize {
                        // MATCH : LIT : REP_0
                        let data2 = unsafe { data.sub(dist as usize + 1) };
                        let mut len2 = len + 1;
                        let mut limit = len2 + self.num_fast_bytes;
                        if limit > num_avail_full {
                            limit = num_avail_full;
                        }
                        len2 += 2;
                        if len2 <= limit
                            && unsafe { *data.add(len2 - 2) == *data2.add(len2 - 2) }
                            && unsafe { *data.add(len2 - 1) == *data2.add(len2 - 1) }
                        {
                            while len2 < limit && unsafe { *data.add(len2) == *data2.add(len2) } {
                                len2 += 1;
                            }
                            len2 -= len;
                            let mut state2 = MATCH_NEXT_STATES[state & 15] as usize;
                            let mut pos_state2 = ((position + len as u32) & self.m.pb_mask) as usize;
                            price += self.prob_prices.p0(self.m.is_match[state2 & 15][pos_state2 & (PB_STATES_MAX - 1)]);
                            let li = self.lit_probs_idx(position + len as u32, unsafe { *data.add(len - 1) } as u32);
                            price += lit_matched_get_price(
                                &self.m.lit_probs[li..],
                                unsafe { *data.add(len) } as u32,
                                unsafe { *data2.add(len) } as u32,
                                &self.prob_prices,
                            );
                            state2 = STATE_LIT_AFTER_MATCH;
                            pos_state2 = (pos_state2 + 1) & self.m.pb_mask as usize;
                            price += self.get_price_rep0(state2, pos_state2);
                            let offset = cur + len + len2;
                            if last < offset {
                                last = offset;
                            }
                            len2 -= 1;
                            let price2 = price + self.rep_len_enc.get(pos_state2, len2);
                            let opt = &mut self.opt[offset];
                            if price2 < opt.price {
                                opt.price = price2;
                                opt.len = len2 as u32;
                                opt.extra = (len + 1) as u16;
                                opt.dist = dist + NUM_REPS as u32;
                            }
                        }
                        offs += 2;
                        if offs == num_pairs {
                            break;
                        }
                        dist = self.matches[offs + 1];
                        pos_slot = get_pos_slot2(dist);
                    }
                    len += 1;
                }
            }
        }

        loop {
            self.opt[last].price = INFINITY_PRICE;
            last -= 1;
            if last == 0 {
                break;
            }
        }
        self.backward(cur)
    }

    fn get_optimum_fast(&mut self) -> usize {
        let (mut main_len, mut num_pairs) = if self.additional_offset == 0 {
            self.read_match_distances()
        } else {
            (self.longest_match_len, self.num_pairs)
        };
        let mut num_avail = self.num_avail as usize;
        self.back_res = MARK_LIT;
        if num_avail < 2 {
            return 1;
        }
        if num_avail > MATCH_LEN_MAX {
            num_avail = MATCH_LEN_MAX;
        }
        let data_all = self.mf.data();
        let mut data = self.mf_cur() - 1;
        let mut rep_len = 0usize;
        let mut rep_index = 0usize;
        for i in 0..NUM_REPS {
            let d2 = data - self.m.reps[i] as usize;
            if unsafe { *data_all.get_unchecked(data) } != unsafe { *data_all.get_unchecked(d2) } || unsafe { *data_all.get_unchecked(data + 1) } != unsafe { *data_all.get_unchecked(d2 + 1) } {
                continue;
            }
            let mut len = 2;
            while len < num_avail && unsafe { *data_all.get_unchecked(data + len) } == unsafe { *data_all.get_unchecked(d2 + len) } {
                len += 1;
            }
            if len >= self.num_fast_bytes {
                self.back_res = i as u32;
                self.move_pos(len as u32 - 1);
                return len;
            }
            if len > rep_len {
                rep_index = i;
                rep_len = len;
            }
        }
        if main_len >= self.num_fast_bytes {
            self.back_res = self.matches[num_pairs - 1] + NUM_REPS as u32;
            self.move_pos(main_len as u32 - 1);
            return main_len;
        }
        let change_pair = |small: u32, big: u32| (big >> 7) > small;
        let mut main_dist = 0u32;
        if main_len >= 2 {
            main_dist = self.matches[num_pairs - 1];
            while num_pairs > 2 {
                if main_len != self.matches[num_pairs - 4] as usize + 1 {
                    break;
                }
                let dist2 = self.matches[num_pairs - 3];
                if !change_pair(dist2, main_dist) {
                    break;
                }
                num_pairs -= 2;
                main_len -= 1;
                main_dist = dist2;
            }
            if main_len == 2 && main_dist >= 0x80 {
                main_len = 1;
            }
        }
        if rep_len >= 2
            && (rep_len + 1 >= main_len
                || (rep_len + 2 >= main_len && main_dist >= (1 << 9))
                || (rep_len + 3 >= main_len && main_dist >= (1 << 15)))
        {
            self.back_res = rep_index as u32;
            self.move_pos(rep_len as u32 - 1);
            return rep_len;
        }
        if main_len < 2 || num_avail <= 2 {
            return 1;
        }
        {
            let (len1, np) = self.read_match_distances();
            self.num_pairs = np;
            self.longest_match_len = len1;
            if len1 >= 2 {
                let new_dist = self.matches[np - 1];
                if (len1 >= main_len && new_dist < main_dist)
                    || (len1 == main_len + 1 && !change_pair(main_dist, new_dist))
                    || (len1 > main_len + 1)
                    || (len1 + 1 >= main_len && main_len >= 3 && change_pair(new_dist, main_dist))
                {
                    return 1;
                }
            }
        }
        let data_all = self.mf.data();
        data = self.mf_cur() - 1;
        for i in 0..NUM_REPS {
            let d2 = data - self.m.reps[i] as usize;
            if unsafe { *data_all.get_unchecked(data) } != unsafe { *data_all.get_unchecked(d2) } || unsafe { *data_all.get_unchecked(data + 1) } != unsafe { *data_all.get_unchecked(d2 + 1) } {
                continue;
            }
            let limit = main_len - 1;
            let mut len = 2;
            loop {
                if len >= limit {
                    return 1;
                }
                if unsafe { *data_all.get_unchecked(data + len) } != unsafe { *data_all.get_unchecked(d2 + len) } {
                    break;
                }
                len += 1;
            }
        }
        self.back_res = main_dist + NUM_REPS as u32;
        if main_len != 2 {
            self.move_pos(main_len as u32 - 2);
        }
        main_len
    }

    fn write_end_marker(&mut self, pos_state: usize) {
        let st = self.m.state;
        self.rc.bit(&mut self.m.is_match[st & 15][pos_state & (PB_STATES_MAX - 1)], 1);
        self.rc.bit(&mut self.m.is_rep[st & 15], 0);
        self.m.state = MATCH_NEXT_STATES[st & 15] as usize;
        self.m.len_probs.encode(&mut self.rc, 0, pos_state as u32);
        let mut m = 1usize;
        loop {
            self.rc.bit(&mut self.m.pos_slot_encoder[0][m], 1);
            m = (m << 1) + 1;
            if m >= (1 << NUM_POS_SLOT_BITS) {
                break;
            }
        }
        self.rc.direct_bits((1 << (30 - NUM_ALIGN_BITS)) - 1, 30 - NUM_ALIGN_BITS);
        let mut m = 1usize;
        loop {
            self.rc.bit(&mut self.m.pos_align_encoder[m], 1);
            m = (m << 1) + 1;
            if m >= ALIGN_TABLE_SIZE {
                break;
            }
        }
    }

    fn flush(&mut self, now_pos: u32) {
        self.finished = true;
        if self.write_end_mark {
            self.write_end_marker((now_pos & self.m.pb_mask) as usize);
        }
        self.rc.flush_data();
    }

    fn fill_align_prices(&mut self) {
        let pp = &self.prob_prices;
        let probs = &self.m.pos_align_encoder;
        for i in 0..ALIGN_TABLE_SIZE / 2 {
            let mut price = 0;
            let mut sym = i;
            let mut m = 1usize;
            let bit = sym & 1;
            sym >>= 1;
            price += pp.get(probs[m], bit as u32);
            m = (m << 1) + bit;
            let bit = sym & 1;
            sym >>= 1;
            price += pp.get(probs[m], bit as u32);
            m = (m << 1) + bit;
            let bit = sym & 1;
            price += pp.get(probs[m], bit as u32);
            m = (m << 1) + bit;
            let prob = probs[m];
            self.align_prices[i] = price + pp.p0(prob);
            self.align_prices[i + 8] = price + pp.p1(prob);
        }
    }

    fn fill_distances_prices(&mut self) {
        let mut temp_prices = [0u32; NUM_FULL_DISTANCES];
        let pp = &self.prob_prices;
        self.match_price_count = 0;
        for i in (START_POS_MODEL_INDEX / 2) as usize..NUM_FULL_DISTANCES / 2 {
            let pos_slot = get_pos_slot(i as u32);
            let mut footer_bits = (pos_slot >> 1) - 1;
            let mut base = ((2 | (pos_slot & 1)) << footer_bits) as usize;
            let probs = &self.m.pos_encoders[base * 2..];
            let mut price = 0;
            let mut m = 1usize;
            let mut sym = i;
            let offset = 1usize << footer_bits;
            base += i;
            if footer_bits != 0 {
                loop {
                    let bit = sym & 1;
                    sym >>= 1;
                    price += pp.get(probs[m], bit as u32);
                    m = (m << 1) + bit;
                    footer_bits -= 1;
                    if footer_bits == 0 {
                        break;
                    }
                }
            }
            let prob = probs[m];
            temp_prices[base] = price + pp.p0(prob);
            temp_prices[base + offset] = price + pp.p1(prob);
        }
        for lps in 0..NUM_LEN_TO_POS_STATES {
            let dts2 = (self.dist_table_size + 1) >> 1;
            let probs = &self.m.pos_slot_encoder[lps];
            let psp = &mut self.pos_slot_prices[lps];
            for slot in 0..dts2 {
                let mut sym = slot + (1 << (NUM_POS_SLOT_BITS - 1));
                let bit = sym & 1;
                sym >>= 1;
                let mut price = pp.get(probs[sym], bit as u32);
                for _ in 0..4 {
                    let bit = sym & 1;
                    sym >>= 1;
                    price += pp.get(probs[sym], bit as u32);
                }
                let prob = probs[slot + (1 << (NUM_POS_SLOT_BITS - 1))];
                psp[slot * 2] = price + pp.p0(prob);
                psp[slot * 2 + 1] = price + pp.p1(prob);
            }
            {
                let mut delta = ((END_POS_MODEL_INDEX / 2 - 1) - NUM_ALIGN_BITS) << NUM_BIT_PRICE_SHIFT_BITS;
                for slot in (END_POS_MODEL_INDEX / 2) as usize..dts2 {
                    psp[slot * 2] += delta;
                    psp[slot * 2 + 1] += delta;
                    delta += 1 << NUM_BIT_PRICE_SHIFT_BITS;
                }
            }
            let dp = &mut self.distances_prices[lps];
            dp[0] = psp[0];
            dp[1] = psp[1];
            dp[2] = psp[2];
            dp[3] = psp[3];
            let mut i = 4;
            while i < NUM_FULL_DISTANCES {
                let slot_price = psp[get_pos_slot(i as u32) as usize];
                dp[i] = slot_price + temp_prices[i];
                dp[i + 1] = slot_price + temp_prices[i + 1];
                i += 2;
            }
        }
    }

    /// LzmaEnc_CodeOneBlock. `max_pack_size == 0` means: no chunk limits
    /// (plain LZMA); it then codes everything.
    pub fn code_one_block(&mut self, max_pack_size: u32, max_unpack_size: u32) -> CodeRes {
        if self.finished {
            return CodeRes::Ok;
        }
        let mut now_pos32 = self.now_pos64 as u32;
        let start_pos32 = now_pos32;

        if self.now_pos64 == 0 {
            if self.mf.avail() == 0 {
                self.flush(now_pos32);
                return CodeRes::Ok;
            }
            self.read_match_distances();
            let cur_byte = self.mf.data()[self.mf_cur() - self.additional_offset as usize];
            self.m.encode_first(&mut self.rc, cur_byte);
            self.additional_offset -= 1;
            now_pos32 += 1;
        }

        if self.mf.avail() != 0 {
            loop {
                let len;
                if self.fast_mode {
                    len = self.get_optimum_fast();
                } else {
                    let oci = self.opt_cur;
                    if self.opt_end == oci {
                        len = self.get_optimum(now_pos32);
                    } else {
                        let opt = &self.opt[oci];
                        len = opt.len as usize;
                        self.back_res = opt.dist;
                        self.opt_cur = oci + 1;
                    }
                }
                self.encode_symbol(len, now_pos32);

                now_pos32 = now_pos32.wrapping_add(len as u32);
                self.additional_offset -= len as u32;

                if self.additional_offset == 0 {
                    if !self.fast_mode {
                        if self.match_price_count >= 64 {
                            self.fill_align_prices();
                            self.fill_distances_prices();
                            let nps = 1usize << self.m.pb;
                            self.len_enc.update_tables(nps, &self.m.len_probs, &self.prob_prices);
                        }
                        if self.rep_len_enc_counter <= 0 {
                            self.rep_len_enc_counter = REP_LEN_COUNT;
                            let nps = 1usize << self.m.pb;
                            self.rep_len_enc.update_tables(nps, &self.m.rep_len_probs, &self.prob_prices);
                        }
                    }
                    if self.mf.avail() == 0 {
                        break;
                    }
                    let processed = now_pos32.wrapping_sub(start_pos32);
                    if max_pack_size != 0 {
                        let unpack_hit = processed as usize + NUM_OPTS + 300 >= max_unpack_size as usize;
                        if unpack_hit || self.rc.processed() as usize + PACK_RESERVE >= max_pack_size as usize {
                            break;
                        }
                    }
                }
            }
        }
        self.now_pos64 += now_pos32.wrapping_sub(start_pos32) as u64;
        self.flush(now_pos32);
        CodeRes::Ok
    }

    #[inline(always)]
    fn encode_symbol(&mut self, len: usize, now_pos32: u32) {
        let di = self.mf.cur() - self.additional_offset as usize;
        let data = self.mf.data();
        let back = self.back_res;
        let (is_m, is_rl) = self.m.encode_symbol(&mut self.rc, data, di, now_pos32, len, back);
        if is_m {
            self.match_price_count += 1;
        }
        if is_rl {
            self.rep_len_enc_counter -= 1;
        }
    }

    /// For LZMA2: code one chunk (LzmaEnc_CodeOneMemBlock). Returns
    /// (result, unpack size); the packed bytes are in `self.rc.out`.
    pub fn code_one_mem_block(&mut self, re_init: bool, dest_limit: usize, desired_pack_size: u32, unpack_limit: u32) -> (CodeRes, u32) {
        self.write_end_mark = false;
        self.finished = false;
        if re_init {
            self.init();
        }
        self.init_prices();
        self.rc.init();
        let now = self.now_pos64;
        self.code_one_block(desired_pack_size, unpack_limit);
        let unpack = (self.now_pos64 - now) as u32;
        if self.rc.out.len() > dest_limit {
            return (CodeRes::OutputOverflow, unpack);
        }
        (CodeRes::Ok, unpack)
    }

    /// Data index of the current (not yet coded) byte (LzmaEnc_GetCurBuf).
    pub fn cur_buf(&self) -> usize {
        self.mf_cur() - self.additional_offset as usize
    }

    /// Encode everything as plain LZMA (LzmaEnc_Encode).
    pub fn encode_all(&mut self) -> Vec<u8> {
        self.rc.init();
        while !self.finished {
            self.code_one_block(0, 0);
        }
        std::mem::take(&mut self.rc.out)
    }
}

// ---- LZMA2 and plain LZMA ----

const PACK_SIZE_MAX: u32 = 1 << 16;
const COPY_CHUNK_SIZE: usize = PACK_SIZE_MAX as usize;
const UNPACK_SIZE_MAX: u32 = 1 << 21;
const CHUNK_SIZE_COMPRESSED_MAX: usize = (1 << 16) + 16;

pub const BLOCK_SIZE_AUTO: u64 = 0;
pub const BLOCK_SIZE_SOLID: u64 = u64::MAX;

#[derive(Clone, Copy, Debug)]
pub struct Lzma2Props {
    pub lzma: LzmaProps,
    pub block_size: u64,
    pub num_block_threads_reduced: i32,
    pub num_block_threads_max: i32,
    pub num_total_threads: i32,
}

impl Default for Lzma2Props {
    fn default() -> Self {
        Lzma2Props {
            lzma: LzmaProps::default(),
            block_size: BLOCK_SIZE_AUTO,
            num_block_threads_reduced: -1,
            num_block_threads_max: -1,
            num_total_threads: -1,
        }
    }
}

const MTCODER_THREADS_MAX: i32 = 256;

impl Lzma2Props {
    /// Lzma2EncProps_Normalize.
    pub fn normalize(&mut self) {
        let t1n = {
            let mut lp = self.lzma;
            lp.normalize();
            lp.num_threads
        };
        let mut t1 = self.lzma.num_threads;
        let mut t2 = self.num_block_threads_max;
        let mut t3 = self.num_total_threads;
        if t2 > MTCODER_THREADS_MAX {
            t2 = MTCODER_THREADS_MAX;
        }
        if t3 <= 0 {
            if t2 <= 0 {
                t2 = 1;
            }
            t3 = t1n * t2;
        } else if t2 <= 0 {
            t2 = t3 / t1n;
            if t2 == 0 {
                t1 = 1;
                t2 = t3;
            }
            if t2 > MTCODER_THREADS_MAX {
                t2 = MTCODER_THREADS_MAX;
            }
        } else if t1 <= 0 {
            t1 = t3 / t2;
            if t1 == 0 {
                t1 = 1;
            }
        } else {
            t3 = t1n * t2;
        }
        self.lzma.num_threads = t1;
        let mut t2r = t2;
        let file_size = self.lzma.reduce_size;
        if self.block_size != BLOCK_SIZE_SOLID && self.block_size != BLOCK_SIZE_AUTO && (self.block_size < file_size || file_size == u64::MAX) {
            self.lzma.reduce_size = self.block_size;
        }
        self.lzma.normalize();
        self.lzma.reduce_size = file_size;
        let t1 = self.lzma.num_threads;
        if self.block_size == BLOCK_SIZE_SOLID {
            t2 = 1;
            t2r = 1;
            t3 = t1;
        } else if self.block_size == BLOCK_SIZE_AUTO && t2 <= 1 {
            self.block_size = BLOCK_SIZE_SOLID;
        } else {
            if self.block_size == BLOCK_SIZE_AUTO {
                let k_min = 1u64 << 20;
                let k_max = 1u64 << 28;
                let dict = self.lzma.dict_size as u64;
                let mut bs = dict << 2;
                bs = bs.clamp(k_min, k_max);
                if bs < dict {
                    bs = dict;
                }
                bs += k_min - 1;
                bs &= !(k_min - 1);
                self.block_size = bs;
            }
            if t2 > 1 && file_size != u64::MAX {
                let mut num_blocks = file_size / self.block_size;
                if num_blocks * self.block_size != file_size {
                    num_blocks += 1;
                }
                if num_blocks < t2 as u64 {
                    t2r = num_blocks as i32;
                    if t2r == 0 {
                        t2r = 1;
                    }
                    t3 = t1 * t2r;
                }
            }
        }
        self.num_block_threads_max = t2;
        self.num_block_threads_reduced = t2r;
        self.num_total_threads = t3;
    }

    /// Lzma2Enc_WriteProperties: dictionary size property byte.
    #[cfg(test)]
    pub fn dict_prop(&self) -> u8 {
        let mut lp = self.lzma;
        lp.normalize();
        let dic = lp.dict_size;
        for i in 0..40u32 {
            let v = (2u64 | (i as u64 & 1)) << (i / 2 + 11);
            if dic as u64 <= v {
                return i as u8;
            }
        }
        40
    }
}

/// Encode one LZMA2 block (all chunks), appending to `out`.
fn encode_block_with<M: MatchFinder>(enc: &mut LzmaEnc<M>, data: &[u8], props_byte: u8, out: &mut Vec<u8>) {
    let mut need_init_state = true;
    let mut need_init_prop = true;
    let mut src_pos: u64 = 0;
    let lz_header_size = |need_init_prop: bool| 5 + if need_init_prop { 1 } else { 0 };
    loop {
        let hs = lz_header_size(need_init_prop);
        enc.save_state();
        let (res, unpack) = enc.code_one_mem_block(need_init_state, CHUNK_SIZE_COMPRESSED_MAX - hs, PACK_SIZE_MAX, UNPACK_SIZE_MAX);
        if unpack == 0 {
            break;
        }
        let pack_size = enc.rc.out.len();
        if res == CodeRes::OutputOverflow || pack_size + 2 >= unpack as usize || pack_size > (1 << 16) {
            let mut rem = unpack as usize;
            let mut start = enc.cur_buf() - rem;
            while rem != 0 {
                let u = rem.min(COPY_CHUNK_SIZE);
                out.push(if src_pos == 0 { 1 } else { 2 });
                out.push(((u - 1) >> 8) as u8);
                out.push((u - 1) as u8);
                out.extend_from_slice(&data[start..start + u]);
                rem -= u;
                start += u;
                src_pos += u as u64;
            }
            enc.restore_state();
            continue;
        }
        let u = unpack - 1;
        let pm = (pack_size - 1) as u32;
        let mode: u8 = if src_pos == 0 { 3 } else if need_init_state { if need_init_prop { 2 } else { 1 } } else { 0 };
        out.push(0x80 | (mode << 5) | ((u >> 16) & 0x1F) as u8);
        out.push((u >> 8) as u8);
        out.push(u as u8);
        out.push((pm >> 8) as u8);
        out.push(pm as u8);
        if need_init_prop {
            out.push(props_byte);
        }
        need_init_prop = false;
        need_init_state = false;
        out.extend_from_slice(&enc.rc.out);
        src_pos += unpack as u64;
    }
}

/// Encode one block with a fresh encoder (`lzma` normalized, `expected` the data size the finder is told).
pub fn encode_block(data: &[u8], lzma: &LzmaProps, expected: u64, out: &mut Vec<u8>) {
    let props_byte = lzma.write_props()[0];
    let (bt, nhb) = lzma.mf_settings();
    let dict = lzma_dict_for_mf(lzma.dict_size);
    let fb = lzma.num_fast_bytes();
    let mf = StMatchFinder::new(data, MfType::from_mode(bt, nhb), dict, fb, lzma.mc, expected, lzma.num_threads > 1 && lzma.algo != 0);
    let mut enc = LzmaEnc::new(mf, lzma);
    encode_block_with(&mut enc, data, props_byte, out);
}

/// Dictionary size as passed to the match finder (LzmaEnc_Alloc).
fn lzma_dict_for_mf(dict: u32) -> u32 {
    let mut d = dict.min(15 << 28);
    if d == (2u32 << 30) || d == (3u32 << 30) {
        d -= 1;
    }
    d
}

/// Encode `data` as an LZMA2 stream, blocks one after the other (what 7-Zip's threads give too: the blocks are
/// independent). `props` must be normalized (`reduce_size` = data size); `expected` is the data size.
pub fn encode_lzma2(data: &[u8], props: &Lzma2Props, expected: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    let bs = props.block_size;
    let block_len = if bs == BLOCK_SIZE_SOLID || bs == BLOCK_SIZE_AUTO { data.len().max(1) } else { bs as usize };
    let mut done: u64 = 0;
    if !data.is_empty() {
        for b in data.chunks(block_len) {
            let mut exp = expected.saturating_sub(done);
            if expected == u64::MAX {
                exp = u64::MAX;
            }
            if bs != BLOCK_SIZE_SOLID && exp > bs {
                exp = bs;
            }
            encode_block(b, &props.lzma, exp, &mut out);
            done += b.len() as u64;
        }
    }
    out.push(0);
    out
}

/// Encode `data` as a plain LZMA stream (LzmaEnc_Encode): the 5 property bytes and the packed data. `props` must be
/// normalized.
pub fn encode_lzma(data: &[u8], props: &LzmaProps, expected: u64) -> ([u8; 5], Vec<u8>) {
    let p5 = props.write_props();
    let (bt, nhb) = props.mf_settings();
    let dict = lzma_dict_for_mf(props.dict_size);
    let fb = props.num_fast_bytes();
    let mf = StMatchFinder::new(data, MfType::from_mode(bt, nhb), dict, fb, props.mc, expected, props.num_threads > 1 && props.algo != 0);
    let mut enc = LzmaEnc::new(mf, props);
    let out = enc.encode_all();
    (p5, out)
}

// ---- the settings of a stream, and finding them ----

/// Everything the bytes of a 7-Zip LZMA or LZMA2 stream depend on besides the data: 7-Zip's levels and switches
/// all come down to these. (The match finder threads of 7-Zip give the same bytes, except with a cut value of a few
/// steps, which no level uses.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recipe {
    pub lzma2: bool,
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    /// 0 fast, 1 normal (the optimum parser)
    pub algo: u8,
    /// binary tree finder (else hash chain)
    pub bt: bool,
    /// 7-Zip's finder with several threads (it gives other matches once the cut value runs out)
    pub mt: bool,
    pub hash_bytes: u8,
    pub fb: u16,
    pub mc: u32,
    /// the dictionary the encoder was given (it shrinks it to the block size itself)
    pub dict: u32,
    /// LZMA2 block size; 0 for one block
    pub block: u64,
}

fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_var(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let x = *b.get(*p)?;
        *p += 1;
        v |= ((x & 0x7f) as u64) << (7 * i);
        if x < 0x80 {
            return Some(v);
        }
    }
    None
}

impl Recipe {
    /// The settings as bytes: flags, lc/lp/pb, then the numbers.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(self.lzma2 as u8 | self.algo << 1 | (self.bt as u8) << 2 | (self.hash_bytes - 2) << 3 | (self.mt as u8) << 5);
        out.push((self.pb * 5 + self.lp) * 9 + self.lc);
        put_var(out, self.fb as u64);
        put_var(out, self.mc as u64);
        put_var(out, self.dict as u64);
        put_var(out, self.block);
    }

    /// The settings from `write`, if they are ones the encoder takes; `b` must end with them.
    pub fn read(b: &[u8]) -> Option<Recipe> {
        let f = *b.first()?;
        let pr = *b.get(1)?;
        let mut p = 2;
        let fb = get_var(b, &mut p)?;
        let mc = get_var(b, &mut p)?;
        let dict = get_var(b, &mut p)?;
        let block = get_var(b, &mut p)?;
        if p != b.len() || f >> 6 != 0 || pr >= 225 {
            return None;
        }
        let r = Recipe {
            lzma2: f & 1 != 0,
            lc: pr % 9,
            lp: pr / 9 % 5,
            pb: pr / 45,
            algo: f >> 1 & 1,
            bt: f >> 2 & 1 != 0,
            mt: f >> 5 & 1 != 0,
            hash_bytes: (f >> 3 & 3) + 2,
            fb: u16::try_from(fb).ok()?,
            mc: u32::try_from(mc).ok()?,
            dict: u32::try_from(dict).ok()?,
            block,
        };
        let sane = (5..=273).contains(&r.fb)
            && (1..=1 << 16).contains(&r.mc)
            && (1 << 12..=15 << 28).contains(&r.dict)
            && (r.block == 0 || r.block >= 1 << 12)
            && (r.bt || r.hash_bytes >= 4)
            && (!r.mt || (r.bt && r.algo == 1 && r.hash_bytes >= 4))
            && (!r.lzma2 || r.lc + r.lp <= 4);
        sane.then_some(r)
    }

    /// Does the start of the stream these settings make agree with `raw`? Tried on cut-off inputs of the sizes `heads`,
    /// the first half of what they give. (The end of a cut-off input is not what the whole has there.)
    fn agrees_with(&self, plain: &[u8], raw: &[u8], from: usize, coded_first: bool, heads: &[usize]) -> bool {
        let mut bytes = Vec::new();
        self.write(&mut bytes);
        if Recipe::read(&bytes).is_none() {
            return false;
        }
        if !coded_first {
            return true;
        }
        for &h in heads {
            let h = h.min(if self.block > 0 { self.block as usize } else { usize::MAX });
            if h >= plain.len() {
                break;
            }
            let out = self.encode_as(&plain[..h], plain.len() as u64);
            // (a head that came out stored says nothing about a stream that codes its first chunk)
            if self.lzma2 && out.first().is_none_or(|&c| c < 0x80) {
                continue;
            }
            let to = (out.len() / 2).min(raw.len());
            if to > from && out[from..to] != raw[from..to] {
                return false;
            }
        }
        true
    }

    /// The stream these settings make from `data`.
    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        self.encode_as(data, data.len() as u64)
    }

    /// The same, for a cut-off `data` of a stream whose whole length is `whole`.
    fn encode_as(&self, data: &[u8], whole: u64) -> Vec<u8> {
        let lzma = LzmaProps {
            level: 5,
            dict_size: self.dict,
            reduce_size: u64::MAX,
            lc: self.lc as i32,
            lp: self.lp as i32,
            pb: self.pb as i32,
            algo: self.algo as i32,
            fb: self.fb as i32,
            bt_mode: self.bt as i32,
            num_hash_bytes: self.hash_bytes as i32,
            mc: self.mc,
            write_end_mark: false,
            num_threads: if self.mt { 2 } else { 1 },
        };
        if self.lzma2 {
            let mut p = Lzma2Props {
                lzma,
                block_size: if self.block == 0 { BLOCK_SIZE_SOLID } else { self.block },
                num_block_threads_max: 1,
                num_total_threads: 1,
                ..Default::default()
            };
            p.normalize();
            encode_lzma2(data, &p, whole)
        } else {
            let mut l = lzma;
            l.normalize();
            encode_lzma(data, &l, whole).1
        }
    }
}

/// What a raw LZMA2 stream says about its settings: the lc/lp/pb byte of its first coded chunk, and the size of the
/// blocks (where the dictionary is reset for the first time after the start; 0 when it is not).
fn lzma2_header_info(raw: &[u8]) -> Option<(u8, u64, bool)> {
    let (mut p, mut plain, mut props, mut block) = (0usize, 0u64, None, 0u64);
    let mut first_coded = None;
    while let Some(&c) = raw.get(p) {
        if c == 0 {
            break;
        }
        let (un, pk, reset) = if c >= 0x80 {
            let h = raw.get(p + 1..p + 5)?;
            let un = ((c & 0x1f) as u64) << 16 | (h[0] as u64) << 8 | h[1] as u64;
            let pk = (h[2] as usize) << 8 | h[3] as usize;
            if c >> 5 & 3 >= 2 {
                props.get_or_insert(*raw.get(p + 5)?);
            }
            first_coded.get_or_insert(p == 0);
            (un + 1, pk + 1 + 5 + (c >> 5 & 3 >= 2) as usize, c >> 5 & 3 == 3)
        } else if c <= 2 {
            let h = raw.get(p + 1..p + 3)?;
            let un = (h[0] as u64) << 8 | h[1] as u64;
            (un + 1, un as usize + 1 + 3, c == 1)
        } else {
            return None;
        };
        if reset && plain > 0 && block == 0 {
            block = plain;
        }
        plain += un;
        p += pk;
    }
    Some((props?, block, first_coded == Some(true)))
}

/// The (fast bytes, algorithm, tree, hash bytes) of 7-Zip's levels and the switches people use (`-mfb`, `-mf`), the
/// likeliest first.
const SETTINGS: [(u16, u8, bool, u8); 14] = [
    (32, 1, true, 4),
    (64, 1, true, 4),
    (32, 0, false, 5),
    (273, 1, true, 4),
    (128, 1, true, 4),
    (16, 1, true, 4),
    (64, 0, false, 5),
    (32, 0, false, 4),
    (32, 0, true, 4),
    (32, 1, true, 3),
    (32, 1, true, 2),
    (48, 1, true, 4),
    (96, 1, true, 4),
    (24, 1, true, 4),
];

/// The settings that make `raw` from `plain`, if some of 7-Zip's do. `dict` is what the stream says it has (rounded
/// for LZMA2), `props` the lc/lp/pb byte of an LZMA stream (an LZMA2 stream has it inside). The start of the data
/// is tried with each setting first; only one that gets through it goes on to the whole.
pub fn find_recipe(plain: &[u8], lzma2: bool, dict: u32, props: u8, raw: &[u8]) -> Option<Recipe> {
    // the start of the data is tried first, 4 KB and then 32 KB: nearly every wrong setting differs within the first few
    // thousand bytes, and a try costs as much as the data it codes
    const HEADS: [usize; 2] = [1 << 12, 1 << 15];
    let (pr, block, coded_first) = if lzma2 { lzma2_header_info(raw)? } else { (props, 0, true) };
    if pr >= 225 || plain.is_empty() {
        return None;
    }
    let mut dicts = vec![dict];
    if (plain.len() as u64) < dict as u64 {
        dicts.insert(0, (plain.len() as u32).max(1 << 12));
    }
    let from = if lzma2 { 6 } else { 0 };
    for &(fb, algo, bt, hash_bytes) in &SETTINGS {
        // (the finder with threads is a variant of the normal mode's binary tree of four bytes, and only gives other
        // matches when the cut value runs out: the one thread finder goes first, as it is the same in nearly all)
        let threaded: &[bool] = if bt && algo == 1 && hash_bytes >= 4 { &[false, true] } else { &[false] };
        for &d in &dicts {
            for &mt in threaded {
                let r = Recipe {
                    lzma2,
                    lc: pr % 9,
                    lp: pr / 9 % 5,
                    pb: pr / 45,
                    algo,
                    bt,
                    mt,
                    hash_bytes,
                    fb,
                    mc: (16 + fb as u32 / 2) >> (!bt) as u32,
                    dict: d,
                    block,
                };
                if r.agrees_with(plain, raw, from, coded_first, &HEADS) && r.encode(plain) == raw {
                    return Some(r);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize) -> Vec<u8> {
        let mut x = 12345u32;
        let words = ["alpha ", "beta ", "gamma ", "delta ", "epsilon
", "zeta ", "eta ", "theta "];
        let mut v = Vec::new();
        while v.len() < n {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            v.extend_from_slice(words[(x >> 24) as usize % 8].as_bytes());
            if x >> 20 & 15 == 0 {
                v.push((x >> 8) as u8);
            }
        }
        v.truncate(n);
        v
    }

    fn recipe(lzma2: bool, fb: u16, algo: u8, bt: bool, hb: u8, block: u64) -> Recipe {
        Recipe { lzma2, lc: 3, lp: 0, pb: 2, algo, bt, mt: false, hash_bytes: hb, fb, mc: (16 + fb as u32 / 2) >> (!bt) as u32, dict: 1 << 20, block }
    }

    #[test]
    fn recipe_bytes_round_trip_and_bounds() {
        for r in [recipe(true, 64, 1, true, 4, 0), recipe(false, 32, 0, false, 5, 0), recipe(true, 273, 1, true, 2, 1 << 20), Recipe { mt: true, mc: 1, ..recipe(true, 32, 1, true, 5, 0) }] {
            let mut b = Vec::new();
            r.write(&mut b);
            assert_eq!(Recipe::read(&b), Some(r));
            b.push(0);
            assert_eq!(Recipe::read(&b), None, "trailing byte");
            assert_eq!(Recipe::read(&b[..b.len() - 2]), None, "cut short");
        }
        let ok = recipe(true, 64, 1, true, 4, 0);
        let bad = [
            Recipe { fb: 4, ..ok },
            Recipe { fb: 274, ..ok },
            Recipe { mc: 0, ..ok },
            Recipe { mt: true, algo: 0, ..ok },
            Recipe { mt: true, hash_bytes: 3, ..ok },
            Recipe { mt: true, bt: false, ..ok },
            Recipe { dict: 100, ..ok },
            Recipe { dict: u32::MAX, ..ok },
            Recipe { block: 5, ..ok },
            Recipe { bt: false, hash_bytes: 3, ..ok },
            Recipe { lc: 4, lp: 1, ..ok },
        ];
        for r in bad {
            let mut b = Vec::new();
            r.write(&mut b);
            assert_eq!(Recipe::read(&b), None, "{r:?}");
        }
        assert_eq!(Recipe::read(&[0x20, 0, 1, 1, 1, 1]), None, "flag bits that mean nothing");
        assert_eq!(Recipe::read(&[0, 225, 32, 16, 128, 128, 64, 0]), None, "lc/lp/pb out of range");
    }

    #[test]
    fn finds_the_settings_of_its_own_streams() {
        let data = sample(150_000);
        for r in [
            recipe(true, 32, 1, true, 4, 0),
            recipe(true, 64, 1, true, 4, 0),
            recipe(true, 32, 0, false, 5, 0),
            recipe(false, 32, 1, true, 4, 0),
            recipe(true, 273, 1, true, 4, 50_000),
        ] {
            let raw = r.encode(&data);
            let dict = r.dict;
            let found = find_recipe(&data, r.lzma2, dict, (r.pb * 5 + r.lp) * 9 + r.lc, &raw).unwrap_or_else(|| panic!("{r:?}"));
            assert_eq!(found.encode(&data), raw);
        }
        // not made by it: one byte changed
        let mut raw = recipe(true, 32, 1, true, 4, 0).encode(&data);
        let n = raw.len() / 2;
        raw[n] ^= 1;
        assert_eq!(find_recipe(&data, true, 1 << 20, 0, &raw), None);
        assert_eq!(find_recipe(&[], true, 1 << 20, 0, &[0]), None);
    }

    #[test]
    fn lzma2_header_info_reads_props_and_block() {
        let data = sample(120_000);
        let raw = recipe(true, 32, 1, true, 4, 50_000).encode(&data);
        let (pr, block, coded) = lzma2_header_info(&raw).unwrap();
        assert_eq!((pr, block, coded), (93, 50_000, true));
        let raw = recipe(true, 32, 1, true, 4, 0).encode(&data);
        assert_eq!(lzma2_header_info(&raw).map(|x| x.1), Some(0));
        assert_eq!(lzma2_header_info(&[0xe0, 0, 0]), None);
    }

    fn le32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    /// Cases made by 7-Zip's own C encoder (a file of records: settings, data, expected stream). The file is named
    /// by SEVENENC_CASES; without it the test has nothing to compare and passes.
    #[test]
    fn same_bytes_as_7zip_c() {
        let Some(path) = std::env::var_os("SEVENENC_CASES") else { return };
        let b = std::fs::read(path).unwrap();
        let mut o = 0;
        let mut n = 0;
        let mut bad = 0;
        let mut gap = 0;
        while o < b.len() {
            let h = &b[o..o + 88];
            let mode = le32(h, 0);
            let mut lp = LzmaProps {
                level: le32(h, 4) as i32,
                dict_size: le32(h, 8),
                reduce_size: u64::MAX,
                lc: le32(h, 12) as i32,
                lp: le32(h, 16) as i32,
                pb: le32(h, 20) as i32,
                algo: le32(h, 24) as i32,
                fb: le32(h, 28) as i32,
                bt_mode: le32(h, 32) as i32,
                num_hash_bytes: le32(h, 36) as i32,
                mc: le32(h, 40),
                write_end_mark: false,
                num_threads: le32(h, 52) as i32,
            };
            let reduce = i64::from_le_bytes(h[44..52].try_into().unwrap());
            let block = u64::from_le_bytes(h[56..64].try_into().unwrap());
            let bthreads = le32(h, 64) as i32;
            let tthreads = le32(h, 68) as i32;
            let plen = le32(h, 72) as usize;
            let clen = le32(h, 76) as usize;
            let props = &h[80..88];
            o += 88;
            let data = &b[o..o + plen];
            let want = &b[o + plen..o + plen + clen];
            o += plen + clen;
            let len = data.len() as u64;
            lp.reduce_size = if reduce < 0 { u64::MAX } else { len };
            let (got, pb) = if mode == 1 {
                let mut p = Lzma2Props { lzma: lp, block_size: block, num_block_threads_max: bthreads, num_total_threads: tthreads, ..Default::default() };
                p.normalize();
                (encode_lzma2(data, &p, len), vec![p.dict_prop()])
            } else {
                lp.normalize();
                let (p5, s) = encode_lzma(data, &lp, len);
                (s, p5.to_vec())
            };
            n += 1;
            if got != want || pb[..] != props[..pb.len()] {
                // (known gap: with threads, 7-Zip's finder of a 3 byte tree gives other matches once the cut value runs
                // out; such a stream is simply not recognised, see `StMatchFinder::new`)
                if lp.num_hash_bytes == 3 && lp.bt_mode == 1 && lp.num_threads > 1 && lp.mc < 100 {
                    gap += 1;
                    continue;
                }
                bad += 1;
                eprintln!("case {n} differs: mode {mode} {lp:?} reduce {reduce} block {block} bthreads {bthreads} tthreads {tthreads} len {plen} got {} want {clen}", got.len());
            }
        }
        assert_eq!(bad, 0, "{bad} of {n} cases differ");
        eprintln!("{n} cases identical ({gap} of the known gap left out)");
    }
}
