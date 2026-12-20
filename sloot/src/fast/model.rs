//! Building a model for a stream and finding the buckets of its contexts.

use super::*;

impl Model {
    pub fn new(lvl: u8, tbits: u8, img: Option<(usize, usize)>, len: usize) -> Model {
        Self::new_rev(FAST_REV, lvl, tbits, img, len)
    }

    pub fn new_rev(rev: u8, lvl: u8, tbits: u8, img: Option<(usize, usize)>, len: usize) -> Model {
        // a JPEG coefficient stream is marked by channels 0xD0 (no geometry)
        let jpeg = matches!(img, Some((_, 0xD0)));
        let aud = matches!(img, Some((_, 0xA0)));
        let aud_st = img.map_or(0, |i| i.0);
        // the audio kind is left out of the generic machinery like MP3 (`mp3` below stands for both)
        let mp3_only = matches!(img, Some((_, 0xA3)));
        let mp3 = mp3_only || aud;
        let font = matches!(img, Some((_, 0xF0)));
        let wdt = matches!(img, Some((_, 0x57)));
        // text with many numbers; a PDF page's text (0x50) is that, and its strings' letters are followed too
        let pdft = matches!(img, Some((_, 0x50)));
        let numt = matches!(img, Some((_, 0x4E))) || pdft;
        let ctext = matches!(img, Some((_, 0x43))) || numt; // text / code: + code-structure contexts
        let x86 = match img {
            Some((_, 0xE0)) => Some(false),
            Some((_, 0xE1)) => Some(true),
            _ => None,
        };
        let arm = matches!(img, Some((_, 0xE2)));
        let img = if jpeg || mp3 || x86.is_some() || font || wdt || ctext || arm { None } else { img };
        let plain = !jpeg && !mp3 && img.is_none();
let s = crate::knobs::cfg();
        let ext = if plain && lvl == 2 {
            if s.all_contexts { FULL_EXT } else { BASIC_EXT }
        } else if plain && lvl == 1 && s.light.code_layout {
            EXT_LINE_ABOVE | EXT_INDENT
        } else {
            0
        };
        let big_enough = len >= ENS_MIN;
        let alone = !NO_ENS.with(|f| f.get());
// word-dictionary text goes without the code-structure tracker where the word helper runs (with the helper
        // the tracker is worth 0.16 %; without it, on source code, ~2 %)
        let helper_wdt = wdt && lvl == 2 && alone && big_enough && s.word_helper;
        let ext = if ctext || wdt && !helper_wdt { ext | EXT_CODE } else { ext };
        // the local-vocabulary and link contexts are for text kinds only
        let ext = if ctext || wdt { ext } else { ext & !(EXT_VOCAB | EXT_VOCAB2 | EXT_LINK) };
        let link = (ctext || wdt) && lvl == 2 && ext & EXT_LINK != 0;
        let generic = plain && !font && !wdt && !ctext && x86.is_none() && !arm;
        // level 2 with all the usual extras: generic contexts that do not pay on this kind are left out
        let cdrop = if !(lvl == 2 && ext & 127 == 127) {
            0
        } else if ctext {
            CT_DROP
        } else if wdt {
            WD_DROP
        } else if x86.is_some() {
            X86_DROP
        } else if generic {
            GEN_DROP
        } else {
            0
        };
        let o0 = plain && lv_on(lvl, Extra::Order0);
        let x86x = lv_on(lvl, Extra::X86);
        // contexts of one kind, at the end of the list after the generic ones
        let tail = o0 as usize + if numt { 3 } else { 0 } + if ctext || wdt { TXN } else { 0 } + if pdft { PSN } else { 0 };
        let tail = tail + if font { TTFN } else if x86.is_some() { if x86x { 4 + X86X } else { 4 } } else if arm { ARMN } else { 0 };
        let tdrop = if mp3_only { s.mp3_drop } else { 0 };
        let bit = |i: u32| (ext >> i & 1) as usize;
        // contexts of the generic machinery, by level
        let extras = 2 * (bit(0) + bit(1) + bit(3) + bit(4) + bit(5) + bit(6)) + bit(2) + CDXN * bit(8) + bit(9) + bit(10);
        let main = match (lvl, img.is_some()) {
            _ if jpeg => 10,
            _ if aud => AUDN,
            _ if mp3 => 12,
            (1, false) => 5 + 2 * bit(5) + 2 * bit(6) + CDXN * bit(8),
            (_, false) => 11 + extras,
            // level 1 uses only the first 5 contexts of the image models
            (1, true) => 5,
            // image v2, with the 2 contexts of its 2D match
            (_, true) => IV2N + 2,
        };
        let n = tail + main + link as usize - tdrop.count_ones() as usize - cdrop.count_ones() as usize;
        let full = lvl == 2;
        // ensemble: a second engine (`word.rs`, word-centred contexts, its own mixers and SSE) predicts every bit too; its p
// is a 4th input of the final mixer (`word_helper`; level 2, streams of 8 MB and up). Where it runs (its own
        // thread or in line) does not change the output.
        let ens = full && alone && big_enough && s.word_helper && (wdt || ctext || generic || x86.is_some() || arm);
        // the long match model
        let m2min = if plain && lv_on(lvl, Extra::LongMatch) { 32 } else { 0 };
        let r13 = rev >= 13;
        let has_o2 = r13;
        let nx = n + 3 + if m2min > 0 { 2 } else { 0 } + has_o2 as usize + r13 as usize;
        // mixer learning rate: text-like kinds and JPEG train faster
        let lr = if ctext || wdt || jpeg { 2 } else { 4 };
        // per-weight-set learning rates (rev 13: all streams; rev 12: level 2 text only)
        let set_rate = (r13 || (full && (ctext || wdt))).then_some(SET_RATE);
        let tb = tbits as usize;
        let mb = (tb - 1).clamp(16, 24);
        let iv2 = lv_on(lvl, Extra::Image) && img.is_some();
        Model {
            rev,
            lvl,
            n,
            t: vec![[0u8; 16]; 1 << tb],
            tmask: (1 << tb) - 1,
            slot: [0; MAXC],
            cx: [0; MAXC],
            sm: Sm::states(n, 1023),
            o1: Sm::flat(1 << 16, 255),
            o2: if has_o2 { Some(Sm::flat(if full { 1 << 20 } else { 1 << 18 }, 255)) } else { None },
            o2_base: 0,
            a3_base: 0,
            mt: vec![0u32; 1 << mb],
            mmask: (1 << mb) - 1,
            mptr: 0,
            mlen: 0,
            mkey: 0,
            mexp: 0,
            mm: Sm::flat(256, 1023),
            x: [0; 2 * MAXC + 8],
            nx,
            mx: Mixer::new(nx, 16 * 256, lr).set_rates(set_rate),
            mx2: if full { Some(Mixer::new(nx, 256 * 8, lr).set_rates(set_rate)) } else { None },
            a1: Apm::new(256 + 32 * 256, 7),
            a2: Apm::new(1 << 16, 7),
            a3: if r13 && full { Some(Apm::new(1 << 16, 7)) } else { None },
            pr: 2048,
            buf: Vec::with_capacity(crate::container::cap(len as u64)),
            c0: 1,
            c4: 0,
            bpos: 0,
            word: 0,
            word1: 0,
            col: 0,
            img,
            jp: if jpeg { Some(Box::default()) } else { None },
            tdrop,
            jsel: 0,
            m3: if mp3_only { Some(Box::default()) } else { None },
            au: if aud { Some(Box::new(Aud::new(aud_st))) } else { None },
            x86: x86.map(|w| (Box::default(), w)),
            arm: if arm { Some([0; 4]) } else { None },
            sel2: 0,
            ext,
            ind1: if ext & 1 != 0 { vec![0; 256] } else { Vec::new() },
            ind2: if ext & 1 != 0 { vec![0; 1 << 16] } else { Vec::new() },
            lastpos: if ext & 2 != 0 { vec![0; 256] } else { Vec::new() },
            lastd: if ext & 2 != 0 { vec![0; 256] } else { Vec::new() },
            rlen: 0,
            rcand: 0,
            rcount: 0,
            cls: 0,
            tag: 0,
            attr: 0,
            in_tag: false,
            tname: false,
            mx3: if full { Some(Mixer::new(nx, 256 * 16, lr).set_rates(set_rate)) } else { None },
            fm: if full { Some(Mixer::new(3 + ens as usize, 256 * 4, 1)) } else { None },
            ens: if ens { Some(Helper::new(super::word::WordModel::new(ens_tbits(len).min(tbits as u32), len))) } else { None },
            sx: [0; 8],
            mact: false,
            lstart: 0,
            pstart: 0,
            indent: 0,
            in_ind: true,
            depth: 0,
            cr_len: 0,
            cr_k: 0,
            cr_p: 0,
            cr: false,
            mq: MergeQ::default(),
            shared_hist: None,
            streak: 0,
            cow: None,
            lnk: if link { Some(Box::default()) } else { None },
            iv2,
            eq: 0,
            ipred: 0,
            nl: Box::default(),
            ilp: 0,
            m2: if m2min > 0 {
                Some(Box::new(Mm2 { min: m2min, t: vec![0; 1 << mb], mask: (1 << mb) - 1, h: 0, ml: (0..m2min).fold(1u64, |a, _| a.wrapping_mul(HM)), len: 0, ptr: 0, exp: 0, sm: Sm::flat(64, 1023), base: n + 3, act: false, sel: 0 }))
            } else {
                None
            },
            cdrop,
            o0,
            x86x,
            tt: if font { Some(Box::default()) } else { None },
            tstart: 0,
            wdt,
            tx: if ctext || wdt { Some(Box::new(crate::model::textx::TextX::new())) } else { None },
            ps: if pdft { Some(Box::new(PdfStr::new(rev >= 14, rev >= 15))) } else { None },
            tok0: 0,
            gap0: 0,
            in_tok: false,
            topsh: s.vocabulary_bits,
            num: if numt { Some(Box::new(crate::model::num::Num::new())) } else { None },
            cdx: if ext & 256 != 0 { Some(Box::new(crate::model::codex::CodeX::new())) } else { None },
            im: if iv2 && img.is_some_and(|i| (1..=4).contains(&i.1)) { Some(Box::new(ImMatch { t: vec![0; 1 << 20], pos: 0, len: 0 })) } else { None },
            rcol: 0,
            icol: 0,
            punc_pos: [0; 2],
            punc_byte: [0; 2],
        }
    }

    /// Buckets of every context for the next nibble: all hashes and prefetches first (the lookups miss the cache;
    /// issued together they overlap), then the probes.
    #[inline(always)]
    pub(super) fn find_slots(&mut self) {
        let mut hs = [0u64; MAXC];
        for i in 0..self.n {
            let h = hash(self.cx[i], self.c0 as u64);
            hs[i] = h;
            self.prefetch_h(h);
        }
        if self.cow.is_some() {
            for i in 0..self.n {
                self.cow_slot(i, hs[i]);
            }
            return;
        }
        for i in 0..self.n {
            self.find_slot(i, hs[i]);
        }
    }

    /// The table the buckets are looked up in (the frozen trunk for a fork member).
    #[inline(always)]
    pub(super) fn tbase(&self) -> *const [u8; 16] {
        match &self.cow {
            Some(c) => c.sh.as_ptr(),
            None => self.t.as_ptr(),
        }
    }

    /// Cache hint for the buckets of hash h (and, in a copy-on-write member, its overlay's).
    #[inline(always)]
    pub(super) fn prefetch_h(&self, h: u64) {
        let j = (h as usize) & self.tmask & !3;
        crate::cm::prefetch(self.tbase().wrapping_add(j) as *const u8);
        if let Some(c) = &self.cow {
            let o = cow_set(j, c.pmask);
            crate::cm::prefetch(self.t.as_ptr().wrapping_add(o) as *const u8);
        }
    }

    #[inline(always)]
    pub(super) fn find_slot(&mut self, i: usize, h: u64) {
        let chk = (h >> 56) as u8 | 1;
        let base = (h as usize) & self.tmask;
        let j1 = base ^ 1;
        let j2 = base ^ 2;
        debug_assert!(self.tmask < self.t.len());
        // SAFETY: self.tmask is (1 << tb) - 1 < self.t.len(), so base, base^1, base^2 are all <= self.tmask
        let t = &mut self.t;
        unsafe {
            if t.get_unchecked(base)[0] == chk {
                self.slot[i] = base;
                return;
            }
            if t.get_unchecked(j1)[0] == chk {
                self.slot[i] = j1;
                return;
            }
            if t.get_unchecked(j2)[0] == chk {
                self.slot[i] = j2;
                return;
            }
            let p0 = priority(t.get_unchecked(base)[1]);
            let p1 = priority(t.get_unchecked(j1)[1]);
            let p2 = priority(t.get_unchecked(j2)[1]);
            let (mut best, mut bp) = (base, p0);
            if p1 < bp {
                bp = p1;
                best = j1;
            }
            if p2 < bp {
                best = j2;
            }
            let dst = t.get_unchecked_mut(best);
            *dst = [0u8; 16];
            dst[0] = chk;
            self.slot[i] = best;
        }
    }
}
