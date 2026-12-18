//! Building a predictor: table sizes, context lists, sub-models per mode.

use super::*;

/// Exp 221 / 294: the PPM-II byte model inside the mixer (enabled on text/code single streams in rev 34+).
fn pmx_on(prm: &Params, no_image: bool) -> bool {
    no_image && prm.ppmx && !prm.lite && !GANG_BUILD.with(|g| g.get())
}

thread_local!(static GANG_BUILD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

/// Which of the general contexts 0-50 are on. (Of 30 measured on 2026-12-03, the 12 that added least are off.)
const GENERAL_CONTEXTS: [usize; 18] = [2, 3, 4, 7, 8, 9, 10, 13, 18, 19, 25, 26, 28, 29, 37, 39, 43, 44];
/// First-layer weight set that is chosen by word recency and the partial byte instead of its general choice (exp 081).
const RECENCY_SET: usize = 8;
/// Starting weight of the first mixer layer.
const FIRST_WEIGHT: i32 = 700;
/// The first layer's "reduced second-best" weight update strength.
const MIXER_RSB: i64 = 32;

/// The context ids of a mode, in table order (see `NCMAX` for what the id ranges are).
fn context_ids(prm: &Params, img: Option<(usize, usize)>) -> Vec<usize> {
    let seq = img.is_none() && !prm.jpeg && !prm.mp3;
    let mask: u64 = if prm.mp3 {
        (1 << NC_MP3) - 1
    } else if prm.jpeg {
        (1 << NC_JPG) - 1
    } else if prm.audio.is_some() {
        (1 << NC_AUD) - 1
    } else if img.is_some() {
        (1 << NC_IMG) - 1
    } else {
        let mut m = GENERAL_CONTEXTS.iter().fold(0u64, |m, &i| m | 1 << i);
        m |= 7 << 57; // UTF-16 text
        if prm.x86.is_some() || prm.ttf {
            m |= 0x3f << 51;
        } else {
            m |= if prm.text { 0xf } else { 0x3 } << 51; // predicted next word, field alignment
        }
        if prm.x86.is_some() {
            m |= 0x3f << 58;
        }
        if prm.arm {
            m |= 0x3f << 51 | 0x3f << 58;
        }
        m
    };
    let mut ids: Vec<usize> = (0..64).filter(|i| mask >> i & 1 != 0).collect();
    // bit i of `bits` = context base + i
    let add = |ids: &mut Vec<usize>, base: usize, bits: u64| ids.extend((0..64).filter(|i| bits >> i & 1 != 0).map(|i| base + i));
    if (prm.net || prm.pyc) && img.is_none() {
        add(&mut ids, 158, 0x7fff); // .NET IL / Python bytecode
    }
    if seq {
        add(&mut ids, 64, if prm.text { 2 } else { 3 }); // match-byte contexts
        add(&mut ids, 72, if prm.text { 1 } else { 5 }); // record contexts
        if prm.text {
            if prm.wd {
                add(&mut ids, 173, 0xff); // word classes of the dictionary stream
            }
            if prm.num {
                add(&mut ids, 184, 7); // number model
            }
            add(&mut ids, 187, (1 << FC_DEF.len()) - 1); // searched feature contexts
        } else {
            add(&mut ids, 112, 4075); // sparse binary contexts
        }
        add(&mut ids, 80, if prm.text { 781_095 } else { 1_043_456 }); // text extension
    }
    if !prm.lite && seq && prm.code {
        add(&mut ids, 144, 3831); // code structure
    }
    if prm.lite {
        ids.retain(|&k| k < 4 || k == 7);
    }
    ids
}

impl Predictor {
    /// Build a gang member (exp 184): the parts `gang_attach` replaces (slot table, word predictor) are made minimal.
    pub(crate) fn new_gang_member(len: usize, prm: Params) -> Self {
        GANG_BUILD.with(|g| g.set(true));
        let p = Predictor::new(len, prm);
        GANG_BUILD.with(|g| g.set(false));
        p
    }

    pub fn new(len: usize, prm: Params) -> Self {
        let img = match prm.audio {
            Some((c, b)) => Some(((c as usize * b as usize).max(1), 1)),
            None => prm.img.map(|(s, c)| (s.max(1) as usize, c.max(1) as usize)),
        };
        // a byte stream (not pixels, audio, JPEG or MP3 values)
        let seq = img.is_none() && !prm.jpeg && !prm.mp3;
        let ctxs = context_ids(&prm, img);
        let nc = ctxs.len();
        let cxon = !prm.lite && seq && prm.code;
        let il_on = (prm.net || prm.pyc) && img.is_none();
        // first-layer selectors: the general ones, then the code model's, the word predictor's and the IL ones
        let mut ssz: Vec<usize> = sel_sizes(nc)[..if prm.lite { 4 } else { 19 }].to_vec();
        if cxon {
            ssz.extend([16 * 3 * 8, codex::LS_SEL * 8, 4 * 4 * 2 * 3 * 8, 8 * 8 * 3 * 8]);
        }
        if prm.wd {
            ssz.push(tokpm::SEL);
        }
        if il_on {
            ssz.extend([il::SEL, il::SEL]);
        }
// (exp 081) general selector RECENCY_SET becomes word recency x partial byte
        let rsw = if RECENCY_SET < ssz.len() { RECENCY_SET } else { 0 };
        if rsw > 0 {
            ssz[rsw] = ssz[rsw].max(4096);
        }
        let mm2 = seq && !prm.lite;
        let ndmc = if prm.lite || prm.jpeg || prm.mp3 || prm.audio.is_some() {
            0
        } else if img.is_some() {
            1
        } else {
            3
        };
        let bhn = nc.min(12);
// rules for wiki-style text: not for pixels
        let orc = img.is_none();
        let pmx = pmx_on(&prm, img.is_none());
        // first-layer mixer inputs
        let nin = 1 // order-0
            + 3 * nc + bhn
            + 4 // direct byte statistics
            + 7 + 2 * ndmc + if mm2 { 7 } else { 0 } // match models, DMC
            + 3 * pmx as usize
            + if orc { oracle::NIN } else { 0 }
            + if cxon { codex::NSRC } else { 0 }
            + if il_on { il::NSRC } else { 0 }
            + if prm.wd { tokpm::NIN } else { 0 }
            + if prm.num { num::NSRC } else { 0 }
            + 1; // bias
        let ns = ssz.len();
// the middle mixer layer (`mixer_layer`; off in ultra: 15 % faster, 0.7 % larger)
        let mx3 = !prm.lite && crate::knobs::cfg().mixer_layer;
        // a gang member's own slot table and word predictor are replaced (`gang_attach`): build minimal ones instead of
        // 64 << tbits bytes plus tiers (exp 184: 10 GB per member at tbits 27, all members at once)
        let member = GANG_BUILD.with(|g| g.get());
        let hist_len = 1 << (prm.tbits + 2).min(28);
        let ord_mask = (0..ctxs.len().min(8)).fold(0u8, |m, i| m | (((ctxs[i] <= 6) as u8) << i));
        let mut p = Predictor {
            buf: Vec::with_capacity(len),
            c0: 1,
            bp: 0,
            nib: 1,
            c4: 0,
            c8: 0,
            word0: 0,
            word1: 0,
            word2: 0,
            c12: 0,
            indent: 0,
            in_indent: true,
            depth: 0,
            mask: 0,
            groups: 0,
            tok: [0; 3],
            gap: [0; 2],
            in_tok: false,
            ltok: 0,
            ltok_set: false,
            para: 0,
            keyword: 0,
            word3: 0,
            wnext: if seq && prm.audio.is_none() { vec![0; 1 << 19] } else { Vec::new() },
            wpred: [0; 2],
            fcur: [0; 64],
            nfcur: 1,
            fprev: [0; 64],
            nfprev: 0,
            prev_end: 0,
            opened: [0; 16],
            nopen: 0,
            punc_pos: [0; 2],
            punc_byte: [0; 2],
            sent_pos: 0,
            sent_sp: 0,
            wiki_pos: 0,
            x86: prm.x86.map(|x64| (crate::model::x86::X86::default(), x64)),
            arm: if prm.arm { Some([0; 4]) } else { None },
            jp: if prm.jpeg { Some(Box::default()) } else { None },
            m3: if prm.mp3 { Some(Box::default()) } else { None },
            ttf: if prm.ttf { Some(Box::default()) } else { None },
            num: if prm.num { Some(Box::new(num::Num::new())) } else { None },
            tpm: if prm.wd { Some(Box::new(tokpm::TokPm::new(if member { 12 } else { 22 }))) } else { None },
            wdm: prm.wd,
            leads: 0,
            lead0: 0,
            tx: if !prm.lite && seq { Some(textx::TextX::new()) } else { None },
            pyc: if il_on && prm.pyc { Some(pyc::Pyc::new()) } else { None },
            net_il: if il_on && !prm.pyc { Some(il::Il::new()) } else { None },
            cx: if cxon { Some(codex::CodeX::new()) } else { None },
            aud: prm.audio.map(|(c, b)| ((c as usize).clamp(1, 16), (b as usize).max(1))),
            aavg: [256; 16],
            ahist: [[0; 4]; 16],
            ht: SlotTable::new(if member { 12 } else { prm.tbits as u32 }),
            hctx: [0; NCMAX],
            hx: [0; NCMAX],
            big: prm.tbits > 24,
            slot: [0; NCMAX],
            sm: crate::cm::statemap::FlatMaps::new(nc, 256, 1023, crate::cm::statemap::state_init),
            rh: vec![0; hist_len],
            rmask: hist_len - 1,
            run: [0; NCMAX + 8],
            rsm: crate::cm::statemap::FlatMaps::new(nc, 1041, 1023, |_| 1 << 31),
            hb: [0; NCMAX + 8],
            bsm: crate::cm::statemap::FlatMaps::new(bhn, 512, 1023, |_| 1 << 31),
            bhn,
            ord_mask,
            ctxs,
            img,
            cpos: vec![[0u32; 4]; 256],
            rlen: 0,
            rcand: 0,
            rcount: 0,
            line0: 0,
            line1: 0,
            ind2: vec![0; 65536],
            ind1: vec![0; 256],
            sxr: 0,
            m2_inputs: ns,
            rsw,
            wpos: if rsw > 0 { vec![0; 1 << 16] } else { Vec::new() },
            wdist: 0,
            ppmx: if pmx { Some(Box::new(crate::ppmi::PpmIn::new(len))) } else { None },
            isel: 0,
            ipred: 0,
            o0: StateMap::new(256, 1023),
            d1f: StateMap::new(1 << 16, 24),
            d1s: StateMap::new(1 << 16, 1023),
            d2f: StateMap::new(1 << 22, 24),
            d2s: StateMap::new(1 << 22, 1023),
            mm: MatchModel::new(prm.mmbits),
            mm2: if mm2 { Some(MatchModel::with_min(prm.mmbits, 20)) } else { None },
            orc: if orc { Some(oracle::Oracle::new()) } else { None },
            dmc: (0..ndmc).map(|i| crate::cm::Dmc::new((1 << 22) >> i, 1 << i, 2 << i)).collect(),
            m1: Mixer::new(nin, &ssz, if prm.text { 22 } else { 28 }, FIRST_WEIGHT)
                .with_lrb(if prm.text { 15 } else { 35 })
                .with_nlms(250_000, 300_000)
                .with_q16()
                .with_rsb(MIXER_RSB),
            mx3,
            mid: if mx3 { Mixer::new(ns, &ssz, 12, 0).with_identity().with_nlms(150_000, 300_000) } else { Mixer::new(1, &[1], 1, 0) },
            comb: if mx3 {
                let mut c = Mixer::new(2 * ns + 1, &[8], if prm.text { 1 } else { 2 }, (1 << 16) / ns as i32).with_nlms(150_000, 300_000);
                for j in ns..2 * ns + 1 {
                    c = c.with_input_weight(j, 0);
                }
                c
            } else {
                Mixer::new(1, &[1], 1, 0)
            },
            m2: Mixer::new(ns, &[8], 4, 1 << 14).with_nlms(150_000, 300_000),
            a1: Apm::new(256, 7),
            a2: Apm::new(65536, 7),
            a3: Apm::new(65536, 7),
            a4: Apm::new(65 * 256, 7),
            imt: if img.is_some() && prm.audio.is_none() { vec![0; 1 << 22] } else { Vec::new() },
            im_pos: 0,
            im_len: 0,
            il_w: [[0, 0, 0, 0, 0, 0, 1 << 16, 0]; 4],
            il_x: [0; 8],
            il_pred: 0,
            il_c: 0,
            il_pending: false,
            il_err: [0; 4],
            a5: Apm::new(65536, 6),
            a9: if cxon { Some(Apm::new(codex::LS_SEL * 256, 6)) } else { None },
            a10: if cxon { Some(Apm::new(65536, 6)) } else { None },
            misses: 0,
            fletter: 0,
            para0: 0,
            gap0: 0,
            gcur: 0,
            // final mixer: five SSE refinements and the mixed estimate, plus the code model's and the extra stages
            fm: {
                let n = 7 + 2 * cxon as usize;
                let sets: &[usize] = if cxon { &[256, 64 * 2, codex::LS_SEL * 2] } else { &[256, 64 * 2] };
                Mixer::new(n, sets, 6, (1 << 16) / 6)
            },
            pr: 32768,
            cr_on: img.is_none() || prm.audio.is_some(),
            cruise: false,
            streak: 0,
            byte_ok: true,
            cr_t: (0..1024u32)
                .map(|i| {
                    let p: u32 = if i < 512 { 1 << 21 } else if i & 1 == 1 { (1 << 22) - (1 << 14) } else { 1 << 14 };
                    p << 10
                })
                .collect(),
            cr_idx: 0,
            bc_cl: 0,
            bc_sel7: 0,
            bc_col63: 0,
            bc_rc: 0,
            bc_a3: 0,
            bc_a5: 0,
            bc_a10: 0,
        };
        p.byte_context();
        p.predict();
        p
    }

    #[inline(always)]
    pub fn p(&self) -> u32 {
        self.pr as u32
    }
}
