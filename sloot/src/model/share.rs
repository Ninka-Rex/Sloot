//! Sharing learned state between predictors in gang coding: the shared slot table, consensus views, dirty rows,
//! shared match texts.

use super::*;

impl Predictor {
    /// Gang mode (exp 052): the slot table becomes this member's view of a shared one; the predictor itself was built
    /// for one piece (private run / byte-history / match tables of that size).
    pub fn gang_attach(&mut self, sh: *mut [u8; 16], bits: u32, chunk: usize, regions: usize, piece: usize) {
        // the word predictor's tables are 1.2 GB at their stream size (2^22 buckets): sized for one piece here
        if self.tpm.is_some() {
            self.tpm = Some(Box::new(tokpm::TokPm::new(tokpm::member_bits(piece))));
        }
        // exact worst-case lookups per chunk: 2 * ctxs.len() per byte (at bp == 0 and bp == 4), 3-4.5x smaller than NCMAX
        let cap = chunk * 2 * self.ctxs.len().max(1) + 64;
        self.ht = SlotTable::gang_new(sh, bits, cap, regions);
        self.big = bits > 24;
        self.slot = [0; NCMAX];
    }

    /// Consensus (exp 052): the learned arrays that gang members merge every GSYNC rounds: the SSE tables.
    /// Every member returns the same list in the same order.
    pub fn cons_views(&mut self) -> Vec<crate::cm::ConsView> {
        let mut v = Vec::new();
        for a in self.apms() {
            v.extend(a.cons_views());
        }
        v.retain(|x| x.len > 0);
        v
    }

    /// Context rows updated in each SSE table since the last GSYNC (same order as `cons_views`).
    pub fn take_dirty_apms(&mut self) -> Vec<Vec<u32>> {
        self.apms().into_iter().map(|a| a.take_dirty()).collect()
    }

    /// The SSE stages in a fixed order (consensus lists).
    fn apms(&mut self) -> Vec<&mut crate::cm::apm::Apm> {
        let mut v: Vec<&mut crate::cm::apm::Apm> = vec![&mut self.a1, &mut self.a2, &mut self.a3, &mut self.a4, &mut self.a5];
        v.extend([&mut self.a9, &mut self.a10].into_iter().flatten());
        v
    }

    fn mixers(&mut self) -> [&mut crate::cm::Mixer; 5] {
        [&mut self.m1, &mut self.m2, &mut self.mid, &mut self.comb, &mut self.fm]
    }

    /// Dirty-row consensus (exp 052): the mixers' weight sets are merged more often, but only in the rows some member
    /// changed (`take_dirty`). Each view comes with its group, the mixer's number.
    pub fn row_views(&mut self) -> Vec<(usize, crate::cm::ConsView)> {
        self.mixers().into_iter().map(|m| m.row_view()).enumerate().filter(|(_, x)| x.len > 0).collect()
    }

    /// Changed rows per group since the last call (index = group of `row_views`; ascending).
    pub fn take_dirty(&mut self) -> Vec<Vec<u32>> {
        self.mixers().into_iter().map(|m| m.take_dirty()).collect()
    }

    /// Exp 200: shared texts for this gang's match models (one per match model).
    pub(crate) fn new_shared_texts(&self) -> Vec<std::sync::Arc<super::matcher::SharedText>> {
        let mut v = vec![self.mm.new_shared()];
        if let Some(m) = &self.mm2 {
            v.push(m.new_shared());
        }
        v
    }

    pub(crate) fn set_shared_texts(&mut self, v: &[std::sync::Arc<super::matcher::SharedText>]) {
        self.mm.set_shared(v[0].clone());
        if let (Some(m), Some(s)) = (&mut self.mm2, v.get(1)) {
            m.set_shared(s.clone());
        }
    }

    /// Exp 200: the bytes coded so far (the member's history).
    pub(crate) fn history(&self) -> &[u8] {
        &self.buf
    }

    pub fn ht(&mut self) -> &mut SlotTable {
        &mut self.ht
    }

    /// Whether this predictor's state can be copied (`snap`): the gang's warm start.
    pub fn snappable(&self) -> bool {
        self.jp.is_none() && self.m3.is_none() && self.ttf.is_none() && self.orc.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cm::snap::{Snap, Snapper};

    /// The gang's warm start copies member 0 into the others at a byte boundary (`cm::gang_run`). From then on the
    /// copy must predict every bit exactly as the original does: a field left out of `snap` shows up here.
    #[test]
    fn a_snapped_copy_predicts_like_the_original() {
        let (w, h) = (96usize, 64usize);
        let data: Vec<u8> = (0..w * h * 3)
            .map(|i| {
                let (x, y, c) = ((i / 3) % w, (i / 3) / w, i % 3);
                ((x * 7 + y * 3 + c * 50) ^ (x * y >> 3)) as u8
            })
            .collect();
        let mut prm = Params::for_len(data.len());
        prm.img = Some(((w * 3) as u32, 3));
        let mut a = Predictor::new(data.len(), prm);
        assert!(a.snappable());
        let bits = |p: &mut Predictor, b: u8| (0..8).rev().map(move |k| (b >> k) as u32 & 1).for_each(|y| p.update(y));
        let half = data.len() / 2;
        for &b in &data[..half] {
            bits(&mut a, b);
        }
        let mut wr = Snapper::W(Vec::new());
        a.snap(&mut wr);
        let Snapper::W(body) = wr else { unreachable!() };
        let mut c = Predictor::new(data.len(), prm);
        let mut rd = Snapper::R { b: &body, p: 0, ok: true };
        c.snap(&mut rd);
        assert!(rd.ok());
        for (i, &b) in data[half..half + 256].iter().enumerate() {
            for k in (0..8).rev() {
                assert_eq!(a.p(), c.p(), "byte {i} bit {}", 7 - k);
                let y = (b >> k) as u32 & 1;
                a.update(y);
                c.update(y);
            }
        }
    }
}
