//! Sharing learned state between predictors in gang coding: the shared slot table, consensus views, dirty rows,
//! shared match texts.

use super::*;

impl Predictor {
    /// Gang mode (exp 052): the slot table becomes this member's view of a shared one; the predictor itself was built
    /// for one piece (private run / byte-history / match tables of that size).
    pub fn gang_attach(&mut self, sh: *mut [u8; 16], bits: u32, cap: usize, regions: usize, piece: usize) {
        // the word predictor's tables are 1.2 GB at their stream size (2^22 buckets): sized for one piece here
        if self.tpm.is_some() {
            self.tpm = Some(Box::new(tokpm::TokPm::new(tokpm::member_bits(piece))));
        }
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
