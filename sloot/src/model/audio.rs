//! Audio mode contexts (LMS residual bytes from precomp kind 10).

use super::*;

impl Predictor {
    /// Audio residual contexts: byte position in the sample x running residual magnitude x already-coded high bytes
    /// x previous residuals of the same channel.
    pub(super) fn audio_contexts(&mut self, out: &mut [(u32, u32); NCMAX]) {
        let (ch, bps) = self.aud.unwrap();
        let i = self.buf.len();
        let j = i % bps;
        let c = (i / bps) % ch;
        let mut hi = 0u32;
        for k in 0..j {
            hi = hi << 8 | self.buf[i - j + k] as u32;
        }
        let nb = |v: u32| 32 - v.leading_zeros();
        let a = self.aavg[c];
        let k = if a == 0 { 0 } else { let l = a.ilog2(); l * 4 + ((a << 2 >> l) & 3) };
        let h = &self.ahist[c];
        let (u1, u2, u3) = (h[0], h[1], h[2]);
        let (l1, l2, l3) = (nb(u1), nb(u2), nb(u3));
        let sh = 8 * (bps - 1 - j) as u32;
        let pb = (u1 >> sh) & 0xff;
        let jj = j as u32 | (c.min(3) as u32) << 2;
        let hk = hi.min(0xfffff);
        out[0] = (jj, k);
        out[1] = (jj | hk << 4, k);
        out[2] = (jj | hk << 4, l1);
        out[3] = (jj | hk << 4, l2 | l1 << 6);
        out[4] = (jj, k | l1 << 8);
        out[5] = (jj | hk << 4, k >> 2);
        out[6] = (jj | pb << 4, k);
        out[7] = (jj | hk << 4, k | (u1 & 1) << 8 | (u2 & 1) << 9);
        out[8] = (jj | hk << 4, 0);
        out[9] = (jj, l1 | l2 << 5 | l3 << 10);
        out[10] = (jj | hk << 4, l1 | l2 << 5 | l3 << 10);
        out[11] = (jj | hk << 4, k | l1 << 8 | l2 << 13);
        out[12] = (jj | (hk >> 2) << 4, (k >> 1) | l1 << 8);
        out[13] = (jj | hk << 4, (u1 & 0x3f) | (k >> 2) << 6);
        out[14] = (jj, nb(h[3]) | l1 << 5 | k << 10);
        out[15] = (jj | hk << 4, nb(u1.max(u2).max(u3)));
        out[16] = (jj | hk << 4, k | ((l1 > l2) as u32) << 8);
        out[17] = (jj | (hi >> 4).min(0xffff) << 4, k);
        self.isel = (j.min(3) << 6 | (k as usize).min(63)) & 255;
        self.ipred = hk & 0xff; // APM a2 context is c0 | ipred << 8 with 65536 entries
    }
}
