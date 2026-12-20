//! FLAC (16 / 24-bit): the whole file is decoded to interleaved PCM; everything else (metadata, frame headers, predictor
//! parameters, Rice parameters, trailing bytes) goes to a side stream. Rebuild recomputes the residuals from the PCM
//! with the stored predictors and re-emits the same Rice codes. The encoder verifies the round trip byte for byte.

use super::redeflate::Rd;
use super::*;

const KIND: u8 = 37;

fn crc8(d: &[u8]) -> u8 {
    let mut c = 0u8;
    for &b in d {
        c ^= b;
        for _ in 0..8 {
            c = if c & 0x80 != 0 { (c << 1) ^ 0x07 } else { c << 1 };
        }
    }
    c
}

fn crc16_table() -> [u16; 256] {
    let mut t = [0u16; 256];
    for (i, e) in t.iter_mut().enumerate() {
        let mut c = (i as u16) << 8;
        for _ in 0..8 {
            c = if c & 0x8000 != 0 { (c << 1) ^ 0x8005 } else { c << 1 };
        }
        *e = c;
    }
    t
}

fn crc16(t: &[u16; 256], d: &[u8]) -> u16 {
    let mut c = 0u16;
    for &b in d {
        c = (c << 8) ^ t[((c >> 8) as u8 ^ b) as usize];
    }
    c
}

struct Hdr {
    len: usize,
    bs: usize,
    asg: u8,
    bps: usize, // 0 = from STREAMINFO
}

fn parse_header(d: &[u8]) -> Option<Hdr> {
    if d.len() < 6 || d[0] != 0xFF || d[1] & 0xFE != 0xF8 {
        return None;
    }
    let (bsc, src) = (d[2] >> 4, d[2] & 15);
    let asg = d[3] >> 4;
    if asg > 10 || d[3] & 1 != 0 {
        return None;
    }
    let bps = match (d[3] >> 1) & 7 {
        0 => 0,
        4 => 16,
        6 => 24,
        _ => return None,
    };
    let mut p = 4;
    let n = match d[p] {
        0..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        0xF8..=0xFB => 5,
        0xFC..=0xFD => 6,
        0xFE => 7,
        _ => return None,
    };
    for k in 1..n {
        if d.get(p + k)? & 0xC0 != 0x80 {
            return None;
        }
    }
    p += n;
    let bs = match bsc {
        0 => return None,
        1 => 192,
        2..=5 => 576 << (bsc - 2),
        6 => {
            p += 1;
            *d.get(p - 1)? as usize + 1
        }
        7 => {
            p += 2;
            u16::from_be_bytes([*d.get(p - 2)?, *d.get(p - 1)?]) as usize + 1
        }
        _ => 256 << (bsc - 8),
    };
    match src {
        12 => p += 1,
        13 | 14 => p += 2,
        15 => return None,
        _ => {}
    }
    if p >= d.len() || crc8(&d[..p]) != d[p] {
        return None;
    }
    Some(Hdr { len: p + 1, bs, asg, bps })
}

struct BitR<'a> {
    d: &'a [u8],
    pos: usize, // bit position
}

impl BitR<'_> {
    fn bits(&mut self, n: u32) -> Option<u64> {
        if self.pos + n as usize > self.d.len() * 8 {
            return None;
        }
        let mut v = 0u64;
        for _ in 0..n {
            v = (v << 1) | ((self.d[self.pos >> 3] >> (7 - (self.pos & 7))) & 1) as u64;
            self.pos += 1;
        }
        Some(v)
    }
    fn sbits(&mut self, n: u32) -> Option<i64> {
        if n == 0 {
            return Some(0);
        }
        let v = self.bits(n)?;
        Some(((v << (64 - n)) as i64) >> (64 - n))
    }
    fn unary(&mut self) -> Option<u64> {
        let mut q = 0u64;
        loop {
            if self.pos >= self.d.len() * 8 {
                return None;
            }
            let b = (self.d[self.pos >> 3] >> (7 - (self.pos & 7))) & 1;
            self.pos += 1;
            if b == 1 {
                return Some(q);
            }
            q += 1;
        }
    }
}

struct BitW {
    o: Vec<u8>,
    nb: u32, // bits used in the last byte (0 = byte aligned)
}

impl BitW {
    fn put(&mut self, v: u64, n: u32) {
        for i in (0..n).rev() {
            if self.nb == 0 {
                self.o.push(0);
            }
            let b = ((v >> i) & 1) as u8;
            *self.o.last_mut().unwrap() |= b << (7 - self.nb);
            self.nb = (self.nb + 1) & 7;
        }
    }
    fn unary(&mut self, q: u64) -> Option<()> {
        if q > 1 << 24 {
            return None;
        }
        for _ in 0..q {
            self.put(0, 1);
        }
        self.put(1, 1);
        Some(())
    }
}

fn zz(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}
fn unzz(u: u64) -> i64 {
    (u >> 1) as i64 ^ -((u & 1) as i64)
}

const FIXED: [&[i64]; 5] = [&[], &[1], &[2, -1], &[3, -3, 1], &[4, -6, 4, -1]];

/// Prediction of sample i from the previous ones (i >= coefs.len()).
fn predict(s: &[i64], i: usize, co: &[i64], shift: u32) -> i64 {
    let mut a = 0i64;
    for (j, &c) in co.iter().enumerate() {
        a = a.wrapping_add(c.wrapping_mul(s[i - 1 - j]));
    }
    a >> shift
}

fn sbps_of(c: usize, asg: u8, bps: u32) -> u32 {
    bps + ((asg == 8 && c == 1) || (asg == 9 && c == 0) || (asg == 10 && c == 1)) as u32
}

/// Decode one frame at `p`: appends interleaved samples to `pcm` and the frame's side record. Returns the end.
fn parse_frame(data: &[u8], p: usize, ch: usize, bps: u32, t16: &[u16; 256], pcm: &mut Vec<u8>, side: &mut Vec<u8>) -> Option<usize> {
    let h = parse_header(&data[p..])?;
    if h.bps != 0 && h.bps as u32 != bps {
        return None;
    }
    let nch = if h.asg < 8 { h.asg as usize + 1 } else { 2 };
    if nch != ch {
        return None;
    }
    let bs = h.bs;
    side.push(h.len as u8);
    side.extend_from_slice(&data[p..p + h.len]);
    let mut br = BitR { d: &data[..], pos: (p + h.len) * 8 };
    let mut chans: Vec<Vec<i64>> = Vec::with_capacity(ch);
    for c in 0..ch {
        let sb = sbps_of(c, h.asg, bps);
        if br.bits(1)? != 0 {
            return None;
        }
        let ty = br.bits(6)? as u8;
        let mut wasted = 0u32;
        if br.bits(1)? == 1 {
            wasted = br.unary()? as u32 + 1;
            if wasted >= sb {
                return None;
            }
        }
        let sb = sb - wasted;
        side.push(ty);
        side.push(wasted as u8);
        let mut s = vec![0i64; bs];
        let order;
        let mut co: Vec<i64> = Vec::new();
        let mut shift = 0u32;
        match ty {
            0 => {
                let v = br.sbits(sb)?;
                s.iter_mut().for_each(|x| *x = v);
                chans.push(s.iter().map(|&x| x << wasted).collect());
                continue;
            }
            1 => {
                for x in s.iter_mut() {
                    *x = br.sbits(sb)?;
                }
                chans.push(s.iter().map(|&x| x << wasted).collect());
                continue;
            }
            8..=12 => {
                order = (ty - 8) as usize;
                co.extend_from_slice(FIXED[order]);
                for x in s.iter_mut().take(order) {
                    *x = br.sbits(sb)?;
                }
            }
            32..=63 => {
                order = (ty & 31) as usize + 1;
                for x in s.iter_mut().take(order) {
                    *x = br.sbits(sb)?;
                }
                let prec = br.bits(4)? as u32 + 1;
                if prec == 16 {
                    return None;
                }
                let sh = br.sbits(5)?;
                if sh < 0 {
                    return None;
                }
                shift = sh as u32;
                side.push(prec as u8);
                side.push(shift as u8);
                for _ in 0..order {
                    let c = br.sbits(prec)?;
                    co.push(c);
                    put_var(side, zz(c));
                }
            }
            _ => return None,
        }
        // residual
        let method = br.bits(2)? as u8;
        if method > 1 {
            return None;
        }
        let po = br.bits(4)? as usize;
        if bs % (1 << po) != 0 || (bs >> po) < order {
            return None;
        }
        side.push(method);
        side.push(po as u8);
        let (pb, esc) = if method == 0 { (4, 15) } else { (5, 31) };
        let mut i = order;
        for part in 0..(1usize << po) {
            let n = (bs >> po) - if part == 0 { order } else { 0 };
            let k = br.bits(pb)? as u32;
            side.push(k as u8);
            if k == esc {
                let w = br.bits(5)? as u32;
                side.push(w as u8);
                for _ in 0..n {
                    let r = br.sbits(w)?;
                    s[i] = r.wrapping_add(predict(&s, i, &co, shift));
                    i += 1;
                }
            } else {
                for _ in 0..n {
                    let q = br.unary()?;
                    let r = br.bits(k)?;
                    let u = (q << k) | r;
                    s[i] = unzz(u).wrapping_add(predict(&s, i, &co, shift));
                    i += 1;
                }
            }
        }
        chans.push(s.iter().map(|&x| x << wasted).collect());
    }
    // padding to a byte, then CRC-16
    while br.pos & 7 != 0 {
        if br.bits(1)? != 0 {
            return None;
        }
    }
    let end = br.pos / 8;
    if end + 2 > data.len() {
        return None;
    }
    if crc16(t16, &data[p..end]) != u16::from_be_bytes([data[end], data[end + 1]]) {
        return None;
    }
    let bb = (bps / 8) as usize;
    for i in 0..bs {
        let mut v = [0i64; 8];
        match h.asg {
            8 => {
                v[0] = chans[0][i];
                v[1] = chans[0][i] - chans[1][i];
            }
            9 => {
                v[1] = chans[1][i];
                v[0] = chans[1][i] + chans[0][i];
            }
            10 => {
                let (m, sd) = (chans[0][i], chans[1][i]);
                let m = (m << 1) | (sd & 1);
                v[0] = (m + sd) >> 1;
                v[1] = (m - sd) >> 1;
            }
            _ => {
                for c in 0..ch {
                    v[c] = chans[c][i];
                }
            }
        }
        for x in v.iter().take(ch) {
            pcm.extend_from_slice(&x.to_le_bytes()[..bb]);
        }
    }
    Some(end + 2)
}

/// -> (pcm, side, channels, bytes per sample)
pub fn parse(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>, usize, usize)> {
    if data.len() < 42 || &data[..4] != b"fLaC" {
        return None;
    }
    let (mut p, mut si) = (4usize, None);
    loop {
        let h = data.get(p..p + 4)?;
        let (last, ty, len) = (h[0] >> 7 != 0, h[0] & 0x7F, ((h[1] as usize) << 16) | ((h[2] as usize) << 8) | h[3] as usize);
        if p + 4 + len > data.len() {
            return None;
        }
        if ty == 0 {
            if len != 34 {
                return None;
            }
            si = Some(&data[p + 4..p + 38]);
        }
        p += 4 + len;
        if last {
            break;
        }
    }
    let si = si?;
    let ch = ((si[12] >> 1) & 7) as usize + 1;
    let bps = (((si[12] & 1) << 4 | si[13] >> 4) + 1) as u32;
    if bps != 16 && bps != 24 {
        return None;
    }
    let t16 = crc16_table();
    let mut side = Vec::new();
    put_var(&mut side, p as u64);
    side.extend_from_slice(&data[..p]);
    let mut frames = Vec::new();
    let mut pcm = Vec::new();
    let mut nf = 0u64;
    while p + 2 <= data.len() && data[p] == 0xFF && data[p + 1] & 0xFE == 0xF8 {
        p = parse_frame(data, p, ch, bps, &t16, &mut pcm, &mut frames)?;
        nf += 1;
    }
    if nf == 0 {
        return None;
    }
    put_var(&mut side, nf);
    side.extend_from_slice(&frames);
    put_var(&mut side, (data.len() - p) as u64);
    side.extend_from_slice(&data[p..]);
    Some((pcm, side, ch, (bps / 8) as usize))
}

pub fn rebuild(pcm: &[u8], side: &[u8], ch: usize, bb: usize) -> Option<Vec<u8>> {
    if ch == 0 || ch > 8 || !(bb == 2 || bb == 3) {
        return None;
    }
    let bps = bb as u32 * 8;
    let t16 = crc16_table();
    let mut r = Rd { b: side, p: 0 };
    let ml = r.var().ok()? as usize;
    let mut w = BitW { o: r.bytes(ml).ok()?.to_vec(), nb: 0 };
    let nf = r.var().ok()?;
    let sx = |u: &[u8]| -> i64 {
        let mut x = 0u64;
        for (k, &b) in u.iter().enumerate() {
            x |= (b as u64) << (8 * k);
        }
        ((x << (64 - 8 * u.len())) as i64) >> (64 - 8 * u.len())
    };
    let mut pos = 0usize; // byte position in pcm
    for _ in 0..nf {
        let hl = r.u8().ok()? as usize;
        let hb = r.bytes(hl).ok()?;
        let h = parse_header(hb)?;
        let bs = h.bs;
        let fs = w.o.len();
        w.o.extend_from_slice(hb);
        let fb = bs * ch * bb;
        let fp = pcm.get(pos..pos + fb)?;
        pos += fb;
        let mut chans: Vec<Vec<i64>> = vec![Vec::with_capacity(bs); ch];
        for i in 0..bs {
            let g = |c: usize| sx(&fp[(i * ch + c) * bb..(i * ch + c + 1) * bb]);
            match h.asg {
                8 => {
                    let (l, rr) = (g(0), g(1));
                    chans[0].push(l);
                    chans[1].push(l - rr);
                }
                9 => {
                    let (l, rr) = (g(0), g(1));
                    chans[0].push(l - rr);
                    chans[1].push(rr);
                }
                10 => {
                    let (l, rr) = (g(0), g(1));
                    chans[0].push((l + rr) >> 1);
                    chans[1].push(l - rr);
                }
                _ => {
                    for (c, v) in chans.iter_mut().enumerate() {
                        v.push(g(c));
                    }
                }
            }
        }
        for (c, v) in chans.iter().enumerate() {
            let sb0 = sbps_of(c, h.asg, bps);
            let ty = r.u8().ok()?;
            let wasted = r.u8().ok()? as u32;
            if wasted >= sb0 {
                return None;
            }
            let sb = sb0 - wasted;
            w.put(0, 1);
            w.put(ty as u64, 6);
            if wasted > 0 {
                w.put(1, 1);
                w.unary(wasted as u64 - 1)?;
            } else {
                w.put(0, 1);
            }
            let s: Vec<i64> = v.iter().map(|&x| x >> wasted).collect();
            let m = |n: u32| if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
            let order;
            let mut co: Vec<i64> = Vec::new();
            let mut shift = 0u32;
            match ty {
                0 => {
                    w.put(s[0] as u64 & m(sb), sb);
                    continue;
                }
                1 => {
                    for &x in &s {
                        w.put(x as u64 & m(sb), sb);
                    }
                    continue;
                }
                8..=12 => {
                    order = (ty - 8) as usize;
                    co.extend_from_slice(FIXED[order]);
                    for &x in s.iter().take(order) {
                        w.put(x as u64 & m(sb), sb);
                    }
                }
                32..=63 => {
                    order = (ty & 31) as usize + 1;
                    for &x in s.iter().take(order) {
                        w.put(x as u64 & m(sb), sb);
                    }
                    let prec = r.u8().ok()? as u32;
                    shift = r.u8().ok()? as u32;
                    if !(1..=15).contains(&prec) || shift > 31 {
                        return None;
                    }
                    w.put(prec as u64 - 1, 4);
                    w.put(shift as u64, 5);
                    for _ in 0..order {
                        let c = unzz(r.var().ok()?);
                        co.push(c);
                        w.put(c as u64 & m(prec), prec);
                    }
                }
                _ => return None,
            }
            if bs < order {
                return None;
            }
            let method = r.u8().ok()?;
            let po = r.u8().ok()? as usize;
            if method > 1 || po > 15 || bs % (1 << po) != 0 || (bs >> po) < order {
                return None;
            }
            w.put(method as u64, 2);
            w.put(po as u64, 4);
            let (pb, esc) = if method == 0 { (4, 15u32) } else { (5, 31u32) };
            let mut i = order;
            for part in 0..(1usize << po) {
                let n = (bs >> po) - if part == 0 { order } else { 0 };
                let k = r.u8().ok()? as u32;
                w.put(k as u64, pb);
                if k == esc {
                    let wd = r.u8().ok()? as u32;
                    if wd > 31 {
                        return None;
                    }
                    w.put(wd as u64, 5);
                    for _ in 0..n {
                        let res = s[i].wrapping_sub(predict(&s, i, &co, shift));
                        w.put(res as u64 & m(wd), wd);
                        i += 1;
                    }
                } else {
                    if k > 31 {
                        return None;
                    }
                    for _ in 0..n {
                        let res = s[i].wrapping_sub(predict(&s, i, &co, shift));
                        let u = zz(res);
                        w.unary(u >> k)?;
                        w.put(u & m(k), k);
                        i += 1;
                    }
                }
            }
        }
        w.nb = 0;
        let c = crc16(&t16, &w.o[fs..]);
        w.o.extend_from_slice(&c.to_be_bytes());
    }
    if pos != pcm.len() {
        return None;
    }
    let tl = r.var().ok()? as usize;
    w.o.extend_from_slice(r.bytes(tl).ok()?);
    if r.p != side.len() {
        return None;
    }
    Some(w.o)
}

/// FLAC file at the start of the stream: PCM goes to the audio model, the rest to the recon bytes.
pub(crate) fn try_flac(data: &[u8], i: usize, out: &mut Vec<Seg>) -> Option<usize> {
    let w = &data[i..];
    let (pcm, side, ch, bps) = parse(w)?;
    if w.len() < 16384 || pcm.len() < 4096 || rebuild(&pcm, &side, ch, bps).as_deref() != Some(w) {
        return None;
    }
    let plain = super::wav::pcm_lms(&pcm, ch, bps, true)?;
    let mut recon = vec![KIND, ch as u8, bps as u8];
    recon.extend_from_slice(&side);
    super::record_rebuilt(&plain, &recon, w);
    out.push(Seg { pos: i, clen: w.len(), plain, recon, hint: Some(((ch << 8 | bps) as u32, 0xA0)) });
    Some(i + w.len())
}

pub(crate) fn inverse(plain: &[u8], recon: &[u8]) -> Option<Vec<u8>> {
    let (ch, bps) = (*recon.get(1)? as usize, *recon.get(2)? as usize);
    let pcm = super::wav::pcm_lms(plain, ch, bps, false)?;
    rebuild(&pcm, recon.get(3..)?, ch, bps)
}

#[cfg(test)]
mod tests {
    /// Set SLOOT_FLAC_TEST to a FLAC file path; without it the test does nothing.
    #[test]
    fn flac_roundtrip() {
        let Ok(p) = std::env::var("SLOOT_FLAC_TEST") else { return };
        let d = std::fs::read(p).unwrap();
        let (pcm, side, ch, bb) = super::parse(&d).expect("parse");
        let r = super::rebuild(&pcm, &side, ch, bb).expect("rebuild");
        if let Some(k) = (0..r.len().min(d.len())).find(|&k| r[k] != d[k]) {
            panic!("first diff at {k} of {} / {}
{:02x?}
{:02x?}", r.len(), d.len(), &r[k - 12..k + 40], &d[k - 12..k + 40]);
        }
        assert_eq!(r.len(), d.len());
    }
}
