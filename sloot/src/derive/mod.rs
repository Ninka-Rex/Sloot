//! Derived fields: bytes of a file that can be recomputed from its other bytes are not coded.
//!
//! Many formats repeat themselves: a checksum of the content, a table of offsets that follows from where things
//! lie, a list that can be found by looking at the data. A *deriver* walks one format and, for every such field,
//! computes what the field should hold. A field that holds exactly that is overwritten with zeros (and comes back
//! on decode, where the same walk computes the same value); a field that does not is left alone. The stream keeps
//! its length and its layout, so every later stage (format scan, models) sees the file as before, with the
//! predictable fields blanked.
//!
//! **Adding a format:** one file in this directory with a `pub fn run(f: &mut Fields) -> Option<()>` and one line in
//! [`DERIVERS`]. The function is the same for both directions - it never knows which one it is running in:
//!   * read the file through `f.data()`;
//!   * declare a field with one of the `Fields` calls, passing the prediction. They return the field's real value;
//!   * a prediction may use any byte that is not a field, and any field declared *before* it (through `f.data()`
//!     or the returned values) - never a field declared later;
//!   * return `None` when the data is not the format (nothing is changed then).
//! Nothing a deriver does can damage a file: the result is only used after the inverse reproduced the input.
//!
//! Field kinds: [`Fields::same`] / [`Fields::le`] / [`Fields::be`] / [`Fields::dec`] are all-or-nothing (zeros when
//! the prediction is exact; one flag per field, run-length coded, is the only side information).
//! [`Fields::sub_le`] always stores `value - prediction` (no flag): for values that are near the prediction.
//!
//! Recon: `n:var { id:u8 len:var flag_runs }` (derivers in the order applied; runs alternate hit / miss, hit first).

use crate::container::{put_var, Rd};

mod cdrom;
mod elf;
mod fbx;
pub(crate) mod git;
mod mcheight;
pub(crate) mod mcr;
mod misc;
mod ogg;
mod pcap;
mod pdf;
mod pe;
mod sfnt;
mod zip;

pub struct Deriver {
    /// Stored in archives: never reuse or renumber.
    pub id: u8,
    pub run: fn(&mut Fields) -> Option<()>,
}

pub const DERIVERS: &[Deriver] = &[
    Deriver { id: 1, run: pe::run },
    Deriver { id: 2, run: pdf::run },
    Deriver { id: 3, run: sfnt::run },
    Deriver { id: 4, run: mcr::run },
    Deriver { id: 5, run: cdrom::run },
    Deriver { id: 6, run: misc::stl },
    Deriver { id: 7, run: misc::png },
    Deriver { id: 8, run: misc::sizes },
    Deriver { id: 9, run: misc::srt },
    Deriver { id: 10, run: pcap::run },
    Deriver { id: 11, run: mcheight::run },
    Deriver { id: 12, run: fbx::run },
    Deriver { id: 13, run: sfnt::run_ttc },
    Deriver { id: 14, run: ogg::run },
    Deriver { id: 15, run: zip::run },
    Deriver { id: 16, run: elf::run },
];

pub struct Fields<'a> {
    /// Forward: the original (read side). Inverse: unused.
    src: &'a [u8],
    /// Forward: the copy being blanked. Inverse: the buffer being restored (also the read side).
    out: Vec<u8>,
    inverse: bool,
    flags: Vec<bool>,
    next: usize,
    bad: bool,
    /// Fields that held the prediction (and were not zero already).
    pub hits: usize,
}

impl Fields<'_> {
    /// The file. Fields declared so far read as their real values, the others must not be read.
    pub fn data(&self) -> &[u8] {
        if self.inverse {
            &self.out
        } else {
            self.src
        }
    }

    pub fn len(&self) -> usize {
        self.data().len()
    }

    /// The write side (forward: the copy is made at the first change).
    fn w(&mut self) -> &mut Vec<u8> {
        if !self.inverse && self.out.is_empty() {
            self.out = self.src.to_vec();
        }
        &mut self.out
    }

    /// The field `at..at + pred.len()` is predicted to hold `pred`. Returns whether it does.
    pub fn same(&mut self, at: usize, pred: &[u8]) -> bool {
        let n = pred.len();
        if n == 0 || at.checked_add(n).is_none_or(|e| e > self.len()) {
            self.bad = true;
            return false;
        }
        if pred.iter().all(|&b| b == 0) {
            // zeros stand for "as predicted": a prediction of zeros has nothing to blank
            return self.data()[at..at + n] == *pred;
        }
        if self.inverse {
            let hit = match self.flags.get(self.next) {
                Some(&h) => h,
                None => {
                    self.bad = true;
                    false
                }
            };
            self.next += 1;
            if hit {
                self.out[at..at + n].copy_from_slice(pred);
            }
            hit
        } else {
            let hit = self.src[at..at + n] == *pred;
            self.flags.push(hit);
            if hit {
                self.w()[at..at + n].fill(0);
                self.hits += 1;
            }
            hit
        }
    }

    /// A little-endian number of `width` bytes predicted to be `pred`. Returns its real value.
    pub fn le(&mut self, at: usize, width: usize, pred: u64) -> u64 {
        self.same(at, &pred.to_le_bytes()[..width.min(8)]);
        self.get_le(at, width)
    }

    /// A big-endian number of `width` bytes predicted to be `pred`. Returns its real value.
    pub fn be(&mut self, at: usize, width: usize, pred: u64) -> u64 {
        let w = width.min(8);
        self.same(at, &pred.to_be_bytes()[8 - w..]);
        let d = self.data();
        d.get(at..at + w).map(|b| b.iter().fold(0u64, |a, &x| a << 8 | x as u64)).unwrap_or(0)
    }

    /// A decimal number of exactly `digits` ASCII digits (leading zeros or not: the text must match) predicted to
    /// be `pred`. Returns whether it is.
    pub fn dec(&mut self, at: usize, digits: usize, pred: u64) -> bool {
        let t = format!("{pred:0digits$}");
        if t.len() != digits {
            // does not fit: no field (the same decision in both directions)
            return false;
        }
        // blanking writes NUL bytes, which no parser takes for digits: a deriver must find the field's extent
        // without reading the field (fixed width, or from what follows it)
        self.same(at, t.as_bytes())
    }

    /// A little-endian number of `width` bytes stored as its difference from `pred` (always, no flag). Returns its
    /// real value.
    pub fn sub_le(&mut self, at: usize, width: usize, pred: u64) -> u64 {
        let w = width.min(8);
        if at.checked_add(w).is_none_or(|e| e > self.len()) {
            self.bad = true;
            return 0;
        }
        let mask = if w == 8 { u64::MAX } else { (1u64 << (8 * w)) - 1 };
        let mut b = [0u8; 8];
        b[..w].copy_from_slice(&self.data()[at..at + w]);
        let cur = u64::from_le_bytes(b);
        let (value, stored) = if self.inverse { (cur.wrapping_add(pred) & mask, cur.wrapping_add(pred) & mask) } else { (cur, cur.wrapping_sub(pred) & mask) };
        if !self.inverse && value == pred & mask && pred & mask != 0 {
            self.hits += 1;
        }
        if stored != cur {
            self.w()[at..at + w].copy_from_slice(&stored.to_le_bytes()[..w]);
        }
        value
    }

    fn get_le(&self, at: usize, width: usize) -> u64 {
        let w = width.min(8);
        let mut b = [0u8; 8];
        match self.data().get(at..at + w) {
            Some(s) => b[..w].copy_from_slice(s),
            None => return 0,
        }
        u64::from_le_bytes(b)
    }
}

fn runs(flags: &[bool]) -> Vec<u8> {
    let mut o = Vec::new();
    let (mut want, mut i) = (true, 0);
    while i < flags.len() {
        let n = flags[i..].iter().take_while(|&&f| f == want).count();
        put_var(&mut o, n as u64);
        i += n;
        want = !want;
    }
    o
}

fn unruns(b: &[u8]) -> Option<Vec<bool>> {
    let mut r = Rd::new(b);
    let mut o = Vec::new();
    let mut want = true;
    while !r.done() {
        let n = r.var().ok()? as usize;
        if n > 1 << 28 || o.len() + n > 1 << 30 {
            return None;
        }
        o.resize(o.len() + n, want);
        want = !want;
    }
    Some(o)
}

fn inverse_one(d: &Deriver, plain: Vec<u8>, flags: Vec<bool>) -> Option<Vec<u8>> {
    let mut f = Fields { src: &[], out: plain, inverse: true, flags, next: 0, bad: false, hits: 0 };
    (d.run)(&mut f)?;
    (!f.bad && f.next == f.flags.len()).then_some(f.out)
}

/// Blank the derivable fields of `data`. Returns the blanked copy and the recon, or None when no deriver applies.
pub fn analyse(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() < 64 {
        return None;
    }
    let mut cur: Option<Vec<u8>> = None;
    let mut recon = Vec::new();
    let mut n = 0u64;
    for d in DERIVERS {
        let src: &[u8] = cur.as_deref().unwrap_or(data);
        let mut f = Fields { src, out: Vec::new(), inverse: false, flags: Vec::new(), next: 0, bad: false, hits: 0 };
        let t0 = std::time::Instant::now();
        let ran = (d.run)(&mut f);
        let el = t0.elapsed().as_secs_f64();
        if el > 0.05 {
        }
        if ran.is_none() || f.bad || f.hits == 0 {
            continue;
        }
        let (out, flags) = (f.out, f.flags);
        // the inverse must give the input back, or the deriver is not used on this file
        if inverse_one(d, out.clone(), flags.clone()).as_deref() != Some(src) {
            continue;
        }
        let r = runs(&flags);
        recon.push(d.id);
        put_var(&mut recon, r.len() as u64);
        recon.extend_from_slice(&r);
        n += 1;
        cur = Some(out);
    }
    let plain = cur?;
    let mut o = Vec::new();
    put_var(&mut o, n);
    o.extend_from_slice(&recon);
    Some((plain, o))
}

/// The original bytes from a blanked copy and its recon.
pub fn rebuild(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, String> {
    let bad = || "corrupt derive record".to_string();
    let mut r = Rd::new(recon);
    let n = r.var()? as usize;
    let mut steps = Vec::new();
    for _ in 0..n.min(64) {
        let id = r.bytes(1)?[0];
        let len = r.var()? as usize;
        let d = DERIVERS.iter().find(|d| d.id == id).ok_or_else(|| format!("derive method {id} unknown: made by a newer sloot"))?;
        steps.push((d, unruns(r.bytes(len)?).ok_or_else(bad)?));
    }
    let mut cur = plain.to_vec();
    for (d, flags) in steps.into_iter().rev() {
        cur = inverse_one(d, cur, flags).ok_or_else(bad)?;
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deriver must restore what it blanked.
    pub fn round(data: &[u8]) -> Vec<u8> {
        let (plain, recon) = analyse(data).expect("no deriver applied");
        assert_eq!(plain.len(), data.len());
        assert_eq!(rebuild(&plain, &recon).unwrap(), data);
        plain
    }

    #[test]
    fn pdf_offsets_and_lengths() {
        let mut d = b"%PDF-1.4
".to_vec();
        let mut offs = Vec::new();
        for k in 1..=3 {
            offs.push(d.len());
            let body = format!("BT /F1 {k}2 Tf (page {k}) Tj ET");
            d.extend_from_slice(format!("{k} 0 obj
<< /Length {} >>
stream
{body}
endstream
endobj
", body.len()).as_bytes());
        }
        let x = d.len();
        d.extend_from_slice(b"xref
0 4
0000000000 65535 f 
");
        for o in &offs {
            d.extend_from_slice(format!("{o:010} 00000 n 
").as_bytes());
        }
        d.extend_from_slice(format!("trailer
<< /Size 4 >>
startxref
{x}
%%EOF
").as_bytes());
        let plain = round(&d);
        // 3 offsets, 3 lengths, startxref: all blanked
        assert_eq!(plain.iter().filter(|&&b| b == 0).count(), 30 + 3 * 2 + x.to_string().len());
    }

    #[test]
    fn region_sector_counts() {
        let mut d = vec![0u8; 8192 + 3 * 4096];
        for (k, (sector, len)) in [(2u8, 100u32), (3, 5000)].into_iter().enumerate() {
            d[4 * k + 2] = sector;
            d[4 * k + 3] = ((len + 4 + 4095) / 4096) as u8;
            let p = sector as usize * 4096;
            d[p..p + 4].copy_from_slice(&len.to_be_bytes());
            d[p + 4] = 2;
        }
        let plain = round(&d);
        assert_eq!((plain[3], plain[7]), (0, 0));
    }

    #[test]
    fn exe_of_this_test() {
        // the test binary itself is a PE (Windows) with a function table and relocations
        let Ok(d) = std::fs::read(std::env::current_exe().unwrap()) else { return };
        if d.starts_with(b"MZ") {
            round(&d);
        }
    }

    #[test]
    fn cd_sectors() {
        let mut d = Vec::new();
        let mut addr = [0u8, 2, 0];
        for s in 0..6usize {
            d.extend_from_slice(&cdrom::make_mode1(addr, |k| (k * 31 + s * 7) as u8));
            addr[2] += 1;
        }
        let plain = round(&d);
        // per sector: checksum 4 + parity 276 blanked; address of all but the first
        let zeros = |b: &[u8]| b.iter().filter(|&&x| x == 0).count();
        assert!(zeros(&plain) >= zeros(&d) + 6 * 250);
        assert!(plain[2352 + 0x81C..2352 + 0x930].iter().all(|&b| b == 0));
    }

    #[test]
    fn stl_normals() {
        let mut d = vec![b' '; 80];
        d.extend_from_slice(&2u32.to_le_bytes());
        for t in [[0f32, 0., 0., 1., 0., 0., 0., 1., 0.], [0., 0., 0., 0., 2., 0., 0., 0., 3.]] {
            let (a, b) = ([t[3] - t[0], t[4] - t[1], t[5] - t[2]], [t[6] - t[0], t[7] - t[1], t[8] - t[2]]);
            let c = [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
            let l = (c[0] * c[0] + c[1] * c[1] + c[2] * c[2]).sqrt();
            for v in c {
                d.extend_from_slice(&(v / l).to_le_bytes());
            }
            for v in t {
                d.extend_from_slice(&v.to_le_bytes());
            }
            d.extend_from_slice(&[0, 0]);
        }
        let plain = round(&d);
        assert!(plain[84..96].iter().all(|&b| b == 0) && plain[134..146].iter().all(|&b| b == 0));
    }

    #[test]
    fn subtitle_counters() {
        let mut d = Vec::new();
        for k in 1..=12 {
            d.extend_from_slice(format!("{k}\r\n00:00:{k:02},000 --> 00:00:{k:02},900\r\nline {k}\r\n\r\n").as_bytes());
        }
        let plain = round(&d);
        assert_eq!(plain[0], 0);
    }

    #[test]
    fn png_and_wav() {
        let mut d = b"\x89PNG\r\n\x1a\n".to_vec();
        for (t, body) in [(b"IHDR", &[0u8, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0][..]), (b"tEXt", b"k\0v"), (b"IEND", b"")] {
            d.extend_from_slice(&(body.len() as u32).to_be_bytes());
            let st = d.len();
            d.extend_from_slice(t);
            d.extend_from_slice(body);
            let c = crate::container::crc32(&d[st..]);
            d.extend_from_slice(&c.to_be_bytes());
        }
        d.resize(80, 7);
        round(&d);
        let mut w = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0".to_vec();
        w.extend_from_slice(&[1, 0, 1, 0, 0x44, 0xAC, 0, 0, 0x88, 0x58, 1, 0, 2, 0, 16, 0]);
        w.extend_from_slice(b"data");
        w.extend_from_slice(&64u32.to_le_bytes());
        w.extend_from_slice(&[3u8; 64]);
        let n = w.len() as u32 - 8;
        w[4..8].copy_from_slice(&n.to_le_bytes());
        let plain = round(&w);
        assert_eq!(&plain[4..8], &[0, 0, 0, 0]);
    }

    #[test]
    fn capture_checksums() {
        let mut d = Vec::new();
        d.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes());
        d.extend_from_slice(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 1, 0, 0, 0]);
        for k in 0..3u8 {
            let payload = [k, 1, 2, 3, 4, 5, 6];
            let mut ip = vec![0x45, 0, 0, 0, 0, k, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
            let total = (20 + 8 + payload.len()) as u16;
            ip[2..4].copy_from_slice(&total.to_be_bytes());
            let fold = |d: &[u8], mut s: u32| {
                for w in d.chunks(2) {
                    s += (w[0] as u32) << 8 | *w.get(1).unwrap_or(&0) as u32;
                }
                while s >> 16 != 0 {
                    s = (s & 0xFFFF) + (s >> 16);
                }
                !(s as u16)
            };
            let c = fold(&ip, 0);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            let ulen = (8 + payload.len()) as u16;
            let mut udp = vec![0x12, 0x34, 0, 53];
            udp.extend_from_slice(&ulen.to_be_bytes());
            udp.extend_from_slice(&[0, 0]);
            udp.extend_from_slice(&payload);
            let mut ps = ip[12..20].to_vec();
            ps.extend_from_slice(&[0, 17]);
            ps.extend_from_slice(&ulen.to_be_bytes());
            ps.extend_from_slice(&udp);
            let c = fold(&ps, 0);
            udp[6..8].copy_from_slice(&c.to_be_bytes());
            let mut frame = vec![1u8; 12];
            frame.extend_from_slice(&[8, 0]);
            frame.extend_from_slice(&ip);
            frame.extend_from_slice(&udp);
            d.extend_from_slice(&[k, 0, 0, 0, 0, 0, 0, 0]);
            d.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            d.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            d.extend_from_slice(&frame);
        }
        let plain = round(&d);
        // first packet: original length, IP length, IP checksum, UDP length, UDP checksum
        let q = 24 + 16;
        assert_eq!(&plain[24 + 12..24 + 16], &[0, 0, 0, 0]);
        assert_eq!((&plain[q + 16..q + 18], &plain[q + 24..q + 26], &plain[q + 38..q + 42]), (&[0u8, 0][..], &[0u8, 0][..], &[0u8, 0, 0, 0][..]));
    }

    #[test]
    fn flag_runs() {
        for f in [vec![], vec![true; 5], vec![false, false, true, false], vec![true, false, true, true, false]] {
            assert_eq!(unruns(&runs(&f)).unwrap(), f);
        }
    }
}
