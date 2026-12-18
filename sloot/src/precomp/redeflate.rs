//! Deflate reconstruction: given the inflated data, describe the original deflate bitstream with as few bytes as
//! possible. The token parse is predicted by an emulator of zlib's deflate_fast / deflate_slow (levels 1-9,
//! memLevel 8/9, any window) and only the differences are stored; block layout and dynamic-Huffman headers are
//! stored verbatim. Streams from zlib cost ~nothing; other encoders cost their mispredictions.

use crate::precomp::deflate::{self, Block, Parsed, Tok};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cfg {
    pub level: u8,
    pub mem: u8,
    pub wbits: u8,
    pub strat: u8, // 0 default, 1 Z_FILTERED, 2 Z_RLE, 3 Z_HUFFMAN_ONLY
}

// zlib configuration_table: good, lazy, nice, chain; levels 1-3 use deflate_fast
const ZT: [(u32, u32, u32, u32); 10] = [
    (0, 0, 0, 0),
    (4, 4, 8, 4),
    (4, 5, 16, 8),
    (4, 6, 32, 32),
    (4, 4, 16, 16),
    (8, 16, 32, 32),
    (8, 16, 128, 128),
    (8, 32, 128, 256),
    (32, 128, 258, 1024),
    (32, 258, 258, 4096),
];

const NIL: u32 = u32::MAX;

thread_local! {
    /// Hash tables kept between emulators on this thread (exp 112): a fresh `head` + `prev` is ~400 KB to allocate and
    /// fill, and `describe` builds ~36 emulators per stream - for a 500-byte PDF stream that was nearly all the work.
    /// Returned all-NIL (see Drop), so every emulator starts from the same state as a fresh one.
    static TABLES: std::cell::RefCell<Vec<(Vec<u32>, Vec<u32>)>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct Emu<'a> {
    d: &'a [u8],
    n: usize,
    head: Vec<u32>,
    prev: Vec<u32>,
    wmask: usize,
    hmask: usize,
    shift: u32,
    ins: usize, // positions < ins are inserted (or deliberately skipped)
    good: u32,
    lazy: u32,
    nice: u32,
    chain: u32,
    fast: bool,
    strat: u8,
    max_dist: usize,
    // deflate_slow state
    strstart: usize,
    match_available: bool,
    match_length: u32,
    match_start: usize,
}

impl Drop for Emu<'_> {
    /// Back to all-NIL (only what was written: positions below `ins`), then back to the thread's pool.
    fn drop(&mut self) {
        let mut head = std::mem::take(&mut self.head);
        let mut prev = std::mem::take(&mut self.prev);
        let upto = self.ins.min(self.n.saturating_sub(2));
        if upto * 4 < head.len() {
            for q in 0..upto {
                head[self.hash(q)] = NIL;
            }
        } else {
            head.fill(NIL);
        }
        let w = self.ins.min(prev.len());
        prev[..w].fill(NIL);
        TABLES.with(|t| {
            let mut t = t.borrow_mut();
            if t.len() < 4 {
                t.push((head, prev));
            }
        });
    }
}

impl<'a> Emu<'a> {
    fn new(d: &'a [u8], c: Cfg) -> Self {
        let hbits = c.mem as u32 + 7;
        let wsize = 1usize << c.wbits;
        let (good, lazy, nice, chain) = ZT[c.level as usize];
        let (mut head, mut prev) = TABLES.with(|t| t.borrow_mut().pop()).unwrap_or_default();
        if head.len() < 1 << hbits {
            head.resize(1 << hbits, NIL);
        }
        if prev.len() < wsize {
            prev.resize(wsize, NIL);
        }
        Emu {
            d,
            n: d.len(),
            head,
            prev,
            wmask: wsize - 1,
            hmask: (1 << hbits) - 1,
            shift: hbits.div_ceil(3),
            ins: 0,
            good,
            lazy,
            nice,
            chain,
            fast: c.level <= 3,
            strat: c.strat,
            max_dist: wsize - 262,
            strstart: 0,
            match_available: false,
            match_length: 2,
            match_start: 0,
        }
    }

    #[inline(always)]
    fn hash(&self, p: usize) -> usize {
        let b = &self.d[p..p + 3];
        (((b[0] as usize) << (2 * self.shift)) ^ ((b[1] as usize) << self.shift) ^ b[2] as usize) & self.hmask
    }

    /// Insert position p (all positions in [ins, p] are inserted first); returns the chain head before p.
    fn insert(&mut self, p: usize) -> u32 {
        if p < self.ins {
            return self.prev[p & self.wmask];
        }
        let mut hh = NIL;
        while self.ins <= p {
            let q = self.ins;
            if q + 3 <= self.n {
                let h = self.hash(q);
                hh = self.head[h];
                self.prev[q & self.wmask] = hh;
                self.head[h] = q as u32;
            }
            self.ins += 1;
        }
        hh
    }

    fn longest_match(&self, mut cur: u32, strstart: usize, prev_length: u32) -> (u32, usize) {
        let d = self.d;
        let mut chain = self.chain;
        let mut best = prev_length;
        let mut best_start = self.match_start;
        let lookahead = (self.n - strstart) as u32;
        let mut nice = self.nice;
        let limit = strstart.saturating_sub(self.max_dist);
        if prev_length >= self.good {
            chain >>= 2;
        }
        if nice > lookahead {
            nice = lookahead;
        }
        if strstart + 258 <= self.n {
            let win = &d[..strstart + 258];
            let s0 = u16::from_le_bytes([win[strstart], win[strstart + 1]]);
            let mut b = best as usize;
            let mut se = u16::from_le_bytes([win[strstart + b - 1], win[strstart + b]]);
            let y = &win[strstart..strstart + 258];
            let prev = &self.prev;
            let wmask = self.wmask;
            loop {
                let m = cur as usize;
                if u16::from_le_bytes([win[m + b - 1], win[m + b]]) == se && u16::from_le_bytes([win[m], win[m + 1]]) == s0 {
                    let x = &win[m..m + 258];
                    let mut len = 2usize;
                    while len + 8 <= 258 {
                        let a = u64::from_le_bytes(x[len..len + 8].try_into().unwrap());
                        let c = u64::from_le_bytes(y[len..len + 8].try_into().unwrap());
                        if a != c {
                            len += ((a ^ c).trailing_zeros() / 8) as usize;
                            break;
                        }
                        len += 8;
                    }
                    if len + 8 > 258 {
                        while len < 258 && x[len] == y[len] {
                            len += 1;
                        }
                    }
                    if len as u32 > best {
                        best_start = m;
                        best = len as u32;
                        if len as u32 >= nice {
                            break;
                        }
                        b = best as usize;
                        se = u16::from_le_bytes([win[strstart + b - 1], win[strstart + b]]);
                    }
                }
                cur = prev[m & wmask];
                if cur == NIL || cur as usize <= limit {
                    break;
                }
                chain -= 1;
                if chain == 0 {
                    break;
                }
            }
            return (best.min(lookahead), best_start);
        }
        let at = |i: usize| -> u8 { if i < self.n { d[i] } else { 0 } };
        loop {
            let m = cur as usize;
            let b = best as usize;
            if at(m + b) == at(strstart + b) && at(m + b - 1) == at(strstart + b - 1) && at(m) == at(strstart) && at(m + 1) == at(strstart + 1) {
                let mut len = 2usize;
                while len < 258 && at(m + len) == at(strstart + len) {
                    len += 1;
                }
                if len as u32 > best {
                    best_start = m;
                    best = len as u32;
                    if len as u32 >= nice {
                        break;
                    }
                }
            }
            cur = self.prev[m & self.wmask];
            if cur == NIL || cur as usize <= limit {
                break;
            }
            chain -= 1;
            if chain == 0 {
                break;
            }
        }
        (best.min(lookahead), best_start)
    }

    /// zlib never matches position 0 (NIL); with absolute positions, a candidate at 0 is treated the same.
    #[inline(always)]
    fn usable(&self, hh: u32, s: usize) -> bool {
        hh != NIL && hh != 0 && s - hh as usize <= self.max_dist
    }

    /// Next token zlib would emit from the current state: (token, position it starts at).
    fn next(&mut self) -> Option<(Tok, usize)> {
        if self.strat >= 2 {
            let s = self.strstart;
            if s >= self.n {
                return None;
            }
            if self.strat == 2 && s > 0 && s + 3 <= self.n {
                let d = self.d;
                let c = d[s - 1];
                let mut l = 0;
                while l < 258 && s + l < self.n && d[s + l] == c {
                    l += 1;
                }
                if l >= 3 {
                    self.strstart = s + l;
                    return Some((Tok::Match { len: l as u16, dist: 1 }, s));
                }
            }
            self.strstart = s + 1;
            return Some((Tok::Lit, s));
        }
        if self.fast {
            let s = self.strstart;
            if s >= self.n {
                return None;
            }
            let mut ml = 0;
            if s + 3 <= self.n {
                let hh = self.insert(s);
                if self.usable(hh, s) {
                    let (l, st) = self.longest_match(hh, s, 2);
                    ml = l;
                    self.match_start = st;
                }
            } else {
                self.ins = self.ins.max(s + 1);
            }
            if ml >= 3 {
                let t = Tok::Match { len: ml as u16, dist: (s - self.match_start) as u16 };
                self.advance_fast(s, ml);
                return Some((t, s));
            }
            self.strstart = s + 1;
            return Some((Tok::Lit, s));
        }
        loop {
            let s = self.strstart;
            if s >= self.n {
                if self.match_available {
                    self.match_available = false;
                    return Some((Tok::Lit, s - 1));
                }
                return None;
            }
            let mut hh = NIL;
            if s + 3 <= self.n {
                hh = self.insert(s);
            } else {
                self.ins = self.ins.max(s + 1);
            }
            let prev_length = self.match_length;
            let prev_match = self.match_start;
            self.match_length = 2;
            if self.usable(hh, s) && prev_length < self.lazy {
                let (l, st) = self.longest_match(hh, s, prev_length);
                self.match_length = l;
                self.match_start = st;
                if l <= 5 && (self.strat == 1 || (l == 3 && s - st > 4096)) {
                    self.match_length = 2;
                }
            }
            if prev_length >= 3 && self.match_length <= prev_length {
                let t = Tok::Match { len: prev_length as u16, dist: (s - 1 - prev_match) as u16 };
                let max_insert = self.n.saturating_sub(3);
                for k in 1..=(prev_length as usize - 2) {
                    if s + k <= max_insert {
                        self.insert(s + k);
                    }
                }
                self.strstart = s + prev_length as usize - 1;
                self.match_available = false;
                self.match_length = 2;
                return Some((t, s - 1));
            } else if self.match_available {
                self.strstart = s + 1;
                return Some((Tok::Lit, s - 1));
            } else {
                self.match_available = true;
                self.strstart = s + 1;
            }
        }
    }

    fn advance_fast(&mut self, s: usize, ml: u32) {
        let after = s + ml as usize;
        if ml <= self.lazy && self.n - after >= 3 {
            for k in 1..ml as usize {
                self.insert(s + k);
            }
        } else {
            self.ins = self.ins.max(after);
        }
        self.strstart = after;
    }

    /// What the emulator can still see of its state at position `x` (exp 252): table entries for positions more
    /// than a window back count as empty (a chain stops at them and a head that old is never used: `usable`,
    /// `longest_match`'s limit), plus the insert point, the position and the lazy-match state. Two emulators with the
    /// same view at `x` predict the same tokens from there.
    fn view(&self, x: usize) -> (Vec<u32>, Vec<u32>, [usize; 4]) {
        let lo = x.saturating_sub(self.wmask + 1).min(NIL as usize) as u32;
        let seen = |v: u32| if v == NIL || v < lo { NIL } else { v };
        (
            self.head[..self.hmask + 1].iter().map(|&v| seen(v)).collect(),
            self.prev[..self.wmask + 1].iter().map(|&v| seen(v)).collect(),
            [self.ins, self.strstart, self.match_available as usize, self.match_length as usize],
        )
    }

    /// Force the state to "token t was emitted at position x" after a misprediction.
    fn resync(&mut self, x: usize, t: Tok) {
        let len = match t {
            Tok::Lit => 1,
            Tok::Match { len, .. } => len as usize,
        };
        if self.strat >= 2 {
            self.strstart = x + len;
        } else if self.fast {
            if x + 3 <= self.n {
                self.insert(x);
            }
            if len > 1 {
                self.advance_fast(x, len as u32);
            } else {
                self.strstart = x + 1;
            }
        } else {
            let max_insert = self.n.saturating_sub(3);
            for p in x..x + len {
                if p <= max_insert {
                    self.insert(p);
                }
            }
            self.strstart = x + len;
            self.match_available = false;
            self.match_length = 2;
        }
    }
}

fn tlen(t: Tok) -> usize {
    match t {
        Tok::Lit => 1,
        Tok::Match { len, .. } => len as usize,
    }
}

/// Count how many of the first `limit` tokens the emulator predicts.
fn score(plain: &[u8], toks: &[Tok], c: Cfg, limit: usize) -> usize {
    // (approximate if stored blocks precede: only used to pick the configuration)
    let mut e = Emu::new(plain, c);
    let mut x = 0;
    let mut hits = 0;
    for &t in toks.iter().take(limit) {
        match e.next() {
            Some((pt, px)) if pt == t && px == x => hits += 1,
            _ => e.resync(x, t),
        }
        x += tlen(t);
    }
    hits
}

/// A correction: 0 = literal, 1 = match (len - 3, dist - 1 as LE16).
fn put_corr(o: &mut Vec<u8>, t: Tok) {
    match t {
        Tok::Lit => o.push(0),
        Tok::Match { len, dist } => {
            o.push(1);
            o.push((len - 3) as u8);
            o.extend_from_slice(&(dist - 1).to_le_bytes());
        }
    }
}

fn put_var(o: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        o.push((v as u8) | 0x80);
        v >>= 7;
    }
    o.push(v as u8);
}

pub struct Rd<'a> {
    pub b: &'a [u8],
    pub p: usize,
}

impl<'a> Rd<'a> {
    pub fn var(&mut self) -> Result<u64, ()> {
        let mut v = 0u64;
        for sh in (0..64).step_by(7) {
            let c = *self.b.get(self.p).ok_or(())?;
            self.p += 1;
            v |= ((c & 0x7f) as u64) << sh;
            if c < 0x80 {
                return Ok(v);
            }
        }
        Err(())
    }
    pub fn u8(&mut self) -> Result<u8, ()> {
        let c = *self.b.get(self.p).ok_or(())?;
        self.p += 1;
        Ok(c)
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], ()> {
        if self.p + n > self.b.len() {
            return Err(());
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
}

/// Parse differences of `toks` (no stored blocks among them), the first starting at plain position `x`: each miss
/// as (hits before it, the token), and the hits after the last one.
fn diffs(e: &mut Emu, toks: &[Tok], mut x: usize) -> (Vec<(u64, Tok)>, u64) {
    let mut out = Vec::new();
    let mut run = 0u64;
    for &t in toks {
        match e.next() {
            Some((pt, px)) if pt == t && px == x => run += 1,
            _ => {
                out.push((run, t));
                run = 0;
                e.resync(x, t);
            }
        }
        x += tlen(t);
    }
    (out, run)
}

/// Fewest tokens per piece for `diffs_par` (a 19 MB PNG has 26 M tokens; its emulation took 3.5 s on one core at
/// the end of a folder's unwrapping).
const PAR_PIECE: usize = 1 << 20;

/// `diffs` of a whole stream on several threads (exp 252), or None to do it on one. The stream is cut after match
/// tokens: there zlib holds no pending match, and only the last window of positions matters, so a piece starts from
/// an emulator run over the few windows before it. When the pieces are joined, each piece's starting `view` is
/// compared with the view of the emulator that really got there (the one before it); where they differ, the piece
/// is worked through again from that emulator. So the answer is always exactly what `diffs` gives on one thread.
fn diffs_par(p: &Parsed, c: Cfg, min_piece: usize) -> Option<(Vec<(u64, Tok)>, u64)> {
    let toks = &p.toks;
    let n = toks.len();
    let pieces = (n / min_piece.max(1)).min(crate::knobs::threads());
    if pieces < 2 || p.blocks.iter().any(|b| b.btype == 0) {
        return None;
    }
    let wsize = 1usize << c.wbits;
    // cuts: (token index, plain position), after a match, from one window in
    let mut cuts = vec![(0usize, 0usize)];
    let mut x = 0usize;
    for (i, &t) in toks.iter().enumerate() {
        x += tlen(t);
        if cuts.len() < pieces && i + 1 >= cuts.len() * n / pieces && i + 1 < n && x > wsize && matches!(t, Tok::Match { .. }) {
            cuts.push((i + 1, x));
        }
    }
    cuts.push((n, x));
    if cuts.len() < 3 {
        return None;
    }
    let k = cuts.len() - 1;
    let piece = |j: usize| {
        let ((ti, xi), (te, _)) = (cuts[j], cuts[j + 1]);
        let mut e = Emu::new(&p.plain, c);
        let start = (j > 0).then(|| {
            // run the emulator over the windows before the cut, as `diffs` does (a miss keeps the side effects of
            // the prediction it replaced: a long match predicted under levels 1-3 skips inserting its positions)
            let (mut y, mut xy) = (ti, xi);
            while y > 0 && xi - xy < WARM_WINDOWS * wsize {
                y -= 1;
                xy -= tlen(toks[y]);
            }
            e.ins = xy;
            e.strstart = xy;
            diffs(&mut e, &toks[y..ti], xy);
            e.view(xi)
        });
        let d = diffs(&mut e, &toks[ti..te], xi);
        (start, d, e)
    };
    let got: Vec<_> = std::thread::scope(|sc| {
        let hs: Vec<_> = (1..k).map(|j| sc.spawn(move || piece(j))).collect();
        let first = piece(0);
        std::iter::once(first).chain(hs.into_iter().map(|h| h.join().unwrap())).collect()
    });
    // join in order: a piece whose start differs from where the one before really ended is done again from there
    // (on this thread, from that emulator: exactly what one thread does)
    let mut all = Vec::new();
    let mut carry = 0u64;
    let mut prev: Option<Emu> = None;
    for (j, (start, d, e)) in got.into_iter().enumerate() {
        let (ms, tail, e) = match (prev.take(), start) {
            (Some(mut pe), Some(st)) if pe.view(cuts[j].1) != st => {
                drop(e);
                let (ti, xi) = cuts[j];
                let (ms, tail) = diffs(&mut pe, &toks[ti..cuts[j + 1].0], xi);
                (ms, tail, pe)
            }
            _ => (d.0, d.1, e),
        };
        for (r, t) in ms {
            all.push((carry + r, t));
            carry = 0;
        }
        carry += tail;
        prev = Some(e);
    }
    Some((all, carry))
}

/// Windows of plain data the emulator of a piece runs over before its start (`diffs_par`).
const WARM_WINDOWS: usize = 4;

pub struct Stats {
    pub toks: usize,
    pub misses: usize,
    pub cfg: Cfg,
}

/// Describe parsed stream `p` (whose plain data the decoder will have) as reconstruction bytes.
pub fn describe(p: &Parsed, wbits: u8) -> (Vec<u8>, Stats) {
    let lim = p.toks.len().min(3000);
    let mut cands = Vec::with_capacity(35);
    cands.push(Cfg { level: 6, mem: 8, wbits, strat: 0 });
    cands.push(Cfg { level: 9, mem: 8, wbits, strat: 0 });
    cands.push(Cfg { level: 6, mem: 8, wbits, strat: 1 });
    for strat in 0..2u8 {
        for mem in [8u8, 9] {
            for level in 1..=9u8 {
                if strat == 1 && level <= 3 {
                    continue; // Z_FILTERED only changes deflate_slow
                }
                let c = Cfg { level, mem, wbits, strat };
                if !cands[..3].contains(&c) {
                    cands.push(c);
                }
            }
        }
    }
    cands.push(Cfg { level: 6, mem: 8, wbits, strat: 2 });
    cands.push(Cfg { level: 6, mem: 8, wbits, strat: 3 });
    // Two-stage search (exp 111). Every candidate is scored on the first Q tokens; only the best few
    // (and any that predict that prefix perfectly) are scored on all `lim`. A stream from another encoder matches no
    // candidate fully, and the plain search scored all ~36 on 3000 tokens - 0.1-0.2 s per 64 KB icon in a DLL (level 9
    // chains on repetitive data). Only the choice of configuration depends on it; the description stays exact.
    const Q: usize = 256;
    let mut best = (cands[0], 0usize);
    if lim > Q * 2 {
        let mut pre: Vec<(usize, usize)> = Vec::with_capacity(cands.len());
        for (k, &c) in cands.iter().enumerate() {
            let s = score(&p.plain, &p.toks, c, Q);
            pre.push((s, k));
            if s == Q && score(&p.plain, &p.toks, c, lim) == lim {
                best = (c, lim);
                break;
            }
        }
        if best.1 < lim {
            // stable: equal prefix scores keep the original candidate order (level 6 first)
            pre.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            for &(_, k) in pre.iter().take(3) {
                let s = score(&p.plain, &p.toks, cands[k], lim);
                if s > best.1 {
                    best = (cands[k], s);
                }
            }
        }
    } else {
        for c in cands {
            let s = score(&p.plain, &p.toks, c, lim);
            if s > best.1 {
                best = (c, s);
                if s == lim {
                    break;
                }
            }
        }
    }
    let c = best.0;
    let mut o = Vec::new();
    o.push(c.level);
    o.push(c.mem);
    o.push(c.wbits);
    o.push(c.strat);
    put_var(&mut o, p.blocks.len() as u64);
    let (mut ti, mut pp) = (0usize, 0usize);
    for b in &p.blocks {
        o.push(b.btype);
        put_var(&mut o, b.ntok as u64);
        let n = b.ntok as usize;
        // dynamic header that zlib's tree builder reproduces from the block's symbols: store a 0 marker only
        let predicted = b.btype == 2 && deflate::zlib_dyn_header(&p.toks[ti..ti + n], &p.plain, pp) == (b.hdr.clone(), b.hdr_bits);
        if predicted {
            put_var(&mut o, 0);
        } else {
            put_var(&mut o, b.hdr_bits as u64);
            o.extend_from_slice(&b.hdr);
        }
        if b.btype == 0 {
            pp += n;
        } else {
            pp += p.toks[ti..ti + n].iter().map(|&t| tlen(t)).sum::<usize>();
            ti += n;
        }
    }
    o.push(p.pad_bits);
    o.push(p.pad);
    // parse differences: [hit run][correction]... ; correction 0 = literal, 1 = match(len-3, dist-1 LE16)
    if let Some((ms, tail)) = diffs_par(p, c, PAR_PIECE) {
        for &(r, t) in &ms {
            put_var(&mut o, r);
            put_corr(&mut o, t);
        }
        put_var(&mut o, tail);
        return (o, Stats { toks: p.toks.len(), misses: ms.len(), cfg: c });
    }
    let mut e = Emu::new(&p.plain, c);
    let mut x = 0;
    let mut run = 0u64;
    let mut misses = 0;
    let mut ti = 0;
    for b in &p.blocks {
        if b.btype == 0 {
            for _ in 0..b.ntok {
                e.resync(x, Tok::Lit);
                x += 1;
            }
            continue;
        }
        for &t in &p.toks[ti..ti + b.ntok as usize] {
            match e.next() {
                Some((pt, px)) if pt == t && px == x => run += 1,
                _ => {
                    misses += 1;
                    put_var(&mut o, run);
                    run = 0;
                    match t {
                        Tok::Lit => o.push(0),
                        Tok::Match { len, dist } => {
                            o.push(1);
                            o.push((len - 3) as u8);
                            o.extend_from_slice(&(dist - 1).to_le_bytes());
                        }
                    }
                    e.resync(x, t);
                }
            }
            x += tlen(t);
        }
        ti += b.ntok as usize;
    }
    put_var(&mut o, run);
    (o, Stats { toks: p.toks.len(), misses, cfg: c })
}

/// Inverse of `describe`: rebuild the token list + blocks and re-encode the original deflate bytes.
pub fn rebuild(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    let mut r = Rd { b: recon, p: 0 };
    let c = Cfg { level: r.u8()?, mem: r.u8()?, wbits: r.u8()?, strat: r.u8()? };
    if !(1..=9).contains(&c.level) || !(1..=9).contains(&c.mem) || !(8..=15).contains(&c.wbits) || c.strat > 3 {
        return Err(());
    }
    let nb = r.var()? as usize;
    let mut blocks = Vec::with_capacity(nb.min(1 << 20));
    let mut ntok_total = 0usize;
    for i in 0..nb {
        let btype = r.u8()?;
        let ntok = r.var()? as u32;
        let hdr_bits = r.var()? as u32;
        let hdr = if btype == 2 && hdr_bits == 0 {
            Vec::new()
        } else {
            r.bytes(hdr_bits.div_ceil(8).max(if btype == 0 { 1 } else { 0 }) as usize)?.to_vec()
        };
        if btype != 0 {
            ntok_total += ntok as usize;
        }
        blocks.push(Block { last: i + 1 == nb, btype, hdr, hdr_bits, ntok });
    }
    let pad_bits = r.u8()?;
    let pad = r.u8()?;
    // tokens: stored blocks contribute no tokens but consume plain bytes, so walk blocks in order
    let mut toks = Vec::with_capacity(crate::container::cap(ntok_total as u64));
    let mut e = Emu::new(plain, c);
    let mut x = 0usize;
    let mut run = r.var()?;
    for b in &blocks {
        if b.btype == 0 {
            // the emulator does not know about stored blocks; treat the bytes as literals it must skip
            // (a crafted count past the data indexed out of it later; external review, exp 180)
            if x + b.ntok as usize > plain.len() {
                return Err(());
            }
            for _ in 0..b.ntok {
                e.resync(x, Tok::Lit);
                x += 1;
            }
            continue;
        }
        for _ in 0..b.ntok {
            let pred = e.next();
            let t = if run > 0 {
                run -= 1;
                match pred {
                    Some((t, px)) if px == x => t,
                    _ => return Err(()),
                }
            } else {
                let t = match r.u8()? {
                    0 => Tok::Lit,
                    1 => {
                        let l = r.u8()? as u16 + 3;
                        let d = u16::from_le_bytes([r.u8()?, r.u8()?]) + 1;
                        Tok::Match { len: l, dist: d }
                    }
                    _ => return Err(()),
                };
                e.resync(x, t);
                run = r.var()?;
                t
            };
            if x + tlen(t) > plain.len() {
                return Err(());
            }
            toks.push(t);
            x += tlen(t);
        }
    }
    // predicted dynamic headers (hdr_bits == 0): recompute them with the zlib tree builder
    let (mut ti, mut pp) = (0usize, 0usize);
    for b in blocks.iter_mut() {
        let n = b.ntok as usize;
        if b.btype == 0 {
            pp += n;
            continue;
        }
        if ti + n > toks.len() {
            return Err(());
        }
        if b.btype == 2 && b.hdr_bits == 0 {
            let (h, nb) = deflate::zlib_dyn_header(&toks[ti..ti + n], plain, pp);
            b.hdr = h;
            b.hdr_bits = nb;
        }
        pp += toks[ti..ti + n].iter().map(|&t| tlen(t)).sum::<usize>();
        ti += n;
    }
    deflate::encode_parts(plain, &toks, &blocks, pad, pad_bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text-like data with repeats near and far, ~1.5 MB.
    fn sample() -> Vec<u8> {
        let words: Vec<&[u8]> = vec![b"the ", b"quick ", b"brown ", b"fox ", b"jumps ", b"over ", b"lazy ", b"dog ", b"0123 ", b"\n", b"zlib ", b"window "];
        let mut s = 12345u32;
        let mut d = Vec::new();
        while d.len() < 1_500_000 {
            s = s.wrapping_mul(1103515245).wrapping_add(12345);
            if s >> 28 == 0 && d.len() > 70_000 {
                // a copy from far back (beyond and within the window)
                let from = (s as usize >> 5) % (d.len() - 60_000);
                let piece = d[from..from + 300].to_vec();
                d.extend_from_slice(&piece);
            } else {
                d.extend_from_slice(words[(s >> 20) as usize % words.len()]);
                if s & 7 == 0 {
                    d.push((s >> 8) as u8);
                }
            }
        }
        d
    }

    fn parsed(plain: &[u8], toks: Vec<Tok>) -> Parsed {
        let ntok = toks.len() as u32;
        Parsed { plain: plain.to_vec(), toks, blocks: vec![Block { last: true, btype: 1, hdr: Vec::new(), hdr_bits: 0, ntok }], pad: 0, pad_bits: 0, used: 0 }
    }

    /// The tokens the emulator itself would give (every one a hit), with some of them changed into literals
    /// (misses that move it off its own path).
    fn own_parse(plain: &[u8], c: Cfg, every: usize) -> Vec<Tok> {
        let mut e = Emu::new(plain, c);
        let mut toks = Vec::new();
        let mut x = 0;
        while let Some((t, _)) = e.next() {
            let t = if every > 0 && toks.len() % every == every - 1 { Tok::Lit } else { t };
            if t == Tok::Lit {
                e.resync(x, t);
            }
            x += tlen(t);
            toks.push(t);
            if t == Tok::Lit && every > 0 && toks.len() % every == 0 {
                // resynced: the emulator continues from here
            }
        }
        toks
    }

    /// Split work gives exactly the one-thread parse differences, for every kind of zlib parse, with streams the
    /// emulator predicts fully, partly, and hardly at all (exp 252).
    #[test]
    fn split_parse_differences_are_the_same() {
        let plain = sample();
        let mut miniz = Vec::new();
        {
            use std::io::Write;
            let mut w = flate2::write::DeflateEncoder::new(&mut miniz, flate2::Compression::new(6));
            w.write_all(&plain).unwrap();
            w.finish().unwrap();
        }
        let foreign = crate::precomp::deflate::inflate(&miniz, 1 << 30).unwrap();
        assert_eq!(foreign.plain, plain);
        let mut tried = 0;
        for (level, strat) in [(1u8, 0u8), (3, 0), (6, 0), (9, 0), (6, 1), (6, 2)] {
            let c = Cfg { level, mem: 8, wbits: 15, strat };
            for every in [0usize, 997] {
                let p = parsed(&plain, own_parse(&plain, c, every));
                let one = diffs(&mut Emu::new(&p.plain, c), &p.toks, 0);
                let split = diffs_par(&p, c, 20_000).expect("split and checked");
                assert!(one == split, "level {level} strat {strat} every {every}: {} vs {} misses", one.0.len(), split.0.len());
                tried += 1;
            }
            let p = parsed(&plain, foreign.toks.clone());
            let one = diffs(&mut Emu::new(&p.plain, c), &p.toks, 0);
            if let Some(split) = diffs_par(&p, c, 20_000) {
                assert!(one == split, "foreign stream, level {level} strat {strat}");
                tried += 1;
            }
        }
        assert!(tried >= 12, "{tried}");
    }

    /// `describe` with the split gives the same bytes as without, and they rebuild the stream.
    #[test]
    fn describe_split_rebuilds() {
        let plain = sample();
        let c = Cfg { level: 6, mem: 8, wbits: 15, strat: 0 };
        let p = parsed(&plain, own_parse(&plain, c, 4999));
        let raw = deflate::encode_parts(&p.plain, &p.toks, &p.blocks, p.pad, p.pad_bits).unwrap();
        let (d, st) = describe(&p, 15);
        assert!(st.misses > 0);
        assert_eq!(rebuild(&plain, &d).unwrap(), raw);
    }
}
