//! Raw deflate: inflate into tokens + block structure, and bit-exact re-encoding from them.
//! Everything that is not determined by (plain data, token list) is recorded: block types, dynamic-Huffman headers
//! (verbatim bits), stored-block alignment bits, trailing pad bits.

pub const MAXBITS: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tok {
    Lit,                          // literal = next plain byte
    Match { len: u16, dist: u16 }, // len 3..258, dist 1..32768
}

#[derive(Clone, Debug, Default)]
pub struct Block {
    pub last: bool,
    pub btype: u8,
    pub hdr: Vec<u8>, // dynamic: header bits after BTYPE (packed LSB-first); stored: alignment bits
    pub hdr_bits: u32,
    pub ntok: u32, // tokens in this block (stored: number of bytes)
}

#[derive(Clone, Debug, Default)]
pub struct Parsed {
    pub plain: Vec<u8>,
    pub toks: Vec<Tok>,
    pub blocks: Vec<Block>,
    pub pad: u8, // value of the bits after the final EOB, up to the byte boundary
    pub pad_bits: u8,
    pub used: usize, // compressed bytes consumed
}

struct BitRd<'a> {
    s: &'a [u8],
    pos: usize, // bit position
}

impl<'a> BitRd<'a> {
    #[inline(always)]
    fn bit(&mut self) -> Result<u32, ()> {
        let i = self.pos >> 3;
        if i >= self.s.len() {
            return Err(());
        }
        let b = (self.s[i] >> (self.pos & 7)) & 1;
        self.pos += 1;
        Ok(b as u32)
    }
    #[inline(always)]
    fn bits(&mut self, n: u32) -> Result<u32, ()> {
        if n == 0 {
            return Ok(0);
        }
        let i = self.pos >> 3;
        let off = (self.pos & 7) as u32;
        if i + 4 <= self.s.len() && off + n <= 32 {
            let w = u32::from_le_bytes([self.s[i], self.s[i + 1], self.s[i + 2], self.s[i + 3]]);
            self.pos += n as usize;
            return Ok((w >> off) & ((1u32 << n) - 1));
        }
        let mut v = 0;
        for k in 0..n {
            v |= self.bit()? << k;
        }
        Ok(v)
    }
}

const MAXSYM: usize = 288;

/// Canonical Huffman decoding table (puff-style: counts per length + sorted symbols) + fast 9-bit lookup.
pub struct Huff {
    count: [u16; MAXBITS + 1],
    sym: [u16; MAXSYM],
    fast: [u16; 1 << FASTB], // (len << 12 | sym), 0 = slow path
}

const FASTB: u32 = 10;

impl Huff {
    pub fn new(lens: &[u8]) -> Result<Self, ()> {
        if lens.len() > MAXSYM {
            return Err(());
        }
        let mut count = [0u16; MAXBITS + 1];
        for &l in lens {
            count[l as usize] += 1;
        }
        count[0] = 0;
        let mut left: i32 = 1;
        for l in 1..=MAXBITS {
            left <<= 1;
            left -= count[l] as i32;
            if left < 0 {
                return Err(()); // over-subscribed
            }
        }
        let mut offs = [0u16; MAXBITS + 2];
        for l in 1..=MAXBITS {
            offs[l + 1] = offs[l] + count[l];
        }
        let mut h = Huff { count, sym: [0; MAXSYM], fast: [0; 1 << FASTB] };
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                h.sym[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        // fill fast table from canonical codes
        let mut bl_count = [0u32; MAXBITS + 1];
        for &l in lens {
            bl_count[l as usize] += 1;
        }
        bl_count[0] = 0;
        let mut next = [0u32; MAXBITS + 2];
        let mut code = 0u32;
        for b in 1..=MAXBITS {
            code = (code + bl_count[b - 1]) << 1;
            next[b] = code;
        }
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                let c = next[l as usize];
                next[l as usize] += 1;
                if l as u32 <= FASTB {
                    let rev = reverse(c, l as u32);
                    let mut i = rev as usize;
                    let entry = (l as u16) << 12 | s as u16;
                    while i < (1 << FASTB) {
                        h.fast[i] = entry;
                        i += 1 << l;
                    }
                }
            }
        }
        Ok(h)
    }

    #[inline(always)]
    fn decode(&self, r: &mut BitRd) -> Result<u32, ()> {
        // fast path: peek FASTB bits when available
        let i = r.pos >> 3;
        if i + 3 < r.s.len() {
            let w = u32::from_le_bytes([r.s[i], r.s[i + 1], r.s[i + 2], r.s[i + 3]]) >> (r.pos & 7);
            let e = self.fast[(w & ((1 << FASTB) - 1)) as usize];
            if e != 0 {
                r.pos += (e >> 12) as usize;
                return Ok((e & 0xfff) as u32);
            }
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for l in 1..=MAXBITS {
            code |= r.bit()? as i32;
            let c = self.count[l] as i32;
            if code - c < first {
                return Ok(self.sym[(index + (code - first)) as usize] as u32);
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        Err(())
    }
}

pub fn canonical_codes(lens: &[u8]) -> Vec<u32> {
    let mut bl_count = [0u32; MAXBITS + 1];
    for &l in lens {
        bl_count[l as usize] += 1;
    }
    bl_count[0] = 0;
    let mut next = [0u32; MAXBITS + 2];
    let mut code = 0;
    for b in 1..=MAXBITS {
        code = (code + bl_count[b - 1]) << 1;
        next[b] = code;
    }
    lens.iter()
        .map(|&l| {
            if l == 0 {
                0
            } else {
                let c = next[l as usize];
                next[l as usize] += 1;
                c
            }
        })
        .collect()
}

#[inline(always)]
fn reverse(c: u32, n: u32) -> u32 {
    if n == 0 {
        0
    } else {
        c.reverse_bits() >> (32 - n)
    }
}

const LEN_CODE_LUT: [u8; 259] = {
    let mut t = [0u8; 259];
    let mut len = 3usize;
    while len <= 257 {
        let mut i = 0usize;
        while i + 1 < 28 && (LBASE[i + 1] as usize) <= len {
            i += 1;
        }
        t[len] = i as u8;
        len += 1;
    }
    t[258] = 28;
    t
};

#[inline(always)]
fn dist_code_fast(d: u32) -> usize {
    let x = d - 1;
    if x < 4 {
        x as usize
    } else {
        let b = 31 - x.leading_zeros();
        ((b << 1) + ((x >> (b - 1)) & 1)) as usize
    }
}

pub const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
pub const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
pub const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
pub const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CLORD: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

pub fn fixed_lens() -> (Vec<u8>, Vec<u8>) {
    let mut l = vec![0u8; 288];
    for (i, v) in l.iter_mut().enumerate() {
        *v = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    (l, vec![5u8; 30])
}

/// Read the dynamic header (after BTYPE) into `lens_out` -> (nlen, ndist).
fn read_dyn_header_into(r: &mut BitRd, lens: &mut [u8; 316]) -> Result<(usize, usize), ()> {
    let nlen = r.bits(5)? as usize + 257;
    let ndist = r.bits(5)? as usize + 1;
    let ncode = r.bits(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err(());
    }
    let mut cl = [0u8; 19];
    for &o in CLORD.iter().take(ncode) {
        cl[o] = r.bits(3)? as u8;
    }
    let ch = Huff::new(&cl)?;
    let mut i = 0;
    while i < nlen + ndist {
        let s = ch.decode(r)?;
        if s < 16 {
            lens[i] = s as u8;
            i += 1;
        } else {
            let (v, n) = match s {
                16 => {
                    if i == 0 {
                        return Err(());
                    }
                    (lens[i - 1], 3 + r.bits(2)?)
                }
                17 => (0, 3 + r.bits(3)?),
                _ => (0, 11 + r.bits(7)?),
            };
            if i + n as usize > nlen + ndist {
                return Err(());
            }
            for _ in 0..n {
                lens[i] = v;
                i += 1;
            }
        }
    }
    if lens[256] == 0 {
        return Err(());
    }
    Ok((nlen, ndist))
}

fn copy_bits(s: &[u8], from: usize, to: usize) -> Vec<u8> {
    let mut o = vec![0u8; (to - from).div_ceil(8)];
    for k in 0..to - from {
        let p = from + k;
        if (s[p >> 3] >> (p & 7)) & 1 != 0 {
            o[k >> 3] |= 1 << (k & 7);
        }
    }
    o
}

/// How many times its packed size a stream may expand to be unpacked (the same for every format): runs of zeros give
/// 1,000 and more, and a zip bomb is a few kilobytes of them many times over. Text, documents, pixels and the like are
/// far below it (Office XML 20 to 50, Minecraft chunks 20 to 30). A stream above it stays packed: coding its packed
/// bytes still gives a small result, so little is lost, and nothing is inflated to find out.
pub const MAX_RATIO: usize = 256;

/// May a whole stream of `packed` bytes expand to `plain` bytes? The 4 KB lets a short stream through.
pub fn within_ratio(plain: usize, packed: usize) -> bool {
    plain <= packed.saturating_mul(MAX_RATIO).saturating_add(4096)
}

/// How far a stream may be ahead of `MAX_RATIO` while it is still being unpacked: the whole stream is held to the
/// ratio when it ends. An image whose top rows are plain gives its first megabytes from a few hundred bytes
/// (exp 267: a 17 MB PDF image of ratio 117 ran at 910 to 1 at first, was refused as a bomb, and the PDF packed to
/// twice its size under ultra; real streams in tiny and dev went up to 1.85 MB ahead). A bomb is stopped after about
/// 5 MB instead of 5 KB.
pub const RUN_SLACK: usize = 4 << 20;

/// `within_ratio` for a stream not unpacked to its end yet (`RUN_SLACK`).
pub fn within_ratio_so_far(plain: usize, packed: usize) -> bool {
    plain <= packed.saturating_mul(MAX_RATIO).saturating_add(RUN_SLACK)
}

/// Block boundary trace recorded by `inflate_traced` for the scan's false-start memo.
#[derive(Default)]
pub struct InflateTrace {
    /// `(byte_offset_in_s, plain_len)` at every byte-aligned block header visited.
    pub block_bytes: Vec<(usize, usize)>,
    /// True when `inflate` stopped due to `max_out` or `within_ratio` (not a syntax/EOF error).
    pub hit_cap: bool,
}

/// Inflate a raw deflate stream starting at s[0]. `max_out` bounds the plain size (zip bombs, garbage), and so does `MAX_RATIO`.
pub fn inflate(s: &[u8], max_out: usize) -> Result<Parsed, ()> {
    inflate_inner(s, max_out, None)
}

/// Like `inflate`, also recording byte-aligned block starts and whether a size/ratio cap stopped it.
pub fn inflate_traced(s: &[u8], max_out: usize) -> Result<(Parsed, InflateTrace), InflateTrace> {
    let mut trace = InflateTrace::default();
    match inflate_inner(s, max_out, Some(&mut trace)) {
        Ok(p) => Ok((p, trace)),
        Err(()) => Err(trace),
    }
}

fn inflate_inner(s: &[u8], max_out: usize, mut trace: Option<&mut InflateTrace>) -> Result<Parsed, ()> {
    let mut r = BitRd { s, pos: 0 };
    let mut p = Parsed::default();
    p.plain.reserve(s.len().min(65536));
    p.toks.reserve(s.len().min(65536));
    // the fixed tables once per process (inflate runs at every candidate the scan finds, most of them false starts)
    static FIXED: std::sync::OnceLock<(Huff, Huff)> = std::sync::OnceLock::new();
    let (fixl, fixd) = FIXED.get_or_init(|| {
        let (fl, fd) = fixed_lens();
        (Huff::new(&fl).unwrap(), Huff::new(&fd).unwrap())
    });
    loop {
        if let Some(t) = trace.as_deref_mut() {
            if r.pos & 7 == 0 {
                t.block_bytes.push((r.pos >> 3, p.plain.len()));
            }
        }
        let last = r.bit()? == 1;
        let btype = r.bits(2)? as u8;
        let mut blk = Block { last, btype, ..Default::default() };
        match btype {
            0 => {
                let nb = ((8 - (r.pos & 7)) & 7) as u32;
                let a = r.bits(nb)?;
                blk.hdr = vec![a as u8];
                blk.hdr_bits = nb;
                let len = r.bits(16)?;
                let nlen = r.bits(16)?;
                if len != !nlen & 0xffff {
                    return Err(());
                }
                let i = r.pos >> 3;
                if i + len as usize > s.len() {
                    return Err(());
                }
                if p.plain.len() + len as usize > max_out {
                    if let Some(t) = trace {
                        t.hit_cap = true;
                    }
                    return Err(());
                }
                p.plain.extend_from_slice(&s[i..i + len as usize]);
                r.pos += 8 * len as usize;
                blk.ntok = len;
            }
            1 | 2 => {
                let dynh;
                let (lh, dh) = if btype == 1 {
                    (fixl, fixd)
                } else {
                    let st = r.pos;
                    let mut dlens = [0u8; 316];
                    let (nl, nd) = read_dyn_header_into(&mut r, &mut dlens)?;
                    blk.hdr = copy_bits(s, st, r.pos);
                    blk.hdr_bits = (r.pos - st) as u32;
                    dynh = (Huff::new(&dlens[..nl])?, Huff::new(&dlens[nl..nl + nd])?);
                    (&dynh.0, &dynh.1)
                };
                let mut n = 0u32;
                loop {
                    let sym = lh.decode(&mut r)?;
                    if sym < 256 {
                        p.plain.push(sym as u8);
                        p.toks.push(Tok::Lit);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = sym as usize - 257;
                        if li >= 29 {
                            return Err(());
                        }
                        let len = LBASE[li] as u32 + r.bits(LEXT[li] as u32)?;
                        let di = dh.decode(&mut r)? as usize;
                        if di >= 30 {
                            return Err(());
                        }
                        let dist = DBASE[di] as u32 + r.bits(DEXT[di] as u32)?;
                        if dist as usize > p.plain.len() {
                            return Err(());
                        }
                        if p.plain.len() + len as usize > max_out || !within_ratio_so_far(p.plain.len() + len as usize, r.pos >> 3) {
                            if let Some(t) = trace {
                                t.hit_cap = true;
                            }
                            return Err(());
                        }
                        let st = p.plain.len() - dist as usize;
                        if dist >= len {
                            p.plain.extend_from_within(st..st + len as usize);
                        } else {
                            for k in 0..len as usize {
                                let c = p.plain[st + k];
                                p.plain.push(c);
                            }
                        }
                        p.toks.push(Tok::Match { len: len as u16, dist: dist as u16 });
                    }
                    n += 1;
                    if p.plain.len() > max_out {
                        if let Some(t) = trace {
                            t.hit_cap = true;
                        }
                        return Err(());
                    }
                }
                blk.ntok = n;
            }
            _ => return Err(()),
        }
        p.blocks.push(blk);
        if last {
            break;
        }
    }
    let nb = ((8 - (r.pos & 7)) & 7) as u32;
    p.pad = r.bits(nb)? as u8;
    p.pad_bits = nb as u8;
    p.used = r.pos >> 3;
    // the whole stream is held to the ratio (while unpacking it could run `RUN_SLACK` ahead)
    if !within_ratio(p.plain.len(), p.used) {
        if let Some(t) = trace {
            t.hit_cap = true;
        }
        return Err(());
    }
    Ok(p)
}

pub struct BitWr {
    pub out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl BitWr {
    pub fn new() -> Self {
        BitWr { out: Vec::new(), acc: 0, n: 0 }
    }
    pub fn with_capacity(cap: usize) -> Self {
        BitWr { out: Vec::with_capacity(cap), acc: 0, n: 0 }
    }
    #[inline(always)]
    pub fn put(&mut self, v: u32, n: u32) {
        self.acc |= (v as u64) << self.n;
        self.n += n;
        if self.n >= 32 {
            self.out.extend_from_slice(&(self.acc as u32).to_le_bytes());
            self.acc >>= 32;
            self.n -= 32;
        }
    }
    #[inline(always)]
    fn flush_bytes(&mut self) {
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }
    pub fn put_bits_from(&mut self, src: &[u8], nbits: u32) {
        let full = (nbits >> 3) as usize;
        for &b in &src[..full] {
            self.put(b as u32, 8);
        }
        let rem = nbits & 7;
        if rem > 0 {
            self.put((src[full] as u32) & ((1u32 << rem) - 1), rem);
        }
    }
    pub fn finish(mut self) -> Vec<u8> {
        self.flush_bytes();
        if self.n > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

fn fill_rev_codes(lens: &[u8], out: &mut [u32]) {
    let mut bl_count = [0u32; MAXBITS + 1];
    for &l in lens {
        bl_count[l as usize] += 1;
    }
    bl_count[0] = 0;
    let mut next = [0u32; MAXBITS + 2];
    let mut code = 0u32;
    for b in 1..=MAXBITS {
        code = (code + bl_count[b - 1]) << 1;
        next[b] = code;
    }
    for (i, &l) in lens.iter().enumerate() {
        if l == 0 {
            out[i] = 0;
        } else {
            let c = next[l as usize];
            next[l as usize] += 1;
            out[i] = c.reverse_bits() >> (32 - l as u32);
        }
    }
}

/// Re-encode a parsed stream from its parts; must reproduce the original bytes exactly.
pub fn encode_parts(plain: &[u8], toks: &[Tok], blocks: &[Block], pad: u8, pad_bits: u8) -> Result<Vec<u8>, ()> {
    let mut w = BitWr::with_capacity(toks.len().max(plain.len() / 2) + 64);
    static FIXED_ENC: std::sync::OnceLock<([u8; 288], [u8; 30], [u32; 288], [u32; 30])> = std::sync::OnceLock::new();
    let (fl, fd, flc, fdc) = FIXED_ENC.get_or_init(|| {
        let mut l = [0u8; 288];
        for (i, v) in l.iter_mut().enumerate() {
            *v = match i {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
        }
        let d = [5u8; 30];
        let mut lc = [0u32; 288];
        let mut dc = [0u32; 30];
        fill_rev_codes(&l, &mut lc);
        fill_rev_codes(&d, &mut dc);
        (l, d, lc, dc)
    });
    let mut tpos = 0usize; // token index
    let mut ppos = 0usize; // plain index
    let mut dlens = [0u8; 316];
    let mut dyn_lcodes = [0u32; 288];
    let mut dyn_dcodes = [0u32; 30];
    for b in blocks {
        w.put(b.last as u32, 1);
        w.put(b.btype as u32, 2);
        if b.btype == 0 {
            w.put(b.hdr[0] as u32, b.hdr_bits);
            let n = b.ntok;
            w.put(n, 16);
            w.put(!n & 0xffff, 16);
            w.flush_bytes();
            debug_assert_eq!(w.n, 0);
            let end_p = ppos.checked_add(n as usize).ok_or(())?;
            w.out.extend_from_slice(plain.get(ppos..end_p).ok_or(())?);
            ppos = end_p;
            continue;
        }
        let (ll, dl, lcodes, dcodes): (&[u8], &[u8], &[u32], &[u32]) = if b.btype == 1 {
            (fl, fd, flc, fdc)
        } else {
            w.put_bits_from(&b.hdr, b.hdr_bits);
            let mut r = BitRd { s: &b.hdr, pos: 0 };
            let (nl, nd) = read_dyn_header_into(&mut r, &mut dlens)?;
            fill_rev_codes(&dlens[..nl], &mut dyn_lcodes[..nl]);
            fill_rev_codes(&dlens[nl..nl + nd], &mut dyn_dcodes[..nd]);
            (&dlens[..nl], &dlens[nl..nl + nd], &dyn_lcodes[..nl], &dyn_dcodes[..nd])
        };
        let end_tok = tpos + b.ntok as usize;
        let btoks = toks.get(tpos..end_tok).ok_or(())?;
        for &tok in btoks {
            match tok {
                Tok::Lit => {
                    let c = plain[ppos] as usize;
                    let bits = ll[c];
                    if bits == 0 {
                        return Err(());
                    }
                    w.put(lcodes[c], bits as u32);
                    ppos += 1;
                }
                Tok::Match { len, dist } => {
                    let li = LEN_CODE_LUT[len as usize] as usize;
                    let s = 257 + li;
                    if s >= ll.len() || ll[s] == 0 {
                        return Err(());
                    }
                    let lv = (lcodes[s] as u64) | (((len as u32 - LBASE[li] as u32) as u64) << ll[s]);
                    let ln = ll[s] as u32 + LEXT[li] as u32;
                    w.put(lv as u32, ln);
                    let di = dist_code_fast(dist as u32);
                    if di >= dl.len() || dl[di] == 0 {
                        return Err(());
                    }
                    let dv = (dcodes[di] as u64) | (((dist as u32 - DBASE[di] as u32) as u64) << dl[di]);
                    let dn = dl[di] as u32 + DEXT[di] as u32;
                    w.put(dv as u32, dn);
                    ppos += len as usize;
                }
            }
        }
        tpos = end_tok;
        if ll[256] == 0 {
            return Err(());
        }
        w.put(lcodes[256], ll[256] as u32);
    }
    w.put(pad as u32, pad_bits as u32);
    Ok(w.finish())
}

// ---------------------------------------------------------------------------------------------------------------
// zlib trees.c emulation: the dynamic-Huffman header zlib would write for a block, from its symbol frequencies.

const HEAP_SIZE: usize = 2 * 286 + 1;
const BL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

#[inline(always)]
fn smaller(f: &[u64], depth: &[u8], n: usize, m: usize) -> bool {
    f[n] < f[m] || (f[n] == f[m] && depth[n] <= depth[m])
}

fn pqdown(heap: &mut [usize], heap_len: usize, f: &[u64], depth: &[u8], mut k: usize) {
    let v = heap[k];
    let mut j = k << 1;
    while j <= heap_len {
        if j < heap_len && smaller(f, depth, heap[j + 1], heap[j]) {
            j += 1;
        }
        if smaller(f, depth, v, heap[j]) {
            break;
        }
        heap[k] = heap[j];
        k = j;
        j <<= 1;
    }
    heap[k] = v;
}

/// zlib build_tree + gen_bitlen: code lengths for `freq` (zlib forces at least two codes). Returns (lengths, max_code).
fn zlib_lengths(freq: &mut [u32], max_length: u32) -> (Vec<u8>, i32) {
    let elems = freq.len();
    let mut f = vec![0u64; HEAP_SIZE];
    let mut depth = vec![0u8; HEAP_SIZE];
    let mut dad = vec![0usize; HEAP_SIZE];
    let mut len = vec![0u32; HEAP_SIZE];
    let mut heap = vec![0usize; HEAP_SIZE + 1];
    let (mut heap_len, mut heap_max) = (0usize, HEAP_SIZE);
    let mut max_code: i32 = -1;
    for n in 0..elems {
        f[n] = freq[n] as u64;
        if freq[n] != 0 {
            heap_len += 1;
            heap[heap_len] = n;
            max_code = n as i32;
        }
    }
    while heap_len < 2 {
        let node = if max_code < 2 {
            max_code += 1;
            max_code as usize
        } else {
            0
        };
        heap_len += 1;
        heap[heap_len] = node;
        f[node] = 1;
        freq[node] = 1;
        depth[node] = 0;
    }
    for n in (1..=heap_len / 2).rev() {
        pqdown(&mut heap, heap_len, &f, &depth, n);
    }
    let mut node = elems;
    loop {
        let n = heap[1];
        heap[1] = heap[heap_len];
        heap_len -= 1;
        pqdown(&mut heap, heap_len, &f, &depth, 1);
        let m = heap[1];
        heap_max -= 1;
        heap[heap_max] = n;
        heap_max -= 1;
        heap[heap_max] = m;
        f[node] = f[n] + f[m];
        depth[node] = depth[n].max(depth[m]) + 1;
        dad[n] = node;
        dad[m] = node;
        heap[1] = node;
        node += 1;
        pqdown(&mut heap, heap_len, &f, &depth, 1);
        if heap_len < 2 {
            break;
        }
    }
    heap_max -= 1;
    heap[heap_max] = heap[1];
    // gen_bitlen
    let mut bl_count = [0u32; 16];
    len[heap[heap_max]] = 0;
    let mut overflow = 0i32;
    for h in heap_max + 1..HEAP_SIZE {
        let n = heap[h];
        let mut bits = len[dad[n]] + 1;
        if bits > max_length {
            bits = max_length;
            overflow += 1;
        }
        len[n] = bits;
        if n as i32 <= max_code {
            bl_count[bits as usize] += 1;
        }
    }
    if overflow > 0 {
        loop {
            let mut bits = max_length as usize - 1;
            while bl_count[bits] == 0 {
                bits -= 1;
            }
            bl_count[bits] -= 1;
            bl_count[bits + 1] += 2;
            bl_count[max_length as usize] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }
        let mut h = HEAP_SIZE;
        for bits in (1..=max_length as usize).rev() {
            let mut n = bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = heap[h];
                if m as i32 > max_code {
                    continue;
                }
                len[m] = bits as u32;
                n -= 1;
            }
        }
    }
    let out = (0..elems).map(|n| if freq[n] != 0 { len[n] as u8 } else { 0 }).collect();
    (out, max_code)
}

/// scan_tree / send_tree: the run-length coding of code lengths; emit(symbol, extra value, extra bits).
fn tree_runs(lens: &[u8], max_code: i32, mut emit: impl FnMut(usize, u32, u32)) {
    let get = |n: i32| -> i32 { if n <= max_code { lens[n as usize] as i32 } else { 0xffff } };
    let mut prevlen = -1i32;
    let mut nextlen = get(0);
    let mut count = 0u32;
    let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = get(n + 1);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        } else if count < min_count {
            for _ in 0..count {
                emit(curlen as usize, 0, 0);
            }
        } else if curlen != 0 {
            if curlen != prevlen {
                emit(curlen as usize, 0, 0);
                count -= 1;
            }
            emit(16, count - 3, 2);
        } else if count <= 10 {
            emit(17, count - 3, 3);
        } else {
            emit(18, count - 11, 7);
        }
        count = 0;
        prevlen = curlen;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        } else if curlen == nextlen {
            max_count = 6;
            min_count = 3;
        } else {
            max_count = 7;
            min_count = 4;
        }
    }
}

/// The header bits (after BTYPE) zlib writes for a dynamic block with these tokens; plain[p0..] are its bytes.
pub fn zlib_dyn_header(toks: &[Tok], plain: &[u8], p0: usize) -> (Vec<u8>, u32) {
    let mut lf = vec![0u32; 286];
    let mut df = vec![0u32; 30];
    let mut p = p0;
    for &t in toks {
        match t {
            Tok::Lit => {
                lf[plain[p] as usize] += 1;
                p += 1;
            }
            Tok::Match { len, dist } => {
                lf[257 + LEN_CODE_LUT[len as usize] as usize] += 1;
                df[dist_code_fast(dist as u32)] += 1;
                p += len as usize;
            }
        }
    }
    lf[256] = 1;
    let (ll, lmax) = zlib_lengths(&mut lf, 15);
    let (dl, dmax) = zlib_lengths(&mut df, 15);
    let mut blf = vec![0u32; 19];
    tree_runs(&ll, lmax, |s, _, _| blf[s] += 1);
    tree_runs(&dl, dmax, |s, _, _| blf[s] += 1);
    let (bl, _) = zlib_lengths(&mut blf, 7);
    let mut max_blindex = 18;
    while max_blindex >= 3 && bl[BL_ORDER[max_blindex]] == 0 {
        max_blindex -= 1;
    }
    let blcodes: Vec<u32> = canonical_codes(&bl).iter().zip(&bl).map(|(&c, &l)| reverse(c, l as u32)).collect();
    let mut w = BitWr::new();
    w.put((lmax + 1 - 257) as u32, 5);
    w.put(dmax as u32, 5);
    w.put((max_blindex + 1 - 4) as u32, 4);
    for &o in BL_ORDER.iter().take(max_blindex + 1) {
        w.put(bl[o] as u32, 3);
    }
    let mut nbits = 14 + 3 * (max_blindex as u32 + 1);
    {
        let mut send = |s: usize, v: u32, nb: u32| {
            w.put(blcodes[s], bl[s] as u32);
            w.put(v, nb);
            nbits += bl[s] as u32 + nb;
        };
        tree_runs(&ll, lmax, &mut send);
        tree_runs(&dl, dmax, &mut send);
    }
    (w.finish(), nbits)
}

#[cfg(test)]
mod ratio_tests {
    use super::*;
    use std::io::Write;

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn a_stream_that_expands_too_much_is_refused_early() {
        // 64 MB of zeros from about 64 KB: a thousand to one
        let bomb = deflate(&vec![0u8; 64 << 20]);
        assert!(bomb.len() * MAX_RATIO < 64 << 20);
        assert!(inflate(&bomb, 1 << 28).is_err());
        // a stream just short of the limit goes through
        let mut x = 1u32;
        let text: Vec<u8> = (0..200_000).map(|_| { x = x.wrapping_mul(1664525).wrapping_add(1013904223); b"abcdefgh "[(x >> 24) as usize % 9] }).collect();
        let ok = deflate(&text);
        assert_eq!(inflate(&ok, 1 << 28).map(|p| p.plain), Ok(text));
        // short streams are not judged by their ratio
        let short = deflate(&[0u8; 3000]);
        assert!(inflate(&short, 1 << 28).is_ok());
    }

    #[test]
    fn the_ratio_check() {
        assert!(within_ratio(4096, 0));
        assert!(!within_ratio(4097, 0));
        assert!(within_ratio(4096 + 100 * MAX_RATIO, 100));
        assert!(!within_ratio(4097 + 100 * MAX_RATIO, 100));
        assert!(within_ratio(usize::MAX, usize::MAX));
    }

    /// A stream that starts far above the ratio (an image with plain top rows) but ends below it is unpacked; one
    /// that ends above it is still refused.
    #[test]
    fn a_plain_start_is_not_a_bomb() {
        let mut x = 7u32;
        let mut img = vec![0u8; 3 << 20];
        img.extend((0..1_500_000).map(|_| { x = x.wrapping_mul(1664525).wrapping_add(1013904223); (x >> 27) as u8 }));
        let z = deflate(&img);
        assert!(z.len() * MAX_RATIO > img.len(), "ends under the ratio");
        assert!(10_000 * MAX_RATIO + 4096 < 3 << 20, "starts far over it");
        assert_eq!(inflate(&z, 1 << 28).map(|p| p.plain), Ok(img));
        // all zeros: over the ratio at its end
        let bomb = deflate(&vec![0u8; 3 << 20]);
        assert!(inflate(&bomb, 1 << 28).is_err());
        assert!(within_ratio_so_far(RUN_SLACK, 0) && !within_ratio_so_far(RUN_SLACK + 1, 0));
    }
}
