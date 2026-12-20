//! Turning a file into units and back: format scan (explode), zip header fields, recipes (implode),
//! cross-file derivation (git indexes rebuilt from their pack).

use super::*;

/// Text for the purpose of block layout: printable, with (almost) no control bytes. (`texty` alone also accepts
/// compressed data, where bytes over 0xC2 and printable ones add up to 60%.)
pub(super) fn plain_text(d: &[u8]) -> bool {
    if d.is_empty() {
        return false;
    }
    let step = (d.len() / 65536).max(1);
    let (mut n, mut ctl) = (0usize, 0usize);
    for &b in d.iter().step_by(step) {
        n += 1;
        ctl += (b < 32 && b != 9 && b != 10 && b != 13 || b == 127) as usize;
    }
    ctl * 200 <= n && (texty(d) || d.len() < 256)
}

/// Zip members: the CRC-32 and the two sizes of a member are stored in its local header, again in the central
/// directory and sometimes a third time in a data descriptor - and all follow from the member's data. For every
/// deflated member given as (data position, compressed length, CRC-32 of the inflated data, inflated length),
/// `fill = false` zeroes the copies that hold the expected value and records which in `flags`; `fill = true`
/// writes them back. Bits: 1 / 2 / 4 local crc / csize / usize, 8 / 16 / 32 the same in the central entry,
/// 64 the data descriptor. Both directions locate the fields from bytes that are never changed.
pub(super) fn zip_fields(f: &mut [u8], segs: &[(usize, usize, u32, usize)], flags: &mut [u8], fill: bool) {
    fn r16(f: &[u8], p: usize) -> usize {
        u16::from_le_bytes([f[p], f[p + 1]]) as usize
    }
    fn r32(f: &[u8], p: usize) -> u32 {
        u32::from_le_bytes(f[p..p + 4].try_into().unwrap())
    }
    fn field(f: &mut [u8], p: usize, v: u32, bit: u8, flag: &mut u8, fill: bool) {
        if fill {
            if *flag & bit != 0 {
                f[p..p + 4].copy_from_slice(&v.to_le_bytes());
            }
        } else if v != 0 && r32(f, p) == v {
            f[p..p + 4].fill(0);
            *flag |= bit;
        }
    }
    if segs.is_empty() || (fill && flags.iter().all(|&x| x == 0)) {
        return;
    }
    // central directory: local header offset -> entry position
    let mut central: HashMap<usize, usize> = HashMap::new();
    if let Some(e) = f.windows(4).rposition(|w| w == b"PK\x05\x06") {
        if e + 22 <= f.len() {
            let n = r16(f, e + 10);
            let mut p = r32(f, e + 16) as usize;
            for _ in 0..n {
                if p + 46 > f.len() || &f[p..p + 4] != b"PK\x01\x02" {
                    break;
                }
                central.entry(r32(f, p + 42) as usize).or_insert(p);
                p += 46 + r16(f, p + 28) + r16(f, p + 30) + r16(f, p + 32);
            }
        }
    }
    for (k, &(pos, clen, crc, plen)) in segs.iter().enumerate() {
        if (fill && flags[k] == 0) || clen > u32::MAX as usize || plen > u32::MAX as usize || pos < 30 {
            continue;
        }
        // the local header that ends where the data starts
        let Some(h) = (pos.saturating_sub(30 + 4096)..=pos - 30).rev().find(|&h| f[h..].starts_with(b"PK\x03\x04") && h + 30 + r16(f, h + 26) + r16(f, h + 28) == pos) else {
            continue;
        };
        let mut fl = flags[k];
        field(f, h + 14, crc, 1, &mut fl, fill);
        field(f, h + 18, clen as u32, 2, &mut fl, fill);
        field(f, h + 22, plen as u32, 4, &mut fl, fill);
        if let Some(&c) = central.get(&h) {
            field(f, c + 16, crc, 8, &mut fl, fill);
            field(f, c + 20, clen as u32, 16, &mut fl, fill);
            field(f, c + 24, plen as u32, 32, &mut fl, fill);
        }
        if r16(f, h + 6) & 8 != 0 {
            let mut d = pos + clen;
            if f[d.min(f.len())..].starts_with(b"PK\x07\x08") {
                d += 4;
            }
            if d + 12 <= f.len() {
                if fill {
                    if fl & 64 != 0 {
                        f[d..d + 4].copy_from_slice(&crc.to_le_bytes());
                        f[d + 4..d + 8].copy_from_slice(&(clen as u32).to_le_bytes());
                        f[d + 8..d + 12].copy_from_slice(&(plen as u32).to_le_bytes());
                    }
                } else if crc != 0 && r32(f, d) == crc && r32(f, d + 4) == clen as u32 && r32(f, d + 8) == plen as u32 {
                    f[d..d + 12].fill(0);
                    fl |= 64;
                }
            }
        }
        flags[k] = fl;
    }
}

/// Split a file into units (see the module text). Returns the recipe and the units in recipe order. Derivable
/// fields are blanked first (derive/): recipe `[2] recon_len:var recon` in front of the recipe of the blanked file.
#[cfg(test)]
pub(super) fn explode(data: &[u8], ext: &str, zip: bool) -> (Vec<u8>, Vec<Unit>) {
    let (recipe, units, _) = explode_b(data, ext, zip);
    (recipe, units)
}

/// Most bytes of derived fields kept for the quick check (`implode_check_b`); a file with more is rebuilt whole.
const BLANK_MAX: usize = 256 << 20;

/// Where a file with derived fields differs from its blanked copy (same length and layout, see `derive`): runs of
/// (offset, the blanked copy's bytes), in order. Kept for the quick check in place of a whole copy of the file
/// (exp 255: a 3 GB disc image would have needed a 3 GB copy, so files over 256 MB were rebuilt whole).
pub(super) struct Blank(Vec<(usize, Vec<u8>)>);

impl Blank {
    /// The runs where `blank` differs from `data` (runs closer than 16 bytes are joined), or None past `BLANK_MAX`.
    fn diff(data: &[u8], blank: &[u8]) -> Option<Blank> {
        if data.len() != blank.len() {
            return None;
        }
        let mut runs: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut kept = 0usize;
        let mut i = 0;
        const STEP: usize = 64;
        while i < data.len() {
            let e = (i + STEP).min(data.len());
            if data[i..e] == blank[i..e] {
                i = e;
                continue;
            }
            for k in i..e {
                if data[k] != blank[k] {
                    match runs.last_mut() {
                        Some((o, v)) if k - (*o + v.len()) < 16 => {
                            let from = *o + v.len();
                            v.extend_from_slice(&blank[from..=k]);
                            kept += k + 1 - from;
                        }
                        _ => {
                            runs.push((k, vec![blank[k]]));
                            kept += 1;
                        }
                    }
                }
            }
            if kept > BLANK_MAX {
                return None;
            }
            i = e;
        }
        Some(Blank(runs))
    }
}

/// What the check expects a file (or its blanked copy) to hold, for `implode_inner`.
#[derive(Clone, Copy)]
pub(super) enum Expect<'a> {
    Bytes(&'a [u8]),
    /// the file's bytes with the runs of its blanked copy over them
    Patched(&'a [u8], &'a Blank),
}

impl<'a> Expect<'a> {
    /// Bytes `lo..hi`, or None past the end.
    fn get(&self, lo: usize, hi: usize) -> Option<std::borrow::Cow<'a, [u8]>> {
        use std::borrow::Cow;
        match *self {
            Expect::Bytes(b) => b.get(lo..hi).map(Cow::Borrowed),
            Expect::Patched(b, runs) => {
                let s = b.get(lo..hi)?;
                // the first run that ends after `lo`
                let first = runs.0.partition_point(|(o, v)| o + v.len() <= lo);
                let mut out: Option<Vec<u8>> = None;
                for (o, v) in &runs.0[first..] {
                    if *o >= hi {
                        break;
                    }
                    let w = out.get_or_insert_with(|| s.to_vec());
                    let (a, z) = ((*o).max(lo), (o + v.len()).min(hi));
                    w[a - lo..z - lo].copy_from_slice(&v[a - o..z - o]);
                }
                Some(out.map_or(Cow::Borrowed(s), Cow::Owned))
            }
        }
    }

    /// Is `d` exactly these bytes?
    fn equals(&self, d: &[u8]) -> bool {
        match *self {
            Expect::Bytes(b) => b == d,
            Expect::Patched(b, runs) => {
                if b.len() != d.len() {
                    return false;
                }
                let mut at = 0;
                for (o, v) in &runs.0 {
                    if b[at..*o] != d[at..*o] || v[..] != d[*o..o + v.len()] {
                        return false;
                    }
                    at = o + v.len();
                }
                b[at..] == d[at..]
            }
        }
    }
}

/// `explode`, and where the file's derived fields were blanked when there were any (for `implode_check_b`).
pub(super) fn explode_b(data: &[u8], ext: &str, zip: bool) -> (Vec<u8>, Vec<Unit>, Option<Blank>) {
    if crate::knobs::cfg().unpack {
        if let Some((plain, recon)) = crate::derive::analyse(data) {
            let (inner, mut units) = explode_inner(&plain, ext, zip);
            for u in units.iter_mut().filter(|u| u.depth == 0) {
                u.depth |= crate::container::DERIVED; // a whole file: not through the derivers again
            }
            // (kept for the check only when it has streams to look up: the fields only, not a copy of the file,
            // which for a 3 GB disc image already peaking at 13.5 GB under high was not acceptable)
            let blank = if inner.is_empty() { None } else { Blank::diff(data, &plain) };
            drop(plain);
            let mut recipe = vec![2u8];
            put_var(&mut recipe, recon.len() as u64);
            recipe.extend_from_slice(&recon);
            recipe.extend_from_slice(&inner);
            return (recipe, units, blank);
        }
    }
    let (recipe, units) = explode_inner(data, ext, zip);
    (recipe, units, None)
}

pub(super) fn explode_inner(data: &[u8], ext: &str, zip: bool) -> (Vec<u8>, Vec<Unit>) {
    let solid = crate::knobs::cfg().solid;
    let key = |s: &str| if solid { Some(format!("{ext}{s}")) } else { None };
    if data.is_empty() {
        return (Vec::new(), Vec::new());
    }
    // small units share blocks; from `alone_kb` on a unit stands alone (a model of its own fits it better)
    let small = |d: &[u8]| d.len() < crate::knobs::cfg().alone_kb << 10;
    // LZ profiles (`solid_by_name`): whole files share large blocks whatever their type, laid out by extension and
    // name (see the block layout), so the LZ window reaches across similar files as in a solid RAR / 7z archive
    let lzs = crate::knobs::cfg().lz.is_some_and(|l| l.solid_by_name);
    // `group_by_kind` (exp 071): small units share blocks by kind of content (plain text, binaries without formats
    // inside, code sections of one architecture) instead of by extension: a small file's cold start is what costs,
    // and a block of its own kind is the next best warm start
    let grp = solid && !lzs && crate::knobs::cfg().group_by_kind;
    let class = |c: &str| Some(format!("*{c}"));
    if plain_text(data) {
        crate::progress::scanned(data.len() as u64);
        let k = if lzs { Some(format!("~t{ext}")) } else if small(data) { if grp { class("t") } else { key("") } } else { None };
        return (Vec::new(), vec![Unit { user: data.len() as u64, data: data.to_vec(), key: k, depth: 0, hint: None }]);
    }
    let segs = if crate::knobs::cfg().unpack && data.len() >= 64 {
        crate::precomp::find_r(data, true)
    } else {
        crate::progress::scanned(data.len() as u64);
        Vec::new()
    };
    if segs.is_empty() {
        // already-compressed files stay out of the shared blocks: they are stored (a file that only looks packed
        // in places stays in: it is often a near copy of another one, which the long-range index finds)
        let poor = lzs && data.len() > 1 << 20 && crate::container::lz_probe(data)[0] > 0.985;
        // (packed-looking ones stay alone, where the stream's own probe stores them instead of modelling noise)
        // Fonts are a kind of their own: a block of binaries is coded with the font model when it starts with a
        // font, so fonts among other binaries made the block's model depend on the files' names (dev, medium: the
        // same files under other names +0.5 %, a block of fonts and resource DLLs in the font model)
        let kind = if crate::model::ttf::is_sfnt(data) { "f" } else { "b" };
        let k = if grp && small(data) && crate::container::lz_probe(data)[0] <= 0.985 { class(kind) } else { (lzs && !poor).then(|| "~b".to_string()) };
        return (Vec::new(), vec![Unit { user: data.len() as u64, data: data.to_vec(), key: k, depth: 0, hint: None }]);
    }
    // zip members (raw deflate streams): checksum and size fields are regenerated from the data
    let mut zflags = vec![0u8; segs.len()];
    let mut patched: Option<Vec<u8>> = None;
    // (only deflate streams get zip fields: without one there is nothing to look for, and a disk image of 3 GB is
    // not read through for it)
    if zip && segs.iter().any(|s| s.hint.is_none() && s.recon.first() == Some(&0)) && memchr::memmem::find(data, b"PK\x03\x04").is_some() {
        let zs: Vec<(usize, usize, u32, usize)> =
            segs.iter().map(|s| if s.hint.is_none() && s.recon.first() == Some(&0) { (s.pos, s.clen, crc32(&s.plain), s.plain.len()) } else { (0, 0, 0, 0) }).collect();
        let mut d2 = data.to_vec();
        zip_fields(&mut d2, &zs, &mut zflags, false);
        if zflags.iter().any(|&x| x != 0) {
            patched = Some(d2);
        }
    }
    let data = patched.as_deref().unwrap_or(data);
    let bitcode = segs.iter().any(|s| s.recon.first() == Some(&34));
    let (mut main, mut plains, mut recons, mut typed) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut table = Vec::new();
    let mut plain_from = 0u64; // compressed bytes the shared plain unit was inflated from
    // the shared plain unit is built at its final size: growing it by doubling copied it again and again and held up to
    // twice its size (8 GB of unwrapped squashfs)
    let plain_total: usize = segs.iter().filter(|s| s.hint.is_none()).map(|s| s.plain.len()).sum();
    put_var(&mut table, segs.len() as u64);
    let mut last = 0;
    let (mut jb, fid) = (0usize, std::cell::OnceCell::new());
    for (k, s) in segs.into_iter().enumerate() {
        main.extend_from_slice(&data[last..s.pos]);
        put_var(&mut table, (s.pos - last) as u64);
        put_var(&mut table, s.plain.len() as u64);
        put_var(&mut table, s.recon.len() as u64);
        table.push(s.hint.is_some() as u8 | zflags[k] << 1);
        recons.extend_from_slice(&s.recon);
        last = s.pos + s.clen;
        match s.hint {
            // code sections of one architecture (the hint is the same for all: (0, kind)) share blocks under agrp
            Some(h) => {
                // JBIG2 pages of one file share blocks of JB2_GROUP (one model learns the letters; the blocks run side
                // by side)
                let k = if h.1 == crate::bilevel::JBIG2 {
                    jb += 1;
                    Some(format!("*jb2-{:08x}-{}", *fid.get_or_init(|| crc32(&data[..data.len().min(1 << 16)])), (jb - 1) / crate::bilevel::JB2_GROUP))
                } else if grp && matches!(h, (0, 0xE0..=0xE2)) && small(&s.plain) {
                    class(&format!("x{:x}", h.1))
                } else {
                    None
                };
                typed.push(Unit { user: s.clen as u64, data: s.plain, key: k, depth: MAX_DEPTH, hint: Some(h) })
            }
            None if plains.is_empty() && s.plain.len() == plain_total => {
                plain_from += s.clen as u64;
                plains = s.plain // (the only one: no copy)
            }
            None => {
                plain_from += s.clen as u64;
                if plains.capacity() == 0 {
                    plains.reserve_exact(plain_total);
                }
                plains.extend_from_slice(&s.plain)
            }
        }
    }
    main.extend_from_slice(&data[last..]);
    let mut recipe = vec![1u8];
    put_var(&mut recipe, main.len() as u64);
    recipe.extend_from_slice(&table);
    // LZ solid layout: the values of bitcode files share one solid block (cross-crate matches), like whole files
    let pkey = if lzs && bitcode {
        Some("~v".to_string())
    } else if plain_text(&plains) && small(&plains) {
        if grp { class("t") } else { key("#p") }
    } else {
        None
    };
    let mut units = vec![
        // LZ solid layout, LLVM bitcode split off (rlibs): the skeleton joins the shared block of whole files, where
        // the LZ window matches the rlib's metadata against the .rmeta files (exp 048: a mixed folder under normal -0.21%;
        // for every split file it was +0.07%)
        if lzs && bitcode {
            Unit { user: main.len() as u64, data: main, key: Some("~b".to_string()), depth: 0, hint: None }
        } else {
            Unit { user: main.len() as u64, data: main, key: key("#m"), depth: MAX_DEPTH, hint: None }
        },
        Unit { user: 0, data: recons, key: key("#r"), depth: MAX_DEPTH, hint: None },
        Unit { user: plain_from, data: plains, key: pkey, depth: 1, hint: None },
    ];
    units.extend(typed);
    (recipe, units)
}

/// True if `recipe` records any stripped zip header / descriptor fields (`zflags != 0`).
pub(super) fn has_zip_fields(mut recipe: &[u8]) -> bool {
    if recipe.first() == Some(&2) {
        let mut r = Rd::new(&recipe[1..]);
        let Ok(n) = r.var() else { return false };
        if r.bytes(n as usize).is_err() {
            return false;
        }
        recipe = &recipe[recipe.len() - r.rest()..];
    }
    if recipe.first() != Some(&1) {
        return false;
    }
    let mut r = Rd::new(&recipe[1..]);
    if r.var().is_err() {
        return false;
    }
    let Ok(count) = r.var() else { return false };
    for _ in 0..count {
        if r.var().is_err() || r.var().is_err() || r.var().is_err() {
            return false;
        }
        let Ok(fl) = r.bytes(1) else { return false };
        if fl[0] >> 1 != 0 {
            return true;
        }
    }
    false
}

/// The file from its units' bytes `v` (concatenated in recipe order).
pub(super) fn implode(v: &[u8], recipe: &[u8]) -> Result<Vec<u8>, String> {
    implode_parts(&[v], recipe)
}

/// The same from the units' bytes in pieces (the check after unwrapping: no copy of the whole file). A piece read
/// by the recipe (main, recons, plain data, each typed part) must lie inside one of `parts`.
pub(super) fn implode_parts(parts: &[&[u8]], recipe: &[u8]) -> Result<Vec<u8>, String> {
    if recipe.first() == Some(&2) {
        let mut r = Rd::new(&recipe[1..]);
        let n = r.var()? as usize;
        let recon = r.bytes(n)?;
        let rest = &recipe[recipe.len() - r.rest()..];
        return crate::derive::rebuild(&implode_inner(parts, rest, None)?, recon);
    }
    implode_inner(parts, recipe, None)
}

/// Is `implode_parts(parts, recipe)` the file `expect`? Embedded streams rebuilt and checked while packing are
/// compared by their hash with `expect` at their place instead of being rebuilt again (exp 228).
#[cfg(test)]
pub(super) fn implode_check(parts: &[&[u8]], recipe: &[u8], expect: &[u8]) -> bool {
    implode_check_b(parts, recipe, expect, None)
}

/// `implode_check`; `blank`: the file with its derivable fields blanked (`explode_b`). With it, a file with derived
/// fields (every PNG: its chunk CRCs) gets the same shortcut (exp 247: before, its streams were all deflated again,
/// 3.7 s for one 19 MB PNG, on one core at the end of the unwrapping). Without it, or when that does not match, the
/// whole file is rebuilt.
pub(super) fn implode_check_b(parts: &[&[u8]], recipe: &[u8], expect: &[u8], blank: Option<&Blank>) -> bool {
    if recipe.first() == Some(&2) {
        if let Some(b) = blank {
            if check_derived(parts, recipe, expect, b) == Ok(true) {
                return true;
            }
        }
        return implode_parts(parts, recipe).map(|d| d == expect).unwrap_or(false);
    }
    implode_inner_check(parts, recipe, Some(Expect::Bytes(expect)), true)
        .map(|d| match d {
            None => true,
            Some(v) => v == expect,
        })
        .unwrap_or(false)
}

/// The quick check of a file with derived fields (recipe kind 2): the blanked file is rebuilt with the shortcut for
/// streams rebuilt before, read against `expect` with the blanked fields `b` over it, then the fields are derived.
fn check_derived(parts: &[&[u8]], recipe: &[u8], expect: &[u8], b: &Blank) -> Result<bool, String> {
    let mut r = Rd::new(recipe.get(1..).ok_or("empty recipe")?);
    let n = r.var()? as usize;
    let recon = r.bytes(n)?;
    let rest = &recipe[recipe.len() - r.rest()..];
    let b = Expect::Patched(expect, b);
    let inner = implode_inner(parts, rest, Some(b))?;
    Ok(b.equals(&inner) && crate::derive::rebuild(&inner, recon)? == expect)
}

/// Reads consecutive pieces out of a list of buffers.
pub(super) struct Cursor<'a> {
    parts: &'a [&'a [u8]],
    k: usize,
    off: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n == 0 {
            return Some(&[]);
        }
        while self.k < self.parts.len() && self.off == self.parts[self.k].len() {
            self.k += 1;
            self.off = 0;
        }
        let p = self.parts.get(self.k)?;
        let s = p.get(self.off..self.off.checked_add(n)?)?;
        self.off += n;
        Some(s)
    }
    fn done(&self) -> bool {
        self.parts.iter().skip(self.k).enumerate().all(|(j, p)| if j == 0 { self.off == p.len() } else { p.is_empty() })
    }
}

/// The length of the skeleton unit (the file's bytes outside its embedded streams), which comes first among the
/// units of a recipe of type 1 or 2; `None` for other recipes (the file is its one unit, or has none).
pub(super) fn skeleton_len(recipe: &[u8]) -> Option<u64> {
    let mut r = Rd::new(recipe.get(1..)?);
    if recipe[0] == 2 {
        let n = r.var().ok()? as usize;
        r.bytes(n).ok()?;
        if r.bytes(1).ok()?[0] != 1 {
            return None;
        }
    } else if recipe[0] != 1 {
        return None;
    }
    r.var().ok()
}

/// Recipe type 3 (a file computed from another entry): (kind, source path).
pub(super) fn cross_of(recipe: &[u8]) -> Option<(u8, &str)> {
    if recipe.first() != Some(&3) {
        return None;
    }
    let mut r = Rd::new(&recipe[1..]);
    let kind = r.bytes(1).ok()?[0];
    let n = r.var().ok()? as usize;
    std::str::from_utf8(r.bytes(n).ok()?).ok().map(|p| (kind, p))
}

pub(super) fn cross_recipe(kind: u8, src: &str) -> Vec<u8> {
    let mut r = vec![3u8, kind];
    put_var(&mut r, src.len() as u64);
    r.extend_from_slice(src.as_bytes());
    r
}

/// Every file whose recipe points at another entry still has it (`replaced`: paths given new content).
pub(super) fn check_sources(entries: &[Entry], replaced: Option<(&std::collections::HashSet<String>, usize)>) -> Result<(), String> {
    let have: std::collections::HashSet<&str> = entries.iter().filter(|e| e.is_file()).map(|e| e.path.as_str()).collect();
    for (k, e) in entries.iter().enumerate() {
        if let Some((_, src)) = cross_of(&e.recipe) {
            if !have.contains(src) {
                return Err(format!("{} is rebuilt from {}: keep or remove both", e.path, src));
            }
            if let Some((new, n_old)) = replaced {
                if k < n_old && new.contains(&super::name_key(src)) {
                    return Err(format!("{} is rebuilt from {}, which is being replaced: add both", e.path, src));
                }
            }
        }
    }
    Ok(())
}

/// Files of the set that are computed from another one (git `.idx` / `.rev` next to their `.pack`): recipe or None.
pub(super) fn cross_derive(entries: &[Entry], data: &[Vec<u8>], twin: &[Option<usize>]) -> Vec<Option<Vec<u8>>> {
    let mut out: Vec<Option<Vec<u8>>> = vec![None; entries.len()];
    // (streams and links share their file's path: only files are sources or computed)
    let pos: HashMap<&str, usize> = entries.iter().enumerate().filter(|(_, e)| e.is_file()).map(|(k, e)| (e.path.as_str(), k)).collect();
    let mut groups: HashMap<usize, Vec<(usize, u8)>> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        if !e.is_file() || e.link.is_some() || twin[i].is_some() || data[i].is_empty() {
            continue;
        }
        if let Some((kind, src)) = crate::derive::git::source_of(&e.path) {
            if let Some(&j) = pos.get(src.as_str()) {
                groups.entry(j).or_default().push((i, kind));
            }
        }
    }
    if groups.is_empty() {
        return out;
    }
    crate::progress::phase("indexing git packs");
    let gs: Vec<(usize, Vec<(usize, u8)>)> = groups.into_iter().collect();
    // one pack at a time: the indexer uses every core itself
    for (j, members) in gs {
        let Some(pk) = crate::derive::git::index_pack(&data[j]) else { continue };
        for (i, kind) in members {
            if crate::derive::git::build(kind, &pk).as_deref() == Some(&data[i][..]) {
                out[i] = Some(cross_recipe(kind, &entries[j].path));
            }
        }
    }
    out
}

/// `expect`: the file this should give (the check while packing), for `implode_check`.
pub(super) fn implode_inner(parts: &[&[u8]], recipe: &[u8], expect: Option<Expect>) -> Result<Vec<u8>, String> {
    implode_inner_check(parts, recipe, expect, false).map(|o| o.unwrap_or_default())
}

/// When `verify_only` is true and `expect` is `Some(Expect::Bytes(_))`, a verified whole-file HDF5 stream
/// returns `Ok(None)` without copying or re-comparing the multi-GB buffer.
fn implode_inner_check(parts: &[&[u8]], recipe: &[u8], expect: Option<Expect>, verify_only: bool) -> Result<Option<Vec<u8>>, String> {
    if recipe.is_empty() {
        return Ok(Some(parts.concat()));
    }
    let bad = || "corrupt recipe in archive".to_string();
    let mut r = Rd::new(recipe);
    if r.bytes(1)?[0] != 1 {
        return Err("recipe version not supported".into());
    }
    let ml = r.var()? as usize;
    let n = r.var()? as usize;
    let mut segs = Vec::with_capacity(n.min(1 << 20));
    let (mut rl_sum, mut pl_sum) = (0usize, 0usize);
    for _ in 0..n {
        let (gap, pl, rl) = (r.var()? as usize, r.var()? as usize, r.var()? as usize);
        let fl = r.bytes(1)?[0];
        let (typed, zf) = (fl & 1 != 0, fl >> 1);
        rl_sum = rl_sum.checked_add(rl).ok_or_else(bad)?;
        if !typed {
            pl_sum = pl_sum.checked_add(pl).ok_or_else(bad)?;
        }
        segs.push((gap, pl, rl, typed, zf));
    }
    let mut cur = Cursor { parts, k: 0, off: 0 };
    let main = cur.take(ml).ok_or_else(bad)?;
    let recons = cur.take(rl_sum).ok_or_else(bad)?;
    let plains = cur.take(pl_sum).ok_or_else(bad)?;
    let (mut mp, mut rp, mut pp) = (0usize, 0usize, 0usize);
    // pieces first, then every embedded stream rebuilt in parallel, then the file in order
    let mut pieces = Vec::with_capacity(segs.len());
    let mut items: Vec<(&[u8], &[u8])> = Vec::with_capacity(segs.len());
    for (gap, pl, rl, typed, zf) in segs {
        let plain = if typed {
            cur.take(pl).ok_or_else(bad)?
        } else {
            pp = pp.checked_add(pl).filter(|&e| e <= plains.len()).ok_or_else(bad)?;
            &plains[pp - pl..pp]
        };
        if gap > main.len() - mp || rl > recons.len() - rp {
            return Err(bad());
        }
        pieces.push((mp, gap, zf));
        mp += gap;
        items.push((plain, &recons[rp..rp + rl]));
        rp += rl;
    }
    // (the check while packing: HDF5 streams are verified directly against `expect` with zero alloc/SHA-256;
    // other streams rebuilt before are not rebuilt again, see below)
    let hdf5_direct: Vec<bool> = items
        .iter()
        .map(|(_, r)| expect.is_some() && r.first() == Some(&32))
        .collect();
    let before: Vec<Option<([u8; 16], usize)>> = if expect.is_some() {
        let total_plain: usize = items.iter().zip(&hdf5_direct).filter(|(_, &hd)| !hd).map(|((p, _), _)| p.len()).sum();
        if items.len() > 1 && total_plain >= 4 << 20 && crate::knobs::threads() > 1 {
            crate::archive::par_map_work(items.len(), crate::archive::light_jobs().min(items.len()).max(1), |k| {
                if hdf5_direct[k] { None } else { crate::precomp::rebuilt_before(items[k].0, items[k].1) }
            })
        } else {
            items.iter().zip(&hdf5_direct).map(|((p, r), &hd)| if hd { None } else { crate::precomp::rebuilt_before(p, r) }).collect()
        }
    } else {
        vec![None; items.len()]
    };
    let todo: Vec<(&[u8], &[u8])> = items
        .iter()
        .zip(&before)
        .zip(&hdf5_direct)
        .filter(|((_, b), hd)| b.is_none() && !**hd)
        .map(|((i, _), _)| *i)
        .collect();
    let mut fresh = crate::precomp::rebuild_all(&todo).into_iter();
    let mut built: Vec<Result<Vec<u8>, ()>> = Vec::with_capacity(items.len());
    for (b, &hd) in before.iter().zip(&hdf5_direct) {
        built.push(if b.is_some() || hd {
            Ok(Vec::new()) // verified straight from `expect` below (avoids unused multi-GB alloc)
        } else {
            fresh.next().unwrap_or(Err(()))
        });
    }
    if verify_only && main.is_empty() && items.len() == 1 && pieces[0].2 == 0 && hdf5_direct[0] && cur.done() {
        if let Some(Expect::Bytes(ex)) = expect {
            let (plain, recon) = items[0];
            if ex.len() == plain.len() && crate::precomp::hdf5::verify(ex, plain, recon) {
                return Ok(None);
            }
            return Err(bad());
        }
    }
    let size = main.len()
        + built
            .iter()
            .zip(&before)
            .zip(&items)
            .zip(&hdf5_direct)
            .map(|(((z, b), (plain, _)), &hd)| {
                if hd {
                    plain.len()
                } else {
                    b.map(|b| b.1).unwrap_or_else(|| z.as_ref().map(|z| z.len()).unwrap_or(0))
                }
            })
            .sum::<usize>();
    let mut out = Vec::new();
    let mut zs = Vec::new();
    let mut zflags = Vec::new();
    for (((((m, gap, zf), z), (plain, recon)), b), hd) in pieces.into_iter().zip(built).zip(&items).zip(before).zip(hdf5_direct) {
        out.extend_from_slice(&main[m..m + gap]);
        if let (true, Some(e)) = (hd, expect) {
            if let Some(s) = e.get(out.len(), out.len() + plain.len()) {
                if crate::precomp::hdf5::verify(&s, plain, recon) {
                    zs.push(if zf != 0 { (out.len(), plain.len(), crc32(plain), plain.len()) } else { (0, 0, 0, 0) });
                    zflags.push(zf);
                    if out.is_empty() && plain.len() == size {
                        out = s.into_owned();
                    } else {
                        out.reserve(size - out.len());
                        out.extend_from_slice(&s);
                    }
                    continue;
                }
            }
            return Err(bad());
        }
        if let (Some((h, l)), Some(e)) = (b, expect) {
            if let Some(s) = e.get(out.len(), out.len() + l) {
                if crate::precomp::rebuilt_hash(&s) == h {
                    zs.push(if zf != 0 { (out.len(), l, crc32(plain), plain.len()) } else { (0, 0, 0, 0) });
                    zflags.push(zf);
                    if out.is_empty() && l == size {
                        out = s.into_owned();
                    } else {
                        out.reserve(size - out.len());
                        out.extend_from_slice(&s);
                    }
                    continue;
                }
            }
            let z = crate::precomp::rebuild(plain, recon).map_err(|_| "rebuild of an embedded stream failed")?;
            zs.push(if zf != 0 { (out.len(), z.len(), crc32(plain), plain.len()) } else { (0, 0, 0, 0) });
            zflags.push(zf);
            if out.is_empty() && z.len() == size {
                out = z;
            } else {
                out.reserve(size - out.len());
                out.extend_from_slice(&z);
            }
            continue;
        }
        let z = z.map_err(|_| "rebuild of an embedded stream failed")?;
        zs.push(if zf != 0 { (out.len(), z.len(), crc32(plain), plain.len()) } else { (0, 0, 0, 0) });
        zflags.push(zf);
        if out.is_empty() && z.len() == size {
            out = z; // the whole file is one embedded stream (a model file): no copy
        } else {
            out.reserve(size - out.len());
            out.extend_from_slice(&z);
        }
    }
    if !cur.done() {
        return Err(bad());
    }
    out.extend_from_slice(&main[mp..]);
    zip_fields(&mut out, &zs, &mut zflags, true);
    Ok(Some(out))
}

#[cfg(test)]
mod blank_tests {
    use super::*;

    /// The file plus the runs where its blanked copy differs reads exactly as the blanked copy, at any range (exp 255).
    #[test]
    fn blank_runs_read_as_the_copy() {
        let mut s = 7u64;
        let mut rnd = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let data: Vec<u8> = (0..200_000).map(|_| rnd() as u8 | 1).collect();
        let mut blank = data.clone();
        // fields: zeroed or changed, single bytes, near each other, at both ends
        for f in [0usize, 1, 63, 64, 65, 100, 110, 4096, 150_000, 199_999] {
            blank[f] = 0;
        }
        for _ in 0..300 {
            let at = rnd() as usize % (data.len() - 8);
            for k in 0..(rnd() as usize % 8 + 1) {
                blank[at + k] = blank[at + k].wrapping_add(1);
            }
        }
        let b = Blank::diff(&data, &blank).unwrap();
        let e = Expect::Patched(&data, &b);
        assert!(e.equals(&blank));
        assert!(!e.equals(&data));
        for _ in 0..20_000 {
            let lo = rnd() as usize % data.len();
            let hi = lo + rnd() as usize % 600;
            assert_eq!(e.get(lo, hi).as_deref(), blank.get(lo..hi), "{lo}..{hi}");
        }
        assert!(Blank::diff(&data, &data).unwrap().0.is_empty());
    }

    /// A file with derived fields and zlib streams passes the quick check itself (not only the whole rebuild after
    /// it), and a changed byte anywhere still fails it (exp 255).
    #[test]
    fn derived_file_passes_the_quick_check() {
        use flate2::{write::ZlibEncoder, Compression};
        use std::io::Write;
        crate::precomp::remember_rebuilds();
        let mut d = b"%PDF-1.4
".to_vec();
        let mut offs = Vec::new();
        for k in 1..=3u32 {
            offs.push(d.len());
            let text: Vec<u8> = (0..3000u32).flat_map(|i| format!("{k} line {i}, {} ", i * 7 % 13).into_bytes()).collect();
            let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
            z.write_all(&text).unwrap();
            let z = z.finish().unwrap();
            d.extend_from_slice(format!("{k} 0 obj
<< /Length {} /Filter /FlateDecode >>
stream
", z.len()).as_bytes());
            d.extend_from_slice(&z);
            d.extend_from_slice(b"
endstream
endobj
");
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
        let (recipe, units, blank) = explode_b(&d, "pdf", true);
        assert_eq!(recipe.first(), Some(&2), "derived fields found");
        let blank = blank.expect("streams to look up");
        assert!(!blank.0.is_empty());
        let parts: Vec<&[u8]> = units.iter().map(|u| &u.data[..]).collect();
        assert_eq!(check_derived(&parts, &recipe, &d, &blank), Ok(true));
        assert!(implode_check_b(&parts, &recipe, &d, Some(&blank)));
        for k in [3, offs[1] + 100, x + 30, d.len() - 3] {
            let mut bad = d.clone();
            bad[k] ^= 1;
            assert!(!implode_check_b(&parts, &recipe, &bad, Some(&blank)), "a change at {k} is seen");
        }
    }
}
