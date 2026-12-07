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
pub(super) fn explode(data: &[u8], ext: &str, zip: bool) -> (Vec<u8>, Vec<Unit>) {
    if crate::knobs::cfg().unpack {
        if let Some((plain, recon)) = crate::derive::analyse(data) {
            let (inner, mut units) = explode_inner(&plain, ext, zip);
            for u in units.iter_mut().filter(|u| u.depth == 0) {
                u.depth |= crate::container::DERIVED; // a whole file: not through the derivers again
            }
            let mut recipe = vec![2u8];
            put_var(&mut recipe, recon.len() as u64);
            recipe.extend_from_slice(&recon);
            recipe.extend_from_slice(&inner);
            return (recipe, units);
        }
    }
    explode_inner(data, ext, zip)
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
        let k = if lzs { Some("~t".to_string()) } else if small(data) { if grp { class("t") } else { key("") } } else { None };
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
        let k = if grp && small(data) && crate::container::lz_probe(data)[0] <= 0.985 { class("b") } else { (lzs && !poor).then(|| "~b".to_string()) };
        return (Vec::new(), vec![Unit { user: data.len() as u64, data: data.to_vec(), key: k, depth: 0, hint: None }]);
    }
    // zip members (raw deflate streams): checksum and size fields are regenerated from the data
    let mut zflags = vec![0u8; segs.len()];
    let mut patched: Option<Vec<u8>> = None;
    // (only deflate streams get zip fields: without one there is nothing to look for, and a disk image of 3 GB is
    // not read through for it)
    if zip && segs.iter().any(|s| s.hint.is_none() && s.recon.first() == Some(&0)) && data.windows(4).any(|w| w == b"PK\x03\x04") {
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
                let k = if grp && matches!(h, (0, 0xE0..=0xE2)) && small(&s.plain) { class(&format!("x{:x}", h.1)) } else { None };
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
pub(super) fn implode_check(parts: &[&[u8]], recipe: &[u8], expect: &[u8]) -> bool {
    if recipe.first() == Some(&2) {
        return implode_parts(parts, recipe).map(|d| d == expect).unwrap_or(false);
    }
    implode_inner(parts, recipe, Some(expect)).map(|d| d == expect).unwrap_or(false)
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
    let have: std::collections::HashSet<&str> = entries.iter().filter(|e| !e.dir).map(|e| e.path.as_str()).collect();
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
    let pos: HashMap<&str, usize> = entries.iter().enumerate().filter(|(_, e)| !e.dir).map(|(k, e)| (e.path.as_str(), k)).collect();
    let mut groups: HashMap<usize, Vec<(usize, u8)>> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        if e.dir || twin[i].is_some() || data[i].is_empty() {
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
pub(super) fn implode_inner(parts: &[&[u8]], recipe: &[u8], expect: Option<&[u8]>) -> Result<Vec<u8>, String> {
    if recipe.is_empty() {
        return Ok(parts.concat());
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
    // (the check while packing: streams rebuilt before are not rebuilt again, see below)
    let before: Vec<Option<([u8; 16], usize)>> =
        items.iter().map(|(p, r)| expect.and_then(|_| crate::precomp::rebuilt_before(p, r))).collect();
    let todo: Vec<(&[u8], &[u8])> = items.iter().zip(&before).filter(|(_, b)| b.is_none()).map(|(i, _)| *i).collect();
    let mut fresh = crate::precomp::rebuild_all(&todo).into_iter();
    let mut built: Vec<Result<Vec<u8>, ()>> = Vec::with_capacity(items.len());
    for b in &before {
        built.push(match b {
            None => fresh.next().unwrap_or(Err(())),
            Some((_, l)) => Ok(Vec::with_capacity(*l)), // filled from `expect` below
        });
    }
    let size = main.len() + built.iter().zip(&before).map(|(z, b)| b.map(|b| b.1).unwrap_or_else(|| z.as_ref().map(|z| z.len()).unwrap_or(0))).sum::<usize>();
    let mut out = Vec::new();
    let mut zs = Vec::new();
    let mut zflags = Vec::new();
    for ((((m, gap, zf), z), (plain, recon)), b) in pieces.into_iter().zip(built).zip(&items).zip(before) {
        out.extend_from_slice(&main[m..m + gap]);
        let z = match (b, expect) {
            // the bytes the file has here, when they are what this stream rebuilt before; else rebuilt now
            (Some((h, l)), Some(e)) => match e.get(out.len()..out.len() + l) {
                Some(s) if crate::precomp::rebuilt_hash(s) == h => Ok(s.to_vec()),
                _ => crate::precomp::rebuild(plain, recon),
            },
            _ => z,
        };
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
    Ok(out)
}
