//! Reading an archive: records, footers, the index (plain or sealed), and unpacking / testing.

use super::*;
use std::borrow::Cow;

pub(super) fn decode_retry(s: &Stream) -> Result<Vec<u8>, String> {
    // decoding is deterministic: a checksum mismatch on a valid archive is a transient compute fault, so retry
    let mut d = decode_stream(s);
    for _ in 0..2 {
        match &d {
            Err(e) if e.contains("checksum mismatch") => {
                eprintln!("sloot: {e}; retrying decode");
                d = decode_stream(s);
            }
            _ => break,
        }
    }
    d
}

/// The bytes of a block's record.
pub(super) fn record_bytes<'a>(b: &'a [u8], blk: &Block) -> Result<&'a [u8], String> {
    let end = blk.pos.checked_add(blk.len).filter(|&e| e <= b.len() as u64).ok_or("bad record position in archive")?;
    Ok(&b[blk.pos as usize..end as usize])
}

/// Open (decrypt) and parse one record's bytes without decoding it.
pub(super) fn open_record(raw: &[u8], id: &[u8; 8], key: Option<&Key>) -> Result<Stream, String> {
    let opened;
    let mut r = match key {
        None => Rd::new(raw),
        Some(k) => {
            opened = k.open(raw, &crypt::block_aad(id))?;
            Rd::new(&opened)
        }
    };
    let s = de_stream(&mut r)?;
    if !r.done() {
        return Err("bad record length in archive".into());
    }
    Ok(s)
}

pub(super) fn record(b: &[u8], blk: &Block, key: Option<&Key>) -> Result<Stream, String> {
    open_record(record_bytes(b, blk)?, &blk.id, key)
}

/// That a block's record is there and opens.
pub(crate) fn record_check(b: &[u8], blk: &Block, key: Option<&Key>) -> Result<(), String> {
    record(b, blk, key).map(|_| ())
}

/// The clear part of a sealed index envelope: parameters, the listing if names are readable, and where the
/// sealed part starts.
pub(super) fn envelope(rec: &[u8]) -> Result<(crypt::Params, Option<Index>, usize), String> {
    let mut r = Rd::new(rec);
    let p = crypt::Params::de(&mut r)?;
    let listing = if p.names_visible {
        let n = r.var()? as usize;
        Some(unpack_index(r.bytes(n)?)?)
    } else {
        None
    };
    let used = rec.len() - r.rest();
    Ok((p, listing, used))
}

/// Where the archive's footer ends: the end of `b`, else (something was put or left after the archive) the last
/// place a footer checks out. A file holds one footer, so this cannot find an earlier state.
fn footer_end(b: &[u8]) -> Result<usize, String> {
    let mut end = b.len();
    loop {
        if end >= 4 + FOOTER && footer_at(b, end).is_ok() {
            return Ok(end);
        }
        let p = end.checked_sub(1).and_then(|e| b[..e].windows(4).rposition(|w| w == END || w == END_SEALED));
        end = p.ok_or("the end of the archive is missing or damaged")? + 4;
    }
}

/// Bytes after the archive that are no part of it.
pub fn trailing(b: &[u8]) -> usize {
    footer_end(b).map_or(0, |e| b.len() - e)
}

/// The index record: (its bytes, its position, sealed).
fn index_record(b: &[u8]) -> Result<(&[u8], u64, bool), String> {
    let (pos, len, sealed) = footer_at(b, footer_end(b)?)?;
    Ok((&b[pos as usize..(pos + len) as usize], pos, sealed))
}

/// Where the index starts: what an addition keeps of the archive.
pub fn index_pos(b: &[u8]) -> Result<usize, String> {
    Ok(index_record(b)?.1 as usize)
}

/// The encryption parameters of an archive (None: not encrypted).
pub fn crypt_params(b: &[u8]) -> Result<Option<crypt::Params>, String> {
    let (rec, _, sealed) = index_record(b)?;
    if !sealed {
        return Ok(None);
    }
    Ok(Some(envelope(rec)?.0))
}

/// The readable file list of an encrypted archive whose names were left readable (no password needed).
pub fn read_listing(b: &[u8]) -> Result<Option<Index>, String> {
    let (rec, _, sealed) = index_record(b)?;
    if !sealed {
        return Ok(None);
    }
    Ok(envelope(rec)?.1)
}

/// The archive's index.
pub fn read_index(b: &[u8], key: Option<&Key>) -> Result<Index, String> {
    if !is_v2(b) {
        return Err("not a sloot folder archive".into());
    }
    let (rec, pos, sealed) = index_record(b)?;
    let ix = match (sealed, key) {
        (false, None) => unpack_index(rec)?,
        (false, Some(_)) => return Err("this archive is not encrypted".into()),
        (true, None) => return Err("this archive is encrypted: a password is needed".into()),
        (true, Some(k)) => {
            let (p, _, used) = envelope(rec)?;
            if p != k.params {
                return Err("archive encryption settings do not match".into());
            }
            unpack_index(&k.open(&rec[used..], &[AAD_INDEX, &rec[..used]].concat())?)?
        }
    };
    if ix.blocks.iter().any(|k| k.pos.checked_add(k.len).map(|e| e > pos).unwrap_or(true)) {
        return Err("archive index points outside the archive".into());
    }
    Ok(ix)
}

/// The footer ending at `end`: (index record position, length, sealed).
fn footer_at(b: &[u8], end: usize) -> Result<(u64, u64, bool), String> {
    let f = &b[end - FOOTER..end];
    let sealed = &f[20..] == END_SEALED;
    if (&f[20..] != END && !sealed) || crc32(&f[..16]) != u32::from_le_bytes(f[16..20].try_into().unwrap()) {
        return Err("archive footer damaged".into());
    }
    let pos = u64::from_le_bytes(f[..8].try_into().unwrap());
    let len = u64::from_le_bytes(f[8..16].try_into().unwrap());
    if pos.checked_add(len) != Some((end - FOOTER) as u64) {
        return Err("archive footer damaged".into());
    }
    Ok((pos, len, sealed))
}

/// A path from an archive may only lead below the output folder. (What a file system cannot hold in a name is not
/// refused here: `disk_name` rewrites it.)
pub(super) fn safe(path: &str) -> bool {
    !path.is_empty() && path.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains('\0'))
}

/// One part of an archive path as it is written to disk. Unix takes every name `safe` lets through. Windows cannot
/// hold some names that are ordinary elsewhere (`a:b`, `x\y`, `aux.c`, a trailing dot): those are rewritten with `_`,
/// which also takes away every way such a name could lead outside the output folder (a backslash, `C:`, `.. `).
/// Before, an archive made on Linux with one such name in it could not be unpacked at all, on either system.
fn disk_name(c: &str, windows: bool) -> String {
    if !windows {
        return c.to_string();
    }
    let mut s: String = c.chars().map(|x| if x < ' ' || "\\:<>\"|?*".contains(x) { '_' } else { x }).collect();
    let kept = s.trim_end_matches(['.', ' ']).len();
    if kept < s.len() {
        let tail = s.len() - kept;
        s.truncate(kept);
        s.extend(std::iter::repeat_n('_', tail));
    }
    // device names open the device whatever the extension
    let stem = s.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT")) && matches!(stem.get(3..), Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{b9}" | "\u{b2}" | "\u{b3}"));
    if numbered || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        s.insert(0, '_');
    }
    s
}

/// The paths files are written to (`paths`: path below the output folder, is it a folder). On Windows, names are made
/// valid and two that would land on the same file (they differ only in case, as Linux allows) get ` (2)`, ` (3)`.
fn disk_paths(paths: &[(&str, bool)], windows: bool) -> Vec<String> {
    let fitted: Vec<String> = paths.iter().map(|(p, _)| p.split('/').map(|c| disk_name(c, windows)).collect::<Vec<_>>().join("/")).collect();
    if !windows {
        return fitted;
    }
    // folders first: a file may not take the name of a folder
    let mut taken = std::collections::HashSet::new();
    for (p, (_, dir)) in fitted.iter().zip(paths) {
        let mut at = if *dir { p.len() } else { p.rfind('/').unwrap_or(0) };
        while at > 0 {
            taken.insert(p[..at].to_lowercase());
            at = p[..at].rfind('/').unwrap_or(0);
        }
    }
    fitted
        .into_iter()
        .zip(paths)
        .map(|(p, (_, dir))| {
            if *dir {
                return p;
            }
            let name_at = p.rfind('/').map_or(0, |k| k + 1);
            let dot = p[name_at..].rfind('.').filter(|&k| k > 0).map_or(p.len(), |k| name_at + k);
            let mut q = p.clone();
            let mut n = 1;
            while !taken.insert(q.to_lowercase()) {
                n += 1;
                q = format!("{} ({n}){}", &p[..dot], &p[dot..]);
            }
            q
        })
        .collect()
}

/// Unpack every entry below `out`. Returns (files, folders, bytes).
/// Unpack into `out`. `only` (archive paths as `sloot l` prints them; empty = everything): just those files and
/// folders (a folder with everything under it), and only the blocks they need are decoded.
/// `from`: an archive folder the written paths are relative to (empty: whole paths), so entries picked inside a
/// folder land directly in `out`.
pub fn extract(b: &[u8], ix: &Index, out: &Path, key: Option<&Key>, acl: bool, only: &[String], from: &str) -> Result<(usize, usize, u64), String> {
    unpack(b, ix, Some(out), key, acl, only, from, batch_budget())
}

/// Decode every entry and check its checksum without writing anything. Returns (files, folders, bytes).
pub fn test(b: &[u8], ix: &Index, key: Option<&Key>) -> Result<(usize, usize, u64), String> {
    unpack(b, ix, None, key, false, &[], "", batch_budget())
}

/// About how many bytes of decoded blocks and rebuilt files one round of unpacking adds. Large enough that several
/// blocks are decoded side by side.
fn batch_budget() -> u64 {
    (mem_half() / 4).max(1 << 30)
}

/// Files are rebuilt in rounds: the blocks the next files need are decoded, those files are written, and a block is
/// dropped once no later file uses it. So memory follows `budget` (plus what duplicates keep alive), not the size of
/// the archive. A damaged block costs only the files that need it: the others are still written, and the run ends
/// with an error that names the files that could not be rebuilt.
#[allow(clippy::too_many_arguments)]
pub(super) fn unpack(b: &[u8], ix: &Index, out: Option<&Path>, key: Option<&Key>, acl: bool, only: &[String], from: &str, budget: u64) -> Result<(usize, usize, u64), String> {
    let from = from.trim_matches('/');
    // the entries asked for (`only`), and the ones that must be rebuilt for them (sources of computed files)
    let sel: Vec<&str> = only.iter().map(|o| o.trim_end_matches('/')).filter(|o| !o.is_empty()).collect();
    // (paths compared as `rm` compares them: without case on Windows)
    let keys: Vec<String> = sel.iter().map(|o| super::name_key(o)).collect();
    let ekeys: Vec<String> = if keys.is_empty() { Vec::new() } else { ix.entries.iter().map(|e| super::name_key(&e.path)).collect() };
    let under = |p: &str, o: &str| p == o || p.strip_prefix(o).is_some_and(|r| r.starts_with('/'));
    let wanted: Vec<bool> = (0..ix.entries.len()).map(|k| keys.is_empty() || keys.iter().any(|o| under(&ekeys[k], o))).collect();
    if let Some(k) = keys.iter().position(|o| !ekeys.iter().any(|p| under(p, o))) {
        let o = sel[k];
        return Err(format!("{o}: not in the archive"));
    }
    let mut need = wanted.clone();
    if !sel.is_empty() {
        let at: HashMap<&str, usize> = ix.entries.iter().enumerate().map(|(k, e)| (e.path.as_str(), k)).collect();
        for (k, e) in ix.entries.iter().enumerate() {
            if let (true, Some((_, src))) = (wanted[k], cross_of(&e.recipe)) {
                if let Some(&j) = at.get(src) {
                    need[j] = true;
                }
            }
        }
    }
    for e in &ix.entries {
        if !safe(&e.path) {
            return Err(format!("unsafe path in archive: {:?}", e.path));
        }
        for &(blk, off, len) in &e.extents {
            let raw = ix.blocks.get(blk as usize).ok_or("bad block number in archive")?.raw;
            if off.checked_add(len).map(|x| x > raw).unwrap_or(true) {
                return Err(format!("{}: extent outside its block", e.path));
            }
        }
    }
    // files computed from another entry (git pack indexes) are made when that one has been rebuilt
    let pos: HashMap<&str, usize> = ix.entries.iter().enumerate().filter(|(_, e)| !e.dir).map(|(k, e)| (e.path.as_str(), k)).collect();
    let mut derived: HashMap<usize, Vec<(usize, u8)>> = HashMap::new();
    for (k, e) in ix.entries.iter().enumerate() {
        if let (true, Some((kind, src))) = (wanted[k], cross_of(&e.recipe)) {
            let j = *pos.get(src).ok_or_else(|| format!("{}: its source {src} is not in the archive", e.path))?;
            derived.entry(j).or_default().push((k, kind));
        }
    }
    // the path of every wanted entry below the output folder (`from`: relative to that archive folder)
    let mut picked: Vec<usize> = Vec::new();
    let mut rels: Vec<(&str, bool)> = Vec::new();
    for (k, e) in ix.entries.iter().enumerate() {
        if !wanted[k] {
            continue;
        }
        // the `from` folder itself is the output folder (`--only=docs --from=docs`; external review, exp 180)
        if !from.is_empty() && e.dir && e.path.trim_end_matches('/') == from {
            continue;
        }
        let rel = match e.path.strip_prefix(from).and_then(|r| r.strip_prefix('/')) {
            Some(r) if !from.is_empty() => r,
            _ if !from.is_empty() => return Err(format!("{}: not inside {from}", e.path)),
            _ => e.path.as_str(),
        };
        picked.push(k);
        rels.push((rel, e.dir));
    }
    let on_disk = disk_paths(&rels, cfg!(windows));
    if out.is_some() {
        let changed: Vec<(&str, &String)> = rels.iter().zip(&on_disk).filter(|(a, b)| a.0 != b.as_str() && !a.1).map(|(a, b)| (a.0, b)).collect();
        for (was, now) in changed.iter().take(20) {
            eprintln!("sloot: {was} is written as {now}: this system cannot hold that name, or another file has it");
        }
        if changed.len() > 20 {
            eprintln!("sloot: and {} more names were changed in the same way", changed.len() - 20);
        }
    }
    let (mut nf, mut nd, mut bytes) = (0, 0, 0u64);
    // where each picked entry goes; folders are made first
    let mut dest: Vec<Option<PathBuf>> = vec![None; ix.entries.len()];
    let mut dirs = Vec::new();
    if let Some(out) = out {
        if out.is_file() {
            return Err(format!("{}: this is a file; give a folder to unpack into", super::shown(out)));
        }
        std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", super::shown(out)))?;
    }
    // Windows drops trailing dots and spaces from a folder's name ("dest. " is made as "dest"), but the files would
    // still be aimed at the name as given: they go into the folder that was made
    let made;
    let out = match out.map(|o| (o, std::fs::canonicalize(o))) {
        Some((o, Ok(c))) if c.file_name() != o.file_name() && o.file_name().is_some() => {
            made = c;
            Some(made.as_path())
        }
        _ => out,
    };
    // what could not be written: named at the end; the rest is still written
    let mut unwritten: Vec<String> = Vec::new();
    for (&k, rel) in picked.iter().zip(&on_disk) {
        let e = &ix.entries[k];
        let p = rel.split('/').fold(out.unwrap_or(Path::new(".")).to_path_buf(), |p, c| p.join(c));
        if e.dir {
            if out.is_some() {
                // a folder that cannot be made (a file of that name is in the way) is named and left out, with the
                // files in it; it used to stop the run before any file was written
                if let Err(er) = std::fs::create_dir_all(&p) {
                    let (msg, stop) = write_error(&p, er);
                    if stop {
                        return Err(msg);
                    }
                    eprintln!("sloot: {msg}");
                    unwritten.push(format!("{}/", e.path));
                    continue;
                }
                dirs.push((p, e));
            }
            nd += 1;
        } else {
            dest[k] = Some(p);
        }
    }
    // a file that cannot be written (open in another program, not allowed) is named and left out; a full disk stops
    // the run (true), the next files would fail the same way
    let mut write = |k: usize, d: &[u8]| -> Result<(), (String, bool)> {
        let (e, Some(p)) = (&ix.entries[k], &dest[k]) else { return Ok(()) }; // a source that was not asked for
        let fail = write_error;
        if out.is_some() {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|er| fail(parent, er))?;
            }
            if is_source(p) {
                return Err((format!("{}: this is the archive being unpacked, so it was not written over", super::shown(p)), false));
            }
            write_over(p, d).map_err(|er| fail(p, er))?;
            sysmeta::set_times(p, e.mtime_ms, e.ctime_ms, false);
            finish_meta(ix, p, e, acl);
        }
        nf += 1;
        bytes += e.size;
        Ok(())
    };

    // the files with data, in the order of the last block each one needs
    let mut order: Vec<usize> = (0..ix.entries.len()).filter(|&k| need[k] && !ix.entries[k].dir && cross_of(&ix.entries[k].recipe).is_none()).collect();
    order.sort_by_key(|&k| ix.entries[k].extents.iter().map(|x| x.0).max().unwrap_or(0));
    let blocks_of = |k: usize| {
        let mut v: Vec<usize> = ix.entries[k].extents.iter().map(|x| x.0 as usize).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let mut users = vec![0usize; ix.blocks.len()]; // files that still need each block
    for &k in &order {
        blocks_of(k).iter().for_each(|&blk| users[blk] += 1);
    }
    let total = users.iter().filter(|&&u| u > 0).count();
    crate::progress::expect(ix.entries.iter().zip(&need).filter(|x| *x.1).map(|x| x.0.size).sum());
    crate::progress::expect_part(ix.blocks.iter().zip(&users).filter(|x| *x.1 > 0).map(|x| x.0.raw).sum());
    let done = AtomicUsize::new(0);
    let decode = |k: usize| -> Result<Vec<u8>, String> {
        let raw = ix.blocks[k].raw;
        let rec = record(b, &ix.blocks[k], key)?;
        // a failure names the block and the files in it (a checksum error alone cannot be traced to its data)
        let d = decode_retry(&rec).map_err(|e| {
            let names: Vec<&str> = ix.entries.iter().filter(|en| en.extents.iter().any(|x| x.0 as usize == k)).map(|en| en.path.as_str()).collect();
            let more = if names.len() > 4 { format!(" and {} more", names.len() - 4) } else { String::new() };
            format!("{e} in block {k} ({} bytes: {}{more})", raw, names.iter().take(4).copied().collect::<Vec<_>>().join(", "))
        })?;
        if d.len() as u64 != raw {
            return Err("block size mismatch".to_string());
        }
        crate::progress::phase(&format!("block {} of {}", done.fetch_add(1, Relaxed) + 1, total));
        Ok(d)
    };
    let mut held: Vec<Option<Vec<u8>>> = (0..ix.blocks.len()).map(|_| None).collect();
    // blocks that failed to decode (their error), and the files lost with them
    let mut broken: Vec<Option<String>> = vec![None; ix.blocks.len()];
    let mut lost: Vec<String> = Vec::new();
    let mut queued = vec![false; ix.blocks.len()];
    let mut at = 0;
    while at < order.len() {
        let (mut new, mut size, mut end) = (Vec::new(), 0u64, at);
        while end < order.len() && (end == at || size < budget) {
            let e = &ix.entries[order[end]];
            for blk in blocks_of(order[end]) {
                if !std::mem::replace(&mut queued[blk], true) {
                    new.push(blk);
                    size = size.saturating_add(ix.blocks[blk].raw);
                }
            }
            if !e.recipe.is_empty() || e.extents.len() > 1 {
                size = size.saturating_add(e.size); // rebuilt into a buffer of its own
            }
            end += 1;
        }
        let lens: Vec<u64> = new.iter().map(|&k| ix.blocks[k].raw).collect();
        for (&k, d) in new.iter().zip(par_blocks(ix.light, &lens, &|| {}, |i| decode(new[i]))) {
            match d {
                Ok(d) => held[k] = Some(d),
                Err(e) => {
                    eprintln!("sloot: {e}");
                    broken[k] = Some(e);
                }
            }
        }
        let batch = &order[at..end];
        // rebuilt in parallel (re-deflating zip / PNG members is the slow part); one worker per physical core
        // whatever the engine (exp 180: an ultra archive's main-model block count, 3, was used here)
        let files: Vec<Result<Cow<[u8]>, String>> = par_map(batch.len(), jobs_for(true), |i| {
            let e = &ix.entries[batch[i]];
            if e.extents.iter().any(|x| broken[x.0 as usize].is_some()) {
                return Err(format!("{}: its data is in a damaged block", e.path));
            }
            let slice = |&(blk, off, len): &(u64, u64, u64)| match &held[blk as usize] {
                Some(d) => &d[off as usize..(off + len) as usize],
                None => unreachable!("a file's blocks are held while it is rebuilt"),
            };
            // one extent (a big file usually is): used straight from the block
            let joined: Cow<[u8]> = match e.extents.as_slice() {
                [x] => Cow::Borrowed(slice(x)),
                all => {
                    let mut d = Vec::with_capacity(crate::container::cap(e.size));
                    all.iter().for_each(|x| d.extend_from_slice(slice(x)));
                    Cow::Owned(d)
                }
            };
            let d = if e.recipe.is_empty() { joined } else { Cow::Owned(implode(&joined, &e.recipe).map_err(|er| format!("{}: {er}", e.path))?) };
            if d.len() as u64 != e.size || crc32(&d) != e.crc {
                return Err(format!("{}: checksum mismatch", e.path));
            }
            Ok(d)
        });
        for (&k, d) in batch.iter().zip(files) {
            let d = match d {
                Ok(d) => d,
                // the file is left out (nothing is written under its name); the rest go on
                Err(e) => {
                    if !e.ends_with("in a damaged block") {
                        eprintln!("sloot: {e}");
                    }
                    lost.push(ix.entries[k].path.clone());
                    if let Some(members) = derived.get(&k) {
                        lost.extend(members.iter().map(|&(m, _)| ix.entries[m].path.clone()));
                    }
                    continue;
                }
            };
            match write(k, &d) {
                Ok(()) => {}
                Err((er, true)) => return Err(er),
                Err((er, false)) => {
                    eprintln!("sloot: {er}");
                    unwritten.push(ix.entries[k].path.clone());
                }
            }
            let Some(members) = derived.get(&k) else { continue };
            let pk = crate::derive::git::index_pack(&d);
            for &(m, kind) in members {
                let e = &ix.entries[m];
                match pk.as_ref().and_then(|pk| crate::derive::git::build(kind, pk)) {
                    Some(v) if v.len() as u64 == e.size && crc32(&v) == e.crc => match write(m, &v) {
                        Ok(()) => {}
                        Err((er, true)) => return Err(er),
                        Err((er, false)) => {
                            eprintln!("sloot: {er}");
                            unwritten.push(e.path.clone());
                        }
                    },
                    _ => {
                        eprintln!("sloot: {}: rebuild from {} failed", e.path, ix.entries[k].path);
                        lost.push(e.path.clone());
                    }
                }
            }
        }
        for &k in batch {
            for blk in blocks_of(k) {
                users[blk] -= 1;
                if users[blk] == 0 {
                    held[blk] = None;
                }
            }
        }
        at = end;
    }
    // folders last (deepest first): writing their contents changed their times
    for (p, e) in dirs.iter().rev() {
        sysmeta::set_times(p, e.mtime_ms, e.ctime_ms, true);
        finish_meta(ix, p, e, acl);
    }
    if !lost.is_empty() || !unwritten.is_empty() {
        return Err(lost_message(&lost, &unwritten, nf, out.is_some()));
    }
    Ok((nf, nd, bytes))
}

/// The archive being unpacked (`set_source`): a file in it with the archive's own name, unpacked next to it, used to
/// replace the archive without a word (it is read whole first), and with it every file a damaged block or a later
/// error had left out.
static SOURCE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Remember the archive `x` reads, so that no file is written over it.
pub fn set_source(p: &Path) {
    *SOURCE.lock().unwrap() = std::fs::canonicalize(p).ok();
}

/// Is `p` the archive being unpacked? (Only a file of the same name is looked up on disk.)
fn is_source(p: &Path) -> bool {
    let g = SOURCE.lock().unwrap();
    let Some(src) = g.as_ref() else { return false };
    let same_name = match (p.file_name(), src.file_name()) {
        (Some(a), Some(b)) => a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase(),
        _ => false,
    };
    same_name && std::fs::canonicalize(p).is_ok_and(|c| &c == src)
}

/// The message for a file or folder that could not be written at `at`, and whether the run must stop (a full disk or
/// quota: the next ones would fail the same way).
fn write_error(at: &Path, er: std::io::Error) -> (String, bool) {
    // what is in the way says more than the system's words ("Access is denied", "file already exists")
    let hint = match std::fs::metadata(at) {
        Ok(m) if m.is_dir() && er.kind() != std::io::ErrorKind::AlreadyExists => " (a folder of that name is in the way)",
        Ok(m) if m.is_file() && er.kind() == std::io::ErrorKind::AlreadyExists => " (a file of that name is in the way)",
        // (Windows: a file open in another program cannot be replaced, and says only "Access is denied")
        _ if cfg!(windows) && er.kind() == std::io::ErrorKind::PermissionDenied => " (is it open in another program?)",
        _ => "",
    };
    (format!("{}: {er}{hint}", super::shown(at)), matches!(er.kind(), std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded))
}

/// The error after a run that left files out: those lost to damaged data, those that could not be written, and how
/// many were fine.
fn lost_message(lost: &[String], unwritten: &[String], good: usize, wrote: bool) -> String {
    let n = |k: usize| if k == 1 { "1 file".to_string() } else { format!("{k} files") };
    let names = |v: &[String]| {
        let mut t = v.iter().take(5).map(String::as_str).collect::<Vec<_>>().join(", ");
        if v.len() > 5 {
            t += &format!(" and {} more", v.len() - 5);
        }
        t
    };
    let mut parts = Vec::new();
    if !lost.is_empty() {
        parts.push(format!("{} could not be rebuilt from damaged data ({})", n(lost.len()), names(lost)));
    }
    if !unwritten.is_empty() {
        // (a folder that could not be made is named with a trailing `/`)
        let folders = unwritten.iter().filter(|u| u.ends_with('/')).count();
        let files = unwritten.len() - folders;
        let what = match (folders, files) {
            (0, f) => n(f),
            (d, 0) => if d == 1 { "1 folder".to_string() } else { format!("{d} folders") },
            (d, f) => format!("{} and {}", if d == 1 { "1 folder".to_string() } else { format!("{d} folders") }, n(f)),
        };
        parts.push(format!("{what} could not be written ({})", names(unwritten)));
    }
    let fine = if wrote { format!("{} {} unpacked", n(good), if good == 1 { "was" } else { "were" }) } else { format!("{} {} fine", n(good), if good == 1 { "is" } else { "are" }) };
    let repair = if lost.is_empty() { "" } else { ". If the archive has a recovery record, `sloot repair` can restore the damaged ones" };
    format!("{}; {fine}{repair}", parts.join("; "))
}

/// Write a file whole or not at all, over a read-only or hidden one too. A write that fails (a full disk, a removed
/// drive) or a run that is stopped (Cancel in the app ends the process) used to leave a cut-off file under the real
/// name, which looks like the file, and when it replaced one the old file was gone already. Now the bytes go to a
/// file beside it, which is renamed to the real name once it is complete (a stopped run leaves `.sloot-*.part`).
/// A new file under 1 MB is written directly, in one call: renaming each one doubled the time to unpack 20000
/// small files (the virus scanner looks at them again), and so short a write is hardly ever cut off.
fn write_over(p: &Path, d: &[u8]) -> std::io::Result<()> {
    if d.len() < 1 << 20 && std::fs::symlink_metadata(p).is_err() {
        return std::fs::write(p, d).inspect_err(|_| {
            let _ = std::fs::remove_file(p);
        });
    }
    static N: AtomicUsize = AtomicUsize::new(0);
    let tmp = p.with_file_name(format!(".sloot-{}-{}.part", std::process::id(), N.fetch_add(1, Relaxed)));
    let r = std::fs::write(&tmp, d).and_then(|_| {
        std::fs::rename(&tmp, p).or_else(|e| {
            // a read-only file is replaced as before
            if e.kind() == std::io::ErrorKind::PermissionDenied && p.is_file() && sysmeta::make_writable(p) {
                std::fs::rename(&tmp, p)
            } else {
                Err(e)
            }
        })
    });
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

pub(super) fn finish_meta(ix: &Index, p: &Path, e: &Entry, acl: bool) {
    if acl && e.sd > 0 && !sysmeta::set_security(p, &ix.sds[e.sd as usize - 1]) {
        eprintln!("sloot: could not set the permissions of {}", p.display());
    }
    if ix.host == HOST {
        sysmeta::set_attrs(p, e.attrs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_left_out_is_named() {
        let v = |n: usize| (0..n).map(|i| format!("f{i}")).collect::<Vec<_>>();
        assert_eq!(
            lost_message(&v(1), &[], 7, true),
            "1 file could not be rebuilt from damaged data (f0); 7 files were unpacked. If the archive has a recovery record, `sloot repair` can restore the damaged ones"
        );
        assert_eq!(lost_message(&[], &v(2), 1, true), "2 files could not be written (f0, f1); 1 file was unpacked");
        let d = vec!["src/sub/".to_string(), "src/sub/b.txt".to_string()];
        assert_eq!(lost_message(&[], &d, 2, true), "1 folder and 1 file could not be written (src/sub/, src/sub/b.txt); 2 files were unpacked");
        assert_eq!(lost_message(&v(7), &[], 0, false).split(';').next().unwrap(), "7 files could not be rebuilt from damaged data (f0, f1, f2, f3, f4 and 2 more)");
        assert!(lost_message(&v(1), &[], 3, false).contains("; 3 files are fine."));
    }

    /// A file in an archive with the archive's own name, unpacked next to it, does not replace the archive.
    #[test]
    fn the_archive_is_not_written_over() {
        let dir = std::env::temp_dir().join(format!("sloot-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let arc = dir.join("c.sloot");
        std::fs::write(&arc, b"archive").unwrap();
        std::fs::write(dir.join("sub").join("c.sloot"), b"other").unwrap();
        set_source(&arc);
        assert!(is_source(&arc));
        assert!(is_source(&dir.join("sub").join("..").join("c.sloot")));
        assert!(!is_source(&dir.join("sub").join("c.sloot")));
        assert!(!is_source(&dir.join("d.sloot")));
        *SOURCE.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_are_written_whole() {
        let dir = std::env::temp_dir().join(format!("sloot-write-over-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f.txt");
        write_over(&p, b"first").unwrap();
        write_over(&p, b"second, longer").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"second, longer");
        // a read-only file is replaced
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(&p, perm).unwrap();
        write_over(&p, b"third").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"third");
        // a folder in the way: an error, the folder stays, nothing left beside it
        let q = dir.join("sub");
        std::fs::create_dir(&q).unwrap();
        assert!(write_over(&q, b"x").is_err());
        assert!(q.is_dir());
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        let _ = std::fs::set_permissions(&p, perm);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_paths_never_leave_the_output_folder() {
        for bad in ["", "..", "../x", "a/../b", "/etc/passwd", "a//b", "a/.", "a\0b"] {
            assert!(!safe(bad), "{bad:?}");
        }
        // ordinary on Linux, and no way out there
        for ok in ["a/b", "12:00.log", "x\\y", "aux.c", "end.", "a/b:c"] {
            assert!(safe(ok), "{ok:?}");
        }
    }

    #[test]
    fn names_are_made_valid_for_windows() {
        let w = |c: &str| disk_name(c, true);
        assert_eq!(w("12:00.log"), "12_00.log");
        assert_eq!(w("..\\..\\x"), ".._.._x");
        assert_eq!(w("C:"), "C_");
        assert_eq!(w(".. "), "___");
        assert_eq!(w("end."), "end_");
        assert_eq!(w("aux.c"), "_aux.c");
        assert_eq!(w("com1"), "_com1");
        assert_eq!(w("CON .txt"), "_CON .txt");
        assert_eq!((w("com0"), w("combine"), w(".gitignore")), ("com0".into(), "combine".into(), ".gitignore".into()));
        assert_eq!(disk_name("aux:c.", false), "aux:c.");
    }

    #[test]
    fn colliding_names_get_a_number() {
        let p = [("d", true), ("d/Makefile", false), ("d/makefile", false), ("d/a:b.txt", false), ("d/a_b.txt", false), ("D/MAKEFILE", false), ("x", true), ("X", false)];
        assert_eq!(disk_paths(&p, true), ["d", "d/Makefile", "d/makefile (2)", "d/a_b.txt", "d/a_b (2).txt", "D/MAKEFILE (3)", "x", "X (2)"]);
        assert_eq!(disk_paths(&p, false), p.map(|x| x.0));
    }
}
