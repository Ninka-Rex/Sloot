//! Reading an archive: records, footers, the index (plain or sealed), and unpacking / testing.

use super::*;
use std::borrow::Cow;

pub(super) use crate::container::decode_retry;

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
        end = p.ok_or(match () {
            _ if b.is_empty() => "the file is empty",
            // (no footer anywhere, and it does not start as an archive does either)
            _ if !b.starts_with(MAGIC) => "not a sloot archive",
            _ => "the end of the archive is missing or damaged",
        })? + 4;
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

/// Shorten one path component to at most `max_bytes` UTF-8 bytes (preserving a short file extension and optional
/// collision `suffix` like `" (2)"`), cutting only at UTF-8 char boundaries.
fn shorten_component(s: &str, max_bytes: usize, suffix: &str) -> String {
    if suffix.is_empty() && s.len() <= max_bytes {
        return s.to_string();
    }
    let dot = s.rfind('.').filter(|&k| k > 0 && s.len() - k <= 16);
    let (stem, ext) = match dot {
        Some(k) if (s.len() - k) + suffix.len() < max_bytes => (&s[..k], &s[k..]),
        _ => (s, ""),
    };
    let budget = max_bytes.saturating_sub(ext.len() + suffix.len());
    let mut end = stem.len().min(budget);
    while end > 0 && !stem.is_char_boundary(end) {
        end -= 1;
    }
    let cut = stem[..end].trim_end();
    let cut = if cut.is_empty() { &stem[..end] } else { cut };
    format!("{cut}{suffix}{ext}")
}

/// The paths files are written to (`paths`: path below the output folder, is it a folder). On Windows, names are made
/// valid and two that would land on the same file (they differ only in case, as Linux allows) get ` (2)`, ` (3)`.
/// When `name_max` is set (Unix: 255 on ext4, 143 on eCryptfs), overlong components are shortened to fit, and any
/// resulting collisions are numbered the same way.
fn disk_paths_lim(paths: &[(&str, bool)], windows: bool, name_max: Option<usize>) -> Vec<String> {
    let mut shortened = false;
    let fitted: Vec<String> = paths
        .iter()
        .map(|(p, _)| {
            p.split('/')
                .map(|c| {
                    let s = disk_name(c, windows);
                    match name_max {
                        Some(lim) if s.len() > lim => {
                            shortened = true;
                            shorten_component(&s, lim, "")
                        }
                        _ => s,
                    }
                })
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect();
    if !windows && !shortened {
        return fitted;
    }
    let key = |s: &str| if windows { fsx::fold_case(s) } else { s.to_string() };
    // folders first: a file may not take the name of a folder
    let mut taken = std::collections::HashSet::new();
    for (p, (_, dir)) in fitted.iter().zip(paths) {
        let mut at = if *dir { p.len() } else { p.rfind('/').unwrap_or(0) };
        while at > 0 {
            taken.insert(key(&p[..at]));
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
            let (dir_part, file_part) = (&p[..name_at], &p[name_at..]);
            let mut q = p.clone();
            let mut n = 1;
            while !taken.insert(key(&q)) {
                n += 1;
                let suf = format!(" ({n})");
                let next_name = match name_max {
                    Some(lim) => shorten_component(file_part, lim, &suf),
                    None => {
                        let dot = file_part.rfind('.').filter(|&k| k > 0).unwrap_or(file_part.len());
                        format!("{}{suf}{}", &file_part[..dot], &file_part[dot..])
                    }
                };
                q = format!("{dir_part}{next_name}");
            }
            q
        })
        .collect()
}

#[cfg(test)]
fn disk_paths(paths: &[(&str, bool)], windows: bool) -> Vec<String> {
    disk_paths_lim(paths, windows, None)
}

/// What to do with a file that is already where an unpacked one goes.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Overwrite {
    /// ask (the command line asks once, before anything is written; without a terminal it stops)
    #[default]
    Ask,
    Always,
    Skip,
    /// only when the file there is older than the one in the archive
    Older,
    /// keep both: the unpacked one gets ` (2)`, ` (3)` before its extension
    Rename,
}

impl Overwrite {
    pub fn parse(s: &str) -> Option<Overwrite> {
        Some(match s {
            "ask" => Overwrite::Ask,
            "always" | "yes" => Overwrite::Always,
            "skip" | "never" | "no" => Overwrite::Skip,
            "older" => Overwrite::Older,
            "rename" => Overwrite::Rename,
            _ => return None,
        })
    }
}

/// Which stored symbolic links and junctions are made.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum LinkPolicy {
    /// those that lead to somewhere inside the folder unpacked into (an archive could otherwise make a link to any
    /// file on the computer); the others are named and left out
    #[default]
    Inside,
    All,
    None,
}

/// How to unpack.
#[derive(Default)]
pub struct Unpack<'a> {
    /// set the stored NTFS permissions
    pub acl: bool,
    /// archive paths or masks (`select::Pick`); empty: everything
    pub only: &'a [String],
    /// an archive folder the written paths are relative to (empty: whole paths), so entries picked inside a folder
    /// land directly in the output folder
    pub from: &'a str,
    pub overwrite: Overwrite,
    pub links: LinkPolicy,
    /// earlier versions too, as `name;N` (one asked for by that name is unpacked anyway)
    pub versions: bool,
    /// the "downloaded from the internet" mark (a Zone.Identifier stream) put on every file written: the
    /// archive's own, as Windows passes it on
    pub zone: Option<Vec<u8>>,
}

/// Unpack into `out`. Returns (files, folders, bytes).
pub fn extract(b: &[u8], ix: &Index, out: &Path, key: Option<&Key>, how: &Unpack) -> Result<(usize, usize, u64), String> {
    unpack(b, ix, Some(out), key, how, batch_budget())
}

/// Decode every entry and check its checksum without writing anything. Returns (files, folders, bytes).
pub fn test(b: &[u8], ix: &Index, key: Option<&Key>) -> Result<(usize, usize, u64), String> {
    unpack(b, ix, None, key, &Unpack { versions: true, ..Default::default() }, batch_budget())
}

/// About how many bytes of decoded blocks and rebuilt files one round of unpacking adds. Large enough that several
/// blocks are decoded side by side.
fn batch_budget() -> u64 {
    (mem_half() / 4).max(1 << 30)
}

/// What an unpack writes where.
struct Plan {
    /// entries asked for (streams: those of the files asked for)
    wanted: Vec<bool>,
    /// entries decoded: the wanted ones and the sources of computed files among them
    need: Vec<bool>,
    /// file computed from entry k: (entry, kind)
    derived: HashMap<usize, Vec<(usize, u8)>>,
    /// the current file each stream belongs to
    owner: Vec<Option<usize>>,
    /// where each entry goes below the output folder, `/`-separated (None: not written there; streams follow their
    /// file)
    rel: Vec<Option<String>>,
}

fn plan(ix: &Index, how: &Unpack) -> Result<Plan, String> {
    let n = ix.entries.len();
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
    let shown: Vec<String> = ix.entries.iter().map(Entry::shown).collect();
    let keys: std::collections::HashSet<String> = ix.entries.iter().map(|e| name_key(&e.path)).chain(shown.iter().map(|s| name_key(s))).collect();
    let picks: Vec<select::Pick> =
        how.only.iter().map(|o| select::Pick::new(o).literal_if(|p| keys.contains(&name_key(p)))).filter(|p| !p.is_empty()).collect();
    // (paths compared as `rm` compares them: without case on Windows)
    let files: HashMap<String, usize> = ix.entries.iter().enumerate().filter(|(_, e)| e.is_file()).map(|(k, e)| (name_key(&e.path), k)).collect();
    let owner: Vec<Option<usize>> = ix.entries.iter().map(|e| e.stream.as_ref().and_then(|_| files.get(&name_key(&e.path)).copied())).collect();
    let hit = |k: usize| picks.is_empty() || picks.iter().any(|p| p.takes(&ix.entries[k].path) || p.takes(&shown[k]));
    let mut wanted: Vec<bool> = (0..n)
        .map(|k| {
            let e = &ix.entries[k];
            match e.version {
                0 => hit(k),
                // an earlier version: with --versions, or asked for by its own name
                _ => how.versions && hit(k) || picks.iter().any(|p| p.is_exactly(&shown[k])),
            }
        })
        .collect();
    if let Some(p) = picks.iter().find(|p| !(0..n).any(|k| p.takes(&ix.entries[k].path) || p.takes(&shown[k]))) {
        return Err(format!("{}: not in the archive", p.shown()));
    }
    // a stream goes with its file: asked for, it brings the file; the file brings all its streams
    for k in 0..n {
        if let (true, Some(o)) = (wanted[k], owner[k]) {
            wanted[o] = true;
        }
    }
    for k in 0..n {
        if ix.entries[k].stream.is_some() {
            wanted[k] = owner[k].is_some_and(|o| wanted[o]);
        }
    }
    // files computed from another entry (git pack indexes) are made when that one has been rebuilt
    let pos: HashMap<&str, usize> = ix.entries.iter().enumerate().filter(|(_, e)| e.is_file()).map(|(k, e)| (e.path.as_str(), k)).collect();
    let mut need = wanted.clone();
    let mut derived: HashMap<usize, Vec<(usize, u8)>> = HashMap::new();
    for (k, e) in ix.entries.iter().enumerate() {
        if let (true, Some((kind, src))) = (wanted[k], cross_of(&e.recipe)) {
            let j = *pos.get(src).ok_or_else(|| format!("{}: its source {src} is not in the archive", e.path))?;
            need[j] = true;
            derived.entry(j).or_default().push((k, kind));
        }
    }
    // the path of every wanted entry below the output folder (`from`: relative to that archive folder)
    let from = how.from.trim_matches('/');
    let mut rel: Vec<Option<String>> = vec![None; n];
    for (k, e) in ix.entries.iter().enumerate() {
        if !wanted[k] || e.stream.is_some() {
            continue;
        }
        // the `from` folder itself is the output folder (`--only=docs --from=docs`; external review, exp 180)
        if !from.is_empty() && e.dir && e.path == from {
            continue;
        }
        let r = match e.path.strip_prefix(from).and_then(|r| r.strip_prefix('/')) {
            Some(r) if !from.is_empty() => r,
            _ if !from.is_empty() => return Err(format!("{}: not inside {from}; with --from, pick what is in it (--only=)", e.path)),
            _ => e.path.as_str(),
        };
        rel[k] = Some(if e.version > 0 { format!("{r};{}", e.version) } else { r.to_string() });
    }
    Ok(Plan { wanted, need, derived, owner, rel })
}

/// The archive folder `--from` names, as the archive spells it: written as `--only` takes paths (`./`, `\` on
/// Windows) and, on Windows, without regard to case. "" for none.
pub fn from_folder(ix: &Index, given: &str) -> Result<String, String> {
    let want = select::arc_path(given);
    if want.is_empty() {
        return Ok(want);
    }
    let depth = want.split('/').count();
    // the folders at that depth: above an entry, or a folder entry
    let folders = ix.entries.iter().filter_map(|e| {
        let n = e.path.split('/').count();
        (n > depth || n == depth && e.dir).then(|| e.path.split('/').take(depth).collect::<Vec<_>>().join("/"))
    });
    let mut near = None;
    for f in folders {
        if f == want {
            return Ok(f);
        }
        if near.is_none() && name_key(&f) == name_key(&want) {
            near = Some(f);
        }
    }
    near.ok_or_else(|| {
        if ix.entries.iter().any(|e| name_key(&e.path) == name_key(&want)) {
            format!("--from={given}: this is a file; give a folder of the archive")
        } else {
            format!("--from={given}: no such folder in the archive")
        }
    })
}

/// Files of the archive that would be written over in `out` (shown as their disk paths), for asking first.
pub fn conflicts(ix: &Index, out: &Path, how: &Unpack) -> Result<Vec<PathBuf>, String> {
    let p = plan(ix, how)?;
    let picked: Vec<usize> = (0..ix.entries.len()).filter(|&k| p.rel[k].is_some()).collect();
    let rels: Vec<(&str, bool)> = picked.iter().map(|&k| (p.rel[k].as_deref().unwrap(), ix.entries[k].dir)).collect();
    let on_disk = disk_paths_lim(&rels, cfg!(windows), fsx::name_max(out));
    Ok(picked
        .iter()
        .zip(&on_disk)
        .filter(|(&k, _)| !ix.entries[k].dir)
        .map(|(_, r)| r.split('/').fold(out.to_path_buf(), |p, c| p.join(c)))
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir()))
        .collect())
}

/// `p` with ` (2)`, ` (3)`, ... before its extension: the first name nothing on disk or in `taken` has.
fn free_name(p: &Path, taken: &mut std::collections::HashSet<String>) -> PathBuf {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let lim = p.parent().and_then(fsx::name_max);
    let dot = name.rfind('.').filter(|&k| k > 0).unwrap_or(name.len());
    (2..)
        .map(|k| {
            let suf = format!(" ({k})");
            let next = match lim {
                Some(m) => shorten_component(&name, m, &suf),
                None => format!("{}{suf}{}", &name[..dot], &name[dot..]),
            };
            p.with_file_name(next)
        })
        .find(|q| std::fs::symlink_metadata(q).is_err() && taken.insert(fsx::fold_case(&q.to_string_lossy())))
        .unwrap()
}

/// Is a file in the way at `p` to be replaced (`Some(p)`), written beside it (another path) or left (None)?
fn resolve(p: PathBuf, e: &Entry, mode: Overwrite, taken: &mut std::collections::HashSet<String>) -> Result<Option<PathBuf>, String> {
    let Ok(md) = std::fs::symlink_metadata(&p) else { return Ok(Some(p)) };
    if md.is_dir() {
        return Ok(Some(p)); // (the write names the folder in the way)
    }
    match mode {
        Overwrite::Always => Ok(Some(p)),
        Overwrite::Skip => Ok(None),
        Overwrite::Older => {
            let there = md.modified().ok();
            let ours = fsx::time_of(e.mtime_ms, e.mtime_ns);
            Ok(match (there, ours) {
                (Some(t), Some(o)) if t >= o => None,
                _ => Some(p),
            })
        }
        Overwrite::Rename => Ok(Some(free_name(&p, taken))),
        Overwrite::Ask => Err(format!("{} already exists: choose what to do with files that are there (--overwrite=always, skip, older or rename)", super::shown(&p))),
    }
}

/// The first folder on the way from the output folder `base` to `p` (and `p` itself when `whole`) that is a link or a
/// junction already on disk: writing through it could reach anywhere, so the entry is left out. `real`: folders
/// found to be real folders already (a folder stays one: a link is never made over a folder).
fn link_on_way(base: &Path, p: &Path, whole: bool, real: &mut std::collections::HashSet<PathBuf>) -> Option<PathBuf> {
    let rel = p.strip_prefix(base).ok()?;
    let n = rel.components().count();
    let mut at = base.to_path_buf();
    for c in rel.components().take(if whole { n } else { n.saturating_sub(1) }) {
        at.push(c);
        if real.contains(&at) {
            continue;
        }
        match std::fs::symlink_metadata(&at) {
            // (not there: it is made in this run, and nothing below it is there either)
            Err(_) => return None,
            // (a junction is a link here too)
            Ok(m) if m.file_type().is_symlink() => return Some(at),
            Ok(_) => {
                real.insert(at.clone());
            }
        }
    }
    None
}

/// Why an entry at `p` was left out: `link` is in its way.
fn through_link(p: &Path, link: &Path) -> String {
    format!("{}: not written, because {} is a link or junction that was already there, and writing through it could reach outside the folder unpacked into", super::shown(p), super::shown(link))
}

/// Take away a file or link at `p` before a link is made there (a folder stays: making the link then fails).
fn clear_for_link(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Err(_) => Ok(()),
        Ok(m) if m.file_type().is_symlink() => std::fs::remove_file(p).or_else(|_| std::fs::remove_dir(p)),
        Ok(m) if m.is_file() => {
            sysmeta::make_writable(p);
            std::fs::remove_file(p)
        }
        Ok(_) => Ok(()),
    }
}

/// Where a stored link leads on this system, written as the link holds it (`/` between names; `fsx::make_link`
/// turns them into `\` on Windows). `at`: the link's path below the output folder, `/`-separated; `root`: the
/// output folder's full path. Err: why it is not made.
fn link_target(l: &fsx::Link, at: &str, root: &Path, from: &str, policy: LinkPolicy) -> Result<String, String> {
    let depth = at.matches('/').count(); // folders between the output folder and the link
    if l.inside {
        // an archive path: the unpacked copy
        if !safe(&l.target) {
            return Err(format!("its target {:?} is not a valid path in the archive", l.target));
        }
        let from = from.trim_matches('/');
        let t = match l.target.strip_prefix(from).and_then(|r| r.strip_prefix('/')) {
            Some(r) if !from.is_empty() => r,
            _ if !from.is_empty() => return Err(format!("it leads to {}, which is outside {from}", l.target)),
            _ => l.target.as_str(),
        };
        let lim = fsx::name_max(root);
        let t: Vec<String> = t
            .split('/')
            .map(|c| {
                let s = disk_name(c, cfg!(windows));
                match lim {
                    Some(m) if s.len() > m => shorten_component(&s, m, ""),
                    _ => s,
                }
            })
            .collect();
        if l.kind == fsx::JUNCTION {
            // a junction holds a full path
            let full = t.iter().fold(root.to_path_buf(), |p, c| p.join(c));
            return fsx::plain_target(&full).map(|s| s.replace('\\', "/")).ok_or_else(|| "its target is not valid text".into());
        }
        // relative from the link's folder, so the folder can be moved
        let here: Vec<&str> = at.split('/').take(depth).collect();
        let same = here.iter().zip(&t).take_while(|(a, b)| super::name_key(a) == super::name_key(b)).count();
        let mut r: Vec<&str> = std::iter::repeat_n("..", here.len() - same).collect();
        r.extend(t[same..].iter().map(String::as_str));
        return Ok(if r.is_empty() { ".".to_string() } else { r.join("/") });
    }
    let t = l.target.as_str();
    let absolute = t.starts_with('/') || t.starts_with('\\') || t.as_bytes().get(1) == Some(&b':');
    let escapes = absolute || {
        // a relative target: does it climb above the output folder? `..` may only lead it: after a name it climbs
        // from wherever that name leads, and the name may be another link (`up` to `..`, then `up/../../x` is
        // outside, though counting names says it is not). The link's own folders are real ones (`link_on_way`).
        let mut d = depth as i64;
        let (mut named, mut out) = (false, false);
        for c in t.split(['/', '\\']) {
            match c {
                "" | "." => {}
                ".." => {
                    d -= 1;
                    out |= d < 0 || named;
                }
                // (only dots and spaces: Windows may read it as `..`)
                _ if c.trim_end_matches(['.', ' ']).is_empty() => out = true,
                _ => named = true,
            }
        }
        out
    };
    if escapes && policy != LinkPolicy::All {
        return Err(format!("it leads outside the folder unpacked into, or may ({t}); --links=all makes it"));
    }
    if l.kind == fsx::JUNCTION && !absolute {
        return Err(format!("a junction needs a full path, not {t}"));
    }
    Ok(t.to_string())
}

/// Files are rebuilt in rounds: the blocks the next files need are decoded, those files are written, and a block is
/// dropped once no later file uses it. So memory follows `budget` (plus what duplicates keep alive), not the size of
/// the archive. A damaged block costs only the files that need it: the others are still written, and the run ends
/// with an error that names the files that could not be rebuilt.
/// File streams are written in a second round, after every file (a file written over would lose them), and links
/// last, so no file is ever written through a link this run made.
pub(super) fn unpack(b: &[u8], ix: &Index, out: Option<&Path>, key: Option<&Key>, how: &Unpack, budget: u64) -> Result<(usize, usize, u64), String> {
    let Plan { wanted, need, derived, owner, rel } = plan(ix, how)?;
    let picked: Vec<usize> = (0..ix.entries.len()).filter(|&k| rel[k].is_some()).collect();
    let rels: Vec<(&str, bool)> = picked.iter().map(|&k| (rel[k].as_deref().unwrap(), ix.entries[k].dir)).collect();
    let on_disk = disk_paths_lim(&rels, cfg!(windows), out.and_then(fsx::name_max));
    if out.is_some() {
        let changed: Vec<(&str, &String)> = rels.iter().zip(&on_disk).filter(|(a, b)| a.0 != b.as_str() && !a.1).map(|(a, b)| (a.0, b)).collect();
        for (was, now) in changed.iter().take(20) {
            say!("sloot: {was} is written as {now}: this system cannot hold that name, or another file has it");
        }
        if changed.len() > 20 {
            say!("sloot: and {} more names were changed in the same way", changed.len() - 20);
        }
    }
    let (mut nf, mut nd, mut bytes) = (0, 0, 0u64);
    // where each picked entry goes; folders are made first
    let mut dest: Vec<Option<PathBuf>> = vec![None; ix.entries.len()];
    // links: (entry, path, path below the output folder)
    let mut links: Vec<(usize, PathBuf, &str)> = Vec::new();
    let mut dirs = Vec::new();
    if let Some(out) = out {
        // (the folder itself, or one it would be made in)
        if let Some(f) = out.ancestors().find(|a| a.is_file()) {
            return Err(format!("{}: this is a file; give a folder to unpack into", super::shown(f)));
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
    let mut skipped = 0usize;
    // (`Rename` must not pick a name another entry of this run is written to)
    let base = out.unwrap_or(Path::new("."));
    let mut taken: std::collections::HashSet<String> = on_disk.iter().map(|at| fsx::fold_case(&at.split('/').fold(base.to_path_buf(), |p, c| p.join(c)).to_string_lossy())).collect();
    // folders found to be real ones, not links (`link_on_way`)
    let mut real = std::collections::HashSet::new();
    for (&k, at) in picked.iter().zip(&on_disk) {
        let e = &ix.entries[k];
        let p = at.split('/').fold(out.unwrap_or(Path::new(".")).to_path_buf(), |p, c| p.join(c));
        // a link or junction already in the output folder is not written through: it may lead anywhere. (A file or
        // link at the entry's own path is replaced, not written through; a folder's own path must be a folder.)
        if out.is_some() {
            if let Some(l) = link_on_way(base, &p, e.dir, &mut real) {
                say!("sloot: {}", through_link(&p, &l));
                unwritten.push(if e.dir { format!("{}/", e.path) } else { e.shown() });
                continue;
            }
        }
        if e.dir {
            if out.is_some() {
                // a folder that cannot be made (a file of that name is in the way) is named and left out, with the
                // files in it; it used to stop the run before any file was written
                if let Err(er) = std::fs::create_dir_all(&p) {
                    let (msg, stop) = write_error(&p, er);
                    if stop {
                        return Err(msg);
                    }
                    say!("sloot: {msg}");
                    unwritten.push(format!("{}/", e.path));
                    continue;
                }
                dirs.push((p, e));
            }
            nd += 1;
            continue;
        }
        let p = if out.is_some() { resolve(p, e, how.overwrite, &mut taken)? } else { Some(p) };
        match p {
            None => skipped += 1,
            Some(p) if e.is_symlink() => links.push((k, p, at.as_str())),
            Some(p) => dest[k] = Some(p),
        }
    }
    // the file each name of a hard link may be linked to: the entry of its target path, when it holds the same data
    let firsts: HashMap<&str, usize> = ix.entries.iter().enumerate().filter(|(_, t)| t.is_file() && t.link.is_none()).map(|(j, t)| (t.path.as_str(), j)).collect();
    let target_of = |e: &Entry| -> Option<usize> {
        let l = e.link.as_ref().filter(|l| l.kind == fsx::HARD)?;
        let j = *firsts.get(l.target.as_str())?;
        (ix.entries[j].size == e.size && ix.entries[j].crc == e.crc).then_some(j)
    };
    let mut written: Vec<bool> = vec![false; ix.entries.len()];
    let mut streams_left = 0usize;
    // a file that cannot be written (open in another program, not allowed) is named and left out; a full disk stops
    // the run (true), the next files would fail the same way
    let mut write = |k: usize, d: &[u8]| -> Result<(), (String, bool)> {
        let e = &ix.entries[k];
        let fail = write_error;
        if let Some(name) = &e.stream {
            // a stream: into its file, if that was written in this run (a test checks it and writes nothing)
            let Some(o) = owner[k].filter(|&o| written[o]) else { return Ok(()) };
            let (oe, Some(op)) = (&ix.entries[o], &dest[o]) else { return Ok(()) };
            if out.is_none() {
                bytes += e.size;
                return Ok(());
            }
            if !cfg!(windows) {
                streams_left += 1;
                return Ok(());
            }
            // (its file's read-only flag would stop the write; the file's times and attributes are set again after)
            sysmeta::make_writable(op);
            let sp = fsx::stream_path(op, name);
            std::fs::write(&sp, d).map_err(|er| fail(&sp, er))?;
            fsx::set_times(op, fsx::time_of(oe.mtime_ms, oe.mtime_ns), fsx::time_of(oe.ctime_ms, oe.ctime_ns), fsx::time_of(oe.atime_ms, oe.atime_ns), false);
            finish_meta(ix, op, oe, how.acl);
            bytes += e.size;
            return Ok(());
        }
        let Some(p) = &dest[k] else { return Ok(()) }; // a source that was not asked for, or one left as it is
        if out.is_some() {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|er| fail(parent, er))?;
            }
            if is_source(p) {
                return Err((format!("{}: this is the archive being unpacked, so it was not written over", super::shown(p)), false));
            }
            // a second name of a file written in this run: linked to it (the data is written if that fails)
            let linked = match target_of(e).filter(|&j| written[j]).and_then(|j| dest[j].as_ref()) {
                Some(t) => clear_for_link(p).and_then(|_| std::fs::hard_link(t, p)).is_ok(),
                None => false,
            };
            if !linked {
                write_over(p, d).map_err(|er| fail(p, er))?;
                if let Some(z) = &how.zone {
                    let _ = std::fs::write(fsx::stream_path(p, "Zone.Identifier"), z);
                }
                fsx::set_times(p, fsx::time_of(e.mtime_ms, e.mtime_ns), fsx::time_of(e.ctime_ms, e.ctime_ns), fsx::time_of(e.atime_ms, e.atime_ns), false);
                finish_meta(ix, p, e, how.acl);
            }
        }
        written[k] = true;
        nf += 1;
        bytes += e.size;
        Ok(())
    };

    let blocks_of = |k: usize| {
        let mut v: Vec<usize> = ix.entries[k].extents.iter().map(|x| x.0 as usize).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let has_data = |k: usize| need[k] && !ix.entries[k].dir && !ix.entries[k].is_symlink() && cross_of(&ix.entries[k].recipe).is_none();
    crate::progress::expect(ix.entries.iter().zip(&need).filter(|x| *x.1).map(|x| x.0.size).sum());
    let all_users = {
        let mut u = vec![0usize; ix.blocks.len()];
        (0..ix.entries.len()).filter(|&k| has_data(k)).for_each(|k| blocks_of(k).iter().for_each(|&blk| u[blk] += 1));
        u
    };
    crate::progress::expect_part(ix.blocks.iter().zip(&all_users).filter(|x| *x.1 > 0).map(|x| x.0.raw).sum());
    let total = all_users.iter().filter(|&&u| u > 0).count();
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
        crate::progress::phase(&format!("block {} of {}", (done.fetch_add(1, Relaxed) + 1).min(total), total));
        Ok(d)
    };
    // blocks that failed to decode (their error), and the files lost with them
    let mut broken: Vec<Option<String>> = vec![None; ix.blocks.len()];
    let mut lost: Vec<String> = Vec::new();
    // files first, then the streams of the files written (a stream shares a block with a file now and then: that
    // block is decoded again)
    for streams in [false, true] {
        // the entries with data, slowest blocks first (CM/image blocks decode ~20-100x slower per byte than LZ) so
        // a slow block never straggles alone in the last round, keeping entries that share a block together
        let block_cost = |b: &Block| -> u64 {
            let mult = if b.method.contains("cm-full") {
                100
            } else if b.method.contains("cm-medium") || b.method.contains("cm-fast-2") {
                30
            } else if b.method.contains("cm-") {
                20
            } else if b.method.contains("ppm") || b.method.contains("bwt") {
                5
            } else if b.method.contains("lzma") {
                3
            } else {
                1
            };
            b.raw.saturating_mul(mult)
        };
        let mut order: Vec<usize> = (0..ix.entries.len()).filter(|&k| has_data(k) && ix.entries[k].stream.is_some() == streams).collect();
        // blocks joined by an entry that spans them form a group, and the group costs what its costliest block costs:
        // ordered by an entry's own costliest block, a file spanning a slow block and a cheap one pulled the cheap one
        // forward, and that block was then held (decoded, outside the batch budget) until its other entries came last
        let nb = ix.blocks.len();
        let mut root: Vec<usize> = (0..nb).collect();
        fn find(r: &mut [usize], mut x: usize) -> usize {
            while r[x] != x {
                r[x] = r[r[x]];
                x = r[x];
            }
            x
        }
        for &k in &order {
            let bs: Vec<usize> = blocks_of(k).into_iter().filter(|&b| b < nb).collect();
            for w in bs.windows(2) {
                let (a, b) = (find(&mut root, w[0]), find(&mut root, w[1]));
                // the smaller block number is the group's root: groups keep block order among themselves
                root[a.max(b)] = a.min(b);
            }
        }
        let mut group_cost = vec![0u64; nb];
        for b in 0..nb {
            let g = find(&mut root, b);
            group_cost[g] = group_cost[g].max(block_cost(&ix.blocks[b]));
        }
        let key: Vec<(std::cmp::Reverse<u64>, usize, u64)> = (0..ix.entries.len())
            .map(|k| {
                let max_b = ix.entries[k].extents.iter().map(|x| x.0).max().unwrap_or(0);
                let g = ix.entries[k].extents.iter().map(|x| x.0 as usize).filter(|&b| b < nb).min().map(|b| find(&mut root, b));
                (std::cmp::Reverse(g.map_or(0, |g| group_cost[g])), g.unwrap_or(0), max_b)
            })
            .collect();
        order.sort_by_key(|&k| key[k]);
        let mut users = vec![0usize; ix.blocks.len()]; // entries that still need each block
        for &k in &order {
            blocks_of(k).iter().for_each(|&blk| users[blk] += 1);
        }
        let mut held: Vec<Option<Vec<u8>>> = (0..ix.blocks.len()).map(|_| None).collect();
        let mut queued = vec![false; ix.blocks.len()];
        let mut at = 0;
        while at < order.len() {
            let (mut new, mut size, mut end) = (Vec::new(), 0u64, at);
            while end < order.len() && (end == at || size < budget) {
                let e = &ix.entries[order[end]];
                for blk in blocks_of(order[end]) {
                    if !std::mem::replace(&mut queued[blk], true) && broken[blk].is_none() {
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
            let costs: Vec<u64> = new.iter().map(|&k| block_cost(&ix.blocks[k])).collect();
            for (&k, d) in new.iter().zip(par_blocks_by(ix.light, &lens, &costs, &|| {}, |i| decode(new[i]))) {
                match d {
                    Ok(d) => held[k] = Some(d),
                    Err(e) => {
                        say!("sloot: {e}");
                        broken[k] = Some(e);
                    }
                }
            }
            let batch = &order[at..end];
            // rebuilt in parallel (re-deflating zip / PNG members is the slow part), longest first so a big file
            // started last does not keep one core busy after the rest finish; one worker per physical core
            // whatever the engine (exp 180: an ultra archive's main-model block count, 3, was used here)
            let mut rorder: Vec<usize> = (0..batch.len()).collect();
            rorder.sort_by_key(|&i| {
                let e = &ix.entries[batch[i]];
                std::cmp::Reverse((!e.recipe.is_empty(), e.size))
            });
            let mut files: Vec<Option<Result<Cow<[u8]>, String>>> = (0..batch.len()).map(|_| None).collect();
            let done_files = par_map_work(rorder.len(), light_jobs(), |k| {
                let i = rorder[k];
                let e = &ix.entries[batch[i]];
                if e.extents.iter().any(|x| broken[x.0 as usize].is_some()) {
                    return Err(format!("{}: its data is in a damaged block", e.shown()));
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
                let d = if e.recipe.is_empty() { joined } else { Cow::Owned(implode(&joined, &e.recipe).map_err(|er| format!("{}: {er}", e.shown()))?) };
                if d.len() as u64 != e.size || crc32(&d) != e.crc {
                    return Err(format!("{}: checksum mismatch", e.shown()));
                }
                Ok(d)
            });
            for (k, r) in done_files.into_iter().enumerate() {
                files[rorder[k]] = Some(r);
            }
            let files: Vec<Result<Cow<[u8]>, String>> = files.into_iter().map(|r| r.unwrap()).collect();
            for (&k, d) in batch.iter().zip(files) {
                let d = match d {
                    Ok(d) => d,
                    // the file is left out (nothing is written under its name); the rest go on
                    Err(e) => {
                        if !e.ends_with("in a damaged block") {
                            say!("sloot: {e}");
                        }
                        if wanted[k] {
                            lost.push(ix.entries[k].shown());
                        }
                        if let Some(members) = derived.get(&k) {
                            lost.extend(members.iter().map(|&(m, _)| ix.entries[m].shown()));
                        }
                        continue;
                    }
                };
                match write(k, &d) {
                    Ok(()) => {}
                    Err((er, true)) => return Err(er),
                    Err((er, false)) => {
                        say!("sloot: {er}");
                        unwritten.push(ix.entries[k].shown());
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
                                say!("sloot: {er}");
                                unwritten.push(e.path.clone());
                            }
                        },
                        _ => {
                            say!("sloot: {}: rebuild from {} failed", e.path, ix.entries[k].path);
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
    }
    if streams_left > 0 {
        say!("sloot: {streams_left} NTFS file streams were not written: only Windows has them");
    }
    // links last: no file of this run is written through one
    let (mut made_links, mut left_links) = (0usize, 0usize);
    if let Some(root) = out.filter(|_| !links.is_empty()) {
        let full = std::fs::canonicalize(root).map_err(|e| format!("{}: {e}", super::shown(root)))?;
        let mut privilege = false;
        for (k, p, at) in &links {
            let e = &ix.entries[*k];
            let l = e.link.as_ref().unwrap();
            if how.links == LinkPolicy::None {
                left_links += 1;
                continue;
            }
            // (again: a link made before this one may be on its way now)
            if let Some(w) = link_on_way(root, p, false, &mut real) {
                say!("sloot: link {} not made: {}", e.path, through_link(p, &w));
                left_links += 1;
                continue;
            }
            let made = link_target(l, at, &full, how.from, how.links).and_then(|t| {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent).map_err(|er| er.to_string())?;
                }
                clear_for_link(p).and_then(|_| fsx::make_link(p, l.kind, &t)).map_err(|er| {
                    // ERROR_PRIVILEGE_NOT_HELD
                    if cfg!(windows) && er.raw_os_error() == Some(1314) {
                        privilege = true;
                    }
                    er.to_string()
                })
            });
            match made {
                Ok(()) => made_links += 1,
                Err(why) => {
                    say!("sloot: link {} not made: {why}", e.path);
                    left_links += 1;
                }
            }
        }
        if privilege {
            say!("sloot: Windows makes symbolic links only for administrators, or with Developer Mode turned on (Settings, System, For developers)");
        }
    }
    if out.is_some() && left_links > 0 {
        say!("sloot: {left_links} of {} links were not made", made_links + left_links);
    }
    if skipped > 0 {
        say!("sloot: {skipped} files were already there and were left as they are");
    }
    // folders last (deepest first): writing their contents changed their times
    for (p, e) in dirs.iter().rev() {
        fsx::set_times(p, fsx::time_of(e.mtime_ms, e.mtime_ns), fsx::time_of(e.ctime_ms, e.ctime_ns), fsx::time_of(e.atime_ms, e.atime_ns), true);
        finish_meta(ix, p, e, how.acl);
    }
    if !lost.is_empty() || !unwritten.is_empty() {
        return Err(lost_message(&lost, &unwritten, nf, out.is_some()));
    }
    Ok((nf + made_links, nd, bytes))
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
        (Some(a), Some(b)) => fsx::fold_case(&a.to_string_lossy()) == fsx::fold_case(&b.to_string_lossy()),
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
        say!("sloot: could not set the permissions of {}", p.display());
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
        let _one = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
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
        // one name on NTFS, though `str::to_lowercase` makes the last capital sigma a final sigma
        let g = [("\u{39f}\u{394}\u{39f}\u{3a3}", false), ("\u{3bf}\u{3b4}\u{3bf}\u{3c3}", false), ("\u{c9}", false), ("\u{e9}", false)];
        assert_eq!(disk_paths(&g, true), [g[0].0.to_string(), format!("{} (2)", g[1].0), g[2].0.to_string(), format!("{} (2)", g[3].0)]);
    }

    #[test]
    fn overlong_names_are_shortened_for_unix_limits() {
        let a = "Classes/Books/".to_string() + &"a".repeat(160) + " — Anna\u{2019}s A.pdf";
        let b = "Classes/Books/".to_string() + &"a".repeat(160) + " — Anna\u{2019}s B.pdf";
        let out = disk_paths_lim(&[("Classes", true), ("Classes/Books", true), (&a, false), (&b, false)], false, Some(143));
        assert_eq!(out[0], "Classes");
        assert_eq!(out[1], "Classes/Books");
        for p in &out[2..] {
            let name = p.rsplit('/').next().unwrap();
            assert!(name.len() <= 143, "too long: {} ({})", name.len(), name);
            assert!(name.ends_with(".pdf"), "lost extension: {name}");
        }
        assert_ne!(out[2], out[3], "shortened siblings must not collide");
        assert!(out[3].ends_with(" (2).pdf"), "expected numbered suffix: {}", out[3]);
    }

    /// A link that is not an archive path: only a target that plainly stays below the output folder is made.
    #[test]
    fn link_targets_that_may_leave_are_refused() {
        let root = Path::new("/out");
        let go = |at: &str, t: &str| {
            let l = fsx::Link { kind: fsx::SYMLINK_DIR, target: t.to_string(), inside: false };
            link_target(&l, at, root, "", LinkPolicy::Inside)
        };
        for (at, t) in [("a/x", "../b"), ("a/b/x", "../../c/d"), ("x", "b/c"), ("a/x", "./b"), ("a/up", "..")] {
            assert_eq!(go(at, t).as_deref(), Ok(t), "{at} to {t}");
        }
        // `up/../..`: `up` may be a link to `..` (made by the same archive), so it is outside, though counting the
        // names says it is not; and names Windows may read as `..`
        for (at, t) in [("a/escape", "up/../../etc/passwd"), ("x", "../y"), ("a/x", "b/../c"), ("a/b/x", "../c/../d"), ("a/x", "..."), ("a/x", ".. /y"), ("x", "/etc"), ("x", "C:/x"), ("a/x", "b\\..\\..\\c")] {
            assert!(go(at, t).is_err(), "{at} to {t} was made");
        }
        let l = fsx::Link { kind: fsx::SYMLINK_DIR, target: "up/../../etc".to_string(), inside: false };
        assert!(link_target(&l, "a/escape", root, "", LinkPolicy::All).is_ok(), "--links=all makes it");
    }

    /// A link or junction already in the output folder is never written through.
    #[test]
    fn a_link_on_the_way_is_found() {
        let d = std::env::temp_dir().join(format!("sloot-onway-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (out, away) = (d.join("out"), d.join("away"));
        std::fs::create_dir_all(out.join("real")).unwrap();
        std::fs::create_dir_all(&away).unwrap();
        let to = fsx::plain_target(&std::fs::canonicalize(&away).unwrap()).unwrap().replace('\\', "/");
        fsx::make_link(&out.join("lnk"), if cfg!(windows) { fsx::JUNCTION } else { fsx::SYMLINK_DIR }, &to).unwrap();
        let mut real = std::collections::HashSet::new();
        assert_eq!(link_on_way(&out, &out.join("lnk").join("f.txt"), false, &mut real), Some(out.join("lnk")));
        assert_eq!(link_on_way(&out, &out.join("lnk").join("a").join("f.txt"), false, &mut real), Some(out.join("lnk")));
        // a folder entry at the link itself; a file or link there is replaced instead
        assert_eq!(link_on_way(&out, &out.join("lnk"), true, &mut real), Some(out.join("lnk")));
        assert_eq!(link_on_way(&out, &out.join("lnk"), false, &mut real), None);
        assert_eq!(link_on_way(&out, &out.join("real").join("f.txt"), false, &mut real), None);
        assert_eq!(link_on_way(&out, &out.join("new").join("deeper").join("f.txt"), false, &mut real), None);
        assert!(real.contains(&out.join("real")));
        std::fs::remove_dir(out.join("lnk")).or_else(|_| std::fs::remove_file(out.join("lnk"))).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
