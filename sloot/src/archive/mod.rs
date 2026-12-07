//! Multi-file archive, format version 2: folders, cross-file deduplication, independent blocks, index at the end.
//!
//! ```text
//! "SLT" 2
//! record *            data blocks; a record is one stream: method params raw_len crc32 comp_len payload
//! index
//! index_pos:u64le  index_len:u64le  crc32(those 16 bytes):u32le  "SLTE"        footer (24 bytes)
//! ```
//! Index, always packed with Brotli whatever the profile (`raw_len crc32 brotli`), so that opening an archive does
//! not take longer the harder its data was compressed:
//! ```text
//! nblocks  { pos  len  raw_len  id:8  method (length + bytes) }   records, positions from the "SLT" magic
//! nentries { kind(0 file, 1 folder)  path  size  mtime_ms  attrs  crc32(file):u32le
//!            recipe (length + bytes)  nextents { block  offset  len } }    the units, concatenated
//! nchunks  { hash:6 bytes  block  offset  len }                deduplication table (for later additions; a hit
//!                                                              is checked against the data, so 48 bits are enough)
//! ```
//! After the chunk table the index may carry tagged extensions (`tag len bytes`, unknown tags are skipped):
//! 1 archive comment, 2 creation time per entry, 3 security descriptors (distinct values + one reference per
//! entry), 4 the OS the attributes come from (0 Windows, 1 Unix), 5 made with a speed profile, 6 the settings header
//! the file starts with (compared on every read, so a changed header is noticed).
//!
//! Encrypted archives (`crypt.rs`): every record is sealed, and the footer ends in "SLTK" instead of "SLTE". A
//! block's random `id` is part of what its record is sealed with, so records cannot change places. The index is an
//! envelope: `params [listing] sealed(index)`, where the listing (names, sizes, times, block map and methods; no
//! checksums, chunk hashes, permissions or recipes) is present only when file names are left readable. A recovery
//! record (`recovery.rs`) may follow the footer; it is cut off before the archive is read.
//!
//! Paths are relative, `/`-separated, and always carry their folders; folders are entries of their own, so empty
//! ones survive. Everything a reader needs is reachable from the footer.
//!
//! A file holds exactly one index. A change writes a whole new file next to the old one (for an addition: the old
//! records as they are, the new ones, a new index) and renames it over the old, so a change that is cut short leaves
//! the archive as it was, and there is no earlier state inside the file to cut it back to. New files are
//! deduplicated against the blocks already in the archive through the chunk table (a hit is verified against the
//! decoded block). Blocks that no entry refers to any more stay until `compact` rewrites the archive without them.
//!
//! Before any compression the whole file set is unwrapped and deduplicated:
//! 1. A file that is not text is run through the format scanner (`precomp::find`): deflate streams (zip, docx, PDF,
//!    PNG, gzip) are inflated, JPEG / MP3 / WAV / executable code are split off as typed parts. The file becomes a
//!    few *units*: its skeleton (bytes outside the parts), the rebuild information, the plain data, and one unit per
//!    typed part. The entry's `recipe` says how to put them back (empty recipe: the unit is the file).
//! 2. Every unit is cut into content-defined chunks and a chunk that occurred before becomes a reference:
//!    identical files, the same member inside two containers, a picture that is also embedded in a document,
//!    repeated regions - stored once. Typed parts are deduplicated whole or not at all.
//! 3. What is left of each unit (its residual) goes into a block. Units of one kind and extension share a block
//!    (solid, up to `block_mb` MB: text files, document skeletons, document contents); typed parts and binaries stand
//!    alone because their models work on whole streams.
//!
//! Files that can be computed from another file of the set (git pack indexes from their pack, `derive/git.rs`)
//! get recipe `[3] kind path_len:var path` and no data; they are rebuilt after the file they come from, and an
//! update or removal that would take that file away while keeping them is refused.

use crate::container::{brotli_pack, brotli_unpack, crc32, de_stream, decode_stream, encode_stream_h, put_var, ser_stream, texty, Rd, Stream, MAGIC, MAX_DEPTH};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::UNIX_EPOCH;

pub mod cli;
pub mod crypt;
mod fastblock;
pub mod recovery;
pub mod sysmeta;
mod pool;
mod unwrap;
mod read;
use pool::*;
pub(crate) use pool::{block_mem, jobs_for, lease, light_budget, mem_budget, mem_half, pool_used, member_mem, gang_members, gang_stream_mem, par_map, par_map_mem, set_lease, with_extra, with_model_mem};
use unwrap::*;
use read::*;
pub(crate) use read::record_check;
pub use read::{crypt_params, extract, index_pos, read_index, read_listing, set_source, test, trailing};

use crypt::Key;

pub const FORMAT_VERSION: u8 = 2;
const END: &[u8; 4] = b"SLTE";
const END_SEALED: &[u8; 4] = b"SLTK";
const AAD_INDEX: &[u8] = b"sloot index";
/// Brotli quality of the index: within a few percent of the best, and many times faster.
const INDEX_QUALITY: u32 = 9;
#[cfg(windows)]
const HOST: u8 = 0;
#[cfg(not(windows))]
const HOST: u8 = 1;
const FOOTER: usize = 24;
const HASH_STORED: usize = 6;

/// A chunk hash as the index keeps it.
fn short(h: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o[..HASH_STORED].copy_from_slice(&h[..HASH_STORED]);
    o
}

// content-defined chunking: a cut where the rolling hash has its low bits clear, at least CMIN after the last
const CMIN: usize = 8 << 10;
const CBITS: u32 = 15; // a cut every 2^15 bytes on average past the minimum
const CMAX: usize = 128 << 10;

#[derive(Clone)]
pub struct Entry {
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub mtime_ms: u64,
    pub attrs: u64,
    pub ctime_ms: u64,
    pub sd: u64, // security descriptor: 0 none, else 1 + index into `Index::sds`
    pub crc: u32,
    pub recipe: Vec<u8>,               // how the file is rebuilt from its units (empty: it is the unit)
    pub extents: Vec<(u64, u64, u64)>, // block, offset, len
}

/// A data block.
#[derive(Clone)]
pub struct Block {
    pub pos: u64, // of its record, from the "SLT" magic
    pub len: u64, // of the record
    pub raw: u64, // bytes of data in it
    pub id: [u8; 8], // random in an encrypted archive: the record is sealed with it
    pub method: String,
}

pub struct Index {
    pub blocks: Vec<Block>,
    pub entries: Vec<Entry>,
    pub chunks: Vec<([u8; 16], u64, u64, u64)>, // hash, block, offset, len
    pub comment: String,
    pub sds: Vec<Vec<u8>>,
    pub host: u8,
    pub light: bool, // made with a speed profile: blocks are cheap to decode, so all cores are used
    /// The settings header the archive file starts with.
    pub settings: Vec<u8>,
}

/// How an archive is written: what to store and how to protect it.
#[derive(Default)]
pub struct Options<'a> {
    pub comment: Option<String>, // None: keep the old one
    pub acl: bool,               // store security descriptors
    pub key: Option<&'a Key>,
}

/// SHA-256, shortened: a chunk of the same run is taken as a duplicate on its hash and length alone, so the hash
/// must not be one that data can be built to fool.
fn hash128(d: &[u8]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    Sha256::digest(d)[..16].try_into().unwrap()
}

fn gear() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut s = 0x243F_6A88_85A3_08D3u64;
    for v in t.iter_mut() {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        *v = z ^ (z >> 31);
    }
    t
}

/// Chunk boundaries (end offsets) of `d`.
fn cuts(d: &[u8], g: &[u64; 256]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < d.len() {
        let end = (start + CMAX).min(d.len());
        let mut cut = end;
        if end - start > CMIN {
            let mut h = 0u64;
            // the hash covers the last 64 bytes: warm up just before the first allowed cut
            for i in start + CMIN - 64..end {
                h = (h << 1).wrapping_add(g[d[i] as usize]);
                if i >= start + CMIN && h >> (64 - CBITS) == 0 {
                    cut = i + 1;
                    break;
                }
            }
        }
        out.push(cut);
        start = cut;
    }
    out
}

fn meta(md: &std::fs::Metadata) -> (u64, u64) {
    let mtime = md.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64).unwrap_or(0);
    #[cfg(windows)]
    let attrs = {
        use std::os::windows::fs::MetadataExt;
        md.file_attributes() as u64
    };
    #[cfg(unix)]
    let attrs = {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() as u64
    };
    (mtime, attrs)
}

/// How archive paths are compared when one would replace the other: without regard to case on Windows, exactly
/// elsewhere (`Makefile` and `makefile` are two files on Linux).
fn name_key(p: &str) -> String {
    if cfg!(windows) { p.to_ascii_lowercase() } else { p.to_string() }
}

/// Everything under `p`, as (archive path, disk path, is folder), folders before their contents, names sorted.
/// A path in `skip` (a file or a whole folder, as `std::fs::canonicalize` writes it) is left out.
fn walk(p: &Path, rel: &str, skip: &std::collections::HashSet<PathBuf>, out: &mut Vec<(String, PathBuf, bool)>) -> Result<(), String> {
    if skip.contains(p) {
        return Ok(());
    }
    let md = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", shown(p)))?;
    if md.file_type().is_symlink() {
        eprintln!("sloot: skipping link {}", shown(p));
        return Ok(());
    }
    if md.is_dir() {
        out.push((rel.to_string(), p.to_path_buf(), true));
        // (a name that cannot be read is an error: it was left out of the archive without a word)
        let list = std::fs::read_dir(p).and_then(|rd| rd.map(|e| e.map(|e| e.file_name())).collect::<std::io::Result<Vec<_>>>());
        let mut names = list.map_err(|e| format!("{}: {e}", shown(p)))?;
        names.sort();
        // a name that is not valid text (possible on both systems) is stored with the bad parts replaced
        // (compared as the archive compares paths: without case on Windows)
        let mut taken: std::collections::HashSet<String> = names.iter().filter_map(|n| n.to_str().map(name_key)).collect();
        for n in names {
            let s = match n.to_str() {
                Some(s) => s.to_string(),
                None => {
                    let s = unused_name(n.to_string_lossy().into_owned(), &mut taken);
                    eprintln!("sloot: {}: the name is not valid text; stored as {s}", shown(&p.join(&n)));
                    s
                }
            };
            walk(&p.join(&n), &format!("{rel}/{s}"), skip, out)?;
        }
    } else if md.is_file() {
        out.push((rel.to_string(), p.to_path_buf(), false));
    } else {
        // pipes, sockets and devices (Unix): reading one waits for ever or fails the whole archive
        eprintln!("sloot: skipping {} (not a regular file)", shown(p));
    }
    Ok(())
}

/// `name`, or `name (2)` and so on: the first not in `taken`, which it is added to.
fn unused_name(name: String, taken: &mut std::collections::HashSet<String>) -> String {
    // " (2)" goes before the extension, as when unpacking (`disk_paths`)
    let dot = name.rfind('.').filter(|&k| k > 0).unwrap_or(name.len());
    let mut s = name.clone();
    let mut k = 1;
    while !taken.insert(name_key(&s)) {
        k += 1;
        s = format!("{} ({k}){}", &name[..dot], &name[dot..]);
    }
    s
}

fn ext_of(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or("");
    match name.rfind('.') {
        Some(i) if i > 0 && name.len() - i <= 9 => name[i + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn ser_index(ix: &Index) -> Vec<u8> {
    let mut o = Vec::new();
    put_var(&mut o, ix.blocks.len() as u64);
    for b in &ix.blocks {
        put_var(&mut o, b.pos);
        put_var(&mut o, b.len);
        put_var(&mut o, b.raw);
        o.extend_from_slice(&b.id);
        put_var(&mut o, b.method.len() as u64);
        o.extend_from_slice(b.method.as_bytes());
    }
    put_var(&mut o, ix.entries.len() as u64);
    for e in &ix.entries {
        put_var(&mut o, e.dir as u64);
        put_var(&mut o, e.path.len() as u64);
        o.extend_from_slice(e.path.as_bytes());
        put_var(&mut o, e.size);
        put_var(&mut o, e.mtime_ms);
        put_var(&mut o, e.attrs);
        o.extend_from_slice(&e.crc.to_le_bytes());
        put_var(&mut o, e.recipe.len() as u64);
        o.extend_from_slice(&e.recipe);
        put_var(&mut o, e.extents.len() as u64);
        for &(b, f, l) in &e.extents {
            put_var(&mut o, b);
            put_var(&mut o, f);
            put_var(&mut o, l);
        }
    }
    put_var(&mut o, ix.chunks.len() as u64);
    for (h, b, f, l) in &ix.chunks {
        o.extend_from_slice(&h[..HASH_STORED]);
        put_var(&mut o, *b);
        put_var(&mut o, *f);
        put_var(&mut o, *l);
    }
    let mut ext = |tag: u64, v: Vec<u8>| {
        put_var(&mut o, tag);
        put_var(&mut o, v.len() as u64);
        o.extend_from_slice(&v);
    };
    if !ix.comment.is_empty() {
        ext(1, ix.comment.as_bytes().to_vec());
    }
    if ix.entries.iter().any(|e| e.ctime_ms != 0) {
        let mut v = Vec::new();
        for e in &ix.entries {
            put_var(&mut v, e.ctime_ms);
        }
        ext(2, v);
    }
    if !ix.sds.is_empty() {
        let mut v = Vec::new();
        put_var(&mut v, ix.sds.len() as u64);
        for d in &ix.sds {
            put_var(&mut v, d.len() as u64);
            v.extend_from_slice(d);
        }
        for e in &ix.entries {
            put_var(&mut v, e.sd);
        }
        ext(3, v);
    }
    ext(4, vec![ix.host]);
    if ix.light {
        ext(5, vec![1]);
    }
    if !ix.settings.is_empty() {
        ext(6, ix.settings.clone());
    }
    o
}

fn de_index(b: &[u8]) -> Result<Index, String> {
    let mut r = Rd::new(b);
    let nb = r.var()? as usize;
    let mut blocks = Vec::with_capacity(nb.min(1 << 20));
    for _ in 0..nb {
        let (pos, len, raw) = (r.var()?, r.var()?, r.var()?);
        let id = r.bytes(8)?.try_into().unwrap();
        let ml = r.var()? as usize;
        let method = String::from_utf8_lossy(r.bytes(ml)?).into_owned();
        blocks.push(Block { pos, len, raw, id, method });
    }
    let ne = r.var()? as usize;
    let mut entries = Vec::with_capacity(ne.min(1 << 20));
    for _ in 0..ne {
        let dir = r.var()? != 0;
        let pl = r.var()? as usize;
        let path = String::from_utf8(r.bytes(pl)?.to_vec()).map_err(|_| "bad path in archive")?;
        let (size, mtime_ms, attrs, crc) = (r.var()?, r.var()?, r.var()?, r.u32()?);
        let rl = r.var()? as usize;
        let recipe = r.bytes(rl)?.to_vec();
        let nx = r.var()? as usize;
        let mut extents = Vec::with_capacity(nx.min(1 << 20));
        for _ in 0..nx {
            extents.push((r.var()?, r.var()?, r.var()?));
        }
        entries.push(Entry { path, dir, size, mtime_ms, attrs, ctime_ms: 0, sd: 0, crc, recipe, extents });
    }
    let nc = r.var()? as usize;
    let mut chunks = Vec::with_capacity(nc.min(1 << 20));
    for _ in 0..nc {
        let mut h = [0u8; 16];
        h[..HASH_STORED].copy_from_slice(r.bytes(HASH_STORED)?);
        chunks.push((h, r.var()?, r.var()?, r.var()?));
    }
    let mut ix = Index { blocks, entries, chunks, comment: String::new(), sds: Vec::new(), host: HOST, light: false, settings: Vec::new() };
    while !r.done() {
        let tag = r.var()?;
        let n = r.var()? as usize;
        let mut x = Rd::new(r.bytes(n)?);
        match tag {
            1 => ix.comment = String::from_utf8_lossy(x.bytes(n)?).into_owned(),
            2 => {
                for e in ix.entries.iter_mut() {
                    e.ctime_ms = x.var()?;
                }
            }
            3 => {
                let k = x.var()? as usize;
                for _ in 0..k {
                    let l = x.var()? as usize;
                    ix.sds.push(x.bytes(l)?.to_vec());
                }
                for e in ix.entries.iter_mut() {
                    e.sd = x.var()?;
                    if e.sd > k as u64 {
                        return Err("bad security descriptor reference in archive".into());
                    }
                }
            }
            4 => ix.host = x.bytes(1)?[0],
            5 => ix.light = x.bytes(1)?[0] != 0,
            6 => ix.settings = x.bytes(n)?.to_vec(),
            _ => {}
        }
    }
    Ok(ix)
}

/// `ix` as the index record holds it.
fn pack_index(ix: &Index) -> Vec<u8> {
    let d = ser_index(ix);
    let mut o = Vec::new();
    put_var(&mut o, d.len() as u64);
    o.extend_from_slice(&crc32(&d).to_le_bytes());
    // (not a part of the job the progress display counts)
    o.extend_from_slice(&crate::progress::quiet(|| brotli_pack(&d, INDEX_QUALITY)));
    o
}

fn unpack_index(b: &[u8]) -> Result<Index, String> {
    let mut r = Rd::new(b);
    let n = r.var()?;
    // 1 GB of index is far past any real archive
    if n > 1 << 30 {
        return Err("corrupt index in archive".into());
    }
    let crc = r.u32()?;
    let d = crate::progress::quiet(|| brotli_unpack(r.bytes(r.rest())?, n as usize))?;
    if crc32(&d) != crc {
        return Err("the archive's file list is damaged".into());
    }
    de_index(&d)
}

/// What an archive with readable names shows without the password: names, sizes, times, the block map (packed
/// sizes) and block methods; no checksums (they would show whether a known file is inside), block ids, chunk hashes,
/// permissions or rebuild recipes (only whether a file is derived).
fn listing_of(ix: &Index) -> Index {
    let entries = ix
        .entries
        .iter()
        .map(|e| Entry {
            path: e.path.clone(),
            dir: e.dir,
            size: e.size,
            mtime_ms: e.mtime_ms,
            attrs: e.attrs,
            ctime_ms: e.ctime_ms,
            sd: 0,
            crc: 0,
            recipe: if e.recipe.first() == Some(&3) { vec![3] } else { Vec::new() },
            extents: e.extents.clone(),
        })
        .collect();
    let blocks = ix.blocks.iter().map(|b| Block { id: [0; 8], method: b.method.clone(), ..*b }).collect();
    Index { blocks, entries, chunks: Vec::new(), comment: ix.comment.clone(), sds: Vec::new(), host: ix.host, light: ix.light, settings: Vec::new() }
}

/// The coding method of a block: its main leaf methods, biggest first, at most three.
pub fn method_of(rec: &Stream) -> String {
    let mut out = Vec::new();
    if crate::container::leaves(rec, "", &mut out).is_err() {
        return "?".into();
    }
    out.sort_by(|a, b| b.3.cmp(&a.3));
    let mut names: Vec<String> = Vec::new();
    for (_, n, _, _) in out {
        if n != "seg-table" && !names.contains(&n) {
            names.push(n);
        }
    }
    // a stored leaf next to a real method is only a small piece left as it was
    if names.len() > 1 {
        names.retain(|n| n != "stored");
    }
    if names.is_empty() { "stored".into() } else { names.into_iter().take(3).collect::<Vec<_>>().join("+") }
}

pub struct Stats {
    pub files: usize,
    pub folders: usize,
    pub raw: u64,
    pub dup: u64, // bytes replaced by references
    pub blocks: usize,
}

/// A piece of a file that is compressed as one kind of data.
struct Unit {
    data: Vec<u8>,
    key: Option<String>,     // units with the same key may share a block
    depth: u32,              // format-scan depth the block is coded at
    hint: Option<(u32, u8)>, // typed part (image geometry, JPEG, code, ...): coded alone, deduplicated whole
    user: u64,               // bytes of the file as stored that it stands for (the live ratio only)
}

/// An archive being added to: its current index, where the new records go (`len`: the old index's position, from the
/// "SLT" magic) and a way to read a record (from memory, or from the file on disk when written in batches).
pub struct Old<'a> {
    pub ix: Index,
    pub len: usize,
    pub fetch: &'a dyn Fn(u64, u64) -> Result<Vec<u8>, String>,
}

/// A disk path for messages: without the `\\?\` prefix the inputs get on Windows (they are made absolute that way so
/// long paths work), which people do not write.
pub(crate) fn shown(p: &Path) -> String {
    let s = p.display().to_string();
    match (s.strip_prefix(r"\\?\UNC\"), s.strip_prefix(r"\\?\")) {
        (Some(r), _) => format!(r"\\{r}"),
        (None, Some(r)) => r.to_string(),
        _ => s,
    }
}

/// Every entry below the inputs: (archive path, disk path, is folder), folders before their contents.
#[cfg(test)]
pub fn listing(inputs: &[PathBuf]) -> Result<Vec<(String, PathBuf, bool)>, String> {
    listing_without(inputs, &[])
}

/// `listing` without the files and folders in `skip` (and everything below a folder in it). A path that does not
/// exist is not an error: there is nothing to leave out.
pub fn listing_without(inputs: &[PathBuf], skip: &[PathBuf]) -> Result<Vec<(String, PathBuf, bool)>, String> {
    let skip: std::collections::HashSet<PathBuf> = skip.iter().filter_map(|p| std::fs::canonicalize(p).ok()).collect();
    let mut list = Vec::new();
    for p in inputs {
        let p = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or_else(|| format!("{}: cannot name this path in an archive", p.display()))?;
        // (on a thread of its own with a large stack: `walk` goes one call deeper per folder level, and a tree 2000
        // levels deep overflowed the main thread's 1 MB; Windows allows paths of 32767 characters, some 16000 levels.
        // The stack is reserved, not used, until needed)
        std::thread::scope(|sc| {
            std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(sc, || walk(&p, &name, &skip, &mut list)).map_err(|e| e.to_string())?.join().map_err(|_| "internal error: the folder walk failed".to_string())?
        })?;
    }
    let mut seen = std::collections::HashSet::new();
    for (rel, _, _) in &list {
        if !seen.insert(name_key(rel)) {
            return Err(format!("{rel}: two inputs with the same archive path"));
        }
    }
    Ok(list)
}

/// A whole new archive of `list`; or, with `old`, the records and index that go after its first `old.len` bytes.
/// Also returns the new index.
pub fn create_list(list: &[(String, PathBuf, bool)], old: Option<Old>, opt: &Options) -> Result<(Vec<u8>, Stats, Index), String> {
    let key = opt.key;
    let (old_ix, old_len, fetch) = match old {
        Some(o) => (Some(o.ix), o.len, Some(o.fetch)),
        None => (None, 0, None),
    };
    let prep = {
        let block = |b: u64| -> Option<Vec<u8>> {
            let (ix, fetch) = (old_ix.as_ref()?, fetch?);
            let blk = ix.blocks.get(b as usize)?;
            fetch(blk.pos, blk.len).and_then(|raw| open_record(&raw, &blk.id, key)).and_then(|s| decode_retry(&s)).ok()
        };
        let prior = old_ix.as_ref().map(|ix| Prior::of(ix, Box::new(block)));
        prepare(list, prior.as_ref(), opt)?
    };
    let streams = code(&prep, &|| {});
    let (mut o, st, ix) = assemble(prep, streams, old_ix, old_len, opt)?;
    finish(&mut o, old_len, &ix, key);
    Ok((o, st, ix))
}

/// What a new batch is deduplicated against: the archive so far. `block(b)` gives block b's data (decoded from the
/// file, or still in memory while it is being coded).
pub struct Prior<'a> {
    pub nb0: u64,
    pub chunks: HashMap<[u8; 16], (u64, u64, u64)>,
    /// Chunks made by this run (full 128-bit hash): a match on hash and length is taken without decoding the block
    /// to compare (exp 174: on high, decoding an earlier batch's block stalled the next batch on one core).
    /// Chunks of an archive being added to only have their stored 48 bits, so those are still compared.
    pub trusted: HashMap<[u8; 16], (u64, u64, u64)>,
    pub sds: Vec<Vec<u8>>,
    pub block: Box<dyn Fn(u64) -> Option<Vec<u8>> + 'a>,
}

impl<'a> Prior<'a> {
    /// (Keys as the index stores them: an index still in memory holds full hashes, and the lookups use the short
    /// form; before exp 174 a batch never matched the batch before it.)
    pub fn of(ix: &Index, block: Box<dyn Fn(u64) -> Option<Vec<u8>> + 'a>) -> Prior<'a> {
        // an index read from a file holds short hashes (zeros past the stored bytes); one built in this run the full ones
        let trusted = ix.chunks.iter().filter(|c| c.0[HASH_STORED..].iter().any(|&x| x != 0)).map(|&(h, b, f, l)| (h, (b, f, l))).collect();
        Prior { nb0: ix.blocks.len() as u64, chunks: ix.chunks.iter().map(|&(h, b, f, l)| (short(&h), (b, f, l))).collect(), trusted, sds: ix.sds.clone(), block }
    }

    /// Nothing written yet.
    pub fn empty() -> Prior<'a> {
        Prior { nb0: 0, chunks: HashMap::new(), trusted: HashMap::new(), sds: Vec::new(), block: Box::new(|_| None) }
    }

    /// This plus batch `p` (still being coded: its blocks numbered from `nb0`), with `block` reaching both.
    pub fn with(mut self, p: &Prep, block: Box<dyn Fn(u64) -> Option<Vec<u8>> + 'a>) -> Prior<'a> {
        for &(h, b, f, l) in &p.chunks {
            self.chunks.entry(short(&h)).or_insert((b, f, l));
            self.trusted.entry(h).or_insert((b, f, l));
        }
        self.nb0 += p.raws.len() as u64;
        self.sds = p.sds.clone();
        self.block = block;
        self
    }
}

/// A batch read, unwrapped, deduplicated and cut into blocks, not yet coded.
pub struct Prep {
    entries: Vec<Entry>,
    pub raws: Vec<(Vec<u8>, u32, Option<(u32, u8)>)>,
    buser: Vec<f64>,
    chunks: Vec<([u8; 16], u64, u64, u64)>,
    sds: Vec<Vec<u8>>,
    raw: u64,
    dup: u64,
    pub next_rest: Option<u64>,
}

impl Prep {
    /// Block `b` (archive numbering, from `nb0`) of this batch, uncoded.
    pub fn block(&self, nb0: u64, b: u64) -> Option<Vec<u8>> {
        self.raws.get(b.checked_sub(nb0)? as usize).map(|r| r.0.clone())
    }
}

/// Read and prepare a batch (everything before coding).
pub fn prepare(list: &[(String, PathBuf, bool)], prior: Option<&Prior>, opt: &Options) -> Result<Prep, String> {
    let nb0 = prior.map_or(0, |p| p.nb0);
    let empty = HashMap::new();
    let old_chunks: &HashMap<[u8; 16], (u64, u64, u64)> = prior.map_or(&empty, |p| &p.chunks);
    let mut old_cache: HashMap<u64, Option<Vec<u8>>> = HashMap::new();
    crate::progress::phase("reading files");
    crate::progress::phase_total(list.len() as u64, true);
    let mut entries = Vec::with_capacity(list.len());
    let mut data: Vec<Vec<u8>> = Vec::with_capacity(list.len());
    // security descriptors: the old archive's first, so references stay valid when the indexes are merged
    let mut sds: Vec<Vec<u8>> = prior.map(|p| p.sds.clone()).unwrap_or_default();
    // files are read 8 at a time (exp 174): one at a time, a folder of downloads read at a crawl (each open waits for
    // the virus scanner, or the disk) while every core sat idle; results stay in list order
    let read: Vec<Result<(std::fs::Metadata, Vec<u8>, u32, Option<Vec<u8>>), String>> = par_map(list.len(), 8, |i| {
        let (rel, disk, dir) = &list[i];
        crate::progress::item(rel);
        crate::progress::phase_add(1);
        let md = std::fs::metadata(disk).map_err(|e| format!("{}: {e}", shown(disk)))?;
        let d = if *dir { Vec::new() } else { std::fs::read(disk).map_err(|e| format!("{}: {e}", shown(disk)))? };
        let c = crc32(&d);
        let sec = if opt.acl { sysmeta::security(disk) } else { None };
        Ok((md, d, c, sec))
    });
    for ((rel, _, dir), r) in list.iter().zip(read) {
        let (md, d, crc, sec) = r?;
        let (mtime_ms, attrs) = meta(&md);
        let sd = if opt.acl {
            match sec {
                Some(v) => match sds.iter().position(|x| *x == v) {
                    Some(k) => k as u64 + 1,
                    None => {
                        sds.push(v);
                        sds.len() as u64
                    }
                },
                None => 0,
            }
        } else {
            0
        };
        let ctime_ms = sysmeta::created_ms(&md);
        entries.push(Entry { path: rel.clone(), dir: *dir, size: d.len() as u64, mtime_ms, attrs, ctime_ms, sd, crc, recipe: Vec::new(), extents: Vec::new() });
        data.push(d);
    }
    let raw: u64 = data.iter().map(|d| d.len() as u64).sum();
    // unwrapping, hashing and chunking run on the light engines' worker count (exp 180): the main model's
    // memory-limited block count (3) left them 4 workers, so under ultra / max a minute of unwrapping dev ran on ~4-9 cores
    let wide = jobs_for(true).max(4);

    // --- identical files: only the first is processed
    let fh: Vec<[u8; 16]> = par_map(data.len(), wide, |i| hash128(&data[i]));
    let mut first: HashMap<[u8; 16], usize> = HashMap::new();
    let twin: Vec<Option<usize>> = (0..data.len())
        .map(|i| {
            if data[i].is_empty() {
                return None;
            }
            match first.get(&fh[i]) {
                Some(&j) if data[j] == data[i] => Some(j),
                Some(_) => None,
                None => {
                    first.insert(fh[i], i);
                    None
                }
            }
        })
        .collect();
    let mut dup: u64 = (0..data.len()).filter(|&i| twin[i].is_some()).map(|i| data[i].len() as u64).sum();
    // --- files computed from another file of the set: no data at all
    let cross = cross_derive(&entries, &data, &twin);
    dup += (0..data.len()).filter(|&i| cross[i].is_some()).map(|i| data[i].len() as u64).sum::<u64>();

    // --- unwrap: every file becomes units
    crate::progress::scan_total(data.iter().enumerate().filter(|(i, _)| twin[*i].is_none() && cross[*i].is_none()).map(|(_, d)| d.len() as u64).sum());
    crate::progress::phase("unwrapping formats");
    let exts: Vec<String> = entries.iter().map(|e| ext_of(&e.path)).collect();
    // the costliest files first (exp 180): in name order one late FLAC / PNG kept a single core busy for seconds
    // after everything else was unwrapped (high, dev: 2.5 s idle; ultra, tiny: 10 s). Cost per byte: audio runs an
    // LMS cascade (and is checked by rebuilding it), PNG / PDF / office files inflate and re-deflate. Results stay
    // in file order (the archive does not change).
    let cost = |i: usize| -> u64 {
        let w = match exts[i].as_str() {
            "flac" | "wav" => 16,
            "png" | "pdf" | "docx" | "xlsx" | "pptx" | "odt" | "zip" | "jar" | "apk" | "epub" | "gz" | "tgz" => 4,
            _ => 1,
        };
        data[i].len() as u64 * w
    };
    let mut uorder: Vec<usize> = (0..data.len()).collect();
    uorder.sort_by_key(|&i| std::cmp::Reverse(cost(i)));
    crate::precomp::remember_rebuilds(); // (exp 228: for the check below)
    let exploded_o: Vec<(Vec<u8>, Vec<Unit>)> = par_map(data.len(), wide, |k| {
        let i = uorder[k];
        if twin[i].is_some() {
            return (Vec::new(), Vec::new());
        }
        if let Some(r) = &cross[i] {
            return (r.clone(), Vec::new());
        }
        let check = |recipe: &[u8], units: &[Unit]| {
            let parts: Vec<&[u8]> = units.iter().map(|u| &u.data[..]).collect();
            implode_check(&parts, recipe, &data[i])
        };
        let _busy = crate::progress::item_active(&entries[i].path, data[i].len() as u64);
        let (mut recipe, mut units) = explode(&data[i], &exts[i], true);
        if !recipe.is_empty() {
            crate::progress::found(&exts[i], units.iter().map(|u| u.data.len() as u64).sum());
        }
        if !recipe.is_empty() {
            // the rebuild must give the file back; if it does not, retry without the zip fields, then keep the
            // file as it is
            // (once: a file that passes is not rebuilt a second time, which for a disk image took as long again)
            let mut ok = check(&recipe, &units);
            if !ok {
                (recipe, units) = explode(&data[i], &exts[i], false);
                ok = check(&recipe, &units);
            }
            if !ok {
                eprintln!("sloot: {}: rebuild check failed, stored without unwrapping", entries[i].path);
                return (Vec::new(), vec![Unit { user: data[i].len() as u64, data: data[i].clone(), key: None, depth: MAX_DEPTH, hint: None }]);
            }
        }
        (recipe, units)
    });
    let mut exploded: Vec<(Vec<u8>, Vec<Unit>)> = (0..data.len()).map(|_| (Vec::new(), Vec::new())).collect();
    for (k, v) in exploded_o.into_iter().enumerate() {
        exploded[uorder[k]] = v;
    }
    drop(data);
    let mut units: Vec<Unit> = Vec::new();
    let mut file_units: Vec<(usize, usize)> = Vec::with_capacity(exploded.len()); // first unit, count
    for (i, (recipe, us)) in exploded.into_iter().enumerate() {
        entries[i].recipe = recipe;
        file_units.push((units.len(), us.len()));
        units.extend(us);
    }
    // bytes of the user's file per unwrapped byte of each unit: blocks are built from unwrapped units, the live
    // ratio reports against the files as the user knows them. Each unit counts the bytes it came from (an inflated
    // stream: its compressed size), not an even share: a PDF's 50 MB of images that stayed as they were, beside 16 MB
    // of text inflated from 3 MB, read "109 %" while the images were coded.
    let mut uscale = vec![1f64; units.len()];
    for (i, &(a, n)) in file_units.iter().enumerate() {
        let us = &units[a..a + n];
        let unw: usize = us.iter().map(|u| u.data.len()).sum();
        let from: u64 = us.iter().map(|u| u.user).sum();
        for (k, s) in uscale[a..a + n].iter_mut().enumerate() {
            let u = &us[k];
            *s = if from > 0 && !u.data.is_empty() {
                u.user as f64 * entries[i].size as f64 / from as f64 / u.data.len() as f64
            } else if unw > 0 {
                entries[i].size as f64 / unw as f64
            } else {
                1.0
            };
        }
    }

    // --- deduplication: every chunk that occurred before becomes a reference to its first occurrence
    crate::progress::phase("finding duplicates");
    #[derive(Clone, Copy)]
    enum Piece {
        Own(usize, usize),        // residual offset, len
        Ref(usize, usize, usize), // unit, residual offset there, len
        Old(u64, u64, u64),       // block of the existing archive, offset, len
    }
    let g = gear();
    // two passes over the units (cut points, then chunk hashes)
    crate::progress::phase_total(2 * units.iter().map(|u| u.data.len() as u64).sum::<u64>(), false);
    let all_cuts: Vec<Vec<usize>> = par_map(units.len(), wide, |u| {
        let d = &units[u].data;
        crate::progress::phase_add(d.len() as u64);
        if d.is_empty() {
            vec![]
        } else if units[u].hint.is_none() {
            cuts(d, &g)
        } else {
            vec![d.len()]
        }
    });
    let hashes: Vec<Vec<[u8; 16]>> = par_map(units.len(), wide, |u| {
        crate::progress::phase_add(units[u].data.len() as u64);
        let mut s = 0;
        all_cuts[u]
            .iter()
            .map(|&e| {
                let h = hash128(&units[u].data[s..e]);
                s = e;
                h
            })
            .collect()
    });
    let mut seen: HashMap<[u8; 16], (usize, usize, usize)> = HashMap::new(); // hash -> unit, offset, residual offset
    let mut pieces: Vec<Vec<Piece>> = Vec::with_capacity(units.len());
    let mut resid: Vec<Vec<u8>> = Vec::with_capacity(units.len());
    let mut own_chunks: Vec<([u8; 16], usize, usize, usize)> = Vec::new(); // hash, unit, residual offset, len
    // memory: a unit's data is let go as soon as it is done (moved into its residual when nothing in it repeats);
    // hits on earlier units are checked against their residuals
    for u in 0..units.len() {
        let mut ps: Vec<Piece> = Vec::new();
        let mut own: Vec<(usize, usize)> = Vec::new(); // ranges of this unit's data that stay, in order
        let mut rl = 0; // residual length so far
        let mut s = 0;
        for (&e, h) in all_cuts[u].iter().zip(&hashes[u]) {
            let c = &units[u].data[s..e];
            let hit = if c.len() >= 32 {
                seen.get(h).copied().filter(|&(j, o, ro)| if j == u { units[u].data[o..].starts_with(c) } else { resid[j][ro..].starts_with(c) })
            } else {
                None
            };
            match hit {
                Some((j, _, ro)) => {
                    dup += c.len() as u64;
                    match ps.last_mut() {
                        Some(Piece::Ref(pj, pro, pl)) if *pj == j && *pro + *pl == ro => *pl += c.len(),
                        _ => ps.push(Piece::Ref(j, ro, c.len())),
                    }
                }
                None if c.len() >= 32 && prior.and_then(|p| p.trusted.get(h)).is_some_and(|&(_, _, l)| l as usize == c.len()) => {
                    let (b, f, l) = prior.unwrap().trusted[h];
                    dup += l;
                    match ps.last_mut() {
                        Some(Piece::Old(pb, pf, pl)) if *pb == b && *pf + *pl == f => *pl += l,
                        _ => ps.push(Piece::Old(b, f, l)),
                    }
                }
                None if c.len() >= 32 && old_chunks.get(&short(h)).is_some_and(|&(b, f, l)| {
                    // a chunk the archive already holds: decode that block (once) and compare
                    let blk = old_cache.entry(b).or_insert_with(|| {
                        crate::progress::phase(&format!("checking against block {b} of the archive"));
                        prior.and_then(|p| (p.block)(b))
                    });
                    l as usize == c.len() && blk.as_ref().is_some_and(|d| d.get(f as usize..(f + l) as usize) == Some(c))
                }) =>
                {
                    let (b, f, l) = old_chunks[&short(h)];
                    dup += l;
                    match ps.last_mut() {
                        Some(Piece::Old(pb, pf, pl)) if *pb == b && *pf + *pl == f => *pl += l,
                        _ => ps.push(Piece::Old(b, f, l)),
                    }
                }
                None => {
                    seen.entry(*h).or_insert((u, s, rl));
                    own_chunks.push((*h, u, rl, c.len()));
                    match ps.last_mut() {
                        Some(Piece::Own(po, pl)) if *po + *pl == rl => *pl += c.len(),
                        _ => ps.push(Piece::Own(rl, c.len())),
                    }
                    match own.last_mut() {
                        Some((_, oe)) if *oe == s => *oe = e,
                        _ => own.push((s, e)),
                    }
                    rl += c.len();
                }
            }
            s = e;
        }
        let d = std::mem::take(&mut units[u].data);
        let rs = if own.len() == 1 && own[0] == (0, d.len()) {
            d
        } else {
            let mut rs = Vec::with_capacity(rl);
            for &(a, b) in &own {
                rs.extend_from_slice(&d[a..b]);
            }
            rs
        };
        pieces.push(ps);
        resid.push(rs);
    }
    // --- blocks: units with the same key share a block (up to the cap), the others stand alone
    let mut cap = crate::knobs::cfg().block_mb << 20;
    // main model with content-class blocks (exp 071): a shared block need not be shorter than the longest unit that
    // stands alone (that one sets the finishing time anyway), and should leave a block for every thread: a folder of
    // small files under ultra was 35 % slower with 4 MB blocks, as fast with 1 MB (and -2.0 % instead of -3.0 %)
    if !crate::knobs::cfg().light_coders() && crate::knobs::cfg().group_by_kind {
        let keyed: usize = (0..units.len()).filter(|&u| units[u].key.is_some()).map(|u| resid[u].len()).sum();
        let alone = (0..units.len()).filter(|&u| units[u].key.is_none()).map(|u| resid[u].len()).max().unwrap_or(0);
        cap = cap.min((keyed / crate::knobs::threads()).max(alone).max(1 << 20));
    }
    let mut order: Vec<usize> = (0..units.len()).filter(|&u| !resid[u].is_empty()).collect();
    // within a key: in file order; whole files of an LZ profile by extension, then name (similar files end up next
    // to each other, within reach of the LZ window)
    let mut by_name: Vec<String> = vec![String::new(); units.len()];
    if crate::knobs::cfg().lz.is_some_and(|l| l.solid_by_name) {
        for (i, e) in entries.iter().enumerate() {
            let (a, n) = file_units[i];
            for name in by_name.iter_mut().skip(a).take(n) {
                *name = format!("{}/{}", ext_of(&e.path), e.path.rsplit('/').next().unwrap_or("").to_ascii_lowercase());
            }
        }
    }
    order.sort_by(|&a, &b| (units[a].key.is_none(), &units[a].key, units[a].depth, &by_name[a], a).cmp(&(units[b].key.is_none(), &units[b].key, units[b].depth, &by_name[b], b)));
    let mut place = vec![(0u64, 0u64); units.len()]; // unit -> block, base offset
    let mut raws: Vec<(Vec<u8>, u32, Option<(u32, u8)>)> = Vec::new();
    let mut buser: Vec<f64> = Vec::new(); // per block: bytes of the user's files it holds (progress ratio only)
    let mut last: Option<usize> = None;
    for &u in &order {
        let join = match last {
            Some(l) => units[u].key.is_some() && units[l].key == units[u].key && units[l].depth == units[u].depth && raws.last().unwrap().0.len() + resid[u].len() <= cap,
            None => false,
        };
        if !join {
            raws.push((Vec::new(), units[u].depth, units[u].hint));
            buser.push(0.0);
        }
        *buser.last_mut().unwrap() += resid[u].len() as f64 * uscale[u];
        last = Some(u);
        let nb = nb0 + raws.len() as u64 - 1;
        let b = &mut raws.last_mut().unwrap().0;
        place[u] = (nb, b.len() as u64);
        if b.is_empty() {
            *b = std::mem::take(&mut resid[u]);
        } else {
            b.extend_from_slice(&resid[u]);
            resid[u] = Vec::new();
        }
    }
    drop(resid);
    for i in 0..entries.len() {
        let (a, n) = file_units[i];
        let e = &mut entries[i];
        for u in a..a + n {
            for p in &pieces[u] {
                let (b, f, l) = match *p {
                    Piece::Own(o, l) => (place[u].0, place[u].1 + o as u64, l as u64),
                    Piece::Ref(j, o, l) => (place[j].0, place[j].1 + o as u64, l as u64),
                    Piece::Old(b, f, l) => (b, f, l),
                };
                match e.extents.last_mut() {
                    Some((pb, pf, pl)) if *pb == b && *pf + *pl == f => *pl += l,
                    _ => e.extents.push((b, f, l)),
                }
            }
        }
    }
    for i in 0..entries.len() {
        if let Some(j) = twin[i] {
            entries[i].recipe = entries[j].recipe.clone();
            entries[i].extents = entries[j].extents.clone();
        }
    }
    let chunks: Vec<([u8; 16], u64, u64, u64)> = own_chunks.iter().map(|&(h, u, o, l)| (h, place[u].0, place[u].1 + o as u64, l as u64)).collect();
    drop(units);
    // duplicates are never coded, but they are part of the files: each block gets its share of them, so the live
    // ratio ends where the final one does (a folder with 112 MB of 204 MB in duplicates read "110 %")
    let counted: f64 = buser.iter().sum();
    if counted > 0.0 {
        let k = raw as f64 / counted;
        buser.iter_mut().for_each(|b| *b *= k);
    }
    Ok(Prep { entries, raws, buser, chunks, sds, raw, dup, next_rest: None })
}

/// Code a prepared batch's blocks (largest first so the long ones start early); `drained` is called once every
/// block has been started (the next batch may begin on the cores that free up). Streams in block order.
pub fn code(p: &Prep, drained: &(dyn Fn() + Sync)) -> Vec<Stream> {
    let (raws, buser) = (&p.raws, &p.buser);
    let mut big: Vec<usize> = (0..raws.len()).collect();
    big.sort_by_key(|&b| std::cmp::Reverse(raws[b].0.len()));
    let done = AtomicUsize::new(0);
    let raws_sum: u64 = raws.iter().map(|r| r.0.len() as u64).sum();
    match p.next_rest {
        Some(rest_bytes) => crate::progress::expect_part_rest(raws_sum, rest_bytes),
        None => crate::progress::expect_part(raws_sum),
    }
    crate::progress::phase(&format!("coding {} blocks", raws.len()));
    let lens: Vec<u64> = big.iter().map(|&b| raws[b].0.len() as u64).collect();
    let coded = par_blocks(crate::knobs::cfg().light_coders(), &lens, drained, |k| {
        let (d, depth, hint) = &raws[big[k]];
        crate::progress::begin_block(buser[big[k]] as u64, d.len() as u64);
        let s = encode_stream_h(d, *depth, *hint);
        crate::progress::phase(&format!("coding block {} of {}", done.fetch_add(1, Relaxed) + 1, raws.len()));
        s
    });
    let mut streams: Vec<Option<Stream>> = (0..raws.len()).map(|_| None).collect();
    for (k, s) in coded.into_iter().enumerate() {
        streams[big[k]] = Some(s);
    }
    streams.into_iter().map(|s| s.unwrap()).collect()
}

/// Lay a coded batch out after the archive so far (`old_ix`; `base`: where the records go): the records (with the
/// "SLT" magic in front when there is no archive yet) and the merged index, not yet written.
pub fn assemble(p: Prep, streams: Vec<Stream>, old_ix: Option<Index>, base: usize, opt: &Options) -> Result<(Vec<u8>, Stats, Index), String> {
    let key = opt.key;
    let Prep { mut entries, raws, mut chunks, sds, raw, dup, .. } = p;
    let mut o = Vec::new();
    if old_ix.is_none() {
        o.extend_from_slice(MAGIC);
        o.push(FORMAT_VERSION);
    }
    let mut blocks = Vec::with_capacity(raws.len());
    drop(raws);
    for s in &streams {
        let pos = o.len();
        let id = block_id(key);
        put_record(&mut o, s, key, &id);
        blocks.push(Block { pos: (base + pos) as u64, len: (o.len() - pos) as u64, raw: s.raw_len, id, method: method_of(s) });
    }
    let nblocks = blocks.len();
    let (nfiles, nfolders) = (entries.iter().filter(|e| !e.dir).count(), entries.iter().filter(|e| e.dir).count());
    let mut comment = String::new();
    let mut settings = None;
    if let Some(ix) = old_ix {
        comment = ix.comment;
        settings = Some(ix.settings);
        // the old entries stay unless a new one has their path
        let new: std::collections::HashSet<String> = entries.iter().map(|e| name_key(&e.path)).collect();
        let mut all: Vec<Entry> = ix.entries.into_iter().filter(|e| !new.contains(&name_key(&e.path))).collect();
        let n_old = all.len();
        all.append(&mut entries);
        entries = all;
        check_sources(&entries, Some((&new, n_old)))?;
        let mut b = ix.blocks;
        b.append(&mut blocks);
        blocks = b;
        let mut c = ix.chunks;
        c.append(&mut chunks);
        chunks = c;
    }
    if let Some(c) = &opt.comment {
        comment = c.clone();
    }
    let light = crate::knobs::cfg().light_coders();
    let settings = settings.unwrap_or_else(crate::knobs::prefix);
    let ix = Index { blocks, entries, chunks, comment, sds, host: HOST, light, settings };
    Ok((o, Stats { files: nfiles, folders: nfolders, raw, dup, blocks: nblocks }, ix))
}

fn block_id(key: Option<&Key>) -> [u8; 8] {
    let mut id = [0u8; 8];
    if key.is_some() {
        crypt::random(&mut id);
    }
    id
}

/// A data record: the serialized stream, sealed when the archive is encrypted.
fn put_record(o: &mut Vec<u8>, s: &Stream, key: Option<&Key>, id: &[u8; 8]) {
    match key {
        None => ser_stream(o, s),
        Some(k) => {
            let mut v = Vec::new();
            ser_stream(&mut v, s);
            o.extend_from_slice(&k.seal(&v, &crypt::block_aad(id)));
        }
    }
}

/// Append the index and the footer to `o` (which will sit at `base` in the archive).
fn finish(o: &mut Vec<u8>, base: usize, ix: &Index, key: Option<&Key>) {
    let pos = o.len();
    match key {
        None => o.extend_from_slice(&pack_index(ix)),
        Some(k) => {
            // envelope: params [listing] sealed(index); the clear part is the associated data of the seal
            let mut head = Vec::new();
            k.params.ser(&mut head);
            if k.params.names_visible {
                let list = pack_index(&listing_of(ix));
                put_var(&mut head, list.len() as u64);
                head.extend_from_slice(&list);
            }
            let sealed = k.seal(&pack_index(ix), &[AAD_INDEX, &head].concat());
            o.extend_from_slice(&head);
            o.extend_from_slice(&sealed);
        }
    }
    let len = o.len() - pos;
    let mut f = Vec::with_capacity(FOOTER);
    f.extend_from_slice(&((base + pos) as u64).to_le_bytes());
    f.extend_from_slice(&(len as u64).to_le_bytes());
    let c = crc32(&f);
    f.extend_from_slice(&c.to_le_bytes());
    f.extend_from_slice(if key.is_some() { END_SEALED } else { END });
    o.extend_from_slice(&f);
}

/// The index and footer of `ix`, to follow the archive's first `base` bytes.
pub fn index_tail(ix: &Index, base: usize, key: Option<&Key>) -> Vec<u8> {
    let mut o = Vec::new();
    finish(&mut o, base, ix, key);
    o
}

/// Take entries (a path, or a folder with everything below it) out of the index. Returns how many went.
pub fn remove(ix: &mut Index, paths: &[String]) -> Result<usize, String> {
    // (on Unix a backslash is part of a name, not a separator)
    let want: Vec<String> = paths.iter().map(|p| if cfg!(windows) { p.replace('\\', "/") } else { p.clone() }.trim_matches('/').to_string()).collect();
    let n0 = ix.entries.len();
    // a path or a folder prefix, with or without regard to case
    let hit = |p: &str, w: &str, exact: bool| {
        let (p, w) = if exact { (p.to_string(), w.to_string()) } else { (p.to_ascii_lowercase(), w.to_ascii_lowercase()) };
        p == w || (p.len() > w.len() && p.starts_with(w.as_str()) && p.as_bytes()[w.len()] == b'/')
    };
    // per pattern: exact case first; case-insensitive only if nothing matches exactly (A.txt and a.txt can coexist)
    let exact: Vec<bool> = want.iter().map(|w| ix.entries.iter().any(|e| hit(&e.path, w, true))).collect();
    ix.entries.retain(|e| !want.iter().zip(&exact).any(|(w, &x)| hit(&e.path, w, x)));
    let gone = n0 - ix.entries.len();
    if gone == 0 {
        return Err("no entry with such a path (paths are as `sloot l` prints them)".into());
    }
    check_sources(&ix.entries, None)?;
    Ok(gone)
}

/// Blocks no entry refers to: (count, bytes).
pub fn dead(ix: &Index) -> (usize, u64) {
    let mut used = vec![false; ix.blocks.len()];
    for e in &ix.entries {
        for x in &e.extents {
            if let Some(u) = used.get_mut(x.0 as usize) {
                *u = true;
            }
        }
    }
    let d: Vec<u64> = ix.blocks.iter().zip(&used).filter(|(_, &u)| !u).map(|(b, _)| b.len).collect();
    (d.len(), d.iter().sum())
}

/// The bytes of each block that some entry uses: sorted, merged (start, end) ranges.
fn used_ranges(ix: &Index) -> Result<Vec<Vec<(u64, u64)>>, String> {
    let mut used: Vec<Vec<(u64, u64)>> = vec![Vec::new(); ix.blocks.len()];
    for e in &ix.entries {
        for &(b, off, len) in &e.extents {
            let raw = ix.blocks.get(b as usize).ok_or("bad block number in archive")?.raw;
            let end = off.checked_add(len).filter(|&x| x <= raw).ok_or("extent outside its block")?;
            if len > 0 {
                used[b as usize].push((off, end));
            }
        }
    }
    for v in &mut used {
        v.sort_unstable();
        let mut m: Vec<(u64, u64)> = Vec::new();
        for &(a, b) in v.iter() {
            match m.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => m.push((a, b)),
            }
        }
        *v = m;
    }
    Ok(used)
}

/// Where byte `off` of a block is once only `ranges` are left of it (None: it is not kept).
fn moved(ranges: &[(u64, u64)], off: u64, len: u64) -> Option<u64> {
    let mut before = 0;
    for &(a, b) in ranges {
        if off >= a && off + len <= b {
            return Some(before + off - a);
        }
        before += b - a;
    }
    None
}

/// The archive without the data of removed and replaced files: blocks nothing uses are dropped, and a block that
/// is only partly used (files shared it) is decoded, cut down to what is used and coded again.
pub fn compact(b: &[u8], ix: &Index, key: Option<&Key>) -> Result<Vec<u8>, String> {
    let used = used_ranges(ix)?;
    let partial = |k: usize| !used[k].is_empty() && used[k] != [(0, ix.blocks[k].raw)];
    let lens: Vec<u64> = (0..ix.blocks.len()).map(|k| if partial(k) { ix.blocks[k].raw } else { 0 }).collect();
    let n = lens.iter().filter(|&&l| l > 0).count();
    crate::progress::expect(lens.iter().sum());
    crate::progress::expect_part(lens.iter().sum());
    if n > 0 {
        crate::progress::phase(&format!("recoding {n} shared blocks"));
    }
    let recoded: Vec<Result<Option<Stream>, String>> = par_blocks(ix.light, &lens, &|| {}, |k| {
        if !partial(k) {
            return Ok(None);
        }
        let d = decode_retry(&record(b, &ix.blocks[k], key)?)?;
        let mut kept = Vec::new();
        for &(a, e) in &used[k] {
            kept.extend_from_slice(d.get(a as usize..e as usize).ok_or("block size mismatch")?);
        }
        drop(d);
        crate::progress::begin_block(kept.len() as u64, kept.len() as u64);
        let s = encode_stream_h(&kept, 0, None);
        // the only copy of this data is about to be replaced: make sure the new one gives it back
        if crate::progress::quiet(|| decode_retry(&s))? != kept {
            return Err("internal error: a recoded block does not unpack to the same bytes".into());
        }
        Ok(Some(s))
    });
    let mut new = Index { blocks: Vec::new(), entries: ix.entries.clone(), chunks: Vec::new(), comment: ix.comment.clone(), sds: ix.sds.clone(), host: ix.host, light: ix.light, settings: ix.settings.clone() };
    let mut o = Vec::new();
    o.extend_from_slice(MAGIC);
    o.push(FORMAT_VERSION);
    let mut renum = vec![u64::MAX; ix.blocks.len()];
    for (k, s) in recoded.into_iter().enumerate() {
        let blk = &ix.blocks[k];
        let s = s?;
        if used[k].is_empty() {
            continue;
        }
        let pos = o.len() as u64;
        renum[k] = new.blocks.len() as u64;
        match s {
            None => {
                o.extend_from_slice(record_bytes(b, blk)?);
                new.blocks.push(Block { pos, ..blk.clone() });
            }
            Some(s) => {
                let id = block_id(key);
                put_record(&mut o, &s, key, &id);
                new.blocks.push(Block { pos, len: o.len() as u64 - pos, raw: s.raw_len, id, method: method_of(&s) });
            }
        }
    }
    for e in new.entries.iter_mut() {
        for x in e.extents.iter_mut().filter(|x| x.2 > 0) {
            let at = moved(&used[x.0 as usize], x.1, x.2).ok_or("internal error: used data not kept")?;
            *x = (renum[x.0 as usize], at, x.2);
        }
        e.extents.retain(|x| x.2 > 0);
    }
    new.chunks = ix.chunks.iter().filter_map(|&(h, b, off, len)| Some((h, *renum.get(b as usize)?, moved(used.get(b as usize)?, off, len)?, len))).collect();
    finish(&mut o, 0, &new, key);
    Ok(o)
}

/// The archive with another protection: the records are only decrypted / encrypted, never decoded (no
/// recompression). Blocks nothing uses are dropped on the way. `old` opens the archive as it is, `new` (None: plain)
/// seals the result. Everything else in the index is kept.
pub fn rewrite(b: &[u8], mut ix: Index, old: Option<&Key>, new: Option<&Key>) -> Result<Vec<u8>, String> {
    let used = used_ranges(&ix)?;
    let mut o = Vec::new();
    o.extend_from_slice(MAGIC);
    o.push(FORMAT_VERSION);
    let mut renum = vec![u64::MAX; ix.blocks.len()];
    let mut blocks = Vec::new();
    for (k, blk) in ix.blocks.iter().enumerate() {
        if used[k].is_empty() {
            continue;
        }
        let raw = record_bytes(b, blk)?;
        let plain: std::borrow::Cow<[u8]> = match old {
            Some(key) => key.open(raw, &crypt::block_aad(&blk.id))?.into(),
            None => raw.into(),
        };
        let id = block_id(new);
        let pos = o.len() as u64;
        match new {
            Some(key) => o.extend_from_slice(&key.seal(&plain, &crypt::block_aad(&id))),
            None => o.extend_from_slice(&plain),
        }
        renum[k] = blocks.len() as u64;
        blocks.push(Block { pos, len: o.len() as u64 - pos, id, ..blk.clone() });
    }
    for e in ix.entries.iter_mut() {
        e.extents.retain(|x| x.2 > 0);
        for x in e.extents.iter_mut() {
            x.0 = renum[x.0 as usize];
        }
    }
    ix.chunks.retain(|c| renum.get(c.1 as usize).is_some_and(|&n| n != u64::MAX));
    for c in ix.chunks.iter_mut() {
        c.1 = renum[c.1 as usize];
    }
    ix.blocks = blocks;
    finish(&mut o, 0, &ix, new);
    Ok(o)
}

/// Is this (knob prefix stripped) a version-2 archive?
pub fn is_v2(b: &[u8]) -> bool {
    b.len() >= 4 + FOOTER && &b[..3] == MAGIC && b[3] == FORMAT_VERSION
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unused_names_keep_the_extension() {
        let mut taken: std::collections::HashSet<String> = [name_key("a\u{fffd}b.txt")].into_iter().collect();
        assert_eq!(unused_name("a\u{fffd}b.txt".into(), &mut taken), "a\u{fffd}b (2).txt");
        assert_eq!(unused_name("a\u{fffd}b.txt".into(), &mut taken), "a\u{fffd}b (3).txt");
        assert_eq!(unused_name(".x\u{fffd}".into(), &mut taken), ".x\u{fffd}");
        if cfg!(windows) {
            // the same name in other case is the same name on Windows
            assert_eq!(unused_name("A\u{fffd}B.TXT".into(), &mut taken), "A\u{fffd}B (4).TXT");
        }
    }

    #[test]
    fn shown_paths_lose_the_long_path_prefix() {
        assert_eq!(shown(Path::new(r"\\?\C:\a\b.txt")), r"C:\a\b.txt");
        assert_eq!(shown(Path::new(r"\\?\UNC\srv\share\x")), r"\\srv\share\x");
        assert_eq!(shown(Path::new("rel/x")), "rel/x");
    }

    /// exp 228: the check after unwrapping takes streams rebuilt before from the file's own bytes only where their
    /// hash matches, so it still catches a file that differs inside a stream or around it.
    #[test]
    fn check_reuses_rebuilds_but_still_sees_changes() {
        use flate2::{write::ZlibEncoder, Compression};
        use std::io::Write;
        crate::precomp::remember_rebuilds();
        let text: Vec<u8> = (0..4000u32).flat_map(|i| format!("line {i} of a test text, {} ", i * 7 % 13).into_bytes()).collect();
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&text).unwrap();
        let z = z.finish().unwrap();
        let mut data = b"head of the file ".to_vec();
        let at = data.len();
        data.extend_from_slice(&z);
        data.extend_from_slice(b" and its tail");
        let (recipe, units) = explode(&data, "bin", true);
        assert!(!recipe.is_empty(), "the zlib stream is unwrapped");
        let parts: Vec<&[u8]> = units.iter().map(|u| &u.data[..]).collect();
        assert!(implode_check(&parts, &recipe, &data));
        assert_eq!(implode_parts(&parts, &recipe).unwrap(), data);
        for k in [at + z.len() / 2, 3, data.len() - 2] {
            let mut bad = data.clone();
            bad[k] ^= 1;
            assert!(!implode_check(&parts, &recipe, &bad), "a change at {k} is seen");
        }
    }

    fn dir(p: &str) -> Entry {
        Entry { path: p.into(), dir: true, size: 0, mtime_ms: 0, attrs: 0, ctime_ms: 0, sd: 0, crc: 0, recipe: Vec::new(), extents: Vec::new() }
    }

    fn archive_of(names: &[&str]) -> Vec<u8> {
        let ix = Index { blocks: Vec::new(), entries: names.iter().map(|n| dir(n)).collect(), chunks: Vec::new(), comment: String::new(), sds: Vec::new(), host: 0, light: false, settings: Vec::new() };
        let mut o = Vec::new();
        o.extend_from_slice(MAGIC);
        o.push(FORMAT_VERSION);
        finish(&mut o, 0, &ix, None);
        o
    }

    fn after_rm(names: &[&str], rm: &str) -> Vec<String> {
        let mut ix = read_index(&archive_of(names), None).unwrap();
        remove(&mut ix, &[rm.to_string()]).unwrap();
        ix.entries.into_iter().map(|e| e.path).collect()
    }

    /// An archive of the given files (name, content), under a folder of its own.
    fn packed(tag: &str, files: &[(&str, Vec<u8>)], key: Option<&Key>) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("sloot-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let list: Vec<(String, PathBuf, bool)> = files
            .iter()
            .map(|(n, d)| {
                std::fs::write(dir.join(n), d).unwrap();
                (n.to_string(), dir.join(n), false)
            })
            .collect();
        let (a, _, _) = create_list(&list, None, &Options { comment: None, acl: false, key }).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        a
    }

    fn noise(seed: u32, n: usize) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    }

    /// Unpacking in the smallest rounds (one file each) with blocks that later files come back to.
    #[test]
    fn unpacks_in_small_rounds() {
        let shared = noise(7, 70_000);
        let mut joined = shared.clone();
        joined.extend(noise(8, 3000));
        // (different extensions: blocks of their own; the later files repeat the first one's data)
        let files = [("a.one", shared.clone()), ("b.two", noise(9, 4000)), ("c.three", joined), ("d.four", shared), ("e.five", Vec::new())];
        let a = packed("rounds", &files, None);
        let ix = read_index(&a, None).unwrap();
        let out = std::env::temp_dir().join(format!("sloot-rounds-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        for budget in [0, 5000, u64::MAX] {
            let n = read::unpack(&a, &ix, Some(&out), None, false, &[], "", budget).unwrap();
            assert_eq!((n.0, n.2), (5, files.iter().map(|f| f.1.len() as u64).sum()), "budget {budget}");
            for (name, data) in &files {
                assert!(std::fs::read(out.join(name)).unwrap() == *data, "{name}, budget {budget}");
            }
        }
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn encrypted_blocks_cannot_change_places() {
        let key = Key::derive(&crypt::Params::new(crypt::Cipher::Aes256, (64, 1), true), b"pw").unwrap();
        let a = packed("swap", &[("a.one", noise(1, 5000)), ("b.two", noise(2, 5000))], Some(&key));
        let ix = read_index(&a, Some(&key)).unwrap();
        assert_eq!(test(&a, &ix, Some(&key)).unwrap().0, 2);
        let (x, y) = (&ix.blocks[0], &ix.blocks[1]);
        assert_eq!(x.len, y.len, "the test needs two records of one size");
        let mut swapped = a.clone();
        swapped.copy_within(y.pos as usize..(y.pos + y.len) as usize, x.pos as usize);
        swapped[y.pos as usize..(y.pos + y.len) as usize].copy_from_slice(&a[x.pos as usize..(x.pos + x.len) as usize]);
        assert!(test(&swapped, &ix, Some(&key)).is_err());
        // the list that shows without the password has no checksums
        let shown = read_listing(&a).unwrap().unwrap();
        assert!(shown.entries.iter().all(|e| e.crc == 0) && ix.entries.iter().all(|e| e.crc != 0));
    }

    #[test]
    fn compact_removes_deleted_data_from_a_shared_block() {
        // (letters: text files of one extension share a block)
        let text = |seed, n| noise(seed, n).into_iter().map(|b| b'a' + b % 26).collect::<Vec<u8>>();
        let (keep, gone) = (text(3, 3000), text(4, 4000));
        let a = packed("purge", &[("keep.txt", keep.clone()), ("gone.txt", gone)], None);
        let mut ix = read_index(&a, None).unwrap();
        assert_eq!((ix.blocks.len(), ix.blocks[0].raw), (1, 7000), "the test needs a shared block");
        remove(&mut ix, &["gone.txt".into()]).unwrap();
        let b = compact(&a, &ix, None).unwrap();
        let ix = read_index(&b, None).unwrap();
        assert_eq!((ix.blocks.len(), ix.blocks[0].raw), (1, keep.len() as u64));
        assert_eq!(test(&b, &ix, None).unwrap(), (1, 0, keep.len() as u64));
        assert!(b.len() < a.len() - 1500);
    }

    /// Files and folders can be left out of an input folder; a path that is not there is no error.
    #[test]
    fn excluded_paths_are_left_out() {
        let dir = std::env::temp_dir().join(format!("sloot-exclude-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("top/sub/deep")).unwrap();
        for f in ["top/a.txt", "top/b.txt", "top/sub/c.txt", "top/sub/deep/d.txt"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        let names = |skip: &[PathBuf]| -> Vec<String> { listing_without(&[dir.join("top")], skip).unwrap().into_iter().map(|e| e.0).collect() };
        assert_eq!(names(&[]).len(), 7);
        assert_eq!(names(&[dir.join("top/a.txt")]), ["top", "top/b.txt", "top/sub", "top/sub/c.txt", "top/sub/deep", "top/sub/deep/d.txt"]);
        assert_eq!(names(&[dir.join("top/sub")]), ["top", "top/a.txt", "top/b.txt"]);
        assert_eq!(names(&[dir.join("top/sub/deep"), dir.join("top/missing")]).len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file whose name is not valid text is stored under a readable name, not refused.
    #[test]
    fn names_that_are_not_text_are_stored() {
        #[cfg(windows)]
        let bad = <std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[b'a' as u16, 0xD800]);
        #[cfg(unix)]
        let bad = <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![b'a', 0xFF]);
        let dir = std::env::temp_dir().join(format!("sloot-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(&bad), b"x").unwrap();
        let list = listing(std::slice::from_ref(&dir)).unwrap();
        assert!(list.len() == 2 && list[1].0.ends_with("/a\u{fffd}") && std::fs::read(&list[1].1).unwrap() == b"x", "{list:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_matches_case_exactly_first() {
        // exact match: only that entry (and what is below it)
        assert_eq!(after_rm(&["A", "a", "a/x", "A/x"], "a"), ["A", "A/x"]);
        assert_eq!(after_rm(&["A", "a", "a/x", "A/x"], "A"), ["a", "a/x"]);
        // no exact match: case-insensitive fallback
        assert_eq!(after_rm(&["A", "b"], "a"), ["b"]);
        assert_eq!(after_rm(&["Dir", "Dir/f", "other"], "dir"), ["other"]);
    }
}
