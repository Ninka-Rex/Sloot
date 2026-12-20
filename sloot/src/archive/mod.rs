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
//! the file starts with (compared on every read, so a changed header is noticed). From format 94:
//! 7 nanoseconds past the stored millisecond of each entry's modification and creation time, 8 last access time per
//! entry (ms, ns), 9 links `n { entry kind inside target }` (`fsx::Link`), 10 file streams `n { entry name }`,
//! 11 earlier versions `n { entry number }`, 12 when the archive was made and last changed (ms since 1970). Then
//! 13 entry times from 1970-01-01 00:00 back to 1601, which the time slots (ms since 1970, 0 for none) cannot hold:
//! `n { entry which(0 modified, 1 created, 2 accessed) ms-since-1601 ns }`, those times' slots in tags 2, 7 and 8
//! left 0; a reader without it sees no time there.
//!
//! A file stream (an NTFS alternate data stream) is an entry with its file's path and the stream's name; an earlier
//! version is an entry with its file's path and a number (shown `name;N`, 1 the oldest). Readers before format 94
//! would take both for plain files, so they are only put in archives whose settings header says 94 or later
//! (`Options::specials`).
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

use crate::container::{brotli_pack, brotli_unpack, crc32, de_stream, encode_stream_h, put_var, ser_stream, texty, Rd, Stream, MAGIC, MAX_DEPTH};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::UNIX_EPOCH;

pub mod cli;
pub mod crypt;
mod fastblock;
pub mod recovery;
pub mod sysmeta;
pub mod fsx;
pub mod select;
pub mod volume;
mod pool;
mod unwrap;
pub(crate) mod unreadable;
mod read;
use pool::*;
pub(crate) use pool::{as_held_part, hold_for, release_held_part, wake_pool, batch_share, block_mem, block_mem_for, set_batch_share, set_wide_block, wide_block, lend_work_slot, light_jobs, in_unslotted, unslotted, in_work_slot, part, GangSlots, lease, light_budget, mem_budget, mem_cap, mem_cap_for, mem_half, pool_used, gang_members, par_map, par_map_mem, par_map_work, set_lease, with_extra, with_gang_mem, with_model_mem, BASE_MEM};
use unwrap::*;
use read::*;
pub(crate) use read::record_check;
pub use read::{crypt_params, extract, index_pos, read_index, read_listing, set_source, test, trailing};

use crypt::Key;

/// Tests that set process-wide state (the archive being unpacked, the lock of the archive being changed, the
/// settings) take this, so they do not run at the same time.
#[cfg(test)]
pub(crate) static GLOBAL_STATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

#[derive(Clone, Default)]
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
    pub mtime_ns: u32,                 // nanoseconds past `mtime_ms` (below 1,000,000)
    pub ctime_ns: u32,
    pub atime_ms: u64, // last access; 0: not stored
    pub atime_ns: u32,
    /// A symbolic link or junction (no data), or a hard link (data as well, see `fsx`).
    pub link: Option<fsx::Link>,
    /// A file stream of the file at `path`: the stream's name.
    pub stream: Option<String>,
    /// An earlier version of the file at `path` (0: the current one).
    pub version: u32,
}

impl Entry {
    /// A symbolic link or junction: only its target is stored.
    pub fn is_symlink(&self) -> bool {
        self.link.as_ref().is_some_and(|l| l.kind != fsx::HARD)
    }

    /// The current version of a file with data (a hard link too): what another entry may be computed from or
    /// linked to, by its path.
    pub fn is_file(&self) -> bool {
        !self.dir && self.stream.is_none() && self.version == 0 && !self.is_symlink()
    }

    /// The entry as `sloot l` shows it: `path`, `path:stream`, `path;N`.
    pub fn shown(&self) -> String {
        match (&self.stream, self.version) {
            (Some(s), _) => format!("{}:{s}", self.path),
            (None, 0) => self.path.clone(),
            (None, v) => format!("{};{v}", self.path),
        }
    }

    /// What one entry replaces another by: the path (`name_key`), plus the stream name or version number.
    pub fn key(&self) -> String {
        entry_key(&self.path, self.stream.as_deref(), self.version)
    }
}

/// `Entry::key` of a path, stream and version.
pub fn entry_key(path: &str, stream: Option<&str>, version: u32) -> String {
    let mut k = name_key(path);
    if let Some(s) = stream {
        // stream names are compared without regard to case, as NTFS does
        k.push_str("\0:");
        k.push_str(&fsx::fold_case(s));
    }
    if version > 0 {
        k.push_str(&format!("\0;{version}"));
    }
    k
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
    /// When the archive was made and last changed (ms since 1970; 0: before format 94).
    pub created_ms: u64,
    pub changed_ms: u64,
}

impl Index {
    /// The format number in the archive's settings header (what made it), 0 if there is none.
    pub fn format(&self) -> u8 {
        match self.settings.as_slice() {
            [b'S', b'L', b'R', rev, ..] => *rev,
            _ => 0,
        }
    }

    /// Whether this archive may hold links, file streams and earlier versions (made by format 94 or later).
    pub fn takes_specials(&self) -> bool {
        self.format() >= SPECIALS_FROM
    }
}

/// The first format whose readers know links, file streams and earlier versions.
pub const SPECIALS_FROM: u8 = 94;

/// Milliseconds since 1970 now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// How an archive is written: what to store and how to protect it.
#[derive(Default)]
pub struct Options<'a> {
    pub comment: Option<String>, // None: keep the old one
    pub acl: bool,               // store security descriptors
    pub key: Option<&'a Key>,
    pub atime: bool, // store last access times
    /// Hard links are stored as links (else each name as a file of its own).
    pub hard_links: bool,
    /// A replaced file is kept as an earlier version; at most this many of a file (0: no limit). None: replaced.
    pub versions: Option<u32>,
    /// Links, file streams and earlier versions may be stored (the archive is format 94 or later; `Index::takes_specials`).
    pub specials: bool,
    /// What to do with a file that cannot be read (`--unreadable`).
    pub unreadable: unreadable::Policy,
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

/// A file's attributes as the index keeps them: its Windows attributes, or its Unix mode.
fn meta(md: &std::fs::Metadata) -> u64 {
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
    attrs
}

/// How archive paths are compared when one would replace the other: without regard to case on Windows, exactly
/// elsewhere (`Makefile` and `makefile` are two files on Linux).
fn name_key(p: &str) -> String {
    if cfg!(windows) { fsx::fold_case(p) } else { p.to_string() }
}

/// One thing to archive.
#[derive(Clone, Debug)]
pub struct Item {
    /// archive path
    pub rel: String,
    /// where it is read from (a file stream: `file:name`)
    pub disk: PathBuf,
    pub kind: ItemKind,
    /// modification time, as the folder listing gave it (a link's own)
    pub mtime: Option<std::time::SystemTime>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ItemKind {
    File,
    Dir,
    /// a symbolic link or junction, stored as its target
    Link(fsx::Link),
    /// a file stream of the file at `rel` (the item before it)
    Stream(String),
}

impl Item {
    pub fn is_dir(&self) -> bool {
        self.kind == ItemKind::Dir
    }

    /// What the entry made of it is replaced by (`Entry::key`).
    pub fn key(&self) -> String {
        match &self.kind {
            ItemKind::Stream(s) => entry_key(&self.rel, Some(s), 0),
            _ => entry_key(&self.rel, None, 0),
        }
    }
}

/// What to do with symbolic links and junctions found in the inputs.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Links {
    /// stored as links (their target); hard links too
    #[default]
    Store,
    /// archive what they lead to; each name of a hard link as a file of its own
    Follow,
    /// left out, with a note
    Skip,
}

/// How inputs are searched.
#[derive(Default)]
pub struct Find {
    /// files and folders left out (disk paths)
    pub skip: Vec<PathBuf>,
    pub filter: select::Filter,
    pub links: Links,
    /// store NTFS file streams (Windows)
    pub streams: bool,
}

/// The folder walk: everything under the inputs, as items, folders before their contents, names sorted.
struct Walker<'a> {
    find: &'a Find,
    /// `find.skip` as `std::fs::canonicalize` writes the paths
    skip: std::collections::HashSet<PathBuf>,
    out: Vec<Item>,
    /// each item's size (0 for a folder or link), from the folder listing: on Windows a directory read gives the
    /// type and size of every name, where asking for one file's metadata opens it (exp 249: three such passes over
    /// 37,000 files took ~5 s before the first progress line). Only batch sizes and progress use them; the files
    /// are read for what goes into the archive.
    sizes: Vec<u64>,
    /// following links: the real paths of the folders being walked (a link to one of them would never end)
    stack: Vec<PathBuf>,
}

impl Walker<'_> {
    /// `p` (archive path `rel`; `md` its own metadata if the folder listing gave it) and what is below it.
    /// `real`: its path with links resolved, kept only when links are followed.
    fn walk(&mut self, p: &Path, rel: &str, md: Option<std::fs::Metadata>, real: Option<PathBuf>) -> Result<(), String> {
        if self.skip.contains(p) || self.find.filter.excluded(rel) {
            return Ok(());
        }
        let md = match md {
            Some(m) => m,
            None => std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", shown(p)))?,
        };
        let (md, real) = if md.file_type().is_symlink() {
            match self.find.links {
                Links::Skip => {
                    say!("sloot: skipping link {}", shown(p));
                    return Ok(());
                }
                Links::Store => {
                    if !self.find.filter.takes_file(rel, md.modified().ok()) {
                        return Ok(());
                    }
                    match fsx::read_link(p, &md) {
                        Ok(l) => {
                            self.out.push(Item { rel: rel.to_string(), disk: p.to_path_buf(), kind: ItemKind::Link(l), mtime: md.modified().ok() });
                            self.sizes.push(0);
                        }
                        Err(e) => say!("sloot: skipping link {}: {e}", shown(p)),
                    }
                    return Ok(());
                }
                Links::Follow => match (std::fs::metadata(p), std::fs::canonicalize(p)) {
                    (Ok(m), Ok(r)) => {
                        if m.is_dir() && self.stack.contains(&r) {
                            say!("sloot: skipping link {}: it leads to a folder that holds it", shown(p));
                            return Ok(());
                        }
                        (m, Some(r))
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        say!("sloot: skipping link {}: {e}", shown(p));
                        return Ok(());
                    }
                },
            }
        } else {
            (md, real)
        };
        if md.is_dir() {
            self.out.push(Item { rel: rel.to_string(), disk: p.to_path_buf(), kind: ItemKind::Dir, mtime: md.modified().ok() });
            self.sizes.push(0);
            // (a name that cannot be read is an error: it was left out of the archive without a word)
            let list = std::fs::read_dir(p).and_then(|rd| rd.map(|e| e.and_then(|e| Ok((e.file_name(), e.metadata().ok())))).collect::<std::io::Result<Vec<_>>>());
            let mut names = list.map_err(|e| format!("{}: {e}", shown(p)))?;
            names.sort_by(|a, b| a.0.cmp(&b.0));
            // a name that is not valid text (possible on both systems) is stored with the bad parts replaced
            // (compared as the archive compares paths: without case on Windows)
            let mut taken: std::collections::HashSet<String> = names.iter().filter_map(|n| n.0.to_str().map(name_key)).collect();
            if let Some(r) = &real {
                self.stack.push(r.clone());
            }
            for (n, md) in names {
                let s = match n.to_str() {
                    Some(s) => s.to_string(),
                    None => {
                        let s = unused_name(n.to_string_lossy().into_owned(), &mut taken);
                        say!("sloot: {}: the name is not valid text; stored as {s}", shown(&p.join(&n)));
                        s
                    }
                };
                let sub = real.as_ref().map(|r| r.join(&n));
                self.walk(&p.join(&n), &format!("{rel}/{s}"), md, sub)?;
            }
            if real.is_some() {
                self.stack.pop();
            }
        } else if md.is_file() {
            if !self.find.filter.takes_file(rel, md.modified().ok()) {
                return Ok(());
            }
            self.out.push(Item { rel: rel.to_string(), disk: p.to_path_buf(), kind: ItemKind::File, mtime: md.modified().ok() });
            self.sizes.push(md.len());
            if self.find.streams {
                for (name, size) in fsx::streams(p) {
                    if fsx::stream_name_ok(&name) {
                        self.out.push(Item { rel: rel.to_string(), disk: fsx::stream_path(p, &name), kind: ItemKind::Stream(name), mtime: md.modified().ok() });
                        self.sizes.push(size);
                    }
                }
            }
        } else {
            // pipes, sockets and devices (Unix): reading one waits for ever or fails the whole archive
            say!("sloot: skipping {} (not a regular file)", shown(p));
        }
        Ok(())
    }
}

/// Folders with nothing taken in them, when files were picked by name or date (or by an update mode): left out
/// with their sizes. A folder holding anything that stays is kept.
pub fn drop_empty_folders(list: &mut Vec<Item>, sizes: &mut Vec<u64>) {
    let mut full: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for it in list.iter().filter(|it| !it.is_dir()) {
        let mut r = it.rel.as_str();
        while let Some(k) = r.rfind('/') {
            r = &r[..k];
            if !full.insert(r) {
                break; // its parents are in already
            }
        }
    }
    let keep: Vec<bool> = list.iter().map(|it| !it.is_dir() || full.contains(it.rel.as_str())).collect();
    let mut k = keep.iter();
    sizes.retain(|_| *k.next().unwrap());
    let mut k = keep.iter();
    list.retain(|_| *k.next().unwrap());
}

/// A link's absolute target that lies below one of the inputs (`roots`: their real paths and archive names), as
/// an archive path, so that the link leads to the unpacked copy. None: it leads elsewhere.
fn inside_target(target: &str, roots: &[(String, String)]) -> Option<String> {
    let t = target.trim_end_matches('/');
    roots.iter().find_map(|(disk, name)| {
        let rest = if cfg!(windows) {
            (t.len() >= disk.len() && t.is_char_boundary(disk.len()) && t[..disk.len()].eq_ignore_ascii_case(disk)).then(|| &t[disk.len()..])
        } else {
            t.strip_prefix(disk.as_str())
        }?;
        match rest {
            "" => Some(name.clone()),
            r if r.starts_with('/') => Some(format!("{name}{r}")),
            _ => None,
        }
    })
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
        put_var(&mut o, since_1970(e.mtime_ms));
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
            put_var(&mut v, since_1970(e.ctime_ms));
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
    // the slots of tags 7 and 8 hold nothing of an early time (tag 13 has it all), so a reader without tag 13 sees
    // "no time" there and leaves the file's time alone, as it always did
    let late_ns = |ms: u64, ns: u32| if is_early(ms, ns) { 0 } else { ns as u64 };
    if ix.entries.iter().any(|e| late_ns(e.mtime_ms, e.mtime_ns) != 0 || late_ns(e.ctime_ms, e.ctime_ns) != 0) {
        let mut v = Vec::new();
        for e in &ix.entries {
            put_var(&mut v, late_ns(e.mtime_ms, e.mtime_ns));
            put_var(&mut v, late_ns(e.ctime_ms, e.ctime_ns));
        }
        ext(7, v);
    }
    if ix.entries.iter().any(|e| since_1970(e.atime_ms) != 0 || late_ns(e.atime_ms, e.atime_ns) != 0) {
        let mut v = Vec::new();
        for e in &ix.entries {
            put_var(&mut v, since_1970(e.atime_ms));
            put_var(&mut v, late_ns(e.atime_ms, e.atime_ns));
        }
        ext(8, v);
    }
    // times from 1970-01-01 00:00 back (to 1601), which the slots above cannot hold: `n { entry which ms ns }`, which
    // 0 modified, 1 created, 2 accessed, ms since 1601
    let early: Vec<(usize, u8, u64, u32)> = ix
        .entries
        .iter()
        .enumerate()
        .flat_map(|(k, e)| [(k, 0, e.mtime_ms, e.mtime_ns), (k, 1, e.ctime_ms, e.ctime_ns), (k, 2, e.atime_ms, e.atime_ns)])
        .filter(|&(_, _, ms, ns)| is_early(ms, ns))
        .collect();
    if !early.is_empty() {
        let mut v = Vec::new();
        put_var(&mut v, early.len() as u64);
        for (k, which, ms, ns) in early {
            put_var(&mut v, k as u64);
            v.push(which);
            put_var(&mut v, ms);
            put_var(&mut v, ns as u64);
        }
        ext(13, v);
    }
    let some = |f: &dyn Fn(&Entry) -> bool| ix.entries.iter().enumerate().filter(|(_, e)| f(e)).map(|(k, _)| k).collect::<Vec<_>>();
    let links = some(&|e| e.link.is_some());
    if !links.is_empty() {
        let mut v = Vec::new();
        put_var(&mut v, links.len() as u64);
        for k in links {
            let l = ix.entries[k].link.as_ref().unwrap();
            put_var(&mut v, k as u64);
            v.push(l.kind);
            v.push(l.inside as u8);
            put_var(&mut v, l.target.len() as u64);
            v.extend_from_slice(l.target.as_bytes());
        }
        ext(9, v);
    }
    let streams = some(&|e| e.stream.is_some());
    if !streams.is_empty() {
        let mut v = Vec::new();
        put_var(&mut v, streams.len() as u64);
        for k in streams {
            let s = ix.entries[k].stream.as_ref().unwrap();
            put_var(&mut v, k as u64);
            put_var(&mut v, s.len() as u64);
            v.extend_from_slice(s.as_bytes());
        }
        ext(10, v);
    }
    let versions = some(&|e| e.version > 0);
    if !versions.is_empty() {
        let mut v = Vec::new();
        put_var(&mut v, versions.len() as u64);
        for k in versions {
            put_var(&mut v, k as u64);
            put_var(&mut v, ix.entries[k].version as u64);
        }
        ext(11, v);
    }
    if ix.created_ms != 0 || ix.changed_ms != 0 {
        let mut v = Vec::new();
        put_var(&mut v, ix.created_ms);
        put_var(&mut v, ix.changed_ms);
        ext(12, v);
    }
    o
}

/// Nanoseconds past a millisecond, as the index stores them.
fn sub_ms(x: &mut Rd) -> Result<u32, String> {
    let n = x.var()?;
    if n >= 1_000_000 {
        return Err("bad time in archive".into());
    }
    Ok(n as u32)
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
        entries.push(Entry { path, dir, size, mtime_ms: since_1601(mtime_ms), attrs, crc, recipe, extents, ..Default::default() });
    }
    let nc = r.var()? as usize;
    let mut chunks = Vec::with_capacity(nc.min(1 << 20));
    for _ in 0..nc {
        let mut h = [0u8; 16];
        h[..HASH_STORED].copy_from_slice(r.bytes(HASH_STORED)?);
        chunks.push((h, r.var()?, r.var()?, r.var()?));
    }
    let mut ix = Index { blocks, entries, chunks, comment: String::new(), sds: Vec::new(), host: HOST, light: false, settings: Vec::new(), created_ms: 0, changed_ms: 0 };
    // an entry named by a tag (links, streams, versions): a number in range, each entry once per tag
    let ne = ix.entries.len();
    let entry_of = |x: &mut Rd, seen: &mut Vec<bool>| -> Result<usize, String> {
        let k = x.var()?;
        if k >= ne as u64 || std::mem::replace(&mut seen[k as usize], true) {
            return Err("bad entry reference in archive".into());
        }
        Ok(k as usize)
    };
    while !r.done() {
        let tag = r.var()?;
        let n = r.var()? as usize;
        let mut x = Rd::new(r.bytes(n)?);
        match tag {
            1 => ix.comment = String::from_utf8_lossy(x.bytes(n)?).into_owned(),
            2 => {
                for e in ix.entries.iter_mut() {
                    e.ctime_ms = since_1601(x.var()?);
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
            7 => {
                for e in ix.entries.iter_mut() {
                    e.mtime_ns = sub_ms(&mut x)?;
                    e.ctime_ns = sub_ms(&mut x)?;
                }
            }
            8 => {
                for e in ix.entries.iter_mut() {
                    e.atime_ms = since_1601(x.var()?);
                    e.atime_ns = sub_ms(&mut x)?;
                }
            }
            9 => {
                let mut seen = vec![false; ne];
                for _ in 0..x.var()? {
                    let k = entry_of(&mut x, &mut seen)?;
                    let h = x.bytes(2)?;
                    let (kind, inside) = (h[0], h[1] != 0);
                    let tl = x.var()? as usize;
                    let target = String::from_utf8(x.bytes(tl)?.to_vec()).map_err(|_| "bad link in archive")?;
                    let e = &mut ix.entries[k];
                    if !(fsx::SYMLINK_FILE..=fsx::HARD).contains(&kind) || e.dir || target.is_empty() || target.contains('\0') {
                        return Err("bad link in archive".into());
                    }
                    if kind != fsx::HARD && (!e.extents.is_empty() || e.size != 0) {
                        return Err("bad link in archive".into());
                    }
                    e.link = Some(fsx::Link { kind, target, inside });
                }
            }
            10 => {
                let mut seen = vec![false; ne];
                for _ in 0..x.var()? {
                    let k = entry_of(&mut x, &mut seen)?;
                    let l = x.var()? as usize;
                    let name = String::from_utf8(x.bytes(l)?.to_vec()).map_err(|_| "bad file stream in archive")?;
                    if !fsx::stream_name_ok(&name) || ix.entries[k].dir {
                        return Err("bad file stream in archive".into());
                    }
                    ix.entries[k].stream = Some(name);
                }
            }
            11 => {
                let mut seen = vec![false; ne];
                for _ in 0..x.var()? {
                    let k = entry_of(&mut x, &mut seen)?;
                    let v = x.var()?;
                    if v == 0 || v > u32::MAX as u64 || ix.entries[k].dir {
                        return Err("bad file version in archive".into());
                    }
                    ix.entries[k].version = v as u32;
                }
            }
            12 => {
                ix.created_ms = x.var()?;
                ix.changed_ms = x.var()?;
            }
            13 => {
                for _ in 0..x.var()? {
                    let k = x.var()?;
                    let (which, ms, ns) = (x.bytes(1)?[0], x.var()?, sub_ms(&mut x)?);
                    let e = ix.entries.get_mut(k as usize).ok_or("bad entry reference in archive")?;
                    if !is_early(ms, ns) {
                        return Err("bad file time in archive".into());
                    }
                    let (m, n) = match which {
                        0 => (&mut e.mtime_ms, &mut e.mtime_ns),
                        1 => (&mut e.ctime_ms, &mut e.ctime_ns),
                        2 => (&mut e.atime_ms, &mut e.atime_ns),
                        _ => return Err("bad file time in archive".into()),
                    };
                    (*m, *n) = (ms, ns);
                }
            }
            _ => {}
        }
    }
    // a link is a link of a file of the current version: not a stream or an earlier version as well
    if ix.entries.iter().any(|e| e.link.is_some() && (e.stream.is_some() || e.version > 0)) {
        return Err("bad link in archive".into());
    }
    Ok(ix)
}

/// An entry time (ms since 1601) as the index's time slots hold it: ms since 1970, 0 for none or for 1970-01-01
/// 00:00 and before (those go to tag 13; readers before it show no time for them, as they always did).
fn since_1970(t: u64) -> u64 {
    t.saturating_sub(fsx::MS_1601_TO_1970)
}

/// Is an entry time (ms since 1601, ns past them) one from 1970-01-01 00:00 back, which only tag 13 holds?
fn is_early(ms: u64, ns: u32) -> bool {
    (ms != 0 || ns != 0) && ms <= fsx::MS_1601_TO_1970
}

/// A time slot of the index (ms since 1970, 0 for none) as an entry time (ms since 1601).
fn since_1601(t: u64) -> u64 {
    if t == 0 { 0 } else { t.saturating_add(fsx::MS_1601_TO_1970) }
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
        .map(|e| Entry { sd: 0, crc: 0, recipe: if e.recipe.first() == Some(&3) { vec![3] } else { Vec::new() }, ..e.clone() })
        .collect();
    let blocks = ix.blocks.iter().map(|b| Block { id: [0; 8], method: b.method.clone(), ..*b }).collect();
    Index { blocks, entries, chunks: Vec::new(), comment: ix.comment.clone(), sds: Vec::new(), host: ix.host, light: ix.light, settings: Vec::new(), created_ms: ix.created_ms, changed_ms: ix.changed_ms }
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

/// A key group stays whole when this share of its sampled strings is first seen in an earlier unit (`cross_repeats`;
/// exp 330: the .NFO files 0.66, a group of program resources 0.3 and up, dev text below).
const WHOLE_REPEATS: f64 = 0.3;

/// Exp 330: the key groups whose units repeat each other a lot: the share of sampled 32-byte strings (one in 16,
/// picked by content, so a repeat is sampled where it was first seen) whose first sighting is in an earlier unit of
/// the group. (key, bytes, share), over each group's first 64 MB.
fn cross_repeats(units: &[Unit], resid: &[Vec<u8>]) -> Vec<(String, usize, f64)> {
    const W: usize = 32;
    const B: u64 = 0x0000_0100_0000_01B3;
    let bw = (0..W).fold(1u64, |a, _| a.wrapping_mul(B));
    let mut groups: std::collections::BTreeMap<&str, Vec<usize>> = std::collections::BTreeMap::new();
    for (u, r) in resid.iter().enumerate() {
        if let Some(k) = units[u].key.as_deref() {
            if !r.is_empty() {
                groups.entry(k).or_default().push(u);
            }
        }
    }
    let mut out = Vec::new();
    for (k, us) in groups {
        let bytes: usize = us.iter().map(|&u| resid[u].len()).sum();
        let mut seen: HashMap<u64, u32> = HashMap::new();
        let (mut n, mut cross, mut done) = (0u64, 0u64, 0usize);
        for (j, &u) in us.iter().enumerate() {
            if done >= 64 << 20 {
                break;
            }
            let r = &resid[u];
            done += r.len();
            let mut h = 0u64;
            for (i, &c) in r.iter().enumerate() {
                h = h.wrapping_mul(B).wrapping_add(c as u64);
                if i >= W {
                    h = h.wrapping_sub((r[i - W] as u64).wrapping_mul(bw));
                }
                if i + 1 >= W && h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 60 == 0 {
                    n += 1;
                    match seen.get(&h) {
                        Some(&f) => cross += (f as usize != j) as u64,
                        None => {
                            seen.insert(h, j as u32);
                        }
                    }
                }
            }
        }
        out.push((k.to_string(), bytes, if n == 0 { 0.0 } else { cross as f64 / n as f64 }));
    }
    out
}

/// Exp 326: units that stand alone or in a class block (`*t`, `*b`), not typed, and hold mostly the same text as another one get a shared key
/// (`*nc-` and the group's first unit), so they share a block, next to each other: the match model then finds the one
/// in the other (one book's .mobi and .epub text: 75.5 KB apart, 41.5 KB together). A unit's sketch: the 128 smallest
/// of its hashes of 8 words in a row (one in 64 kept); two units whose sketches share an eighth are near copies. A group
/// stays under 64 MB. Encoder only: the block layout is in the index.
fn near_copies(units: &mut [Unit], resid: &[Vec<u8>]) {
    const K: usize = 128;
    const MAXG: usize = 64 << 20;
    let text = |d: &[u8]| d.iter().filter(|&&c| c.is_ascii_alphabetic() || c == b' ').count() * 2 >= d.len();
    let mut sk: Vec<(usize, Vec<u64>)> = Vec::new();
    for (u, r) in resid.iter().enumerate() {
        // (alone, or in the shared blocks of small text / binaries)
        let free = matches!(units[u].key.as_deref(), None | Some("*t") | Some("*b"));
        if !free || units[u].hint.is_some() || r.len() < 16 << 10 || r.len() > MAXG || !text(r) {
            continue;
        }
        let mut ring = [0u64; 8];
        let (mut w, mut inw, mut n) = (0u64, false, 0usize);
        let mut hs = Vec::new();
        for &c in r {
            if c.is_ascii_alphabetic() {
                w = (w ^ c as u64).wrapping_mul(0x100_0000_01B3);
                inw = true;
            } else if inw {
                ring[n & 7] = w;
                n += 1;
                w = 0xCBF2_9CE4_8422_2325;
                inw = false;
                if n >= 8 {
                    let mut g = 0u64;
                    for i in 0..8 {
                        g = (g ^ ring[(n + i) & 7]).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29);
                    }
                    if g >> 58 == 0 {
                        hs.push(g);
                    }
                }
            }
        }
        hs.sort_unstable();
        hs.dedup();
        if hs.len() >= K / 2 {
            hs.truncate(K);
            sk.push((u, hs));
        }
    }
    // pairs through the hashes they share (a hash in very many units is boilerplate: left out)
    let mut by: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, (_, hs)) in sk.iter().enumerate() {
        for &h in hs {
            by.entry(h).or_default().push(i);
        }
    }
    let mut pairs: HashMap<(usize, usize), usize> = HashMap::new();
    for v in by.values().filter(|v| v.len() > 1 && v.len() <= 16) {
        for a in 0..v.len() {
            for b in a + 1..v.len() {
                *pairs.entry((v[a], v[b])).or_default() += 1;
            }
        }
    }
    let mut pv: Vec<((usize, usize), usize)> = pairs.into_iter().filter(|&(_, c)| c >= K / 8).collect();
    pv.sort_unstable_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
    let mut root: Vec<usize> = (0..sk.len()).collect();
    let mut size: Vec<usize> = sk.iter().map(|(u, _)| resid[*u].len()).collect();
    fn find(r: &mut [usize], mut i: usize) -> usize {
        while r[i] != i {
            r[i] = r[r[i]];
            i = r[i];
        }
        i
    }
    for ((a, b), _) in pv {
        let (ra, rb) = (find(&mut root, a), find(&mut root, b));
        if ra != rb && size[ra] + size[rb] <= MAXG {
            let (lo, hi) = (ra.min(rb), ra.max(rb));
            root[hi] = lo;
            size[lo] += size[hi];
        }
    }
    let roots: Vec<usize> = (0..sk.len()).map(|i| find(&mut root, i)).collect();
    let mut members = vec![0usize; sk.len()];
    for &r in &roots {
        members[r] += 1;
    }
    for (i, &r) in roots.iter().enumerate() {
        if members[r] > 1 {
            units[sk[i].0].key = Some(format!("*nc-{}", sk[r].0));
        }
    }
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

/// Every entry below the inputs, folders before their contents.
#[cfg(test)]
pub fn listing(inputs: &[PathBuf]) -> Result<Vec<Item>, String> {
    listing_sized(inputs, &Find::default()).map(|l| l.0)
}

/// Every entry below the inputs as `find` asks (a path in `find.skip` that does not exist is not an error: there
/// is nothing to leave out), with the size of each as the folder listing gave it (0 for folders; see `Walker`).
pub fn listing_sized(inputs: &[PathBuf], find: &Find) -> Result<(Vec<Item>, Vec<u64>), String> {
    let skip = find.skip.iter().filter_map(|p| std::fs::canonicalize(p).ok()).collect();
    let mut w = Walker { find, skip, out: Vec::new(), sizes: Vec::new(), stack: Vec::new() };
    let mut roots = Vec::new();
    for p in inputs {
        // an input that is itself a link is stored as one (unless links are followed): its folder is resolved, not it
        let own_link = find.links != Links::Follow && std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
        let full = if own_link {
            let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
            std::fs::canonicalize(dir).map(|d| d.join(p.file_name().unwrap_or_default()))
        } else {
            std::fs::canonicalize(p)
        };
        let p = full.map_err(|e| format!("{}: {e}", p.display()))?;
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or_else(|| format!("{}: cannot name this path in an archive", p.display()))?;
        if let Some(t) = fsx::plain_target(&p) {
            roots.push((if cfg!(windows) { t.replace('\\', "/") } else { t }, name.clone()));
        }
        let real = (find.links == Links::Follow).then(|| p.clone());
        // (on a thread of its own with a large stack: `walk` goes one call deeper per folder level, and a tree 2000
        // levels deep overflowed the main thread's 1 MB; Windows allows paths of 32767 characters, some 16000 levels.
        // The stack is reserved, not used, until needed)
        std::thread::scope(|sc| {
            std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(sc, || w.walk(&p, &name, None, real)).map_err(|e| e.to_string())?.join().map_err(|_| "internal error: the folder walk failed".to_string())?
        })?;
    }
    let Walker { out: mut list, mut sizes, .. } = w;
    // a link that leads into what is archived leads into the unpacked copy
    for it in list.iter_mut() {
        if let ItemKind::Link(l) = &mut it.kind {
            let absolute = Path::new(&l.target).is_absolute() || l.target.starts_with('/');
            if let Some(a) = inside_target(&l.target, &roots).filter(|_| absolute) {
                (l.target, l.inside) = (a, true);
            }
        }
    }
    if find.filter.picks_files() {
        drop_empty_folders(&mut list, &mut sizes);
    }
    let mut seen = std::collections::HashSet::new();
    for it in &list {
        if !seen.insert(it.key()) {
            return Err(format!("{}: two inputs with the same archive path", it.rel));
        }
    }
    Ok((list, sizes))
}

/// A whole new archive of `list`; or, with `old`, the records and index that go after its first `old.len` bytes.
/// Also returns the new index.
pub fn create_list(list: &[Item], old: Option<Old>, opt: &Options) -> Result<(Vec<u8>, Stats, Index), String> {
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
    wide: Vec<bool>, // per block: longer than the cap, as a group kept whole (exp 330)
    chunks: Vec<([u8; 16], u64, u64, u64)>,
    sds: Vec<Vec<u8>>,
    raw: u64,
    dup: u64,
    pub next_rest: Option<u64>,
}

impl Prep {
    /// Block `b` (archive numbering, from `nb0`) of this batch, uncoded (None once the batch is coded and its data let
    /// go, `batched`).
    pub fn block(&self, nb0: u64, b: u64) -> Option<Vec<u8>> {
        self.raws.get(b.checked_sub(nb0)? as usize).filter(|r| !r.0.is_empty()).map(|r| r.0.clone())
    }
}

/// Read and prepare a batch (everything before coding).
pub fn prepare(list: &[Item], prior: Option<&Prior>, opt: &Options) -> Result<Prep, String> {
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
    type Read = (std::fs::Metadata, Vec<u8>, u32, Option<Vec<u8>>, Option<(u64, u64)>);
    // None: a file that could not be read and was left out (`unreadable`: asked, or by --unreadable)
    let read: Vec<Result<Option<Read>, String>> = par_map(list.len(), 8, |i| {
        let it = &list[i];
        let disk = &it.disk;
        crate::progress::item(&it.rel);
        let read_one = || -> std::io::Result<Read> {
            // a link's own times and attributes, not its target's
            let md = if matches!(it.kind, ItemKind::Link(_)) { std::fs::symlink_metadata(disk) } else { std::fs::metadata(disk) }?;
            let (d, id) = match it.kind {
                ItemKind::File | ItemKind::Stream(_) => {
                    use std::io::Read;
                    let mut f = std::fs::File::open(disk)?;
                    let id = if opt.hard_links && opt.specials && it.kind == ItemKind::File { fsx::link_id(&f) } else { None };
                    let mut d = Vec::with_capacity(crate::container::cap(md.len()));
                    f.read_to_end(&mut d)?;
                    (d, id)
                }
                ItemKind::Dir | ItemKind::Link(_) => (Vec::new(), None),
            };
            let c = crc32(&d);
            let sec = if opt.acl && !matches!(it.kind, ItemKind::Stream(_)) { sysmeta::security(disk) } else { None };
            Ok((md, d, c, sec, id))
        };
        let mut tried = 0;
        let got = loop {
            match read_one() {
                Ok(r) => break Some(r),
                Err(e) => match unreadable::decide(opt.unreadable, &shown(disk), &e.to_string(), tried)? {
                    unreadable::Choice::Retry => tried += 1,
                    unreadable::Choice::Skip => break None,
                },
            }
        };
        crate::progress::phase_add(1);
        Ok(got)
    });
    // names of one file (hard links): the first one met is the one the others link to
    let mut first_name: HashMap<(u64, u64), String> = HashMap::new();
    for (it, r) in list.iter().zip(read) {
        let Some((md, d, crc, sec, id)) = r? else { continue };
        let attrs = meta(&md);
        let ((mtime_ms, mtime_ns), (ctime_ms, ctime_ns)) = (fsx::time_parts(md.modified().ok()), fsx::time_parts(md.created().ok()));
        let (atime_ms, atime_ns) = if opt.atime { fsx::time_parts(md.accessed().ok()) } else { (0, 0) };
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
        let (link, stream) = match &it.kind {
            ItemKind::Link(l) => (Some(l.clone()), None),
            ItemKind::Stream(s) => (None, Some(s.clone())),
            _ => match id {
                Some(id) => match first_name.get(&id) {
                    Some(f) => (Some(fsx::Link { kind: fsx::HARD, target: f.clone(), inside: true }), None),
                    None => {
                        first_name.insert(id, it.rel.clone());
                        (None, None)
                    }
                },
                None => (None, None),
            },
        };
        let e = Entry { path: it.rel.clone(), dir: it.is_dir(), size: d.len() as u64, mtime_ms, mtime_ns, attrs, ctime_ms, ctime_ns, atime_ms, atime_ns, sd, crc, link, stream, ..Default::default() };
        entries.push(e);
        data.push(d);
    }
    let raw: u64 = data.iter().map(|d| d.len() as u64).sum();
    // unwrapping, hashing and chunking run on the light engines' worker count (exp 180): the main model's
    // memory-limited block count (3) left them 4 workers, so under ultra / max a minute of unwrapping dev ran on ~4-9 cores
    let wide = light_jobs().max(4);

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
    // (whole files left out, in the files' bytes; the chunk duplicates below are counted in unwrapped bytes)
    let dup_files = dup;

    // --- unwrap: every file becomes units
    let to_scan: u64 = data.iter().enumerate().filter(|(i, _)| twin[*i].is_none() && cross[*i].is_none()).map(|(_, d)| d.len() as u64).sum();
    crate::progress::scan_total(to_scan);
    crate::progress::phase("unwrapping formats");
    // bytes of the files finished (exp 247: the overall bar; the scan count reaches the end while the last big
    // files are still being taken apart and checked)
    crate::progress::phase_total(to_scan, false);
    let exts: Vec<String> = entries.iter().map(|e| ext_of(&e.path)).collect();
    // the costliest files first (exp 180): in name order one late FLAC / PNG kept a single core busy for seconds
    // after everything else was unwrapped (high, dev: 2.5 s idle; ultra, tiny: 10 s). Cost per byte: audio runs an
    // LMS cascade (and is checked by rebuilding it), PNG / PDF / office files inflate and re-deflate. Results stay
    // in file order (the archive does not change).
    let cost = |i: usize| -> u64 {
        let w = match exts[i].as_str() {
            "flac" | "wav" => 16,
            "png" | "pdf" | "docx" | "xlsx" | "pptx" | "odt" | "zip" | "jar" | "apk" | "epub" | "gz" | "tgz" => 4,
            // decoded to coefficients, re-encoded and compared: ~0.25 s per MB (exp 253)
            "jpg" | "jpeg" | "jfif" | "mp3" => 16,
            // multi-frame zstd / nested textures / slow decompressors: start early so they do not straggle last
            "blend" | "spp" | "sppr" | "psd" | "7z" | "xz" | "lzma" | "bz2" => 8,
            _ => 1,
        };
        data[i].len() as u64 * w
    };
    let mut uorder: Vec<usize> = (0..data.len()).collect();
    uorder.sort_by_key(|&i| std::cmp::Reverse(cost(i)));
    crate::precomp::remember_rebuilds(); // (exp 228: for the check below)
    // (not waiting for the coders of the batches before: `unslotted`)
    let exploded_o: Vec<(Vec<u8>, Vec<Unit>)> = par_map(data.len(), wide, |k| unslotted(|| {
        let i = uorder[k];
        if twin[i].is_some() {
            return (Vec::new(), Vec::new());
        }
        if let Some(r) = &cross[i] {
            return (r.clone(), Vec::new());
        }
        let check = |recipe: &[u8], units: &[Unit], blank: &Option<unwrap::Blank>| {
            let parts: Vec<&[u8]> = units.iter().map(|u| &u.data[..]).collect();
            implode_check_b(&parts, recipe, &data[i], blank.as_ref())
        };
        let _busy = crate::progress::item_active(&entries[i].path, data[i].len() as u64);
        let (mut recipe, mut units, mut blank) = explode_b(&data[i], &exts[i], true);
        if !recipe.is_empty() {
            crate::progress::found(&exts[i], units.iter().map(|u| u.data.len() as u64).sum());
        }
        if !recipe.is_empty() {
            // the rebuild must give the file back; if it does not, retry without the zip fields, then keep the
            // file as it is
            // (once: a file that passes is not rebuilt a second time, which for a disk image took as long again)
            let mut ok = check(&recipe, &units, &blank);
            if !ok && unwrap::has_zip_fields(&recipe) {
                (recipe, units, blank) = explode_b(&data[i], &exts[i], false);
                ok = check(&recipe, &units, &blank);
            }
            if !ok {
                say!("sloot: {}: rebuild check failed, stored without unwrapping", entries[i].path);
                crate::progress::phase_add(data[i].len() as u64);
                return (Vec::new(), vec![Unit { user: data[i].len() as u64, data: data[i].clone(), key: None, depth: MAX_DEPTH, hint: None }]);
            }
        }
        crate::progress::phase_add(data[i].len() as u64);
        (recipe, units)
    }));
    let mut exploded: Vec<(Vec<u8>, Vec<Unit>)> = (0..data.len()).map(|_| (Vec::new(), Vec::new())).collect();
    for (k, v) in exploded_o.into_iter().enumerate() {
        exploded[uorder[k]] = v;
    }
    drop(data);
    let limit_cap = (crate::knobs::cfg().memory_limit_mb > 0).then(|| (crate::knobs::cfg().block_mb << 20).max(1 << 20));
    let mut units: Vec<Unit> = Vec::new();
    let mut file_units: Vec<(usize, usize)> = Vec::with_capacity(exploded.len()); // first unit, count
    for (i, (recipe, us)) in exploded.into_iter().enumerate() {
        entries[i].recipe = recipe;
        let first = units.len();
        for u in us {
            let piece_cap = limit_cap.and_then(|c| match u.hint {
                None | Some((_, 0xE0..=0xE2)) => Some(c),
                Some((st, ch)) if (1..=4).contains(&ch) && st > 0 => Some((c / st as usize) * st as usize).filter(|&p| p > 0),
                Some((s, 0xA0)) if s > 0 => {
                    let frame = ((s >> 8) as usize).max(1) * ((s & 0xFF) as usize).max(1);
                    Some((c / frame) * frame).filter(|&p| p > 0)
                }
                _ => None,
            });
            match piece_cap {
                Some(pc) if u.data.len() > pc => {
                    let total = u.data.len() as u64;
                    let mut given = 0u64;
                    let chunks: Vec<&[u8]> = u.data.chunks(pc).collect();
                    for (k, ch) in chunks.iter().enumerate() {
                        let part_user = if k + 1 == chunks.len() { u.user.saturating_sub(given) } else { (u.user as u128 * ch.len() as u128 / total as u128) as u64 };
                        given += part_user;
                        units.push(Unit { data: ch.to_vec(), key: u.key.clone(), depth: u.depth, hint: u.hint, user: part_user });
                    }
                }
                _ => units.push(u),
            }
        }
        file_units.push((first, units.len() - first));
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
    let unit_bytes: u64 = units.iter().map(|u| u.data.len() as u64).sum();
    crate::progress::phase_total(2 * unit_bytes, false);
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
        let d = &units[u].data;
        let cs = &all_cuts[u];
        let out = if wide > 1 && d.len() >= 16 << 20 && cs.len() >= 256 {
            let target = (wide * 2).max(2);
            let csz = cs.len().div_ceil(target);
            let nc = cs.len().div_ceil(csz);
            let parts: Vec<Vec<[u8; 16]>> = par_map_work(nc, wide.min(nc), |ci| {
                let lo = ci * csz;
                let hi = (lo + csz).min(cs.len());
                let mut s = if lo == 0 { 0 } else { cs[lo - 1] };
                let mut local = Vec::with_capacity(hi - lo);
                for &e in &cs[lo..hi] {
                    local.push(hash128(&d[s..e]));
                    s = e;
                }
                local
            });
            let mut v = Vec::with_capacity(cs.len());
            for mut p in parts {
                v.append(&mut p);
            }
            v
        } else {
            let mut s = 0;
            cs.iter()
                .map(|&e| {
                    let h = hash128(&d[s..e]);
                    s = e;
                    h
                })
                .collect()
        };
        crate::progress::phase_add(d.len() as u64);
        out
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
    // exp 326: near copies of a text (a book as .mobi and as .epub) share a block, side by side
    near_copies(&mut units, &resid);
    // --- blocks: units with the same key share a block (up to the cap), the others stand alone
    let mut cap = crate::knobs::cfg().block_mb << 20;
    // exp 330: a key group that repeats itself (see `WHOLE_REPEATS`) or is text stays whole under
    // the main model, in blocks up to 64 MB instead of the cap below: 862 .NFO files (8.3 MB) were 745 KB in 1 MB
    // blocks, 477 KB whole; dev text -2.2 %, executables -0.5 % (a group of resources), nothing larger. Blocks this
    // makes longer than the cap are ganged (`wide_block`), so they do not keep one core busy for long
    let mut whole: std::collections::HashSet<String> = std::collections::HashSet::new();
    if !crate::knobs::cfg().light_coders() && crate::knobs::cfg().group_by_kind {
        // text: 95 % of the group's first 1 MB printable or tab, CR, LF
        let text = |k: &str| {
            let (mut n, mut t) = (0usize, 0usize);
            for (u, r) in resid.iter().enumerate() {
                if units[u].key.as_deref() == Some(k) && n < 1 << 20 {
                    for &c in r.iter().take((1 << 20) - n) {
                        n += 1;
                        t += (c >= 32 || c == 9 || c == 10 || c == 13) as usize;
                    }
                }
            }
            n > 0 && t * 100 >= n * 95
        };
        for (k, bytes, f) in cross_repeats(&units, &resid) {
            if bytes > 1 << 20 && (f >= WHOLE_REPEATS || text(&k)) {
                whole.insert(k);
            }
        }
    }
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
    let mut widened: Vec<bool> = Vec::new();
    let mut buser: Vec<f64> = Vec::new(); // per block: bytes of the user's files it holds (progress ratio only)
    let mut last: Option<usize> = None;
    for &u in &order {
        let join = match last {
            Some(l) => units[u].key.is_some() && units[l].key == units[u].key && units[l].depth == units[u].depth && raws.last().unwrap().0.len() + resid[u].len() <= if units[u].key.as_deref().is_some_and(|k| k.starts_with("*nc-") || whole.contains(k)) { 64 << 20 } else { cap },
            None => false,
        };
        if !join {
            raws.push((Vec::new(), units[u].depth, units[u].hint));
            buser.push(0.0);
            widened.push(false);
        } else if raws.last().unwrap().0.len() + resid[u].len() > cap {
            *widened.last_mut().unwrap() = true;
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
    // the share left to code, in the files' bytes: whole duplicate files in those bytes, repeated chunks as their
    // share of the unwrapped bytes (adding the two scales made a folder of PSDs and Substance files, 0.9 GB that
    // unwrap to 6.5 GB, read as all duplicates: a coding time of 0 put the bar at 100 % before coding began)
    let chunk_share = if unit_bytes > 0 { (dup - dup_files).min(unit_bytes) as f64 / unit_bytes as f64 } else { 0.0 };
    let unique = (raw.saturating_sub(dup_files) as f64 * (1.0 - chunk_share)) as u64;
    crate::progress::prepared(raw, raw - unique.min(raw));
    Ok(Prep { entries, raws, buser, wide: widened, chunks, sds, raw, dup, next_rest: None })
}

/// Code a prepared batch's blocks (largest first so the long ones start early); `drained` is called once every
/// block has been started (the next batch may begin on the cores that free up). Streams in block order.
pub fn code(p: &Prep, drained: &(dyn Fn() + Sync)) -> Vec<Stream> {
    let (raws, buser) = (&p.raws, &p.buser);
    // exp 322: by expected time, not length: a group of JBIG2 pages (its segments' bytes) takes ~6 s a MB on one core
    // against 1 to 3 for text, so page groups that started last kept a few cores busy for 20 s after the rest
    let time = |b: usize| raws[b].0.len() as u64 * if matches!(raws[b].2, Some((_, crate::bilevel::JBIG2))) { 6 } else { 1 };
    let mut big: Vec<usize> = (0..raws.len()).collect();
    big.sort_by_key(|&b| std::cmp::Reverse(time(b)));
    let raws_sum: u64 = raws.iter().map(|r| r.0.len() as u64).sum();
    match p.next_rest {
        Some(rest_bytes) => crate::progress::expect_part_rest(raws_sum, rest_bytes),
        None => crate::progress::expect_part(raws_sum),
    }
    crate::progress::batch_queued(raws.len(), p.next_rest.is_some_and(|r| r > 0));
    let lens: Vec<u64> = big.iter().map(|&b| raws[b].0.len() as u64).collect();
    let times: Vec<u64> = big.iter().map(|&b| time(b)).collect();
    let coded = par_blocks_by(crate::knobs::live_cfg().light_coders(), &lens, &times, drained, |k| {
        let s = loop {
            let (s, restarted) = crate::knobs::with_live_profile(|| {
                let (d, depth, hint) = &raws[big[k]];
                crate::progress::begin_block(buser[big[k]] as u64, d.len() as u64);
                set_wide_block(p.wide[big[k]]);
                let s = encode_stream_h(d, *depth, *hint);
                set_wide_block(false);
                (s, crate::knobs::profile_changed())
            });
            if !restarted {
                break s;
            }
            crate::progress::abort_block();
        };
        crate::progress::block_finished();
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
    let mut created_ms = now_ms();
    if let Some(ix) = old_ix {
        comment = ix.comment;
        settings = Some(ix.settings);
        if ix.created_ms != 0 {
            created_ms = ix.created_ms;
        }
        let new: std::collections::HashSet<String> = entries.iter().map(Entry::key).collect();
        let mut all = merge_old(ix.entries, &entries, &new, if opt.specials { opt.versions } else { None });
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
    let ix = Index { blocks, entries, chunks, comment, sds, host: HOST, light, settings, created_ms, changed_ms: now_ms() };
    Ok((o, Stats { files: nfiles, folders: nfolders, raw, dup, blocks: nblocks }, ix))
}

/// The old entries that stay next to the `new` ones (`keys`: theirs): those no new entry replaces. A file's streams
/// go when the file is replaced. With `versions` a replaced file whose content changed stays as an earlier version
/// (`name;N`, numbered on from its last one), at most that many of one file kept (0: no limit; the oldest go first);
/// its streams are not kept with it. A file computed from another one (git pack indexes) is not kept that way:
/// it is rebuilt from its source's current version.
fn merge_old(old: Vec<Entry>, new: &[Entry], keys: &std::collections::HashSet<String>, versions: Option<u32>) -> Vec<Entry> {
    let replaced = |e: &Entry| keys.contains(&entry_key(&e.path, None, 0));
    let new_of: HashMap<String, &Entry> = new.iter().filter(|e| e.is_file()).map(|e| (name_key(&e.path), e)).collect();
    // the last version number of each file
    let mut last: HashMap<String, u32> = HashMap::new();
    for e in old.iter().filter(|e| e.version > 0) {
        let v = last.entry(name_key(&e.path)).or_default();
        *v = (*v).max(e.version);
    }
    let mut out = Vec::with_capacity(old.len());
    for mut e in old {
        if e.version > 0 {
            out.push(e); // never replaced: its key has its number
        } else if e.stream.is_some() {
            if !replaced(&e) && !keys.contains(&e.key()) {
                out.push(e);
            }
        } else if !keys.contains(&e.key()) {
            out.push(e);
        } else if let (Some(_), true, Some(n)) = (versions, e.is_file() && unwrap::cross_of(&e.recipe).is_none() && e.link.is_none(), new_of.get(&name_key(&e.path))) {
            // only a change makes a version
            if n.size != e.size || n.crc != e.crc {
                let v = last.entry(name_key(&e.path)).or_default();
                *v += 1;
                e.version = *v;
                out.push(e);
            }
        }
    }
    if let Some(max) = versions.filter(|&m| m > 0) {
        // the newest `max` of each file stay
        let mut count: HashMap<String, Vec<u32>> = HashMap::new();
        for e in out.iter().filter(|e| e.version > 0) {
            count.entry(name_key(&e.path)).or_default().push(e.version);
        }
        let floor: HashMap<String, u32> = count
            .into_iter()
            .filter(|(_, v)| v.len() > max as usize)
            .map(|(k, mut v)| {
                v.sort_unstable();
                (k, v[v.len() - max as usize])
            })
            .collect();
        out.retain(|e| e.version == 0 || floor.get(&name_key(&e.path)).is_none_or(|&f| e.version >= f));
    }
    out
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
    let want: Vec<String> = paths.iter().map(|p| select::arc_path(p)).collect();
    let n0 = ix.entries.len();
    // a path or a folder prefix, with or without regard to case
    let hit = |p: &str, w: &str, exact: bool| {
        let (p, w) = if exact { (p.to_string(), w.to_string()) } else { (p.to_ascii_lowercase(), w.to_ascii_lowercase()) };
        p == w || (p.len() > w.len() && p.starts_with(w.as_str()) && p.as_bytes()[w.len()] == b'/')
    };
    // per pattern: exact case first; case-insensitive only if nothing matches exactly (A.txt and a.txt can coexist)
    // (a file takes its streams and earlier versions with it; `name:stream` and `name;N` take only that one)
    let hits = |e: &Entry, w: &str, exact: bool| hit(&e.path, w, exact) || (e.stream.is_some() || e.version > 0) && hit(&e.shown(), w, exact);
    let exact: Vec<bool> = want.iter().map(|w| ix.entries.iter().any(|e| hits(e, w, true))).collect();
    ix.entries.retain(|e| !want.iter().zip(&exact).any(|(w, &x)| hits(e, w, x)));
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
    let mut new = Index { blocks: Vec::new(), entries: ix.entries.clone(), chunks: Vec::new(), comment: ix.comment.clone(), sds: ix.sds.clone(), host: ix.host, light: ix.light, settings: ix.settings.clone(), created_ms: ix.created_ms, changed_ms: ix.changed_ms };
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
        // the skeleton is the first unit: the 30 bytes around the stream (the listing weighs it 1:1)
        assert_eq!(skeleton_len(&recipe), Some(units[0].data.len() as u64));
        assert_eq!(units[0].data.len(), data.len() - z.len());
        assert_eq!(skeleton_len(&[]), None);
        let parts: Vec<&[u8]> = units.iter().map(|u| &u.data[..]).collect();
        assert!(implode_check(&parts, &recipe, &data));
        assert_eq!(implode_parts(&parts, &recipe).unwrap(), data);
        for k in [at + z.len() / 2, 3, data.len() - 2] {
            let mut bad = data.clone();
            bad[k] ^= 1;
            assert!(!implode_check(&parts, &recipe, &bad), "a change at {k} is seen");
        }
    }

    fn file(p: &str, crc: u32) -> Entry {
        Entry { path: p.into(), size: 4, crc, mtime_ms: 1000, ..Default::default() }
    }

    /// Times on both sides of 1970-01-01 00:00 come back as they were; the slots older readers know hold the ones
    /// after it (from 1970, as before) and 0 for the others, which those readers show as no time.
    #[test]
    fn times_before_and_at_1970_are_kept() {
        let e70 = fsx::MS_1601_TO_1970;
        let mut entries = vec![file("after", 1), file("at", 2), file("before", 3), file("none", 4)];
        entries[0].mtime_ms = e70 + 5;
        entries[1].mtime_ms = e70;
        entries[1].ctime_ms = e70 - 1;
        entries[2].mtime_ms = 1000;
        entries[2].mtime_ns = 7;
        entries[2].atime_ms = e70 + 9;
        entries[3].mtime_ms = 0;
        let empty = || Index { blocks: Vec::new(), entries: Vec::new(), chunks: Vec::new(), comment: String::new(), sds: Vec::new(), host: 0, light: false, settings: Vec::new(), created_ms: 0, changed_ms: 0 };
        let ix = Index { entries, ..empty() };
        let back = de_index(&ser_index(&ix)).unwrap();
        let t = |e: &Entry| (e.mtime_ms, e.mtime_ns, e.ctime_ms, e.ctime_ns, e.atime_ms, e.atime_ns);
        assert_eq!(back.entries.iter().map(t).collect::<Vec<_>>(), ix.entries.iter().map(t).collect::<Vec<_>>());
        // an older reader: the slots without tag 13
        assert_eq!((since_1970(e70 + 5), since_1970(e70), since_1970(1000), since_1970(0)), (5, 0, 0, 0));
        assert_eq!((since_1601(5), since_1601(0)), (e70 + 5, 0));
        // tag 13 by hand: one entry's modification time 5 ms after 1601 is read; a time from 1970 on, or of a kind
        // that is not one, is damage
        let tagged = |which: u8, t: u64| {
            let mut v = vec![1, 0, which];
            put_var(&mut v, t);
            v.push(0);
            let mut raw = ser_index(&Index { entries: vec![file("f", 1)], ..empty() });
            put_var(&mut raw, 13);
            put_var(&mut raw, v.len() as u64);
            raw.extend_from_slice(&v);
            de_index(&raw)
        };
        assert_eq!(tagged(0, 5).unwrap().entries[0].mtime_ms, 5);
        assert!(tagged(0, e70 + 1).is_err());
        assert!(tagged(3, 5).is_err());
    }

    /// `--from` names a folder of the archive as `--only` names paths; a file or no such folder is refused.
    #[test]
    fn from_names_a_folder_however_written() {
        let ix = Index { entries: vec![dir("Docs"), file("Docs/a.txt", 1), file("top/sub/b.txt", 2)], blocks: Vec::new(), chunks: Vec::new(), comment: String::new(), sds: Vec::new(), host: 0, light: false, settings: Vec::new(), created_ms: 0, changed_ms: 0 };
        let f = |g: &str| read::from_folder(&ix, g);
        for g in ["Docs", "Docs/", "./Docs", "/Docs/"] {
            assert_eq!(f(g).as_deref(), Ok("Docs"), "{g}");
        }
        // a folder only above an entry (no entry of its own)
        assert_eq!(f("top/sub").as_deref(), Ok("top/sub"));
        assert_eq!(f("").as_deref(), Ok(""));
        assert_eq!(f("docs").is_ok(), cfg!(windows));
        assert!(f("Docs/a.txt").unwrap_err().contains("is a file"));
        assert!(f("top/su").unwrap_err().contains("no such folder"));
    }

    /// Format 94's index fields come back as written; a damaged reference or a link on a folder is refused.
    #[test]
    fn index_keeps_links_streams_versions_and_times() {
        let link = fsx::Link { kind: fsx::JUNCTION, target: "top/sub".into(), inside: true };
        let mut entries = vec![dir("top"), file("top/a.txt", 1), file("top/a.txt", 2), file("top/a.txt", 3), Entry { link: Some(link.clone()), ..file("top/j", 0) }];
        entries[4].size = 0;
        entries[1].mtime_ns = 999_999;
        entries[1].ctime_ns = 1;
        entries[1].atime_ms = 77;
        entries[1].atime_ns = 5;
        entries[2].stream = Some("Zone.Identifier".into());
        entries[3].version = 7;
        let ix = Index { blocks: Vec::new(), entries, chunks: Vec::new(), comment: String::new(), sds: Vec::new(), host: 0, light: false, settings: Vec::new(), created_ms: 11, changed_ms: 22 };
        let back = de_index(&ser_index(&ix)).unwrap();
        let shown: Vec<String> = back.entries.iter().map(Entry::shown).collect();
        assert_eq!(shown, ["top", "top/a.txt", "top/a.txt:Zone.Identifier", "top/a.txt;7", "top/j"]);
        let a = &back.entries[1];
        assert_eq!((a.mtime_ns, a.ctime_ns, a.atime_ms, a.atime_ns), (999_999, 1, 77, 5));
        assert_eq!(back.entries[4].link, Some(link));
        assert!(back.entries[4].is_symlink() && !back.entries[4].is_file() && back.entries[1].is_file() && !back.entries[2].is_file() && !back.entries[3].is_file());
        assert_eq!((back.created_ms, back.changed_ms), (11, 22));
        // the listing shown without a password keeps them
        let l = listing_of(&back);
        assert_eq!(l.entries.iter().map(Entry::shown).collect::<Vec<_>>(), shown);
        // three keys for three entries of one path
        let keys: std::collections::HashSet<String> = back.entries.iter().map(Entry::key).collect();
        assert_eq!(keys.len(), 5);
        // damaged: a link on a folder, a stream name that leaves its file, a sub-millisecond past 999,999
        let bad = |f: &dyn Fn(&mut Index)| {
            let mut b = de_index(&ser_index(&ix)).unwrap();
            f(&mut b);
            de_index(&ser_index(&b)).is_err()
        };
        assert!(bad(&|b| b.entries[0].link = Some(fsx::Link { kind: fsx::SYMLINK_DIR, target: "x".into(), inside: false })));
        assert!(bad(&|b| b.entries[2].stream = Some("../x".into())));
        assert!(bad(&|b| b.entries[1].mtime_ns = 1_000_000));
        assert!(bad(&|b| b.entries[3].link = Some(fsx::Link { kind: fsx::HARD, target: "top/a.txt".into(), inside: true })));
        // an entry number past the end
        let mut raw = ser_index(&Index { entries: vec![file("f", 1)], ..de_index(&ser_index(&ix)).unwrap() });
        raw.extend_from_slice(&[11, 2, 1, 5]);
        assert!(de_index(&raw).is_err());
    }

    /// Adding to an archive: replaced files become earlier versions only when asked and only when they changed; a
    /// replaced file's streams go with it.
    #[test]
    fn replaced_files_become_versions() {
        let stream = |p: &str| Entry { stream: Some("s".into()), ..file(p, 9) };
        let old = vec![dir("d"), file("d/a", 1), stream("d/a"), file("d/b", 1), Entry { version: 2, ..file("d/a", 0) }, file("d/c", 1)];
        let new = vec![file("d/a", 5), file("d/b", 1)];
        let keys: std::collections::HashSet<String> = new.iter().map(Entry::key).collect();
        let shown = |v: &[Entry]| v.iter().map(Entry::shown).collect::<Vec<_>>();
        // without versions: replaced, the stream gone with its file
        assert_eq!(shown(&merge_old(old.clone(), &new, &keys, None)), ["d", "d/a;2", "d/c"]);
        // with: d/a changed (kept as version 3), d/b did not (no version)
        assert_eq!(shown(&merge_old(old.clone(), &new, &keys, Some(0))), ["d", "d/a;3", "d/a;2", "d/c"]);
        // at most one of each: the newest stays
        let v = merge_old(old, &new, &keys, Some(1));
        assert_eq!(shown(&v), ["d", "d/a;3", "d/c"]);
    }

    fn dir(p: &str) -> Entry {
        Entry { path: p.into(), dir: true, ..Default::default() }
    }

    fn archive_of(names: &[&str]) -> Vec<u8> {
        let ix = Index { blocks: Vec::new(), entries: names.iter().map(|n| dir(n)).collect(), chunks: Vec::new(), comment: String::new(), sds: Vec::new(), host: 0, light: false, settings: Vec::new(), created_ms: 0, changed_ms: 0 };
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
        let list: Vec<Item> = files
            .iter()
            .map(|(n, d)| {
                std::fs::write(dir.join(n), d).unwrap();
                Item { rel: n.to_string(), disk: dir.join(n), kind: ItemKind::File, mtime: None }
            })
            .collect();
        let (a, _, _) = create_list(&list, None, &Options { key, ..Default::default() }).unwrap();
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
            let n = read::unpack(&a, &ix, Some(&out), None, &read::Unpack { overwrite: read::Overwrite::Always, ..Default::default() }, budget).unwrap();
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
        let names = |skip: &[PathBuf]| -> Vec<String> { listing_sized(&[dir.join("top")], &Find { skip: skip.to_vec(), ..Default::default() }).unwrap().0.into_iter().map(|e| e.rel).collect() };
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
        assert!(list.len() == 2 && list[1].rel.ends_with("/a\u{fffd}") && std::fs::read(&list[1].disk).unwrap() == b"x", "{list:?}");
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
