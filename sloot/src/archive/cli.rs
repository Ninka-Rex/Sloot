//! Command line for folder archives: `a x l t rm compact comment repair` and their options.
//!
//! On disk an archive file is `[settings prefix] archive [recovery record]`. Reading cuts the recovery record off
//! (and, if the protected bytes are damaged, repairs them in memory first). A change never touches the file: the new
//! one is written next to it, with a new recovery record of the same strength, and renamed over it.

use super::{crypt, recovery, Options};
use crate::progress;
use zeroize::Zeroizing;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "  sloot a [opts] <out.sloot> <path>...   archive files and folders (folder structure kept, duplicates stored
                                  once); an existing archive is added to (same path = replaced). The archive
                                  name may hold {date}, {time} and {datetime}: the local time now (2026-12-07,
                                  14-05-09)
  sloot x [opts] <in.sloot> [folder]   unpack (default: current folder)
  sloot l [opts] <in.sloot>       list
  sloot t [opts] <in.sloot>       test: decode everything and check every file's checksum, write nothing
  sloot rm [opts] <in.sloot> <path>...   remove files or folders (paths as `sloot l` prints them); their data
                                  stays in the file until `compact`, unless --purge is given
  sloot compact [opts] <in.sloot> rewrite without the data of removed / replaced files
  sloot comment [opts] <in.sloot> <text>   set the archive comment (\"\" clears it); or --comment-file=<file> instead of <text>
  sloot repair <in.sloot>         rebuild damaged bytes from the recovery record (in place)
  sloot rr [opts] <in.sloot> <percent>   add or replace the recovery record in place (0 removes it)
  sloot encrypt [-e=cipher] [opts] <in.sloot>   encrypt an unencrypted archive in place (no recompression);
                                  an encrypted one gets a new password (--new-password=, else asked)
  sloot decrypt [opts] <in.sloot> remove the encryption in place (needs the password)
Options:
  -p <profile>, --profile=<profile>   fastest, fast, normal, medium, high (default), ultra
  -e, --encrypt[=cipher]          encrypt with a password (new archives only); ciphers: aes256 (default), chacha,
                                  twofish, serpent, camellia, threefish, cascade (AES-256 inside XChaCha20)
  --show-names                    with -e: file names, sizes and times stay readable without the password
  --kdf=fast|normal|strong        password hashing cost (Argon2id 64 MB / 256 MB / 1 GB; default normal)
  --password=<pw>                 password (else SLOOT_PASSWORD, else asked)
  --new-password=<pw>             with encrypt on an encrypted archive: the new password (else asked)
  --comment=<text>, --comment-file=<file>   archive comment
  --acl                           store NTFS permissions (owner, group, access list); with x: restore them
  --rr=<percent>                  add a recovery record (e.g. 3 or 0.5); --rr=0 removes it
  --sfx                           with a: make a self-extracting .exe (run it to unpack next to it)
  --purge                         with rm: delete for good (rewrites the archive now; recodes shared blocks)
  --exclude=<path or mask>        with a: leave out this file or folder (a disk path), or every name that matches a
                                  mask (*.tmp; with a / it is matched against the whole path: photos/*/raw); repeatable
  --exclude-name=<mask>           with a: leave out every name that matches, with or without wildcards (Thumbs.db,
                                  *.tmp); never a disk path; repeatable
  --include=<mask>                with a: only files whose name matches (*.pdf); repeatable
  --newer=<when>, --older=<when>  with a: only files modified at or after / before a local date (2026-12-01,
                                  2026-12-01T14:30) or an age (90m, 12h, 7d, 2w)
  --update=add|newer|fresh|sync   with a on an archive: add everything (default); add new files and replace changed
                                  ones; only replace changed ones; or as newer and also remove from the archive what
                                  is no longer in the folders given
  --versions[=N]                  with a: keep a replaced file as an earlier version (name;1, name;2, ...), at most N
                                  of each (no limit without N); with x: unpack the earlier versions too
  --links=store|follow|skip       with a: store symbolic links, junctions and hard links as links (default), archive
                                  what they lead to, or leave them out
  --links=inside|all|none         with x: make the links that lead inside the folder unpacked into (default), all of
                                  them, or none
  --streams                       with a: store NTFS file streams (Windows; the mark on downloaded files is one)
  --atime                         with a: store last access times
  --move                          with a: delete the files once they are in the archive and it tests OK (a file that
                                  changed meanwhile is kept)
  --volume=<size>                 with a: split the new archive into parts of this size (100M, 4.7G):
                                  name.part1.sloot, name.part2.sloot, ... (x, l and t take any part)
  --each                          with a: one archive per input. <out.sloot> is then the folder they go to (named
                                  <input name>.sloot: report.pdf.sloot) or a name with {name} or {stem} in it
                                  ({stem}: without the extension)
  --archive-time=newest           with a: give the archive file the time of its newest file
  --unreadable=ask|retry|skip|fail   with a: what to do with a file that cannot be read (locked by another
                                  program, no permission). ask (default) asks at the terminal, and stops where there
                                  is no one to ask; retry tries again a few times, then asks; skip leaves it out
                                  and goes on (listed, with the reason); fail stops at the first one
  --overwrite=ask|always|skip|older|rename   with x: what to do with files already there (default ask; without
                                  a terminal to ask, unpacking stops if any are there)
  --no-mark                       with x: do not mark the unpacked files as downloaded when the archive is (Windows)
  --only=<path or mask>           with x: only this file or folder (as `sloot l` prints it), or what matches a mask
                                  (*.pdf, docs/*.txt); repeatable
  --from=<folder>                 with x: write paths relative to this archive folder (--only entries inside it)
  --args-temp=<file>              take the arguments in <file> in its place, then delete the file (for programs
                                  that start sloot with more files than a command line holds)
";

#[derive(Default, Clone)]
struct Flags {
    encrypt: Option<crypt::Cipher>,
    show_names: bool,
    kdf: Option<(u32, u32)>,
    password: Option<Zeroizing<String>>,
    new_password: Option<Zeroizing<String>>,
    comment: Option<String>,
    acl: bool,
    rr_x10: Option<u32>,
    profile: Option<String>,
    sfx: bool,
    purge: bool,
    details: bool,
    only: Vec<String>,
    exclude: Vec<PathBuf>,
    from: String,
    /// --exclude with a wildcard
    masks: Vec<String>,
    include: Vec<String>,
    newer: Option<String>,
    older: Option<String>,
    update: Update,
    versions: Option<u32>,
    links: Option<String>,
    streams: bool,
    atime: bool,
    move_files: bool,
    volume: Option<u64>,
    each: bool,
    newest_time: bool,
    overwrite: Option<super::read::Overwrite>,
    unreadable: Option<super::unreadable::Policy>,
    no_mark: bool,
    /// the options given, for checking that they go with the command
    given: Vec<String>,
}

impl Flags {
    /// What `a` takes of the files it finds.
    fn filter(&self) -> Result<super::select::Filter, String> {
        let now = std::time::SystemTime::now();
        let when = |s: &Option<String>| s.as_deref().map(|s| super::select::parse_when(s, now)).transpose();
        let masks = |v: &[String]| v.iter().map(|m| super::select::Mask::new(m)).collect::<Result<Vec<_>, _>>();
        Ok(super::select::Filter { include: masks(&self.include)?, exclude: masks(&self.masks)?, newer: when(&self.newer)?, older: when(&self.older)? })
    }
}

/// Options that go with one command only.
const ONLY_A: &[&str] = &["--unreadable", "--include", "--newer", "--older", "--update", "--streams", "--atime", "--move", "--volume", "--each", "--archive-time", "--sfx", "--exclude", "--exclude-name"];
const ONLY_X: &[&str] = &["--overwrite", "--no-mark", "--only", "--from"];

/// Self-extracting archive: `<sloot program> <archive file> <offset of the archive file:u64le> "SLOOTSFX"`.
const SFX_TAG: &[u8; 8] = b"SLOOTSFX";

/// The archive file inside a self-extracting one (None: not an SFX).
fn sfx_body(file: &[u8]) -> Option<usize> {
    let n = file.len();
    if n < 16 || &file[n - 8..] != SFX_TAG {
        return None;
    }
    let off = u64::from_le_bytes(file[n - 16..n - 8].try_into().unwrap()) as usize;
    (off < n - 16).then_some(off)
}

/// Started without arguments: if this program carries an archive (an SFX), unpack it next to the program.
/// None: not an SFX.
pub fn sfx_main() -> Option<Result<(), String>> {
    let exe = std::env::current_exe().ok()?;
    let mut f = std::fs::File::open(&exe).ok()?;
    use std::io::{Read, Seek, SeekFrom};
    let len = f.seek(SeekFrom::End(0)).ok()?;
    if len < 16 {
        return None;
    }
    let mut t = [0u8; 16];
    f.seek(SeekFrom::End(-16)).ok()?;
    f.read_exact(&mut t).ok()?;
    if &t[8..] != SFX_TAG {
        return None;
    }
    let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    say!("sloot self-extracting archive: unpacking to {}", dir.display());
    let r = extract(&exe, &dir, &Flags::default(), false);
    if let Err(e) = &r {
        say!("sloot: {e}");
    }
    eprint!("press Enter to close ");
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    Some(r)
}

fn parse_flags(args: &[String]) -> Result<(Flags, Vec<String>), String> {
    let mut f = Flags::default();
    let mut rest = Vec::new();
    let mut only_paths = false;
    let mut want_profile = false;
    for a in args {
        if want_profile {
            f.profile = Some(a.clone());
            want_profile = false;
            continue;
        }
        if only_paths || !a.starts_with('-') || a == "-" {
            rest.push(a.clone());
            continue;
        }
        let (k, v) = match a.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (a.as_str(), None),
        };
        f.given.push(k.to_string());
        match k {
            "--" => only_paths = true,
            "-p" if v.is_none() => want_profile = true,
            "-p" | "--profile" => f.profile = Some(v.unwrap_or("").to_string()),
            "-e" | "--encrypt" => f.encrypt = Some(crypt::Cipher::parse(v.unwrap_or("aes256")).ok_or_else(|| format!("unknown cipher {:?}", v.unwrap_or("")))?),
            "--show-names" => f.show_names = true,
            "--kdf" => f.kdf = Some(crypt::kdf_preset(v.unwrap_or("")).ok_or("--kdf takes fast, normal or strong")?),
            "--password" => f.password = Some(Zeroizing::new(v.ok_or("--password=<pw>")?.to_string())),
            "--new-password" => f.new_password = Some(Zeroizing::new(v.ok_or("--new-password=<pw>")?.to_string())),
            "--comment" => f.comment = Some(v.unwrap_or("").to_string()),
            "--comment-file" => {
                let p = v.ok_or("--comment-file=<file>")?;
                let b = std::fs::read(p).map_err(|e| format!("--comment-file={p}: {e}"))?;
                f.comment = Some(String::from_utf8(b).map_err(|_| format!("--comment-file={p}: not text (UTF-8)"))?);
            }
            "--acl" => f.acl = true,
            "--sfx" => f.sfx = true,
            "--purge" => f.purge = true,
            "-v" | "--details" => f.details = true,
            "--exclude" => {
                let v = v.ok_or("--exclude=<file or folder on disk, or a name mask>")?;
                // (Unix allows * and ? in names: a path that is there is a path)
                if super::select::has_wild(v) && std::fs::symlink_metadata(v).is_err() {
                    super::select::Mask::new(v)?;
                    f.masks.push(v.to_string());
                } else {
                    f.exclude.push(PathBuf::from(v));
                }
            }
            "--exclude-name" => {
                let v = v.ok_or("--exclude-name=<name mask>")?;
                super::select::Mask::new(v)?;
                f.masks.push(v.to_string());
            }
            "--include" => {
                let v = v.ok_or("--include=<name mask>")?;
                super::select::Mask::new(v)?;
                f.include.push(v.to_string());
            }
            "--newer" | "--older" => {
                let v = v.ok_or(format!("{k}=<date or age>"))?;
                super::select::parse_when(v, std::time::SystemTime::now())?;
                *(if k == "--newer" { &mut f.newer } else { &mut f.older }) = Some(v.to_string());
            }
            "--update" => f.update = Update::parse(v.unwrap_or("")).ok_or("--update takes add, newer, fresh or sync")?,
            "--versions" => f.versions = Some(v.map(|n| n.parse::<u32>().map_err(|_| "--versions=<how many to keep>")).transpose()?.unwrap_or(0)),
            "--links" => f.links = Some(v.ok_or("--links=<what to do with links>")?.to_string()),
            "--streams" => f.streams = true,
            "--atime" => f.atime = true,
            "--move" => f.move_files = true,
            "--volume" => f.volume = Some(super::volume::parse_size(v.ok_or("--volume=<part size>")?)?),
            "--each" => f.each = true,
            "--archive-time" => match v {
                Some("newest") => f.newest_time = true,
                _ => return Err("--archive-time takes newest".into()),
            },
            "--overwrite" => f.overwrite = Some(super::read::Overwrite::parse(v.unwrap_or("")).ok_or("--overwrite takes ask, always, skip, older or rename")?),
            "--unreadable" => f.unreadable = Some(super::unreadable::Policy::parse(v.unwrap_or("")).ok_or("--unreadable takes ask, retry, skip or fail")?),
            "--no-mark" => f.no_mark = true,
            "--only" => f.only.push(v.ok_or("--only=<path in the archive>")?.to_string()),
            "--from" => f.from = v.ok_or("--from=<folder in the archive>")?.to_string(),
            "--rr" => {
                let p: f64 = v.ok_or("--rr=<percent>")?.trim_end_matches('%').parse().map_err(|_| "--rr takes a percentage")?;
                if !(0.0..=100.0).contains(&p) {
                    return Err("--rr takes 0 to 100".into());
                }
                f.rr_x10 = Some((p * 10.0).round() as u32);
            }
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if want_profile {
        return Err("-p needs a profile after it".into());
    }
    Ok((f, rest))
}

/// A password's bytes, wiped when dropped. (What the operating system keeps of the command line or the environment
/// is out of reach.)
type Password = Zeroizing<Vec<u8>>;

fn bytes_of(mut p: Zeroizing<String>) -> Password {
    Zeroizing::new(std::mem::take(&mut *p).into_bytes())
}

/// A password typed at the terminal.
fn typed(prompt: &str) -> Result<Zeroizing<String>, String> {
    super::sysmeta::read_secret(prompt).map_err(|e| format!("cannot read a password: {e}"))
}

fn password(f: &Flags, confirm: bool) -> Result<Password, String> {
    if let Some(p) = &f.password {
        if confirm && p.is_empty() {
            return Err("empty password".into());
        }
        return Ok(Zeroizing::new(p.as_bytes().to_vec()));
    }
    if let Ok(p) = std::env::var("SLOOT_PASSWORD").map(Zeroizing::new) {
        if !p.is_empty() {
            return Ok(bytes_of(p));
        }
    }
    let p = typed("password: ")?;
    if confirm && *typed("again:    ")? != *p {
        return Err("the passwords differ".into());
    }
    if p.is_empty() {
        // (also what a run without a terminal reads: say how else to give it)
        return Err("no password given: type one, or give it with --password=<pw> or SLOOT_PASSWORD".into());
    }
    Ok(bytes_of(p))
}

/// An archive file in memory.
struct Loaded {
    file: Vec<u8>,                   // the whole file, protected bytes repaired if needed
    body: usize,                     // where the archive starts (after the settings prefix)
    end: usize,                      // where it ends (before the recovery record)
    rr: Option<recovery::Info>,      // the recovery record found
    repaired: bool,
    /// the files read: the archive's, or the parts of a split archive
    parts: Vec<PathBuf>,
}

impl Loaded {
    fn arc(&self) -> &[u8] {
        &self.file[self.body..self.end]
    }

    /// The archive's index. The settings header in front of the archive must be the one the index remembers.
    fn index(&self, key: Option<&crypt::Key>) -> Result<super::Index, String> {
        let ix = super::read_index(self.arc(), key)?;
        if ix.settings != self.file[..self.body] {
            return Err("the settings header at the start of the archive is damaged".into());
        }
        Ok(ix)
    }

    /// Whether this archive may be changed.
    fn writable(&self) -> Result<(), String> {
        if SFX_LOADED.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("self-extracting archives cannot be changed; unpack it and archive again".into());
        }
        if self.repaired {
            return Err("the archive is damaged: run `sloot repair` first".into());
        }
        if self.parts.len() > 1 {
            return Err("a split archive cannot be changed; unpack it and archive again".into());
        }
        Ok(())
    }

    /// The recovery record's strength after a change: as asked, else as before.
    fn rr_pct(&self, asked: Option<u32>) -> u32 {
        asked.or(self.rr.as_ref().map(|i| i.pct_x10)).unwrap_or(0)
    }

    /// The file up to byte `at` of the archive.
    fn head(&self, at: usize) -> &[u8] {
        &self.file[..self.body + at]
    }
}

fn load(path: &Path) -> Result<Loaded, String> {
    if path.is_dir() {
        return Err(format!("{}: this is a folder, not an archive", path.display()));
    }
    let (mut file, parts) = match super::volume::parts_of(path)? {
        Some(parts) => (super::volume::join(&parts)?, parts),
        None => (std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?, vec![path.to_path_buf()]),
    };
    if let Some(off) = sfx_body(&file) {
        file = file[off..file.len() - 16].to_vec();
        SFX_LOADED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let mut rr = recovery::find(&file);
    let mut repaired = false;
    let end = match &mut rr {
        Some(i) => {
            let r = recovery::repair(&mut file, i)?;
            if r.shift != 0 {
                say!("sloot: {} before the recovery record; the archive was put back in place from it", shifted(r.shift));
            }
            if r.bad_data > 0 {
                say!("sloot: {} damaged shards rebuilt from the recovery record (in memory; `sloot repair` fixes the file)", r.bad_data);
                repaired = true;
            } else if r.bad_parity > 0 || r.bad_frame || r.shift != 0 {
                say!("sloot: the recovery record itself is damaged (`sloot repair` rewrites it)");
                repaired = true;
            }
            i.plen
        }
        None => file.len(),
    };
    let (stored, rest) = crate::knobs::strip(&file[..end])?;
    if let Some((profile, knobs)) = stored {
        // the decoder reads the archive's stored settings (blocks do not carry their own); when adding files, `run`
        // has already set the same, so this does nothing then
        let _ = crate::knobs::set(profile, knobs);
    }
    let body = end - rest.len();
    Ok(Loaded { file, body, end, rr, repaired, parts })
}

/// The key for an existing archive (None if it is not encrypted).
fn key_for(l: &Loaded, f: &Flags) -> Result<Option<crypt::Key>, String> {
    match super::crypt_params(l.arc())? {
        None => Ok(None),
        Some(p) => Ok(Some(crypt::Key::derive(&p, &password(f, false)?)?)),
    }
}

static SFX_LOADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Make `parts`, one after the other plus a recovery record of `rr` tenths of a percent, the new content of `path`.
/// The index must read back with `key`; with `all_records` (every record was written anew or moved) each record must
/// open too. Returns the file's size.
fn commit(path: &Path, parts: &[&[u8]], rr: u32, key: Option<&crypt::Key>, all_records: bool) -> Result<usize, String> {
    let mut data = parts.concat();
    if rr > 0 {
        let rec = recovery::build(&data, rr);
        data.extend_from_slice(&rec);
    }
    replace_file(path, &data, |d| check_written(d, key, all_records))?;
    Ok(data.len())
}

fn check_written(file: &[u8], key: Option<&crypt::Key>, all_records: bool) -> Result<(), String> {
    let end = recovery::find(file).map_or(file.len(), |i| i.plen);
    let (_, arc) = crate::knobs::strip(&file[..end])?;
    let ix = super::read_index(arc, key)?;
    if ix.settings != file[..end - arc.len()] {
        return Err("internal error: the settings header does not match the index".into());
    }
    if all_records {
        for blk in &ix.blocks {
            super::record_check(arc, blk, key)?;
        }
    }
    Ok(())
}

/// Is `disk` the archive being written, or a temporary file of it? An archive inside the folder it is made from must
/// not pack itself.
fn is_own(disk: &Path, dir: &Path, name: &str) -> bool {
    if disk.parent() != Some(dir) {
        return false;
    }
    let n = disk.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let (n, name) = if cfg!(windows) { (super::fsx::fold_case(&n), super::fsx::fold_case(name)) } else { (n, name.to_string()) };
    n == name || (n.starts_with(&name) && n.ends_with(".sloot-tmp"))
}

/// Which files `a` takes into an archive it adds to.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Update {
    /// everything found; a file of the same path is replaced
    #[default]
    Add,
    /// files not in the archive, and those changed since (a later modification time)
    Newer,
    /// only files already in the archive that changed since: nothing new is added
    Fresh,
    /// as `Newer`, and what is no longer there is removed from the archive (below the folders given)
    Sync,
}

impl Update {
    fn parse(s: &str) -> Option<Update> {
        Some(match s {
            "add" => Update::Add,
            "newer" => Update::Newer,
            "fresh" | "freshen" => Update::Fresh,
            "sync" => Update::Sync,
            _ => return None,
        })
    }
}

/// The items to add under `mode`, given the archive's current entries (`old`); with `Sync`, also the archive
/// paths to remove. A file is changed when its modification time is later than the stored one (to the millisecond:
/// archives before format 94 kept no finer time). Its streams go with it.
fn by_update(mode: Update, list: Vec<super::Item>, sizes: Vec<u64>, old: &super::Index) -> (Vec<super::Item>, Vec<u64>, Vec<String>) {
    use super::ItemKind;
    let stored: std::collections::HashMap<String, &super::Entry> = old.entries.iter().filter(|e| e.version == 0 && e.stream.is_none()).map(|e| (e.key(), e)).collect();
    let mut gone = Vec::new();
    if mode == Update::Sync {
        // the archive's entries below what was given that the walk did not find
        let found: std::collections::HashSet<String> = list.iter().map(super::Item::key).collect();
        let tops: Vec<String> = list.iter().filter(|it| !it.rel.contains('/')).map(|it| super::name_key(&it.rel)).collect();
        let below = |p: &str| {
            let k = super::name_key(p);
            tops.iter().any(|t| k == *t || k.strip_prefix(t.as_str()).is_some_and(|r| r.starts_with('/')))
        };
        let mut paths: Vec<&str> = old.entries.iter().filter(|e| e.version == 0 && e.stream.is_none() && below(&e.path) && !found.contains(&e.key())).map(|e| e.path.as_str()).collect();
        // (a folder that goes takes what is in it: those need not be named again)
        paths.sort_unstable();
        for p in paths {
            if !gone.iter().any(|g: &String| p.strip_prefix(g.as_str()).is_some_and(|r| r.starts_with('/'))) {
                gone.push(p.to_string());
            }
        }
    }
    let mut keep = Vec::with_capacity(list.len());
    let mut take_file = false;
    for it in &list {
        let k = match &it.kind {
            ItemKind::Dir => match stored.get(&it.key()) {
                // a folder that is new: added with what is in it (an empty one too); one already there: only if
                // something in it is added
                None => mode != Update::Fresh,
                Some(_) => false,
            },
            ItemKind::Stream(_) => take_file,
            ItemKind::File | ItemKind::Link(_) => {
                take_file = match stored.get(&it.key()) {
                    None => mode != Update::Fresh,
                    Some(e) => e.dir || super::fsx::time_parts(it.mtime).0 > e.mtime_ms,
                };
                take_file
            }
        };
        keep.push(k);
    }
    // folders kept for what is in them
    let mut full: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (it, &k) in list.iter().zip(&keep) {
        if k {
            let mut r = it.rel.as_str();
            while let Some(i) = r.rfind('/') {
                r = &r[..i];
                full.insert(r);
            }
        }
    }
    let keep: Vec<bool> = list.iter().zip(&keep).map(|(it, &k)| k || it.is_dir() && full.contains(it.rel.as_str())).collect();
    let (mut l, mut s) = (Vec::new(), Vec::new());
    for ((it, sz), k) in list.into_iter().zip(sizes).zip(keep) {
        if k {
            l.push(it);
            s.push(sz);
        }
    }
    (l, s, gone)
}

/// The settings `a` codes `out` with (profile, stored knobs): the archive's own when adding to one (a -p that
/// differs, or stored knobs in SLOOT_KNOBS, are refused), else the profile asked for (high without -p) and the knobs
/// of SLOOT_KNOBS. (The runtime knobs of SLOOT_KNOBS apply either way.)
fn settings_for(out: &Path, f: &Flags) -> Result<(usize, String), String> {
    if out.is_file() {
        if let Some(s) = stored_settings(out, f.profile.as_deref())? {
            return Ok(s);
        }
    }
    Ok((crate::knobs::index(f.profile.as_deref().unwrap_or(crate::knobs::DEFAULT_PROFILE))?, crate::knobs::stored_form(&crate::knobs::env())?))
}

/// `a`: one archive, or with `--each` one per input. `out` may hold `{date}`, `{time}` and `{datetime}`; with
/// `--each` also `{name}` (the input's name: `report.pdf.sloot`) and `{stem}` (without its extension), or else it
/// is the folder the archives go to (named `<input name>.sloot`).
fn add(out: &str, inputs: &[String], f: &Flags) -> Result<(), String> {
    super::unreadable::begin();
    let now = crate::localtime::local_now();
    let out = crate::localtime::expand_name(out, now);
    if !f.each {
        if out.contains("{name}") || out.contains("{stem}") {
            return Err("{name} and {stem} in the archive name go with --each".into());
        }
        let (p, k) = settings_for(Path::new(&out), f)?;
        crate::knobs::set(p, &k)?;
        let _lock = lock_for_change(Path::new(&out));
        return create(Path::new(&out), inputs, f);
    }
    if f.sfx {
        return Err("--each and --sfx do not go together".into());
    }
    // the archives' names first: a clash, or archives to add to made with other settings than the rest (a process
    // codes with one), stop before anything is written
    let mut jobs: Vec<(PathBuf, &String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut settings: Option<((usize, String), PathBuf)> = None;
    for input in inputs {
        let full = std::fs::canonicalize(input).map_err(|e| format!("{input}: {e}"))?;
        let name = full.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or_else(|| format!("{input}: cannot name an archive after this"))?;
        let stem = match name.rfind('.') {
            Some(d) if d > 0 => name[..d].to_string(),
            _ => name.clone(),
        };
        let path = if out.contains("{name}") || out.contains("{stem}") {
            PathBuf::from(out.replace("{name}", &name).replace("{stem}", &stem))
        } else {
            Path::new(&out).join(format!("{name}.sloot"))
        };
        if !seen.insert(super::name_key(&path.to_string_lossy())) {
            return Err(format!("two inputs would make the same archive, {}: put {{name}} in the archive name", path.display()));
        }
        let s = settings_for(&path, f)?;
        match &settings {
            Some((first, at)) if *first != s => {
                return Err(format!("{} and {} were made with different settings; add to them one at a time", at.display(), path.display()));
            }
            Some(_) => {}
            None => settings = Some((s, path.clone())),
        }
        say!("sloot: {} -> {}", super::shown(&full), path.display());
        jobs.push((path, input, name));
    }
    if let Some(((p, k), _)) = &settings {
        crate::knobs::set(*p, k)?;
    }
    // one password for all the new ones (asked once)
    let mut f = f.clone();
    if f.encrypt.is_some() && f.password.is_none() && std::env::var("SLOOT_PASSWORD").map_or(true, |p| p.is_empty()) {
        let mut p = password(&f, true)?;
        f.password = Some(Zeroizing::new(String::from_utf8(std::mem::take(&mut *p)).map_err(|_| "the password is not valid text")?));
    }
    let mut failed = Vec::new();
    for (path, input, name) in jobs {
        let r = path.parent().filter(|d| !d.as_os_str().is_empty()).map_or(Ok(()), |d| std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))).and_then(|_| {
            let _lock = lock_for_change(&path);
            create(&path, std::slice::from_ref(input), &f)
        });
        if let Err(e) = r {
            say!("sloot: {e}");
            failed.push(name);
        }
    }
    match failed.len() {
        0 => Ok(()),
        n => Err(format!("{n} of {} archives were not made: {}", inputs.len(), failed.join(", "))),
    }
}

fn create(out: &Path, inputs: &[String], f: &Flags) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    if f.volume.is_some() {
        if f.sfx {
            return Err("--volume and --sfx do not go together".into());
        }
        if out.exists() || super::volume::parts_of(out).is_ok_and(|p| p.is_some()) {
            return Err(format!("{} exists: a split archive is made new, not added to", out.display()));
        }
    }
    let old = if out.exists() || super::volume::parts_of(out)?.is_some() { Some(load(out)?) } else { None };
    if let Some(l) = &old {
        l.writable()?;
        if f.sfx {
            return Err("--sfx makes a new archive: the output file exists".into());
        }
    }
    if old.is_none() && f.update != Update::Add {
        return Err(format!("{} does not exist; --update works on an archive that does", out.display()));
    }
    // Asking for encryption and not getting it must not pass quietly: before, `-e` on an unencrypted archive only
    // warned and `--password` without `-e` was ignored, and the files went in readable by anyone.
    let key = match &old {
        Some(l) => {
            let enc = super::crypt_params(l.arc())?.is_some();
            if !enc && (f.encrypt.is_some() || f.password.is_some()) {
                return Err(format!(
                    "{} is not encrypted, so the files would be added unencrypted. Encrypt it first (sloot encrypt {}), or leave out {}",
                    name_of(out),
                    out.display(),
                    if f.encrypt.is_some() { "-e" } else { "--password" }
                ));
            }
            if f.encrypt.is_some() {
                say!("sloot: -e applies to new archives only; this one stays encrypted as it is");
            }
            key_for(l, f)?
        }
        None => match f.encrypt {
            Some(c) => Some(crypt::Key::derive(&crypt::Params::new(c, f.kdf.unwrap_or(crypt::kdf_preset("normal").unwrap()), f.show_names), &password(f, true)?)?),
            None if f.password.is_some() || f.show_names || f.kdf.is_some() => {
                let what = if f.password.is_some() { "--password" } else if f.show_names { "--show-names" } else { "--kdf" };
                return Err(format!("{what} does not encrypt by itself: add -e to encrypt the new archive"));
            }
            None => None,
        },
    };
    // the old index first: a wrong password or a damaged archive stops here, before any work
    let mut old_ix = match &old {
        Some(l) => Some((l.index(key.as_ref())?, super::index_pos(l.arc())?)),
        None => None,
    };
    let links = match f.links.as_deref() {
        None | Some("store") => super::Links::Store,
        Some("follow") => super::Links::Follow,
        Some("skip") => super::Links::Skip,
        Some(x) => return Err(format!("--links={x}: with a it takes store, follow or skip")),
    };
    let specials = old_ix.as_ref().is_none_or(|(ix, _)| ix.takes_specials());
    let opt = Options { comment: f.comment.clone(), acl: f.acl, key: key.as_ref(), atime: f.atime, hard_links: links == super::Links::Store, versions: f.versions, specials, unreadable: f.unreadable.unwrap_or_default() };
    // the status line starts before the folder walk (a big folder took seconds with nothing shown)
    let mut rep = progress::start(if old.is_some() { "adding to" } else { "archiving" }, name_of(out));
    progress::phase("listing files");
    let find = super::Find { skip: f.exclude.clone(), filter: f.filter()?, links, streams: f.streams };
    let listed = super::listing_sized(&inputs.iter().map(PathBuf::from).collect::<Vec<_>>(), &find);
    let (mut list, mut sizes) = match listed {
        Ok(v) => v,
        Err(e) => {
            rep.stop();
            return Err(e);
        }
    };
    let out_dir = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    {
        let dir = std::fs::canonicalize(out_dir).ok();
        let name = name_of(out);
        let keep: Vec<bool> = list
            .iter()
            .map(|it| {
                let own = !it.is_dir() && dir.as_ref().is_some_and(|d| is_own(&it.disk, d, &name) || f.volume.is_some() && is_part_of(&it.disk, d, out));
                if own && !matches!(it.kind, super::ItemKind::Stream(_)) {
                    say!("sloot: leaving out {}: it is the archive being written", it.rel);
                }
                let special = matches!(it.kind, super::ItemKind::Link(_) | super::ItemKind::Stream(_));
                !own && (specials || !special)
            })
            .collect();
        if !specials && list.iter().zip(&keep).any(|(it, k)| !k && matches!(it.kind, super::ItemKind::Link(_) | super::ItemKind::Stream(_))) {
            say!("sloot: links and file streams were left out: {} was made by a sloot before build {} (make a new archive to keep them)", name_of(out), super::SPECIALS_FROM);
        }
        if !specials && f.versions.is_some() {
            say!("sloot: --versions: {} was made by a sloot before build {}, so replaced files are not kept", name_of(out), super::SPECIALS_FROM);
        }
        let mut k = keep.iter();
        list.retain(|_| *k.next().unwrap());
        let mut k = keep.iter();
        sizes.retain(|_| *k.next().unwrap());
    }
    let mut gone = Vec::new();
    if f.update != Update::Add {
        let (ix, _) = old_ix.as_ref().unwrap();
        (list, sizes, gone) = by_update(f.update, list, sizes, ix);
        if !gone.is_empty() {
            let (ix, _) = old_ix.as_mut().unwrap();
            let n = super::remove(ix, &gone)?;
            say!("sloot: {n} entries are no longer on disk and are removed from the archive");
        }
    }
    if list.is_empty() {
        rep.stop();
        if f.update == Update::Add {
            return Err("nothing to add".into());
        }
        if gone.is_empty() {
            say!("nothing to update: {} is up to date", name_of(out));
            return Ok(());
        }
        let (l, (ix, _)) = (old.as_ref().unwrap(), old_ix.as_mut().unwrap());
        change_index(out, l, ix, key.as_ref(), f)?;
        return after_archiving(out, &[], key.as_ref(), f);
    }
    let cap0 = batch_cap(U0, true, 0);
    let first = 0..batch_end(&sizes, 0, cap0);
    progress::expect(sizes.iter().sum());
    let rr = old.as_ref().map_or(f.rr_x10.unwrap_or(0), |l| l.rr_pct(f.rr_x10));
    let r = if first.end >= list.len() {
        let fetch = |p: u64, l: u64| -> Result<Vec<u8>, String> {
            let b = old.as_ref().map(|l| l.arc()).unwrap_or(&[]);
            let e = p.checked_add(l).filter(|&e| e <= b.len() as u64).ok_or("bad record position in archive")?;
            Ok(b[p as usize..e as usize].to_vec())
        };
        let o = old_ix.map(|(ix, at)| super::Old { ix, len: at, fetch: &fetch });
        let at = o.as_ref().map_or(0, |o| o.len);
        super::create_list(&list, o, &opt).and_then(|(new, st, _)| {
            let prefix = if old.is_none() { crate::knobs::prefix() } else { Vec::new() };
            let head = old.as_ref().map_or(&prefix[..], |l| l.head(at));
            commit(out, &[head, &new], rr, key.as_ref(), false).map(|n| (st, n))
        })
    } else {
        // Schedule the largest remaining files into early batches so giant containers (e.g. multi-GB .spp/.blend)
        // prepare in parallel with earlier batches instead of straggling near the end of an alphabetical walk.
        let mut tail: Vec<_> = list.drain(first.end..).zip(sizes.drain(first.end..)).collect();
        tail.sort_by_key(|x| std::cmp::Reverse(x.1));
        for (it, sz) in tail {
            list.push(it);
            sizes.push(sz);
        }
        // written in batches into a temporary file, which gets the archive's name only when it is whole
        let (file, part) = temp_for(out)?;
        drop(file);
        let from = old.as_ref().zip(old_ix);
        let r = batched(&part, &list, &sizes, first, from, &opt, rr).and_then(|st| {
            let n = std::fs::metadata(&part).map_err(|e| format!("{}: {e}", part.display()))?.len() as usize;
            swap_in(&part, out)?;
            Ok((st, n))
        });
        if r.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        r
    };
    rep.stop();
    let (st, size) = r?;
    let written = size.saturating_sub(old.as_ref().map_or(0, |l| l.file.len()));
    if f.sfx {
        // the program in front, the archive file behind it, its offset and the tag at the end
        let me = std::env::current_exe().and_then(std::fs::read).map_err(|e| format!("reading this program: {e}"))?;
        let arc = std::fs::read(out).map_err(|e| format!("{}: {e}", out.display()))?;
        let mut sfx = me;
        let off = sfx.len() as u64;
        sfx.extend_from_slice(&arc);
        sfx.extend_from_slice(&off.to_le_bytes());
        sfx.extend_from_slice(SFX_TAG);
        replace_file(out, &sfx, |_| Ok(()))?;
        say!("self-extracting: run {} to unpack ({} bytes of program in front)", out.display(), off);
        // (Windows runs a program only by its extension)
        if cfg!(windows) && !out.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
            say!("sloot: Windows runs it only as a .exe: rename it {}", out.with_extension("exe").file_name().unwrap_or_default().to_string_lossy());
        }
    }
    let left = super::unreadable::take_left_out();
    if !left.is_empty() {
        let names = left.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        let more = if left.len() > 3 { format!(" and {} more", left.len() - 3) } else { String::new() };
        say!("sloot: {} {} left out because {} could not be read: {names}{more}", left.len(), if left.len() == 1 { "file was" } else { "files were" }, if left.len() == 1 { "it" } else { "they" });
    }
    say!(
        "{} {} files, {} folders: {} -> {} bytes  ratio {:.3}  {} blocks, {} duplicate bytes skipped{}  {:.1} s",
        if old.is_some() { "added" } else { "archived" },
        st.files,
        st.folders,
        st.raw,
        written,
        st.raw as f64 / written.max(1) as f64,
        st.blocks,
        st.dup,
        key.as_ref().map(|k| format!(", {}", k.params.cipher.name())).unwrap_or_default(),
        t0.elapsed().as_secs_f64()
    );
    after_archiving(out, &list, key.as_ref(), f)
}

/// Is `disk` a part of the split archive `out` will become (`name.partN.ext` next to it)?
fn is_part_of(disk: &Path, dir: &Path, out: &Path) -> bool {
    let (Some(n), Some(o)) = (disk.file_name().and_then(|n| n.to_str()), out.file_name().and_then(|n| n.to_str())) else { return false };
    if disk.parent() != Some(dir) {
        return false;
    }
    let first = super::volume::part_name(Path::new(o), 1, 1);
    let first = first.to_string_lossy();
    let (head, tail) = first.split_once(".part1").unwrap_or((&first, ""));
    let fold = |s: &str| if cfg!(windows) { super::fsx::fold_case(s) } else { s.to_string() };
    let (n, head, tail) = (fold(n), fold(head), fold(tail));
    n.strip_prefix(&format!("{head}.part")).and_then(|r| r.strip_suffix(tail.as_str())).is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// What follows a written archive: with `--move` the files archived are deleted (after the archive tested whole),
/// `--archive-time=newest` gives the archive file the time of its newest file, and `--volume` cuts it into parts.
fn after_archiving(out: &Path, list: &[super::Item], key: Option<&crypt::Key>, f: &Flags) -> Result<(), String> {
    let mut newest = None;
    if f.move_files || f.newest_time {
        let l = load(out)?;
        let ix = l.index(key)?;
        if f.move_files && !list.is_empty() {
            let mut rep = progress::start("testing", name_of(out));
            let t = super::test(l.arc(), &ix, key);
            rep.stop();
            t.map_err(|e| format!("the archive did not test OK, so no file was deleted: {e}"))?;
            delete_archived(list, &ix)?;
        }
        if f.newest_time {
            newest = ix.entries.iter().filter(|e| !e.dir).map(|e| (e.mtime_ms, e.mtime_ns)).max().and_then(|(ms, ns)| super::fsx::time_of(ms, ns));
        }
    }
    let set_time = |p: &Path, t: std::time::SystemTime| std::fs::File::options().write(true).open(p).and_then(|h| h.set_modified(t)).map_err(|e| format!("{}: {e}", p.display()));
    if let (Some(t), None) = (newest, f.volume) {
        set_time(out, t)?;
    }
    if let Some(size) = f.volume {
        let parts = super::volume::split(out, size)?;
        if let Some(t) = newest {
            parts.iter().try_for_each(|p| set_time(p, t))?;
        }
        say!("split into {} parts: {} ... {}", parts.len(), name_of(&parts[0]), name_of(&parts[parts.len() - 1]));
    }
    Ok(())
}

/// A file's size and CRC-32, read in pieces (the files are checked 8 at a time: reading each whole would need as much
/// memory as the biggest ones together, and a failed read keeps the file).
fn size_and_crc(p: &Path) -> std::io::Result<(u64, u32)> {
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut h = crc32fast::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok((len, h.finalize()));
        }
        h.update(&buf[..n]);
        len += n as u64;
    }
}

/// `--move`: delete what was archived. A file goes only if it is in the archive and still the same on disk (its
/// size and checksum match the stored ones: it did not change while it was archived); links go as links (what they
/// lead to stays, and so do files archived through a followed link, which are not in the folders given, and files
/// with NTFS streams the archive does not hold); folders go
/// when they are empty after that. Returns an error naming what was kept.
fn delete_archived(list: &[super::Item], ix: &super::Index) -> Result<(), String> {
    use super::ItemKind;
    let stored: std::collections::HashMap<String, &super::Entry> = ix.entries.iter().filter(|e| e.version == 0 && e.stream.is_none()).map(|e| (e.key(), e)).collect();
    progress::phase("deleting the archived files");
    // a file below a link or junction (`--links=follow`) lies elsewhere: the folders of its archive path, on disk
    let behind_link = |it: &super::Item| {
        let depth = it.rel.matches('/').count();
        it.disk.ancestors().skip(1).take(depth).any(|a| std::fs::symlink_metadata(a).is_ok_and(|m| m.file_type().is_symlink()))
    };
    let (files, behind): (Vec<&super::Item>, Vec<&super::Item>) = list.iter().filter(|it| matches!(it.kind, ItemKind::File)).partition(|it| !behind_link(it));
    if !behind.is_empty() {
        say!("sloot: {} files archived through links are not deleted (they are not in the folders given)", behind.len());
    }
    // a file with an NTFS stream the archive does not hold (archived without --streams) would lose it; the download
    // mark is no data of its own
    let held: std::collections::HashSet<String> = ix.entries.iter().filter(|e| e.version == 0 && e.stream.is_some()).map(|e| e.key()).collect();
    let (files, with_streams): (Vec<&super::Item>, Vec<&super::Item>) = files.into_iter().partition(|it| {
        super::fsx::streams(&it.disk).iter().all(|(name, _)| name.eq_ignore_ascii_case("Zone.Identifier") || held.contains(&super::entry_key(&it.rel, Some(name), 0)))
    });
    if !with_streams.is_empty() {
        let first = with_streams.iter().take(3).map(|it| it.rel.as_str()).collect::<Vec<_>>().join(", ");
        say!("sloot: {} files are not deleted: they have file streams the archive does not hold (add them with --streams): {first}", with_streams.len());
    }
    let same: Vec<bool> = super::par_map(files.len(), 8, |i| {
        let it = files[i];
        let Some(e) = stored.get(&it.key()) else { return false };
        size_and_crc(&it.disk).is_ok_and(|(len, crc)| len == e.size && crc == e.crc)
    });
    let mut kept = Vec::new();
    for (it, same) in files.iter().zip(same) {
        if !same {
            kept.push(it.rel.clone());
            continue;
        }
        let r = std::fs::remove_file(&it.disk).or_else(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied && super::sysmeta::make_writable(&it.disk) {
                std::fs::remove_file(&it.disk)
            } else {
                Err(e)
            }
        });
        if let Err(e) = r {
            say!("sloot: {}: {e}", super::shown(&it.disk));
            kept.push(it.rel.clone());
        }
    }
    for it in list.iter().filter(|it| matches!(it.kind, ItemKind::Link(_))) {
        // the link itself: a folder link or junction is removed as a folder, never what is in it
        let stays = !stored.contains_key(&it.key()) || std::fs::symlink_metadata(&it.disk).map_or(true, |m| !m.file_type().is_symlink());
        if stays || std::fs::remove_file(&it.disk).or_else(|_| std::fs::remove_dir(&it.disk)).is_err() {
            kept.push(it.rel.clone());
        }
    }
    // folders, deepest first: those left with nothing in them
    for it in list.iter().rev().filter(|it| it.is_dir()) {
        let _ = std::fs::remove_dir(&it.disk);
    }
    if kept.is_empty() {
        return Ok(());
    }
    let mut names = kept.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    if kept.len() > 5 {
        names += &format!(" and {} more", kept.len() - 5);
    }
    Err(format!("the archive is complete, but {} were not deleted (changed since they were read, or could not be removed): {names}", kept.len()))
}

#[cfg(test)]
thread_local!(static TEST_BATCH: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });

/// Batches (exp 179b). A folder is read, unwrapped, deduplicated and written in batches so memory follows the batch,
/// not the whole input; the next batch is prepared while the current one is coded. Each batch is sized when it is
/// needed, from the memory free at that moment (what runs already is counted), the coders' share still to come, and
/// the measured peak of preparing the batches so far (`f`: peak bytes of large allocations per file byte, from the
/// allocator's counter; a folder of PNGs, zips and git packs measured ~5).
/// History: a fixed 1 GB left every core idle while one big file of the next batch unwrapped on one core; a third
/// of free memory put an 8.8 GB folder in one batch (38 GB resident, 47 GB committed) and the GUI's run aborted
/// with 0xC0000409 when an allocation failed.
fn batch_cap(f: f64, first: bool, held: u64) -> u64 {
    #[cfg(test)]
    if TEST_BATCH.with(|b| b.get()) > 0 {
        return TEST_BATCH.with(|b| b.get()); // tests force tiny batches (bytes)
    }
    batch_room(f, first, held).clamp(min_batch(), 32 << 30)
}

/// The smallest batch `batch_cap` gives.
fn min_batch() -> u64 {
    if crate::knobs::cfg().memory_limit_mb > 0 { (super::pool::mem_cap() / 8).clamp(16 << 20, 256 << 20) } else { 256 << 20 }
}

/// File bytes a batch could hold in the memory left now (`batch_cap` before its bounds).
fn batch_room(f: f64, first: bool, held: u64) -> u64 {
    #[cfg(test)]
    if TEST_BATCH.with(|b| b.get()) > 0 {
        return u64::MAX;
    }
    let (total, free) = super::pool::physical_memory();
    if free == 0 {
        return 1 << 30;
    }
    // the coders' tables: light engines (fast, LZ, PPMd) ~400 MB a stream, one per job; the main model limits its
    // own blocks by memory, so it gets half of what is free. Before the first batch nothing is coded yet.
    let light = crate::knobs::cfg().light_coders();
    // (+ 3 copies of a block's data per job: the unwrap and derive passes of a block of `block_mb` MB hold that much)
    let coders = if light { super::pool::light_jobs() as u64 * ((400 << 20) + 3 * ((crate::knobs::cfg().block_mb as u64) << 20)) } else { free / 2 };
    let coders = if crate::knobs::cfg().memory_limit_mb > 0 { coders.min(super::pool::mem_cap() / 2) } else { coders };
    // two limits, the smaller wins: (a) sloot as a whole stays within 60 % of the machine: the coders, the batches
    // held in memory (`held`: unwrapped data still to be coded / written) and the new batch's peak; (b) what is
    // free right now, keeping 10 % of the machine (at least 1 GB) for everything else, minus the coders still to
    // start (all of them before the first batch). The factor is measured from the process's own memory, with a
    // 1.5x margin (a later batch can grow more than the ones before; 8.8 GB of sloot-lab measured 1.8 / 2.2 / 3.2
    // with the allocator's partial count).
    let keep = (total / 10).max(1 << 30);
    // (what this process holds right now counts when it is more: coders of big blocks split into many parallel
    // pieces used ~20 GB, not ~8, on sloot-lab with ablk=256)
    // (and within `memory_limit`, when one is set)
    let a = (total / 10 * 6).min(super::pool::mem_cap()).saturating_sub((coders + held).max(super::pool::process_memory()));
    let b = free.saturating_sub(keep + if first { coders } else { 0 });
    // (c) the commit still available (exp 217: the system's commit limit, not free RAM, is what stops an allocation;
    // a PC can have 32 GB of RAM free and ~32 GB of commit left), keeping 1/16 of the machine (at least 2 GB) free
    let c = super::pool::commit_free().saturating_sub((total / 16).max(2 << 30) + if first { coders } else { 0 });
    let room = a.min(b).min(c);
    (room as f64 / (f.max(1.0) * 1.5)) as u64
}

/// Batches held while the next one is prepared (being coded, or coded and waiting to be written in order): up to
/// `HELD_MAX` while memory allows (exp 331), and `HELD_MIN` whatever the memory, as before.
const HELD_MAX: usize = 16;
const HELD_MIN: usize = 2;

/// End of the batch that starts at `start` and holds about `cap` bytes of file data (at least one entry).
/// `sizes`: of each entry, as listed (0 for folders).
fn batch_end(sizes: &[u64], start: usize, cap: u64) -> usize {
    let mut acc = 0u64;
    let mut i = start;
    while i < sizes.len() {
        let sz = sizes[i];
        if acc > 0 && acc + sz > cap {
            break;
        }
        acc += sz;
        i += 1;
    }
    i
}

/// Peak of preparing a batch per file byte, assumed before one is measured (8.8 GB of sloot-lab: ~5).
const U0: f64 = 5.0;

/// Prepare a batch and measure the process's peak memory growth per file byte while it ran (sampled every 200 ms
/// from the operating system; the allocator's own count of large blocks saw only part of it: heap kept after frees,
/// small allocations, the coders of the batch before).
fn prepare_measured(list: &[super::Item], sizes: &[u64], prior: Option<&super::Prior>, opt: &Options) -> Result<(super::Prep, f64), String> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    let bytes: u64 = sizes.iter().sum();
    // the process less what the coders of the batches being coded hold (exp 331: their models, taken while a batch
    // was prepared beside them, counted as the batch's own: a Unity project measured 47 bytes a file byte after the
    // first batch's 10.5, and every later batch was cut to the smallest size)
    let own = || super::pool::process_memory().saturating_sub(crate::fast::held() + super::pool::pool_used());
    let base = own();
    let (stop, peak) = (AtomicBool::new(false), AtomicU64::new(base));
    let p = std::thread::scope(|sc| {
        sc.spawn(|| {
            while !stop.load(Relaxed) {
                peak.fetch_max(own(), Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
        let r = super::prepare(list, prior, opt);
        stop.store(true, Relaxed);
        r
    })?;
    let grew = peak.load(Relaxed).max(own()).saturating_sub(base) as f64;
    let f = if bytes >= 64 << 20 { grew / bytes as f64 } else { 0.0 };
    Ok((p, f))
}

/// Read `len` bytes at `pos` without moving a shared cursor.
fn read_at(f: &std::fs::File, pos: u64, len: usize) -> std::io::Result<Vec<u8>> {
    // (a range past the file's end, from a damaged index, is an error before anything is reserved for it)
    let size = f.metadata()?.len();
    if pos.checked_add(len as u64).is_none_or(|e| e > size) {
        return Err(std::io::Error::other("bad record position in archive"));
    }
    let mut v = vec![0u8; len];
    let mut done = 0;
    while done < len {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(f, &mut v[done..], pos + done as u64)?;
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(f, &mut v[done..], pos + done as u64)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        done += n;
    }
    Ok(v)
}

/// Write the whole new archive file into `out`, batch by batch (see `batch_cap`): the settings header and, when
/// adding (`old`: the archive, its index, where its index starts), its records as they are; then the records of each
/// batch, read back from the file for deduplication checks; then the one index and the recovery record.
fn batched(out: &Path, list: &[super::Item], sizes: &[u64], first: std::ops::Range<usize>, old: Option<(&Loaded, (super::Index, usize))>, opt: &Options, rr: u32) -> Result<super::Stats, String> {
    use std::io::Write;
    let w = |e: std::io::Error| format!("{}: {e}", out.display());
    let append = |data: &[u8]| -> Result<(), String> {
        let mut fh = std::fs::File::options().append(true).open(out).map_err(w)?;
        fh.write_all(data).and_then(|_| fh.sync_all()).map_err(w)
    };
    let mut st = super::Stats { files: 0, folders: 0, raw: 0, dup: 0, blocks: 0 };
    let mut add = |s: &super::Stats| {
        st.files += s.files;
        st.folders += s.folders;
        st.raw += s.raw;
        st.dup += s.dup;
        st.blocks += s.blocks;
    };
    let (mut ix, mut body, prefix) = match old {
        Some((l, (ix, at))) => {
            std::fs::write(out, l.head(at)).map_err(w)?;
            (Some(ix), at, l.body)
        }
        None => {
            let p = crate::knobs::prefix();
            std::fs::write(out, &p).map_err(w)?;
            (None, 0, p.len())
        }
    };
    // Pipeline (exp 174, 331): batch k+1 is read and prepared while batch k is coded, and starts coding as soon as it
    // is ready; the blocks of all batches being coded take free cores longest first (`par_blocks_by`). Before exp 331
    // a batch began only once the batch before had started its last block, and the next was prepared only then: a
    // long block of a late batch ran alone at the end, and with three batches held the main thread waited for the
    // oldest one's last block before reading more (a Unity project in 256 MB batches: minutes of 1 to 4 busy cores,
    // 0 B/s while the next batch was read). Batches are still written in order, each like `sloot a` on the archive so
    // far; a batch is deduplicated against the ones before it (those not written yet from memory, the others from
    // the file).
    let key = opt.key;
    // block b of what is on disk (`blocks`: the index so far)
    let disk = |blocks: Vec<super::Block>| {
        move |b: u64| -> Option<Vec<u8>> {
            let blk = blocks.get(b as usize)?;
            let file = std::fs::File::open(out).ok()?;
            let raw = read_at(&file, prefix as u64 + blk.pos, blk.len as usize).ok()?;
            super::open_record(&raw, &blk.id, key).and_then(|s| super::decode_retry(&s)).ok()
        }
    };
    // the file bytes after entry `end` (later batches): sums from the end, not a pass over the rest per batch
    let mut after = vec![0u64; sizes.len() + 1];
    for i in (0..sizes.len()).rev() {
        after[i] = after[i + 1] + sizes[i];
    }
    let rest_bytes = |end: usize| -> u64 { after[end.min(sizes.len())] };
    crate::progress::phase("batch 1");
    crate::progress::rest(rest_bytes(first.end));
    let mut cur = first.clone();
    // the largest prepare peak per file byte measured so far (batches under 64 MB do not count)
    let mut u = U0;
    let mut measured = false;
    let mut prep = {
        let prior = ix.as_ref().map(|i| super::Prior::of(i, Box::new(disk(i.blocks.clone()))));
        let (mut p, f) = prepare_measured(&list[first.clone()], &sizes[first.clone()], prior.as_ref(), opt)?;
        p.next_rest = Some(rest_bytes(first.end));
        if f > 0.0 {
            u = f;
            measured = true;
        }
        Some(p)
    };
    type Running<'s> = (std::thread::ScopedJoinHandle<'s, Vec<crate::container::Stream>>, std::sync::Arc<super::Prep>);
    std::thread::scope(|sc| -> Result<(), String> {
        // batches coded or being coded, not yet written, in order
        let mut pending: std::collections::VecDeque<Running<'_>> = std::collections::VecDeque::new();
        // write the oldest pending batch (waits for its coding to end)
        let mut write_front = |pending: &mut std::collections::VecDeque<Running<'_>>, ix: &mut Option<super::Index>, body: &mut usize| -> Result<(), String> {
            let (h, p) = pending.pop_front().unwrap();
            let streams = h.join().map_err(|_| "internal error while coding".to_string())?;
            let p = std::sync::Arc::try_unwrap(p).map_err(|_| "internal error: batch still in use".to_string())?;
            let (records, s, i) = super::assemble(p, streams, ix.take(), *body, opt)?;
            append(&records)?;
            *body += records.len();
            *ix = Some(i);
            add(&s);
            Ok(())
        };
        for k in 0.. {
            // batch k starts coding now, beside the batches before it
            let p = std::sync::Arc::new(prep.take().unwrap());
            let pc = p.clone();
            pending.push_back((sc.spawn(crate::progress::carry(move || super::code(&pc, &|| {}))), p));
            // unwrapped data of the batches not written yet (held until they are)
            let held_of = |pending: &std::collections::VecDeque<Running<'_>>| -> u64 { pending.iter().map(|(_, p)| p.raws.iter().map(|r| r.0.len() as u64).sum::<u64>()).sum() };
            let cur_bytes: u64 = sizes[cur.clone()].iter().sum();
            // write what has finished (in order). Two batches are held besides the next one, as before exp 331; more
            // (up to HELD_MAX) only while the memory left would still take a batch as large as this one beside them
            loop {
                while pending.len() > 1 && pending[0].0.is_finished() {
                    write_front(&mut pending, &mut ix, &mut body)?;
                }
                // a coded batch waiting for one before it lets go of its unwrapped data: the batches after it find
                // its chunks by their full hash (`Prior::trusted`) without reading its blocks
                for (h, p) in pending.iter_mut() {
                    if h.is_finished() {
                        if let Some(p) = std::sync::Arc::get_mut(p) {
                            p.raws.iter_mut().for_each(|r| r.0 = Vec::new());
                        }
                    }
                }
                let more = pending.len() < HELD_MAX && batch_room(u, false, held_of(&pending)) >= cur_bytes.max(min_batch());
                if pending.len() <= HELD_MIN || more || cur.end >= list.len() {
                    break;
                }
                write_front(&mut pending, &mut ix, &mut body)?;
            }
            if cur.end >= list.len() {
                break;
            }
            let held = held_of(&pending);
            let next = cur.end..batch_end(sizes, cur.end, batch_cap(u, false, held));
            // prepare batch k+1 now, while the batches before it are coded: deduplicated against the file and against
            // every batch not written yet (from memory)
            crate::progress::phase(&format!("batch {}", k + 2));
            let next_rest = rest_bytes(next.end);
            let on_disk = ix.as_ref().map_or(0, |i| i.blocks.len() as u64);
            let mut starts = Vec::new();
            let mut nb = on_disk;
            for (_, p) in &pending {
                starts.push((nb, p.clone()));
                nb += p.raws.len() as u64;
            }
            let from_disk = disk(ix.as_ref().map(|i| i.blocks.clone()).unwrap_or_default());
            let mem = starts.clone();
            let block: Box<dyn Fn(u64) -> Option<Vec<u8>>> = Box::new(move |b: u64| {
                if b < on_disk {
                    return from_disk(b);
                }
                let (nb0, p) = mem.iter().rev().find(|(nb0, _)| *nb0 <= b)?;
                p.block(*nb0, b)
            });
            let mut prior = match ix.as_ref() {
                Some(i) => super::Prior::of(i, Box::new(|_| None)),
                None => super::Prior::empty(),
            };
            for (_, p) in &starts {
                prior = prior.with(p, Box::new(|_| None));
            }
            prior.block = block;
            let (mut pn, f) = prepare_measured(&list[next.clone()], &sizes[next.clone()], Some(&prior), opt)?;
            pn.next_rest = Some(next_rest);
            if f > 0.0 {
                u = if measured { u.max(f) } else { f };
                measured = true;
            }
            prep = Some(pn);
            cur = next;
        }
        while !pending.is_empty() {
            write_front(&mut pending, &mut ix, &mut body)?;
        }
        Ok(())
    })?;
    let ix = ix.ok_or("nothing to add")?;
    append(&super::index_tail(&ix, body, key))?;
    let mut all = std::fs::read(out).map_err(w)?;
    if rr > 0 {
        let rec = recovery::build(&all, rr);
        append(&rec)?;
        all.extend_from_slice(&rec);
    }
    check_written(&all, key, false)?;
    Ok(st)
}

fn extract(inp: &Path, out: &Path, f: &Flags, test: bool) -> Result<(), String> {
    let l = load(inp)?;
    let key = key_for(&l, f)?;
    let t0 = std::time::Instant::now();
    let mut rep = progress::start(if test { "testing" } else { "unpacking" }, name_of(inp));
    progress::phase("reading the file list");
    let links = match f.links.as_deref() {
        None | Some("inside") => super::read::LinkPolicy::Inside,
        Some("all") => super::read::LinkPolicy::All,
        Some("none") => super::read::LinkPolicy::None,
        Some(x) => return Err(format!("--links={x}: with x it takes inside, all or none")),
    };
    // the archive's own mark of a download, passed on to what is unpacked from it (as Windows does)
    let zone = if test || f.no_mark { None } else { l.parts.iter().find_map(|p| super::fsx::zone_of(p)) };
    let mut how = super::read::Unpack { acl: f.acl, only: &f.only, from: &f.from, overwrite: f.overwrite.unwrap_or_default(), links, versions: f.versions.is_some(), zone };
    let ix = match l.index(key.as_ref()) {
        Ok(ix) => ix,
        Err(e) => {
            rep.stop();
            return Err(e);
        }
    };
    let from = match super::read::from_folder(&ix, &f.from) {
        Ok(from) => from,
        Err(e) => {
            rep.stop();
            return Err(e);
        }
    };
    how.from = &from;
    if !test && how.overwrite == super::read::Overwrite::Ask {
        let there = match super::read::conflicts(&ix, out, &how) {
            Ok(c) => c,
            Err(e) => {
                rep.stop();
                return Err(e);
            }
        };
        if !there.is_empty() {
            rep.stop();
            how.overwrite = ask_overwrite(&there)?;
            rep = progress::start("unpacking", name_of(inp));
        }
    }
    progress::phase("");
    let r = match test {
        true => super::test(l.arc(), &ix, key.as_ref()),
        false => {
            super::set_source(inp);
            super::extract(l.arc(), &ix, out, key.as_ref(), &how)
        }
    };
    rep.stop();
    let (nf, nd, bytes) = r?;
    let extra = super::trailing(l.arc());
    if extra > 0 {
        let what = format!("{extra} unexpected bytes after the archive (a damaged recovery record, or something added to the file)");
        if test {
            return Err(format!("{what}. The {nf} files themselves are OK"));
        }
        say!("sloot: {what}");
    }
    if test {
        say!("all OK: {nf} files, {nd} folders, {bytes} bytes  {:.1} s", t0.elapsed().as_secs_f64());
    } else {
        say!("unpacked {nf} files, {nd} folders, {bytes} bytes to {}  {:.1} s", out.display(), t0.elapsed().as_secs_f64());
    }
    Ok(())
}

/// Files of the archive are already in the output folder (`there`): ask what to do, once for all of them. Without
/// a terminal to ask at, stop (a program that starts sloot passes --overwrite).
fn ask_overwrite(there: &[PathBuf]) -> Result<super::read::Overwrite, String> {
    use std::io::IsTerminal;
    use super::read::Overwrite;
    let first = super::shown(&there[0]);
    let n = there.len();
    let what = if n == 1 { format!("{first} is already there") } else { format!("{n} files are already there ({first}, ...)") };
    if !std::io::stdin().is_terminal() {
        return Err(format!("{what}: choose what to do with them with --overwrite=always, skip, older or rename"));
    }
    say!("sloot: {what}.");
    loop {
        eprint!("[o]verwrite, [s]kip, overwrite if [n]ewer, [r]ename the unpacked ones, or [c]ancel? ");
        let mut s = String::new();
        if std::io::stdin().read_line(&mut s).map_err(|e| e.to_string())? == 0 {
            return Err("cancelled: nothing was unpacked".into());
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "o" | "overwrite" => return Ok(Overwrite::Always),
            "s" | "skip" => return Ok(Overwrite::Skip),
            "n" | "newer" => return Ok(Overwrite::Older),
            "r" | "rename" => return Ok(Overwrite::Rename),
            "c" | "cancel" | "q" => return Err("cancelled: nothing was unpacked".into()),
            _ => {}
        }
    }
}

/// An entry's time (ms since 1601, `fsx::time_parts`) as the listing shows it; empty for none.
fn entry_time(ms: u64) -> String {
    if ms == 0 { String::new() } else { fmt_time(ms as i64 - super::fsx::MS_1601_TO_1970 as i64) }
}

/// A time (ms since 1970, before it negative) as the listing shows it, UTC.
fn fmt_time(ms: i64) -> String {
    // civil date from days since 1970 (UTC)
    let s = ms.div_euclid(1000);
    let (days, sod) = (s.div_euclid(86400), s.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", sod / 3600, sod / 60 % 60)
}

/// The coders of the blocks a file is in (each block's method is `a+b`), every one named once, in the order met.
fn coders<'a>(blocks: impl Iterator<Item = &'a str>) -> String {
    let mut all: Vec<&str> = Vec::new();
    for name in blocks.flat_map(|m| m.split('+')) {
        if !all.contains(&name) {
            all.push(name);
        }
    }
    all.join("+")
}

/// `sloot l`. Names are printed through `printable`, the comment keeping its line breaks.
fn list(inp: &Path, f: &Flags) -> Result<(), String> {
    use crate::printable;
    let l = load(inp)?;
    let b = l.arc();
    let params = super::crypt_params(b)?;
    // names readable without the password: no password asked unless one was given
    let given = f.password.is_some() || std::env::var("SLOOT_PASSWORD").is_ok_and(|p| !p.is_empty());
    let (ix, full) = match &params {
        Some(p) if p.names_visible && !given => (super::read_listing(b)?.ok_or("archive listing missing")?, false),
        // a password that does not open it (front ends pass a placeholder so sloot never stops to ask): the
        // readable names still list
        Some(p) if p.names_visible => match key_for(&l, f).and_then(|k| l.index(k.as_ref())) {
            Ok(ix) => (ix, true),
            Err(_) => (super::read_listing(b)?.ok_or("archive listing missing")?, false),
        },
        _ => (l.index(key_for(&l, f)?.as_ref())?, true),
    };
    if !ix.comment.is_empty() {
        println!("comment:\n{}\n", printable(&ix.comment, &['\n', '\r', '\t']));
    }
    if f.details {
        // one tab-separated line per entry: kind size packed crc32 method time path (for front ends). Kind: D a
        // folder, F a file, S a file stream (path:name; it goes with its file), V an earlier version (path;N)
        // bytes referenced per block over all entries: a shared chunk's cost is split among its users
        // An extent weighs the bytes of its file it stands for: a file unwrapped from 1.3 KB (a git object) to 30 KB of
        // text weighs 1.3 KB, not 30. (Shares by the bytes referenced charged it the block's average rate on all 30 KB:
        // listed at 6.9 KB, five times its size, while unwrapping saved it two thirds.) A file then shows more than
        // its size only where its blocks came out bigger than the files in them.
        // The skeleton (the bytes outside the embedded streams, the first unit) stands for itself byte for byte; only
        // the unwrapped units share the rest of the file's size. (Scaling every extent alike gave a 51 MB PDF of
        // packed images 102 %: its 15 MB of inflated text stood for 3 MB of the file, so its 50 MB skeleton was
        // weighed as 41 MB and charged a larger share of the block it was in than the bytes it had there.)
        let weights = |e: &super::Entry| -> Vec<f64> {
            let all: u64 = e.extents.iter().map(|x| x.2).sum();
            let skel = super::unwrap::skeleton_len(&e.recipe).unwrap_or(0).min(all).min(e.size);
            let rate = if all > skel { (e.size - skel) as f64 / (all - skel) as f64 } else { 0.0 };
            let mut at = 0;
            e.extents
                .iter()
                .map(|&(_, _, len)| {
                    let own = skel.saturating_sub(at).min(len);
                    at += len;
                    own as f64 + (len - own) as f64 * rate
                })
                .collect()
        };
        let ws: Vec<Vec<f64>> = ix.entries.iter().map(weights).collect();
        let (mut refd, mut wsum) = (vec![0u64; ix.blocks.len()], vec![0f64; ix.blocks.len()]);
        for (e, w) in ix.entries.iter().zip(&ws) {
            for (&(blk, _, len), &w) in e.extents.iter().zip(w) {
                if let Some(r) = refd.get_mut(blk as usize) {
                    *r += len;
                    wsum[blk as usize] += w;
                }
            }
        }
        for (e, w) in ix.entries.iter().zip(&ws) {
            let t = entry_time(e.mtime_ms);
            if e.dir {
                println!("D	0	0			{t}	{}", printable(&e.path, &[]));
                continue;
            }
            // packed size: the entry's share of each block it uses (by weight, above), so the shares sum to the archive
            // (a block only partly in use, after a delete, charges only that part)
            let (mut packed, mut by): (f64, Vec<(u64, u64)>) = (0.0, Vec::new());
            for (&(blk, _, len), &mine) in e.extents.iter().zip(w) {
                if let Some(k) = ix.blocks.get(blk as usize) {
                    let (r, w) = (refd[blk as usize], wsum[blk as usize]);
                    if w > 0.0 {
                        packed += k.len as f64 * mine / w * r as f64 / r.max(k.raw).max(1) as f64;
                    }
                    match by.iter_mut().find(|x| x.0 == blk) {
                        Some(x) => x.1 += len,
                        None => by.push((blk, len)),
                    }
                }
            }
            by.sort_by(|a, b| b.1.cmp(&a.1));
            // (the method names are text from the archive too)
            let m = printable(&coders(by.iter().map(|&(blk, _)| crate::container::current_name(&ix.blocks[blk as usize].method)).collect::<Vec<_>>().iter().map(String::as_str)), &[]).into_owned();
            let m = match &e.link {
                Some(l) if l.kind == super::fsx::JUNCTION => "junction".to_string(),
                Some(l) if l.kind == super::fsx::HARD => "hard link".to_string(),
                Some(_) => "symlink".to_string(),
                None if e.recipe.first() == Some(&3) => "derived".to_string(),
                None if m.is_empty() => "-".to_string(),
                None => m,
            };
            // checksums are not in the list that shows without the password
            let crc = if full { format!("{:08X}", e.crc) } else { String::new() };
            println!("{}	{}	{:.0}	{crc}	{m}	{t}	{}", detail_kind(e), e.size, packed, printable(&e.shown(), &[]));
        }
    }
    for e in ix.entries.iter().filter(|_| !f.details) {
        let t = entry_time(e.mtime_ms);
        if e.dir {
            println!("{:>12}  {t:16}  {}/", "", printable(&e.path, &[]));
        } else if let Some(l) = &e.link {
            println!("{:>12}  {t:16}  {} -> {}", e.size, printable(&e.path, &[]), printable(&l.target, &[]));
        } else {
            println!("{:>12}  {t:16}  {}", e.size, printable(&e.shown(), &[]));
        }
    }
    let raw: u64 = ix.entries.iter().map(|e| e.size).sum();
    if full {
        let stored: u64 = ix.blocks.iter().map(|b| b.raw).sum();
        println!("{} entries, {raw} bytes ({stored} unwrapped and deduplicated) in {} blocks, {} bytes packed", ix.entries.len(), ix.blocks.len(), l.file.len());
        let (nd, bd) = super::dead(&ix);
        if nd > 0 {
            println!("{nd} blocks ({bd} bytes) are no longer used: `sloot compact` drops them");
        }
    } else {
        println!("{} entries, {raw} bytes, {} bytes packed", ix.entries.len(), l.file.len());
    }
    if ix.created_ms != 0 {
        println!("archive made {} UTC, last changed {} UTC", fmt_time(ix.created_ms as i64), fmt_time(ix.changed_ms as i64));
    }
    if l.parts.len() > 1 {
        println!("split into {} parts", l.parts.len());
    }
    if let Some(p) = &params {
        println!("encrypted: {}, Argon2id {} MB x {}, names {}", p.cipher.name(), p.m_kib >> 10, p.t, if p.names_visible { "readable" } else { "encrypted" });
    }
    if let Some(i) = &l.rr {
        println!("recovery record: {:.1}% ({} parity shards of {} bytes: up to {} damaged bytes in place)", i.pct_x10 as f64 / 10.0, i.m, i.shard, i.m * i.shard);
    }
    if ix.sds.len() > 0 {
        println!("{} distinct NTFS permission sets stored", ix.sds.len());
    }
    Ok(())
}

/// The first column of an `l -v` line for a file (folders are `D`): `F` a file, `S` a file stream (shown
/// `path:name`; it goes with its file), `V` an earlier version (shown `path;N`). Front ends tell them apart by
/// this, not by the name: on Linux `a:b` and `a;1` are ordinary names.
fn detail_kind(e: &super::Entry) -> char {
    if e.stream.is_some() {
        'S'
    } else if e.version > 0 {
        'V'
    } else {
        'F'
    }
}

fn remove(inp: &Path, paths: &[String], f: &Flags) -> Result<(), String> {
    let l = load(inp)?;
    l.writable()?;
    let key = key_for(&l, f)?;
    let mut ix = l.index(key.as_ref())?;
    let n = super::remove(&mut ix, paths)?;
    ix.changed_ms = super::now_ms();
    if f.purge {
        let mut rep = progress::start("deleting from", name_of(inp));
        let body = super::compact(l.arc(), &ix, key.as_ref());
        rep.stop();
        let size = commit(inp, &[l.head(0), &body?], l.rr_pct(f.rr_x10), key.as_ref(), true)?;
        say!("deleted {n} entries for good: {} -> {size} bytes", l.file.len());
    } else {
        change_index(inp, &l, &ix, key.as_ref(), f)?;
        say!("removed {n} entries (their data stays in the file until `sloot compact`)");
    }
    Ok(())
}

/// The same records under a new index.
fn change_index(inp: &Path, l: &Loaded, ix: &super::Index, key: Option<&crypt::Key>, f: &Flags) -> Result<(), String> {
    let at = super::index_pos(l.arc())?;
    commit(inp, &[l.head(at), &super::index_tail(ix, at, key)], l.rr_pct(f.rr_x10), key, false)?;
    Ok(())
}

fn comment(inp: &Path, text: &str, f: &Flags) -> Result<(), String> {
    let l = load(inp)?;
    l.writable()?;
    let key = key_for(&l, f)?;
    let mut ix = l.index(key.as_ref())?;
    ix.comment = text.to_string();
    ix.changed_ms = super::now_ms();
    change_index(inp, &l, &ix, key.as_ref(), f)
}

/// A new empty file next to `path` under a name nobody else uses.
fn temp_for(path: &Path) -> Result<(std::fs::File, PathBuf), String> {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    for _ in 0..100 {
        let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(format!(".{:x}{:x}{:x}.sloot-tmp", std::process::id(), nanos, COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let t = path.with_file_name(name);
        // create_new never truncates an existing file: a taken name is retried
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&t) {
            Ok(f) => return Ok((f, t)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            // (named by the archive: the temporary name means nothing to whoever reads it)
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err("cannot find a free temporary file name".into())
}

/// The archive this process changes, and its size and time when the lock was taken (None: there was no file).
static CHANGING: std::sync::Mutex<Option<(PathBuf, Option<(u64, std::time::SystemTime)>)>> = std::sync::Mutex::new(None);

fn stamp(p: &Path) -> Option<(u64, std::time::SystemTime)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.len(), m.modified().ok()?))
}

/// One sloot at a time changes an archive. Two that added files to the same archive at once both said "added", and
/// the second one's archive replaced the first's: its files were gone. The lock is a file under the temporary
/// folder named after the archive's full path (a lock on the archive itself would stop others from reading it); a
/// second sloot waits for the first. Without a lock (no temporary folder) the check in
/// `replace_file` still refuses to replace an archive that changed meanwhile.
fn lock_for_change(path: &Path) -> Option<std::fs::File> {
    let held = lock_path(path).and_then(|lp| {
        let f = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(lp).ok()?;
        match f.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                say!("sloot: another sloot is changing {}: waiting for it to finish", name_of(path));
                f.lock().ok()?;
            }
            Err(_) => return None,
        }
        let _ = f.set_modified(std::time::SystemTime::now());
        Some(f)
    });
    *CHANGING.lock().unwrap() = Some((path.to_path_buf(), stamp(path)));
    held
}

/// The lock file of an archive (its folder is made): one per full path, without regard to case on Windows.
fn lock_path(path: &Path) -> Option<PathBuf> {
    let full = std::fs::canonicalize(path).ok().or_else(|| {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Some(std::fs::canonicalize(dir).ok()?.join(path.file_name()?))
    })?;
    let key = full.to_string_lossy();
    let key = if cfg!(windows) { super::fsx::fold_case(&key) } else { key.into_owned() };
    let h = key.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3));
    let dir = std::env::temp_dir().join("sloot-locks");
    std::fs::create_dir_all(&dir).ok()?;
    // one empty file per archive ever changed: those untouched for a day that nobody holds are removed (a lock that
    // is taken touches its file)
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 3600);
    for e in std::fs::read_dir(&dir).ok()?.flatten() {
        if e.metadata().ok().and_then(|m| m.modified().ok()).is_some_and(|t| t < old) {
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(e.path()) {
                if f.try_lock().is_ok() {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
    Some(dir.join(format!("{h:016x}.lock")))
}

/// Write `data` as the new content of `path`: a temp file next to it, flushed, then renamed over it.
fn replace_file(path: &Path, data: &[u8], verify: impl FnOnce(&[u8]) -> Result<(), String>) -> Result<(), String> {
    use std::io::{Read, Write};
    let (file, tmp) = temp_for(path)?;
    let w = |e: std::io::Error| format!("{}: {e}", tmp.display());
    let r = (|| -> Result<(), String> {
        let mut f = file;
        f.write_all(data).map_err(w)?;
        f.sync_all().map_err(w)?;
        drop(f);
        // read it back and check it before it replaces anything
        let mut back = std::fs::File::open(&tmp).map_err(w)?;
        let (mut buf, mut at) = (vec![0u8; 1 << 20], 0);
        loop {
            let n = back.read(&mut buf).map_err(w)?;
            if n == 0 {
                break;
            }
            if data.get(at..at + n) != Some(&buf[..n]) {
                at = usize::MAX;
                break;
            }
            at += n;
        }
        if at != data.len() {
            return Err("the temporary file does not hold what was written".into());
        }
        verify(data)
    })();
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{e} (the archive was not changed)"));
    }
    swap_in(&tmp, path)
}

/// `tmp` (whole and checked) takes `path`'s place, if the archive is still the one this run read (another program
/// may have changed it, see `lock_for_change`); after it, this run's own result is the one expected. `tmp` is
/// deleted on failure.
fn swap_in(tmp: &Path, path: &Path) -> Result<(), String> {
    let mut changing = CHANGING.lock().unwrap();
    if let Some((p, was)) = changing.as_mut().filter(|(p, _)| p == path) {
        if stamp(p) != *was {
            let _ = std::fs::remove_file(tmp);
            return Err(format!("{} was changed by another program while sloot worked on it: nothing was written; run the command again", name_of(path)));
        }
    }
    std::fs::rename(tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(tmp);
        format!("{}: {e} (the archive was not changed)", path.display())
    })?;
    if let Some((_, was)) = changing.as_mut().filter(|(p, _)| p == path) {
        *was = stamp(path);
    }
    Ok(())
}

/// Parse an `rr` percentage argument (0..100) into tenths of a percent.
fn parse_pct(s: &str) -> Result<u32, String> {
    let p: f64 = s.trim_end_matches('%').parse().map_err(|_| "the recovery record size is a percentage, e.g. 3 or 0.5 (0 removes it)")?;
    if !(0.0..=100.0).contains(&p) {
        return Err("percent takes 0 to 100".into());
    }
    Ok((p * 10.0).round() as u32)
}

/// `sloot rr`: replace the recovery record (the archive bytes stay as they are).
fn set_rr(inp: &Path, pct: &str, f: &Flags) -> Result<(), String> {
    let pct_x10 = parse_pct(pct)?;
    let l = load(inp)?;
    l.writable()?;
    // An encrypted archive: adding a record needs no password (it cannot change what the owner gets back), but
    // removing one weakens the archive and needs it, and a password that is given must be the right one (the app
    // reopens the archive with it afterwards)
    let given = f.password.is_some() || std::env::var("SLOOT_PASSWORD").is_ok_and(|p| !p.is_empty());
    if super::crypt_params(l.arc())?.is_some() && (pct_x10 == 0 || given) {
        l.index(key_for(&l, f)?.as_ref())?;
    }
    let mut full = l.file[..l.end].to_vec();
    if pct_x10 > 0 {
        let r = recovery::build(&full, pct_x10);
        full.extend_from_slice(&r);
    }
    let end = l.end;
    replace_file(inp, &full, |b| {
        if b.len() < end || b[..end] != l.file[..end] {
            return Err("internal error: archive bytes changed".into());
        }
        match recovery::find(b) {
            Some(i) => {
                let (mut c, mut i) = (b.to_vec(), i);
                let r = recovery::repair(&mut c, &mut i)?;
                if pct_x10 == 0 || r.bad_data + r.bad_parity > 0 || r.bad_frame || r.shift != 0 || i.plen != end {
                    return Err("the new recovery record does not check out".into());
                }
            }
            None if pct_x10 > 0 => return Err("the new recovery record was not found after writing".into()),
            None => {}
        }
        Ok(())
    })?;
    if pct_x10 == 0 {
        say!("recovery record {}", if l.rr.is_some() { "removed" } else { "not present (nothing to remove)" });
    } else {
        say!("recovery record {}: {:.1}% ({} -> {} bytes)", if l.rr.is_some() { "replaced" } else { "added" }, pct_x10 as f64 / 10.0, l.file.len(), full.len());
    }
    Ok(())
}

/// `sloot encrypt` / `sloot decrypt`: change the protection of an archive without touching the compressed data.
fn recrypt(inp: &Path, f: &Flags, encrypt: bool) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    let l = load(inp)?;
    l.writable()?;
    let old_params = super::crypt_params(l.arc())?;
    let old = match &old_params {
        Some(p) => Some(crypt::Key::derive(p, &password(f, false)?)?),
        None => None,
    };
    let new = if encrypt {
        let params = match &old_params {
            // a new password for an encrypted archive: cipher, cost and name setting stay unless given
            Some(p) => crypt::Params::new(f.encrypt.unwrap_or(p.cipher), f.kdf.unwrap_or((p.m_kib, p.t)), if f.show_names { true } else { p.names_visible }),
            None => crypt::Params::new(f.encrypt.unwrap_or(crypt::Cipher::Aes256), f.kdf.unwrap_or(crypt::kdf_preset("normal").unwrap()), f.show_names),
        };
        let pw = match (&old_params, &f.new_password) {
            (_, Some(p)) if p.is_empty() => return Err("empty password".into()),
            (_, Some(p)) => Zeroizing::new(p.as_bytes().to_vec()),
            (Some(_), None) => {
                let a = typed("new password: ")?;
                if a.is_empty() {
                    return Err("no new password given: type one, or give it with --new-password=<pw>".into());
                }
                if *typed("again:        ")? != *a {
                    return Err("the passwords differ".into());
                }
                bytes_of(a)
            }
            (None, None) => password(f, true)?,
        };
        Some(crypt::Key::derive(&params, &pw)?)
    } else {
        if old.is_none() {
            return Err("this archive is not encrypted".into());
        }
        None
    };
    let mut rep = progress::start(if encrypt { "encrypting" } else { "decrypting" }, name_of(inp));
    let body = l.index(old.as_ref()).and_then(|ix| super::rewrite(l.arc(), ix, old.as_ref(), new.as_ref()));
    rep.stop();
    let size = commit(inp, &[l.head(0), &body?], l.rr_pct(None), new.as_ref(), true)?;
    say!(
        "{}: {} -> {} bytes{}  {:.1} s",
        match (&new, &old) {
            (Some(_), Some(_)) => "password changed",
            (Some(_), None) => "encrypted",
            _ => "decrypted",
        },
        l.file.len(),
        size,
        new.as_ref().map(|k| format!(", {}", k.params.cipher.name())).unwrap_or_default(),
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

fn compact(inp: &Path, f: &Flags) -> Result<(), String> {
    let l = load(inp)?;
    l.writable()?;
    let key = key_for(&l, f)?;
    let ix = l.index(key.as_ref())?;
    let mut rep = progress::start("compacting", name_of(inp));
    let body = super::compact(l.arc(), &ix, key.as_ref());
    rep.stop();
    let size = commit(inp, &[l.head(0), &body?], l.rr_pct(f.rr_x10), key.as_ref(), true)?;
    say!("compacted: {} -> {size} bytes", l.file.len());
    Ok(())
}

fn repair(inp: &Path) -> Result<(), String> {
    if super::volume::parts_of(inp)?.is_some() {
        return Err("a split archive is repaired in memory each time it is read; `repair` works on whole archives".into());
    }
    let mut file = std::fs::read(inp).map_err(|e| format!("{}: {e}", inp.display()))?;
    if sfx_body(&file).is_some() {
        return Err("self-extracting archives are repaired in memory when unpacked; `repair` works on .sloot files".into());
    }
    let mut i = recovery::find(&file).ok_or("no recovery record found (or it is damaged beyond use)")?;
    let r = recovery::repair(&mut file, &mut i)?;
    if r.bad_data == 0 && r.bad_parity == 0 && !r.bad_frame && r.shift == 0 {
        say!("no damage found");
        return Ok(());
    }
    // the protected part is intact now; write it with a fresh record (keeps the old file as .bak)
    file.truncate(i.plen);
    let rec = recovery::build(&file, i.pct_x10);
    file.extend_from_slice(&rec);
    // an earlier backup is never written over
    let bak = (1..1000)
        .map(|n| inp.with_extension(if n == 1 { "sloot-bak".to_string() } else { format!("sloot-bak{n}") }))
        .find(|p| !p.exists())
        .ok_or("too many .sloot-bak files next to the archive")?;
    std::fs::copy(inp, &bak).map_err(|e| format!("{}: {e}", bak.display()))?;
    replace_file(inp, &file, |_| Ok(()))?;
    let moved = match r.shift {
        0 => String::new(),
        d => format!("{} found and the rest moved back into place, ", shifted(d)),
    };
    let frame = if r.bad_frame && r.bad_parity == 0 { ", the record's own header and end rewritten" } else { "" };
    say!("repaired: {moved}{} damaged data shards rebuilt, {} damaged parity shards rewritten{frame} (old file kept as {})", r.bad_data, r.bad_parity, bak.display());
    Ok(())
}

/// "3 extra bytes", "1 missing byte": bytes inserted (+) or deleted (-) before a recovery record.
fn shifted(d: i64) -> String {
    let n = d.unsigned_abs();
    format!("{n} {} byte{}", if d > 0 { "extra" } else { "missing" }, if n == 1 { "" } else { "s" })
}

/// Does this file hold a folder archive (or a self-extracting one)? Only the start of the file is read.
fn is_folder_archive(path: &Path) -> bool {
    use std::io::Read;
    let Ok(f) = std::fs::File::open(path) else { return false };
    let mut head = Vec::new();
    if f.take(64 << 10).read_to_end(&mut head).is_err() {
        return false;
    }
    // a self-extracting archive is an exe; `load` finds the archive in it (or reports that there is none)
    head.starts_with(b"MZ") || crate::knobs::strip(&head).is_ok_and(|(_, rest)| super::is_v2(rest))
}

/// `sloot info` for a folder archive: the stored settings, then the leaf streams of every block (role prefixed with
/// the block number), tab-separated like the single-file form, and the bytes outside them.
fn info(inp: &Path, f: &Flags) -> Result<(), String> {
    let l = load(inp)?;
    if let (Some((profile, k)), _) = crate::knobs::strip(&l.file[..l.end])? {
        say!("settings: {} {k}", crate::knobs::PROFILES[profile]);
    }
    let b = l.arc();
    let key = key_for(&l, f)?;
    let ix = l.index(key.as_ref())?;
    let mut leaves = 0;
    for (n, blk) in ix.blocks.iter().enumerate() {
        let rec = super::record(b, blk, key.as_ref())?;
        let mut v = Vec::new();
        crate::container::leaves(&rec, "", &mut v)?;
        // nested streams name only their own role ("inflated"): every line gets the block number
        for (role, method, raw, comp) in &v {
            let role = role.trim_start_matches('/');
            let sep = if role.is_empty() { "" } else { "/" };
            println!("block{n}{sep}{role}\t{method}\t{raw}\t{comp}");
            leaves += comp;
        }
    }
    println!("overhead\t-\t0\t{}", l.file.len().saturating_sub(leaves));
    Ok(())
}

/// Put the settings of the archive at `path` in effect, for coding into it. `profile`: the -p given, if any.
fn settings_of(path: &str, profile: Option<&str>) -> Result<(), String> {
    match stored_settings(Path::new(path), profile)? {
        Some((p, k)) => crate::knobs::set(p, &k),
        None => Ok(()),
    }
}

/// The settings files are added to the archive at `path` with: its own (profile, stored knobs), read from its
/// header. None: the file has no settings header. `profile`: the -p given, if any.
fn stored_settings(path: &Path, profile: Option<&str>) -> Result<Option<(usize, String)>, String> {
    let mut head = Vec::new();
    let h = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let _ = std::io::Read::read_to_end(&mut std::io::Read::take(h, 70_000), &mut head);
    let Some((stored, knobs)) = crate::knobs::strip(&head)?.0 else { return Ok(None) };
    let name = crate::knobs::PROFILES[stored];
    if let Some(p) = profile.filter(|p| *p != name) {
        return Err(format!("{} was made with profile {name}, not {p}; files are added with the archive's own settings, so leave out -p", path.display()));
    }
    let env = crate::knobs::stored_form(&crate::knobs::env())?;
    if !env.is_empty() {
        return Err(format!("SLOOT_KNOBS sets {env}, which {} stores; files are added with the archive's own settings", path.display()));
    }
    Ok(Some((stored, knobs.to_string())))
}

/// Run an archive command (`args[0]` is the command). None: not an archive command.
pub fn run(args: &[String]) -> Option<Result<(), String>> {
    let cmd = args.first()?.as_str();
    // `info` on a single-file archive is main.rs's; a folder archive is read here
    let folder_info = cmd == "info" && args[1..].iter().any(|a| !a.starts_with('-') && is_folder_archive(Path::new(a)));
    if !folder_info && !matches!(cmd, "a" | "x" | "l" | "t" | "rm" | "compact" | "comment" | "repair" | "rr" | "encrypt" | "decrypt") {
        return None;
    }
    let (f, r) = match parse_flags(&args[1..]) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let wrong = |only: &[&str], to: &str| f.given.iter().find(|g| only.contains(&g.as_str())).map(|g| format!("{g} goes with `{to}`, not `{cmd}`"));
    if let Some(e) = if cmd == "a" { wrong(ONLY_X, "x") } else if cmd == "x" { wrong(ONLY_A, "a") } else { wrong(ONLY_A, "a").or_else(|| wrong(ONLY_X, "x")) } {
        return Some(Err(e));
    }
    if cmd != "a" && cmd != "x" && f.versions.is_some() || cmd != "a" && cmd != "x" && f.links.is_some() {
        return Some(Err(format!("--versions and --links go with `a` and `x`, not `{cmd}`")));
    }
    // Coding into an existing archive (recoding shared blocks; exp 180): blocks do not carry their own settings (the
    // decoder reads the archive's header), so new data must be coded with the archive's profile and stored knobs.
    // A -p that differs is refused, and so are stored knobs in SLOOT_KNOBS. (`a` does the same per archive: `add`.)
    let recodes = cmd == "compact" || (cmd == "rm" && f.purge);
    if recodes && r.first().is_some_and(|o| Path::new(o).is_file()) {
        if let Err(e) = settings_of(&r[0], f.profile.as_deref()) {
            return Some(Err(e));
        }
    }
    let p = |i: usize| Path::new(&r[i]);
    // (held until the command is done; `a` takes its own, per archive)
    let _lock = if matches!(cmd, "rm" | "compact" | "comment" | "repair" | "rr" | "encrypt" | "decrypt") && !r.is_empty() { lock_for_change(p(0)) } else { None };
    let res = match (cmd, r.len()) {
        ("a", n) if n >= 2 => add(&r[0], &r[1..], &f),
        ("x", 1 | 2) => extract(p(0), Path::new(r.get(1).map(|s| s.as_str()).unwrap_or(".")), &f, false),
        ("t", 1) => extract(p(0), Path::new("."), &f, true),
        ("l", 1) => list(p(0), &f),
        ("info", 1) => info(p(0), &f),
        ("rm", n) if n >= 2 => remove(p(0), &r[1..], &f),
        ("compact", 1) => compact(p(0), &f),
        ("comment", 2) => comment(p(0), &r[1], &f),
        // the text from --comment-file=<file> (long comments do not fit a command line)
        ("comment", 1) if f.comment.is_some() => comment(p(0), &f.comment.clone().unwrap_or_default(), &f),
        ("repair", 1) => repair(p(0)),
        ("rr", 2) => set_rr(p(0), &r[1], &f),
        ("encrypt", 1) => recrypt(p(0), &f, true),
        ("decrypt", 1) => recrypt(p(0), &f, false),
        _ => Err(format!("wrong arguments for `{cmd}`; see `sloot` for usage")),
    };
    Some(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new self-extracting archive written in batches gets its program (before, the batched write did not update
    /// what `replace_file` expects, and it refused: "changed by another program", leaving a plain archive).
    #[test]
    fn batched_sfx() {
        let _one = super::super::GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("sloot-sfx-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("in")).unwrap();
        for n in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(dir.join("in").join(n), n.repeat(1000)).unwrap();
        }
        let out = dir.join("s.exe");
        TEST_BATCH.with(|b| b.set(1));
        let held = lock_for_change(&out);
        let f = Flags { sfx: true, ..Flags::default() };
        let r = create(&out, &[dir.join("in").to_string_lossy().into_owned()], &f);
        TEST_BATCH.with(|b| b.set(0));
        drop(held);
        *CHANGING.lock().unwrap() = None;
        r.unwrap();
        let b = std::fs::read(&out).unwrap();
        assert_eq!(&b[b.len() - 8..], SFX_TAG);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A block range past the end of the file is refused before anything is reserved for it.
    /// Control characters in names cannot reach the terminal or split the listing's lines.
    #[test]
    fn names_print_without_control_characters() {
        assert_eq!(crate::printable("a\nb\x1b[31m\tc\u{9b}", &[]), "a?b?[31m?c?");
        assert_eq!(crate::printable("plain name.txt", &[]), "plain name.txt");
        assert_eq!(crate::printable("line one\nline two\x07", &['\n']), "line one\nline two?");
    }

    #[test]
    fn reading_past_the_file_is_refused() {
        let p = std::env::temp_dir().join(format!("sloot-readat-test-{}", std::process::id()));
        std::fs::write(&p, b"0123456789").unwrap();
        let f = std::fs::File::open(&p).unwrap();
        assert_eq!(super::read_at(&f, 2, 3).unwrap(), b"234");
        assert!(super::read_at(&f, 2, 1 << 40).is_err());
        assert!(super::read_at(&f, u64::MAX, 2).is_err());
        drop(f);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn one_change_at_a_time() {
        let _one = super::super::GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("sloot-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let arc = dir.join("x.sloot");
        std::fs::write(&arc, b"old").unwrap();
        let held = lock_for_change(&arc).expect("a lock");
        // another sloot (another handle) cannot take it, under any spelling of the path
        let other = std::fs::OpenOptions::new().write(true).open(lock_path(&dir.join(".").join("x.sloot")).unwrap()).unwrap();
        assert!(matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        if cfg!(windows) {
            assert_eq!(lock_path(&dir.join("X.SLOOT")), lock_path(&arc));
        }
        // an archive that changed after the lock was taken is not replaced
        std::fs::write(&arc, b"changed by someone else").unwrap();
        let e = replace_file(&arc, b"new", |_| Ok(())).unwrap_err();
        assert!(e.contains("changed by another program"), "{e}");
        assert_eq!(std::fs::read(&arc).unwrap(), b"changed by someone else");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "a temporary file was left");
        drop(held);
        assert!(other.try_lock().is_ok());
        *CHANGING.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The streamed size and CRC equal the whole-file ones, over several read pieces and for an empty file.
    #[test]
    fn size_and_crc_of_a_file() {
        let f = std::env::temp_dir().join(format!("sloot-crc-test-{}", std::process::id()));
        for len in [0usize, 1, (1 << 20) - 1, 1 << 20, (3 << 20) + 17] {
            let d: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) >> 3) as u8).collect();
            std::fs::write(&f, &d).unwrap();
            assert_eq!(size_and_crc(&f).unwrap(), (len as u64, crate::container::crc32(&d)), "{len}");
        }
        let _ = std::fs::remove_file(&f);
        assert!(size_and_crc(&f).is_err());
    }

    #[test]
    fn every_coder_is_named_once() {
        assert_eq!(coders(["cm-light+lzma", "lzma+cm-light"].into_iter()), "cm-light+lzma");
        assert_eq!(coders(["lzma", "cm-light+lzma", "stored"].into_iter()), "lzma+cm-light+stored");
        assert_eq!(coders(std::iter::empty()), "");
    }

    /// A file repeated in the next batch (still being coded) and two batches on (on disk) is stored once (exp 174: before, batches never matched each other), and
    /// the batched archive unpacks to the same bytes.
    #[test]
    fn batches_dedup_each_other() {
        let dir = std::env::temp_dir().join(format!("sloot-batch-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("in")).unwrap();
        let mut x = 0x1234_5678u32;
        let blob: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        for n in ["a.bin", "b.bin", "z.txt", "zz.bin"] {
            let d = if n == "z.txt" { b"other data, not repeated".repeat(100) } else { blob.clone() };
            std::fs::write(dir.join("in").join(n), d).unwrap();
        }
        let (list, sizes) = super::super::listing_sized(&[dir.join("in")], &super::super::Find::default()).unwrap();
        assert_eq!(sizes, [0, blob.len() as u64, blob.len() as u64, 2400, blob.len() as u64], "sizes as listed");
        // one entry per batch: a batch size of 1 byte
        TEST_BATCH.with(|b| b.set(1));
        let first = 0..batch_end(&sizes, 0, batch_cap(U0, true, 0));
        assert!(first.end <= 2, "first batch: the folder entry and one file");
        let out = dir.join("t.sloot");
        let st = batched(&out, &list, &sizes, first, None, &Options::default(), 0).unwrap();
        assert!(st.dup >= 2 * blob.len() as u64, "duplicate across batches not found: dup {}", st.dup);
        let b = std::fs::read(&out).unwrap();
        let body = &b[crate::knobs::prefix().len()..];
        let ix = super::super::read_index(body, None).unwrap();
        let (nf, _, bytes) = super::super::test(body, &ix, None).unwrap();
        assert_eq!((nf, bytes), (4, 3 * blob.len() as u64 + 2400));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `sloot <args>` as the command line runs it.
    fn sl(args: &[&str]) -> Result<(), String> {
        run(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).expect("an archive command")
    }

    fn s(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    fn index_of(arc: &Path) -> super::super::Index {
        let l = load(arc).unwrap();
        l.index(None).unwrap()
    }

    fn shown(arc: &Path) -> Vec<String> {
        let mut v: Vec<String> = index_of(arc).entries.iter().map(|e| e.shown()).collect();
        v.sort();
        v
    }

    /// A file another program holds open: `--unreadable=fail` stops and writes nothing, `skip` leaves it out of the
    /// archive and lists it. (Windows only: Unix has no such lock.)
    #[cfg(windows)]
    #[test]
    fn a_locked_file_is_left_out_or_stops() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("sloot-locked-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let inp = dir.join("in");
        std::fs::create_dir_all(&inp).unwrap();
        std::fs::write(inp.join("a.txt"), b"fine, fine, fine").unwrap();
        std::fs::write(inp.join("locked.txt"), b"in use").unwrap();
        // read access with no sharing: nobody else may open it
        let hold = std::fs::OpenOptions::new().read(true).share_mode(0).open(inp.join("locked.txt")).unwrap();
        let arc = dir.join("l.sloot");
        let e = sl(&["a", "--unreadable=fail", s(&arc), s(&inp)]).unwrap_err();
        assert!(e.contains("locked.txt"), "{e}");
        assert!(!arc.exists(), "nothing is written when it stops");
        sl(&["a", "--unreadable=skip", s(&arc), s(&inp)]).unwrap();
        assert_eq!(shown(&arc), ["in", "in/a.txt"]);
        drop(hold);
        assert_eq!(std::fs::read(inp.join("locked.txt")).unwrap(), b"in use");
        // the option is for `a`, and takes one of four words
        assert!(sl(&["a", "--unreadable=maybe", s(&arc), s(&inp)]).unwrap_err().contains("--unreadable takes"));
        assert!(sl(&["x", "--unreadable=skip", s(&arc), s(&dir.join("out"))]).unwrap_err().contains("goes with `a`"));
        // and once it can be read, it is archived
        let arc2 = dir.join("m.sloot");
        sl(&["a", "--unreadable=fail", s(&arc2), s(&inp)]).unwrap();
        assert_eq!(shown(&arc2), ["in", "in/a.txt", "in/locked.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The features of format 94 through the command line: links, hard links, streams, exact times, earlier
    /// versions, update modes, masks, overwrite choices, split archives, one archive per input, names with the date
    /// and deleting what was archived.
    #[test]
    fn archive_features() {
        use super::super::fsx;
        let _one = super::super::GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("sloot-features-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let inp = dir.join("in");
        std::fs::create_dir_all(inp.join("sub")).unwrap();
        std::fs::write(inp.join("a.txt"), "alpha ".repeat(500)).unwrap();
        std::fs::write(inp.join("b.pdf"), b"%PDF-1.4 first").unwrap();
        std::fs::write(inp.join("sub").join("c.tmp"), b"scratch").unwrap();
        std::fs::write(inp.join("sub").join("d.txt"), b"delta").unwrap();
        std::fs::hard_link(inp.join("a.txt"), inp.join("h.txt")).unwrap();
        // a time with sub-millisecond digits (NTFS keeps 100 ns; most Unix file systems 1 ns)
        let t = std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 123_456_700);
        std::fs::File::options().write(true).open(inp.join("b.pdf")).unwrap().set_modified(t).unwrap();
        let symlinks = fsx::make_link(&inp.join("s.txt"), fsx::SYMLINK_FILE, "a.txt").is_ok();
        let junction = cfg!(windows) && {
            let to = fsx::plain_target(&std::fs::canonicalize(inp.join("sub")).unwrap()).unwrap().replace('\\', "/");
            fsx::make_link(&inp.join("j"), fsx::JUNCTION, &to).is_ok()
        };
        if cfg!(windows) {
            std::fs::write(fsx::stream_path(&inp.join("a.txt"), "note"), b"a stream").unwrap();
        }
        let arc = dir.join("a.sloot");

        // --- everything, then unpacked
        sl(&["a", "--streams", s(&arc), s(&inp)]).unwrap();
        let names = shown(&arc);
        assert!(names.contains(&"in/h.txt".to_string()) && names.contains(&"in/sub/c.tmp".to_string()), "{names:?}");
        assert_eq!(names.contains(&"in/a.txt:note".to_string()), cfg!(windows), "{names:?}");
        assert_eq!(names.contains(&"in/s.txt".to_string()), symlinks);
        let ix = index_of(&arc);
        assert!(ix.created_ms > 0 && ix.changed_ms >= ix.created_ms);
        let hard = ix.entries.iter().find(|e| e.path == "in/h.txt").unwrap();
        assert_eq!(hard.link.as_ref().map(|l| (l.kind, l.target.as_str())), Some((fsx::HARD, "in/a.txt")));
        if junction {
            let j = ix.entries.iter().find(|e| e.path == "in/j").unwrap().link.clone().unwrap();
            assert_eq!((j.kind, j.target.as_str(), j.inside), (fsx::JUNCTION, "in/sub", true));
        }
        let x1 = dir.join("x1");
        sl(&["x", s(&arc), s(&x1)]).unwrap();
        let xin = x1.join("in");
        assert_eq!(std::fs::read(xin.join("a.txt")).unwrap(), "alpha ".repeat(500).as_bytes());
        assert_eq!(std::fs::read(xin.join("h.txt")).unwrap(), "alpha ".repeat(500).as_bytes());
        // the two names are one file again
        let id = |p: &Path| fsx::link_id(&std::fs::File::open(p).unwrap());
        assert!(id(&xin.join("h.txt")).is_some() && id(&xin.join("h.txt")) == id(&xin.join("a.txt")));
        assert_eq!(std::fs::metadata(xin.join("b.pdf")).unwrap().modified().unwrap(), t, "the time to the 100 ns");
        if cfg!(windows) {
            assert_eq!(std::fs::read(fsx::stream_path(&xin.join("a.txt"), "note")).unwrap(), b"a stream");
        }
        if symlinks {
            assert_eq!(std::fs::read_link(xin.join("s.txt")).unwrap(), Path::new("a.txt"));
            assert_eq!(std::fs::read(xin.join("s.txt")).unwrap(), "alpha ".repeat(500).as_bytes());
        }
        if junction {
            // to the unpacked folder, not the one archived
            assert_eq!(std::fs::read(xin.join("j").join("d.txt")).unwrap(), b"delta");
            assert_eq!(std::fs::canonicalize(xin.join("j")).unwrap(), std::fs::canonicalize(xin.join("sub")).unwrap());
        }

        // --- a link or junction already in the output folder: not written through (it may lead anywhere)
        let (x9, away) = (dir.join("x9"), dir.join("away"));
        std::fs::create_dir_all(&x9).unwrap();
        std::fs::create_dir_all(&away).unwrap();
        let to = fsx::plain_target(&std::fs::canonicalize(&away).unwrap()).unwrap().replace('\\', "/");
        fsx::make_link(&x9.join("in"), if cfg!(windows) { fsx::JUNCTION } else { fsx::SYMLINK_DIR }, &to).unwrap();
        let e = sl(&["x", "--overwrite=always", s(&arc), s(&x9)]).unwrap_err();
        assert!(e.contains("could not be written"), "{e}");
        assert_eq!(std::fs::read_dir(&away).unwrap().count(), 0, "written through the link");

        // --- files already there: never written over without being told
        std::fs::write(xin.join("sub").join("d.txt"), b"mine").unwrap();
        let ix = index_of(&arc);
        let file = load(&arc).unwrap();
        let ask = super::super::read::Unpack::default();
        assert!(!super::super::read::conflicts(&ix, &x1, &ask).unwrap().is_empty());
        let e = super::super::extract(file.arc(), &ix, &x1, None, &ask).unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        sl(&["x", "--overwrite=skip", s(&arc), s(&x1)]).unwrap();
        assert_eq!(std::fs::read(xin.join("sub").join("d.txt")).unwrap(), b"mine");
        // older: the file there is newer than the archived one, so it stays; made older, it is replaced
        sl(&["x", "--overwrite=older", s(&arc), s(&x1)]).unwrap();
        assert_eq!(std::fs::read(xin.join("sub").join("d.txt")).unwrap(), b"mine");
        std::fs::File::options().write(true).open(xin.join("sub").join("d.txt")).unwrap().set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000)).unwrap();
        sl(&["x", "--overwrite=older", s(&arc), s(&x1)]).unwrap();
        assert_eq!(std::fs::read(xin.join("sub").join("d.txt")).unwrap(), b"delta");
        std::fs::write(xin.join("sub").join("d.txt"), b"mine").unwrap();
        sl(&["x", "--overwrite=rename", "--only=in/sub/d.txt", s(&arc), s(&x1)]).unwrap();
        assert_eq!(std::fs::read(xin.join("sub").join("d.txt")).unwrap(), b"mine");
        assert_eq!(std::fs::read(xin.join("sub").join("d (2).txt")).unwrap(), b"delta");
        sl(&["x", "--overwrite=always", "--only=in/sub/d.txt", s(&arc), s(&x1)]).unwrap();
        assert_eq!(std::fs::read(xin.join("sub").join("d.txt")).unwrap(), b"delta");

        // --- wildcards when unpacking
        let x2 = dir.join("x2");
        sl(&["x", "--only=*.txt", "--links=none", s(&arc), s(&x2)]).unwrap();
        assert!(x2.join("in").join("sub").join("d.txt").is_file() && !x2.join("in").join("b.pdf").exists() && !x2.join("in").join("sub").join("c.tmp").exists());
        assert!(sl(&["x", "--only=*.nothing", s(&arc), s(&dir.join("x3"))]).unwrap_err().contains("not in the archive"));

        // --- earlier versions
        std::fs::write(inp.join("b.pdf"), b"%PDF-1.4 second").unwrap();
        sl(&["a", "--versions=2", "--streams", s(&arc), s(&inp)]).unwrap();
        assert!(shown(&arc).contains(&"in/b.pdf;1".to_string()), "{:?}", shown(&arc));
        for k in 3..6 {
            std::fs::write(inp.join("b.pdf"), format!("%PDF-1.4 version {k}")).unwrap();
            sl(&["a", "--versions=2", "--streams", s(&arc), s(&inp)]).unwrap();
        }
        let v: Vec<String> = shown(&arc).into_iter().filter(|n| n.starts_with("in/b.pdf")).collect();
        assert_eq!(v, ["in/b.pdf", "in/b.pdf;3", "in/b.pdf;4"], "the newest two kept");
        // `l -v` says what each line is (front ends do not guess from the name)
        let ix = index_of(&arc);
        let kind = |name: &str| ix.entries.iter().find(|e| e.shown() == name).map(detail_kind);
        assert_eq!((kind("in/b.pdf"), kind("in/b.pdf;3")), (Some('F'), Some('V')));
        if cfg!(windows) {
            let st = ix.entries.iter().find(|e| e.stream.is_some()).expect("a stream was stored");
            assert_eq!(detail_kind(st), 'S');
        }
        // the same file again makes no version
        sl(&["a", "--versions=2", "--streams", s(&arc), s(&inp)]).unwrap();
        assert_eq!(shown(&arc).iter().filter(|n| n.starts_with("in/b.pdf")).count(), 3);
        let x4 = dir.join("x4");
        sl(&["x", "--versions", "--only=in/b.pdf", s(&arc), s(&x4)]).unwrap();
        assert_eq!(std::fs::read(x4.join("in").join("b.pdf;4")).unwrap(), b"%PDF-1.4 version 4");
        assert_eq!(std::fs::read(x4.join("in").join("b.pdf")).unwrap(), b"%PDF-1.4 version 5");
        let x5 = dir.join("x5");
        sl(&["x", "--only=in/b.pdf;3", s(&arc), s(&x5)]).unwrap();
        assert!(x5.join("in").join("b.pdf;3").is_file() && !x5.join("in").join("b.pdf").exists());
        sl(&["rm", s(&arc), "in/b.pdf;3"]).unwrap();
        assert_eq!(shown(&arc).iter().filter(|n| n.starts_with("in/b.pdf")).count(), 2);

        // --- update modes
        std::fs::write(inp.join("new.txt"), b"new").unwrap();
        sl(&["a", "--update=fresh", "--streams", s(&arc), s(&inp)]).unwrap();
        assert!(!shown(&arc).contains(&"in/new.txt".to_string()));
        sl(&["a", "--update=newer", "--streams", s(&arc), s(&inp)]).unwrap();
        assert!(shown(&arc).contains(&"in/new.txt".to_string()));
        std::fs::remove_file(inp.join("sub").join("c.tmp")).unwrap();
        let before = index_of(&arc).entries.len();
        sl(&["a", "--update=sync", "--streams", s(&arc), s(&inp)]).unwrap();
        let after = shown(&arc);
        assert!(!after.contains(&"in/sub/c.tmp".to_string()) && after.contains(&"in/sub/d.txt".to_string()));
        assert_eq!(after.len(), before - 1);
        let e = sl(&["a", "--update=newer", s(&dir.join("none.sloot")), s(&inp)]).unwrap_err();
        assert!(e.contains("does not exist"), "{e}");

        // --- masks and dates
        std::fs::write(inp.join("sub").join("c.tmp"), b"scratch").unwrap();
        let m = dir.join("m.sloot");
        sl(&["a", "--exclude=*.tmp", "--include=*.txt", "--links=skip", s(&m), s(&inp)]).unwrap();
        // (links left out; the second name of a hard link is then a file of its own)
        assert_eq!(shown(&m), ["in", "in/a.txt", "in/h.txt", "in/new.txt", "in/sub", "in/sub/d.txt"]);
        assert!(index_of(&m).entries.iter().all(|e| e.link.is_none()));
        // a name without a wildcard: never read as a path, left out at any depth
        let n = dir.join("n.sloot");
        sl(&["a", "--exclude-name=D.txt", "--exclude-name=*.tmp", "--include=*.txt", "--links=skip", s(&n), s(&inp)]).unwrap();
        let want: &[&str] = if cfg!(windows) { &["in", "in/a.txt", "in/h.txt", "in/new.txt"] } else { &["in", "in/a.txt", "in/h.txt", "in/new.txt", "in/sub", "in/sub/d.txt"] };
        assert_eq!(shown(&n), want);
        assert!(sl(&["a", "--exclude-name=", s(&n), s(&inp)]).is_err());
        let d = dir.join("d.sloot");
        assert!(sl(&["a", "--newer=1d", s(&d), s(&inp.join("b.pdf"))]).is_ok());
        assert_eq!(sl(&["a", "--older=1d", s(&d), s(&inp.join("new.txt"))]).unwrap_err(), "nothing to add");

        // --- split archive
        let mut x = 0x9e37_79b9u32;
        let big: Vec<u8> = (0..400_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        std::fs::write(inp.join("noise.bin"), &big).unwrap();
        let v = dir.join("v.sloot");
        sl(&["a", "--volume=100K", s(&v), s(&inp.join("noise.bin"))]).unwrap();
        assert!(!v.exists() && dir.join("v.part1.sloot").exists() && dir.join("v.part4.sloot").exists() && !dir.join("v.part5.sloot").exists());
        let x6 = dir.join("x6");
        sl(&["x", s(&dir.join("v.part2.sloot")), s(&x6)]).unwrap();
        assert_eq!(std::fs::read(x6.join("noise.bin")).unwrap(), big);
        sl(&["t", s(&v)]).unwrap();
        assert!(sl(&["rm", s(&v), "noise.bin"]).unwrap_err().contains("split archive"));
        assert!(sl(&["a", s(&v), s(&inp.join("new.txt"))]).unwrap_err().contains("split archive"));

        // --- one archive per input, names with the date
        let each = dir.join("each");
        sl(&["a", "--each", s(&each), s(&inp.join("b.pdf")), s(&inp.join("sub"))]).unwrap();
        assert!(each.join("b.pdf.sloot").is_file() && each.join("sub.sloot").is_file());
        sl(&["a", "--each", s(&each.join("{stem} {date}.sloot")), s(&inp.join("b.pdf"))]).unwrap();
        let (y, mo, da, ..) = crate::localtime::local_now();
        assert!(each.join(format!("b {y:04}-{mo:02}-{da:02}.sloot")).is_file());
        for c in ["c1", "c2"] {
            std::fs::create_dir_all(dir.join(c)).unwrap();
            std::fs::write(dir.join(c).join("b.pdf"), c).unwrap();
        }
        let e = sl(&["a", "--each", s(&each.join("{name}.sloot")), s(&dir.join("c1").join("b.pdf")), s(&dir.join("c2").join("b.pdf"))]).unwrap_err();
        assert!(e.contains("same archive"), "{e}");
        assert!(sl(&["a", s(&dir.join("{name}.sloot")), s(&inp.join("b.pdf"))]).unwrap_err().contains("--each"));

        // --- options that go with another command
        assert!(sl(&["x", "--move", s(&arc)]).unwrap_err().contains("goes with `a`"));
        assert!(sl(&["a", "--overwrite=skip", s(&arc), s(&inp)]).unwrap_err().contains("goes with `x`"));

        // --- delete after archiving, newest time
        let mv = dir.join("mv");
        std::fs::create_dir_all(mv.join("deep")).unwrap();
        std::fs::write(mv.join("one.txt"), b"one").unwrap();
        std::fs::write(mv.join("deep").join("two.txt"), b"two").unwrap();
        std::fs::File::options().write(true).open(mv.join("one.txt")).unwrap().set_modified(t).unwrap();
        std::fs::File::options().write(true).open(mv.join("deep").join("two.txt")).unwrap().set_modified(t).unwrap();
        let ma = dir.join("mv.sloot");
        sl(&["a", "--move", "--archive-time=newest", s(&ma), s(&mv)]).unwrap();
        assert!(!mv.exists(), "the folder went with its files");
        assert_eq!(std::fs::metadata(&ma).unwrap().modified().unwrap(), t);
        sl(&["x", s(&ma), s(&dir.join("x7"))]).unwrap();
        assert_eq!(std::fs::read(dir.join("x7").join("mv").join("deep").join("two.txt")).unwrap(), b"two");
        // with --links=follow, a file reached through a junction is archived but not deleted: it lies elsewhere
        let (mj, far) = (dir.join("mj"), dir.join("far"));
        std::fs::create_dir_all(&mj).unwrap();
        std::fs::create_dir_all(&far).unwrap();
        std::fs::write(mj.join("own.txt"), b"own").unwrap();
        std::fs::write(far.join("precious.txt"), b"keep").unwrap();
        let far_abs = std::fs::canonicalize(&far).unwrap().to_string_lossy().trim_start_matches(r"\\?\").replace('\\', "/");
        if super::super::fsx::make_link(&mj.join("j"), super::super::fsx::JUNCTION, &far_abs).is_ok() {
            sl(&["a", "--move", "--links=follow", s(&dir.join("mj.sloot")), s(&mj)]).unwrap();
            assert!(!mj.join("own.txt").exists(), "its own file went");
            assert_eq!(std::fs::read(far.join("precious.txt")).unwrap(), b"keep");
        }
        // a file with a stream that was not archived (no --streams) stays, so the stream is not lost
        #[cfg(windows)]
        {
            let ms = dir.join("ms");
            std::fs::create_dir_all(&ms).unwrap();
            std::fs::write(ms.join("f.txt"), b"body").unwrap();
            std::fs::write(ms.join("f.txt:notes"), b"side").unwrap();
            std::fs::write(ms.join("g.txt"), b"plain").unwrap();
            sl(&["a", "--move", s(&dir.join("ms.sloot")), s(&ms)]).unwrap();
            assert!(!ms.join("g.txt").exists());
            assert_eq!(std::fs::read(ms.join("f.txt:notes")).unwrap(), b"side");
        }

        *CHANGING.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
