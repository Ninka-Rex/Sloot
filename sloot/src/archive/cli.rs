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
                                  once); an existing archive is added to (same path = replaced)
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
  --exclude=<path>                with a: leave out this file or folder of the inputs (a disk path; repeatable)
  --only=<path>                   with x: only this file or folder (as `sloot l` prints it; repeatable)
  --from=<folder>                 with x: write paths relative to this archive folder (--only entries inside it)
  --args-temp=<file>              take the arguments in <file> in its place, then delete the file (for programs
                                  that start sloot with more files than a command line holds)
";

#[derive(Default)]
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
}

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
    eprintln!("sloot self-extracting archive: unpacking to {}", dir.display());
    let r = extract(&exe, &dir, &Flags::default(), false);
    if let Err(e) = &r {
        eprintln!("sloot: {e}");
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
            "--comment-file" => f.comment = Some(std::fs::read_to_string(v.ok_or("--comment-file=<file>")?).map_err(|e| format!("comment file: {e}"))?),
            "--acl" => f.acl = true,
            "--sfx" => f.sfx = true,
            "--purge" => f.purge = true,
            "-v" | "--details" => f.details = true,
            "--exclude" => f.exclude.push(PathBuf::from(v.ok_or("--exclude=<file or folder on disk>")?)),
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
        return Err("empty password".into());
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
    let mut file = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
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
                eprintln!("sloot: {} before the recovery record; the archive was put back in place from it", shifted(r.shift));
            }
            if r.bad_data > 0 {
                eprintln!("sloot: {} damaged shards rebuilt from the recovery record (in memory; `sloot repair` fixes the file)", r.bad_data);
                repaired = true;
            } else if r.bad_parity > 0 || r.bad_frame || r.shift != 0 {
                eprintln!("sloot: the recovery record itself is damaged (`sloot repair` rewrites it)");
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
    Ok(Loaded { file, body, end, rr, repaired })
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
    let (n, name) = if cfg!(windows) { (n.to_lowercase(), name.to_lowercase()) } else { (n, name.to_string()) };
    n == name || (n.starts_with(&name) && n.ends_with(".sloot-tmp"))
}

fn create(out: &Path, inputs: &[String], f: &Flags) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    let old = if out.exists() { Some(load(out)?) } else { None };
    if let Some(l) = &old {
        l.writable()?;
        if f.sfx {
            return Err("--sfx makes a new archive: the output file exists".into());
        }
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
                eprintln!("sloot: -e applies to new archives only; this one stays encrypted as it is");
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
    let opt = Options { comment: f.comment.clone(), acl: f.acl, key: key.as_ref() };
    // the old index first: a wrong password or a damaged archive stops here, before any work
    let old_ix = match &old {
        Some(l) => Some((l.index(key.as_ref())?, super::index_pos(l.arc())?)),
        None => None,
    };
    let mut list = super::listing_without(&inputs.iter().map(PathBuf::from).collect::<Vec<_>>(), &f.exclude)?;
    let out_dir = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if let Ok(dir) = std::fs::canonicalize(out_dir) {
        let name = name_of(out);
        list.retain(|e| {
            let own = !e.2 && is_own(&e.1, &dir, &name);
            if own {
                eprintln!("sloot: leaving out {}: it is the archive being written", e.0);
            }
            !own
        });
    }
    if list.is_empty() {
        return Err("nothing to add".into());
    }
    let cap0 = batch_cap(U0, true, 0);
    let first = 0..batch_end(&list, 0, cap0);
    progress::expect(list.iter().filter(|e| !e.2).filter_map(|e| std::fs::metadata(&e.1).ok()).map(|m| m.len()).sum());
    let mut rep = progress::start(if old.is_some() { "adding to" } else { "archiving" }, name_of(out));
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
        // written in batches into a temporary file, which gets the archive's name only when it is whole
        let (file, part) = temp_for(out)?;
        drop(file);
        let from = old.as_ref().zip(old_ix);
        let r = batched(&part, &list, first, from, &opt, rr).and_then(|st| {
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
        eprintln!("self-extracting: run {} to unpack ({} bytes of program in front)", out.display(), off);
    }
    eprintln!(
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
    Ok(())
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
    let (total, free) = super::pool::physical_memory();
    if free == 0 {
        return 1 << 30;
    }
    // the coders' tables: light engines (fast, LZ, PPMd) ~400 MB a stream, one per job; the main model limits its
    // own blocks by memory, so it gets half of what is free. Before the first batch nothing is coded yet.
    let light = crate::knobs::cfg().light_coders();
    // (+ 3 copies of a block's data per job: the unwrap and derive passes of a block of `block_mb` MB hold that much)
    let coders = if light { super::pool::jobs_for(true) as u64 * ((400 << 20) + 3 * ((crate::knobs::cfg().block_mb as u64) << 20)) } else { free / 2 };
    // two limits, the smaller wins: (a) sloot as a whole stays within 60 % of the machine: the coders, the batches
    // held in memory (`held`: unwrapped data still to be coded / written) and the new batch's peak; (b) what is
    // free right now, keeping 10 % of the machine (at least 1 GB) for everything else, minus the coders still to
    // start (all of them before the first batch). The factor is measured from the process's own memory, with a
    // 1.5x margin (a later batch can grow more than the ones before; 8.8 GB of sloot-lab measured 1.8 / 2.2 / 3.2
    // with the allocator's partial count).
    let keep = (total / 10).max(1 << 30);
    // (what this process holds right now counts when it is more: coders of big blocks split into many parallel
    // pieces used ~20 GB, not ~8, on sloot-lab with ablk=256)
    let a = (total / 10 * 6).saturating_sub((coders + held).max(super::pool::process_memory()));
    let b = free.saturating_sub(keep + if first { coders } else { 0 });
    // (c) the commit still available (exp 217: the system's commit limit, not free RAM, is what stops an allocation;
    // a PC can have 32 GB of RAM free and ~32 GB of commit left), keeping 1/16 of the machine (at least 2 GB) free
    let c = super::pool::commit_free().saturating_sub((total / 16).max(2 << 30) + if first { coders } else { 0 });
    let room = a.min(b).min(c);
    ((room as f64 / (f.max(1.0) * 1.5)) as u64).clamp(256 << 20, 32 << 30)
}

/// End of the batch that starts at `start` and holds about `cap` bytes of file data (at least one entry).
fn batch_end(list: &[(String, PathBuf, bool)], start: usize, cap: u64) -> usize {
    let mut acc = 0u64;
    let mut i = start;
    while i < list.len() {
        let (_, disk, dir) = &list[i];
        let sz = if *dir { 0 } else { std::fs::metadata(disk).map(|m| m.len()).unwrap_or(0) };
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
fn prepare_measured(list: &[(String, PathBuf, bool)], prior: Option<&super::Prior>, opt: &Options) -> Result<(super::Prep, f64), String> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    let bytes: u64 = list.iter().filter(|e| !e.2).filter_map(|e| std::fs::metadata(&e.1).ok()).map(|m| m.len()).sum();
    let base = super::pool::process_memory();
    let (stop, peak) = (AtomicBool::new(false), AtomicU64::new(base));
    let p = std::thread::scope(|sc| {
        sc.spawn(|| {
            while !stop.load(Relaxed) {
                peak.fetch_max(super::pool::process_memory(), Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
        let r = super::prepare(list, prior, opt);
        stop.store(true, Relaxed);
        r
    })?;
    let grew = peak.load(Relaxed).max(super::pool::process_memory()).saturating_sub(base) as f64;
    let f = if bytes >= 64 << 20 { grew / bytes as f64 } else { 0.0 };
    Ok((p, f))
}

/// Read `len` bytes at `pos` without moving a shared cursor.
fn read_at(f: &std::fs::File, pos: u64, len: usize) -> std::io::Result<Vec<u8>> {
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
fn batched(out: &Path, list: &[(String, PathBuf, bool)], first: std::ops::Range<usize>, old: Option<(&Loaded, (super::Index, usize))>, opt: &Options, rr: u32) -> Result<super::Stats, String> {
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
    // Pipeline (exp 174): batch k+1 is read and prepared while batch k is coded, and its blocks start as soon as
    // batch k's last block has started, on the cores its tail leaves idle. Batches are still written in order, each
    // like `sloot a` on the archive so far; a batch is deduplicated against the ones before it (the one still
    // being coded from memory, the others from the file).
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
    // the file bytes after entry `end` (later batches)
    let rest_bytes = |end: usize| -> u64 {
        list[end..].iter().filter(|e| !e.2).filter_map(|e| std::fs::metadata(&e.1).ok()).map(|m| m.len()).sum()
    };
    struct Flag(std::sync::Mutex<bool>, std::sync::Condvar);
    impl Flag {
        fn set(&self) {
            *self.0.lock().unwrap() = true;
            self.1.notify_all();
        }
        fn wait(&self) {
            let mut g = self.0.lock().unwrap();
            while !*g {
                g = self.1.wait(g).unwrap();
            }
        }
    }
    crate::progress::phase("batch 1");
    crate::progress::rest(rest_bytes(first.end));
    let mut cur = first.clone();
    // the largest prepare peak per file byte measured so far (batches under 64 MB do not count)
    let mut u = U0;
    let mut measured = false;
    let mut prep = {
        let prior = ix.as_ref().map(|i| super::Prior::of(i, Box::new(disk(i.blocks.clone()))));
        let (mut p, f) = prepare_measured(&list[first.clone()], prior.as_ref(), opt)?;
        p.next_rest = Some(rest_bytes(first.end));
        if f > 0.0 {
            u = f;
            measured = true;
        }
        Some(p)
    };
    type Running<'s> = (std::thread::ScopedJoinHandle<'s, Vec<crate::container::Stream>>, std::sync::Arc<super::Prep>, std::sync::Arc<Flag>);
    std::thread::scope(|sc| -> Result<(), String> {
        // batches coded or being coded, not yet written, in order
        let mut pending: std::collections::VecDeque<Running<'_>> = std::collections::VecDeque::new();
        // write the oldest pending batch (waits for its coding to end)
        let mut write_front = |pending: &mut std::collections::VecDeque<Running<'_>>, ix: &mut Option<super::Index>, body: &mut usize| -> Result<(), String> {
            let (h, p, _) = pending.pop_front().unwrap();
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
            // start coding batch k once the batch before has started its last block
            if let Some((_, _, d)) = pending.back() {
                d.wait();
            }
            let p = std::sync::Arc::new(prep.take().unwrap());

            let flag = std::sync::Arc::new(Flag(std::sync::Mutex::new(false), std::sync::Condvar::new()));
            let (pc, fc) = (p.clone(), flag.clone());
            pending.push_back((sc.spawn(crate::progress::carry(move || super::code(&pc, &|| fc.set()))), p, flag));
            // write what has finished (in order); keep at most two batches in memory besides the one coded now
            while pending.len() > 1 && (pending[0].0.is_finished() || pending.len() > 2) {
                write_front(&mut pending, &mut ix, &mut body)?;
            }
            if cur.end >= list.len() {
                break;
            }
            // unwrapped data of the batches not written yet (held until they are)
            let held: u64 = pending.iter().map(|(_, p, _)| p.raws.iter().map(|r| r.0.len() as u64).sum::<u64>()).sum();
            let next = cur.end..batch_end(list, cur.end, batch_cap(u, false, held));
            // prepare batch k+1 now, while batch k (and the tail of the one before) is coded: deduplicated against
            // the file and against every batch not written yet (from memory)
            crate::progress::phase(&format!("batch {}", k + 2));
            let next_rest = rest_bytes(next.end);
            let on_disk = ix.as_ref().map_or(0, |i| i.blocks.len() as u64);
            let mut starts = Vec::new();
            let mut nb = on_disk;
            for (_, p, _) in &pending {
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
            let (mut pn, f) = prepare_measured(&list[next.clone()], Some(&prior), opt)?;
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
    let r = l.index(key.as_ref()).and_then(|ix| {
        progress::phase("");
        match test {
            true => super::test(l.arc(), &ix, key.as_ref()),
            false => {
                super::set_source(inp);
                super::extract(l.arc(), &ix, out, key.as_ref(), f.acl, &f.only, &f.from)
            }
        }
    });
    rep.stop();
    let (nf, nd, bytes) = r?;
    let extra = super::trailing(l.arc());
    if extra > 0 {
        let what = format!("{extra} unexpected bytes after the archive (a damaged recovery record, or something added to the file)");
        if test {
            return Err(format!("{what}. The {nf} files themselves are OK"));
        }
        eprintln!("sloot: {what}");
    }
    if test {
        eprintln!("all OK: {nf} files, {nd} folders, {bytes} bytes  {:.1} s", t0.elapsed().as_secs_f64());
    } else {
        eprintln!("unpacked {nf} files, {nd} folders, {bytes} bytes to {}  {:.1} s", out.display(), t0.elapsed().as_secs_f64());
    }
    Ok(())
}

fn fmt_time(ms: u64) -> String {
    // civil date from days since 1970 (UTC)
    let s = (ms / 1000) as i64;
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

fn list(inp: &Path, f: &Flags) -> Result<(), String> {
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
        println!("comment:\n{}\n", ix.comment);
    }
    if f.details {
        // one tab-separated line per entry: kind size packed crc32 method time path (for front ends)
        // bytes referenced per block over all entries: a shared chunk's cost is split among its users
        let mut refd = vec![0u64; ix.blocks.len()];
        for e in &ix.entries {
            for &(blk, _, len) in &e.extents {
                if let Some(r) = refd.get_mut(blk as usize) {
                    *r += len;
                }
            }
        }
        for e in &ix.entries {
            let t = if e.mtime_ms > 0 { fmt_time(e.mtime_ms) } else { String::new() };
            if e.dir {
                println!("D	0	0			{t}	{}", e.path);
                continue;
            }
            // packed size: the entry's share of each block it uses (by bytes referenced), so the shares sum to the archive
            let (mut packed, mut by): (f64, Vec<(u64, u64)>) = (0.0, Vec::new());
            for &(blk, _, len) in &e.extents {
                if let Some(k) = ix.blocks.get(blk as usize) {
                    packed += k.len as f64 * len as f64 / refd[blk as usize].max(k.raw).max(1) as f64;
                    match by.iter_mut().find(|x| x.0 == blk) {
                        Some(x) => x.1 += len,
                        None => by.push((blk, len)),
                    }
                }
            }
            by.sort_by(|a, b| b.1.cmp(&a.1));
            let m = coders(by.iter().map(|&(blk, _)| ix.blocks[blk as usize].method.as_str()));
            let m = if e.recipe.first() == Some(&3) { "derived".to_string() } else if m.is_empty() { "-".to_string() } else { m };
            // checksums are not in the list that shows without the password
            let crc = if full { format!("{:08X}", e.crc) } else { String::new() };
            println!("F	{}	{:.0}	{crc}	{m}	{t}	{}", e.size, packed, e.path);
        }
    }
    for e in ix.entries.iter().filter(|_| !f.details) {
        let t = if e.mtime_ms > 0 { fmt_time(e.mtime_ms) } else { String::new() };
        if e.dir {
            println!("{:>12}  {t:16}  {}/", "", e.path);
        } else {
            println!("{:>12}  {t:16}  {}", e.size, e.path);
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

fn remove(inp: &Path, paths: &[String], f: &Flags) -> Result<(), String> {
    let l = load(inp)?;
    l.writable()?;
    let key = key_for(&l, f)?;
    let mut ix = l.index(key.as_ref())?;
    let n = super::remove(&mut ix, paths)?;
    if f.purge {
        let mut rep = progress::start("deleting from", name_of(inp));
        let body = super::compact(l.arc(), &ix, key.as_ref());
        rep.stop();
        let size = commit(inp, &[l.head(0), &body?], l.rr_pct(f.rr_x10), key.as_ref(), true)?;
        eprintln!("deleted {n} entries for good: {} -> {size} bytes", l.file.len());
    } else {
        change_index(inp, &l, &ix, key.as_ref(), f)?;
        eprintln!("removed {n} entries (their data stays in the file until `sloot compact`)");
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
            Err(e) => return Err(format!("{}: {e}", t.display())),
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
                eprintln!("sloot: another sloot is changing {}: waiting for it to finish", name_of(path));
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
    let key = if cfg!(windows) { key.to_lowercase() } else { key.into_owned() };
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
        eprintln!("recovery record {}", if l.rr.is_some() { "removed" } else { "not present (nothing to remove)" });
    } else {
        eprintln!("recovery record {}: {:.1}% ({} -> {} bytes)", if l.rr.is_some() { "replaced" } else { "added" }, pct_x10 as f64 / 10.0, l.file.len(), full.len());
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
                    return Err("empty password".into());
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
    eprintln!(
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
    eprintln!("compacted: {} -> {size} bytes", l.file.len());
    Ok(())
}

fn repair(inp: &Path) -> Result<(), String> {
    let mut file = std::fs::read(inp).map_err(|e| format!("{}: {e}", inp.display()))?;
    if sfx_body(&file).is_some() {
        return Err("self-extracting archives are repaired in memory when unpacked; `repair` works on .sloot files".into());
    }
    let mut i = recovery::find(&file).ok_or("no recovery record found (or it is damaged beyond use)")?;
    let r = recovery::repair(&mut file, &mut i)?;
    if r.bad_data == 0 && r.bad_parity == 0 && !r.bad_frame && r.shift == 0 {
        eprintln!("no damage found");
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
    eprintln!("repaired: {moved}{} damaged data shards rebuilt, {} damaged parity shards rewritten{frame} (old file kept as {})", r.bad_data, r.bad_parity, bak.display());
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
        eprintln!("settings: {} {k}", crate::knobs::PROFILES[profile]);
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
    let mut head = Vec::new();
    let h = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let _ = std::io::Read::read_to_end(&mut std::io::Read::take(h, 70_000), &mut head);
    let Some((stored, knobs)) = crate::knobs::strip(&head)?.0 else { return Ok(()) };
    let name = crate::knobs::PROFILES[stored];
    if let Some(p) = profile.filter(|p| *p != name) {
        return Err(format!("{path} was made with profile {name}, not {p}; files are added with the archive's own settings, so leave out -p"));
    }
    let env = crate::knobs::stored_form(&crate::knobs::env())?;
    if !env.is_empty() {
        return Err(format!("SLOOT_KNOBS sets {env}, which {path} stores; files are added with the archive's own settings"));
    }
    crate::knobs::set(stored, knobs)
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
// Coding into an existing archive (adding, or recoding shared blocks; exp 180): blocks do not carry their own
    // settings (the decoder reads the archive's header), so new files must be coded with the archive's profile and
    // stored knobs. A -p that differs is refused, and so are stored knobs in SLOOT_KNOBS.
    let recodes = cmd == "compact" || (cmd == "rm" && f.purge) || cmd == "a";
    if recodes && r.first().is_some_and(|o| Path::new(o).is_file()) {
        if let Err(e) = settings_of(&r[0], f.profile.as_deref()) {
            return Some(Err(e));
        }
    } else if cmd == "a" {
        // a new archive: the profile (high without -p) and the knobs of SLOOT_KNOBS
        let profile = f.profile.as_deref().unwrap_or(crate::knobs::DEFAULT_PROFILE);
        if let Err(e) = crate::knobs::set_named(profile, &crate::knobs::env()) {
            return Some(Err(e));
        }
    }
    let p = |i: usize| Path::new(&r[i]);
    // (held until the command is done)
    let _lock = if matches!(cmd, "a" | "rm" | "compact" | "comment" | "repair" | "rr" | "encrypt" | "decrypt") && !r.is_empty() { lock_for_change(p(0)) } else { None };
    let res = match (cmd, r.len()) {
        ("a", n) if n >= 2 => create(p(0), &r[1..], &f),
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

    /// Tests that set `CHANGING` (one process-wide value) run one at a time.
    static CHANGING_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A new self-extracting archive written in batches gets its program (before, the batched write did not update
    /// what `replace_file` expects, and it refused: "changed by another program", leaving a plain archive).
    #[test]
    fn batched_sfx() {
        let _one = CHANGING_TESTS.lock().unwrap_or_else(|e| e.into_inner());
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

    #[test]
    fn one_change_at_a_time() {
        let _one = CHANGING_TESTS.lock().unwrap_or_else(|e| e.into_inner());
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

    #[test]
    fn every_coder_is_named_once() {
        assert_eq!(coders(["fast-1+lzma", "lzma+fast-1"].into_iter()), "fast-1+lzma");
        assert_eq!(coders(["lzma", "fast-1+lzma", "stored"].into_iter()), "lzma+fast-1+stored");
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
        let list = super::super::listing(&[dir.join("in")]).unwrap();
        // one entry per batch: a batch size of 1 byte
        TEST_BATCH.with(|b| b.set(1));
        let first = 0..batch_end(&list, 0, batch_cap(U0, true, 0));
        assert!(first.end <= 2, "first batch: the folder entry and one file");
        let out = dir.join("t.sloot");
        let st = batched(&out, &list, first, None, &Options::default(), 0).unwrap();
        assert!(st.dup >= 2 * blob.len() as u64, "duplicate across batches not found: dup {}", st.dup);
        let b = std::fs::read(&out).unwrap();
        let body = &b[crate::knobs::prefix().len()..];
        let ix = super::super::read_index(body, None).unwrap();
        let (nf, _, bytes) = super::super::test(body, &ix, None).unwrap();
        assert_eq!((nf, bytes), (4, 3 * blob.len() as u64 + 2400));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
